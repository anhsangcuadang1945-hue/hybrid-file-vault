'use strict';

const crypto = require('node:crypto');
const { InvalidPasswordError, WrongKeyError } = require('./errors.js');

const MIN_RSA_KEY_SIZE = 2048;
const MAX_PBKDF2_ITERATIONS = 10_000_000;

// ASN.1 DER Universal Tags
const TAG_INTEGER = 0x02;
const TAG_BIT_STRING = 0x03;
const TAG_OCTET_STRING = 0x04;
const TAG_NULL = 0x05;
const TAG_OID = 0x06;
const TAG_SEQUENCE = 0x30;

// Standard OIDs (RFC 3279 / RFC 5958 / RFC 8018)
const OID_RSA_ENCRYPTION = '1.2.840.113549.1.1.1';
const OID_PBES2 = '1.2.840.113549.1.5.13';
const OID_PBKDF2 = '1.2.840.113549.1.5.12';

const PRF_OID_TO_DIGEST = Object.freeze({
  '1.2.840.113549.2.7': 'sha1',
  '1.2.840.113549.2.9': 'sha256',
  '1.2.840.113549.2.10': 'sha384',
  '1.2.840.113549.2.11': 'sha512',
});

const OID_HMAC_SHA256 = '1.2.840.113549.2.9';

const CIPHER_OID_MAP = Object.freeze({
  '2.16.840.1.101.3.4.1.2': { algorithm: 'aes-128-cbc', keyLength: 16, ivLength: 16 },
  '2.16.840.1.101.3.4.1.22': { algorithm: 'aes-192-cbc', keyLength: 24, ivLength: 16 },
  '2.16.840.1.101.3.4.1.42': { algorithm: 'aes-256-cbc', keyLength: 32, ivLength: 16 },
});

const OID_AES_256_CBC = '2.16.840.1.101.3.4.1.42';

// ============================================================================
// ASN.1 DER Encoder helpers
// ============================================================================

function encodeDerLength(len) {
  if (!Number.isInteger(len) || len < 0) {
    throw new RangeError('Độ dài DER không hợp lệ.');
  }
  if (len < 0x80) {
    return Buffer.from([len]);
  }
  const bytes = [];
  let remaining = len;
  while (remaining > 0) {
    bytes.unshift(remaining & 0xff);
    remaining = Math.floor(remaining / 256);
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function encodeDerTlv(tag, contentBuf) {
  return Buffer.concat([Buffer.from([tag]), encodeDerLength(contentBuf.length), contentBuf]);
}

function encodeDerSequence(items) {
  return encodeDerTlv(TAG_SEQUENCE, Buffer.concat(items));
}

function encodeDerOctetString(buf) {
  return encodeDerTlv(TAG_OCTET_STRING, Buffer.from(buf));
}

function encodeDerNull() {
  return Buffer.from([TAG_NULL, 0x00]);
}

function encodeDerNonNegativeInt(value) {
  if (!Number.isInteger(value) || value < 0) {
    throw new RangeError('Giá trị số nguyên DER phải không âm.');
  }
  if (value === 0) {
    return encodeDerTlv(TAG_INTEGER, Buffer.from([0x00]));
  }
  const bytes = [];
  let remaining = value;
  while (remaining > 0) {
    bytes.unshift(remaining & 0xff);
    remaining = Math.floor(remaining / 256);
  }
  if (bytes[0] & 0x80) {
    bytes.unshift(0x00);
  }
  return encodeDerTlv(TAG_INTEGER, Buffer.from(bytes));
}

function encodeDerOid(oidStr) {
  const parts = oidStr.split('.').map((p) => {
    const n = Number(p);
    if (!Number.isInteger(n) || n < 0) {
      throw new RangeError(`OID không hợp lệ: ${oidStr}`);
    }
    return n;
  });
  if (parts.length < 2 || parts[0] > 2 || (parts[0] < 2 && parts[1] >= 40)) {
    throw new RangeError(`OID không hợp lệ: ${oidStr}`);
  }

  const out = [];
  const encodeVlq = (val) => {
    const chunks = [val & 0x7f];
    let rem = Math.floor(val / 128);
    while (rem > 0) {
      chunks.unshift((rem & 0x7f) | 0x80);
      rem = Math.floor(rem / 128);
    }
    out.push(...chunks);
  };

  encodeVlq(parts[0] * 40 + parts[1]);
  for (let i = 2; i < parts.length; i += 1) {
    encodeVlq(parts[i]);
  }
  return encodeDerTlv(TAG_OID, Buffer.from(out));
}

// ============================================================================
// ASN.1 DER Decoder helpers
// ============================================================================

function readDerElement(buf, offset, end = buf.length) {
  if (offset >= end) {
    throw new Error('ASN.1 DER bị cắt ngắn bất ngờ.');
  }
  const tag = buf[offset];
  let pos = offset + 1;
  if (pos >= end) {
    throw new Error('Thiếu byte độ dài ASN.1 DER.');
  }
  const firstLen = buf[pos];
  pos += 1;

  let length;
  if ((firstLen & 0x80) === 0) {
    length = firstLen;
  } else {
    const numOctets = firstLen & 0x7f;
    if (numOctets === 0 || numOctets > 4 || pos + numOctets > end) {
      throw new Error('Trường độ dài ASN.1 DER không hợp lệ.');
    }
    if (buf[pos] === 0x00) {
      throw new Error('Độ dài ASN.1 DER không ở dạng tối giản.');
    }
    length = 0;
    for (let i = 0; i < numOctets; i += 1) {
      length = length * 256 + buf[pos + i];
    }
    if (length < 0x80) {
      throw new Error('Độ dài dạng dài ASN.1 DER không chuẩn.');
    }
    pos += numOctets;
  }

  const valueStart = pos;
  const valueEnd = valueStart + length;
  if (valueEnd > end) {
    throw new Error('Nội dung ASN.1 DER vượt quá kích thước bộ đệm.');
  }

  return {
    tag,
    valueStart,
    valueEnd,
    nextOffset: valueEnd,
    value: buf.subarray(valueStart, valueEnd),
  };
}

function readDerSequenceChildren(buf, start, end) {
  const children = [];
  let pos = start;
  while (pos < end) {
    const el = readDerElement(buf, pos, end);
    children.push(el);
    pos = el.nextOffset;
  }
  if (pos !== end) {
    throw new Error('Cấu trúc SEQUENCE ASN.1 DER có byte dư thừa.');
  }
  return children;
}

function decodeDerOid(valueBuf) {
  if (valueBuf.length === 0) {
    throw new Error('OID DER rỗng.');
  }
  let pos = 0;
  const readSubId = () => {
    if (pos >= valueBuf.length) {
      throw new Error('OID DER bị cắt ngắn.');
    }
    if (valueBuf[pos] === 0x80) {
      throw new Error('OID DER không chuẩn (dư byte 0x80).');
    }
    let val = 0;
    let count = 0;
    while (pos < valueBuf.length) {
      const b = valueBuf[pos];
      pos += 1;
      count += 1;
      if (count > 7) {
        throw new Error('Thành phần OID DER vượt quá phạm vi an toàn.');
      }
      val = val * 128 + (b & 0x7f);
      if ((b & 0x80) === 0) {
        return val;
      }
    }
    throw new Error('OID DER chưa kết thúc.');
  };

  const first = readSubId();
  const arcs = [];
  if (first < 40) {
    arcs.push(0, first);
  } else if (first < 80) {
    arcs.push(1, first - 40);
  } else {
    arcs.push(2, first - 80);
  }
  while (pos < valueBuf.length) {
    arcs.push(readSubId());
  }
  return arcs.join('.');
}

function decodeDerSmallNonNegativeInt(valueBuf) {
  if (valueBuf.length === 0 || valueBuf.length > 6 || (valueBuf[0] & 0x80) !== 0) {
    throw new Error('Số nguyên ASN.1 DER không hợp lệ.');
  }
  if (valueBuf.length > 1 && valueBuf[0] === 0x00 && (valueBuf[1] & 0x80) === 0) {
    throw new Error('Số nguyên ASN.1 DER không ở dạng tối giản.');
  }
  let val = 0;
  for (let i = 0; i < valueBuf.length; i += 1) {
    val = val * 256 + valueBuf[i];
  }
  return val;
}

function computePositiveDerIntegerBitLength(valueBuf) {
  if (valueBuf.length === 0 || (valueBuf[0] & 0x80) !== 0) {
    throw new Error('Mô-đun RSA không phải số nguyên dương hợp lệ.');
  }
  let start = 0;
  while (start < valueBuf.length && valueBuf[start] === 0x00) {
    start += 1;
  }
  if (start === valueBuf.length) {
    return 0;
  }
  const firstNonZero = valueBuf[start];
  const remainingBytes = valueBuf.length - 1 - start;
  return firstNonZero.toString(2).length + remainingBytes * 8;
}

// ============================================================================
// PEM helpers
// ============================================================================

function validatePassword(password) {
  if (typeof password !== 'string' || password.trim().length === 0) {
    throw new InvalidPasswordError('Mật khẩu bảo vệ khóa riêng không được để trống.');
  }
  return Buffer.from(password, 'utf8');
}

function assertBufferInput(pemBytes, errMsg) {
  if (!Buffer.isBuffer(pemBytes) && !(pemBytes instanceof Uint8Array)) {
    throw new WrongKeyError(errMsg);
  }
  return Buffer.from(pemBytes);
}

function formatPemBlock(label, derBuf) {
  const b64 = derBuf.toString('base64');
  const lines = [];
  for (let i = 0; i < b64.length; i += 64) {
    lines.push(b64.slice(i, i + 64));
  }
  return Buffer.from(`-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`, 'ascii');
}

function parseSinglePemBlock(pemBuf) {
  const text = pemBuf.toString('utf8').trim();
  const match = /^-----BEGIN ([A-Z0-9 ]+)-----\r?\n([\s\S]+?)\r?\n-----END ([A-Z0-9 ]+)-----$/.exec(text);
  if (!match || match[1] !== match[3]) {
    return null;
  }
  const label = match[1];
  const compactB64 = match[2].replace(/[\r\n\t ]+/g, '');
  if (
    compactB64.length === 0 ||
    compactB64.length % 4 !== 0 ||
    !/^[A-Za-z0-9+/]+={0,2}$/.test(compactB64)
  ) {
    return null;
  }
  const der = Buffer.from(compactB64, 'base64');
  if (der.toString('base64') !== compactB64) {
    return null;
  }
  return { label, der };
}

// ============================================================================
// Public API
// ============================================================================

/**
 * Mã hóa khóa riêng PKCS#8 DER (chưa mã hóa) thành PEM PKCS#8 EncryptedPrivateKeyInfo
 * theo chuẩn RFC 5958 / RFC 8018: PBES2 + PBKDF2-HMAC-SHA256 + AES-256-CBC.
 */
function encryptPrivateKeyPkcs8Pem(unencryptedPkcs8Der, password, iterations = 2048) {
  const pwBytes = validatePassword(password);
  const rawDer = assertBufferInput(unencryptedPkcs8Der, 'Dữ liệu khóa riêng PKCS#8 DER không hợp lệ.');
  if (rawDer.length === 0) {
    throw new WrongKeyError('Dữ liệu khóa riêng PKCS#8 DER bị rỗng.');
  }
  if (!Number.isInteger(iterations) || iterations < 1 || iterations > MAX_PBKDF2_ITERATIONS) {
    throw new RangeError('Số vòng PBKDF2 không hợp lệ.');
  }

  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(16);
  const derivedKey = crypto.pbkdf2Sync(pwBytes, salt, iterations, 32, 'sha256');
  let encryptedData;
  try {
    const cipher = crypto.createCipheriv('aes-256-cbc', derivedKey, iv);
    encryptedData = Buffer.concat([cipher.update(rawDer), cipher.final()]);
  } finally {
    derivedKey.fill(0);
  }

  const prfAlgId = encodeDerSequence([encodeDerOid(OID_HMAC_SHA256), encodeDerNull()]);
  const pbkdf2Params = encodeDerSequence([
    encodeDerOctetString(salt),
    encodeDerNonNegativeInt(iterations),
    prfAlgId,
  ]);
  const kdfAlgId = encodeDerSequence([encodeDerOid(OID_PBKDF2), pbkdf2Params]);
  const encSchemeAlgId = encodeDerSequence([
    encodeDerOid(OID_AES_256_CBC),
    encodeDerOctetString(iv),
  ]);
  const pbes2Params = encodeDerSequence([kdfAlgId, encSchemeAlgId]);
  const encAlgId = encodeDerSequence([encodeDerOid(OID_PBES2), pbes2Params]);
  const epkiDer = encodeDerSequence([encAlgId, encodeDerOctetString(encryptedData)]);

  return formatPemBlock('ENCRYPTED PRIVATE KEY', epkiDer);
}

function parseEncryptedPrivateKeyInfo(epkiDer) {
  const root = readDerElement(epkiDer, 0, epkiDer.length);
  if (root.tag !== TAG_SEQUENCE || root.nextOffset !== epkiDer.length) {
    throw new WrongKeyError('Cấu trúc ASN.1 DER của khóa riêng mã hóa không hợp lệ.');
  }
  const topChildren = readDerSequenceChildren(epkiDer, root.valueStart, root.valueEnd);
  if (topChildren.length !== 2 || topChildren[0].tag !== TAG_SEQUENCE || topChildren[1].tag !== TAG_OCTET_STRING) {
    throw new WrongKeyError('Cấu trúc EncryptedPrivateKeyInfo không hợp lệ.');
  }

  const encAlgChildren = readDerSequenceChildren(epkiDer, topChildren[0].valueStart, topChildren[0].valueEnd);
  if (encAlgChildren.length !== 2 || encAlgChildren[0].tag !== TAG_OID || encAlgChildren[1].tag !== TAG_SEQUENCE) {
    throw new WrongKeyError('Thuật toán mã hóa khóa riêng không đúng chuẩn PBES2.');
  }
  const outerOid = decodeDerOid(encAlgChildren[0].value);
  if (outerOid !== OID_PBES2) {
    throw new WrongKeyError(`Chỉ hỗ trợ khóa riêng PKCS#8 mã hóa PBES2 (nhận OID ${outerOid}).`);
  }

  const pbes2Children = readDerSequenceChildren(epkiDer, encAlgChildren[1].valueStart, encAlgChildren[1].valueEnd);
  if (pbes2Children.length !== 2 || pbes2Children[0].tag !== TAG_SEQUENCE || pbes2Children[1].tag !== TAG_SEQUENCE) {
    throw new WrongKeyError('Tham số PBES2 không hợp lệ.');
  }

  // Parse keyDerivationFunc (PBKDF2)
  const kdfChildren = readDerSequenceChildren(epkiDer, pbes2Children[0].valueStart, pbes2Children[0].valueEnd);
  if (kdfChildren.length !== 2 || kdfChildren[0].tag !== TAG_OID || kdfChildren[1].tag !== TAG_SEQUENCE) {
    throw new WrongKeyError('Hàm dẫn xuất khóa trong PBES2 không hợp lệ.');
  }
  const kdfOid = decodeDerOid(kdfChildren[0].value);
  if (kdfOid !== OID_PBKDF2) {
    throw new WrongKeyError(`Hàm dẫn xuất khóa không được hỗ trợ (OID ${kdfOid}).`);
  }

  const pbkdf2Children = readDerSequenceChildren(epkiDer, kdfChildren[1].valueStart, kdfChildren[1].valueEnd);
  if (pbkdf2Children.length < 2 || pbkdf2Children.length > 4) {
    throw new WrongKeyError('Tham số PBKDF2 không hợp lệ.');
  }
  if (pbkdf2Children[0].tag !== TAG_OCTET_STRING || pbkdf2Children[1].tag !== TAG_INTEGER) {
    throw new WrongKeyError('Thiếu salt hoặc số vòng lặp PBKDF2 hợp lệ.');
  }
  const salt = pbkdf2Children[0].value;
  const iterations = decodeDerSmallNonNegativeInt(pbkdf2Children[1].value);
  if (iterations < 1 || iterations > MAX_PBKDF2_ITERATIONS) {
    throw new WrongKeyError('Số vòng lặp PBKDF2 nằm ngoài phạm vi hợp lệ.');
  }

  let explicitKeyLen = null;
  let prfDigest = 'sha1'; // RFC 8018 default when prf omitted
  let idx = 2;
  if (idx < pbkdf2Children.length && pbkdf2Children[idx].tag === TAG_INTEGER) {
    explicitKeyLen = decodeDerSmallNonNegativeInt(pbkdf2Children[idx].value);
    idx += 1;
  }
  if (idx < pbkdf2Children.length) {
    const prfNode = pbkdf2Children[idx];
    if (prfNode.tag !== TAG_SEQUENCE) {
      throw new WrongKeyError('Trường PRF trong PBKDF2 không hợp lệ.');
    }
    const prfChildren = readDerSequenceChildren(epkiDer, prfNode.valueStart, prfNode.valueEnd);
    if (prfChildren.length < 1 || prfChildren[0].tag !== TAG_OID) {
      throw new WrongKeyError('OID của hàm PRF trong PBKDF2 không hợp lệ.');
    }
    const prfOid = decodeDerOid(prfChildren[0].value);
    const mappedDigest = PRF_OID_TO_DIGEST[prfOid];
    if (!mappedDigest) {
      throw new WrongKeyError(`Hàm băm PRF không được hỗ trợ (OID ${prfOid}).`);
    }
    prfDigest = mappedDigest;
    idx += 1;
  }
  if (idx !== pbkdf2Children.length) {
    throw new WrongKeyError('Tham số PBKDF2 chứa trường thừa không hợp lệ.');
  }

  // Parse encryptionScheme (AES-128/192/256-CBC)
  const encSchemeChildren = readDerSequenceChildren(epkiDer, pbes2Children[1].valueStart, pbes2Children[1].valueEnd);
  if (
    encSchemeChildren.length !== 2 ||
    encSchemeChildren[0].tag !== TAG_OID ||
    encSchemeChildren[1].tag !== TAG_OCTET_STRING
  ) {
    throw new WrongKeyError('Cấu hình thuật toán mã hóa đối xứng trong PBES2 không hợp lệ.');
  }
  const cipherOid = decodeDerOid(encSchemeChildren[0].value);
  const cipherSpec = CIPHER_OID_MAP[cipherOid];
  if (!cipherSpec) {
    throw new WrongKeyError(`Thuật toán mã hóa khóa riêng không được hỗ trợ (OID ${cipherOid}).`);
  }
  const iv = encSchemeChildren[1].value;
  if (iv.length !== cipherSpec.ivLength) {
    throw new WrongKeyError('Độ dài IV của khóa riêng mã hóa không hợp lệ.');
  }
  if (explicitKeyLen !== null && explicitKeyLen !== cipherSpec.keyLength) {
    throw new WrongKeyError('Độ dài khóa PBKDF2 không khớp thuật toán mã hóa.');
  }

  const encryptedData = topChildren[1].value;
  if (encryptedData.length === 0 || encryptedData.length % 16 !== 0) {
    throw new WrongKeyError('Dữ liệu khóa riêng mã hóa có kích thước khối không hợp lệ.');
  }

  return {
    salt,
    iterations,
    prfDigest,
    cipherSpec,
    iv,
    encryptedData,
  };
}

function parseInnerPrivateKeyInfo(pkcs8Der) {
  let root;
  let children;
  let algChildren;
  let algOid;
  try {
    root = readDerElement(pkcs8Der, 0, pkcs8Der.length);
    if (root.tag !== TAG_SEQUENCE || root.nextOffset !== pkcs8Der.length) {
      throw new Error('not a full SEQUENCE');
    }
    children = readDerSequenceChildren(pkcs8Der, root.valueStart, root.valueEnd);
    if (children.length < 3 || children.length > 5) {
      throw new Error('invalid field count');
    }
    if (children[0].tag !== TAG_INTEGER || children[1].tag !== TAG_SEQUENCE || children[2].tag !== TAG_OCTET_STRING) {
      throw new Error('invalid top field tags');
    }
    const version = decodeDerSmallNonNegativeInt(children[0].value);
    if (version !== 0 && version !== 1) {
      throw new Error('unsupported PKCS#8 version');
    }
    algChildren = readDerSequenceChildren(pkcs8Der, children[1].valueStart, children[1].valueEnd);
    if (algChildren.length < 1 || algChildren[0].tag !== TAG_OID) {
      throw new Error('invalid AlgorithmIdentifier');
    }
    algOid = decodeDerOid(algChildren[0].value);
  } catch (_err) {
    // Sau khi giải mã AES-CBC, cấu trúc DER bên trong hỏng gần như chắc chắn là do sai mật khẩu
    // (xác suất 1/256 padding PKCS#7 trùng hợp ngẫu nhiên).
    throw new InvalidPasswordError('Sai mật khẩu mở khóa riêng.');
  }

  if (algOid !== OID_RSA_ENCRYPTION) {
    throw new WrongKeyError('Khóa riêng không phải là khóa RSA.');
  }

  // Kiểm tra cấu trúc PKCS#1 RSAPrivateKey để lấy chính xác độ dài mô-đun (bit)
  const rsaKeyDer = children[2].value;
  let modulusBits;
  try {
    const rsaRoot = readDerElement(rsaKeyDer, 0, rsaKeyDer.length);
    if (rsaRoot.tag !== TAG_SEQUENCE || rsaRoot.nextOffset !== rsaKeyDer.length) {
      throw new Error('invalid RSAPrivateKey SEQUENCE');
    }
    const rsaFields = readDerSequenceChildren(rsaKeyDer, rsaRoot.valueStart, rsaRoot.valueEnd);
    if (rsaFields.length < 9 || rsaFields[0].tag !== TAG_INTEGER || rsaFields[1].tag !== TAG_INTEGER) {
      throw new Error('invalid RSAPrivateKey fields');
    }
    modulusBits = computePositiveDerIntegerBitLength(rsaFields[1].value);
  } catch (_err) {
    throw new WrongKeyError('Tệp khóa riêng RSA bị hỏng cấu trúc bên trong.');
  }

  if (modulusBits < MIN_RSA_KEY_SIZE) {
    throw new WrongKeyError(
      `Độ dài khóa riêng RSA tối thiểu là ${MIN_RSA_KEY_SIZE} bit (nhận được ${modulusBits} bit).`
    );
  }

  let keyObject;
  try {
    keyObject = crypto.createPrivateKey({ key: pkcs8Der, format: 'der', type: 'pkcs8' });
  } catch (_err) {
    throw new WrongKeyError('Không thể khởi tạo đối tượng khóa riêng RSA từ dữ liệu PKCS#8.');
  }

  if (keyObject.asymmetricKeyType !== 'rsa') {
    throw new WrongKeyError('Khóa riêng không phải là khóa RSA.');
  }

  return { keyObject, modulusBits, pkcs8Der };
}

/**
 * Giải mã và xác thực khóa riêng RSA PEM PKCS#8 mã hóa (PBES2 + PBKDF2 + AES-CBC).
 * Hoạt động đồng nhất trên cả OpenSSL 3 (Node) lẫn BoringSSL (Electron Windows).
 */
function decryptPrivateKeyPkcs8Pem(pemBytes, password) {
  const pwBytes = validatePassword(password);
  const rawPem = assertBufferInput(pemBytes, 'Dữ liệu khóa riêng PEM không hợp lệ.');

  const parsedPem = parseSinglePemBlock(rawPem);
  if (!parsedPem) {
    throw new WrongKeyError('Tệp khóa riêng PEM không hợp lệ hoặc không đúng định dạng.');
  }
  if (parsedPem.label !== 'ENCRYPTED PRIVATE KEY') {
    throw new WrongKeyError('Khóa riêng phải là khóa PEM PKCS#8 được mã hóa bảo vệ bằng mật khẩu.');
  }

  let epki;
  try {
    epki = parseEncryptedPrivateKeyInfo(parsedPem.der);
  } catch (err) {
    if (err instanceof WrongKeyError) {
      throw err;
    }
    throw new WrongKeyError('Tệp khóa riêng PEM không hợp lệ hoặc không đúng định dạng.');
  }

  let decryptedPkcs8Der;
  let derivedKey;
  try {
    derivedKey = crypto.pbkdf2Sync(
      pwBytes,
      epki.salt,
      epki.iterations,
      epki.cipherSpec.keyLength,
      epki.prfDigest
    );
    const decipher = crypto.createDecipheriv(epki.cipherSpec.algorithm, derivedKey, epki.iv);
    decryptedPkcs8Der = Buffer.concat([decipher.update(epki.encryptedData), decipher.final()]);
  } catch (_err) {
    throw new InvalidPasswordError('Sai mật khẩu mở khóa riêng.');
  } finally {
    if (derivedKey) {
      derivedKey.fill(0);
    }
  }

  return parseInnerPrivateKeyInfo(decryptedPkcs8Der);
}

/**
 * Đọc và kiểm tra khóa công khai RSA dạng PEM SubjectPublicKeyInfo (>= 2048 bit).
 */
function loadRsaPublicKeySpkiPem(pemBytes) {
  const rawPem = assertBufferInput(pemBytes, 'Dữ liệu khóa công khai PEM không hợp lệ.');
  const parsedPem = parseSinglePemBlock(rawPem);
  if (!parsedPem || parsedPem.label !== 'PUBLIC KEY') {
    throw new WrongKeyError('Tệp khóa công khai PEM không hợp lệ.');
  }

  const spkiDer = parsedPem.der;
  let algOid;
  let bitStringContent;
  try {
    const root = readDerElement(spkiDer, 0, spkiDer.length);
    if (root.tag !== TAG_SEQUENCE || root.nextOffset !== spkiDer.length) {
      throw new Error('invalid SPKI SEQUENCE');
    }
    const children = readDerSequenceChildren(spkiDer, root.valueStart, root.valueEnd);
    if (children.length !== 2 || children[0].tag !== TAG_SEQUENCE || children[1].tag !== TAG_BIT_STRING) {
      throw new Error('invalid SPKI fields');
    }
    const algChildren = readDerSequenceChildren(spkiDer, children[0].valueStart, children[0].valueEnd);
    if (algChildren.length < 1 || algChildren[0].tag !== TAG_OID) {
      throw new Error('invalid SPKI AlgorithmIdentifier');
    }
    algOid = decodeDerOid(algChildren[0].value);
    bitStringContent = children[1].value;
  } catch (_err) {
    throw new WrongKeyError('Tệp khóa công khai PEM không hợp lệ hoặc bị hỏng.');
  }

  if (algOid !== OID_RSA_ENCRYPTION) {
    throw new WrongKeyError('Khóa công khai không phải là khóa RSA.');
  }

  if (bitStringContent.length < 2 || bitStringContent[0] !== 0x00) {
    throw new WrongKeyError('Cấu trúc BIT STRING của khóa công khai RSA không hợp lệ.');
  }

  const rsaPubDer = bitStringContent.subarray(1);
  let modulusBits;
  try {
    const rsaRoot = readDerElement(rsaPubDer, 0, rsaPubDer.length);
    if (rsaRoot.tag !== TAG_SEQUENCE || rsaRoot.nextOffset !== rsaPubDer.length) {
      throw new Error('invalid RSAPublicKey SEQUENCE');
    }
    const rsaFields = readDerSequenceChildren(rsaPubDer, rsaRoot.valueStart, rsaRoot.valueEnd);
    if (rsaFields.length !== 2 || rsaFields[0].tag !== TAG_INTEGER || rsaFields[1].tag !== TAG_INTEGER) {
      throw new Error('invalid RSAPublicKey fields');
    }
    modulusBits = computePositiveDerIntegerBitLength(rsaFields[0].value);
  } catch (_err) {
    throw new WrongKeyError('Cấu trúc khóa công khai RSA bên trong PEM bị hỏng.');
  }

  if (modulusBits < MIN_RSA_KEY_SIZE) {
    throw new WrongKeyError(
      `Độ dài khóa công khai RSA tối thiểu là ${MIN_RSA_KEY_SIZE} bit (nhận được ${modulusBits} bit).`
    );
  }

  let keyObject;
  let canonicalSpkiDer;
  try {
    keyObject = crypto.createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });
    if (keyObject.asymmetricKeyType !== 'rsa') {
      throw new Error('not RSA');
    }
    canonicalSpkiDer = keyObject.export({ type: 'spki', format: 'der' });
  } catch (_err) {
    throw new WrongKeyError('Tệp khóa công khai PEM không hợp lệ hoặc không phải khóa RSA.');
  }

  return { keyObject, modulusBits, spkiDer: canonicalSpkiDer };
}

/**
 * Tính dấu vân tay SHA-256 trên cấu trúc DER SubjectPublicKeyInfo của khóa công khai RSA (>= 2048 bit).
 * Bất biến với khác biệt ký tự xuống dòng CRLF/LF trong tệp PEM.
 */
function computePublicKeyFingerprint(pemBytes) {
  const { modulusBits, spkiDer } = loadRsaPublicKeySpkiPem(pemBytes);
  const sha256Hex = crypto.createHash('sha256').update(spkiDer).digest('hex');
  const colonHex = sha256Hex
    .toUpperCase()
    .match(/.{2}/g)
    .join(':');
  return {
    sha256_hex: sha256Hex,
    colon_hex: colonHex,
    key_size: modulusBits,
  };
}

module.exports = {
  MIN_RSA_KEY_SIZE,
  encryptPrivateKeyPkcs8Pem,
  decryptPrivateKeyPkcs8Pem,
  loadRsaPublicKeySpkiPem,
  computePublicKeyFingerprint,
};
