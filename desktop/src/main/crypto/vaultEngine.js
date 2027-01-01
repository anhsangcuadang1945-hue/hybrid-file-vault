'use strict';

const crypto = require('node:crypto');
const { performance } = require('node:perf_hooks');

const {
  InvalidPasswordError,
  WrongKeyError,
  InvalidSignatureError,
  IntegrityError,
  MalformedVaultError,
} = require('./errors.js');

const {
  MIN_RSA_KEY_SIZE,
  encryptPrivateKeyPkcs8Pem,
  decryptPrivateKeyPkcs8Pem,
  loadRsaPublicKeySpkiPem,
  computePublicKeyFingerprint,
} = require('./pkcs8Codec.js');

const VAULT_VERSION = '1.0';
const VAULT_CIPHER = 'AES-256-GCM';
const SESSION_KEY_SIZE = 32;
const NONCE_SIZE = 12;
const GCM_TAG_SIZE = 16;

const SIGNED_VAULT_FIELDS = Object.freeze([
  'version',
  'cipher',
  'original_filename',
  'nonce_b64',
  'encrypted_session_key_b64',
  'ciphertext_b64',
]);

const REQUIRED_VAULT_FIELDS = Object.freeze([...SIGNED_VAULT_FIELDS, 'signature_b64']);
const REQUIRED_VAULT_FIELD_SET = new Set(REQUIRED_VAULT_FIELDS);

const DEFAULT_AVALANCHE_A = 'An toan thong tin 2026';
const DEFAULT_AVALANCHE_B = 'An toan thong tin 2027';

const UTF8_STRICT_DECODER = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const MAX_JSON_DEPTH = 64;

// ============================================================================
// Filename Sanitization & Canonical JSON ASCII (Python ensure_ascii=True parity)
// ============================================================================

/**
 * Loại bỏ ký tự điều khiển, thành phần đường dẫn nguy hiểm (POSIX & Windows)
 * và trả về tên tệp an toàn giống tuyệt đối _sanitize_filename() trong core/vault.py.
 */
function sanitizeFilename(filename, fallback = 'khong_ten.bin') {
  if (typeof filename !== 'string') {
    return fallback;
  }
  let noCtrl = '';
  for (let i = 0; i < filename.length; i += 1) {
    const code = filename.charCodeAt(i);
    if (code >= 32 && code !== 127) {
      noCtrl += filename[i];
    }
  }
  const cleaned = noCtrl.replace(/\\/g, '/').trim();
  const segments = cleaned.split('/').filter((seg) => seg.length > 0 && seg !== '.');
  const basename = segments.length > 0 ? segments[segments.length - 1] : '';
  if (!basename || basename === '.' || basename === '..') {
    return fallback;
  }
  return basename;
}

function escapeJsonStringAscii(str) {
  return JSON.stringify(str).replace(/[\u007f-\uffff]/g, (ch) => {
    return `\\u${ch.charCodeAt(0).toString(16).padStart(4, '0')}`;
  });
}

/**
 * Tuần tự hóa JSON chuẩn hóa giống hệt:
 *   json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
 */
function canonicalJsonAscii(value) {
  if (value === null) {
    return 'null';
  }
  const t = typeof value;
  if (t === 'string') {
    return escapeJsonStringAscii(value);
  }
  if (t === 'boolean') {
    return value ? 'true' : 'false';
  }
  if (t === 'number') {
    if (!Number.isFinite(value)) {
      throw new TypeError('canonicalJsonAscii không hỗ trợ giá trị số không hữu hạn (NaN/Infinity).');
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJsonAscii(item)).join(',')}]`;
  }
  if (t === 'object') {
    const keys = Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const entries = keys.map((k) => `${escapeJsonStringAscii(k)}:${canonicalJsonAscii(value[k])}`);
    return `{${entries.join(',')}}`;
  }
  throw new TypeError(`Kiểu dữ liệu không hỗ trợ trong canonicalJsonAscii: ${t}`);
}

// ============================================================================
// Strict RFC 8259 JSON Parser (rejects duplicate object keys at token level)
// ============================================================================

function parseJsonNoDuplicates(text) {
  let pos = 0;
  const len = text.length;

  function skipWs() {
    while (pos < len) {
      const c = text.charCodeAt(pos);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) {
        pos += 1;
      } else {
        break;
      }
    }
  }

  function parseString() {
    if (text.charCodeAt(pos) !== 0x22) {
      throw new MalformedVaultError('Tệp .vault không đúng định dạng JSON UTF-8.');
    }
    pos += 1;
    const start = pos;
    let runStart = pos;
    let out = null;

    while (pos < len) {
      let code = text.charCodeAt(pos);
      while (code !== 0x22 && code !== 0x5c && code >= 0x20) {
        pos += 1;
        if (pos >= len) {
          throw new MalformedVaultError('Chuỗi JSON chưa được đóng ngoặc kép.');
        }
        code = text.charCodeAt(pos);
      }
      if (code === 0x22) {
        const result =
          out === null
            ? text.slice(start, pos)
            : pos > runStart
              ? out + text.slice(runStart, pos)
              : out;
        pos += 1;
        return result;
      }
      if (code < 0x20) {
        throw new MalformedVaultError('Tệp .vault chứa ký tự điều khiển chưa thoát trong chuỗi JSON.');
      }
      // code === 0x5c ('\\')
      if (out === null) {
        out = text.slice(start, pos);
      } else if (pos > runStart) {
        out += text.slice(runStart, pos);
      }
      pos += 1;
      if (pos >= len) {
        throw new MalformedVaultError('Chuỗi thoát JSON bị cắt ngắn.');
      }
      const esc = text[pos];
      pos += 1;
      switch (esc) {
        case '"':
          out += '"';
          break;
        case '\\':
          out += '\\';
          break;
        case '/':
          out += '/';
          break;
        case 'b':
          out += '\b';
          break;
        case 'f':
          out += '\f';
          break;
        case 'n':
          out += '\n';
          break;
        case 'r':
          out += '\r';
          break;
        case 't':
          out += '\t';
          break;
        case 'u': {
          if (pos + 4 > len) {
            throw new MalformedVaultError('Chuỗi thoát Unicode \\uXXXX không hợp lệ.');
          }
          const hex = text.slice(pos, pos + 4);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
            throw new MalformedVaultError('Chuỗi thoát Unicode \\uXXXX không hợp lệ.');
          }
          out += String.fromCharCode(parseInt(hex, 16));
          pos += 4;
          break;
        }
        default:
          throw new MalformedVaultError(`Ký tự thoát JSON không hợp lệ: \\${esc}`);
      }
      runStart = pos;
    }
    throw new MalformedVaultError('Chuỗi JSON chưa được đóng ngoặc kép.');
  }

  function parseNumber() {
    const start = pos;
    if (text[pos] === '-') {
      pos += 1;
    }
    if (pos >= len) {
      throw new MalformedVaultError('Số JSON không hợp lệ.');
    }
    if (text[pos] === '0') {
      pos += 1;
    } else if (text[pos] >= '1' && text[pos] <= '9') {
      while (pos < len && text[pos] >= '0' && text[pos] <= '9') {
        pos += 1;
      }
    } else {
      throw new MalformedVaultError('Số JSON không hợp lệ.');
    }
    if (pos < len && text[pos] === '.') {
      pos += 1;
      if (pos >= len || text[pos] < '0' || text[pos] > '9') {
        throw new MalformedVaultError('Phần thập phân JSON không hợp lệ.');
      }
      while (pos < len && text[pos] >= '0' && text[pos] <= '9') {
        pos += 1;
      }
    }
    if (pos < len && (text[pos] === 'e' || text[pos] === 'E')) {
      pos += 1;
      if (pos < len && (text[pos] === '+' || text[pos] === '-')) {
        pos += 1;
      }
      if (pos >= len || text[pos] < '0' || text[pos] > '9') {
        throw new MalformedVaultError('Phần số mũ JSON không hợp lệ.');
      }
      while (pos < len && text[pos] >= '0' && text[pos] <= '9') {
        pos += 1;
      }
    }
    const raw = text.slice(start, pos);
    const num = Number(raw);
    if (!Number.isFinite(num)) {
      throw new MalformedVaultError('Giá trị số JSON vượt phạm vi.');
    }
    return num;
  }

  function parseArray(depth) {
    if (depth > MAX_JSON_DEPTH) {
      throw new MalformedVaultError('Tệp .vault có độ sâu lồng JSON vượt ngưỡng an toàn.');
    }
    pos += 1; // '['
    const arr = [];
    skipWs();
    if (pos < len && text[pos] === ']') {
      pos += 1;
      return arr;
    }
    while (true) {
      skipWs();
      arr.push(parseValue(depth + 1));
      skipWs();
      if (pos >= len) {
        throw new MalformedVaultError('Mảng JSON chưa được đóng ngoặc vuông.');
      }
      if (text[pos] === ']') {
        pos += 1;
        return arr;
      }
      if (text[pos] !== ',') {
        throw new MalformedVaultError('Thiếu dấu phẩy phân cách phần tử mảng JSON.');
      }
      pos += 1;
    }
  }

  function parseObject(depth) {
    if (depth > MAX_JSON_DEPTH) {
      throw new MalformedVaultError('Tệp .vault có độ sâu lồng JSON vượt ngưỡng an toàn.');
    }
    pos += 1; // '{'
    const obj = {};
    const seen = new Set();
    skipWs();
    if (pos < len && text[pos] === '}') {
      pos += 1;
      return obj;
    }
    while (true) {
      skipWs();
      if (pos >= len || text[pos] !== '"') {
        throw new MalformedVaultError('Khóa đối tượng JSON phải là chuỗi.');
      }
      const key = parseString();
      if (seen.has(key)) {
        throw new MalformedVaultError(`Tệp .vault chứa khóa JSON bị trùng lặp: '${key}'.`);
      }
      seen.add(key);

      skipWs();
      if (pos >= len || text[pos] !== ':') {
        throw new MalformedVaultError('Thiếu dấu hai chấm sau khóa JSON.');
      }
      pos += 1;

      skipWs();
      const val = parseValue(depth + 1);
      Object.defineProperty(obj, key, {
        value: val,
        enumerable: true,
        writable: true,
        configurable: true,
      });

      skipWs();
      if (pos >= len) {
        throw new MalformedVaultError('Đối tượng JSON chưa được đóng ngoặc nhọn.');
      }
      if (text[pos] === '}') {
        pos += 1;
        return obj;
      }
      if (text[pos] !== ',') {
        throw new MalformedVaultError('Thiếu dấu phẩy phân cách cặp khóa-giá trị JSON.');
      }
      pos += 1;
    }
  }

  function parseValue(depth) {
    skipWs();
    if (pos >= len) {
      throw new MalformedVaultError('Tệp .vault bị cắt ngắn bất ngờ.');
    }
    const ch = text[pos];
    if (ch === '{') return parseObject(depth);
    if (ch === '[') return parseArray(depth);
    if (ch === '"') return parseString();
    if (ch === '-' || (ch >= '0' && ch <= '9')) return parseNumber();
    if (text.startsWith('true', pos)) {
      pos += 4;
      return true;
    }
    if (text.startsWith('false', pos)) {
      pos += 5;
      return false;
    }
    if (text.startsWith('null', pos)) {
      pos += 4;
      return null;
    }
    throw new MalformedVaultError('Tệp .vault không đúng định dạng JSON UTF-8.');
  }

  skipWs();
  const root = parseValue(0);
  skipWs();
  if (pos !== len) {
    throw new MalformedVaultError('Tệp .vault chứa dữ liệu dư thừa sau đối tượng JSON.');
  }
  return root;
}

/**
 * Giải mã UTF-8 nghiêm ngặt và phân tích JSON chặn khóa trùng lặp ở mức token.
 */
function parseVaultJsonStrict(vaultBytes) {
  if (!Buffer.isBuffer(vaultBytes) && !(vaultBytes instanceof Uint8Array)) {
    throw new MalformedVaultError('Dữ liệu gói .vault không hợp lệ.');
  }
  let text;
  try {
    text = UTF8_STRICT_DECODER.decode(vaultBytes);
  } catch (_err) {
    throw new MalformedVaultError('Tệp .vault không đúng định dạng JSON UTF-8.');
  }
  const parsed = parseJsonNoDuplicates(text);
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new MalformedVaultError('Cấu trúc gốc của tệp .vault phải là đối tượng JSON.');
  }
  return parsed;
}

// ============================================================================
// Internal Vault Validation & Crypto Helpers
// ============================================================================

function decodeBase64Strict(encoded, fieldName) {
  if (typeof encoded !== 'string' || encoded.length === 0) {
    throw new MalformedVaultError(`Trường '${fieldName}' không phải chuỗi Base64 hợp lệ.`);
  }
  if (encoded.length % 4 !== 0) {
    throw new MalformedVaultError(`Trường '${fieldName}' chứa dữ liệu Base64 bị lỗi.`);
  }
  const decoded = Buffer.from(encoded, 'base64');
  if (decoded.length === 0 || decoded.toString('base64') !== encoded) {
    throw new MalformedVaultError(`Trường '${fieldName}' chứa dữ liệu Base64 bị lỗi.`);
  }
  return decoded;
}

function validateVaultStructure(rawData) {
  const keys = Object.keys(rawData);
  if (keys.length !== REQUIRED_VAULT_FIELDS.length || !keys.every((k) => REQUIRED_VAULT_FIELD_SET.has(k))) {
    throw new MalformedVaultError('Tệp .vault thiếu trường bắt buộc hoặc chứa trường không hợp lệ.');
  }
  for (const field of REQUIRED_VAULT_FIELDS) {
    if (typeof rawData[field] !== 'string') {
      throw new MalformedVaultError(`Trường '${field}' phải có kiểu chuỗi.`);
    }
  }
  if (rawData.version !== VAULT_VERSION) {
    throw new MalformedVaultError(`Phiên bản .vault không được hỗ trợ: ${rawData.version}.`);
  }
  if (rawData.cipher !== VAULT_CIPHER) {
    throw new MalformedVaultError(`Thuật toán mã hóa không được hỗ trợ: ${rawData.cipher}.`);
  }
  if (rawData.original_filename.trim().length === 0) {
    throw new MalformedVaultError("Trường 'original_filename' không được để trống.");
  }
  return rawData;
}

function buildAadBytes(version, cipher, originalFilename) {
  return Buffer.from(
    canonicalJsonAscii({
      cipher,
      original_filename: originalFilename,
      version,
    }),
    'utf8'
  );
}

function buildCanonicalSigningBytes(vaultData) {
  const payload = {};
  for (const field of SIGNED_VAULT_FIELDS) {
    payload[field] = vaultData[field];
  }
  return Buffer.from(canonicalJsonAscii(payload), 'utf8');
}

function computePssMaxSaltLength(modulusBits) {
  return Math.ceil((modulusBits - 1) / 8) - 34;
}

function roundMs(ms) {
  return Math.round(ms * 1000) / 1000;
}

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

// ============================================================================
// Core Public Operations
// ============================================================================

/**
 * Sinh cặp khóa RSA (>= 2048 bit) với khóa riêng PEM PKCS#8 mã hóa PBES2 và dấu vân tay SHA-256.
 */
function generateRsaKeypair(password, keySize = 2048) {
  if (typeof password !== 'string' || password.trim().length === 0) {
    throw new InvalidPasswordError('Mật khẩu bảo vệ khóa riêng không được để trống.');
  }
  if (!Number.isInteger(keySize) || keySize < MIN_RSA_KEY_SIZE) {
    throw new RangeError(`Độ dài khóa RSA phải là số nguyên tối thiểu ${MIN_RSA_KEY_SIZE} bit.`);
  }

  const { privateKey: privateDer, publicKey: publicPemStr } = crypto.generateKeyPairSync('rsa', {
    modulusLength: keySize,
    publicExponent: 0x10001,
    privateKeyEncoding: { type: 'pkcs8', format: 'der' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });

  let privatePem;
  try {
    privatePem = encryptPrivateKeyPkcs8Pem(privateDer, password, 2048);
  } finally {
    privateDer.fill(0);
  }
  const publicPem = Buffer.from(publicPemStr, 'utf8');
  const fingerprint = computePublicKeyFingerprint(publicPem);

  return { privatePem, publicPem, fingerprint };
}

/**
 * Mã hóa tệp bằng AES-256-GCM (+ AAD), bọc khóa phiên bằng RSA-OAEP-SHA256 và ký số RSA-PSS-SHA256.
 */
function encryptAndSign(fileBytes, filename, recipientPubPem, senderPrivPem, senderPassword) {
  if (!Buffer.isBuffer(fileBytes) && !(fileBytes instanceof Uint8Array)) {
    throw new TypeError('Dữ liệu tệp cần mã hóa phải có kiểu Buffer hoặc Uint8Array.');
  }
  const rawFileBytes = Buffer.isBuffer(fileBytes)
    ? fileBytes
    : Buffer.from(fileBytes.buffer, fileBytes.byteOffset, fileBytes.byteLength);
  const start = performance.now();

  const safeFilename = sanitizeFilename(filename);
  const senderPriv = decryptPrivateKeyPkcs8Pem(senderPrivPem, senderPassword);
  let vaultData;
  try {
    const recipientPub = loadRsaPublicKeySpkiPem(recipientPubPem);

    const sessionKey = crypto.randomBytes(SESSION_KEY_SIZE);
    const nonce = crypto.randomBytes(NONCE_SIZE);
    const aad = buildAadBytes(VAULT_VERSION, VAULT_CIPHER, safeFilename);

    let ciphertext;
    let encryptedSessionKey;
    try {
      const cipher = crypto.createCipheriv('aes-256-gcm', sessionKey, nonce, { authTagLength: GCM_TAG_SIZE });
      cipher.setAAD(aad);
      const encryptedBody = Buffer.concat([cipher.update(rawFileBytes), cipher.final()]);
      const authTag = cipher.getAuthTag();
      ciphertext = Buffer.concat([encryptedBody, authTag]);

      try {
        encryptedSessionKey = crypto.publicEncrypt(
          {
            key: recipientPub.keyObject,
            padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
            oaepHash: 'sha256',
          },
          sessionKey
        );
      } catch (_err) {
        throw new WrongKeyError('Khóa công khai người nhận không thể bọc khóa phiên RSA-OAEP.');
      }
    } finally {
      sessionKey.fill(0);
    }

    vaultData = {
      version: VAULT_VERSION,
      cipher: VAULT_CIPHER,
      original_filename: safeFilename,
      nonce_b64: nonce.toString('base64'),
      encrypted_session_key_b64: encryptedSessionKey.toString('base64'),
      ciphertext_b64: ciphertext.toString('base64'),
    };

    const canonicalBytes = buildCanonicalSigningBytes(vaultData);
    const signature = crypto.sign('sha256', canonicalBytes, {
      key: senderPriv.keyObject,
      padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
      saltLength: computePssMaxSaltLength(senderPriv.modulusBits),
    });
    vaultData.signature_b64 = signature.toString('base64');
  } finally {
    senderPriv.pkcs8Der.fill(0);
  }

  const vaultBytes = Buffer.from(JSON.stringify(vaultData, null, 2), 'utf8');
  const elapsedMs = roundMs(performance.now() - start);

  return {
    vaultBytes,
    summary: {
      original_filename: safeFilename,
      plaintext_size: rawFileBytes.length,
      vault_size: vaultBytes.length,
      sha256_plaintext: sha256Hex(rawFileBytes),
      elapsed_ms: elapsedMs,
    },
  };
}

/**
 * Xác thực & giải mã theo đúng trình tự 5 bước (Encrypt-then-Sign):
 * 1) JSON không trùng khóa + 7 trường + Base64 + độ dài nonce/ciphertext -> MalformedVaultError
 * 2) Nạp khóa công khai người gửi (WrongKeyError) + Xác thực chữ ký RSA-PSS TRƯỚC mở khóa riêng -> InvalidSignatureError
 * 3) Mở khóa riêng người nhận bằng mật khẩu -> InvalidPasswordError / WrongKeyError
 * 4) Giải bọc khóa phiên RSA-OAEP-SHA256 -> WrongKeyError
 * 5) Giải mã & xác thực thẻ AES-256-GCM + AAD -> IntegrityError
 */
function verifyAndDecrypt(vaultBytes, recipientPrivPem, recipientPassword, senderPubPem) {
  const start = performance.now();

  // Bước 1: Phân tích JSON nghiêm ngặt và kiểm tra chặt cấu trúc 7 trường + Base64
  const vaultData = validateVaultStructure(parseVaultJsonStrict(vaultBytes));
  const nonce = decodeBase64Strict(vaultData.nonce_b64, 'nonce_b64');
  const encryptedSessionKey = decodeBase64Strict(
    vaultData.encrypted_session_key_b64,
    'encrypted_session_key_b64'
  );
  const ciphertext = decodeBase64Strict(vaultData.ciphertext_b64, 'ciphertext_b64');
  const signature = decodeBase64Strict(vaultData.signature_b64, 'signature_b64');

  if (nonce.length !== NONCE_SIZE) {
    throw new MalformedVaultError(`Độ dài nonce phải đúng ${NONCE_SIZE} byte.`);
  }
  if (ciphertext.length < GCM_TAG_SIZE) {
    throw new MalformedVaultError('Bản mã AES-GCM không hợp lệ (quá ngắn so với thẻ xác thực 16 byte).');
  }
  if (encryptedSessionKey.length === 0 || signature.length === 0) {
    throw new MalformedVaultError('Khóa phiên mã hóa hoặc chữ ký số bị rỗng.');
  }

  // Bước 2 (Phòng thủ Lớp 1): Xác thực chữ ký RSA-PSS TRƯỚC khi mở khóa riêng người nhận
  const senderPub = loadRsaPublicKeySpkiPem(senderPubPem);
  const canonicalBytes = buildCanonicalSigningBytes(vaultData);
  let signatureValid = false;
  try {
    signatureValid = crypto.verify(
      'sha256',
      canonicalBytes,
      {
        key: senderPub.keyObject,
        padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
        saltLength: computePssMaxSaltLength(senderPub.modulusBits),
      },
      signature
    );
  } catch (_err) {
    signatureValid = false;
  }
  if (!signatureValid) {
    throw new InvalidSignatureError(
      'Chữ ký số không hợp lệ: tệp .vault đã bị sửa đổi hoặc sai khóa công khai người gửi.'
    );
  }

  // Bước 3: Mở khóa riêng người nhận bằng mật khẩu
  const recipientPriv = decryptPrivateKeyPkcs8Pem(recipientPrivPem, recipientPassword);

  // Bước 4: Giải bọc khóa phiên AES-256 bằng RSA-OAEP-SHA256
  let sessionKey;
  try {
    try {
      sessionKey = crypto.privateDecrypt(
        {
          key: recipientPriv.keyObject,
          padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
          oaepHash: 'sha256',
        },
        encryptedSessionKey
      );
    } catch (_err) {
      throw new WrongKeyError('Không thể giải mã khóa phiên: sai khóa riêng người nhận.');
    }
  } finally {
    recipientPriv.pkcs8Der.fill(0);
  }

  let plaintextBytes;
  try {
    if (sessionKey.length !== SESSION_KEY_SIZE) {
      throw new WrongKeyError('Khóa phiên giải mã có độ dài không hợp lệ.');
    }

    // Bước 5 (Phòng thủ Lớp 2): Giải mã và xác thực thẻ AES-256-GCM kèm AAD siêu dữ liệu chuẩn hóa
    const aad = buildAadBytes(vaultData.version, vaultData.cipher, vaultData.original_filename);
    const body = ciphertext.subarray(0, ciphertext.length - GCM_TAG_SIZE);
    const tag = ciphertext.subarray(ciphertext.length - GCM_TAG_SIZE);

    try {
      const decipher = crypto.createDecipheriv('aes-256-gcm', sessionKey, nonce, {
        authTagLength: GCM_TAG_SIZE,
      });
      decipher.setAAD(aad);
      decipher.setAuthTag(tag);
      plaintextBytes = Buffer.concat([decipher.update(body), decipher.final()]);
    } catch (_err) {
      throw new IntegrityError(
        'Xác thực toàn vẹn AES-256-GCM thất bại: bản mã hoặc siêu dữ liệu đã bị thay đổi.'
      );
    }
  } finally {
    sessionKey.fill(0);
  }

  const elapsedMs = roundMs(performance.now() - start);
  return {
    plaintext_bytes: plaintextBytes,
    filename: sanitizeFilename(vaultData.original_filename),
    signature_valid: true,
    integrity_valid: true,
    sha256_plaintext: sha256Hex(plaintextBytes),
    elapsed_ms: elapsedMs,
  };
}

/**
 * Lật 1 byte đầu (raw[0] ^= 0xff) trong ciphertext_b64 hoặc signature_b64, vẫn giữ JSON hợp lệ (TC-03/TC-04).
 */
function tamperVaultBytes(vaultBytes, target = 'ciphertext') {
  const fieldMap = {
    ciphertext: 'ciphertext_b64',
    signature: 'signature_b64',
  };
  if (!Object.prototype.hasOwnProperty.call(fieldMap, target)) {
    throw new RangeError("Tham số 'target' chỉ chấp nhận 'ciphertext' hoặc 'signature'.");
  }

  const vaultData = validateVaultStructure(parseVaultJsonStrict(vaultBytes));
  const fieldName = fieldMap[target];
  const rawTarget = Buffer.from(decodeBase64Strict(vaultData[fieldName], fieldName));
  if (rawTarget.length === 0) {
    throw new MalformedVaultError(`Trường '${fieldName}' rỗng, không thể giả lập sửa 1 byte.`);
  }

  rawTarget[0] ^= 0xff;
  vaultData[fieldName] = rawTarget.toString('base64');
  return Buffer.from(JSON.stringify(vaultData, null, 2), 'utf8');
}

function sanitizeAadFilename(filename) {
  return sanitizeFilename(filename, 'tai_lieu_gia_mao_aad.pdf');
}

/**
 * Giả lập tấn công Phòng thủ Lớp 2: sửa bản mã hoặc tên tệp AAD rồi ký lại RSA-PSS hợp lệ bằng khóa riêng người gửi.
 */
function tamperAndResignLayer2(
  vaultBytes,
  senderPrivPem,
  senderPassword,
  mode = 'ciphertext',
  newFilename = 'tai_lieu_gia_mao_aad.pdf'
) {
  if (mode !== 'ciphertext' && mode !== 'aad') {
    throw new RangeError("Tham số 'mode' chỉ chấp nhận 'ciphertext' hoặc 'aad'.");
  }

  const vaultData = validateVaultStructure(parseVaultJsonStrict(vaultBytes));
  const nonce = decodeBase64Strict(vaultData.nonce_b64, 'nonce_b64');
  const encryptedSk = decodeBase64Strict(
    vaultData.encrypted_session_key_b64,
    'encrypted_session_key_b64'
  );
  const ciphertext = Buffer.from(decodeBase64Strict(vaultData.ciphertext_b64, 'ciphertext_b64'));
  decodeBase64Strict(vaultData.signature_b64, 'signature_b64');

  if (nonce.length !== NONCE_SIZE) {
    throw new MalformedVaultError(`Độ dài nonce phải đúng ${NONCE_SIZE} byte.`);
  }
  if (ciphertext.length < GCM_TAG_SIZE) {
    throw new MalformedVaultError('Bản mã AES-GCM không hợp lệ (quá ngắn so với thẻ xác thực 16 byte).');
  }
  if (encryptedSk.length === 0) {
    throw new MalformedVaultError('Khóa phiên mã hóa bị rỗng.');
  }

  const senderPriv = decryptPrivateKeyPkcs8Pem(senderPrivPem, senderPassword);
  try {
    if (mode === 'ciphertext') {
      ciphertext[0] ^= 0xff;
      vaultData.ciphertext_b64 = ciphertext.toString('base64');
    } else {
      if (typeof newFilename !== 'string' || newFilename.trim().length === 0) {
        throw new RangeError('Tên tệp giả mạo AAD không được để trống.');
      }
      let safeNew = sanitizeAadFilename(newFilename);
      if (safeNew === vaultData.original_filename) {
        safeNew = `gia_mao_${safeNew}`;
      }
      vaultData.original_filename = safeNew;
    }

    const canonicalBytes = buildCanonicalSigningBytes(vaultData);
    const signature = crypto.sign('sha256', canonicalBytes, {
      key: senderPriv.keyObject,
      padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
      saltLength: computePssMaxSaltLength(senderPriv.modulusBits),
    });
    vaultData.signature_b64 = signature.toString('base64');
  } finally {
    senderPriv.pkcs8Der.fill(0);
  }

  return Buffer.from(JSON.stringify(vaultData, null, 2), 'utf8');
}

// ============================================================================
// PTIT Password Strength Policy (§3.3.1.3) & SHA-256 Avalanche Lab (TV3)
// ============================================================================

function evaluatePasswordStrength(password) {
  const pw = typeof password === 'string' ? password : '';
  const length = Array.from(pw).length;

  if (length === 0) {
    return {
      score: 0,
      level_vi: 'Chưa nhập',
      length: 0,
      groups: 0,
      meets_basic_ptit: false,
      meets_admin_ptit: false,
      hints_vi: [
        'Nhập mật khẩu bảo vệ khóa riêng (tối thiểu 8 ký tự, khuyến nghị ≥ 10 ký tự gồm chữ hoa, chữ thường, chữ số và ký tự đặc biệt).',
      ],
    };
  }

  const hasUpper = /\p{Lu}/u.test(pw);
  const hasLower = /\p{Ll}/u.test(pw);
  const hasDigit = /\p{Nd}/u.test(pw);
  const hasSpecial = /[^\p{L}\p{N}]/u.test(pw);
  const groups = Number(hasUpper) + Number(hasLower) + Number(hasDigit) + Number(hasSpecial);

  const meetsBasicPtit = length >= 8 && groups === 4;
  const meetsAdminPtit = length >= 10 && groups === 4;

  const rawScore = Math.min(40, length * 4) + groups * 15;
  const score = length < 8 ? Math.min(rawScore, 45) : Math.min(100, rawScore);

  let levelVi;
  if (meetsAdminPtit) {
    levelVi = 'Mạnh (Đạt chuẩn quản trị PTIT ≥ 10 ký tự)';
  } else if (meetsBasicPtit) {
    levelVi = 'Khá (Đạt chuẩn cơ bản PTIT ≥ 8 ký tự)';
  } else if (score >= 60) {
    levelVi = 'Trung bình';
  } else {
    levelVi = 'Yếu';
  }

  const hintsVi = [];
  if (length < 8) {
    hintsVi.push('Tăng độ dài mật khẩu lên tối thiểu 8 ký tự (khuyến nghị ≥ 10 ký tự).');
  } else if (length < 10) {
    hintsVi.push('Tăng độ dài lên ≥ 10 ký tự để đạt mức khuyến nghị quản trị (§3.3.1.3).');
  }
  if (!hasUpper) {
    hintsVi.push('Bổ sung chữ cái viết hoa (A–Z).');
  }
  if (!hasLower) {
    hintsVi.push('Bổ sung chữ cái viết thường (a–z).');
  }
  if (!hasDigit) {
    hintsVi.push('Bổ sung chữ số (0–9).');
  }
  if (!hasSpecial) {
    hintsVi.push('Bổ sung ký tự đặc biệt (ví dụ: !@#$%^&*).');
  }

  return {
    score,
    level_vi: levelVi,
    length,
    groups,
    meets_basic_ptit: meetsBasicPtit,
    meets_admin_ptit: meetsAdminPtit,
    hints_vi: hintsVi,
  };
}

function computeAvalanche(textA = DEFAULT_AVALANCHE_A, textB = DEFAULT_AVALANCHE_B, strictOneChar = true) {
  if (typeof textA !== 'string' || typeof textB !== 'string') {
    throw new TypeError('Đầu vào textA và textB phải là chuỗi ký tự.');
  }
  if (strictOneChar) {
    const charsA = Array.from(textA);
    const charsB = Array.from(textB);
    let diffChars = 0;
    if (charsA.length === charsB.length) {
      for (let i = 0; i < charsA.length; i += 1) {
        if (charsA[i] !== charsB[i]) {
          diffChars += 1;
        }
      }
    }
    if (charsA.length !== charsB.length || diffChars !== 1) {
      throw new RangeError('A và B phải khác nhau đúng 1 ký tự');
    }
  }

  const ha = crypto.createHash('sha256').update(Buffer.from(textA, 'utf8')).digest();
  const hb = crypto.createHash('sha256').update(Buffer.from(textB, 'utf8')).digest();

  const bitXorMatrix = new Array(256);
  let diffBits = 0;
  for (let byteIdx = 0; byteIdx < 32; byteIdx += 1) {
    const xorByte = ha[byteIdx] ^ hb[byteIdx];
    for (let bitIdx = 0; bitIdx < 8; bitIdx += 1) {
      const bit = (xorByte >>> (7 - bitIdx)) & 1;
      bitXorMatrix[byteIdx * 8 + bitIdx] = bit;
      diffBits += bit;
    }
  }

  const totalBits = 256;
  const rawPercent = (diffBits * 100) / totalBits;
  const percent = Number(rawPercent.toFixed(2));
  const percentVi = `${rawPercent.toFixed(2).replace('.', ',')}%`;

  return {
    text_a: textA,
    text_b: textB,
    sha256_a: ha.toString('hex'),
    sha256_b: hb.toString('hex'),
    diff_bits: diffBits,
    total_bits: totalBits,
    percent,
    percent_vi: percentVi,
    bit_xor_matrix: bitXorMatrix,
  };
}

module.exports = {
  VAULT_VERSION,
  VAULT_CIPHER,
  SESSION_KEY_SIZE,
  NONCE_SIZE,
  GCM_TAG_SIZE,
  MIN_RSA_KEY_SIZE,
  SIGNED_VAULT_FIELDS,
  REQUIRED_VAULT_FIELDS,
  DEFAULT_AVALANCHE_A,
  DEFAULT_AVALANCHE_B,
  sanitizeFilename,
  canonicalJsonAscii,
  parseVaultJsonStrict,
  computePublicKeyFingerprint,
  generateRsaKeypair,
  encryptAndSign,
  verifyAndDecrypt,
  tamperVaultBytes,
  tamperAndResignLayer2,
  evaluatePasswordStrength,
  computeAvalanche,
};
