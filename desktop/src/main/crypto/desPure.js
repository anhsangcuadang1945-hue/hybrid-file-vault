'use strict';

/**
 * Triển khai thuần JavaScript chuẩn FIPS 46-3 cho DES-CBC và 3-DES-CBC (EDE3) kèm đệm PKCS#7.
 * Chạy độc lập 100% không phụ thuộc OpenSSL legacy provider (hoạt động ổn định trong Electron BoringSSL).
 */

const BLOCK_SIZE = 8;

// Canonical FIPS 46-3 Key Schedule Tables (1-indexed bit positions)
const PC1_LEFT = [
  57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18,
  10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
];

const PC1_RIGHT = [
  63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22,
  14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4,
];

const KEY_SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

const PC2 = [
  14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10,
  23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
  41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48,
  44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];

// Canonical FIPS 46-3 Permutation P (1-indexed bit positions)
const P_TABLE = [
  16, 7, 20, 21, 29, 12, 28, 17,
  1, 15, 23, 26, 5, 18, 31, 10,
  2, 8, 24, 14, 32, 27, 3, 9,
  19, 13, 30, 6, 22, 11, 4, 25,
];

// Canonical FIPS 46-3 S-Boxes S1..S8
const S_BOXES = [
  [
    14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
    0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
    4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0,
    15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
  ],
  [
    15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10,
    3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
    0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15,
    13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
  ],
  [
    10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8,
    13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
    13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7,
    1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
  ],
  [
    7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15,
    13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
    10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4,
    3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
  ],
  [
    2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9,
    14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
    4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14,
    11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
  ],
  [
    12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11,
    10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
    9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6,
    4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
  ],
  [
    4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1,
    13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
    1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2,
    6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
  ],
  [
    13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7,
    1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
    7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8,
    2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11,
  ],
];

// Precompute combined S-box + P-permutation lookup tables SP0..SP7 directly from FIPS tables
const SP = Array.from({ length: 8 }, (_, box) => {
  const table = new Int32Array(64);
  const sBox = S_BOXES[box];
  const shift = 28 - box * 4;
  for (let x = 0; x < 64; x += 1) {
    const row = ((x & 0x20) >>> 4) | (x & 0x01);
    const col = (x >>> 1) & 0x0f;
    const raw32 = (sBox[row * 16 + col] << shift) >>> 0;
    let pOut = 0;
    for (let outPos = 0; outPos < 32; outPos += 1) {
      const srcBit = P_TABLE[outPos];
      if ((raw32 >>> (32 - srcBit)) & 1) {
        pOut |= 1 << (31 - outPos);
      }
    }
    table[x] = pOut | 0;
  }
  return table;
});

const SP0 = SP[0];
const SP1 = SP[1];
const SP2 = SP[2];
const SP3 = SP[3];
const SP4 = SP[4];
const SP5 = SP[5];
const SP6 = SP[6];
const SP7 = SP[7];

function buildSubkeys(keyBuf, offset) {
  const kHi =
    ((keyBuf[offset] << 24) |
      (keyBuf[offset + 1] << 16) |
      (keyBuf[offset + 2] << 8) |
      keyBuf[offset + 3]) >>>
    0;
  const kLo =
    ((keyBuf[offset + 4] << 24) |
      (keyBuf[offset + 5] << 16) |
      (keyBuf[offset + 6] << 8) |
      keyBuf[offset + 7]) >>>
    0;

  const getKeyBit = (pos1) => {
    if (pos1 <= 32) {
      return (kHi >>> (32 - pos1)) & 1;
    }
    return (kLo >>> (64 - pos1)) & 1;
  };

  let c = 0;
  let d = 0;
  for (let i = 0; i < 28; i += 1) {
    c = (c << 1) | getKeyBit(PC1_LEFT[i]);
    d = (d << 1) | getKeyBit(PC1_RIGHT[i]);
  }

  const encKeys = new Int32Array(32);
  const decKeys = new Int32Array(32);

  for (let r = 0; r < 16; r += 1) {
    const s = KEY_SHIFTS[r];
    c = ((c << s) | (c >>> (28 - s))) & 0x0fffffff;
    d = ((d << s) | (d >>> (28 - s))) & 0x0fffffff;

    const k6 = [0, 0, 0, 0, 0, 0, 0, 0];
    for (let i = 0; i < 48; i += 1) {
      const bitPos = PC2[i];
      const bit = bitPos <= 28 ? (c >>> (28 - bitPos)) & 1 : (d >>> (56 - bitPos)) & 1;
      const box = (i / 6) | 0;
      k6[box] = (k6[box] << 1) | bit;
    }

    const skEven = ((k6[0] << 26) | (k6[2] << 18) | (k6[4] << 10) | (k6[6] << 2)) | 0;
    const skOdd = ((k6[1] << 26) | (k6[3] << 18) | (k6[5] << 10) | (k6[7] << 2)) | 0;

    encKeys[r * 2] = skEven;
    encKeys[r * 2 + 1] = skOdd;
    const decIdx = (15 - r) * 2;
    decKeys[decIdx] = skEven;
    decKeys[decIdx + 1] = skOdd;
  }

  return { encKeys, decKeys };
}

function desCryptBlock(hiIn, loIn, subkeys, out) {
  let l = hiIn | 0;
  let r = loIn | 0;
  let t;

  // Initial Permutation (IP) — 5-step bit-swap
  t = ((l >>> 4) ^ r) & 0x0f0f0f0f;
  r ^= t;
  l ^= t << 4;
  t = ((l >>> 16) ^ r) & 0x0000ffff;
  r ^= t;
  l ^= t << 16;
  t = ((r >>> 2) ^ l) & 0x33333333;
  l ^= t;
  r ^= t << 2;
  t = ((r >>> 8) ^ l) & 0x00ff00ff;
  l ^= t;
  r ^= t << 8;
  t = ((l >>> 1) ^ r) & 0x55555555;
  r ^= t;
  l ^= t << 1;

  // 16 Feistel rounds (unrolled 2 rounds per iteration to avoid L/R swapping)
  for (let i = 0; i < 32; i += 4) {
    let u = ((r >>> 1) | (r << 31)) ^ subkeys[i];
    let v = ((r << 3) | (r >>> 29)) ^ subkeys[i + 1];
    l ^=
      SP0[(u >>> 26) & 0x3f] |
      SP2[(u >>> 18) & 0x3f] |
      SP4[(u >>> 10) & 0x3f] |
      SP6[(u >>> 2) & 0x3f] |
      SP1[(v >>> 26) & 0x3f] |
      SP3[(v >>> 18) & 0x3f] |
      SP5[(v >>> 10) & 0x3f] |
      SP7[(v >>> 2) & 0x3f];

    u = ((l >>> 1) | (l << 31)) ^ subkeys[i + 2];
    v = ((l << 3) | (l >>> 29)) ^ subkeys[i + 3];
    r ^=
      SP0[(u >>> 26) & 0x3f] |
      SP2[(u >>> 18) & 0x3f] |
      SP4[(u >>> 10) & 0x3f] |
      SP6[(u >>> 2) & 0x3f] |
      SP1[(v >>> 26) & 0x3f] |
      SP3[(v >>> 18) & 0x3f] |
      SP5[(v >>> 10) & 0x3f] |
      SP7[(v >>> 2) & 0x3f];
  }

  // Final swap (R16, L16) before Final Permutation (FP = IP^-1)
  const tmp = l;
  l = r;
  r = tmp;

  t = ((l >>> 1) ^ r) & 0x55555555;
  r ^= t;
  l ^= t << 1;
  t = ((r >>> 8) ^ l) & 0x00ff00ff;
  l ^= t;
  r ^= t << 8;
  t = ((r >>> 2) ^ l) & 0x33333333;
  l ^= t;
  r ^= t << 2;
  t = ((l >>> 16) ^ r) & 0x0000ffff;
  r ^= t;
  l ^= t << 16;
  t = ((l >>> 4) ^ r) & 0x0f0f0f0f;
  r ^= t;
  l ^= t << 4;

  out[0] = l;
  out[1] = r;
}

function asBuffer(input, label) {
  if (!Buffer.isBuffer(input) && !(input instanceof Uint8Array)) {
    throw new TypeError(`${label} phải có kiểu Buffer hoặc Uint8Array.`);
  }
  return Buffer.isBuffer(input) ? input : Buffer.from(input.buffer, input.byteOffset, input.byteLength);
}

function pkcs7Pad(buf) {
  const padLen = BLOCK_SIZE - (buf.length % BLOCK_SIZE);
  const out = Buffer.allocUnsafe(buf.length + padLen);
  buf.copy(out, 0);
  out.fill(padLen, buf.length);
  return out;
}

function pkcs7Unpad(buf) {
  if (buf.length === 0 || buf.length % BLOCK_SIZE !== 0) {
    throw new Error('Dữ liệu giải mã DES không khớp bội số khối 8 byte.');
  }
  const padLen = buf[buf.length - 1];
  if (padLen < 1 || padLen > BLOCK_SIZE) {
    throw new Error('Đệm PKCS#7 không hợp lệ.');
  }
  let diff = 0;
  for (let i = buf.length - padLen; i < buf.length; i += 1) {
    diff |= buf[i] ^ padLen;
  }
  if (diff !== 0) {
    throw new Error('Đệm PKCS#7 bị sai lệch.');
  }
  return buf.subarray(0, buf.length - padLen);
}

/**
 * Chỉnh bit chẵn lẻ (odd parity) cho từng byte khóa DES/3-DES theo chuẩn FIPS 46-3.
 */
function adjustDesKeyParity(keyBuf) {
  const src = asBuffer(keyBuf, 'Khóa DES');
  const out = Buffer.allocUnsafe(src.length);
  for (let i = 0; i < src.length; i += 1) {
    const top7 = src[i] & 0xfe;
    let ones = 0;
    for (let b = 1; b < 8; b += 1) {
      ones += (top7 >>> b) & 1;
    }
    out[i] = ones % 2 === 0 ? top7 | 1 : top7;
  }
  return out;
}

function desCbcEncrypt(plaintextBuf, key8Buf, iv8Buf) {
  const pt = asBuffer(plaintextBuf, 'Bản rõ');
  const key = asBuffer(key8Buf, 'Khóa DES');
  const iv = asBuffer(iv8Buf, 'IV DES');
  if (key.length !== 8) {
    throw new RangeError('Khóa DES phải có đúng 8 byte.');
  }
  if (iv.length !== 8) {
    throw new RangeError('IV DES phải có đúng 8 byte.');
  }

  const padded = pkcs7Pad(pt);
  const out = Buffer.allocUnsafe(padded.length);
  const { encKeys } = buildSubkeys(key, 0);
  const blkOut = new Int32Array(2);

  let prevHi = iv.readInt32BE(0);
  let prevLo = iv.readInt32BE(4);

  for (let offset = 0; offset < padded.length; offset += 8) {
    const blkHi = padded.readInt32BE(offset) ^ prevHi;
    const blkLo = padded.readInt32BE(offset + 4) ^ prevLo;
    desCryptBlock(blkHi, blkLo, encKeys, blkOut);
    prevHi = blkOut[0];
    prevLo = blkOut[1];
    out.writeInt32BE(prevHi, offset);
    out.writeInt32BE(prevLo, offset + 4);
  }
  return out;
}

function desCbcDecrypt(ciphertextBuf, key8Buf, iv8Buf) {
  const ct = asBuffer(ciphertextBuf, 'Bản mã');
  const key = asBuffer(key8Buf, 'Khóa DES');
  const iv = asBuffer(iv8Buf, 'IV DES');
  if (key.length !== 8) {
    throw new RangeError('Khóa DES phải có đúng 8 byte.');
  }
  if (iv.length !== 8) {
    throw new RangeError('IV DES phải có đúng 8 byte.');
  }
  if (ct.length === 0 || ct.length % 8 !== 0) {
    throw new RangeError('Bản mã DES-CBC phải khác rỗng và là bội số của 8 byte.');
  }

  const out = Buffer.allocUnsafe(ct.length);
  const { decKeys } = buildSubkeys(key, 0);
  const blkOut = new Int32Array(2);

  let prevHi = iv.readInt32BE(0);
  let prevLo = iv.readInt32BE(4);

  for (let offset = 0; offset < ct.length; offset += 8) {
    const cHi = ct.readInt32BE(offset);
    const cLo = ct.readInt32BE(offset + 4);
    desCryptBlock(cHi, cLo, decKeys, blkOut);
    out.writeInt32BE(blkOut[0] ^ prevHi, offset);
    out.writeInt32BE(blkOut[1] ^ prevLo, offset + 4);
    prevHi = cHi;
    prevLo = cLo;
  }
  return Buffer.from(pkcs7Unpad(out));
}

function des3CbcEncrypt(plaintextBuf, key24Buf, iv8Buf) {
  const pt = asBuffer(plaintextBuf, 'Bản rõ');
  const key = asBuffer(key24Buf, 'Khóa 3-DES');
  const iv = asBuffer(iv8Buf, 'IV 3-DES');
  if (key.length !== 24) {
    throw new RangeError('Khóa 3-DES (EDE3) phải có đúng 24 byte.');
  }
  if (iv.length !== 8) {
    throw new RangeError('IV 3-DES phải có đúng 8 byte.');
  }

  const padded = pkcs7Pad(pt);
  const out = Buffer.allocUnsafe(padded.length);
  const k1 = buildSubkeys(key, 0).encKeys;
  const k2 = buildSubkeys(key, 8).decKeys;
  const k3 = buildSubkeys(key, 16).encKeys;
  const blkOut = new Int32Array(2);

  let prevHi = iv.readInt32BE(0);
  let prevLo = iv.readInt32BE(4);

  for (let offset = 0; offset < padded.length; offset += 8) {
    const blkHi = padded.readInt32BE(offset) ^ prevHi;
    const blkLo = padded.readInt32BE(offset + 4) ^ prevLo;
    desCryptBlock(blkHi, blkLo, k1, blkOut);
    desCryptBlock(blkOut[0], blkOut[1], k2, blkOut);
    desCryptBlock(blkOut[0], blkOut[1], k3, blkOut);
    prevHi = blkOut[0];
    prevLo = blkOut[1];
    out.writeInt32BE(prevHi, offset);
    out.writeInt32BE(prevLo, offset + 4);
  }
  return out;
}

function des3CbcDecrypt(ciphertextBuf, key24Buf, iv8Buf) {
  const ct = asBuffer(ciphertextBuf, 'Bản mã');
  const key = asBuffer(key24Buf, 'Khóa 3-DES');
  const iv = asBuffer(iv8Buf, 'IV 3-DES');
  if (key.length !== 24) {
    throw new RangeError('Khóa 3-DES (EDE3) phải có đúng 24 byte.');
  }
  if (iv.length !== 8) {
    throw new RangeError('IV 3-DES phải có đúng 8 byte.');
  }
  if (ct.length === 0 || ct.length % 8 !== 0) {
    throw new RangeError('Bản mã 3-DES-CBC phải khác rỗng và là bội số của 8 byte.');
  }

  const out = Buffer.allocUnsafe(ct.length);
  const k3Dec = buildSubkeys(key, 16).decKeys;
  const k2Enc = buildSubkeys(key, 8).encKeys;
  const k1Dec = buildSubkeys(key, 0).decKeys;
  const blkOut = new Int32Array(2);

  let prevHi = iv.readInt32BE(0);
  let prevLo = iv.readInt32BE(4);

  for (let offset = 0; offset < ct.length; offset += 8) {
    const cHi = ct.readInt32BE(offset);
    const cLo = ct.readInt32BE(offset + 4);
    desCryptBlock(cHi, cLo, k3Dec, blkOut);
    desCryptBlock(blkOut[0], blkOut[1], k2Enc, blkOut);
    desCryptBlock(blkOut[0], blkOut[1], k1Dec, blkOut);
    out.writeInt32BE(blkOut[0] ^ prevHi, offset);
    out.writeInt32BE(blkOut[1] ^ prevLo, offset + 4);
    prevHi = cHi;
    prevLo = cLo;
  }
  return Buffer.from(pkcs7Unpad(out));
}

module.exports = {
  BLOCK_SIZE,
  adjustDesKeyParity,
  desCbcEncrypt,
  desCbcDecrypt,
  des3CbcEncrypt,
  des3CbcDecrypt,
};
