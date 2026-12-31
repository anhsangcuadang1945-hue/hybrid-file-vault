'use strict';

const { describe, it, before } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { performance } = require('node:perf_hooks');

const {
  VaultError,
  InvalidPasswordError,
  WrongKeyError,
  InvalidSignatureError,
  IntegrityError,
  MalformedVaultError,
} = require('../src/main/crypto/errors.js');

const {
  encryptPrivateKeyPkcs8Pem,
  decryptPrivateKeyPkcs8Pem,
  loadRsaPublicKeySpkiPem,
  computePublicKeyFingerprint,
} = require('../src/main/crypto/pkcs8Codec.js');

const {
  adjustDesKeyParity,
  desCbcEncrypt,
  desCbcDecrypt,
  des3CbcEncrypt,
  des3CbcDecrypt,
} = require('../src/main/crypto/desPure.js');

const {
  sanitizeFilename,
  canonicalJsonAscii,
  parseVaultJsonStrict,
  generateRsaKeypair,
  encryptAndSign,
  verifyAndDecrypt,
  tamperVaultBytes,
  tamperAndResignLayer2,
  evaluatePasswordStrength,
  computeAvalanche,
  computePublicKeyFingerprint: engineComputeFingerprint,
} = require('../src/main/crypto/vaultEngine.js');

const EXPECTED_VAULT_FIELDS = [
  'version',
  'cipher',
  'original_filename',
  'nonce_b64',
  'encrypted_session_key_b64',
  'ciphertext_b64',
  'signature_b64',
].sort();

const EXPECTED_SUMMARY_KEYS = [
  'original_filename',
  'plaintext_size',
  'vault_size',
  'sha256_plaintext',
  'elapsed_ms',
].sort();

const EXPECTED_DECRYPT_KEYS = [
  'plaintext_bytes',
  'filename',
  'signature_valid',
  'integrity_valid',
  'sha256_plaintext',
  'elapsed_ms',
].sort();

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

describe('Desktop Core Crypto Engine (Task 3)', () => {
  let alice;
  let bob;
  let charlie;
  let weakRsa1024;
  let ecdsaKeys;
  let unencryptedRsa2048PrivPem;

  before(() => {
    const alicePw = 'Alice#MatKhauManh2026!';
    const bobPw = 'Bob#MatKhauManh2026!';
    const charliePw = 'Charlie#MatKhauManh2026!';

    alice = { ...generateRsaKeypair(alicePw, 2048), password: alicePw };
    bob = { ...generateRsaKeypair(bobPw, 2048), password: bobPw };
    charlie = { ...generateRsaKeypair(charliePw, 2048), password: charliePw };

    // Generate RSA-1024 directly via node:crypto + encryptPrivateKeyPkcs8Pem for weak-key rejection tests
    const weakPair = crypto.generateKeyPairSync('rsa', {
      modulusLength: 1024,
      publicExponent: 0x10001,
      privateKeyEncoding: { type: 'pkcs8', format: 'der' },
      publicKeyEncoding: { type: 'spki', format: 'pem' },
    });
    weakRsa1024 = {
      password: 'WeakPass#2026!',
      privatePem: encryptPrivateKeyPkcs8Pem(weakPair.privateKey, 'WeakPass#2026!'),
      publicPem: Buffer.from(weakPair.publicKey, 'utf8'),
    };

    // Generate ECDSA P-256 encrypted PKCS#8 + SPKI for non-RSA rejection tests
    const ecPair = crypto.generateKeyPairSync('ec', {
      namedCurve: 'prime256v1',
      privateKeyEncoding: { type: 'pkcs8', format: 'der' },
      publicKeyEncoding: { type: 'spki', format: 'pem' },
    });
    ecdsaKeys = {
      password: 'EcPass#2026!',
      privatePem: encryptPrivateKeyPkcs8Pem(ecPair.privateKey, 'EcPass#2026!'),
      publicPem: Buffer.from(ecPair.publicKey, 'utf8'),
    };

    // Unencrypted RSA-2048 PKCS#8 PEM
    const plainPair = crypto.generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicExponent: 0x10001,
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
      publicKeyEncoding: { type: 'spki', format: 'pem' },
    });
    unencryptedRsa2048PrivPem = Buffer.from(plainPair.privateKey, 'utf8');
  });

  describe('Error hierarchy', () => {
    it('exports VaultError and 5 subclasses with exact Python-matching names', () => {
      const pairs = [
        [VaultError, 'VaultError'],
        [InvalidPasswordError, 'InvalidPasswordError'],
        [WrongKeyError, 'WrongKeyError'],
        [InvalidSignatureError, 'InvalidSignatureError'],
        [IntegrityError, 'IntegrityError'],
        [MalformedVaultError, 'MalformedVaultError'],
      ];
      for (const [Cls, expectedName] of pairs) {
        const err = new Cls('test message');
        assert.ok(err instanceof Error);
        assert.ok(err instanceof VaultError);
        assert.strictEqual(err.name, expectedName);
        assert.strictEqual(err.message, 'test message');
      }
    });
  });

  describe('Filename sanitization, canonical JSON ASCII, and strict JSON parser', () => {
    it('sanitizes path traversal, Windows paths, control characters, and edge cases', () => {
      assert.strictEqual(sanitizeFilename('../../bi_mat/báo_cáo.pdf'), 'báo_cáo.pdf');
      assert.strictEqual(sanitizeFilename('C:\\Users\\Alice\\báo\r\ncáo\t.pdf'), 'báocáo.pdf');
      assert.strictEqual(sanitizeFilename('bao\x00\x1f\x7fcao.txt'), 'baocao.txt');
      assert.strictEqual(sanitizeFilename('a/b/c/'), 'c');
      assert.strictEqual(sanitizeFilename('a/b/.'), 'b');
      assert.strictEqual(sanitizeFilename('a/b/..'), 'khong_ten.bin');
      assert.strictEqual(sanitizeFilename('.'), 'khong_ten.bin');
      assert.strictEqual(sanitizeFilename('..'), 'khong_ten.bin');
      assert.strictEqual(sanitizeFilename('/'), 'khong_ten.bin');
      assert.strictEqual(sanitizeFilename('   '), 'khong_ten.bin');
      assert.strictEqual(sanitizeFilename(null), 'khong_ten.bin');
    });

    it('serializes canonicalJsonAscii identically to Python ensure_ascii=True including U+007F', () => {
      const out = canonicalJsonAscii({
        version: '1.0',
        original_filename: 'báo_cáo_Đ_🔐.pdf',
        cipher: 'AES-256-GCM',
      });
      assert.strictEqual(
        out,
        '{"cipher":"AES-256-GCM","original_filename":"b\\u00e1o_c\\u00e1o_\\u0110_\\ud83d\\udd10.pdf","version":"1.0"}'
      );
      assert.strictEqual(canonicalJsonAscii('\x7f'), '"\\u007f"');
      assert.strictEqual(canonicalJsonAscii({ del: 'a\x7fb' }), '{"del":"a\\u007fb"}');
      // Pure printable ASCII check (every char code in 0x20..0x7e)
      for (let i = 0; i < out.length; i += 1) {
        assert.ok(out.charCodeAt(i) >= 0x20 && out.charCodeAt(i) <= 0x7e);
      }
    });

    it('parseVaultJsonStrict handles complex escapes, rejects invalid escapes/control chars, and parses multi-MB .vault fast', () => {
      const complexJson =
        '{"empty":"","lead":"\\"hello","trail":"world\\\\","all":"\\"\\\\\\/\\b\\f\\n\\r\\t","unicode":"b\\u00e1o_\\u0110_\\ud83d\\udd10","adjacent":"\\n\\t\\"\\\\\\u0041","mixed":"prefix-12345\\nmiddle-67890\\t\\u007f-suffix"}';
      const parsed = parseVaultJsonStrict(Buffer.from(complexJson, 'utf8'));
      assert.deepStrictEqual(parsed, {
        empty: '',
        lead: '"hello',
        trail: 'world\\',
        all: '"\\/\b\f\n\r\t',
        unicode: 'báo_Đ_🔐',
        adjacent: '\n\t"\\A',
        mixed: 'prefix-12345\nmiddle-67890\t\x7f-suffix',
      });

      // Control character, invalid escape, truncated escape, and unterminated string rejection
      const invalidStringSamples = [
        '{"a":"line1\nline2"}',
        '{"a":"tab\there"}',
        '{"a":"null\x00byte"}',
        '{"a":"ctrl\x1fchar"}',
        '{"a":"bad\\xescape"}',
        '{"a":"short\\u12"}',
        '{"a":"badhex\\u123g"}',
        '{"a":"truncated\\',
        '{"a":"unterminated',
        '{"a":"',
      ];
      for (const sample of invalidStringSamples) {
        assert.throws(
          () => parseVaultJsonStrict(Buffer.from(sample, 'utf8')),
          MalformedVaultError,
          `Expected MalformedVaultError for: ${JSON.stringify(sample)}`
        );
      }

      // Multi-MB .vault fast-path parse & roundtrip check (10 MB payload)
      const tenMb = crypto.randomBytes(10 * 1024 * 1024);
      const { vaultBytes } = encryptAndSign(
        tenMb,
        'du_lieu_lon_10mb.bin',
        bob.publicPem,
        alice.privatePem,
        alice.password
      );
      const t0 = performance.now();
      const dec = verifyAndDecrypt(vaultBytes, bob.privatePem, bob.password, alice.publicPem);
      const elapsedMs = performance.now() - t0;
      assert.ok(dec.plaintext_bytes.equals(tenMb));
      assert.strictEqual(dec.filename, 'du_lieu_lon_10mb.bin');
      assert.ok(
        elapsedMs < 1500,
        `10 MB verifyAndDecrypt took too long (${elapsedMs.toFixed(1)} ms); parseString fast path regressed`
      );
    });

    it('parseVaultJsonStrict rejects duplicate keys (including escaped keys), arrays, and invalid UTF-8', () => {
      assert.throws(
        () => parseVaultJsonStrict(Buffer.from('{"a":"1","a":"2"}', 'utf8')),
        MalformedVaultError
      );
      assert.throws(
        () => parseVaultJsonStrict(Buffer.from('{"version":"1.0","\\u0076ersion":"2.0"}', 'utf8')),
        MalformedVaultError
      );
      assert.throws(
        () => parseVaultJsonStrict(Buffer.from('{"nested":{"k":1,"k":2}}', 'utf8')),
        MalformedVaultError
      );
      assert.throws(
        () => parseVaultJsonStrict(Buffer.from('[]', 'utf8')),
        MalformedVaultError
      );
      assert.throws(
        () => parseVaultJsonStrict(Buffer.from([0xff, 0xfe, 0xfd])),
        MalformedVaultError
      );
      assert.throws(
        () => parseVaultJsonStrict(Buffer.from('{"a":1} trailing', 'utf8')),
        MalformedVaultError
      );
      assert.throws(
        () => parseVaultJsonStrict(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from('{"a":"1"}', 'utf8')])),
        MalformedVaultError
      );
      assert.throws(
        () => parseVaultJsonStrict(Buffer.from(`${'{"a":'.repeat(80)}1${'}'.repeat(80)}`, 'utf8')),
        MalformedVaultError
      );
      const valid = parseVaultJsonStrict(Buffer.from('{"b":"x","a":"y"}', 'utf8'));
      assert.deepStrictEqual(valid, { b: 'x', a: 'y' });
    });
  });

  describe('PKCS#8 PBES2 codec compatibility across ciphers & PRFs', () => {
    it('decodes OpenSSL/Node-generated PBES2 PEMs with aes-128-cbc, aes-192-cbc, aes-256-cbc and sha1/sha256/sha384/sha512 PRFs', () => {
      const { pkcs8Der } = decryptPrivateKeyPkcs8Pem(alice.privatePem, alice.password);
      const rsaKey = crypto.createPrivateKey({
        key: pkcs8Der,
        format: 'der',
        type: 'pkcs8',
      });
      for (const cipher of ['aes-128-cbc', 'aes-192-cbc', 'aes-256-cbc']) {
        const exportedPem = Buffer.from(
          rsaKey.export({
            type: 'pkcs8',
            format: 'pem',
            cipher,
            passphrase: 'Codec#Test2026!',
          }),
          'utf8'
        );
        const loaded = decryptPrivateKeyPkcs8Pem(exportedPem, 'Codec#Test2026!');
        assert.strictEqual(loaded.modulusBits, 2048);
        assert.throws(
          () => decryptPrivateKeyPkcs8Pem(exportedPem, 'WrongCodecPass!'),
          InvalidPasswordError
        );
      }

      // Also verify RFC 8018 PBES2 with omitted PRF (defaults to hmacWithSHA1), explicit keyLength,
      // hmacWithSHA384 + aes-192-cbc, and hmacWithSHA512 + aes-256-cbc.
      const derLen = (n) => {
        if (n < 0x80) return Buffer.from([n]);
        const b = [];
        for (let r = n; r > 0; r = Math.floor(r / 256)) b.unshift(r & 0xff);
        return Buffer.from([0x80 | b.length, ...b]);
      };
      const tlv = (tag, val) => Buffer.concat([Buffer.from([tag]), derLen(val.length), val]);
      const seq = (items) => tlv(0x30, Buffer.concat(items));
      const oct = (buf) => tlv(0x04, buf);
      const int = (n) => {
        const b = [];
        for (let r = n; r > 0; r = Math.floor(r / 256)) b.unshift(r & 0xff);
        if (b.length === 0) b.push(0);
        if (b[0] & 0x80) b.unshift(0);
        return tlv(0x02, Buffer.from(b));
      };
      const oid = (hex) => tlv(0x06, Buffer.from(hex, 'hex'));

      const variants = [
        {
          digest: 'sha1',
          prfOidHex: null, // omitted -> RFC 8018 default hmacWithSHA1
          explicitKeyLen: 16,
          cipher: 'aes-128-cbc',
          cipherOidHex: '608648016503040102',
          keyLen: 16,
        },
        {
          digest: 'sha384',
          prfOidHex: '2a864886f70d020a', // 1.2.840.113549.2.10
          explicitKeyLen: null,
          cipher: 'aes-192-cbc',
          cipherOidHex: '608648016503040116',
          keyLen: 24,
        },
        {
          digest: 'sha512',
          prfOidHex: '2a864886f70d020b', // 1.2.840.113549.2.11
          explicitKeyLen: 32,
          cipher: 'aes-256-cbc',
          cipherOidHex: '60864801650304012a',
          keyLen: 32,
        },
      ];

      for (const v of variants) {
        const salt = crypto.randomBytes(16);
        const iv = crypto.randomBytes(16);
        const key = crypto.pbkdf2Sync(Buffer.from('Variant#Pass!', 'utf8'), salt, 1000, v.keyLen, v.digest);
        const enc = crypto.createCipheriv(v.cipher, key, iv);
        const encData = Buffer.concat([enc.update(pkcs8Der), enc.final()]);

        const kdfParams = [oct(salt), int(1000)];
        if (v.explicitKeyLen !== null) kdfParams.push(int(v.explicitKeyLen));
        if (v.prfOidHex !== null) kdfParams.push(seq([oid(v.prfOidHex), Buffer.from([0x05, 0x00])]));

        const epki = seq([
          seq([
            oid('2a864886f70d01050d'), // PBES2
            seq([
              seq([oid('2a864886f70d01050c'), seq(kdfParams)]), // PBKDF2
              seq([oid(v.cipherOidHex), oct(iv)]),
            ]),
          ]),
          oct(encData),
        ]);
        const pem = Buffer.from(
          `-----BEGIN ENCRYPTED PRIVATE KEY-----\n${epki.toString('base64')}\n-----END ENCRYPTED PRIVATE KEY-----\n`,
          'ascii'
        );
        const decoded = decryptPrivateKeyPkcs8Pem(pem, 'Variant#Pass!');
        assert.strictEqual(decoded.modulusBits, 2048);
        assert.ok(decoded.pkcs8Der.equals(pkcs8Der));
      }
    });
  });

  describe('TC-01: Full Encrypt-then-Sign & Verify-then-Decrypt roundtrip', () => {
    it('roundtrips binary 0..255 + UTF-8 Vietnamese filename + path traversal', () => {
      assert.ok(alice.privatePem.includes('BEGIN ENCRYPTED PRIVATE KEY'));
      assert.ok(alice.publicPem.includes('BEGIN PUBLIC KEY'));
      assert.strictEqual(alice.fingerprint.key_size, 2048);

      const allBytes = Buffer.from(Array.from({ length: 256 }, (_, i) => i));
      const sampleBytes = Buffer.concat([
        Buffer.from('%PDF-1.7\nBáo cáo Cơ sở ATTT — Hybrid File Vault\n', 'utf8'),
        allBytes,
      ]);
      const expectedSha = sha256Hex(sampleBytes);

      const { vaultBytes, summary } = encryptAndSign(
        sampleBytes,
        '../../bi_mat/báo_cáo.pdf',
        bob.publicPem,
        alice.privatePem,
        alice.password
      );

      assert.deepStrictEqual(Object.keys(summary).sort(), EXPECTED_SUMMARY_KEYS);
      assert.strictEqual(summary.original_filename, 'báo_cáo.pdf');
      assert.strictEqual(summary.plaintext_size, sampleBytes.length);
      assert.strictEqual(summary.vault_size, vaultBytes.length);
      assert.strictEqual(summary.sha256_plaintext, expectedSha);
      assert.strictEqual(typeof summary.elapsed_ms, 'number');
      assert.ok(summary.elapsed_ms >= 0);

      // Vault JSON on disk must contain non-escaped Vietnamese filename & exact 7 fields
      const rawJsonText = vaultBytes.toString('utf8');
      assert.ok(rawJsonText.includes('báo_cáo.pdf'));
      const vaultObj = JSON.parse(rawJsonText);
      assert.deepStrictEqual(Object.keys(vaultObj).sort(), EXPECTED_VAULT_FIELDS);
      assert.strictEqual(vaultObj.version, '1.0');
      assert.strictEqual(vaultObj.cipher, 'AES-256-GCM');
      assert.strictEqual(vaultObj.original_filename, 'báo_cáo.pdf');
      assert.strictEqual('sha256_plaintext' in vaultObj, false);

      const result = verifyAndDecrypt(vaultBytes, bob.privatePem, bob.password, alice.publicPem);
      assert.deepStrictEqual(Object.keys(result).sort(), EXPECTED_DECRYPT_KEYS);
      assert.ok(Buffer.isBuffer(result.plaintext_bytes));
      assert.ok(result.plaintext_bytes.equals(sampleBytes));
      assert.strictEqual(result.filename, 'báo_cáo.pdf');
      assert.strictEqual(result.signature_valid, true);
      assert.strictEqual(result.integrity_valid, true);
      assert.strictEqual(result.sha256_plaintext, expectedSha);
      assert.strictEqual(typeof result.elapsed_ms, 'number');
      assert.ok(result.elapsed_ms >= 0);
    });

    it('sanitizes Windows path with control chars and roundtrips 0-byte empty file', () => {
      const winEnc = encryptAndSign(
        Buffer.from('ok', 'utf8'),
        'C:\\Users\\Alice\\báo\r\ncáo\t.pdf',
        bob.publicPem,
        alice.privatePem,
        alice.password
      );
      assert.strictEqual(winEnc.summary.original_filename, 'báocáo.pdf');
      const winDec = verifyAndDecrypt(winEnc.vaultBytes, bob.privatePem, bob.password, alice.publicPem);
      assert.strictEqual(winDec.filename, 'báocáo.pdf');
      assert.strictEqual(winDec.plaintext_bytes.toString('utf8'), 'ok');

      const emptyBuf = Buffer.alloc(0);
      const emptyEnc = encryptAndSign(emptyBuf, 'rong.txt', bob.publicPem, alice.privatePem, alice.password);
      const emptyObj = JSON.parse(emptyEnc.vaultBytes.toString('utf8'));
      assert.strictEqual(Buffer.from(emptyObj.ciphertext_b64, 'base64').length, 16);
      const emptyDec = verifyAndDecrypt(emptyEnc.vaultBytes, bob.privatePem, bob.password, alice.publicPem);
      assert.strictEqual(emptyDec.plaintext_bytes.length, 0);
      assert.strictEqual(emptyDec.sha256_plaintext, emptyEnc.summary.sha256_plaintext);
      assert.strictEqual(
        emptyDec.sha256_plaintext,
        'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
      );
    });

    it('supports RSA-3072 keypairs with PSS MAX_LENGTH = 350', () => {
      const k3072 = generateRsaKeypair('Strong#3072!Pass', 3072);
      assert.strictEqual(k3072.fingerprint.key_size, 3072);
      const msg = Buffer.from('Kiểm thử RSA-3072 PSS MAX_LENGTH 350 byte', 'utf8');
      const { vaultBytes } = encryptAndSign(
        msg,
        'rsa3072_tệp.bin',
        bob.publicPem,
        k3072.privatePem,
        'Strong#3072!Pass'
      );
      const dec = verifyAndDecrypt(vaultBytes, bob.privatePem, bob.password, k3072.publicPem);
      assert.ok(dec.plaintext_bytes.equals(msg));
    });

    it('accepts Uint8Array subarray with non-zero byteOffset without corrupting slice bounds', () => {
      const backing = crypto.randomBytes(256);
      const view = new Uint8Array(backing.buffer, 37, 113);
      const { vaultBytes, summary } = encryptAndSign(
        view,
        'slice_view.bin',
        bob.publicPem,
        alice.privatePem,
        alice.password
      );
      assert.strictEqual(summary.plaintext_size, 113);
      const dec = verifyAndDecrypt(vaultBytes, bob.privatePem, bob.password, alice.publicPem);
      assert.ok(dec.plaintext_bytes.equals(Buffer.from(view)));
    });
  });

  describe('TC-02: Non-deterministic ciphertext & no sha256_plaintext leakage', () => {
    it('produces distinct .vault outputs for identical plaintext and omits plaintext hash', () => {
      const pt = Buffer.from('Nội dung mật giống hệt nhau để kiểm tra tính bất định IND-CPA.', 'utf8');
      const ptHash = sha256Hex(pt);

      const enc1 = encryptAndSign(pt, 'tai_lieu.txt', bob.publicPem, alice.privatePem, alice.password);
      const enc2 = encryptAndSign(pt, 'tai_lieu.txt', bob.publicPem, alice.privatePem, alice.password);

      assert.strictEqual(enc1.vaultBytes.equals(enc2.vaultBytes), false);
      assert.notStrictEqual(sha256Hex(enc1.vaultBytes), sha256Hex(enc2.vaultBytes));
      assert.strictEqual(enc1.vaultBytes.includes('sha256_plaintext'), false);
      assert.strictEqual(enc1.vaultBytes.includes(ptHash), false);
      assert.strictEqual(enc2.vaultBytes.includes(ptHash), false);

      const d1 = JSON.parse(enc1.vaultBytes.toString('utf8'));
      const d2 = JSON.parse(enc2.vaultBytes.toString('utf8'));
      assert.notStrictEqual(d1.nonce_b64, d2.nonce_b64);
      assert.notStrictEqual(d1.encrypted_session_key_b64, d2.encrypted_session_key_b64);
      assert.notStrictEqual(d1.ciphertext_b64, d2.ciphertext_b64);
      assert.notStrictEqual(d1.signature_b64, d2.signature_b64);
    });
  });

  describe('TC-03 & TC-04: Layer-1 Tamper Detection BEFORE Recipient Private Key Unlock', () => {
    it('detects 1-byte ciphertext tamper at Layer 1 even with wrong recipient password', () => {
      const { vaultBytes } = encryptAndSign(
        Buffer.from('Dữ liệu hợp đồng nhạy cảm', 'utf8'),
        'hop_dong.txt',
        bob.publicPem,
        alice.privatePem,
        alice.password
      );
      const tampered = tamperVaultBytes(vaultBytes, 'ciphertext');
      const parsed = JSON.parse(tampered.toString('utf8'));
      assert.deepStrictEqual(Object.keys(parsed).sort(), EXPECTED_VAULT_FIELDS);

      assert.throws(
        () => verifyAndDecrypt(tampered, bob.privatePem, bob.password, alice.publicPem),
        InvalidSignatureError
      );
      // Must fail at Step 2 (Layer 1 RSA-PSS) BEFORE Step 3 (recipient private key password check)!
      assert.throws(
        () => verifyAndDecrypt(tampered, bob.privatePem, 'mat-khau-sai-chua-chay-toi', alice.publicPem),
        InvalidSignatureError
      );
      assert.throws(
        () => verifyAndDecrypt(tampered, Buffer.from('not-a-pem'), '', alice.publicPem),
        InvalidSignatureError
      );
    });

    it('detects 1-byte signature tamper at Layer 1 and rejects invalid tamper target', () => {
      const { vaultBytes } = encryptAndSign(
        Buffer.from('Dữ liệu đã ký số', 'utf8'),
        'da_ky.txt',
        bob.publicPem,
        alice.privatePem,
        alice.password
      );
      const tampered = tamperVaultBytes(vaultBytes, 'signature');
      const parsed = JSON.parse(tampered.toString('utf8'));
      assert.deepStrictEqual(Object.keys(parsed).sort(), EXPECTED_VAULT_FIELDS);

      assert.throws(
        () => verifyAndDecrypt(tampered, bob.privatePem, bob.password, alice.publicPem),
        InvalidSignatureError
      );
      assert.throws(
        () => verifyAndDecrypt(tampered, bob.privatePem, 'wrong-pw-never-reached', alice.publicPem),
        InvalidSignatureError
      );
      assert.throws(() => tamperVaultBytes(vaultBytes, 'nonce'), Error);
    });

    it('rejects valid 6-field .vault signed with non-MAX RSA-PSS saltLength (32 instead of 222)', () => {
      const { vaultBytes } = encryptAndSign(
        Buffer.from('Kiểm thử từ chối RSA-PSS saltLength != MAX_LENGTH', 'utf8'),
        'pss_salt_32.txt',
        bob.publicPem,
        alice.privatePem,
        alice.password
      );
      const vaultObj = JSON.parse(vaultBytes.toString('utf8'));
      const canonical = Buffer.from(
        canonicalJsonAscii({
          version: vaultObj.version,
          cipher: vaultObj.cipher,
          original_filename: vaultObj.original_filename,
          nonce_b64: vaultObj.nonce_b64,
          encrypted_session_key_b64: vaultObj.encrypted_session_key_b64,
          ciphertext_b64: vaultObj.ciphertext_b64,
        }),
        'utf8'
      );

      const alicePriv = decryptPrivateKeyPkcs8Pem(alice.privatePem, alice.password);
      let sigSalt32;
      try {
        sigSalt32 = crypto.sign('sha256', canonical, {
          key: alicePriv.keyObject,
          padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
          saltLength: 32,
        });
      } finally {
        alicePriv.pkcs8Der.fill(0);
      }

      // Confirm signature itself is valid under saltLength=32 (so failure is strictly due to PSS MAX_LENGTH policy)
      const alicePub = loadRsaPublicKeySpkiPem(alice.publicPem);
      assert.strictEqual(
        crypto.verify(
          'sha256',
          canonical,
          {
            key: alicePub.keyObject,
            padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
            saltLength: 32,
          },
          sigSalt32
        ),
        true
      );

      vaultObj.signature_b64 = sigSalt32.toString('base64');
      const forgedVaultBytes = Buffer.from(JSON.stringify(vaultObj, null, 2), 'utf8');

      assert.throws(
        () => verifyAndDecrypt(forgedVaultBytes, bob.privatePem, bob.password, alice.publicPem),
        InvalidSignatureError
      );
    });
  });

  describe('TC-05: Wrong keys, swapped PEMs, unencrypted PEM, ECDSA, and RSA-1024 rejection', () => {
    it('enforces WrongKeyError vs InvalidSignatureError accurately across all key errors', () => {
      const { vaultBytes } = encryptAndSign(
        Buffer.from('Chỉ dành cho Bob', 'utf8'),
        'bob.txt',
        bob.publicPem,
        alice.privatePem,
        alice.password
      );

      // Wrong recipient private key -> WrongKeyError
      assert.throws(
        () => verifyAndDecrypt(vaultBytes, charlie.privatePem, charlie.password, alice.publicPem),
        WrongKeyError
      );

      // Wrong sender public key -> InvalidSignatureError
      assert.throws(
        () => verifyAndDecrypt(vaultBytes, bob.privatePem, bob.password, charlie.publicPem),
        InvalidSignatureError
      );

      // Garbage or swapped PEMs -> WrongKeyError
      assert.throws(
        () => encryptAndSign(Buffer.from('data'), 'a.txt', Buffer.from('not-a-pem'), alice.privatePem, alice.password),
        WrongKeyError
      );
      assert.throws(
        () => encryptAndSign(Buffer.from('data'), 'a.txt', bob.publicPem, bob.publicPem, alice.password),
        WrongKeyError
      );
      assert.throws(
        () => verifyAndDecrypt(vaultBytes, bob.publicPem, 'any-pw', alice.publicPem),
        WrongKeyError
      );
      assert.throws(
        () => verifyAndDecrypt(vaultBytes, bob.privatePem, bob.password, Buffer.from('not-a-pem')),
        WrongKeyError
      );

      // Unencrypted private key PEM -> WrongKeyError
      assert.throws(
        () => decryptPrivateKeyPkcs8Pem(unencryptedRsa2048PrivPem, 'AnyPass#2026!'),
        WrongKeyError
      );

      // ECDSA keys -> WrongKeyError
      assert.throws(
        () => decryptPrivateKeyPkcs8Pem(ecdsaKeys.privatePem, ecdsaKeys.password),
        WrongKeyError
      );
      assert.throws(() => loadRsaPublicKeySpkiPem(ecdsaKeys.publicPem), WrongKeyError);
      assert.throws(() => computePublicKeyFingerprint(ecdsaKeys.publicPem), WrongKeyError);

      // RSA-1024 keys -> WrongKeyError on both private and public key load
      assert.throws(
        () => encryptAndSign(Buffer.from('data'), 'a.txt', weakRsa1024.publicPem, alice.privatePem, alice.password),
        WrongKeyError
      );
      assert.throws(
        () => encryptAndSign(Buffer.from('data'), 'a.txt', bob.publicPem, weakRsa1024.privatePem, weakRsa1024.password),
        WrongKeyError
      );
      assert.throws(
        () => verifyAndDecrypt(vaultBytes, bob.privatePem, bob.password, weakRsa1024.publicPem),
        WrongKeyError
      );
      assert.throws(
        () => verifyAndDecrypt(vaultBytes, weakRsa1024.privatePem, weakRsa1024.password, alice.publicPem),
        WrongKeyError
      );
      assert.throws(() => computePublicKeyFingerprint(weakRsa1024.publicPem), WrongKeyError);
    });
  });

  describe('TC-06: Empty, whitespace, and wrong password validation', () => {
    it('throws InvalidPasswordError across generateRsaKeypair, encryptAndSign, and verifyAndDecrypt', () => {
      assert.throws(() => generateRsaKeypair(''), InvalidPasswordError);
      assert.throws(() => generateRsaKeypair('   '), InvalidPasswordError);
      assert.throws(() => generateRsaKeypair(null), InvalidPasswordError);

      assert.throws(
        () => encryptAndSign(Buffer.from('data'), 'a.txt', bob.publicPem, alice.privatePem, 'SaiMatKhau!'),
        InvalidPasswordError
      );
      assert.throws(
        () => encryptAndSign(Buffer.from('data'), 'a.txt', bob.publicPem, alice.privatePem, ''),
        InvalidPasswordError
      );

      const { vaultBytes } = encryptAndSign(
        Buffer.from('data'),
        'a.txt',
        bob.publicPem,
        alice.privatePem,
        alice.password
      );
      assert.throws(
        () => verifyAndDecrypt(vaultBytes, bob.privatePem, 'SaiMatKhauBob!', alice.publicPem),
        InvalidPasswordError
      );
      assert.throws(
        () => verifyAndDecrypt(vaultBytes, bob.privatePem, '   ', alice.publicPem),
        InvalidPasswordError
      );

      // Invalid keySize & fileBytes checks
      for (const badSize of [1024, true, '2048', 2048.5, 0]) {
        assert.throws(() => generateRsaKeypair('HopLe#2026!', badSize), Error);
      }
      assert.throws(
        () => encryptAndSign('not-a-buffer', 'a.txt', bob.publicPem, alice.privatePem, alice.password),
        TypeError
      );
    });
  });

  describe('Layer-2 Defense: tamperAndResignLayer2 triggers AES-256-GCM IntegrityError', () => {
    it('passes Layer 1 RSA-PSS and fails Layer 2 with IntegrityError for ciphertext and AAD modes', () => {
      const { vaultBytes } = encryptAndSign(
        Buffer.from('Hợp đồng mật phục vụ kiểm thử phòng thủ Lớp 2', 'utf8'),
        'báo_cáo_mật.pdf',
        bob.publicPem,
        alice.privatePem,
        alice.password
      );

      // Mode 1: tampered ciphertext re-signed legitimately by Alice
      const tamperedCt = tamperAndResignLayer2(vaultBytes, alice.privatePem, alice.password, 'ciphertext');
      // Wrong Bob password now reaches Step 3 (InvalidPasswordError), proving Layer 1 passed!
      assert.throws(
        () => verifyAndDecrypt(tamperedCt, bob.privatePem, 'SaiMatKhauBob!', alice.publicPem),
        InvalidPasswordError
      );
      assert.throws(
        () => verifyAndDecrypt(tamperedCt, bob.privatePem, bob.password, alice.publicPem),
        IntegrityError
      );

      // Mode 2: tampered AAD original_filename (with Vietnamese) re-signed legitimately by Alice
      const tamperedAad = tamperAndResignLayer2(
        vaultBytes,
        alice.privatePem,
        alice.password,
        'aad',
        'tài_liệu_giả_mạo_aad.pdf'
      );
      const parsedAad = JSON.parse(tamperedAad.toString('utf8'));
      assert.strictEqual(parsedAad.original_filename, 'tài_liệu_giả_mạo_aad.pdf');

      assert.throws(
        () => verifyAndDecrypt(tamperedAad, bob.privatePem, 'SaiMatKhauBob!', alice.publicPem),
        InvalidPasswordError
      );
      assert.throws(
        () => verifyAndDecrypt(tamperedAad, bob.privatePem, bob.password, alice.publicPem),
        IntegrityError
      );

      // Mode 2 when newFilename matches existing original_filename -> auto prefixes gia_mao_
      const tamperedSameName = tamperAndResignLayer2(
        vaultBytes,
        alice.privatePem,
        alice.password,
        'aad',
        'báo_cáo_mật.pdf'
      );
      assert.strictEqual(
        JSON.parse(tamperedSameName.toString('utf8')).original_filename,
        'gia_mao_báo_cáo_mật.pdf'
      );
      assert.throws(
        () => verifyAndDecrypt(tamperedSameName, bob.privatePem, bob.password, alice.publicPem),
        IntegrityError
      );

      // Input validation
      assert.throws(
        () => tamperAndResignLayer2(vaultBytes, alice.privatePem, alice.password, 'bad_mode'),
        Error
      );
      assert.throws(
        () => tamperAndResignLayer2(vaultBytes, alice.privatePem, 'WrongPw!', 'ciphertext'),
        InvalidPasswordError
      );
      assert.throws(
        () => tamperAndResignLayer2(Buffer.from('{bad-json'), alice.privatePem, alice.password, 'ciphertext'),
        MalformedVaultError
      );
    });
  });

  describe('MalformedVaultError comprehensive coverage', () => {
    it('rejects broken JSON, arrays, duplicate keys, missing/extra fields, bad version/cipher, bad Base64, wrong nonce, short ciphertext', () => {
      const { vaultBytes } = encryptAndSign(
        Buffer.from('xin-chao', 'utf8'),
        'xin_chao.txt',
        bob.publicPem,
        alice.privatePem,
        alice.password
      );
      const base = JSON.parse(vaultBytes.toString('utf8'));
      const omitNonce = { ...base };
      delete omitNonce.nonce_b64;

      const malformedSamples = [
        Buffer.from('khong phai json {{{', 'utf8'),
        Buffer.from('[]', 'utf8'),
        Buffer.from([0x80, 0xff, 0xfe]),
        Buffer.from(
          '{"version":"1.0","version":"1.0","cipher":"AES-256-GCM","original_filename":"a.txt","nonce_b64":"AAAAAAAAAAAAAAAA","encrypted_session_key_b64":"AA==","ciphertext_b64":"AAAAAAAAAAAAAAAAAAAAAA==","signature_b64":"AA=="}',
          'utf8'
        ),
        Buffer.from(JSON.stringify(omitNonce), 'utf8'),
        Buffer.from(JSON.stringify({ ...base, extra_field: 'nope' }), 'utf8'),
        Buffer.from(JSON.stringify({ ...base, version: 1 }), 'utf8'),
        Buffer.from(JSON.stringify({ ...base, version: '2.0' }), 'utf8'),
        Buffer.from(JSON.stringify({ ...base, cipher: 'AES-256-CBC' }), 'utf8'),
        Buffer.from(JSON.stringify({ ...base, original_filename: '   ' }), 'utf8'),
        Buffer.from(JSON.stringify({ ...base, ciphertext_b64: '!!!khong-phai-base64!!!' }), 'utf8'),
        Buffer.from(JSON.stringify({ ...base, signature_b64: '    ' }), 'utf8'),
        Buffer.from(JSON.stringify({ ...base, signature_b64: '====' }), 'utf8'),
        Buffer.from(JSON.stringify({ ...base, signature_b64: 'AB==' }), 'utf8'),
        Buffer.from(JSON.stringify({ ...base, signature_b64: 'A-_=' }), 'utf8'),
        Buffer.from(JSON.stringify({ ...base, signature_b64: 'AA\n=' }), 'utf8'),
        Buffer.from(JSON.stringify({ ...base, signature_b64: 'AAA' }), 'utf8'),
        Buffer.from(
          JSON.stringify({ ...base, nonce_b64: Buffer.alloc(16, 1).toString('base64') }),
          'utf8'
        ),
        Buffer.from(
          JSON.stringify({ ...base, ciphertext_b64: Buffer.alloc(15, 2).toString('base64') }),
          'utf8'
        ),
        Buffer.from(JSON.stringify({ ...base, signature_b64: '' }), 'utf8'),
      ];

      for (const sample of malformedSamples) {
        assert.throws(
          () => verifyAndDecrypt(sample, bob.privatePem, bob.password, alice.publicPem),
          MalformedVaultError
        );
      }

      assert.throws(() => tamperVaultBytes(Buffer.from('bad-json'), 'ciphertext'), MalformedVaultError);
      assert.throws(
        () => tamperVaultBytes(Buffer.from(JSON.stringify({ ciphertext_b64: 'AAAA' })), 'ciphertext'),
        MalformedVaultError
      );
    });
  });

  describe('Pure-JS FIPS 46-3 DES-CBC & 3-DES-CBC (desPure)', () => {
    it('matches official FIPS 81 / NIST SP 800-67 DES-CBC known-answer vector', () => {
      const key = Buffer.from('0123456789abcdef', 'hex');
      const iv = Buffer.from('1234567890abcdef', 'hex');
      const plaintext = Buffer.from('Now is the time for all ', 'ascii'); // 24 bytes

      const ct = desCbcEncrypt(plaintext, key, iv);
      // 24 bytes plaintext + 8 bytes PKCS#7 padding = 32 bytes
      assert.strictEqual(ct.length, 32);
      // First 3 blocks MUST match FIPS 81 Table B.2 DES-CBC official vector:
      assert.strictEqual(
        ct.subarray(0, 24).toString('hex'),
        'e5c7cdde872bf27c43e934008c389c0f683788499a7c05f6'
      );

      const recovered = desCbcDecrypt(ct, key, iv);
      assert.ok(recovered.equals(plaintext));
    });

    it('matches DES-CBC when 3-DES uses K1 == K2 == K3 and roundtrips distinct-key 3-DES across sizes', () => {
      const k1 = adjustDesKeyParity(Buffer.from('0123456789abcdef', 'hex'));
      const iv = Buffer.from('1234567890abcdef', 'hex');
      const sample = Buffer.from('Hybrid File Vault — FIPS 46-3 3-DES-CBC EDE3 test payload!', 'utf8');

      const ctSingle = desCbcEncrypt(sample, k1, iv);
      const ctTripleSame = des3CbcEncrypt(sample, Buffer.concat([k1, k1, k1]), iv);
      assert.ok(ctTripleSame.equals(ctSingle));
      assert.ok(des3CbcDecrypt(ctTripleSame, Buffer.concat([k1, k1, k1]), iv).equals(sample));

      // Distinct 3-DES keys (24 bytes) across multiple boundary lengths
      const key24 = adjustDesKeyParity(
        Buffer.from('0123456789abcdef23456789abcdef01456789abcdef0123', 'hex')
      );
      for (const byte of key24) {
        let bits = 0;
        for (let b = 0; b < 8; b += 1) bits += (byte >> b) & 1;
        assert.strictEqual(bits % 2, 1, 'adjustDesKeyParity must set odd parity on every byte');
      }

      for (const size of [0, 1, 7, 8, 9, 15, 16, 63, 64, 1024]) {
        const buf = crypto.randomBytes(size);
        const enc1 = desCbcEncrypt(buf, k1, iv);
        assert.ok(desCbcDecrypt(enc1, k1, iv).equals(buf));

        const enc3 = des3CbcEncrypt(buf, key24, iv);
        assert.ok(des3CbcDecrypt(enc3, key24, iv).equals(buf));
      }

      // 1 MB DES-CBC throughput sanity check (< 500 ms in V8)
      const oneMb = crypto.randomBytes(1024 * 1024);
      const t0 = performance.now();
      const ct1Mb = desCbcEncrypt(oneMb, k1, iv);
      const dec1Mb = desCbcDecrypt(ct1Mb, k1, iv);
      const elapsed = performance.now() - t0;
      assert.ok(dec1Mb.equals(oneMb));
      assert.ok(elapsed < 1000, `1 MB DES-CBC roundtrip took too long: ${elapsed.toFixed(1)} ms`);

      // Invalid key/IV/ciphertext/padding rejection
      assert.throws(() => desCbcEncrypt(Buffer.from('abc'), Buffer.alloc(7), iv), RangeError);
      assert.throws(() => desCbcEncrypt(Buffer.from('abc'), k1, Buffer.alloc(7)), RangeError);
      assert.throws(() => desCbcDecrypt(Buffer.alloc(0), k1, iv), RangeError);
      assert.throws(() => desCbcDecrypt(Buffer.alloc(7), k1, iv), RangeError);
      assert.throws(() => des3CbcEncrypt(Buffer.from('abc'), Buffer.alloc(16), iv), RangeError);
      const badPad = Buffer.from(ctSingle);
      badPad[badPad.length - 1] ^= 0xff;
      assert.throws(() => desCbcDecrypt(badPad, k1, iv), Error);
    });
  });

  describe('Fingerprint CRLF invariance, PTIT Password Strength, and SHA-256 Avalanche', () => {
    it('computePublicKeyFingerprint is invariant to CRLF vs LF and exported on both modules', () => {
      const lfPem = Buffer.from(alice.publicPem.toString('utf8').replace(/\r\n/g, '\n'), 'utf8');
      const crlfPem = Buffer.from(lfPem.toString('utf8').replace(/\n/g, '\r\n'), 'utf8');

      const fpLf = computePublicKeyFingerprint(lfPem);
      const fpCrlf = engineComputeFingerprint(crlfPem);

      assert.deepStrictEqual(fpLf, fpCrlf);
      assert.strictEqual(fpLf.key_size, 2048);
      assert.match(fpLf.sha256_hex, /^[0-9a-f]{64}$/);
      assert.match(fpLf.colon_hex, /^[0-9A-F]{2}(:[0-9A-F]{2}){31}$/);

      const expectedDer = crypto.createPublicKey(lfPem).export({ type: 'spki', format: 'der' });
      assert.strictEqual(fpLf.sha256_hex, sha256Hex(expectedDer));

      assert.throws(() => computePublicKeyFingerprint(alice.privatePem), WrongKeyError);
      assert.throws(() => computePublicKeyFingerprint('not-buffer'), WrongKeyError);
    });

    it('evaluatePasswordStrength matches PTIT §3.3.1.3 policy and return shape', () => {
      const expectedKeys = [
        'score',
        'level_vi',
        'length',
        'groups',
        'meets_basic_ptit',
        'meets_admin_ptit',
        'hints_vi',
      ].sort();

      const empty = evaluatePasswordStrength('');
      assert.deepStrictEqual(Object.keys(empty).sort(), expectedKeys);
      assert.strictEqual(empty.score, 0);
      assert.strictEqual(empty.length, 0);
      assert.strictEqual(empty.groups, 0);
      assert.strictEqual(empty.meets_basic_ptit, false);
      assert.strictEqual(empty.meets_admin_ptit, false);
      assert.ok(empty.hints_vi.length >= 1);

      const weak = evaluatePasswordStrength('12345');
      assert.strictEqual(weak.length, 5);
      assert.strictEqual(weak.groups, 1);
      assert.strictEqual(weak.meets_basic_ptit, false);
      assert.strictEqual(weak.meets_admin_ptit, false);
      assert.ok(weak.score > 0 && weak.score < 50);

      const basic = evaluatePasswordStrength('Abc#2026');
      assert.strictEqual(basic.length, 8);
      assert.strictEqual(basic.groups, 4);
      assert.strictEqual(basic.meets_basic_ptit, true);
      assert.strictEqual(basic.meets_admin_ptit, false);

      const strong = evaluatePasswordStrength('Alice#2026!Strong');
      assert.strictEqual(strong.length, 17);
      assert.strictEqual(strong.groups, 4);
      assert.strictEqual(strong.meets_basic_ptit, true);
      assert.strictEqual(strong.meets_admin_ptit, true);
      assert.ok(strong.score >= 90);
      assert.deepStrictEqual(strong.hints_vi, []);
    });

    it('computeAvalanche matches exact TV3 metrics (140/256, 54,69%) and strict/free modes', () => {
      const res = computeAvalanche();
      assert.strictEqual(res.text_a, 'An toan thong tin 2026');
      assert.strictEqual(res.text_b, 'An toan thong tin 2027');
      assert.strictEqual(
        res.sha256_a,
        '05f747407bad41d7ae93892f2d1b366738e7fa520f0bfc3b7c761d42701b1f7c'
      );
      assert.strictEqual(
        res.sha256_b,
        '222bbcbe23dcb0e1c1947aa17ab6975c2b49e8d8cedf1ec77bef557c82d7d889'
      );
      assert.strictEqual(res.diff_bits, 140);
      assert.strictEqual(res.total_bits, 256);
      assert.strictEqual(res.percent, 54.69);
      assert.strictEqual(res.percent_vi, '54,69%');
      assert.strictEqual(res.bit_xor_matrix.length, 256);
      assert.strictEqual(
        res.bit_xor_matrix.reduce((acc, bit) => acc + bit, 0),
        140
      );

      assert.throws(() => computeAvalanche('abc', 'xyz', true), /1 ký tự/);
      const free = computeAvalanche('abc', 'xyz99', false);
      assert.strictEqual(free.total_bits, 256);
      assert.ok(free.diff_bits > 0 && free.diff_bits < 256);
    });
  });
});
