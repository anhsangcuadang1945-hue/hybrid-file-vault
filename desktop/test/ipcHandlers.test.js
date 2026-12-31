'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { WrongKeyError } = require('../src/main/crypto/errors.js');
const { validateBenchmarkSchema } = require('../src/main/crypto/benchmarkRunner.js');
const {
  createIpcActions,
  formatVaultErrorVi,
  inferDecryptFailedStep,
  sanitizeWindowsFilename,
  sanitizeSaveDefaultPath,
} = require('../src/main/ipcHandlers.js');

function assertNoStackLeak(res) {
  assert.equal(res.ok, false);
  assert.equal(typeof res.errorCode, 'string');
  assert.ok(res.errorCode.length > 0);
  assert.equal(typeof res.messageVi, 'string');
  assert.ok(res.messageVi.length > 0);
  assert.ok(!res.messageVi.includes('\n    at '), 'messageVi must not leak raw stack traces');
  assert.ok(!res.messageVi.includes('node:internal'), 'messageVi must not leak node internals');
}

describe('Electron Main IPC Actions (Task 5 — Strict TDD)', () => {
  const tempDirs = [];

  function makeTempDir() {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hfv-ipc-test-'));
    tempDirs.push(dir);
    return dir;
  }

  const repoBenchmarkPath = path.resolve(__dirname, '../../benchmark/benchmark_results.json');
  const actions = createIpcActions({ benchmarkPaths: [repoBenchmarkPath] });

  let alice;
  let bob;
  let eve;

  before(async () => {
    const aliceRes = await actions.generateKeypair({
      ownerName: 'Alice Nguyễn',
      password: 'Alice@2026!Pass',
      keySize: 2048,
    });
    assert.equal(aliceRes.ok, true);
    alice = aliceRes.data;

    const bobRes = await actions.generateKeypair({
      ownerName: 'bob',
      password: 'Bob@2026!Password',
      keySize: 2048,
    });
    assert.equal(bobRes.ok, true);
    bob = bobRes.data;

    const eveRes = await actions.generateKeypair({
      ownerName: 'eve',
      password: 'Eve@2026!Password',
      keySize: 2048,
    });
    assert.equal(eveRes.ok, true);
    eve = eveRes.data;
  });

  after(() => {
    for (const dir of tempDirs) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('generateKeypair, checkPassword, and inspectPublicKey return structured data and validate inputs safely', async () => {
    const pwWeak = await actions.checkPassword({ password: 'abc' });
    assert.equal(pwWeak.ok, true);
    assert.equal(pwWeak.data.meets_basic_ptit, false);
    assert.equal(pwWeak.data.meets_admin_ptit, false);

    const pwAdmin = await actions.checkPassword({ password: 'Ptit@2026!Secure' });
    assert.equal(pwAdmin.ok, true);
    assert.equal(pwAdmin.data.meets_basic_ptit, true);
    assert.equal(pwAdmin.data.meets_admin_ptit, true);
    assert.equal(pwAdmin.data.groups, 4);

    const emptyPwRes = await actions.generateKeypair({ ownerName: 'Alice', password: '   ', keySize: 2048 });
    assertNoStackLeak(emptyPwRes);
    assert.equal(emptyPwRes.errorCode, 'InvalidPasswordError');

    assert.equal(alice.ownerSlug, 'alice_nguyen');
    assert.equal(alice.privateFilename, 'alice_nguyen_private.pem');
    assert.equal(alice.publicFilename, 'alice_nguyen_public.pem');
    assert.match(alice.fingerprint.sha256_hex, /^[0-9a-f]{64}$/);
    assert.equal(alice.fingerprint.key_size, 2048);

    // Inspect public key from PEM text, Base64 PEM, and disk filePath
    const inspectText = await actions.inspectPublicKey({ pemTextOrBase64: bob.publicPemText });
    assert.equal(inspectText.ok, true);
    assert.equal(inspectText.data.sha256_hex, bob.fingerprint.sha256_hex);
    assert.equal(inspectText.data.colon_hex, bob.fingerprint.colon_hex);
    assert.equal(inspectText.data.key_size, 2048);

    const inspectB64 = await actions.inspectPublicKey({ pemTextOrBase64: bob.publicPemBase64 });
    assert.equal(inspectB64.ok, true);
    assert.equal(inspectB64.data.sha256_hex, bob.fingerprint.sha256_hex);

    const dir = makeTempDir();
    const pubPath = path.join(dir, 'bob_public.pem');
    fs.writeFileSync(pubPath, bob.publicPemText, 'utf8');
    const inspectFile = await actions.inspectPublicKey({ filePath: pubPath });
    assert.equal(inspectFile.ok, true);
    assert.equal(inspectFile.data.sha256_hex, bob.fingerprint.sha256_hex);

    // Invalid PEM returns WrongKeyError cleanly without throwing
    const badInspect = await actions.inspectPublicKey({ pemTextOrBase64: 'NOT A VALID PEM' });
    assertNoStackLeak(badInspect);
    assert.equal(badInspect.errorCode, 'WrongKeyError');
  });

  it('encryptFile, decryptVault, and tamperVault support Uint8Array binary transfer, disk paths, and Base64 inputs without unused vaultText', async () => {
    const dir = makeTempDir();
    const payloadBuf = Buffer.from('Nội dung mật báo cáo PTIT CSAT 2026 — \x00\x01\xff', 'utf8');
    const expectedSha = crypto.createHash('sha256').update(payloadBuf).digest('hex');
    const inputPath = path.join(dir, 'Báo cáo mật_2026.pdf');
    fs.writeFileSync(inputPath, payloadBuf);

    // Encrypt from disk path -> returns binary Uint8Array and omits unused vaultText
    const encRes = await actions.encryptFile({
      filePath: inputPath,
      recipientPubPem: bob.publicPemText,
      senderPrivPem: alice.privatePemText,
      senderPassword: 'Alice@2026!Pass',
    });
    assert.equal(encRes.ok, true);
    assert.ok(encRes.data.vaultBytes instanceof Uint8Array);
    assert.equal(Buffer.isBuffer(encRes.data.vaultBytes), false);
    assert.equal('vaultText' in encRes.data, false, 'encryptFile must not include unused vaultText');
    assert.equal(encRes.data.summary.original_filename, 'Báo cáo mật_2026.pdf');
    assert.equal(encRes.data.summary.plaintext_size, payloadBuf.length);
    assert.equal(encRes.data.summary.sha256_plaintext, expectedSha);
    assert.equal(encRes.data.suggestedVaultFilename, 'Báo cáo mật_2026.pdf.vault');

    // Decrypt directly from Uint8Array binary payload
    const decU8 = await actions.decryptVault({
      vaultBytes: encRes.data.vaultBytes,
      recipientPrivPem: bob.privatePemText,
      recipientPassword: 'Bob@2026!Password',
      senderPubPem: alice.publicPemText,
    });
    assert.equal(decU8.ok, true);
    assert.ok(decU8.data.plaintextBytes instanceof Uint8Array);
    assert.equal(Buffer.isBuffer(decU8.data.plaintextBytes), false);
    assert.equal(decU8.data.signature_valid, true);
    assert.equal(decU8.data.integrity_valid, true);
    assert.equal(decU8.data.filename, 'Báo cáo mật_2026.pdf');
    assert.equal(decU8.data.sha256_plaintext, expectedSha);
    assert.deepEqual(Buffer.from(decU8.data.plaintextBytes), payloadBuf);

    // Encrypt & decrypt directly from Uint8Array input
    const u8Sample = new Uint8Array([0, 1, 2, 127, 128, 254, 255]);
    const encU8 = await actions.encryptFile({
      fileBytes: u8Sample,
      fileName: 'binary_roundtrip.bin',
      recipientPubPem: bob.publicPemText,
      senderPrivPem: alice.privatePemText,
      senderPassword: 'Alice@2026!Pass',
    });
    assert.equal(encU8.ok, true);
    assert.ok(encU8.data.vaultBytes instanceof Uint8Array);
    const decU8Roundtrip = await actions.decryptVault({
      vaultBytes: encU8.data.vaultBytes,
      recipientPrivPem: bob.privatePemText,
      recipientPassword: 'Bob@2026!Password',
      senderPubPem: alice.publicPemText,
    });
    assert.equal(decU8Roundtrip.ok, true);
    assert.deepEqual(decU8Roundtrip.data.plaintextBytes, u8Sample);

    // Decrypt from Base64 input (backward compatibility)
    const decB64 = await actions.decryptVault({
      vaultBytesBase64: Buffer.from(encRes.data.vaultBytes).toString('base64'),
      recipientPrivPem: bob.privatePemText,
      recipientPassword: 'Bob@2026!Password',
      senderPubPem: alice.publicPemText,
    });
    assert.equal(decB64.ok, true);
    assert.deepEqual(Buffer.from(decB64.data.plaintextBytes), payloadBuf);

    // Decrypt from disk vaultPath
    const vaultPath = path.join(dir, 'sample.vault');
    fs.writeFileSync(vaultPath, encRes.data.vaultBytes);
    const decDisk = await actions.decryptVault({
      vaultPath,
      recipientPrivPem: bob.privatePemText,
      recipientPassword: 'Bob@2026!Password',
      senderPubPem: alice.publicPemText,
    });
    assert.equal(decDisk.ok, true);
    assert.equal(decDisk.data.sha256_plaintext, expectedSha);

    // Tamper returns Uint8Array and omits unused vaultText
    const tamperRes = await actions.tamperVault({
      vaultBytes: encRes.data.vaultBytes,
      mode: 'layer1',
      target: 'ciphertext',
    });
    assert.equal(tamperRes.ok, true);
    assert.ok(tamperRes.data.vaultBytes instanceof Uint8Array);
    assert.equal('vaultText' in tamperRes.data, false, 'tamperVault must not include unused vaultText');

    // Empty 0-byte file via Uint8Array(0) and Base64 ""
    const encEmptyU8 = await actions.encryptFile({
      fileBytes: new Uint8Array(0),
      fileName: 'tep_rong_u8.txt',
      recipientPubPem: bob.publicPemText,
      senderPrivPem: alice.privatePemText,
      senderPassword: 'Alice@2026!Pass',
    });
    assert.equal(encEmptyU8.ok, true);
    assert.equal(encEmptyU8.data.summary.plaintext_size, 0);

    const decEmptyU8 = await actions.decryptVault({
      vaultBytes: encEmptyU8.data.vaultBytes,
      recipientPrivPem: bob.privatePemText,
      recipientPassword: 'Bob@2026!Password',
      senderPubPem: alice.publicPemText,
    });
    assert.equal(decEmptyU8.ok, true);
    assert.equal(decEmptyU8.data.plaintextSize, 0);
    assert.ok(decEmptyU8.data.plaintextBytes instanceof Uint8Array);
    assert.equal(decEmptyU8.data.plaintextBytes.byteLength, 0);

    const encEmptyB64 = await actions.encryptFile({
      fileBytesBase64: '',
      fileName: 'tep_rong.txt',
      recipientPubPem: bob.publicPemText,
      senderPrivPem: alice.privatePemText,
      senderPassword: 'Alice@2026!Pass',
    });
    assert.equal(encEmptyB64.ok, true);
    assert.equal(encEmptyB64.data.summary.plaintext_size, 0);
  });

  it('maps all 5 VaultError subclasses, Step-2/Step-3/Step-4 WrongKeyError attribution, and ValidationError cleanly', async () => {
    const sampleBuf = Buffer.from('Tài liệu kiểm thử 5 lớp ngoại lệ PTIT', 'utf8');
    const encRes = await actions.encryptFile({
      fileBytes: new Uint8Array(sampleBuf),
      fileName: 'kiem_thu.txt',
      recipientPubPem: bob.publicPemText,
      senderPrivPem: alice.privatePemText,
      senderPassword: 'Alice@2026!Pass',
    });
    assert.equal(encRes.ok, true);
    const validVaultBytes = encRes.data.vaultBytes;

    // 1. InvalidPasswordError (Step 3)
    const wrongPw = await actions.decryptVault({
      vaultBytes: validVaultBytes,
      recipientPrivPem: bob.privatePemText,
      recipientPassword: 'WRONG-PASSWORD',
      senderPubPem: alice.publicPemText,
    });
    assertNoStackLeak(wrongPw);
    assert.equal(wrongPw.errorCode, 'InvalidPasswordError');
    assert.equal(wrongPw.failedStep, 3);

    // 2a. WrongKeyError Step 2 (invalid sender public key)
    const badSenderPub = await actions.decryptVault({
      vaultBytes: validVaultBytes,
      recipientPrivPem: bob.privatePemText,
      recipientPassword: 'Bob@2026!Password',
      senderPubPem: 'NOT-A-PUBLIC-KEY',
    });
    assertNoStackLeak(badSenderPub);
    assert.equal(badSenderPub.errorCode, 'WrongKeyError');
    assert.equal(badSenderPub.failedStep, 2);

    // 2b. WrongKeyError Step 3 (malformed PBES2 / EncryptedPrivateKeyInfo whose message does NOT mention "khóa riêng")
    const malformedEpkiDer = Buffer.from([0x30, 0x03, 0x02, 0x01, 0x00]); // SEQUENCE { INTEGER 0 }
    const malformedEpkiPem =
      `-----BEGIN ENCRYPTED PRIVATE KEY-----\n${malformedEpkiDer.toString('base64')}\n-----END ENCRYPTED PRIVATE KEY-----\n`;
    const malformedPrivRes = await actions.decryptVault({
      vaultBytes: validVaultBytes,
      recipientPrivPem: malformedEpkiPem,
      recipientPassword: 'Bob@2026!Password',
      senderPubPem: alice.publicPemText,
    });
    assertNoStackLeak(malformedPrivRes);
    assert.equal(malformedPrivRes.errorCode, 'WrongKeyError');
    assert.equal(malformedPrivRes.failedStep, 3);

    // Direct attribution assertions for Step 2, Step 3 (PBES2/EPKI), and Step 4 (session key unwrap)
    assert.equal(inferDecryptFailedStep(new WrongKeyError('Tệp khóa công khai PEM không hợp lệ.')), 2);
    assert.equal(inferDecryptFailedStep(new WrongKeyError('Tham số PBES2 không hợp lệ.')), 3);
    assert.equal(inferDecryptFailedStep(new WrongKeyError('Cấu trúc EncryptedPrivateKeyInfo không hợp lệ.')), 3);
    assert.equal(
      inferDecryptFailedStep(new WrongKeyError('Không thể giải mã khóa phiên: sai khóa riêng người nhận.')),
      4
    );

    // 2c. WrongKeyError Step 4 (Eve tries to unwrap Bob's session key)
    const wrongKey = await actions.decryptVault({
      vaultBytes: validVaultBytes,
      recipientPrivPem: eve.privatePemText,
      recipientPassword: 'Eve@2026!Password',
      senderPubPem: alice.publicPemText,
    });
    assertNoStackLeak(wrongKey);
    assert.equal(wrongKey.errorCode, 'WrongKeyError');
    assert.equal(wrongKey.failedStep, 4);

    // 3. InvalidSignatureError (Layer 1 tamper on ciphertext & signature — fails BEFORE Step 3!)
    const tamperL1Ct = await actions.tamperVault({
      vaultBytes: validVaultBytes,
      mode: 'layer1',
      target: 'ciphertext',
    });
    assert.equal(tamperL1Ct.ok, true);
    assert.equal(tamperL1Ct.data.expectedErrorCode, 'InvalidSignatureError');

    const decL1Ct = await actions.decryptVault({
      vaultBytes: tamperL1Ct.data.vaultBytes,
      recipientPrivPem: bob.privatePemText,
      recipientPassword: 'EVEN-WRONG-BOB-PASSWORD',
      senderPubPem: alice.publicPemText,
    });
    assertNoStackLeak(decL1Ct);
    assert.equal(decL1Ct.errorCode, 'InvalidSignatureError');
    assert.equal(decL1Ct.failedStep, 2);

    const tamperL1Sig = await actions.tamperVault({
      vaultBytes: validVaultBytes,
      mode: 'layer1',
      target: 'signature',
    });
    assert.equal(tamperL1Sig.ok, true);
    const decL1Sig = await actions.decryptVault({
      vaultBytes: tamperL1Sig.data.vaultBytes,
      recipientPrivPem: bob.privatePemText,
      recipientPassword: 'Bob@2026!Password',
      senderPubPem: alice.publicPemText,
    });
    assertNoStackLeak(decL1Sig);
    assert.equal(decL1Sig.errorCode, 'InvalidSignatureError');
    assert.equal(decL1Sig.failedStep, 2);

    // 4. IntegrityError (Layer 2 tamper on ciphertext AND on AAD filename, re-signed by Alice)
    const tamperL2Ct = await actions.tamperVault({
      vaultBytes: validVaultBytes,
      mode: 'layer2',
      target: 'ciphertext',
      senderPrivPem: alice.privatePemText,
      senderPassword: 'Alice@2026!Pass',
    });
    assert.equal(tamperL2Ct.ok, true);
    assert.equal(tamperL2Ct.data.expectedErrorCode, 'IntegrityError');

    const decL2Ct = await actions.decryptVault({
      vaultBytes: tamperL2Ct.data.vaultBytes,
      recipientPrivPem: bob.privatePemText,
      recipientPassword: 'Bob@2026!Password',
      senderPubPem: alice.publicPemText,
    });
    assertNoStackLeak(decL2Ct);
    assert.equal(decL2Ct.errorCode, 'IntegrityError');
    assert.equal(decL2Ct.failedStep, 5);

    const tamperL2Aad = await actions.tamperVault({
      vaultBytes: validVaultBytes,
      mode: 'layer2',
      target: 'aad',
      senderPrivPem: alice.privatePemText,
      senderPassword: 'Alice@2026!Pass',
      newFilename: 'hop_dong_gia_mao.pdf',
    });
    assert.equal(tamperL2Aad.ok, true);
    const decL2Aad = await actions.decryptVault({
      vaultBytes: tamperL2Aad.data.vaultBytes,
      recipientPrivPem: bob.privatePemText,
      recipientPassword: 'Bob@2026!Password',
      senderPubPem: alice.publicPemText,
    });
    assertNoStackLeak(decL2Aad);
    assert.equal(decL2Aad.errorCode, 'IntegrityError');
    assert.equal(decL2Aad.failedStep, 5);

    // 5. MalformedVaultError (corrupted JSON)
    const malformed = await actions.decryptVault({
      vaultBytes: new Uint8Array(Buffer.from('{not valid json', 'utf8')),
      recipientPrivPem: bob.privatePemText,
      recipientPassword: 'Bob@2026!Password',
      senderPubPem: alice.publicPemText,
    });
    assertNoStackLeak(malformed);
    assert.equal(malformed.errorCode, 'MalformedVaultError');
    assert.equal(malformed.failedStep, 1);

    // 6. ValidationError (missing payload / missing file)
    const missingPayload = await actions.encryptFile({
      recipientPubPem: bob.publicPemText,
      senderPrivPem: alice.privatePemText,
      senderPassword: 'Alice@2026!Pass',
    });
    assertNoStackLeak(missingPayload);
    assert.equal(missingPayload.errorCode, 'ValidationError');

    const missingFile = await actions.decryptVault({
      vaultPath: '/nonexistent/path/to/missing.vault',
      recipientPrivPem: bob.privatePemText,
      recipientPassword: 'Bob@2026!Password',
      senderPubPem: alice.publicPemText,
    });
    assertNoStackLeak(missingFile);
    assert.equal(missingFile.errorCode, 'ValidationError');
  });

  it('enforces maxFileBytes RAM guard and maps ERR_STRING_TOO_LONG cleanly to FileTooLargeError', async () => {
    const dir = makeTempDir();
    const guarded = createIpcActions({ maxFileBytes: 1024 });

    // Small file (100 bytes) STILL succeeds even though RSA-2048 PEM keys are ~1.8 KB
    const smallRes = await guarded.encryptFile({
      fileBytes: new Uint8Array(100).fill(0x41),
      fileName: 'small.bin',
      recipientPubPem: bob.publicPemText,
      senderPrivPem: alice.privatePemText,
      senderPassword: 'Alice@2026!Pass',
    });
    assert.equal(smallRes.ok, true);

    // Oversized Uint8Array payload (> 1024 bytes) rejected cleanly with FileTooLargeError
    const bigU8 = new Uint8Array(2048).fill(0x42);
    const encBigU8 = await guarded.encryptFile({
      fileBytes: bigU8,
      fileName: 'big.bin',
      recipientPubPem: bob.publicPemText,
      senderPrivPem: alice.privatePemText,
      senderPassword: 'Alice@2026!Pass',
    });
    assertNoStackLeak(encBigU8);
    assert.equal(encBigU8.errorCode, 'FileTooLargeError');
    assert.match(encBigU8.messageVi, /RAM|vượt quá/i);

    // Oversized Base64 payload (> 1024 bytes) rejected cleanly with FileTooLargeError
    const bigB64 = Buffer.alloc(2048, 0x42).toString('base64');
    const decBigB64 = await guarded.decryptVault({
      vaultBytesBase64: bigB64,
      recipientPrivPem: bob.privatePemText,
      recipientPassword: 'Bob@2026!Password',
      senderPubPem: alice.publicPemText,
    });
    assertNoStackLeak(decBigB64);
    assert.equal(decBigB64.errorCode, 'FileTooLargeError');

    // Oversized disk file (> 1024 bytes) rejected via fs.statSync BEFORE read
    const bigFilePath = path.join(dir, 'oversized.bin');
    fs.writeFileSync(bigFilePath, Buffer.alloc(2048, 0x43));

    const encBigDisk = await guarded.encryptFile({
      filePath: bigFilePath,
      recipientPubPem: bob.publicPemText,
      senderPrivPem: alice.privatePemText,
      senderPassword: 'Alice@2026!Pass',
    });
    assertNoStackLeak(encBigDisk);
    assert.equal(encBigDisk.errorCode, 'FileTooLargeError');

    const decBigDisk = await guarded.decryptVault({
      vaultPath: bigFilePath,
      recipientPrivPem: bob.privatePemText,
      recipientPassword: 'Bob@2026!Password',
      senderPubPem: alice.publicPemText,
    });
    assertNoStackLeak(decBigDisk);
    assert.equal(decBigDisk.errorCode, 'FileTooLargeError');

    const tamperBigDisk = await guarded.tamperVault({
      vaultPath: bigFilePath,
      mode: 'layer1',
      target: 'ciphertext',
    });
    assertNoStackLeak(tamperBigDisk);
    assert.equal(tamperBigDisk.errorCode, 'FileTooLargeError');

    // Defense-in-depth: V8 ERR_STRING_TOO_LONG RangeError maps to FileTooLargeError with Vietnamese message
    const v8StrErr = new RangeError('Cannot create a string longer than 0x1fffffe8 characters');
    v8StrErr.code = 'ERR_STRING_TOO_LONG';
    const mapped = formatVaultErrorVi(v8StrErr);
    assert.equal(mapped.errorCode, 'FileTooLargeError');
    assert.match(mapped.messageVi, /vượt quá giới hạn/i);
    assert.ok(!mapped.messageVi.includes('Cannot create a string'));
    assert.ok(!mapped.messageVi.includes('0x1fffffe8'));
  });

  it('sanitizes Windows-illegal filename characters and reserved device names for dialog:saveFile defaultPath', () => {
    assert.equal(sanitizeWindowsFilename('report:2026<final>?.pdf'), 'report_2026_final__.pdf');
    assert.equal(sanitizeWindowsFilename('a/b\\c*d|e"f.txt'), 'a_b_c_d_e_f.txt');
    assert.equal(sanitizeWindowsFilename('CON'), '_CON');
    assert.equal(sanitizeWindowsFilename('con.txt'), '_con.txt');
    assert.equal(sanitizeWindowsFilename('PRN.vault'), '_PRN.vault');
    assert.equal(sanitizeWindowsFilename('aux.tar.gz'), '_aux.tar.gz');
    assert.equal(sanitizeWindowsFilename('NUL'), '_NUL');
    assert.equal(sanitizeWindowsFilename('COM1.pdf'), '_COM1.pdf');
    assert.equal(sanitizeWindowsFilename('lpt9.docx'), '_lpt9.docx');
    assert.equal(sanitizeWindowsFilename('Báo cáo mật_2026.pdf'), 'Báo cáo mật_2026.pdf');
    assert.equal(sanitizeWindowsFilename('trailing...   '), 'trailing');
    assert.equal(sanitizeWindowsFilename('...'), 'tep_luu.bin');

    assert.equal(sanitizeWindowsFilename('CON .txt'), '_CON .txt');
    assert.equal(sanitizeSaveDefaultPath(''), undefined);
    assert.equal(sanitizeSaveDefaultPath('COM9.vault'), '_COM9.vault');
    assert.equal(sanitizeSaveDefaultPath('/tmp/NUL.txt'), path.join('/tmp', '_NUL.txt'));
    assert.equal(sanitizeSaveDefaultPath('/tmp/bad:file?.txt'), path.join('/tmp', 'bad_file_.txt'));
  });

  it('runAvalanche and worker-backed getBenchmark return accurate TV3 and TV2 results and stream progress events', async () => {
    const avRes = await actions.runAvalanche({
      textA: 'An toan thong tin 2026',
      textB: 'An toan thong tin 2027',
      strictOneChar: true,
    });
    assert.equal(avRes.ok, true);
    assert.equal(avRes.data.diff_bits, 140);
    assert.equal(avRes.data.total_bits, 256);
    assert.equal(avRes.data.percent_vi, '54,69%');
    assert.equal(avRes.data.bit_xor_matrix.length, 256);

    const avBad = await actions.runAvalanche({
      textA: 'An toan thong tin 2026',
      textB: 'An toan thong tin 2026',
      strictOneChar: true,
    });
    assertNoStackLeak(avBad);
    assert.equal(avBad.errorCode, 'ValidationError');

    // Load saved repo benchmark_results.json
    const benchSaved = await actions.getBenchmark({ runLive: false });
    assert.equal(benchSaved.ok, true);
    assert.equal(benchSaved.data.source, 'saved');
    assert.ok(benchSaved.data.benchmark !== null);
    assert.ok(Array.isArray(benchSaved.data.benchmark.file_benchmarks));
    assert.ok(Array.isArray(benchSaved.data.benchmark.hybrid_comparison_190b));

    // Empty saved path returns source: 'empty' safely
    const emptyBenchActions = createIpcActions({ benchmarkPaths: ['/nonexistent/benchmark.json'] });
    const benchEmpty = await emptyBenchActions.getBenchmark({ runLive: false });
    assert.equal(benchEmpty.ok, true);
    assert.equal(benchEmpty.data.source, 'empty');
    assert.equal(benchEmpty.data.benchmark, null);
    assert.equal(typeof benchEmpty.data.currentEnvironment.cpu, 'string');

    // Worker-backed live benchmark streams progress events cleanly without blocking event loop
    const progressEvents = [];
    const benchLive = await actions.getBenchmark({
      runLive: true,
      preset: 'quick',
      sizesMb: [0.1],
      runsPerCase: 1,
      runsPerCase190b: 5,
      onProgress: (evt) => progressEvents.push(evt),
    });
    assert.equal(benchLive.ok, true);
    assert.equal(benchLive.data.source, 'live');
    assert.equal(benchLive.data.preset, 'quick');
    assert.equal(validateBenchmarkSchema(benchLive.data.benchmark), true);
    assert.equal(benchLive.data.benchmark.file_benchmarks.length, 4);
    assert.equal(benchLive.data.benchmark.hybrid_comparison_190b.length, 2);
    assert.equal(progressEvents.length, 6);
    assert.deepEqual(
      progressEvents.map((e) => e.step),
      [1, 2, 3, 4, 5, 6]
    );
    assert.ok(progressEvents.every((e) => e.totalSteps === 6));
    assert.equal(progressEvents[0].phase, 'symmetric');
    assert.equal(progressEvents[5].phase, 'hybrid_190b');

    // Invalid live preset fails cleanly with ValidationError
    const badPreset = await actions.getBenchmark({ runLive: true, preset: 'ultra_invalid' });
    assertNoStackLeak(badPreset);
    assert.equal(badPreset.errorCode, 'ValidationError');
  });

  it('runSelfTest executes full end-to-end verification (including worker benchmark) and returns allPassed === true', async () => {
    const selfTest = await actions.runSelfTest();
    assert.equal(selfTest.ok, true);
    assert.equal(selfTest.data.allPassed, true);
    assert.equal(selfTest.data.platform, process.platform);
    assert.equal(selfTest.data.arch, process.arch);
    assert.equal(selfTest.data.nodeVersion, process.version);
    assert.ok(Array.isArray(selfTest.data.checks) && selfTest.data.checks.length >= 10);
    for (const check of selfTest.data.checks) {
      assert.equal(check.passed, true, `Self-test check '${check.id}' failed: ${check.detail}`);
    }
  });
});
