'use strict';

const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { createIpcActions } = require('../src/main/ipcHandlers.js');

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

  after(() => {
    for (const dir of tempDirs) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  const repoBenchmarkPath = path.resolve(__dirname, '../../benchmark/benchmark_results.json');
  const actions = createIpcActions({ benchmarkPaths: [repoBenchmarkPath] });

  let alice;
  let bob;
  let eve;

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

    const aliceRes = await actions.generateKeypair({
      ownerName: 'Alice Nguyễn',
      password: 'Alice@2026!Pass',
      keySize: 2048,
    });
    assert.equal(aliceRes.ok, true);
    assert.equal(aliceRes.data.ownerSlug, 'alice_nguyen');
    assert.equal(aliceRes.data.privateFilename, 'alice_nguyen_private.pem');
    assert.equal(aliceRes.data.publicFilename, 'alice_nguyen_public.pem');
    assert.match(aliceRes.data.fingerprint.sha256_hex, /^[0-9a-f]{64}$/);
    assert.equal(aliceRes.data.fingerprint.key_size, 2048);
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

  it('encryptFile and decryptVault support both disk paths and Base64 payloads (including Vietnamese & 0-byte files)', async () => {
    const dir = makeTempDir();
    const payloadBuf = Buffer.from('Nội dung mật báo cáo PTIT CSAT 2026 — \x00\x01\xff', 'utf8');
    const expectedSha = crypto.createHash('sha256').update(payloadBuf).digest('hex');
    const inputPath = path.join(dir, 'Báo cáo mật_2026.pdf');
    fs.writeFileSync(inputPath, payloadBuf);

    // Encrypt from disk path
    const encRes = await actions.encryptFile({
      filePath: inputPath,
      recipientPubPem: bob.publicPemText,
      senderPrivPem: alice.privatePemText,
      senderPassword: 'Alice@2026!Pass',
    });
    assert.equal(encRes.ok, true);
    assert.equal(encRes.data.summary.original_filename, 'Báo cáo mật_2026.pdf');
    assert.equal(encRes.data.summary.plaintext_size, payloadBuf.length);
    assert.equal(encRes.data.summary.sha256_plaintext, expectedSha);
    assert.equal(encRes.data.suggestedVaultFilename, 'Báo cáo mật_2026.pdf.vault');

    // Decrypt from Base64 payload
    const decB64 = await actions.decryptVault({
      vaultBytesBase64: encRes.data.vaultBytesBase64,
      recipientPrivPem: bob.privatePemText,
      recipientPassword: 'Bob@2026!Password',
      senderPubPem: alice.publicPemText,
    });
    assert.equal(decB64.ok, true);
    assert.equal(decB64.data.signature_valid, true);
    assert.equal(decB64.data.integrity_valid, true);
    assert.equal(decB64.data.filename, 'Báo cáo mật_2026.pdf');
    assert.equal(decB64.data.sha256_plaintext, expectedSha);
    assert.deepEqual(Buffer.from(decB64.data.plaintextBytesBase64, 'base64'), payloadBuf);

    // Decrypt from disk vaultPath
    const vaultPath = path.join(dir, 'sample.vault');
    fs.writeFileSync(vaultPath, Buffer.from(encRes.data.vaultBytesBase64, 'base64'));
    const decDisk = await actions.decryptVault({
      vaultPath,
      recipientPrivPem: bob.privatePemText,
      recipientPassword: 'Bob@2026!Password',
      senderPubPem: alice.publicPemText,
    });
    assert.equal(decDisk.ok, true);
    assert.equal(decDisk.data.sha256_plaintext, expectedSha);

    // Empty 0-byte file via Base64 ""
    const encEmpty = await actions.encryptFile({
      fileBytesBase64: '',
      fileName: 'tep_rong.txt',
      recipientPubPem: bob.publicPemText,
      senderPrivPem: alice.privatePemText,
      senderPassword: 'Alice@2026!Pass',
    });
    assert.equal(encEmpty.ok, true);
    assert.equal(encEmpty.data.summary.plaintext_size, 0);

    const decEmpty = await actions.decryptVault({
      vaultBytesBase64: encEmpty.data.vaultBytesBase64,
      recipientPrivPem: bob.privatePemText,
      recipientPassword: 'Bob@2026!Password',
      senderPubPem: alice.publicPemText,
    });
    assert.equal(decEmpty.ok, true);
    assert.equal(decEmpty.data.plaintextSize, 0);
    assert.equal(decEmpty.data.plaintextBytesBase64, '');
  });

  it('maps all 5 VaultError subclasses and ValidationError cleanly without uncaught rejections', async () => {
    const sampleBuf = Buffer.from('Tài liệu kiểm thử 5 lớp ngoại lệ PTIT', 'utf8');
    const encRes = await actions.encryptFile({
      fileBytesBase64: sampleBuf.toString('base64'),
      fileName: 'kiem_thu.txt',
      recipientPubPem: bob.publicPemText,
      senderPrivPem: alice.privatePemText,
      senderPassword: 'Alice@2026!Pass',
    });
    assert.equal(encRes.ok, true);
    const validVaultB64 = encRes.data.vaultBytesBase64;

    // 1. InvalidPasswordError (on decrypt)
    const wrongPw = await actions.decryptVault({
      vaultBytesBase64: validVaultB64,
      recipientPrivPem: bob.privatePemText,
      recipientPassword: 'WRONG-PASSWORD',
      senderPubPem: alice.publicPemText,
    });
    assertNoStackLeak(wrongPw);
    assert.equal(wrongPw.errorCode, 'InvalidPasswordError');
    assert.equal(wrongPw.failedStep, 3);

    // 2. WrongKeyError (Eve tries to unwrap Bob's session key)
    const wrongKey = await actions.decryptVault({
      vaultBytesBase64: validVaultB64,
      recipientPrivPem: eve.privatePemText,
      recipientPassword: 'Eve@2026!Password',
      senderPubPem: alice.publicPemText,
    });
    assertNoStackLeak(wrongKey);
    assert.equal(wrongKey.errorCode, 'WrongKeyError');
    assert.equal(wrongKey.failedStep, 4);

    // 3. InvalidSignatureError (Layer 1 tamper on ciphertext & signature — fails BEFORE Step 3!)
    const tamperL1Ct = await actions.tamperVault({
      vaultBytesBase64: validVaultB64,
      mode: 'layer1',
      target: 'ciphertext',
    });
    assert.equal(tamperL1Ct.ok, true);
    assert.equal(tamperL1Ct.data.expectedErrorCode, 'InvalidSignatureError');

    const decL1Ct = await actions.decryptVault({
      vaultBytesBase64: tamperL1Ct.data.vaultBytesBase64,
      recipientPrivPem: bob.privatePemText,
      recipientPassword: 'EVEN-WRONG-BOB-PASSWORD',
      senderPubPem: alice.publicPemText,
    });
    assertNoStackLeak(decL1Ct);
    assert.equal(decL1Ct.errorCode, 'InvalidSignatureError');
    assert.equal(decL1Ct.failedStep, 2);

    const tamperL1Sig = await actions.tamperVault({
      vaultBytesBase64: validVaultB64,
      mode: 'layer1',
      target: 'signature',
    });
    assert.equal(tamperL1Sig.ok, true);
    const decL1Sig = await actions.decryptVault({
      vaultBytesBase64: tamperL1Sig.data.vaultBytesBase64,
      recipientPrivPem: bob.privatePemText,
      recipientPassword: 'Bob@2026!Password',
      senderPubPem: alice.publicPemText,
    });
    assertNoStackLeak(decL1Sig);
    assert.equal(decL1Sig.errorCode, 'InvalidSignatureError');
    assert.equal(decL1Sig.failedStep, 2);

    // 4. IntegrityError (Layer 2 tamper on ciphertext AND on AAD filename, re-signed by Alice)
    const tamperL2Ct = await actions.tamperVault({
      vaultBytesBase64: validVaultB64,
      mode: 'layer2',
      target: 'ciphertext',
      senderPrivPem: alice.privatePemText,
      senderPassword: 'Alice@2026!Pass',
    });
    assert.equal(tamperL2Ct.ok, true);
    assert.equal(tamperL2Ct.data.expectedErrorCode, 'IntegrityError');

    const decL2Ct = await actions.decryptVault({
      vaultBytesBase64: tamperL2Ct.data.vaultBytesBase64,
      recipientPrivPem: bob.privatePemText,
      recipientPassword: 'Bob@2026!Password',
      senderPubPem: alice.publicPemText,
    });
    assertNoStackLeak(decL2Ct);
    assert.equal(decL2Ct.errorCode, 'IntegrityError');
    assert.equal(decL2Ct.failedStep, 5);

    const tamperL2Aad = await actions.tamperVault({
      vaultBytesBase64: validVaultB64,
      mode: 'layer2',
      target: 'aad',
      senderPrivPem: alice.privatePemText,
      senderPassword: 'Alice@2026!Pass',
      newFilename: 'hop_dong_gia_mao.pdf',
    });
    assert.equal(tamperL2Aad.ok, true);
    const decL2Aad = await actions.decryptVault({
      vaultBytesBase64: tamperL2Aad.data.vaultBytesBase64,
      recipientPrivPem: bob.privatePemText,
      recipientPassword: 'Bob@2026!Password',
      senderPubPem: alice.publicPemText,
    });
    assertNoStackLeak(decL2Aad);
    assert.equal(decL2Aad.errorCode, 'IntegrityError');
    assert.equal(decL2Aad.failedStep, 5);

    // 5. MalformedVaultError (corrupted JSON)
    const malformed = await actions.decryptVault({
      vaultBytesBase64: Buffer.from('{not valid json', 'utf8').toString('base64'),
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

  it('enforces maxFileBytes RAM guard BEFORE reading disk files or decoding Base64 payloads', async () => {
    const dir = makeTempDir();
    const guarded = createIpcActions({ maxFileBytes: 1024 });

    // Small file (100 bytes) STILL succeeds even though RSA-2048 PEM keys are ~1.8 KB
    const smallRes = await guarded.encryptFile({
      fileBytesBase64: Buffer.alloc(100, 0x41).toString('base64'),
      fileName: 'small.bin',
      recipientPubPem: bob.publicPemText,
      senderPrivPem: alice.privatePemText,
      senderPassword: 'Alice@2026!Pass',
    });
    assert.equal(smallRes.ok, true);

    // Oversized Base64 payload (> 1024 bytes) rejected cleanly with FileTooLargeError
    const bigB64 = Buffer.alloc(2048, 0x42).toString('base64');
    const encBigB64 = await guarded.encryptFile({
      fileBytesBase64: bigB64,
      fileName: 'big.bin',
      recipientPubPem: bob.publicPemText,
      senderPrivPem: alice.privatePemText,
      senderPassword: 'Alice@2026!Pass',
    });
    assertNoStackLeak(encBigB64);
    assert.equal(encBigB64.errorCode, 'FileTooLargeError');
    assert.match(encBigB64.messageVi, /RAM|vượt quá/i);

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
  });

  it('runAvalanche and getBenchmark return accurate TV3 and TV2 results', async () => {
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

    // Invalid live preset fails cleanly with ValidationError
    const badPreset = await actions.getBenchmark({ runLive: true, preset: 'ultra_invalid' });
    assertNoStackLeak(badPreset);
    assert.equal(badPreset.errorCode, 'ValidationError');
  });

  it('runSelfTest executes full end-to-end verification and returns allPassed === true', async () => {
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
