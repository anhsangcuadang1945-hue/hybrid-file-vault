'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const DESKTOP_DIR = path.resolve(__dirname, '..');
const REPO_ROOT = path.resolve(DESKTOP_DIR, '..');
const RELEASE_DIR = path.join(DESKTOP_DIR, 'release');
const WIN_APP_DIR = path.join(RELEASE_DIR, 'HybridFileVault-win32-x64');
const WIN_EXE_PATH = path.join(WIN_APP_DIR, 'HybridFileVault.exe');
const WIN_PORTABLE_ZIP = path.join(RELEASE_DIR, 'HybridFileVault-win32-x64-portable.zip');
const LINUX_APP_DIR = path.join(RELEASE_DIR, 'HybridFileVault-linux-x64');
const LINUX_BIN_PATH = path.join(LINUX_APP_DIR, 'HybridFileVault');
const WORKFLOW_PATH = path.join(REPO_ROOT, '.github', 'workflows', 'build-windows.yml');
const DEFAULT_BENCHMARK_SRC = path.join(
  DESKTOP_DIR,
  'src',
  'main',
  'crypto',
  'default_benchmark_results.json'
);

function inspectPeHeaders(exePath) {
  const fd = fs.openSync(exePath, 'r');
  try {
    const dosHeader = Buffer.alloc(64);
    const dosBytes = fs.readSync(fd, dosHeader, 0, 64, 0);
    assert.equal(dosBytes, 64, 'DOS header must be at least 64 bytes');

    const dosMagic = dosHeader.readUInt16LE(0);
    const peOffset = dosHeader.readUInt32LE(0x3c);

    const peHeader = Buffer.alloc(26);
    const peBytes = fs.readSync(fd, peHeader, 0, 26, peOffset);
    assert.equal(peBytes, 26, 'PE header bytes must be readable at e_lfanew');

    const peSignature = peHeader.readUInt32LE(0);
    const machine = peHeader.readUInt16LE(4);
    const optionalMagic = peHeader.readUInt16LE(24);

    return { dosMagic, peOffset, peSignature, machine, optionalMagic };
  } finally {
    fs.closeSync(fd);
  }
}

function readZipCentralDirectoryNames(zipPath) {
  const stat = fs.statSync(zipPath);
  const tailLen = Math.min(stat.size, 65557);
  const fd = fs.openSync(zipPath, 'r');
  try {
    const head = Buffer.alloc(4);
    fs.readSync(fd, head, 0, 4, 0);
    assert.equal(head.toString('binary'), 'PK\x03\x04', 'ZIP must start with local file header PK\\x03\\x04');

    const tail = Buffer.alloc(tailLen);
    fs.readSync(fd, tail, 0, tailLen, stat.size - tailLen);

    let eocdPos = -1;
    for (let i = tailLen - 22; i >= 0; i -= 1) {
      if (
        tail[i] === 0x50 &&
        tail[i + 1] === 0x4b &&
        tail[i + 2] === 0x05 &&
        tail[i + 3] === 0x06
      ) {
        eocdPos = i;
        break;
      }
    }
    assert.notEqual(eocdPos, -1, 'ZIP End of Central Directory (EOCD) signature not found');

    const cdSize = tail.readUInt32LE(eocdPos + 12);
    const cdOffset = tail.readUInt32LE(eocdPos + 16);
    assert.ok(cdSize > 0, 'ZIP Central Directory size must be positive');

    const cdBuf = Buffer.alloc(cdSize);
    fs.readSync(fd, cdBuf, 0, cdSize, cdOffset);

    const names = [];
    let offset = 0;
    while (offset + 46 <= cdBuf.length) {
      assert.equal(cdBuf.readUInt32LE(offset), 0x02014b50, 'Central Directory entry signature mismatch');
      const nameLen = cdBuf.readUInt16LE(offset + 28);
      const extraLen = cdBuf.readUInt16LE(offset + 30);
      const commentLen = cdBuf.readUInt16LE(offset + 32);
      const name = cdBuf.subarray(offset + 46, offset + 46 + nameLen).toString('utf8');
      names.push(name);
      offset += 46 + nameLen + extraLen + commentLen;
    }
    return names;
  } finally {
    fs.closeSync(fd);
  }
}

test('Windows x64 HybridFileVault.exe exists with valid DOS MZ + PE32+ AMD64 (0x8664) headers', () => {
  assert.ok(fs.existsSync(WIN_EXE_PATH), `Missing Windows executable: ${WIN_EXE_PATH}`);
  const stat = fs.statSync(WIN_EXE_PATH);
  assert.ok(stat.size > 50 * 1024 * 1024, `Unexpectedly small HybridFileVault.exe: ${stat.size} bytes`);

  const headers = inspectPeHeaders(WIN_EXE_PATH);
  assert.equal(headers.dosMagic, 0x5a4d, 'Expected DOS MZ magic 0x5A4D');
  assert.equal(headers.peSignature, 0x00004550, 'Expected PE\\0\\0 signature 0x00004550');
  assert.equal(headers.machine, 0x8664, 'Expected IMAGE_FILE_MACHINE_AMD64 (0x8664)');
  assert.equal(headers.optionalMagic, 0x020b, 'Expected PE32+ 64-bit optional header (0x020B)');
});

test('Packaged Windows app contains unpackaged main.js, worker, bundled benchmark_results.json, and excludes dev dirs', () => {
  const appDir = path.join(WIN_APP_DIR, 'resources', 'app');
  const mainJsPath = path.join(appDir, 'src', 'main', 'main.js');
  const workerPath = path.join(appDir, 'src', 'main', 'benchmarkWorker.js');
  const rootBenchPath = path.join(appDir, 'benchmark_results.json');
  const defaultBenchPath = path.join(appDir, 'src', 'main', 'crypto', 'default_benchmark_results.json');

  assert.ok(fs.existsSync(mainJsPath), `Missing packaged main.js (asar must be false): ${mainJsPath}`);
  assert.ok(fs.existsSync(workerPath), `Missing packaged benchmarkWorker.js: ${workerPath}`);
  assert.ok(fs.existsSync(rootBenchPath), `Missing bundled benchmark_results.json: ${rootBenchPath}`);
  assert.ok(fs.existsSync(defaultBenchPath), `Missing bundled default_benchmark_results.json: ${defaultBenchPath}`);
  assert.ok(fs.existsSync(DEFAULT_BENCHMARK_SRC), `Missing tracked source default_benchmark_results.json: ${DEFAULT_BENCHMARK_SRC}`);

  assert.equal(fs.existsSync(path.join(appDir, 'test')), false, 'Packaged app must exclude test/ directory');
  assert.equal(fs.existsSync(path.join(appDir, 'release')), false, 'Packaged app must exclude release/ directory');
  assert.equal(fs.existsSync(path.join(appDir, 'scripts')), false, 'Packaged app must exclude scripts/ directory');

  const parsed = JSON.parse(fs.readFileSync(rootBenchPath, 'utf8'));
  assert.equal(parsed.file_benchmarks.length, 12, 'Bundled benchmark_results.json must have 12 file benchmark rows');
  assert.equal(parsed.hybrid_comparison_190b.length, 2, 'Bundled benchmark_results.json must have 2 hybrid 190B rows');
});

test('Portable Windows x64 ZIP archive exists and packages HybridFileVault-win32-x64/HybridFileVault.exe', () => {
  assert.ok(fs.existsSync(WIN_PORTABLE_ZIP), `Missing portable zip: ${WIN_PORTABLE_ZIP}`);
  const stat = fs.statSync(WIN_PORTABLE_ZIP);
  assert.ok(stat.size > 30 * 1024 * 1024, `Portable zip is unexpectedly small: ${stat.size} bytes`);

  const entries = readZipCentralDirectoryNames(WIN_PORTABLE_ZIP);
  assert.ok(
    entries.includes('HybridFileVault-win32-x64/HybridFileVault.exe'),
    'Portable zip must contain HybridFileVault-win32-x64/HybridFileVault.exe'
  );
  assert.ok(
    entries.includes('HybridFileVault-win32-x64/resources/app/benchmark_results.json'),
    'Portable zip must contain bundled benchmark_results.json'
  );
  assert.ok(
    entries.includes('HybridFileVault-win32-x64/resources/app/src/main/main.js'),
    'Portable zip must contain unpackaged main.js'
  );
});

test('GitHub Actions workflow build-windows.yml configures windows-latest build, pytest, npm test, and blocking Start-Process self-test', () => {
  assert.ok(fs.existsSync(WORKFLOW_PATH), `Missing CI workflow file: ${WORKFLOW_PATH}`);
  const yaml = fs.readFileSync(WORKFLOW_PATH, 'utf8');
  assert.match(yaml, /runs-on:\s*windows-latest/, 'Workflow must target windows-latest runner');
  assert.match(yaml, /pytest/, 'Workflow must run Python pytest suite');
  assert.match(yaml, /npm test/, 'Workflow must run desktop npm test suite');
  assert.match(yaml, /pack-desktop\.js\s+--platform=win32/, 'Workflow must invoke pack-desktop.js --platform=win32');
  assert.match(yaml, /Start-Process/, 'Workflow must launch HybridFileVault.exe via Start-Process');
  assert.match(yaml, /-Wait/, 'Workflow Start-Process call must include -Wait');
  assert.match(yaml, /-PassThru/, 'Workflow Start-Process call must include -PassThru');
  assert.match(yaml, /HybridFileVault\.exe/, 'Workflow must execute HybridFileVault.exe');
  assert.match(yaml, /--self-test/, 'Workflow must pass --self-test to HybridFileVault.exe');
  assert.doesNotMatch(
    yaml,
    /&\s*"[^"]*HybridFileVault\.exe"/,
    'Workflow must not use non-blocking & operator for GUI-subsystem HybridFileVault.exe'
  );
});

test('Windows VM verifier script has no hardcoded password default or hardcoded user home path', () => {
  const vmScriptPath = path.join(DESKTOP_DIR, 'scripts', 'verify-in-windows-vm.py');
  assert.ok(fs.existsSync(vmScriptPath), `Missing VM verifier script: ${vmScriptPath}`);
  const src = fs.readFileSync(vmScriptPath, 'utf8');
  assert.match(
    src,
    /--password["'],\s*default=os\.environ\.get\(["']HFV_WIN_VM_PASSWORD["'],\s*["']["']\)/,
    'verify-in-windows-vm.py must default --password to HFV_WIN_VM_PASSWORD env var with empty fallback'
  );
  assert.doesNotMatch(
    src,
    /--password["'],\s*default=["'][^"']+["']/,
    'verify-in-windows-vm.py must not hardcode any non-empty password default'
  );
  assert.doesNotMatch(
    src,
    /\/home\/[a-zA-Z0-9_-]+\/winboat/,
    'verify-in-windows-vm.py must not hardcode a user-specific /home/<user>/winboat path'
  );
  assert.match(
    src,
    /Path\.home\(\)\s*\/\s*["']winboat["']/,
    'verify-in-windows-vm.py must derive winboat defaults using Path.home()'
  );
});

test('pack-desktop.js parsePlatforms handles all/win32/linux flags and rejects invalid platforms', () => {
  const { parsePlatforms } = require('../scripts/pack-desktop.js');
  assert.deepEqual(parsePlatforms([]), ['win32', 'linux']);
  assert.deepEqual(parsePlatforms(['--platform=all']), ['win32', 'linux']);
  assert.deepEqual(parsePlatforms(['--platform', 'all']), ['win32', 'linux']);
  assert.deepEqual(parsePlatforms(['--platform=win32']), ['win32']);
  assert.deepEqual(parsePlatforms(['--platform=linux']), ['linux']);
  assert.deepEqual(parsePlatforms(['--platform', 'win32']), ['win32']);
  assert.throws(() => parsePlatforms(['--platform=darwin']), /Unsupported --platform/);
});

test('Packaged host binary passes live Electron --self-test with bundled benchmark data', (t) => {
  const isLinux = process.platform === 'linux';
  const isWin = process.platform === 'win32';
  if (!isLinux && !isWin) {
    t.skip(`No packaged binary test configured for platform ${process.platform}`);
    return;
  }

  const binPath = isLinux ? LINUX_BIN_PATH : WIN_EXE_PATH;
  assert.ok(fs.existsSync(binPath), `Missing packaged host executable: ${binPath}`);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hfv-pkg-selftest-'));
  const reportPath = path.join(tmpDir, 'selftest.json');
  try {
    const args = isLinux
      ? ['--no-sandbox', '--disable-gpu', '--self-test', reportPath]
      : ['--disable-gpu', '--self-test', reportPath];

    const res = spawnSync(binPath, args, {
      encoding: 'utf8',
      timeout: 90_000,
      cwd: path.dirname(binPath),
    });

    assert.equal(
      res.status,
      0,
      `Packaged self-test failed (status=${res.status}, signal=${res.signal})\nstdout:\n${res.stdout}\nstderr:\n${res.stderr}`
    );
    assert.ok(fs.existsSync(reportPath), `Self-test JSON report not written to ${reportPath}`);

    const report = JSON.parse(fs.readFileSync(reportPath, 'utf8'));
    assert.equal(report.allPassed, true, `Expected allPassed=true, got: ${JSON.stringify(report, null, 2)}`);
    assert.equal(report.platform, process.platform);
    assert.equal(report.arch, 'x64');
    assert.equal(report.domTabsCount, 4);
    assert.equal(report.domPanelsCount, 4);
    assert.equal(report.contextIsolated, true);
    assert.equal(report.uint8IpcRoundtripOk, true);
    assert.equal(report.symmetricChartSvg, true, 'Packaged binary must render symmetric chart from bundled benchmark data');
    assert.equal(report.hybridChartSvg, true, 'Packaged binary must render hybrid chart from bundled benchmark data');
    assert.deepEqual(report.consoleErrors, []);
    assert.deepEqual(report.pageErrors, []);
    assert.equal(report.selfTest && report.selfTest.allPassed, true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
