'use strict';

const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const {
  getEnvironmentInfo,
  runBenchmarks,
  loadSavedBenchmarks,
} = require('../src/main/crypto/benchmarkRunner.js');

const EXPECTED_TOP_KEYS = [
  'environment',
  'runs_per_case',
  'runs_per_case_190b',
  'file_benchmarks',
  'hybrid_comparison_190b',
].sort();

const EXPECTED_ENV_KEYS = ['cpu', 'ram_gb', 'os', 'python'].sort();
const EXPECTED_FILE_ROW_KEYS = ['algorithm', 'size_mb', 'encrypt_ms', 'decrypt_ms'].sort();
const EXPECTED_HYBRID_ROW_KEYS = ['algorithm', 'encrypt_ms', 'decrypt_ms'].sort();

const EXPECTED_FILE_ALGOS = ['DES-CBC', '3-DES-CBC', 'AES-128-GCM', 'AES-256-GCM'];
const EXPECTED_HYBRID_ALGOS = ['AES-256-GCM', 'RSA-2048-OAEP'];

describe('Desktop Live Benchmark Runner (Task 4)', () => {
  const tempDirs = [];

  function makeTempDir() {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hfv-bench-test-'));
    tempDirs.push(dir);
    return dir;
  }

  after(() => {
    for (const dir of tempDirs) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('getEnvironmentInfo returns exact 4-key TV2-compatible environment schema', () => {
    const env = getEnvironmentInfo();
    assert.deepEqual(Object.keys(env).sort(), EXPECTED_ENV_KEYS);
    assert.equal(typeof env.cpu, 'string');
    assert.ok(env.cpu.trim().length > 0, 'cpu must be non-empty');
    assert.equal(typeof env.ram_gb, 'number');
    assert.ok(Number.isFinite(env.ram_gb) && env.ram_gb >= 0, 'ram_gb must be finite >= 0');
    assert.equal(Number(env.ram_gb.toFixed(2)), env.ram_gb, 'ram_gb must be rounded to <= 2 decimals');
    assert.equal(typeof env.os, 'string');
    assert.ok(env.os.trim().length > 0, 'os must be non-empty');
    assert.equal(typeof env.python, 'string');
    assert.ok(env.python.startsWith(`Node ${process.version}`), 'python field must include Node version');
    if (process.versions.electron) {
      assert.ok(
        env.python.includes(`Electron ${process.versions.electron}`),
        'python field must include Electron version when running under Electron'
      );
    }
  });

  it('runBenchmarks returns exact 5-key TV2 schema with positive timings and saves/loads roundtrip', () => {
    const dir = makeTempDir();
    const savePath = path.join(dir, 'nested', 'benchmark_results.json');
    const progressEvents = [];

    const result = runBenchmarks({
      sizesMb: [1],
      runsPerCase: 1,
      runsPerCase190b: 10,
      savePath,
      onProgress: (evt) => {
        progressEvents.push(evt);
        // Mutating evt.row must not corrupt stored benchmark results
        evt.row.algorithm = 'MUTATED';
        evt.row.encrypt_ms = -999;
      },
    });

    assert.deepEqual(Object.keys(result).sort(), EXPECTED_TOP_KEYS);
    assert.deepEqual(Object.keys(result.environment).sort(), EXPECTED_ENV_KEYS);
    assert.equal(result.runs_per_case, 1);
    assert.equal(result.runs_per_case_190b, 10);

    assert.equal(result.file_benchmarks.length, 4);
    assert.deepEqual(
      result.file_benchmarks.map((r) => r.algorithm),
      EXPECTED_FILE_ALGOS
    );
    for (const row of result.file_benchmarks) {
      assert.deepEqual(Object.keys(row).sort(), EXPECTED_FILE_ROW_KEYS);
      assert.equal(row.size_mb, 1);
      assert.equal(typeof row.encrypt_ms, 'number');
      assert.equal(typeof row.decrypt_ms, 'number');
      assert.ok(Number.isFinite(row.encrypt_ms) && row.encrypt_ms > 0, `${row.algorithm} encrypt_ms > 0`);
      assert.ok(Number.isFinite(row.decrypt_ms) && row.decrypt_ms > 0, `${row.algorithm} decrypt_ms > 0`);
    }

    assert.equal(result.hybrid_comparison_190b.length, 2);
    assert.deepEqual(
      result.hybrid_comparison_190b.map((r) => r.algorithm),
      EXPECTED_HYBRID_ALGOS
    );
    for (const row of result.hybrid_comparison_190b) {
      assert.deepEqual(Object.keys(row).sort(), EXPECTED_HYBRID_ROW_KEYS);
      assert.equal(typeof row.encrypt_ms, 'number');
      assert.equal(typeof row.decrypt_ms, 'number');
      assert.ok(Number.isFinite(row.encrypt_ms) && row.encrypt_ms > 0, `${row.algorithm} encrypt_ms > 0`);
      assert.ok(Number.isFinite(row.decrypt_ms) && row.decrypt_ms > 0, `${row.algorithm} decrypt_ms > 0`);
    }

    // Progress callback reported all 6 stages (4 symmetric + 2 hybrid)
    assert.equal(progressEvents.length, 6);
    assert.equal(progressEvents[0].step, 1);
    assert.equal(progressEvents[progressEvents.length - 1].step, 6);
    assert.equal(progressEvents[progressEvents.length - 1].totalSteps, 6);

    // Saved file roundtrip & loadSavedBenchmarks
    assert.ok(fs.existsSync(savePath), 'savePath file must be created');
    const parsedFromDisk = JSON.parse(fs.readFileSync(savePath, 'utf8'));
    assert.deepEqual(parsedFromDisk, result);

    const loaded = loadSavedBenchmarks([path.join(dir, 'missing.json'), savePath]);
    assert.deepEqual(loaded, result);
  });

  it('runBenchmarks supports multi-size and multi-run warmup cleanly', () => {
    const result = runBenchmarks({
      sizesMb: [0.25, 0.5],
      runsPerCase: 2,
      runsPerCase190b: 4,
    });

    assert.equal(result.runs_per_case, 2);
    assert.equal(result.runs_per_case_190b, 4);
    assert.equal(result.file_benchmarks.length, 8);
    assert.deepEqual(
      result.file_benchmarks.slice(0, 4).map((r) => [r.size_mb, r.algorithm]),
      EXPECTED_FILE_ALGOS.map((a) => [0.25, a])
    );
    assert.deepEqual(
      result.file_benchmarks.slice(4, 8).map((r) => [r.size_mb, r.algorithm]),
      EXPECTED_FILE_ALGOS.map((a) => [0.5, a])
    );
    for (const row of result.file_benchmarks) {
      assert.ok(row.encrypt_ms > 0 && row.decrypt_ms > 0);
    }
    for (const row of result.hybrid_comparison_190b) {
      assert.ok(row.encrypt_ms > 0 && row.decrypt_ms > 0);
    }
  });

  it('runBenchmarks validates invalid configuration arguments strictly', () => {
    assert.throws(() => runBenchmarks({ sizesMb: [] }), RangeError);
    assert.throws(() => runBenchmarks({ sizesMb: '1' }), TypeError);
    assert.throws(() => runBenchmarks({ sizesMb: [0] }), RangeError);
    assert.throws(() => runBenchmarks({ sizesMb: [-2] }), RangeError);
    assert.throws(() => runBenchmarks({ sizesMb: [Number.NaN] }), RangeError);
    assert.throws(() => runBenchmarks({ sizesMb: [Number.POSITIVE_INFINITY] }), RangeError);
    assert.throws(() => runBenchmarks({ sizesMb: ['1'] }), RangeError);
    assert.throws(() => runBenchmarks({ sizesMb: [1], runsPerCase: 0 }), RangeError);
    assert.throws(() => runBenchmarks({ sizesMb: [1], runsPerCase: -1 }), RangeError);
    assert.throws(() => runBenchmarks({ sizesMb: [1], runsPerCase: 1.5 }), RangeError);
    assert.throws(() => runBenchmarks({ sizesMb: [1], runsPerCase: true }), RangeError);
    assert.throws(() => runBenchmarks({ sizesMb: [1], runsPerCase190b: 0 }), RangeError);
    assert.throws(() => runBenchmarks({ sizesMb: [1], runsPerCase190b: 2.5 }), RangeError);
    assert.throws(() => runBenchmarks({ sizesMb: [1], savePath: 123 }), TypeError);
    assert.throws(() => runBenchmarks({ sizesMb: [1], savePath: {} }), TypeError);
    assert.throws(() => runBenchmarks({ sizesMb: [1], savePath: '' }), RangeError);
    assert.throws(() => runBenchmarks({ sizesMb: [1], savePath: '   ' }), RangeError);
    assert.throws(() => runBenchmarks({ sizesMb: [1], onProgress: 'not-fn' }), TypeError);
  });

  it('loadSavedBenchmarks rejects malformed/schema-violating JSON and selects first valid candidate', () => {
    const dir = makeTempDir();
    const validObj = {
      environment: { cpu: 'Test CPU', ram_gb: 16, os: 'Linux', python: 'Node v24' },
      runs_per_case: 1,
      runs_per_case_190b: 10,
      file_benchmarks: [
        { algorithm: 'AES-256-GCM', size_mb: 1, encrypt_ms: 0.123, decrypt_ms: 0.111 },
      ],
      hybrid_comparison_190b: [
        { algorithm: 'AES-256-GCM', encrypt_ms: 0.001, decrypt_ms: 0.001 },
        { algorithm: 'RSA-2048-OAEP', encrypt_ms: 0.02, decrypt_ms: 0.25 },
      ],
    };

    const invalidCases = [
      '{ broken json',
      JSON.stringify({ ...validObj, extra_key: 1 }),
      JSON.stringify({ ...validObj, environment: { ...validObj.environment, ram_gb: true } }),
      JSON.stringify({ ...validObj, environment: { ...validObj.environment, ram_gb: '16' } }),
      JSON.stringify({ ...validObj, environment: { ...validObj.environment, ram_gb: -1 } }),
      JSON.stringify({ ...validObj, runs_per_case: true }),
      JSON.stringify({ ...validObj, runs_per_case: 0 }),
      JSON.stringify({ ...validObj, runs_per_case_190b: 1.5 }),
      JSON.stringify({ ...validObj, file_benchmarks: [] }),
      JSON.stringify({
        ...validObj,
        file_benchmarks: [{ algorithm: 'AES-256-GCM', size_mb: 1, encrypt_ms: '0.1', decrypt_ms: 0.1 }],
      }),
      JSON.stringify({
        ...validObj,
        file_benchmarks: [{ algorithm: 'AES-256-GCM', size_mb: 0, encrypt_ms: 0.1, decrypt_ms: 0.1 }],
      }),
      JSON.stringify({
        ...validObj,
        file_benchmarks: [{ algorithm: 'AES-256-GCM', size_mb: 1, encrypt_ms: -0.1, decrypt_ms: 0.1 }],
      }),
      JSON.stringify({ ...validObj, hybrid_comparison_190b: [] }),
      JSON.stringify({
        ...validObj,
        hybrid_comparison_190b: [{ algorithm: 'RSA-2048-OAEP', encrypt_ms: false, decrypt_ms: 0.2 }],
      }),
    ];

    const badPaths = invalidCases.map((content, idx) => {
      const p = path.join(dir, `bad_${idx}.json`);
      fs.writeFileSync(p, content, 'utf8');
      return p;
    });
    const validPath = path.join(dir, 'good.json');
    fs.writeFileSync(validPath, JSON.stringify(validObj), 'utf8');

    // Every bad candidate alone returns null without throwing
    for (const badPath of badPaths) {
      assert.equal(loadSavedBenchmarks([badPath]), null, `Expected null for ${path.basename(badPath)}`);
    }

    // Skips missing, directory, and all bad candidates to return first valid file
    const loaded = loadSavedBenchmarks([path.join(dir, 'nonexistent.json'), dir, ...badPaths, validPath]);
    assert.deepEqual(loaded, validObj);

    // Never throws on bad inputs
    assert.equal(loadSavedBenchmarks([]), null);
    assert.equal(loadSavedBenchmarks(null), null);
    assert.equal(loadSavedBenchmarks(undefined), null);
    assert.equal(loadSavedBenchmarks([123, null, '']), null);

    // Loads actual repo TV2 benchmark_results.json cleanly
    const repoBenchmarkPath = path.resolve(__dirname, '..', '..', 'benchmark', 'benchmark_results.json');
    if (fs.existsSync(repoBenchmarkPath)) {
      const repoLoaded = loadSavedBenchmarks([repoBenchmarkPath]);
      assert.ok(repoLoaded !== null, 'repo TV2 benchmark_results.json must validate cleanly');
      assert.deepEqual(Object.keys(repoLoaded).sort(), EXPECTED_TOP_KEYS);
    }
  });
});
