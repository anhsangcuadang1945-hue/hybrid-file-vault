'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const {
  adjustDesKeyParity,
  desCbcEncrypt,
  desCbcDecrypt,
  des3CbcEncrypt,
  des3CbcDecrypt,
} = require('./desPure.js');

const FILE_ALGORITHMS = Object.freeze(['DES-CBC', '3-DES-CBC', 'AES-128-GCM', 'AES-256-GCM']);
const HYBRID_ALGORITHMS = Object.freeze(['AES-256-GCM', 'RSA-2048-OAEP']);

const TOP_LEVEL_KEYS = Object.freeze([
  'environment',
  'runs_per_case',
  'runs_per_case_190b',
  'file_benchmarks',
  'hybrid_comparison_190b',
]);
const ENV_KEYS = Object.freeze(['cpu', 'ram_gb', 'os', 'python']);
const FILE_ROW_KEYS = Object.freeze(['algorithm', 'size_mb', 'encrypt_ms', 'decrypt_ms']);
const HYBRID_ROW_KEYS = Object.freeze(['algorithm', 'encrypt_ms', 'decrypt_ms']);

function isPlainObject(val) {
  return val !== null && typeof val === 'object' && !Array.isArray(val);
}

function hasExactKeys(obj, expectedKeys) {
  const keys = Object.keys(obj);
  if (keys.length !== expectedKeys.length) {
    return false;
  }
  for (let i = 0; i < expectedKeys.length; i += 1) {
    if (!Object.prototype.hasOwnProperty.call(obj, expectedKeys[i])) {
      return false;
    }
  }
  return true;
}

function isStrictFiniteNumber(val) {
  return typeof val === 'number' && Number.isFinite(val);
}

function isStrictPositiveInt(val) {
  return typeof val === 'number' && Number.isInteger(val) && val > 0;
}

function elapsedMsSince(startNs) {
  return Number(process.hrtime.bigint() - startNs) / 1e6;
}

function formatPositiveMs(meanMs, decimals) {
  const rounded = Number(meanMs.toFixed(decimals));
  if (rounded > 0) {
    return rounded;
  }
  if (decimals < 6) {
    const fine = Number(meanMs.toFixed(6));
    if (fine > 0) {
      return fine;
    }
  }
  return 1e-6;
}

function generate3DesKey() {
  while (true) {
    const candidate = adjustDesKeyParity(crypto.randomBytes(24));
    const k1 = candidate.subarray(0, 8);
    const k2 = candidate.subarray(8, 16);
    const k3 = candidate.subarray(16, 24);
    if (!k1.equals(k2) && !k2.equals(k3) && !k1.equals(k3)) {
      return candidate;
    }
  }
}

/**
 * Thu thập thông tin môi trường phần cứng/runtime theo đúng schema 4 trường TV2.
 */
function getEnvironmentInfo() {
  const cpus = os.cpus();
  const cpuModel =
    Array.isArray(cpus) && cpus.length > 0 && typeof cpus[0].model === 'string'
      ? cpus[0].model.trim()
      : '';
  const ramGb = Math.round((os.totalmem() / 1024 ** 3) * 100) / 100;
  const osInfo = `${os.type()} ${os.release()} (${os.arch()})`;
  const runtime =
    'Node ' +
    process.version +
    (process.versions && process.versions.electron ? ` / Electron ${process.versions.electron}` : '');

  return {
    cpu: cpuModel || 'Không xác định',
    ram_gb: ramGb,
    os: osInfo,
    python: runtime,
  };
}

function encryptDecryptSymmetricOnce(algorithm, plaintext) {
  let encMs;
  let decMs;
  let recovered;

  if (algorithm === 'DES-CBC') {
    const key = adjustDesKeyParity(crypto.randomBytes(8));
    const iv = crypto.randomBytes(8);
    try {
      let t0 = process.hrtime.bigint();
      const ct = desCbcEncrypt(plaintext, key, iv);
      encMs = elapsedMsSince(t0);

      t0 = process.hrtime.bigint();
      recovered = desCbcDecrypt(ct, key, iv);
      decMs = elapsedMsSince(t0);
    } finally {
      key.fill(0);
    }
  } else if (algorithm === '3-DES-CBC') {
    const key = generate3DesKey();
    const iv = crypto.randomBytes(8);
    try {
      let t0 = process.hrtime.bigint();
      const ct = des3CbcEncrypt(plaintext, key, iv);
      encMs = elapsedMsSince(t0);

      t0 = process.hrtime.bigint();
      recovered = des3CbcDecrypt(ct, key, iv);
      decMs = elapsedMsSince(t0);
    } finally {
      key.fill(0);
    }
  } else if (algorithm === 'AES-128-GCM' || algorithm === 'AES-256-GCM') {
    const keyBytes = algorithm === 'AES-128-GCM' ? 16 : 32;
    const nodeCipher = algorithm === 'AES-128-GCM' ? 'aes-128-gcm' : 'aes-256-gcm';
    const key = crypto.randomBytes(keyBytes);
    const nonce = crypto.randomBytes(12);
    try {
      let t0 = process.hrtime.bigint();
      const cipher = crypto.createCipheriv(nodeCipher, key, nonce, { authTagLength: 16 });
      const ctBody = Buffer.concat([cipher.update(plaintext), cipher.final()]);
      const authTag = cipher.getAuthTag();
      encMs = elapsedMsSince(t0);

      t0 = process.hrtime.bigint();
      const decipher = crypto.createDecipheriv(nodeCipher, key, nonce, { authTagLength: 16 });
      decipher.setAuthTag(authTag);
      recovered = Buffer.concat([decipher.update(ctBody), decipher.final()]);
      decMs = elapsedMsSince(t0);
    } finally {
      key.fill(0);
    }
  } else {
    throw new RangeError(`Thuật toán đối xứng không được hỗ trợ: ${algorithm}`);
  }

  if (!recovered.equals(plaintext)) {
    throw new Error(`Kiểm tra toàn vẹn giải mã thất bại với thuật toán ${algorithm}.`);
  }

  return { encMs, decMs };
}

function benchmarkHybrid190b(algorithm, data190, runsPerCase190b) {
  let encTotal = 0;
  let decTotal = 0;

  if (algorithm === 'AES-256-GCM') {
    const key = crypto.randomBytes(32);
    try {
      if (runsPerCase190b > 1) {
        const warmNonce = crypto.randomBytes(12);
        const wc = crypto.createCipheriv('aes-256-gcm', key, warmNonce, { authTagLength: 16 });
        const wBody = Buffer.concat([wc.update(data190), wc.final()]);
        const wTag = wc.getAuthTag();
        const wd = crypto.createDecipheriv('aes-256-gcm', key, warmNonce, { authTagLength: 16 });
        wd.setAuthTag(wTag);
        const wPlain = Buffer.concat([wd.update(wBody), wd.final()]);
        if (!wPlain.equals(data190)) {
          throw new Error('Kiểm tra warmup AES-256-GCM (190 byte) thất bại.');
        }
      }

      for (let i = 0; i < runsPerCase190b; i += 1) {
        const nonce = crypto.randomBytes(12);

        let t0 = process.hrtime.bigint();
        const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
        const ctBody = Buffer.concat([cipher.update(data190), cipher.final()]);
        const authTag = cipher.getAuthTag();
        encTotal += elapsedMsSince(t0);

        t0 = process.hrtime.bigint();
        const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
        decipher.setAuthTag(authTag);
        const recovered = Buffer.concat([decipher.update(ctBody), decipher.final()]);
        decTotal += elapsedMsSince(t0);

        if (!recovered.equals(data190)) {
          throw new Error('Kiểm tra giải mã AES-256-GCM (190 byte) thất bại.');
        }
      }
    } finally {
      key.fill(0);
    }
  } else if (algorithm === 'RSA-2048-OAEP') {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicExponent: 0x10001,
    });
    const pubOpts = {
      key: publicKey,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: 'sha256',
    };
    const privOpts = {
      key: privateKey,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: 'sha256',
    };

    if (runsPerCase190b > 1) {
      const wCt = crypto.publicEncrypt(pubOpts, data190);
      const wPlain = crypto.privateDecrypt(privOpts, wCt);
      if (!wPlain.equals(data190)) {
        throw new Error('Kiểm tra warmup RSA-2048-OAEP (190 byte) thất bại.');
      }
    }

    for (let i = 0; i < runsPerCase190b; i += 1) {
      let t0 = process.hrtime.bigint();
      const ct = crypto.publicEncrypt(pubOpts, data190);
      encTotal += elapsedMsSince(t0);

      t0 = process.hrtime.bigint();
      const recovered = crypto.privateDecrypt(privOpts, ct);
      decTotal += elapsedMsSince(t0);

      if (!recovered.equals(data190)) {
        throw new Error('Kiểm tra giải mã RSA-2048-OAEP (190 byte) thất bại.');
      }
    }
  } else {
    throw new RangeError(`Thuật toán so sánh 190 byte không được hỗ trợ: ${algorithm}`);
  }

  return {
    algorithm,
    encrypt_ms: formatPositiveMs(encTotal / runsPerCase190b, 6),
    decrypt_ms: formatPositiveMs(decTotal / runsPerCase190b, 6),
  };
}

/**
 * Thực thi bộ đo hiệu năng đối xứng (DES, 3-DES, AES-128-GCM, AES-256-GCM) và so sánh 190 byte
 * (AES-256-GCM vs RSA-2048-OAEP), trả về đúng schema 5 trường TV2.
 */
function runBenchmarks({
  sizesMb = [1, 5, 10],
  runsPerCase = 3,
  runsPerCase190b = 200,
  savePath = null,
  onProgress = null,
} = {}) {
  if (!Array.isArray(sizesMb)) {
    throw new TypeError('Tham số sizesMb phải là mảng các số dương.');
  }
  if (sizesMb.length === 0) {
    throw new RangeError('Tham số sizesMb không được rỗng.');
  }
  for (let i = 0; i < sizesMb.length; i += 1) {
    const size = sizesMb[i];
    if (!isStrictFiniteNumber(size) || size <= 0) {
      throw new RangeError(`Kích thước sizesMb[${i}] phải là số hữu hạn lớn hơn 0.`);
    }
  }
  if (!isStrictPositiveInt(runsPerCase)) {
    throw new RangeError('Tham số runsPerCase phải là số nguyên >= 1.');
  }
  if (!isStrictPositiveInt(runsPerCase190b)) {
    throw new RangeError('Tham số runsPerCase190b phải là số nguyên >= 1.');
  }
  if (savePath !== null && savePath !== undefined) {
    if (typeof savePath !== 'string') {
      throw new TypeError('Tham số savePath phải là chuỗi đường dẫn hoặc null.');
    }
    if (savePath.trim().length === 0) {
      throw new RangeError('Tham số savePath không được là chuỗi rỗng.');
    }
  }
  if (onProgress !== null && onProgress !== undefined && typeof onProgress !== 'function') {
    throw new TypeError('Tham số onProgress phải là hàm callback hoặc null.');
  }

  const totalSteps = sizesMb.length * FILE_ALGORITHMS.length + HYBRID_ALGORITHMS.length;
  let currentStep = 0;

  const fileBenchmarks = [];
  for (const sizeMb of sizesMb) {
    const byteLength = Math.max(1, Math.round(sizeMb * 1024 * 1024));
    const plaintext = crypto.randomBytes(byteLength);

    for (const algorithm of FILE_ALGORITHMS) {
      if (runsPerCase > 1) {
        encryptDecryptSymmetricOnce(algorithm, plaintext);
      }

      let encSum = 0;
      let decSum = 0;
      for (let run = 0; run < runsPerCase; run += 1) {
        const { encMs, decMs } = encryptDecryptSymmetricOnce(algorithm, plaintext);
        encSum += encMs;
        decSum += decMs;
      }

      const row = {
        algorithm,
        size_mb: sizeMb,
        encrypt_ms: formatPositiveMs(encSum / runsPerCase, 3),
        decrypt_ms: formatPositiveMs(decSum / runsPerCase, 3),
      };
      fileBenchmarks.push(row);

      currentStep += 1;
      if (onProgress) {
        onProgress({
          step: currentStep,
          totalSteps,
          phase: 'symmetric',
          algorithm,
          size_mb: sizeMb,
          row: { ...row },
        });
      }
    }
  }

  const data190 = crypto.randomBytes(190);
  const hybridComparison190b = [];
  for (const algorithm of HYBRID_ALGORITHMS) {
    const row = benchmarkHybrid190b(algorithm, data190, runsPerCase190b);
    hybridComparison190b.push(row);

    currentStep += 1;
    if (onProgress) {
      onProgress({
        step: currentStep,
        totalSteps,
        phase: 'hybrid_190b',
        algorithm,
        size_mb: null,
        row: { ...row },
      });
    }
  }

  const result = {
    environment: getEnvironmentInfo(),
    runs_per_case: runsPerCase,
    runs_per_case_190b: runsPerCase190b,
    file_benchmarks: fileBenchmarks,
    hybrid_comparison_190b: hybridComparison190b,
  };

  if (savePath !== null && savePath !== undefined) {
    const resolved = path.resolve(savePath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, JSON.stringify(result, null, 2), 'utf8');
  }

  return result;
}

/**
 * Kiểm tra chặt schema 5 trường TV2 cho đối tượng benchmark_results.json.
 */
function validateBenchmarkSchema(data) {
  if (!isPlainObject(data) || !hasExactKeys(data, TOP_LEVEL_KEYS)) {
    return false;
  }

  const env = data.environment;
  if (
    !isPlainObject(env) ||
    !hasExactKeys(env, ENV_KEYS) ||
    typeof env.cpu !== 'string' ||
    typeof env.os !== 'string' ||
    typeof env.python !== 'string' ||
    !isStrictFiniteNumber(env.ram_gb) ||
    env.ram_gb < 0
  ) {
    return false;
  }

  if (!isStrictPositiveInt(data.runs_per_case) || !isStrictPositiveInt(data.runs_per_case_190b)) {
    return false;
  }

  const fileRows = data.file_benchmarks;
  const hybridRows = data.hybrid_comparison_190b;
  if (!Array.isArray(fileRows) || fileRows.length === 0) {
    return false;
  }
  if (!Array.isArray(hybridRows) || hybridRows.length === 0) {
    return false;
  }

  for (let i = 0; i < fileRows.length; i += 1) {
    const row = fileRows[i];
    if (
      !isPlainObject(row) ||
      !hasExactKeys(row, FILE_ROW_KEYS) ||
      typeof row.algorithm !== 'string' ||
      row.algorithm.length === 0 ||
      !isStrictFiniteNumber(row.size_mb) ||
      row.size_mb <= 0 ||
      !isStrictFiniteNumber(row.encrypt_ms) ||
      row.encrypt_ms < 0 ||
      !isStrictFiniteNumber(row.decrypt_ms) ||
      row.decrypt_ms < 0
    ) {
      return false;
    }
  }

  for (let i = 0; i < hybridRows.length; i += 1) {
    const row = hybridRows[i];
    if (
      !isPlainObject(row) ||
      !hasExactKeys(row, HYBRID_ROW_KEYS) ||
      typeof row.algorithm !== 'string' ||
      row.algorithm.length === 0 ||
      !isStrictFiniteNumber(row.encrypt_ms) ||
      row.encrypt_ms < 0 ||
      !isStrictFiniteNumber(row.decrypt_ms) ||
      row.decrypt_ms < 0
    ) {
      return false;
    }
  }

  return true;
}

/**
 * Duyệt lần lượt danh sách đường dẫn ứng viên, kiểm tra schema 5 trường nghiêm ngặt
 * và trả về đối tượng benchmark hợp lệ đầu tiên hoặc null (không bao giờ ném ngoại lệ).
 */
function loadSavedBenchmarks(candidatePaths) {
  if (!candidatePaths || typeof candidatePaths === 'string') {
    return null;
  }
  if (typeof candidatePaths[Symbol.iterator] !== 'function') {
    return null;
  }

  for (const candidate of candidatePaths) {
    if (typeof candidate !== 'string' || candidate.trim().length === 0) {
      continue;
    }
    try {
      const stat = fs.statSync(candidate);
      if (!stat.isFile()) {
        continue;
      }
      const raw = fs.readFileSync(candidate, 'utf8');
      const parsed = JSON.parse(raw);
      if (validateBenchmarkSchema(parsed)) {
        return parsed;
      }
    } catch (_err) {
      // Bỏ qua ứng viên không tồn tại, lỗi đọc hoặc JSON/schema không hợp lệ
    }
  }
  return null;
}

module.exports = {
  FILE_ALGORITHMS,
  HYBRID_ALGORITHMS,
  getEnvironmentInfo,
  runBenchmarks,
  validateBenchmarkSchema,
  loadSavedBenchmarks,
};
