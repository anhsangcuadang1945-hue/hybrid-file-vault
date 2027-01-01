'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { performance } = require('node:perf_hooks');
const { Worker } = require('node:worker_threads');

const {
  VaultError,
  InvalidPasswordError,
  WrongKeyError,
  InvalidSignatureError,
  IntegrityError,
  MalformedVaultError,
} = require('./crypto/errors.js');

const { computePublicKeyFingerprint } = require('./crypto/pkcs8Codec.js');

const {
  DEFAULT_AVALANCHE_A,
  DEFAULT_AVALANCHE_B,
  generateRsaKeypair,
  encryptAndSign,
  verifyAndDecrypt,
  tamperVaultBytes,
  tamperAndResignLayer2,
  evaluatePasswordStrength,
  computeAvalanche,
} = require('./crypto/vaultEngine.js');

const {
  getEnvironmentInfo,
  validateBenchmarkSchema,
  loadSavedBenchmarks,
} = require('./crypto/benchmarkRunner.js');

const DEFAULT_MAX_FILE_BYTES = 512 * 1024 * 1024;
const MAX_PEM_BYTES = 1024 * 1024;
const BENCHMARK_WORKER_PATH = path.join(__dirname, 'benchmarkWorker.js');
const WINDOWS_RESERVED_FILENAME_RE = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])$/i;

class FileTooLargeError extends Error {
  constructor(message) {
    super(message);
    this.name = 'FileTooLargeError';
  }
}

class ValidationError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ValidationError';
  }
}

function sanitizeOwnerSlug(ownerName) {
  if (typeof ownerName !== 'string') {
    return 'nguoi_dung';
  }
  const normalized = ownerName
    .trim()
    .replace(/đ/g, 'd')
    .replace(/Đ/g, 'D')
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '');
  const slug = normalized
    .replace(/[^A-Za-z0-9_-]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .toLowerCase();
  return slug || 'nguoi_dung';
}

function sanitizeWindowsFilename(name, fallback = 'tep_luu.bin') {
  if (typeof name !== 'string') {
    return fallback;
  }
  let cleaned = '';
  for (let i = 0; i < name.length; i += 1) {
    const code = name.charCodeAt(i);
    if (code >= 0x20 && code !== 0x7f) {
      cleaned += name[i];
    }
  }
  cleaned = cleaned.replace(/[<>:"/\\|?*]/g, '_');
  cleaned = cleaned.replace(/[\s.]+$/g, '').trim();
  if (!cleaned || cleaned === '.' || cleaned === '..') {
    return fallback;
  }
  const dotIdx = cleaned.indexOf('.');
  const stem = dotIdx >= 0 ? cleaned.slice(0, dotIdx) : cleaned;
  const ext = dotIdx >= 0 ? cleaned.slice(dotIdx) : '';
  if (WINDOWS_RESERVED_FILENAME_RE.test(stem.trim())) {
    cleaned = `_${stem}${ext}`;
  }
  return cleaned;
}

function sanitizeSaveDefaultPath(rawDefaultPath) {
  if (typeof rawDefaultPath !== 'string' || rawDefaultPath.trim().length === 0) {
    return undefined;
  }
  const isWinAbs = /^[A-Za-z]:[\\/]/.test(rawDefaultPath);
  const isPosixAbs = rawDefaultPath.startsWith('/');
  if (isWinAbs || isPosixAbs) {
    const dir = path.dirname(rawDefaultPath);
    const base = path.basename(rawDefaultPath);
    return path.join(dir, sanitizeWindowsFilename(base));
  }
  return sanitizeWindowsFilename(rawDefaultPath);
}

function toCleanUint8Array(buf) {
  if (buf.byteOffset === 0 && buf.byteLength === buf.buffer.byteLength) {
    return new Uint8Array(buf.buffer, 0, buf.byteLength);
  }
  const copy = new Uint8Array(buf.byteLength);
  copy.set(buf);
  return copy;
}

function runBenchmarksInWorker(config, onProgress) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const worker = new Worker(BENCHMARK_WORKER_PATH, {
      workerData: {
        sizesMb: config.sizesMb,
        runsPerCase: config.runsPerCase,
        runsPerCase190b: config.runsPerCase190b,
      },
    });

    const finishResolve = (val) => {
      if (settled) return;
      settled = true;
      resolve(val);
    };
    const finishReject = (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    };

    worker.on('message', (msg) => {
      if (!msg || typeof msg !== 'object') return;
      if (msg.type === 'progress') {
        if (typeof onProgress === 'function') {
          try {
            onProgress(msg.payload);
          } catch (_cbErr) {
            // Ignore progress listener errors so worker can complete cleanly
          }
        }
      } else if (msg.type === 'result') {
        finishResolve(msg.data);
      } else if (msg.type === 'error') {
        let err;
        if (msg.name === 'RangeError') {
          err = new RangeError(msg.message);
        } else if (msg.name === 'TypeError') {
          err = new TypeError(msg.message);
        } else {
          err = new Error(msg.message || 'Lỗi khi chạy benchmark trong worker.');
          if (msg.name) err.name = msg.name;
        }
        if (msg.code) err.code = msg.code;
        finishReject(err);
      }
    });

    worker.on('error', (err) => {
      finishReject(err);
    });

    worker.on('exit', (code) => {
      if (!settled) {
        finishReject(new Error(`Tiến trình worker benchmark kết thúc bất ngờ (mã ${code}).`));
      }
    });
  });
}

function formatSizeVi(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) {
    return '0 B';
  }
  if (bytes >= 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }
  if (bytes >= 1024) {
    return `${(bytes / 1024).toFixed(2)} KB`;
  }
  return `${bytes} byte`;
}

function formatVaultErrorVi(err) {
  const detail =
    err && typeof err.message === 'string' && err.message.trim().length > 0
      ? err.message.trim()
      : 'Thao tác mật mã không thành công.';

  if (err instanceof FileTooLargeError) {
    return { errorCode: 'FileTooLargeError', messageVi: detail };
  }
  if (err instanceof ValidationError) {
    return { errorCode: 'ValidationError', messageVi: detail };
  }
  if (err instanceof InvalidSignatureError) {
    return {
      errorCode: 'InvalidSignatureError',
      messageVi:
        `Phòng thủ Lớp 1 (RSA-PSS) đã chặn gói tin: ${detail} ` +
        '(Dữ liệu đã bị sửa đổi trên đường truyền hoặc chọn sai khóa công khai của người gửi).',
    };
  }
  if (err instanceof IntegrityError) {
    return {
      errorCode: 'IntegrityError',
      messageVi:
        `Phòng thủ Lớp 2 (AES-256-GCM + AAD) đã chặn giải mã: ${detail} ` +
        '(Thẻ xác thực GCM 128 bit hoặc siêu dữ liệu tên tệp AAD không khớp bản gốc).',
    };
  }
  if (err instanceof InvalidPasswordError) {
    return {
      errorCode: 'InvalidPasswordError',
      messageVi:
        `Lỗi xác thực mật khẩu khóa riêng: ${detail} ` +
        '(Vui lòng kiểm tra lại mật khẩu bảo vệ tệp khóa riêng PKCS#8 .pem).',
    };
  }
  if (err instanceof WrongKeyError) {
    return {
      errorCode: 'WrongKeyError',
      messageVi:
        `Lỗi khóa mật mã RSA: ${detail} ` +
        '(Kiểm tra đúng cặp khóa người nhận/người gửi, định dạng PEM và độ dài RSA ≥ 2048 bit).',
    };
  }
  if (err instanceof MalformedVaultError) {
    return {
      errorCode: 'MalformedVaultError',
      messageVi:
        `Gói tin .vault sai quy cách: ${detail} ` +
        '(Tệp không đúng chuẩn JSON UTF-8 gồm 7 trường bắt buộc của phiên bản 1.0).',
    };
  }
  if (err instanceof VaultError) {
    return {
      errorCode: err.name || 'VaultError',
      messageVi: `Lỗi xử lý mật mã Hybrid File Vault: ${detail}`,
    };
  }
  if (err && typeof err === 'object' && err.code === 'ERR_STRING_TOO_LONG') {
    return {
      errorCode: 'FileTooLargeError',
      messageVi:
        'Kích thước dữ liệu vượt quá giới hạn chuỗi của bộ nhớ xử lý. ' +
        'Vui lòng chọn tệp nhỏ hơn hoặc truyền trực tiếp dữ liệu nhị phân / đường dẫn tệp trên đĩa.',
    };
  }
  if (err instanceof RangeError || err instanceof TypeError) {
    return {
      errorCode: 'ValidationError',
      messageVi: `Dữ liệu đầu vào không hợp lệ: ${detail}`,
    };
  }
  if (err && typeof err === 'object' && typeof err.code === 'string') {
    if (err.code === 'ENOENT') {
      return { errorCode: 'ValidationError', messageVi: 'Không tìm thấy tệp được chọn trên đĩa.' };
    }
    if (err.code === 'EACCES' || err.code === 'EPERM') {
      return { errorCode: 'ValidationError', messageVi: 'Không có quyền truy cập tệp được chọn.' };
    }
    if (err.code === 'EISDIR') {
      return { errorCode: 'ValidationError', messageVi: 'Đường dẫn đã chọn là thư mục, không phải tệp.' };
    }
  }
  return {
    errorCode: 'InternalError',
    messageVi: 'Đã xảy ra lỗi không mong muốn trong quá trình xử lý. Vui lòng thử lại.',
  };
}

function toErrorResponse(err, extra = {}) {
  const { errorCode, messageVi } = formatVaultErrorVi(err);
  return { ok: false, errorCode, messageVi, ...extra };
}

function inferDecryptFailedStep(err) {
  if (err instanceof MalformedVaultError) {
    return 1;
  }
  if (err instanceof InvalidSignatureError) {
    return 2;
  }
  if (err instanceof InvalidPasswordError) {
    return 3;
  }
  if (err instanceof WrongKeyError) {
    const msg = (err.message || '').toLowerCase();
    if (msg.includes('khóa công khai')) {
      return 2;
    }
    if (msg.includes('khóa phiên')) {
      return 4;
    }
    return 3;
  }
  if (err instanceof IntegrityError) {
    return 5;
  }
  return null;
}

function estimateBase64DecodedBytes(b64String) {
  const trimmed = b64String.trim();
  if (trimmed.length === 0) {
    return 0;
  }
  let pad = 0;
  if (trimmed.endsWith('==')) {
    pad = 2;
  } else if (trimmed.endsWith('=')) {
    pad = 1;
  }
  return Math.max(0, Math.floor((trimmed.length * 3) / 4) - pad);
}

function readDataBuffer({ filePath, bytes, bytesBase64, maxFileBytes, fieldLabel }) {
  if (typeof filePath === 'string' && filePath.trim().length > 0) {
    let stat;
    try {
      stat = fs.statSync(filePath);
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        throw new ValidationError(`Không tìm thấy ${fieldLabel} tại đường dẫn đã chọn.`);
      }
      if (err && (err.code === 'EACCES' || err.code === 'EPERM')) {
        throw new ValidationError(`Không có quyền đọc ${fieldLabel}.`);
      }
      throw new ValidationError(`Không thể truy cập ${fieldLabel}.`);
    }
    if (!stat.isFile()) {
      throw new ValidationError(`Đường dẫn ${fieldLabel} phải là một tệp hợp lệ.`);
    }
    if (stat.size > maxFileBytes) {
      throw new FileTooLargeError(
        `Kích thước ${fieldLabel} (${formatSizeVi(stat.size)}) vượt quá giới hạn xử lý trong RAM ` +
          `(${formatSizeVi(maxFileBytes)}) của phiên bản 1.0.`
      );
    }
    return {
      buffer: fs.readFileSync(filePath),
      inferredName: path.basename(filePath),
    };
  }

  if (Buffer.isBuffer(bytes) || bytes instanceof Uint8Array) {
    if (bytes.byteLength > maxFileBytes) {
      throw new FileTooLargeError(
        `Kích thước ${fieldLabel} (${formatSizeVi(bytes.byteLength)}) vượt quá giới hạn xử lý trong RAM ` +
          `(${formatSizeVi(maxFileBytes)}) của phiên bản 1.0.`
      );
    }
    return {
      buffer: Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength),
      inferredName: null,
    };
  }

  if (Buffer.isBuffer(bytesBase64) || bytesBase64 instanceof Uint8Array) {
    if (bytesBase64.byteLength > maxFileBytes) {
      throw new FileTooLargeError(
        `Kích thước ${fieldLabel} (${formatSizeVi(bytesBase64.byteLength)}) vượt quá giới hạn xử lý trong RAM ` +
          `(${formatSizeVi(maxFileBytes)}) của phiên bản 1.0.`
      );
    }
    return {
      buffer: Buffer.from(bytesBase64.buffer, bytesBase64.byteOffset, bytesBase64.byteLength),
      inferredName: null,
    };
  }

  if (typeof bytesBase64 === 'string') {
    const estimated = estimateBase64DecodedBytes(bytesBase64);
    if (estimated > maxFileBytes) {
      throw new FileTooLargeError(
        `Kích thước ${fieldLabel} (~${formatSizeVi(estimated)}) vượt quá giới hạn xử lý trong RAM ` +
          `(${formatSizeVi(maxFileBytes)}) của phiên bản 1.0.`
      );
    }
    const decoded = bytesBase64.length === 0 ? Buffer.alloc(0) : Buffer.from(bytesBase64, 'base64');
    if (decoded.length > maxFileBytes) {
      throw new FileTooLargeError(
        `Kích thước ${fieldLabel} (${formatSizeVi(decoded.length)}) vượt quá giới hạn xử lý trong RAM ` +
          `(${formatSizeVi(maxFileBytes)}) của phiên bản 1.0.`
      );
    }
    return {
      buffer: decoded,
      inferredName: null,
    };
  }

  throw new ValidationError(`Vui lòng chọn ${fieldLabel}.`);
}

function readPemBuffer({ pemValue, filePath, fieldLabel, allowBase64Pem = false }) {
  let resolvedPath = filePath;
  let resolvedValue = pemValue;

  if (resolvedValue && typeof resolvedValue === 'object' && !Buffer.isBuffer(resolvedValue) && !(resolvedValue instanceof Uint8Array)) {
    if (typeof resolvedValue.filePath === 'string' && resolvedValue.filePath.trim().length > 0) {
      resolvedPath = resolvedValue.filePath;
    } else if (typeof resolvedValue.pemText === 'string') {
      resolvedValue = resolvedValue.pemText;
    } else if (typeof resolvedValue.pemBase64 === 'string') {
      resolvedValue = resolvedValue.pemBase64;
      allowBase64Pem = true;
    }
  }

  if (typeof resolvedPath === 'string' && resolvedPath.trim().length > 0) {
    let stat;
    try {
      stat = fs.statSync(resolvedPath);
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        throw new ValidationError(`Không tìm thấy tệp ${fieldLabel}.`);
      }
      throw new ValidationError(`Không thể truy cập tệp ${fieldLabel}.`);
    }
    if (!stat.isFile()) {
      throw new ValidationError(`Đường dẫn ${fieldLabel} phải là một tệp .pem hợp lệ.`);
    }
    if (stat.size > MAX_PEM_BYTES) {
      throw new WrongKeyError(`Tệp ${fieldLabel} vượt quá kích thước hợp lệ của khóa PEM (tối đa 1 MB).`);
    }
    return {
      buffer: fs.readFileSync(resolvedPath),
      sourceName: path.basename(resolvedPath),
    };
  }

  if (Buffer.isBuffer(resolvedValue) || resolvedValue instanceof Uint8Array) {
    if (resolvedValue.length === 0) {
      throw new ValidationError(`Vui lòng chọn ${fieldLabel}.`);
    }
    if (resolvedValue.length > MAX_PEM_BYTES) {
      throw new WrongKeyError(`Dữ liệu ${fieldLabel} vượt quá kích thước hợp lệ của khóa PEM.`);
    }
    return {
      buffer: Buffer.from(resolvedValue),
      sourceName: null,
    };
  }

  if (typeof resolvedValue === 'string') {
    if (resolvedValue.trim().length === 0) {
      throw new ValidationError(`Vui lòng chọn ${fieldLabel}.`);
    }
    if (Buffer.byteLength(resolvedValue, 'utf8') > MAX_PEM_BYTES) {
      throw new WrongKeyError(`Dữ liệu ${fieldLabel} vượt quá kích thước hợp lệ của khóa PEM.`);
    }
    if (resolvedValue.includes('-----BEGIN')) {
      return {
        buffer: Buffer.from(resolvedValue, 'utf8'),
        sourceName: null,
      };
    }
    if (allowBase64Pem) {
      const compact = resolvedValue.replace(/\s+/g, '');
      if (compact.length > 0 && compact.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(compact)) {
        const candidate = Buffer.from(compact, 'base64');
        if (candidate.toString('utf8').includes('-----BEGIN')) {
          return {
            buffer: candidate,
            sourceName: null,
          };
        }
      }
    }
    return {
      buffer: Buffer.from(resolvedValue, 'utf8'),
      sourceName: null,
    };
  }

  throw new ValidationError(`Vui lòng chọn ${fieldLabel}.`);
}

function createIpcActions({ benchmarkPaths = [], maxFileBytes = DEFAULT_MAX_FILE_BYTES } = {}) {
  const effectiveMaxBytes =
    typeof maxFileBytes === 'number' && Number.isFinite(maxFileBytes) && maxFileBytes > 0
      ? Math.floor(maxFileBytes)
      : DEFAULT_MAX_FILE_BYTES;
  const effectiveBenchmarkPaths = Array.isArray(benchmarkPaths) ? benchmarkPaths.slice() : [];

  async function generateKeypair(payload = {}) {
    try {
      const { ownerName = 'nguoi_dung', password = '', keySize = 2048 } = payload || {};
      const parsedKeySize = Number(keySize);
      if (!Number.isInteger(parsedKeySize) || parsedKeySize < 2048 || parsedKeySize > 8192) {
        throw new ValidationError('Độ dài khóa RSA phải là số nguyên từ 2048 đến 8192 bit (2048/3072/4096).');
      }

      const ownerSlug = sanitizeOwnerSlug(ownerName);
      const { privatePem, publicPem, fingerprint } = generateRsaKeypair(password, parsedKeySize);
      const passwordStrength = evaluatePasswordStrength(password);

      return {
        ok: true,
        data: {
          ownerSlug,
          keySize: parsedKeySize,
          privateFilename: `${ownerSlug}_private.pem`,
          publicFilename: `${ownerSlug}_public.pem`,
          privatePemText: privatePem.toString('utf8'),
          publicPemText: publicPem.toString('utf8'),
          privatePemBase64: privatePem.toString('base64'),
          publicPemBase64: publicPem.toString('base64'),
          fingerprint,
          passwordStrength,
        },
      };
    } catch (err) {
      return toErrorResponse(err);
    }
  }

  async function inspectPublicKey(payload = {}) {
    try {
      const { pemTextOrBase64, filePath } = payload || {};
      const { buffer, sourceName } = readPemBuffer({
        pemValue: pemTextOrBase64,
        filePath,
        fieldLabel: 'khóa công khai (.pem)',
        allowBase64Pem: true,
      });
      const fp = computePublicKeyFingerprint(buffer);
      return {
        ok: true,
        data: {
          sha256_hex: fp.sha256_hex,
          colon_hex: fp.colon_hex,
          key_size: fp.key_size,
          sourceName,
          pemText: buffer.toString('utf8'),
        },
      };
    } catch (err) {
      return toErrorResponse(err);
    }
  }

  async function checkPassword(payload = {}) {
    try {
      const password = payload && typeof payload.password === 'string' ? payload.password : '';
      return {
        ok: true,
        data: evaluatePasswordStrength(password),
      };
    } catch (err) {
      return toErrorResponse(err);
    }
  }

  async function encryptFile(payload = {}) {
    try {
      const {
        filePath,
        fileBytes,
        fileBytesBase64,
        fileName,
        recipientPubPem,
        recipientPubPath,
        senderPrivPem,
        senderPrivPath,
        senderPassword = '',
      } = payload || {};

      const { buffer: fileBytesBuf, inferredName } = readDataBuffer({
        filePath,
        bytes: fileBytes,
        bytesBase64: fileBytesBase64,
        maxFileBytes: effectiveMaxBytes,
        fieldLabel: 'tệp bản rõ',
      });

      const { buffer: recipientPubBuf } = readPemBuffer({
        pemValue: recipientPubPem,
        filePath: recipientPubPath,
        fieldLabel: 'khóa công khai người nhận (.pem)',
        allowBase64Pem: true,
      });

      const { buffer: senderPrivBuf } = readPemBuffer({
        pemValue: senderPrivPem,
        filePath: senderPrivPath,
        fieldLabel: 'khóa riêng người gửi (.pem)',
        allowBase64Pem: true,
      });

      const effectiveName =
        typeof fileName === 'string' && fileName.trim().length > 0
          ? fileName
          : inferredName || 'khong_ten.bin';

      const { vaultBytes, summary } = encryptAndSign(
        fileBytesBuf,
        effectiveName,
        recipientPubBuf,
        senderPrivBuf,
        senderPassword
      );
      const recipientFingerprint = computePublicKeyFingerprint(recipientPubBuf);

      return {
        ok: true,
        data: {
          vaultBytes: toCleanUint8Array(vaultBytes),
          suggestedVaultFilename: `${summary.original_filename}.vault`,
          summary,
          recipientFingerprint,
        },
      };
    } catch (err) {
      return toErrorResponse(err);
    }
  }

  async function decryptVault(payload = {}) {
    try {
      const {
        vaultPath,
        vaultBytes,
        vaultBytesBase64,
        recipientPrivPem,
        recipientPrivPath,
        recipientPassword = '',
        senderPubPem,
        senderPubPath,
      } = payload || {};

      const { buffer: vaultBytesBuf } = readDataBuffer({
        filePath: vaultPath,
        bytes: vaultBytes,
        bytesBase64: vaultBytesBase64,
        maxFileBytes: effectiveMaxBytes,
        fieldLabel: 'gói tin .vault',
      });

      const { buffer: senderPubBuf } = readPemBuffer({
        pemValue: senderPubPem,
        filePath: senderPubPath,
        fieldLabel: 'khóa công khai người gửi (.pem)',
        allowBase64Pem: true,
      });

      const { buffer: recipientPrivBuf } = readPemBuffer({
        pemValue: recipientPrivPem,
        filePath: recipientPrivPath,
        fieldLabel: 'khóa riêng người nhận (.pem)',
        allowBase64Pem: true,
      });

      const res = verifyAndDecrypt(vaultBytesBuf, recipientPrivBuf, recipientPassword, senderPubBuf);
      const senderFingerprint = computePublicKeyFingerprint(senderPubBuf);

      return {
        ok: true,
        data: {
          plaintextBytes: toCleanUint8Array(res.plaintext_bytes),
          plaintextSize: res.plaintext_bytes.length,
          filename: res.filename,
          signature_valid: res.signature_valid,
          integrity_valid: res.integrity_valid,
          sha256_plaintext: res.sha256_plaintext,
          elapsed_ms: res.elapsed_ms,
          senderFingerprint,
        },
      };
    } catch (err) {
      const failedStep = inferDecryptFailedStep(err);
      return toErrorResponse(err, failedStep !== null ? { failedStep } : {});
    }
  }

  async function tamperVault(payload = {}) {
    try {
      const {
        vaultPath,
        vaultBytes,
        vaultBytesBase64,
        mode = 'layer1',
        target = 'ciphertext',
        senderPrivPem,
        senderPrivPath,
        senderPassword = '',
        newFilename = 'tai_lieu_gia_mao_aad.pdf',
      } = payload || {};

      const { buffer: vaultBytesBuf } = readDataBuffer({
        filePath: vaultPath,
        bytes: vaultBytes,
        bytesBase64: vaultBytesBase64,
        maxFileBytes: effectiveMaxBytes,
        fieldLabel: 'gói tin .vault gốc',
      });

      let tampered;
      let suggestedFilename;
      let expectedErrorCode;

      if (mode === 'layer1') {
        if (target !== 'ciphertext' && target !== 'signature') {
          throw new ValidationError("Mục tiêu Lớp 1 chỉ chấp nhận 'ciphertext' hoặc 'signature'.");
        }
        tampered = tamperVaultBytes(vaultBytesBuf, target);
        suggestedFilename =
          target === 'signature' ? 'tampered_signature.vault' : 'tampered_ciphertext.vault';
        expectedErrorCode = 'InvalidSignatureError';
      } else if (mode === 'layer2') {
        if (target !== 'ciphertext' && target !== 'aad') {
          throw new ValidationError("Mục tiêu Lớp 2 chỉ chấp nhận 'ciphertext' hoặc 'aad'.");
        }
        const { buffer: senderPrivBuf } = readPemBuffer({
          pemValue: senderPrivPem,
          filePath: senderPrivPath,
          fieldLabel: 'khóa riêng người gửi (.pem)',
          allowBase64Pem: true,
        });
        tampered = tamperAndResignLayer2(
          vaultBytesBuf,
          senderPrivBuf,
          senderPassword,
          target,
          newFilename
        );
        suggestedFilename =
          target === 'aad' ? 'tampered_layer2_aad.vault' : 'tampered_layer2_ciphertext.vault';
        expectedErrorCode = 'IntegrityError';
      } else {
        throw new ValidationError("Chế độ giả lập chỉ chấp nhận 'layer1' hoặc 'layer2'.");
      }

      return {
        ok: true,
        data: {
          mode,
          target,
          vaultBytes: toCleanUint8Array(tampered),
          vaultSize: tampered.length,
          suggestedFilename,
          expectedErrorCode,
        },
      };
    } catch (err) {
      return toErrorResponse(err);
    }
  }

  async function runAvalanche(payload = {}) {
    try {
      const {
        textA = DEFAULT_AVALANCHE_A,
        textB = DEFAULT_AVALANCHE_B,
        strictOneChar = true,
      } = payload || {};
      const result = computeAvalanche(textA, textB, Boolean(strictOneChar));
      return { ok: true, data: result };
    } catch (err) {
      return toErrorResponse(err);
    }
  }

  async function getBenchmark(payload = {}) {
    try {
      const {
        runLive = false,
        preset = 'quick',
        sizesMb,
        runsPerCase,
        runsPerCase190b,
        onProgress = null,
      } = payload || {};
      const currentEnvironment = getEnvironmentInfo();

      if (!runLive) {
        const saved = loadSavedBenchmarks(effectiveBenchmarkPaths);
        return {
          ok: true,
          data: {
            source: saved ? 'saved' : 'empty',
            preset: null,
            benchmark: saved,
            currentEnvironment,
          },
        };
      }

      let baseConfig;
      if (preset === 'quick') {
        baseConfig = { sizesMb: [1, 5, 10], runsPerCase: 3, runsPerCase190b: 200 };
      } else if (preset === 'standard') {
        baseConfig = { sizesMb: [1, 10, 50], runsPerCase: 5, runsPerCase190b: 200 };
      } else {
        throw new ValidationError("Cấu hình đo kiểm chỉ chấp nhận 'quick' hoặc 'standard'.");
      }

      const config = {
        ...baseConfig,
        ...(sizesMb !== undefined ? { sizesMb } : {}),
        ...(runsPerCase !== undefined ? { runsPerCase } : {}),
        ...(runsPerCase190b !== undefined ? { runsPerCase190b } : {}),
      };

      // Chạy trên node:worker_threads để không chặn luồng chính Electron và không ghi đè benchmark_results.json
      const liveResult = await runBenchmarksInWorker(
        config,
        typeof onProgress === 'function' ? onProgress : null
      );

      return {
        ok: true,
        data: {
          source: 'live',
          preset,
          benchmark: liveResult,
          currentEnvironment: liveResult.environment,
        },
      };
    } catch (err) {
      return toErrorResponse(err);
    }
  }

  async function runSelfTest() {
    const startMs = performance.now();
    const checks = [];

    function recordCheck(id, name, fn) {
      try {
        const detail = fn();
        checks.push({ id, name, passed: true, detail: String(detail || 'OK') });
        return true;
      } catch (err) {
        checks.push({
          id,
          name,
          passed: false,
          detail: err && err.message ? err.message : String(err),
        });
        return false;
      }
    }

    let alice;
    let bob;
    let eve;
    let validVaultBytes;
    const sampleFilename = 'Báo cáo mật_2026 (kiểm thử).pdf';
    const samplePayload = Buffer.from(
      'PTIT Cơ sở An toàn thông tin 2026 — Kiểm thử tự động đầu cuối Hybrid File Vault.\n\x00\x01\xfe\xff',
      'utf8'
    );
    const expectedSha = crypto.createHash('sha256').update(samplePayload).digest('hex');

    recordCheck('keygen_and_fingerprint', 'Sinh cặp khóa RSA-2048 (Alice/Bob/Eve) & SHA-256 Fingerprint', () => {
      alice = generateRsaKeypair('Alice@2026!SelfTest', 2048);
      bob = generateRsaKeypair('Bob@2026!SelfTest', 2048);
      eve = generateRsaKeypair('Eve@2026!SelfTest', 2048);
      const fp = computePublicKeyFingerprint(bob.publicPem);
      if (fp.key_size !== 2048 || fp.sha256_hex.length !== 64 || fp.colon_hex.split(':').length !== 32) {
        throw new Error('Dấu vân tay khóa công khai không đạt chuẩn 256-bit.');
      }
      return `RSA-2048 OK, Bob FP=${fp.sha256_hex.slice(0, 16)}...`;
    });

    recordCheck('encrypt_and_decrypt_vi', 'Mã hóa & Giải mã tệp tiếng Việt + khớp SHA-256 + 2 cờ hợp lệ', () => {
      const enc = encryptAndSign(
        samplePayload,
        sampleFilename,
        bob.publicPem,
        alice.privatePem,
        'Alice@2026!SelfTest'
      );
      validVaultBytes = enc.vaultBytes;
      const dec = verifyAndDecrypt(
        validVaultBytes,
        bob.privatePem,
        'Bob@2026!SelfTest',
        alice.publicPem
      );
      if (!dec.signature_valid || !dec.integrity_valid) {
        throw new Error('Thiếu cờ xác thực signature_valid hoặc integrity_valid.');
      }
      if (dec.sha256_plaintext !== expectedSha || !dec.plaintext_bytes.equals(samplePayload)) {
        throw new Error('Bản rõ khôi phục hoặc mã băm SHA-256 không khớp.');
      }
      if (dec.filename !== sampleFilename) {
        throw new Error(`Tên tệp khôi phục sai: ${dec.filename}`);
      }
      return `SHA-256 khớp 100% (${expectedSha.slice(0, 16)}...), filename="${dec.filename}"`;
    });

    recordCheck('layer1_tamper_ciphertext', 'Phòng thủ Lớp 1 (TC-03): Lật 1 byte ciphertext -> InvalidSignatureError', () => {
      const tampered = tamperVaultBytes(validVaultBytes, 'ciphertext');
      let caught = null;
      try {
        verifyAndDecrypt(tampered, bob.privatePem, 'WRONG-PW-STILL-FAILS-STEP-2', alice.publicPem);
      } catch (err) {
        caught = err;
      }
      if (!(caught instanceof InvalidSignatureError)) {
        throw new Error(`Mong đợi InvalidSignatureError, nhận được: ${caught ? caught.name : 'không lỗi'}`);
      }
      return 'Chặn tại Bước 2 (InvalidSignatureError) trước khi mở khóa riêng';
    });

    recordCheck('layer1_tamper_signature', 'Phòng thủ Lớp 1 (TC-04): Lật 1 byte signature -> InvalidSignatureError', () => {
      const tampered = tamperVaultBytes(validVaultBytes, 'signature');
      let caught = null;
      try {
        verifyAndDecrypt(tampered, bob.privatePem, 'Bob@2026!SelfTest', alice.publicPem);
      } catch (err) {
        caught = err;
      }
      if (!(caught instanceof InvalidSignatureError)) {
        throw new Error(`Mong đợi InvalidSignatureError, nhận được: ${caught ? caught.name : 'không lỗi'}`);
      }
      return 'Chặn tại Bước 2 (InvalidSignatureError)';
    });

    recordCheck('layer2_tamper_ciphertext', 'Phòng thủ Lớp 2: Sửa bản mã + ký lại -> IntegrityError', () => {
      const tampered = tamperAndResignLayer2(
        validVaultBytes,
        alice.privatePem,
        'Alice@2026!SelfTest',
        'ciphertext'
      );
      let caught = null;
      try {
        verifyAndDecrypt(tampered, bob.privatePem, 'Bob@2026!SelfTest', alice.publicPem);
      } catch (err) {
        caught = err;
      }
      if (!(caught instanceof IntegrityError)) {
        throw new Error(`Mong đợi IntegrityError, nhận được: ${caught ? caught.name : 'không lỗi'}`);
      }
      return 'Chặn tại Bước 5 (IntegrityError — thẻ GCM 128-bit)';
    });

    recordCheck('layer2_tamper_aad', 'Phòng thủ Lớp 2: Giả mạo tên tệp AAD + ký lại -> IntegrityError', () => {
      const tampered = tamperAndResignLayer2(
        validVaultBytes,
        alice.privatePem,
        'Alice@2026!SelfTest',
        'aad',
        'hop_dong_gia_mao_aad.pdf'
      );
      let caught = null;
      try {
        verifyAndDecrypt(tampered, bob.privatePem, 'Bob@2026!SelfTest', alice.publicPem);
      } catch (err) {
        caught = err;
      }
      if (!(caught instanceof IntegrityError)) {
        throw new Error(`Mong đợi IntegrityError, nhận được: ${caught ? caught.name : 'không lỗi'}`);
      }
      return 'Chặn tại Bước 5 (IntegrityError — ràng buộc AAD)';
    });

    recordCheck('wrong_recipient_eve', 'Sai người nhận (TC-02 Eve): WrongKeyError', () => {
      let caught = null;
      try {
        verifyAndDecrypt(validVaultBytes, eve.privatePem, 'Eve@2026!SelfTest', alice.publicPem);
      } catch (err) {
        caught = err;
      }
      if (!(caught instanceof WrongKeyError)) {
        throw new Error(`Mong đợi WrongKeyError, nhận được: ${caught ? caught.name : 'không lỗi'}`);
      }
      return 'Chặn tại Bước 4 (WrongKeyError — RSA-OAEP)';
    });

    recordCheck('wrong_password', 'Sai mật khẩu khóa riêng (TC-05): InvalidPasswordError', () => {
      let caught = null;
      try {
        verifyAndDecrypt(validVaultBytes, bob.privatePem, 'SAI-MAT-KHAU', alice.publicPem);
      } catch (err) {
        caught = err;
      }
      if (!(caught instanceof InvalidPasswordError)) {
        throw new Error(`Mong đợi InvalidPasswordError, nhận được: ${caught ? caught.name : 'không lỗi'}`);
      }
      return 'Chặn tại Bước 3 (InvalidPasswordError)';
    });

    recordCheck('malformed_vault', 'Gói .vault hỏng JSON (TC-06): MalformedVaultError', () => {
      let caught = null;
      try {
        verifyAndDecrypt(
          Buffer.from('{"version":"1.0","version":"1.0"}', 'utf8'),
          bob.privatePem,
          'Bob@2026!SelfTest',
          alice.publicPem
        );
      } catch (err) {
        caught = err;
      }
      if (!(caught instanceof MalformedVaultError)) {
        throw new Error(`Mong đợi MalformedVaultError, nhận được: ${caught ? caught.name : 'không lỗi'}`);
      }
      return 'Chặn tại Bước 1 (MalformedVaultError)';
    });

    recordCheck('avalanche_tv3', 'Hiệu ứng thác đổ SHA-256 (TV3): 140/256 bit (54,69%)', () => {
      const av = computeAvalanche(DEFAULT_AVALANCHE_A, DEFAULT_AVALANCHE_B, true);
      if (av.diff_bits !== 140 || av.total_bits !== 256 || av.percent_vi !== '54,69%') {
        throw new Error(`Kết quả Avalanche sai: ${av.diff_bits}/${av.total_bits} (${av.percent_vi})`);
      }
      return `${av.diff_bits}/${av.total_bits} bit (${av.percent_vi})`;
    });

    async function recordCheckAsync(id, name, fn) {
      try {
        const detail = await fn();
        checks.push({ id, name, passed: true, detail: String(detail || 'OK') });
        return true;
      } catch (err) {
        checks.push({
          id,
          name,
          passed: false,
          detail: err && err.message ? err.message : String(err),
        });
        return false;
      }
    }

    await recordCheckAsync(
      'quick_benchmark_1mb',
      'Đo kiểm hiệu năng nhanh 1 MB qua Worker Thread (DES/3-DES/AES + 190B AES vs RSA)',
      async () => {
        const progressEvents = [];
        const bench = await runBenchmarksInWorker(
          { sizesMb: [1], runsPerCase: 1, runsPerCase190b: 20 },
          (evt) => progressEvents.push(evt)
        );
        if (!validateBenchmarkSchema(bench)) {
          throw new Error('Kết quả benchmark không khớp schema 5 trường TV2.');
        }
        if (bench.file_benchmarks.length !== 4 || bench.hybrid_comparison_190b.length !== 2) {
          throw new Error('Số lượng dòng benchmark không đúng kỳ vọng.');
        }
        if (progressEvents.length !== 6) {
          throw new Error(`Số sự kiện tiến độ worker không đúng kỳ vọng (${progressEvents.length}/6).`);
        }
        const aesRow = bench.file_benchmarks.find((r) => r.algorithm === 'AES-256-GCM');
        const tdesRow = bench.file_benchmarks.find((r) => r.algorithm === '3-DES-CBC');
        return `Worker OK (6/6 progress), 1 MB: AES-256-GCM=${aesRow.encrypt_ms} ms, 3-DES-CBC=${tdesRow.encrypt_ms} ms`;
      }
    );

    const allPassed = checks.every((c) => c.passed);
    const elapsedMs = Math.round((performance.now() - startMs) * 100) / 100;

    return {
      ok: true,
      data: {
        allPassed,
        platform: process.platform,
        arch: process.arch,
        electronVersion: (process.versions && process.versions.electron) || null,
        nodeVersion: process.version,
        elapsedMs,
        checks,
      },
    };
  }

  return {
    generateKeypair,
    inspectPublicKey,
    checkPassword,
    encryptFile,
    decryptVault,
    tamperVault,
    runAvalanche,
    getBenchmark,
    runSelfTest,
  };
}

module.exports = {
  DEFAULT_MAX_FILE_BYTES,
  FileTooLargeError,
  ValidationError,
  sanitizeOwnerSlug,
  sanitizeWindowsFilename,
  sanitizeSaveDefaultPath,
  formatVaultErrorVi,
  inferDecryptFailedStep,
  createIpcActions,
};
