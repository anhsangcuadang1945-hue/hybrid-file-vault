#!/usr/bin/env node
'use strict';

/**
 * Cầu nối JSON stdin/stdout phục vụ kiểm thử tương thích hai chiều Python ↔ Desktop JS (Node & Electron BoringSSL).
 * Hỗ trợ các lệnh: keygen, fingerprint, encrypt, decrypt, tamper_l1, tamper_l2, avalanche, benchmark.
 */

const {
  generateRsaKeypair,
  encryptAndSign,
  verifyAndDecrypt,
  tamperVaultBytes,
  tamperAndResignLayer2,
  computeAvalanche,
} = require('../src/main/crypto/vaultEngine.js');
const { computePublicKeyFingerprint } = require('../src/main/crypto/pkcs8Codec.js');
const { runBenchmarks } = require('../src/main/crypto/benchmarkRunner.js');

function decodeBase64Field(payload, fieldName, { allowEmpty = false } = {}) {
  const value = payload[fieldName];
  if (typeof value !== 'string') {
    throw new TypeError(`Trường '${fieldName}' phải là chuỗi Base64.`);
  }
  if (value.length === 0) {
    if (allowEmpty) {
      return Buffer.alloc(0);
    }
    throw new RangeError(`Trường '${fieldName}' không được rỗng.`);
  }
  if (value.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) {
    throw new RangeError(`Trường '${fieldName}' không đúng định dạng Base64.`);
  }
  const buf = Buffer.from(value, 'base64');
  if (buf.toString('base64') !== value) {
    throw new RangeError(`Trường '${fieldName}' chứa dữ liệu Base64 không chuẩn.`);
  }
  return buf;
}

function dispatchCommand(payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new TypeError('Dữ liệu yêu cầu JSON phải là một đối tượng.');
  }

  const cmd = payload.cmd;
  switch (cmd) {
    case 'keygen': {
      const keySize =
        payload.keySize !== undefined
          ? payload.keySize
          : payload.key_size !== undefined
            ? payload.key_size
            : 2048;
      const { privatePem, publicPem, fingerprint } = generateRsaKeypair(payload.password, keySize);
      return {
        private_pem_b64: privatePem.toString('base64'),
        public_pem_b64: publicPem.toString('base64'),
        fingerprint,
      };
    }

    case 'fingerprint': {
      const pubBuf =
        typeof payload.public_pem_b64 === 'string'
          ? decodeBase64Field(payload, 'public_pem_b64', { allowEmpty: true })
          : typeof payload.public_pem === 'string'
            ? Buffer.from(payload.public_pem, 'utf8')
            : null;
      if (!pubBuf) {
        throw new TypeError("Thiếu trường 'public_pem_b64' (hoặc 'public_pem').");
      }
      return computePublicKeyFingerprint(pubBuf);
    }

    case 'encrypt': {
      const fileBytes = decodeBase64Field(payload, 'file_bytes_b64', { allowEmpty: true });
      const recipientPubPem = decodeBase64Field(payload, 'recipient_pub_pem_b64', {
        allowEmpty: true,
      });
      const senderPrivPem = decodeBase64Field(payload, 'sender_priv_pem_b64', {
        allowEmpty: true,
      });
      const { vaultBytes, summary } = encryptAndSign(
        fileBytes,
        payload.filename,
        recipientPubPem,
        senderPrivPem,
        payload.sender_password
      );
      return {
        vault_bytes_b64: vaultBytes.toString('base64'),
        summary,
      };
    }

    case 'decrypt': {
      const vaultBytes = decodeBase64Field(payload, 'vault_bytes_b64', { allowEmpty: true });
      const recipientPrivPem = decodeBase64Field(payload, 'recipient_priv_pem_b64', {
        allowEmpty: true,
      });
      const senderPubPem = decodeBase64Field(payload, 'sender_pub_pem_b64', { allowEmpty: true });
      const out = verifyAndDecrypt(
        vaultBytes,
        recipientPrivPem,
        payload.recipient_password,
        senderPubPem
      );
      return {
        plaintext_bytes_b64: out.plaintext_bytes.toString('base64'),
        filename: out.filename,
        signature_valid: out.signature_valid,
        integrity_valid: out.integrity_valid,
        sha256_plaintext: out.sha256_plaintext,
        elapsed_ms: out.elapsed_ms,
      };
    }

    case 'tamper_l1': {
      const vaultBytes = decodeBase64Field(payload, 'vault_bytes_b64', { allowEmpty: true });
      const target = payload.target !== undefined ? payload.target : 'ciphertext';
      const tampered = tamperVaultBytes(vaultBytes, target);
      return {
        vault_bytes_b64: tampered.toString('base64'),
      };
    }

    case 'tamper_l2': {
      const vaultBytes = decodeBase64Field(payload, 'vault_bytes_b64', { allowEmpty: true });
      const senderPrivPem = decodeBase64Field(payload, 'sender_priv_pem_b64', {
        allowEmpty: true,
      });
      const mode = payload.mode !== undefined ? payload.mode : 'ciphertext';
      const newFilename =
        payload.new_filename !== undefined
          ? payload.new_filename
          : payload.newFilename !== undefined
            ? payload.newFilename
            : 'tai_lieu_gia_mao_aad.pdf';
      const tampered = tamperAndResignLayer2(
        vaultBytes,
        senderPrivPem,
        payload.sender_password,
        mode,
        newFilename
      );
      return {
        vault_bytes_b64: tampered.toString('base64'),
      };
    }

    case 'avalanche': {
      const textA = payload.text_a !== undefined ? payload.text_a : payload.textA;
      const textB = payload.text_b !== undefined ? payload.text_b : payload.textB;
      const strictOneChar =
        payload.strict_one_char !== undefined
          ? payload.strict_one_char
          : payload.strictOneChar !== undefined
            ? payload.strictOneChar
            : true;
      return computeAvalanche(textA, textB, strictOneChar);
    }

    case 'benchmark': {
      const opts = {};
      if (payload.sizes_mb !== undefined || payload.sizesMb !== undefined) {
        opts.sizesMb = payload.sizes_mb !== undefined ? payload.sizes_mb : payload.sizesMb;
      }
      if (payload.runs_per_case !== undefined || payload.runsPerCase !== undefined) {
        opts.runsPerCase =
          payload.runs_per_case !== undefined ? payload.runs_per_case : payload.runsPerCase;
      }
      if (payload.runs_per_case_190b !== undefined || payload.runsPerCase190b !== undefined) {
        opts.runsPerCase190b =
          payload.runs_per_case_190b !== undefined
            ? payload.runs_per_case_190b
            : payload.runsPerCase190b;
      }
      if (payload.save_path !== undefined || payload.savePath !== undefined) {
        opts.savePath = payload.save_path !== undefined ? payload.save_path : payload.savePath;
      }
      return runBenchmarks(opts);
    }

    default:
      throw new RangeError(`Lệnh CLI interop không được hỗ trợ: ${String(cmd)}`);
  }
}

async function readStdinUtf8() {
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8'));
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function main() {
  let response;
  try {
    const rawInput = await readStdinUtf8();
    const payload = JSON.parse(rawInput);
    const result = dispatchCommand(payload);
    response = { ok: true, result };
  } catch (err) {
    response = {
      ok: false,
      errorCode: err && typeof err.name === 'string' ? err.name : 'Error',
      message: err && typeof err.message === 'string' ? err.message : String(err),
    };
  }
  process.stdout.write(`${JSON.stringify(response)}\n`);
}

if (require.main === module) {
  main();
}

module.exports = {
  dispatchCommand,
};
