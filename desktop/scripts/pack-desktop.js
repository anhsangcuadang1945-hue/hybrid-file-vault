#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');

const DESKTOP_DIR = path.resolve(__dirname, '..');
const REPO_ROOT = path.resolve(DESKTOP_DIR, '..');
const RELEASE_DIR = path.join(DESKTOP_DIR, 'release');
const BENCHMARK_SRC = path.join(REPO_ROOT, 'benchmark', 'benchmark_results.json');
const DEFAULT_BENCHMARK_DST = path.join(
  DESKTOP_DIR,
  'src',
  'main',
  'crypto',
  'default_benchmark_results.json'
);

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) {
      c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function computeCrc32(buf) {
  if (typeof zlib.crc32 === 'function') {
    return zlib.crc32(buf) >>> 0;
  }
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    crc = CRC32_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function toDosDateTime(date) {
  const year = Math.max(1980, Math.min(2107, date.getFullYear()));
  const dosTime =
    ((date.getHours() & 0x1f) << 11) |
    ((date.getMinutes() & 0x3f) << 5) |
    ((date.getSeconds() >> 1) & 0x1f);
  const dosDate =
    (((year - 1980) & 0x7f) << 9) |
    (((date.getMonth() + 1) & 0x0f) << 5) |
    (date.getDate() & 0x1f);
  return { dosTime, dosDate };
}

function collectFilesRecursive(rootDir, prefix) {
  const entries = [];
  const stack = [{ absDir: rootDir, relPrefix: prefix }];
  while (stack.length > 0) {
    const { absDir, relPrefix } = stack.pop();
    const items = fs.readdirSync(absDir, { withFileTypes: true });
    items.sort((a, b) => a.name.localeCompare(b.name));
    for (const item of items) {
      const absPath = path.join(absDir, item.name);
      const zipPath = `${relPrefix}/${item.name}`;
      if (item.isDirectory()) {
        stack.push({ absDir: absPath, relPrefix: zipPath });
      } else if (item.isFile()) {
        entries.push({ absPath, zipPath });
      }
    }
  }
  entries.sort((a, b) => a.zipPath.localeCompare(b.zipPath));
  return entries;
}

const MAX_UINT32 = 0xffffffff;
const MAX_UINT16 = 0xffff;
const VALID_PLATFORMS = new Set(['win32', 'linux']);

function writeAllSync(fd, buf) {
  let written = 0;
  while (written < buf.length) {
    const n = fs.writeSync(fd, buf, written, buf.length - written);
    if (n <= 0) {
      throw new Error(`Short write while creating ZIP archive (${written}/${buf.length} bytes)`);
    }
    written += n;
  }
}

/**
 * Create a standard PKZIP archive (DEFLATE / STORE) with zero external CLI dependencies,
 * working identically on Linux and Windows CI runners.
 */
function createPortableZip(sourceDir, topFolderName, outputZipPath) {
  const files = collectFilesRecursive(sourceDir, topFolderName);
  if (files.length > MAX_UINT16) {
    throw new RangeError(`ZIP32 entry count limit exceeded (${files.length} > ${MAX_UINT16})`);
  }

  const tmpZipPath = `${outputZipPath}.tmp`;
  fs.mkdirSync(path.dirname(outputZipPath), { recursive: true });
  let fd = fs.openSync(tmpZipPath, 'w');

  const centralDirRecords = [];
  let offset = 0;

  try {
    for (const file of files) {
      const stat = fs.statSync(file.absPath);
      const rawData = fs.readFileSync(file.absPath);
      const crc = computeCrc32(rawData);
      const deflated = zlib.deflateRawSync(rawData, { level: 6 });

      const useDeflate = deflated.length < rawData.length;
      const compMethod = useDeflate ? 8 : 0;
      const payload = useDeflate ? deflated : rawData;

      if (rawData.length > MAX_UINT32 || payload.length > MAX_UINT32) {
        throw new RangeError(
          `ZIP32 entry size limit exceeded for ${file.zipPath} (raw=${rawData.length}, compressed=${payload.length})`
        );
      }
      if (offset > MAX_UINT32) {
        throw new RangeError(`ZIP32 local header offset limit exceeded (${offset} > ${MAX_UINT32})`);
      }

      const nameBuf = Buffer.from(file.zipPath, 'utf8');
      if (nameBuf.length > MAX_UINT16) {
        throw new RangeError(`ZIP32 filename length limit exceeded for ${file.zipPath}`);
      }
      const { dosTime, dosDate } = toDosDateTime(stat.mtime);
      const flags = 0x0800; // UTF-8 filename encoding

      const localHeader = Buffer.alloc(30 + nameBuf.length);
      localHeader.writeUInt32LE(0x04034b50, 0);
      localHeader.writeUInt16LE(20, 4); // version needed: 2.0
      localHeader.writeUInt16LE(flags, 6);
      localHeader.writeUInt16LE(compMethod, 8);
      localHeader.writeUInt16LE(dosTime, 10);
      localHeader.writeUInt16LE(dosDate, 12);
      localHeader.writeUInt32LE(crc, 14);
      localHeader.writeUInt32LE(payload.length, 18);
      localHeader.writeUInt32LE(rawData.length, 22);
      localHeader.writeUInt16LE(nameBuf.length, 26);
      localHeader.writeUInt16LE(0, 28);
      nameBuf.copy(localHeader, 30);

      writeAllSync(fd, localHeader);
      if (payload.length > 0) {
        writeAllSync(fd, payload);
      }

      const cdEntry = Buffer.alloc(46 + nameBuf.length);
      cdEntry.writeUInt32LE(0x02014b50, 0);
      cdEntry.writeUInt16LE(20, 4); // version made by
      cdEntry.writeUInt16LE(20, 6); // version needed
      cdEntry.writeUInt16LE(flags, 8);
      cdEntry.writeUInt16LE(compMethod, 10);
      cdEntry.writeUInt16LE(dosTime, 12);
      cdEntry.writeUInt16LE(dosDate, 14);
      cdEntry.writeUInt32LE(crc, 16);
      cdEntry.writeUInt32LE(payload.length, 20);
      cdEntry.writeUInt32LE(rawData.length, 24);
      cdEntry.writeUInt16LE(nameBuf.length, 28);
      cdEntry.writeUInt16LE(0, 30); // extra len
      cdEntry.writeUInt16LE(0, 32); // comment len
      cdEntry.writeUInt16LE(0, 34); // disk number start
      cdEntry.writeUInt16LE(0, 36); // internal attrs
      cdEntry.writeUInt32LE(0, 38); // external attrs
      cdEntry.writeUInt32LE(offset, 42); // local header offset
      nameBuf.copy(cdEntry, 46);

      centralDirRecords.push(cdEntry);
      offset += localHeader.length + payload.length;
    }

    const cdOffset = offset;
    if (cdOffset > MAX_UINT32) {
      throw new RangeError(`ZIP32 central directory offset limit exceeded (${cdOffset} > ${MAX_UINT32})`);
    }
    const cdBuf = Buffer.concat(centralDirRecords);
    if (cdBuf.length > MAX_UINT32) {
      throw new RangeError(`ZIP32 central directory size limit exceeded (${cdBuf.length} > ${MAX_UINT32})`);
    }
    writeAllSync(fd, cdBuf);

    const eocd = Buffer.alloc(22);
    eocd.writeUInt32LE(0x06054b50, 0);
    eocd.writeUInt16LE(0, 4);
    eocd.writeUInt16LE(0, 6);
    eocd.writeUInt16LE(centralDirRecords.length, 8);
    eocd.writeUInt16LE(centralDirRecords.length, 10);
    eocd.writeUInt32LE(cdBuf.length, 12);
    eocd.writeUInt32LE(cdOffset, 16);
    eocd.writeUInt16LE(0, 20);
    writeAllSync(fd, eocd);

    fs.closeSync(fd);
    fd = -1;
    fs.renameSync(tmpZipPath, outputZipPath);
  } catch (err) {
    if (fd !== -1) {
      try {
        fs.closeSync(fd);
      } catch {
        // Ignore close errors while cleaning up failed archive
      }
      fd = -1;
    }
    try {
      if (fs.existsSync(tmpZipPath)) {
        fs.unlinkSync(tmpZipPath);
      }
    } catch {
      // Ignore cleanup errors
    }
    throw err;
  }

  return { fileCount: files.length, zipBytes: fs.statSync(outputZipPath).size };
}

function syncDefaultBenchmarks() {
  if (!fs.existsSync(BENCHMARK_SRC)) {
    throw new Error(`Missing benchmark source file: ${BENCHMARK_SRC}`);
  }
  const raw = fs.readFileSync(BENCHMARK_SRC, 'utf8');
  const parsed = JSON.parse(raw);
  if (!Array.isArray(parsed.file_benchmarks) || parsed.file_benchmarks.length !== 12) {
    throw new Error('Invalid benchmark_results.json: expected 12 file_benchmarks entries');
  }
  fs.mkdirSync(path.dirname(DEFAULT_BENCHMARK_DST), { recursive: true });
  fs.writeFileSync(DEFAULT_BENCHMARK_DST, `${JSON.stringify(parsed, null, 2)}\n`, 'utf8');
  return parsed;
}

function parsePlatforms(argv) {
  let rawValue = 'all';
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--platform' && argv[i + 1]) {
      rawValue = argv[i + 1];
      break;
    }
    if (argv[i].startsWith('--platform=')) {
      rawValue = argv[i].slice('--platform='.length);
      break;
    }
  }

  const normalized = rawValue.trim().toLowerCase();
  if (!normalized || normalized === 'all') {
    return ['win32', 'linux'];
  }

  const tokens = normalized.split(',').map((s) => s.trim()).filter(Boolean);
  if (tokens.length === 0 || tokens.includes('all')) {
    return ['win32', 'linux'];
  }

  const unique = [];
  for (const token of tokens) {
    if (!VALID_PLATFORMS.has(token)) {
      throw new Error(
        `Unsupported --platform value "${token}". Expected one of: win32, linux, all.`
      );
    }
    if (!unique.includes(token)) {
      unique.push(token);
    }
  }
  return unique;
}

async function main() {
  const platforms = parsePlatforms(process.argv.slice(2));
  const pkgJson = JSON.parse(fs.readFileSync(path.join(DESKTOP_DIR, 'package.json'), 'utf8'));
  const electronPkg = JSON.parse(
    fs.readFileSync(path.join(DESKTOP_DIR, 'node_modules', 'electron', 'package.json'), 'utf8')
  );

  console.log('[pack-desktop] Syncing benchmark_results.json -> src/main/crypto/default_benchmark_results.json');
  syncDefaultBenchmarks();

  const { packager } = await import('@electron/packager');
  fs.mkdirSync(RELEASE_DIR, { recursive: true });

  console.log(
    `[pack-desktop] Packaging HybridFileVault v${pkgJson.version} (Electron ${electronPkg.version}) for platforms: ${platforms.join(', ')}`
  );

  const appPaths = await packager({
    dir: DESKTOP_DIR,
    name: 'HybridFileVault',
    executableName: 'HybridFileVault',
    out: RELEASE_DIR,
    platform: platforms,
    arch: 'x64',
    electronVersion: electronPkg.version,
    appVersion: pkgJson.version,
    overwrite: true,
    asar: false,
    prune: true,
    ignore: [/^\/release($|\/)/, /^\/test($|\/)/, /^\/scripts($|\/)/],
    win32metadata: {
      CompanyName: 'PTIT CSAT',
      FileDescription: 'Hybrid File Vault - Ma hoa lai AES-256-GCM + RSA-2048 Offline',
      OriginalFilename: 'HybridFileVault.exe',
      ProductName: 'Hybrid File Vault',
      InternalName: 'HybridFileVault',
    },
  });

  for (const appPath of appPaths) {
    const resourcesAppDir = path.join(appPath, 'resources', 'app');
    const bundledBenchPath = path.join(resourcesAppDir, 'benchmark_results.json');
    fs.copyFileSync(DEFAULT_BENCHMARK_DST, bundledBenchPath);

    const requiredFiles = [
      path.join(resourcesAppDir, 'src', 'main', 'main.js'),
      path.join(resourcesAppDir, 'src', 'main', 'benchmarkWorker.js'),
      path.join(resourcesAppDir, 'src', 'main', 'crypto', 'default_benchmark_results.json'),
      bundledBenchPath,
    ];
    for (const reqFile of requiredFiles) {
      if (!fs.existsSync(reqFile)) {
        throw new Error(`Expected packaged file missing: ${reqFile}`);
      }
    }
    console.log(`[pack-desktop] Verified packaged app: ${appPath}`);
  }

  const winDir = path.join(RELEASE_DIR, 'HybridFileVault-win32-x64');
  if (platforms.includes('win32') && fs.existsSync(winDir)) {
    const zipPath = path.join(RELEASE_DIR, 'HybridFileVault-win32-x64-portable.zip');
    console.log(`[pack-desktop] Creating portable ZIP: ${zipPath}`);
    const { fileCount, zipBytes } = createPortableZip(winDir, 'HybridFileVault-win32-x64', zipPath);
    console.log(
      `[pack-desktop] Created ${path.basename(zipPath)} (${fileCount} files, ${(zipBytes / (1024 * 1024)).toFixed(2)} MB)`
    );
  }

  console.log('[pack-desktop] Packaging complete.');
}

if (require.main === module) {
  main().catch((err) => {
    console.error('[pack-desktop] FAILED:', err);
    process.exit(1);
  });
}

module.exports = {
  parsePlatforms,
  createPortableZip,
  writeAllSync,
};
