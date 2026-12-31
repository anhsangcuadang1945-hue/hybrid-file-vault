'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { app, BrowserWindow, Menu, dialog, ipcMain, session } = require('electron');

const {
  DEFAULT_MAX_FILE_BYTES,
  createIpcActions,
  sanitizeSaveDefaultPath,
} = require('./ipcHandlers.js');

function parseCliArgs(argv) {
  let selfTestOutputPath = null;
  let demoScreenshot = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--self-test') {
      if (i + 1 < argv.length && !argv[i + 1].startsWith('--')) {
        selfTestOutputPath = argv[i + 1];
        i += 1;
      } else {
        selfTestOutputPath = path.join(process.cwd(), 'hfv-selftest.json');
      }
    } else if (arg.startsWith('--self-test=')) {
      selfTestOutputPath = arg.slice('--self-test='.length);
    } else if (arg === '--demo-screenshot') {
      demoScreenshot = true;
    }
  }

  return { selfTestOutputPath, demoScreenshot };
}

function resolveBenchmarkCandidatePaths() {
  const candidates = [
    path.resolve(__dirname, '../../../benchmark/benchmark_results.json'),
    path.resolve(__dirname, '../../benchmark/benchmark_results.json'),
  ];
  if (process.resourcesPath) {
    candidates.push(path.join(process.resourcesPath, 'benchmark', 'benchmark_results.json'));
    candidates.push(path.join(process.resourcesPath, 'benchmark_results.json'));
  }
  try {
    candidates.push(path.join(app.getAppPath(), 'benchmark_results.json'));
    candidates.push(path.join(app.getPath('userData'), 'benchmark_results.json'));
  } catch (_err) {
    // Ignore before app ready
  }
  candidates.push(path.resolve(__dirname, './crypto/default_benchmark_results.json'));
  return candidates;
}

const cli = parseCliArgs(process.argv.slice(1));
const isSelfTestMode = Boolean(cli.selfTestOutputPath);
let mainWindow = null;

function registerIpcHandlers(actions) {
  ipcMain.handle('app:info', async () => ({
    ok: true,
    data: {
      name: 'Hybrid File Vault',
      version: app.getVersion(),
      platform: process.platform,
      arch: process.arch,
      electronVersion: process.versions.electron || null,
      nodeVersion: process.version,
      maxFileBytes: DEFAULT_MAX_FILE_BYTES,
      demoMode: cli.demoScreenshot,
    },
  }));

  ipcMain.handle('dialog:openFile', async (event, options = {}) => {
    try {
      const ownerWin = BrowserWindow.fromWebContents(event.sender) || mainWindow;
      const result = await dialog.showOpenDialog(ownerWin, {
        title: typeof options.title === 'string' ? options.title : 'Chọn tệp',
        filters: Array.isArray(options.filters) ? options.filters : [{ name: 'Tất cả tệp', extensions: ['*'] }],
        properties: ['openFile'],
      });
      if (result.canceled || !Array.isArray(result.filePaths) || result.filePaths.length === 0) {
        return { ok: true, data: { canceled: true } };
      }
      const chosenPath = result.filePaths[0];
      const stat = fs.statSync(chosenPath);
      if (!stat.isFile()) {
        return {
          ok: false,
          errorCode: 'ValidationError',
          messageVi: 'Đường dẫn đã chọn không phải là tệp hợp lệ.',
        };
      }
      return {
        ok: true,
        data: {
          canceled: false,
          filePath: chosenPath,
          fileName: path.basename(chosenPath),
          size: stat.size,
        },
      };
    } catch (_err) {
      return {
        ok: false,
        errorCode: 'ValidationError',
        messageVi: 'Không thể mở hoặc đọc thông tin tệp đã chọn.',
      };
    }
  });

  ipcMain.handle('dialog:saveFile', async (event, options = {}) => {
    try {
      const ownerWin = BrowserWindow.fromWebContents(event.sender) || mainWindow;
      const safeDefaultPath = sanitizeSaveDefaultPath(options.defaultPath);
      const result = await dialog.showSaveDialog(ownerWin, {
        title: typeof options.title === 'string' ? options.title : 'Lưu tệp',
        defaultPath: safeDefaultPath,
        filters: Array.isArray(options.filters) ? options.filters : [{ name: 'Tất cả tệp', extensions: ['*'] }],
      });
      if (result.canceled || !result.filePath) {
        return { ok: true, data: { canceled: true } };
      }

      let outBuf;
      if (Buffer.isBuffer(options.contentBytes) || options.contentBytes instanceof Uint8Array) {
        outBuf = Buffer.from(
          options.contentBytes.buffer,
          options.contentBytes.byteOffset,
          options.contentBytes.byteLength
        );
      } else if (typeof options.contentBase64 === 'string') {
        outBuf = options.contentBase64.length === 0
          ? Buffer.alloc(0)
          : Buffer.from(options.contentBase64, 'base64');
      } else if (typeof options.contentText === 'string') {
        outBuf = Buffer.from(options.contentText, 'utf8');
      } else {
        return {
          ok: false,
          errorCode: 'ValidationError',
          messageVi: 'Không có dữ liệu hợp lệ để ghi ra tệp.',
        };
      }

      fs.writeFileSync(result.filePath, outBuf);
      return {
        ok: true,
        data: {
          canceled: false,
          filePath: result.filePath,
          fileName: path.basename(result.filePath),
          bytesWritten: outBuf.length,
        },
      };
    } catch (_err) {
      return {
        ok: false,
        errorCode: 'ValidationError',
        messageVi: 'Không thể ghi tệp xuống đĩa. Vui lòng kiểm tra quyền ghi hoặc dung lượng ổ đĩa.',
      };
    }
  });

  ipcMain.handle('vault:generateKeypair', async (_event, payload) => actions.generateKeypair(payload));
  ipcMain.handle('vault:inspectPublicKey', async (_event, payload) => actions.inspectPublicKey(payload));
  ipcMain.handle('vault:checkPassword', async (_event, payload) => actions.checkPassword(payload));
  ipcMain.handle('vault:encryptFile', async (_event, payload) => actions.encryptFile(payload));
  ipcMain.handle('vault:decryptVault', async (_event, payload) => actions.decryptVault(payload));
  ipcMain.handle('vault:tamperVault', async (_event, payload) => actions.tamperVault(payload));
  ipcMain.handle('vault:runAvalanche', async (_event, payload) => actions.runAvalanche(payload));
  ipcMain.handle('vault:getBenchmark', async (event, payload) => {
    const safePayload = payload && typeof payload === 'object' ? { ...payload } : {};
    if (safePayload.runLive) {
      safePayload.onProgress = (progressEvt) => {
        if (!event.sender.isDestroyed()) {
          event.sender.send('benchmark:progress', progressEvt);
        }
      };
    }
    return actions.getBenchmark(safePayload);
  });
  ipcMain.handle('vault:runSelfTest', async () => actions.runSelfTest());
}

function buildAppMenu() {
  const template = [
    {
      label: 'Tệp',
      submenu: [
        { role: 'reload', label: 'Tải lại giao diện' },
        { type: 'separator' },
        { role: 'quit', label: 'Thoát Hybrid File Vault' },
      ],
    },
    {
      label: 'Chỉnh sửa',
      submenu: [
        { role: 'undo', label: 'Hoàn tác' },
        { role: 'redo', label: 'Làm lại' },
        { type: 'separator' },
        { role: 'cut', label: 'Cắt' },
        { role: 'copy', label: 'Sao chép' },
        { role: 'paste', label: 'Dán' },
        { role: 'selectAll', label: 'Chọn tất cả' },
      ],
    },
    {
      label: 'Hiển thị',
      submenu: [
        { role: 'resetZoom', label: 'Thu phóng mặc định (100%)' },
        { role: 'zoomIn', label: 'Phóng to' },
        { role: 'zoomOut', label: 'Thu nhỏ' },
        { type: 'separator' },
        { role: 'togglefullscreen', label: 'Toàn màn hình' },
      ],
    },
    {
      label: 'Trợ giúp',
      submenu: [
        {
          label: 'Giới thiệu Hybrid File Vault',
          click: () => {
            if (!mainWindow) return;
            dialog.showMessageBox(mainWindow, {
              type: 'info',
              title: 'Giới thiệu Hybrid File Vault',
              message: 'Hybrid File Vault — Mã hóa Lai & Chữ ký số Offline',
              detail:
                'Đồ án Cơ sở An toàn thông tin (PTIT)\n' +
                'Kiến trúc: AES-256-GCM (kèm AAD) + RSA-2048 OAEP-SHA256 + RSA-PSS-SHA256 (Encrypt-then-Sign)\n' +
                'Chế độ: 100% Ngoại tuyến (Khóa toàn bộ kết nối mạng ngoài)\n' +
                `Electron ${process.versions.electron || '-'} • Node ${process.version}`,
            });
          },
        },
      ],
    },
  ];
  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}

function createMainWindow() {
  const win = new BrowserWindow({
    width: 1280,
    height: cli.demoScreenshot ? 840 : 860,
    minWidth: 1024,
    minHeight: 700,
    center: cli.demoScreenshot,
    show: false,
    backgroundColor: '#0b1220',
    title: 'Hybrid File Vault — Mã hóa Lai & Chữ ký số Offline',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
      allowRunningInsecureContent: false,
    },
  });

  // Block popups and ALL renderer navigations (including stray file:// drops outside dropzones)
  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  win.webContents.on('will-navigate', (event) => {
    event.preventDefault();
  });

  if (!isSelfTestMode) {
    win.once('ready-to-show', () => {
      if (cli.demoScreenshot) {
        win.center();
      }
      win.show();
    });
  }

  win.on('closed', () => {
    mainWindow = null;
  });

  const indexHtmlPath = path.join(__dirname, '../renderer/index.html');
  const loadOptions = cli.demoScreenshot ? { query: { demo: '1' } } : undefined;
  win.loadFile(indexHtmlPath, loadOptions);

  mainWindow = win;
  return win;
}

function runElectronSelfTest(win, outputPath) {
  const consoleErrors = [];
  const pageErrors = [];
  let finalized = false;

  function writeAndExit(report, exitCode) {
    if (finalized) return;
    finalized = true;
    try {
      const resolvedOut = path.resolve(outputPath);
      fs.mkdirSync(path.dirname(resolvedOut), { recursive: true });
      fs.writeFileSync(resolvedOut, JSON.stringify(report, null, 2), 'utf8');
    } catch (writeErr) {
      process.stderr.write(`[self-test] Failed writing report: ${writeErr.message}\n`);
      app.exit(1);
      return;
    }
    app.exit(exitCode);
  }

  const safetyTimer = setTimeout(() => {
    writeAndExit(
      {
        allPassed: false,
        bootstrapReady: 'timeout',
        timestamp: new Date().toISOString(),
        platform: process.platform,
        arch: process.arch,
        electronVersion: process.versions.electron || null,
        nodeVersion: process.version,
        domTabsCount: 0,
        domPanelsCount: 0,
        contextIsolated: false,
        consoleErrors,
        pageErrors: [...pageErrors, 'Self-test timeout after 60s'],
        selfTest: null,
      },
      1
    );
  }, 60_000);

  win.webContents.on('console-message', (event) => {
    const lvl = event && typeof event.level !== 'undefined' ? event.level : '';
    const msg = event && typeof event.message === 'string' ? event.message : '';
    const isError =
      lvl === 'error' ||
      lvl === 3 ||
      ((lvl === 'warning' || lvl === 2) && msg.includes('Content Security Policy'));
    if (isError) {
      consoleErrors.push({
        level: lvl,
        message: msg,
        line: event.lineNumber,
        sourceId: event.sourceId,
      });
    }
  });

  win.webContents.on('did-fail-load', (_event, errorCode, errorDescription, validatedURL) => {
    pageErrors.push(`did-fail-load (${errorCode}): ${errorDescription} [${validatedURL}]`);
  });

  win.webContents.on('render-process-gone', (_event, details) => {
    pageErrors.push(`render-process-gone: ${details ? details.reason : 'unknown'}`);
  });

  win.webContents.once('did-finish-load', async () => {
    try {
      const rendererResult = await win.webContents.executeJavaScript(`
        (async () => {
          const bootstrapReady = await new Promise((resolve) => {
            const deadline = Date.now() + 15000;
            const poll = () => {
              const readyState = document.documentElement.dataset.bootstrapReady;
              if (readyState === 'true' || readyState === 'error') {
                resolve(readyState);
                return;
              }
              if (Date.now() >= deadline) {
                resolve('timeout');
                return;
              }
              setTimeout(poll, 25);
            };
            poll();
          });

          const domTabsCount = document.querySelectorAll('[data-tab-target]').length;
          const domPanelsCount = document.querySelectorAll('[data-tab-panel]').length;
          const avalancheBitCells = document.querySelectorAll('#avBitMatrix .bit-cell').length;
          const symmetricChartSvg = Boolean(document.querySelector('#chartSymmetricContainer svg'));
          const hybridChartSvg = Boolean(document.querySelector('#chartHybridContainer svg'));
          const contextIsolated =
            typeof window.require === 'undefined' &&
            typeof window.process === 'undefined' &&
            typeof window.vaultAPI === 'object' &&
            typeof window.vaultAPI.runSelfTest === 'function';
          const appTitle = document.title;

          if (bootstrapReady !== 'true') {
            return {
              bootstrapReady,
              appTitle,
              domTabsCount,
              domPanelsCount,
              avalancheBitCells,
              symmetricChartSvg,
              hybridChartSvg,
              contextIsolated,
              pwCheckOk: false,
              uint8IpcRoundtripOk: false,
              selfTestRes: null,
            };
          }

          const pwCheck = await window.vaultAPI.checkPassword({ password: 'Ptit@2026!Secure' });
          const selfTestRes = await window.vaultAPI.runSelfTest();

          // Verify binary Uint8Array transfer directly across Electron IPC structured clone
          let uint8IpcRoundtripOk = false;
          const kpA = await window.vaultAPI.generateKeypair({ ownerName: 'ipc_a', password: 'Ipc@2026!Pass', keySize: 2048 });
          if (kpA && kpA.ok) {
            const sampleBytes = new Uint8Array([0, 1, 2, 127, 128, 254, 255]);
            const enc = await window.vaultAPI.encryptFile({
              fileBytes: sampleBytes,
              fileName: 'ipc_binary.bin',
              recipientPubPem: kpA.data.publicPemText,
              senderPrivPem: kpA.data.privatePemText,
              senderPassword: 'Ipc@2026!Pass',
            });
            if (enc && enc.ok && enc.data.vaultBytes instanceof Uint8Array && !('vaultText' in enc.data)) {
              const dec = await window.vaultAPI.decryptVault({
                vaultBytes: enc.data.vaultBytes,
                recipientPrivPem: kpA.data.privatePemText,
                recipientPassword: 'Ipc@2026!Pass',
                senderPubPem: kpA.data.publicPemText,
              });
              uint8IpcRoundtripOk = Boolean(
                dec &&
                  dec.ok &&
                  dec.data.plaintextBytes instanceof Uint8Array &&
                  dec.data.plaintextBytes.length === sampleBytes.length &&
                  sampleBytes.every((v, i) => dec.data.plaintextBytes[i] === v)
              );
            }
          }

          return {
            bootstrapReady,
            appTitle,
            domTabsCount,
            domPanelsCount,
            avalancheBitCells,
            symmetricChartSvg,
            hybridChartSvg,
            contextIsolated,
            pwCheckOk: Boolean(pwCheck && pwCheck.ok && pwCheck.data && pwCheck.data.meets_admin_ptit),
            uint8IpcRoundtripOk,
            selfTestRes,
          };
        })()
      `);

      clearTimeout(safetyTimer);
      const bootstrapReady = rendererResult ? rendererResult.bootstrapReady : 'error';
      if (bootstrapReady !== 'true') {
        pageErrors.push(`Renderer bootstrap did not reach ready state: ${bootstrapReady}`);
      }

      const selfTestData =
        rendererResult && rendererResult.selfTestRes && rendererResult.selfTestRes.ok
          ? rendererResult.selfTestRes.data
          : null;

      const allPassed = Boolean(
        rendererResult &&
          bootstrapReady === 'true' &&
          rendererResult.domTabsCount === 4 &&
          rendererResult.domPanelsCount === 4 &&
          rendererResult.avalancheBitCells === 256 &&
          rendererResult.contextIsolated === true &&
          rendererResult.pwCheckOk === true &&
          rendererResult.uint8IpcRoundtripOk === true &&
          consoleErrors.length === 0 &&
          pageErrors.length === 0 &&
          selfTestData &&
          selfTestData.allPassed === true
      );

      const report = {
        allPassed,
        bootstrapReady,
        timestamp: new Date().toISOString(),
        platform: process.platform,
        arch: process.arch,
        electronVersion: process.versions.electron || null,
        nodeVersion: process.version,
        appTitle: rendererResult ? rendererResult.appTitle : '',
        domTabsCount: rendererResult ? rendererResult.domTabsCount : 0,
        domPanelsCount: rendererResult ? rendererResult.domPanelsCount : 0,
        avalancheBitCells: rendererResult ? rendererResult.avalancheBitCells : 0,
        symmetricChartSvg: Boolean(rendererResult && rendererResult.symmetricChartSvg),
        hybridChartSvg: Boolean(rendererResult && rendererResult.hybridChartSvg),
        contextIsolated: Boolean(rendererResult && rendererResult.contextIsolated),
        uint8IpcRoundtripOk: Boolean(rendererResult && rendererResult.uint8IpcRoundtripOk),
        consoleErrors,
        pageErrors,
        selfTest: selfTestData,
      };

      writeAndExit(report, allPassed ? 0 : 1);
    } catch (err) {
      clearTimeout(safetyTimer);
      pageErrors.push(`executeJavaScript error: ${err && err.message ? err.message : String(err)}`);
      writeAndExit(
        {
          allPassed: false,
          bootstrapReady: 'error',
          timestamp: new Date().toISOString(),
          platform: process.platform,
          arch: process.arch,
          electronVersion: process.versions.electron || null,
          nodeVersion: process.version,
          domTabsCount: 0,
          domPanelsCount: 0,
          contextIsolated: false,
          consoleErrors,
          pageErrors,
          selfTest: null,
        },
        1
      );
    }
  });
}

app.whenReady().then(() => {
  // Enforce strict 100% offline boundary: cancel any non-file:// network request
  session.defaultSession.webRequest.onBeforeRequest((details, callback) => {
    const url = details.url || '';
    const isLocalFile = url.startsWith('file://') || url.startsWith('devtools://');
    callback({ cancel: !isLocalFile });
  });

  const actions = createIpcActions({
    benchmarkPaths: resolveBenchmarkCandidatePaths(),
    maxFileBytes: DEFAULT_MAX_FILE_BYTES,
  });

  registerIpcHandlers(actions);
  if (!isSelfTestMode) {
    buildAppMenu();
  }

  const win = createMainWindow();
  if (isSelfTestMode) {
    runElectronSelfTest(win, cli.selfTestOutputPath);
  }

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0 && !isSelfTestMode) {
      createMainWindow();
    }
  });
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') {
    app.quit();
  }
});
