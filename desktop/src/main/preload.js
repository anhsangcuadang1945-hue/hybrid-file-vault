'use strict';

const { contextBridge, ipcRenderer, webUtils } = require('electron');

const vaultAPI = Object.freeze({
  getAppInfo: () => ipcRenderer.invoke('app:info'),
  dialogOpenFile: (options) => ipcRenderer.invoke('dialog:openFile', options || {}),
  dialogSaveFile: (options) => ipcRenderer.invoke('dialog:saveFile', options || {}),
  getPathForFile: (file) => {
    try {
      if (webUtils && typeof webUtils.getPathForFile === 'function') {
        const resolved = webUtils.getPathForFile(file);
        return typeof resolved === 'string' && resolved.length > 0 ? resolved : null;
      }
    } catch (_err) {
      // Fallback to renderer Base64 reader if file is synthetic
    }
    return null;
  },

  generateKeypair: (payload) => ipcRenderer.invoke('vault:generateKeypair', payload || {}),
  inspectPublicKey: (payload) => ipcRenderer.invoke('vault:inspectPublicKey', payload || {}),
  checkPassword: (payload) => ipcRenderer.invoke('vault:checkPassword', payload || {}),
  encryptFile: (payload) => ipcRenderer.invoke('vault:encryptFile', payload || {}),
  decryptVault: (payload) => ipcRenderer.invoke('vault:decryptVault', payload || {}),
  tamperVault: (payload) => ipcRenderer.invoke('vault:tamperVault', payload || {}),
  runAvalanche: (payload) => ipcRenderer.invoke('vault:runAvalanche', payload || {}),
  getBenchmark: (payload) => ipcRenderer.invoke('vault:getBenchmark', payload || {}),
  runSelfTest: () => ipcRenderer.invoke('vault:runSelfTest'),

  onBenchmarkProgress: (listener) => {
    if (typeof listener !== 'function') {
      return () => {};
    }
    const wrapped = (_event, progress) => {
      listener(progress);
    };
    ipcRenderer.on('benchmark:progress', wrapped);
    return () => {
      ipcRenderer.removeListener('benchmark:progress', wrapped);
    };
  },
});

contextBridge.exposeInMainWorld('vaultAPI', vaultAPI);
