'use strict';

(function initHybridFileVaultRenderer() {
  const api = window.vaultAPI;
  const MAX_RAM_BYTES = 512 * 1024 * 1024;

  const state = {
    generatedKeys: null,
    inspectedPubKey: null,

    encFile: null, // { filePath?, bytes?, fileName, size }
    encRecipPub: null, // { filePath?, pemText?, fileName }
    encSenderPriv: null, // { filePath?, pemText?, fileName }
    encResult: null,

    decVault: null, // { filePath?, bytes?, fileName, size, sourceLabel? }
    decSenderPub: null,
    decRecipPriv: null,
    decResult: null,

    tamperMode: 'layer1',
    tamperVault: null,
    tamperSenderPriv: null,
    tamperResult: null,

    benchmarkData: null,
    benchmarkSource: 'empty',
    symScale: 'linear',
  };

  let toastTimer = null;

  function $(id) {
    return document.getElementById(id);
  }

  function show(node) {
    if (node) node.classList.remove('hidden');
  }

  function hide(node) {
    if (node) node.classList.add('hidden');
  }

  function showToast(message) {
    const toast = $('toast');
    if (!toast) return;
    toast.textContent = message;
    show(toast);
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => hide(toast), 2800);
  }

  function formatBytes(bytes) {
    if (!Number.isFinite(bytes) || bytes < 0) return '0 byte';
    if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
    if (bytes >= 1024) return `${(bytes / 1024).toFixed(2)} KB`;
    return `${bytes} byte`;
  }

  async function copyTextToClipboard(text, successMsg = 'Đã sao chép vào bộ nhớ tạm!') {
    if (!text) return;
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(text);
        showToast(successMsg);
        return;
      }
    } catch (_err) {
      // Fallback below
    }
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand('copy');
      showToast(successMsg);
    } finally {
      document.body.removeChild(ta);
    }
  }

  async function readFileAsUint8Array(file) {
    if (file.size > MAX_RAM_BYTES) {
      const err = new Error(`Kích thước tệp (${formatBytes(file.size)}) vượt quá giới hạn 512 MB trong RAM.`);
      err.errorCode = 'FileTooLargeError';
      throw err;
    }
    try {
      const arrayBuf = await file.arrayBuffer();
      return new Uint8Array(arrayBuf);
    } catch (_err) {
      const err = new Error('Không thể đọc dữ liệu tệp kéo-thả.');
      err.errorCode = 'ValidationError';
      throw err;
    }
  }

  function readFileAsText(file) {
    return new Promise((resolve, reject) => {
      if (file.size > 1024 * 1024) {
        const err = new Error('Tệp khóa .pem vượt quá kích thước hợp lệ (tối đa 1 MB).');
        err.errorCode = 'ValidationError';
        reject(err);
        return;
      }
      const reader = new FileReader();
      reader.onload = () => resolve(typeof reader.result === 'string' ? reader.result : '');
      reader.onerror = () => {
        const err = new Error('Không thể đọc nội dung tệp .pem.');
        err.errorCode = 'ValidationError';
        reject(err);
      };
      reader.readAsText(file, 'utf-8');
    });
  }

  async function extractDroppedFileDescriptor(file, { asPem = false } = {}) {
    const nativePath = api && typeof api.getPathForFile === 'function' ? api.getPathForFile(file) : null;
    if (nativePath) {
      return {
        filePath: nativePath,
        fileName: file.name || 'tep',
        size: typeof file.size === 'number' ? file.size : 0,
      };
    }
    if (asPem) {
      const pemText = await readFileAsText(file);
      return {
        pemText,
        fileName: file.name || 'key.pem',
        size: typeof file.size === 'number' ? file.size : pemText.length,
      };
    }
    const bytes = await readFileAsUint8Array(file);
    return {
      bytes,
      fileName: file.name || 'tep.bin',
      size: typeof file.size === 'number' ? file.size : bytes.byteLength,
    };
  }

  async function pickFileOrToast(options) {
    const res = await api.dialogOpenFile(options);
    if (!res) {
      showToast('Không thể mở hộp thoại chọn tệp.');
      return null;
    }
    if (!res.ok) {
      showToast(res.messageVi || 'Không thể mở hoặc đọc tệp đã chọn.');
      return null;
    }
    if (!res.data || res.data.canceled) {
      return null;
    }
    return res.data;
  }

  function bindDropzone(zoneEl, onDropFile, triggerBrowseBtn = null) {
    if (!zoneEl) return;
    const stop = (e) => {
      e.preventDefault();
      e.stopPropagation();
    };
    ['dragenter', 'dragover'].forEach((evt) => {
      zoneEl.addEventListener(evt, (e) => {
        stop(e);
        zoneEl.classList.add('drag-over');
      });
    });
    ['dragleave', 'drop'].forEach((evt) => {
      zoneEl.addEventListener(evt, (e) => {
        stop(e);
        zoneEl.classList.remove('drag-over');
      });
    });
    zoneEl.addEventListener('drop', async (e) => {
      const files = e.dataTransfer && e.dataTransfer.files;
      if (files && files.length > 0) {
        await onDropFile(files[0]);
      }
    });
    if (triggerBrowseBtn) {
      zoneEl.addEventListener('click', () => triggerBrowseBtn.click());
      zoneEl.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          triggerBrowseBtn.click();
        }
      });
    }
  }

  // ==================== THEME & NAVIGATION ====================

  function applyTheme(theme) {
    const normalized = theme === 'light' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', normalized);
    const btn = $('themeToggleBtn');
    if (btn) {
      btn.textContent = normalized === 'dark' ? 'Chế độ Sáng' : 'Chế độ Tối';
    }
    try {
      localStorage.setItem('hfv-theme', normalized);
    } catch (_err) {
      // Ignore storage restrictions
    }
  }

  function switchMainTab(target) {
    document.querySelectorAll('[data-tab-target]').forEach((btn) => {
      const active = btn.getAttribute('data-tab-target') === target;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
    });
    document.querySelectorAll('[data-tab-panel]').forEach((panel) => {
      panel.classList.toggle('active', panel.getAttribute('data-tab-panel') === target);
    });
  }

  function switchLabSubtab(target) {
    document.querySelectorAll('[data-subtab-target]').forEach((btn) => {
      btn.classList.toggle('active', btn.getAttribute('data-subtab-target') === target);
    });
    document.querySelectorAll('[data-subtab-panel]').forEach((panel) => {
      panel.classList.toggle('active', panel.getAttribute('data-subtab-panel') === target);
    });
  }

  // ==================== TAB 1: QUẢN LÝ KHÓA ====================

  async function updatePasswordMeter(password) {
    if (!api) return;
    const res = await api.checkPassword({ password });
    if (!res || !res.ok) return;
    const d = res.data;

    const levelEl = $('pwStrengthLevel');
    const barEl = $('pwStrengthBar');
    levelEl.textContent = d.level_vi;
    barEl.style.width = `${d.score}%`;

    if (d.meets_admin_ptit) {
      barEl.style.background = '#10b981';
      levelEl.style.color = 'var(--success-text)';
    } else if (d.meets_basic_ptit) {
      barEl.style.background = '#38bdf8';
      levelEl.style.color = 'var(--info-text)';
    } else if (d.score >= 60) {
      barEl.style.background = '#f59e0b';
      levelEl.style.color = 'var(--warning-text)';
    } else {
      barEl.style.background = '#ef4444';
      levelEl.style.color = 'var(--danger-text)';
    }

    const pw = typeof password === 'string' ? password : '';
    const charsLen = Array.from(pw).length;
    $('critLen8').classList.toggle('met', charsLen >= 8);
    $('critLen10').classList.toggle('met', charsLen >= 10);
    $('critUpper').classList.toggle('met', /\p{Lu}/u.test(pw));
    $('critLower').classList.toggle('met', /\p{Ll}/u.test(pw));
    $('critDigit').classList.toggle('met', /\p{Nd}/u.test(pw));
    $('critSpecial').classList.toggle('met', /[^\p{L}\p{N}]/u.test(pw));

    const list = $('pwHintsList');
    while (list.firstChild) list.removeChild(list.firstChild);
    (d.hints_vi || []).forEach((hint) => {
      const li = document.createElement('li');
      li.textContent = hint;
      list.appendChild(li);
    });
  }

  async function handleGenerateKeypair() {
    hide($('keyGenError'));
    const btn = $('generateKeyBtn');
    const ownerName = $('keyOwnerInput').value;
    const keySize = Number($('keySizeSelect').value);
    const password = $('keyPasswordInput').value;

    btn.disabled = true;
    btn.textContent = `Đang sinh khóa RSA-${keySize}...`;
    try {
      const res = await api.generateKeypair({ ownerName, password, keySize });
      if (!res.ok) {
        state.generatedKeys = null;
        hide($('keyGenResult'));
        show($('keyGenEmpty'));
        $('keyGenErrorCode').textContent = res.errorCode;
        $('keyGenErrorMsg').textContent = res.messageVi;
        show($('keyGenError'));
        return;
      }

      state.generatedKeys = res.data;
      hide($('keyGenEmpty'));
      show($('keyGenResult'));
      $('keyGenSizeBadge').textContent = `RSA-${res.data.keySize}`;
      $('keyGenSlugBadge').textContent = res.data.ownerSlug;
      $('keyGenFpColon').textContent = res.data.fingerprint.colon_hex;
      $('keyGenFpHex').textContent = res.data.fingerprint.sha256_hex;
      $('savePrivKeyLabel').textContent = res.data.privateFilename;
      $('savePubKeyLabel').textContent = res.data.publicFilename;
      showToast(`Đã tạo cặp khóa RSA-${res.data.keySize} cho ${res.data.ownerSlug}`);
    } finally {
      btn.disabled = false;
      btn.textContent = 'Tạo cặp khóa RSA';
    }
  }

  function resetInspectPubDropzone() {
    const zone = $('inspectPubDropzone');
    if (zone) zone.classList.remove('has-file');
    const status = $('inspectPubStatus');
    if (status) {
      status.textContent = 'Kéo-thả tệp khóa công khai (.pem) vào đây hoặc bấm "Chọn tệp .pem..."';
    }
  }

  async function handleInspectPublicKey(source) {
    hide($('inspectPubError'));
    hide($('inspectPubResult'));
    state.inspectedPubKey = null;
    resetInspectPubDropzone();

    const payload = source.filePath
      ? { filePath: source.filePath }
      : { pemTextOrBase64: source.pemText };
    const res = await api.inspectPublicKey(payload);
    if (!res.ok) {
      $('inspectPubErrorCode').textContent = res.errorCode;
      $('inspectPubErrorMsg').textContent = res.messageVi;
      show($('inspectPubError'));
      return;
    }

    state.inspectedPubKey = res.data;
    $('inspectPubStatus').textContent = `Đã nạp: ${source.fileName || res.data.sourceName || 'public.pem'}`;
    $('inspectPubDropzone').classList.add('has-file');
    $('inspectPubName').textContent = source.fileName || res.data.sourceName || 'public.pem';
    $('inspectPubBits').textContent = `RSA-${res.data.key_size}`;
    $('inspectPubColon').textContent = res.data.colon_hex;
    $('inspectPubHex').textContent = res.data.sha256_hex;
    show($('inspectPubResult'));
  }

  // ==================== TAB 2: MÃ HÓA & KÝ SỐ ====================

  function clearEncryptOutput() {
    state.encResult = null;
    hide($('encResultBox'));
    hide($('encErrorBox'));
  }

  function setEncryptFile(desc) {
    clearEncryptOutput();
    state.encFile = desc;
    const zone = $('encFileDropzone');
    if (!desc) {
      zone.classList.remove('has-file');
      $('encFileLabel').textContent = 'Kéo-thả tệp bất kỳ vào đây';
      $('encFileMeta').textContent = 'Hỗ trợ tệp tiếng Việt, tệp nhị phân, tệp rỗng 0 byte (tối đa 512 MB)';
      hide($('encFileClearBtn'));
      return;
    }
    zone.classList.add('has-file');
    $('encFileLabel').textContent = desc.fileName;
    $('encFileMeta').textContent = `Kích thước: ${formatBytes(desc.size)}`;
    show($('encFileClearBtn'));
  }

  async function setEncryptRecipPub(desc) {
    clearEncryptOutput();
    state.encRecipPub = desc;
    const zone = $('encRecipPubDropzone');
    hide($('encRecipFpBox'));
    hide($('encRecipFpErr'));

    if (!desc) {
      zone.classList.remove('has-file');
      $('encRecipPubLabel').textContent = 'Kéo-thả bob_public.pem vào đây';
      $('encRecipPubMeta').textContent = 'Dùng để bọc khóa phiên AES-256 bằng RSA-OAEP';
      hide($('encRecipPubClearBtn'));
      return;
    }

    zone.classList.add('has-file');
    $('encRecipPubLabel').textContent = desc.fileName;
    $('encRecipPubMeta').textContent = 'Đang kiểm tra dấu vân tay khóa công khai...';
    show($('encRecipPubClearBtn'));

    const res = await api.inspectPublicKey(
      desc.filePath ? { filePath: desc.filePath } : { pemTextOrBase64: desc.pemText }
    );
    if (!res.ok) {
      $('encRecipPubMeta').textContent = 'Tệp khóa công khai có lỗi';
      $('encRecipFpErr').textContent = `[${res.errorCode}] ${res.messageVi}`;
      show($('encRecipFpErr'));
      return;
    }
    $('encRecipPubMeta').textContent = `Khóa công khai RSA-${res.data.key_size} hợp lệ`;
    $('encRecipBits').textContent = `RSA-${res.data.key_size}`;
    $('encRecipFpText').textContent = res.data.colon_hex;
    show($('encRecipFpBox'));
  }

  function setEncryptSenderPriv(desc) {
    clearEncryptOutput();
    state.encSenderPriv = desc;
    const zone = $('encSenderPrivDropzone');
    if (!desc) {
      zone.classList.remove('has-file');
      $('encSenderPrivLabel').textContent = 'Kéo-thả alice_private.pem vào đây';
      $('encSenderPrivMeta').textContent = 'Dùng để tạo chữ ký số RSA-PSS-SHA256';
      hide($('encSenderPrivClearBtn'));
      return;
    }
    zone.classList.add('has-file');
    $('encSenderPrivLabel').textContent = desc.fileName;
    $('encSenderPrivMeta').textContent = 'Đã nạp khóa riêng người gửi (.pem)';
    show($('encSenderPrivClearBtn'));
  }

  async function handleRunEncrypt() {
    clearEncryptOutput();
    const btn = $('encryptRunBtn');
    btn.disabled = true;
    btn.textContent = 'Đang mã hóa & ký số...';

    try {
      const payload = {
        senderPassword: $('encSenderPassword').value,
      };
      if (state.encFile) {
        if (state.encFile.filePath) payload.filePath = state.encFile.filePath;
        else payload.fileBytes = state.encFile.bytes;
        payload.fileName = state.encFile.fileName;
      }
      if (state.encRecipPub) {
        if (state.encRecipPub.filePath) payload.recipientPubPath = state.encRecipPub.filePath;
        else payload.recipientPubPem = state.encRecipPub.pemText;
      }
      if (state.encSenderPriv) {
        if (state.encSenderPriv.filePath) payload.senderPrivPath = state.encSenderPriv.filePath;
        else payload.senderPrivPem = state.encSenderPriv.pemText;
      }

      const res = await api.encryptFile(payload);
      if (!res.ok) {
        $('encErrorCode').textContent = res.errorCode;
        $('encErrorMsg').textContent = res.messageVi;
        show($('encErrorBox'));
        return;
      }

      state.encResult = res.data;
      const s = res.data.summary;
      $('encResFilename').textContent = s.original_filename;
      $('encResPlainSize').textContent = formatBytes(s.plaintext_size);
      $('encResVaultSize').textContent = formatBytes(s.vault_size);
      $('encResElapsed').textContent = `${s.elapsed_ms} ms`;
      $('encResSha256').textContent = s.sha256_plaintext;
      $('encSaveVaultBtn').textContent = `Lưu gói .vault (${res.data.suggestedVaultFilename})...`;
      show($('encResultBox'));
      showToast('Mã hóa & Ký số thành công!');
    } finally {
      btn.disabled = false;
      btn.textContent = 'Mã hóa & Ký số (Encrypt-then-Sign)';
    }
  }

  // ==================== TAB 3: GIẢI MÃ & XÁC THỰC ====================

  function resetPipeline() {
    document.querySelectorAll('[data-pipe-step]').forEach((stepEl) => {
      stepEl.classList.remove('state-pass', 'state-fail', 'state-skip');
    });
  }

  function highlightPipeline(failedStep) {
    document.querySelectorAll('[data-pipe-step]').forEach((stepEl) => {
      stepEl.classList.remove('state-pass', 'state-fail', 'state-skip');
      const num = Number(stepEl.getAttribute('data-pipe-step'));
      if (failedStep === null) {
        stepEl.classList.add('state-pass');
      } else if (num < failedStep) {
        stepEl.classList.add('state-pass');
      } else if (num === failedStep) {
        stepEl.classList.add('state-fail');
      } else {
        stepEl.classList.add('state-skip');
      }
    });
  }

  function clearDecryptOutput() {
    state.decResult = null;
    hide($('decResultBox'));
    hide($('decErrorBox'));
    resetPipeline();
  }

  function updateDecShaVerdict() {
    if (!state.decResult) return;
    const verdictEl = $('decResShaVerdict');
    const expected = $('decExpectedShaInput').value.trim().toLowerCase();
    verdictEl.classList.remove('verdict-match', 'verdict-mismatch');
    if (!expected) {
      verdictEl.textContent = 'Chưa nhập mã đối chiếu';
      return;
    }
    if (expected === state.decResult.sha256_plaintext.toLowerCase()) {
      verdictEl.textContent = 'TRÙNG KHỚP 100% (TC-01 ĐẠT)';
      verdictEl.classList.add('verdict-match');
    } else {
      verdictEl.textContent = 'KHÔNG KHỚP MÃ BĂM SHA-256';
      verdictEl.classList.add('verdict-mismatch');
    }
  }

  function setDecryptVault(desc) {
    clearDecryptOutput();
    state.decVault = desc;
    const zone = $('decVaultDropzone');
    if (!desc) {
      zone.classList.remove('has-file');
      $('decVaultLabel').textContent = 'Kéo-thả tệp .vault vào đây';
      $('decVaultMeta').textContent = 'Hoặc đưa trực tiếp từ Tab 2 / Tab 4A (Tamper Lab)';
      hide($('decVaultClearBtn'));
      hide($('decHandoffBanner'));
      return;
    }
    zone.classList.add('has-file');
    $('decVaultLabel').textContent = desc.fileName;
    $('decVaultMeta').textContent = `Kích thước: ${formatBytes(desc.size)}`;
    show($('decVaultClearBtn'));

    if (desc.sourceLabel) {
      $('decHandoffText').textContent = desc.sourceLabel;
      show($('decHandoffBanner'));
    } else {
      hide($('decHandoffBanner'));
    }
  }

  async function setDecryptSenderPub(desc) {
    clearDecryptOutput();
    state.decSenderPub = desc;
    const zone = $('decSenderPubDropzone');
    hide($('decSenderFpBox'));
    hide($('decSenderFpErr'));

    if (!desc) {
      zone.classList.remove('has-file');
      $('decSenderPubLabel').textContent = 'Kéo-thả alice_public.pem vào đây';
      $('decSenderPubMeta').textContent = 'Dùng để xác thực chữ ký RSA-PSS ở Bước 2';
      hide($('decSenderPubClearBtn'));
      return;
    }

    zone.classList.add('has-file');
    $('decSenderPubLabel').textContent = desc.fileName;
    $('decSenderPubMeta').textContent = 'Đang kiểm tra dấu vân tay khóa công khai...';
    show($('decSenderPubClearBtn'));

    const res = await api.inspectPublicKey(
      desc.filePath ? { filePath: desc.filePath } : { pemTextOrBase64: desc.pemText }
    );
    if (!res.ok) {
      $('decSenderPubMeta').textContent = 'Tệp khóa công khai có lỗi';
      $('decSenderFpErr').textContent = `[${res.errorCode}] ${res.messageVi}`;
      show($('decSenderFpErr'));
      return;
    }
    $('decSenderPubMeta').textContent = `Khóa công khai RSA-${res.data.key_size} hợp lệ`;
    $('decSenderBits').textContent = `RSA-${res.data.key_size}`;
    $('decSenderFpText').textContent = res.data.colon_hex;
    show($('decSenderFpBox'));
  }

  function setDecryptRecipPriv(desc) {
    clearDecryptOutput();
    state.decRecipPriv = desc;
    const zone = $('decRecipPrivDropzone');
    if (!desc) {
      zone.classList.remove('has-file');
      $('decRecipPrivLabel').textContent = 'Kéo-thả bob_private.pem vào đây';
      $('decRecipPrivMeta').textContent = 'Dùng để giải bọc khóa phiên RSA-OAEP ở Bước 3–4';
      hide($('decRecipPrivClearBtn'));
      return;
    }
    zone.classList.add('has-file');
    $('decRecipPrivLabel').textContent = desc.fileName;
    $('decRecipPrivMeta').textContent = 'Đã nạp khóa riêng người nhận (.pem)';
    show($('decRecipPrivClearBtn'));
  }

  async function handleRunDecrypt() {
    clearDecryptOutput();
    const btn = $('decryptRunBtn');
    btn.disabled = true;
    btn.textContent = 'Đang xác thực 5 bước...';

    try {
      const payload = {
        recipientPassword: $('decRecipPassword').value,
      };
      if (state.decVault) {
        if (state.decVault.filePath) payload.vaultPath = state.decVault.filePath;
        else payload.vaultBytes = state.decVault.bytes;
      }
      if (state.decSenderPub) {
        if (state.decSenderPub.filePath) payload.senderPubPath = state.decSenderPub.filePath;
        else payload.senderPubPem = state.decSenderPub.pemText;
      }
      if (state.decRecipPriv) {
        if (state.decRecipPriv.filePath) payload.recipientPrivPath = state.decRecipPriv.filePath;
        else payload.recipientPrivPem = state.decRecipPriv.pemText;
      }

      const res = await api.decryptVault(payload);
      if (!res.ok) {
        if (typeof res.failedStep === 'number') {
          highlightPipeline(res.failedStep);
        }
        $('decErrorCode').textContent = res.errorCode;
        $('decErrorTitle').textContent =
          typeof res.failedStep === 'number'
            ? `Bị chặn an toàn tại Bước ${res.failedStep} / 5`
            : 'Xác thực & Giải mã không thành công';
        $('decErrorMsg').textContent = res.messageVi;
        show($('decErrorBox'));
        return;
      }

      highlightPipeline(null);
      state.decResult = res.data;
      $('decResFilename').textContent = res.data.filename;
      $('decResSize').textContent = formatBytes(res.data.plaintextSize);
      $('decResElapsed').textContent = `${res.data.elapsed_ms} ms`;
      $('decResSha256').textContent = res.data.sha256_plaintext;
      $('decSavePlaintextBtn').textContent = `Lưu tệp gốc khôi phục (${res.data.filename})...`;
      updateDecShaVerdict();
      show($('decResultBox'));
      showToast('Xác thực chữ ký & giải mã thành công!');
    } finally {
      btn.disabled = false;
      btn.textContent = 'Xác thực & Giải mã (5 Bước)';
    }
  }

  // ==================== TAB 4A: TAMPER LAB ====================

  function clearTamperOutput() {
    state.tamperResult = null;
    hide($('tamperResultBox'));
    hide($('tamperErrorBox'));
    show($('tamperEmptyState'));
  }

  function setTamperMode(mode) {
    state.tamperMode = mode === 'layer2' ? 'layer2' : 'layer1';
    document.querySelectorAll('[data-tamper-mode]').forEach((btn) => {
      btn.classList.toggle('active', btn.getAttribute('data-tamper-mode') === state.tamperMode);
    });
    if (state.tamperMode === 'layer1') {
      show($('tamperLayer1Panel'));
      hide($('tamperLayer2Panel'));
    } else {
      hide($('tamperLayer1Panel'));
      show($('tamperLayer2Panel'));
    }
    clearTamperOutput();
  }

  function setTamperVault(desc) {
    clearTamperOutput();
    state.tamperVault = desc;
    const zone = $('tamperVaultDropzone');
    if (!desc) {
      zone.classList.remove('has-file');
      $('tamperVaultLabel').textContent = 'Kéo-thả tệp .vault hợp lệ vào đây';
      $('tamperVaultMeta').textContent = 'Hoặc bấm "Đưa sang Tab 4A" từ Tab 2';
      hide($('tamperVaultClearBtn'));
      return;
    }
    zone.classList.add('has-file');
    $('tamperVaultLabel').textContent = desc.fileName;
    $('tamperVaultMeta').textContent = `Kích thước: ${formatBytes(desc.size)}`;
    show($('tamperVaultClearBtn'));
  }

  function setTamperSenderPriv(desc) {
    clearTamperOutput();
    state.tamperSenderPriv = desc;
    const zone = $('tamperPrivDropzone');
    if (!desc) {
      zone.classList.remove('has-file');
      $('tamperPrivLabel').textContent = 'Kéo-thả alice_private.pem vào đây hoặc bấm Chọn';
      hide($('tamperPrivClearBtn'));
      return;
    }
    zone.classList.add('has-file');
    $('tamperPrivLabel').textContent = `Đã nạp: ${desc.fileName}`;
    show($('tamperPrivClearBtn'));
  }

  async function handleRunTamper() {
    clearTamperOutput();
    const btn = $('tamperRunBtn');
    btn.disabled = true;
    btn.textContent = 'Đang tạo gói giả lập...';

    try {
      const target =
        state.tamperMode === 'layer1' ? $('tamperL1Target').value : $('tamperL2Target').value;
      const payload = {
        mode: state.tamperMode,
        target,
        senderPassword: $('tamperSenderPassword').value,
        newFilename: $('tamperNewFilenameInput').value,
      };
      if (state.tamperVault) {
        if (state.tamperVault.filePath) payload.vaultPath = state.tamperVault.filePath;
        else payload.vaultBytes = state.tamperVault.bytes;
      }
      if (state.tamperMode === 'layer2' && state.tamperSenderPriv) {
        if (state.tamperSenderPriv.filePath) payload.senderPrivPath = state.tamperSenderPriv.filePath;
        else payload.senderPrivPem = state.tamperSenderPriv.pemText;
      }

      const res = await api.tamperVault(payload);
      if (!res.ok) {
        $('tamperErrorCode').textContent = res.errorCode;
        $('tamperErrorMsg').textContent = res.messageVi;
        show($('tamperErrorBox'));
        return;
      }

      state.tamperResult = res.data;
      hide($('tamperEmptyState'));
      show($('tamperResultBox'));

      const modeLabel =
        res.data.mode === 'layer1'
          ? `Lớp 1 — Lật 1 byte ${res.data.target}`
          : `Lớp 2 — Sửa ${res.data.target === 'aad' ? 'tên tệp AAD' : 'bản mã'} + Ký lại RSA-PSS`;
      $('tamperResModeBadge').textContent = modeLabel;
      $('tamperResExpectedBadge').textContent = `Kỳ vọng chặn: ${res.data.expectedErrorCode}`;
      $('tamperResName').textContent = res.data.suggestedFilename;
      $('tamperResSize').textContent = formatBytes(res.data.vaultSize);
      $('tamperResDesc').textContent =
        res.data.mode === 'layer1'
          ? 'Gói tin vẫn giữ đúng cấu trúc JSON hợp lệ nhưng đã bị lật 1 byte. Bấm nút bên dưới để chuyển ngay sang Tab 3 chứng kiến Lớp 1 (RSA-PSS) chặn tại Bước 2.'
          : 'Gói tin có chữ ký RSA-PSS hợp lệ 100% (vượt qua Bước 2), nhưng thẻ xác thực AES-256-GCM 128-bit hoặc AAD không còn khớp. Bấm nút bên dưới để kiểm chứng Lớp 2 chặn tại Bước 5.';
      showToast('Đã tạo gói .vault giả lập tấn công!');
    } finally {
      btn.disabled = false;
      btn.textContent = 'Tạo gói .vault giả lập tấn công';
    }
  }

  // ==================== TAB 4B: AVALANCHE LAB ====================

  function renderHexDiff(containerA, containerB, hexA, hexB) {
    while (containerA.firstChild) containerA.removeChild(containerA.firstChild);
    while (containerB.firstChild) containerB.removeChild(containerB.firstChild);

    for (let i = 0; i < hexA.length; i += 1) {
      const same = hexA[i] === hexB[i];
      const spanA = document.createElement('span');
      spanA.className = `hex-ch ${same ? 'hex-ch-same' : 'hex-ch-diff'}`;
      spanA.textContent = hexA[i];
      containerA.appendChild(spanA);

      const spanB = document.createElement('span');
      spanB.className = `hex-ch ${same ? 'hex-ch-same' : 'hex-ch-diff'}`;
      spanB.textContent = hexB[i];
      containerB.appendChild(spanB);
    }
  }

  function renderBitMatrix(container, bitXorMatrix) {
    while (container.firstChild) container.removeChild(container.firstChild);
    bitXorMatrix.forEach((bit, idx) => {
      const cell = document.createElement('div');
      cell.className = `bit-cell ${bit === 1 ? 'bit-cell-1' : 'bit-cell-0'}`;
      cell.textContent = String(bit);
      cell.title = `Bit #${idx}: ${bit === 1 ? 'Đã đảo (1)' : 'Giữ nguyên (0)'}`;
      container.appendChild(cell);
    });
  }

  async function handleRunAvalanche() {
    hide($('avErrorBox'));
    const textA = $('avTextA').value;
    const textB = $('avTextB').value;
    const strictOneChar = $('avStrictCheck').checked;

    const res = await api.runAvalanche({ textA, textB, strictOneChar });
    if (!res.ok) {
      hide($('avResultBox'));
      $('avErrorCode').textContent = res.errorCode;
      $('avErrorMsg').textContent = res.messageVi;
      show($('avErrorBox'));
      return;
    }

    const d = res.data;
    $('avDiffBits').textContent = `${d.diff_bits} / ${d.total_bits} bit`;
    $('avPercentVi').textContent = d.percent_vi;
    renderHexDiff($('avHexDiffA'), $('avHexDiffB'), d.sha256_a, d.sha256_b);
    renderBitMatrix($('avBitMatrix'), d.bit_xor_matrix);
    show($('avResultBox'));
  }

  // ==================== TAB 4C: BENCHMARK LAB ====================

  function renderEnvironment(env, sourceLabel) {
    if (!env) return;
    $('benchEnvCpu').textContent = env.cpu || 'Không xác định';
    $('benchEnvRam').textContent = Number.isFinite(env.ram_gb) ? `${env.ram_gb} GB` : '—';
    $('benchEnvOs').textContent = env.os || '—';
    $('benchEnvRuntime').textContent = env.python || '—';
    if (sourceLabel) {
      $('benchSourceBadge').textContent = sourceLabel;
    }
  }

  function renderBenchmarkTables(bench) {
    const fileBody = $('benchFileTableBody');
    while (fileBody.firstChild) fileBody.removeChild(fileBody.firstChild);
    bench.file_benchmarks.forEach((row) => {
      const tr = document.createElement('tr');
      const tdAlg = document.createElement('td');
      tdAlg.textContent = row.algorithm;
      const tdSize = document.createElement('td');
      tdSize.className = 'num';
      tdSize.textContent = `${row.size_mb} MB`;
      const tdEnc = document.createElement('td');
      tdEnc.className = 'num';
      tdEnc.textContent = Number(row.encrypt_ms).toFixed(3);
      const tdDec = document.createElement('td');
      tdDec.className = 'num';
      tdDec.textContent = Number(row.decrypt_ms).toFixed(3);
      tr.append(tdAlg, tdSize, tdEnc, tdDec);
      fileBody.appendChild(tr);
    });

    const hybridBody = $('benchHybridTableBody');
    while (hybridBody.firstChild) hybridBody.removeChild(hybridBody.firstChild);
    bench.hybrid_comparison_190b.forEach((row) => {
      const tr = document.createElement('tr');
      const tdAlg = document.createElement('td');
      tdAlg.textContent = row.algorithm;
      const tdEnc = document.createElement('td');
      tdEnc.className = 'num';
      tdEnc.textContent = Number(row.encrypt_ms).toFixed(6);
      const tdDec = document.createElement('td');
      tdDec.className = 'num';
      tdDec.textContent = Number(row.decrypt_ms).toFixed(6);
      tr.append(tdAlg, tdEnc, tdDec);
      hybridBody.appendChild(tr);
    });
  }

  function renderBenchmarkView(bench, source, fallbackEnv) {
    state.benchmarkData = bench;
    state.benchmarkSource = source;

    const exportBtn = $('benchExportJsonBtn');
    if (!bench) {
      renderEnvironment(fallbackEnv, 'Chưa có dữ liệu');
      exportBtn.disabled = true;
      hide($('benchContentWrap'));
      show($('benchEmptyState'));
      return;
    }

    const badgeText =
      source === 'live'
        ? `Đo trực tiếp (${bench.runs_per_case} lượt / ${bench.runs_per_case_190b} lượt 190B)`
        : `Nạp từ benchmark_results.json (${bench.runs_per_case} lượt)`;
    renderEnvironment(bench.environment, badgeText);
    exportBtn.disabled = false;
    hide($('benchEmptyState'));
    show($('benchContentWrap'));

    // Speedup callout for 190B AES vs RSA
    const aesRow = bench.hybrid_comparison_190b.find((r) => r.algorithm === 'AES-256-GCM');
    const rsaRow = bench.hybrid_comparison_190b.find((r) => r.algorithm === 'RSA-2048-OAEP');
    const callout = $('benchSpeedupCallout');
    if (aesRow && rsaRow && aesRow.decrypt_ms > 0 && aesRow.encrypt_ms > 0) {
      const encRatio = rsaRow.encrypt_ms / aesRow.encrypt_ms;
      const decRatio = rsaRow.decrypt_ms / aesRow.decrypt_ms;
      callout.textContent =
        `Kết luận thực nghiệm (190 byte): RSA-2048-OAEP chậm hơn AES-256-GCM khoảng ${Math.round(decRatio)} lần khi giải mã ` +
        `(${rsaRow.decrypt_ms.toFixed(4)} ms vs ${aesRow.decrypt_ms.toFixed(4)} ms) và ${encRatio.toFixed(1)} lần khi mã hóa ` +
        `(${rsaRow.encrypt_ms.toFixed(4)} ms vs ${aesRow.encrypt_ms.toFixed(4)} ms) — chứng minh bắt buộc phải dùng Mã hóa Lai!`;
      show(callout);
    } else {
      hide(callout);
    }

    if (window.VaultCharts) {
      window.VaultCharts.renderSymmetricSpeedChart(
        $('chartSymmetricContainer'),
        bench.file_benchmarks,
        { scale: state.symScale }
      );
      window.VaultCharts.renderHybrid190bChart(
        $('chartHybridContainer'),
        bench.hybrid_comparison_190b
      );
    }
    renderBenchmarkTables(bench);
  }

  async function loadSavedBenchmark() {
    hide($('benchErrorBox'));
    const res = await api.getBenchmark({ runLive: false });
    if (!res.ok) {
      $('benchErrorCode').textContent = res.errorCode;
      $('benchErrorMsg').textContent = res.messageVi;
      show($('benchErrorBox'));
      return;
    }
    renderBenchmarkView(res.data.benchmark, res.data.source, res.data.currentEnvironment);
  }

  async function handleRunLiveBenchmark() {
    hide($('benchErrorBox'));
    const preset = $('benchPresetSelect').value;
    const runBtn = $('benchRunLiveBtn');
    const reloadBtn = $('benchReloadSavedBtn');

    runBtn.disabled = true;
    reloadBtn.disabled = true;
    $('benchProgressText').textContent =
      preset === 'standard'
        ? 'Đang chạy Benchmark Chuẩn báo cáo (1/10/50 MB × 5 lượt + 190B × 200 lượt)...'
        : 'Đang chạy Benchmark Nhanh (1/5/10 MB × 3 lượt + 190B × 200 lượt)...';
    $('benchProgressPct').textContent = '0%';
    $('benchProgressBar').style.width = '0%';
    show($('benchProgressBox'));

    try {
      const res = await api.getBenchmark({ runLive: true, preset });
      if (!res.ok) {
        $('benchErrorCode').textContent = res.errorCode;
        $('benchErrorMsg').textContent = res.messageVi;
        show($('benchErrorBox'));
        return;
      }
      $('benchProgressBar').style.width = '100%';
      $('benchProgressPct').textContent = '100%';
      renderBenchmarkView(res.data.benchmark, 'live', res.data.currentEnvironment);
      showToast('Hoàn tất đo kiểm hiệu năng trực tiếp trên máy này!');
    } finally {
      hide($('benchProgressBox'));
      runBtn.disabled = false;
      reloadBtn.disabled = false;
    }
  }

  // ==================== EVENT BINDINGS & BOOTSTRAP ====================

  function bindAllEvents() {
    // Prevent stray file drops outside dropzones from navigating the BrowserWindow
    window.addEventListener('dragover', (e) => {
      e.preventDefault();
    });
    window.addEventListener('drop', (e) => {
      e.preventDefault();
    });

    // Theme toggle
    $('themeToggleBtn').addEventListener('click', () => {
      const current = document.documentElement.getAttribute('data-theme');
      applyTheme(current === 'dark' ? 'light' : 'dark');
    });

    // Main 4 tabs
    document.querySelectorAll('[data-tab-target]').forEach((btn) => {
      btn.addEventListener('click', () => switchMainTab(btn.getAttribute('data-tab-target')));
    });

    // Tab 4 subtabs
    document.querySelectorAll('[data-subtab-target]').forEach((btn) => {
      btn.addEventListener('click', () => switchLabSubtab(btn.getAttribute('data-subtab-target')));
    });

    // Password show/hide toggles
    document.querySelectorAll('[data-toggle-pw]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const input = $(btn.getAttribute('data-toggle-pw'));
        if (!input) return;
        const isPw = input.type === 'password';
        input.type = isPw ? 'text' : 'password';
        btn.textContent = isPw ? 'Ẩn' : 'Hiện';
      });
    });

    // Tab 1 events
    document.querySelectorAll('[data-owner-preset]').forEach((chip) => {
      chip.addEventListener('click', () => {
        $('keyOwnerInput').value = chip.getAttribute('data-owner-preset');
      });
    });
    $('keyPasswordInput').addEventListener('input', (e) => updatePasswordMeter(e.target.value));
    $('generateKeyBtn').addEventListener('click', handleGenerateKeypair);
    $('copyGenFpBtn').addEventListener('click', () => {
      if (state.generatedKeys) {
        copyTextToClipboard(state.generatedKeys.fingerprint.colon_hex, 'Đã sao chép SHA-256 Fingerprint!');
      }
    });
    $('savePrivKeyBtn').addEventListener('click', async () => {
      if (!state.generatedKeys) return;
      const res = await api.dialogSaveFile({
        title: 'Lưu khóa riêng RSA (PKCS#8 Encrypted PEM)',
        defaultPath: state.generatedKeys.privateFilename,
        filters: [{ name: 'Tệp khóa PEM', extensions: ['pem'] }],
        contentText: state.generatedKeys.privatePemText,
      });
      if (res.ok && !res.data.canceled) showToast(`Đã lưu ${res.data.fileName}`);
      else if (!res.ok) showToast(res.messageVi);
    });
    $('savePubKeyBtn').addEventListener('click', async () => {
      if (!state.generatedKeys) return;
      const res = await api.dialogSaveFile({
        title: 'Lưu khóa công khai RSA (SPKI PEM)',
        defaultPath: state.generatedKeys.publicFilename,
        filters: [{ name: 'Tệp khóa PEM', extensions: ['pem'] }],
        contentText: state.generatedKeys.publicPemText,
      });
      if (res.ok && !res.data.canceled) showToast(`Đã lưu ${res.data.fileName}`);
      else if (!res.ok) showToast(res.messageVi);
    });
    $('inspectPubBrowseBtn').addEventListener('click', async () => {
      const picked = await pickFileOrToast({
        title: 'Chọn tệp khóa công khai (.pem)',
        filters: [{ name: 'Tệp khóa PEM', extensions: ['pem'] }, { name: 'Tất cả tệp', extensions: ['*'] }],
      });
      if (picked) {
        await handleInspectPublicKey(picked);
      }
    });
    bindDropzone(
      $('inspectPubDropzone'),
      async (file) => {
        try {
          const desc = await extractDroppedFileDescriptor(file, { asPem: true });
          await handleInspectPublicKey(desc);
        } catch (err) {
          resetInspectPubDropzone();
          hide($('inspectPubResult'));
          state.inspectedPubKey = null;
          $('inspectPubErrorCode').textContent = err.errorCode || 'ValidationError';
          $('inspectPubErrorMsg').textContent = err.message;
          show($('inspectPubError'));
        }
      },
      $('inspectPubBrowseBtn')
    );
    $('copyInspectFpBtn').addEventListener('click', () => {
      if (state.inspectedPubKey) {
        copyTextToClipboard(state.inspectedPubKey.colon_hex, 'Đã sao chép SHA-256 Fingerprint!');
      }
    });

    // Tab 2 events
    $('encFileBrowseBtn').addEventListener('click', async () => {
      const picked = await pickFileOrToast({ title: 'Chọn tệp bản rõ cần mã hóa' });
      if (picked) setEncryptFile(picked);
    });
    $('encFileClearBtn').addEventListener('click', () => setEncryptFile(null));
    bindDropzone(
      $('encFileDropzone'),
      async (file) => {
        try {
          setEncryptFile(await extractDroppedFileDescriptor(file));
        } catch (err) {
          setEncryptFile(null);
          $('encErrorCode').textContent = err.errorCode || 'ValidationError';
          $('encErrorMsg').textContent = err.message;
          show($('encErrorBox'));
        }
      },
      $('encFileBrowseBtn')
    );

    $('encRecipPubBrowseBtn').addEventListener('click', async () => {
      const picked = await pickFileOrToast({
        title: 'Chọn khóa công khai người nhận (.pem)',
        filters: [{ name: 'Tệp khóa PEM', extensions: ['pem'] }, { name: 'Tất cả tệp', extensions: ['*'] }],
      });
      if (picked) await setEncryptRecipPub(picked);
    });
    $('encRecipPubClearBtn').addEventListener('click', () => setEncryptRecipPub(null));
    bindDropzone(
      $('encRecipPubDropzone'),
      async (file) => {
        try {
          await setEncryptRecipPub(await extractDroppedFileDescriptor(file, { asPem: true }));
        } catch (err) {
          await setEncryptRecipPub(null);
          $('encRecipFpErr').textContent = err.message;
          show($('encRecipFpErr'));
        }
      },
      $('encRecipPubBrowseBtn')
    );

    $('encSenderPrivBrowseBtn').addEventListener('click', async () => {
      const picked = await pickFileOrToast({
        title: 'Chọn khóa riêng người gửi (.pem)',
        filters: [{ name: 'Tệp khóa PEM', extensions: ['pem'] }, { name: 'Tất cả tệp', extensions: ['*'] }],
      });
      if (picked) setEncryptSenderPriv(picked);
    });
    $('encSenderPrivClearBtn').addEventListener('click', () => setEncryptSenderPriv(null));
    bindDropzone(
      $('encSenderPrivDropzone'),
      async (file) => {
        try {
          setEncryptSenderPriv(await extractDroppedFileDescriptor(file, { asPem: true }));
        } catch (err) {
          setEncryptSenderPriv(null);
          $('encErrorCode').textContent = err.errorCode || 'ValidationError';
          $('encErrorMsg').textContent = err.message;
          show($('encErrorBox'));
        }
      },
      $('encSenderPrivBrowseBtn')
    );

    $('encryptRunBtn').addEventListener('click', handleRunEncrypt);
    $('encCopyShaBtn').addEventListener('click', () => {
      if (state.encResult) {
        copyTextToClipboard(state.encResult.summary.sha256_plaintext, 'Đã sao chép mã SHA-256 bản rõ!');
      }
    });
    $('encPushShaToTab3Btn').addEventListener('click', () => {
      if (!state.encResult) return;
      $('decExpectedShaInput').value = state.encResult.summary.sha256_plaintext;
      updateDecShaVerdict();
      showToast('Đã chuyển mã SHA-256 bản gốc sang Tab 3 (TC-01)!');
    });
    $('encSaveVaultBtn').addEventListener('click', async () => {
      if (!state.encResult) return;
      const res = await api.dialogSaveFile({
        title: 'Lưu gói tin bảo mật .vault',
        defaultPath: state.encResult.suggestedVaultFilename,
        filters: [{ name: 'Gói Hybrid Vault', extensions: ['vault'] }],
        contentBytes: state.encResult.vaultBytes,
      });
      if (res.ok && !res.data.canceled) showToast(`Đã lưu ${res.data.fileName}`);
      else if (!res.ok) showToast(res.messageVi);
    });
    $('encSendToDecryptBtn').addEventListener('click', () => {
      if (!state.encResult) return;
      setDecryptVault({
        bytes: state.encResult.vaultBytes,
        fileName: state.encResult.suggestedVaultFilename,
        size: state.encResult.summary.vault_size,
        sourceLabel: `Đang nạp gói .vault hợp lệ vừa tạo từ Tab 2 (${state.encResult.suggestedVaultFilename})`,
      });
      $('decExpectedShaInput').value = state.encResult.summary.sha256_plaintext;
      switchMainTab('decrypt');
      showToast('Đã chuyển gói .vault & SHA-256 gốc sang Tab 3!');
    });
    $('encSendToTamperBtn').addEventListener('click', () => {
      if (!state.encResult) return;
      setTamperVault({
        bytes: state.encResult.vaultBytes,
        fileName: state.encResult.suggestedVaultFilename,
        size: state.encResult.summary.vault_size,
      });
      switchMainTab('lab');
      switchLabSubtab('tamper');
      showToast('Đã đưa gói .vault sang Tab 4A (Tamper Lab)!');
    });

    // Tab 3 events
    $('decVaultBrowseBtn').addEventListener('click', async () => {
      const picked = await pickFileOrToast({
        title: 'Chọn gói tin .vault',
        filters: [{ name: 'Gói Hybrid Vault', extensions: ['vault'] }, { name: 'Tất cả tệp', extensions: ['*'] }],
      });
      if (picked) setDecryptVault(picked);
    });
    $('decVaultClearBtn').addEventListener('click', () => setDecryptVault(null));
    $('decHandoffClearBtn').addEventListener('click', () => setDecryptVault(null));
    bindDropzone(
      $('decVaultDropzone'),
      async (file) => {
        try {
          setDecryptVault(await extractDroppedFileDescriptor(file));
        } catch (err) {
          setDecryptVault(null);
          $('decErrorCode').textContent = err.errorCode || 'ValidationError';
          $('decErrorMsg').textContent = err.message;
          show($('decErrorBox'));
        }
      },
      $('decVaultBrowseBtn')
    );

    $('decSenderPubBrowseBtn').addEventListener('click', async () => {
      const picked = await pickFileOrToast({
        title: 'Chọn khóa công khai người gửi (.pem)',
        filters: [{ name: 'Tệp khóa PEM', extensions: ['pem'] }, { name: 'Tất cả tệp', extensions: ['*'] }],
      });
      if (picked) await setDecryptSenderPub(picked);
    });
    $('decSenderPubClearBtn').addEventListener('click', () => setDecryptSenderPub(null));
    bindDropzone(
      $('decSenderPubDropzone'),
      async (file) => {
        try {
          await setDecryptSenderPub(await extractDroppedFileDescriptor(file, { asPem: true }));
        } catch (err) {
          await setDecryptSenderPub(null);
          $('decSenderFpErr').textContent = err.message;
          show($('decSenderFpErr'));
        }
      },
      $('decSenderPubBrowseBtn')
    );

    $('decRecipPrivBrowseBtn').addEventListener('click', async () => {
      const picked = await pickFileOrToast({
        title: 'Chọn khóa riêng người nhận (.pem)',
        filters: [{ name: 'Tệp khóa PEM', extensions: ['pem'] }, { name: 'Tất cả tệp', extensions: ['*'] }],
      });
      if (picked) setDecryptRecipPriv(picked);
    });
    $('decRecipPrivClearBtn').addEventListener('click', () => setDecryptRecipPriv(null));
    bindDropzone(
      $('decRecipPrivDropzone'),
      async (file) => {
        try {
          setDecryptRecipPriv(await extractDroppedFileDescriptor(file, { asPem: true }));
        } catch (err) {
          setDecryptRecipPriv(null);
          $('decErrorCode').textContent = err.errorCode || 'ValidationError';
          $('decErrorMsg').textContent = err.message;
          show($('decErrorBox'));
        }
      },
      $('decRecipPrivBrowseBtn')
    );

    $('decExpectedShaInput').addEventListener('input', updateDecShaVerdict);
    $('decClearExpectedShaBtn').addEventListener('click', () => {
      $('decExpectedShaInput').value = '';
      updateDecShaVerdict();
    });
    $('decryptRunBtn').addEventListener('click', handleRunDecrypt);
    $('decCopyShaBtn').addEventListener('click', () => {
      if (state.decResult) {
        copyTextToClipboard(state.decResult.sha256_plaintext, 'Đã sao chép mã SHA-256 khôi phục!');
      }
    });
    $('decSavePlaintextBtn').addEventListener('click', async () => {
      if (!state.decResult) return;
      const res = await api.dialogSaveFile({
        title: 'Lưu tệp gốc khôi phục',
        defaultPath: state.decResult.filename,
        contentBytes: state.decResult.plaintextBytes,
      });
      if (res.ok && !res.data.canceled) showToast(`Đã lưu tệp khôi phục: ${res.data.fileName}`);
      else if (!res.ok) showToast(res.messageVi);
    });

    // Tab 4A events
    document.querySelectorAll('[data-tamper-mode]').forEach((btn) => {
      btn.addEventListener('click', () => setTamperMode(btn.getAttribute('data-tamper-mode')));
    });
    $('tamperL2Target').addEventListener('change', () => {
      if ($('tamperL2Target').value === 'aad') show($('tamperAadNameGroup'));
      else hide($('tamperAadNameGroup'));
      clearTamperOutput();
    });
    $('tamperVaultBrowseBtn').addEventListener('click', async () => {
      const picked = await pickFileOrToast({
        title: 'Chọn gói tin .vault gốc',
        filters: [{ name: 'Gói Hybrid Vault', extensions: ['vault'] }, { name: 'Tất cả tệp', extensions: ['*'] }],
      });
      if (picked) setTamperVault(picked);
    });
    $('tamperVaultClearBtn').addEventListener('click', () => setTamperVault(null));
    bindDropzone(
      $('tamperVaultDropzone'),
      async (file) => {
        try {
          setTamperVault(await extractDroppedFileDescriptor(file));
        } catch (err) {
          setTamperVault(null);
          $('tamperErrorCode').textContent = err.errorCode || 'ValidationError';
          $('tamperErrorMsg').textContent = err.message;
          show($('tamperErrorBox'));
        }
      },
      $('tamperVaultBrowseBtn')
    );
    $('tamperPrivBrowseBtn').addEventListener('click', async () => {
      const picked = await pickFileOrToast({
        title: 'Chọn khóa riêng người gửi (.pem)',
        filters: [{ name: 'Tệp khóa PEM', extensions: ['pem'] }, { name: 'Tất cả tệp', extensions: ['*'] }],
      });
      if (picked) setTamperSenderPriv(picked);
    });
    $('tamperPrivClearBtn').addEventListener('click', () => setTamperSenderPriv(null));
    bindDropzone(
      $('tamperPrivDropzone'),
      async (file) => {
        try {
          setTamperSenderPriv(await extractDroppedFileDescriptor(file, { asPem: true }));
        } catch (err) {
          setTamperSenderPriv(null);
          $('tamperErrorCode').textContent = err.errorCode || 'ValidationError';
          $('tamperErrorMsg').textContent = err.message;
          show($('tamperErrorBox'));
        }
      },
      $('tamperPrivBrowseBtn')
    );
    $('tamperRunBtn').addEventListener('click', handleRunTamper);
    $('tamperSaveBtn').addEventListener('click', async () => {
      if (!state.tamperResult) return;
      const res = await api.dialogSaveFile({
        title: 'Lưu gói tin .vault bị sửa đổi',
        defaultPath: state.tamperResult.suggestedFilename,
        filters: [{ name: 'Gói Hybrid Vault', extensions: ['vault'] }],
        contentBytes: state.tamperResult.vaultBytes,
      });
      if (res.ok && !res.data.canceled) showToast(`Đã lưu ${res.data.fileName}`);
      else if (!res.ok) showToast(res.messageVi);
    });
    $('tamperPushToTab3Btn').addEventListener('click', () => {
      if (!state.tamperResult) return;
      const d = state.tamperResult;
      const tag =
        d.mode === 'layer1'
          ? `Lớp 1 (${d.target})`
          : `Lớp 2 (${d.target === 'aad' ? 'AAD tên tệp' : 'bản mã'} + ký lại)`;
      setDecryptVault({
        bytes: d.vaultBytes,
        fileName: d.suggestedFilename,
        size: d.vaultSize,
        sourceLabel: `Đang nạp gói giả lập tấn công từ Tab 4A — ${tag} (kỳ vọng chặn: ${d.expectedErrorCode})`,
      });
      switchMainTab('decrypt');
      showToast('Đã chuyển gói bị tấn công sang Tab 3 — Bấm "Xác thực & Giải mã" để kiểm chứng!');
    });

    // Tab 4B events
    $('avalanchePresetBtn').addEventListener('click', () => {
      $('avTextA').value = 'An toan thong tin 2026';
      $('avTextB').value = 'An toan thong tin 2027';
      $('avStrictCheck').checked = true;
      handleRunAvalanche();
    });
    $('avRunBtn').addEventListener('click', handleRunAvalanche);

    // Tab 4C events
    document.querySelectorAll('[data-sym-scale]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.symScale = btn.getAttribute('data-sym-scale');
        document.querySelectorAll('[data-sym-scale]').forEach((b) => {
          b.classList.toggle('active', b.getAttribute('data-sym-scale') === state.symScale);
        });
        if (state.benchmarkData && window.VaultCharts) {
          window.VaultCharts.renderSymmetricSpeedChart(
            $('chartSymmetricContainer'),
            state.benchmarkData.file_benchmarks,
            { scale: state.symScale }
          );
        }
      });
    });
    $('benchRunLiveBtn').addEventListener('click', handleRunLiveBenchmark);
    $('benchReloadSavedBtn').addEventListener('click', loadSavedBenchmark);
    $('benchExportJsonBtn').addEventListener('click', async () => {
      if (!state.benchmarkData) return;
      const res = await api.dialogSaveFile({
        title: 'Xuất dữ liệu kết quả Benchmark (JSON TV2)',
        defaultPath: 'benchmark_results_desktop.json',
        filters: [{ name: 'Tệp JSON', extensions: ['json'] }],
        contentText: JSON.stringify(state.benchmarkData, null, 2),
      });
      if (res.ok && !res.data.canceled) showToast(`Đã xuất ${res.data.fileName}`);
      else if (!res.ok) showToast(res.messageVi);
    });

    if (api && typeof api.onBenchmarkProgress === 'function') {
      api.onBenchmarkProgress((evt) => {
        if (!evt || !evt.totalSteps) return;
        const pct = Math.min(100, Math.round((evt.step / evt.totalSteps) * 100));
        $('benchProgressBar').style.width = `${pct}%`;
        $('benchProgressPct').textContent = `${pct}%`;
        const sizeNote = evt.size_mb ? ` (${evt.size_mb} MB)` : ' (190 byte)';
        $('benchProgressText').textContent = `Đang đo [${evt.step}/${evt.totalSteps}]: ${evt.algorithm}${sizeNote}...`;
      });
    }
  }

  async function hydrateDemoScreenshotState() {
    applyTheme('dark');
    const demoPw = 'Ptit@2026!DemoKey';
    $('keyOwnerInput').value = 'alice';
    $('keySizeSelect').value = '2048';
    $('keyPasswordInput').value = demoPw;
    await updatePasswordMeter(demoPw);

    const keyRes = await api.generateKeypair({
      ownerName: 'alice',
      password: demoPw,
      keySize: 2048,
    });
    if (keyRes && keyRes.ok) {
      state.generatedKeys = keyRes.data;
      hide($('keyGenEmpty'));
      show($('keyGenResult'));
      $('keyGenSizeBadge').textContent = `RSA-${keyRes.data.keySize}`;
      $('keyGenSlugBadge').textContent = keyRes.data.ownerSlug;
      $('keyGenFpColon').textContent = keyRes.data.fingerprint.colon_hex;
      $('keyGenFpHex').textContent = keyRes.data.fingerprint.sha256_hex;
      $('savePrivKeyLabel').textContent = keyRes.data.privateFilename;
      $('savePubKeyLabel').textContent = keyRes.data.publicFilename;
    }

    const params = new URLSearchParams(window.location.search);
    const requestedTab = params.get('tab');
    const requestedSubtab = params.get('subtab');
    if (requestedTab && ['keys', 'encrypt', 'decrypt', 'lab'].includes(requestedTab)) {
      switchMainTab(requestedTab);
    }
    if (requestedSubtab && ['tamper', 'avalanche', 'benchmark'].includes(requestedSubtab)) {
      switchLabSubtab(requestedSubtab);
    }
  }

  async function bootstrap() {
    let savedTheme = 'dark';
    try {
      const stored = localStorage.getItem('hfv-theme');
      if (stored === 'light' || stored === 'dark') savedTheme = stored;
    } catch (_err) {
      // Ignore
    }
    applyTheme(savedTheme);
    bindAllEvents();

    if (!api) {
      $('statusRuntimeText').textContent = 'Cảnh báo: Không tìm thấy cầu nối IPC vaultAPI.';
      document.documentElement.dataset.bootstrapReady = 'error';
      return;
    }

    const infoRes = await api.getAppInfo();
    if (infoRes && infoRes.ok) {
      const d = infoRes.data;
      $('statusRuntimeText').textContent =
        `v${d.version} • Electron ${d.electronVersion || '-'} • Node ${d.nodeVersion} • ${d.platform}/${d.arch}`;
    }

    await updatePasswordMeter('');
    await handleRunAvalanche();
    await loadSavedBenchmark();

    const urlParams = new URLSearchParams(window.location.search);
    const isDemoMode = urlParams.get('demo') === '1' || Boolean(infoRes && infoRes.ok && infoRes.data.demoMode);
    if (isDemoMode) {
      await hydrateDemoScreenshotState();
    }

    document.documentElement.dataset.bootstrapReady = 'true';
  }

  document.addEventListener('DOMContentLoaded', () => {
    bootstrap().catch((err) => {
      document.documentElement.dataset.bootstrapReady = 'error';
      // Avoid unhandled rejection while keeping failure visible in console
      console.error('Bootstrap error:', err);
    });
  });
})();
