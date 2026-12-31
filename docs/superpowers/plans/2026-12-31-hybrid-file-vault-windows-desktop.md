# Hybrid File Vault Windows Desktop & Full CSAT Completion Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver a standalone 100% offline Windows x64 Desktop application (`HybridFileVault.exe`) verified inside a live Windows 11 KVM virtual machine, while completing all missing Python/Streamlit/Benchmark/Avalanche deliverables in `/home/sovietman/Documents/CSAT/hybrid-file-vault/` with 100% bidirectional byte-level `.vault` and `.pem` interoperability.

**Architecture:** Dual-target architecture inside `/home/sovietman/Documents/CSAT/hybrid-file-vault/` on branch `feat/windows-desktop-complete`: (1) the Python 6-TV academic suite (`core/`, `scripts/avalanche_demo.py`, `benchmark/run_benchmark.py`, `ui/helpers.py`, `ui/app.py`, `report/muc_4_3.md`, `README.md`) keeping `core/vault.py` 100% untouched; and (2) an offline Electron Windows Desktop application (`desktop/`) whose Node/BoringSSL main process implements ASN.1 DER `PKCS#8 PBES2` PEM encoding/decoding, `AES-256-GCM` with canonical ASCII JSON AAD, `RSA-OAEP-SHA256`, `RSA-PSS-SHA256` (`PSS.MAX_LENGTH`), pure-JS FIPS 46-3 `DES/3-DES` + native `AES/RSA` live benchmarking, and a 4-tab Vietnamese Dark/Light UI packaged locally via `@electron/packager` to `win32-x64` and `linux-x64`, then executed and screenshotted inside an isolated copy-on-write Windows 11 KVM VM.

**Tech Stack:** Python 3.10+ (`cryptography`, `pycryptodome`, `streamlit`, `matplotlib`, `pytest`), Node.js 26 + Electron (`@electron/packager`, `node:crypto`, `node:test`, HTML5/CSS3/SVG), QEMU/KVM (`qemu-system-x86_64`, `qemu-img` COW overlay on `/home/sovietman/winboat/data.img` Windows 11 Enterprise LTSC x64, QMP automation).

## Global Constraints

- Do NOT modify `/home/sovietman/Documents/CSAT/hybrid-file-vault/core/vault.py`, `core/exceptions.py`, `core/__init__.py`, or `tests/test_vault.py`; all 8 baseline pytest tests must stay green.
- Never run `git push`; commit all work locally on branch `feat/windows-desktop-complete` inside `/home/sovietman/Documents/CSAT/hybrid-file-vault`.
- Python `requirements.txt` must remain strictly the 5 locked packages: `cryptography>=42.0.0`, `pycryptodome>=3.20.0`, `streamlit>=1.35.0`, `matplotlib>=3.8.0`, `pytest>=8.0.0`.
- Run pytest via `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 /home/sovietman/Documents/CSAT/hybrid-file-vault/.venv/bin/pytest -v` so global host pytest plugins never interfere.
- `.vault` files are UTF-8 JSON (`indent=2`, non-escaped Vietnamese on disk) with exact 7 string fields: `version` (`"1.0"`), `cipher` (`"AES-256-GCM"`), `original_filename`, `nonce_b64` (12 bytes), `encrypted_session_key_b64`, `ciphertext_b64` (`>= 16` bytes including 16B GCM tag), `signature_b64`; NEVER store `sha256_plaintext` inside `.vault`.
- Both AAD (`cipher`, `original_filename`, `version`) and canonical signing payload (6 fields excluding `signature_b64`) MUST serialize with sorted keys, no spaces (`","`, `":"`), and ASCII-only `\uXXXX` lowercase escaping (`ensure_ascii=True`).
- `RSA-PSS-SHA256` MUST use `MGF1-SHA256` and exact `PSS.MAX_LENGTH` (`Math.ceil((modulusBits - 1) / 8) - 34`, i.e., `222` bytes for RSA-2048) on BOTH signing and verification.
- Verification MUST follow the strict 5-step order: (1) JSON without duplicate keys + 7 fields + Base64 + `nonce==12B` + `ciphertext>=16B` -> `MalformedVaultError`; (2) sender RSA public key `>=2048` bits (`WrongKeyError`) + `RSA-PSS` verify BEFORE private key unlock -> `InvalidSignatureError`; (3) non-empty password + `PKCS#8` encrypted RSA private key `>=2048` bits -> `InvalidPasswordError` / `WrongKeyError`; (4) `RSA-OAEP-SHA256` session key unwrap (`32B`) -> `WrongKeyError`; (5) `AES-256-GCM` decrypt + AAD -> `IntegrityError`.
- 100% offline UI (no external CDN fonts, scripts, icons, or network requests; CSP `connect-src 'none'`); standardized Vietnamese terminology (*khóa riêng*, *khóa công khai*, *khóa phiên*, *tệp*, *bản rõ*, *bản mã*).
- Never mutate `/home/sovietman/winboat/data.img` directly; VM tests MUST use a disposable `qcow2` copy-on-write overlay (`-b /home/sovietman/winboat/data.img -F raw`) stored in `/tmp/` and cleaned up after verification.

---

### Task 1: Python CSAT Modules Completion — Avalanche Lab (`TV3`) & Benchmark Engine (`TV2`)

**Files:**
- Modify: `.gitignore`
- Create: `scripts/avalanche_demo.py`
- Create: `benchmark/run_benchmark.py`
- Generate: `benchmark/benchmark_results.json`, `benchmark/chart_symmetric_speed.png`, `benchmark/chart_aes_vs_rsa.png`
- Test: `tests/test_scripts_and_benchmark.py`

**Interfaces:**
- Consumes: Python stdlib (`hashlib`, `json`, `os`, `platform`, `statistics`, `subprocess`, `sys`, `time`, `ctypes`, `pathlib`), `cryptography`, `pycryptodome` (`Crypto.Cipher.DES`, `DES3`, `Crypto.Util.Padding`), `matplotlib`.
- Produces:
  - `scripts.avalanche_demo.compute_avalanche(text_a: str = "An toan thong tin 2026", text_b: str = "An toan thong tin 2027", strict_one_char: bool = True) -> dict[str, Any]` returning keys `text_a`, `text_b`, `sha256_a`, `sha256_b`, `diff_bits` (`int`), `total_bits` (`256`), `percent` (`float`), `percent_vi` (`str`, e.g. `"54,69%"`), `bit_xor_matrix` (`list[int]` of length `256` with `0`/`1` per bit MSB-first).
  - `benchmark.run_benchmark.run_full_benchmark(sizes_mb: Sequence[int] = (1, 10, 50), runs_per_case: int = 5, runs_per_case_190b: int = 200, out_dir: Path | None = None) -> dict[str, Any]` writing `benchmark_results.json`, `chart_symmetric_speed.png`, `chart_aes_vs_rsa.png` with exact TV2 5-key JSON schema (`environment`, `runs_per_case`, `runs_per_case_190b`, `file_benchmarks`, `hybrid_comparison_190b`).

- [ ] **Step 1: Update `.gitignore` and write failing pytest suite `tests/test_scripts_and_benchmark.py`**

Append `node_modules/`, `desktop/release/`, `.worktrees/`, `.superpowers/`, and `vm-test/` to `.gitignore`. Then create `tests/test_scripts_and_benchmark.py`:

```python
"""Kiểm thử tự động cho scripts/avalanche_demo.py (TV3) và benchmark/run_benchmark.py (TV2)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def test_avalanche_default_pair_exact_metrics() -> None:
    from scripts.avalanche_demo import compute_avalanche

    res = compute_avalanche()
    assert res["sha256_a"] == "05f747407bad41d7ae93892f2d1b366738e7fa520f0bfc3b7c761d42701b1f7c"
    assert res["sha256_b"] == "222bbcbe23dcb0e1c1947aa17ab6975c2b49e8d8cedf1ec77bef557c82d7d889"
    assert res["diff_bits"] == 140
    assert res["total_bits"] == 256
    assert res["percent_vi"] == "54,69%"
    assert len(res["bit_xor_matrix"]) == 256
    assert sum(res["bit_xor_matrix"]) == 140


def test_avalanche_strict_vs_free_mode_and_cli() -> None:
    from scripts.avalanche_demo import compute_avalanche

    with pytest.raises(ValueError, match="1 ký tự"):
        compute_avalanche("abc", "xyz", strict_one_char=True)

    free_res = compute_avalanche("abc", "xyz99", strict_one_char=False)
    assert free_res["total_bits"] == 256
    assert 0 < free_res["diff_bits"] < 256

    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "avalanche_demo.py")],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "140/256" in proc.stdout
    assert "54,69%" in proc.stdout


def test_run_benchmark_schema_and_charts(tmp_path: Path) -> None:
    from benchmark.run_benchmark import run_full_benchmark

    data = run_full_benchmark(
        sizes_mb=(1,),
        runs_per_case=1,
        runs_per_case_190b=10,
        out_dir=tmp_path,
    )
    json_file = tmp_path / "benchmark_results.json"
    sym_png = tmp_path / "chart_symmetric_speed.png"
    hyb_png = tmp_path / "chart_aes_vs_rsa.png"

    assert json_file.is_file()
    assert sym_png.is_file() and sym_png.stat().st_size > 5000
    assert hyb_png.is_file() and hyb_png.stat().st_size > 5000

    loaded = json.loads(json_file.read_text(encoding="utf-8"))
    assert loaded == data
    assert set(loaded.keys()) == {
        "environment",
        "runs_per_case",
        "runs_per_case_190b",
        "file_benchmarks",
        "hybrid_comparison_190b",
    }
    assert set(loaded["environment"].keys()) == {"cpu", "ram_gb", "os", "python"}
    algos = [row["algorithm"] for row in loaded["file_benchmarks"]]
    assert algos == ["DES-CBC", "3-DES-CBC", "AES-128-GCM", "AES-256-GCM"]
    for row in loaded["file_benchmarks"]:
        assert row["size_mb"] == 1
        assert row["encrypt_ms"] > 0.0
        assert row["decrypt_ms"] > 0.0

    hyb_algos = [row["algorithm"] for row in loaded["hybrid_comparison_190b"]]
    assert hyb_algos == ["AES-256-GCM", "RSA-2048-OAEP"]
```

- [ ] **Step 2: Run pytest to verify RED**

Run: `cd /home/sovietman/Documents/CSAT/hybrid-file-vault && PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 .venv/bin/pytest tests/test_scripts_and_benchmark.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'scripts'` / `'benchmark'`.

- [ ] **Step 3: Implement `scripts/avalanche_demo.py` and `benchmark/run_benchmark.py`, and generate real benchmark artifacts**

Create `scripts/avalanche_demo.py`:
- Configure UTF-8 stdout safely (`if hasattr(sys.stdout, "reconfigure"): sys.stdout.reconfigure(encoding="utf-8")`).
- Implement `compute_avalanche(text_a: str = "An toan thong tin 2026", text_b: str = "An toan thong tin 2027", strict_one_char: bool = True) -> dict[str, Any]`:
  - When `strict_one_char` is `True`, verify `len(text_a) == len(text_b)` and `sum(x != y for x, y in zip(text_a, text_b)) == 1`, else `raise ValueError("A và B phải khác nhau đúng 1 ký tự")`.
  - Compute raw 32-byte SHA-256 digests `ha`, `hb` and hex digests `sha256_a`, `sha256_b`.
  - Build `bit_xor_matrix` of 256 ints (`((byte_a ^ byte_b) >> (7 - bit_idx)) & 1` for each byte and `bit_idx` in `0..7`).
  - Compute `diff_bits = sum(bit_xor_matrix)`, `total_bits = 256`, `percent = round(diff_bits * 100.0 / 256.0, 2)`, `percent_vi = f"{diff_bits * 100.0 / 256.0:.2f}%".replace(".", ",")`.
- In `main()`, call `compute_avalanche()` and print the clean Vietnamese summary containing `A`, `B`, both SHA-256 strings, and `Số bit khác nhau: 140/256 (54,69%)`.

Create `benchmark/run_benchmark.py`:
- Use `matplotlib.use("Agg")` before importing `matplotlib.pyplot as plt`.
- Implement `get_cpu_name()` with Windows 11 24H2+ support: on `win32`, try PowerShell `["powershell", "-NoProfile", "-Command", "(Get-CimInstance Win32_Processor | Select-Object -First 1 -ExpandProperty Name)"]` first, then fallback to `["wmic", "cpu", "get", "name"]`, then `platform.processor()`; on Linux read `/proc/cpuinfo` `model name`; on macOS `sysctl -n machdep.cpu.brand_string`.
- Implement `get_ram_gb()` using `ctypes.windll.kernel32.GlobalMemoryStatusEx` on `win32`, `/proc/meminfo` (`MemTotal`) on Linux, `sysctl -n hw.memsize` on macOS.
- Benchmark `"DES-CBC"` (8B key, 8B IV, PKCS#7), `"3-DES-CBC"` (`DES3.adjust_key_parity(os.urandom(24))`, 8B IV, PKCS#7), `"AES-128-GCM"` (16B key, 12B nonce), `"AES-256-GCM"` (32B key, 12B nonce) across `sizes_mb` (`(1, 10, 50)` default, `5` runs), verifying `recovered == plaintext` each run.
- Benchmark `"AES-256-GCM"` vs `"RSA-2048-OAEP"` (`OAEP(mgf=MGF1(SHA256()), algorithm=SHA256(), label=None)`) on `190` random bytes (`200` runs default).
- Save `chart_symmetric_speed.png` (300 DPI, 2 side-by-side subplots: left = `Thời gian mã hóa (ms)`, right = `Thời gian giải mã (ms)` across `sizes_mb` for all 4 symmetric algorithms).
- Save `chart_aes_vs_rsa.png` (300 DPI, grouped bar chart for `Mã hóa` & `Giải mã` on 190 bytes with `ax.set_yscale("log")` AND numeric `f"{val:.4f} ms"` value labels above every bar so `AES-256-GCM` is clearly readable next to `RSA-2048-OAEP`).
- Print clean completion line `print("\nHoàn tất! Đã lưu kết quả tại:", json_path)` (fixing the literal `\\n` bug).
- Execute `.venv/bin/python3 benchmark/run_benchmark.py` once so `benchmark/benchmark_results.json`, `benchmark/chart_symmetric_speed.png`, and `benchmark/chart_aes_vs_rsa.png` exist in the repository with real measured hardware numbers.

- [ ] **Step 4: Run full pytest suite to verify GREEN**

Run: `cd /home/sovietman/Documents/CSAT/hybrid-file-vault && PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 .venv/bin/pytest -v`
Expected: `11 passed` (`8` in `test_vault.py` + `3` in `test_scripts_and_benchmark.py`), zero warnings/errors, and all 3 benchmark artifacts present in `benchmark/`.

- [ ] **Step 5: Commit Task 1**

```bash
cd /home/sovietman/Documents/CSAT/hybrid-file-vault
git add .gitignore scripts/avalanche_demo.py benchmark/run_benchmark.py benchmark/benchmark_results.json benchmark/chart_symmetric_speed.png benchmark/chart_aes_vs_rsa.png tests/test_scripts_and_benchmark.py
git commit -m "feat(csat): add TV3 avalanche lab and fixed TV2 benchmark module with results"
```

---

### Task 2: Python Streamlit 4-Tab Application (`TV5`), Chapter 4.3 Report & Unified Repo README

**Files:**
- Create: `ui/__init__.py`
- Create: `ui/helpers.py`
- Create: `ui/app.py`
- Create: `report/muc_4_3.md`
- Modify: `README.md`
- Test: `tests/test_ui_helpers.py`

**Interfaces:**
- Consumes: `core.vault` (`generate_rsa_keypair`, `encrypt_and_sign`, `verify_and_decrypt`, `tamper_vault_bytes`), `core.exceptions` (`VaultError` + 5 subclasses), `scripts.avalanche_demo.compute_avalanche`, `benchmark.run_benchmark.run_full_benchmark`.
- Produces:
  - `ui.helpers.compute_public_key_fingerprint(pub_pem: bytes) -> dict[str, Any]` returning `{"sha256_hex": str, "colon_hex": str, "key_size": int}` (raises `WrongKeyError` if invalid/non-RSA/`< 2048` bits).
  - `ui.helpers.evaluate_password_strength(password: str) -> dict[str, Any]` returning `{"score": int, "level_vi": str, "length": int, "groups": int, "meets_basic_ptit": bool, "meets_admin_ptit": bool, "hints_vi": list[str]}` per PTIT Textbook §3.3.1.3 (`>=8` basic, `>=10` admin, 4 character groups).
  - `ui.helpers.tamper_and_resign_layer2(vault_bytes: bytes, sender_priv_pem: bytes, sender_password: str, mode: str = "ciphertext", new_filename: str = "tai_lieu_gia_mao_aad.pdf") -> bytes` (modifies 1 byte of ciphertext OR modifies `original_filename` AAD, then re-signs canonical 6-field JSON (`ensure_ascii=True`) validly with `RSA-PSS-SHA256` `MAX_LENGTH` so `verify_and_decrypt` passes Layer 1 and triggers Layer 2 `IntegrityError`).
  - `ui.helpers.format_vault_error_vi(exc: Exception) -> tuple[str, str]` returning `(error_code_name, friendly_vietnamese_explanation)`.
  - `ui.helpers.load_benchmark_results(path: Path) -> tuple[dict[str, Any] | None, str | None]`.
  - `ui/app.py`: Full 4-tab offline Streamlit app compatible with `streamlit run ui/app.py` from any working directory.

- [ ] **Step 1: Write failing unit test `tests/test_ui_helpers.py`**

Create `tests/test_ui_helpers.py` testing:
1. `compute_public_key_fingerprint`: CRLF vs LF PEM invariance, exact 64-char hex + `AA:BB:...` 95-char colon format, `key_size == 2048`, and `WrongKeyError` on invalid PEM or RSA-1024 public key.
2. `evaluate_password_strength`: empty password (`score == 0`), weak short password (`"12345"` -> `meets_basic_ptit is False`), strong 4-group >=10 char password (`"Alice#2026!Strong"` -> `meets_basic_ptit is True`, `meets_admin_ptit is True`, `groups == 4`).
3. `tamper_and_resign_layer2`: both `mode="ciphertext"` and `mode="aad"` produce valid signed `.vault` JSON that passes Layer-1 RSA-PSS signature check and raises `IntegrityError` in `core.vault.verify_and_decrypt`.
4. `format_vault_error_vi` and `load_benchmark_results` (graceful missing/corrupt JSON handling without raising) + AST check that `ui/app.py` imports no third-party packages outside `streamlit`, `matplotlib`, `cryptography` (via `core`/`ui.helpers`), and repo modules.

- [ ] **Step 2: Run pytest to verify RED**

Run: `cd /home/sovietman/Documents/CSAT/hybrid-file-vault && PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 .venv/bin/pytest tests/test_ui_helpers.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'ui'`.

- [ ] **Step 3: Implement `ui/helpers.py`, `ui/app.py`, `report/muc_4_3.md`, and updated `README.md`**

- Implement `ui/__init__.py` and `ui/helpers.py` cleanly using `cryptography` SPKI DER serialization (`PublicFormat.SubjectPublicKeyInfo`, `Encoding.DER`) for `compute_public_key_fingerprint` and `RSA-PSS` re-signing (`ensure_ascii=True` canonical 6-field JSON) for `tamper_and_resign_layer2`.
- Implement `ui/app.py` (`st.set_page_config(page_title="Hybrid File Vault", layout="wide")`, `BASE_DIR` added to `sys.path`):
  - **Tab 1 — Quản lý khóa:** Owner name input, RSA key size (`2048`, `3072`, `4096`), password input with live PTIT password strength meter, key generation stored in `st.session_state`, SHA-256 Public Key Fingerprint display, 2 download buttons (`<name>_private.pem`, `<name>_public.pem`), plus Public Key `.pem` Fingerprint inspector.
  - **Tab 2 — Mã hóa & Ký số:** File uploader (supports 0-byte & Vietnamese filenames), recipient public key uploader (shows live SHA-256 Fingerprint), sender private key uploader + password, calls `encrypt_and_sign`, persists in `st.session_state` (including `last_encrypted_sha256`), displays 5 metrics & download `<original_filename>.vault`.
  - **Tab 3 — Giải mã & Xác thực:** `.vault` uploader, sender public key uploader (shows Fingerprint), recipient private key uploader + password, optional expected `SHA-256` comparison input (pre-fillable from Tab 2), calls `verify_and_decrypt`, displays 2 green `st.success` badges (`Chữ ký số RSA-PSS: HỢP LỆ`, `Toàn vẹn AES-256-GCM: HỢP LỆ`), `SHA-256` match status (`TC-01`), `elapsed_ms`, and download restored `filename`. Catches all 5 `VaultError` subclasses + `VaultError`/`ValueError`/`TypeError` showing clear Vietnamese `st.error` with exact class name and zero tracebacks.
  - **Tab 4 — Phòng thí nghiệm Bảo mật & Benchmark:**
    - *4A. Tamper Demo (Lớp 1 & Lớp 2):* Layer-1 1-byte flip (`ciphertext` / `signature`) via `tamper_vault_bytes` + Layer-2 compromised-signer re-sign (`ciphertext` / `aad`) via `tamper_and_resign_layer2`, persisted in `st.session_state` with download buttons.
    - *4B. Hiệu ứng thác đổ SHA-256 (TV3):* Default `"An toan thong tin 2026"` vs `"2027"` (`140/256 = 54,69%`) or custom strings, hex comparison, and `matplotlib` 16×16 256-bit flip heatmap.
    - *4C. Đo kiểm Hiệu năng (TV2):* Reads `benchmark/benchmark_results.json` gracefully (with button to run quick benchmark live if desired), shows environment metrics, both tables (list-of-dicts, no extra packages), log-scale `matplotlib` figure with bar labels, and renders `chart_symmetric_speed.png` & `chart_aes_vs_rsa.png` if present.
- Write `report/muc_4_3.md` starting directly at `## 4.3. Cài đặt và hướng dẫn sử dụng sản phẩm` with `Bảng 4.5` and `Hình 4.3`–`Hình 4.6` placeholders, consistent terminology (*khóa riêng*, *khóa công khai*, *khóa phiên*, *tệp*), covering both Windows Desktop `.exe` and Python/Streamlit execution.
- Update `README.md` preserving TV4's cryptographic specification (including `ensure_ascii=True`, `.vault` 7-field schema, 5-step verification, IND-CPA note) while documenting the full repository tree, Windows Desktop `HybridFileVault.exe`, 3-command Streamlit quickstart, `pytest`, `avalanche_demo.py`, and `run_benchmark.py`.

- [ ] **Step 4: Run pytest + headless Streamlit import/AST check to verify GREEN**

Run: `cd /home/sovietman/Documents/CSAT/hybrid-file-vault && PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 .venv/bin/pytest -v`
Expected: All tests PASS (`15+ passed`), zero tracebacks or warnings.

- [ ] **Step 5: Commit Task 2**

```bash
cd /home/sovietman/Documents/CSAT/hybrid-file-vault
git add ui/__init__.py ui/helpers.py ui/app.py report/muc_4_3.md README.md tests/test_ui_helpers.py
git commit -m "feat(ui): add TV5 4-tab Streamlit app, helpers, Chapter 4.3 report, and unified README"
```

---

### Task 3: Desktop Core Cryptography Engine (`PKCS#8` ASN.1 Codec, Pure `DES/3-DES`, `VaultEngine`) & Node Unit Tests

**Files:**
- Create: `desktop/package.json`
- Create: `desktop/src/main/crypto/errors.js`
- Create: `desktop/src/main/crypto/pkcs8Codec.js`
- Create: `desktop/src/main/crypto/desPure.js`
- Create: `desktop/src/main/crypto/vaultEngine.js`
- Test: `desktop/test/vaultEngine.test.js`

**Interfaces:**
- Consumes: Node.js built-in modules ONLY (`node:crypto`, `node:buffer`, `node:perf_hooks`) — zero runtime native addons so packaging to Windows `win32-x64` from Linux requires zero native C++ cross-compilation!
- Produces:
  - `desktop/src/main/crypto/errors.js`: `VaultError`, `InvalidPasswordError`, `WrongKeyError`, `InvalidSignatureError`, `IntegrityError`, `MalformedVaultError` (each setting `this.name` to its exact class name matching Python `core/exceptions.py`).
  - `desktop/src/main/crypto/pkcs8Codec.js`:
    - `encryptPrivateKeyPkcs8Pem(unencryptedPkcs8Der, password, iterations = 2048)` -> `Buffer` (`-----BEGIN ENCRYPTED PRIVATE KEY-----` using ASN.1 DER `EncryptedPrivateKeyInfo` with `id-PBES2` `1.2.840.113549.1.5.13`, `id-PBKDF2` `1.2.840.113549.1.5.12` + `hmacWithSHA256` `1.2.840.113549.2.9`, 16B random salt, `aes256-CBC` `2.16.840.1.101.3.4.1.42` with 16B random IV).
    - `decryptPrivateKeyPkcs8Pem(pemBytes, password)` -> `{ keyObject, modulusBits, pkcs8Der }` (validates non-empty password -> `InvalidPasswordError`; parses PEM block requiring `ENCRYPTED PRIVATE KEY`, decodes ASN.1 DER `EncryptedPrivateKeyInfo`, supports `PBKDF2` PRFs `sha1`/`sha256`/`sha384`/`sha512` and `aes-128-cbc`/`aes-192-cbc`/`aes-256-cbc` so any Python/OpenSSL encrypted PKCS#8 PEM loads seamlessly even under Electron's BoringSSL; maps wrong password/bad PKCS#7 padding/ASN.1 inner parse failure after decrypt to `InvalidPasswordError`; verifies RSA OID `1.2.840.113549.1.1.1` and RSA modulus bit length `>= 2048` -> else `WrongKeyError`).
    - `loadRsaPublicKeySpkiPem(pemBytes)` -> `{ keyObject, modulusBits, spkiDer }` (requires `PUBLIC KEY` PEM, RSA OID, modulus bit length `>= 2048` -> else `WrongKeyError`).
    - `computePublicKeyFingerprint(pemBytes)` -> `{ sha256_hex, colon_hex, key_size }` (SHA-256 over `spkiDer`).
  - `desktop/src/main/crypto/desPure.js`:
    - `desCbcEncrypt(plaintextBuf, key8Buf, iv8Buf)` / `desCbcDecrypt(ciphertextBuf, key8Buf, iv8Buf)` (FIPS 46-3 16-round Feistel DES + PKCS#7 8-byte padding).
    - `des3CbcEncrypt(plaintextBuf, key24Buf, iv8Buf)` / `des3CbcDecrypt(ciphertextBuf, key24Buf, iv8Buf)` (3-DES EDE3 + PKCS#7 8-byte padding + `adjustDesKeyParity`).
  - `desktop/src/main/crypto/vaultEngine.js`:
    - `sanitizeFilename(filename)`
    - `canonicalJsonAscii(obj)` (sorted keys, `,`/`:` separators, every UTF-16 code unit `> 0x7f` escaped as `\\u` + 4 lowercase hex digits)
    - `parseVaultJsonStrict(vaultBytes)` (token-level duplicate JSON key detector raising `MalformedVaultError`)
    - `generateRsaKeypair(password, keySize = 2048)` -> `{ privatePem: Buffer, publicPem: Buffer, fingerprint: { sha256_hex, colon_hex, key_size } }`
    - `encryptAndSign(fileBytes, filename, recipientPubPem, senderPrivPem, senderPassword)` -> `{ vaultBytes: Buffer, summary: { original_filename, plaintext_size, vault_size, sha256_plaintext, elapsed_ms } }`
    - `verifyAndDecrypt(vaultBytes, recipientPrivPem, recipientPassword, senderPubPem)` -> `{ plaintext_bytes: Buffer, filename, signature_valid: true, integrity_valid: true, sha256_plaintext, elapsed_ms }`
    - `tamperVaultBytes(vaultBytes, target = "ciphertext")` -> `Buffer` (`raw[0] ^= 0xff`, validates 7-field structure first)
    - `tamperAndResignLayer2(vaultBytes, senderPrivPem, senderPassword, mode = "ciphertext", newFilename = "tai_lieu_gia_mao_aad.pdf")` -> `Buffer`
    - `evaluatePasswordStrength(password)`
    - `computeAvalanche(textA, textB, strictOneChar = true)`

- [ ] **Step 1: Initialize `desktop/package.json` and write failing test suite `desktop/test/vaultEngine.test.js`**

Create `desktop/package.json` with devDependencies `electron` and `@electron/packager`, and `"test": "node --test test/*.test.js"`. Write `desktop/test/vaultEngine.test.js` covering:
1. `TC-01` full roundtrip (binary bytes `0..255` + UTF-8 Vietnamese filename + path traversal `../../bi_mat/báo_cáo.pdf` + Windows path `C:\\Users\\Alice\\báo\r\ncáo\t.pdf` + 0-byte empty file).
2. `TC-02` non-deterministic `.vault` output and absence of `sha256_plaintext` inside `.vault`.
3. `TC-03` & `TC-04` `tamperVaultBytes` (`ciphertext` and `signature`) caught at Layer 1 (`InvalidSignatureError`) BEFORE recipient password check (even when wrong recipient password is supplied!).
4. `TC-05` wrong recipient key (`WrongKeyError`), wrong sender public key (`InvalidSignatureError`), swapped public/private PEMs, ECDSA key rejection, and RSA-1024 rejection on both private and public key load (`WrongKeyError`).
5. `TC-06` empty/whitespace/wrong password across `generateRsaKeypair`, `encryptAndSign`, `verifyAndDecrypt` (`InvalidPasswordError`).
6. Layer-2 defense (`tamperAndResignLayer2` for both `"ciphertext"` and `"aad"` raising `IntegrityError`).
7. `MalformedVaultError` on invalid JSON, array JSON, duplicate JSON keys, missing/extra fields, bad version/cipher, invalid Base64, wrong nonce length, <16B ciphertext.
8. `desPure` known-answer & roundtrip tests for `DES-CBC` and `3-DES-CBC` across multi-block buffers, `computePublicKeyFingerprint` CRLF invariance, `evaluatePasswordStrength`, and `computeAvalanche` (`140/256`, `"54,69%"`).

- [ ] **Step 2: Run `node --test` to verify RED**

Run: `cd /home/sovietman/Documents/CSAT/hybrid-file-vault/desktop && node --test test/vaultEngine.test.js`
Expected: FAIL with `ERR_MODULE_NOT_FOUND` / `Cannot find module '../src/main/crypto/vaultEngine.js'`.

- [ ] **Step 3: Implement `errors.js`, `pkcs8Codec.js`, `desPure.js`, and `vaultEngine.js`, and install Electron devDependencies**

- Implement `errors.js`, `pkcs8Codec.js`, `desPure.js`, and `vaultEngine.js` with clean modular boundaries and strict parameter checks:
  - In `pkcs8Codec.js`, encode/decode DER length fields properly (short & multi-byte long form `0x81`, `0x82`, `0x83`), inspect the RSA `RSAPrivateKey` / `RSAPublicKey` modulus `INTEGER` (stripping leading `0x00` sign byte and calculating exact bit length `(firstByte.toString(2).length) + (byteLen - 1) * 8`) to enforce `modulusBits >= 2048` on load!
  - In `vaultEngine.js`, use `saltLength = Math.ceil((modulusBits - 1) / 8) - 34` (`222` for 2048-bit RSA) for both `crypto.sign` and `crypto.verify` with `RSA_PKCS1_PSS_PADDING` and `'sha256'`.
  - In `desPure.js`, implement standard FIPS 46-3 tables (`IP`, `FP`, `E`, `P`, `PC1`, `PC2`, `SHIFTS`, `S1..S8`) operating on 32-bit unsigned integers (`>>> 0`) for high throughput (`> 10 MB/s` in V8) so 1–50 MB benchmarks run smoothly.
- Run `npm install` inside `desktop/` to install `electron` and `@electron/packager`.

- [ ] **Step 4: Run `node --test` to verify GREEN**

Run: `cd /home/sovietman/Documents/CSAT/hybrid-file-vault/desktop && npm test`
Expected: All tests in `vaultEngine.test.js` PASS with 0 failures.

- [ ] **Step 5: Commit Task 3**

```bash
cd /home/sovietman/Documents/CSAT/hybrid-file-vault
git add desktop/package.json desktop/package-lock.json desktop/src/main/crypto/errors.js desktop/src/main/crypto/pkcs8Codec.js desktop/src/main/crypto/desPure.js desktop/src/main/crypto/vaultEngine.js desktop/test/vaultEngine.test.js
git commit -m "feat(desktop-crypto): implement PKCS#8 codec, FIPS DES/3-DES, and compatible VaultEngine"
```

---

### Task 4: Desktop Live Benchmark Runner, CLI Bridge & Bidirectional Python ↔ Desktop Interop Tests

**Files:**
- Create: `desktop/src/main/crypto/benchmarkRunner.js`
- Create: `desktop/scripts/cli-interop.js`
- Test: `desktop/test/benchmarkRunner.test.js`
- Test: `tests/test_cross_interop.py`

**Interfaces:**
- Consumes: `desktop/src/main/crypto/vaultEngine.js`, `desktop/src/main/crypto/pkcs8Codec.js`, `desktop/src/main/crypto/desPure.js`, Python `core.vault` & `ui.helpers`.
- Produces:
  - `desktop/src/main/crypto/benchmarkRunner.js`:
    - `getEnvironmentInfo()` -> `{ cpu: string, ram_gb: number, os: string, python: string }` (`python` field set to `"Node " + process.version + (process.versions.electron ? " / Electron " + process.versions.electron : "")` when run natively in Desktop, keeping exact 4-key schema compatibility!).
    - `runBenchmarks({ sizesMb = [1, 5, 10], runsPerCase = 3, runsPerCase190b = 200, savePath = null } = {})` -> returns exact TV2 5-key JSON object (`environment`, `runs_per_case`, `runs_per_case_190b`, `file_benchmarks`, `hybrid_comparison_190b`) and optionally writes UTF-8 JSON to `savePath`.
    - `loadSavedBenchmarks(candidatePaths)` -> loads first valid `benchmark_results.json` found, or `null`.
  - `desktop/scripts/cli-interop.js`: JSON stdin/stdout bridge supporting commands `keygen`, `fingerprint`, `encrypt`, `decrypt`, `tamper_l1`, `tamper_l2`, `avalanche`, `benchmark`.

- [ ] **Step 1: Write failing tests `desktop/test/benchmarkRunner.test.js` and `tests/test_cross_interop.py`**

1. `desktop/test/benchmarkRunner.test.js`: verifies `runBenchmarks({ sizesMb: [1], runsPerCase: 1, runsPerCase190b: 10 })` returns exact 5-key schema with all 4 symmetric algorithms (`DES-CBC`, `3-DES-CBC`, `AES-128-GCM`, `AES-256-GCM`) and 2 hybrid algorithms (`AES-256-GCM`, `RSA-2048-OAEP`), positive `ms` timings, and roundtrip save/load.
2. `tests/test_cross_interop.py`: runs `node desktop/scripts/cli-interop.js` from pytest to verify:
   - **Python -> Desktop JS:** Python `generate_rsa_keypair` (2048-bit & 3072-bit) + `encrypt_and_sign` on binary data with Vietnamese filename `"Hợp đồng mật 2026 — Đợt 1.pdf"` AND 0-byte empty file -> Desktop JS `decrypt` succeeds, `sha256_plaintext` and bytes match 100%, and `computePublicKeyFingerprint` matches `ui.helpers.compute_public_key_fingerprint` 100%!
   - **Desktop JS -> Python:** Desktop JS `keygen` + `encrypt` with Vietnamese filename `"Báo cáo tài chính_Q4.xlsx"` -> Python `core.vault.verify_and_decrypt` succeeds, `sha256_plaintext` and bytes match 100%!
   - **Cross-Engine Tamper Defense:** Python-tampered Layer-1 (`InvalidSignatureError`) and Layer-2 (`IntegrityError`) `.vault` packages are rejected by Desktop JS with exact error class names, and Desktop-JS-tampered Layer-1 & Layer-2 packages are rejected by Python `core.vault.verify_and_decrypt` with `InvalidSignatureError` and `IntegrityError`!

- [ ] **Step 2: Run tests to verify RED**

Run: `cd /home/sovietman/Documents/CSAT/hybrid-file-vault && PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 .venv/bin/pytest tests/test_cross_interop.py -v`
Expected: FAIL because `desktop/scripts/cli-interop.js` and `benchmarkRunner.js` do not exist yet.

- [ ] **Step 3: Implement `benchmarkRunner.js` and `cli-interop.js`**

- Implement `benchmarkRunner.js` measuring `DES-CBC` & `3-DES-CBC` via `desPure.js` and `AES-128-GCM`, `AES-256-GCM`, `RSA-2048-OAEP` (`oaepHash: 'sha256'`) via `node:crypto`, verifying decrypted plaintext integrity on each iteration.
- Implement `cli-interop.js` reading JSON payload from `stdin`, executing the requested operation on `vaultEngine` / `pkcs8Codec` / `benchmarkRunner`, and printing `{ ok: true, result }` or `{ ok: false, errorCode: err.name, message: err.message }` to `stdout`.

- [ ] **Step 4: Run both Node tests and full Python pytest suite to verify GREEN**

Run: `cd /home/sovietman/Documents/CSAT/hybrid-file-vault/desktop && npm test && cd /home/sovietman/Documents/CSAT/hybrid-file-vault && PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 .venv/bin/pytest -v`
Expected: All Node tests PASS and all Python + Cross-Interop pytest tests PASS (`0` failures).

- [ ] **Step 5: Commit Task 4**

```bash
cd /home/sovietman/Documents/CSAT/hybrid-file-vault
git add desktop/src/main/crypto/benchmarkRunner.js desktop/scripts/cli-interop.js desktop/test/benchmarkRunner.test.js tests/test_cross_interop.py
git commit -m "feat(interop): add desktop live benchmark runner and 2-way Python-JS interop tests"
```

---

### Task 5: Electron Windows Desktop Application (Hardened Main/Preload IPC + Full 4-Tab Offline Renderer UI)

**Files:**
- Create: `desktop/src/main/ipcHandlers.js`
- Create: `desktop/src/main/preload.js`
- Create: `desktop/src/main/main.js`
- Create: `desktop/src/renderer/index.html`
- Create: `desktop/src/renderer/styles.css`
- Create: `desktop/src/renderer/charts.js`
- Create: `desktop/src/renderer/app.js`
- Test: `desktop/test/ipcHandlers.test.js`

**Interfaces:**
- Consumes: `vaultEngine.js`, `pkcs8Codec.js`, `benchmarkRunner.js`, `errors.js`, Electron (`app`, `BrowserWindow`, `ipcMain`, `dialog`, `contextBridge`, `ipcRenderer`).
- Produces:
  - `desktop/src/main/ipcHandlers.js`: `createIpcActions({ benchmarkPaths, maxFileBytes = 512 * 1024 * 1024 })` exposing async handlers that NEVER throw raw exceptions to renderer — every response has shape `{ ok: true, data: ... }` or `{ ok: false, errorCode: string, messageVi: string }`:
    - `generateKeypair({ ownerName, password, keySize })`
    - `inspectPublicKey({ pemTextOrBase64, filePath })`
    - `checkPassword({ password })`
    - `encryptFile({ filePath, fileBytesBase64, fileName, recipientPubPem, senderPrivPem, senderPassword })`
    - `decryptVault({ vaultPath, vaultBytesBase64, recipientPrivPem, recipientPassword, senderPubPem })`
    - `tamperVault({ vaultPath, vaultBytesBase64, mode, target, senderPrivPem, senderPassword, newFilename })` (`mode`: `"layer1"` | `"layer2"`)
    - `runAvalanche({ textA, textB, strictOneChar })`
    - `getBenchmark({ runLive, preset })` (`preset`: `"quick"` `[1, 5, 10] MB` | `"standard"` `[1, 10, 50] MB`)
    - `runSelfTest()` (executes full end-to-end check of Keygen -> Fingerprint -> Encrypt -> Decrypt SHA-256 match -> Layer-1 `InvalidSignatureError` -> Layer-2 `IntegrityError` -> Avalanche `140/256` -> Quick Benchmark, returning structured pass report).
  - `desktop/src/main/main.js`:
    - Supports normal Desktop GUI window (`1280x860`, min `1024x700`, Vietnamese title `"Hybrid File Vault — Mã hóa Lai & Chữ ký số Offline"`, `contextIsolation: true`, `nodeIntegration: false`, native file open/save dialogs for `.pem`, `.vault`, and restored files).
    - Supports `--self-test <outputJsonPath>` CLI flag: boots the real Electron `BrowserWindow`, waits for `did-finish-load`, verifies the renderer DOM loaded all 4 tabs with zero console errors AND executes `window.vaultAPI.runSelfTest()` through the real `preload.js` IPC bridge, writes the JSON verification report to `<outputJsonPath>`, and exits with code `0` (or `1` on any failure).
    - Supports `--demo-screenshot` optional flag: opens window maximized/1280x840 with sample result state ready for clean visual inspection.

- [ ] **Step 1: Write failing test `desktop/test/ipcHandlers.test.js`**

Write `desktop/test/ipcHandlers.test.js` testing `createIpcActions`:
1. Structured success & Vietnamese error mapping (`InvalidPasswordError`, `WrongKeyError`, `InvalidSignatureError`, `IntegrityError`, `MalformedVaultError`) with zero uncaught rejections.
2. `maxFileBytes` RAM guard rejecting oversized payloads cleanly with `FileTooLargeError` and Vietnamese explanation.
3. `runSelfTest()` completing end-to-end with `allPassed === true`.

- [ ] **Step 2: Run `node --test` to verify RED**

Run: `cd /home/sovietman/Documents/CSAT/hybrid-file-vault/desktop && node --test test/ipcHandlers.test.js`
Expected: FAIL with `Cannot find module '../src/main/ipcHandlers.js'`.

- [ ] **Step 3: Implement `ipcHandlers.js`, `preload.js`, `main.js`, and the 4-Tab Renderer UI (`index.html`, `styles.css`, `charts.js`, `app.js`)**

- Implement `ipcHandlers.js`, `preload.js`, and `main.js` (including file read/save dialog IPC `dialog:openFile` and `dialog:saveFile` so Windows users can either click native Browse buttons OR drag-and-drop files onto dropzones, and save `.pem` / `.vault` / decrypted files directly to any Windows folder).
- Implement `index.html` with strict `<meta http-equiv="Content-Security-Policy" content="default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'none';">`, header bar showing **"100% OFFLINE • AES-256-GCM + RSA-2048 (OAEP & PSS)"** + Dark/Light Theme toggle button, and 4 navigation tabs:
  - **Tab 1 — Quản lý khóa:** Owner input (`alice`, `bob`, `eve`), RSA key size selector (`2048`, `3072`, `4096`), password input with show/hide toggle + live PTIT 4-criteria strength meter, *"Tạo cặp khóa RSA"* button, SHA-256 Public Key Fingerprint card with 1-click Copy, *"Lưu khóa riêng (.pem)"* & *"Lưu khóa công khai (.pem)"* buttons, plus *"Soi nhanh Fingerprint tệp khóa công khai (.pem)"* dropzone/picker.
  - **Tab 2 — Mã hóa & Ký số:** Drag-and-drop / native picker for plaintext file, recipient public key `.pem` (auto-displays live SHA-256 Fingerprint & bit length), sender private key `.pem` + password, *"Mã hóa & Ký số (Encrypt-then-Sign)"* button, summary metrics grid (`Tên tệp gốc (AAD)`, `Kích thước gốc`, `Kích thước .vault`, `Thời gian xử lý (ms)`, `SHA-256 Bản rõ` with Copy + *"Chuyển mã SHA-256 sang Tab 3"* button), and *"Lưu gói .vault"* button.
  - **Tab 3 — Giải mã & Xác thực:** Drag-and-drop / picker for `.vault` file, sender public key `.pem` (auto-displays Fingerprint), recipient private key `.pem` + password, expected `SHA-256` comparison input, *"Xác thực & Giải mã (5 Bước)"* button, 2 large green badges (`Chữ ký số RSA-PSS: HỢP LỆ`, `Toàn vẹn AES-256-GCM: HỢP LỆ`), visual `TC-01` SHA-256 comparison verdict (`TRÙNG KHỚP 100%` / `KHÔNG KHỚP`), *"Lưu tệp gốc khôi phục"* button, and prominent error banner displaying exact exception code (`InvalidSignatureError`, `IntegrityError`, `WrongKeyError`, `InvalidPasswordError`, `MalformedVaultError`) + 5-step pipeline indicator showing which step blocked the attack!
  - **Tab 4 — Phòng thí nghiệm Bảo mật & Hiệu năng:**
    - *4A. Tamper Lab (Phòng thủ 2 Lớp):* Mode toggle between **Lớp 1 (`TC-03` / `TC-04` — Lật 1 byte `ciphertext` hoặc `signature`)** and **Lớp 2 (Giả lập lộ khóa ký — Sửa `ciphertext` hoặc `original_filename` AAD rồi ký lại hợp lệ)**, produces tampered `.vault` with *"Lưu gói bị sửa đổi"* AND 1-click *"Đưa thẳng sang Tab 3 để thử giải mã"* button for effortless 4-minute live demos!
    - *4B. Hiệu ứng thác đổ SHA-256 (`TV3`):* Preset button *"Nạp mẫu chuẩn báo cáo (2026 vs 2027)"*, inputs A & B, strict 1-char toggle, SHA-256 hex diff highlighter, `140/256 bit (54,69%)` metric badge, and 16×16 256-bit interactive visual matrix coloring flipped bits vs unchanged bits.
    - *4C. Đo kiểm Hiệu năng (`TV2`):* Hardware info banner, preset selector (*Nhanh 1/5/10 MB* vs *Chuẩn 1/10/50 MB*), *"Chạy Benchmark trực tiếp trên máy này"* button + *"Xuất JSON"* button, data tables, and `charts.js` pure-SVG vector charts: (1) dual-chart Symmetric Encrypt & Decrypt speed across sizes, and (2) Log10-scale grouped bar chart for `AES-256-GCM` vs `RSA-2048-OAEP` (190B) with exact `ms` labels above every bar and dynamic speedup multiplier callout (`RSA chậm hơn AES ~XXX lần`).

- [ ] **Step 4: Run Node unit tests AND Electron `--self-test` smoke test to verify GREEN**

Run:
```bash
cd /home/sovietman/Documents/CSAT/hybrid-file-vault/desktop
npm test
npx electron . --no-sandbox --headless --disable-gpu --self-test /tmp/hfv-linux-selftest.json || xvfb-run -a npx electron . --no-sandbox --disable-gpu --self-test /tmp/hfv-linux-selftest.json
cat /tmp/hfv-linux-selftest.json
```
Expected: All unit tests PASS and `/tmp/hfv-linux-selftest.json` shows `"allPassed": true`, `"domTabsCount": 4`, `"consoleErrors": []`.

- [ ] **Step 5: Commit Task 5**

```bash
cd /home/sovietman/Documents/CSAT/hybrid-file-vault
git add desktop/src/main/ipcHandlers.js desktop/src/main/preload.js desktop/src/main/main.js desktop/src/renderer/index.html desktop/src/renderer/styles.css desktop/src/renderer/charts.js desktop/src/renderer/app.js desktop/test/ipcHandlers.test.js
git commit -m "feat(desktop-ui): build hardened offline Electron 4-tab app with security labs and self-test"
```

---

### Task 6: Windows x64 `.exe` Packaging, CI Workflow & Live Windows 11 KVM VM Execution Verification

**Files:**
- Create: `desktop/scripts/pack-desktop.js`
- Create: `.github/workflows/build-windows.yml`
- Create: `desktop/scripts/verify-in-windows-vm.py`
- Test: `desktop/test/packaging.test.js`

**Interfaces:**
- Consumes: `desktop/` Electron app, `benchmark/benchmark_results.json`, `@electron/packager`, QEMU/KVM (`/usr/bin/qemu-system-x86_64`, `/usr/bin/qemu-img`, `/usr/bin/xorriso`, `/home/sovietman/winboat/data.img` read-only backing image, `/home/sovietman/winboat/windows.rom`, `/home/sovietman/winboat/windows.vars`).
- Produces:
  - `desktop/release/HybridFileVault-win32-x64/HybridFileVault.exe` (standalone Windows 10/11 x64 desktop application requiring zero Python/Node installation, bundled with precomputed `benchmark_results.json` fallback).
  - `desktop/release/HybridFileVault-win32-x64-portable.zip` (distributable zip archive ready to copy to any Windows machine).
  - `desktop/release/HybridFileVault-linux-x64/HybridFileVault` (packaged Linux x64 build).
  - `.github/workflows/build-windows.yml` (local CI workflow for Windows runner packaging + cross-interop testing, NOT pushed).
  - Live Windows 11 Enterprise LTSC x64 VM execution evidence: JSON self-test output generated by `HybridFileVault.exe` inside Windows 11 + QMP `screendump` PNG screenshots of `HybridFileVault.exe` running live on the Windows 11 Desktop.

- [ ] **Step 1: Write failing packaging verification test `desktop/test/packaging.test.js`**

Create `desktop/test/packaging.test.js` asserting:
1. `desktop/release/HybridFileVault-win32-x64/HybridFileVault.exe` exists and has valid DOS `MZ` (`0x5A4D`) + PE `PE\0\0` signature + `IMAGE_FILE_MACHINE_AMD64` (`0x8664`) machine header.
2. `desktop/release/HybridFileVault-win32-x64/resources/app/src/main/main.js` and bundled `benchmark_results.json` exist inside the packaged Windows app directory.
3. `.github/workflows/build-windows.yml` exists and configures `windows-latest` build + test steps.

- [ ] **Step 2: Run packaging test to verify RED**

Run: `cd /home/sovietman/Documents/CSAT/hybrid-file-vault/desktop && node --test test/packaging.test.js`
Expected: FAIL because `desktop/release/HybridFileVault-win32-x64/HybridFileVault.exe` has not been built yet.

- [ ] **Step 3: Implement `pack-desktop.js`, `.github/workflows/build-windows.yml`, build Windows `.exe`, and implement/run `verify-in-windows-vm.py`**

1. Implement `desktop/scripts/pack-desktop.js` using `@electron/packager`:
   - Copy `../benchmark/benchmark_results.json` into `desktop/src/main/crypto/default_benchmark_results.json` so the packaged `.exe` ships with real benchmark data out of the box even before the user clicks live benchmark.
   - Package `platform: "win32", arch: "x64"` (`executableName: "HybridFileVault"`, `out: "release"`, `overwrite: true`, ignoring `release/`, `test/`).
   - Package `platform: "linux", arch: "x64"` (`out: "release"`, `overwrite: true`).
   - Create `desktop/release/HybridFileVault-win32-x64-portable.zip` so a single `.zip` can be transferred to any Windows PC.
   - Add `"pack:all": "node scripts/pack-desktop.js"` to `desktop/package.json`.
2. Create `.github/workflows/build-windows.yml` defining `windows-latest` job running Python `pytest -v`, Node `npm test`, `node scripts/pack-desktop.js`, and `HybridFileVault.exe --self-test` artifact upload.
3. Run `node scripts/pack-desktop.js` to build `HybridFileVault.exe`.
4. Implement `desktop/scripts/verify-in-windows-vm.py`:
   - Inspect `ghcr.io/dockur/windows:5.14` QEMU device layout (or boot disposable QEMU/KVM with `-enable-kvm -machine q35 -cpu host -smp 4 -m 4096`, copy `/home/sovietman/winboat/windows.rom` & `windows.vars` to `/tmp/hfv-win11-vm/`, create disposable COW overlay `qemu-img create -f qcow2 -b /home/sovietman/winboat/data.img -F raw /tmp/hfv-win11-vm/disk.qcow2`).
   - Build a secondary ISO `/tmp/hfv-win11-vm/app.iso` via `xorriso` containing `HybridFileVault-win32-x64/` and a Windows test runner script `run_win_verify.ps1` that:
     1. Copies `HybridFileVault-win32-x64` to `C:\HybridFileVault` on the Windows 11 C: drive.
     2. Executes `C:\HybridFileVault\HybridFileVault.exe --disable-gpu --self-test C:\HybridFileVault\win11_selftest.json` and sends the exact JSON result over `COM1` serial port (`\\.\COM1` -> host `/tmp/hfv-win11-vm/serial.log`)!
     3. Launches `C:\HybridFileVault\HybridFileVault.exe --disable-gpu` interactively maximized on the Windows 11 Desktop (`sovietman` session) and signals `GUI_READY` over `COM1`!
   - Connect to QEMU's QMP unix socket `/tmp/hfv-win11-vm/qmp.sock`: once Windows boots to Desktop, trigger `Win+R` via QMP `send-key` to launch `powershell -ExecutionPolicy Bypass -File D:\run_win_verify.ps1` (auto-detecting CD drive letter via `Get-Volume`/`Test-Path`), wait for `SELFTEST_JSON:` and `GUI_READY` on `serial.log`, capture QMP `screendump` of the live Windows 11 Desktop running `HybridFileVault.exe` and convert PPM -> PNG (`desktop/release/win11-vm-live-screenshot.png`), then shut down QEMU and delete `/tmp/hfv-win11-vm/*.qcow2` & `/tmp/hfv-win11-vm/app.iso` so zero temporary disk bloat remains and `/home/sovietman/winboat/data.img` stays 100% untouched!

- [ ] **Step 4: Run all tests + live Windows 11 KVM VM test to verify GREEN**

Run:
```bash
cd /home/sovietman/Documents/CSAT/hybrid-file-vault/desktop && npm test
cd /home/sovietman/Documents/CSAT/hybrid-file-vault && PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 .venv/bin/pytest -v
python3 /home/sovietman/Documents/CSAT/hybrid-file-vault/desktop/scripts/verify-in-windows-vm.py
```
Expected:
- All Node unit + packaging tests PASS (`0` failures).
- All Python + Cross-Interop pytest tests PASS (`0` failures).
- `verify-in-windows-vm.py` exits `0`, prints `"allPassed": true` from real `HybridFileVault.exe` executing inside Windows 11 Enterprise LTSC x64 (`platform: "win32"`, `arch: "x64"`), and produces verified screenshot `desktop/release/win11-vm-live-screenshot.png`.

- [ ] **Step 5: Commit Task 6**

```bash
cd /home/sovietman/Documents/CSAT/hybrid-file-vault
git add desktop/package.json desktop/src/main/crypto/default_benchmark_results.json desktop/scripts/pack-desktop.js desktop/scripts/verify-in-windows-vm.py desktop/test/packaging.test.js .github/workflows/build-windows.yml
git commit -m "feat(release): add win32-x64 .exe packager, CI workflow, and Windows 11 KVM VM verifier"
```
