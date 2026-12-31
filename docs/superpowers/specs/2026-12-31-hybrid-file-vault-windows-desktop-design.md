# Thiết Kế Ứng Dụng Windows Desktop & Hoàn Thiện Đồ Án Hybrid File Vault

- **Ngày thiết kế:** 2026-12-31
- **Dự án:** Hybrid File Vault (Cơ sở An toàn thông tin — PTIT)
- **Mục tiêu kép:**
  1. Xây dựng ứng dụng **Windows Desktop độc lập (`HybridFileVault.exe`, `win32-x64`)** chạy 100% ngoại tuyến (không cần cài đặt Python, không cần trình duyệt, không gọi mạng/CDN), tích hợp toàn bộ tính năng mật mã, kiểm định và phòng thí nghiệm thực nghiệm được đề cập trong hồ sơ đồ án 6 thành viên (`TV1`–`TV6`) và *Giáo trình Cơ sở An toàn thông tin* (TS. Hoàng Xuân Dậu, PTIT 2018).
  2. Hoàn thiện trọn vẹn kho mã nguồn Python chuẩn của nhóm (`hybrid-file-vault/`) theo đúng hợp đồng kỹ thuật đã khóa giữa `TV1`–`TV6`, đồng thời bảo đảm **tương thích mật mã 2 chiều ở mức byte (`100% byte-level interoperability`)** giữa bản thực thi Windows `.exe` và module Python `core/vault.py`.

---

## 1. Kiến Trúc Tổng Thể & Cấu Trúc Thư Mục

Hệ thống giữ nguyên lõi mật mã Python đã kiểm định (`core/`) và mở rộng theo kiến trúc hai khối đồng bộ trong cùng kho mã nguồn `/home/sovietman/Documents/CSAT/hybrid-file-vault/`:

```text
hybrid-file-vault/
├── .github/
│   └── workflows/
│       └── build-windows.yml             # Workflow CI đóng gói Windows .exe & chạy test chéo (không tự ý push)
├── .gitignore                            # Bổ sung node_modules/, desktop/release/, .worktrees/, .superpowers/
├── requirements.txt                      # Giữ đúng 5 gói chuẩn: cryptography, pycryptodome, streamlit, matplotlib, pytest
├── README.md                             # Tài liệu toàn repo: Windows Desktop .exe + Python/Streamlit + Test + Benchmark
├── core/                                 # [TV4 - GIỮ NGUYÊN HỢP ĐỒNG]
│   ├── __init__.py
│   ├── exceptions.py
│   └── vault.py
├── benchmark/                            # [TV2 - HOÀN THIỆN & SỬA LỖI KIỂM ĐỊNH]
│   ├── run_benchmark.py                  # Vá 4 lỗi TV2.md: Win11 Get-CimInstance, \n, decrypt plot, log-scale + nhãn cột
│   ├── benchmark_results.json            # Dữ liệu đo thực tế đúng schema 5 khóa
│   ├── chart_symmetric_speed.png         # Biểu đồ 300 DPI tốc độ mã hóa & giải mã 1/10/50 MB
│   └── chart_aes_vs_rsa.png              # Biểu đồ 300 DPI log-scale có nhãn số AES-256-GCM vs RSA-2048-OAEP (190B)
├── scripts/                              # [TV3 - ĐỒNG BỘ VÀO REPO]
│   └── avalanche_demo.py                 # Minh họa hiệu ứng thác đổ SHA-256 (140/256 bit = 54,69%, UTF-8 Windows)
├── ui/                                   # [TV5 - HOÀN THIỆN GIAO DIỆN STREAMLIT]
│   └── app.py                            # Ứng dụng Streamlit 4 tab offline theo đúng hợp đồng plan_tv5.md + mở rộng
├── report/                               # [TÀI LIỆU CHƯƠNG 4]
│   ├── muc_4_1_4_2.md                    # Mục 4.1 & 4.2 hiện có của TV4
│   └── muc_4_3.md                        # Toàn văn Mục 4.3 (Hình 4.3–4.6, Bảng 4.5) của TV5
├── tests/                                # [KIỂM THỬ PYTHON & TƯƠNG THÍCH CHÉO]
│   ├── test_vault.py                     # 8 unit test gốc của TV4 (TC-01..TC-06 + Lớp 2 GCM + Malformed)
│   ├── test_scripts_and_ui.py            # Kiểm thử avalanche_demo.py, run_benchmark.py và helper giao diện
│   └── test_cross_interop.py             # Kiểm thử tương thích 2 chiều Python core/vault.py <-> Desktop JS engine
└── desktop/                              # [ỨNG DỤNG WINDOWS DESKTOP ĐỘC LẬP]
    ├── package.json                      # Cấu hình Electron & đóng gói @electron/packager (win32-x64, linux-x64)
    ├── scripts/
    │   ├── pack-win.js                   # Đóng gói cục bộ HybridFileVault-win32-x64/HybridFileVault.exe không cần Wine
    │   └── cli-interop.js                # CLI cầu nối JSON cho pytest kiểm thử tương thích chéo 2 chiều
    ├── src/
    │   ├── main/
    │   │   ├── main.js                   # Khởi tạo BrowserWindow offline, IPC handlers, hộp thoại tệp Windows native
    │   │   ├── preload.js                # contextBridge.exposeInMainWorld('vaultAPI', ...) cô lập ngữ cảnh
    │   │   └── crypto/
    │   │       ├── errors.js             # VaultError + 5 lớp lỗi nghiệp vụ khớp tên 100% với core/exceptions.py
    │   │       ├── pkcs8Codec.js         # Codec ASN.1 DER PKCS#8 PBES2 Encrypted PEM & SPKI + RSA bit-size + Fingerprint
    │   │       ├── desPure.js            # DES-CBC & 3-DES-CBC chuẩn FIPS 46-3 + PKCS#7 (chạy trên BoringSSL không cần legacy DLL)
    │   │       ├── vaultEngine.js        # Lõi mã hóa lai, ký số, xác thực 5 bước, tamper lớp 1 & 2, avalanche, password policy
    │   │       └── benchmarkRunner.js    # Đo hiệu năng trực tiếp trên phần cứng máy chạy & xuất schema JSON chuẩn TV2
    │   └── renderer/
    │       ├── index.html                # Giao diện cửa sổ Desktop tiếng Việt 4 Tab (CSP khóa mạng hoàn toàn)
    │       ├── styles.css                # Hệ thống giao diện Dark/Light tối ưu trình chiếu, badge xác thực, lưới 256-bit
    │       ├── charts.js                 # Vẽ biểu đồ SVG/Canvas sắc nét (hỗ trợ log-scale & nhãn số trực tiếp)
    │       └── app.js                    # Điều phối trạng thái 4 Tab, kéo-thả tệp, đối chiếu SHA-256 & hiển thị lỗi tiếng Việt
    ├── test/
    │   └── vaultEngine.test.js           # Bộ unit test Node kiểm chứng toàn bộ mật mã, lỗi, avalanche, benchmark
    └── release/                          # [GIT-IGNORED] Chứa bản xuất HybridFileVault-win32-x64/HybridFileVault.exe
```

---

## 2. Đặc Tả Giao Thức Mật Mã & Quy Tắc Tương Thích 2 Chiều

Mọi khóa `.pem` và gói `.vault` sinh bởi `HybridFileVault.exe` bắt buộc mở/xác thực/giải mã được bằng `core/vault.py` và ngược lại.

### 2.1. Các Nguyên Thủy Khóa Cứng

1. **Vệ sinh tên tệp (`sanitizeFilename`):**
   - Lọc bỏ toàn bộ ký tự điều khiển ASCII có mã `< 32` hoặc `== 127` (`\x00`, `\r`, `\n`, `\t`, ...).
   - Thay mọi dấu `\` (đường dẫn Windows `C:\Users\Alice\hop_dong.pdf`) thành `/`, cắt khoảng trắng hai đầu, lấy thành phần tên tệp cuối cùng theo ngữ nghĩa POSIX basename.
   - Nếu rỗng hoặc thuộc `{".", ".."}` thì trả về `"khong_ten.bin"`.
2. **Chuẩn hóa Canonical JSON (`canonicalJsonAscii` — tương đương `ensure_ascii=True` của Python):**
   - Sắp xếp khóa từ điển tăng dần theo mã ASCII (`sort_keys=True`).
   - Ngăn cách phần tử bằng `","` và `":"` không khoảng trắng (`separators=(",", ":")`).
   - Mọi ký tự ngoài ASCII (`codePoint > 0x7F`) bắt buộc chuyển sang chuỗi thoát `\uXXXX` chữ thường (với ký tự ngoài BMP `> 0xFFFF` tách thành cặp surrogate `\uD8xx\uDCxx` chữ thường đúng chuẩn `json.dumps(..., ensure_ascii=True)` của Python), sau đó mã hóa `UTF-8`.
   - Áp dụng đồng nhất cho:
     - **AAD (3 trường):** `{"cipher":"AES-256-GCM","original_filename":"<safe_name>","version":"1.0"}`
     - **Dữ liệu ký số (6 trường):** `cipher`, `ciphertext_b64`, `encrypted_session_key_b64`, `nonce_b64`, `original_filename`, `version`.
   - Khi ghi tệp `.vault` ra đĩa: xuất UTF-8 JSON đẹp (`indent=2`, không escape tiếng Việt tương đương `ensure_ascii=False`) gồm **đúng 7 trường chuỗi**, **tuyệt đối không ghi `sha256_plaintext`**.
3. **Mã hóa đối xứng `AES-256-GCM`:**
   - Khóa phiên `32 byte` (`256 bit`) và `nonce` `12 byte` (`96 bit`) sinh mới bằng CSPRNG hệ điều hành (`crypto.randomBytes` / `os.urandom`) cho mỗi lần mã hóa.
   - Trường `ciphertext_b64` là Base64 chuẩn của `ciphertext_raw || gcm_auth_tag_16_bytes` (tổng độ dài giải mã Base64 `>= 16 byte`, bằng đúng `16 byte` khi mã hóa tệp rỗng `0 byte`).
4. **Bọc khóa phiên `RSA-OAEP-SHA256`:**
   - Khóa RSA `>= 2048` bit (`public_exponent = 65537`), `OAEP` với `SHA-256`, `MGF1(SHA-256)`, `label = None` (rỗng).
5. **Chữ ký số `RSA-PSS-SHA256` (Mô hình Encrypt-then-Sign):**
   - Khóa RSA `>= 2048` bit, `PSS` với `SHA-256`, `MGF1(SHA-256)`.
   - **Độ dài muối khóa cứng (`PSS.MAX_LENGTH`):** `saltLength = Math.ceil((modulusBits - 1) / 8) - 32 - 2` (`222 byte` cho `RSA-2048`, `350 byte` cho `RSA-3072`, `478 byte` cho `RSA-4096`) bắt buộc áp dụng ở **cả chiều ký lẫn chiều xác minh** để khớp tuyệt đối với `_pss_padding()` trong `core/vault.py`.
6. **Lưu trữ khóa riêng `PKCS#8 Encrypted PEM` & Khóa công khai `SPKI PEM`:**
   - Khóa riêng xuất định dạng `-----BEGIN ENCRYPTED PRIVATE KEY-----` theo chuẩn RFC 5958 / RFC 8018 (`PBES2` + `PBKDF2-HMAC-SHA256`, salt `16 byte` ngẫu nhiên, `2048` vòng tương thích mặc định OpenSSL, `AES-256-CBC` với IV `16 byte` ngẫu nhiên và đệm PKCS#7).
   - Bộ đọc khóa riêng trong `pkcs8Codec.js` giải mã trực tiếp cấu trúc ASN.1 DER `EncryptedPrivateKeyInfo` bằng `crypto.pbkdf2Sync` + `crypto.createDecipheriv`, hỗ trợ đầy đủ `PBKDF2` với `HMAC-SHA256`/`SHA1`/`SHA384`/`SHA512` và `AES-128/192/256-CBC` do Python `cryptography` / OpenSSL tạo ra trên mọi nền tảng, từ chối PEM không mã hóa (`BEGIN PRIVATE KEY` / `BEGIN RSA PRIVATE KEY`), khóa không phải RSA (như ECDSA/Ed25519) và khóa RSA có độ dài mô-đun `< 2048` bit.
   - Khóa công khai xuất định dạng `-----BEGIN PUBLIC KEY-----` (`SubjectPublicKeyInfo`), từ chối khóa không phải RSA hoặc `< 2048` bit.
7. **Dấu vân tay khóa công khai (`SHA-256 Public Key Fingerprint`):**
   - Giải mã khối DER của `SubjectPublicKeyInfo` từ PEM, băm `SHA-256` tạo chuỗi `64` ký tự hex chữ thường và chuỗi hiển thị nhóm byte `AA:BB:CC:...` (32 cặp viết hoa ngăn bởi `:`), bất biến với khác biệt xuống dòng `\r\n` / `\n`.

---

## 3. Trình Tự Xác Thực 5 Bước & Hệ Thống Ngoại Lệ Không Crash

Hàm xác thực và giải mã ở cả Python và Desktop bắt buộc tuân thủ đúng 5 bước tuần tự (dừng ngay ở bước đầu tiên thất bại, tuyệt đối không ghi tệp rác ra đĩa):

| Bước | Kiểm tra thực hiện | Mã lỗi chuẩn khi thất bại |
| :-: | --- | --- |
| **1** | Giải mã UTF-8, phân tích cú pháp JSON **chặn khóa trùng lặp ở mức token**, kiểm tra đúng tập 7 trường kiểu chuỗi, `version == "1.0"`, `cipher == "AES-256-GCM"`, `original_filename` khác rỗng, Base64 hợp lệ nghiêm ngặt, `len(nonce) == 12`, `len(ciphertext) >= 16`, khóa phiên bọc và chữ ký không rỗng | `MalformedVaultError` |
| **2 (Lớp 1)** | Nạp khóa công khai người gửi (lỗi định dạng/loại khóa/`< 2048` bit → `WrongKeyError`); xác thực chữ ký `RSA-PSS-SHA256` trên canonical JSON 6 trường **trước khi** chạm vào khóa riêng người nhận | `InvalidSignatureError` (hoặc `WrongKeyError` nếu PEM khóa công khai sai) |
| **3** | Kiểm tra mật khẩu khác rỗng và giải mã `PKCS#8` khóa riêng người nhận; kiểm tra khóa là RSA `>= 2048` bit | `InvalidPasswordError` (rỗng/sai mật khẩu) hoặc `WrongKeyError` (PEM hỏng/không mã hóa/sai loại/`< 2048` bit) |
| **4** | Giải bọc khóa phiên bằng `RSA-OAEP-SHA256` và kiểm tra độ dài khóa phiên đúng `32 byte` | `WrongKeyError` |
| **5 (Lớp 2)** | Giải mã và kiểm chứng thẻ xác thực `AES-256-GCM` 16 byte cùng dữ liệu xác thực đi kèm `AAD` (`version`, `cipher`, `original_filename`) | `IntegrityError` |

- **Bảo vệ bộ nhớ & Giao diện:**
  - Tệp đầu vào vượt ngưỡng `MAX_FILE_BYTES = 512 * 1024 * 1024` (`512 MB`) bị chặn sớm với thông báo tiếng Việt rõ ràng về giới hạn xử lý trong RAM của phiên bản `1.0` (đồng bộ mục `4.4.3` báo cáo).
  - Tầng IPC Desktop bắt toàn bộ ngoại lệ và trả về cấu trúc `{ ok: false, errorCode: err.name, messageVi: err.message }`; giao diện hiển thị hộp cảnh báo màu đỏ kèm tên lớp lỗi chuẩn (`InvalidSignatureError`, `IntegrityError`, `WrongKeyError`, `InvalidPasswordError`, `MalformedVaultError`) — tuyệt đối không văng stacktrace (`TC-06`).

---

## 4. Đặc Tả Tính Năng Giao Diện (4 Tab Toàn Diện)

Cả ứng dụng **Windows Desktop (`HybridFileVault.exe`)** lẫn giao diện **Streamlit (`ui/app.py`)** cung cấp đầy đủ 4 khu vực chức năng thống nhất thuật ngữ giáo trình (*khóa riêng*, *khóa công khai*, *khóa phiên*, *tệp*, *bản rõ*, *bản mã*):

1. **Tab 1 — Quản lý khóa (`Key Manager`):**
   - Nhập định danh chủ thể (`alice`, `bob`, `eve`), chọn độ dài khóa RSA (`2048` mặc định, `3072`, `4096` bit), nhập mật khẩu bảo vệ khóa riêng.
   - **Thanh đánh giá độ mạnh mật khẩu** theo *Giáo trình Cơ sở ATTT* (§3.3.1.3 & §5.1.3.1): kiểm tra ngưỡng `>= 8` ký tự (chuẩn), `>= 10` ký tự (khuyến nghị quản trị) và 4 nhóm ký tự (chữ hoa, chữ thường, chữ số, ký tự đặc biệt) — hiển thị mức độ & gợi ý trực quan (vẫn cho phép mọi mật khẩu khác rỗng để tương thích `TC-01..TC-06`).
   - Sinh cặp khóa, hiển thị ngay **Dấu vân tay khóa công khai SHA-256 (`Fingerprint`)** có nút sao chép nhanh, lưu `<name>_private.pem` và `<name>_public.pem`.
   - Công cụ phụ trợ **"Soi nhanh Fingerprint khóa công khai .pem"** để kiểm tra tệp `.pem` bất kỳ trước khi trao đổi ngoại tuyến.
2. **Tab 2 — Mã hóa & Ký số (`Encrypt & Sign`):**
   - Vùng chọn / kéo-thả tệp bản rõ bất kỳ (hỗ trợ tệp `0 byte` và tên tệp tiếng Việt có dấu).
   - Chọn khóa công khai người nhận (tự động hiển thị ngay `SHA-256 Fingerprint` và độ dài bit RSA để đối chiếu chống MITM) + chọn khóa riêng người gửi + nhập mật khẩu.
   - Thực thi `Encrypt-then-Sign`, hiển thị bảng kết quả (`original_filename`, `plaintext_size`, `vault_size`, `sha256_plaintext` có nút copy, `elapsed_ms`, ghi chú AAD xác thực tên tệp) và lưu gói `<original_filename>.vault`.
3. **Tab 3 — Giải mã & Xác thực (`Decrypt & Verify`):**
   - Chọn / kéo-thả gói `.vault`, chọn khóa công khai người gửi (hiển thị `SHA-256 Fingerprint`), chọn khóa riêng người nhận + nhập mật khẩu.
   - Ô nhập tùy chọn **"Đối chiếu mã băm SHA-256 gốc (`TC-01`)"** (hoặc tự động điền mã SHA-256 vừa mã hóa ở Tab 2) để hiển thị kết luận trùng khớp `100%`.
   - Khi hợp lệ: hiện nổi bật 2 huy hiệu xanh lá (`Chữ ký số RSA-PSS: HỢP LỆ`, `Toàn vẹn AES-256-GCM: HỢP LỆ`), `sha256_plaintext`, `elapsed_ms`, `filename` và nút lưu tệp khôi phục.
4. **Tab 4 — Phòng Thí Nghiệm Bảo Mật & Đo Kiểm Hiệu Năng (`Security Lab & Benchmark`):**
   - **Phân khu 4A — Giả lập tấn công gói `.vault` (Phòng thủ 2 Lớp):**
     - *Chế độ Lớp 1 (`TC-03` & `TC-04`):* Lật 1 byte đầu (`b[0] ^= 0xFF`) trong `ciphertext_b64` hoặc `signature_b64`, xuất `tampered_<target>.vault` để nạp sang Tab 3 kiểm chứng `InvalidSignatureError` chặn trước khi mở khóa riêng.
     - *Chế độ Lớp 2 (Giả lập lộ khóa ký người gửi):* Nạp thêm khóa riêng + mật khẩu người gửi, sửa 1 byte bản mã **hoặc** đổi `original_filename` (AAD) rồi **ký lại chữ ký `RSA-PSS` hợp lệ**, xuất `tampered_layer2_<mode>.vault` để nạp sang Tab 3 chứng kiến Lớp 2 `AES-256-GCM` chặn bằng `IntegrityError`.
   - **Phân khu 4B — Thực nghiệm Hiệu ứng thác đổ `SHA-256` (`Avalanche Effect Lab` — TV3):**
     - Nút nạp nhanh cặp chuỗi chuẩn báo cáo (`"An toan thong tin 2026"` vs `"An toan thong tin 2027"` → **`140/256 bit (54,69%)`**) hoặc nhập 2 chuỗi tùy ý.
     - Hiển thị 2 chuỗi băm 64-hex, số bit khác biệt / 256, tỷ lệ phần trăm chuẩn tiếng Việt và **ma trận trực quan 256 ô bit (16×16)** tô sáng các vị trí bit bị đảo (`ha ^ hb`).
   - **Phân khu 4C — Đo kiểm Hiệu năng (`Performance Benchmark` — TV2):**
     - Nạp tự động `benchmark/benchmark_results.json` (nếu có) **và** cho phép bấm **"Chạy Benchmark trực tiếp"** ngay trên máy đang dùng (chế độ *Nhanh* `1 / 5 / 10 MB` để demo trực tiếp trong vài giây, hoặc chế độ *Chuẩn báo cáo* `1 / 10 / 50 MB` × 5 lần + `190 byte` × 200 lần).
     - Hiển thị thông số phần cứng (`CPU`, `RAM`, `OS`, `Runtime`), 2 bảng số liệu và 2 biểu đồ trực quan:
       1. Tốc độ Mã hóa & Giải mã của `DES-CBC`, `3-DES-CBC`, `AES-128-GCM`, `AES-256-GCM`.
       2. So sánh `AES-256-GCM` vs `RSA-2048-OAEP` trên khối `190 byte` ở thang đo **logarit (`log10`) kèm nhãn số `ms` chính xác trên từng cột**.

---

## 5. Chiến Lược Kiểm Thử & Đóng Gói Windows `.exe`

1. **Tầng 1 — Kiểm thử đơn vị Python (`pytest -v`):**
   - Toàn bộ `8/8` ca kiểm thử gốc trong `tests/test_vault.py` phải tiếp tục đạt `100%`.
   - Bổ sung `tests/test_scripts_and_ui.py` kiểm chứng `compute_avalanche` (`140/256`, `54,69%`, `ValueError` khi khác `!= 1` ký tự ở chế độ nghiêm ngặt), schema JSON + 2 file PNG của `run_benchmark.py`, và logic xử lý của `ui/app.py`.
2. **Tầng 2 — Kiểm thử đơn vị Desktop Engine (`node --test desktop/test/vaultEngine.test.js`):**
   - Kiểm chứng toàn bộ `TC-01`..`TC-06`, tệp rỗng `0 byte`, tên tệp tiếng Việt + ký tự điều khiển + đường dẫn Windows `C:\...`, khóa JSON trùng lặp, từ chối khóa `RSA-1024`, phòng thủ Lớp 2 `IntegrityError` (cả sửa bản mã lẫn sửa AAD rồi ký lại), Fingerprint SHA-256, đánh giá mật khẩu, Avalanche `140/256` và Benchmark runner.
3. **Tầng 3 — Kiểm thử tương thích chéo 2 chiều (`tests/test_cross_interop.py`):**
   - Chiều `Python → Desktop`: Python `core/vault.py` tạo khóa Alice/Bob và mã hóa tệp có tên tiếng Việt (`báo_cáo_mật_2026.pdf`) → Desktop JS engine xác thực chữ ký, giải bọc khóa, giải mã khớp `100%` byte & `SHA-256`.
   - Chiều `Desktop → Python`: Desktop JS engine tạo khóa Alice/Bob và mã hóa tệp tiếng Việt → Python `core/vault.py` xác thực và giải mã khớp `100%` byte & `SHA-256`.
   - Chiều lỗi chéo: Gói `.vault` bị tamper Lớp 1 hoặc Lớp 2 từ một bên phải bị bên kia chặn đúng `InvalidSignatureError` / `IntegrityError`.
4. **Tầng 4 — Đóng gói & Kiểm định thực thi (`TC-07`):**
   - Đóng gói cục bộ bằng `@electron/packager` cho `platform: "win32", arch: "x64"` tạo thư mục độc lập `desktop/release/HybridFileVault-win32-x64/HybridFileVault.exe` (kèm bản nén `.zip` sẵn sàng chép sang máy Windows sạch chạy ngay không cần cài đặt).
   - Xác minh header nhị phân PE32+ (`x86-64`) của `HybridFileVault.exe`, sự toàn vẹn của gói tài nguyên ứng dụng bên trong `resources/`, và chạy smoke test thực tế trên bản build `linux-x64` để xác nhận cửa sổ Electron khởi chạy offline không phát sinh bất kỳ lỗi runtime hay console error nào.
