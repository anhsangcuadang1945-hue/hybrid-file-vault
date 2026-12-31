# Hybrid File Vault — Giải Pháp Mã Hóa Lai & Chữ Ký Số Bảo Vệ Tệp Ngoại Tuyến

> **Đồ án môn học:** *Cơ sở An toàn thông tin* — Đề tài: *Giải pháp kỹ thuật mã hóa dữ liệu* (bám sát *Giáo trình Cơ sở An toàn thông tin*, TS. Hoàng Xuân Dậu, Học viện Công nghệ Bưu chính Viễn thông — PTIT, 2018).

**Hybrid File Vault** là hệ thống bảo vệ **tệp** hoạt động **100% ngoại tuyến (*offline local*)**, kết hợp mã hóa xác thực đối xứng tốc độ cao (`AES-256-GCM` kèm `AAD`), bọc **khóa phiên** bất đối xứng (`RSA-2048-OAEP-SHA256`), chữ ký số theo mô hình *Encrypt-then-Sign* (`RSA-2048-PSS-SHA256`) và cơ chế bảo vệ **khóa riêng** bằng mật khẩu (`PKCS#8 PBES2`). Kho mã nguồn cung cấp đồng thời **ứng dụng giao diện Streamlit 4 Tab (`ui/app.py`)**, **ứng dụng độc lập Windows Desktop (`HybridFileVault.exe`)** tương thích mật mã 2 chiều ở mức byte, cùng trọn bộ công cụ thực nghiệm hiệu ứng thác đổ `SHA-256`, đo kiểm hiệu năng (`Benchmark`) và kiểm thử tự động (`pytest`).

---

## 1. Cấu trúc thư mục toàn dự án

```text
hybrid-file-vault/
├── .github/workflows/build-windows.yml # CI đóng gói Windows x64 & kiểm thử chéo (không tự động push)
├── requirements.txt                  # 5 gói chuẩn: cryptography, pycryptodome, streamlit, matplotlib, pytest
├── README.md                         # Tài liệu kỹ thuật & hướng dẫn vận hành toàn repo (tệp này)
├── core/
│   ├── __init__.py                   # Re-export 4 hàm public và 6 lớp ngoại lệ
│   ├── exceptions.py                 # Cây ngoại lệ VaultError + 5 ngoại lệ nghiệp vụ con
│   └── vault.py                      # Lõi mã hóa lai AES-256-GCM + RSA-2048 (OAEP & PSS)
├── benchmark/
│   ├── __init__.py
│   ├── run_benchmark.py              # Đo hiệu năng DES/3-DES/AES-128/AES-256 & AES-GCM vs RSA-OAEP (190B)
│   ├── benchmark_results.json        # Kết quả đo thực nghiệm chuẩn schema 5 trường (sinh khi chạy benchmark)
│   ├── chart_symmetric_speed.png     # Biểu đồ 300 DPI tốc độ mã hóa & giải mã đối xứng
│   └── chart_aes_vs_rsa.png          # Biểu đồ 300 DPI log-scale có nhãn số AES-256-GCM vs RSA-2048-OAEP
├── scripts/
│   ├── __init__.py
│   └── avalanche_demo.py             # Minh họa hiệu ứng thác đổ SHA-256 (140/256 bit = 54,69%)
├── ui/
│   ├── __init__.py
│   ├── helpers.py                    # Fingerprint SPKI DER, độ mạnh mật khẩu PTIT, giả lập Lớp 2 & xử lý lỗi
│   └── app.py                        # Giao diện ứng dụng Streamlit 4 Tab chạy 100% offline local
├── report/
│   ├── muc_4_1_4_2.md                # Nội dung báo cáo Chương 4: Mục 4.1 (Kiến trúc) & 4.2 (Data-at-Rest)
│   └── muc_4_3.md                    # Nội dung báo cáo Chương 4: Mục 4.3 (Cài đặt & Hướng dẫn sử dụng)
├── tests/
│   ├── test_vault.py                 # 8 ca kiểm thử lõi mật mã (TC-01..TC-06 + Phòng thủ Lớp 2 + Malformed)
│   ├── test_scripts_and_benchmark.py # Kiểm thử thực nghiệm hiệu ứng thác đổ & đo hiệu năng
│   ├── test_ui_helpers.py            # Kiểm thử hàm bổ trợ UI, AST import & render headless Streamlit
│   └── test_cross_interop.py         # Kiểm thử tương thích 2 chiều Python <-> Desktop JS & Electron BoringSSL
└── desktop/                          # Ứng dụng Windows Desktop độc lập (HybridFileVault.exe, win32-x64)
```

---

## 2. Cài đặt & Khởi chạy nhanh (Tối đa 3 lệnh)

### 2.1. Chạy giao diện Python Streamlit (`ui/app.py` — Windows / Linux / macOS)

Yêu cầu **Python 3.10+**. Thực thi đúng 3 lệnh sau tại thư mục gốc `hybrid-file-vault/`:

```bash
# 1. Tạo môi trường ảo sạch
python3 -m venv .venv

# 2. Kích hoạt môi trường ảo & cài đặt 5 thư viện chuẩn
#    (Trên Windows CMD/PowerShell: .venv\Scripts\activate && pip install -r requirements.txt)
source .venv/bin/activate && pip install -r requirements.txt

# 3. Khởi chạy giao diện 4 Tab (100% offline tại http://localhost:8501)
streamlit run ui/app.py
```

*(Lưu ý: Cài đúng phiên bản trong `requirements.txt` với `streamlit>=1.35.0`; sau bước `pip install`, ứng dụng vận hành hoàn toàn ngoại tuyến không cần Internet.)*

### 2.2. Chạy bản thực thi độc lập Windows Desktop (`HybridFileVault.exe`)

- Trên máy Windows 10/11 (`x64`) không cài Python: giải nén gói `desktop/release/HybridFileVault-win32-x64-portable.zip` (hoặc chạy trực tiếp `desktop/release/HybridFileVault-win32-x64/HybridFileVault.exe`).
- Đóng gói lại hoặc kiểm thử trực tiếp ứng dụng Desktop từ mã nguồn:
  ```bash
  cd desktop && npm install && npm test && npm run pack:all
  ```
- Mọi khóa `.pem` (`PKCS#8` / `SPKI`) và gói `.vault` tạo bởi `HybridFileVault.exe` tương thích hai chiều `100%` ở mức byte với `core/vault.py` và `ui/app.py`.

### 2.3. Các lệnh kiểm thử & thực nghiệm độc lập

```bash
# 1. Chạy toàn bộ bộ kiểm thử tự động (Unit Tests & Headless UI Test)
pytest -v
# Mẹo: Nếu môi trường Python toàn cục có plugin pytest xung đột, chạy:
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 pytest -v

# 2. Chạy minh họa hiệu ứng thác đổ SHA-256 (TV3: 140/256 bit = 54,69%)
python scripts/avalanche_demo.py

# 3. Chạy đo kiểm hiệu năng mật mã & xuất JSON + 2 biểu đồ PNG 300 DPI (TV2)
python benchmark/run_benchmark.py
```

---

## 3. Hướng dẫn nhanh 4 Tab giao diện (`ui/app.py` & `HybridFileVault.exe`)

1. **🔑 Tab 1 — Quản lý khóa:** Sinh cặp khóa `RSA` (`2048`/`3072`/`4096` bit) bảo vệ **khóa riêng** bằng mật khẩu (`PKCS#8`), chấm điểm mật khẩu trực tiếp theo chuẩn giáo trình PTIT (§3.3.1.3), hiển thị & soi nhanh dấu vân tay `SHA-256` (`SPKI DER Fingerprint`) chống MITM, tải `<name>_private.pem` và `<name>_public.pem`.
2. **🔒 Tab 2 — Mã hóa & Ký số:** Tải lên **tệp** bản rõ (hỗ trợ tên tiếng Việt và tệp rỗng `0 byte`), **khóa công khai** người nhận và **khóa riêng** người gửi → xuất gói `<original_filename>.vault` cùng mã băm `sha256_plaintext` tính cục bộ.
3. **🔓 Tab 3 — Giải mã & Xác thực:** Xác thực chữ ký `RSA-PSS` trước khi mở **khóa riêng**, kiểm tra toàn vẹn `AES-256-GCM` + `AAD`, hiển thị 2 huy hiệu hợp lệ màu xanh, đối chiếu tự động `SHA-256` (`TC-01`) và khôi phục **tệp** gốc; bắt trọn vẹn mọi lỗi mật mã bằng tiếng Việt không lộ traceback (`TC-06`).
4. **🧪 Tab 4 — Tamper Demo & Benchmark:**
   - *4A. Tamper Demo (2 Lớp):* Giả lập lật 1 byte `ciphertext`/`signature` (Lớp 1 → `InvalidSignatureError`) và giả lập lộ khóa ký để sửa bản mã/AAD rồi ký lại `RSA-PSS` hợp lệ (Lớp 2 → `IntegrityError`).
   - *4B. Hiệu ứng thác đổ SHA-256:* So sánh trực tiếp 2 chuỗi đầu vào kèm biểu đồ ma trận nhiệt `16 × 16` (`256` bit).
   - *4C. Benchmark hiệu năng:* Hiển thị thông số phần cứng, bảng tốc độ và biểu đồ so sánh `DES-CBC`, `3-DES-CBC`, `AES-128-GCM`, `AES-256-GCM` cùng `AES-256-GCM` vs `RSA-2048-OAEP` (`190 byte`, thang đo logarit có nhãn số).

---

## 4. Thiết kế mật mã & Cơ chế bảo vệ lõi (`core/vault.py`)

### 4.1. Các nguyên thủy mật mã khóa cứng

| Thành phần | Chuẩn áp dụng | Chi tiết triển khai trong `core/vault.py` |
| --- | --- | --- |
| Mã hóa dữ liệu đối xứng | `AES-256-GCM` (AEAD) | **Khóa phiên** **32 byte** (`256 bit`) + nonce **12 byte** (`96 bit`) sinh mới bằng `os.urandom` mỗi lần mã hóa; thẻ xác thực GCM **16 byte** (`128 bit`). |
| Xác thực siêu dữ liệu (AAD) | Canonical JSON (`ensure_ascii=True`) | Truyền `AAD = {"cipher":"AES-256-GCM","original_filename":"...","version":"1.0"}` (`sort_keys=True, separators=(",",":"), ensure_ascii=True`) vào `AESGCM.encrypt/decrypt` để ràng buộc metadata vào thẻ GCM. |
| Bọc khóa phiên | `RSA-2048` + `OAEP-SHA256` | `padding.OAEP(mgf=MGF1(SHA256()), algorithm=SHA256(), label=None)` bọc **khóa phiên** 32 byte bằng **khóa công khai** người nhận (dưới ngưỡng tối đa 190 byte của `RSA-2048-OAEP-SHA256`). |
| Ký số (Encrypt-then-Sign) | `RSA-2048` + `PSS-SHA256` | `padding.PSS(mgf=MGF1(SHA256()), salt_length=PSS.MAX_LENGTH)` ký trên canonical JSON (`sort_keys=True, separators=(",",":"), ensure_ascii=True`) của **6 trường** (`version`, `cipher`, `original_filename`, `nonce_b64`, `encrypted_session_key_b64`, `ciphertext_b64`) bằng **khóa riêng** người gửi. *(Lưu ý quan trọng: tệp `.vault` lưu với `ensure_ascii=False` để hiển thị tên tệp tiếng Việt, nhưng mọi công cụ xác minh độc lập bắt buộc dùng `ensure_ascii=True` khi tái tạo chuỗi byte ký số và AAD.)* |
| Bảo vệ khóa riêng | `PKCS#8` + mật khẩu/salt | Xuất **khóa riêng** PEM bằng `serialization.BestAvailableEncryption(password.encode("utf-8"))` (`PBES2` / `PBKDF2-HMAC-SHA256`, salt 16 byte, `2.048` vòng mặc định của OpenSSL, `AES-256-CBC` — người dùng cần đặt mật khẩu đủ mạnh). Từ chối khóa RSA `< 2048` bit ở cả lúc sinh lẫn lúc nạp và từ chối khóa không phải RSA (như ECDSA). |
| Vệ sinh tên tệp | Chống Path Traversal & ký tự điều khiển | Hàm `_sanitize_filename` loại bỏ ký tự điều khiển ASCII (`\x00`, `\r`, `\n`, `\t`,…), chuẩn hóa cả `/` và `\` rồi lấy basename bằng `PurePosixPath` (`../../secret/a.pdf` → `a.pdf`; `C:\Users\Alice\f.bin` → `f.bin`; rỗng/`.`/`..` → `khong_ten.bin`). |

### 4.2. Cấu trúc gói tin `.vault` (đúng 7 trường UTF-8 JSON)

```json
{
  "version": "1.0",
  "cipher": "AES-256-GCM",
  "original_filename": "bao_cao_ATTT.pdf",
  "nonce_b64": "<Base64 chuẩn của 12 byte nonce>",
  "encrypted_session_key_b64": "<Base64 chuẩn của khóa phiên 32B đã bọc RSA-OAEP>",
  "ciphertext_b64": "<Base64 chuẩn của bản mã AES-256-GCM kèm tag 16B>",
  "signature_b64": "<Base64 chuẩn của chữ ký RSA-PSS trên canonical JSON 6 trường trên>"
}
```

**Vì sao KHÔNG lưu `sha256_plaintext` dạng rõ trong tệp `.vault`?**
- Nếu ghi mã băm `SHA-256` của bản rõ trực tiếp vào JSON `.vault`, kẻ tấn công không cần khóa vẫn nhận ra hai gói `.vault` mã hóa cùng một tài liệu gốc (vi phạm bí mật ngữ nghĩa **IND-CPA** và làm mất ý nghĩa của `TC-02`).
- Thay vào đó, tính toàn vẹn được bảo vệ hai lớp bởi `RSA-PSS` + thẻ `AES-256-GCM`, còn `sha256_plaintext` chỉ được tính cục bộ từ bản rõ và trả về trong `summary_dict` (khi mã hóa) và `result_dict` (sau khi giải mã xong) để đối chiếu `TC-01`.

### 4.3. Trình tự xác thực 5 bước & Phòng thủ 2 lớp (`verify_and_decrypt`)

```text
.vault bytes
  │
  ├─ Bước 1: Parse JSON (từ chối khóa trùng lặp) + kiểm tra đúng 7 trường, version="1.0",
  │          cipher="AES-256-GCM", Base64 hợp lệ (validate=True), len(nonce)==12, len(ciphertext)>=16
  │          ──► lỗi → MalformedVaultError
  │
  ├─ Bước 2 [LỚP 1]: Load khóa công khai người gửi (lỗi → WrongKeyError)
  │          Verify chữ ký RSA-PSS trên canonical JSON 6 trường TRƯỚC khi giải mã
  │          ──► sai chữ ký / bản mã bị sửa → InvalidSignatureError
  │
  ├─ Bước 3: Mở khóa riêng người nhận bằng mật khẩu
  │          ──► rỗng/sai mật khẩu → InvalidPasswordError | PEM lỗi/sai loại → WrongKeyError
  │
  ├─ Bước 4: Giải bọc khóa phiên bằng RSA-OAEP-SHA256
  │          ──► sai khóa riêng người nhận → WrongKeyError
  │
  └─ Bước 5 [LỚP 2]: Giải mã & xác thực tag AES-256-GCM + AAD (version, cipher, original_filename)
             ──► sai tag hoặc lệch AAD → IntegrityError
             ──► thành công → tính sha256_plaintext & trả về result_dict (6 key)
```

- **Phòng thủ 2 lớp:** Khi kẻ tấn công sửa 1 byte bản mã (`TC-03`), **Lớp 1** (`RSA-PSS`) chặn ngay trước khi chạm vào **khóa riêng** người nhận. Ngay cả trong kịch bản giả định kẻ tấn công có khóa ký của người gửi và tự ký lại gói tin sau khi sửa bản mã hoặc sửa tên tệp (`AAD`), **Lớp 2** (`AES-256-GCM` tag + AAD) vẫn chặn bằng `IntegrityError`.

### 4.4. Ánh xạ 6 điểm yếu hệ mật mã (`2.2.5`, tr. 40–41 giáo trình PTIT 2018)

1. Thuật toán yếu (`DES`, `MD4`, `MD5`) → thay bằng `AES-256-GCM` & `SHA-256`.
2. Khóa ngắn/dễ đoán → **khóa phiên** 256 bit + nonce 96 bit ngẫu nhiên (`os.urandom`), `RSA-2048+`, **khóa riêng** bảo vệ mật khẩu + salt (`PKCS#8`).
3. Khó trao đổi khóa bí mật → bọc **khóa phiên** bằng **khóa công khai** người nhận (`RSA-OAEP`).
4. Xác thực người gửi/nhận → ký số gói tin bằng **khóa riêng** người gửi (`RSA-PSS`) + đối chiếu `SHA-256 Public Key Fingerprint`.
5. Khóa/chứng chỉ hết hạn hoặc bị thu hồi → **giới hạn trung thực của phiên bản offline 1.0** (chưa tích hợp `CA`/`X.509`/`CRL`/`OCSP`), ghi nhận rõ tại `report/muc_4_1_4_2.md` để nối sang Hướng phát triển (`4.4.3`).
6. Chi phí tính toán lớn của mã hóa khóa công khai → mã hóa lai chỉ chạy `RSA-2048` trên **khóa phiên** 32 byte và giá trị băm 32 byte.

---

## 5. Hợp đồng API công khai (`core.vault` & `core.exceptions`)

```python
from core.vault import (
    generate_rsa_keypair,
    encrypt_and_sign,
    verify_and_decrypt,
    tamper_vault_bytes,
)
from core.exceptions import (
    VaultError,
    InvalidPasswordError,
    WrongKeyError,
    InvalidSignatureError,
    IntegrityError,
    MalformedVaultError,
)
```

1. **`generate_rsa_keypair(password: str, key_size: int = 2048) -> tuple[bytes, bytes]`**
   - Trả về `(private_pem, public_pem)`. Ném `InvalidPasswordError` (mật khẩu rỗng/chỉ khoảng trắng) hoặc `ValueError` (`key_size < 2048`).
2. **`encrypt_and_sign(file_bytes: bytes, filename: str, recipient_pub_pem: bytes, sender_priv_pem: bytes, sender_password: str) -> tuple[bytes, dict]`**
   - Trả về `(vault_bytes, summary_dict)` gồm đúng **5 key**: `original_filename`, `plaintext_size`, `vault_size`, `sha256_plaintext`, `elapsed_ms`.
   - Ném `TypeError`, `InvalidPasswordError`, `WrongKeyError`.
3. **`verify_and_decrypt(vault_bytes: bytes, recipient_priv_pem: bytes, recipient_password: str, sender_pub_pem: bytes) -> dict`**
   - Trả về `result_dict` gồm đúng **6 key**: `plaintext_bytes`, `filename`, `signature_valid`, `integrity_valid`, `sha256_plaintext`, `elapsed_ms`.
   - Ném `MalformedVaultError`, `InvalidSignatureError`, `InvalidPasswordError`, `WrongKeyError`, `IntegrityError`.
4. **`tamper_vault_bytes(vault_bytes: bytes, target: str = "ciphertext") -> bytes`**
   - `target`: `"ciphertext"` hoặc `"signature"` — lật byte đầu (`b[0] ^ 0xFF`) trong trường Base64 tương ứng nhưng giữ nguyên JSON hợp lệ. Ném `ValueError` hoặc `MalformedVaultError`.

### Ví dụ sử dụng nhanh (End-to-End Alice → Bob)

```python
from core import (
    encrypt_and_sign,
    generate_rsa_keypair,
    tamper_vault_bytes,
    verify_and_decrypt,
)

alice_priv, alice_pub = generate_rsa_keypair("AlicePass#2026")
bob_priv, bob_pub = generate_rsa_keypair("BobPass#2026")

vault_bytes, summary = encrypt_and_sign(
    file_bytes=b"Tai lieu mat CSAT",
    filename="hop_dong.pdf",
    recipient_pub_pem=bob_pub,
    sender_priv_pem=alice_priv,
    sender_password="AlicePass#2026",
)

result = verify_and_decrypt(vault_bytes, bob_priv, "BobPass#2026", alice_pub)
assert result["plaintext_bytes"] == b"Tai lieu mat CSAT"
assert result["sha256_plaintext"] == summary["sha256_plaintext"]

# Giả lập sửa 1 byte bản mã (TC-03) → ném InvalidSignatureError
tampered = tamper_vault_bytes(vault_bytes, target="ciphertext")
```
