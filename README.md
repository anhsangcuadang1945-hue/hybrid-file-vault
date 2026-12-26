# Hybrid File Vault — Module Core Crypto & Kiến Trúc Chương 4 (Phần TV4)

> **Phạm vi tài liệu:** Tài liệu này giải thích chi tiết phần đóng góp của **Thành viên 4 (TV4)** trong đồ án môn *Cơ sở An toàn thông tin* (đề tài: *Giải pháp kỹ thuật mã hóa dữ liệu* — bám sát *Giáo trình Cơ sở An toàn thông tin*, TS. Hoàng Xuân Dậu, PTIT 2018). Khi **TV5** tích hợp giao diện `ui/app.py`, có thể mở rộng thêm phần hướng dẫn chạy Streamlit vào cuối tài liệu này.

---

## 1. Tổng quan phần việc TV4 phụ trách

TV4 chịu trách nhiệm xây dựng **nền tảng lõi mật mã thuần Python** (tách biệt hoàn toàn khỏi giao diện UI), **bộ kiểm thử đơn vị tự động**, **file phụ thuộc chung toàn nhóm** và **nội dung báo cáo Mục `4.1`–`4.2` (Chương 4)**:

```text
hybrid-file-vault/
├── .gitignore                 # Loại trừ __pycache__, .venv, .env, *.pem, *.vault
├── requirements.txt           # 5 gói chuẩn toàn nhóm (cryptography, pycryptodome, streamlit, matplotlib, pytest)
├── README.md                  # Tài liệu kỹ thuật chi tiết phần TV4 (file này)
├── core/
│   ├── __init__.py            # Re-export 4 hàm public và 6 lớp ngoại lệ
│   ├── exceptions.py          # Cây ngoại lệ VaultError + 5 ngoại lệ nghiệp vụ con
│   └── vault.py               # Lõi mã hóa lai AES-256-GCM + RSA-2048 (OAEP & PSS)
├── tests/
│   └── test_vault.py          # 8 ca unit test tự động bằng pytest (TC-01..TC-06 + 2 ca phòng thủ sâu)
└── report/
    └── muc_4_1_4_2.md         # Tiêu đề Chương 4 + toàn văn Mục 4.1 (Kiến trúc) & 4.2 (Data-at-Rest)
```

---

## 2. Thiết kế mật mã & Cơ chế bảo vệ (`core/vault.py`)

### 2.1. Các nguyên thủy mật mã khóa cứng

| Thành phần | Chuẩn áp dụng | Chi tiết triển khai trong `core/vault.py` |
| --- | --- | --- |
| Mã hóa dữ liệu đối xứng | `AES-256-GCM` (AEAD) | Khóa phiên **32 byte** (`256 bit`) + nonce **12 byte** (`96 bit`) sinh mới bằng `os.urandom` mỗi lần mã hóa; thẻ xác thực GCM **16 byte** (`128 bit`). |
| Xác thực siêu dữ liệu (AAD) | Canonical JSON (`ensure_ascii=True`) | Truyền `AAD = {"cipher":"AES-256-GCM","original_filename":"...","version":"1.0"}` (`sort_keys=True, separators=(",",":"), ensure_ascii=True`) vào `AESGCM.encrypt/decrypt` để ràng buộc metadata vào thẻ GCM. |
| Bọc khóa phiên | `RSA-2048` + `OAEP-SHA256` | `padding.OAEP(mgf=MGF1(SHA256()), algorithm=SHA256(), label=None)` bọc khóa phiên 32 byte bằng **khóa công khai** người nhận (dưới ngưỡng tối đa 190 byte của RSA-2048-OAEP-SHA256). |
| Ký số (Encrypt-then-Sign) | `RSA-2048` + `PSS-SHA256` | `padding.PSS(mgf=MGF1(SHA256()), salt_length=PSS.MAX_LENGTH)` ký trên canonical JSON (`sort_keys=True, separators=(",",":"), ensure_ascii=True`) của **6 trường** (`version`, `cipher`, `original_filename`, `nonce_b64`, `encrypted_session_key_b64`, `ciphertext_b64`) bằng **khóa riêng** người gửi. *(Lưu ý: tệp `.vault` lưu với `ensure_ascii=False` để hiển thị tên tệp tiếng Việt, nhưng công cụ xác minh độc lập bắt buộc dùng `ensure_ascii=True` khi tái tạo chuỗi ký.)* |
| Bảo vệ khóa riêng | `PKCS#8` + mật khẩu/salt | Xuất khóa riêng PEM bằng `serialization.BestAvailableEncryption(password.encode("utf-8"))` (PBES2 / PBKDF2-HMAC-SHA256, salt 16 byte, 2.048 vòng mặc định của OpenSSL, AES-256-CBC — nên người dùng cần đặt mật khẩu đủ mạnh). Từ chối khóa RSA `< 2048` bit (ở cả lúc sinh lẫn lúc nạp) và khóa không phải RSA (như ECDSA). |
| Vệ sinh tên tệp | Chống Path Traversal & ký tự điều khiển | Hàm `_sanitize_filename` loại bỏ ký tự điều khiển ASCII (`\x00`, `\r`, `\n`, `\t`,…), chuẩn hóa cả `/` và `\` rồi lấy basename bằng `PurePosixPath` (`../../secret/a.pdf` → `a.pdf`; `C:\Users\Alice\f.bin` → `f.bin`; rỗng/`.`/`..` → `khong_ten.bin`). |

### 2.2. Cấu trúc gói tin `.vault` (đúng 7 trường UTF-8 JSON)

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

**Vì sao KHÔNG lưu `sha256_plaintext` dạng rõ trong file `.vault`?**
- Nếu ghi mã băm `SHA-256` của bản rõ trực tiếp vào JSON `.vault`, kẻ tấn công không cần khóa vẫn nhận ra hai gói `.vault` mã hóa cùng một tài liệu gốc (vi phạm bí mật ngữ nghĩa **IND-CPA** và làm mất ý nghĩa của `TC-02`).
- Thay vào đó, tính toàn vẹn được bảo vệ hai lớp bởi `RSA-PSS` + thẻ `AES-256-GCM`, còn `sha256_plaintext` chỉ được tính cục bộ từ bản rõ và trả về trong `summary_dict` (khi mã hóa) và `result_dict` (sau khi giải mã xong) để đối chiếu `TC-01`.

### 2.3. Trình tự xác thực 5 bước & Phòng thủ 2 lớp (`verify_and_decrypt`)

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

- **Phòng thủ 2 lớp:** Khi kẻ tấn công sửa 1 byte bản mã (`TC-03`), **Lớp 1** (`RSA-PSS`) chặn ngay trước khi chạm vào khóa riêng người nhận. Ngay cả trong kịch bản giả định kẻ tấn công có khóa ký của người gửi và tự ký lại gói tin sau khi sửa bản mã hoặc sửa tên file (AAD), **Lớp 2** (`AES-256-GCM` tag + AAD) vẫn chặn bằng `IntegrityError` (được kiểm chứng riêng trong `test_aesgcm_integrity_tag_fails`).

### 2.4. Ánh xạ 6 điểm yếu hệ mật mã (`2.2.5`, tr. 40–41 giáo trình PTIT 2018)

1. Thuật toán yếu (`DES`, `MD4`, `MD5`) → thay bằng `AES-256-GCM` & `SHA-256`.
2. Khóa ngắn/dễ đoán → khóa phiên 256 bit + nonce 96 bit ngẫu nhiên (`os.urandom`), `RSA-2048`, khóa riêng bảo vệ mật khẩu + salt (`PKCS#8`).
3. Khó trao đổi khóa bí mật → bọc khóa phiên bằng khóa công khai người nhận (`RSA-OAEP`).
4. Xác thực người gửi/nhận → ký số gói tin bằng khóa riêng người gửi (`RSA-PSS`).
5. Khóa/chứng chỉ hết hạn hoặc bị thu hồi → **giới hạn trung thực của phiên bản offline 1.0** (chưa tích hợp `CA`/`X.509`/`CRL`/`OCSP`), ghi nhận rõ trong `report/muc_4_1_4_2.md` để nối sang Hướng phát triển (`4.4.3`).
6. Chi phí tính toán lớn của mã hóa khóa công khai → mã hóa lai chỉ chạy `RSA-2048` trên khóa phiên 32 byte và giá trị băm 32 byte.

---

## 3. Hợp đồng API công khai (cho TV5 & TV6 tích hợp trực tiếp)

### 3.1. Cách import chuẩn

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

### 3.2. Chi tiết 4 hàm & Schema dữ liệu trả về

1. **`generate_rsa_keypair(password: str, key_size: int = 2048) -> tuple[bytes, bytes]`**
   - Trả về: `(private_pem, public_pem)`.
   - Ngoại lệ: `InvalidPasswordError` (mật khẩu rỗng/chỉ có khoảng trắng), `ValueError` (`key_size` không phải số nguyên hoặc `< 2048`).
2. **`encrypt_and_sign(file_bytes: bytes, filename: str, recipient_pub_pem: bytes, sender_priv_pem: bytes, sender_password: str) -> tuple[bytes, dict]`**
   - Trả về: `(vault_bytes, summary_dict)` với đúng **5 key**:
     - `original_filename` (`str`)
     - `plaintext_size` (`int`)
     - `vault_size` (`int`)
     - `sha256_plaintext` (`str`)
     - `elapsed_ms` (`float`)
   - Ngoại lệ: `TypeError` (`file_bytes` không phải `bytes`/`bytearray`), `InvalidPasswordError`, `WrongKeyError` (kể cả khóa RSA `< 2048` bit).
3. **`verify_and_decrypt(vault_bytes: bytes, recipient_priv_pem: bytes, recipient_password: str, sender_pub_pem: bytes) -> dict`**
   - Trả về: `result_dict` với đúng **6 key**:
     - `plaintext_bytes` (`bytes`)
     - `filename` (`str`)
     - `signature_valid` (`bool` — luôn `True` khi không ném lỗi)
     - `integrity_valid` (`bool` — luôn `True` khi không ném lỗi)
     - `sha256_plaintext` (`str`)
     - `elapsed_ms` (`float`)
   - Ngoại lệ: `MalformedVaultError`, `InvalidSignatureError`, `InvalidPasswordError`, `WrongKeyError` (kể cả khóa RSA `< 2048` bit), `IntegrityError`.
4. **`tamper_vault_bytes(vault_bytes: bytes, target: str = "ciphertext") -> bytes`**
   - `target`: `"ciphertext"` hoặc `"signature"` — kiểm tra cấu trúc 7 trường `.vault` hợp lệ rồi lật 1 byte đầu (`b[0] ^ 0xFF`) trong trường Base64 tương ứng nhưng giữ nguyên JSON hợp lệ.
   - Ngoại lệ: `ValueError` (sai giá trị `target`), `MalformedVaultError` (tệp `.vault` hỏng/thiếu trường/trùng khóa JSON).

### 3.3. Ví dụ sử dụng nhanh (End-to-End Alice → Bob)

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

---

## 4. Cài đặt & Chạy bộ kiểm thử tự động (`tests/test_vault.py`)

### 4.1. Cài đặt môi trường sạch

```bash
python3 -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

### 4.2. Chạy unit test

```bash
pytest -v
```

*(Nếu môi trường hệ thống có plugin pytest toàn cục bị lỗi, chạy `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 pytest -v`.)*

### 4.3. Danh sách 8 ca kiểm thử đã đạt (8/8 PASSED)

| STT | Tên hàm kiểm thử | Ánh xạ Test Case | Mục tiêu kiểm chứng |
| :-: | --- | :-: | --- |
| 1 | `test_encrypt_decrypt_roundtrip` | `TC-01` | Mã hóa/ký số rồi giải mã khôi phục đúng 100% byte gốc, `SHA-256`, tệp rỗng `b""`, vệ sinh path traversal và loại bỏ ký tự điều khiển (`\r\n\t`) |
| 2 | `test_nondeterministic_ciphertext` | `TC-02` | Mã hóa cùng bản rõ 2 lần tạo 2 `.vault` khác hoàn toàn (nonce, khóa phiên bọc, bản mã, chữ ký) và không rò rỉ `sha256_plaintext` trong `.vault` |
| 3 | `test_tamper_ciphertext_fails` | `TC-03` | Lật 1 byte bản mã vẫn giữ JSON hợp lệ và bị lớp 1 `RSA-PSS` chặn ngay (`InvalidSignatureError`) trước khi mở khóa riêng |
| 4 | `test_tamper_signature_fails` | `TC-04` | Lật 1 byte chữ ký số → `InvalidSignatureError`; `target` không hợp lệ → `ValueError` |
| 5 | `test_wrong_recipient_key_fails` | `TC-05` | Sai khóa riêng người nhận, PEM sai loại/hỏng hoặc khóa RSA `< 2048` bit → `WrongKeyError`; sai khóa công khai người gửi → `InvalidSignatureError` |
| 6 | `test_wrong_password_fails` | `TC-06` | Mật khẩu rỗng/sai bị chặn bằng `InvalidPasswordError` ở cả 3 hàm (`generate_rsa_keypair`, `encrypt_and_sign`, `verify_and_decrypt`) |
| 7 | `test_aesgcm_integrity_tag_fails` | Phòng thủ lớp 2 | Giả lập sửa bản mã hoặc sửa tên file (AAD) rồi tự ký lại hợp lệ bằng khóa người gửi → lớp 2 `AES-256-GCM` vẫn chặn bằng `IntegrityError` |
| 8 | `test_malformed_vault_fails` | Kiểm tra định dạng | JSON hỏng, khóa JSON trùng lặp, thiếu trường (gồm cả `tamper_vault_bytes`), sai `version`/`cipher`, lỗi Base64, sai độ dài nonce → `MalformedVaultError`; kiểm tra kiểu `key_size`/`file_bytes` và phân cấp kế thừa `VaultError` |

---

## 5. Nội dung báo cáo Chương 4 của TV4 (`report/muc_4_1_4_2.md`)

File [`report/muc_4_1_4_2.md`](report/muc_4_1_4_2.md) chứa toàn văn sẵn sàng ghép vào bản báo cáo cuối:
- **Tiêu đề Chương 4:** *Chương 4. Xây dựng giải pháp mã hóa lai Hybrid File Vault và thực nghiệm*.
- **Mục `4.1`:** Liên hệ Data-in-Transit (`SSL/TLS`, `SSH`, `IPSec/VPN` — *Giáo trình Cơ sở ATTT, mục 4.1.5, tr. 84*), bảng ánh xạ đủ 6 điểm yếu (`2.2.5`, tr. 40–41), 2 vị trí chèn sơ đồ kiến trúc của `TV1` (`Hình 4.1`, `Hình 4.2`), cấu trúc `.vault` 7 trường, phòng thủ 2 lớp và kiến trúc `core/`.
- **Mục `4.2` *(tách rõ là tài liệu mở rộng ngoài giáo trình PTIT 2018)*:** Hướng mở rộng mã hóa dữ liệu lưu trữ (Data-at-Rest) gồm `XTS-AES-256` (`IEEE Std 1619-2018`), `TDE` với kiến trúc khóa 2 tầng `MEK`/`DEK`, `CryptDB` (*Onion Encryption*) và bảng so sánh 4 mô hình.

---

## 6. Ghi chú bàn giao cho các thành viên tiếp theo

- **Cho TV5 (`ui/app.py`):** Import trực tiếp từ `core.vault` và `core.exceptions` theo Mục 3; bọc `try ... except VaultError` ở cả 4 tab; không cần sửa code trong `core/`.
- **Cho TV6 (QA & Slide):** Dùng `tests/test_vault.py` (8/8 pass) kèm chạy tay 4 tab để nghiệm thu `TC-01` → `TC-07`.
- **Cho TV1 (Nhóm trưởng):** Ghép `report/muc_4_1_4_2.md` vào đầu Chương 4 và dán 2 sơ đồ Mermaid của TV1 vào đúng vị trí `[Chèn Sơ đồ 1 & Sơ đồ 2]` tại Mục `4.1.2`.
