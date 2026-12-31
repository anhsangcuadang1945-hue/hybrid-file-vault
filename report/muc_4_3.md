## 4.3. Cài đặt và hướng dẫn sử dụng sản phẩm

Trên nền tảng module lõi mật mã độc lập `core/` đã thiết kế ở Mục `4.1`, nhóm triển khai tầng giao diện người dùng trực quan hoạt động **100% ngoại tuyến (*offline local*)** theo hai phương thức vận hành đồng bộ hoàn toàn ở mức byte: (1) ứng dụng giao diện web cục bộ **Streamlit (`ui/app.py`)** phục vụ kiểm thử mã nguồn mở đa nền tảng, và (2) bản thực thi độc lập **Windows Desktop (`HybridFileVault.exe`, `win32-x64`)** cho phép người dùng cuối trên hệ điều hành Windows 10/11 khởi chạy trực tiếp mà không cần cài đặt trình thông dịch Python hay trình duyệt bên ngoài. Toàn bộ tệp khóa `.pem` và gói dữ liệu `.vault` sinh từ hai phương thức này tương thích hai chiều tuyệt đối.

### 4.3.1. Yêu cầu môi trường và quy trình cài đặt

Hệ thống được thiết kế tối giản phụ thuộc nhằm hạn chế bề mặt tấn công chuỗi cung ứng và bảo đảm khả năng tái lập trên máy sạch (`TC-07`):

- **Phương thức 1 — Bản thực thi độc lập Windows Desktop (`HybridFileVault.exe`):**
  - *Yêu cầu hệ thống:* Máy tính chạy Windows 10 hoặc Windows 11 (kiến trúc `x86_64`), tối thiểu 4 GB RAM, không yêu cầu kết nối mạng Internet.
  - *Triển khai:* Giải nén gói phân phối `HybridFileVault-win32-x64-portable.zip` vào thư mục cục bộ và kích đúp trực tiếp tệp `HybridFileVault.exe`. Ứng dụng tự đóng gói toàn bộ nhân thực thi mật mã và khóa cứng chính sách an toàn nội dung (*Content Security Policy*) chặn hoàn toàn truy vấn mạng ra ngoài.

- **Phương thức 2 — Môi trường mã nguồn Python và giao diện Streamlit (`ui/app.py`):**
  - *Yêu cầu hệ thống:* Python phiên bản `3.10` trở lên (hỗ trợ Windows, Linux và macOS) cùng đúng 5 gói thư viện khai báo trong `requirements.txt` (`cryptography>=42.0.0`, `pycryptodome>=3.20.0`, `streamlit>=1.35.0`, `matplotlib>=3.8.0`, `pytest>=8.0.0`).
  - *Quy trình cài đặt và khởi chạy trong 3 bước lệnh:*
    1. Tạo môi trường ảo cô lập tại thư mục gốc dự án:
       ```bash
       python -m venv .venv
       ```
    2. Kích hoạt môi trường ảo và cài đặt gói phụ thuộc (trên Windows dùng `.venv\Scripts\activate`, trên Linux/macOS dùng `source .venv/bin/activate`):
       ```bash
       .venv\Scripts\activate && pip install -r requirements.txt
       ```
    3. Khởi chạy giao diện ứng dụng cục bộ tại địa chỉ `http://localhost:8501` (từ thời điểm này ứng dụng hoạt động hoàn toàn ngoại tuyến):
       ```bash
       streamlit run ui/app.py
       ```

### 4.3.2. Cấu trúc giao diện 4 tab chức năng

Để bám sát luồng nghiệp vụ mật mã lai và hỗ trợ trực tiếp công tác kiểm định thực nghiệm ở Mục `4.4`, giao diện ứng dụng được tổ chức thành 4 tab độc lập. Toàn bộ xử lý mật mã bên dưới giao diện gọi trực tiếp sang hợp đồng lập trình của `core/vault.py` và `ui/helpers.py`, đồng thời duy trì trạng thái phiên làm việc (`session_state`) để người dùng tải nhiều tệp liên tiếp mà không mất kết quả hiển thị. **Bảng 4.5** tổng hợp chức năng và ánh xạ kỹ thuật của từng tab:

| Tab giao diện | Đầu vào chính | Hàm lõi / Module xử lý | Đầu ra hiển thị & Tệp xuất | Ánh xạ kiểm thử |
| --- | --- | --- | --- | :-: |
| **Tab 1 — Quản lý khóa** | Tên định danh (`alice`, `bob`), độ dài khóa RSA (`2048`/`3072`/`4096` bit), mật khẩu bảo vệ **khóa riêng** | `generate_rsa_keypair`, `evaluate_password_strength`, `compute_public_key_fingerprint` | Thanh độ mạnh mật khẩu chuẩn PTIT (§3.3.1.3), dấu vân tay `SHA-256` SPKI DER, `<tên>_private.pem` (`PKCS#8`) & `<tên>_public.pem` | `TC-01`, `TC-06` |
| **Tab 2 — Mã hóa & Ký số** | **Tệp** bản rõ bất kỳ, **khóa công khai** người nhận, **khóa riêng** người gửi + mật khẩu | `encrypt_and_sign`, `compute_public_key_fingerprint` | Dấu vân tay **khóa công khai** người nhận, kích thước bản rõ/gói `.vault`, `sha256_plaintext`, thời gian xử lý (`ms`), gói `<tên_tệp>.vault` | `TC-01`, `TC-02`, `TC-05`, `TC-06` |
| **Tab 3 — Giải mã & Xác thực** | Gói `.vault`, **khóa công khai** người gửi, **khóa riêng** người nhận + mật khẩu, chuỗi `SHA-256` kỳ vọng (tùy chọn) | `verify_and_decrypt`, `format_vault_error_vi` | 2 huy hiệu xanh xác nhận chữ ký `RSA-PSS` và toàn vẹn `AES-256-GCM`, kết luận đối chiếu `SHA-256`, **tệp** gốc khôi phục hoặc cảnh báo lỗi tiếng Việt không lộ traceback | `TC-01` .. `TC-06` |
| **Tab 4 — Tamper Demo & Benchmark** | Gói `.vault` cần giả lập tấn công (Lớp 1/Lớp 2), cặp chuỗi thử nghiệm `SHA-256`, dữ liệu đo hiệu năng | `tamper_vault_bytes`, `tamper_and_resign_layer2`, `compute_avalanche`, `run_full_benchmark` | Tệp `tampered_*.vault`, ma trận nhiệt 256 bit (`140/256 = 54,69%`), bảng & biểu đồ tốc độ đối xứng và `AES-256-GCM` vs `RSA-2048-OAEP` (thang logarit) | `TC-03`, `TC-04`, Thực nghiệm `TV2` & `TV3` |

*Bảng 4.5. Tổng hợp chức năng 4 tab giao diện của Hybrid File Vault và ánh xạ sang kịch bản thực nghiệm.*

### 4.3.3. Hướng dẫn vận hành theo kịch bản thực tế (Alice gửi tệp bảo mật cho Bob)

Quy trình trao đổi một **tệp** tài liệu mật từ người gửi (`Alice`) sang người nhận (`Bob`) cùng các thao tác kiểm chứng an toàn được thực hiện tuần tự qua 4 bước sau:

#### Bước 1: Khởi tạo cặp khóa RSA và đối chiếu dấu vân tay khóa công khai (Tab 1)

Tại **Tab 1 — Quản lý khóa**, `Alice` và `Bob` lần lượt nhập tên định danh (`alice`, `bob`), giữ cấu hình mặc định `RSA-2048` bit (hoặc chọn `3072`/`4096` bit) và đặt mật khẩu bảo vệ **khóa riêng**. Giao diện tích hợp sẵn bộ đánh giá mật khẩu trực tiếp theo tiêu chí tại *Giáo trình Cơ sở An toàn thông tin* (mục `3.3.1.3`, tr. 63): cảnh báo nếu mật khẩu ngắn hơn `8` ký tự, kiểm tra mức khuyến nghị quản trị từ `10` ký tự trở lên và gợi ý bổ sung đủ 4 nhóm ký tự (chữ hoa, chữ thường, chữ số, ký tự đặc biệt).

Sau khi bấm nút **Tạo cặp khóa RSA**, ứng dụng xuất hai nút tải `<tên>_private.pem` (giữ bí mật tuyệt đối trên máy chủ sở hữu) và `<tên>_public.pem` (dùng để gửi cho đối tác). Do phiên bản 1.0 hoạt động ngoại tuyến chưa tích hợp tổ chức chứng thực chữ ký số (`CA`), ứng dụng hiển thị ngay **dấu vân tay `SHA-256`** tính trên cấu trúc nhị phân `DER SubjectPublicKeyInfo` của **khóa công khai** (định dạng `AA:BB:CC:...` bất biến với ký tự xuống dòng Windows/Linux) cùng tiện ích soi nhanh tệp `.pem`. Nhờ đó, `Alice` và `Bob` có thể đọc đối chiếu chuỗi vân tay này qua một kênh liên lạc độc lập (như gọi điện trực tiếp hoặc gặp mặt) để loại trừ nguy cơ tấn công xen giữa (*Man-in-the-Middle*) thay tráo **khóa công khai**.

> **[Chèn ảnh chụp màn hình Tab 1 — Quản lý khóa (Key Manager) — Hình 4.3]**

*Hình 4.3. Giao diện Tab 1 — Quản lý khóa, đánh giá độ mạnh mật khẩu và dấu vân tay SHA-256 của khóa công khai.*

#### Bước 2: Mã hóa lai và ký số tệp bản rõ (Tab 2)

Khi cần gửi tài liệu nhạy cảm (ví dụ `báo_cáo_mật.pdf`, hỗ trợ đầy đủ tên **tệp** tiếng Việt có dấu và cả trường hợp biên **tệp** rỗng `0 byte`), `Alice` chuyển sang **Tab 2 — Mã hóa & Ký số**:

1. Chọn **tệp** bản rõ cần bảo vệ (ứng dụng kiểm soát ngưỡng dung lượng an toàn bộ nhớ `512 MB` của kiến trúc xử lý trong RAM phiên bản 1.0).
2. Tải lên **khóa công khai** của người nhận (`bob_public.pem`) — giao diện lập tức hiển thị lại dấu vân tay `SHA-256` để `Alice` xác nhận đúng khóa của `Bob`.
3. Tải lên **khóa riêng** của người gửi (`alice_private.pem`), nhập mật khẩu mở **khóa riêng** và bấm **Mã hóa & Ký số tệp**.

Hệ thống tự động sinh **khóa phiên** `AES-256` (32 byte) và `nonce` (12 byte) mới hoàn toàn, mã hóa bản rõ kèm siêu dữ liệu `AAD` chuẩn hóa, bọc **khóa phiên** bằng `RSA-2048-OAEP-SHA256` và ký số trên chuỗi canonical JSON 6 trường (`ensure_ascii=True`) bằng `RSA-2048-PSS-SHA256`. Màn hình trả về 4 chỉ số kỹ thuật (tên **tệp** chuẩn hóa, kích thước bản rõ, kích thước gói `.vault`, thời gian thực thi), chuỗi mã băm `SHA-256` tính cục bộ trên bản rõ để đối chiếu nghiệm thu và nút tải gói `<tên_tệp>.vault`.

> **[Chèn ảnh chụp màn hình Tab 2 — Mã hóa & Ký số (Encrypt & Sign) — Hình 4.4]**

*Hình 4.4. Giao diện Tab 2 — Mã hóa tệp bằng AES-256-GCM, bọc khóa phiên RSA-OAEP và ký số RSA-PSS.*

#### Bước 3: Xác thực hai lớp và giải mã khôi phục tệp gốc (Tab 3)

Khi nhận được gói `.vault`, `Bob` mở **Tab 3 — Giải mã & Xác thực**, tải lên tệp `.vault`, **khóa công khai** của người gửi (`alice_public.pem`), **khóa riêng** của người nhận (`bob_private.pem`), nhập mật khẩu bảo vệ **khóa riêng** của `Bob` (có thể dán thêm mã băm `SHA-256` gốc vào ô đối chiếu) và bấm **Xác thực chữ ký & Giải mã**:

- **Trường hợp hợp lệ (`TC-01`):** Ứng dụng hiển thị nổi bật hai huy hiệu xác nhận màu xanh lá gồm **`Chữ ký số RSA-PSS: HỢP LỆ`** (xác thực đúng nguồn gốc `Alice` và gói tin nguyên vẹn) và **`Toàn vẹn AES-256-GCM: HỢP LỆ`** (thẻ xác thực 128 bit cùng siêu dữ liệu tên **tệp** `AAD` khớp tuyệt đối), kèm kết luận trùng khớp `100%` mã băm `SHA-256` và nút tải về **tệp** bản rõ đã khôi phục.
- **Trường hợp sai khóa, sai mật khẩu hoặc gói tin bị tấn công (`TC-03` .. `TC-06`):** Mọi ngoại lệ nghiệp vụ từ tầng lõi (`InvalidSignatureError`, `IntegrityError`, `WrongKeyError`, `InvalidPasswordError`, `MalformedVaultError`) đều được tầng giao diện bắt trọn vẹn và chuyển thành hộp cảnh báo tiếng Việt nêu rõ tên lớp lỗi cùng nguyên nhân kỹ thuật, **tuyệt đối không để lộ vết ngăn xếp hệ thống (*traceback*)** hay ghi **tệp** giải mã lỗi ra ổ đĩa.

> **[Chèn ảnh chụp màn hình Tab 3 — Giải mã & Xác thực (Decrypt & Verify) — Hình 4.5]**

*Hình 4.5. Giao diện Tab 3 — Xác thực chữ ký số, kiểm tra toàn vẹn hai lớp và đối chiếu mã băm SHA-256.*

#### Bước 4: Vận hành Phòng thí nghiệm Bảo mật và Đo kiểm hiệu năng (Tab 4)

**Tab 4 — Tamper Demo & Benchmark** cung cấp môi trường thực nghiệm trực quan tích hợp ba nội dung kiểm chứng trọng tâm của đồ án:

1. **Giả lập tấn công gói `.vault` (Phòng thủ 2 Lớp):**
   - *Kịch bản Lớp 1 (`TC-03`, `TC-04`):* Người dùng tải gói `.vault` lên, chọn mục tiêu `ciphertext` hoặc `signature` và bấm **Giả lập sửa 1 byte** để xuất tệp `tampered_ciphertext.vault` hoặc `tampered_signature.vault`. Khi đưa tệp này quay lại Tab 3, bước kiểm tra chữ ký `RSA-PSS` chặn đứng ngay lập tức bằng lỗi `InvalidSignatureError` trước cả khi mở **khóa riêng** của người nhận.
   - *Kịch bản Lớp 2 (Giả lập lộ khóa ký người gửi):* Người dùng nạp thêm **khóa riêng** và mật khẩu của người gửi để ứng dụng sửa 1 byte bản mã (hoặc đổi tên **tệp** `original_filename` trong `AAD`) rồi **ký lại chữ ký `RSA-PSS` hoàn toàn hợp lệ**. Khi kiểm tra tệp `tampered_layer2_*.vault` tại Tab 3, gói tin vượt qua Lớp 1 nhưng lập tức bị Lớp 2 (`AES-256-GCM`) phát hiện sai lệch thẻ xác thực và chặn bằng lỗi `IntegrityError`.
2. **Thực nghiệm Hiệu ứng thác đổ `SHA-256` (*Avalanche Effect*):** Cho phép kiểm chứng cặp chuỗi chuẩn `"An toan thong tin 2026"` và `"An toan thong tin 2027"` (khác đúng 1 ký tự, làm đảo **`140/256` bit = `54,69%`**) hoặc nhập cặp chuỗi tùy ý, đồng thời hiển thị trực tiếp ma trận nhiệt `16 × 16` (`256` ô bit) chỉ rõ từng vị trí bit bị đảo.
3. **Đo kiểm hiệu năng mật mã (*Benchmark*):** Tự động nạp số liệu từ `benchmark/benchmark_results.json` (hoặc cho phép bấm **Chạy Benchmark trực tiếp** ngay trên phần cứng máy đang trình chiếu), hiển thị cấu hình `CPU`/`RAM`/hệ điều hành, bảng thời gian mã hóa & giải mã của `DES-CBC`, `3-DES-CBC`, `AES-128-GCM`, `AES-256-GCM` cùng biểu đồ so sánh `AES-256-GCM` với `RSA-2048-OAEP` trên khối `190 byte` sử dụng thang đo logarit kèm nhãn số `ms` trên từng cột.

> **[Chèn ảnh chụp màn hình Tab 4 — Tamper Demo & Benchmark — Hình 4.6]**

*Hình 4.6. Giao diện Tab 4 — Phòng thí nghiệm giả lập tấn công hai lớp, hiệu ứng thác đổ SHA-256 và đo kiểm hiệu năng.*
