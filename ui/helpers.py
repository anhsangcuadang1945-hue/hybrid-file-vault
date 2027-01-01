"""Các hàm bổ trợ nghiệp vụ cho giao diện Hybrid File Vault (TV5).

Bao gồm:
- Tính dấu vân tay SHA-256 trên cấu trúc DER SubjectPublicKeyInfo của khóa công khai RSA.
- Đánh giá độ mạnh mật khẩu theo Giáo trình Cơ sở An toàn thông tin (PTIT, §3.3.1.3).
- Giả lập tấn công Phòng thủ Lớp 2 (sửa bản mã hoặc AAD rồi ký lại RSA-PSS hợp lệ).
- Chuẩn hóa thông báo ngoại lệ tiếng Việt thân thiện (không lộ traceback) và đọc kết quả Benchmark TV2.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import re
import unicodedata
from pathlib import Path, PurePosixPath
from typing import Any

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from core.exceptions import (
    IntegrityError,
    InvalidPasswordError,
    InvalidSignatureError,
    MalformedVaultError,
    VaultError,
    WrongKeyError,
)
from core.vault import (
    GCM_TAG_SIZE,
    MIN_RSA_KEY_SIZE,
    NONCE_SIZE,
    REQUIRED_VAULT_FIELDS,
    SIGNED_VAULT_FIELDS,
    VAULT_CIPHER,
    VAULT_VERSION,
)

REQUIRED_BENCHMARK_KEYS = {
    "environment",
    "runs_per_case",
    "runs_per_case_190b",
    "file_benchmarks",
    "hybrid_comparison_190b",
}
REQUIRED_ENV_KEYS = {"cpu", "ram_gb", "os", "python"}
REQUIRED_FILE_ROW_KEYS = {"algorithm", "size_mb", "encrypt_ms", "decrypt_ms"}
REQUIRED_HYBRID_ROW_KEYS = {"algorithm", "encrypt_ms", "decrypt_ms"}


def sanitize_owner_slug(owner_name: str) -> str:
    """Chuẩn hóa tên chủ thể thành tiền tố tệp khóa an toàn (ví dụ: 'Alice Nguyễn' -> 'alice_nguyen')."""
    if not isinstance(owner_name, str):
        return "nguoi_dung"
    normalized = unicodedata.normalize("NFKD", owner_name.strip().replace("đ", "d").replace("Đ", "D"))
    ascii_only = "".join(ch for ch in normalized if not unicodedata.combining(ch))
    slug = re.sub(r"[^A-Za-z0-9_-]+", "_", ascii_only).strip("_").lower()
    return slug or "nguoi_dung"


def compute_public_key_fingerprint(pub_pem: bytes) -> dict[str, Any]:
    """Tính dấu vân tay SHA-256 trên cấu trúc SPKI DER của khóa công khai RSA (>= 2048 bit).

    Bất biến với khác biệt ký tự xuống dòng CRLF/LF trong tệp PEM.
    """
    if not isinstance(pub_pem, (bytes, bytearray)):
        raise WrongKeyError("Dữ liệu khóa công khai PEM không hợp lệ.")
    try:
        key = serialization.load_pem_public_key(bytes(pub_pem))
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise WrongKeyError("Tệp khóa công khai PEM không hợp lệ hoặc bị hỏng.") from exc

    if not isinstance(key, rsa.RSAPublicKey):
        raise WrongKeyError("Khóa công khai không phải là khóa RSA.")
    if key.key_size < MIN_RSA_KEY_SIZE:
        raise WrongKeyError(
            f"Độ dài khóa công khai RSA tối thiểu là {MIN_RSA_KEY_SIZE} bit (nhận được {key.key_size} bit)."
        )

    spki_der = key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    sha256_hex = hashlib.sha256(spki_der).hexdigest()
    colon_hex = ":".join(sha256_hex[idx : idx + 2].upper() for idx in range(0, 64, 2))
    return {
        "sha256_hex": sha256_hex,
        "colon_hex": colon_hex,
        "key_size": key.key_size,
    }


def evaluate_password_strength(password: str) -> dict[str, Any]:
    """Đánh giá độ mạnh mật khẩu bảo vệ khóa riêng theo Giáo trình Cơ sở ATTT PTIT (§3.3.1.3).

    Tiêu chí giáo trình:
    - Chuẩn cơ bản: độ dài >= 8 ký tự và kết hợp đủ 4 nhóm ký tự (hoa, thường, số, đặc biệt).
    - Chuẩn quản trị khuyến nghị: độ dài >= 10 ký tự và đủ 4 nhóm ký tự.
    """
    pw = password if isinstance(password, str) else ""
    length = len(pw)

    if length == 0:
        return {
            "score": 0,
            "level_vi": "Chưa nhập",
            "length": 0,
            "groups": 0,
            "meets_basic_ptit": False,
            "meets_admin_ptit": False,
            "hints_vi": [
                "Nhập mật khẩu bảo vệ khóa riêng (tối thiểu 8 ký tự, khuyến nghị ≥ 10 ký tự gồm chữ hoa, chữ thường, chữ số và ký tự đặc biệt)."
            ],
        }

    has_upper = any(ch.isupper() for ch in pw)
    has_lower = any(ch.islower() for ch in pw)
    has_digit = any(ch.isdigit() for ch in pw)
    has_special = any(not ch.isalnum() for ch in pw)
    groups = int(has_upper) + int(has_lower) + int(has_digit) + int(has_special)

    meets_basic_ptit = length >= 8 and groups == 4
    meets_admin_ptit = length >= 10 and groups == 4

    raw_score = min(40, length * 4) + groups * 15
    if length < 8:
        score = min(raw_score, 45)
    else:
        score = min(100, raw_score)

    if meets_admin_ptit:
        level_vi = "Mạnh (Đạt chuẩn quản trị PTIT ≥ 10 ký tự)"
    elif meets_basic_ptit:
        level_vi = "Khá (Đạt chuẩn cơ bản PTIT ≥ 8 ký tự)"
    elif score >= 60:
        level_vi = "Trung bình"
    else:
        level_vi = "Yếu"

    hints_vi: list[str] = []
    if length < 8:
        hints_vi.append("Tăng độ dài mật khẩu lên tối thiểu 8 ký tự (khuyến nghị ≥ 10 ký tự).")
    elif length < 10:
        hints_vi.append("Tăng độ dài lên ≥ 10 ký tự để đạt mức khuyến nghị quản trị (§3.3.1.3).")
    if not has_upper:
        hints_vi.append("Bổ sung chữ cái viết hoa (A–Z).")
    if not has_lower:
        hints_vi.append("Bổ sung chữ cái viết thường (a–z).")
    if not has_digit:
        hints_vi.append("Bổ sung chữ số (0–9).")
    if not has_special:
        hints_vi.append("Bổ sung ký tự đặc biệt (ví dụ: !@#$%^&*).")

    return {
        "score": score,
        "level_vi": level_vi,
        "length": length,
        "groups": groups,
        "meets_basic_ptit": meets_basic_ptit,
        "meets_admin_ptit": meets_admin_ptit,
        "hints_vi": hints_vi,
    }


def _sanitize_aad_filename(filename: str) -> str:
    """Làm sạch tên tệp AAD theo đúng quy tắc _sanitize_filename của core/vault.py."""
    no_ctrl = "".join(ch for ch in filename if ord(ch) >= 32 and ord(ch) != 127)
    cleaned = no_ctrl.replace("\\", "/").strip()
    basename = PurePosixPath(cleaned).name
    if not basename or basename in {".", ".."}:
        return "tai_lieu_gia_mao_aad.pdf"
    return basename


def _load_sender_private_key(pem_bytes: bytes, password: str) -> rsa.RSAPrivateKey:
    """Mở và kiểm tra khóa riêng RSA PKCS#8 (>= 2048 bit) phục vụ giả lập ký lại Lớp 2."""
    if not isinstance(password, str) or not password.strip():
        raise InvalidPasswordError("Mật khẩu bảo vệ khóa riêng không được để trống.")
    if not isinstance(pem_bytes, (bytes, bytearray)):
        raise WrongKeyError("Dữ liệu khóa riêng PEM không hợp lệ.")
    try:
        key = serialization.load_pem_private_key(bytes(pem_bytes), password=password.encode("utf-8"))
    except ValueError as exc:
        msg = str(exc).lower()
        if "password" in msg or "bad decrypt" in msg:
            raise InvalidPasswordError("Sai mật khẩu mở khóa riêng người gửi.") from exc
        raise WrongKeyError("Tệp khóa riêng PEM không hợp lệ hoặc không đúng định dạng.") from exc
    except TypeError as exc:
        raise WrongKeyError("Khóa riêng phải là khóa PEM được mã hóa bảo vệ bằng mật khẩu.") from exc
    except UnsupportedAlgorithm as exc:
        raise WrongKeyError("Tệp khóa riêng PEM sử dụng thuật toán không được hỗ trợ.") from exc

    if not isinstance(key, rsa.RSAPrivateKey):
        raise WrongKeyError("Khóa riêng không phải là khóa RSA.")
    if key.key_size < MIN_RSA_KEY_SIZE:
        raise WrongKeyError(
            f"Độ dài khóa riêng RSA tối thiểu là {MIN_RSA_KEY_SIZE} bit (nhận được {key.key_size} bit)."
        )
    return key


def _parse_and_validate_vault(vault_bytes: bytes) -> dict[str, str]:
    """Phân tích JSON nghiêm ngặt (chặn trùng khóa) và kiểm tra đủ 7 trường gói .vault."""
    if not isinstance(vault_bytes, (bytes, bytearray)):
        raise MalformedVaultError("Dữ liệu gói .vault không hợp lệ.")

    def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        acc: dict[str, Any] = {}
        for k, v in pairs:
            if k in acc:
                raise MalformedVaultError(f"Tệp .vault chứa khóa JSON bị trùng lặp: '{k}'.")
            acc[k] = v
        return acc

    try:
        parsed = json.loads(bytes(vault_bytes).decode("utf-8"), object_pairs_hook=_reject_duplicates)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MalformedVaultError("Tệp .vault không đúng định dạng JSON UTF-8.") from exc

    if not isinstance(parsed, dict) or set(parsed.keys()) != set(REQUIRED_VAULT_FIELDS):
        raise MalformedVaultError("Tệp .vault thiếu trường bắt buộc hoặc chứa trường không hợp lệ.")
    for field in REQUIRED_VAULT_FIELDS:
        if not isinstance(parsed[field], str):
            raise MalformedVaultError(f"Trường '{field}' phải có kiểu chuỗi.")

    if parsed["version"] != VAULT_VERSION:
        raise MalformedVaultError(f"Phiên bản .vault không được hỗ trợ: {parsed['version']}.")
    if parsed["cipher"] != VAULT_CIPHER:
        raise MalformedVaultError(f"Thuật toán mã hóa không được hỗ trợ: {parsed['cipher']}.")
    if not parsed["original_filename"].strip():
        raise MalformedVaultError("Trường 'original_filename' không được để trống.")

    return parsed


def _decode_b64_strict(encoded: str, field_name: str) -> bytes:
    if not encoded.strip():
        raise MalformedVaultError(f"Trường '{field_name}' không phải chuỗi Base64 hợp lệ.")
    try:
        return base64.b64decode(encoded.encode("ascii"), validate=True)
    except (ValueError, binascii.Error, UnicodeEncodeError) as exc:
        raise MalformedVaultError(f"Trường '{field_name}' chứa dữ liệu Base64 bị lỗi.") from exc


def tamper_and_resign_layer2(
    vault_bytes: bytes,
    sender_priv_pem: bytes,
    sender_password: str,
    mode: str = "ciphertext",
    new_filename: str = "tai_lieu_gia_mao_aad.pdf",
) -> bytes:
    """Giả lập kịch bản lộ khóa ký người gửi để kiểm chứng Phòng thủ Lớp 2 (AES-256-GCM + AAD).

    Sửa 1 byte bản mã (mode='ciphertext') hoặc đổi tên tệp gốc trong AAD (mode='aad'),
    sau đó ký lại canonical JSON 6 trường (ensure_ascii=True) hợp lệ bằng RSA-PSS-SHA256.
    Khi đưa sang verify_and_decrypt, gói tin sẽ vượt qua Lớp 1 (RSA-PSS) và bị chặn tại Lớp 2 (IntegrityError).
    """
    if mode not in {"ciphertext", "aad"}:
        raise ValueError("Tham số 'mode' chỉ chấp nhận 'ciphertext' hoặc 'aad'.")

    vault_data = _parse_and_validate_vault(vault_bytes)
    nonce = _decode_b64_strict(vault_data["nonce_b64"], "nonce_b64")
    encrypted_sk = _decode_b64_strict(vault_data["encrypted_session_key_b64"], "encrypted_session_key_b64")
    ciphertext = bytearray(_decode_b64_strict(vault_data["ciphertext_b64"], "ciphertext_b64"))
    _decode_b64_strict(vault_data["signature_b64"], "signature_b64")

    if len(nonce) != NONCE_SIZE:
        raise MalformedVaultError(f"Độ dài nonce phải đúng {NONCE_SIZE} byte.")
    if len(ciphertext) < GCM_TAG_SIZE:
        raise MalformedVaultError("Bản mã AES-GCM không hợp lệ (quá ngắn so với thẻ xác thực 16 byte).")
    if not encrypted_sk:
        raise MalformedVaultError("Khóa phiên mã hóa bị rỗng.")

    sender_priv_key = _load_sender_private_key(sender_priv_pem, sender_password)

    if mode == "ciphertext":
        ciphertext[0] ^= 0xFF
        vault_data["ciphertext_b64"] = base64.b64encode(bytes(ciphertext)).decode("ascii")
    else:
        if not isinstance(new_filename, str) or not new_filename.strip():
            raise ValueError("Tên tệp giả mạo AAD không được để trống.")
        safe_new = _sanitize_aad_filename(new_filename)
        if safe_new == vault_data["original_filename"]:
            safe_new = f"gia_mao_{safe_new}"
        vault_data["original_filename"] = safe_new

    signed_payload = {field: vault_data[field] for field in SIGNED_VAULT_FIELDS}
    canonical_bytes = json.dumps(
        signed_payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")

    signature = sender_priv_key.sign(
        canonical_bytes,
        padding.PSS(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )
    vault_data["signature_b64"] = base64.b64encode(signature).decode("ascii")
    return json.dumps(vault_data, ensure_ascii=False, indent=2).encode("utf-8")


def format_vault_error_vi(exc: Exception) -> tuple[str, str]:
    """Chuyển đổi ngoại lệ thành cặp (tên_lớp_lỗi, giải_thích_tiếng_Việt) không lộ traceback."""
    code = type(exc).__name__
    detail = str(exc).strip() or "Thao tác mật mã không thành công."

    if isinstance(exc, InvalidSignatureError):
        return (
            code,
            f"Phòng thủ Lớp 1 (RSA-PSS) đã chặn gói tin: {detail} "
            "(Dữ liệu đã bị sửa đổi trên đường truyền hoặc chọn sai khóa công khai của người gửi).",
        )
    if isinstance(exc, IntegrityError):
        return (
            code,
            f"Phòng thủ Lớp 2 (AES-256-GCM + AAD) đã chặn giải mã: {detail} "
            "(Thẻ xác thực GCM 128 bit hoặc siêu dữ liệu tên tệp AAD không khớp bản gốc).",
        )
    if isinstance(exc, InvalidPasswordError):
        return (
            code,
            f"Lỗi xác thực mật khẩu khóa riêng: {detail} "
            "(Vui lòng kiểm tra lại mật khẩu bảo vệ tệp khóa riêng PKCS#8 .pem).",
        )
    if isinstance(exc, WrongKeyError):
        return (
            code,
            f"Lỗi khóa mật mã RSA: {detail} "
            "(Kiểm tra đúng cặp khóa người nhận/người gửi, định dạng PEM và độ dài RSA ≥ 2048 bit).",
        )
    if isinstance(exc, MalformedVaultError):
        return (
            code,
            f"Gói tin .vault sai quy cách: {detail} "
            "(Tệp không đúng chuẩn JSON UTF-8 gồm 7 trường bắt buộc của phiên bản 1.0).",
        )
    if isinstance(exc, VaultError):
        return (code, f"Lỗi xử lý mật mã Hybrid File Vault: {detail}")
    return (code, f"Dữ liệu đầu vào không hợp lệ: {detail}")


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_strict_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def load_benchmark_results(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    """Đọc và kiểm tra schema 5 trường của benchmark/benchmark_results.json một cách an toàn."""
    target = Path(path)
    if not target.is_file():
        return (
            None,
            "Chưa có tệp kết quả `benchmark/benchmark_results.json`. "
            "Hãy chạy lệnh `python benchmark/run_benchmark.py` hoặc bấm nút **Chạy Benchmark trực tiếp** bên dưới.",
        )

    try:
        raw_text = target.read_text(encoding="utf-8")
        data = json.loads(raw_text)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return (
            None,
            "Không thể đọc `benchmark/benchmark_results.json` (tệp JSON bị hỏng hoặc lỗi mã hóa UTF-8). "
            "Vui lòng chạy lại `python benchmark/run_benchmark.py`.",
        )

    if not isinstance(data, dict) or not REQUIRED_BENCHMARK_KEYS.issubset(data.keys()):
        return (
            None,
            "Tệp `benchmark_results.json` thiếu trường bắt buộc theo schema 5 trường của TV2. "
            "Vui lòng chạy lại `python benchmark/run_benchmark.py`.",
        )

    env = data.get("environment")
    file_rows = data.get("file_benchmarks")
    hybrid_rows = data.get("hybrid_comparison_190b")

    if (
        not isinstance(env, dict)
        or not REQUIRED_ENV_KEYS.issubset(env.keys())
        or not _is_strict_number(env.get("ram_gb"))
        or env["ram_gb"] < 0
        or not _is_strict_int(data.get("runs_per_case"))
        or data["runs_per_case"] <= 0
        or not _is_strict_int(data.get("runs_per_case_190b"))
        or data["runs_per_case_190b"] <= 0
        or not isinstance(file_rows, list)
        or len(file_rows) == 0
        or not isinstance(hybrid_rows, list)
        or len(hybrid_rows) == 0
    ):
        return (
            None,
            "Cấu trúc dữ liệu bên trong `benchmark_results.json` không hợp lệ. "
            "Vui lòng chạy lại `python benchmark/run_benchmark.py`.",
        )

    for row in file_rows:
        if (
            not isinstance(row, dict)
            or not REQUIRED_FILE_ROW_KEYS.issubset(row.keys())
            or not isinstance(row.get("algorithm"), str)
            or not _is_strict_number(row.get("size_mb"))
            or row["size_mb"] <= 0
            or not _is_strict_number(row.get("encrypt_ms"))
            or row["encrypt_ms"] < 0
            or not _is_strict_number(row.get("decrypt_ms"))
            or row["decrypt_ms"] < 0
        ):
            return (
                None,
                "Bảng `file_benchmarks` trong `benchmark_results.json` sai định dạng cột hoặc giá trị số. "
                "Vui lòng chạy lại `python benchmark/run_benchmark.py`.",
            )

    for row in hybrid_rows:
        if (
            not isinstance(row, dict)
            or not REQUIRED_HYBRID_ROW_KEYS.issubset(row.keys())
            or not isinstance(row.get("algorithm"), str)
            or not _is_strict_number(row.get("encrypt_ms"))
            or row["encrypt_ms"] < 0
            or not _is_strict_number(row.get("decrypt_ms"))
            or row["decrypt_ms"] < 0
        ):
            return (
                None,
                "Bảng `hybrid_comparison_190b` trong `benchmark_results.json` sai định dạng cột hoặc giá trị số. "
                "Vui lòng chạy lại `python benchmark/run_benchmark.py`.",
            )

    return (data, None)
