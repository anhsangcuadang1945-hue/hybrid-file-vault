"""Bộ xử lý mật mã lõi cho Hybrid File Vault.

Triển khai mã hóa lai và chữ ký số chạy hoàn toàn ngoại tuyến (offline):
- Mã hóa dữ liệu đối xứng: AES-256-GCM kèm AAD siêu dữ liệu chuẩn hóa
- Bọc khóa phiên bất đối xứng: RSA-2048 với OAEP (MGF1-SHA256, SHA-256)
- Ký số (Encrypt-then-Sign): RSA-2048 với PSS (MGF1-SHA256, SHA-256)
- Bảo vệ khóa riêng lưu trữ: PEM PKCS#8 mã hóa (mật khẩu + salt ngẫu nhiên)
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import time
from pathlib import PurePosixPath
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from core.exceptions import (
    IntegrityError,
    InvalidPasswordError,
    InvalidSignatureError,
    MalformedVaultError,
    WrongKeyError,
)

VAULT_VERSION = "1.0"
VAULT_CIPHER = "AES-256-GCM"
SESSION_KEY_SIZE = 32
NONCE_SIZE = 12
GCM_TAG_SIZE = 16
MIN_RSA_KEY_SIZE = 2048

SIGNED_VAULT_FIELDS = (
    "version",
    "cipher",
    "original_filename",
    "nonce_b64",
    "encrypted_session_key_b64",
    "ciphertext_b64",
)
REQUIRED_VAULT_FIELDS = SIGNED_VAULT_FIELDS + ("signature_b64",)


def _sanitize_filename(filename: str) -> str:
    """Loại bỏ ký tự điều khiển, thành phần đường dẫn nguy hiểm và trả về tên tệp an toàn."""
    if not isinstance(filename, str):
        return "khong_ten.bin"
    no_ctrl = "".join(ch for ch in filename if ord(ch) >= 32 and ord(ch) != 127)
    cleaned = no_ctrl.replace("\\", "/").strip()
    basename = PurePosixPath(cleaned).name
    if not basename or basename in {".", ".."}:
        return "khong_ten.bin"
    return basename


def _b64_encode(raw: bytes) -> str:
    """Mã hóa chuỗi byte sang chuỗi Base64 ASCII chuẩn."""
    return base64.b64encode(raw).decode("ascii")


def _b64_decode(encoded: Any, field_name: str) -> bytes:
    """Giải mã Base64 chuẩn nghiêm ngặt, ném MalformedVaultError nếu lỗi."""
    if not isinstance(encoded, str) or not encoded.strip():
        raise MalformedVaultError(f"Trường '{field_name}' không phải chuỗi Base64 hợp lệ.")
    try:
        return base64.b64decode(encoded.encode("ascii"), validate=True)
    except (ValueError, binascii.Error, UnicodeEncodeError) as exc:
        raise MalformedVaultError(f"Trường '{field_name}' chứa dữ liệu Base64 bị lỗi.") from exc


def _build_aad(version: str, cipher: str, original_filename: str) -> bytes:
    """Tạo dữ liệu xác thực đi kèm (AAD) dạng canonical JSON (sort_keys=True, ensure_ascii=True) cho AES-256-GCM."""
    metadata = {
        "cipher": cipher,
        "original_filename": original_filename,
        "version": version,
    }
    return json.dumps(metadata, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _build_canonical_signing_bytes(vault_data: dict[str, str]) -> bytes:
    """Tạo chuỗi byte canonical JSON (sort_keys=True, ensure_ascii=True) gồm đúng 6 trường cần ký số."""
    payload = {field: vault_data[field] for field in SIGNED_VAULT_FIELDS}
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _oaep_padding() -> padding.OAEP:
    """Trả về cấu hình đệm RSA-OAEP-SHA256 đã khóa cứng."""
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def _pss_padding() -> padding.PSS:
    """Trả về cấu hình đệm RSA-PSS-SHA256 đã khóa cứng."""
    return padding.PSS(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH,
    )


def _validate_password(password: str) -> bytes:
    """Kiểm tra mật khẩu khóa riêng không rỗng và mã hóa UTF-8."""
    if not isinstance(password, str) or not password.strip():
        raise InvalidPasswordError("Mật khẩu bảo vệ khóa riêng không được để trống.")
    return password.encode("utf-8")


def _load_rsa_private_key(pem_bytes: bytes, password: str) -> rsa.RSAPrivateKey:
    """Đọc và kiểm tra khóa riêng RSA dạng PEM PKCS#8 được mã hóa."""
    pw_bytes = _validate_password(password)
    if not isinstance(pem_bytes, (bytes, bytearray)):
        raise WrongKeyError("Dữ liệu khóa riêng PEM không hợp lệ.")
    try:
        key = serialization.load_pem_private_key(bytes(pem_bytes), password=pw_bytes)
    except ValueError as exc:
        msg = str(exc).lower()
        if "password" in msg or "bad decrypt" in msg:
            raise InvalidPasswordError("Sai mật khẩu mở khóa riêng.") from exc
        raise WrongKeyError("Tệp khóa riêng PEM không hợp lệ hoặc không đúng định dạng.") from exc
    except TypeError as exc:
        raise WrongKeyError("Khóa riêng phải là khóa PEM được mã hóa bảo vệ bằng mật khẩu.") from exc

    if not isinstance(key, rsa.RSAPrivateKey):
        raise WrongKeyError("Khóa riêng không phải là khóa RSA.")
    if key.key_size < MIN_RSA_KEY_SIZE:
        raise WrongKeyError(f"Độ dài khóa riêng RSA tối thiểu là {MIN_RSA_KEY_SIZE} bit (nhận được {key.key_size} bit).")
    return key


def _load_rsa_public_key(pem_bytes: bytes) -> rsa.RSAPublicKey:
    """Đọc và kiểm tra khóa công khai RSA dạng PEM."""
    if not isinstance(pem_bytes, (bytes, bytearray)):
        raise WrongKeyError("Dữ liệu khóa công khai PEM không hợp lệ.")
    try:
        key = serialization.load_pem_public_key(bytes(pem_bytes))
    except (ValueError, TypeError) as exc:
        raise WrongKeyError("Tệp khóa công khai PEM không hợp lệ.") from exc

    if not isinstance(key, rsa.RSAPublicKey):
        raise WrongKeyError("Khóa công khai không phải là khóa RSA.")
    if key.key_size < MIN_RSA_KEY_SIZE:
        raise WrongKeyError(f"Độ dài khóa công khai RSA tối thiểu là {MIN_RSA_KEY_SIZE} bit (nhận được {key.key_size} bit).")
    return key


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Từ chối đối tượng JSON có khóa trùng lặp để tránh mơ hồ cấu trúc."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise MalformedVaultError(f"Tệp .vault chứa khóa JSON bị trùng lặp: '{key}'.")
        result[key] = value
    return result


def _parse_vault_json(vault_bytes: bytes) -> dict[str, Any]:
    """Phân tích chuỗi byte JSON UTF-8 thành dict, ném MalformedVaultError nếu lỗi hoặc trùng khóa."""
    if not isinstance(vault_bytes, (bytes, bytearray)):
        raise MalformedVaultError("Dữ liệu gói .vault không hợp lệ.")
    try:
        parsed = json.loads(
            bytes(vault_bytes).decode("utf-8"),
            object_pairs_hook=_reject_duplicate_json_keys,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MalformedVaultError("Tệp .vault không đúng định dạng JSON UTF-8.") from exc
    if not isinstance(parsed, dict):
        raise MalformedVaultError("Cấu trúc gốc của tệp .vault phải là đối tượng JSON.")
    return parsed


def _validate_vault_structure(raw_data: dict[str, Any]) -> dict[str, str]:
    """Kiểm tra chặt 7 trường bắt buộc, kiểu chuỗi, phiên bản, thuật toán và tên tệp."""
    if set(raw_data.keys()) != set(REQUIRED_VAULT_FIELDS):
        raise MalformedVaultError("Tệp .vault thiếu trường bắt buộc hoặc chứa trường không hợp lệ.")
    for field in REQUIRED_VAULT_FIELDS:
        if not isinstance(raw_data[field], str):
            raise MalformedVaultError(f"Trường '{field}' phải có kiểu chuỗi.")

    vault_data: dict[str, str] = raw_data
    if vault_data["version"] != VAULT_VERSION:
        raise MalformedVaultError(f"Phiên bản .vault không được hỗ trợ: {vault_data['version']}.")
    if vault_data["cipher"] != VAULT_CIPHER:
        raise MalformedVaultError(f"Thuật toán mã hóa không được hỗ trợ: {vault_data['cipher']}.")
    if not vault_data["original_filename"].strip():
        raise MalformedVaultError("Trường 'original_filename' không được để trống.")
    return vault_data


def generate_rsa_keypair(password: str, key_size: int = 2048) -> tuple[bytes, bytes]:
    """Sinh cặp khóa RSA với khóa riêng PEM PKCS#8 được mã hóa bảo vệ.

    Tham số:
        password: Mật khẩu khác rỗng dùng để bảo vệ khóa riêng (PKCS#8 PBES2).
        key_size: Độ dài mô-đun RSA tính bằng bit (mặc định 2048, tối thiểu 2048).

    Trả về:
        Bộ ``(private_pem, public_pem)`` định dạng PEM.

    Ngoại lệ:
        InvalidPasswordError: Khi ``password`` rỗng hoặc chỉ chứa khoảng trắng.
        ValueError: Khi ``key_size`` không phải số nguyên hoặc nhỏ hơn 2048 bit.
    """
    pw_bytes = _validate_password(password)
    if not isinstance(key_size, int) or isinstance(key_size, bool) or key_size < MIN_RSA_KEY_SIZE:
        raise ValueError(f"Độ dài khóa RSA phải là số nguyên tối thiểu {MIN_RSA_KEY_SIZE} bit.")

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(pw_bytes),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem, public_pem


def encrypt_and_sign(
    file_bytes: bytes,
    filename: str,
    recipient_pub_pem: bytes,
    sender_priv_pem: bytes,
    sender_password: str,
) -> tuple[bytes, dict[str, Any]]:
    """Mã hóa tệp bằng AES-256-GCM, bọc khóa phiên bằng RSA-OAEP và ký số RSA-PSS.

    Tham số:
        file_bytes: Dữ liệu bản rõ dạng byte của tệp cần bảo vệ.
        filename: Tên tệp gốc (được làm sạch đường dẫn để chống path traversal).
        recipient_pub_pem: Khóa công khai RSA của người nhận (PEM).
        sender_priv_pem: Khóa riêng RSA PKCS#8 đã mã hóa của người gửi (PEM).
        sender_password: Mật khẩu để mở ``sender_priv_pem``.

    Trả về:
        Bộ ``(vault_bytes, summary_dict)`` với ``summary_dict`` gồm 5 trường:
        ``original_filename``, ``plaintext_size``, ``vault_size``, ``sha256_plaintext``, ``elapsed_ms``.

    Ngoại lệ:
        TypeError: Khi ``file_bytes`` không phải ``bytes`` hoặc ``bytearray``.
        InvalidPasswordError: Khi ``sender_password`` rỗng hoặc không đúng.
        WrongKeyError: Khi khóa PEM không hợp lệ, sai loại, yếu (< 2048 bit) hoặc không tương thích.
    """
    if not isinstance(file_bytes, (bytes, bytearray)):
        raise TypeError("Dữ liệu tệp cần mã hóa phải có kiểu bytes hoặc bytearray.")
    raw_file_bytes = bytes(file_bytes)

    start = time.perf_counter()

    sender_priv_key = _load_rsa_private_key(sender_priv_pem, sender_password)
    recipient_pub_key = _load_rsa_public_key(recipient_pub_pem)

    safe_filename = _sanitize_filename(filename)
    session_key = os.urandom(SESSION_KEY_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    aad = _build_aad(VAULT_VERSION, VAULT_CIPHER, safe_filename)

    ciphertext = AESGCM(session_key).encrypt(nonce, raw_file_bytes, aad)

    try:
        encrypted_session_key = recipient_pub_key.encrypt(session_key, _oaep_padding())
    except ValueError as exc:
        raise WrongKeyError("Khóa công khai người nhận không thể bọc khóa phiên RSA-OAEP.") from exc

    vault_data: dict[str, str] = {
        "version": VAULT_VERSION,
        "cipher": VAULT_CIPHER,
        "original_filename": safe_filename,
        "nonce_b64": _b64_encode(nonce),
        "encrypted_session_key_b64": _b64_encode(encrypted_session_key),
        "ciphertext_b64": _b64_encode(ciphertext),
    }

    canonical_bytes = _build_canonical_signing_bytes(vault_data)
    signature = sender_priv_key.sign(canonical_bytes, _pss_padding(), hashes.SHA256())
    vault_data["signature_b64"] = _b64_encode(signature)

    vault_bytes = json.dumps(vault_data, ensure_ascii=False, indent=2).encode("utf-8")
    elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)

    summary_dict: dict[str, Any] = {
        "original_filename": safe_filename,
        "plaintext_size": len(raw_file_bytes),
        "vault_size": len(vault_bytes),
        "sha256_plaintext": hashlib.sha256(raw_file_bytes).hexdigest(),
        "elapsed_ms": elapsed_ms,
    }
    return vault_bytes, summary_dict


def verify_and_decrypt(
    vault_bytes: bytes,
    recipient_priv_pem: bytes,
    recipient_password: str,
    sender_pub_pem: bytes,
) -> dict[str, Any]:
    """Xác thực chữ ký RSA-PSS trước (Encrypt-then-Sign), sau đó giải bọc khóa và giải mã AES-256-GCM.

    Tham số:
        vault_bytes: Chuỗi byte JSON UTF-8 của gói ``.vault``.
        recipient_priv_pem: Khóa riêng RSA PKCS#8 đã mã hóa của người nhận (PEM).
        recipient_password: Mật khẩu để mở ``recipient_priv_pem``.
        sender_pub_pem: Khóa công khai RSA của người gửi (PEM).

    Trả về:
        Từ điển kết quả gồm 6 trường: ``plaintext_bytes``, ``filename``, ``signature_valid``,
        ``integrity_valid``, ``sha256_plaintext`` và ``elapsed_ms``.

    Ngoại lệ:
        MalformedVaultError: Khi cấu trúc JSON, trường dữ liệu, phiên bản, thuật toán, Base64 hoặc nonce sai.
        InvalidSignatureError: Khi xác thực chữ ký RSA-PSS thất bại.
        InvalidPasswordError: Khi ``recipient_password`` rỗng hoặc sai.
        WrongKeyError: Khi khóa không hợp lệ hoặc sai khóa riêng người nhận.
        IntegrityError: Khi thẻ xác thực AES-256-GCM hoặc AAD không khớp.
    """
    start = time.perf_counter()

    # Bước 1: Phân tích JSON và kiểm tra chặt 7 trường bắt buộc, phiên bản, thuật toán và Base64.
    vault_data = _validate_vault_structure(_parse_vault_json(vault_bytes))

    nonce = _b64_decode(vault_data["nonce_b64"], "nonce_b64")
    encrypted_session_key = _b64_decode(vault_data["encrypted_session_key_b64"], "encrypted_session_key_b64")
    ciphertext = _b64_decode(vault_data["ciphertext_b64"], "ciphertext_b64")
    signature = _b64_decode(vault_data["signature_b64"], "signature_b64")

    if len(nonce) != NONCE_SIZE:
        raise MalformedVaultError(f"Độ dài nonce phải đúng {NONCE_SIZE} byte.")
    if len(ciphertext) < GCM_TAG_SIZE:
        raise MalformedVaultError("Bản mã AES-GCM không hợp lệ (quá ngắn so với thẻ xác thực 16 byte).")
    if not encrypted_session_key or not signature:
        raise MalformedVaultError("Khóa phiên mã hóa hoặc chữ ký số bị rỗng.")

    # Bước 2: Xác thực chữ ký RSA-PSS TRƯỚC khi mở khóa riêng người nhận hay giải mã.
    sender_pub_key = _load_rsa_public_key(sender_pub_pem)
    canonical_bytes = _build_canonical_signing_bytes(vault_data)
    try:
        sender_pub_key.verify(signature, canonical_bytes, _pss_padding(), hashes.SHA256())
    except InvalidSignature as exc:
        raise InvalidSignatureError(
            "Chữ ký số không hợp lệ: tệp .vault đã bị sửa đổi hoặc sai khóa công khai người gửi."
        ) from exc

    # Bước 3: Mở khóa riêng người nhận bằng mật khẩu.
    recipient_priv_key = _load_rsa_private_key(recipient_priv_pem, recipient_password)

    # Bước 4: Giải bọc khóa phiên AES-256 bằng RSA-OAEP-SHA256.
    try:
        session_key = recipient_priv_key.decrypt(encrypted_session_key, _oaep_padding())
    except ValueError as exc:
        raise WrongKeyError("Không thể giải mã khóa phiên: sai khóa riêng người nhận.") from exc

    if len(session_key) != SESSION_KEY_SIZE:
        raise WrongKeyError("Khóa phiên giải mã có độ dài không hợp lệ.")

    # Bước 5: Giải mã và kiểm tra thẻ xác thực AES-256-GCM kèm AAD siêu dữ liệu chuẩn hóa.
    aad = _build_aad(vault_data["version"], vault_data["cipher"], vault_data["original_filename"])
    try:
        plaintext_bytes = AESGCM(session_key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise IntegrityError("Xác thực toàn vẹn AES-256-GCM thất bại: bản mã hoặc siêu dữ liệu đã bị thay đổi.") from exc

    elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
    return {
        "plaintext_bytes": plaintext_bytes,
        "filename": _sanitize_filename(vault_data["original_filename"]),
        "signature_valid": True,
        "integrity_valid": True,
        "sha256_plaintext": hashlib.sha256(plaintext_bytes).hexdigest(),
        "elapsed_ms": elapsed_ms,
    }


def tamper_vault_bytes(vault_bytes: bytes, target: str = "ciphertext") -> bytes:
    """Lật 1 byte trong trường ``ciphertext`` hoặc ``signature`` nhưng vẫn giữ JSON hợp lệ.

    Tham số:
        vault_bytes: Chuỗi byte JSON UTF-8 của gói ``.vault``.
        target: Trường mục tiêu cần giả lập sửa đổi, nhận ``"ciphertext"`` hoặc ``"signature"``.

    Trả về:
        Chuỗi byte JSON UTF-8 ``.vault`` đã bị lật byte đầu tiên (``b[0] ^ 0xFF``).

    Ngoại lệ:
        ValueError: Khi ``target`` không phải ``"ciphertext"`` hoặc ``"signature"``.
        MalformedVaultError: Khi ``vault_bytes`` sai cấu trúc 7 trường ``.vault``, sai JSON hoặc Base64 mục tiêu bị lỗi/rỗng.
    """
    field_map = {
        "ciphertext": "ciphertext_b64",
        "signature": "signature_b64",
    }
    if target not in field_map:
        raise ValueError("Tham số 'target' chỉ chấp nhận 'ciphertext' hoặc 'signature'.")

    vault_data = _validate_vault_structure(_parse_vault_json(vault_bytes))
    field_name = field_map[target]

    raw_target = bytearray(_b64_decode(vault_data[field_name], field_name))
    if len(raw_target) == 0:
        raise MalformedVaultError(f"Trường '{field_name}' rỗng, không thể giả lập sửa 1 byte.")

    raw_target[0] ^= 0xFF
    vault_data[field_name] = _b64_encode(bytes(raw_target))
    return json.dumps(vault_data, ensure_ascii=False, indent=2).encode("utf-8")
