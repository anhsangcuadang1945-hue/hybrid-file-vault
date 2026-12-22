"""Core cryptographic engine for Hybrid File Vault.

Implements hybrid encryption and digital signatures completely offline:
- Symmetric data encryption: AES-256-GCM with canonical metadata AAD
- Asymmetric session-key wrapping: RSA-2048 with OAEP (MGF1-SHA256, SHA-256)
- Digital signature (Encrypt-then-Sign): RSA-2048 with PSS (MGF1-SHA256, SHA-256)
- Private key storage protection: Encrypted PKCS#8 PEM (password + random salt)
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
    """Strip directory traversal components and return a safe basename."""
    if not isinstance(filename, str):
        return "unnamed.bin"
    cleaned = filename.replace("\x00", "").replace("\\", "/").strip()
    basename = PurePosixPath(cleaned).name
    if not basename or basename in {".", ".."}:
        return "unnamed.bin"
    return basename


def _b64_encode(raw: bytes) -> str:
    """Encode bytes to standard ASCII Base64."""
    return base64.b64encode(raw).decode("ascii")


def _b64_decode(encoded: Any, field_name: str) -> bytes:
    """Decode standard Base64 strictly or raise MalformedVaultError."""
    if not isinstance(encoded, str) or not encoded.strip():
        raise MalformedVaultError(f"Trường '{field_name}' không phải chuỗi Base64 hợp lệ.")
    try:
        return base64.b64decode(encoded.encode("ascii"), validate=True)
    except (ValueError, binascii.Error, UnicodeEncodeError) as exc:
        raise MalformedVaultError(f"Trường '{field_name}' chứa dữ liệu Base64 bị lỗi.") from exc


def _build_aad(version: str, cipher: str, original_filename: str) -> bytes:
    """Build canonical UTF-8 JSON Associated Authenticated Data for AES-256-GCM."""
    metadata = {
        "cipher": cipher,
        "original_filename": original_filename,
        "version": version,
    }
    return json.dumps(metadata, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _build_canonical_signing_bytes(vault_data: dict[str, str]) -> bytes:
    """Build canonical UTF-8 JSON bytes over the 6 signed vault fields."""
    payload = {field: vault_data[field] for field in SIGNED_VAULT_FIELDS}
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _oaep_padding() -> padding.OAEP:
    """Return locked RSA-OAEP-SHA256 padding configuration."""
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def _pss_padding() -> padding.PSS:
    """Return locked RSA-PSS-SHA256 padding configuration."""
    return padding.PSS(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH,
    )


def _validate_password(password: str) -> bytes:
    """Validate non-empty private-key password and return UTF-8 encoded bytes."""
    if not isinstance(password, str) or not password.strip():
        raise InvalidPasswordError("Mật khẩu bảo vệ khóa riêng không được để trống.")
    return password.encode("utf-8")


def _load_rsa_private_key(pem_bytes: bytes, password: str) -> rsa.RSAPrivateKey:
    """Load and validate an encrypted PKCS#8 RSA private key from PEM bytes."""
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
    return key


def _load_rsa_public_key(pem_bytes: bytes) -> rsa.RSAPublicKey:
    """Load and validate an RSA public key from PEM bytes."""
    if not isinstance(pem_bytes, (bytes, bytearray)):
        raise WrongKeyError("Dữ liệu khóa công khai PEM không hợp lệ.")
    try:
        key = serialization.load_pem_public_key(bytes(pem_bytes))
    except (ValueError, TypeError) as exc:
        raise WrongKeyError("Tệp khóa công khai PEM không hợp lệ.") from exc

    if not isinstance(key, rsa.RSAPublicKey):
        raise WrongKeyError("Khóa công khai không phải là khóa RSA.")
    return key


def _parse_vault_json(vault_bytes: bytes) -> dict[str, Any]:
    """Parse raw UTF-8 JSON bytes into a dictionary or raise MalformedVaultError."""
    if not isinstance(vault_bytes, (bytes, bytearray)):
        raise MalformedVaultError("Dữ liệu gói .vault không hợp lệ.")
    try:
        parsed = json.loads(bytes(vault_bytes).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MalformedVaultError("Tệp .vault không đúng định dạng JSON UTF-8.") from exc
    if not isinstance(parsed, dict):
        raise MalformedVaultError("Cấu trúc gốc của tệp .vault phải là đối tượng JSON.")
    return parsed


def generate_rsa_keypair(password: str, key_size: int = 2048) -> tuple[bytes, bytes]:
    """Generate an RSA keypair with an encrypted PKCS#8 private key PEM.

    Args:
        password: Non-empty password used to protect the private key (PKCS#8 PBES2).
        key_size: RSA modulus size in bits (default 2048, minimum 2048).

    Returns:
        A ``(private_pem, public_pem)`` tuple encoded in PEM format.

    Raises:
        InvalidPasswordError: If ``password`` is empty or whitespace-only.
        ValueError: If ``key_size`` is smaller than 2048 bits.
    """
    pw_bytes = _validate_password(password)
    if key_size < MIN_RSA_KEY_SIZE:
        raise ValueError(f"Độ dài khóa RSA tối thiểu là {MIN_RSA_KEY_SIZE} bit.")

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
    """Encrypt file bytes with AES-256-GCM, wrap session key with RSA-OAEP, and sign with RSA-PSS.

    Args:
        file_bytes: Raw plaintext bytes of the file to protect.
        filename: Original filename (sanitized via basename to prevent path traversal).
        recipient_pub_pem: Recipient RSA public key in PEM format.
        sender_priv_pem: Sender encrypted PKCS#8 RSA private key in PEM format.
        sender_password: Password to unlock ``sender_priv_pem``.

    Returns:
        A ``(vault_bytes, summary_dict)`` tuple where ``summary_dict`` contains:
        ``original_filename``, ``plaintext_size``, ``vault_size``, ``sha256_plaintext``, ``elapsed_ms``.

    Raises:
        InvalidPasswordError: If ``sender_password`` is empty or wrong.
        WrongKeyError: If either PEM key is invalid, wrong type, or incompatible.
    """
    start = time.perf_counter()

    sender_priv_key = _load_rsa_private_key(sender_priv_pem, sender_password)
    recipient_pub_key = _load_rsa_public_key(recipient_pub_pem)

    safe_filename = _sanitize_filename(filename)
    session_key = os.urandom(SESSION_KEY_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    aad = _build_aad(VAULT_VERSION, VAULT_CIPHER, safe_filename)

    ciphertext = AESGCM(session_key).encrypt(nonce, file_bytes, aad)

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
        "plaintext_size": len(file_bytes),
        "vault_size": len(vault_bytes),
        "sha256_plaintext": hashlib.sha256(file_bytes).hexdigest(),
        "elapsed_ms": elapsed_ms,
    }
    return vault_bytes, summary_dict


def verify_and_decrypt(
    vault_bytes: bytes,
    recipient_priv_pem: bytes,
    recipient_password: str,
    sender_pub_pem: bytes,
) -> dict[str, Any]:
    """Verify RSA-PSS signature first (Encrypt-then-Sign), then unwrap key and decrypt AES-256-GCM.

    Args:
        vault_bytes: Serialized UTF-8 JSON ``.vault`` payload bytes.
        recipient_priv_pem: Recipient encrypted PKCS#8 RSA private key in PEM format.
        recipient_password: Password to unlock ``recipient_priv_pem``.
        sender_pub_pem: Sender RSA public key in PEM format.

    Returns:
        A dictionary containing: ``plaintext_bytes``, ``filename``, ``signature_valid``,
        ``integrity_valid``, ``sha256_plaintext``, and ``elapsed_ms``.

    Raises:
        MalformedVaultError: If JSON structure, fields, version, cipher, Base64, or nonce length is invalid.
        InvalidSignatureError: If RSA-PSS signature verification fails.
        InvalidPasswordError: If ``recipient_password`` is empty or wrong.
        WrongKeyError: If keys are invalid or recipient key cannot unwrap the session key.
        IntegrityError: If AES-256-GCM authentication tag or AAD verification fails.
    """
    start = time.perf_counter()

    # Step 1: Parse JSON and strictly validate required fields, version, cipher, and Base64 payloads.
    raw_data = _parse_vault_json(vault_bytes)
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

    # Step 2: Verify RSA-PSS signature BEFORE unlocking recipient private key or decrypting.
    sender_pub_key = _load_rsa_public_key(sender_pub_pem)
    canonical_bytes = _build_canonical_signing_bytes(vault_data)
    try:
        sender_pub_key.verify(signature, canonical_bytes, _pss_padding(), hashes.SHA256())
    except InvalidSignature as exc:
        raise InvalidSignatureError(
            "Chữ ký số không hợp lệ: tệp .vault đã bị sửa đổi hoặc sai khóa công khai người gửi."
        ) from exc

    # Step 3: Unlock recipient private key with password.
    recipient_priv_key = _load_rsa_private_key(recipient_priv_pem, recipient_password)

    # Step 4: Unwrap AES-256 session key using RSA-OAEP-SHA256.
    try:
        session_key = recipient_priv_key.decrypt(encrypted_session_key, _oaep_padding())
    except ValueError as exc:
        raise WrongKeyError("Không thể giải mã khóa phiên: sai khóa riêng người nhận.") from exc

    if len(session_key) != SESSION_KEY_SIZE:
        raise WrongKeyError("Khóa phiên giải mã có độ dài không hợp lệ.")

    # Step 5: Decrypt and verify AES-256-GCM tag + canonical metadata AAD.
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
    """Flip 1 byte in either ``ciphertext`` or ``signature`` while keeping JSON structure valid.

    Args:
        vault_bytes: Serialized UTF-8 JSON ``.vault`` payload bytes.
        target: Target field to tamper, either ``"ciphertext"`` or ``"signature"``.

    Returns:
        Modified UTF-8 JSON ``.vault`` bytes with the first byte of the target flipped (``b[0] ^ 0xFF``).

    Raises:
        ValueError: If ``target`` is not ``"ciphertext"`` or ``"signature"``.
        MalformedVaultError: If ``vault_bytes`` is not valid JSON or target Base64 data is missing/empty.
    """
    field_map = {
        "ciphertext": "ciphertext_b64",
        "signature": "signature_b64",
    }
    if target not in field_map:
        raise ValueError("Tham số 'target' chỉ chấp nhận 'ciphertext' hoặc 'signature'.")

    vault_data = _parse_vault_json(vault_bytes)
    field_name = field_map[target]
    if field_name not in vault_data:
        raise MalformedVaultError(f"Tệp .vault không chứa trường '{field_name}'.")

    raw_target = bytearray(_b64_decode(vault_data[field_name], field_name))
    if len(raw_target) == 0:
        raise MalformedVaultError(f"Trường '{field_name}' rỗng, không thể giả lập sửa 1 byte.")

    raw_target[0] ^= 0xFF
    vault_data[field_name] = _b64_encode(bytes(raw_target))
    return json.dumps(vault_data, ensure_ascii=False, indent=2).encode("utf-8")
