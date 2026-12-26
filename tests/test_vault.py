"""Bộ kiểm thử đơn vị tự động cho lõi mật mã Hybrid File Vault (TC-01..TC-06 + phòng thủ sâu)."""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.exceptions import (  # noqa: E402
    IntegrityError,
    InvalidPasswordError,
    InvalidSignatureError,
    MalformedVaultError,
    VaultError,
    WrongKeyError,
)
from core.vault import (  # noqa: E402
    encrypt_and_sign,
    generate_rsa_keypair,
    tamper_vault_bytes,
    verify_and_decrypt,
)

EXPECTED_VAULT_FIELDS = {
    "version",
    "cipher",
    "original_filename",
    "nonce_b64",
    "encrypted_session_key_b64",
    "ciphertext_b64",
    "signature_b64",
}

EXPECTED_SUMMARY_KEYS = {
    "original_filename",
    "plaintext_size",
    "vault_size",
    "sha256_plaintext",
    "elapsed_ms",
}

EXPECTED_DECRYPT_KEYS = {
    "plaintext_bytes",
    "filename",
    "signature_valid",
    "integrity_valid",
    "sha256_plaintext",
    "elapsed_ms",
}


@pytest.fixture(scope="module")
def alice_keys() -> tuple[bytes, bytes, str]:
    password = "Alice#MatKhauManh2026!"
    priv_pem, pub_pem = generate_rsa_keypair(password)
    return priv_pem, pub_pem, password


@pytest.fixture(scope="module")
def bob_keys() -> tuple[bytes, bytes, str]:
    password = "Bob#MatKhauManh2026!"
    priv_pem, pub_pem = generate_rsa_keypair(password)
    return priv_pem, pub_pem, password


@pytest.fixture(scope="module")
def charlie_keys() -> tuple[bytes, bytes, str]:
    password = "Charlie#MatKhauManh2026!"
    priv_pem, pub_pem = generate_rsa_keypair(password)
    return priv_pem, pub_pem, password


def _resign_vault(vault_dict: dict[str, str], sender_priv_pem: bytes, sender_password: str) -> bytes:
    """Ký lại canonical JSON 6 trường bằng khóa riêng người gửi để kiểm thử lớp 2 AES-GCM."""
    signed_payload = {
        "version": vault_dict["version"],
        "cipher": vault_dict["cipher"],
        "original_filename": vault_dict["original_filename"],
        "nonce_b64": vault_dict["nonce_b64"],
        "encrypted_session_key_b64": vault_dict["encrypted_session_key_b64"],
        "ciphertext_b64": vault_dict["ciphertext_b64"],
    }
    canonical = json.dumps(signed_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    priv_key = serialization.load_pem_private_key(
        sender_priv_pem,
        password=sender_password.encode("utf-8"),
    )
    signature = priv_key.sign(
        canonical,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )
    vault_dict["signature_b64"] = base64.b64encode(signature).decode("ascii")
    return json.dumps(vault_dict, ensure_ascii=False).encode("utf-8")


def test_encrypt_decrypt_roundtrip(
    alice_keys: tuple[bytes, bytes, str],
    bob_keys: tuple[bytes, bytes, str],
) -> None:
    """TC-01: Mã hóa + ký số rồi xác thực + giải mã khôi phục đúng 100% byte, SHA-256 và tên tệp an toàn."""
    alice_priv, alice_pub, alice_pw = alice_keys
    bob_priv, bob_pub, bob_pw = bob_keys

    assert b"BEGIN ENCRYPTED PRIVATE KEY" in alice_priv
    assert b"BEGIN PUBLIC KEY" in alice_pub

    sample_bytes = b"%PDF-1.7\n" + "Báo cáo Cơ sở ATTT — Hybrid File Vault\n".encode("utf-8") + bytes(range(256))
    expected_sha256 = hashlib.sha256(sample_bytes).hexdigest()

    vault_bytes, summary = encrypt_and_sign(
        file_bytes=sample_bytes,
        filename="../../bi_mat/bao_cao_ATTT.pdf",
        recipient_pub_pem=bob_pub,
        sender_priv_pem=alice_priv,
        sender_password=alice_pw,
    )

    assert set(summary.keys()) == EXPECTED_SUMMARY_KEYS
    assert summary["original_filename"] == "bao_cao_ATTT.pdf"
    assert summary["plaintext_size"] == len(sample_bytes)
    assert summary["vault_size"] == len(vault_bytes)
    assert summary["sha256_plaintext"] == expected_sha256
    assert isinstance(summary["elapsed_ms"], float) and summary["elapsed_ms"] >= 0.0

    vault_data = json.loads(vault_bytes.decode("utf-8"))
    assert set(vault_data.keys()) == EXPECTED_VAULT_FIELDS
    assert vault_data["version"] == "1.0"
    assert vault_data["cipher"] == "AES-256-GCM"
    assert vault_data["original_filename"] == "bao_cao_ATTT.pdf"
    assert "sha256_plaintext" not in vault_data

    result = verify_and_decrypt(
        vault_bytes=vault_bytes,
        recipient_priv_pem=bob_priv,
        recipient_password=bob_pw,
        sender_pub_pem=alice_pub,
    )

    assert set(result.keys()) == EXPECTED_DECRYPT_KEYS
    assert result["plaintext_bytes"] == sample_bytes
    assert result["filename"] == "bao_cao_ATTT.pdf"
    assert result["signature_valid"] is True
    assert result["integrity_valid"] is True
    assert result["sha256_plaintext"] == expected_sha256
    assert isinstance(result["elapsed_ms"], float) and result["elapsed_ms"] >= 0.0

    # Trường hợp biên tệp rỗng cũng phải mã hóa/giải mã chính xác
    empty_vault, empty_summary = encrypt_and_sign(b"", "rong.txt", bob_pub, alice_priv, alice_pw)
    empty_res = verify_and_decrypt(empty_vault, bob_priv, bob_pw, alice_pub)
    assert empty_res["plaintext_bytes"] == b""
    assert empty_res["sha256_plaintext"] == empty_summary["sha256_plaintext"]

    # Ký tự điều khiển (\r, \n, \t) trong tên tệp phải bị loại bỏ an toàn
    ctrl_vault, ctrl_summary = encrypt_and_sign(b"ok", "bao\r\ncao\t_mat.pdf", bob_pub, alice_priv, alice_pw)
    ctrl_res = verify_and_decrypt(ctrl_vault, bob_priv, bob_pw, alice_pub)
    assert ctrl_summary["original_filename"] == "baocao_mat.pdf"
    assert ctrl_res["filename"] == "baocao_mat.pdf"


def test_nondeterministic_ciphertext(
    alice_keys: tuple[bytes, bytes, str],
    bob_keys: tuple[bytes, bytes, str],
) -> None:
    """TC-02: Mã hóa cùng bản rõ 2 lần tạo 2 gói .vault khác nhau và không rò rỉ mã băm bản rõ."""
    alice_priv, _, alice_pw = alice_keys
    _, bob_pub, _ = bob_keys

    plaintext = "Nội dung mật giống hệt nhau để kiểm tra tính bất định IND-CPA.".encode("utf-8")
    plaintext_hash = hashlib.sha256(plaintext).hexdigest().encode("ascii")

    vault_1, _ = encrypt_and_sign(plaintext, "tai_lieu.txt", bob_pub, alice_priv, alice_pw)
    vault_2, _ = encrypt_and_sign(plaintext, "tai_lieu.txt", bob_pub, alice_priv, alice_pw)

    assert vault_1 != vault_2
    assert hashlib.sha256(vault_1).hexdigest() != hashlib.sha256(vault_2).hexdigest()
    assert b"sha256_plaintext" not in vault_1
    assert plaintext_hash not in vault_1
    assert plaintext_hash not in vault_2

    data_1 = json.loads(vault_1.decode("utf-8"))
    data_2 = json.loads(vault_2.decode("utf-8"))
    assert data_1["nonce_b64"] != data_2["nonce_b64"]
    assert data_1["encrypted_session_key_b64"] != data_2["encrypted_session_key_b64"]
    assert data_1["ciphertext_b64"] != data_2["ciphertext_b64"]
    assert data_1["signature_b64"] != data_2["signature_b64"]


def test_tamper_ciphertext_fails(
    alice_keys: tuple[bytes, bytes, str],
    bob_keys: tuple[bytes, bytes, str],
) -> None:
    """TC-03: Lật 1 byte bản mã vẫn giữ JSON hợp lệ và bị chặn ngay ở lớp 1 RSA-PSS."""
    alice_priv, alice_pub, alice_pw = alice_keys
    bob_priv, bob_pub, bob_pw = bob_keys

    vault_bytes, _ = encrypt_and_sign("Dữ liệu hợp đồng nhạy cảm".encode("utf-8"), "hop_dong.txt", bob_pub, alice_priv, alice_pw)
    tampered = tamper_vault_bytes(vault_bytes, target="ciphertext")

    parsed = json.loads(tampered.decode("utf-8"))
    assert set(parsed.keys()) == EXPECTED_VAULT_FIELDS

    # Chữ ký phải được kiểm tra TRƯỚC khi giải mã hoặc mở khóa riêng người nhận
    with pytest.raises(InvalidSignatureError):
        verify_and_decrypt(tampered, bob_priv, bob_pw, alice_pub)
    with pytest.raises(InvalidSignatureError):
        verify_and_decrypt(tampered, bob_priv, "mat-khau-sai-chua-chay-toi", alice_pub)


def test_tamper_signature_fails(
    alice_keys: tuple[bytes, bytes, str],
    bob_keys: tuple[bytes, bytes, str],
) -> None:
    """TC-04: Lật 1 byte chữ ký số ném InvalidSignatureError; sai tham số target ném ValueError."""
    alice_priv, alice_pub, alice_pw = alice_keys
    bob_priv, bob_pub, bob_pw = bob_keys

    vault_bytes, _ = encrypt_and_sign("Dữ liệu đã ký số".encode("utf-8"), "da_ky.txt", bob_pub, alice_priv, alice_pw)
    tampered = tamper_vault_bytes(vault_bytes, target="signature")

    parsed = json.loads(tampered.decode("utf-8"))
    assert set(parsed.keys()) == EXPECTED_VAULT_FIELDS

    with pytest.raises(InvalidSignatureError):
        verify_and_decrypt(tampered, bob_priv, bob_pw, alice_pub)

    with pytest.raises(ValueError):
        tamper_vault_bytes(vault_bytes, target="nonce")


def test_wrong_recipient_key_fails(
    alice_keys: tuple[bytes, bytes, str],
    bob_keys: tuple[bytes, bytes, str],
    charlie_keys: tuple[bytes, bytes, str],
) -> None:
    """TC-05: Sai khóa riêng người nhận hoặc PEM hỏng/sai loại ném WrongKeyError; sai khóa công khai người gửi ném InvalidSignatureError."""
    alice_priv, alice_pub, alice_pw = alice_keys
    _, bob_pub, _ = bob_keys
    charlie_priv, charlie_pub, charlie_pw = charlie_keys

    vault_bytes, _ = encrypt_and_sign("Chỉ dành cho Bob".encode("utf-8"), "bob.txt", bob_pub, alice_priv, alice_pw)

    with pytest.raises(WrongKeyError):
        verify_and_decrypt(vault_bytes, charlie_priv, charlie_pw, alice_pub)

    with pytest.raises(InvalidSignatureError):
        verify_and_decrypt(vault_bytes, charlie_priv, charlie_pw, charlie_pub)

    # Khóa không phải PEM hoặc truyền ngược loại khóa phải ném WrongKeyError
    with pytest.raises(WrongKeyError):
        encrypt_and_sign(b"du-lieu", "a.txt", b"khong-phai-khoa-cong-khai", alice_priv, alice_pw)
    with pytest.raises(WrongKeyError):
        encrypt_and_sign(b"du-lieu", "a.txt", bob_pub, bob_pub, alice_pw)
    with pytest.raises(WrongKeyError):
        verify_and_decrypt(vault_bytes, bob_pub, "bat-ky", alice_pub)
    with pytest.raises(WrongKeyError):
        verify_and_decrypt(vault_bytes, charlie_priv, charlie_pw, b"khong-phai-khoa-cong-khai")

    # Khóa RSA yếu (< 2048 bit) phải bị từ chối ở cả lúc nạp khóa riêng lẫn khóa công khai
    weak_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    weak_priv = weak_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(b"WeakPass#2026"),
    )
    weak_pub = weak_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    with pytest.raises(WrongKeyError):
        encrypt_and_sign(b"du-lieu", "a.txt", weak_pub, alice_priv, alice_pw)
    with pytest.raises(WrongKeyError):
        encrypt_and_sign(b"du-lieu", "a.txt", bob_pub, weak_priv, "WeakPass#2026")
    with pytest.raises(WrongKeyError):
        verify_and_decrypt(vault_bytes, charlie_priv, charlie_pw, weak_pub)
    with pytest.raises(WrongKeyError):
        verify_and_decrypt(vault_bytes, weak_priv, "WeakPass#2026", alice_pub)


def test_wrong_password_fails(
    alice_keys: tuple[bytes, bytes, str],
    bob_keys: tuple[bytes, bytes, str],
) -> None:
    """TC-06: Mật khẩu khóa riêng rỗng hoặc sai ném InvalidPasswordError ở cả 3 hàm đầu vào."""
    alice_priv, alice_pub, alice_pw = alice_keys
    bob_priv, bob_pub, _ = bob_keys

    with pytest.raises(InvalidPasswordError):
        generate_rsa_keypair("")
    with pytest.raises(InvalidPasswordError):
        generate_rsa_keypair("   ")

    with pytest.raises(InvalidPasswordError):
        encrypt_and_sign(b"du-lieu", "tai_lieu.txt", bob_pub, alice_priv, "MatKhauNguoiGuiSai!")
    with pytest.raises(InvalidPasswordError):
        encrypt_and_sign(b"du-lieu", "tai_lieu.txt", bob_pub, alice_priv, "")

    vault_bytes, _ = encrypt_and_sign(b"du-lieu", "tai_lieu.txt", bob_pub, alice_priv, alice_pw)
    with pytest.raises(InvalidPasswordError):
        verify_and_decrypt(vault_bytes, bob_priv, "MatKhauNguoiNhanSai!", alice_pub)
    with pytest.raises(InvalidPasswordError):
        verify_and_decrypt(vault_bytes, bob_priv, "", alice_pub)


def test_aesgcm_integrity_tag_fails(
    alice_keys: tuple[bytes, bytes, str],
    bob_keys: tuple[bytes, bytes, str],
) -> None:
    """Phòng thủ lớp 2: Dù bản mã hoặc AAD bị sửa rồi tự ký lại hợp lệ, AES-256-GCM vẫn ném IntegrityError."""
    alice_priv, alice_pub, alice_pw = alice_keys
    bob_priv, bob_pub, bob_pw = bob_keys

    vault_bytes, _ = encrypt_and_sign("Dữ liệu đã xác thực".encode("utf-8"), "bi_mat.txt", bob_pub, alice_priv, alice_pw)

    # Trường hợp A: Lật 1 byte bản mã rồi ký lại hợp lệ bằng khóa riêng người gửi
    data_ct = json.loads(vault_bytes.decode("utf-8"))
    raw_ct = bytearray(base64.b64decode(data_ct["ciphertext_b64"], validate=True))
    raw_ct[0] ^= 0xFF
    data_ct["ciphertext_b64"] = base64.b64encode(bytes(raw_ct)).decode("ascii")
    resigned_ct = _resign_vault(data_ct, alice_priv, alice_pw)

    with pytest.raises(IntegrityError):
        verify_and_decrypt(resigned_ct, bob_priv, bob_pw, alice_pub)

    # Trường hợp B: Sửa siêu dữ liệu AAD (original_filename) rồi ký lại hợp lệ bằng khóa riêng người gửi
    data_aad = json.loads(vault_bytes.decode("utf-8"))
    data_aad["original_filename"] = "ten_da_bi_sua.txt"
    resigned_aad = _resign_vault(data_aad, alice_priv, alice_pw)

    with pytest.raises(IntegrityError):
        verify_and_decrypt(resigned_aad, bob_priv, bob_pw, alice_pub)


def test_malformed_vault_fails(
    alice_keys: tuple[bytes, bytes, str],
    bob_keys: tuple[bytes, bytes, str],
) -> None:
    """JSON hỏng, thiếu trường, sai version/cipher, lỗi Base64 hoặc nonce sai độ dài ném MalformedVaultError."""
    alice_priv, alice_pub, alice_pw = alice_keys
    bob_priv, bob_pub, bob_pw = bob_keys

    valid_vault, _ = encrypt_and_sign(b"xin-chao", "xin_chao.txt", bob_pub, alice_priv, alice_pw)
    base_data = json.loads(valid_vault.decode("utf-8"))

    malformed_samples: list[bytes] = [
        b"khong phai json hop le {{{",
        b"[]",
        b'{"version":"1.0","version":"1.0","cipher":"AES-256-GCM","original_filename":"a.txt","nonce_b64":"AAAAAAAAAAAAAAAA","encrypted_session_key_b64":"AA==","ciphertext_b64":"AAAAAAAAAAAAAAAAAAAAAA==","signature_b64":"AA=="}',
        json.dumps({k: v for k, v in base_data.items() if k != "nonce_b64"}).encode("utf-8"),
        json.dumps({**base_data, "version": "2.0"}).encode("utf-8"),
        json.dumps({**base_data, "cipher": "AES-256-CBC"}).encode("utf-8"),
        json.dumps({**base_data, "ciphertext_b64": "!!!khong-phai-base64!!!"}).encode("utf-8"),
        json.dumps({**base_data, "nonce_b64": base64.b64encode(b"nonce-16byte-loi").decode("ascii")}).encode("utf-8"),
        json.dumps({**base_data, "original_filename": ""}).encode("utf-8"),
    ]

    for sample in malformed_samples:
        with pytest.raises(MalformedVaultError):
            verify_and_decrypt(sample, bob_priv, bob_pw, alice_pub)

    with pytest.raises(MalformedVaultError):
        tamper_vault_bytes(b"json-bi-hong", target="ciphertext")
    with pytest.raises(MalformedVaultError):
        tamper_vault_bytes(json.dumps({"ciphertext_b64": "AAAA"}).encode("utf-8"), target="ciphertext")

    # Kiểm tra kiểu đầu vào cho generate_rsa_keypair và encrypt_and_sign
    for bad_size in (1024, True, "2048", 2048.5):
        with pytest.raises(ValueError):
            generate_rsa_keypair("HopLe#2026", key_size=bad_size)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        encrypt_and_sign("khong-phai-bytes", "a.txt", bob_pub, alice_priv, alice_pw)  # type: ignore[arg-type]

    # Kiểm tra toàn bộ 5 ngoại lệ nghiệp vụ đều kế thừa từ VaultError
    for exc_cls in (
        InvalidPasswordError,
        WrongKeyError,
        InvalidSignatureError,
        IntegrityError,
        MalformedVaultError,
    ):
        assert issubclass(exc_cls, VaultError)
