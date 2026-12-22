"""Automated unit tests for Hybrid File Vault core cryptography (TC-01..TC-06 + defense-in-depth)."""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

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
    password = "Alice#StrongPassword2026!"
    priv_pem, pub_pem = generate_rsa_keypair(password)
    return priv_pem, pub_pem, password


@pytest.fixture(scope="module")
def bob_keys() -> tuple[bytes, bytes, str]:
    password = "Bob#StrongPassword2026!"
    priv_pem, pub_pem = generate_rsa_keypair(password)
    return priv_pem, pub_pem, password


@pytest.fixture(scope="module")
def charlie_keys() -> tuple[bytes, bytes, str]:
    password = "Charlie#StrongPassword2026!"
    priv_pem, pub_pem = generate_rsa_keypair(password)
    return priv_pem, pub_pem, password


def _resign_vault(vault_dict: dict[str, str], sender_priv_pem: bytes, sender_password: str) -> bytes:
    """Re-sign canonical 6-field JSON with sender private key to test layer-2 AES-GCM integrity."""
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
    """TC-01: Encrypt+Sign then Verify+Decrypt restores exact bytes, SHA-256, and sanitized filename."""
    alice_priv, alice_pub, alice_pw = alice_keys
    bob_priv, bob_pub, bob_pw = bob_keys

    assert b"BEGIN ENCRYPTED PRIVATE KEY" in alice_priv
    assert b"BEGIN PUBLIC KEY" in alice_pub

    sample_bytes = b"%PDF-1.7\n" + "Báo cáo Cơ sở ATTT — Hybrid File Vault\n".encode("utf-8") + bytes(range(256))
    expected_sha256 = hashlib.sha256(sample_bytes).hexdigest()

    vault_bytes, summary = encrypt_and_sign(
        file_bytes=sample_bytes,
        filename="../../secret/bao_cao_ATTT.pdf",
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

    # Empty file edge case must also roundtrip cleanly
    empty_vault, empty_summary = encrypt_and_sign(b"", "empty.txt", bob_pub, alice_priv, alice_pw)
    empty_res = verify_and_decrypt(empty_vault, bob_priv, bob_pw, alice_pub)
    assert empty_res["plaintext_bytes"] == b""
    assert empty_res["sha256_plaintext"] == empty_summary["sha256_plaintext"]


def test_nondeterministic_ciphertext(
    alice_keys: tuple[bytes, bytes, str],
    bob_keys: tuple[bytes, bytes, str],
) -> None:
    """TC-02: Encrypting identical plaintext twice yields distinct .vault outputs with no plaintext hash leak."""
    alice_priv, _, alice_pw = alice_keys
    _, bob_pub, _ = bob_keys

    plaintext = b"Identical confidential message for IND-CPA check."
    plaintext_hash = hashlib.sha256(plaintext).hexdigest().encode("ascii")

    vault_1, _ = encrypt_and_sign(plaintext, "doc.txt", bob_pub, alice_priv, alice_pw)
    vault_2, _ = encrypt_and_sign(plaintext, "doc.txt", bob_pub, alice_priv, alice_pw)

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
    """TC-03: Flipping 1 byte of ciphertext produces valid JSON rejected at layer-1 RSA-PSS check."""
    alice_priv, alice_pub, alice_pw = alice_keys
    bob_priv, bob_pub, bob_pw = bob_keys

    vault_bytes, _ = encrypt_and_sign(b"Sensitive contract data", "contract.txt", bob_pub, alice_priv, alice_pw)
    tampered = tamper_vault_bytes(vault_bytes, target="ciphertext")

    parsed = json.loads(tampered.decode("utf-8"))
    assert set(parsed.keys()) == EXPECTED_VAULT_FIELDS

    # Signature is verified BEFORE decrypting or unlocking recipient key
    with pytest.raises(InvalidSignatureError):
        verify_and_decrypt(tampered, bob_priv, bob_pw, alice_pub)
    with pytest.raises(InvalidSignatureError):
        verify_and_decrypt(tampered, bob_priv, "wrong-password-not-reached", alice_pub)


def test_tamper_signature_fails(
    alice_keys: tuple[bytes, bytes, str],
    bob_keys: tuple[bytes, bytes, str],
) -> None:
    """TC-04: Flipping 1 byte of signature raises InvalidSignatureError; invalid target raises ValueError."""
    alice_priv, alice_pub, alice_pw = alice_keys
    bob_priv, bob_pub, bob_pw = bob_keys

    vault_bytes, _ = encrypt_and_sign(b"Signed payload", "signed.txt", bob_pub, alice_priv, alice_pw)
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
    """TC-05: Wrong recipient key or malformed key PEM raises WrongKeyError; wrong sender pub raises InvalidSignatureError."""
    alice_priv, alice_pub, alice_pw = alice_keys
    _, bob_pub, _ = bob_keys
    charlie_priv, charlie_pub, charlie_pw = charlie_keys

    vault_bytes, _ = encrypt_and_sign(b"For Bob only", "bob.txt", bob_pub, alice_priv, alice_pw)

    with pytest.raises(WrongKeyError):
        verify_and_decrypt(vault_bytes, charlie_priv, charlie_pw, alice_pub)

    with pytest.raises(InvalidSignatureError):
        verify_and_decrypt(vault_bytes, charlie_priv, charlie_pw, charlie_pub)

    # Non-PEM / swapped key types raise WrongKeyError
    with pytest.raises(WrongKeyError):
        encrypt_and_sign(b"data", "a.txt", b"not-a-public-key", alice_priv, alice_pw)
    with pytest.raises(WrongKeyError):
        encrypt_and_sign(b"data", "a.txt", bob_pub, bob_pub, alice_pw)
    with pytest.raises(WrongKeyError):
        verify_and_decrypt(vault_bytes, bob_pub, "any", alice_pub)
    with pytest.raises(WrongKeyError):
        verify_and_decrypt(vault_bytes, charlie_priv, charlie_pw, b"not-a-public-key")


def test_wrong_password_fails(
    alice_keys: tuple[bytes, bytes, str],
    bob_keys: tuple[bytes, bytes, str],
) -> None:
    """TC-06: Empty or wrong private-key password raises InvalidPasswordError across all entrypoints."""
    alice_priv, alice_pub, alice_pw = alice_keys
    bob_priv, bob_pub, _ = bob_keys

    with pytest.raises(InvalidPasswordError):
        generate_rsa_keypair("")
    with pytest.raises(InvalidPasswordError):
        generate_rsa_keypair("   ")

    with pytest.raises(InvalidPasswordError):
        encrypt_and_sign(b"data", "doc.txt", bob_pub, alice_priv, "WrongSenderPass!")
    with pytest.raises(InvalidPasswordError):
        encrypt_and_sign(b"data", "doc.txt", bob_pub, alice_priv, "")

    vault_bytes, _ = encrypt_and_sign(b"data", "doc.txt", bob_pub, alice_priv, alice_pw)
    with pytest.raises(InvalidPasswordError):
        verify_and_decrypt(vault_bytes, bob_priv, "WrongRecipientPass!", alice_pub)
    with pytest.raises(InvalidPasswordError):
        verify_and_decrypt(vault_bytes, bob_priv, "", alice_pub)


def test_aesgcm_integrity_tag_fails(
    alice_keys: tuple[bytes, bytes, str],
    bob_keys: tuple[bytes, bytes, str],
) -> None:
    """Layer-2 defense: Even if tampered ciphertext or AAD is re-signed validly, AES-256-GCM raises IntegrityError."""
    alice_priv, alice_pub, alice_pw = alice_keys
    bob_priv, bob_pub, bob_pw = bob_keys

    vault_bytes, _ = encrypt_and_sign(b"Authenticated payload", "secret.txt", bob_pub, alice_priv, alice_pw)

    # Case A: Ciphertext byte flipped + validly re-signed by sender
    data_ct = json.loads(vault_bytes.decode("utf-8"))
    raw_ct = bytearray(base64.b64decode(data_ct["ciphertext_b64"], validate=True))
    raw_ct[0] ^= 0xFF
    data_ct["ciphertext_b64"] = base64.b64encode(bytes(raw_ct)).decode("ascii")
    resigned_ct = _resign_vault(data_ct, alice_priv, alice_pw)

    with pytest.raises(IntegrityError):
        verify_and_decrypt(resigned_ct, bob_priv, bob_pw, alice_pub)

    # Case B: Metadata AAD (original_filename) altered + validly re-signed by sender
    data_aad = json.loads(vault_bytes.decode("utf-8"))
    data_aad["original_filename"] = "tampered_name.txt"
    resigned_aad = _resign_vault(data_aad, alice_priv, alice_pw)

    with pytest.raises(IntegrityError):
        verify_and_decrypt(resigned_aad, bob_priv, bob_pw, alice_pub)


def test_malformed_vault_fails(
    alice_keys: tuple[bytes, bytes, str],
    bob_keys: tuple[bytes, bytes, str],
) -> None:
    """Malformed JSON, missing fields, wrong version/cipher, bad Base64, or invalid nonce raise MalformedVaultError."""
    alice_priv, alice_pub, alice_pw = alice_keys
    bob_priv, bob_pub, bob_pw = bob_keys

    valid_vault, _ = encrypt_and_sign(b"hello", "hello.txt", bob_pub, alice_priv, alice_pw)
    base_data = json.loads(valid_vault.decode("utf-8"))

    malformed_samples: list[bytes] = [
        b"not valid json {{{",
        b"[]",
        json.dumps({k: v for k, v in base_data.items() if k != "nonce_b64"}).encode("utf-8"),
        json.dumps({**base_data, "version": "2.0"}).encode("utf-8"),
        json.dumps({**base_data, "cipher": "AES-256-CBC"}).encode("utf-8"),
        json.dumps({**base_data, "ciphertext_b64": "!!!not-base64!!!"}).encode("utf-8"),
        json.dumps({**base_data, "nonce_b64": base64.b64encode(b"16-byte-badnonce").decode("ascii")}).encode("utf-8"),
        json.dumps({**base_data, "original_filename": ""}).encode("utf-8"),
    ]

    for sample in malformed_samples:
        with pytest.raises(MalformedVaultError):
            verify_and_decrypt(sample, bob_priv, bob_pw, alice_pub)

    with pytest.raises(MalformedVaultError):
        tamper_vault_bytes(b"broken-json", target="ciphertext")

    # Verify full exception hierarchy derives from VaultError
    for exc_cls in (
        InvalidPasswordError,
        WrongKeyError,
        InvalidSignatureError,
        IntegrityError,
        MalformedVaultError,
    ):
        assert issubclass(exc_cls, VaultError)
