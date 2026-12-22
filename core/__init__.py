"""Core cryptographic package for Hybrid File Vault."""

from core.exceptions import (
    IntegrityError,
    InvalidPasswordError,
    InvalidSignatureError,
    MalformedVaultError,
    VaultError,
    WrongKeyError,
)
from core.vault import (
    encrypt_and_sign,
    generate_rsa_keypair,
    tamper_vault_bytes,
    verify_and_decrypt,
)

__all__ = [
    "VaultError",
    "InvalidPasswordError",
    "WrongKeyError",
    "InvalidSignatureError",
    "IntegrityError",
    "MalformedVaultError",
    "generate_rsa_keypair",
    "encrypt_and_sign",
    "verify_and_decrypt",
    "tamper_vault_bytes",
]
