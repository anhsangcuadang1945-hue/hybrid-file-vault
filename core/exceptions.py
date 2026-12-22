"""Custom exception hierarchy for Hybrid File Vault core operations."""


class VaultError(Exception):
    """Base exception for all Hybrid File Vault errors."""


class InvalidPasswordError(VaultError):
    """Raised when a private key password is empty or incorrect."""


class WrongKeyError(VaultError):
    """Raised when an invalid, mismatched, or wrong-type RSA key is supplied."""


class InvalidSignatureError(VaultError):
    """Raised when RSA-PSS signature verification fails."""


class IntegrityError(VaultError):
    """Raised when AES-256-GCM authentication tag verification fails."""


class MalformedVaultError(VaultError):
    """Raised when a .vault payload is malformed, incomplete, or unsupported."""
