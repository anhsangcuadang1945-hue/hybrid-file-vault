"""Hệ thống ngoại lệ tùy chỉnh cho các thao tác lõi mật mã Hybrid File Vault."""


class VaultError(Exception):
    """Lớp ngoại lệ cơ sở cho mọi lỗi của Hybrid File Vault."""


class InvalidPasswordError(VaultError):
    """Ném ra khi mật khẩu khóa riêng bị để trống hoặc không đúng."""


class WrongKeyError(VaultError):
    """Ném ra khi khóa RSA không hợp lệ, sai loại hoặc không khớp người nhận."""


class InvalidSignatureError(VaultError):
    """Ném ra khi xác thực chữ ký số RSA-PSS thất bại."""


class IntegrityError(VaultError):
    """Ném ra khi xác thực thẻ toàn vẹn AES-256-GCM hoặc AAD thất bại."""


class MalformedVaultError(VaultError):
    """Ném ra khi gói dữ liệu .vault sai cấu trúc, thiếu trường hoặc không được hỗ trợ."""
