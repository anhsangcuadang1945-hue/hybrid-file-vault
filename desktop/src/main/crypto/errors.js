'use strict';

/**
 * Hệ thống ngoại lệ tùy chỉnh cho lõi mật mã Desktop Hybrid File Vault.
 * Khớp tên lớp và cấu trúc kế thừa 100% với Python core/exceptions.py.
 */

class VaultError extends Error {
  constructor(message) {
    super(message);
    this.name = 'VaultError';
  }
}

class InvalidPasswordError extends VaultError {
  constructor(message) {
    super(message);
    this.name = 'InvalidPasswordError';
  }
}

class WrongKeyError extends VaultError {
  constructor(message) {
    super(message);
    this.name = 'WrongKeyError';
  }
}

class InvalidSignatureError extends VaultError {
  constructor(message) {
    super(message);
    this.name = 'InvalidSignatureError';
  }
}

class IntegrityError extends VaultError {
  constructor(message) {
    super(message);
    this.name = 'IntegrityError';
  }
}

class MalformedVaultError extends VaultError {
  constructor(message) {
    super(message);
    this.name = 'MalformedVaultError';
  }
}

module.exports = {
  VaultError,
  InvalidPasswordError,
  WrongKeyError,
  InvalidSignatureError,
  IntegrityError,
  MalformedVaultError,
};
