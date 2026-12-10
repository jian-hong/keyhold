"""Exceptions raised by keyhold."""

from __future__ import annotations


class KeyholdError(Exception):
    """Base exception for all keyhold errors."""


class VaultExistsError(KeyholdError):
    """Raised when initializing a vault in a directory that already holds one."""


class VaultNotFoundError(KeyholdError):
    """Raised when opening a vault directory that has not been initialized."""


class AuthenticationError(KeyholdError):
    """Raised when vault unlock or authenticated decryption fails."""


class KeyringUnavailableError(KeyholdError):
    """Raised when OS keyring custody is requested without an active keyring backend."""


class KeyNotFoundError(KeyholdError):
    """Raised when a requested key ID does not exist in the vault."""


class ReleaseDeniedError(KeyholdError):
    """Raised when the leave-machine gate denies releasing a key."""

    def __init__(self, key_id: str, destination: str, reason: str) -> None:
        self.key_id = key_id
        self.destination = destination
        self.reason = reason
        super().__init__(f"Release denied for key '{key_id}' to '{destination}': {reason}")


class AuditIntegrityError(KeyholdError):
    """Raised when the append-only audit log fails hash-chain verification."""


class PolicyYamlError(KeyholdError):
    """Raised when a YAML policy document is invalid or incompatible."""
