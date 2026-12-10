"""keyhold: local key custody vault with a leave-machine gate and an audit log."""

from __future__ import annotations

from keyhold.audit import AuditEntry, AuditLog
from keyhold.crypto import KeyringBackend, MemoryKeyringBackend, SystemKeyringBackend
from keyhold.exceptions import (
    AuditIntegrityError,
    AuthenticationError,
    KeyholdError,
    KeyNotFoundError,
    KeyringUnavailableError,
    PolicyYamlError,
    ReleaseDeniedError,
    VaultExistsError,
    VaultNotFoundError,
)
from keyhold.policy import Policy, PolicyDecision, normalize_destination
from keyhold.vault import KeyMetadata, Vault, default_vault_dir

__version__ = "0.1.0"

__all__ = [
    "AuditEntry",
    "AuditIntegrityError",
    "AuditLog",
    "AuthenticationError",
    "KeyMetadata",
    "KeyNotFoundError",
    "KeyholdError",
    "KeyringBackend",
    "KeyringUnavailableError",
    "MemoryKeyringBackend",
    "Policy",
    "PolicyDecision",
    "PolicyYamlError",
    "ReleaseDeniedError",
    "SystemKeyringBackend",
    "Vault",
    "VaultExistsError",
    "VaultNotFoundError",
    "__version__",
    "default_vault_dir",
    "normalize_destination",
]
