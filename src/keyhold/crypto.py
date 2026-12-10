"""Encryption at rest and master-key custody (passphrase PBKDF2 + OS keyring)."""

from __future__ import annotations

import base64
import json
import os
from typing import Any, Protocol

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from keyhold.exceptions import AuthenticationError, KeyringUnavailableError

DEFAULT_PBKDF2_ITERATIONS = 600_000
MIN_PBKDF2_ITERATIONS = 10_000
SALT_BYTES = 16
KEYRING_SERVICE = "keyhold"
_DEK_CHECK_PLAINTEXT = b"keyhold:v1:dek-verified"


class KeyringBackend(Protocol):
    """Minimal protocol matching python-keyring and custom test/embedded backends."""

    def get_password(self, service: str, username: str) -> str | None: ...

    def set_password(self, service: str, username: str, password: str) -> None: ...


class MemoryKeyringBackend:
    """In-memory keyring backend for tests and embedded single-process runtimes."""

    def __init__(self) -> None:
        self._store: dict[tuple[str, str], str] = {}

    def get_password(self, service: str, username: str) -> str | None:
        return self._store.get((service, username))

    def set_password(self, service: str, username: str, password: str) -> None:
        self._store[(service, username)] = password


class SystemKeyringBackend:
    """Adapter around the optional `keyring` package for OS keychain storage."""

    def __init__(self) -> None:
        try:
            import keyring
        except ImportError as exc:
            raise KeyringUnavailableError(
                "OS keyring requires the optional 'keyring' package. "
                "Install with 'pip install keyhold[keyring]' or use passphrase custody."
            ) from exc

        backend = keyring.get_keyring()
        priority = getattr(backend, "priority", 0)
        if priority < 0 or "fail" in type(backend).__module__.lower():
            raise KeyringUnavailableError(
                "No usable OS keyring backend is active in this environment. "
                "Initialize with a passphrase instead."
            )
        self._keyring = keyring

    def get_password(self, service: str, username: str) -> str | None:
        value = self._keyring.get_password(service, username)
        if value is None:
            return None
        return str(value)

    def set_password(self, service: str, username: str, password: str) -> None:
        self._keyring.set_password(service, username, password)


def derive_kek(
    passphrase: str,
    salt: bytes,
    *,
    iterations: int = DEFAULT_PBKDF2_ITERATIONS,
) -> bytes:
    """Derive a URL-safe base64 Fernet key-encryption key from a passphrase."""
    if not passphrase:
        raise ValueError("Passphrase must not be empty")
    if iterations < MIN_PBKDF2_ITERATIONS:
        raise ValueError(f"PBKDF2 iterations must be at least {MIN_PBKDF2_ITERATIONS}")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    return base64.urlsafe_b64encode(kdf.derive(passphrase.encode("utf-8")))


def create_passphrase_header(
    passphrase: str,
    *,
    iterations: int = DEFAULT_PBKDF2_ITERATIONS,
) -> tuple[bytes, dict[str, Any]]:
    """Generate a fresh random DEK and wrap it under a passphrase-derived KEK."""
    dek = Fernet.generate_key()
    salt = os.urandom(SALT_BYTES)
    kek = derive_kek(passphrase, salt, iterations=iterations)
    wrapped_dek = Fernet(kek).encrypt(dek).decode("ascii")
    header = {
        "key_source": "passphrase",
        "kdf": "pbkdf2-hmac-sha256",
        "salt": base64.b64encode(salt).decode("ascii"),
        "iterations": iterations,
        "wrapped_dek": wrapped_dek,
    }
    return dek, header


def unlock_passphrase_header(header: dict[str, Any], passphrase: str) -> bytes:
    """Unwrap the vault DEK using a passphrase, raising AuthenticationError on failure."""
    if not passphrase:
        raise AuthenticationError("Passphrase is required to unlock this vault")
    try:
        salt = base64.b64decode(header["salt"])
        iterations = int(header["iterations"])
        wrapped_dek = str(header["wrapped_dek"]).encode("ascii")
        kek = derive_kek(passphrase, salt, iterations=iterations)
        dek = Fernet(kek).decrypt(wrapped_dek)
        Fernet(dek)
        return dek
    except (InvalidToken, KeyError, TypeError, ValueError) as exc:
        raise AuthenticationError("Invalid passphrase or corrupted vault header") from exc


def create_keyring_header(
    account: str,
    backend: KeyringBackend,
    *,
    service: str = KEYRING_SERVICE,
) -> tuple[bytes, dict[str, Any]]:
    """Generate a fresh random DEK, store it in a keyring backend, and return header."""
    dek = Fernet.generate_key()
    backend.set_password(service, account, dek.decode("ascii"))
    dek_check = Fernet(dek).encrypt(_DEK_CHECK_PLAINTEXT).decode("ascii")
    header = {
        "key_source": "keyring",
        "keyring_service": service,
        "keyring_account": account,
        "dek_check": dek_check,
    }
    return dek, header


def unlock_keyring_header(header: dict[str, Any], backend: KeyringBackend) -> bytes:
    """Load and verify the vault DEK from a keyring backend."""
    try:
        service = str(header["keyring_service"])
        account = str(header["keyring_account"])
        dek_check = str(header["dek_check"]).encode("ascii")
    except (KeyError, TypeError, ValueError) as exc:
        raise AuthenticationError("Corrupted keyring vault header") from exc

    stored = backend.get_password(service, account)
    if not stored:
        raise AuthenticationError(
            f"No vault key found in keyring for service='{service}', account='{account}'"
        )

    try:
        dek = stored.encode("ascii")
        verified = Fernet(dek).decrypt(dek_check)
    except (InvalidToken, ValueError, UnicodeEncodeError) as exc:
        raise AuthenticationError("Keyring key failed vault verification") from exc

    if verified != _DEK_CHECK_PLAINTEXT:
        raise AuthenticationError("Keyring key verification payload mismatch")
    return dek


def encrypt_secret(dek: bytes, key_id: str, secret: str) -> str:
    """Encrypt a secret bound to its key_id to prevent cross-key ciphertext swapping."""
    envelope = json.dumps(
        {"k": key_id, "v": secret},
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return Fernet(dek).encrypt(envelope).decode("ascii")


def decrypt_secret(dek: bytes, key_id: str, token: str) -> str:
    """Decrypt a secret and verify its bound key_id."""
    try:
        raw = Fernet(dek).decrypt(token.encode("ascii"))
        envelope = json.loads(raw.decode("utf-8"))
    except (InvalidToken, ValueError, UnicodeDecodeError, UnicodeEncodeError) as exc:
        raise AuthenticationError(f"Ciphertext authentication failed for key '{key_id}'") from exc

    if not isinstance(envelope, dict) or envelope.get("k") != key_id:
        raise AuthenticationError(f"Key ID mismatch while decrypting '{key_id}'")
    value = envelope.get("v")
    if not isinstance(value, str):
        raise AuthenticationError(f"Malformed secret payload for key '{key_id}'")
    return value


def seal_json(dek: bytes, domain: str, payload: dict[str, Any]) -> str:
    """Create an authenticated Fernet token over canonical JSON metadata."""
    body = json.dumps(
        {"domain": domain, "payload": payload},
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return Fernet(dek).encrypt(body).decode("ascii")


def open_sealed_json(dek: bytes, domain: str, token: str) -> dict[str, Any]:
    """Verify and unpack a Fernet-sealed JSON structure."""
    try:
        raw = Fernet(dek).decrypt(token.encode("ascii"))
        wrapper = json.loads(raw.decode("utf-8"))
    except (InvalidToken, ValueError, UnicodeDecodeError, UnicodeEncodeError) as exc:
        raise AuthenticationError(f"Integrity verification failed for {domain}") from exc

    if not isinstance(wrapper, dict) or wrapper.get("domain") != domain:
        raise AuthenticationError(f"Domain mismatch while verifying {domain}")
    payload = wrapper.get("payload")
    if not isinstance(payload, dict):
        raise AuthenticationError(f"Malformed sealed payload for {domain}")
    return payload
