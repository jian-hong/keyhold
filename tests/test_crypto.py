"""Unit tests for keyhold encryption and master-key custody."""

from __future__ import annotations

import sys

import pytest
from cryptography.fernet import Fernet

from keyhold.crypto import (
    MIN_PBKDF2_ITERATIONS,
    MemoryKeyringBackend,
    SystemKeyringBackend,
    create_keyring_header,
    create_passphrase_header,
    decrypt_secret,
    derive_kek,
    encrypt_secret,
    open_sealed_json,
    seal_json,
    unlock_keyring_header,
    unlock_passphrase_header,
)
from keyhold.exceptions import AuthenticationError, KeyringUnavailableError


def test_passphrase_header_roundtrip_default_iterations() -> None:
    dek, header = create_passphrase_header("correct-horse-battery-staple")
    assert header["key_source"] == "passphrase"
    recovered = unlock_passphrase_header(header, "correct-horse-battery-staple")
    assert recovered == dek


def test_wrong_passphrase_raises_authentication_error() -> None:
    _, header = create_passphrase_header(
        "right-passphrase",
        iterations=MIN_PBKDF2_ITERATIONS,
    )
    with pytest.raises(AuthenticationError):
        unlock_passphrase_header(header, "wrong-passphrase")


def test_derive_kek_rejects_weak_inputs() -> None:
    with pytest.raises(ValueError, match="empty"):
        derive_kek("", b"0" * 16, iterations=MIN_PBKDF2_ITERATIONS)

    with pytest.raises(ValueError, match="iterations"):
        derive_kek("valid-passphrase", b"0" * 16, iterations=100)


def test_keyring_header_roundtrip() -> None:
    backend = MemoryKeyringBackend()
    dek, header = create_keyring_header("vault-acct-1", backend)
    assert header["key_source"] == "keyring"
    recovered = unlock_keyring_header(header, backend)
    assert recovered == dek


def test_keyring_missing_or_tampered_secret_fails() -> None:
    empty_backend = MemoryKeyringBackend()
    _, header = create_keyring_header("vault-acct-2", MemoryKeyringBackend())
    with pytest.raises(AuthenticationError, match="No vault key found"):
        unlock_keyring_header(header, empty_backend)

    tampered_backend = MemoryKeyringBackend()
    tampered_backend.set_password(
        header["keyring_service"],
        header["keyring_account"],
        Fernet.generate_key().decode("ascii"),
    )
    with pytest.raises(AuthenticationError, match="failed vault verification"):
        unlock_keyring_header(header, tampered_backend)


def test_system_keyring_unavailable_without_package(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "keyring", None)
    with pytest.raises(KeyringUnavailableError):
        SystemKeyringBackend()


def test_secret_encrypt_decrypt_roundtrip_unicode() -> None:
    dek = Fernet.generate_key()
    value = "token-value-with-unicode-cafe-2026"
    ciphertext = encrypt_secret(dek, "service/api", value)
    assert value not in ciphertext
    assert decrypt_secret(dek, "service/api", ciphertext) == value


def test_secret_cross_key_substitution_detected() -> None:
    dek = Fernet.generate_key()
    token_for_alpha = encrypt_secret(dek, "alpha", "alpha-secret-payload")
    with pytest.raises(AuthenticationError, match="Key ID mismatch"):
        decrypt_secret(dek, "beta", token_for_alpha)


def test_seal_and_open_json_domain_separation() -> None:
    dek = Fernet.generate_key()
    sealed = seal_json(dek, "policy", {"version": 1})
    assert open_sealed_json(dek, "policy", sealed) == {"version": 1}
    with pytest.raises(AuthenticationError, match="Domain mismatch"):
        open_sealed_json(dek, "other-domain", sealed)
