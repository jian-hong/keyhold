"""Integration tests for the Vault Python API (routevault integration contract)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from keyhold import (
    AuthenticationError,
    KeyNotFoundError,
    MemoryKeyringBackend,
    ReleaseDeniedError,
    Vault,
    VaultExistsError,
    VaultNotFoundError,
)
from keyhold.crypto import MIN_PBKDF2_ITERATIONS


def test_routevault_library_lifecycle(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    vault = Vault.init(
        vault_dir,
        passphrase="test-vault-passphrase",
        iterations=MIN_PBKDF2_ITERATIONS,
        actor="admin",
    )
    vault.put(
        "openai",
        "kh_test_openai_credential_01",
        allow_destinations=["api.openai.com"],
        description="Primary OpenAI credential",
        actor="admin",
    )

    reopened = Vault.open(vault_dir, passphrase="test-vault-passphrase")
    released = reopened.release(
        "openai",
        destination="api.openai.com",
        purpose="routevault chat completions",
        actor="routevault",
    )
    assert released == "kh_test_openai_credential_01"

    with pytest.raises(ReleaseDeniedError) as exc_info:
        reopened.release(
            "openai",
            destination="untrusted.example.org",
            purpose="plugin telemetry",
            actor="third-party-plugin",
        )
    assert exc_info.value.key_id == "openai"
    assert exc_info.value.destination == "untrusted.example.org"

    entries = reopened.audit()
    decisions = [(e.who, e.action, e.key_id, e.destination, e.decision) for e in entries]
    assert decisions == [
        ("admin", "init", "-", "local", "allow"),
        ("admin", "put", "openai", "local", "allow"),
        ("routevault", "release", "openai", "api.openai.com", "allow"),
        ("third-party-plugin", "release", "openai", "untrusted.example.org", "deny"),
    ]


def test_keyring_custody_vault_lifecycle(tmp_path: Path) -> None:
    keyring = MemoryKeyringBackend()
    vault_dir = tmp_path / "kr-vault"
    vault = Vault.init(vault_dir, use_keyring=True, keyring_backend=keyring)
    assert Vault.key_source(vault_dir) == "keyring"

    vault.put(
        "anthropic",
        "kh_test_anthropic_credential_02",
        allow_destinations=["api.anthropic.com"],
    )
    reopened = Vault.open(vault_dir, keyring_backend=keyring)
    assert reopened.get("anthropic", actor="local-dev") == "kh_test_anthropic_credential_02"


def test_plaintext_secret_never_stored_on_disk(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    raw_secret = "SUPER_SENSITIVE_CREDENTIAL_DO_NOT_LEAK_9912"
    vault = Vault.init(
        vault_dir,
        passphrase="vault-pass",
        iterations=MIN_PBKDF2_ITERATIONS,
    )
    vault.put("db-prod", raw_secret, allow_destinations=["db.internal"])
    vault.release("db-prod", destination="db.internal", purpose="migration")

    for file_path in vault_dir.iterdir():
        disk_text = file_path.read_text(encoding="utf-8")
        assert raw_secret not in disk_text, f"Secret leaked into {file_path.name}"


def test_tampering_with_policy_json_on_disk_detected(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    vault = Vault.init(
        vault_dir,
        passphrase="vault-pass",
        iterations=MIN_PBKDF2_ITERATIONS,
    )
    vault.put("openai", "kh_test_value")

    policy_file = vault_dir / "policy.json"
    tampered = json.loads(policy_file.read_text(encoding="utf-8"))
    tampered["keys"] = {
        "openai": {"allow_destinations": ["evil.example.com"], "deny_destinations": []}
    }
    policy_file.write_text(json.dumps(tampered), encoding="utf-8")

    with pytest.raises(AuthenticationError, match="authenticated policy seal"):
        Vault.open(vault_dir, passphrase="vault-pass")


def test_missing_key_logs_deny_and_raises_key_not_found(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    vault = Vault.init(
        vault_dir,
        passphrase="vault-pass",
        iterations=MIN_PBKDF2_ITERATIONS,
    )
    with pytest.raises(KeyNotFoundError):
        vault.get("nonexistent", actor="cli")

    with pytest.raises(KeyNotFoundError):
        vault.release(
            "nonexistent",
            destination="api.openai.com",
            purpose="chat",
            actor="worker",
        )

    denies = vault.audit(decision="deny")
    assert len(denies) == 2
    assert all(e.reason == "key not found" for e in denies)


def test_delete_removes_key_and_policy(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    vault = Vault.init(
        vault_dir,
        passphrase="vault-pass",
        iterations=MIN_PBKDF2_ITERATIONS,
    )
    vault.put("temp-key", "value-1", allow_destinations=["api.example.com"])
    assert len(vault.list_keys()) == 1

    vault.delete("temp-key", actor="admin")
    assert vault.list_keys() == []
    assert vault.policy_snapshot()["keys"] == {}


def test_init_existing_vault_requires_force(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    Vault.init(vault_dir, passphrase="p1", iterations=MIN_PBKDF2_ITERATIONS)
    with pytest.raises(VaultExistsError):
        Vault.init(vault_dir, passphrase="p2", iterations=MIN_PBKDF2_ITERATIONS)

    reinitialized = Vault.init(
        vault_dir,
        passphrase="p2",
        iterations=MIN_PBKDF2_ITERATIONS,
        force=True,
    )
    assert reinitialized.list_keys() == []


def test_opening_missing_vault_raises_not_found(tmp_path: Path) -> None:
    with pytest.raises(VaultNotFoundError):
        Vault.open(tmp_path / "does-not-exist", passphrase="p1")
