"""Local key custody vault with leave-machine gate and tamper-evident audit log."""

from __future__ import annotations

import getpass
import json
import os
import re
import tempfile
import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from keyhold.audit import AuditEntry, AuditLog
from keyhold.crypto import (
    DEFAULT_PBKDF2_ITERATIONS,
    KeyringBackend,
    SystemKeyringBackend,
    create_keyring_header,
    create_passphrase_header,
    decrypt_secret,
    encrypt_secret,
    open_sealed_json,
    seal_json,
    unlock_keyring_header,
    unlock_passphrase_header,
)
from keyhold.exceptions import (
    AuthenticationError,
    KeyNotFoundError,
    ReleaseDeniedError,
    VaultExistsError,
    VaultNotFoundError,
)
from keyhold.policy import Policy, PolicyDecision

_KEY_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
VAULT_FILENAME = "vault.json"
POLICY_FILENAME = "policy.json"
AUDIT_FILENAME = "audit.jsonl"


def default_vault_dir() -> Path:
    """Resolve default vault location from KEYHOLD_DIR or ~/.keyhold."""
    env_dir = os.environ.get("KEYHOLD_DIR")
    if env_dir:
        return Path(env_dir).expanduser()
    return Path.home() / ".keyhold"


def default_actor() -> str:
    """Best-effort local OS username for audit attribution."""
    try:
        user = getpass.getuser()
        return user if user else "local"
    except Exception:
        return "local"


def validate_key_id(key_id: str) -> str:
    """Validate a key identifier."""
    if not isinstance(key_id, str):
        raise ValueError("key_id must be a string")
    cleaned = key_id.strip()
    if not _KEY_ID_RE.match(cleaned) or ".." in cleaned:
        raise ValueError(
            "key_id must be 1-128 chars matching [A-Za-z0-9._/-] "
            "and start with an alphanumeric character"
        )
    return cleaned


def _utc_now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        if os.name == "posix":
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def _read_json_file(path: Path, label: str) -> dict[str, Any]:
    if not path.exists():
        raise VaultNotFoundError(f"No {label} found at '{path}'. Run 'keyhold init' first.")
    try:
        with path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
    except json.JSONDecodeError as exc:
        raise AuthenticationError(f"Corrupted {label} JSON at '{path}'") from exc
    if not isinstance(data, dict):
        raise AuthenticationError(f"Malformed {label} root object at '{path}'")
    return data


@dataclass(frozen=True)
class KeyMetadata:
    """Non-secret metadata describing a key in custody."""

    key_id: str
    created_at: str
    updated_at: str
    description: str
    allow_destinations: tuple[str, ...]
    deny_destinations: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "key_id": self.key_id,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "description": self.description,
            "allow_destinations": list(self.allow_destinations),
            "deny_destinations": list(self.deny_destinations),
        }


class Vault:
    """Unlocked local keyhold vault instance.

    Designed for both CLI operators and Python integrations such as routevault.
    """

    def __init__(
        self,
        vault_dir: Path,
        *,
        dek: bytes,
        vault_data: dict[str, Any],
        policy: Policy,
        audit_log: AuditLog,
    ) -> None:
        self.vault_dir = vault_dir
        self._dek = dek
        self._vault_data = vault_data
        self._policy = policy
        self._audit = audit_log

    @classmethod
    def init(
        cls,
        vault_dir: str | Path | None = None,
        *,
        passphrase: str | None = None,
        use_keyring: bool = False,
        keyring_backend: KeyringBackend | None = None,
        iterations: int = DEFAULT_PBKDF2_ITERATIONS,
        actor: str | None = None,
        force: bool = False,
    ) -> Vault:
        """Create and initialize a new encrypted vault directory."""
        target = Path(vault_dir).expanduser() if vault_dir is not None else default_vault_dir()
        vault_file = target / VAULT_FILENAME
        policy_file = target / POLICY_FILENAME
        audit_file = target / AUDIT_FILENAME

        if vault_file.exists() and not force:
            raise VaultExistsError(f"Vault already exists at '{target}'")

        if use_keyring and passphrase:
            raise ValueError("Specify either passphrase or use_keyring=True, not both")
        if not use_keyring and not passphrase:
            raise ValueError("Passphrase is required unless use_keyring=True")

        target.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            target.chmod(0o700)

        vault_id = str(uuid.uuid4())
        if use_keyring:
            backend = keyring_backend if keyring_backend is not None else SystemKeyringBackend()
            dek, header = create_keyring_header(vault_id, backend)
        else:
            assert passphrase is not None
            dek, header = create_passphrase_header(passphrase, iterations=iterations)

        if force:
            audit_file.unlink(missing_ok=True)

        policy = Policy()
        policy_dict = policy.to_dict()
        vault_data: dict[str, Any] = {
            "version": 1,
            "vault_id": vault_id,
            "created_at": _utc_now(),
            "header": header,
            "keys": {},
            "policy_seal": seal_json(dek, "policy", policy_dict),
        }

        _atomic_write_json(policy_file, policy_dict)
        _atomic_write_json(vault_file, vault_data)

        audit_log = AuditLog(audit_file)
        who = actor or default_actor()
        custody = "keyring" if use_keyring else "passphrase"
        audit_log.append(
            who=who,
            action="init",
            key_id="-",
            destination="local",
            decision="allow",
            reason=f"initialized vault ({custody} custody)",
        )
        return cls(
            target,
            dek=dek,
            vault_data=vault_data,
            policy=policy,
            audit_log=audit_log,
        )

    @classmethod
    def open(
        cls,
        vault_dir: str | Path | None = None,
        *,
        passphrase: str | None = None,
        keyring_backend: KeyringBackend | None = None,
    ) -> Vault:
        """Unlock an existing vault and verify policy and audit integrity."""
        target = Path(vault_dir).expanduser() if vault_dir is not None else default_vault_dir()
        vault_data = _read_json_file(target / VAULT_FILENAME, "vault")
        if vault_data.get("version") != 1:
            raise AuthenticationError("Unsupported vault format version")

        header = vault_data.get("header")
        if not isinstance(header, dict):
            raise AuthenticationError("Missing vault key header")

        source = header.get("key_source")
        if source == "passphrase":
            dek = unlock_passphrase_header(header, passphrase or "")
        elif source == "keyring":
            backend = keyring_backend if keyring_backend is not None else SystemKeyringBackend()
            dek = unlock_keyring_header(header, backend)
        else:
            raise AuthenticationError(f"Unknown vault key_source '{source}'")

        seal = vault_data.get("policy_seal")
        if not isinstance(seal, str):
            raise AuthenticationError("Missing authenticated policy seal")
        sealed_policy_dict = open_sealed_json(dek, "policy", seal)

        disk_policy_dict = _read_json_file(target / POLICY_FILENAME, "policy")
        if disk_policy_dict != sealed_policy_dict:
            raise AuthenticationError(
                "Policy file does not match vault's authenticated policy seal"
            )

        try:
            policy = Policy.from_dict(sealed_policy_dict)
        except ValueError as exc:
            raise AuthenticationError("Invalid sealed policy configuration") from exc

        audit_log = AuditLog(target / AUDIT_FILENAME)
        audit_log.verify()

        return cls(
            target,
            dek=dek,
            vault_data=vault_data,
            policy=policy,
            audit_log=audit_log,
        )

    @classmethod
    def key_source(cls, vault_dir: str | Path | None = None) -> str:
        """Inspect whether a vault uses 'passphrase' or 'keyring' custody without unlocking."""
        target = Path(vault_dir).expanduser() if vault_dir is not None else default_vault_dir()
        vault_data = _read_json_file(target / VAULT_FILENAME, "vault")
        header = vault_data.get("header")
        if not isinstance(header, dict) or header.get("key_source") not in (
            "passphrase",
            "keyring",
        ):
            raise AuthenticationError("Malformed vault header")
        return str(header["key_source"])

    @classmethod
    def list_metadata(cls, vault_dir: str | Path | None = None) -> list[KeyMetadata]:
        """List non-secret key metadata without decrypting secret values."""
        target = Path(vault_dir).expanduser() if vault_dir is not None else default_vault_dir()
        vault_data = _read_json_file(target / VAULT_FILENAME, "vault")
        policy_dict = _read_json_file(target / POLICY_FILENAME, "policy")
        policy = Policy.from_dict(policy_dict)
        keys_table = vault_data.get("keys", {})
        if not isinstance(keys_table, dict):
            raise AuthenticationError("Malformed keys table in vault")
        return _build_metadata_list(keys_table, policy)

    @classmethod
    def read_audit(
        cls,
        vault_dir: str | Path | None = None,
        *,
        key_id: str | None = None,
        decision: str | None = None,
        who: str | None = None,
        action: str | None = None,
        limit: int | None = None,
        verify: bool = True,
    ) -> list[AuditEntry]:
        """Read and verify the vault audit log without unlocking secret material."""
        target = Path(vault_dir).expanduser() if vault_dir is not None else default_vault_dir()
        if not (target / VAULT_FILENAME).exists():
            raise VaultNotFoundError(f"No vault found at '{target}'. Run 'keyhold init' first.")
        log = AuditLog(target / AUDIT_FILENAME)
        return log.query(
            key_id=key_id,
            decision=decision,
            who=who,
            action=action,
            limit=limit,
            verify=verify,
        )

    def _persist(self) -> None:
        policy_dict = self._policy.to_dict()
        self._vault_data["policy_seal"] = seal_json(self._dek, "policy", policy_dict)
        _atomic_write_json(self.vault_dir / POLICY_FILENAME, policy_dict)
        _atomic_write_json(self.vault_dir / VAULT_FILENAME, self._vault_data)

    def put(
        self,
        key_id: str,
        secret: str,
        *,
        allow_destinations: Iterable[str] | None = None,
        description: str = "",
        actor: str | None = None,
    ) -> KeyMetadata:
        """Encrypt and store `secret` under `key_id`, optionally allowing destinations."""
        clean_id = validate_key_id(key_id)
        if not isinstance(secret, str) or not secret:
            raise ValueError("secret must be a non-empty string")

        allowed_added: list[str] = []
        if allow_destinations is not None:
            for dest in allow_destinations:
                allowed_added.append(self._policy.allow(clean_id, dest))

        now = _utc_now()
        keys_table: dict[str, Any] = self._vault_data.setdefault("keys", {})
        existing = keys_table.get(clean_id)
        created_at = str(existing["created_at"]) if isinstance(existing, dict) else now
        effective_desc = (
            description
            if description
            else (str(existing.get("description", "")) if isinstance(existing, dict) else "")
        )

        keys_table[clean_id] = {
            "created_at": created_at,
            "updated_at": now,
            "description": effective_desc,
            "ciphertext": encrypt_secret(self._dek, clean_id, secret),
        }
        self._persist()

        who = actor or default_actor()
        reason = (
            f"stored secret; allowed: {', '.join(sorted(set(allowed_added)))}"
            if allowed_added
            else "stored secret"
        )
        self._audit.append(
            who=who,
            action="put",
            key_id=clean_id,
            destination="local",
            decision="allow",
            reason=reason,
        )
        return KeyMetadata(
            key_id=clean_id,
            created_at=created_at,
            updated_at=now,
            description=effective_desc,
            allow_destinations=self._policy.allowed_for(clean_id),
            deny_destinations=self._policy.denied_for(clean_id),
        )

    def get(self, key_id: str, *, actor: str | None = None) -> str:
        """Decrypt and return `key_id` for local operator use (recorded in audit log)."""
        clean_id = validate_key_id(key_id)
        who = actor or default_actor()
        keys_table: dict[str, Any] = self._vault_data.get("keys", {})
        record = keys_table.get(clean_id)
        if not isinstance(record, dict):
            self._audit.append(
                who=who,
                action="get",
                key_id=clean_id,
                destination="local",
                decision="deny",
                reason="key not found",
            )
            raise KeyNotFoundError(f"Key '{clean_id}' not found in vault")

        secret = decrypt_secret(self._dek, clean_id, str(record["ciphertext"]))
        self._audit.append(
            who=who,
            action="get",
            key_id=clean_id,
            destination="local",
            decision="allow",
            reason="local operator retrieval",
        )
        return secret

    def evaluate_release(
        self,
        key_id: str,
        *,
        destination: str,
        purpose: str,
    ) -> PolicyDecision:
        """Evaluate the leave-machine gate without decrypting or logging."""
        clean_id = validate_key_id(key_id)
        return self._policy.evaluate(clean_id, destination, purpose)

    def release(
        self,
        key_id: str,
        *,
        destination: str,
        purpose: str,
        actor: str | None = None,
    ) -> str:
        """Request key release through the leave-machine gate.

        Evaluates policy before touching ciphertext. Every attempt (allow or deny)
        is recorded in the append-only audit log.
        """
        clean_id = validate_key_id(key_id)
        who = actor or default_actor()
        clean_purpose = purpose.strip() if isinstance(purpose, str) else ""

        keys_table: dict[str, Any] = self._vault_data.get("keys", {})
        record = keys_table.get(clean_id)
        if not isinstance(record, dict):
            dest_label = destination.strip().lower() if isinstance(destination, str) else ""
            self._audit.append(
                who=who,
                action="release",
                key_id=clean_id,
                destination=dest_label or "invalid",
                purpose=clean_purpose,
                decision="deny",
                reason="key not found",
            )
            raise KeyNotFoundError(f"Key '{clean_id}' not found in vault")

        verdict = self._policy.evaluate(clean_id, destination, purpose)
        if not verdict.allowed:
            self._audit.append(
                who=who,
                action="release",
                key_id=clean_id,
                destination=verdict.destination or "invalid",
                purpose=clean_purpose,
                decision="deny",
                reason=verdict.reason,
            )
            raise ReleaseDeniedError(clean_id, verdict.destination, verdict.reason)

        secret = decrypt_secret(self._dek, clean_id, str(record["ciphertext"]))
        self._audit.append(
            who=who,
            action="release",
            key_id=clean_id,
            destination=verdict.destination,
            purpose=clean_purpose,
            decision="allow",
            reason=verdict.reason,
        )
        return secret

    def delete(self, key_id: str, *, actor: str | None = None) -> None:
        """Remove a key and its per-key policy from the vault."""
        clean_id = validate_key_id(key_id)
        who = actor or default_actor()
        keys_table: dict[str, Any] = self._vault_data.get("keys", {})
        if clean_id not in keys_table:
            raise KeyNotFoundError(f"Key '{clean_id}' not found in vault")

        del keys_table[clean_id]
        self._policy.remove_key(clean_id)
        self._persist()
        self._audit.append(
            who=who,
            action="delete",
            key_id=clean_id,
            destination="local",
            decision="allow",
            reason="deleted key",
        )

    def allow_destination(
        self,
        key_id: str,
        destination: str,
        *,
        actor: str | None = None,
    ) -> str:
        """Add `destination` to `key_id`'s leave-machine allowlist."""
        clean_id = validate_key_id(key_id)
        if clean_id not in self._vault_data.get("keys", {}):
            raise KeyNotFoundError(f"Key '{clean_id}' not found in vault")
        norm = self._policy.allow(clean_id, destination)
        self._persist()
        self._audit.append(
            who=actor or default_actor(),
            action="policy",
            key_id=clean_id,
            destination=norm,
            decision="allow",
            reason=f"added '{norm}' to allowlist",
        )
        return norm

    def revoke_destination(
        self,
        key_id: str,
        destination: str,
        *,
        actor: str | None = None,
    ) -> bool:
        """Remove `destination` from `key_id`'s leave-machine allowlist."""
        clean_id = validate_key_id(key_id)
        if clean_id not in self._vault_data.get("keys", {}):
            raise KeyNotFoundError(f"Key '{clean_id}' not found in vault")
        removed = self._policy.revoke(clean_id, destination)
        self._persist()
        norm = destination.strip().lower().rstrip(".")
        self._audit.append(
            who=actor or default_actor(),
            action="policy",
            key_id=clean_id,
            destination=norm,
            decision="allow",
            reason=f"revoked '{norm}' from allowlist",
        )
        return removed

    def deny_destination(
        self,
        key_id: str,
        destination: str,
        *,
        actor: str | None = None,
    ) -> str:
        """Explicitly block `key_id` from releasing to `destination`."""
        clean_id = validate_key_id(key_id)
        if clean_id not in self._vault_data.get("keys", {}):
            raise KeyNotFoundError(f"Key '{clean_id}' not found in vault")
        norm = self._policy.deny(clean_id, destination)
        self._persist()
        self._audit.append(
            who=actor or default_actor(),
            action="policy",
            key_id=clean_id,
            destination=norm,
            decision="allow",
            reason=f"added '{norm}' to explicit denylist",
        )
        return norm

    def list_keys(self) -> list[KeyMetadata]:
        """List metadata for all keys stored in this vault."""
        keys_table = self._vault_data.get("keys", {})
        return _build_metadata_list(keys_table, self._policy)

    def policy_snapshot(self) -> dict[str, Any]:
        """Return a copy of the active policy configuration."""
        return self._policy.to_dict()

    def replace_policy(
        self,
        policy: Policy,
        *,
        actor: str | None = None,
        reason: str = "policy replaced",
    ) -> None:
        """Replace the active leave-machine policy and re-seal it on disk."""
        self._policy = policy
        self._persist()
        self._audit.append(
            who=actor or default_actor(),
            action="policy",
            key_id="-",
            destination="local",
            decision="allow",
            reason=reason,
        )

    def apply_policy_yaml(
        self,
        path: str | Path,
        *,
        actor: str | None = None,
        replace: bool = False,
    ) -> None:
        """Load and apply a declarative YAML policy document.

        By default this **merges** overlay rules into the active policy (union of
        allow/deny lists). Pass ``replace=True`` to discard existing rules not present
        in the YAML file.
        """
        from keyhold.policy_yaml import load_policy_yaml, merge_policy_documents

        resolved = Path(path).expanduser()
        overlay = load_policy_yaml(resolved)
        if replace:
            self.replace_policy(
                overlay,
                actor=actor,
                reason=f"replaced leave-machine policy from '{resolved}'",
            )
            return

        merged_dict = merge_policy_documents(self._policy.to_dict(), overlay.to_dict())
        self.replace_policy(
            Policy.from_dict(merged_dict),
            actor=actor,
            reason=f"merged YAML policy from '{resolved}'",
        )

    def policy_keys_only_in_current(self, incoming: Policy) -> tuple[str, ...]:
        """Per-key policy IDs present now but absent from ``incoming`` (replace risk)."""
        current_keys = set(self._policy.to_dict().get("keys", {}))
        incoming_keys = set(incoming.to_dict().get("keys", {}))
        return tuple(sorted(current_keys - incoming_keys))

    def export_policy_yaml(self, path: str | Path) -> None:
        """Export the active policy document to YAML."""
        from keyhold.policy_yaml import dump_policy_yaml

        dump_policy_yaml(self._policy, Path(path).expanduser())

    def audit(
        self,
        *,
        key_id: str | None = None,
        decision: str | None = None,
        who: str | None = None,
        action: str | None = None,
        limit: int | None = None,
        verify: bool = True,
    ) -> list[AuditEntry]:
        """Query and verify the vault's append-only audit log."""
        return self._audit.query(
            key_id=key_id,
            decision=decision,
            who=who,
            action=action,
            limit=limit,
            verify=verify,
        )


def _build_metadata_list(
    keys_table: dict[str, Any],
    policy: Policy,
) -> list[KeyMetadata]:
    items: list[KeyMetadata] = []
    for key_id in sorted(keys_table):
        record = keys_table[key_id]
        if not isinstance(record, dict):
            continue
        items.append(
            KeyMetadata(
                key_id=key_id,
                created_at=str(record.get("created_at", "")),
                updated_at=str(record.get("updated_at", "")),
                description=str(record.get("description", "")),
                allow_destinations=policy.allowed_for(key_id),
                deny_destinations=policy.denied_for(key_id),
            )
        )
    return items
