"""Append-only, hash-chained JSONL audit log."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from keyhold.exceptions import AuditIntegrityError

GENESIS_HASH = "0" * 64
Decision = Literal["allow", "deny"]


def _compute_entry_hash(
    *,
    seq: int,
    timestamp: str,
    who: str,
    action: str,
    key_id: str,
    destination: str,
    purpose: str,
    decision: str,
    reason: str,
    prev_hash: str,
) -> str:
    canonical = json.dumps(
        {
            "action": action,
            "decision": decision,
            "destination": destination,
            "key_id": key_id,
            "prev_hash": prev_hash,
            "purpose": purpose,
            "reason": reason,
            "seq": seq,
            "timestamp": timestamp,
            "who": who,
        },
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


@dataclass(frozen=True)
class AuditEntry:
    """Single immutable record in the keyhold audit trail."""

    seq: int
    timestamp: str
    who: str
    action: str
    key_id: str
    destination: str
    purpose: str
    decision: Decision
    reason: str
    prev_hash: str
    entry_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "timestamp": self.timestamp,
            "who": self.who,
            "action": self.action,
            "key_id": self.key_id,
            "destination": self.destination,
            "purpose": self.purpose,
            "decision": self.decision,
            "reason": self.reason,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AuditEntry:
        try:
            decision = str(data["decision"])
            if decision not in ("allow", "deny"):
                raise AuditIntegrityError(f"Invalid audit decision '{decision}'")
            return cls(
                seq=int(data["seq"]),
                timestamp=str(data["timestamp"]),
                who=str(data["who"]),
                action=str(data["action"]),
                key_id=str(data["key_id"]),
                destination=str(data["destination"]),
                purpose=str(data.get("purpose", "")),
                decision=decision,  # type: ignore[arg-type]
                reason=str(data.get("reason", "")),
                prev_hash=str(data["prev_hash"]),
                entry_hash=str(data["entry_hash"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise AuditIntegrityError("Malformed audit entry fields") from exc


class AuditLog:
    """Tamper-evident append-only audit log backed by a local JSONL file."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def append(
        self,
        *,
        who: str,
        action: str,
        key_id: str,
        destination: str,
        decision: Decision,
        purpose: str = "",
        reason: str = "",
    ) -> AuditEntry:
        """Verify existing chain and append one new hash-linked entry."""
        if decision not in ("allow", "deny"):
            raise ValueError("decision must be 'allow' or 'deny'")
        actor = who.strip() if who and who.strip() else "unknown"

        existing = self.read_all(verify=True)
        if existing:
            seq = existing[-1].seq + 1
            prev_hash = existing[-1].entry_hash
        else:
            seq = 1
            prev_hash = GENESIS_HASH

        timestamp = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        entry_hash = _compute_entry_hash(
            seq=seq,
            timestamp=timestamp,
            who=actor,
            action=action,
            key_id=key_id,
            destination=destination,
            purpose=purpose,
            decision=decision,
            reason=reason,
            prev_hash=prev_hash,
        )
        entry = AuditEntry(
            seq=seq,
            timestamp=timestamp,
            who=actor,
            action=action,
            key_id=key_id,
            destination=destination,
            purpose=purpose,
            decision=decision,
            reason=reason,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )

        self.path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        fd = os.open(self.path, flags, 0o600)
        try:
            with os.fdopen(fd, "a", encoding="utf-8") as handle:
                handle.write(
                    json.dumps(entry.to_dict(), separators=(",", ":")) + "\n"
                )
                handle.flush()
                os.fsync(handle.fileno())
        except Exception:
            # fdopen takes ownership once created; nothing extra to close here.
            raise

        return entry

    def read_all(self, *, verify: bool = True) -> list[AuditEntry]:
        """Read all audit entries, optionally verifying the SHA-256 hash chain."""
        if not self.path.exists():
            return []

        entries: list[AuditEntry] = []
        expected_seq = 1
        expected_prev = GENESIS_HASH

        with self.path.open("r", encoding="utf-8") as handle:
            for line_no, raw_line in enumerate(handle, start=1):
                stripped = raw_line.strip()
                if not stripped:
                    raise AuditIntegrityError(
                        f"Unexpected blank line in audit log at line {line_no}"
                    )
                try:
                    payload = json.loads(stripped)
                except json.JSONDecodeError as exc:
                    raise AuditIntegrityError(
                        f"Corrupted JSON in audit log at line {line_no}"
                    ) from exc
                if not isinstance(payload, dict):
                    raise AuditIntegrityError(
                        f"Audit log line {line_no} is not a JSON object"
                    )

                entry = AuditEntry.from_dict(payload)
                if verify:
                    if entry.seq != expected_seq:
                        raise AuditIntegrityError(
                            f"Audit sequence gap at line {line_no}: "
                            f"expected seq {expected_seq}, got {entry.seq}"
                        )
                    if entry.prev_hash != expected_prev:
                        raise AuditIntegrityError(
                            f"Broken prev_hash link at seq {entry.seq} (line {line_no})"
                        )
                    computed = _compute_entry_hash(
                        seq=entry.seq,
                        timestamp=entry.timestamp,
                        who=entry.who,
                        action=entry.action,
                        key_id=entry.key_id,
                        destination=entry.destination,
                        purpose=entry.purpose,
                        decision=entry.decision,
                        reason=entry.reason,
                        prev_hash=entry.prev_hash,
                    )
                    if entry.entry_hash != computed:
                        raise AuditIntegrityError(
                            f"Audit entry hash mismatch at seq {entry.seq} (line {line_no})"
                        )
                    expected_seq += 1
                    expected_prev = entry.entry_hash

                entries.append(entry)

        return entries

    def verify(self) -> int:
        """Verify the entire audit trail and return the number of verified entries."""
        return len(self.read_all(verify=True))

    def query(
        self,
        *,
        key_id: str | None = None,
        decision: str | None = None,
        who: str | None = None,
        action: str | None = None,
        limit: int | None = None,
        verify: bool = True,
    ) -> list[AuditEntry]:
        """Filter audit entries while verifying chain integrity by default."""
        entries = self.read_all(verify=verify)
        if key_id is not None:
            entries = [e for e in entries if e.key_id == key_id]
        if decision is not None:
            entries = [e for e in entries if e.decision == decision]
        if who is not None:
            entries = [e for e in entries if e.who == who]
        if action is not None:
            entries = [e for e in entries if e.action == action]
        if limit is not None:
            if limit < 0:
                raise ValueError("limit must be non-negative")
            entries = entries[-limit:] if limit > 0 else []
        return entries
