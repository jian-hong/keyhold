"""Unit tests for the append-only, tamper-evident audit log."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from keyhold.audit import GENESIS_HASH, AuditLog
from keyhold.exceptions import AuditIntegrityError


def test_append_only_hash_chain_links_entries(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.jsonl")
    first = log.append(
        who="operator",
        action="init",
        key_id="-",
        destination="local",
        decision="allow",
        reason="vault created",
    )
    second = log.append(
        who="routevault",
        action="release",
        key_id="openai",
        destination="api.openai.com",
        purpose="chat",
        decision="allow",
        reason="allowlist match",
    )

    assert first.seq == 1
    assert first.prev_hash == GENESIS_HASH
    assert second.seq == 2
    assert second.prev_hash == first.entry_hash
    assert log.verify() == 2


def test_modifying_entry_triggers_integrity_error(tmp_path: Path) -> None:
    audit_path = tmp_path / "audit.jsonl"
    log = AuditLog(audit_path)
    log.append(
        who="untrusted-app",
        action="release",
        key_id="openai",
        destination="evil.example.com",
        purpose="exfil",
        decision="deny",
        reason="not on allowlist",
    )

    record = json.loads(audit_path.read_text(encoding="utf-8").strip())
    record["decision"] = "allow"
    audit_path.write_text(json.dumps(record) + "\n", encoding="utf-8")

    with pytest.raises(AuditIntegrityError, match="hash mismatch"):
        log.read_all(verify=True)


def test_deleting_or_reordering_line_triggers_integrity_error(tmp_path: Path) -> None:
    audit_path = tmp_path / "audit.jsonl"
    log = AuditLog(audit_path)
    for idx in range(3):
        log.append(
            who="operator",
            action="put",
            key_id=f"key-{idx}",
            destination="local",
            decision="allow",
        )

    lines = audit_path.read_text(encoding="utf-8").splitlines(keepends=True)
    audit_path.write_text(lines[0] + lines[2], encoding="utf-8")

    with pytest.raises(AuditIntegrityError, match="sequence gap"):
        log.verify()


def test_append_refuses_corrupted_log(tmp_path: Path) -> None:
    audit_path = tmp_path / "audit.jsonl"
    log = AuditLog(audit_path)
    log.append(
        who="operator",
        action="init",
        key_id="-",
        destination="local",
        decision="allow",
    )
    audit_path.write_text("{not-valid-json}\n", encoding="utf-8")

    with pytest.raises(AuditIntegrityError, match="Corrupted JSON"):
        log.append(
            who="operator",
            action="put",
            key_id="openai",
            destination="local",
            decision="allow",
        )


def test_query_filters_and_limit(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.jsonl")
    log.append(who="alice", action="put", key_id="k1", destination="local", decision="allow")
    log.append(
        who="worker",
        action="release",
        key_id="k1",
        destination="bad.example.com",
        purpose="sync",
        decision="deny",
    )
    log.append(
        who="worker",
        action="release",
        key_id="k2",
        destination="good.example.com",
        purpose="sync",
        decision="allow",
    )

    denies = log.query(decision="deny")
    assert len(denies) == 1
    assert denies[0].destination == "bad.example.com"

    recent = log.query(who="worker", limit=1)
    assert len(recent) == 1
    assert recent[0].key_id == "k2"


@pytest.mark.skipif(os.name != "posix", reason="POSIX file mode check")
def test_audit_file_created_with_owner_only_permissions(tmp_path: Path) -> None:
    audit_path = tmp_path / "audit.jsonl"
    log = AuditLog(audit_path)
    log.append(who="op", action="init", key_id="-", destination="local", decision="allow")
    mode = audit_path.stat().st_mode & 0o777
    assert mode == 0o600
