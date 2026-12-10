"""Tests for YAML policy import/export."""

from __future__ import annotations

from pathlib import Path

import pytest

from keyhold import PolicyYamlError, Vault
from keyhold.crypto import MIN_PBKDF2_ITERATIONS
from keyhold.policy import Policy
from keyhold.policy_yaml import load_policy_yaml, merge_policy_documents


def test_yaml_roundtrip_via_vault(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    vault = Vault.init(
        vault_dir,
        passphrase="yaml-pass",
        iterations=MIN_PBKDF2_ITERATIONS,
    )
    vault.put("openai", "kh_yaml_secret", allow_destinations=["api.openai.com"])
    vault.deny_destination("openai", "blocked.example.com")

    out_file = tmp_path / "policy.yaml"
    vault.export_policy_yaml(out_file)
    text = out_file.read_text(encoding="utf-8")
    assert "api.openai.com" in text
    assert "blocked.example.com" in text

    vault.apply_policy_yaml(out_file, actor="operator")
    snapshot = vault.policy_snapshot()
    assert "openai" in snapshot["keys"]
    assert snapshot["keys"]["openai"]["allow_destinations"] == ["api.openai.com"]


def test_load_policy_yaml_rejects_invalid_version(tmp_path: Path) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text("version: 99\ndefault: deny\n", encoding="utf-8")
    with pytest.raises(PolicyYamlError):
        load_policy_yaml(bad)


def test_merge_policy_documents_union_rules() -> None:
    base = Policy()
    base.allow("alpha", "good.example.com")
    overlay = {
        "version": 1,
        "default": "deny",
        "global_allow": ["shared.internal"],
        "global_deny": [],
        "keys": {
            "beta": {"allow_destinations": ["api.beta.com"], "deny_destinations": []},
        },
    }
    merged = merge_policy_documents(base.to_dict(), overlay)
    restored = Policy.from_dict(merged)
    assert restored.allowed_for("alpha") == ("good.example.com", "shared.internal")
    assert restored.allowed_for("beta") == ("api.beta.com", "shared.internal")


def test_cli_policy_apply_and_export(tmp_path: Path) -> None:
    from click.testing import CliRunner

    from keyhold.cli import main

    runner = CliRunner()
    vault_dir = tmp_path / "vault"
    env = {"KEYHOLD_DIR": str(vault_dir), "KEYHOLD_PASSPHRASE": "cli-yaml-pass"}

    runner.invoke(main, ["init"], env=env)
    runner.invoke(
        main,
        ["put", "svc", "--value", "secret", "--allow", "api.example.com"],
        env=env,
    )

    export_path = tmp_path / "exported.yaml"
    res_export = runner.invoke(
        main,
        ["policy", "export", "--file", str(export_path)],
        env=env,
    )
    assert res_export.exit_code == 0
    assert export_path.exists()

    sample = tmp_path / "replacement.yaml"
    sample.write_text(
        "\n".join(
            [
                "version: 1",
                "default: deny",
                "global_allow: []",
                "global_deny: []",
                "keys:",
                "  svc:",
                "    allow_destinations:",
                "      - api.replacement.com",
                "    deny_destinations: []",
            ]
        ),
        encoding="utf-8",
    )
    res_apply = runner.invoke(
        main,
        ["policy", "apply", "--file", str(sample), "--replace", "--force"],
        env=env,
    )
    assert res_apply.exit_code == 0

    released = runner.invoke(
        main,
        [
            "release",
            "svc",
            "--to",
            "api.replacement.com",
            "--purpose",
            "yaml-test",
            "--quiet",
        ],
        env=env,
    )
    assert released.exit_code == 0


def test_merge_apply_preserves_other_key_rules(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    vault = Vault.init(
        vault_dir,
        passphrase="merge-pass",
        iterations=MIN_PBKDF2_ITERATIONS,
    )
    vault.put("alpha", "secret-a", allow_destinations=["alpha.example.com"])
    vault.put("beta", "secret-b", allow_destinations=["beta.example.com"])

    overlay = tmp_path / "overlay.yaml"
    overlay.write_text(
        "\n".join(
            [
                "version: 1",
                "default: deny",
                "global_allow: []",
                "global_deny: []",
                "keys:",
                "  beta:",
                "    allow_destinations:",
                "      - api.beta.com",
                "    deny_destinations: []",
            ]
        ),
        encoding="utf-8",
    )
    vault.apply_policy_yaml(overlay, replace=False)
    snapshot = vault.policy_snapshot()
    assert "alpha.example.com" in snapshot["keys"]["alpha"]["allow_destinations"]
    assert "api.beta.com" in snapshot["keys"]["beta"]["allow_destinations"]


def test_replace_apply_drops_unmentioned_key_rules(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    vault = Vault.init(
        vault_dir,
        passphrase="replace-pass",
        iterations=MIN_PBKDF2_ITERATIONS,
    )
    vault.put("keep", "s1", allow_destinations=["keep.example.com"])
    vault.put("drop-me", "s2", allow_destinations=["drop.example.com"])

    replacement = tmp_path / "only-keep.yaml"
    replacement.write_text(
        "\n".join(
            [
                "version: 1",
                "default: deny",
                "global_allow: []",
                "global_deny: []",
                "keys:",
                "  keep:",
                "    allow_destinations:",
                "      - keep.example.com",
                "    deny_destinations: []",
            ]
        ),
        encoding="utf-8",
    )
    vault.apply_policy_yaml(replacement, replace=True)
    assert "drop-me" not in vault.policy_snapshot()["keys"]
    assert "keep" in vault.policy_snapshot()["keys"]
