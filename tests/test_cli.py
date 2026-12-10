"""CLI integration and repository documentation hygiene tests."""

from __future__ import annotations

import json
from pathlib import Path

from click.testing import CliRunner

from keyhold.cli import main


def test_cli_end_to_end_allow_deny_and_audit(tmp_path: Path) -> None:
    runner = CliRunner()
    vault_dir = tmp_path / "cli-vault"
    env = {
        "KEYHOLD_DIR": str(vault_dir),
        "KEYHOLD_PASSPHRASE": "cli-test-passphrase",
    }

    res_init = runner.invoke(main, ["init", "--actor", "jian"], env=env)
    assert res_init.exit_code == 0, res_init.output
    assert "Initialized keyhold vault" in res_init.output

    res_put = runner.invoke(
        main,
        [
            "put",
            "openai",
            "--stdin",
            "--allow",
            "api.openai.com",
            "--description",
            "OpenAI API token",
            "--actor",
            "jian",
        ],
        input="kh_demo_token_value_1234\n",
        env=env,
    )
    assert res_put.exit_code == 0, res_put.output
    assert "allowlist: api.openai.com" in res_put.output

    res_list = runner.invoke(main, ["list"], env=env)
    assert res_list.exit_code == 0
    assert "openai" in res_list.output
    assert "api.openai.com" in res_list.output

    res_allow = runner.invoke(
        main,
        [
            "release",
            "openai",
            "--to",
            "api.openai.com",
            "--purpose",
            "chat-completion",
            "--actor",
            "routevault",
        ],
        env=env,
    )
    assert res_allow.exit_code == 0, res_allow.output
    assert res_allow.output.strip() == "kh_demo_token_value_1234"

    res_deny = runner.invoke(
        main,
        [
            "release",
            "openai",
            "--to",
            "evil.example.com",
            "--purpose",
            "background-sync",
            "--actor",
            "untrusted-app",
        ],
        env=env,
    )
    assert res_deny.exit_code == 2
    assert "DENIED:" in res_deny.output
    assert "kh_demo_token_value_1234" not in res_deny.output

    res_verify = runner.invoke(main, ["audit", "--verify"], env=env)
    assert res_verify.exit_code == 0
    assert "Audit log verified (4 entries)" in res_verify.output

    res_audit_json = runner.invoke(main, ["audit", "--json"], env=env)
    assert res_audit_json.exit_code == 0
    records = [json.loads(line) for line in res_audit_json.output.strip().splitlines()]
    assert [r["decision"] for r in records] == ["allow", "allow", "allow", "deny"]
    assert records[-1]["destination"] == "evil.example.com"


def test_cli_get_and_redact(tmp_path: Path) -> None:
    runner = CliRunner()
    env = {
        "KEYHOLD_DIR": str(tmp_path / "vault"),
        "KEYHOLD_PASSPHRASE": "passphrase-for-get",
    }
    runner.invoke(main, ["init"], env=env)
    runner.invoke(main, ["put", "stripe-webhook", "--value", "whsec_placeholder_987654"], env=env)

    raw_res = runner.invoke(main, ["get", "stripe-webhook"], env=env)
    assert raw_res.exit_code == 0
    assert raw_res.output.strip() == "whsec_placeholder_987654"

    redacted_res = runner.invoke(main, ["get", "stripe-webhook", "--redact"], env=env)
    assert redacted_res.exit_code == 0
    assert redacted_res.output.strip() == "whse...7654"


def test_cli_policy_subcommands(tmp_path: Path) -> None:
    runner = CliRunner()
    env = {
        "KEYHOLD_DIR": str(tmp_path / "vault"),
        "KEYHOLD_PASSPHRASE": "policy-pass",
    }
    runner.invoke(main, ["init"], env=env)
    runner.invoke(main, ["put", "llm-key", "--value", "secret-val-123"], env=env)

    res_allow = runner.invoke(main, ["policy", "allow", "llm-key", "api.openai.com"], env=env)
    assert res_allow.exit_code == 0

    res_deny = runner.invoke(main, ["policy", "deny", "llm-key", "blocked.example.com"], env=env)
    assert res_deny.exit_code == 0

    res_show = runner.invoke(main, ["policy", "show", "llm-key", "--json"], env=env)
    assert res_show.exit_code == 0
    parsed = json.loads(res_show.output)
    assert parsed["llm-key"]["allow_destinations"] == ["api.openai.com"]
    assert parsed["llm-key"]["deny_destinations"] == ["blocked.example.com"]

    res_revoke = runner.invoke(main, ["policy", "revoke", "llm-key", "api.openai.com"], env=env)
    assert res_revoke.exit_code == 0
    assert "Revoked" in res_revoke.output


def test_cli_interactive_prompts_and_wrong_passphrase(tmp_path: Path) -> None:
    runner = CliRunner()
    vault_dir = tmp_path / "interactive-vault"
    base_env = {"KEYHOLD_DIR": str(vault_dir)}

    res_init = runner.invoke(
        main,
        ["init"],
        input="interactive-secret-pass\ninteractive-secret-pass\n",
        env=base_env,
    )
    assert res_init.exit_code == 0

    res_put = runner.invoke(
        main,
        ["put", "my-key"],
        input="interactive-secret-pass\nmy-prompted-value\n",
        env=base_env,
    )
    assert res_put.exit_code == 0

    res_bad = runner.invoke(
        main,
        ["get", "my-key", "--passphrase", "wrong-pass"],
        env=base_env,
    )
    assert res_bad.exit_code == 1
    assert "Invalid passphrase" in res_bad.output


def test_cli_audit_table_and_filters(tmp_path: Path) -> None:
    runner = CliRunner()
    env = {
        "KEYHOLD_DIR": str(tmp_path / "vault"),
        "KEYHOLD_PASSPHRASE": "audit-pass",
    }
    runner.invoke(main, ["init"], env=env)
    runner.invoke(main, ["put", "k1", "--value", "v1", "--allow", "ok.example.com"], env=env)
    runner.invoke(
        main,
        ["release", "k1", "--to", "nope.example.com", "--purpose", "test"],
        env=env,
    )

    res_table = runner.invoke(main, ["audit", "--decision", "deny"], env=env)
    assert res_table.exit_code == 0
    assert "nope.example.com" in res_table.output
    assert "SEQ" in res_table.output


def test_markdown_docs_contain_no_em_dashes() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    for md_file in repo_root.glob("*.md"):
        content = md_file.read_text(encoding="utf-8")
        assert "\u2014" not in content, f"Em dash found in {md_file.name}"
        assert "\u2013" not in content, f"En dash found in {md_file.name}"
