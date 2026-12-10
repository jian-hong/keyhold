"""Click command-line interface for keyhold."""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path

import click

from keyhold import __version__
from keyhold.exceptions import KeyholdError, ReleaseDeniedError
from keyhold.vault import Vault, default_vault_dir


def _redact_secret(secret: str) -> str:
    if len(secret) <= 8:
        return "*" * len(secret)
    return f"{secret[:4]}...{secret[-4:]}"


def _open_vault_cli(vault_dir: Path, passphrase: str | None) -> Vault:
    source = Vault.key_source(vault_dir)
    resolved_passphrase = passphrase
    if source == "passphrase" and not resolved_passphrase:
        resolved_passphrase = click.prompt("Passphrase", hide_input=True)
    return Vault.open(vault_dir, passphrase=resolved_passphrase)


def _run_safely(fn: Callable[[], None]) -> None:
    try:
        return fn()
    except ReleaseDeniedError as exc:
        click.echo(f"DENIED: {exc}", err=True)
        raise SystemExit(2) from exc
    except (KeyholdError, ValueError) as exc:
        click.echo(f"Error: {exc}", err=True)
        raise SystemExit(1) from exc


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.option(
    "--vault-dir",
    envvar="KEYHOLD_DIR",
    type=click.Path(path_type=Path),
    default=None,
    help="Vault directory (defaults to $KEYHOLD_DIR or ~/.keyhold).",
)
@click.version_option(__version__, prog_name="keyhold")
@click.pass_context
def main(ctx: click.Context, vault_dir: Path | None) -> None:
    """keyhold: local key custody vault with a leave-machine gate and audit log."""
    ctx.ensure_object(dict)
    ctx.obj["vault_dir"] = vault_dir if vault_dir is not None else default_vault_dir()


@main.command("init")
@click.option(
    "--keyring",
    "use_keyring",
    is_flag=True,
    default=False,
    help="Store master key in OS keyring instead of deriving from a passphrase.",
)
@click.option(
    "--passphrase",
    envvar="KEYHOLD_PASSPHRASE",
    default=None,
    help="Vault passphrase (or set $KEYHOLD_PASSPHRASE).",
)
@click.option("--actor", default=None, help="Operator identity recorded in the audit log.")
@click.option("--force", is_flag=True, default=False, help="Overwrite an existing vault.")
@click.pass_context
def init_cmd(
    ctx: click.Context,
    use_keyring: bool,
    passphrase: str | None,
    actor: str | None,
    force: bool,
) -> None:
    """Initialize a new encrypted vault directory."""
    vault_dir: Path = ctx.obj["vault_dir"]

    def _action() -> None:
        resolved = passphrase
        if not use_keyring and not resolved:
            resolved = click.prompt(
                "New vault passphrase",
                hide_input=True,
                confirmation_prompt=True,
            )
        Vault.init(
            vault_dir,
            passphrase=resolved if not use_keyring else None,
            use_keyring=use_keyring,
            actor=actor,
            force=force,
        )
        custody = "keyring" if use_keyring else "passphrase"
        click.echo(f"Initialized keyhold vault at {vault_dir} ({custody} custody)")

    _run_safely(_action)


@main.command("put")
@click.argument("key_id")
@click.option("--value", default=None, help="Secret value (prefer --stdin or interactive prompt).")
@click.option("--stdin", "from_stdin", is_flag=True, default=False, help="Read secret from stdin.")
@click.option(
    "--allow",
    "allow_destinations",
    multiple=True,
    help="Allow leave-machine release to this hostname (repeatable).",
)
@click.option("--description", default="", help="Short non-secret note for this key.")
@click.option("--actor", default=None, help="Operator identity recorded in the audit log.")
@click.option(
    "--passphrase",
    envvar="KEYHOLD_PASSPHRASE",
    default=None,
    help="Vault passphrase (or set $KEYHOLD_PASSPHRASE).",
)
@click.pass_context
def put_cmd(
    ctx: click.Context,
    key_id: str,
    value: str | None,
    from_stdin: bool,
    allow_destinations: tuple[str, ...],
    description: str,
    actor: str | None,
    passphrase: str | None,
) -> None:
    """Encrypt and store a secret under KEY_ID."""
    vault_dir: Path = ctx.obj["vault_dir"]

    def _action() -> None:
        if value is not None and from_stdin:
            raise ValueError("Use either --value or --stdin, not both")

        vault = _open_vault_cli(vault_dir, passphrase)
        if from_stdin:
            secret = sys.stdin.read().rstrip("\r\n")
        elif value is not None:
            secret = value
        else:
            secret = click.prompt("Secret value", hide_input=True)

        meta = vault.put(
            key_id,
            secret,
            allow_destinations=allow_destinations,
            description=description,
            actor=actor,
        )
        allowed_label = ", ".join(meta.allow_destinations) if meta.allow_destinations else "none"
        click.echo(f"Stored key '{meta.key_id}' (allowlist: {allowed_label})")

    _run_safely(_action)


@main.command("get")
@click.argument("key_id")
@click.option("--actor", default=None, help="Operator identity recorded in the audit log.")
@click.option("--redact", is_flag=True, default=False, help="Print masked secret preview.")
@click.option(
    "--passphrase",
    envvar="KEYHOLD_PASSPHRASE",
    default=None,
    help="Vault passphrase (or set $KEYHOLD_PASSPHRASE).",
)
@click.pass_context
def get_cmd(
    ctx: click.Context,
    key_id: str,
    actor: str | None,
    redact: bool,
    passphrase: str | None,
) -> None:
    """Retrieve a secret for local operator use."""
    vault_dir: Path = ctx.obj["vault_dir"]

    def _action() -> None:
        vault = _open_vault_cli(vault_dir, passphrase)
        secret = vault.get(key_id, actor=actor)
        click.echo(_redact_secret(secret) if redact else secret)

    _run_safely(_action)


@main.command("release")
@click.argument("key_id")
@click.option(
    "--to",
    "destination",
    required=True,
    help="Destination hostname the key will be sent to (e.g. api.openai.com).",
)
@click.option(
    "--purpose",
    required=True,
    help="Stated reason for releasing the key outside the machine.",
)
@click.option("--actor", default="app", show_default=True, help="Requesting app or caller name.")
@click.option("--redact", is_flag=True, default=False, help="Print masked secret preview.")
@click.option("--quiet", is_flag=True, default=False, help="Suppress secret output on allow.")
@click.option(
    "--passphrase",
    envvar="KEYHOLD_PASSPHRASE",
    default=None,
    help="Vault passphrase (or set $KEYHOLD_PASSPHRASE).",
)
@click.pass_context
def release_cmd(
    ctx: click.Context,
    key_id: str,
    destination: str,
    purpose: str,
    actor: str,
    redact: bool,
    quiet: bool,
    passphrase: str | None,
) -> None:
    """Request key release through the leave-machine policy gate."""
    vault_dir: Path = ctx.obj["vault_dir"]

    def _action() -> None:
        vault = _open_vault_cli(vault_dir, passphrase)
        secret = vault.release(
            key_id,
            destination=destination,
            purpose=purpose,
            actor=actor,
        )
        if not quiet:
            click.echo(_redact_secret(secret) if redact else secret)

    _run_safely(_action)


@main.command("list")
@click.option("--json", "as_json", is_flag=True, default=False, help="Emit JSON output.")
@click.pass_context
def list_cmd(ctx: click.Context, as_json: bool) -> None:
    """List stored key IDs and their leave-machine allowlists."""
    vault_dir: Path = ctx.obj["vault_dir"]

    def _action() -> None:
        items = Vault.list_metadata(vault_dir)
        if as_json:
            click.echo(json.dumps([item.to_dict() for item in items], indent=2))
            return
        if not items:
            click.echo("No keys stored.")
            return

        header = f"{'KEY_ID':<20} {'ALLOWLIST':<32} {'UPDATED_AT':<28} DESCRIPTION"
        click.echo(header)
        for item in items:
            allow_str = ",".join(item.allow_destinations) if item.allow_destinations else "-"
            desc = item.description or "-"
            click.echo(f"{item.key_id:<20} {allow_str:<32} {item.updated_at:<28} {desc}")

    _run_safely(_action)


@main.group("policy")
def policy_group() -> None:
    """Inspect and update leave-machine destination policies."""


@policy_group.command("allow")
@click.argument("key_id")
@click.argument("destination")
@click.option("--actor", default=None, help="Operator identity recorded in the audit log.")
@click.option(
    "--passphrase",
    envvar="KEYHOLD_PASSPHRASE",
    default=None,
    help="Vault passphrase (or set $KEYHOLD_PASSPHRASE).",
)
@click.pass_context
def policy_allow_cmd(
    ctx: click.Context,
    key_id: str,
    destination: str,
    actor: str | None,
    passphrase: str | None,
) -> None:
    """Allow KEY_ID to be released to DESTINATION."""
    vault_dir: Path = ctx.obj["vault_dir"]

    def _action() -> None:
        vault = _open_vault_cli(vault_dir, passphrase)
        norm = vault.allow_destination(key_id, destination, actor=actor)
        click.echo(f"Allowed '{key_id}' -> {norm}")

    _run_safely(_action)


@policy_group.command("revoke")
@click.argument("key_id")
@click.argument("destination")
@click.option("--actor", default=None, help="Operator identity recorded in the audit log.")
@click.option(
    "--passphrase",
    envvar="KEYHOLD_PASSPHRASE",
    default=None,
    help="Vault passphrase (or set $KEYHOLD_PASSPHRASE).",
)
@click.pass_context
def policy_revoke_cmd(
    ctx: click.Context,
    key_id: str,
    destination: str,
    actor: str | None,
    passphrase: str | None,
) -> None:
    """Remove DESTINATION from KEY_ID's allowlist."""
    vault_dir: Path = ctx.obj["vault_dir"]

    def _action() -> None:
        vault = _open_vault_cli(vault_dir, passphrase)
        removed = vault.revoke_destination(key_id, destination, actor=actor)
        status = "Revoked" if removed else "Was not present:"
        click.echo(f"{status} '{key_id}' -> {destination.strip().lower()}")

    _run_safely(_action)


@policy_group.command("deny")
@click.argument("key_id")
@click.argument("destination")
@click.option("--actor", default=None, help="Operator identity recorded in the audit log.")
@click.option(
    "--passphrase",
    envvar="KEYHOLD_PASSPHRASE",
    default=None,
    help="Vault passphrase (or set $KEYHOLD_PASSPHRASE).",
)
@click.pass_context
def policy_deny_cmd(
    ctx: click.Context,
    key_id: str,
    destination: str,
    actor: str | None,
    passphrase: str | None,
) -> None:
    """Explicitly block KEY_ID from releasing to DESTINATION."""
    vault_dir: Path = ctx.obj["vault_dir"]

    def _action() -> None:
        vault = _open_vault_cli(vault_dir, passphrase)
        norm = vault.deny_destination(key_id, destination, actor=actor)
        click.echo(f"Explicitly denied '{key_id}' -> {norm}")

    _run_safely(_action)


@policy_group.command("show")
@click.argument("key_id", required=False)
@click.option("--json", "as_json", is_flag=True, default=False, help="Emit JSON output.")
@click.pass_context
def policy_show_cmd(
    ctx: click.Context,
    key_id: str | None,
    as_json: bool,
) -> None:
    """Show leave-machine policy rules."""
    vault_dir: Path = ctx.obj["vault_dir"]

    def _action() -> None:
        items = Vault.list_metadata(vault_dir)
        if key_id is not None:
            items = [item for item in items if item.key_id == key_id]
        payload = {
            item.key_id: {
                "allow_destinations": list(item.allow_destinations),
                "deny_destinations": list(item.deny_destinations),
            }
            for item in items
        }
        if as_json:
            click.echo(json.dumps(payload, indent=2))
            return
        if not payload:
            click.echo("No matching keys in policy.")
            return
        for k, rules in payload.items():
            allow_s = ", ".join(rules["allow_destinations"]) or "none"
            deny_s = ", ".join(rules["deny_destinations"]) or "none"
            click.echo(f"{k}: allow=[{allow_s}] deny=[{deny_s}]")

    _run_safely(_action)


@policy_group.command("apply")
@click.option(
    "--file",
    "policy_file",
    required=True,
    type=click.Path(path_type=Path, exists=True, dir_okay=False),
    help="YAML policy file to apply.",
)
@click.option(
    "--replace",
    is_flag=True,
    default=False,
    help="Replace the entire policy (default is merge overlay into existing rules).",
)
@click.option(
    "--force",
    is_flag=True,
    default=False,
    help="Skip confirmation when --replace would drop per-key policy rules.",
)
@click.option("--actor", default=None, help="Operator identity recorded in the audit log.")
@click.option(
    "--passphrase",
    envvar="KEYHOLD_PASSPHRASE",
    default=None,
    help="Vault passphrase (or set $KEYHOLD_PASSPHRASE).",
)
@click.pass_context
def policy_apply_cmd(
    ctx: click.Context,
    policy_file: Path,
    replace: bool,
    force: bool,
    actor: str | None,
    passphrase: str | None,
) -> None:
    """Apply leave-machine rules from a YAML policy file (merge by default)."""
    vault_dir: Path = ctx.obj["vault_dir"]

    def _action() -> None:
        from keyhold.policy_yaml import load_policy_yaml

        vault = _open_vault_cli(vault_dir, passphrase)
        if replace and not force:
            incoming = load_policy_yaml(policy_file)
            at_risk = vault.policy_keys_only_in_current(incoming)
            if at_risk:
                keys_label = ", ".join(at_risk)
                if not click.confirm(
                    f"This will remove per-key policy rules for: {keys_label}. Continue?",
                    default=False,
                ):
                    raise SystemExit(1)
        vault.apply_policy_yaml(policy_file, actor=actor, replace=replace)
        mode = "replaced" if replace else "merged"
        click.echo(f"{mode.capitalize()} policy from {policy_file}")

    _run_safely(_action)


@policy_group.command("export")
@click.option(
    "--file",
    "policy_file",
    required=True,
    type=click.Path(path_type=Path),
    help="Destination path for exported YAML policy.",
)
@click.option(
    "--passphrase",
    envvar="KEYHOLD_PASSPHRASE",
    default=None,
    help="Vault passphrase (or set $KEYHOLD_PASSPHRASE).",
)
@click.pass_context
def policy_export_cmd(
    ctx: click.Context,
    policy_file: Path,
    passphrase: str | None,
) -> None:
    """Export the active leave-machine policy to YAML."""
    vault_dir: Path = ctx.obj["vault_dir"]

    def _action() -> None:
        vault = _open_vault_cli(vault_dir, passphrase)
        vault.export_policy_yaml(policy_file)
        click.echo(f"Exported policy to {policy_file}")

    _run_safely(_action)


@main.command("audit")
@click.option("--key", "key_id", default=None, help="Filter by key ID.")
@click.option(
    "--decision",
    type=click.Choice(["allow", "deny"], case_sensitive=False),
    default=None,
    help="Filter by policy decision.",
)
@click.option("--who", default=None, help="Filter by actor.")
@click.option("--limit", type=int, default=None, help="Show only the most recent N entries.")
@click.option("--json", "as_json", is_flag=True, default=False, help="Emit JSONL records.")
@click.option(
    "--verify",
    "verify_only",
    is_flag=True,
    default=False,
    help="Verify hash-chain integrity and report entry count.",
)
@click.pass_context
def audit_cmd(
    ctx: click.Context,
    key_id: str | None,
    decision: str | None,
    who: str | None,
    limit: int | None,
    as_json: bool,
    verify_only: bool,
) -> None:
    """Inspect and verify the append-only audit log."""
    vault_dir: Path = ctx.obj["vault_dir"]

    def _action() -> None:
        norm_decision = decision.lower() if decision else None
        entries = Vault.read_audit(
            vault_dir,
            key_id=key_id,
            decision=norm_decision,
            who=who,
            limit=limit,
            verify=True,
        )
        if verify_only:
            total = len(Vault.read_audit(vault_dir, verify=True))
            click.echo(f"Audit log verified ({total} entries)")
            return
        if as_json:
            for entry in entries:
                click.echo(json.dumps(entry.to_dict(), separators=(",", ":")))
            return
        if not entries:
            click.echo("No audit entries matched.")
            return

        header = (
            f"{'SEQ':<4} {'TIMESTAMP':<21} {'WHO':<14} {'ACTION':<8} "
            f"{'KEY':<14} {'DESTINATION':<20} {'DECISION':<8} DETAIL"
        )
        click.echo(header)
        for entry in entries:
            ts_short = entry.timestamp[:19] + "Z" if len(entry.timestamp) >= 19 else entry.timestamp
            detail_parts = []
            if entry.purpose:
                detail_parts.append(f"purpose={entry.purpose}")
            if entry.reason:
                detail_parts.append(entry.reason)
            detail = "; ".join(detail_parts)
            click.echo(
                f"{entry.seq:<4} {ts_short:<21} {entry.who:<14} {entry.action:<8} "
                f"{entry.key_id:<14} {entry.destination:<20} {entry.decision:<8} {detail}"
            )

    _run_safely(_action)
