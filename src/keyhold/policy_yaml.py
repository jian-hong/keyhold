"""Declarative YAML policy import and export (policy-as-code)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from keyhold.exceptions import PolicyYamlError
from keyhold.policy import Policy


def policy_to_yaml_dict(policy: Policy) -> dict[str, Any]:
    """Serialize an in-memory Policy to a YAML-friendly document."""
    return policy.to_dict()


def policy_from_yaml_dict(data: dict[str, Any]) -> Policy:
    """Parse and validate a YAML policy document into a Policy instance."""
    if not isinstance(data, dict):
        raise PolicyYamlError("YAML root must be a mapping")
    return Policy.from_dict(data)


def load_policy_yaml(path: str | Path) -> Policy:
    """Load and validate policy rules from a YAML file."""
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"Policy YAML not found: '{file_path}'")
    try:
        raw = yaml.safe_load(file_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise PolicyYamlError(f"Invalid YAML in '{file_path}'") from exc
    if raw is None:
        raise PolicyYamlError(f"Empty policy YAML: '{file_path}'")
    try:
        return policy_from_yaml_dict(raw)
    except ValueError as exc:
        raise PolicyYamlError(str(exc)) from exc


def dump_policy_yaml(policy: Policy, path: str | Path) -> None:
    """Write policy rules to a YAML file."""
    file_path = Path(path)
    file_path.parent.mkdir(parents=True, exist_ok=True)
    document = policy_to_yaml_dict(policy)
    header = (
        "# keyhold leave-machine policy (version 1, default deny)\n"
        "# Merge into the active policy:\n"
        "#   keyhold policy apply --file path/to/this.yaml\n"
        "# Replace the entire policy (drops rules for keys omitted here):\n"
        "#   keyhold policy apply --file path/to/this.yaml --replace --force\n"
    )
    file_path.write_text(
        header + yaml.safe_dump(document, sort_keys=False, default_flow_style=False),
        encoding="utf-8",
    )


def merge_policy_documents(base: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    """Merge overlay keys/global rules into base (used by tests and future tooling)."""
    merged = Policy.from_dict(base)
    overlay_policy = Policy.from_dict(overlay)
    for dest in overlay_policy.to_dict().get("global_allow", []):
        merged.allow_global(dest)
    for dest in overlay_policy.to_dict().get("global_deny", []):
        merged.deny_global(dest)
    for key_id, rules in overlay_policy.to_dict().get("keys", {}).items():
        for dest in rules.get("allow_destinations", []):
            merged.allow(key_id, dest)
        for dest in rules.get("deny_destinations", []):
            merged.deny(key_id, dest)
    return merged.to_dict()
