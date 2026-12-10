"""Leave-machine gate policy engine (deny-by-default destination allowlist)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Literal

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def normalize_destination(destination: str) -> str:
    """Validate and canonicalize a destination hostname."""
    if not isinstance(destination, str):
        raise ValueError("destination must be a string")

    cleaned = destination.strip().lower()
    if cleaned.endswith("."):
        cleaned = cleaned[:-1]

    if not cleaned:
        raise ValueError("destination must not be empty")
    if len(cleaned) > 253:
        raise ValueError("destination exceeds 253 characters")
    if any(ch in cleaned for ch in ("/", ":", "@", "*", "?", "#", "\\")) or any(
        ch.isspace() for ch in cleaned
    ):
        raise ValueError(
            "destination must be a bare hostname without scheme, port, path, or wildcards"
        )

    labels = cleaned.split(".")
    for label in labels:
        if not label or not _LABEL_RE.match(label):
            raise ValueError(f"invalid hostname label in destination '{destination}'")

    return cleaned


@dataclass(frozen=True)
class PolicyDecision:
    """Outcome of evaluating a leave-machine release request."""

    allowed: bool
    destination: str
    reason: str

    @property
    def decision(self) -> Literal["allow", "deny"]:
        return "allow" if self.allowed else "deny"


@dataclass
class KeyPolicy:
    """Per-key destination rules."""

    allow_destinations: set[str] = field(default_factory=set)
    deny_destinations: set[str] = field(default_factory=set)

    def to_dict(self) -> dict[str, list[str]]:
        return {
            "allow_destinations": sorted(self.allow_destinations),
            "deny_destinations": sorted(self.deny_destinations),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> KeyPolicy:
        allow_raw = data.get("allow_destinations", [])
        deny_raw = data.get("deny_destinations", [])
        return cls(
            allow_destinations={normalize_destination(d) for d in allow_raw},
            deny_destinations={normalize_destination(d) for d in deny_raw},
        )


class Policy:
    """Leave-machine policy store and evaluator with default-deny semantics."""

    def __init__(
        self,
        *,
        global_allow: set[str] | None = None,
        global_deny: set[str] | None = None,
        keys: dict[str, KeyPolicy] | None = None,
    ) -> None:
        self._global_allow: set[str] = {
            normalize_destination(d) for d in (global_allow or set())
        }
        self._global_deny: set[str] = {
            normalize_destination(d) for d in (global_deny or set())
        }
        self._keys: dict[str, KeyPolicy] = dict(keys or {})

    def allow(self, key_id: str, destination: str) -> str:
        """Allow `key_id` to be released to `destination`."""
        norm = normalize_destination(destination)
        kp = self._keys.setdefault(key_id, KeyPolicy())
        kp.deny_destinations.discard(norm)
        kp.allow_destinations.add(norm)
        return norm

    def revoke(self, key_id: str, destination: str) -> bool:
        """Remove `destination` from `key_id`'s allowlist."""
        norm = normalize_destination(destination)
        kp = self._keys.get(key_id)
        if kp is None or norm not in kp.allow_destinations:
            return False
        kp.allow_destinations.remove(norm)
        return True

    def deny(self, key_id: str, destination: str) -> str:
        """Explicitly block `key_id` from being released to `destination`."""
        norm = normalize_destination(destination)
        kp = self._keys.setdefault(key_id, KeyPolicy())
        kp.allow_destinations.discard(norm)
        kp.deny_destinations.add(norm)
        return norm

    def allow_global(self, destination: str) -> str:
        """Allow any key (unless explicitly denied) to reach `destination`."""
        norm = normalize_destination(destination)
        self._global_deny.discard(norm)
        self._global_allow.add(norm)
        return norm

    def deny_global(self, destination: str) -> str:
        """Explicitly block all keys from reaching `destination`."""
        norm = normalize_destination(destination)
        self._global_allow.discard(norm)
        self._global_deny.add(norm)
        return norm

    def remove_key(self, key_id: str) -> None:
        """Delete per-key policy state when a key is removed."""
        self._keys.pop(key_id, None)

    def allowed_for(self, key_id: str) -> tuple[str, ...]:
        """Return sorted effective allowed destinations for `key_id`."""
        kp = self._keys.get(key_id)
        per_key_allow = kp.allow_destinations if kp else set()
        per_key_deny = kp.deny_destinations if kp else set()
        effective = (per_key_allow | self._global_allow) - per_key_deny - self._global_deny
        return tuple(sorted(effective))

    def denied_for(self, key_id: str) -> tuple[str, ...]:
        """Return sorted explicit denied destinations for `key_id`."""
        kp = self._keys.get(key_id)
        per_key_deny = kp.deny_destinations if kp else set()
        return tuple(sorted(per_key_deny | self._global_deny))

    def evaluate(self, key_id: str, destination: str, purpose: str) -> PolicyDecision:
        """Evaluate whether `key_id` may leave the machine for `(destination, purpose)`."""
        if not isinstance(purpose, str) or not purpose.strip():
            raw_dest = destination.strip().lower() if isinstance(destination, str) else ""
            return PolicyDecision(
                allowed=False,
                destination=raw_dest,
                reason="purpose is required for leave-machine release",
            )

        try:
            norm = normalize_destination(destination)
        except ValueError as exc:
            raw_dest = destination.strip() if isinstance(destination, str) else ""
            return PolicyDecision(
                allowed=False,
                destination=raw_dest,
                reason=str(exc),
            )

        kp = self._keys.get(key_id)
        if norm in self._global_deny or (kp is not None and norm in kp.deny_destinations):
            return PolicyDecision(
                allowed=False,
                destination=norm,
                reason=f"destination '{norm}' is explicitly denied",
            )

        if (kp is not None and norm in kp.allow_destinations) or norm in self._global_allow:
            return PolicyDecision(
                allowed=True,
                destination=norm,
                reason=f"destination '{norm}' is on allowlist",
            )

        return PolicyDecision(
            allowed=False,
            destination=norm,
            reason=f"destination '{norm}' is not on allowlist",
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": 1,
            "default": "deny",
            "global_allow": sorted(self._global_allow),
            "global_deny": sorted(self._global_deny),
            "keys": {
                k: v.to_dict()
                for k, v in sorted(self._keys.items())
                if v.allow_destinations or v.deny_destinations
            },
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Policy:
        if not isinstance(data, dict) or data.get("version") != 1:
            raise ValueError("Unsupported policy schema version")
        keys_raw = data.get("keys", {})
        if not isinstance(keys_raw, dict):
            raise ValueError("Malformed policy keys table")
        keys = {str(k): KeyPolicy.from_dict(v) for k, v in keys_raw.items()}
        return cls(
            global_allow=set(data.get("global_allow", [])),
            global_deny=set(data.get("global_deny", [])),
            keys=keys,
        )
