"""Unit tests for the leave-machine destination policy engine."""

from __future__ import annotations

import pytest

from keyhold.policy import Policy, normalize_destination


def test_default_deny_when_not_on_allowlist() -> None:
    policy = Policy()
    verdict = policy.evaluate("openai", "api.openai.com", "chat completion")
    assert not verdict.allowed
    assert verdict.decision == "deny"
    assert "not on allowlist" in verdict.reason


def test_allowlist_matches_normalized_hostname() -> None:
    policy = Policy()
    policy.allow("openai", "API.OpenAI.com.")
    verdict = policy.evaluate("openai", "  api.openai.com  ", "chat completion")
    assert verdict.allowed
    assert verdict.decision == "allow"
    assert verdict.destination == "api.openai.com"


def test_empty_purpose_is_denied_even_for_allowed_destination() -> None:
    policy = Policy()
    policy.allow("openai", "api.openai.com")
    verdict = policy.evaluate("openai", "api.openai.com", "   ")
    assert not verdict.allowed
    assert "purpose is required" in verdict.reason


def test_explicit_deny_overrides_allow_and_global_allow() -> None:
    policy = Policy()
    policy.allow_global("api.openai.com")
    policy.allow("openai", "api.openai.com")
    policy.deny("openai", "api.openai.com")

    verdict = policy.evaluate("openai", "api.openai.com", "embedding call")
    assert not verdict.allowed
    assert "explicitly denied" in verdict.reason
    assert policy.allowed_for("openai") == ()
    assert policy.denied_for("openai") == ("api.openai.com",)


def test_revoke_restores_default_deny() -> None:
    policy = Policy()
    policy.allow("anthropic", "api.anthropic.com")
    assert policy.revoke("anthropic", "api.anthropic.com") is True
    assert policy.revoke("anthropic", "api.anthropic.com") is False

    verdict = policy.evaluate("anthropic", "api.anthropic.com", "messages")
    assert not verdict.allowed


@pytest.mark.parametrize(
    "bad_dest",
    [
        "",
        "   ",
        "https://api.openai.com",
        "api.openai.com/v1/chat",
        "api.openai.com:443",
        "*.openai.com",
        "evil.com@api.openai.com",
        "-badlabel.com",
        "double..dot.com",
    ],
)
def test_normalize_destination_rejects_malformed_inputs(bad_dest: str) -> None:
    with pytest.raises(ValueError):
        normalize_destination(bad_dest)

    policy = Policy()
    verdict = policy.evaluate("openai", bad_dest, "test purpose")
    assert not verdict.allowed


def test_policy_serialization_roundtrip() -> None:
    policy = Policy()
    policy.allow("openai", "api.openai.com")
    policy.deny("openai", "telemetry.example.com")
    policy.allow_global("internal-gateway.local")

    restored = Policy.from_dict(policy.to_dict())
    assert restored.allowed_for("openai") == (
        "api.openai.com",
        "internal-gateway.local",
    )
    assert restored.denied_for("openai") == ("telemetry.example.com",)


def test_remove_key_clears_per_key_rules() -> None:
    policy = Policy()
    policy.allow("temp", "api.example.com")
    policy.remove_key("temp")
    assert policy.allowed_for("temp") == ()
