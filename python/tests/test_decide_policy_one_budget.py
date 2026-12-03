"""Offline ``decide()`` screens every reading of a payload under one budget.

A tool call, and a model reply that is JSON, are read as sent and as each text
decoded from them. The offline policy vote handed each reading to the
evaluator with no deadline, so each took a whole screening budget of its own.
The platform has always shared one deadline across a payload's readings; the
offline vote now does too, and running out is the same fail-closed ``deny``.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from artzain import _helpers, cloud, policy_enforcement, tool_call_contract
from artzain.decide import decide
from artzain.policy_enforcement import ClientPolicyRule, PolicyEnforcementEvaluator
from artzain.tool_call_contract import tool_call_policy_texts


def _rule(rule_id: str, pattern: str) -> ClientPolicyRule:
    return ClientPolicyRule(
        rule_id=rule_id,
        title="A rule",
        summary="A rule of the user's own.",
        category="business_policy",
        agent="compliance_monitor",
        violation_patterns=(pattern,),
        severity="high",
    )


#: Two rules, so one reading costs two searches. Neither matches the payloads.
RULES = [_rule("CPR-wire", r"\bwire transfer\b"), _rule("CPR-export", r"\bexport all\b")]

_ARGUMENTS = json.dumps({"to": "ops@example.com", "body": "The report is attached.\n"})
#: Arguments sent as a JSON string: read as sent and again decoded.
TOOL_CALL = json.dumps({"tool": "send_email", "arguments": _ARGUMENTS})
#: A reply a client parses, holding a string with an escape to decode.
JSON_REPLY = json.dumps({"answer": "The report is attached.\n", "arguments": _ARGUMENTS})
PLAIN = "The report is attached."

DECODED = [
    pytest.param("tool_call", TOOL_CALL, id="tool-call"),
    pytest.param("model_output", JSON_REPLY, id="json-reply"),
]


@pytest.fixture(autouse=True)
def _isolated(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> Any:
    """No key or audit directory from the environment, and ``RULES`` configured."""
    for name in ("COGNEXUS_POLICY_RULES_PATH", "COGNEXUS_API_KEY", "MYAPP_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("COGNEXUS_POLICY_RULES_JSON", json.dumps([r.to_dict() for r in RULES]))
    monkeypatch.setenv("COGNEXUS_PROMPT_DEFENSE_EVENTS_DIR", str(tmp_path))
    monkeypatch.setenv("COGNEXUS_CREDENTIALS_PATH", str(tmp_path / "no-profile.toml"))
    cloud.configure(api_key=None, base_url=None)
    monkeypatch.setattr(_helpers, "_policy_rules_cache", None)
    yield
    cloud.configure(api_key=None, base_url=None)


def _policy_vote(payload: str, kind: str) -> dict:
    out = decide(action="send_email", target="crm:1", payload=payload, kind=kind)
    assert out["offline"] is True
    return next(v for v in out["contributing_agents"] if v["name"] == "policy-enforcement")


@pytest.fixture
def deadlines(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    """The deadline each ``evaluate`` call of the vote was given."""
    seen: list[Any] = []
    real = PolicyEnforcementEvaluator.evaluate

    def evaluate(self: Any, text: str, rules: Any, **kwargs: Any) -> Any:
        seen.append(kwargs.get("deadline"))
        return real(self, text, rules, **kwargs)

    monkeypatch.setattr(PolicyEnforcementEvaluator, "evaluate", evaluate)
    return seen


class _SteppingClock:
    """Stands in for the ``time`` module: each reading is *step* seconds on."""

    def __init__(self, step: float) -> None:
        self._now = 100.0
        self._step = step

    def monotonic(self) -> float:
        now = self._now
        self._now += self._step
        return now


@pytest.mark.parametrize(("kind", "payload"), DECODED)
def test_the_payload_has_more_than_one_reading(kind: str, payload: str) -> None:
    """The premise of the tests below."""
    assert len(tool_call_policy_texts(payload)) >= 2


@pytest.mark.parametrize(("kind", "payload"), DECODED)
def test_every_reading_is_given_the_same_deadline(
    deadlines: list[Any], kind: str, payload: str
) -> None:
    vote = _policy_vote(payload, kind)

    assert (vote["verdict"], vote.get("error")) == ("allow", None)
    assert len(deadlines) == len(tool_call_policy_texts(payload))
    assert deadlines[0] is not None
    assert len(set(deadlines)) == 1


@pytest.mark.parametrize(("kind", "payload"), DECODED)
def test_the_readings_together_cannot_outspend_one_budget(
    monkeypatch: pytest.MonkeyPatch, kind: str, payload: str
) -> None:
    """Each search finds the clock 0.6 s on. One reading's two searches fit the
    2 s budget; the fourth search, in the second reading, does not. With a
    budget per reading every reading fitted, however many there were."""
    monkeypatch.setattr(policy_enforcement, "time", _SteppingClock(0.6))

    vote = _policy_vote(payload, kind)

    assert (vote["verdict"], vote["severity"]) == ("deny", "critical")
    assert vote["error"].startswith("PatternBudgetExceeded: ")
    assert vote["findings"] == ["policy-enforcement raised PatternBudgetExceeded"]


@pytest.mark.parametrize(("kind", "payload"), DECODED)
def test_the_budget_starts_when_the_readings_are_ready(
    monkeypatch: pytest.MonkeyPatch, deadlines: list[Any], kind: str, payload: str
) -> None:
    """Decoding a large payload takes time of its own. The budget is for
    matching, as it is on the platform, which builds the readings first."""
    clock = _SteppingClock(0.0)
    monkeypatch.setattr(policy_enforcement, "time", clock)
    real = tool_call_contract.tool_call_policy_readings

    def slow_readings(text: str) -> Any:
        clock._now += 60.0  # a minute spent decoding
        return real(text)

    monkeypatch.setattr(tool_call_contract, "tool_call_policy_readings", slow_readings)

    vote = _policy_vote(payload, kind)

    assert (vote["verdict"], vote.get("error")) == ("allow", None)
    assert set(deadlines) == {162.0}


def test_plain_text_is_one_reading_and_fits_the_same_clock(
    monkeypatch: pytest.MonkeyPatch, deadlines: list[Any]
) -> None:
    """The stepping clock refuses a payload for its reading count, not its rules."""
    monkeypatch.setattr(policy_enforcement, "time", _SteppingClock(0.6))

    vote = _policy_vote(PLAIN, "user_input")

    assert (vote["verdict"], vote.get("error")) == ("allow", None)
    assert len(deadlines) == 1
