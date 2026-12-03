"""An offline policy vote screens every reading of one payload under one budget."""

from __future__ import annotations

from artzain.decide import _offline_policy_vote
from artzain.policy_enforcement import PolicyEnforcementEvaluator


def _record_deadlines(monkeypatch):
    seen = []
    real = PolicyEnforcementEvaluator.evaluate

    def wrapped(self, text, rules, **kwargs):
        seen.append(kwargs.get("deadline"))
        return real(self, text, rules, **kwargs)

    monkeypatch.setattr(PolicyEnforcementEvaluator, "evaluate", wrapped)
    monkeypatch.setattr("artzain._helpers._offline_policy_rules", lambda: [])
    return seen


def test_a_tool_call_shares_one_screening_deadline(monkeypatch):
    seen = _record_deadlines(monkeypatch)
    payload = (
        '{"tool": "send_email", "arguments": {"body": "one"}, '
        '"arguments": {"body": "two"}}'
    )
    _offline_policy_vote(payload, "tool_call")
    assert len(seen) >= 2
    assert len(set(seen)) == 1
    assert seen[0] is not None


def test_a_json_reply_shares_one_screening_deadline(monkeypatch):
    seen = _record_deadlines(monkeypatch)
    payload = '{"reply": "one", "reply": "two"}'
    _offline_policy_vote(payload, "model_output")
    assert len(seen) >= 2
    assert len(set(seen)) == 1
    assert seen[0] is not None
