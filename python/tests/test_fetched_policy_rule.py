"""One fetched row the reader refuses does not drop the rest of the list."""

from __future__ import annotations

import logging
from typing import Any

import pytest

from artzain import _helpers, cloud
from artzain._helpers import load_client_policy_rules, screen_client_policy
from artzain.policy_enforcement import ClientPolicyRule


def _row(rule_id: str, **over: Any) -> dict[str, Any]:
    row = {
        "rule_id": rule_id,
        "title": rule_id,
        "violation_patterns": ["alpha"],
        "severity": "high",
    }
    row.update(over)
    return row


def _fetch(rows: list[dict[str, Any]], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_helpers, "_policy_rules_cache", None)
    monkeypatch.setattr(cloud, "_fetch_policy_rules", lambda creds, **_kw: rows)
    cloud.configure(api_key="cnx_test_key_not_real", base_url="https://example.test")


def test_an_unknown_field_on_a_fetched_row_does_not_fail_the_fetch(monkeypatch, caplog):
    _fetch([_row("CPR-counted", pattern_count=1), _row("CPR-notes", notes="later")], monkeypatch)
    with caplog.at_level(logging.WARNING, logger="artzain.security"):
        rules = load_client_policy_rules()
    assert [r.rule_id for r in rules if r.rule_id.startswith("CPR-")] == [
        "CPR-counted", "CPR-notes",
    ]
    assert "fetch failed" not in caplog.text


def test_one_row_the_reader_refuses_leaves_the_others(monkeypatch, caplog):
    real = ClientPolicyRule.compiled_patterns

    def compiled(self):
        if self.rule_id == "CPR-unusable":
            raise ValueError("does not compile")
        return real(self)

    monkeypatch.setattr(ClientPolicyRule, "compiled_patterns", compiled)
    _fetch([
        _row("CPR-sound"),
        _row("CPR-rank", severity="info"),
        _row("CPR-unusable"),
    ], monkeypatch)
    with caplog.at_level(logging.WARNING, logger="artzain.security"):
        rules = load_client_policy_rules()
        report = screen_client_policy("alpha", source="unit-test", rules=rules)
    kept = [r.rule_id for r in rules if r.rule_id.startswith("CPR-")]
    assert kept == ["CPR-sound"]
    assert report.violation_count == 1
    assert "CPR-rank" in caplog.text and "CPR-unusable" in caplog.text
    assert "fetch failed" not in caplog.text
