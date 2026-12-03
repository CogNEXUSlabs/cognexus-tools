"""Rules from ``COGNEXUS_POLICY_RULES_JSON`` or ``_PATH`` load whole or not at all.

The loader kept what it understood of a rule list and dropped the rest without
a word: an entry that is not an object, a rule whose ``violation_patterns``
was misspelt (left with no pattern), a pattern that does not compile. Each
left a list that loaded and a rule that never fired. A severity written
``High`` ranked as ``low``, so a match on it refused nothing.

Such a list is now refused as a list that does not parse is:
``screen_client_policy()`` raises, naming the rule and the fault, and offline
``decide()``'s policy vote is a ``deny`` carrying the error. A severity is
read in any case.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from artzain import _helpers, cloud
from artzain._helpers import (
    load_client_policy_rules,
    screen_client_policy,
    should_block_policy,
)
from artzain.decide import decide

PROMISE = "I can promise you a 40% discount if you sign today."
CLEAN = "The quarterly report is attached."


def _rule(**changes: Any) -> dict[str, Any]:
    """The SDK guide's example rule."""
    rule: dict[str, Any] = {
        "rule_id": "CPR-discounts",
        "title": "No discount promises",
        "summary": "Account managers must not promise discounts to customers.",
        "category": "business_policy",
        "agent": "compliance_monitor",
        "source_refs": [],
        "violation_patterns": [r"promise.{0,40}discount"],
        "severity": "high",
    }
    rule.update(changes)
    return rule


def _misspelt() -> dict[str, Any]:
    rule = _rule()
    rule["violation_pattern"] = rule.pop("violation_patterns")
    return rule


@pytest.fixture(autouse=True)
def _isolated(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> Any:
    """No key, rules or audit directory from the environment, and a fresh cache."""
    for name in (
        "COGNEXUS_POLICY_RULES_JSON",
        "COGNEXUS_POLICY_RULES_PATH",
        "COGNEXUS_API_KEY",
        "MYAPP_API_KEY",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("COGNEXUS_PROMPT_DEFENSE_EVENTS_DIR", str(tmp_path))
    monkeypatch.setenv("COGNEXUS_CREDENTIALS_PATH", str(tmp_path / "no-profile.toml"))
    cloud.configure(api_key=None, base_url=None)
    monkeypatch.setattr(_helpers, "_policy_rules_cache", None)
    yield
    cloud.configure(api_key=None, base_url=None)


def _configure(monkeypatch: pytest.MonkeyPatch, how: str, rules: list[Any], tmp_path: Any) -> None:
    raw = json.dumps(rules)
    if how == "json":
        monkeypatch.setenv("COGNEXUS_POLICY_RULES_JSON", raw)
    else:
        path = tmp_path / "rules.json"
        path.write_text(raw, encoding="utf-8")
        monkeypatch.setenv("COGNEXUS_POLICY_RULES_PATH", str(path))


def _policy_vote(payload: str) -> tuple[dict, dict]:
    out = decide(action="send_email", target="crm:1", payload=payload, kind="user_input")
    assert out["offline"] is True
    vote = next(v for v in out["contributing_agents"] if v["name"] == "policy-enforcement")
    return out, vote


@pytest.mark.parametrize("how", ["json", "path"])
@pytest.mark.parametrize(
    ("rules", "says"),
    [
        pytest.param([_rule(), "CPR-second"], "rules[1] is not an object", id="not-an-object"),
        pytest.param([_misspelt()], "'violation_pattern'", id="misspelt-field"),
        pytest.param(
            [_rule(violation_patterns=[r"promise(.{0,40}discount"])],
            "violation_patterns[0] does not compile",
            id="pattern-does-not-compile",
        ),
        pytest.param(
            [_rule(violation_patterns=r"promise.{0,40}discount")],
            "violation_patterns is str, not a list of strings",
            id="patterns-not-a-list",
        ),
        pytest.param([_rule(severity="urgent")], "severity 'urgent'", id="unknown-severity"),
        pytest.param(
            [_rule(violation_patterns=[""])],
            "violation_patterns[0] is empty",
            id="empty-pattern",
        ),
        pytest.param(
            [_rule(violation_patterns=[r"(a+)+$"])],
            "rules[0] (CPR-discounts): violation_patterns[0] is refused",
            id="pattern-refused-for-its-cost",
        ),
    ],
)
def test_a_rule_that_cannot_be_read_in_full_refuses_the_list(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any, how: str, rules: list[Any], says: str
) -> None:
    _configure(monkeypatch, how, rules, tmp_path)

    with pytest.raises(ValueError) as raised:
        screen_client_policy(CLEAN, source="unit-test")
    with pytest.raises(ValueError):
        load_client_policy_rules()
    out, vote = _policy_vote(CLEAN)

    # ``PatternTooCostly``, a ``ValueError``, for the pattern refused for its cost.
    name = type(raised.value).__name__
    assert name == ("PatternTooCostly" if "is refused" in says else "ValueError")
    assert says in str(raised.value)
    assert (vote["verdict"], vote["severity"]) == ("deny", "critical")
    assert vote["error"].startswith(f"{name}: ")
    assert says in vote["error"]
    assert vote["findings"] == [f"policy-enforcement raised {name}"]
    assert out["outcome"] == "deny"


@pytest.mark.parametrize("how", ["json", "path"])
@pytest.mark.parametrize("written", ["High", "HIGH", "Critical"])
def test_a_severity_written_with_capitals_refuses_what_it_matches(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any, how: str, written: str
) -> None:
    _configure(monkeypatch, how, [_rule(severity=written)], tmp_path)

    report = screen_client_policy(PROMISE, source="unit-test")
    out, vote = _policy_vote(PROMISE)

    assert [(f.rule_id, f.severity) for f in report.findings] == [
        ("CPR-discounts", written.lower())
    ]
    assert should_block_policy(report) is True
    assert (vote["verdict"], vote["severity"]) == ("deny", written.lower())
    assert out["outcome"] == "deny"


@pytest.mark.parametrize("how", ["json", "path"])
def test_a_well_formed_list_loads_as_before(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any, how: str
) -> None:
    _configure(monkeypatch, how, [_rule()], tmp_path)

    rules = load_client_policy_rules()
    clean_out, _vote = _policy_vote(CLEAN)
    promise_out, _vote = _policy_vote(PROMISE)

    assert rules[0].to_dict() == _rule()
    assert clean_out["outcome"] == "allow"
    assert promise_out["outcome"] == "deny"


def test_rules_the_server_serves_are_read_as_before(monkeypatch: pytest.MonkeyPatch) -> None:
    """The fetched list is the platform's, which may add a field to a rule
    before this SDK knows it: only the user's own file is refused for one."""
    row = _rule(severity="High")
    row["added_by_a_later_platform"] = True
    monkeypatch.setattr(cloud, "_fetch_policy_rules", lambda creds, **_kwargs: [row])
    cloud.configure(api_key="cnx_test_key_not_real", base_url="https://example.test")

    rules = load_client_policy_rules()

    assert [(r.rule_id, r.severity) for r in rules if r.rule_id == "CPR-discounts"] == [
        ("CPR-discounts", "high")
    ]
