"""``artzain policy promote`` and ``artzain policy retire`` when the team asks
for a second approver.

While a team's second approver setting is on, the engine answers a bundle's
promotion, and the retirement of an active bundle, with ``202``: the request
is filed (a retirement's is sealed too) and waits until another owner or an
admin of the team approves it, and the bundle keeps the status it had. The
command read anything but ``200`` as a failure, so a request the engine had
accepted was reported as ``promote failed (202)`` and the command exited
non-zero. What this pins:

  - a ``202`` prints that the request waits for a second approver, names the
    bundle, repeats the engine's own message and the status the bundle keeps,
    and the command ends with status 0;
  - a ``200`` prints what it printed before;
  - any other status still ends the command with the engine's words.

The answers below are the engine's (``application/api/policy_bundles.py``);
nothing is sent anywhere.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from artzain import cli

BASE = "https://engine.example"
BUNDLE = "01JBUNDLE0000000000000000A"

PROMOTION_WAITS = (
    "This team asks for a second approver: the promotion waits until another owner or "
    "an admin of the team approves it. Nothing is active yet."
)
RETIREMENT_WAITS = (
    "This team asks for a second approver: the retirement waits until another owner or an "
    "admin of the team approves it. The bundle is still active and still enforced."
)

SHADOW_REPORT = {"evaluated": 12, "divergence_rate": 0.25}
LOW_SHADOW = ("Promoting with only 12 shadow-evaluated decisions (< 100); "
              "regression confidence is low.")

PROMOTION_202 = {
    "id": BUNDLE, "status": "shadow", "pending_approval": True,
    "request": {
        "id": "01JREQUESTPROMOTE000000000", "bundle_id": BUNDLE, "body_sha256": "ab" * 32,
        "source": "promote", "requested_by": 7, "requested_by_display": "An owner",
        "requested_at": "2026-12-13T09:00:00Z", "retention_gap_acknowledged": False,
        "closed_at": None, "closed_by": None, "outcome": None, "reason": None,
        "name": "payments", "version": "1.4.0", "status": "shadow",
        "own": True, "can_approve": False,
    },
    "shadow_report": SHADOW_REPORT, "message": PROMOTION_WAITS, "warning": LOW_SHADOW,
}
RETIREMENT_202 = {
    "id": BUNDLE, "status": "active", "pending_approval": True,
    "request": {
        "id": "01JREQUESTRETIRE0000000000", "bundle_id": BUNDLE, "body_sha256": "ab" * 32,
        "requested_by": 7, "requested_by_display": "An owner",
        "requested_at": "2026-12-13T09:00:00Z",
        "entry": {"decision_id": "01JDECISIONRETIRE000000000", "leaf_id": "01JLEAFRETIRE0000000000000"},
        "closed_at": None, "closed_by": None, "outcome": None, "reason": None,
        "name": "payments", "version": "1.4.0", "status": "active",
        "own": True, "can_approve": False,
    },
    "message": RETIREMENT_WAITS,
}


@pytest.fixture
def engine(monkeypatch):
    """The engine's answer, and every request the command sent."""
    sent = []
    state = {"answer": (200, {})}

    def http_json(method, url, *, headers=None, body=None, timeout_sec=30.0):
        sent.append({"method": method, "url": url, "body": body})
        return state["answer"]

    monkeypatch.setattr(cli, "_http_json", http_json)
    monkeypatch.setattr(cli, "_cli_credentials", lambda: SimpleNamespace(base_url=BASE))
    monkeypatch.setattr(cli, "_policy_auth_headers", lambda creds=None: {})
    return SimpleNamespace(sent=sent, state=state)


def _run(capsys, action):
    """``(exit status, stdout, what the command ended with)`` of one command.
    A command that returns ends with status 0; one that ends with a message
    prints it to stderr and ends with status 1, as the interpreter does."""
    try:
        cli.main(["policy", action, BUNDLE])
    except SystemExit as exc:
        code = exc.code
        out = capsys.readouterr().out
        if code is None or code == 0:
            return 0, out, ""
        return (code, out, "") if isinstance(code, int) else (1, out, str(code))
    return 0, capsys.readouterr().out, ""


# -- 202: the request waits ---------------------------------------------------


def test_a_promotion_that_waits_is_not_a_failure(engine, capsys):
    engine.state["answer"] = (202, PROMOTION_202)

    status, out, ended_with = _run(capsys, "promote")

    assert (status, ended_with) == (0, "")
    assert "failed" not in out
    first, *rest = out.splitlines()
    assert first == (f"Bundle {BUNDLE} (payments 1.4.0): the promotion was accepted and waits "
                     "for a second approver.")
    assert f"  {PROMOTION_WAITS}" in rest
    assert "  status: shadow (unchanged)" in rest
    assert "  request: 01JREQUESTPROMOTE000000000" in rest
    # What a promotion that takes effect says about the shadow run is still said.
    assert f"  ! {LOW_SHADOW}" in rest
    assert "  shadow: evaluated=12 divergence_rate=0.25" in rest


def test_a_promotion_that_waits_never_reads_as_made(engine, capsys):
    engine.state["answer"] = (202, PROMOTION_202)

    _status, out, _ended_with = _run(capsys, "promote")

    assert "→" not in out
    assert "active" not in out.replace("Nothing is active yet.", "")


def test_a_retirement_that_waits_is_not_a_failure(engine, capsys):
    engine.state["answer"] = (202, RETIREMENT_202)

    status, out, ended_with = _run(capsys, "retire")

    assert (status, ended_with) == (0, "")
    assert "failed" not in out
    first, *rest = out.splitlines()
    assert first == (f"Bundle {BUNDLE} (payments 1.4.0): the retirement was accepted and waits "
                     "for a second approver.")
    assert f"  {RETIREMENT_WAITS}" in rest
    assert "  status: active (unchanged)" in rest
    assert ("  request: 01JREQUESTRETIRE0000000000, sealed as entry 01JDECISIONRETIRE000000000"
            in rest)
    assert "→" not in out and "retired" not in out


@pytest.mark.parametrize("action, noun", [("promote", "promotion"), ("retire", "retirement")])
def test_a_202_without_the_engines_words_still_says_the_bundle_stays_as_it_is(engine, capsys, action, noun):
    engine.state["answer"] = (202, {"id": BUNDLE, "pending_approval": True})

    status, out, ended_with = _run(capsys, action)

    assert (status, ended_with) == (0, "")
    assert out.splitlines() == [
        f"Bundle {BUNDLE}: the {noun} was accepted and waits for a second approver.",
        f"  The {noun} waits until another owner or an admin of the team approves it. "
        "The bundle stays as it is until then.",
    ]


@pytest.mark.parametrize("action, answer", [("promote", PROMOTION_202), ("retire", RETIREMENT_202)])
def test_the_request_is_sent_once_to_the_bundles_route(engine, capsys, action, answer):
    engine.state["answer"] = (202, answer)

    _run(capsys, action)

    assert engine.sent == [
        {"method": "POST", "url": f"{BASE}/api/v1/policy-bundles/{BUNDLE}/{action}", "body": None}]


# -- 200: as before -----------------------------------------------------------


def test_a_promotion_that_takes_effect_prints_what_it_printed(engine, capsys):
    engine.state["answer"] = (200, {"id": BUNDLE, "status": "active", "shadow_report": SHADOW_REPORT,
                                    "warning": LOW_SHADOW})

    status, out, ended_with = _run(capsys, "promote")

    assert (status, ended_with) == (0, "")
    assert out.splitlines() == [
        f"Bundle {BUNDLE} → active",
        f"  ! {LOW_SHADOW}",
        "  shadow: evaluated=12 divergence_rate=0.25",
    ]


def test_a_retirement_that_takes_effect_prints_what_it_printed(engine, capsys):
    engine.state["answer"] = (200, {"id": BUNDLE, "status": "retired", "was_active": True})

    status, out, ended_with = _run(capsys, "retire")

    assert (status, ended_with) == (0, "")
    assert out.splitlines() == [f"Bundle {BUNDLE} → retired"]


def test_a_move_to_shadow_prints_what_it_printed(engine, capsys):
    engine.state["answer"] = (200, {"id": BUNDLE, "status": "shadow"})

    status, out, ended_with = _run(capsys, "shadow")

    assert (status, ended_with) == (0, "")
    assert out.splitlines() == [f"Bundle {BUNDLE} → shadow"]


# -- anything else: a failure, in the engine's words --------------------------

ALREADY_WAITS = {
    "promote": ("A promotion of this bundle, asked for by another owner, is already waiting for "
                "approval. Approve or reject it."),
    "retire": ("A retirement of this bundle, asked for by another owner, is already waiting for "
               "approval. Approve or reject it."),
}
ROLE_CHANGED = "Your team role changed while the change was being made, so nothing changed."


@pytest.mark.parametrize("action", ["promote", "retire"])
def test_a_409_still_fails_with_the_engines_words(engine, capsys, action):
    engine.state["answer"] = (409, {"detail": ALREADY_WAITS[action]})

    status, out, ended_with = _run(capsys, action)

    assert status == 1
    assert out == ""
    assert ended_with == f"{action} failed (409): {ALREADY_WAITS[action]}"


@pytest.mark.parametrize("action", ["promote", "retire"])
def test_a_403_still_fails_with_the_engines_words(engine, capsys, action):
    engine.state["answer"] = (403, {"detail": ROLE_CHANGED})

    status, out, ended_with = _run(capsys, action)

    assert status == 1
    assert out == ""
    assert ended_with == f"{action} failed (403): {ROLE_CHANGED}"


@pytest.mark.parametrize("action", ["promote", "retire"])
def test_a_503_for_a_request_that_could_not_be_filed_still_fails(engine, capsys, action):
    detail = "This team asks for a second approver, and the request could not be saved or read."
    engine.state["answer"] = (503, {"detail": detail})

    status, _out, ended_with = _run(capsys, action)

    assert status == 1
    assert ended_with == f"{action} failed (503): {detail}"
