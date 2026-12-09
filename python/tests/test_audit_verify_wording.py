"""What ``artzain audit verify`` says under its verdict, and how it labels a
warning (auditor journey plan, WP 2.5; decision D8, approved 13 November
2026).

The printed verdict is ``VERIFIED, SIGNED (bundle keys)``. ``--json`` keeps
the attestation value ``SIGNED-BUNDLE-KEYS``. Under the verdict, one line
says in plain words what held, and one says what the keys are tied to.
Each warning on the text path starts
``Expected:`` (what a filtered export always shows) or ``Check:`` (something
to act on); one this release does not know reads ``Check:``. The result's
``warnings`` and the ``--json`` output keep the warning text as it was, so a
script that reads them sees no change.
"""

from __future__ import annotations

import contextlib
import io
import json

import pytest

import artzain.audit_verify as av
from artzain import cli
from artzain.audit_verify import VerifyResult, warning_label

_HELD = "Every entry matches its hash and links to the one before, and each seal covers its entries."
_SIGNED = (
    "Every signature checks against the keys in this bundle. The bundle's "
    "deployment did not hold a certificate under the CogNEXUS Labs Evidence "
    "Root when it signed.")
#: Decision D8's line for ATTESTED, word for word.
_ATTESTED = "The signing keys chain to the CogNEXUS Labs Evidence Root."


def _run(monkeypatch, result: VerifyResult, *argv):
    monkeypatch.setattr(av, "verify_bundle", lambda *a, **k: result)
    out = io.StringIO()
    with contextlib.redirect_stdout(out), pytest.raises(SystemExit) as exit_:
        cli.main(["audit", "verify", "b.zip", *argv])
    return exit_.value.code, out.getvalue().splitlines()


def _intact(**fields) -> VerifyResult:
    res = VerifyResult(ok=True, attestation="SIGNED-BUNDLE-KEYS", leaves_checked=5, seals_checked=1,
                       signatures_checked=6)
    for k, v in fields.items():
        setattr(res, k, v)
    return res


def test_a_signed_bundle_keys_result_says_what_held_and_what_the_keys_are_tied_to(monkeypatch):
    code, lines = _run(monkeypatch, _intact())

    assert code == 0
    i = next(n for n, line in enumerate(lines)
             if line.startswith("VERIFIED, SIGNED (bundle keys):"))
    start = i + 2 if lines[i + 1] == "intact." else i + 1
    body = []
    for line in lines[start:]:
        if line.startswith("  "):
            break
        body.append(line)
    assert " ".join(body) == f"{_HELD} {_SIGNED}"
    assert all(len(line) <= 90 for line in lines)


def test_without_cryptography_the_second_line_says_no_signature_was_checked(monkeypatch):
    code, lines = _run(monkeypatch, _intact(signatures_skipped=True, signatures_checked=0))

    i = lines.index("VERIFIED, SIGNED (bundle keys): leaf hashes, chain links, Merkle roots intact.")
    assert " ".join(lines[i + 1:i + 4]) == (
        f"{_HELD} No signature was checked: install 'artzain[verify]' and run again before relying on this.")


def test_an_attested_bundle_names_the_evidence_root_as_cognexus_labs(monkeypatch):
    code, lines = _run(monkeypatch, _intact(attestation="ATTESTED"))

    i = lines.index("VERIFIED, ATTESTED: leaf hashes, chain links, Merkle roots and signatures intact.")
    assert " ".join(lines[i + 1:i + 3]) == _HELD
    assert lines[i + 3] == _ATTESTED


def test_a_failed_bundle_gets_no_explanation_lines(monkeypatch):
    res = VerifyResult()
    res._fail(3, "chain linkage broken")
    code, lines = _run(monkeypatch, res)

    assert code == 1
    assert not any(line.startswith(("Every entry", "The signatures check")) for line in lines)
    assert lines[-1] == "FAILED at seq 3: chain linkage broken"


@pytest.mark.parametrize("warning", [
    av._PER_RECORD_SUMMARIES["seq_gaps"].format(n=3),
    av._PER_RECORD_SUMMARIES["seal_chain_gaps"].format(n=1),
    av._PER_RECORD_SUMMARIES["partial_seals"].format(n=2),
    av._PER_RECORD_SUMMARIES["partial_seals_proved"].format(n=4),
    av._SEAL_CHAIN_GAPS_COVERING.format(n="1,204"),
    av._seq_gap_detail(2, 4),
    av._seal_chain_gap_detail("01JZX4SEAL", covering=False),
    av._seal_chain_gap_detail("01JZX4SEAL", covering=True),
    av._partial_seal_detail("S0", 3, 9, proved=False),
    av._partial_seal_detail("S0", 3, 8, proved=True),
    av._handover_unregistered_warning("aaaa", "bbbb", ["bbbb"]),
    av._handover_unregistered_warning("aaaa", "bbbb", ["aaaa", "bbbb"]),
])
def test_what_a_filtered_export_always_shows_is_expected(warning):
    assert warning_label(warning) == "Expected"


@pytest.mark.parametrize("warning", [
    "cryptography not installed; signatures not verified (pip install 'artzain[verify]')",
    "signed manifest not verified (cryptography missing); its records are still compared",
    "signed manifest present but not verified (cryptography missing)",
    "signed manifest key 0123456789abcdef is not in the bundle, so custody is not verified",
    "certified bundle without a signed manifest",
    "key handovers are checked for self-consistency only; the manifest is not trusted",
    "key 0123456789abcdef: no handover names it (second process, or not authorized)",
    "key handover aaaa->bbbb not verified (cryptography missing)",
    "a warning a later release adds",
])
def test_anything_else_is_a_check(warning):
    assert warning_label(warning) == "Check"


def test_the_text_path_labels_each_warning(monkeypatch):
    seq = av._PER_RECORD_SUMMARIES["seq_gaps"].format(n=3)
    custody = "certified bundle without a signed manifest"
    code, lines = _run(monkeypatch, _intact(warnings=[seq, custody]))

    assert f"  Expected: {seq}" in lines
    assert f"  Check: {custody}" in lines
    assert not any(line.startswith("  ! ") for line in lines)


def test_json_keeps_the_warning_text_as_it_was(monkeypatch):
    custody = "certified bundle without a signed manifest"
    code, lines = _run(monkeypatch, _intact(warnings=[custody]), "--json")

    body = json.loads("\n".join(lines))
    assert body["warnings"] == [custody]
    assert "warning_labels" not in body and "explanation" not in body


def test_the_attested_line_is_d8s_word_for_word(monkeypatch):
    code, lines = _run(monkeypatch, _intact(attestation="ATTESTED"))

    assert code == 0
    assert lines[-1] == _ATTESTED
    assert lines.count(_ATTESTED) == 1


@pytest.mark.parametrize("root", ["the CogNEXUS Labs Evidence Root", "the root you supplied",
                                  "a retired CogNEXUS Labs root"])
def test_no_verdict_explanation_line_says_certified(root):
    explanations = [cli._HELD_LINE, cli._SIGNED_BUNDLE_KEYS_LINE, cli._signing_keys_line(root)]

    assert cli._signing_keys_line(root) == f"The signing keys chain to {root}."
    assert not [line for line in explanations if "certified" in line.lower()]


def _verify_help() -> str:
    out = io.StringIO()
    with contextlib.redirect_stdout(out), pytest.raises(SystemExit):
        cli.main(["audit", "verify", "--help"])
    return " ".join(out.getvalue().split())


def test_the_verify_help_says_what_the_merkle_check_proves():
    text = _verify_help()

    assert ("Check every leaf hash and chain link, and prove each exported decision's "
            "inclusion under its sealed Merkle root") in text
    assert "Recompute every" not in text
