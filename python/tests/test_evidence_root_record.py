"""The verifier's Evidence Root pin and its published record move together.

``security/evidence_root.json`` is publication channel 1 of the root's
fingerprint (ceremony runbook, section 4). The pin the verifier ships is a
literal in ``artzain.audit_verify``. Nothing read the file, so a pin could
land with no published record beside it, or the record could say one key
while the verifier pinned another. These checks close both: while the file
is absent nothing is pinned, and once it exists it is consistent with itself
and its fingerprint is one the verifier pins.

From the hardware ceremony on, the record is the hybrid one
(``cognexus-evidence-root-v2``): two keys, one fingerprint that both give,
and a signature by each over the record. ``record_problems`` reads both
kinds. Before this the test read the Ed25519 record alone, so the pull
request that publishes the ceremony's record could not have passed it
(rehearsal notes, F23).

The file lives at the engine repository's root. A checkout without that root
(the public mirror, an unpacked sdist) has no record to compare and skips.
The rule itself, ``record_problems``, is exercised below with made-up
values; the ``TEST`` key used there is a throwaway and not a real root.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Optional

import pytest

import artzain.audit_verify as av

from ._pq_v2 import HybridKeys, needs_mldsa  # noqa: TID252

_REPO = Path(__file__).resolve().parents[2]
_RECORD = _REPO / "security" / "evidence_root.json"
_IN_ENGINE_REPO = (_REPO / "application" / "security").is_dir() and (
    _REPO / "pypi-package" / "src" / "artzain").is_dir()

_BOOTSTRAP_STATUS = "bootstrap root, to be retired by a hardware ceremony"


def record_problems(record: Optional[dict[str, Any]], current: Optional[str],
                    pinned: tuple[str, ...]) -> list[str]:
    """Why *record* (``None`` when the file is absent) and the pins disagree."""
    if record is None:
        if current is not None or pinned:
            return ["a fingerprint is pinned but security/evidence_root.json does not exist"]
        return []
    problems: list[str] = []
    fingerprint = record.get("fingerprint") or ""
    if "PRIVATE KEY" in json.dumps(record):
        problems.append("the record holds a private key")
    if record.get("format") == _HYBRID_FORMAT:
        problems.extend(_hybrid_record_problems(record))
    else:
        public_key = record.get("public_key") or ""
        if record.get("format") != "cognexus-evidence-root":
            problems.append("format is not cognexus-evidence-root")
        if av._canonical_pem(public_key) != public_key:
            problems.append("public_key is not in canonical PEM form")
        if hashlib.sha256(public_key.encode("ascii", "replace")).hexdigest() != fingerprint:
            problems.append("fingerprint is not the SHA-256 of public_key")
        if record.get("key_id") != fingerprint[:16]:
            problems.append("key_id is not the first 16 hex of the fingerprint")
    if fingerprint not in pinned:
        problems.append("the record's fingerprint is not one the verifier pins")
    if (pinned[-1] if pinned else None) != current:
        problems.append("the current pin is not the last entry of the pinned set")
    if record.get("custody") == "software" and (
            record.get("status") != _BOOTSTRAP_STATUS
            or not record.get("hardware_ceremony_target")):
        problems.append("a software root's record lacks the bootstrap label or its target date")
    return problems


_HYBRID_FORMAT = "cognexus-evidence-root-v2"


def _hybrid_record_problems(record: dict[str, Any]) -> list[str]:
    """What is wrong with a hybrid root record, apart from its pin.

    The rules are those of the engine's ``verify_root_record_v2``, read with
    the verifier's own helpers: the keys are one Ed25519 and one ML-DSA-87
    key, each entry shows that key's own ``key_id`` and ``fingerprint`` and
    says where the key is kept, ``fingerprint`` is the one the two keys give,
    and both keys signed the record. A record whose signatures cannot be
    checked here is a problem and never a pass.
    """
    problems: list[str] = []
    if record.get("format_version") != 2:
        problems.append("format_version is not 2")
    keys = record.get("keys")
    if not isinstance(keys, list) or not all(isinstance(k, dict) for k in keys):
        return problems + ["keys is not a list of key entries"]
    for entry in keys:
        alg, pem = entry.get("alg"), entry.get("public_key")
        if not isinstance(pem, str) or av._canonical_pem(pem) != pem:
            problems.append(f"the {alg} key is not in canonical PEM form")
            continue
        if entry.get("key_id") != av._pem_key_id(pem) or entry.get(
                "fingerprint") != av._pem_fingerprint(pem):
            problems.append(f"the {alg} entry's key_id or fingerprint is not that key's")
        if not isinstance(entry.get("custody"), str) or not entry.get("custody"):
            problems.append(f"the {alg} entry does not say where the key is kept")
    if record.get("fingerprint") != av.root_keys_fingerprint(keys):
        problems.append("fingerprint is not the one the two keys give")
    if not av.mldsa_available():
        problems.append("the record's signatures were not checked: the installed "
                        "cryptography has no ML-DSA")
    else:
        bare = [{"alg": k.get("alg"), "public_key": k.get("public_key")} for k in keys]
        problem = av._v2_signatures_problem(record, bare)
        if problem:
            problems.append(f"the record is not signed by both of its keys: {problem}")
    said = " ".join([str(record.get("status") or "")] + [
        str(k.get("custody") or "") for k in keys]).lower()
    if any(word in said for word in ("test", "rehearsal", "throwaway")):
        problems.append("the record says it is a test or rehearsal record")
    return problems


@pytest.mark.skipif(not _IN_ENGINE_REPO, reason="not the engine repository: no record to compare")
def test_the_pin_and_the_published_record_agree():
    record = json.loads(_RECORD.read_text(encoding="utf-8")) if _RECORD.exists() else None
    assert record_problems(record, av.EVIDENCE_ROOT_FINGERPRINT,
                           tuple(av.EVIDENCE_ROOT_FINGERPRINTS)) == []


# ---------------------------------------------------------------------------
# The rule, against made-up values
# ---------------------------------------------------------------------------

#: TEST key, generated for this file and used nowhere else. Not a root.
_TEST_PEM = ("-----BEGIN PUBLIC KEY-----\n"
             "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n"
             "-----END PUBLIC KEY-----\n")
_TEST_FP = hashlib.sha256(_TEST_PEM.encode("ascii")).hexdigest()


def _record(**changes: Any) -> dict[str, Any]:
    base = {"format": "cognexus-evidence-root", "format_version": 1, "algorithm": "ed25519",
            "fingerprint": _TEST_FP, "key_id": _TEST_FP[:16], "public_key": _TEST_PEM,
            "ceremony_date": "2026-11-15"}
    base.update(changes)
    return base


def test_nothing_pinned_and_no_record_is_consistent():
    assert record_problems(None, None, ()) == []


def test_a_record_with_its_fingerprint_pinned_is_consistent():
    assert record_problems(_record(), _TEST_FP, (_TEST_FP,)) == []
    labelled = _record(custody="software", status=_BOOTSTRAP_STATUS,
                       hardware_ceremony_target="2027-02-15")
    assert record_problems(labelled, _TEST_FP, (_TEST_FP,)) == []


def test_a_retired_root_keeps_its_place_before_the_current_pin():
    newer = "ab" * 32
    assert record_problems(_record(), newer, (_TEST_FP, newer)) == []


@pytest.mark.parametrize("record, current, pinned, expected", [
    (None, _TEST_FP, (_TEST_FP,), "does not exist"),
    (None, None, (_TEST_FP,), "does not exist"),
    (_record(), None, (), "not one the verifier pins"),
    (_record(), "cd" * 32, ("cd" * 32,), "not one the verifier pins"),
    (_record(fingerprint="ef" * 32, key_id="ef" * 8), "ef" * 32, ("ef" * 32,),
     "not the SHA-256 of public_key"),
    (_record(key_id="0" * 16), _TEST_FP, (_TEST_FP,), "key_id"),
    (_record(public_key=_TEST_PEM.replace("\n", "\r\n")), _TEST_FP, (_TEST_FP,), "canonical"),
    (_record(format="something-else"), _TEST_FP, (_TEST_FP,), "format"),
    (_record(), None, (_TEST_FP,), "last entry"),
    (_record(custody="software"), _TEST_FP, (_TEST_FP,), "bootstrap label"),
    (_record(custody="software", status=_BOOTSTRAP_STATUS), _TEST_FP, (_TEST_FP,),
     "bootstrap label"),
    (_record(note="-----BEGIN PRIVATE KEY-----"), _TEST_FP, (_TEST_FP,), "private key"),
])
def test_each_way_the_pin_and_the_record_can_drift_is_named(record, current, pinned, expected):
    assert any(expected in problem for problem in record_problems(record, current, pinned))


# ---------------------------------------------------------------------------
# The hybrid record (the ceremony's), against records made for this file
# ---------------------------------------------------------------------------

_GOLDEN_RECORD = Path(__file__).parent / "golden" / "pq-v2" / "root-record.json"



def _hybrid_record(change=None) -> dict[str, Any]:
    """A hybrid root record signed by two keys made for this call. Not a root.

    *change* alters the body before both keys sign it, so a case breaks the
    one rule it is about and leaves the signatures good.
    """
    keys = HybridKeys()
    public = keys.public_keys
    body = {
        "format": _HYBRID_FORMAT, "format_version": 2, "ceremony_date": "2027-02-15",
        "fingerprint": av.root_keys_fingerprint(public),
        "keys": [{"alg": k["alg"], "public_key": k["public_key"],
                  "key_id": av._pem_key_id(k["public_key"]),
                  "fingerprint": av._pem_fingerprint(k["public_key"]),
                  "custody": "hardware security module"} for k in public],
    }
    if change is not None:
        change(body)
    return keys.sign(body)


def _pinned(record: dict[str, Any]) -> list[str]:
    fingerprint = record.get("fingerprint") or ""
    return record_problems(record, fingerprint, (fingerprint,))


@needs_mldsa
def test_a_hybrid_record_with_its_fingerprint_pinned_is_consistent():
    assert _pinned(_hybrid_record()) == []


@needs_mldsa
def test_a_hybrid_root_takes_its_place_after_the_bootstrap_pin():
    record = _hybrid_record()
    assert record_problems(record, record["fingerprint"], (_TEST_FP, record["fingerprint"])) == []


@needs_mldsa
def test_the_committed_test_record_is_consistent_and_is_refused_as_a_test_record():
    """The golden record is what the ceremony helper writes, made with
    throwaway keys. Everything about it holds, and it says what it is: the
    one problem is that a test record is not a record to publish."""
    record = json.loads(_GOLDEN_RECORD.read_text(encoding="utf-8"))
    assert _pinned(record) == ["the record says it is a test or rehearsal record"]


@needs_mldsa
def test_a_hybrid_record_nobody_pins_is_named():
    record = _hybrid_record()
    assert record_problems(record, _TEST_FP, (_TEST_FP,)) == [
        "the record's fingerprint is not one the verifier pins"]


def _set(path: tuple, value: Any):
    def change(body: dict[str, Any]) -> None:
        target = body
        for step in path[:-1]:
            target = target[step]
        if value is _DROP:
            del target[path[-1]]
        else:
            target[path[-1]] = value
    return change


_DROP = object()


@needs_mldsa
@pytest.mark.parametrize("change, expected", [
    (_set(("format_version",), 1), "format_version is not 2"),
    (_set(("fingerprint",), "ab" * 32), "not the one the two keys give"),
    (_set(("keys", 0, "key_id"), "0" * 16), "the ed25519 entry's key_id or fingerprint"),
    (_set(("keys", 1, "fingerprint"), "0" * 64), "the ml-dsa-87 entry's key_id or fingerprint"),
    (_set(("keys", 0, "custody"), _DROP), "the ed25519 entry does not say where the key is kept"),
    (_set(("keys", 1, "custody"), ""), "the ml-dsa-87 entry does not say where the key is kept"),
    (_set(("keys", 1, "custody"), "throwaway test key, discarded"), "test or rehearsal record"),
    (_set(("status",), "Rehearsal of 5 February 2027"), "test or rehearsal record"),
    (_set(("note",), "-----BEGIN PRIVATE KEY-----"), "private key"),
])
def test_each_way_a_hybrid_record_can_be_wrong_is_named(change, expected):
    problems = _pinned(_hybrid_record(change))
    assert any(expected in problem for problem in problems), problems
    assert len(problems) == 1, problems


@needs_mldsa
def test_a_hybrid_record_with_a_key_in_another_line_ending_is_named():
    def crlf(body: dict[str, Any]) -> None:
        body["keys"][0]["public_key"] = body["keys"][0]["public_key"].replace("\n", "\r\n")
    problems = _pinned(_hybrid_record(crlf))
    assert "the ed25519 key is not in canonical PEM form" in problems, problems


@needs_mldsa
@pytest.mark.parametrize("damage, expected", [
    (lambda r: r.__setitem__("ceremony_date", "2027-02-16"), "does not verify"),
    (lambda r: r.__setitem__("signatures", r["signatures"][:1]), "no ml-dsa-87 signature"),
    (lambda r: r.__setitem__("signatures", r["signatures"][1:]), "no ed25519 signature"),
    (lambda r: r.pop("signatures"), "no signatures list"),
    (lambda r: r.__setitem__("signatures", r["signatures"][::-1]), "not sorted by algorithm"),
])
def test_a_hybrid_record_both_keys_did_not_sign_is_named(damage, expected):
    record = _hybrid_record()
    damage(record)
    problems = _pinned(record)
    assert len(problems) == 1 and "not signed by both of its keys" in problems[0], problems
    assert expected in problems[0], problems


@needs_mldsa
def test_a_hybrid_record_signed_by_one_key_twice_is_named():
    """Each algorithm's signature is checked as that algorithm: the Ed25519
    signature under the ML-DSA label is no second signature."""
    record = _hybrid_record()
    record["signatures"][1] = {**record["signatures"][1], "sig": record["signatures"][0]["sig"]}
    problems = _pinned(record)
    assert len(problems) == 1 and "the ml-dsa-87 signature does not verify" in problems[0], problems


@needs_mldsa
def test_a_hybrid_record_with_one_key_is_named():
    record = _hybrid_record()
    record["keys"] = record["keys"][:1]
    problems = _pinned(record)
    assert any("not the one the two keys give" in p for p in problems), problems
    assert any("no ml-dsa-87 key" in p for p in problems), problems


@needs_mldsa
def test_a_hybrid_record_is_never_passed_where_its_signatures_cannot_be_checked(monkeypatch):
    record = _hybrid_record()
    monkeypatch.setattr(av, "_mldsa87_public_key_type", lambda: None)
    assert _pinned(record) == [
        "the record's signatures were not checked: the installed cryptography has no ML-DSA"]


def test_keys_that_are_not_a_list_are_named_without_a_traceback():
    for keys in (None, "ed25519", {"alg": "ed25519"}, [None]):
        record = {"format": _HYBRID_FORMAT, "format_version": 2, "fingerprint": _TEST_FP,
                  "keys": keys}
        assert "keys is not a list of key entries" in record_problems(
            record, _TEST_FP, (_TEST_FP,))
