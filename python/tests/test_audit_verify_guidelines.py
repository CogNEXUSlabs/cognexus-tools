"""The guideline records of a bundle, each against its change entry (auditor
journey plan of December 2026, work package K1).

An export ships ``guidelines.jsonl`` when a guideline limit of its team was
in force in the window or a decision in it was checked against one. Each line
holds a revision's stored text (``body``), the text's SHA-256
(``body_sha256``) and the leaf of the ``set_guideline`` entry that sealed it
(``leaf_id``). The signed manifest commits the file by its digest, and until
this release the verifier stopped there: the bundle's README gave the check
of a line as steps by hand. The verifier now makes those steps, and no more:

* the text must hash to the line's own digest;
* that digest must be the ``payload_sha256`` of the entry the line names,
  when the bundle holds the entry, in ``leaves.jsonl`` or in
  ``governing-leaves.jsonl``;
* a line whose entry is outside the bundle is not a failure. It is counted,
  and a warning says so, so that the count of lines that match never reads
  as every line;
* a bundle whose signed manifest lists no ``guidelines.jsonl`` is read as
  before, and nothing is said about guidelines.

The four counts are properties of the result, not fields, so the result's
shape and the captured outcomes of the bundles without the file do not move.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import pytest

import artzain.audit_verify as av
from artzain import cli
from artzain.audit_verify import VerifyResult, verify_bundle, warning_label

from .test_audit_verify import (  # noqa: TID252 - the tamper matrix's own builders
    _GENESIS,
    _HAVE_CRYPTO,
    _build_bundle,
    _canonical,
    _genuine_leaf,
    _read_leaves,
    _run_cli,
    _Signer,
    _write_leaves,
)
from .test_audit_verify_companions import _manifest  # noqa: TID252

pytestmark = pytest.mark.skipif(not _HAVE_CRYPTO, reason="cryptography not installed")

FILE = "guidelines.jsonl"
GOVERNING = "governing-leaves.jsonl"

_LIMIT = "01JZLIMIT0000000000000000A"
_MALFORMED = "malformed record"
_TEXT = "text does not hash to body_sha256"
_ENTRY = "body_sha256 is not the change entry's payload_sha256"


def _stored(maximum: int, reason: str = "Zoë's desk") -> str:
    """A revision's text as the store holds it. The verifier hashes it and
    never parses it."""
    return json.dumps({"title": "Discount authority", "maximum": maximum, "unit": "percent",
                       "above_limit": "review", "mode": "enforce", "reason": reason},
                      ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


#: Revision 1 was saved before the window (its entry is a governing record),
#: revision 2 inside it (its entry is the leaf at seq 2).
_FIRST, _SECOND = _stored(10), _stored(15)


def _reseal(d: Path, signer, changes: dict[int, dict[str, Any]]) -> None:
    """Apply *changes* (seq -> fields of the leaf body) to ``_build_bundle``'s
    leaves and sign the chain and the seal again, as a log that sealed those
    entries would hold them."""
    leaves, prev = _read_leaves(d), _GENESIS
    for leaf in leaves:
        leaf.update(changes.get(leaf["seq"], {}))
        leaf["prev_leaf_hash"] = prev
        body = {k: leaf[k] for k in av._LEAF_BODY_FIELDS}
        prev = leaf["leaf_hash"] = hashlib.sha256(_canonical(body)).hexdigest()
        leaf["sig"] = signer.sign(prev.encode("ascii"))
    _write_leaves(d, leaves)
    seal = json.loads((d / "seals.jsonl").read_text(encoding="utf-8"))
    seal["merkle_root"] = av._merkle_root([leaf["leaf_hash"] for leaf in leaves])
    seal["seal_hash"] = hashlib.sha256(
        _canonical({k: seal[k] for k in av._SEAL_BODY_FIELDS})).hexdigest()
    seal["sig"] = signer.sign(seal["seal_hash"].encode("ascii"))
    (d / "seals.jsonl").write_text(json.dumps(seal, sort_keys=True) + "\n", encoding="utf-8")


def _governing_entry(signer, text: str = _FIRST) -> dict:
    """A line of ``governing-leaves.jsonl``: the entry as ``leaves.jsonl``
    would hold it, the rule that chose it, its proof and its seal. The
    verifier reads the entry alone."""
    leaf = _genuine_leaf(signer, 90, action="set_guideline", target=f"guideline:{_LIMIT}", tag="g")
    leaf["payload_sha256"] = _sha(text)
    return {"leaf": leaf, "governing": "guideline_in_force", "proof": [], "seal": {"seal_id": "S9"}}


def _line(revision: int, leaf_id: Optional[str], text: Optional[str], *,
          digest: Optional[str] = None, **more: Any) -> dict:
    """A line as ``services.evidence_guidelines`` writes it."""
    return {"limit_id": _LIMIT, "revision_id": f"01JZREV{revision:019d}", "revision": revision,
            "leaf_id": leaf_id, "body_sha256": _sha(text) if digest is None else digest,
            "in_force_from": "2026-06-01T00:00:00+00:00", "in_force_to": None, "body": text, **more}


def _file(lines) -> bytes:
    """The file: each line's canonical JSON ended by a line feed. A line
    given as bytes is written as it is."""
    return b"".join((line if isinstance(line, bytes) else _canonical(line)) + b"\n" for line in lines)


def _bundle(tmp: Path, signer, lines=None, *, governing=True, listed=True) -> Path:
    """A clean five-leaf bundle whose leaf at seq 2 is the ``set_guideline``
    entry of revision 2, with ``guidelines.jsonl`` (and the governing entry
    of revision 1 when *governing*) committed by its signed manifest.
    ``listed=False`` leaves the files out of the manifest's companions."""
    d = _build_bundle(tmp, signer)
    _reseal(d, signer, {2: {"action": "set_guideline", "target": f"guideline:{_LIMIT}",
                            "payload_sha256": _sha(_SECOND)}})
    entry = _governing_entry(signer)
    if lines is None:
        lines = [_line(1, entry["leaf"]["leaf_id"], _FIRST), _line(2, _leaf_id(d, 2), _SECOND)]
    files = {FILE: _file(lines)}
    if governing:
        files[GOVERNING] = _canonical(entry) + b"\n"
    for name, data in files.items():
        (d / name).write_bytes(data)
    companions = {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}
    (d / "manifest.json").write_text(
        json.dumps(_manifest(signer, d, companions if listed else {})), encoding="utf-8")
    return d


def _leaf_id(d: Path, seq: int) -> str:
    return next(leaf["leaf_id"] for leaf in _read_leaves(d) if leaf["seq"] == seq)


def _own(tmp: Path, signer, *lines, **kw) -> Path:
    """:func:`_bundle` with *lines* in place of its two. A line may be a
    function of the bundle's folder, for one that names a leaf of it."""
    d = _bundle(tmp, signer, **kw)
    data = _file([line(d) if callable(line) else line for line in lines])
    (d / FILE).write_bytes(data)
    manifest = json.loads((d / "manifest.json").read_text(encoding="utf-8"))
    companions = {**manifest["companions"], FILE: hashlib.sha256(data).hexdigest()}
    (d / "manifest.json").write_text(json.dumps(_manifest(signer, d, companions)), encoding="utf-8")
    return d


def _counts(result: VerifyResult) -> tuple[int, int, int, int]:
    return (result.guideline_records, result.guideline_records_matched,
            result.guideline_records_not_compared, result.guideline_records_without_text)


def _guideline_warnings(result: VerifyResult) -> list[str]:
    return [w for w in result.warnings if "guideline" in w]


@pytest.fixture()
def signer():
    return _Signer()


# -- what holds --------------------------------------------------------------------------


def test_each_line_is_compared_with_its_change_entry(tmp_path, signer):
    """One entry is a leaf of the window, the other a governing record."""
    result = verify_bundle(_bundle(tmp_path, signer))

    assert result.ok, (result.error, result.warnings)
    assert _counts(result) == (2, 2, 0, 0)
    assert _guideline_warnings(result) == []


def test_a_zipped_bundle_is_read_the_same_way(tmp_path, signer):
    d = _bundle(tmp_path, signer)
    bundle = tmp_path / "bundle.zip"
    with zipfile.ZipFile(bundle, "w") as zf:
        for path in sorted(d.iterdir()):
            zf.write(path, path.name)

    result = verify_bundle(bundle)

    assert result.ok, (result.error, result.warnings)
    assert _counts(result) == (2, 2, 0, 0)


def test_a_text_holding_a_line_separator_is_one_line(tmp_path, signer):
    """Canonical JSON writes U+2028 as it is inside a string: the file's
    lines end at a line feed and nowhere else."""
    text = _stored(20, reason="first second\x1cthird")
    d = _own(tmp_path, signer, _line(3, None, text))
    assert " ".encode("utf-8") in (d / FILE).read_bytes()

    result = verify_bundle(d)

    assert result.ok, (result.error, result.warnings)
    assert result.guideline_records == 1


# -- what fails --------------------------------------------------------------------------


def test_a_text_that_does_not_hash_to_its_digest_fails(tmp_path, signer):
    """The stored text was changed after it was sealed, and the file the
    manifest commits holds the changed text beside the sealed digest."""
    d = _own(tmp_path, signer, lambda d: _line(2, _leaf_id(d, 2), _stored(95), digest=_sha(_SECOND)))

    result = verify_bundle(d)

    assert not result.ok
    assert result.error == f"guidelines.jsonl line 1: {_TEXT}"
    assert result.first_bad_seq is None and result.attestation is None


def test_a_digest_that_is_not_its_entrys_fails(tmp_path, signer):
    """Text and digest agree with each other and not with the sealed entry
    in ``leaves.jsonl``."""
    d = _own(tmp_path, signer, lambda d: _line(2, _leaf_id(d, 2), _stored(95)))

    result = verify_bundle(d)

    assert not result.ok
    assert result.error == f"guidelines.jsonl line 1: {_ENTRY}"


def test_a_digest_that_is_not_its_governing_entrys_fails(tmp_path, signer):
    entry = _governing_entry(signer)
    d = _own(tmp_path, signer, _line(1, entry["leaf"]["leaf_id"], _stored(95)),
             lambda d: _line(2, _leaf_id(d, 2), _SECOND))

    result = verify_bundle(d)

    assert not result.ok
    assert result.error == f"guidelines.jsonl line 1: {_ENTRY}"


@pytest.mark.parametrize("line", [
    b"{not json",
    b"[1, 2]",
    b'"a string"',
    b"\xff\xfe{}",
    _canonical({"body": "x", "leaf_id": None}),
    _canonical({"body": "x", "body_sha256": 7, "leaf_id": None}),
    _canonical({"body": 7, "body_sha256": "0" * 64, "leaf_id": None}),
    _canonical({"body": None, "body_sha256": "0" * 64, "leaf_id": ["L1"]}),
    b'{"body": null, "body_sha256": "00", "leaf_id": null, "revision": NaN}',
], ids=["not-json", "a-list", "a-string", "not-utf8", "no-digest", "digest-not-text", "body-not-text",
        "leaf-id-not-text", "a-constant"])
def test_a_line_that_is_not_a_guideline_record_fails(tmp_path, signer, line):
    d = _own(tmp_path, signer, lambda d: _line(2, _leaf_id(d, 2), _SECOND), line)

    result = verify_bundle(d)

    assert not result.ok
    assert result.error == f"guidelines.jsonl line 2: {_MALFORMED}"


def test_a_text_that_cannot_be_utf8_does_not_hash_to_its_digest(tmp_path, signer):
    """A lone surrogate is not a text the store can hold."""
    line = b'{"body":"\\ud800","body_sha256":"' + b"0" * 64 + b'","leaf_id":null}'

    result = verify_bundle(_own(tmp_path, signer, line))

    assert not result.ok and result.error == f"guidelines.jsonl line 1: {_TEXT}"


def test_a_plain_run_stops_at_the_first_line_and_a_report_lists_each(tmp_path, signer):
    d = _own(tmp_path, signer,
             lambda d: _line(2, _leaf_id(d, 2), _stored(95)),
             b"{not json",
             lambda d: _line(3, None, _stored(30), digest="0" * 64))

    plain = verify_bundle(d)
    report = verify_bundle(d, report=True)

    assert plain.failures == [(None, f"guidelines.jsonl line 1: {_ENTRY}")]
    assert report.failures == [(None, f"guidelines.jsonl line 1: {_ENTRY}"),
                               (None, f"guidelines.jsonl line 2: {_MALFORMED}"),
                               (None, f"guidelines.jsonl line 3: {_TEXT}")]
    assert (plain.ok, plain.error) == (report.ok, report.error)
    assert _counts(report) == (3, 0, 0, 0)


def test_the_file_altered_after_export_fails_on_its_digest_first(tmp_path, signer):
    """The companions are checked before the lines are read, so a plain run
    names the file; a report run goes on and names the line too."""
    d = _bundle(tmp_path, signer)
    (d / FILE).write_bytes((d / FILE).read_bytes().replace(b'\\"maximum\\":15', b'\\"maximum\\":95'))
    altered = "companion guidelines.jsonl altered (digest mismatch)"

    assert verify_bundle(d).failures == [(None, altered)]
    assert verify_bundle(d, report=True).failures == [
        (None, altered), (None, f"guidelines.jsonl line 2: {_TEXT}")]


# -- what is not compared, counted and said ----------------------------------------------


def test_an_entry_outside_the_bundle_is_counted_and_said_not_failed(tmp_path, signer):
    """An export of a window holds no governing records: revision 1, saved
    before the window, has its entry outside the bundle."""
    result = verify_bundle(_bundle(tmp_path, signer, governing=False))

    assert result.ok, (result.error, result.warnings)
    assert _counts(result) == (2, 1, 1, 0)
    assert _guideline_warnings(result) == [
        "1 guideline record not compared (change entry not in this bundle)"]


def test_a_line_that_names_no_entry_is_not_compared(tmp_path, signer):
    result = verify_bundle(_own(tmp_path, signer, _line(1, None, _FIRST), _line(3, None, _stored(30))))

    assert result.ok
    assert _counts(result) == (2, 0, 2, 0)
    assert _guideline_warnings(result) == [
        "2 guideline records not compared (change entry not in this bundle)"]


def test_a_governing_file_the_manifest_does_not_list_is_not_read(tmp_path, signer):
    """The verifier reads the files a signed manifest commits. An entry in a
    file it does not is outside what the bundle vouches for."""
    d = _bundle(tmp_path, signer, governing=False)
    (d / GOVERNING).write_bytes(_canonical(_governing_entry(signer)) + b"\n")

    result = verify_bundle(d)

    assert result.ok and _counts(result) == (2, 1, 1, 0)


def test_a_line_without_its_text_is_compared_by_its_digest_and_said(tmp_path, signer):
    """A Controlled engagement's file holds each digest and no text."""
    entry = _governing_entry(signer)
    d = _own(tmp_path, signer, _line(1, entry["leaf"]["leaf_id"], None, digest=_sha(_FIRST)),
             lambda d: _line(2, _leaf_id(d, 2), None, digest=_sha(_SECOND)),
             _line(3, None, None, digest=_sha(_stored(30))))

    result = verify_bundle(d)

    assert result.ok, (result.error, result.warnings)
    assert _counts(result) == (3, 2, 1, 3)
    assert _guideline_warnings(result) == [
        "1 guideline record not compared (change entry not in this bundle)",
        "3 guideline records without text (digest only, no text to hash)"]


def test_a_withheld_text_whose_digest_is_not_its_entrys_fails(tmp_path, signer):
    d = _own(tmp_path, signer, lambda d: _line(2, _leaf_id(d, 2), None, digest=_sha(_stored(95))))

    result = verify_bundle(d)

    assert not result.ok and result.error == f"guidelines.jsonl line 1: {_ENTRY}"


def test_both_sentences_are_what_a_filtered_export_shows():
    for count in (1, 2, 12105):
        assert warning_label(av._guidelines_not_compared(count)) == "Expected"
        assert warning_label(av._guidelines_without_text(count)) == "Expected"
    assert av._guidelines_not_compared(12105).startswith("12,105 guideline records not compared")
    assert av._guidelines_without_text(1) == "1 guideline record without text (digest only, no text to hash)"


# -- the file as the engine writes it ----------------------------------------------------
#
# The cases above write their lines by hand, to this file's reading of the
# format. These build the text, its digest, the sealed entry and the file
# with the engine's own functions, so the check and the export cannot come
# to hash different things without a case here failing.

_REPO = Path(__file__).resolve().parents[2]
_ENGINE = _REPO / "application"


@pytest.fixture()
def engine(monkeypatch):
    """The engine's writers: ``services.guideline_limits`` (the stored text,
    its digest, the entry a save seals), ``services.evidence_guidelines``
    (the export's file) and the engine tests' own body. A checkout without
    the engine tree (the public mirror, an unpacked sdist) skips."""
    if not (_ENGINE / "services" / "evidence_guidelines.py").is_file():
        pytest.skip("the engine tree is not in this checkout")
    before = set(sys.modules)
    monkeypatch.syspath_prepend(str(_ENGINE))
    from services import evidence_guidelines, guideline_limits
    from services.tests.guideline_limit_helpers import discount_body

    yield guideline_limits, evidence_guidelines, discount_body
    for name in set(sys.modules) - before:
        if name.split(".")[0] in ("services", "security"):
            del sys.modules[name]


def _exported(tmp: Path, signer, engine, *, bodies: bool = True) -> Path:
    """A bundle whose limit was saved twice through the engine's functions:
    revision 1 before the window (its entry a governing record), revision 2
    inside it (the leaf at seq 2), and ``guidelines.jsonl`` as
    ``evidence_guidelines`` writes it from the store's rows."""
    gl, eg, discount_body = engine
    utc = timezone.utc
    limit_id = "01KAAA00".ljust(26, "0")
    saved = {1: datetime(2026, 5, 1, tzinfo=utc), 2: datetime(2026, 6, 17, tzinfo=utc)}
    rows, sealed = [], {}
    for number, when in saved.items():
        body = discount_body(limit_id=limit_id, revision=number, maximum=str(10 + number))
        body["reason"] = "Zoë's desk\u2028approved \"as is\" on the floor"
        text = gl.canonical_text(body)
        revision_id = f"01KAAA{number:02d}".ljust(26, "0")
        entry = gl.change_leaf(action=gl.ACTION_SET, decision_id=revision_id, user_id=1, team_id=3,
                               body=body, body_sha256=gl.body_digest(text),
                               parent=rows[-1]["revision_id"] if rows else None, findings=[])
        sealed[number] = {k: entry[k] for k in av._LEAF_BODY_FIELDS if k in entry}
        rows.append({"revision_id": revision_id, "limit_id": limit_id, "team_id": 3, "revision": number,
                     "body": text, "body_sha256": gl.body_digest(text), "saved_by": 1, "saved_at": when,
                     "effective_from": when, "approved_by": None, "approved_at": None, "leaf_id": None,
                     "notice_sent_at": None, "notice_error": None})
    d = _build_bundle(tmp, signer)
    _reseal(d, signer, {2: sealed[2]})
    governing = _governing_entry(signer)
    governing["leaf"].update(sealed[1])
    rows[0]["leaf_id"], rows[1]["leaf_id"] = governing["leaf"]["leaf_id"], _leaf_id(d, 2)
    limit = {"id": limit_id, "team_id": 3, "created_at": saved[1], "created_by": 1, "retired_at": None,
             "retired_by": None, "retire_saved_at": None, "retire_decision_id": None,
             "retire_leaf_id": None, "retire_notice_sent_at": None, "retire_notice_error": None,
             "revisions": rows}
    lines = eg.build([limit], start=datetime(2026, 6, 1, tzinfo=utc), end=datetime(2026, 7, 1, tzinfo=utc),
                     now=datetime(2026, 7, 2, tzinfo=utc), bodies=bodies)
    files = {eg.FILE_NAME: eg.file_bytes(lines), GOVERNING: _canonical(governing) + b"\n"}
    for name, data in files.items():
        (d / name).write_bytes(data)
    companions = {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}
    (d / "manifest.json").write_text(json.dumps(_manifest(signer, d, companions)), encoding="utf-8")
    return d


def test_the_file_the_engine_writes_for_a_saved_limit_matches_its_entries(tmp_path, signer, engine):
    d = _exported(tmp_path, signer, engine)
    assert (d / FILE).read_bytes().count(b"\n") == 2 and FILE == engine[1].FILE_NAME

    result = verify_bundle(d)

    assert result.ok, (result.error, result.warnings)
    assert _counts(result) == (2, 2, 0, 0)
    assert _guideline_warnings(result) == []


def test_the_file_the_engine_writes_for_a_controlled_engagement_matches_by_digest(
        tmp_path, signer, engine):
    result = verify_bundle(_exported(tmp_path, signer, engine, bodies=False))

    assert result.ok, (result.error, result.warnings)
    assert _counts(result) == (2, 2, 0, 2)
    assert _guideline_warnings(result) == [
        "2 guideline records without text (digest only, no text to hash)"]


def test_a_stored_text_changed_after_its_save_fails_the_file_the_engine_writes(
        tmp_path, signer, engine):
    """The row's text is edited in the store and its digest left: the export
    writes both as they are, and the signed manifest commits the file."""
    d = _exported(tmp_path, signer, engine)
    lines = [json.loads(raw) for raw in (d / FILE).read_bytes().split(b"\n") if raw]
    lines[1]["body"] = lines[1]["body"].replace('"maximum":"12"', '"maximum":"99"')
    assert lines[1]["body"].count('"maximum":"99"') == 1
    data = engine[1].file_bytes(lines)
    (d / FILE).write_bytes(data)
    manifest = json.loads((d / "manifest.json").read_text(encoding="utf-8"))
    companions = {**manifest["companions"], FILE: hashlib.sha256(data).hexdigest()}
    (d / "manifest.json").write_text(json.dumps(_manifest(signer, d, companions)), encoding="utf-8")

    result = verify_bundle(d)

    assert not result.ok and result.error == f"guidelines.jsonl line 2: {_TEXT}"


# -- a bundle without the file -----------------------------------------------------------


def test_a_bundle_without_the_file_says_nothing_about_guidelines(tmp_path, signer, capsys):
    d = _build_bundle(tmp_path, signer)
    (d / "manifest.json").write_text(json.dumps(_manifest(signer, d, {})), encoding="utf-8")

    result = verify_bundle(d)
    code, text = _run_cli(capsys, ["audit", "verify", str(d)])
    _, body = _run_cli(capsys, ["audit", "verify", str(d), "--json"])

    assert result.ok and code == 0
    assert _counts(result) == (0, 0, 0, 0)
    assert "guideline" not in text and "guideline" not in body
    assert text.splitlines()[:5] == [
        f"Audit bundle: {d}", "  leaves checked:     5", "  seals checked:      1",
        "  signatures checked: 7", ""]
    assert set(json.loads(body)) == {
        "ok", "attestation", "attestation_reasons", "certificates_checked", "rotations_checked",
        "unexplained_key_ids", "leaves_checked", "seals_checked", "signatures_checked",
        "signatures_skipped", "first_bad_seq", "error", "warnings", "seq_gaps", "seal_chain_gaps",
        "partial_seals", "partial_seals_proved", "warning_details", "evidence_root_fingerprint",
        "root_fingerprint_overridden", "evidence_root_retired"}


def test_a_file_the_manifest_does_not_list_is_not_read(tmp_path, signer):
    """As with every companion: the verifier reads what the signed manifest
    commits, so a file dropped into a bundle changes nothing."""
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    plain = verify_bundle(_bundle(tmp_path / "a", signer, listed=False, lines=[]))
    d = _bundle(tmp_path / "b", signer, listed=False, lines=[b"{not json"])

    result = verify_bundle(d)

    assert plain.ok and result.ok
    assert result == plain and _counts(result) == (0, 0, 0, 0)


def test_an_empty_file_holds_nothing_to_say(tmp_path, signer):
    result = verify_bundle(_own(tmp_path, signer))

    assert result.ok and _counts(result) == (0, 0, 0, 0)
    assert _guideline_warnings(result) == []


def test_the_counts_are_properties_and_the_results_fields_do_not_move(tmp_path, signer):
    result = verify_bundle(_bundle(tmp_path, signer, governing=False))

    names = {f.name for f in dataclasses.fields(VerifyResult)}
    assert not [name for name in names if "guideline" in name]
    assert not [key for key in dataclasses.asdict(result) if "guideline" in key]
    assert _counts(VerifyResult()) == (0, 0, 0, 0)


# -- without cryptography ----------------------------------------------------------------


def _stdlib(monkeypatch, d: Path, **kw) -> VerifyResult:
    """``verify_bundle`` as the default install runs it: no ``cryptography``."""
    with monkeypatch.context() as m:
        m.setattr(av, "_load_public_keys", lambda keys: None)
        return verify_bundle(d, **kw)


def test_the_check_runs_on_the_standard_library_alone(tmp_path, signer, monkeypatch):
    result = _stdlib(monkeypatch, _bundle(tmp_path, signer, governing=False))

    assert result.ok and result.signatures_skipped
    assert _counts(result) == (2, 1, 1, 0)
    assert _guideline_warnings(result) == [
        "1 guideline record not compared (change entry not in this bundle)"]


def test_a_changed_text_fails_on_the_standard_library_alone(tmp_path, signer, monkeypatch):
    d = _own(tmp_path, signer, lambda d: _line(2, _leaf_id(d, 2), _stored(95)))

    result = _stdlib(monkeypatch, d)

    assert not result.ok and result.error == f"guidelines.jsonl line 1: {_ENTRY}"


# -- what the command prints -------------------------------------------------------------


def test_the_report_counts_the_lines_and_labels_what_was_not_compared(tmp_path, signer, capsys):
    d = _bundle(tmp_path, signer, governing=False)

    code, text = _run_cli(capsys, ["audit", "verify", str(d)])

    lines = text.splitlines()
    assert code == 0
    assert lines[1:6] == [
        "  leaves checked:     5",
        "  seals checked:      1",
        "  signatures checked: 7",
        "  guideline records:  1 of 2 match their change entries",
        "  Expected: 1 guideline record not compared (change entry not in this bundle)",
    ]
    assert all(len(line) <= 90 for line in lines[1:])


def test_json_carries_the_four_counts_when_the_bundle_holds_the_file(tmp_path, signer, capsys):
    d = _bundle(tmp_path, signer, governing=False)

    code, text = _run_cli(capsys, ["audit", "verify", str(d), "--json"])

    body = json.loads(text)
    assert code == 0
    assert {k: v for k, v in body.items() if "guideline" in k} == {
        "guideline_records": 2, "guideline_records_matched": 1,
        "guideline_records_not_compared": 1, "guideline_records_without_text": 0}
    assert body["warnings"] == ["1 guideline record not compared (change entry not in this bundle)"]


def test_a_failed_line_is_one_failed_line_in_the_report(tmp_path, signer, capsys):
    d = _own(tmp_path, signer, lambda d: _line(2, _leaf_id(d, 2), _stored(95)))

    code, text = _run_cli(capsys, ["audit", "verify", str(d)])

    assert code == 1
    assert text.splitlines()[-1] == f"FAILED: guidelines.jsonl line 1: {_ENTRY}"
    assert "  guideline records:  0 of 1 match their change entries" in text.splitlines()


def test_the_width_sample_holds_every_guideline_line():
    lines = cli.audit_verify_sample_lines()

    assert "  guideline records:  12105 of 12105 match their change entries" in lines
    for sentence in (av._guidelines_not_compared(12105), av._guidelines_not_compared(1),
                     av._guidelines_without_text(12105), av._guidelines_without_text(1)):
        assert f"  ! {sentence}" in lines
    for problem in (_MALFORMED, _TEXT, _ENTRY):
        assert f"FAILED: guidelines.jsonl line 123456: {problem}" in lines
