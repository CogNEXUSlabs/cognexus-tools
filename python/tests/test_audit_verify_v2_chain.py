"""Hybrid (v2) certificate chains through the offline verifier.

A v2 chain hangs from ``root_keys`` (an Ed25519 key and an ML-DSA-87 key).
Its certificates carry a ``signatures`` list and are accepted only when the
signature of every key their issuer holds is there and verifies. These tests
hold, for ``artzain.audit_verify`` and ``artzain.licence``:

* the committed golden records and the root's fingerprint;
* every rule of the signature list as a refusal;
* that the versions do not mix inside one chain;
* a section that carries both chains (an export that spans a re-root);
* a ``cryptography`` with no ML-DSA: the chain is reported as not checked
  and the verdict is ``SIGNED-BUNDLE-KEYS``, with the reason named.

``_pq_v2`` says where the cases that need ML-DSA run.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path

import pytest

import artzain.audit_verify as av
import artzain.licence as licence

from ._pq_v2 import (  # noqa: TID252
    HAVE_CRYPTO,
    HybridAuthority,
    HybridKeys,
    fingerprint_text,
    golden,
    golden_chain,
    needs_mldsa,
    root_fingerprint,
    signed_message,
    without_mldsa,
)
from .test_audit_verify import (  # noqa: TID252 - the tamper matrix's own builders
    _build_bundle,
    _CertAuthority,
    _pin_roots,
    _read_leaves,
    _sign_cert_body,
    _signed_manifest,
    _Signer,
)

pytestmark = pytest.mark.skipif(not HAVE_CRYPTO, reason="cryptography not installed")

#: What ``sha256sum`` printed for a file holding the golden root's
#: fingerprint text (3 December 2026). Recorded, not recomputed.
GOLDEN_FINGERPRINT = "0e95be65526408a0f582e368eeda26835f2c22ba1ae856cde5900bb0aeedca73"
GOLDEN_FINGERPRINT_TEXT = (
    "cognexus-evidence-root-v2\n"
    "ed25519:79e6eef3202dce4adb4f9bde872ce9e89c97306688118816329574923c4b737e\n"
    "ml-dsa-87:307b25ff9a1e85c8ddffa9a156a83d62fe72a33cb60557d291bdf35a67728fee\n"
)

NO_MLDSA = ("the installed cryptography has no ML-DSA, so the hybrid "
            "certificate chain was not checked")
NO_ISSUER = "no valid issuing certificate chains to the root"
NO_DEPLOYMENT = "no valid deployment certificate (bad signature or validity)"


@pytest.fixture()
def hybrid() -> HybridAuthority:
    return HybridAuthority()


@pytest.fixture()
def subject() -> _Signer:
    return _Signer()


def _accepted(section: dict, pin: str):
    # Through JSON, as a verifier meets it.
    return av.validated_deployment_certificates(json.loads(json.dumps(section)), pin)


# ---------------------------------------------------------------------------
# The golden records and the fingerprint
# ---------------------------------------------------------------------------


@needs_mldsa
def test_the_golden_chain_is_accepted():
    accepted, reason, checked, notes = _accepted(golden_chain(), GOLDEN_FINGERPRINT)
    assert accepted == [golden("deployment-certificate.json")]
    assert (reason, checked, notes) == (None, 2, [])


@needs_mldsa
def test_the_golden_chain_is_refused_under_another_pin():
    assert _accepted(golden_chain(), "ab" * 32) == (
        [], "root keys fingerprint mismatch for the pinned Evidence Root", 0, [])


def test_the_fingerprint_of_the_golden_root_is_the_value_sha256sum_printed():
    root_keys = golden_chain()["root_keys"]
    assert fingerprint_text(root_keys) == GOLDEN_FINGERPRINT_TEXT
    assert hashlib.sha256(GOLDEN_FINGERPRINT_TEXT.encode("ascii")).hexdigest() == GOLDEN_FINGERPRINT
    assert av.root_keys_fingerprint(root_keys) == GOLDEN_FINGERPRINT
    assert av.root_keys_fingerprint(list(reversed(root_keys))) == GOLDEN_FINGERPRINT
    assert golden("root-record.json")["fingerprint"] == GOLDEN_FINGERPRINT


def test_the_fingerprint_reads_a_pem_in_any_line_ending():
    root_keys = golden_chain()["root_keys"]
    crlf = [{**k, "public_key": k["public_key"].replace("\n", "\r\n")} for k in root_keys]
    assert av.root_keys_fingerprint(crlf) == GOLDEN_FINGERPRINT


@pytest.mark.parametrize("root_keys", [None, [], {}, "keys", [1], [{"alg": "ed25519"}],
                                       [{"alg": 1, "public_key": "x"}]])
def test_what_is_not_a_key_list_has_no_fingerprint(root_keys):
    assert av.root_keys_fingerprint(root_keys) is None


def test_the_signed_message_is_the_sha384_hex_of_the_body_without_signatures():
    record = golden("deployment-certificate.json")
    body = {k: v for k, v in record.items() if k != "signatures"}
    expected = hashlib.sha384(av._canonical(body)).hexdigest().encode("ascii")
    assert av._v2_signed_message(record) == expected == signed_message(record)
    assert len(expected) == 96


# ---------------------------------------------------------------------------
# Section 3 of the design note: every rule as a refusal
# ---------------------------------------------------------------------------


def _flip(sig: str) -> str:
    raw = bytearray(base64.urlsafe_b64decode(sig))
    raw[0] ^= 0x01
    return base64.urlsafe_b64encode(bytes(raw)).decode("ascii")


def _drop(index):
    def change(entries, _stranger):
        del entries[index]
    return change


def _invalid(index):
    def change(entries, _stranger):
        entries[index]["sig"] = _flip(entries[index]["sig"])
    return change


def _repeat(index):
    def change(entries, _stranger):
        entries.insert(index, dict(entries[index]))
    return change


def _extra_stranger(entries, stranger):
    entries.append(stranger)


def _extra_unknown(entries, _stranger):
    entries.append({"alg": "slh-dsa-sha2-256s", "key_id": "0" * 16, "sig": "AAAA"})


def _swap_labels(entries, _stranger):
    entries[0]["alg"], entries[1]["alg"] = entries[1]["alg"], entries[0]["alg"]


def _reverse(entries, _stranger):
    entries.reverse()


def _extra_member(entries, _stranger):
    entries[0]["note"] = "x"


_SIGNATURE_REFUSALS = [
    pytest.param(_drop(0), "no ed25519 signature by issuer key", id="ed25519 missing"),
    pytest.param(_drop(1), "no ml-dsa-87 signature by issuer key", id="ml-dsa-87 missing"),
    pytest.param(_invalid(0), "the ed25519 signature does not verify", id="ed25519 invalid"),
    pytest.param(_invalid(1), "the ml-dsa-87 signature does not verify", id="ml-dsa-87 invalid"),
    pytest.param(_repeat(0), "more than one ed25519 signature", id="ed25519 repeated"),
    pytest.param(_repeat(1), "more than one ml-dsa-87 signature", id="ml-dsa-87 repeated"),
    pytest.param(_extra_stranger, "matches no issuer key", id="extra entry by another key"),
    pytest.param(_extra_unknown, "matches no issuer key", id="extra entry, unknown algorithm"),
    pytest.param(_swap_labels, "signature by issuer key", id="swapped alg labels"),
    pytest.param(_reverse, "not sorted by algorithm", id="out of order"),
    pytest.param(_extra_member, "is not {alg, key_id, sig}", id="entry with another member"),
]


@needs_mldsa
@pytest.mark.parametrize("change, fragment", _SIGNATURE_REFUSALS)
def test_a_deployment_certificate_breaking_a_signature_rule_is_refused(
        hybrid, subject, change, fragment):
    cert = hybrid.deployment_cert(subject.public_key_pem)
    assert _accepted(hybrid.chain(cert), hybrid.root_fingerprint)[:3] == ([cert], None, 2)

    bad = copy.deepcopy(cert)
    stranger = HybridKeys().signatures(hybrid.deployment_body(subject.public_key_pem))[1]
    change(bad["signatures"], stranger)
    problem = av._v2_signatures_problem(bad, hybrid.issuing.public_keys)
    assert problem is not None and fragment in problem, problem
    assert _accepted(hybrid.chain(bad), hybrid.root_fingerprint) == ([], NO_DEPLOYMENT, 1, [])


@needs_mldsa
@pytest.mark.parametrize("change, fragment", _SIGNATURE_REFUSALS)
def test_an_issuing_certificate_breaking_a_signature_rule_is_refused(
        hybrid, subject, change, fragment):
    bad = copy.deepcopy(hybrid.issuing_cert)
    stranger = HybridKeys().signatures(hybrid.issuing_body())[1]
    change(bad["signatures"], stranger)
    section = hybrid.chain(hybrid.deployment_cert(subject.public_key_pem))
    section["issuing_certificates"] = [bad]
    accepted, reason, checked, notes = _accepted(section, hybrid.root_fingerprint)
    assert (accepted, reason, checked) == ([], NO_ISSUER, 0)
    assert len(notes) == 1 and fragment in notes[0], notes
    assert notes[0].startswith("issuing certificate ISS-V2-0001 refused: ")


@needs_mldsa
@pytest.mark.parametrize("signatures", [None, {}, "sig"])
def test_a_certificate_without_a_signatures_list_is_refused(hybrid, subject, signatures):
    cert = hybrid.deployment_cert(subject.public_key_pem)
    if signatures is None:
        del cert["signatures"]
    else:
        cert["signatures"] = signatures
    assert av._v2_signatures_problem(cert, hybrid.issuing.public_keys) == (
        "the record carries no signatures list")
    assert _accepted(hybrid.chain(cert), hybrid.root_fingerprint)[:2] == ([], NO_DEPLOYMENT)


@needs_mldsa
def test_a_tampered_certificate_is_refused(hybrid, subject):
    cert = dict(hybrid.deployment_cert(subject.public_key_pem), retention_floor_years=99)
    assert _accepted(hybrid.chain(cert), hybrid.root_fingerprint)[:2] == ([], NO_DEPLOYMENT)


@needs_mldsa
def test_an_mldsa_signature_made_for_another_format_is_refused(hybrid, subject):
    # ML-DSA binds the record's format string as its context.
    body = hybrid.deployment_body(subject.public_key_pem)
    for context in ("cognexus-issuing-certificate-v2", "cognexus-licence-certificate"):
        cert = {**body, "signatures": hybrid.issuing.signatures(body, context=context)}
        assert av._v2_signatures_problem(cert, hybrid.issuing.public_keys) == (
            "the ml-dsa-87 signature does not verify")
        assert _accepted(hybrid.chain(cert), hybrid.root_fingerprint)[:2] == ([], NO_DEPLOYMENT)


@needs_mldsa
def test_an_issuer_key_list_with_an_unknown_algorithm_is_refused(hybrid, subject):
    """A later root may hold a third key. A verifier that cannot check it
    says so and accepts nothing under that issuer."""
    third = {"alg": "slh-dsa-sha2-256s", "public_key": subject.public_key_pem}
    wanted = "algorithm 'slh-dsa-sha2-256s' is not one this verifier knows"
    # In an issuing certificate's own keys, properly signed by the root.
    body = hybrid.issuing_body(public_keys=hybrid.issuing.public_keys + [third])
    section = hybrid.chain(hybrid.deployment_cert(subject.public_key_pem))
    section["issuing_certificates"] = [hybrid.root.sign(body)]
    accepted, reason, _checked, notes = _accepted(section, hybrid.root_fingerprint)
    assert (accepted, reason) == ([], NO_ISSUER)
    assert notes == [f"issuing certificate ISS-V2-0001 refused: {wanted}"]
    # In the root's keys, pinned as carried.
    section = hybrid.chain(hybrid.deployment_cert(subject.public_key_pem))
    section["root_keys"] = hybrid.root_keys + [third]
    assert _accepted(section, root_fingerprint(section["root_keys"])) == (
        [], f"the hybrid Evidence Root keys are refused: {wanted}", 0, [])


@needs_mldsa
@pytest.mark.parametrize("keep, missing", [(0, "ml-dsa-87"), (1, "ed25519")])
def test_an_issuer_key_list_without_both_algorithms_is_refused(hybrid, subject, keep, missing):
    # A root of one key, pinned as carried, with certificates that carry
    # exactly the one signature such a root would call for.
    section = hybrid.chain(hybrid.deployment_cert(subject.public_key_pem))
    section["root_keys"] = [hybrid.root_keys[keep]]
    section["issuing_certificates"][0]["signatures"] = [
        section["issuing_certificates"][0]["signatures"][keep]]
    assert _accepted(section, root_fingerprint(section["root_keys"])) == (
        [], f"the hybrid Evidence Root keys are refused: no {missing} key", 0, [])
    # An issuing certificate that holds one key, properly signed by the root.
    body = hybrid.issuing_body(public_keys=[hybrid.issuing.public_keys[keep]])
    section = hybrid.chain(hybrid.deployment_cert(subject.public_key_pem))
    section["issuing_certificates"] = [hybrid.root.sign(body)]
    accepted, reason, _checked, notes = _accepted(section, hybrid.root_fingerprint)
    assert (accepted, reason) == ([], NO_ISSUER)
    assert notes == [f"issuing certificate ISS-V2-0001 refused: no {missing} key"]


@needs_mldsa
def test_a_key_of_the_wrong_type_under_a_label_is_refused(hybrid, subject):
    ed, ml = hybrid.root_keys
    other_ml = HybridKeys().public_keys[1]["public_key"]
    for root_keys, alg in (
            ([{"alg": "ed25519", "public_key": other_ml}, ml], "ed25519"),
            ([ed, {"alg": "ml-dsa-87", "public_key": ed["public_key"]}], "ml-dsa-87"),
            ([ed, {"alg": "ml-dsa-87", "public_key": "not a key"}], "ml-dsa-87")):
        section = hybrid.chain(hybrid.deployment_cert(subject.public_key_pem))
        section["root_keys"] = root_keys
        assert _accepted(section, root_fingerprint(root_keys)) == (
            [], f"the hybrid Evidence Root keys are refused: the {alg} entry "
                "does not hold a key of that type", 0, [])


@needs_mldsa
def test_root_keys_out_of_order_are_refused(hybrid, subject):
    section = hybrid.chain(hybrid.deployment_cert(subject.public_key_pem))
    section["root_keys"] = list(reversed(hybrid.root_keys))
    # The fingerprint sorts, so the pin is the same one: the list is refused
    # for its order, not for its pin.
    assert _accepted(section, hybrid.root_fingerprint) == (
        [], "the hybrid Evidence Root keys are refused: the keys are not "
            "sorted by algorithm", 0, [])


@needs_mldsa
def test_a_certificate_issued_outside_the_issuers_window_is_refused(hybrid, subject):
    late = hybrid.deployment_cert(subject.public_key_pem,
                                  not_before="2027-06-01T00:00:00+00:00",
                                  not_after="2028-06-01T00:00:00+00:00")
    assert _accepted(hybrid.chain(late), hybrid.root_fingerprint)[:2] == ([], NO_DEPLOYMENT)


@needs_mldsa
def test_a_certificate_naming_another_issuing_certificate_is_refused(hybrid, subject):
    other = hybrid.deployment_cert(subject.public_key_pem, issuer_cert_id="ISS-V2-0009")
    assert _accepted(hybrid.chain(other), hybrid.root_fingerprint)[:2] == ([], NO_DEPLOYMENT)


@needs_mldsa
def test_an_issuing_certificate_naming_another_root_is_not_an_issuer(hybrid, subject):
    section = hybrid.chain(hybrid.deployment_cert(subject.public_key_pem))
    section["issuing_certificates"] = [
        hybrid.root.sign(hybrid.issuing_body(issuer_root_fingerprint="ab" * 32))]
    assert _accepted(section, hybrid.root_fingerprint) == ([], NO_ISSUER, 0, [])


@needs_mldsa
@pytest.mark.parametrize("record", ["issuing", "deployment"])
def test_a_v2_format_with_another_format_version_is_refused(hybrid, subject, record):
    section = hybrid.chain(hybrid.deployment_cert(subject.public_key_pem))
    if record == "issuing":
        section["issuing_certificates"] = [
            hybrid.root.sign(hybrid.issuing_body(format_version=1))]
        wanted = NO_ISSUER
    else:
        section["deployment_certificates"] = [
            hybrid.deployment_cert(subject.public_key_pem, format_version=1)]
        wanted = NO_DEPLOYMENT
    assert _accepted(section, hybrid.root_fingerprint)[:2] == ([], wanted)


# ---------------------------------------------------------------------------
# The versions do not mix inside one chain
# ---------------------------------------------------------------------------


class _Ed25519Half(_Signer):
    """The Ed25519 key of a hybrid issuer used alone, as a v1 signer: what a
    downgrade would look like."""

    def __init__(self, keys: HybridKeys) -> None:
        self._sk = keys.ed25519
        self._pk = keys.ed25519.public_key()


def _both_pins(hybrid: HybridAuthority) -> tuple[str, str]:
    v1_root = _Ed25519Half(hybrid.root)
    return (hashlib.sha256(v1_root.public_key_pem.encode("ascii")).hexdigest(),
            hybrid.root_fingerprint)


@needs_mldsa
def test_a_v2_certificate_does_not_chain_through_a_v1_issuing_certificate(hybrid, subject):
    v1_root, v1_issuing = _Ed25519Half(hybrid.root), _Ed25519Half(hybrid.issuing)
    v1_issuing_cert = _sign_cert_body({
        "format": "cognexus-issuing-certificate", "format_version": 1,
        "cert_id": hybrid.issuing_cert["cert_id"], "subject": "cognexus-issuing-ca",
        "not_before": "2026-01-01T00:00:00+00:00",
        "not_after": "2026-12-31T00:00:00+00:00",
        "public_key": v1_issuing.public_key_pem, "issuer_key_id": v1_root.key_id,
    }, v1_root)
    section = {
        "root_public_key_pem": v1_root.public_key_pem,
        "root_keys": hybrid.root_keys,
        "issuing_certificates": [v1_issuing_cert],
        "deployment_certificates": [hybrid.deployment_cert(subject.public_key_pem)],
    }
    accepted, reason, _checked, _notes = av.validated_deployment_certificates(
        section, _both_pins(hybrid))
    assert accepted == [] and reason is not None


@needs_mldsa
def test_a_v1_certificate_does_not_chain_through_a_v2_issuing_certificate(hybrid, subject):
    v1_root, v1_issuing = _Ed25519Half(hybrid.root), _Ed25519Half(hybrid.issuing)
    # A v1 certificate signed by the Ed25519 half of the v2 issuer alone.
    v1_cert = _sign_cert_body({
        "format": "cognexus-licence-certificate", "format_version": 1,
        "cert_id": "DEP-0001", "deployment_class": "private",
        "not_before": "2026-06-01T00:00:00+00:00",
        "not_after": "2026-09-01T00:00:00+00:00",
        "public_key": subject.public_key_pem, "issuer_key_id": v1_issuing.key_id,
    }, v1_issuing)
    section = {
        "root_public_key_pem": v1_root.public_key_pem,
        "root_keys": hybrid.root_keys,
        "issuing_certificates": [hybrid.issuing_cert],
        "deployment_certificates": [v1_cert],
    }
    accepted, reason, _checked, _notes = av.validated_deployment_certificates(
        section, _both_pins(hybrid))
    assert accepted == [] and reason is not None


@needs_mldsa
def test_a_v2_chain_does_not_hang_from_a_v1_root(hybrid, subject):
    # The hybrid records with the root's Ed25519 key given as a v1 root, and
    # that key's own fingerprint pinned.
    v1_root = _Ed25519Half(hybrid.root)
    section = hybrid.chain(hybrid.deployment_cert(subject.public_key_pem))
    del section["root_keys"]
    section["root_public_key_pem"] = v1_root.public_key_pem
    assert av.validated_deployment_certificates(section, _both_pins(hybrid)[0]) == (
        [], NO_ISSUER, 0, [])


@needs_mldsa
def test_a_v2_issuers_key_is_never_handed_out_as_a_v1_issuer_key(hybrid, subject, monkeypatch):
    """An anchor is checked under a key ``root_signed_issuer_keys`` returns.
    Were a v2 issuer's Ed25519 key among them, a record signed by that half
    alone would pass as one the issuer signed."""
    v1_root = _Ed25519Half(hybrid.root)
    _pin_roots(monkeypatch, *_both_pins(hybrid))
    section = hybrid.chain(hybrid.deployment_cert(subject.public_key_pem))
    section["root_public_key_pem"] = v1_root.public_key_pem
    assert licence.root_signed_issuer_keys(section) == []
    assert licence.root_signed_issuers_v2(section) == [hybrid.issuing_cert]


# ---------------------------------------------------------------------------
# A whole bundle
# ---------------------------------------------------------------------------


def _bundle(tmp_path: Path, signer: _Signer, section: dict) -> Path:
    d = _build_bundle(tmp_path, signer)
    (d / "certificates.json").write_text(json.dumps(section, sort_keys=True), encoding="utf-8")
    (d / "manifest.json").write_text(
        json.dumps(_signed_manifest(signer, 1, 5, 5, leaves=_read_leaves(d))),
        encoding="utf-8")
    return d


@needs_mldsa
def test_a_bundle_certified_under_a_hybrid_chain_attests(tmp_path, hybrid, subject, monkeypatch):
    _pin_roots(monkeypatch, hybrid.root_fingerprint)
    d = _bundle(tmp_path, subject, hybrid.chain(hybrid.deployment_cert(subject.public_key_pem)))
    r = av.verify_bundle(d)
    assert r.ok, r.error
    assert r.attestation == "ATTESTED", r.attestation_reasons
    assert r.attestation_reasons == []
    assert r.certificates_checked == 2
    assert r.evidence_root_fingerprint == hybrid.root_fingerprint
    assert (r.evidence_root_retired, r.root_fingerprint_overridden) == (False, False)


@needs_mldsa
def test_a_hybrid_chain_with_one_signature_missing_caps_the_bundle(
        tmp_path, hybrid, subject, monkeypatch):
    _pin_roots(monkeypatch, hybrid.root_fingerprint)
    cert = hybrid.deployment_cert(subject.public_key_pem)
    cert["signatures"] = cert["signatures"][:1]  # the Ed25519 one, and it is valid
    r = av.verify_bundle(_bundle(tmp_path, subject, hybrid.chain(cert)))
    assert r.ok and r.attestation == "SIGNED-BUNDLE-KEYS"
    assert r.attestation_reasons == [NO_DEPLOYMENT]


@needs_mldsa
def test_a_hybrid_bundle_under_a_root_that_is_not_pinned_is_signed_bundle_keys(
        tmp_path, hybrid, subject):
    d = _bundle(tmp_path, subject, hybrid.chain(hybrid.deployment_cert(subject.public_key_pem)))
    r = av.verify_bundle(d)  # the release's own pins
    assert r.ok and r.attestation == "SIGNED-BUNDLE-KEYS"
    assert r.attestation_reasons == [
        "root keys fingerprint mismatch for the pinned Evidence Root"]


# ---------------------------------------------------------------------------
# A cryptography with no ML-DSA never attests a hybrid chain
# ---------------------------------------------------------------------------


def test_without_mldsa_the_golden_chain_is_not_checked(monkeypatch):
    without_mldsa(monkeypatch)
    assert av.mldsa_available() is False
    assert _accepted(golden_chain(), GOLDEN_FINGERPRINT) == ([], NO_MLDSA, 0, [])


def test_without_mldsa_a_hybrid_bundle_is_signed_bundle_keys_and_says_why(
        tmp_path, subject, monkeypatch):
    """The bundle is intact and its signatures were checked; only the chain
    was not. So it is ``VERIFIED, SIGNED (bundle keys)`` and never a failure, and no
    certificate is counted as checked."""
    without_mldsa(monkeypatch)
    _pin_roots(monkeypatch, GOLDEN_FINGERPRINT)
    r = av.verify_bundle(_bundle(tmp_path, subject, golden_chain()))
    assert r.ok, r.error
    assert r.signatures_skipped is False and r.signatures_checked > 0
    assert r.attestation == "SIGNED-BUNDLE-KEYS"
    assert r.attestation_reasons == [NO_MLDSA]
    assert r.certificates_checked == 0


@needs_mldsa
def test_the_same_bundle_attests_with_mldsa_and_is_capped_without(
        tmp_path, hybrid, subject, monkeypatch):
    _pin_roots(monkeypatch, hybrid.root_fingerprint)
    d = _bundle(tmp_path, subject, hybrid.chain(hybrid.deployment_cert(subject.public_key_pem)))
    assert av.verify_bundle(d).attestation == "ATTESTED"
    without_mldsa(monkeypatch)
    r = av.verify_bundle(d)
    assert (r.ok, r.attestation, r.attestation_reasons) == (True, "SIGNED-BUNDLE-KEYS", [NO_MLDSA])


def test_without_mldsa_a_hybrid_certificate_is_not_installed(monkeypatch):
    without_mldsa(monkeypatch)
    chain = golden_chain()
    cert = chain.pop("deployment_certificates")[0]
    assert licence.verify_certificate_offline(
        cert, chain, evidence_root_fingerprint=GOLDEN_FINGERPRINT) == (False, NO_MLDSA, True)
    assert licence.root_signed_issuers_v2(chain, GOLDEN_FINGERPRINT) == []


# ---------------------------------------------------------------------------
# A section that carries both chains: an export that spans a re-root
# ---------------------------------------------------------------------------


def _spanning_bundle(tmp_path, signer, v1: _CertAuthority, hybrid: HybridAuthority) -> Path:
    """One deployment key certified under the v1 root until its second leaf
    and under the hybrid root from then on. ``_build_bundle`` dates leaf
    ``n`` at 19:00:0n on 17 June 2026 and the seal a minute later."""
    turn = "2026-06-17T19:00:02+00:00"
    return _bundle(tmp_path, signer, {
        "root_public_key_pem": v1.root.public_key_pem,
        "root_keys": hybrid.root_keys,
        "issuing_certificates": [v1.issuing_cert, hybrid.issuing_cert],
        "deployment_certificates": [
            v1.deployment_cert(signer, not_after=turn),
            hybrid.deployment_cert(signer.public_key_pem, not_before=turn),
        ],
    })


@needs_mldsa
def test_an_export_that_spans_a_re_root_attests_and_names_the_current_root(
        tmp_path, hybrid, subject, authority_v1, monkeypatch):
    _pin_roots(monkeypatch, authority_v1.root_fingerprint, hybrid.root_fingerprint)
    r = av.verify_bundle(_spanning_bundle(tmp_path, subject, authority_v1, hybrid))
    assert r.ok, r.error
    assert r.attestation == "ATTESTED", r.attestation_reasons
    assert r.certificates_checked == 4
    # The result names the current root, with the retired-root note for the other.
    assert r.evidence_root_fingerprint == hybrid.root_fingerprint
    assert r.evidence_root_retired is False
    assert r.attestation_reasons == [
        f"attested under retired root {authority_v1.root_fingerprint[:16]}, "
        "certified before the re-root"]


@needs_mldsa
def test_a_retired_chain_that_certified_no_record_is_not_noted(
        tmp_path, hybrid, subject, authority_v1, monkeypatch):
    # The earlier root's chain travels in the section, for another key.
    _pin_roots(monkeypatch, authority_v1.root_fingerprint, hybrid.root_fingerprint)
    d = _bundle(tmp_path, subject, {
        "root_public_key_pem": authority_v1.root.public_key_pem,
        "root_keys": hybrid.root_keys,
        "issuing_certificates": [authority_v1.issuing_cert, hybrid.issuing_cert],
        "deployment_certificates": [
            authority_v1.deployment_cert(_Signer()),
            hybrid.deployment_cert(subject.public_key_pem)],
    })
    r = av.verify_bundle(d)
    assert r.attestation == "ATTESTED", r.attestation_reasons
    assert r.evidence_root_fingerprint == hybrid.root_fingerprint
    assert (r.evidence_root_retired, r.attestation_reasons) == (False, [])


@needs_mldsa
def test_a_record_only_the_broken_chain_would_cover_is_not_attested(
        tmp_path, hybrid, subject, authority_v1, monkeypatch):
    _pin_roots(monkeypatch, authority_v1.root_fingerprint, hybrid.root_fingerprint)
    d = _spanning_bundle(tmp_path, subject, authority_v1, hybrid)
    section = json.loads((d / "certificates.json").read_text(encoding="utf-8"))
    section["deployment_certificates"][1]["signatures"].pop()
    (d / "certificates.json").write_text(json.dumps(section), encoding="utf-8")
    r = av.verify_bundle(d)
    assert r.ok and r.attestation == "SIGNED-BUNDLE-KEYS"
    assert r.attestation_reasons == [
        f"hybrid chain: {NO_DEPLOYMENT}",
        "leaf seq 3 lacks a certificate valid at signing time"]
    assert r.evidence_root_fingerprint == authority_v1.root_fingerprint
    assert r.evidence_root_retired is True


@needs_mldsa
def test_without_mldsa_the_v1_half_of_a_spanning_export_is_still_checked(
        tmp_path, hybrid, subject, authority_v1, monkeypatch):
    _pin_roots(monkeypatch, authority_v1.root_fingerprint, hybrid.root_fingerprint)
    d = _spanning_bundle(tmp_path, subject, authority_v1, hybrid)
    without_mldsa(monkeypatch)
    r = av.verify_bundle(d)
    assert r.ok and r.attestation == "SIGNED-BUNDLE-KEYS"
    assert r.attestation_reasons == [
        f"hybrid chain: {NO_MLDSA}",
        "leaf seq 3 lacks a certificate valid at signing time"]
    assert r.certificates_checked == 2


def test_a_section_whose_two_chains_both_fail_names_both(authority_v1, subject):
    section = golden_chain()
    section["root_public_key_pem"] = authority_v1.root.public_key_pem
    section["issuing_certificates"].append(authority_v1.issuing_cert)
    section["deployment_certificates"].append(authority_v1.deployment_cert(subject))
    accepted, reason, checked, notes = av.validated_deployment_certificates(section, "ab" * 32)
    assert (accepted, checked, notes) == ([], 0, [])
    assert reason == (
        "no certificate chains to a pinned Evidence Root ("
        "Ed25519 chain: root public key fingerprint mismatch for the pinned Evidence Root; "
        "hybrid chain: " + (
            "root keys fingerprint mismatch for the pinned Evidence Root"
            if av.mldsa_available() else NO_MLDSA) + ")")


def test_a_v1_section_reads_as_it_did(authority_v1, subject):
    cert = authority_v1.deployment_cert(subject)
    section = {"root_public_key_pem": authority_v1.root.public_key_pem,
               "issuing_certificates": [authority_v1.issuing_cert],
               "deployment_certificates": [cert]}
    assert av.validated_deployment_certificates(section, authority_v1.root_fingerprint) == (
        [cert], None, 2, [])
    assert av.validated_deployment_certificates(section, "ab" * 32) == (
        [], "root public key fingerprint mismatch for the pinned Evidence Root", 0, [])
    assert av.validated_deployment_certificates({}, "ab" * 32) == (
        [], "no Evidence Root public key supplied", 0, [])
    assert av.validated_deployment_certificates(section, None) == (
        [], "no Evidence Root fingerprint pinned (pre-ceremony verifier)", 0, [])


@pytest.fixture()
def authority_v1() -> _CertAuthority:
    return _CertAuthority()


# ---------------------------------------------------------------------------
# artzain.licence
# ---------------------------------------------------------------------------


def test_a_certificate_chain_document_keeps_its_hybrid_root():
    chain = golden_chain()
    cert = chain["deployment_certificates"][0]
    assert licence.as_certificate_chain(chain) == chain
    # The bundle shape the issue command hands a customer, and a bare certificate.
    bundle = {"certificate": cert, "issuing_certificates": chain["issuing_certificates"],
              "root_keys": chain["root_keys"]}
    assert licence.as_certificate_chain(bundle) == chain
    assert licence.as_certificate_chain(cert) == {"deployment_certificates": [cert]}


@needs_mldsa
def test_a_hybrid_certificate_chains_offline(monkeypatch):
    chain = golden_chain()
    cert = chain.pop("deployment_certificates")[0]
    assert licence.verify_certificate_offline(
        cert, chain, evidence_root_fingerprint=GOLDEN_FINGERPRINT) == (True, "ok", True)
    # Under the release's own pins the golden root is nobody's.
    ok, reason, pinned = licence.verify_certificate_offline(cert, chain)
    assert (ok, pinned) == (False, True) and "fingerprint mismatch" in reason
    # Before any root is pinned: consistent with the root it came with.
    _pin_roots(monkeypatch)
    assert licence.verify_certificate_offline(cert, chain) == (True, "ok", False)
    assert licence.root_signed_issuers_v2(chain) == chain["issuing_certificates"]


@needs_mldsa
def test_a_hybrid_certificate_does_not_chain_to_a_v1_root_offline(hybrid, subject):
    v1_root = _Ed25519Half(hybrid.root)
    cert = hybrid.deployment_cert(subject.public_key_pem)
    chain = {"root_public_key_pem": v1_root.public_key_pem,
             "issuing_certificates": [hybrid.issuing_cert]}
    assert licence.verify_certificate_offline(
        cert, chain, evidence_root_fingerprint=_both_pins(hybrid)[0]) == (
        False, "no Evidence Root public key supplied", True)


@needs_mldsa
def test_a_forged_hybrid_certificate_is_not_installed():
    chain = golden_chain()
    cert = dict(chain.pop("deployment_certificates")[0], licence_id="lic-forged")
    assert licence.verify_certificate_offline(
        cert, chain, evidence_root_fingerprint=GOLDEN_FINGERPRINT) == (False, NO_DEPLOYMENT, True)


@needs_mldsa
def test_the_issuers_the_root_signed_are_the_whole_certificates():
    chain = golden_chain()
    issuers = licence.root_signed_issuers_v2(chain, GOLDEN_FINGERPRINT)
    assert issuers == [golden("issuing-certificate.json")]
    assert [k["alg"] for k in issuers[0]["public_keys"]] == ["ed25519", "ml-dsa-87"]
    assert licence.root_signed_issuers_v2(chain, "ab" * 32) == []
    assert licence.root_signed_issuers_v2(None) == []
    # The v1 reader finds no key in a hybrid section.
    assert licence.root_signed_issuer_keys(chain, GOLDEN_FINGERPRINT) == []
