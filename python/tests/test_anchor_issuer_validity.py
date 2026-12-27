"""An anchor counts only when its issuing certificate was valid when it signed.

The engine refuses an anchor signed outside its issuing certificate's
validity when the anchor arrives (``POST /api/v1/licence/anchor``). The
offline check did not look: ``artzain licence verify`` counted any anchor the
issuing key had signed, whatever the anchor's own date. The file handed to an
auditor is read by this command and not by the engine, so an anchor made with
an issuing key after its certificate ran out bounded a usage report all the
same.

Now an anchor is held to the window of the certificate that signed it, for
both kinds of anchor:

* a hybrid anchor names its issuing certificate, so there is always a window;
* an Ed25519 anchor is held to it when the issuing key came out of a
  certificate the Evidence Root signed. A key handed over loose has no
  certificate and so no window, and the report already says the key was
  supplied directly.

An anchor outside the window is left out and counted in a warning. It never
fails the report: a forged or stale anchor must not be able to fail a genuine
attestation.
"""

from __future__ import annotations

import pytest

import artzain.licence as licence

from ._pq_v2 import (  # noqa: TID252
    HAVE_CRYPTO,
    HybridAuthority,
    needs_mldsa,
)
from .test_audit_verify import _CertAuthority, _sign_cert_body  # noqa: TID252

pytestmark = pytest.mark.skipif(not HAVE_CRYPTO, reason="cryptography not installed")

_INSTALL = "inst-test-1"
#: The test authorities' issuing certificates are valid for the year 2026.
_INSIDE = "2026-07-01T00:00:00+00:00"
_BEFORE = "2025-12-31T23:59:59+00:00"
_AFTER = "2026-12-31T00:00:01+00:00"
_FIRST_INSTANT = "2026-01-01T00:00:00+00:00"
_LAST_INSTANT = "2026-12-31T00:00:00+00:00"

_ATTESTATION = {
    "install_id": _INSTALL, "first_seq": 101, "last_seq": 200,
    "period_start": "2026-07-01T00:00:00+00:00", "period_end": "2026-12-31T23:59:59+00:00",
}


def _anchor_body(anchored_at: str, last_seq: int = 100, through: int = 40) -> dict:
    return {"install_id": _INSTALL, "anchored_at": anchored_at, "merkle_root": "ab" * 32,
            "leaf_count": last_seq, "last_seq": last_seq, "billable_through": through}


def _v1_anchor(authority: _CertAuthority, anchored_at: str, **kw) -> dict:
    body = {"format": "cognexus-chain-anchor", "format_version": 2,
            **_anchor_body(anchored_at, **kw)}
    return _sign_cert_body(body, authority.issuing)


def _v1_chain(authority: _CertAuthority) -> dict:
    return {"root_public_key_pem": authority.root.public_key_pem,
            "issuing_certificates": [authority.issuing_cert],
            "deployment_certificates": []}


def _v3_anchor(hybrid: HybridAuthority, anchored_at: str, **kw) -> dict:
    body = {"format": "cognexus-chain-anchor-v3", "format_version": 3,
            **_anchor_body(anchored_at, **kw),
            "issuer_cert_id": hybrid.issuing_cert["cert_id"]}
    return hybrid.issuing.sign(body)


def _checked(anchors: list, issuer_pem: str = "", *, certificates=None, pin=None):
    """Run the anchor cross-check alone. ``(ok, anchors counted, warnings)``."""
    res = licence.AttestationResult()
    ok, _reason = licence._check_anchors(
        dict(_ATTESTATION), anchors, issuer_pem, res,
        issuers_v2=licence.root_signed_issuers_v2(certificates, pin) if certificates else [],
        issuers_v1=licence.root_signed_issuing_certificates(certificates, pin)
        if certificates else [])
    return ok, res.anchors_checked, res.warnings


def _outside(warnings: list) -> list:
    return [w for w in warnings if "outside the validity" in w]


# --- the hybrid anchor --------------------------------------------------------

@needs_mldsa
@pytest.mark.parametrize("anchored_at", [_INSIDE, _FIRST_INSTANT, _LAST_INSTANT])
def test_a_hybrid_anchor_signed_inside_its_issuer_s_validity_counts(anchored_at):
    hybrid = HybridAuthority()
    ok, counted, warnings = _checked(
        [_v3_anchor(hybrid, anchored_at)], certificates=hybrid.chain(),
        pin=hybrid.root_fingerprint)
    assert (ok, counted, _outside(warnings)) == (True, 1, [])


@needs_mldsa
@pytest.mark.parametrize("anchored_at", [_BEFORE, _AFTER])
def test_a_hybrid_anchor_signed_outside_its_issuer_s_validity_is_left_out(anchored_at):
    hybrid = HybridAuthority()
    ok, counted, warnings = _checked(
        [_v3_anchor(hybrid, anchored_at)], certificates=hybrid.chain(),
        pin=hybrid.root_fingerprint)
    assert (ok, counted) == (True, 0)
    assert _outside(warnings) == [
        "1 anchor(s) left out — signed outside the validity of the issuing "
        "certificate that signed them"]


@needs_mldsa
def test_one_stale_hybrid_anchor_does_not_take_the_good_one_with_it():
    hybrid = HybridAuthority()
    ok, counted, warnings = _checked(
        [_v3_anchor(hybrid, _INSIDE, last_seq=90, through=30), _v3_anchor(hybrid, _AFTER)],
        certificates=hybrid.chain(), pin=hybrid.root_fingerprint)
    assert (ok, counted, len(_outside(warnings))) == (True, 1, 1)


@needs_mldsa
def test_a_stale_hybrid_anchor_cannot_fail_a_genuine_report():
    """It records a position ahead of the report's close. Counted, that is
    "the chain went backwards". Left out, it is nothing."""
    hybrid = HybridAuthority()
    ok, counted, _warnings = _checked(
        [_v3_anchor(hybrid, _BEFORE, last_seq=5000, through=4000)],
        certificates=hybrid.chain(), pin=hybrid.root_fingerprint)
    assert (ok, counted) == (True, 0)


@needs_mldsa
def test_a_hybrid_issuer_with_no_usable_dates_vouches_for_no_anchor():
    hybrid = HybridAuthority()
    hybrid.issuing_cert = hybrid.root.sign(hybrid.issuing_body(not_after="soon"))
    ok, counted, warnings = _checked(
        [_v3_anchor(hybrid, _INSIDE)], certificates=hybrid.chain(), pin=hybrid.root_fingerprint)
    assert (ok, counted) == (True, 0)


@needs_mldsa
def test_a_hybrid_anchor_is_held_to_the_certificate_that_signed_it_not_a_namesake():
    """Two root-signed certificates of one name with different keys: the
    window that counts is the one of the certificate whose keys signed."""
    hybrid = HybridAuthority()
    namesake = HybridAuthority()
    namesake.root = hybrid.root
    wide = hybrid.root.sign(namesake.issuing_body(
        not_before="2020-01-01T00:00:00+00:00", not_after="2030-01-01T00:00:00+00:00",
        issuer_root_fingerprint=hybrid.root_fingerprint))
    chain = hybrid.chain()
    chain["issuing_certificates"].append(wide)
    assert len(licence.root_signed_issuers_v2(chain, hybrid.root_fingerprint)) == 2
    ok, counted, warnings = _checked(
        [_v3_anchor(hybrid, _AFTER)], certificates=chain, pin=hybrid.root_fingerprint)
    assert (ok, counted, len(_outside(warnings))) == (True, 0, 1)


# --- the Ed25519 anchor -------------------------------------------------------

@pytest.mark.parametrize("anchored_at", [_INSIDE, _FIRST_INSTANT, _LAST_INSTANT])
def test_an_anchor_signed_inside_its_issuer_s_validity_counts(anchored_at):
    authority = _CertAuthority()
    ok, counted, warnings = _checked(
        [_v1_anchor(authority, anchored_at)], authority.issuing.public_key_pem,
        certificates=_v1_chain(authority), pin=authority.root_fingerprint)
    assert (ok, counted, _outside(warnings)) == (True, 1, [])


@pytest.mark.parametrize("anchored_at", [_BEFORE, _AFTER])
def test_an_anchor_signed_outside_its_issuer_s_validity_is_left_out(anchored_at):
    authority = _CertAuthority()
    ok, counted, warnings = _checked(
        [_v1_anchor(authority, anchored_at)], authority.issuing.public_key_pem,
        certificates=_v1_chain(authority), pin=authority.root_fingerprint)
    assert (ok, counted, len(_outside(warnings))) == (True, 0, 1)


def test_a_key_under_two_certificates_is_held_to_either_window():
    """An issuing key certified again for the next period: an anchor counts
    when either certificate covered its date."""
    authority = _CertAuthority()
    renewed = _sign_cert_body({
        **{k: v for k, v in authority.issuing_cert.items() if k not in ("sig", "signer_key_id")},
        "cert_id": "ISS-0002", "not_before": "2027-01-01T00:00:00+00:00",
        "not_after": "2027-12-31T00:00:00+00:00"}, authority.root)
    chain = _v1_chain(authority)
    chain["issuing_certificates"].append(renewed)
    # The later two are signed after the report's period, at a position past
    # its close: such an anchor is not counted as checked either way, so the
    # warning is what tells them apart.
    for anchored_at, last_seq, left_out in ((_INSIDE, 100, 0),
                                            ("2027-03-01T00:00:00+00:00", 300, 0),
                                            ("2028-03-01T00:00:00+00:00", 300, 1)):
        ok, _counted, warnings = _checked(
            [_v1_anchor(authority, anchored_at, last_seq=last_seq)],
            authority.issuing.public_key_pem,
            certificates=chain, pin=authority.root_fingerprint)
        assert (ok, len(_outside(warnings))) == (True, left_out), anchored_at


def test_a_loose_issuing_key_has_no_window_to_be_held_to():
    """No certificate, so nothing says when the key was valid. The command
    line already prints that such a key was supplied directly."""
    authority = _CertAuthority()
    ok, counted, warnings = _checked(
        [_v1_anchor(authority, _AFTER)], authority.issuing.public_key_pem)
    assert (ok, counted, _outside(warnings)) == (True, 1, [])


def test_a_certificate_the_root_did_not_sign_gives_no_window():
    """A certificate for the same key under another root is not this root's
    word on the key: the key is then a loose one, as before."""
    authority, other = _CertAuthority(), _CertAuthority()
    forged = _sign_cert_body({
        **{k: v for k, v in authority.issuing_cert.items() if k not in ("sig", "signer_key_id")},
        "issuer_key_id": other.root.key_id}, other.root)
    chain = {"root_public_key_pem": authority.root.public_key_pem,
             "issuing_certificates": [forged], "deployment_certificates": []}
    assert licence.root_signed_issuing_certificates(chain, authority.root_fingerprint) == []
    ok, counted, _warnings = _checked(
        [_v1_anchor(authority, _AFTER)], authority.issuing.public_key_pem,
        certificates=chain, pin=authority.root_fingerprint)
    assert (ok, counted) == (True, 1)


def test_the_root_signed_keys_are_still_the_keys_of_those_certificates():
    authority = _CertAuthority()
    chain = _v1_chain(authority)
    certs = licence.root_signed_issuing_certificates(chain, authority.root_fingerprint)
    assert certs == [authority.issuing_cert]
    assert licence.root_signed_issuer_keys(chain, authority.root_fingerprint) == [
        authority.issuing.public_key_pem]
    assert licence.root_signed_issuing_certificates(chain, "0" * 64) == []
    assert licence.root_signed_issuing_certificates(None) == []


# --- through the whole check ---------------------------------------------------

def test_verify_attestation_hands_the_certificates_to_the_anchor_check(monkeypatch):
    """``verify_attestation`` is what the command calls. It has to pass the
    root-signed certificates on, or the window is never looked at."""
    authority = _CertAuthority()
    seen = {}

    def spy(attestation, anchors, issuer_pem, res, **kwargs):
        seen.update(kwargs)
        return True, "ok"

    monkeypatch.setattr(licence, "_check_anchors", spy)
    monkeypatch.setattr(licence, "_verify_continuity", lambda a: (True, "ok", 0))
    licence.verify_attestation(
        {"format": licence.ATTESTATION_FORMAT, "format_version": 2, "install_id": _INSTALL,
         "licence_id": "lic-1", "period_start": _ATTESTATION["period_start"],
         "period_end": _ATTESTATION["period_end"], "first_seq": 1, "last_seq": 1,
         "billable_decisions": 0},
        anchors=[_v1_anchor(authority, _INSIDE)],
        issuer_public_key_pem=authority.issuing.public_key_pem,
        certificates=_v1_chain(authority), evidence_root_fingerprint=authority.root_fingerprint)
    assert seen.get("issuers_v1") == [authority.issuing_cert]
