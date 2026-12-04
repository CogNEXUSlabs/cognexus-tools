"""The v1 formats are Ed25519 by type.

Verification called ``verify(signature, data)`` on whatever key a PEM loaded
as. An Ed448 key answers that call, and a ``cryptography`` with ML-DSA lets
an ML-DSA key answer it too, so a record "verified" under a key the format
does not allow. A CSR likewise carried any public key. Neither lets anyone
mint a chain (the root is pinned); both would give the Python verifier and
the browser's, which imports the key as Ed25519, different answers.

Ed448 is in every ``cryptography`` the SDK supports, so these cases run
wherever it is installed; the ML-DSA ones need a library that has it.
"""

from __future__ import annotations

import base64
import hashlib

import pytest

import artzain.audit_verify as av
import artzain.licence as licence

from ._pq_v2 import HAVE_CRYPTO, canonical, needs_mldsa  # noqa: TID252
from .test_audit_verify import _build_bundle, _sign_cert_body, _Signer  # noqa: TID252

pytestmark = pytest.mark.skipif(not HAVE_CRYPTO, reason="cryptography not installed")


class _OtherSigner(_Signer):
    """The suite's signer over a private key that is not Ed25519."""

    def __init__(self, private_key) -> None:
        self._sk = private_key
        self._pk = private_key.public_key()


def _ed448() -> _OtherSigner:
    from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey

    return _OtherSigner(Ed448PrivateKey.generate())


def _mldsa87() -> _OtherSigner:
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey

    return _OtherSigner(MLDSA87PrivateKey.generate())


_OTHER_SIGNERS = [
    pytest.param(_ed448, id="ed448"),
    pytest.param(_mldsa87, id="ml-dsa-87", marks=needs_mldsa),
]


@pytest.mark.parametrize("other", _OTHER_SIGNERS)
def test_a_signature_does_not_verify_under_a_key_of_another_type(other):
    signer = other()
    digest = hashlib.sha256(b"record").hexdigest()
    # A good signature for that key: only the key's type is wrong.
    assert av._verify_sig(signer._pk, digest, signer.sign(digest.encode("ascii"))) is False


@pytest.mark.parametrize("other", _OTHER_SIGNERS)
def test_a_bundle_signed_with_a_key_of_another_type_fails(tmp_path, other):
    result = av.verify_bundle(_build_bundle(tmp_path, other()))
    assert result.ok is False
    assert result.first_bad_seq == 1
    assert "signature" in (result.error or "")


@pytest.mark.parametrize("other", _OTHER_SIGNERS)
def test_a_v1_chain_does_not_reach_a_root_of_another_type(other):
    root, issuing, subject = other(), _Signer(), _Signer()
    issuing_cert = _sign_cert_body({
        "format": "cognexus-issuing-certificate", "format_version": 1,
        "cert_id": "ISS-0001", "subject": "cognexus-issuing-ca",
        "not_before": "2026-01-01T00:00:00+00:00",
        "not_after": "2026-12-31T00:00:00+00:00",
        "public_key": issuing.public_key_pem, "issuer_key_id": root.key_id,
    }, root)
    deployment_cert = _sign_cert_body({
        "format": "cognexus-licence-certificate", "format_version": 1,
        "cert_id": "DEP-0001", "deployment_class": "private",
        "not_before": "2026-06-01T00:00:00+00:00",
        "not_after": "2026-09-01T00:00:00+00:00",
        "public_key": subject.public_key_pem, "issuer_key_id": issuing.key_id,
    }, issuing)
    pin = hashlib.sha256(root.public_key_pem.encode("ascii")).hexdigest()
    accepted, reason, checked, _notes = av.validated_deployment_certificates({
        "root_public_key_pem": root.public_key_pem,
        "issuing_certificates": [issuing_cert],
        "deployment_certificates": [deployment_cert],
    }, pin)
    assert accepted == []
    assert reason == "no valid issuing certificate chains to the root"
    assert checked == 0


@pytest.mark.parametrize("other", _OTHER_SIGNERS)
def test_an_attestation_signature_does_not_verify_under_a_key_of_another_type(other):
    signer = other()
    body = {"format": "cognexus-usage-attestation", "format_version": 2}
    digest = hashlib.sha256(canonical(body)).hexdigest()
    record = {**body, "sig": signer.sign(digest.encode("ascii")),
              "signer_key_id": signer.key_id}
    assert licence._verify_sig(record, signer.public_key_pem) is False


def test_an_ed25519_signature_still_verifies():
    signer = _Signer()
    digest = hashlib.sha256(b"record").hexdigest()
    sig = signer.sign(digest.encode("ascii"))
    assert av._verify_sig(signer._pk, digest, sig) is True
    assert av._verify_sig(signer._pk, digest, base64.urlsafe_b64encode(b"\0" * 64).decode()) is False


@pytest.mark.parametrize("other", _OTHER_SIGNERS)
def test_a_csr_does_not_carry_a_key_of_another_type(other):
    with pytest.raises(ValueError, match="Ed25519"):
        licence.make_csr(install_id="inst_" + "0a" * 16,
                         public_key_pem=other().public_key_pem)


def test_a_csr_carries_an_ed25519_key():
    pem = _Signer().public_key_pem
    assert licence.make_csr(install_id="inst_" + "0a" * 16,
                            public_key_pem=pem)["public_key"] == pem
