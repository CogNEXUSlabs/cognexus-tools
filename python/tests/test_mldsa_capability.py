"""A ``cryptography`` that names ML-DSA and cannot run it is one without it.

cryptography 47.0.0 ships ``hazmat.primitives.asymmetric.mldsa`` with its key
types, and a backend that refuses every one of them ("ML-DSA-87 is not
supported by this backend"). The verifier asked only whether the type could
be imported. So on that release it believed it could check a hybrid
certificate chain, could not load the root's ML-DSA key, and reported the
chain as broken ("the ml-dsa-87 entry does not hold a key of that type")
where the truth is that the chain was not checked. Nothing was attested
either way; the reason was wrong, and with it the advice a reader acts on.

Measured on 26 December 2026 with each release installed alone: 46.0.7 has
no ``mldsa`` module, 47.0.0 has the module and refuses the algorithm, and
48.0.0 is the first that makes a key, signs with a context and verifies. The
``verify`` extra's floor is 48 for that reason.

The cases here put a library of the 47.0.0 kind in the real one's place and
run everywhere ``cryptography`` is installed.
"""

from __future__ import annotations

import re
import sys
import types
from pathlib import Path

import pytest

import artzain.audit_verify as av
import artzain.licence as licence

from ._pq_v2 import (  # noqa: TID252
    HAVE_CRYPTO,
    HAVE_MLDSA,
    golden,
    golden_chain,
    needs_mldsa,
)
from .test_audit_verify_v2_chain import (  # noqa: TID252
    GOLDEN_FINGERPRINT,
    NO_MLDSA,
    _accepted,
)

requires_crypto = pytest.mark.skipif(not HAVE_CRYPTO, reason="cryptography not installed")

_MODULE = "cryptography.hazmat.primitives.asymmetric.mldsa"


class _Refused(Exception):
    """What the 47.0.0 backend raises, by another name."""


def _names_mldsa_only(monkeypatch: pytest.MonkeyPatch) -> types.ModuleType:
    """Put a library that has the ML-DSA types and no ML-DSA where the real
    module is. Returns the stand-in, which counts the keys it was asked for."""
    fake = types.ModuleType(_MODULE)
    fake.asked = 0

    class MLDSA87PublicKey:
        @classmethod
        def from_public_bytes(cls, data: bytes):
            raise _Refused("ML-DSA-87 is not supported by this backend.")

    class MLDSA87PrivateKey:
        @classmethod
        def generate(cls):
            fake.asked += 1
            raise _Refused("ML-DSA-87 is not supported by this backend.")

    fake.MLDSA87PublicKey = MLDSA87PublicKey
    fake.MLDSA87PrivateKey = MLDSA87PrivateKey
    monkeypatch.setitem(sys.modules, _MODULE, fake)
    return fake


@requires_crypto
def test_a_library_that_names_mldsa_and_makes_no_key_has_no_mldsa(monkeypatch):
    _names_mldsa_only(monkeypatch)
    assert av._mldsa87_public_key_type() is None
    assert av.mldsa_available() is False


@requires_crypto
def test_under_such_a_library_the_golden_chain_is_not_checked_and_says_so(monkeypatch):
    """Not "the ml-dsa-87 entry does not hold a key of that type": the entry
    is fine, and it is this install that cannot read it."""
    _names_mldsa_only(monkeypatch)
    assert _accepted(golden_chain(), GOLDEN_FINGERPRINT) == ([], NO_MLDSA, 0, [])


@requires_crypto
def test_under_such_a_library_a_hybrid_certificate_is_not_installed_and_says_so(monkeypatch):
    _names_mldsa_only(monkeypatch)
    chain = golden_chain()
    cert = chain.pop("deployment_certificates")[0]
    assert licence.verify_certificate_offline(
        cert, chain, evidence_root_fingerprint=GOLDEN_FINGERPRINT) == (False, NO_MLDSA, True)
    assert licence.root_signed_issuers_v2(chain, GOLDEN_FINGERPRINT) == []


@requires_crypto
def test_under_such_a_library_a_hybrid_anchor_is_unchecked_and_never_a_forgery(monkeypatch):
    """``None`` is "could not be checked", which the report counts and warns
    about. ``False`` would drop a genuine anchor as a forged one."""
    _names_mldsa_only(monkeypatch)
    anchor = golden("chain-anchor.json")
    assert licence._anchor_signed(anchor, "", []) is None


@requires_crypto
def test_the_library_is_asked_once(monkeypatch):
    fake = _names_mldsa_only(monkeypatch)
    for _ in range(5):
        assert av.mldsa_available() is False
    assert fake.asked == 1


@requires_crypto
def test_the_answer_is_whether_this_library_makes_a_key():
    """On every release: the verifier and the library agree."""
    try:
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey

        MLDSA87PrivateKey.generate()
        makes_a_key = True
    except Exception:
        makes_a_key = False
    assert av.mldsa_available() is makes_a_key
    assert HAVE_MLDSA is makes_a_key, "the tests' own marker asks the same question"


@needs_mldsa
def test_with_mldsa_the_golden_chain_is_still_accepted():
    accepted, reason, checked, _notes = _accepted(golden_chain(), GOLDEN_FINGERPRINT)
    assert accepted == [golden("deployment-certificate.json")]
    assert (reason, checked) == (None, 2)


def test_the_verify_extra_asks_for_a_cryptography_that_has_mldsa():
    """``pip install -U 'artzain[verify]'`` is what the report tells a reader
    whose library has no ML-DSA to run. With a floor below 48 that command
    changes nothing: pip keeps a ``cryptography`` that already satisfies the
    requirement."""
    pyproject = (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(
        encoding="utf-8")
    (floor,) = re.findall(r'^verify = \["cryptography>=(\d+)"\]$', pyproject, re.M)
    assert int(floor) >= 48, floor
    source = Path(licence.__file__).read_text(encoding="utf-8")
    assert "pip install -U 'artzain[verify]'" in source
    # The other extras check Ed25519 signatures only and keep their floor.
    assert 'policy = ["cryptography>=41"]' in pyproject
    assert '"cryptography>=41"]' in re.search(r"^openshell = .*$", pyproject, re.M).group(0)
