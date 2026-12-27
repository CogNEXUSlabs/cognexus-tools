"""Shared by the hybrid (v2) certificate tests: is ML-DSA here, the goldens,
and a test-side signer.

**Where these tests run.** ML-DSA-87 needs a ``cryptography`` that has it. The
SDK job in CI installs the current release, which does. A machine with an
older library has none, and there a test marked ``needs_mldsa`` is skipped,
with the reason. On CI (``GITHUB_ACTIONS`` set) the marker skips nothing: a
library without ML-DSA is then a failing test, never a green run that checked
no hybrid signature.

The cases for "the installed library has no ML-DSA" are not marked. They take
ML-DSA away from the verifier (``without_mldsa``) and run everywhere, and on
an older library they run against the real thing.

The signer here is the test's own, written from the design note
(``docs/plans/pq-v2-certificate-formats-design.md`` in the engine
repository), not imported from the server: the two sides share a wire format
and the goldens, not code.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
from typing import Any, Optional

import pytest

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    HAVE_CRYPTO = True
except Exception:  # pragma: no cover
    HAVE_CRYPTO = False

try:
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey

    # Having the type is not having the algorithm: cryptography 47 ships the
    # module and a backend that refuses to make a key.
    MLDSA87PrivateKey.generate()
    HAVE_MLDSA = True
except Exception:
    HAVE_MLDSA = False

_ON_CI = bool(os.environ.get("GITHUB_ACTIONS"))

requires_crypto = pytest.mark.skipif(not HAVE_CRYPTO, reason="cryptography not installed")
needs_mldsa = pytest.mark.skipif(
    not HAVE_MLDSA and not _ON_CI,
    reason="the installed cryptography has no ML-DSA; upgrade it to run this case")

#: Hybrid records made once with throwaway keys and committed: an ML-DSA
#: signature is hedged, so the same bytes cannot be made again. The private
#: keys were never written anywhere.
GOLDEN_DIR = Path(__file__).resolve().parent / "golden" / "pq-v2"

ROOT_FORMAT = "cognexus-evidence-root-v2"
ISSUING_FORMAT = "cognexus-issuing-certificate-v2"
DEPLOYMENT_FORMAT = "cognexus-licence-certificate-v2"


def golden(name: str) -> Any:
    return json.loads((GOLDEN_DIR / name).read_text(encoding="utf-8"))


def golden_chain() -> dict[str, Any]:
    """The committed chain as a ``certificates.json`` section."""
    root = golden("root-record.json")
    return {
        "root_keys": [{"alg": k["alg"], "public_key": k["public_key"]} for k in root["keys"]],
        "issuing_certificates": [golden("issuing-certificate.json")],
        "deployment_certificates": [golden("deployment-certificate.json")],
    }


def without_mldsa(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make the verifier see a ``cryptography`` that has no ML-DSA."""
    import artzain.audit_verify as av

    monkeypatch.setattr(av, "_mldsa87_public_key_type", lambda: None)


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def pem_fingerprint(pem: str) -> str:
    return hashlib.sha256(pem.encode("ascii")).hexdigest()


def fingerprint_text(keys: list[dict[str, Any]]) -> str:
    lines = [ROOT_FORMAT] + [
        f"{k['alg']}:{pem_fingerprint(k['public_key'])}"
        for k in sorted(keys, key=lambda k: k["alg"])]
    return "".join(line + "\n" for line in lines)


def root_fingerprint(keys: list[dict[str, Any]]) -> str:
    return hashlib.sha256(fingerprint_text(keys).encode("ascii")).hexdigest()


def signed_message(record: dict[str, Any]) -> bytes:
    body = {k: v for k, v in record.items() if k != "signatures"}
    return hashlib.sha384(canonical(body)).hexdigest().encode("ascii")


def _public_pem(private_key: Any) -> str:
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii")


class HybridKeys:
    """One issuer's two keys: Ed25519 and ML-DSA-87."""

    def __init__(self) -> None:
        self.ed25519 = Ed25519PrivateKey.generate()
        self.mldsa87 = MLDSA87PrivateKey.generate()

    @property
    def public_keys(self) -> list[dict[str, str]]:
        return [{"alg": "ed25519", "public_key": _public_pem(self.ed25519)},
                {"alg": "ml-dsa-87", "public_key": _public_pem(self.mldsa87)}]

    def signatures(self, body: dict[str, Any], *,
                   context: Optional[str] = None) -> list[dict[str, str]]:
        message = signed_message(body)
        ctx = (body["format"] if context is None else context).encode("ascii")
        keys = self.public_keys
        return [
            {"alg": "ed25519", "key_id": pem_fingerprint(keys[0]["public_key"])[:16],
             "sig": _b64(self.ed25519.sign(message))},
            {"alg": "ml-dsa-87", "key_id": pem_fingerprint(keys[1]["public_key"])[:16],
             "sig": _b64(self.mldsa87.sign(message, ctx))},
        ]

    def sign(self, body: dict[str, Any]) -> dict[str, Any]:
        return {**body, "signatures": self.signatures(body)}


class HybridAuthority:
    """Test-side hybrid root, issuing CA and deployment certificates."""

    def __init__(self) -> None:
        self.root = HybridKeys()
        self.issuing = HybridKeys()
        self.issuing_cert = self.root.sign(self.issuing_body())

    @property
    def root_keys(self) -> list[dict[str, str]]:
        return self.root.public_keys

    @property
    def root_fingerprint(self) -> str:
        return root_fingerprint(self.root_keys)

    def issuing_body(self, **over: Any) -> dict[str, Any]:
        body = {
            "format": ISSUING_FORMAT,
            "format_version": 2,
            "cert_id": "ISS-V2-0001",
            "subject": "cognexus-issuing-ca",
            "not_before": "2026-01-01T00:00:00+00:00",
            "not_after": "2026-12-31T00:00:00+00:00",
            "public_keys": self.issuing.public_keys,
            "issuer_root_fingerprint": self.root_fingerprint,
        }
        body.update(over)
        return body

    def deployment_body(self, subject_pem: str, **over: Any) -> dict[str, Any]:
        body = {
            "format": DEPLOYMENT_FORMAT,
            "format_version": 2,
            "cert_id": "DEP-V2-0001",
            "install_id": "inst-test-1",
            "customer_id": "cust-1",
            "licence_id": "lic-1",
            "deployment_class": "private",
            "not_before": "2026-06-01T00:00:00+00:00",
            "not_after": "2026-09-01T00:00:00+00:00",
            "decision_band": 12_000_000,
            "entitled_bundles": ["eu-ai-act"],
            "retention_floor_years": 7,
            "public_key": subject_pem,
            "issuer_cert_id": self.issuing_cert["cert_id"],
        }
        body.update(over)
        return body

    def deployment_cert(self, subject_pem: str, **over: Any) -> dict[str, Any]:
        return self.issuing.sign(self.deployment_body(subject_pem, **over))

    def chain(self, *deployment_certs: dict[str, Any]) -> dict[str, Any]:
        return {"root_keys": self.root_keys,
                "issuing_certificates": [self.issuing_cert],
                "deployment_certificates": list(deployment_certs)}
