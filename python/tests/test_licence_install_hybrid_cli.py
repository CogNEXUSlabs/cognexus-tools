"""``artzain licence install`` with a hybrid (v2) certificate bundle.

Under the hybrid issuing CA the file a customer is sent is a
``cognexus-licence-certificate-bundle-v2``: a certificate both issuing keys
signed, its issuing certificate, and the root as ``root_keys``, its Ed25519
and ML-DSA-87 public keys (``docs/plans/pq-v2-certificate-formats-design.md``
in the engine repository). The command checks the certificate offline and
then sends it to the engine, which checks it again. What this pins is the
second step: the engine is sent the root the certificate chains to. A hybrid
certificate chains only to ``root_keys``, so a request that left them out is
refused by an engine that has no hybrid root stored yet, which is every
engine on the day of its first hybrid certificate.

The chain is the committed golden one; its keys were throwaway test keys.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pytest

import artzain.cli as cli

from ._pq_v2 import golden_chain, needs_mldsa  # noqa: TID252

BASE = "http://127.0.0.1:8080"
GOLDEN_FINGERPRINT = "0e95be65526408a0f582e368eeda26835f2c22ba1ae856cde5900bb0aeedca73"


def _bundle() -> dict:
    chain = golden_chain()
    return {"format": "cognexus-licence-certificate-bundle-v2", "format_version": 2,
            "certificate": chain["deployment_certificates"][0],
            "issuing_certificates": chain["issuing_certificates"],
            "root_keys": chain["root_keys"]}


def _write(tmp_path: Path, doc, name: str = "licence-certificate.json") -> str:
    path = tmp_path / name
    path.write_text(json.dumps(doc), encoding="utf-8")
    return str(path)


def _args(path: str, **over) -> argparse.Namespace:
    values = dict(certificate=path, chain=None, root_key=None, issuing=None,
                  root_fingerprint=GOLDEN_FINGERPRINT, offline_only=False, dir=None,
                  base_url=BASE, allow_remote=False, session_token="tok")
    values.update(over)
    return argparse.Namespace(**values)


@pytest.fixture
def engine(monkeypatch):
    """Every request the command sent; the engine answers that it installed."""
    sent = []

    def fake(method, url, *, headers=None, body=None, timeout_sec=30.0):
        sent.append({"method": method, "url": url, "body": body})
        return 200, {"installed": True, "cert_id": (body or {}).get("certificate", {}).get("cert_id")}

    monkeypatch.setattr(cli, "_http_json", fake)
    return sent


@needs_mldsa
def test_a_hybrid_bundle_is_sent_with_its_root_keys(tmp_path, engine, capsys):
    bundle = _bundle()

    cli.cmd_licence_install(_args(_write(tmp_path, bundle)))

    [request] = engine
    assert request["url"] == f"{BASE}/api/v1/licence/certificate"
    assert request["body"] == {"certificate": bundle["certificate"],
                               "issuing_certificates": bundle["issuing_certificates"],
                               "root_keys": bundle["root_keys"]}
    out = capsys.readouterr().out
    assert "chains to the Evidence Root" in out
    assert "Installed into the deployment" in out


@needs_mldsa
def test_a_bare_hybrid_certificate_takes_its_root_keys_from_the_chain_file(tmp_path, engine):
    """``--chain`` names the file that holds the rest: an export's
    ``certificates.json``, or the bundle itself."""
    bundle = _bundle()
    section = {"root_keys": bundle["root_keys"],
               "issuing_certificates": bundle["issuing_certificates"]}

    cli.cmd_licence_install(_args(
        _write(tmp_path, bundle["certificate"]),
        chain=_write(tmp_path, section, "certificates.json")))

    [request] = engine
    assert request["body"]["root_keys"] == bundle["root_keys"]
    assert request["body"]["issuing_certificates"] == bundle["issuing_certificates"]


@needs_mldsa
def test_a_hybrid_bundle_that_does_not_chain_is_not_sent(tmp_path, engine, capsys):
    bundle = _bundle()
    bundle["certificate"] = dict(bundle["certificate"], licence_id="lic-forged")

    with pytest.raises(SystemExit) as stop:
        cli.cmd_licence_install(_args(_write(tmp_path, bundle)))

    assert stop.value.code == 1
    assert engine == []
    assert "Nothing was installed" in capsys.readouterr().err
