"""``artzain licence`` with a hybrid trial extension and hybrid anchors.

Under the hybrid issuing CA a trial extension arrives as a
``cognexus-trial-extension-bundle-v2`` (a ``cognexus-trial-extension-v2``,
its issuing certificate, and the root as ``root_keys``), and an anchor as a
``cognexus-chain-anchor-v3``. ``licence install`` has to see that the first
is an extension and not a certificate, and send the engine the root it
chains to; ``licence verify`` has to say what the anchors it counted were
checked under.

The extension and the anchor are the committed golden ones (see
``golden/pq-v2/README.md``); their keys were throwaway test keys.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pytest

import artzain.cli as cli
import artzain.licence as licence

from ._pq_v2 import golden, needs_mldsa, without_mldsa  # noqa: TID252

BASE = "http://127.0.0.1:8080"
GOLDEN_FINGERPRINT = "9948f26e4c002ebb56e840fe72d493b6c033b6b51c159f4c37a6b7b8d1eb1146"


def _write(tmp_path: Path, doc, name: str) -> str:
    path = tmp_path / name
    path.write_text(json.dumps(doc), encoding="utf-8")
    return str(path)


def _install_args(path: str, **over) -> argparse.Namespace:
    values = dict(certificate=path, chain=None, root_key=None, issuing=None,
                  root_fingerprint=None, offline_only=False, dir=None,
                  base_url=BASE, allow_remote=False, session_token="tok")
    values.update(over)
    return argparse.Namespace(**values)


@pytest.fixture
def engine(monkeypatch):
    """Every request the command sent; the engine answers that it applied."""
    sent = []

    def fake(method, url, *, headers=None, body=None, timeout_sec=30.0):
        sent.append({"method": method, "url": url, "body": body})
        return 200, {"applied": True, "extension_id": "EXT-GOLDEN-2", "extra_days": 30,
                     "expires_at": "2027-02-01T00:00:00+00:00", "pinned": True}

    monkeypatch.setattr(cli, "_http_json", fake)
    return sent


def test_a_hybrid_extension_bundle_is_applied_as_an_extension(tmp_path, engine):
    bundle = golden("trial-extension-bundle.json")

    cli.cmd_licence_install(_install_args(_write(tmp_path, bundle, "trial-extension.json")))

    [request] = engine
    assert request["url"] == f"{BASE}/api/v1/licence/trial-extension"
    assert request["body"] == {"trial_extension": bundle["trial_extension"],
                               "issuing_certificates": bundle["issuing_certificates"],
                               "root_keys": bundle["root_keys"]}


def test_a_bare_hybrid_extension_is_applied_as_an_extension(tmp_path, engine):
    """Sent alone it is checked to the hybrid root the engine already holds."""
    record = golden("trial-extension-bundle.json")["trial_extension"]

    cli.cmd_licence_install(_install_args(_write(tmp_path, record, "trial-extension.json")))

    [request] = engine
    assert request["url"] == f"{BASE}/api/v1/licence/trial-extension"
    assert request["body"] == {"trial_extension": record}


def test_a_v1_extension_bundle_is_sent_as_it_always_was(tmp_path, engine):
    bundle = {"format": "cognexus-trial-extension-bundle", "format_version": 1,
              "trial_extension": {"format": "cognexus-trial-extension", "extension_id": "E1"},
              "issuing_certificates": [{"cert_id": "ISS"}], "root_public_key_pem": "PEM"}

    cli.cmd_licence_install(_install_args(_write(tmp_path, bundle, "trial-extension.json")))

    [request] = engine
    assert request["body"] == {"trial_extension": bundle["trial_extension"],
                               "issuing_certificates": bundle["issuing_certificates"],
                               "root_public_key_pem": "PEM"}


# --- licence verify: what the anchors were checked under ---------------------

def _verify_args(tmp_path: Path, **over) -> argparse.Namespace:
    values = dict(attestation=_write(tmp_path, {"licence_id": "lic", "install_id": "inst"},
                                     "usage-attestation.json"),
                  public_key=None, anchors=None, certificates=None, issuer_key=None,
                  root_fingerprint=GOLDEN_FINGERPRINT, json=False)
    values.update(over)
    return argparse.Namespace(**values)


def _chain() -> dict:
    bundle = golden("trial-extension-bundle.json")
    return {"root_keys": bundle["root_keys"],
            "issuing_certificates": bundle["issuing_certificates"],
            "deployment_certificates": []}


@pytest.fixture
def verdict(monkeypatch):
    """Stand in for the verifier: the command's own part is what it passes
    in and what it prints about the anchors."""
    seen = {}

    def fake(attestation, **kwargs):
        seen.update(kwargs)
        res = licence.AttestationResult()
        res.ok, res.anchors_checked, res.usage_bounded = True, 1, True
        return res

    monkeypatch.setattr(licence, "verify_attestation", fake)
    return seen


def test_hybrid_anchors_are_not_reported_as_checked_under_a_loose_key(
        tmp_path, verdict, capsys):
    """Nobody supplied a loose key: the anchors counted were hybrid ones,
    checked under an issuing certificate the root signed."""
    args = _verify_args(
        tmp_path, anchors=_write(tmp_path, [golden("chain-anchor.json")], "anchors.json"),
        certificates=_write(tmp_path, _chain(), "certificates.json"))

    with pytest.raises(SystemExit):
        cli.cmd_licence_verify(args)

    out = capsys.readouterr().out
    assert "anchors checked:    1" in out
    assert "supplied directly" not in out
    assert verdict["issuer_public_key_pem"] is None
    assert verdict["certificates"]["root_keys"] == _chain()["root_keys"]


def test_a_loose_issuer_key_is_still_reported_as_loose(tmp_path, verdict, capsys):
    key = tmp_path / "issuer.pem"
    key.write_text("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
                   encoding="utf-8")
    args = _verify_args(
        tmp_path, anchors=_write(tmp_path, [golden("chain-anchor.json")], "anchors.json"),
        issuer_key=str(key))

    with pytest.raises(SystemExit):
        cli.cmd_licence_verify(args)

    assert "supplied directly" in capsys.readouterr().out


# --- the verifier itself, on the golden anchor -------------------------------

@needs_mldsa
def test_the_golden_anchor_is_signed_by_the_root_signed_issuer():
    anchor = golden("chain-anchor.json")
    issuers = licence.root_signed_issuers_v2(_chain(), GOLDEN_FINGERPRINT)

    assert [i["cert_id"] for i in issuers] == ["issuing-golden-2"]
    assert licence._anchor_signed(anchor, "", issuers) is True


@needs_mldsa
@pytest.mark.parametrize("change", [
    {"billable_through": 1}, {"last_seq": 4199}, {"install_id": "inst_other"},
    {"issuer_cert_id": "issuing-golden"}, {"format_version": 2}, {"note": "extra"},
])
def test_a_changed_golden_anchor_is_not_signed(change):
    anchor = dict(golden("chain-anchor.json"), **change)
    issuers = licence.root_signed_issuers_v2(_chain(), GOLDEN_FINGERPRINT)

    assert licence._anchor_signed(anchor, "", issuers) is False


@needs_mldsa
def test_one_signature_of_the_two_is_not_signed():
    anchor = golden("chain-anchor.json")
    issuers = licence.root_signed_issuers_v2(_chain(), GOLDEN_FINGERPRINT)

    for kept in (anchor["signatures"][:1], anchor["signatures"][1:]):
        assert licence._anchor_signed(dict(anchor, signatures=kept), "", issuers) is False


@needs_mldsa
def test_no_issuer_from_a_root_that_is_not_the_pinned_one():
    assert licence.root_signed_issuers_v2(_chain(), "0" * 64) == []
    assert licence._anchor_signed(golden("chain-anchor.json"), "", []) is False


def test_without_ml_dsa_the_golden_anchor_is_unchecked_not_refused(monkeypatch):
    without_mldsa(monkeypatch)

    # Not False: a verifier that cannot check says so, and the caller counts
    # the anchor as unchecked.
    assert licence._anchor_signed(golden("chain-anchor.json"), "", []) is None
