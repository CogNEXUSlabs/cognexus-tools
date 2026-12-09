"""The README names the verdicts ``artzain audit verify`` prints, and no other.

The README is the package's page on PyPI, and a version's page cannot be
changed once the version is published. 0.6.75 retired the ``SELF-ATTESTED``
label for an intact bundle signed under its own keys, and the page still
named it in three places.
"""

from __future__ import annotations

import contextlib
import io
import re
from pathlib import Path

import pytest

import artzain.audit_verify as av
from artzain import cli
from artzain.audit_verify import VerifyResult

README = Path(__file__).resolve().parents[1] / "README.md"


def _printed_verdict(monkeypatch, attestation: str) -> str:
    result = VerifyResult(ok=True, attestation=attestation, leaves_checked=5, seals_checked=1,
                          signatures_checked=6)
    monkeypatch.setattr(av, "verify_bundle", lambda *a, **k: result)
    out = io.StringIO()
    with contextlib.redirect_stdout(out), pytest.raises(SystemExit):
        cli.main(["audit", "verify", "b.zip"])
    line = next(text for text in out.getvalue().splitlines() if text.startswith("VERIFIED, "))
    return line.split(":", 1)[0]


def test_every_verified_verdict_the_readme_names_is_one_the_verifier_prints(monkeypatch):
    printed = {_printed_verdict(monkeypatch, value) for value in ("ATTESTED", "SIGNED-BUNDLE-KEYS")}

    named = set(re.findall(r"`(VERIFIED, [^`]+)`", README.read_text(encoding="utf-8")))

    assert named == printed


def test_the_readme_does_not_name_the_retired_label():
    assert "self-attested" not in README.read_text(encoding="utf-8").lower()
