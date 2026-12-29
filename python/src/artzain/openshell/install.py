"""Install OpenShell on a host that has none, for ``artzain connect openshell up``.

``up`` binds the gateway OpenShell's deb or rpm package installs. On a host
without it, this installs NVIDIA's packages of the release this artzain is
pinned to (:data:`artzain.openshell.interceptor.PINNED_OPENSHELL`), each
checked against the SHA-256 written below before anything runs as root, then
starts the gateway's user service and registers it with the ``openshell``
CLI. Those are the steps NVIDIA's ``install.sh`` takes for a deb or rpm host;
here every package is pinned by this artzain release, not by a checksums
file fetched beside it.

Nothing here decides whether to install: ``up`` does, and only when it was
told to (``--install-openshell``) or the person at the terminal said yes.
:data:`ADVISORIES` lists NVIDIA's critical advisories by the range they
cover, and :func:`covering` says which cover a release: ``up`` installs no
release one of them covers unless the operator names each one
(``--accept-openshell-advisory``).
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, List, Mapping, Optional, Tuple

#: The OpenShell release installed: the one the interceptor is pinned to.
RELEASE = "0.1.11"
BASE_URL = f"https://github.com/ai-openshell/openshell/releases/download/v{RELEASE}/"

#: NVIDIA's packages of :data:`RELEASE`, by architecture as the package
#: manager names it, with the SHA-256 the release's
#: ``openshell-checksums-sha256.txt`` lists (read 5 December 2026). The rpm
#: release is three packages, installed together.
DEB: Mapping[str, Tuple[Tuple[str, str], ...]] = {
    "amd64": (("openshell_0.1.11-1_amd64.deb",
               "523f1dc8b7fce84fc7da5cfe868728eb95273b392168aa907fb85ec0bfe84825"),),
    "arm64": (("openshell_0.1.11-1_arm64.deb",
               "9867812db3a1f2c75ec088343b4294562bfa8dfa3e28308c46b095dd5c5d3f8a"),),
}
RPM: Mapping[str, Tuple[Tuple[str, str], ...]] = {
    "x86_64": (
        ("openshell-0.1.11-1.fc44.x86_64.rpm",
         "29125593fc787b3ba4a2bddc890b7d33c03418e8e81dd3e4c8b04adbf727264f"),
        ("openshell-gateway-0.1.11-1.fc44.x86_64.rpm",
         "9c714b47a61d06d470be1aa463d38899d3880c3df77682857a485f8dc37337a3"),
        ("openshell-prover-0.1.11-1.fc44.x86_64.rpm",
         "1639dc03e7a85e9b420d43c3cae1a807062146cd2aa5ad013fc223e20a9471f0"),
    ),
    "aarch64": (
        ("openshell-0.1.11-1.fc44.aarch64.rpm",
         "d65e4d5505c605e4c3dcc031ebd41fa277604b8cd0e2ae57c91a0432a8120615"),
        ("openshell-gateway-0.1.11-1.fc44.aarch64.rpm",
         "0f148e174ffe27114a97895fdbd833b70603ded6900c7a80dfc9d755b96e249c"),
        ("openshell-prover-0.1.11-1.fc44.aarch64.rpm",
         "e0ea4774f32069a0f56d2c132d91af68a2c4d1d897e7c266d1efd2ed1975827a"),
    ),
}

#: Where the package's gateway listens, and the name the CLI knows it by.
GATEWAY_ENDPOINT = "https://127.0.0.1:17670"
GATEWAY_UNIT = "openshell-gateway"
#: How long the gateway gets to answer the CLI once it is started.
GATEWAY_WAIT_SECONDS = 60.0

_ARCH = re.compile(r"[A-Za-z0-9_]+")


@dataclass(frozen=True)
class Advisory:
    """One of NVIDIA's OpenShell security advisories, as GitHub publishes it."""

    ghsa_id: str
    severity: str
    summary: str
    vulnerable: str     # the vulnerable version range, as GitHub writes it
    fixed: str          # the first release that fixes it
    #: What a host can do instead while it lasts, said when ``up`` refuses.
    meanwhile: str = ""


_DOCKER_GAP = ("No fixed release runs under Docker yet (ai-openshell/openshell#6705); "
               "NVIDIA's Helm chart runs 0.1.13 and later on Kubernetes.")

#: NVIDIA's critical advisories that cover a release this module could
#: install, with the ranges GitHub publishes (read 16 December 2026). When
#: another critical advisory covers :data:`RELEASE`, it is added here, so
#: ``up`` stops installing that release (docs/runbooks/openshell-connect.md,
#: "Advisory response").
ADVISORIES: Tuple[Advisory, ...] = (
    Advisory("GHSA-g344-x5pr-jph6", "critical",
             "MCP and GraphQL L7 policy bypass via case-variant JSON keys",
             ">= 0.0.37, <= 0.1.12", "0.1.13", _DOCKER_GAP),
    Advisory("GHSA-3wpq-8cfx-pc7f", "critical",
             "GraphQL POST operations classified from the body only",
             ">= 0.0.37, <= 0.1.12", "0.1.13", _DOCKER_GAP),
)

_GHSA = re.compile(r"GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}")
# A range's constraints, read as the engine reads them
# (application/services/openshell_advisories.py, ``parse_range``).
_CONSTRAINT = re.compile(r"(<=|>=|<|>|=)?\s*v?(\d+)\.(\d+)\.(\d+)")
_RELEASE = re.compile(r"v?(\d+)\.(\d+)\.(\d+)")
_HOLDS: Mapping[str, Callable[[Tuple[int, ...], Tuple[int, ...]], bool]] = {
    "<": lambda version, bound: version < bound,
    "<=": lambda version, bound: version <= bound,
    ">": lambda version, bound: version > bound,
    ">=": lambda version, bound: version >= bound,
    "=": lambda version, bound: version == bound,
}


def ghsa_id(text: Any) -> str:
    """*text* as a GHSA id (``GHSA-xxxx-xxxx-xxxx``), read in any case.
    Raises :class:`ValueError` for anything else."""
    value = text.strip() if isinstance(text, str) else ""
    canonical = "GHSA" + value[4:].lower() if value[:4].upper() == "GHSA" else value
    if not _GHSA.fullmatch(canonical):
        raise ValueError(f"{text!r} is not a GHSA id (GHSA-xxxx-xxxx-xxxx)")
    return canonical


def _covers(vulnerable: str, version: Tuple[int, ...]) -> bool:
    """Whether *version* is in the range, as the engine reads one: every
    constraint holds, and a range that cannot be read covers every release."""
    constraints = []
    for piece in vulnerable.split(","):
        found = _CONSTRAINT.fullmatch(piece.strip())
        if not found:
            return True
        constraints.append((found.group(1) or "=", tuple(int(found.group(i)) for i in (2, 3, 4))))
    return all(_HOLDS[op](version, bound) for op, bound in constraints)


def covering(release: Optional[str] = None) -> Tuple[Advisory, ...]:
    """The advisories in :data:`ADVISORIES` that cover *release* (by
    default :data:`RELEASE`)."""
    found = _RELEASE.fullmatch((RELEASE if release is None else release).strip())
    if not found:
        raise ValueError(f"{release!r} is not a release")
    version = tuple(int(part) for part in found.groups())
    return tuple(advisory for advisory in ADVISORIES if _covers(advisory.vulnerable, version))


class InstallError(Exception):
    """OpenShell could not be installed here; the message says why."""


@dataclass(frozen=True)
class Plan:
    """What installing OpenShell on this host means."""

    kind: str                                  # "deb" or "rpm"
    arch: str
    packages: Tuple[Tuple[str, str], ...]      # (file name, SHA-256)
    installer: Tuple[str, ...]                 # the command, before the package files
    sudo: bool                                 # not root: the installer runs under sudo

    def by_hand(self) -> List[str]:
        """The same steps as shell lines, for a person to run."""
        lines: List[str] = []
        for name, sha in self.packages:
            lines.append(f"curl -fsSLO {BASE_URL}{name}")
            lines.append(f"echo '{sha}  {name}' | sha256sum -c -")
        command = [c for c in self.installer if not c.startswith("DEBIAN_FRONTEND=") and c != "env"]
        lines.append(" ".join([*(["sudo"] if self.sudo else []), *command,
                               *("./" + name for name, _sha in self.packages)]))
        return lines

    @property
    def tool(self) -> str:
        """The package manager that installs."""
        return self.installer[2] if self.installer[0] == "env" else self.installer[0]


def _arch(host: Any, argv: List[str]) -> str:
    done = host.run(*argv, timeout=30)
    value = (done.stdout or "").strip()
    if done.returncode != 0 or not _ARCH.fullmatch(value):
        raise InstallError(f"`{' '.join(argv)}` did not say this host's architecture")
    return value


def plan(host: Any) -> Plan:
    """The packages for this host's format and architecture, and how they go in.
    Raises :class:`InstallError` when NVIDIA publishes none for it."""
    if host.which("dpkg"):
        kind, arch = "deb", _arch(host, ["dpkg", "--print-architecture"])
        table = DEB
        if host.which("apt-get"):
            installer: Tuple[str, ...] = ("env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install",
                                          "-y", "--no-install-recommends")
        else:
            installer = ("dpkg", "-i")
    elif host.which("rpm"):
        kind, arch = "rpm", _arch(host, ["rpm", "--eval", "%{_arch}"])
        table = RPM
        if host.which("dnf"):
            installer = ("dnf", "install", "-y")
        elif host.which("yum"):
            installer = ("yum", "install", "-y")
        elif host.which("zypper"):
            installer = ("zypper", "--non-interactive", "install", "--allow-unsigned-rpm")
        else:
            installer = ("rpm", "-Uvh", "--replacepkgs")
    else:
        raise InstallError("this host has neither dpkg nor rpm: OpenShell's packages are deb and rpm")
    if arch not in table:
        raise InstallError(f"NVIDIA publishes no OpenShell {RELEASE} package for {arch} ({kind})")
    return Plan(kind, arch, tuple(table[arch]), installer, sudo=host.uid != 0)


def _said(done: Any) -> str:
    return " ".join(((done.stderr or "") + " " + (done.stdout or "")).split())[-300:]


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def install(host: Any, plan: Plan, *, say: Callable[[str], None]) -> None:
    """Download, check, install, start and register. Raises
    :class:`InstallError` at the first step that fails; nothing runs as root
    until every package matched its SHA-256."""
    steps = "\n".join("  " + line for line in plan.by_hand())
    if plan.sudo and not host.which("sudo"):
        raise InstallError("sudo is not on PATH: run these as root, then run this again:\n" + steps)
    if not host.which("curl"):
        raise InstallError("curl is not on PATH: install it, or run these yourself:\n" + steps)
    # apt reads the files as its own user: the folder and the files are
    # readable by all and writable by this user alone.
    work = Path(tempfile.mkdtemp(prefix="artzain-openshell-"))
    try:
        os.chmod(work, 0o755)
        files = []
        for name, sha in plan.packages:
            path = work / name
            say(f"downloading {name} from NVIDIA's OpenShell {RELEASE} release")
            done = host.run("curl", "--proto", "=https", "--tlsv1.2", "-fsSL", "--retry", "3",
                            "-o", str(path), BASE_URL + name, timeout=600)
            if done.returncode != 0 or not path.is_file():
                raise InstallError(f"downloading {name} failed: {_said(done)}")
            if _sha256(path) != sha:
                raise InstallError(f"{name} is not the build its SHA-256 names ({sha[:12]}…): "
                                   "not installing it")
            os.chmod(path, 0o644)
            files.append(str(path))
        prefix = ["sudo"] if plan.sudo else []
        say(f"installing OpenShell {RELEASE} with {plan.tool}"
            + (" under sudo (it may ask for your password)" if plan.sudo else ""))
        done = host.run(*prefix, *plan.installer, *files, timeout=900)
        if done.returncode != 0:
            raise InstallError(f"`{' '.join(plan.installer)}` failed: {_said(done)}")
    finally:
        shutil.rmtree(work, ignore_errors=True)

    say(f"starting the {GATEWAY_UNIT} user service and registering it with the openshell CLI")
    for verb in (["daemon-reload"], ["enable", "--now", GATEWAY_UNIT]):
        done = host.run("systemctl", "--user", *verb, timeout=120)
        if done.returncode != 0:
            raise InstallError(f"`systemctl --user {' '.join(verb)}` failed: {_said(done)}")
    done = host.run("openshell", "gateway", "add", GATEWAY_ENDPOINT, "--local", "--name", "openshell",
                    timeout=60)
    if done.returncode != 0 and "already exists" not in _said(done):
        raise InstallError(f"`openshell gateway add {GATEWAY_ENDPOINT} --local --name openshell` "
                           f"failed: {_said(done)}")
    deadline = host.clock() + GATEWAY_WAIT_SECONDS
    while True:
        done = host.run("openshell", "settings", "get", "--global", timeout=30)
        if done.returncode == 0:
            return
        if host.clock() >= deadline:
            raise InstallError(f"the gateway did not answer within {int(GATEWAY_WAIT_SECONDS)} s: see "
                               f"`journalctl --user -u {GATEWAY_UNIT}`: {_said(done)}")
        host.sleep(2.0)
