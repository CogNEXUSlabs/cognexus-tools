"""A stand-in for Docker and the engine, for the `artzain local` tests.

Every call the installer would make to `docker compose`, to a piped
process (the database dump, the key volume, a restore) and to the engine's
`/health` is recorded in order, so a test can say what ran before what.
Nothing here needs a Docker daemon.
"""

from __future__ import annotations

import io
import json
from types import SimpleNamespace

import artzain.local as local

RELEASE_A = "2026.12.01-aaaaaaa"
RELEASE_B = "2026.12.30-bbbbbbb"

#: Bytes no text codec survives: the dump is binary end to end.
DUMP = ("-- PostgreSQL database dump\n".encode() * 64) + b"\x81\xff caf\xc3\xa9\n"
KEYS = b"keys-tar-bytes" * 40


def manifest(version=RELEASE_A, core="d", frontend="e", **over):
    base = {
        "channel": "stable",
        "version": version,
        "registry": "public.ecr.aws/cognexuslabs",
        "source_commit": "e" * 40,
        "generated_at": f"{version[:4]}-{version[5:7]}-{version[8:10]}T10:00:00Z",
        "images": {
            "cognexus-core": {"tag": version, "digest": "sha256:" + core * 64},
            "cognexus-frontend": {"tag": version,
                                  "digest": "sha256:" + frontend * 64},
        },
    }
    base.update(over)
    return base


def release_b(**over):
    return manifest(RELEASE_B, core="f", frontend="a", **over)


def write_manifest(tmp_path, name, body):
    path = tmp_path / name
    path.write_text(json.dumps(body), encoding="utf-8")
    return str(path)


class _Sink:
    """A process's stdin: what was written, readable after it closed."""

    def __init__(self):
        self.data = b""

    def write(self, chunk):
        self.data += chunk
        return len(chunk)

    def flush(self):
        pass

    def close(self):
        pass


class _Proc:
    def __init__(self, payload: bytes, returncode: int):
        self.stdout = io.BytesIO(payload)
        self.stderr = io.BytesIO(b"" if returncode == 0 else b"it failed")
        self.stdin = _Sink()
        self.returncode = returncode

    def wait(self, timeout=None):
        return self.returncode


class Stack:
    """What the installer sees of Docker and the engine."""

    def __init__(self, monkeypatch, *, running=True, healthy=True,
                 dump_rc=0, keys_rc=0, load_rc=0, db_bytes=1024 * 1024,
                 registry=True, install_id="inst-1"):
        self.calls: list[str] = []
        self.compose: list[list[str]] = []
        self.loaded: dict[str, bytes] = {}
        self.running = running
        self.healthy = healthy
        self.health: list[dict] = []
        self.dump_rc, self.keys_rc, self.load_rc = dump_rc, keys_rc, load_rc
        self.db_bytes = db_bytes
        self.install_id = install_id

        monkeypatch.setattr(local, "_compose", self._compose)
        monkeypatch.setattr(local.subprocess, "Popen", self._popen)
        monkeypatch.setattr(local, "wait_healthy", self._wait_healthy)
        monkeypatch.setattr(local, "fetch_health", self._fetch_health)
        monkeypatch.setattr(local, "doctor_checks",
                            lambda port=None: [("docker installed", True, "")])
        monkeypatch.setattr(local, "_run", lambda cmd, timeout=30: SimpleNamespace(
            returncode=1, stdout="", stderr=""))
        monkeypatch.setattr(local, "_registry_answers",
                            lambda reg: registry, raising=False)
        monkeypatch.setattr(local, "first_run_plan",
                            lambda: ("http://localhost:8080/login", "note"))

    # -- docker compose ---------------------------------------------------

    def _compose(self, args, check=True, timeout=900, **kw):
        args = list(args)
        self.compose.append(args)
        self.calls.append("compose:" + args[0])
        stdout = ""
        joined = " ".join(args)
        if args[0] == "ps":
            stdout = "abc123\n" if self.running else ""
        elif "pg_database_size" in joined:
            stdout = f"{self.db_bytes}\n"
        elif args[0] == "up":
            self.running = True
        elif args[0] == "down":
            self.running = False
        return SimpleNamespace(returncode=0, stdout=stdout, stderr="")

    def _popen(self, cmd, **kw):
        joined = " ".join(cmd)
        if "pg_dump" in joined:
            self.calls.append("dump")
            return _Proc(DUMP, self.dump_rc)
        if " -cf " in joined:
            self.calls.append("keys")
            return _Proc(KEYS, self.keys_rc)
        if " -xf " in joined:
            self.calls.append("load-keys")
            proc = _Proc(b"", 0)
            self.loaded_keys = proc.stdin
            return proc
        if "psql" in joined:
            self.calls.append("load-db")
            proc = _Proc(b"", self.load_rc)
            self.loaded_db = proc.stdin
            return proc
        raise AssertionError(f"unexpected process: {joined}")

    # -- the engine -------------------------------------------------------

    def _payload(self):
        return {"status": "healthy", "profile": "core",
                "install_id": self.install_id}

    def _wait_healthy(self, *a, **k):
        self.calls.append("healthy?")
        if not self.healthy:
            raise local.LocalError("The engine did not report healthy within "
                                   "240s (last: status=starting).")
        return self._payload()

    def _fetch_health(self, timeout=5.0):
        if self.health:
            return self.health.pop(0)
        return self._payload() if self.running and self.healthy else None

    # -- what a test asks -------------------------------------------------

    def count(self, call: str) -> int:
        return self.calls.count(call)

    def before(self, first: str, second: str) -> bool:
        return (first in self.calls and second in self.calls
                and self.calls.index(first) < self.calls.index(second))

    def ran(self, *head: str) -> bool:
        return any(args[:len(head)] == list(head) for args in self.compose)
