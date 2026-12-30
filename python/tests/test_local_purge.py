"""`artzain local down --purge` when part of the install is already gone.

A start refuses a database whose settings file is missing and names two
ways on: restore a backup, or `artzain local down --purge` to start empty.
The second has to work in the two states that refusal is met in:

* the workspace folder was deleted and Docker still holds the volumes, the
  usual shape of a reinstall. `down` answered "Nothing installed", and the
  database stayed where it was;
* `compose.yaml` is there and `.env` is not. Compose reads `.env` before it
  does anything, so `down --volumes` failed on the missing file.
"""

from __future__ import annotations

import io
from types import SimpleNamespace

import pytest

import artzain.local as local

from ._local_stack import RELEASE_A, manifest  # noqa: TID252

DB = "cognexus_cognexus-pg-data"
KEYS = "cognexus_cognexus-audit-keys"


@pytest.fixture(autouse=True)
def _workspace(tmp_path, monkeypatch):
    monkeypatch.setenv("COGNEXUS_LOCAL_HOME", str(tmp_path / "ws"))
    monkeypatch.setattr(local, "fetch_health", lambda timeout=5.0: None)
    yield tmp_path / "ws"


class _Docker:
    """`docker` as the purge calls it outside compose, recorded."""

    def __init__(self, monkeypatch, *, volumes=(DB, KEYS), rm_rc=0):
        self.volumes = set(volumes)
        self.ran: list[list[str]] = []
        self.compose: list[list[str]] = []
        self.env_seen: list[bool] = []

        def fake_run(cmd, timeout=30):
            self.ran.append(list(cmd))
            if cmd[:3] == ["docker", "volume", "inspect"]:
                ok = cmd[3] in self.volumes
                return SimpleNamespace(returncode=0 if ok else 1, stdout="",
                                       stderr="")
            if cmd[:3] == ["docker", "volume", "rm"]:
                if rm_rc == 0:
                    self.volumes -= set(cmd[3:])
                return SimpleNamespace(returncode=rm_rc, stdout="",
                                       stderr="volume is in use")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        def fake_compose(args, check=True, timeout=900, **kw):
            self.compose.append(list(args))
            self.env_seen.append(local._env_path().is_file())
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr(local, "_run", fake_run)
        monkeypatch.setattr(local, "_compose", fake_compose)

    def removed(self) -> list[list[str]]:
        return [cmd for cmd in self.ran if cmd[1:3] in (["volume", "rm"],
                                                        ["rm", "-f"])]


def _answers(*replies):
    queue = list(replies)
    asked: list[str] = []

    def confirm(prompt):
        asked.append(prompt)
        return queue.pop(0)

    confirm.asked = asked
    return confirm


def test_purge_removes_a_database_whose_workspace_is_gone(monkeypatch):
    docker = _Docker(monkeypatch)
    confirm = _answers("destroy-cognexus")
    out = io.StringIO()

    local.run_down(purge=True, confirm=confirm, out=out)

    assert "Nothing installed" not in out.getvalue()
    assert "destroy-cognexus" in confirm.asked[0]
    assert ["docker", "volume", "rm", DB, KEYS] in docker.ran
    assert ["docker", "rm", "-f", "cognexus-local-frontend",
            "cognexus-local-analyzer", "cognexus-local-postgres"] in docker.ran
    # The containers go first: a volume a container holds cannot be removed.
    assert docker.ran.index(docker.removed()[0]) < docker.ran.index(
        ["docker", "volume", "rm", DB, KEYS])
    assert docker.compose == []
    assert "Destroyed" in out.getvalue()


def test_a_wrong_answer_leaves_the_leftover_database(monkeypatch):
    docker = _Docker(monkeypatch)
    out = io.StringIO()

    local.run_down(purge=True, confirm=_answers("yes"), out=out)

    assert docker.removed() == []
    assert "nothing was destroyed" in out.getvalue()


def test_only_the_volumes_that_are_there_are_removed(monkeypatch):
    docker = _Docker(monkeypatch, volumes=(DB,))

    local.run_down(purge=True, confirm=_answers("destroy-cognexus"),
                   out=io.StringIO())

    assert ["docker", "volume", "rm", DB] in docker.ran


def test_a_volume_that_cannot_be_removed_is_an_error(monkeypatch):
    _Docker(monkeypatch, rm_rc=1)
    with pytest.raises(local.LocalError, match="volume is in use"):
        local.run_down(purge=True, confirm=_answers("destroy-cognexus"),
                       out=io.StringIO())


def test_with_nothing_left_purge_still_says_nothing_installed(monkeypatch):
    docker = _Docker(monkeypatch, volumes=())
    confirm = _answers()
    out = io.StringIO()

    local.run_down(purge=True, confirm=confirm, out=out)

    assert "Nothing installed" in out.getvalue()
    assert confirm.asked == [] and docker.removed() == []


def test_a_plain_down_never_looks_for_leftovers(monkeypatch):
    docker = _Docker(monkeypatch)
    out = io.StringIO()

    local.run_down(purge=False, out=out)

    assert "Nothing installed" in out.getvalue()
    assert docker.ran == []


def test_purge_works_when_the_settings_file_is_gone(monkeypatch):
    local.ensure_workspace(manifest(RELEASE_A))
    local._env_path().unlink()
    docker = _Docker(monkeypatch)

    local.run_down(purge=True, confirm=_answers("destroy-cognexus"),
                   out=io.StringIO())

    assert docker.compose == [["down", "--volumes"]]
    # Compose reads the file before it does anything: one stood in for it.
    assert docker.env_seen == [True]
    assert not local._env_path().exists()
    assert not (local.workspace_dir() / "compose.yaml").exists()


def test_no_settings_file_is_written_before_the_confirmation(monkeypatch):
    local.ensure_workspace(manifest(RELEASE_A))
    local._env_path().unlink()
    docker = _Docker(monkeypatch)

    local.run_down(purge=True, confirm=_answers("no"), out=io.StringIO())

    assert docker.compose == []
    assert not local._env_path().exists()
