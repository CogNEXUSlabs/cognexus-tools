"""`artzain local up` starts what is installed and never moves the engine.

Through 0.6.79 every `up` fetched the channel manifest and re-pinned the
workspace to whatever it named, with no database dump: starting the engine
after a reboot was an unannounced upgrade, and an unreachable channel meant
no start at all. `upgrade` is the only command that changes the release.

No Docker daemon is needed: subprocess and HTTP are stubbed.
"""

from __future__ import annotations

import io
import json
from types import SimpleNamespace

import pytest

import artzain.local as local


@pytest.fixture(autouse=True)
def _workspace(tmp_path, monkeypatch):
    monkeypatch.setenv("COGNEXUS_LOCAL_HOME", str(tmp_path / "ws"))
    monkeypatch.delenv("COGNEXUS_CHANNEL_MANIFEST", raising=False)
    monkeypatch.delenv("ARTZAIN_NO_UPDATE_CHECK", raising=False)
    yield tmp_path / "ws"


RELEASE_A = "2026.12.01-aaaaaaa"
RELEASE_B = "2026.12.30-bbbbbbb"


def _manifest(version=RELEASE_A, core="d", frontend="e", **over):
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


def _write(tmp_path, name, manifest):
    path = tmp_path / name
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return str(path)


class _Stack:
    """The seams `up` reaches Docker and the engine through, recorded."""

    def __init__(self, monkeypatch, *, volume=False):
        self.compose: list[list[str]] = []
        self.kwargs: list[dict] = []
        self.dumps = 0
        self.volume = volume

        def fake_compose(args, check=True, timeout=900, **kw):
            self.compose.append(list(args))
            self.kwargs.append(kw)
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        def fake_run(cmd, timeout=30):
            if cmd[:3] == ["docker", "volume", "inspect"]:
                return SimpleNamespace(returncode=0 if self.volume else 1,
                                       stdout="", stderr="")
            return SimpleNamespace(returncode=0, stdout="ok", stderr="")

        def fake_popen(*a, **k):
            self.dumps += 1
            raise AssertionError("a start must not dump the database")

        monkeypatch.setattr(local, "_compose", fake_compose)
        monkeypatch.setattr(local, "_run", fake_run)
        monkeypatch.setattr(local.subprocess, "Popen", fake_popen)
        monkeypatch.setattr(local, "run_doctor", lambda port=None, out=None: True)
        monkeypatch.setattr(
            local, "wait_healthy",
            lambda *a, **k: {"status": "healthy", "profile": "core",
                             "install_id": "inst-1"})
        monkeypatch.setattr(local, "first_run_plan",
                            lambda: ("http://localhost:8080/login", "note"))

    @property
    def started(self) -> bool:
        return any(args[:2] == ["up", "-d"] for args in self.compose)


def _compose_text() -> str:
    return (local.workspace_dir() / "compose.yaml").read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# U1: a start never changes the version
# ---------------------------------------------------------------------------


def test_up_keeps_the_installed_release_when_the_channel_moved(
        tmp_path, monkeypatch):
    local.ensure_workspace(_manifest(RELEASE_A))
    stack = _Stack(monkeypatch)
    monkeypatch.setenv("COGNEXUS_CHANNEL_MANIFEST", _write(
        tmp_path, "stable.json", _manifest(RELEASE_B, core="f", frontend="a")))
    out = io.StringIO()

    local.run_up(None, open_browser=False, out=out)

    assert local.applied_pins()["version"] == RELEASE_A
    assert "sha256:" + "d" * 64 in _compose_text()
    assert "sha256:" + "f" * 64 not in _compose_text()
    assert stack.started
    assert stack.dumps == 0
    text = out.getvalue()
    assert f"A newer release is available: {RELEASE_B}." in text
    assert "Run: artzain local upgrade" in text


def test_up_starts_the_installed_release_when_the_channel_is_unreachable(
        tmp_path, monkeypatch):
    local.ensure_workspace(_manifest(RELEASE_A))
    stack = _Stack(monkeypatch)
    monkeypatch.setenv("COGNEXUS_CHANNEL_MANIFEST",
                       str(tmp_path / "no-such-manifest.json"))
    out = io.StringIO()

    local.run_up(None, open_browser=False, out=out)

    assert stack.started
    assert local.applied_pins()["version"] == RELEASE_A
    assert "newer release" not in out.getvalue()


def test_up_says_nothing_about_an_older_channel_release(tmp_path, monkeypatch):
    local.ensure_workspace(_manifest(RELEASE_B))
    _Stack(monkeypatch)
    monkeypatch.setenv("COGNEXUS_CHANNEL_MANIFEST", _write(
        tmp_path, "stable.json", _manifest(RELEASE_A, core="f")))
    out = io.StringIO()

    local.run_up(None, open_browser=False, out=out)

    assert local.applied_pins()["version"] == RELEASE_B
    assert "newer release" not in out.getvalue()


def test_the_update_line_can_be_turned_off(tmp_path, monkeypatch):
    local.ensure_workspace(_manifest(RELEASE_A))
    _Stack(monkeypatch)
    monkeypatch.setenv("COGNEXUS_CHANNEL_MANIFEST", _write(
        tmp_path, "stable.json", _manifest(RELEASE_B, core="f")))
    monkeypatch.setenv("ARTZAIN_NO_UPDATE_CHECK", "1")
    monkeypatch.setattr(
        local, "load_manifest",
        lambda *a, **k: pytest.fail("the channel must not be read"))
    out = io.StringIO()

    local.run_up(None, open_browser=False, out=out)

    assert "newer release" not in out.getvalue()


def test_up_refuses_a_manifest_for_another_release_once_installed(
        tmp_path, monkeypatch):
    local.ensure_workspace(_manifest(RELEASE_A))
    stack = _Stack(monkeypatch)
    other = _write(tmp_path, "next.json", _manifest(RELEASE_B, core="f"))

    with pytest.raises(local.LocalError) as err:
        local.run_up(other, open_browser=False, out=io.StringIO())

    assert "ArtzAIn is already installed" in str(err.value)
    assert "artzain local upgrade" in str(err.value)
    assert local.applied_pins()["version"] == RELEASE_A
    assert not stack.started


def test_up_takes_a_manifest_that_names_the_installed_release(
        tmp_path, monkeypatch):
    """An install script that runs twice must not fail the second time."""
    local.ensure_workspace(_manifest(RELEASE_A))
    stack = _Stack(monkeypatch)
    same = _write(tmp_path, "same.json", _manifest(RELEASE_A))

    local.run_up(same, open_browser=False, out=io.StringIO())

    assert stack.started
    assert local.applied_pins()["version"] == RELEASE_A


def test_the_first_up_installs_the_channel_release(tmp_path, monkeypatch):
    stack = _Stack(monkeypatch)
    first = _write(tmp_path, "stable.json", _manifest(RELEASE_A))

    local.run_up(first, open_browser=False, out=io.StringIO())

    assert stack.started
    pins = local.applied_pins()
    assert pins["version"] == RELEASE_A
    assert pins["install_id"] == "inst-1"
    assert local.read_env()["POSTGRES_PASSWORD"]


def test_up_keeps_the_env_and_takes_the_port_flag_on_a_later_start(
        tmp_path, monkeypatch):
    local.ensure_workspace(_manifest(RELEASE_A))
    before = local.read_env()
    _Stack(monkeypatch)

    local.run_up(None, open_browser=False, port=9191, out=io.StringIO())

    after = local.read_env()
    assert after["COGNEXUS_UI_PORT"] == "9191"
    for key, _ in local._ENV_SECRET_KEYS:
        assert after[key] == before[key], key


def test_up_starts_what_was_rendered_when_the_pins_cannot_be_read(
        tmp_path, monkeypatch):
    """A damaged pins.json must not turn a start into an install of the
    channel's current release."""
    local.ensure_workspace(_manifest(RELEASE_A))
    (local.workspace_dir() / "pins.json").write_text("{not json",
                                                     encoding="utf-8")
    stack = _Stack(monkeypatch)
    monkeypatch.setenv("COGNEXUS_CHANNEL_MANIFEST", _write(
        tmp_path, "stable.json", _manifest(RELEASE_B, core="f", frontend="a")))

    local.run_up(None, open_browser=False, out=io.StringIO())

    assert stack.started
    assert "sha256:" + "d" * 64 in _compose_text()
    pins = local.applied_pins()
    assert pins["images"]["cognexus-core"]["digest"] == "sha256:" + "d" * 64
    assert pins["images"]["cognexus-frontend"]["digest"] == "sha256:" + "e" * 64
    assert pins["registry"] == "public.ecr.aws/cognexuslabs"
    assert pins["version"] != RELEASE_B


# ---------------------------------------------------------------------------
# F5: a database without its settings file
# ---------------------------------------------------------------------------


def test_up_stops_when_a_database_is_here_without_its_env(
        tmp_path, monkeypatch):
    """Through 0.6.79 `up` wrote a new password, which cannot open the
    volume the old one initialised."""
    stack = _Stack(monkeypatch, volume=True)
    first = _write(tmp_path, "stable.json", _manifest(RELEASE_A))

    with pytest.raises(local.LocalError) as err:
        local.run_up(first, open_browser=False, out=io.StringIO())

    message = str(err.value)
    assert "its settings file is missing" in message
    assert "artzain local restore <archive>" in message
    assert "artzain local down --purge" in message
    assert not stack.started
    assert not local._env_path().is_file(), "no new password may be written"


def test_up_stops_when_the_env_of_an_installed_workspace_is_gone(
        tmp_path, monkeypatch):
    local.ensure_workspace(_manifest(RELEASE_A))
    local._env_path().unlink()
    stack = _Stack(monkeypatch, volume=True)

    with pytest.raises(local.LocalError, match="settings file is missing"):
        local.run_up(None, open_browser=False, out=io.StringIO())

    assert not stack.started
    assert not local._env_path().is_file()


def test_up_still_repairs_an_env_when_no_database_exists(tmp_path, monkeypatch):
    """The port set by hand before the first run: no volume, so nothing
    is stranded and the secrets are generated."""
    ws = local.workspace_dir()
    ws.mkdir(parents=True, exist_ok=True)
    (ws / ".env").write_text("COGNEXUS_UI_PORT=9090\n", encoding="utf-8")
    stack = _Stack(monkeypatch, volume=False)
    first = _write(tmp_path, "stable.json", _manifest(RELEASE_A))

    local.run_up(first, open_browser=False, out=io.StringIO())

    assert stack.started
    assert local.read_env()["COGNEXUS_UI_PORT"] == "9090"
    assert local.read_env()["POSTGRES_PASSWORD"]


# ---------------------------------------------------------------------------
# F3: the pull is shown
# ---------------------------------------------------------------------------


def test_up_lets_compose_show_its_progress(tmp_path, monkeypatch):
    stack = _Stack(monkeypatch)
    first = _write(tmp_path, "stable.json", _manifest(RELEASE_A))

    local.run_up(first, open_browser=False, out=io.StringIO())

    (kwargs,) = [kw for args, kw in zip(stack.compose, stack.kwargs)
                 if args[:2] == ["up", "-d"]]
    assert kwargs.get("stream") is True


def test_a_streamed_compose_call_is_not_captured(monkeypatch):
    local.ensure_workspace(_manifest(RELEASE_A))
    seen: dict = {}

    def fake_run(cmd, **kwargs):
        seen.update(kwargs, cmd=cmd)
        return SimpleNamespace(returncode=0, stdout=None, stderr=None)

    monkeypatch.setattr(local.subprocess, "run", fake_run)
    local._compose(["up", "-d"], stream=True)

    assert not seen.get("capture_output"), "captured output hides the pull"
    assert "stdout" not in seen and "stderr" not in seen
    assert seen["env"] is not None, "the workspace .env stays the only source"


def test_a_failed_streamed_call_points_at_the_lines_above(monkeypatch):
    local.ensure_workspace(_manifest(RELEASE_A))
    monkeypatch.setattr(
        local.subprocess, "run",
        lambda cmd, **kw: SimpleNamespace(returncode=1, stdout=None, stderr=None))

    with pytest.raises(local.LocalError, match="The lines above show why"):
        local._compose(["up", "-d"], stream=True)


# ---------------------------------------------------------------------------
# F4: logs and restart
# ---------------------------------------------------------------------------


def test_logs_builds_the_compose_call(monkeypatch):
    local.ensure_workspace(_manifest(RELEASE_A))
    seen: list[tuple[list[str], dict]] = []
    monkeypatch.setattr(
        local, "_compose",
        lambda args, check=True, timeout=900, **kw: seen.append((list(args), kw))
        or SimpleNamespace(returncode=0, stdout="", stderr=""))

    local.run_logs("engine", follow=True, since="10m")

    (args, kwargs), = seen
    assert args == ["logs", "--follow", "--since", "10m", "analyzer"]
    assert kwargs.get("stream") is True
    assert kwargs.get("timeout") is None, "a followed log has no deadline"


def test_logs_without_a_service_shows_all_of_them(monkeypatch):
    local.ensure_workspace(_manifest(RELEASE_A))
    seen: list[list[str]] = []
    monkeypatch.setattr(
        local, "_compose",
        lambda args, check=True, timeout=900, **kw: seen.append(list(args))
        or SimpleNamespace(returncode=0, stdout="", stderr=""))

    local.run_logs(None)

    assert seen == [["logs", "--tail", "200"]]


def test_logs_names_the_services_it_knows(monkeypatch):
    local.ensure_workspace(_manifest(RELEASE_A))
    with pytest.raises(local.LocalError) as err:
        local.run_logs("nginx")
    for name in ("engine", "dashboard", "database"):
        assert name in str(err.value)


def test_logs_and_restart_need_an_install():
    with pytest.raises(local.LocalError, match="artzain local up"):
        local.run_logs(None)
    with pytest.raises(local.LocalError, match="artzain local up"):
        local.run_restart(out=io.StringIO())


def test_restart_restarts_and_waits_for_healthy(monkeypatch):
    local.ensure_workspace(_manifest(RELEASE_A))
    stack = _Stack(monkeypatch)
    out = io.StringIO()

    local.run_restart(out=out)

    assert stack.compose == [["restart"]]
    assert "healthy" in out.getvalue()
    assert local.applied_pins()["version"] == RELEASE_A


def test_the_health_timeout_names_the_logs_command(monkeypatch):
    """No instruction should have to name `docker compose -p cognexus`."""
    monkeypatch.setattr(local, "fetch_health", lambda timeout=5.0: None)
    clock = iter(range(0, 10_000, 100))
    import time

    monkeypatch.setattr(time, "monotonic", lambda: next(clock))
    with pytest.raises(local.LocalError) as err:
        local.wait_healthy(timeout_s=150, sleep=lambda s: None)
    assert "artzain local logs engine" in str(err.value)
    assert "docker compose" not in str(err.value)


# ---------------------------------------------------------------------------
# C6: the CLI says its version
# ---------------------------------------------------------------------------


def test_the_cli_prints_its_version(capsys):
    import artzain
    import artzain.cli as cli

    with pytest.raises(SystemExit) as exit_info:
        cli.main(["--version"])
    assert exit_info.value.code == 0
    assert capsys.readouterr().out.strip() == f"artzain {artzain.__version__}"
