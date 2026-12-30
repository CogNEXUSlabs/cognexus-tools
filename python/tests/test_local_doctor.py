"""`artzain local doctor`: what it checks, and what it only warns about.

Through 0.6.79 the doctor checked that Docker was there, the port and 2 GB
of disk beside the workspace. It did not look at the memory Docker has, at
a database left without its settings file, at a lock a killed run left
behind, or at whether the channel and the registry answer.

A required check stops `up`. A check that needs the network is advisory:
it prints a warning, and a start still works offline.
"""

from __future__ import annotations

import io
import json
import shutil
import socket
import subprocess
import sys
from collections import namedtuple
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

import artzain.local as local

from ._local_stack import RELEASE_A, manifest, write_manifest  # noqa: TID252


@pytest.fixture(autouse=True)
def _workspace(tmp_path, monkeypatch):
    monkeypatch.setenv("COGNEXUS_LOCAL_HOME", str(tmp_path / "ws"))
    monkeypatch.delenv("COGNEXUS_CHANNEL_MANIFEST", raising=False)
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(local, "_stack_running", lambda: False)
    monkeypatch.setattr(local, "_port_free", lambda port: True)
    yield tmp_path / "ws"


GB = 1024**3


def _docker(monkeypatch, *, info=None, compose="2.40.3", volume=False):
    """`docker info`, `docker compose version` and `docker volume inspect`."""
    described = {"ServerVersion": "29.1.0", "MemTotal": 8 * GB,
                 "DockerRootDir": "/var/lib/docker-not-on-this-machine",
                 "KernelVersion": "6.6.0-microsoft-standard-WSL2",
                 "OSType": "linux"}
    described.update(info or {})

    def fake_run(cmd, timeout=30):
        if cmd[:2] == ["docker", "info"]:
            return SimpleNamespace(returncode=0, stdout=json.dumps(described),
                                   stderr="")
        if cmd[:3] == ["docker", "compose", "version"]:
            return SimpleNamespace(returncode=0, stdout=compose + "\n", stderr="")
        if cmd[:3] == ["docker", "volume", "inspect"]:
            return SimpleNamespace(returncode=0 if volume else 1, stdout="",
                                   stderr="")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(local, "_run", fake_run)


def _named(checks, fragment):
    found = [c for c in checks if fragment in c[0]]
    assert len(found) == 1, (fragment, [c[0] for c in checks])
    return found[0]


def _finished_pid() -> int:
    proc = subprocess.Popen([sys.executable, "-c", "pass"])
    proc.wait()
    return proc.pid


# ---------------------------------------------------------------------------
# Required checks
# ---------------------------------------------------------------------------


def test_too_little_memory_for_docker_fails(monkeypatch):
    _docker(monkeypatch, info={"MemTotal": 1 * GB})
    name, ok, remedy = _named(local.doctor_checks(port=8080), "memory")
    assert ok is False
    assert "1.0 GB" in name
    assert "2 GB" in remedy


def test_two_gigabytes_as_docker_reports_them_pass(monkeypatch):
    """A 2 GB setting reports a little under 2 GiB."""
    _docker(monkeypatch, info={"MemTotal": int(1.93 * GB)})
    assert _named(local.doctor_checks(port=8080), "memory")[1] is True


def test_an_old_docker_engine_fails(monkeypatch):
    _docker(monkeypatch, info={"ServerVersion": "19.03.5"})
    name, ok, remedy = _named(local.doctor_checks(port=8080), "Docker Engine")
    assert ok is False and "19.03.5" in name
    assert "20.10" in remedy


def test_an_old_compose_fails(monkeypatch):
    _docker(monkeypatch, compose="1.29.2")
    name, ok, remedy = _named(local.doctor_checks(port=8080), "Docker Compose 1")
    assert ok is False
    assert "2.0" in remedy


def test_current_docker_and_compose_pass(monkeypatch):
    _docker(monkeypatch)
    checks = local.doctor_checks(port=8080)
    assert _named(checks, "Docker Engine")[1] is True
    assert _named(checks, "Docker Compose 2")[1] is True
    assert all(ok for _, ok, _ in checks), [c[0] for c in checks if not c[1]]


def test_a_database_without_its_settings_file_fails(monkeypatch):
    _docker(monkeypatch, volume=True)
    name, ok, remedy = _named(local.doctor_checks(port=8080), "settings file")
    assert ok is False
    assert "artzain local restore <archive>" in remedy
    assert "artzain local down --purge" in remedy


def test_a_database_with_its_settings_file_passes(monkeypatch):
    local.ensure_workspace(manifest(RELEASE_A))
    _docker(monkeypatch, volume=True)
    assert _named(local.doctor_checks(port=8080), "settings file")[1] is True


def test_disk_is_measured_where_docker_keeps_its_data(tmp_path, monkeypatch):
    root = tmp_path / "docker-root"
    root.mkdir()
    _docker(monkeypatch, info={"DockerRootDir": str(root)})
    asked: list[str] = []
    usage = namedtuple("usage", "total used free")

    def fake_usage(path):
        asked.append(str(path))
        return usage(100 * GB, 0, 50 * GB)

    monkeypatch.setattr(local.shutil, "disk_usage", fake_usage)
    assert _named(local.doctor_checks(port=8080), "free disk")[1] is True
    assert asked == [str(root)]


def test_disk_falls_back_to_the_workspace_when_the_root_is_in_a_vm(
        tmp_path, monkeypatch):
    """Docker Desktop's data root is a path inside its VM."""
    _docker(monkeypatch)
    asked: list[str] = []
    usage = namedtuple("usage", "total used free")
    monkeypatch.setattr(local.shutil, "disk_usage", lambda path: (
        asked.append(str(path)) or usage(100 * GB, 0, 1 * GB)))
    name, ok, _ = _named(local.doctor_checks(port=8080), "free disk")
    assert ok is False
    assert asked == [str(local.workspace_dir().parent)]


def test_the_required_checks_never_use_the_network(monkeypatch):
    """`up` runs them, and a start works offline."""
    _docker(monkeypatch)
    monkeypatch.setattr(local, "load_manifest",
                        lambda *a, **k: pytest.fail("no manifest read"))
    monkeypatch.setattr(local, "_registry_probe",
                        lambda *a, **k: pytest.fail("no registry call"),
                        raising=False)
    local.doctor_checks(port=8080)
    assert local.run_doctor(port=8080, out=io.StringIO()) is True


def test_every_remedy_is_one_ascii_line(monkeypatch):
    _docker(monkeypatch, volume=True, compose="1.29.2",
            info={"MemTotal": 1 * GB, "ServerVersion": "19.03.5"})
    monkeypatch.setattr(local, "_port_free", lambda port: False)
    failing = [c for c in local.doctor_checks(port=8080) if not c[1]]
    assert len(failing) >= 5
    for name, _, remedy in failing:
        assert remedy.strip() and "\n" not in remedy.strip(), name
        (name + remedy).encode("cp1252")


# ---------------------------------------------------------------------------
# The lock a killed run left behind
# ---------------------------------------------------------------------------


def test_a_lock_whose_process_is_gone_is_cleared(monkeypatch):
    local.ensure_workspace(manifest(RELEASE_A))
    lock = local.workspace_dir() / ".lock"
    lock.write_text(f"pid={_finished_pid()}\n", encoding="utf-8")
    monkeypatch.setattr(local, "_compose", lambda *a, **k: SimpleNamespace(
        returncode=0, stdout="", stderr=""))
    out = io.StringIO()

    local.run_down(purge=False, out=out)

    assert "Stopped" in out.getvalue()
    assert not lock.exists()


def test_a_lock_whose_process_is_running_still_holds(monkeypatch):
    local.ensure_workspace(manifest(RELEASE_A))
    lock = local.workspace_dir() / ".lock"
    holder = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        lock.write_text(f"pid={holder.pid}\n", encoding="utf-8")
        with pytest.raises(local.LocalError, match="appears to be running"):
            local.run_down(purge=False, out=io.StringIO())
        assert lock.exists()
    finally:
        holder.kill()
        holder.wait()
        lock.unlink()


def test_doctor_clears_a_stale_lock_and_says_so(monkeypatch):
    _docker(monkeypatch)
    local.ensure_workspace(manifest(RELEASE_A))
    lock = local.workspace_dir() / ".lock"
    lock.write_text(f"pid={_finished_pid()}\n", encoding="utf-8")

    name, ok, _ = _named(local.doctor_checks(port=8080), "lock")

    assert ok is True and "cleared" in name
    assert not lock.exists()


def test_doctor_inside_a_command_does_not_trip_on_its_own_lock(monkeypatch):
    _docker(monkeypatch)
    local.ensure_workspace(manifest(RELEASE_A))
    with local._workspace_lock():
        checks = local.doctor_checks(port=8080)
    assert _named(checks, "artzain local command")[1] is True


def test_doctor_names_a_lock_another_command_holds(monkeypatch):
    _docker(monkeypatch)
    local.ensure_workspace(manifest(RELEASE_A))
    lock = local.workspace_dir() / ".lock"
    lock.write_text("pid=held\n", encoding="utf-8")
    try:
        name, ok, remedy = _named(local.doctor_checks(port=8080),
                                  "artzain local command")
        assert ok is False
        assert str(lock) in remedy
    finally:
        lock.unlink()


# ---------------------------------------------------------------------------
# Advisory checks: the channel, the registry, the clock, this CLI
# ---------------------------------------------------------------------------


def _report(monkeypatch, tmp_path, *, channel=None, registry=(True, None)):
    _docker(monkeypatch)
    if channel is None:
        monkeypatch.setenv("COGNEXUS_CHANNEL_MANIFEST",
                           str(tmp_path / "no-such-manifest.json"))
    else:
        monkeypatch.setenv("COGNEXUS_CHANNEL_MANIFEST",
                           write_manifest(tmp_path, "stable.json", channel))
    monkeypatch.setattr(local, "_registry_probe", lambda reg, timeout=10: registry,
                        raising=False)
    return local.doctor_report(port=8080, network=True)


def _entry(report, fragment):
    found = [c for c in report if fragment in c["name"]]
    assert len(found) == 1, (fragment, [c["name"] for c in report])
    return found[0]


def test_an_unreachable_channel_is_a_warning_not_a_failure(
        tmp_path, monkeypatch):
    report = _report(monkeypatch, tmp_path, channel=None)
    entry = _entry(report, "channel manifest")
    assert entry["ok"] is False and entry["level"] == "advisory"

    out = io.StringIO()
    assert local.run_doctor(port=8080, out=out, network=True) is True
    assert "[warn] the channel manifest answers" in out.getvalue()
    assert "[FAIL]" not in out.getvalue()


def test_a_registry_that_does_not_answer_is_a_warning(tmp_path, monkeypatch):
    report = _report(monkeypatch, tmp_path, channel=manifest(RELEASE_A),
                     registry=(False, None))
    entry = _entry(report, "image registry")
    assert entry["ok"] is False and entry["level"] == "advisory"
    assert "public.ecr.aws" in entry["name"]


def test_a_clock_ten_minutes_off_is_named(tmp_path, monkeypatch):
    there = datetime.now(timezone.utc) + timedelta(minutes=10)
    report = _report(monkeypatch, tmp_path, channel=manifest(RELEASE_A),
                     registry=(True, there))
    entry = _entry(report, "clock")
    assert entry["ok"] is False and entry["level"] == "advisory"
    assert "clock" in entry["remedy"]


def test_a_clock_in_step_passes(tmp_path, monkeypatch):
    report = _report(monkeypatch, tmp_path, channel=manifest(RELEASE_A),
                     registry=(True, datetime.now(timezone.utc)))
    assert _entry(report, "clock")["ok"] is True


def test_a_channel_release_this_cli_cannot_install_is_named(
        tmp_path, monkeypatch):
    report = _report(monkeypatch, tmp_path,
                     channel=manifest(RELEASE_A, min_cli="99.0.0"))
    entry = _entry(report, "this CLI")
    assert entry["ok"] is False
    assert "pip install -U artzain" in entry["remedy"]


def test_doctor_as_json(tmp_path, monkeypatch):
    _report(monkeypatch, tmp_path, channel=manifest(RELEASE_A))
    out = io.StringIO()

    ok = local.run_doctor(port=9191, out=out, network=True, as_json=True)

    body = json.loads(out.getvalue())
    assert ok is True and body["ok"] is True
    names = [c["name"] for c in body["checks"]]
    assert "port 9191 available" in names
    for check in body["checks"]:
        assert set(check) == {"name", "ok", "level", "remedy"}
        assert check["level"] in ("required", "advisory")


def test_doctor_takes_a_port_and_json_on_the_command_line(
        tmp_path, monkeypatch, capsys):
    import artzain.cli as cli

    _report(monkeypatch, tmp_path, channel=manifest(RELEASE_A))

    cli.main(["local", "doctor", "--port", "9292", "--json"])

    body = json.loads(capsys.readouterr().out)
    assert "port 9292 available" in [c["name"] for c in body["checks"]]


def test_windows_without_wsl2_is_a_warning(tmp_path, monkeypatch):
    _docker(monkeypatch, info={"KernelVersion": "5.10.0-linuxkit"})
    monkeypatch.setattr(local, "_on_windows", lambda: True, raising=False)
    monkeypatch.setenv("COGNEXUS_CHANNEL_MANIFEST",
                       str(tmp_path / "no-such-manifest.json"))
    monkeypatch.setattr(local, "_registry_probe",
                        lambda reg, timeout=10: (True, None), raising=False)
    entry = _entry(local.doctor_report(port=8080, network=True), "WSL 2")
    assert entry["ok"] is False and entry["level"] == "advisory"


def test_the_wsl2_check_is_for_windows_only(tmp_path, monkeypatch):
    _docker(monkeypatch, info={"KernelVersion": "6.8.0-generic"})
    monkeypatch.setattr(local, "_on_windows", lambda: False, raising=False)
    monkeypatch.setenv("COGNEXUS_CHANNEL_MANIFEST",
                       str(tmp_path / "no-such-manifest.json"))
    monkeypatch.setattr(local, "_registry_probe",
                        lambda reg, timeout=10: (True, None), raising=False)
    names = [c["name"] for c in local.doctor_report(port=8080, network=True)]
    assert not any("WSL 2" in name for name in names)


# -- The port check ----------------------------------------------------------
#
# Found by the install job on its first run: `artzain local down` and then
# `artzain local up` within the minute stopped on "[FAIL] port 8080
# available" with nothing listening. Docker's proxy closes its side of each
# connection on a stop, the system holds those closed connections for about
# a minute, and a plain bind is refused for as long.

# The fixture above stands a lambda in for the check; these tests are about
# the check itself.
_port_free = local._port_free

def _a_port_whose_listener_closed_with_a_connection_open() -> int:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]
    client = socket.create_connection(("127.0.0.1", port), timeout=5)
    accepted, _ = server.accept()
    accepted.close()                    # the listening side closes first
    assert client.recv(1) == b""
    client.close()
    server.close()
    return port


def test_a_port_whose_listener_has_just_stopped_is_free():
    port = _a_port_whose_listener_closed_with_a_connection_open()
    assert _port_free(port) is True


def test_a_port_something_listens_on_is_not_free():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        assert _port_free(server.getsockname()[1]) is False


def test_a_port_that_cannot_be_bound_is_free_only_when_nothing_answers(monkeypatch):
    monkeypatch.setattr(local, "_port_bindable", lambda port: False)
    monkeypatch.setattr(local, "_port_answers", lambda port: False)
    assert _port_free(8080) is True
    monkeypatch.setattr(local, "_port_answers", lambda port: True)
    assert _port_free(8080) is False


def test_a_port_that_can_be_bound_is_free_without_a_connection(monkeypatch):
    def no_connection(port):
        raise AssertionError("no connection is made when the bind worked")

    monkeypatch.setattr(local, "_port_bindable", lambda port: True)
    monkeypatch.setattr(local, "_port_answers", no_connection)
    assert _port_free(8080) is True


def test_a_connection_that_is_not_refused_counts_as_an_answer(monkeypatch):
    def slow(address, timeout=None):
        raise TimeoutError("timed out")

    monkeypatch.setattr(local.socket, "create_connection", slow)
    assert local._port_answers(8080) is True

    def refused(address, timeout=None):
        raise ConnectionRefusedError(111, "Connection refused")

    monkeypatch.setattr(local.socket, "create_connection", refused)
    assert local._port_answers(8080) is False
