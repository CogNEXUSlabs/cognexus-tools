"""`artzain local upgrade`: previewed, ordered, backed up, and safe to run again.

Through 0.6.79 an upgrade wrote the new pins before it started the new
images. When the engine then failed to come up, the workspace already said
it was on the new release, so the next `upgrade` printed "nothing to do"
and there was no record of where it came from. It also took any manifest
whose version differed, an older one included, and asked nothing.

No Docker daemon is needed: `_local_stack.Stack` stands in.
"""

from __future__ import annotations

import io
import json
import tarfile
from collections import namedtuple

import pytest

import artzain
import artzain.local as local

from ._local_stack import (  # noqa: TID252
    RELEASE_A,
    RELEASE_B,
    Stack,
    manifest,
    release_b,
    write_manifest,
)


@pytest.fixture(autouse=True)
def _workspace(tmp_path, monkeypatch):
    monkeypatch.setenv("COGNEXUS_LOCAL_HOME", str(tmp_path / "ws"))
    monkeypatch.delenv("COGNEXUS_CHANNEL_MANIFEST", raising=False)
    monkeypatch.delenv("ARTZAIN_NO_UPDATE_CHECK", raising=False)
    yield tmp_path / "ws"


def _installed(install_id="inst-1"):
    local.ensure_workspace(manifest(RELEASE_A))
    local._remember_install_id({"install_id": install_id})


def _upgrade(source, **kw):
    out = io.StringIO()
    kw.setdefault("yes", True)
    local.run_upgrade(source, out=out, **kw)
    return out.getvalue()


def _archives(kind="pre-upgrade"):
    return sorted(local.backups_dir().glob(f"{kind}-*.tar"))


def _compose_text() -> str:
    return (local.workspace_dir() / "compose.yaml").read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# U2: an upgrade can be run again, and remembers where it came from
# ---------------------------------------------------------------------------


def test_a_failed_health_wait_leaves_the_upgrade_pending(tmp_path, monkeypatch):
    _installed()
    stack = Stack(monkeypatch, healthy=False)
    target = write_manifest(tmp_path, "next.json", release_b())

    with pytest.raises(local.LocalError, match="did not report healthy"):
        _upgrade(target)

    pins = local.applied_pins()
    assert pins["version"] == RELEASE_A, "the installed release is still A"
    assert pins["pending"]["version"] == RELEASE_B
    assert pins["pending"]["images"]["cognexus-core"]["digest"] == "sha256:" + "f" * 64
    (archive,) = _archives()
    assert pins["pending"]["backup"] == str(archive)
    assert stack.before("dump", "compose:up")


def test_the_next_upgrade_resumes_and_takes_no_second_backup(
        tmp_path, monkeypatch):
    _installed()
    stack = Stack(monkeypatch, healthy=False)
    target = write_manifest(tmp_path, "next.json", release_b())
    with pytest.raises(local.LocalError):
        _upgrade(target)
    (first_backup,) = _archives()

    stack.healthy = True
    # The channel does not have to answer for an upgrade to be finished.
    text = _upgrade(str(tmp_path / "no-such-manifest.json"))

    assert f"An upgrade to {RELEASE_B} did not finish. Resuming." in text
    assert "nothing to do" not in text.lower()
    pins = local.applied_pins()
    assert pins["version"] == RELEASE_B
    assert "pending" not in pins
    assert pins["previous"]["version"] == RELEASE_A
    assert pins["previous"]["backup"] == str(first_backup)
    assert _archives() == [first_backup]
    assert stack.count("dump") == 1


def test_a_resumed_upgrade_takes_a_new_backup_when_the_first_is_gone(
        tmp_path, monkeypatch):
    _installed()
    stack = Stack(monkeypatch, healthy=False)
    target = write_manifest(tmp_path, "next.json", release_b())
    with pytest.raises(local.LocalError):
        _upgrade(target)
    (first_backup,) = _archives()
    first_backup.unlink()

    stack.healthy = True
    text = _upgrade(None)

    assert "The backup taken before this upgrade is missing" in text
    (second,) = _archives()
    assert local.applied_pins()["previous"]["backup"] == str(second)


def test_up_does_not_start_over_an_unfinished_upgrade(tmp_path, monkeypatch):
    _installed()
    stack = Stack(monkeypatch, healthy=False)
    with pytest.raises(local.LocalError):
        _upgrade(write_manifest(tmp_path, "next.json", release_b()))
    stack.compose.clear()
    monkeypatch.setattr(local, "run_doctor", lambda port=None, out=None: True)

    with pytest.raises(local.LocalError) as err:
        local.run_up(None, open_browser=False, out=io.StringIO())

    message = str(err.value)
    assert f"An upgrade to {RELEASE_B} did not finish" in message
    assert "artzain local upgrade" in message
    assert "artzain local rollback" in message
    assert not stack.ran("up")


def test_an_upgrade_records_where_it_came_from(tmp_path, monkeypatch):
    _installed()
    before = local.applied_pins()
    stack = Stack(monkeypatch)

    text = _upgrade(write_manifest(tmp_path, "next.json", release_b()))

    pins = local.applied_pins()
    assert pins["version"] == RELEASE_B
    assert pins["install_id"] == "inst-1"
    previous = pins["previous"]
    assert previous["version"] == RELEASE_A
    assert previous["images"] == before["images"]
    assert previous["applied_at"] == before["applied_at"]
    (archive,) = _archives()
    assert previous["backup"] == str(archive)
    assert "sha256:" + "f" * 64 in _compose_text()
    assert stack.before("dump", "compose:up")
    assert stack.before("keys", "compose:up")
    assert f"Upgraded to {RELEASE_B}." in text
    assert "To go back: artzain local rollback" in text


def test_the_upgrade_lets_compose_show_the_pull(tmp_path, monkeypatch):
    _installed()
    seen: list[dict] = []
    stack = Stack(monkeypatch)
    inner = stack._compose

    def spy(args, check=True, timeout=900, **kw):
        if list(args)[:2] == ["up", "-d"]:
            seen.append(kw)
        return inner(args, check=check, timeout=timeout, **kw)

    monkeypatch.setattr(local, "_compose", spy)
    _upgrade(write_manifest(tmp_path, "next.json", release_b()))
    assert seen and all(kw.get("stream") is True for kw in seen)


# ---------------------------------------------------------------------------
# U5, CLI side: wait for the database, when the engine reports it
# ---------------------------------------------------------------------------


def test_an_upgrade_waits_for_the_database_to_be_ready(tmp_path, monkeypatch):
    _installed()
    stack = Stack(monkeypatch)
    busy = {"status": "healthy", "install_id": "inst-1",
            "schema": {"state": "migrating", "epoch": 3}}
    ready = {"status": "healthy", "install_id": "inst-1",
             "schema": {"state": "ready", "epoch": 3}}
    monkeypatch.setattr(local, "wait_healthy", lambda *a, **k: busy)
    stack.health = [busy, busy, ready]
    monkeypatch.setattr(local, "_sleep", lambda s: None, raising=False)

    text = _upgrade(write_manifest(tmp_path, "next.json", release_b()))

    assert stack.health == [], "it kept asking until the schema was ready"
    assert "its database is ready" in text
    assert local.applied_pins()["version"] == RELEASE_B


def test_a_failed_database_update_stops_the_upgrade(tmp_path, monkeypatch):
    _installed()
    Stack(monkeypatch)
    failed = {"status": "healthy", "install_id": "inst-1",
              "schema": {"state": "failed", "epoch": 3}}
    monkeypatch.setattr(local, "wait_healthy", lambda *a, **k: failed)

    with pytest.raises(local.LocalError) as err:
        _upgrade(write_manifest(tmp_path, "next.json", release_b()))

    message = str(err.value)
    assert "The engine did not finish updating its database" in message
    assert "Run: artzain local rollback" in message
    pins = local.applied_pins()
    assert pins["version"] == RELEASE_A
    assert pins["pending"]["version"] == RELEASE_B


def test_an_engine_that_reports_no_schema_state_is_not_waited_on(
        tmp_path, monkeypatch):
    _installed()
    Stack(monkeypatch)
    text = _upgrade(write_manifest(tmp_path, "next.json", release_b()))
    assert "The engine is healthy." in text
    assert "database is ready" not in text


# ---------------------------------------------------------------------------
# U3: preview, order, one question
# ---------------------------------------------------------------------------


def test_an_older_release_is_refused(tmp_path, monkeypatch):
    local.ensure_workspace(release_b())
    stack = Stack(monkeypatch)
    older = write_manifest(tmp_path, "old.json", manifest(RELEASE_A))

    with pytest.raises(local.LocalError) as err:
        _upgrade(older)

    message = str(err.value)
    assert f"{RELEASE_A} is older than the installed {RELEASE_B}" in message
    assert "To go back, run: artzain local rollback" in message
    assert local.applied_pins()["version"] == RELEASE_B
    assert stack.count("dump") == 0
    assert not stack.ran("up")


def test_two_releases_of_one_day_are_ordered_by_when_they_were_written(
        tmp_path, monkeypatch):
    morning = manifest("2026.12.30-aaaaaaa", generated_at="2026-12-30T08:00:00Z")
    evening = manifest("2026.12.30-zzzzzzz", core="f",
                       generated_at="2026-12-30T20:00:00Z")
    assert local.compare_releases(evening, morning) == 1
    assert local.compare_releases(morning, evening) == -1
    # A commit id says nothing about order.
    assert local.compare_releases(
        manifest("2026.12.30-zzzzzzz", generated_at=None),
        manifest("2026.12.30-aaaaaaa", generated_at=None)) is None

    local.ensure_workspace(evening)
    Stack(monkeypatch)
    with pytest.raises(local.LocalError, match="is older than the installed"):
        _upgrade(write_manifest(tmp_path, "morning.json", morning))


def test_the_same_release_is_nothing_to_do(tmp_path, monkeypatch):
    _installed()
    stack = Stack(monkeypatch)
    text = _upgrade(write_manifest(tmp_path, "same.json", manifest(RELEASE_A)))
    assert f"Already on {RELEASE_A}. Nothing to do." in text
    assert stack.count("dump") == 0 and not stack.ran("up")


def test_check_prints_the_plan_and_changes_nothing(tmp_path, monkeypatch):
    _installed()
    stack = Stack(monkeypatch, db_bytes=3 * 1024**3)
    pins_before = local._pins_path().read_bytes()
    compose_before = _compose_text()
    target = write_manifest(tmp_path, "next.json", release_b(
        notes_url="https://cognexuslabs.ai/releases/2026.12.30",
        manual_steps=[{"title": "Build the audit index by hand on a large "
                                "ledger", "notes": "#audit-index"}]))

    text = _upgrade(target, check=True, yes=False)

    assert f"Installed: {RELEASE_A}" in text
    assert f"Available: {RELEASE_B}" in text
    assert "https://cognexuslabs.ai/releases/2026.12.30" in text
    assert "Build the audit index by hand on a large ledger" in text
    assert "3.0 GB" in text
    assert "Nothing was changed." in text
    assert local._pins_path().read_bytes() == pins_before
    assert _compose_text() == compose_before
    assert _archives() == []
    assert stack.count("dump") == 0 and not stack.ran("up")
    assert not (local.workspace_dir() / ".lock").exists()


def test_check_gives_the_same_as_fields(tmp_path, monkeypatch):
    _installed()
    Stack(monkeypatch, db_bytes=2048)
    target = write_manifest(tmp_path, "next.json", release_b(min_cli="0.0.0"))
    out = io.StringIO()

    local.run_upgrade(target, out=out, check=True, as_json=True)

    plan = json.loads(out.getvalue())
    assert plan["installed"] == RELEASE_A
    assert plan["target"] == RELEASE_B
    assert plan["order"] == "newer"
    assert plan["cli"] == {"installed": artzain.__version__,
                           "minimum": "0.0.0", "ok": True}
    assert plan["backup"]["estimated_bytes"] == 2048
    assert plan["blocked"] == []
    assert plan["would_upgrade"] is True


def test_check_says_what_blocks_an_upgrade(tmp_path, monkeypatch):
    _installed()
    Stack(monkeypatch)
    target = write_manifest(tmp_path, "next.json",
                            release_b(min_cli="99.0.0"))
    out = io.StringIO()

    local.run_upgrade(target, out=out, check=True, as_json=True)

    plan = json.loads(out.getvalue())
    assert plan["would_upgrade"] is False
    assert plan["cli"]["ok"] is False
    assert any("pip install -U artzain" in line for line in plan["blocked"])


def test_upgrade_asks_once_and_no_changes_nothing(tmp_path, monkeypatch):
    _installed()
    stack = Stack(monkeypatch)
    asked: list[str] = []

    def confirm(prompt):
        asked.append(prompt)
        return "n"

    text = _upgrade(write_manifest(tmp_path, "next.json", release_b()),
                    yes=False, confirm=confirm)

    assert asked == [f"Upgrade from {RELEASE_A} to {RELEASE_B}? [y/N] "]
    assert "Not upgraded." in text
    assert local.applied_pins()["version"] == RELEASE_A
    assert stack.count("dump") == 0 and not stack.ran("up")


def test_yes_skips_the_question(tmp_path, monkeypatch):
    _installed()
    Stack(monkeypatch)
    _upgrade(write_manifest(tmp_path, "next.json", release_b()), yes=True,
             confirm=lambda prompt: pytest.fail("no question with --yes"))
    assert local.applied_pins()["version"] == RELEASE_B


def test_a_release_that_needs_a_stop_first_says_which(tmp_path, monkeypatch):
    _installed()
    stack = Stack(monkeypatch)
    target = write_manifest(tmp_path, "next.json",
                            release_b(min_from="2026.12.15-ccccccc"))

    with pytest.raises(local.LocalError) as err:
        _upgrade(target)

    assert ("Upgrade to 2026.12.15-ccccccc first, then run upgrade again"
            in str(err.value))
    assert stack.count("dump") == 0
    assert local.applied_pins()["version"] == RELEASE_A


def test_a_release_this_cli_cannot_install_says_so(tmp_path, monkeypatch):
    _installed()
    stack = Stack(monkeypatch)
    target = write_manifest(tmp_path, "next.json", release_b(min_cli="99.0.0"))

    with pytest.raises(local.LocalError) as err:
        _upgrade(target)

    assert "Upgrade the CLI first: pip install -U artzain" in str(err.value)
    assert stack.count("dump") == 0


def test_the_first_install_checks_the_cli_too(tmp_path, monkeypatch):
    stack = Stack(monkeypatch)
    monkeypatch.setattr(local, "run_doctor", lambda port=None, out=None: True)
    source = write_manifest(tmp_path, "stable.json",
                            manifest(RELEASE_A, min_cli="99.0.0"))

    with pytest.raises(local.LocalError,
                       match="Upgrade the CLI first: pip install -U artzain"):
        local.run_up(source, open_browser=False, out=io.StringIO())

    assert local.applied_pins() is None
    assert not stack.ran("up")


# ---------------------------------------------------------------------------
# U6: preflight
# ---------------------------------------------------------------------------


def test_upgrade_needs_the_stack_running(tmp_path, monkeypatch):
    _installed()
    stack = Stack(monkeypatch, running=False)

    with pytest.raises(local.LocalError, match="Fix the checks above"):
        _upgrade(write_manifest(tmp_path, "next.json", release_b()))

    assert stack.count("dump") == 0
    assert "pending" not in local.applied_pins()


def test_preflight_names_the_stopped_stack(tmp_path, monkeypatch):
    _installed()
    Stack(monkeypatch, running=False)
    out = io.StringIO()
    with pytest.raises(local.LocalError):
        local.run_upgrade(write_manifest(tmp_path, "next.json", release_b()),
                          out=out, yes=True)
    text = out.getvalue()
    assert "[FAIL] The stack is running" in text
    assert "artzain local up" in text


def test_upgrade_needs_room_for_the_backup_twice_over(tmp_path, monkeypatch):
    _installed()
    stack = Stack(monkeypatch, db_bytes=4 * 1024**3)
    usage = namedtuple("usage", "total used free")
    monkeypatch.setattr(local.shutil, "disk_usage",
                        lambda path: usage(100 * 1024**3, 0, 6 * 1024**3))
    out = io.StringIO()

    with pytest.raises(local.LocalError):
        local.run_upgrade(write_manifest(tmp_path, "next.json", release_b()),
                          out=out, yes=True)

    assert "[FAIL] 6.0 GB free, the backup may need 8.0 GB" in out.getvalue()
    assert stack.count("dump") == 0


def test_upgrade_needs_the_registry_to_answer(tmp_path, monkeypatch):
    _installed()
    stack = Stack(monkeypatch, registry=False)
    out = io.StringIO()

    with pytest.raises(local.LocalError):
        local.run_upgrade(write_manifest(tmp_path, "next.json", release_b()),
                          out=out, yes=True)

    assert "[FAIL] The image registry answers (public.ecr.aws)" in out.getvalue()
    assert stack.count("dump") == 0


# ---------------------------------------------------------------------------
# The dump comes first, and its failure aborts (the rule since 0.6.0)
# ---------------------------------------------------------------------------


def test_upgrade_aborts_without_a_backup(tmp_path, monkeypatch):
    _installed()
    stack = Stack(monkeypatch, dump_rc=1)

    with pytest.raises(local.LocalError, match="refusing to upgrade"):
        _upgrade(write_manifest(tmp_path, "next.json", release_b()))

    assert not stack.ran("up"), "nothing may change after a failed dump"
    pins = local.applied_pins()
    assert pins["version"] == RELEASE_A and "pending" not in pins
    assert list(local.backups_dir().iterdir()) == [], \
        "a failed dump must not leave a bogus backup behind"


def test_upgrade_aborts_when_the_keys_cannot_be_copied(tmp_path, monkeypatch):
    _installed()
    stack = Stack(monkeypatch, keys_rc=1)

    with pytest.raises(local.LocalError, match="refusing to upgrade"):
        _upgrade(write_manifest(tmp_path, "next.json", release_b()))

    assert not stack.ran("up")
    assert list(local.backups_dir().iterdir()) == []


def test_the_pre_upgrade_backup_is_the_whole_archive(tmp_path, monkeypatch):
    _installed()
    Stack(monkeypatch)
    _upgrade(write_manifest(tmp_path, "next.json", release_b()))
    (archive,) = _archives()
    with tarfile.open(archive) as tar:
        assert sorted(tar.getnames()) == [
            "audit-keys.tar", "backup.json", "database.sql.gz", "env",
            "pins.json"]
        meta = json.load(tar.extractfile("backup.json"))
    assert meta["kind"] == "pre-upgrade"
    assert meta["version"] == RELEASE_A
