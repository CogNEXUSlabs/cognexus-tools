"""`artzain local backup`, `restore` and `rollback`.

Through 0.6.79 the only backup was a database dump taken by `upgrade`. It
left out the audit signing keys and the `.env`, without which the dump
cannot be verified or opened, and no command read it back: a failed
upgrade had no way home.

No Docker daemon is needed: `_local_stack.Stack` stands in. The round trip
on a real stack belongs to the install job in CI.
"""

from __future__ import annotations

import gzip
import io
import json
import os
import stat
import tarfile

import pytest

import artzain.local as local

from ._local_stack import (  # noqa: TID252
    DUMP,
    KEYS,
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
    monkeypatch.setenv("ARTZAIN_NO_UPDATE_CHECK", "1")
    monkeypatch.setattr(local, "_sleep", lambda s: None, raising=False)
    yield tmp_path / "ws"


def _installed(install_id="inst-1"):
    local.ensure_workspace(manifest(RELEASE_A))
    local._remember_install_id({"install_id": install_id})


def _backup(**kw):
    out = io.StringIO()
    path = local.create_backup("backup", out=out, **kw)
    return path, out.getvalue()


def _upgraded(tmp_path, monkeypatch, **stack_kw):
    """Release A, upgraded to B: returns the stack and the pre-upgrade archive."""
    _installed()
    stack = Stack(monkeypatch, **stack_kw)
    local.run_upgrade(write_manifest(tmp_path, "next.json", release_b()),
                      out=io.StringIO(), yes=True)
    (archive,) = sorted(local.backups_dir().glob("pre-upgrade-*.tar"))
    stack.calls.clear()
    stack.compose.clear()
    return stack, archive


def _answers(*replies):
    """A `confirm` that gives each reply in turn and records the prompts."""
    queue, prompts = list(replies), []

    def confirm(prompt):
        prompts.append(prompt)
        return queue.pop(0) if queue else ""

    confirm.prompts = prompts
    return confirm


# ---------------------------------------------------------------------------
# The archive
# ---------------------------------------------------------------------------


def test_a_backup_holds_the_database_the_keys_and_the_settings(monkeypatch):
    _installed()
    Stack(monkeypatch)
    env_before = local._env_path().read_bytes()

    path, text = _backup()

    assert path.parent == local.backups_dir()
    assert path.name.startswith("backup-") and path.suffix == ".tar"
    with tarfile.open(path) as tar:
        assert sorted(tar.getnames()) == [
            "audit-keys.tar", "backup.json", "database.sql.gz", "env",
            "pins.json"]
        meta = json.load(tar.extractfile("backup.json"))
        with gzip.open(tar.extractfile("database.sql.gz")) as dump:
            assert dump.read() == DUMP, "byte-exact: no text decode may touch it"
        assert tar.extractfile("audit-keys.tar").read() == KEYS
        assert tar.extractfile("env").read() == env_before
        assert json.load(tar.extractfile("pins.json"))["version"] == RELEASE_A
    assert meta["format"] == 1
    assert meta["kind"] == "backup"
    assert meta["install_id"] == "inst-1"
    assert meta["version"] == RELEASE_A
    assert meta["database_bytes"] == len(DUMP)
    assert meta["created_at"].endswith("+00:00")
    assert str(path) in text
    assert ("This file contains your signing keys and secrets. Keep it as "
            "you keep a password.") in text


def test_a_backup_is_private_and_leaves_no_working_files(monkeypatch):
    _installed()
    Stack(monkeypatch)
    path, _ = _backup()
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert [p.name for p in local.backups_dir().iterdir()] == [path.name]


def test_a_backup_that_cannot_dump_writes_nothing(monkeypatch):
    _installed()
    Stack(monkeypatch, dump_rc=1)
    with pytest.raises(local.LocalError, match="no backup was written"):
        _backup()
    assert list(local.backups_dir().iterdir()) == []


def test_backup_needs_an_install():
    with pytest.raises(local.LocalError, match="artzain local up"):
        local.run_backup(out=io.StringIO())


def test_read_backup_refuses_what_is_not_an_archive(tmp_path):
    legacy = tmp_path / "pre-upgrade-20261201T000000Z.sql.gz"
    with gzip.open(legacy, "wb") as fh:
        fh.write(DUMP)
    with pytest.raises(local.LocalError) as err:
        local.read_backup(legacy)
    assert "database dump made by an earlier version" in str(err.value)

    junk = tmp_path / "notes.tar"
    junk.write_bytes(b"not a tar file")
    with pytest.raises(local.LocalError, match="is not an ArtzAIn backup"):
        local.read_backup(junk)

    with pytest.raises(local.LocalError, match="No backup at"):
        local.read_backup(tmp_path / "missing.tar")


def test_read_backup_refuses_an_archive_with_a_part_missing(tmp_path):
    partial = tmp_path / "backup-x.tar"
    with tarfile.open(partial, "w") as tar:
        info = tarfile.TarInfo("backup.json")
        body = json.dumps({"format": 1, "kind": "backup"}).encode()
        info.size = len(body)
        tar.addfile(info, io.BytesIO(body))
    with pytest.raises(local.LocalError, match="is missing database.sql.gz"):
        local.read_backup(partial)


# ---------------------------------------------------------------------------
# Restore
# ---------------------------------------------------------------------------


def test_restore_puts_all_four_parts_back(monkeypatch):
    _installed()
    stack = Stack(monkeypatch)
    path, _ = _backup()
    env_at_backup = local.read_env()
    # The workspace then drifts: a new password, a newer release.
    local._env_path().write_text("POSTGRES_PASSWORD=drifted\n", encoding="utf-8")
    local.ensure_workspace(release_b())
    stack.calls.clear()
    stack.compose.clear()
    out = io.StringIO()

    local.run_restore(str(path), confirm=_answers("inst-1"), out=out)

    assert local.read_env() == env_at_backup
    pins = local.applied_pins()
    assert pins["version"] == RELEASE_A
    assert "sha256:" + "d" * 64 in (
        local.workspace_dir() / "compose.yaml").read_text(encoding="utf-8")
    script = stack.loaded_db.data
    assert DUMP in script
    # Loaded beside the live database, which is replaced only afterwards.
    assert script.index(b"\\connect cognexus_restore") < script.index(DUMP)
    assert script.index(DUMP) < script.index(
        b"ALTER DATABASE cognexus_restore RENAME TO cognexus")
    assert stack.loaded_keys.data == KEYS
    # Stop, bring the database back alone, load, then start everything.
    assert stack.before("compose:down", "load-db")
    assert stack.before("load-db", "healthy?")
    assert stack.before("load-keys", "healthy?")
    assert stack.ran("up", "-d", "postgres")
    assert "Restored" in out.getvalue()


def test_restore_gives_the_database_the_password_of_the_backup(monkeypatch):
    """After a purge and a fresh install the volume has a new password;
    the restored .env carries the old one."""
    _installed()
    stack = Stack(monkeypatch)
    path, _ = _backup()
    password = local.read_env()["POSTGRES_PASSWORD"]
    stack.calls.clear()
    stack.compose.clear()

    local.run_restore(str(path), confirm=_answers("inst-1"), out=io.StringIO())

    sql = stack.loaded_db.data.decode("utf-8", errors="replace")
    assert f"ALTER ROLE cognexus PASSWORD '{password}'" in sql
    for args in stack.compose:
        assert password not in " ".join(args), "never on a command line"


def test_restore_asks_for_the_install_id_and_a_wrong_one_changes_nothing(
        monkeypatch):
    _installed()
    stack = Stack(monkeypatch)
    path, _ = _backup()
    stack.calls.clear()
    stack.compose.clear()
    confirm = _answers("nope")
    out = io.StringIO()

    local.run_restore(str(path), confirm=confirm, out=out)

    assert "inst-1" in confirm.prompts[0]
    assert "Nothing was changed" in out.getvalue()
    assert stack.calls == []


def test_restore_refuses_another_installs_backup_unless_forced(monkeypatch):
    _installed("inst-1")
    stack = Stack(monkeypatch)
    path, _ = _backup()
    local._remember_install_id({"install_id": "inst-2"})
    stack.calls.clear()

    with pytest.raises(local.LocalError) as err:
        local.run_restore(str(path), confirm=_answers("inst-1"),
                          out=io.StringIO())
    assert "inst-1" in str(err.value) and "inst-2" in str(err.value)
    assert "--force" in str(err.value)
    assert stack.calls == []

    local.run_restore(str(path), force=True, confirm=_answers("inst-1"),
                      out=io.StringIO())
    assert stack.count("load-db") == 1


def test_restore_works_on_an_empty_workspace(monkeypatch):
    """After `down --purge`: no compose.yaml, no .env, no pins."""
    _installed()
    stack = Stack(monkeypatch)
    path, _ = _backup()
    env_at_backup = local.read_env()
    for name in ("compose.yaml", "pins.json", ".env"):
        (local.workspace_dir() / name).unlink()
    stack.calls.clear()
    stack.compose.clear()

    local.run_restore(str(path), confirm=_answers("inst-1"), out=io.StringIO())

    assert "compose:down" not in stack.calls, "there is no stack to stop"
    assert local.read_env() == env_at_backup
    assert local.applied_pins()["version"] == RELEASE_A
    assert stack.count("load-db") == 1


def test_a_backup_that_cannot_be_loaded_replaces_nothing(monkeypatch):
    _installed()
    stack = Stack(monkeypatch)
    path, _ = _backup()
    local._env_path().write_text("POSTGRES_PASSWORD=drifted\n", encoding="utf-8")
    local.ensure_workspace(release_b())
    stack.load_rc = 1

    with pytest.raises(local.LocalError) as err:
        local.run_restore(str(path), confirm=_answers("inst-1"),
                          out=io.StringIO())

    assert "could not be loaded" in str(err.value)
    assert "Nothing of this install was replaced" in str(err.value)
    assert local.read_env()["POSTGRES_PASSWORD"] == "drifted"
    assert local.applied_pins()["version"] == RELEASE_B
    assert "sha256:" + "f" * 64 in (
        local.workspace_dir() / "compose.yaml").read_text(encoding="utf-8")


def test_restore_swaps_the_keys_in_only_after_the_database_loaded(monkeypatch):
    _installed()
    stack = Stack(monkeypatch)
    path, _ = _backup()
    stack.calls.clear()
    stack.compose.clear()

    local.run_restore(str(path), confirm=_answers("inst-1"), out=io.StringIO())

    # Unpacked beside the live keys first; moved into place at the end.
    assert stack.before("load-keys", "load-db")
    swap = [args for args in stack.compose if args[0] == "run"]
    assert len(swap) == 1 and "cp -a" in swap[0][-1]
    assert stack.calls.index("load-db") < stack.calls.index("compose:run")


# ---------------------------------------------------------------------------
# Rollback
# ---------------------------------------------------------------------------


def test_rollback_needs_an_earlier_release(monkeypatch):
    _installed()
    Stack(monkeypatch)
    with pytest.raises(local.LocalError,
                       match="There is no earlier release to go back to"):
        local.run_rollback(confirm=_answers("inst-1"), out=io.StringIO())


def test_rollback_keeps_what_was_sealed_since_then_restores(
        tmp_path, monkeypatch):
    stack, archive = _upgraded(tmp_path, monkeypatch)
    confirm = _answers("inst-1")
    out = io.StringIO()

    local.run_rollback(confirm=confirm, out=out)

    text = out.getvalue()
    taken = local.read_backup(archive)["created_at"]
    when = f"{taken[:10]} at {taken[11:16]} UTC"
    assert f"Rollback restores the backup taken on {when}." in text
    assert "Decisions sealed after that time leave the ledger." in text
    assert "They are kept first in" in text
    assert "inst-1" in confirm.prompts[0]

    (kept,) = sorted(local.backups_dir().glob("pre-rollback-*.tar"))
    assert str(kept) in text
    assert local.read_backup(kept)["version"] == RELEASE_B
    # The copy of what is there now is taken before anything is replaced.
    assert stack.before("dump", "load-db")
    pins = local.applied_pins()
    assert pins["version"] == RELEASE_A
    assert "pending" not in pins
    assert pins["rolled_back_from"]["version"] == RELEASE_B
    assert pins["rolled_back_from"]["kept"] == str(kept)
    assert f"Back on {RELEASE_A}." in text


def test_rollback_with_a_wrong_answer_changes_nothing(tmp_path, monkeypatch):
    stack, _ = _upgraded(tmp_path, monkeypatch)
    out = io.StringIO()

    local.run_rollback(confirm=_answers("no"), out=out)

    assert "Nothing was changed" in out.getvalue()
    assert stack.calls == []
    assert local.applied_pins()["version"] == RELEASE_B
    assert list(local.backups_dir().glob("pre-rollback-*.tar")) == []


def test_rollback_stops_when_the_current_state_cannot_be_kept(
        tmp_path, monkeypatch):
    stack, _ = _upgraded(tmp_path, monkeypatch)
    stack.dump_rc = 1

    with pytest.raises(local.LocalError) as err:
        local.run_rollback(confirm=_answers("inst-1"), out=io.StringIO())

    assert "Nothing was changed" in str(err.value)
    assert stack.count("load-db") == 0
    assert local.applied_pins()["version"] == RELEASE_B


def test_rollback_says_when_the_backup_is_gone(tmp_path, monkeypatch):
    stack, archive = _upgraded(tmp_path, monkeypatch)
    archive.unlink()

    with pytest.raises(local.LocalError) as err:
        local.run_rollback(confirm=_answers("inst-1"), out=io.StringIO())

    assert str(archive) in str(err.value)
    assert stack.calls == []


def test_rollback_only_changes_images_when_the_schema_did_not_move(
        tmp_path, monkeypatch):
    """Both releases declare one schema epoch: the older image can read the
    database as it is, so no data is touched."""
    local.ensure_workspace(manifest(RELEASE_A, schema_epoch=4))
    local._remember_install_id({"install_id": "inst-1"})
    stack = Stack(monkeypatch)
    local.run_upgrade(
        write_manifest(tmp_path, "next.json", release_b(schema_epoch=4)),
        out=io.StringIO(), yes=True)
    stack.calls.clear()
    stack.compose.clear()
    out = io.StringIO()

    local.run_rollback(confirm=_answers("y"), out=out)

    assert "No data is touched." in out.getvalue()
    assert stack.count("dump") == 0 and stack.count("load-db") == 0
    pins = local.applied_pins()
    assert pins["version"] == RELEASE_A
    assert pins["previous"]["version"] == RELEASE_B
    assert "sha256:" + "d" * 64 in (
        local.workspace_dir() / "compose.yaml").read_text(encoding="utf-8")
    assert stack.ran("up", "-d", "--remove-orphans")


def test_rollback_restores_when_the_schema_moved(tmp_path, monkeypatch):
    local.ensure_workspace(manifest(RELEASE_A, schema_epoch=4))
    local._remember_install_id({"install_id": "inst-1"})
    stack = Stack(monkeypatch)
    local.run_upgrade(
        write_manifest(tmp_path, "next.json", release_b(schema_epoch=5)),
        out=io.StringIO(), yes=True)
    stack.calls.clear()

    local.run_rollback(confirm=_answers("inst-1"), out=io.StringIO())

    assert stack.count("load-db") == 1
    assert local.applied_pins()["version"] == RELEASE_A


def test_rollback_takes_back_an_upgrade_that_never_finished(
        tmp_path, monkeypatch):
    _installed()
    stack = Stack(monkeypatch, healthy=False)
    with pytest.raises(local.LocalError):
        local.run_upgrade(write_manifest(tmp_path, "next.json", release_b()),
                          out=io.StringIO(), yes=True)
    stack.healthy = True
    stack.calls.clear()

    local.run_rollback(confirm=_answers("inst-1"), out=io.StringIO())

    pins = local.applied_pins()
    assert pins["version"] == RELEASE_A
    assert "pending" not in pins
    assert stack.count("load-db") == 1


# ---------------------------------------------------------------------------
# Retention, status, purge
# ---------------------------------------------------------------------------


def _touch(name):
    path = local.backups_dir() / name
    path.write_bytes(b"x" * 10)
    return path


def test_prune_keeps_five_pre_upgrade_backups_and_every_other(monkeypatch):
    _installed()
    Stack(monkeypatch)
    old = [_touch(f"pre-upgrade-2026120{d}T000000Z.tar") for d in range(1, 9)]
    legacy = _touch("pre-upgrade-20261101T000000Z.sql.gz")
    by_hand = _touch("backup-20261001T000000Z.tar")
    kept_rollback = _touch("pre-rollback-20261002T000000Z.tar")
    # The one a rollback would need is kept whatever its age.
    pins = local.applied_pins()
    pins["previous"] = {"version": "x", "backup": str(old[0])}
    local._save_pins(pins)
    out = io.StringIO()

    local.run_backup(prune=True, out=out)

    left = {p.name for p in local.backups_dir().iterdir()}
    assert {p.name for p in old[3:]} <= left, "the newest five stay"
    assert old[0].name in left, "the rollback's own backup stays"
    assert old[1].name not in left and old[2].name not in left
    assert legacy.name not in left
    assert by_hand.name in left and kept_rollback.name in left
    assert "Removed 3 backup(s)" in out.getvalue()


def test_prune_takes_no_new_backup(monkeypatch):
    _installed()
    stack = Stack(monkeypatch)
    local.run_backup(prune=True, out=io.StringIO())
    assert stack.count("dump") == 0


def test_status_gives_the_backup_folders_size(monkeypatch):
    _installed()
    Stack(monkeypatch)
    _touch("backup-20261001T000000Z.tar")
    _touch("pre-upgrade-20261101T000000Z.tar")
    out = io.StringIO()

    local.run_status(None, out=out)

    assert "Backups   : 2 file(s), 20 bytes" in out.getvalue()
    assert str(local.backups_dir()) in out.getvalue()


def test_purge_offers_a_backup_first_and_no_is_an_answer(monkeypatch):
    _installed()
    stack = Stack(monkeypatch)
    confirm = _answers("n", "inst-1")

    local.run_down(purge=True, confirm=confirm, out=io.StringIO())

    assert "Take a backup first?" in confirm.prompts[0]
    assert "inst-1" in confirm.prompts[1]
    assert stack.count("dump") == 0
    assert stack.ran("down", "--volumes")


def test_purge_takes_the_backup_when_asked(monkeypatch):
    _installed()
    stack = Stack(monkeypatch)
    out = io.StringIO()

    local.run_down(purge=True, confirm=_answers("y", "inst-1"), out=out)

    (archive,) = sorted(local.backups_dir().glob("backup-*.tar"))
    assert str(archive) in out.getvalue()
    assert stack.before("dump", "compose:down")
    assert stack.ran("down", "--volumes")
    assert archive.is_file(), "the backup outlives the purge"


def test_purge_does_not_offer_a_backup_it_cannot_take(monkeypatch):
    _installed()
    Stack(monkeypatch, running=False)
    confirm = _answers("inst-1")
    out = io.StringIO()

    local.run_down(purge=True, confirm=confirm, out=out)

    assert len(confirm.prompts) == 1 and "inst-1" in confirm.prompts[0]
    assert "no backup is offered here" in out.getvalue()
    assert "artzain local backup" in out.getvalue()


def test_a_failed_backup_stops_the_purge(monkeypatch):
    _installed()
    stack = Stack(monkeypatch, dump_rc=1)

    with pytest.raises(local.LocalError, match="no backup was written"):
        local.run_down(purge=True, confirm=_answers("y", "inst-1"),
                       out=io.StringIO())

    assert not stack.ran("down", "--volumes")
