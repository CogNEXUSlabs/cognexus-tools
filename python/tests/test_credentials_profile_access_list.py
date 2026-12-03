"""On Windows a rewritten credentials profile keeps the access list set on it.

A file there has no mode: who may open it is its access list, which a new
file takes from its folder. The profile is rewritten as a new file moved over
the old one, so a profile whose owner had narrowed its own access list (in a
folder other accounts can read, say) came back with the folder's, and the key
in it was readable by whoever the folder admits. The new file now has the
access list the old one had, from the moment it exists.

The access lists here are read with ``icacls``, not with the SDK's own reader.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, Iterator, List

import pytest

from artzain import credentials
from artzain._access_list import AccessList

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="access lists are Windows's")

#: Well-known accounts, by identifier: their names differ with the language.
_EVERYONE = "*S-1-1-0"
_GUESTS = "*S-1-5-32-546"
#: What a folder made for its owner alone gives what is made in it: the
#: system, the administrators and the owner. pytest's folders are such.
_FROM_A_PRIVATE_FOLDER = ("*S-1-5-18", "*S-1-5-32-544", "*S-1-3-4")


@pytest.fixture
def profile(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    path = tmp_path / "shared" / "credentials.toml"
    monkeypatch.setenv("COGNEXUS_CREDENTIALS_PATH", str(path))
    credentials.write_profile(api_key="first-key", base_url="https://api.example.test")
    yield path
    if sys.platform == "win32":
        # Whatever a test set, so that the folder can be cleared away.
        subprocess.run(["icacls", str(tmp_path), "/reset", "/T", "/C", "/Q"], capture_output=True)


def _icacls(path: Path, *arguments: str) -> str:
    done = subprocess.run(["icacls", str(path), *arguments], capture_output=True, text=True, check=True)
    return done.stdout


def _entries(path: Path) -> List[str]:
    """The entries of *path*'s access list, as ``icacls`` prints them: the
    account and its rights, with ``(I)`` on one the folder gave it."""
    lines = _icacls(path).splitlines()
    entries = [lines[0][len(str(path)):].strip()]
    for line in lines[1:]:
        if not line.strip():
            break
        entries.append(line.strip())
    return entries


def _me() -> str:
    return subprocess.run(["whoami"], capture_output=True, text=True, check=True).stdout.strip()


def _only(path: Path, rights: str) -> None:
    """Leave *path* one entry, *rights* for this account, and cut it loose
    from its folder.

    Switching inheritance off removes the entries marked as the folder's. On
    some machines what the folder gave is not marked (a GitHub runner's, where
    this account is an administrator as well), so those are removed by
    account too."""
    _icacls(path, "/inheritance:r", "/grant:r", f"{_me()}:{rights}")
    _icacls(path, "/remove:g", *_FROM_A_PRIVATE_FOLDER)


def _key(path: Path) -> str:
    return credentials.read_profile().get("api_key", "")


@windows_only
def test_a_profile_narrowed_to_its_owner_is_still_the_owners_alone_when_rewritten(profile: Path) -> None:
    _only(profile, "F")
    before = _entries(profile)
    assert len(before) == 1 and "(I)" not in before[0]

    credentials.write_profile(api_key="second-key", base_url="https://api.example.test")

    assert _key(profile) == "second-key"
    assert _entries(profile) == before


@windows_only
def test_an_entry_set_on_the_profile_itself_is_kept_beside_the_folders(profile: Path) -> None:
    _icacls(profile, "/grant", f"{_EVERYONE}:R")
    before = _entries(profile)
    assert any("(I)" not in entry for entry in before) and any("(I)" in entry for entry in before)

    credentials.write_profile(api_key="second-key", base_url="https://api.example.test")

    assert _key(profile) == "second-key"
    assert _entries(profile) == before


@windows_only
def test_an_entry_that_denies_an_account_is_kept(profile: Path) -> None:
    _icacls(profile, "/deny", f"{_GUESTS}:R")
    before = _entries(profile)
    assert any("DENY" in entry for entry in before)

    credentials.write_profile(api_key="second-key", base_url="https://api.example.test")

    assert _entries(profile) == before


@windows_only
def test_a_copied_access_list_that_no_longer_follows_the_folder_is_kept(profile: Path) -> None:
    """Inheritance switched off with the folder's entries copied: the same
    accounts, but the profile no longer takes what the folder is given later."""
    _icacls(profile, "/inheritance:d")
    before = _entries(profile)
    assert before and all("(I)" not in entry for entry in before)
    _icacls(profile.parent, "/grant", f"{_EVERYONE}:(OI)(CI)R")

    credentials.write_profile(api_key="second-key", base_url="https://api.example.test")

    assert _entries(profile) == before


@windows_only
def test_the_new_file_has_the_profiles_access_list_before_the_key_is_in_it(
    profile: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _only(profile, "F")
    before = _entries(profile)
    seen: List[Any] = []
    made: List[str] = []
    fill, create_with = credentials._fill, credentials.create_with

    def spying_create(path: Any, kept: Any) -> int:
        made.append(os.fspath(path))
        return create_with(path, kept)

    def spying_fill(fd: int, data: bytes) -> None:
        (new,) = [p for p in profile.parent.iterdir() if p.name.endswith(credentials._NEW_FILE_SUFFIX)]
        seen.append((str(new), _entries(new), new.stat().st_size))
        fill(fd, data)

    monkeypatch.setattr(credentials, "create_with", spying_create)
    monkeypatch.setattr(credentials, "_fill", spying_fill)

    credentials.write_profile(api_key="second-key", base_url="https://api.example.test")

    assert len(made) == 1
    assert seen == [(made[0], before, 0)]


@windows_only
def test_the_list_is_handed_to_windows_with_the_request_to_create_the_file(
    profile: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Made first and given the list afterwards, the file would have the
    folder's list for a moment, and whoever opened it then would keep their
    handle when the key went in."""
    from artzain import _access_list_windows as windows

    _only(profile, "F")
    created: List[Any] = []
    real = windows._kernel32.CreateFileW

    def spying(name: Any, access: int, share: int, attributes: Any, disposition: int, *rest: Any) -> Any:
        if disposition == windows._CREATE_NEW:
            # The list itself, not an empty request to be filled in later.
            created.append((name, bool(attributes) and bool(attributes._obj.lpSecurityDescriptor)))
        return real(name, access, share, attributes, disposition, *rest)

    monkeypatch.setattr(windows._kernel32, "CreateFileW", spying)

    credentials.write_profile(api_key="second-key", base_url="https://api.example.test")

    assert len(created) == 1 and created[0][1] is True
    assert created[0][0].endswith(credentials._NEW_FILE_SUFFIX)


@windows_only
def test_a_profile_moved_here_keeps_the_list_it_came_with(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, profile: Path
) -> None:
    """A file moved within a volume keeps the entries its old folder gave it,
    still marked as a folder's. They are not what this folder gives."""
    private = tmp_path / "private"
    private.mkdir()
    _only(private, "(OI)(CI)F")
    monkeypatch.setenv("COGNEXUS_CREDENTIALS_PATH", str(private / "credentials.toml"))
    credentials.write_profile(api_key="first-key")
    _icacls(profile.parent, "/grant", f"{_EVERYONE}:(OI)(CI)R")
    moved = profile.with_name("moved.toml")
    os.rename(private / "credentials.toml", moved)
    monkeypatch.setenv("COGNEXUS_CREDENTIALS_PATH", str(moved))
    before = _entries(moved)
    assert len(before) == 1 and "(I)" in before[0]

    credentials.write_profile(api_key="second-key")

    assert _key(moved) == "second-key"
    assert _entries(moved) == before


@windows_only
def test_a_list_that_would_not_let_the_new_file_be_moved_has_the_profile_rewritten_in_place(
    profile: Path,
) -> None:
    """The folder lets this account make files and not remove others', and
    the profile's list lets it read and write and not delete. A new file made
    with that list could be neither moved over the profile nor removed: it
    would be left beside it with the new key in it."""
    _only(profile.parent, "(OI)(CI)M")
    _only(profile, "(R,W)")
    before = _entries(profile)
    assert len(before) == 1 and len(_entries(profile.parent)) == 1
    identity = os.stat(profile).st_ino
    started = time.monotonic()

    credentials.write_profile(api_key="second-key", base_url="https://api.example.test")

    assert time.monotonic() - started < 4.0  # not the 5 s a held file is waited for
    assert _key(profile) == "second-key"
    assert _entries(profile) == before
    assert os.stat(profile).st_ino == identity
    assert [p.name for p in profile.parent.iterdir()] == [profile.name]


@windows_only
def test_a_profile_whose_list_refuses_its_writer_is_refused_at_once_and_left_as_it_was(
    profile: Path,
) -> None:
    """Denied writing as ``icacls`` means it, which is opening the file at
    all: a new file with that list could not be moved, and the profile
    cannot be written in place either."""
    _icacls(profile, "/deny", f"{_me()}:W")
    before = _entries(profile)
    started = time.monotonic()

    with pytest.raises(PermissionError):
        credentials.write_profile(api_key="second-key", base_url="https://api.example.test")

    assert time.monotonic() - started < 4.0  # not the 5 s a held file is waited for
    assert _entries(profile) == before
    assert [p.name for p in profile.parent.iterdir()] == [profile.name]
    _icacls(profile, "/remove:d", _me())
    assert _key(profile) == "first-key"


@windows_only
def test_a_profile_this_account_may_replace_but_not_write_is_replaced_with_its_list(profile: Path) -> None:
    """Replacing a file asks for the right to remove it, not to write its
    data, as before. The new file denies what the old one did."""
    _icacls(profile, "/deny", f"{_me()}:(WD,AD)")
    before = _entries(profile)

    credentials.write_profile(api_key="second-key", base_url="https://api.example.test")

    assert _key(profile) == "second-key"
    assert _entries(profile) == before


@windows_only
def test_on_a_volume_that_keeps_no_access_lists_the_profile_is_replaced_as_before(
    profile: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from artzain import _access_list_windows as windows

    monkeypatch.setattr(windows, "_keeps_access_lists", lambda path: False)
    made: List[Any] = []
    monkeypatch.setattr(credentials, "create_with", lambda *args: made.append(args))
    identity = os.stat(profile).st_ino

    credentials.write_profile(api_key="second-key", base_url="https://api.example.test")

    assert credentials.access_list(profile) is None
    assert _key(profile) == "second-key"
    assert made == [] and os.stat(profile).st_ino != identity


@windows_only
def test_a_profile_with_no_access_list_of_its_own_takes_the_folders_as_before(
    profile: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = _entries(profile)
    beside = profile.with_name("made-beside-it")
    beside.touch()
    assert before and _entries(beside) == before  # what the folder gives, and no more
    beside.unlink()
    made: List[Any] = []
    monkeypatch.setattr(credentials, "create_with", lambda *args: made.append(args))

    credentials.write_profile(api_key="second-key", base_url="https://api.example.test")

    assert _key(profile) == "second-key"
    assert _entries(profile) == before
    assert made == []


@windows_only
def test_a_narrowed_profile_another_program_holds_is_still_rewritten_with_its_own_list(
    profile: Path, artzain_held_replace: Callable[[int], list]
) -> None:
    _only(profile, "F")
    before = _entries(profile)
    refused = artzain_held_replace(2)

    credentials.write_profile(api_key="second-key", base_url="https://api.example.test")

    assert len(refused) == 2
    assert _key(profile) == "second-key"
    assert _entries(profile) == before
    assert [p.name for p in profile.parent.iterdir()] == [profile.name]


@windows_only
def test_a_new_file_is_not_created_over_one_that_is_there(profile: Path) -> None:
    _only(profile, "F")
    kept = credentials.access_list(profile)
    assert kept is not None and not kept.follows_folder
    taken = profile.with_name("taken")
    taken.write_bytes(b"as it was")

    with pytest.raises(FileExistsError):
        credentials.create_with(taken, kept)

    assert taken.read_bytes() == b"as it was"


@windows_only
def test_a_profile_that_is_not_there_has_no_access_list_to_keep(tmp_path: Path) -> None:
    assert credentials.access_list(tmp_path / "no-such-folder" / "credentials.toml") is None
    assert credentials.access_list(tmp_path / "credentials.toml") is None


def test_the_first_profile_is_written_where_there_is_none(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "new" / "credentials.toml"
    monkeypatch.setenv("COGNEXUS_CREDENTIALS_PATH", str(path))
    asked: List[Path] = []
    real = credentials.access_list

    def asking(target: Path) -> Any:
        asked.append(target)
        return real(target)

    monkeypatch.setattr(credentials, "access_list", asking)

    credentials.write_profile(api_key="first-key")

    assert _key(path) == "first-key"
    assert asked == [Path(os.path.realpath(path))]


def test_a_profile_whose_access_list_cannot_be_read_is_rewritten_in_place(
    profile: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Rewritten in place the file is the same file, with the access list it
    had, whatever that is. No new file is made beside it for the key."""

    def unreadable(target: Path) -> Any:
        raise PermissionError(13, "the access list cannot be read")

    created: List[str] = []
    os_open = os.open

    def spying_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        if flags & os.O_EXCL:
            created.append(os.fspath(path))
        return os_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(credentials, "access_list", unreadable)
    monkeypatch.setattr(os, "open", spying_open)
    identity = os.stat(profile).st_ino

    credentials.write_profile(api_key="second-key", base_url="https://api.example.test")

    assert _key(profile) == "second-key"
    assert created == []
    assert os.stat(profile).st_ino == identity
    assert [p.name for p in profile.parent.iterdir()] == [profile.name]


@pytest.mark.skipif(sys.platform == "win32", reason="what the reader answers off Windows")
def test_off_windows_there_is_no_access_list_to_keep(profile: Path) -> None:
    assert credentials.access_list(profile) is None


def test_the_windows_calls_are_not_loaded_until_a_profile_is_written() -> None:
    """Loading them takes tens of milliseconds on Windows, which a program
    that only reads its key does not pay."""
    code = (
        "import sys, artzain, artzain.credentials as c; c.read_profile(); "
        "print('artzain._access_list_windows' in sys.modules)"
    )
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env, check=True)
    assert done.stdout.strip() == "False"


# What follows runs on every platform: the lists are stand-ins, and the steps
# between reading the old list and making the new file are the SDK's own.

_OLD = AccessList(descriptor=b"old", entries=(b"owner",), follows_folder=False)
_FOLDERS = AccessList(descriptor=b"folder", entries=(b"system", b"owner"), follows_folder=True)


def _lists(profile: Path, monkeypatch: pytest.MonkeyPatch, of_a_new_file: Any) -> None:
    """The profile has ``_OLD``; a new file beside it has *of_a_new_file*,
    which is raised when it is an exception."""

    def reading(path: Any) -> Any:
        if Path(path) == Path(os.path.realpath(profile)):
            return _OLD
        if isinstance(of_a_new_file, BaseException):
            raise of_a_new_file
        return of_a_new_file

    monkeypatch.setattr(credentials, "access_list", reading)


def _names(profile: Path) -> List[str]:
    return sorted(p.name for p in profile.parent.iterdir())


def test_a_new_file_the_folder_gave_another_list_is_removed_and_made_again_with_the_old_one(
    profile: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _lists(profile, monkeypatch, _FOLDERS)
    made: List[Any] = []

    def making(path: Any, kept: Any) -> int:
        made.append((os.path.lexists(path), kept))
        return os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)

    monkeypatch.setattr(credentials, "create_with", making)

    credentials.write_profile(api_key="second-key", base_url="https://api.example.test")

    # Gone before the one with the old list is made, and made once.
    assert made == [(False, _OLD)]
    assert _key(profile) == "second-key"
    assert _names(profile) == [profile.name]


def test_a_new_file_whose_list_is_the_old_one_is_the_file_used(
    profile: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _lists(profile, monkeypatch, AccessList(b"read again", _OLD.entries, _OLD.follows_folder))
    made: List[Any] = []
    monkeypatch.setattr(credentials, "create_with", lambda *args: made.append(args))

    credentials.write_profile(api_key="second-key", base_url="https://api.example.test")

    assert made == []
    assert _key(profile) == "second-key"


def test_a_new_file_with_no_list_to_read_is_not_taken_for_one_with_the_old_list(
    profile: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _lists(profile, monkeypatch, None)
    made: List[Any] = []

    def making(path: Any, kept: Any) -> int:
        made.append(kept)
        return os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)

    monkeypatch.setattr(credentials, "create_with", making)

    credentials.write_profile(api_key="second-key", base_url="https://api.example.test")

    assert made == [_OLD]


def test_a_new_file_whose_list_cannot_be_read_is_removed_and_the_profile_rewritten_in_place(
    profile: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _lists(profile, monkeypatch, PermissionError(13, "the access list cannot be read"))
    made: List[Any] = []
    monkeypatch.setattr(credentials, "create_with", lambda *args: made.append(args))
    identity = os.stat(profile).st_ino

    credentials.write_profile(api_key="second-key", base_url="https://api.example.test")

    assert made == []
    assert _key(profile) == "second-key"
    assert os.stat(profile).st_ino == identity
    assert _names(profile) == [profile.name]


def test_a_folder_that_does_not_let_a_new_file_be_removed_gets_one_empty_file_and_no_more(
    profile: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The file with the folder's list could not be removed, so its name is
    taken. Trying name after name left eight empty files and an error; the
    profile is rewritten in place."""
    _lists(profile, monkeypatch, _FOLDERS)
    made: List[Any] = []

    def making(path: Any, kept: Any) -> int:
        # As Windows answers for a name that is taken.
        made.append(path)
        return os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)

    monkeypatch.setattr(credentials, "create_with", making)
    unlink = os.unlink

    def refusing(path: Any, *args: Any, **kwargs: Any) -> None:
        if os.fspath(path).endswith(credentials._NEW_FILE_SUFFIX):
            raise PermissionError(13, "Access is denied")
        unlink(path, *args, **kwargs)

    monkeypatch.setattr(os, "unlink", refusing)

    credentials.write_profile(api_key="second-key", base_url="https://api.example.test")

    assert made == []
    assert _key(profile) == "second-key"
    left = [name for name in _names(profile) if name != profile.name]
    assert len(left) == 1 and (profile.parent / left[0]).stat().st_size == 0


@pytest.mark.parametrize(
    "other",
    [
        AccessList(b"", (b"owner", b"system"), True),      # the same entries in another order
        AccessList(b"", (b"system",), True),                # one fewer
        AccessList(b"", (), True),                          # a list with no entry admits no one
        AccessList(b"", None, True),                        # no list at all admits everyone
        AccessList(b"", (b"system", b"owner"), False),      # the same entries, cut loose from the folder
    ],
)
def test_two_lists_are_the_same_only_entry_for_entry_in_order(other: AccessList) -> None:
    assert not _FOLDERS.same_as(other)
    assert not other.same_as(_FOLDERS)
    assert _FOLDERS.same_as(AccessList(b"another descriptor", (b"system", b"owner"), True))
    assert not AccessList(b"", (), True).same_as(AccessList(b"", None, True))
