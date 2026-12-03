"""A file's access list on Windows, and a new file made with one.

A file on Windows has no mode. Who may open it is its access list, and a new
file takes its folder's. A file rewritten as a new one moved over the old one
therefore loses the list it had whenever that is not what its folder gives a
new file today: a list that no longer follows the folder, an entry added to
the file or denied on it, or the list of the folder it was moved here from.

:func:`access_list` reads a file's list, and :func:`create_with` makes a new
file that has a given list from the moment it exists. Setting it on the new
file after creating it would leave a moment in which the folder's list
applied, and whoever opened the file then would keep their handle to it,
whatever the list became.

Off Windows a file has nothing of the kind: :func:`access_list` answers
``None`` and :func:`create_with` is never reached.
"""

from __future__ import annotations

import os
import sys
from typing import NamedTuple, Optional, Tuple, Union

_Path = Union[str, "os.PathLike[str]"]


class AccessList(NamedTuple):
    """A file's access list, as read.

    *descriptor* is what Windows takes to make a file with it. *entries* are
    its entries in order, each as its bytes (the account, the rights, allow
    or deny, and whether the folder gave it); ``None`` is no list at all,
    which admits everyone. *follows_folder* is false for a list its owner
    cut loose from the folder's.
    """

    descriptor: bytes
    entries: Optional[Tuple[bytes, ...]]
    follows_folder: bool

    def same_as(self, other: "AccessList") -> bool:
        """The two admit the same accounts in the same way."""
        return self.entries == other.entries and self.follows_folder == other.follows_folder


def access_list(path: _Path) -> Optional[AccessList]:
    """The access list of the file *path*.

    ``None`` off Windows, when there is no file at *path*, and on a volume
    that keeps no access lists. ``PermissionError`` when the list cannot be
    read, whatever the reason: the caller cannot tell then what a new file
    would have to carry.
    """
    if sys.platform != "win32":
        return None
    from artzain import _access_list_windows

    return _access_list_windows.access_list(path)


def create_with(path: _Path, kept: AccessList) -> int:
    """Create the file *path*, which must not exist, with the list *kept*
    from the start, and return a descriptor open for writing bytes.

    The list is given as it was read: the new file has those entries and no
    others. The errors are ``os.open``'s for a new file: ``FileExistsError``
    for a name that is taken, ``PermissionError`` for a folder that takes no
    new file. ``PermissionError`` too when *kept* would not let this account
    move the new file or remove it: it is not left behind for the key to go
    in, and no file is made.
    """
    if sys.platform != "win32":
        raise NotImplementedError("a file is made with an access list on Windows only")
    from artzain import _access_list_windows

    return _access_list_windows.create_with(path, kept)
