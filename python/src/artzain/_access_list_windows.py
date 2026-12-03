"""The Windows calls behind :mod:`artzain._access_list`.

Imported only when a file's access list is read or a file is made with one:
loading ``ctypes`` takes tens of milliseconds, which a program that only
reads its key should not pay. Off Windows the module is empty.
"""

from __future__ import annotations

import errno
import os
import sys
from typing import Optional, Tuple, Union

from artzain._access_list import AccessList

_Path = Union[str, "os.PathLike[str]"]


def _unreadable(path: _Path, what: str, code: int) -> PermissionError:
    return PermissionError(
        errno.EACCES, f"the access list of {os.fspath(path)} cannot be read ({what}: Windows error {code})"
    )


if sys.platform == "win32":
    import ctypes
    import msvcrt
    from ctypes import wintypes

    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    _SE_FILE_OBJECT = 1
    _DACL_SECURITY_INFORMATION = 0x00000004
    _SE_DACL_PROTECTED = 0x1000          # the list does not follow the folder's
    _ACL_SIZE_INFORMATION_CLASS = 2
    _FILE_DISPOSITION_INFO_CLASS = 4
    _FILE_PERSISTENT_ACLS = 0x00000008
    _ERROR_FILE_NOT_FOUND = 2
    _ERROR_PATH_NOT_FOUND = 3
    _GENERIC_WRITE = 0x40000000
    _DELETE = 0x00010000
    _SYNCHRONIZE = 0x00100000
    _FILE_READ_ATTRIBUTES = 0x00000080
    _FILE_SHARE_READ = 0x00000001
    _FILE_SHARE_WRITE = 0x00000002
    _FILE_SHARE_DELETE = 0x00000004
    _CREATE_NEW = 1
    _OPEN_EXISTING = 3
    _FILE_ATTRIBUTE_NORMAL = 0x00000080
    _INVALID_HANDLE = wintypes.HANDLE(-1).value
    _SHARED = _FILE_SHARE_READ | _FILE_SHARE_WRITE | _FILE_SHARE_DELETE

    class _SecurityAttributes(ctypes.Structure):
        _fields_ = [
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", ctypes.c_void_p),
            ("bInheritHandle", wintypes.BOOL),
        ]

    class _AclSizeInformation(ctypes.Structure):
        _fields_ = [
            ("AceCount", wintypes.DWORD),
            ("AclBytesInUse", wintypes.DWORD),
            ("AclBytesFree", wintypes.DWORD),
        ]

    class _AceHeader(ctypes.Structure):
        _fields_ = [
            ("AceType", ctypes.c_ubyte),
            ("AceFlags", ctypes.c_ubyte),
            ("AceSize", wintypes.WORD),
        ]

    class _FileDispositionInfo(ctypes.Structure):
        _fields_ = [("DeleteFile", ctypes.c_ubyte)]

    _advapi32.GetNamedSecurityInfoW.argtypes = [
        wintypes.LPCWSTR, ctypes.c_int, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
    ]
    _advapi32.GetNamedSecurityInfoW.restype = wintypes.DWORD
    _advapi32.GetSecurityDescriptorControl.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(wintypes.WORD), ctypes.POINTER(wintypes.DWORD),
    ]
    _advapi32.GetSecurityDescriptorControl.restype = wintypes.BOOL
    _advapi32.GetSecurityDescriptorLength.argtypes = [ctypes.c_void_p]
    _advapi32.GetSecurityDescriptorLength.restype = wintypes.DWORD
    _advapi32.GetAclInformation.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.c_int]
    _advapi32.GetAclInformation.restype = wintypes.BOOL
    _advapi32.GetAce.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)]
    _advapi32.GetAce.restype = wintypes.BOOL
    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p
    _kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    ]
    _kernel32.CreateFileW.restype = wintypes.HANDLE
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL
    _kernel32.SetFileInformationByHandle.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
    ]
    _kernel32.SetFileInformationByHandle.restype = wintypes.BOOL
    _kernel32.GetVolumePathNameW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
    _kernel32.GetVolumePathNameW.restype = wintypes.BOOL
    _kernel32.GetVolumeInformationW.argtypes = [
        wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD), wintypes.LPWSTR, wintypes.DWORD,
    ]
    _kernel32.GetVolumeInformationW.restype = wintypes.BOOL

    def _keeps_access_lists(path: _Path) -> bool:
        """The volume *path* is on keeps an access list for each file. A
        volume that cannot be asked is taken to: reading the list settles it."""
        root = ctypes.create_unicode_buffer(1024)
        if not _kernel32.GetVolumePathNameW(os.path.abspath(os.fspath(path)), root, len(root)):
            return True
        flags = wintypes.DWORD()
        if not _kernel32.GetVolumeInformationW(root.value, None, 0, None, None, ctypes.byref(flags), None, 0):
            return True
        return bool(flags.value & _FILE_PERSISTENT_ACLS)

    def _entries(path: _Path, acl: Optional[int]) -> Optional[Tuple[bytes, ...]]:
        if not acl:
            return None
        size = _AclSizeInformation()
        if not _advapi32.GetAclInformation(acl, ctypes.byref(size), ctypes.sizeof(size), _ACL_SIZE_INFORMATION_CLASS):
            raise _unreadable(path, "its size", ctypes.get_last_error())
        entries = []
        for index in range(size.AceCount):
            entry = ctypes.c_void_p()
            if not _advapi32.GetAce(acl, index, ctypes.byref(entry)) or not entry.value:
                raise _unreadable(path, f"entry {index}", ctypes.get_last_error())
            entries.append(ctypes.string_at(entry.value, _AceHeader.from_address(entry.value).AceSize))
        return tuple(entries)

    def access_list(path: _Path) -> Optional[AccessList]:
        acl, descriptor = ctypes.c_void_p(), ctypes.c_void_p()
        code = _advapi32.GetNamedSecurityInfoW(
            os.fspath(path), _SE_FILE_OBJECT, _DACL_SECURITY_INFORMATION,
            None, None, ctypes.byref(acl), None, ctypes.byref(descriptor),
        )
        if code in (_ERROR_FILE_NOT_FOUND, _ERROR_PATH_NOT_FOUND):
            return None
        if code or not descriptor.value:
            if not _keeps_access_lists(path):
                return None
            raise _unreadable(path, "the list", code)
        try:
            if not _keeps_access_lists(path):
                return None
            control, revision = wintypes.WORD(), wintypes.DWORD()
            if not _advapi32.GetSecurityDescriptorControl(
                descriptor, ctypes.byref(control), ctypes.byref(revision)
            ):
                raise _unreadable(path, "its flags", ctypes.get_last_error())
            return AccessList(
                descriptor=ctypes.string_at(descriptor.value, _advapi32.GetSecurityDescriptorLength(descriptor)),
                entries=_entries(path, acl.value),
                follows_folder=not control.value & _SE_DACL_PROTECTED,
            )
        finally:
            _kernel32.LocalFree(descriptor)

    def _could_move(path: str) -> bool:
        """This account could move the file *path* over another, or remove
        it: what the move asks of it is granted by its list or its folder's."""
        handle = _kernel32.CreateFileW(
            path, _DELETE | _SYNCHRONIZE | _FILE_READ_ATTRIBUTES, _SHARED, None, _OPEN_EXISTING, 0, None,
        )
        if handle is None or handle == _INVALID_HANDLE:
            return False
        _kernel32.CloseHandle(handle)
        return True

    def _remove_through(handle: int) -> None:
        """Remove the file open as *handle*, which was opened to be removed
        through: by its name it may not be removable at all."""
        gone = _FileDispositionInfo(1)
        _kernel32.SetFileInformationByHandle(
            handle, _FILE_DISPOSITION_INFO_CLASS, ctypes.byref(gone), ctypes.sizeof(gone)
        )
        _kernel32.CloseHandle(handle)

    def create_with(path: _Path, kept: AccessList) -> int:
        name = os.fspath(path)
        descriptor = ctypes.create_string_buffer(kept.descriptor, len(kept.descriptor))
        attributes = _SecurityAttributes(
            ctypes.sizeof(_SecurityAttributes), ctypes.cast(descriptor, ctypes.c_void_p), False
        )
        # Opened to be removed through as well as written: the list it is
        # made with may not let this account remove it by name.
        handle = _kernel32.CreateFileW(
            name, _GENERIC_WRITE | _DELETE, _SHARED,
            ctypes.byref(attributes), _CREATE_NEW, _FILE_ATTRIBUTE_NORMAL, None,
        )
        if handle is None or handle == _INVALID_HANDLE:
            raise ctypes.WinError(ctypes.get_last_error())
        if not _could_move(name):
            _remove_through(handle)
            raise PermissionError(
                errno.EACCES, f"the access list of the file {name} replaces would not let it be moved there"
            )
        try:
            return msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY | os.O_NOINHERIT)
        except BaseException:
            _remove_through(handle)
            raise
