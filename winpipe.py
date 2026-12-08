"""
winpipe.py — open a Windows named pipe that only this user's program serves.

\\\\.\\pipe\\ is one namespace for every session and user on the PC, so a
pipe called discord-ipc-0 or sp_remote_control may have been made by someone
else, before Discord or Soundpad started. Python's open() also lets the pipe's
server impersonate us (SECURITY_IMPERSONATION by default). So (audit #5):

  * CreateFileW with SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS: the server
    learns nothing about us and cannot act as us;
  * GetNamedPipeServerProcessId → that process's token user SID must be ours,
    else the handle is closed before a byte is written.

Imports nothing Windows-only at load. The Win32 calls sit behind a small API
object so tests can stand in for it; untested on a real Windows PC.
"""
from __future__ import annotations

import logging
import os
import sys

logger = logging.getLogger(__name__)

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
OPEN_EXISTING = 3
SECURITY_SQOS_PRESENT = 0x00100000
SECURITY_ANONYMOUS = 0x00000000          # SecurityAnonymous << 16
PIPE_FLAGS = SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS


class PipeRefused(OSError):
    """The pipe exists but is not served by this user's program."""


class _Win32:
    """The real calls (ctypes). Every method raises OSError on failure."""

    def __init__(self) -> None:
        import ctypes
        from ctypes import wintypes
        self.ctypes, self.wt = ctypes, wintypes
        self.k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self.adv = ctypes.WinDLL("advapi32", use_last_error=True)
        h = wintypes.HANDLE
        self.k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                         wintypes.DWORD, wintypes.DWORD, h]
        self.k32.CreateFileW.restype = h
        self.k32.GetNamedPipeServerProcessId.argtypes = [h, ctypes.POINTER(wintypes.ULONG)]
        self.k32.GetNamedPipeServerProcessId.restype = wintypes.BOOL
        self.k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        self.k32.OpenProcess.restype = h
        self.k32.GetCurrentProcess.restype = h
        self.k32.CloseHandle.argtypes = [h]
        self.adv.OpenProcessToken.argtypes = [h, wintypes.DWORD, ctypes.POINTER(h)]
        self.adv.OpenProcessToken.restype = wintypes.BOOL
        self.adv.GetTokenInformation.argtypes = [h, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
                                                 ctypes.POINTER(wintypes.DWORD)]
        self.adv.GetTokenInformation.restype = wintypes.BOOL
        self.adv.GetLengthSid.argtypes = [ctypes.c_void_p]
        self.adv.GetLengthSid.restype = wintypes.DWORD

    def _err(self, what: str) -> OSError:
        code = self.ctypes.get_last_error()
        return OSError(code, f"{what} failed", None, code)

    def create_file(self, path: str, flags: int) -> int:
        handle = self.k32.CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, None, OPEN_EXISTING, flags, None)
        if handle in (None, 0, self.wt.HANDLE(-1).value):
            raise self._err("CreateFileW")
        return handle

    def server_pid(self, handle: int) -> int:
        pid = self.wt.ULONG()
        if not self.k32.GetNamedPipeServerProcessId(handle, self.ctypes.byref(pid)):
            raise self._err("GetNamedPipeServerProcessId")
        return pid.value

    def _token_sid(self, process: int) -> bytes:
        ctypes, wt = self.ctypes, self.wt
        token = wt.HANDLE()
        if not self.adv.OpenProcessToken(process, 0x0008, ctypes.byref(token)):     # TOKEN_QUERY
            raise self._err("OpenProcessToken")
        try:
            size = wt.DWORD()
            self.adv.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))      # TokenUser
            buf = ctypes.create_string_buffer(size.value)
            if not self.adv.GetTokenInformation(token, 1, buf, size, ctypes.byref(size)):
                raise self._err("GetTokenInformation")
            sid = ctypes.c_void_p.from_buffer(buf).value                             # TOKEN_USER.User.Sid
            return ctypes.string_at(sid, self.adv.GetLengthSid(sid))
        finally:
            self.k32.CloseHandle(token)

    def process_user_sid(self, pid: int) -> bytes:
        process = self.k32.OpenProcess(0x1000, False, pid)                           # QUERY_LIMITED_INFORMATION
        if not process:
            raise self._err("OpenProcess")
        try:
            return self._token_sid(process)
        finally:
            self.k32.CloseHandle(process)

    def own_user_sid(self) -> bytes:
        return self._token_sid(self.k32.GetCurrentProcess())

    def close(self, handle: int) -> None:
        self.k32.CloseHandle(handle)

    def to_file(self, handle: int):
        import msvcrt
        fd = msvcrt.open_osfhandle(handle, os.O_RDWR | getattr(os, "O_BINARY", 0))
        return os.fdopen(fd, "r+b", buffering=0)


_api = None


def _default_api():
    global _api
    if _api is None:
        _api = _Win32()
    return _api


def open_pipe(path: str, api=None):
    """An unbuffered binary file on the pipe, or OSError (PipeRefused when it is
    not this user's). The caller writes nothing before this returns."""
    if api is None:
        if not sys.platform.startswith("win"):
            raise OSError("named pipes are Windows only")
        api = _default_api()
    handle = api.create_file(path, PIPE_FLAGS)
    try:
        pid = api.server_pid(handle)
        theirs, ours = api.process_user_sid(pid), api.own_user_sid()
        if not theirs or theirs != ours:
            raise PipeRefused(f"{path} is served by another user's process (pid {pid})")
    except OSError:
        api.close(handle)
        raise
    return api.to_file(handle)
