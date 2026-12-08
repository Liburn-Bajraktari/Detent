"""Windows-only paths checked without Windows: the session lock's struct, the
Discord pipe, the launchers. (WoW's window: test_wow_screen_win.py.)"""
import ctypes
import socket
import struct
import sys
import threading
import time
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest

import discord_ipc
import lock_monitor


# ── the session lock ─────────────────────────────────────────────────────────

def test_the_session_struct_is_laid_out_as_windows_hands_it_back():
    # WTSINFOEXW: a DWORD, then a union holding LARGE_INTEGERs (8-aligned)
    info, level1 = lock_monitor.WTSINFOEX, lock_monitor.WTSINFOEX_LEVEL1
    assert info.Data.offset == 8
    assert (level1.SessionId.offset, level1.SessionState.offset, level1.SessionFlags.offset) == (0, 4, 8)
    assert level1.LogonTime.offset == 160 and ctypes.sizeof(info) == 232
    assert ctypes.alignment(info) == 8


def test_locked_is_flags_zero_and_session_one_is_not_locked():
    # Up to v0.16.4 the session's id (1 on a desktop) was read as the flags
    # against a reversed constant: always "locked".
    raw = bytearray(ctypes.sizeof(lock_monitor.WTSINFOEX))
    struct.pack_into("<I", raw, 0, 1)                       # level 1
    struct.pack_into("<IiI", raw, 8, 1, 0, 1)               # session 1, active, unlocked
    info = lock_monitor.WTSINFOEX.from_buffer_copy(raw)
    assert info.Data.SessionId == 1 and not lock_monitor.session_locked(info.Data.SessionFlags)
    struct.pack_into("<i", raw, 16, 0)                      # locked
    assert lock_monitor.session_locked(lock_monitor.WTSINFOEX.from_buffer_copy(raw).Data.SessionFlags)
    assert not lock_monitor.session_locked(-1)              # unknown


# ── the Discord pipe ─────────────────────────────────────────────────────────

class Pipe:
    """A named pipe: bytes Discord wrote, read only as far as they go."""

    def __init__(self):
        self.data = bytearray()
        self.written = bytearray()
        self.broken = False
        self.lock = threading.Lock()

    def feed(self, opcode, payload: bytes):
        with self.lock:
            self.data += struct.pack("<II", opcode, len(payload)) + payload

    def read(self, n):
        with self.lock:
            assert self.data, "a read on an empty pipe would block"
            out, self.data = bytes(self.data[:n]), self.data[n:]
            return out

    def write(self, data):
        self.written += data

    def flush(self):
        pass


def ipc(pipe, monkeypatch):
    client = discord_ipc.DiscordIPC("id", "secret")
    client._win_pipe = pipe
    monkeypatch.setattr(discord_ipc.sys, "platform", "win32")
    monkeypatch.setattr(discord_ipc.DiscordIPC, "_pipe_waiting",
                        staticmethod(lambda p: None if p.broken else len(p.data)))
    return client


def test_a_quiet_pipe_times_out_instead_of_holding_every_write(monkeypatch):
    pipe = Pipe()
    client = ipc(pipe, monkeypatch)
    client._timeout = 0.2
    t = time.monotonic()
    assert client.recv() == {}                              # as a socket's timeout reads
    assert 0.15 < time.monotonic() - t < 1.0
    client.send(1, {"cmd": "SET_VOICE_SETTINGS"})           # nothing waits on a read
    assert b"SET_VOICE_SETTINGS" in pipe.written


def test_a_message_is_read_once_it_is_there_and_a_broken_pipe_ends_it(monkeypatch):
    pipe = Pipe()
    client = ipc(pipe, monkeypatch)
    client._timeout = 2.0
    threading.Timer(0.1, pipe.feed, args=(1, b'{"evt": "SPEAKING_START"}')).start()
    assert client.recv() == {"evt": "SPEAKING_START"}
    pipe.broken = True
    assert client.recv() is None                            # Discord went away: reconnect


def test_a_message_cut_off_halfway_is_a_broken_connection_not_a_timeout(monkeypatch):
    pipe = Pipe()
    client = ipc(pipe, monkeypatch)
    client._timeout = 0.2
    pipe.data += struct.pack("<II", 1, 40) + b'{"evt": '  # the rest never comes
    assert client.recv() is None


# ── launchers ────────────────────────────────────────────────────────────────

def test_the_browser_key_opens_the_default_browser_itself():
    import server
    firefox = r"C:\Program Files\Mozilla Firefox\firefox.exe"
    with patch("server.sys") as mock_sys, patch("server._popen") as popen, \
            patch("server._windows_default_browser", return_value=firefox):
        mock_sys.platform = "win32"
        server._launch_browser()
    popen.assert_called_once_with([firefox])                # not "http://", an address of nothing
    with patch("server.sys") as mock_sys, patch("server._popen") as popen, \
            patch("server._windows_default_browser", return_value=None):
        mock_sys.platform = "win32"
        server._launch_browser()
    popen.assert_called_once_with(["cmd.exe", "/c", "start", "", "msedge"])


def test_task_manager_goes_through_the_shell():
    import server
    with patch("server.sys") as mock_sys, patch("server.os.startfile", create=True) as start:
        mock_sys.platform = "win32"
        server._launch_task_manager()
    start.assert_called_once_with("taskmgr.exe")            # CreateProcess refuses it with 740


def test_console_programs_start_without_a_console_window(monkeypatch):
    import server
    seen = {}
    monkeypatch.setattr(server.sys, "platform", "win32")
    monkeypatch.setattr(server.subprocess, "CREATE_NO_WINDOW", 0x08000000, raising=False)
    monkeypatch.setattr(server.subprocess, "Popen", lambda cmd, **kw: seen.update(kw))
    server._popen(["wt.exe"])
    assert seen["creationflags"] == 0x08000000 and "start_new_session" not in seen


# ── start with Windows ───────────────────────────────────────────────────────

def test_start_with_windows_is_the_run_value_install_ps1_writes(monkeypatch, tmp_path):
    import types
    import server
    run = {}

    class Key:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    reg = types.ModuleType("winreg")
    reg.HKEY_CURRENT_USER, reg.KEY_QUERY_VALUE, reg.KEY_SET_VALUE, reg.REG_SZ = 1, 1, 2, 1
    reg.OpenKey = lambda root, path, res, access: Key()
    reg.SetValueEx = lambda key, name, res, kind, value: run.__setitem__(name, value)

    def delete(key, name):
        if name not in run:
            raise FileNotFoundError(name)
        del run[name]

    def query(key, name):
        if name not in run:
            raise FileNotFoundError(name)
        return run[name], 1
    reg.DeleteValue, reg.QueryValueEx = delete, query
    monkeypatch.setitem(sys.modules, "winreg", reg)
    monkeypatch.setattr(server, "get_os_target", lambda: "windows")
    monkeypatch.setattr(server, "BASE_DIR", str(tmp_path))
    (tmp_path / "TouchDashboard.vbs").write_text("")
    assert server._autostart() is False
    assert server._autostart(True) is True
    assert run == {"TouchDashboard": f'wscript.exe "{tmp_path / "TouchDashboard.vbs"}"'}   # install.ps1's launcher
    assert server._autostart(False) is False and run == {}
    assert server._autostart(False) is False                  # already off
    monkeypatch.setattr(server, "get_os_target", lambda: "linux")
    assert server._autostart() is None


# ── Audit #6 / H5: the single-instance guard ──────────────────────────────────

import os

import desktop
import security


class _Kernel32:
    def __init__(self, err, handle=1):
        self.err, self.handle, self.names = err, handle, []

    def CreateMutexW(self, attrs, owner, name):
        self.names.append(name)
        _Kernel32.last = self.err
        return self.handle


def test_the_mutex_is_per_session_and_only_already_exists_means_running(tmp_path, monkeypatch):
    monkeypatch.setattr(ctypes, "get_last_error", lambda: _Kernel32.last, raising=False)
    woken = []
    wake = lambda port, data_dir: woken.append(port)
    k = _Kernel32(183)                                         # ERROR_ALREADY_EXISTS
    assert desktop._windows_single_instance(8888, str(tmp_path), kernel32=k, wake=wake) is False
    assert k.names == ["Local\\TouchDashboard_Mutex_8888"] and woken == [8888]
    woken.clear()
    # Access denied: someone else's object of that name; not our running app.
    assert desktop._windows_single_instance(8888, str(tmp_path), kernel32=_Kernel32(5, handle=0), wake=wake) is True
    assert woken == []
    assert desktop._windows_single_instance(8888, str(tmp_path), kernel32=_Kernel32(0), wake=wake) is True


def test_the_installer_waits_for_the_same_mutex():
    iss = (Path(__file__).resolve().parent.parent / "packaging" / "windows" / "Detent.iss").read_text(encoding="utf-8")
    assert "'Local\\TouchDashboard_Mutex_8888'" in iss and "Global\\TouchDashboard_Mutex" not in iss


def test_waking_the_running_app_skips_proxies_and_grants_focus_only_to_it(tmp_path, monkeypatch):
    security.write_private(os.path.join(str(tmp_path), security.LOCAL_TOKEN_FILE), "tok")
    security.write_private(os.path.join(str(tmp_path), "instance_8888.pid"), "4321")
    handlers, granted, sent = [], [], []

    class Opener:
        def open(self, req, timeout):
            sent.append(req)

    import urllib.request
    monkeypatch.setattr(urllib.request, "build_opener", lambda *h: handlers.extend(h) or Opener())
    monkeypatch.setattr(desktop, "_allow_foreground", lambda pid: granted.append(pid))
    for platform in ("linux", "win32"):
        handlers.clear()
        monkeypatch.setattr(desktop.sys, "platform", platform)
        desktop._wake_existing_instance(8888, str(tmp_path))
        assert any(isinstance(h, urllib.request.ProxyHandler) and h.proxies == {} for h in handlers), platform
    assert granted == [4321]                                   # never ASFW_ANY (-1)
    assert sent[-1].headers["Authorization"] == "Bearer tok"


def test_a_second_instance_does_not_truncate_the_lockfile(tmp_path):
    if not sys.platform.startswith("linux"):
        return
    import fcntl
    path = tmp_path / "server_8888.lock"
    held = open(path, "a+")
    fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
    held.write("999")
    held.flush()
    try:
        assert desktop._acquire_linux_lock(str(tmp_path), 8888) is False
        assert path.read_text() == "999"
    finally:
        held.close()


# ── The tray's Show / Hide label follows the window ──────────────────────────

class _Icon:
    def __init__(self):
        self.updates = 0

    def update_menu(self):
        self.updates += 1


def test_the_tray_menu_is_redrawn_on_every_visibility_change():
    shown, hidden = [], []
    tray = desktop.TrayManager(icon_path="", local_ip="x", show_fn=lambda: shown.append(1),
                               hide_fn=lambda: hidden.append(1), quit_fn=lambda: None)
    tray._icon = _Icon()
    label = lambda: "Hide Dashboard" if tray._visible else "Show Dashboard"
    tray.set_visible(False)
    assert tray._icon.updates == 1 and label() == "Show Dashboard"
    tray.show_window()
    assert tray._icon.updates == 2 and label() == "Hide Dashboard"
    tray._toggle()
    assert tray._icon.updates == 3 and hidden and label() == "Show Dashboard"
    tray._toggle()
    assert tray._icon.updates == 4 and len(shown) == 2


def test_closing_to_the_tray_tells_the_tray():
    tray = desktop.TrayManager(icon_path="", local_ip="x", show_fn=lambda: None, hide_fn=lambda: None,
                               quit_fn=lambda: None)
    tray._icon = _Icon()

    class Win:
        def hide(self):
            pass
    api = desktop.DesktopApi(local_ip="x", quit_fn=lambda: None)
    api._bind(Win(), tray)
    api.close()
    assert tray._visible is False and tray._icon.updates == 1


# ── H8: the battery file, registry commands and PowerShell ───────────────────

import server  # noqa: E402


def test_the_battery_file_needs_a_temp_folder_and_a_sane_number(tmp_path, monkeypatch):
    monkeypatch.setattr(server, "win_battery", None)
    monkeypatch.setenv("TEMP", "")
    monkeypatch.chdir(tmp_path)
    (tmp_path / "g502_battery.txt").write_text("73")
    assert server._read_batt_windows()["pct"] is None              # never the working folder
    monkeypatch.setenv("TEMP", str(tmp_path))
    assert server._read_batt_windows()["pct"] == 73.0
    for bad in ("nan", "inf", "-5", "250", "7" * 500):
        (tmp_path / "g502_battery.txt").write_text(bad)
        assert server._read_batt_windows()["pct"] is None, bad


def test_registry_commands_give_the_whole_program_path(tmp_path):
    exe = tmp_path / "Program Files" / "App" / "app.exe"
    exe.parent.mkdir(parents=True)
    exe.write_bytes(b"MZ")
    assert server._registry_exe(f'"{exe}" --url -- "%1"') == str(exe)
    assert server._registry_exe(f"{exe} -osint -url %1") == str(exe)          # unquoted, with spaces
    assert server._registry_exe("app.exe %1") is None                         # not a full path
    assert server._registry_exe(f'"{tmp_path}/missing.exe"') is None
    assert server._registry_exe("") is None


def test_powershell_is_named_by_its_full_path(monkeypatch):
    import macro_system
    monkeypatch.setenv("SystemRoot", r"C:\Windows")
    assert macro_system.powershell_exe().lower() == r"c:\windows\system32\windowspowershell\v1.0\powershell.exe"
    monkeypatch.setattr(server, "FROZEN", False)
    monkeypatch.setattr(server, "get_os_target", lambda: "windows")
    assert server._installer_argv("x.ps1")[0] == macro_system.powershell_exe()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the session bus")
def test_only_screen_lockers_may_say_the_screen_locked():
    """H6: with no sender any program on the session bus could lock or unlock the tablets."""
    calls = []

    class Bus:
        def add_signal_receiver(self, **kw):
            calls.append(kw)

    mon = lock_monitor.LinuxLockMonitor.__new__(lock_monitor.LinuxLockMonitor)
    mon._session_bus = Bus()
    mon._subscribe_screensaver()
    assert calls and all(c["bus_name"] in lock_monitor.SCREENSAVER_SENDERS for c in calls)
    assert "org.freedesktop.ScreenSaver" in {c["bus_name"] for c in calls}
