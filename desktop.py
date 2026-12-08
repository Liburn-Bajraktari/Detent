"""
desktop.py — Desktop window and system tray for Detent.

Uses pywebview (WebKit2GTK on Linux, edgechromium/WebView2 on Windows) for the
frameless dashboard window, and pystray for the system tray icon.

Designed to be imported by server.py; has no imports from server.py to avoid
circular dependencies — all server-side callbacks are passed as parameters.
"""
from __future__ import annotations

import logging
import os
import sys
import threading
import time
import urllib.parse
import webbrowser
from typing import Callable

logger = logging.getLogger(__name__)

# Module-level window reference so /api/wakeup can bring it forward.
_active_window = None
_active_tray = None
_window_title = ""


def _windows_hwnd(title: str) -> int:
    """The desktop window's handle, found by its title (pywebview's own lives on its UI thread)."""
    import ctypes
    from ctypes import wintypes
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    user32.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
    user32.FindWindowW.restype = wintypes.HWND
    return user32.FindWindowW(None, title) or 0


def wakeup() -> None:
    """Show, restore and focus the window (called by the /api/wakeup HTTP endpoint)."""
    if _active_window is None:
        return
    try:
        _active_window.show()
        _active_window.restore()            # out of the taskbar too, not only out of the tray
    except Exception as exc:
        logger.debug("wakeup show: %s", exc)
    if _active_tray is not None:
        _active_tray.set_visible(True)


def remove_tray() -> None:
    """Windows: take the tray icon away before a forced exit (os._exit). The
    notification area keeps a dead process's icon until the mouse passes over it."""
    if sys.platform.startswith("win") and _active_tray is not None:
        _active_tray.stop()                 # its own thread removes the icon as it ends
    if sys.platform.startswith("win"):
        try:
            import ctypes
            from ctypes import wintypes
            user32 = ctypes.WinDLL("user32", use_last_error=True)
            user32.SetForegroundWindow.argtypes = [wintypes.HWND]   # a handle, not a C int (64-bit)
            hwnd = _windows_hwnd(_window_title)
            if hwnd:
                user32.SetForegroundWindow(hwnd)   # allowed: the second instance passed it on
        except (OSError, AttributeError) as exc:
            logger.debug("wakeup focus: %s", exc)


def _set_windows_icon(title: str, icon_path: str) -> None:
    """The window's and taskbar's icon: pywebview's icon= reaches only GTK and Qt,
    so a Windows window showed Python's."""
    import ctypes
    from ctypes import wintypes
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    user32.LoadImageW.argtypes = [wintypes.HINSTANCE, wintypes.LPCWSTR, wintypes.UINT, ctypes.c_int, ctypes.c_int,
                                  wintypes.UINT]
    user32.LoadImageW.restype = wintypes.HANDLE
    user32.SendMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    hwnd = _windows_hwnd(title)
    if not hwnd:
        return
    for which, size in ((1, 32), (0, 16)):              # ICON_BIG (taskbar, Alt+Tab), ICON_SMALL (title)
        icon = user32.LoadImageW(None, icon_path, 1, size, size, 0x10)   # IMAGE_ICON, LR_LOADFROMFILE
        if icon:
            user32.SendMessageW(hwnd, 0x80, which, icon)                # WM_SETICON


# ─── Window API (exposed to JS as window.pywebview.api.*) ──────────────────────

def _web_url(url) -> bool:
    if not isinstance(url, str) or not url or len(url) > 4096 or url[0] == "-":
        return False
    if any(ord(c) < 33 or ord(c) == 127 for c in url) or "\\" in url:
        return False
    p = urllib.parse.urlsplit(url)
    return p.scheme in ("http", "https") and bool(p.hostname)


class DesktopApi:
    """
    Methods on this class are exposed to JS via window.pywebview.api.*.

    pywebview wraps every public method in a Promise on the JS side, so all
    methods can be called with .then() even if they return a plain value.
    """

    def __init__(self, local_ip: str, quit_fn: Callable[[], None], port: int = 8888) -> None:
        self._port = port
        self._local_ip = local_ip
        self._quit_fn = quit_fn
        self._minimize_to_tray = True
        self._window = None         # bound after create_window()
        self._tray: TrayManager | None = None

    def _bind(self, window, tray: TrayManager) -> None:
        """Called after window and tray are created."""
        self._window = window
        self._tray = tray

    # ── JS-callable methods ────────────────────────────────────────────────────

    def minimize(self) -> None:
        if self._window:
            self._window.minimize()

    def maximize(self) -> None:
        """Toggle fullscreen (matches existing HTML button behaviour)."""
        if self._window:
            self._window.toggle_fullscreen()

    def close(self) -> None:
        """
        Called when the user presses the custom close button in the HTML.
        Either hides to tray or fully quits, depending on the user's setting.
        """
        if self._minimize_to_tray and self._window:
            self._window.hide()
            if self._tray:
                self._tray.set_visible(False)
        else:
            self._quit_fn()

    def set_minimize_to_tray(self, val: bool) -> None:
        self._minimize_to_tray = val

    def get_local_ip(self) -> str:
        return self._local_ip

    def _from_dashboard(self) -> bool:
        """The window still shows this server's page (a page it was navigated
        to must not reach the bridge's methods)."""
        try:
            url = self._window.get_current_url() if self._window else None
        except Exception:                       # pywebview raises its own errors while loading
            return False
        if not isinstance(url, str):
            return False
        p = urllib.parse.urlsplit(url)
        try:
            port = p.port
        except ValueError:
            return False
        return p.scheme == "http" and p.hostname in ("127.0.0.1", "localhost") and port == self._port

    def open_url(self, url: str) -> None:
        """Open a web link in the system default browser: http(s) only (audit #14).
        A file:, javascript:, UNC path or program name would be run by the OS."""
        if not (_web_url(url) and self._from_dashboard()):
            logger.warning("open_url refused: %r", url if isinstance(url, str) else type(url).__name__)
            return
        try:
            webbrowser.open(url)
        except Exception as exc:
            logger.warning("open_url failed for '%s': %s", url, exc)

    def start_drag(self) -> None:
        """
        No-op stub kept for HTML API compatibility.
        pywebview handles window dragging natively via easy_drag=True, which we 
        monkey-patch in launch_desktop to restrict to the titlebar.
        """
        pass


# ─── System tray ──────────────────────────────────────────────────────────────

class TrayManager:
    """pystray-based system tray icon with show/hide/quit menu."""

    def __init__(
        self,
        icon_path: str,
        local_ip: str,
        show_fn: Callable[[], None],
        hide_fn: Callable[[], None],
        quit_fn: Callable[[], None],
        open_browser_fn: Callable[[], None] | None = None,
    ) -> None:
        self._open_browser = open_browser_fn
        self._icon_path = icon_path
        self._local_ip = local_ip
        self._show = show_fn
        self._hide = hide_fn
        self._quit = quit_fn
        self._visible = True
        self._icon = None

    def _refresh_menu(self) -> None:
        """pystray draws a callable label once: redraw it, or the menu kept
        saying "Hide Dashboard" with the window already in the tray."""
        if self._icon is None:
            return
        try:
            self._icon.update_menu()
        except Exception as exc:            # a backend without dynamic menus
            logger.debug("Tray menu update: %s", exc)

    def set_visible(self, visible: bool) -> None:
        """Update internal state when window is hidden/shown programmatically."""
        self._visible = visible
        self._refresh_menu()

    def show_window(self) -> None:
        self._show()
        self._visible = True
        self._refresh_menu()

    def _toggle(self) -> None:
        if self._visible:
            self._hide()
            self._visible = False
        else:
            self._show()
            self._visible = True
        self._refresh_menu()

    def _make_icon_image(self):
        from PIL import Image
        if os.path.exists(self._icon_path):
            try:
                return Image.open(self._icon_path).convert("RGBA")
            except Exception:
                pass
        # Fallback: accent-colour square
        return Image.new("RGBA", (64, 64), (14, 165, 233, 255))

    def _build_menu(self):
        import pystray

        def _toggle_label(item) -> str:
            return "Hide Dashboard" if self._visible else "Show Dashboard"

        return pystray.Menu(
            # default: what a left click on the icon does (Windows)
            pystray.MenuItem(_toggle_label, lambda: self._toggle(), default=True),
            *([pystray.MenuItem("Open in browser", lambda: self._open_browser())] if self._open_browser else []),
            pystray.MenuItem(f"IP: {self._local_ip}", None, enabled=False),
            pystray.MenuItem("Quit", lambda: self._quit()),
        )

    def start(self) -> None:
        import pystray
        self._icon = pystray.Icon(
            "touch-dashboard",
            self._make_icon_image(),
            "Detent",
            self._build_menu(),
        )
        self._icon.run_detached()

    def stop(self) -> None:
        if self._icon is not None:
            try:
                self._icon.stop()
            except Exception as exc:
                logger.debug("Tray stop: %s", exc)
            self._icon = None


# ─── Windows helpers ───────────────────────────────────────────────────────────

def configure_windows_app_identity(app_user_model_id: str) -> None:
    if not sys.platform.startswith("win"):
        return
    try:
        import ctypes
        windll = getattr(ctypes, "windll")
        windll.shell32.SetCurrentProcessExplicitAppUserModelID(app_user_model_id)
    except Exception as exc:
        logger.debug("AppUserModelID: %s", exc)





# ─── Single-instance guard ─────────────────────────────────────────────────────

_lock_file_handle = None


def _acquire_linux_lock(data_dir: str, port: int) -> bool:
    """
    Try to acquire the single-instance lockfile on Linux.
    Returns True if this process is the first instance.
    """
    global _lock_file_handle
    import fcntl
    lock_path = os.path.join(data_dir, f"server_{port}.lock")
    handle = None
    try:
        # "a+", not "w": opening must not empty the running instance's pid
        # before the lock says whether there is one (H5).
        handle = open(lock_path, "a+")
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        handle.seek(0)
        handle.truncate()
        handle.write(str(os.getpid()))
        handle.flush()
        _lock_file_handle = handle
        return True
    except OSError:
        if handle is not None:
            handle.close()
        return False


def _pid_file(data_dir: str, port: int) -> str:
    return os.path.join(data_dir, f"instance_{port}.pid")


def _write_pid(data_dir: str, port: int) -> None:
    """The running instance's pid, 0600: a second instance hands focus to it only."""
    import security
    try:
        security.write_private(_pid_file(data_dir, port), str(os.getpid()))
    except OSError as exc:
        logger.debug("pid file: %s", exc)


def _allow_foreground(pid: int) -> None:
    try:
        import ctypes
        ctypes.windll.user32.AllowSetForegroundWindow(int(pid))
    except (OSError, AttributeError, ValueError):
        pass


def _windows_single_instance(port: int, data_dir: str, kernel32=None, wake=None) -> bool:
    """True when this is the first instance in this logon session.

    The Local namespace, not Global: Global is shared with every user on the PC, who could
    make the name first and keep the app from starting (audit #6). Only
    ERROR_ALREADY_EXISTS means our own app runs; ERROR_ACCESS_DENIED is someone
    else's object, not an instance to wake (and send the control token to).
    """
    import ctypes
    ERROR_ALREADY_EXISTS = 183
    if kernel32 is None:
        # use_last_error: ctypes may run other calls between CreateMutexW
        # and a plain GetLastError, which then reads their error instead.
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateMutexW.restype = ctypes.c_void_p
    wake = wake or _wake_existing_instance
    global _mutex_handle
    _mutex_handle = kernel32.CreateMutexW(None, False, f"Local\\TouchDashboard_Mutex_{port}")
    last_err = ctypes.get_last_error()
    if last_err == ERROR_ALREADY_EXISTS and _mutex_handle:
        wake(port, data_dir)
        return False
    if not _mutex_handle:
        logger.warning("Single-instance mutex unavailable (error %d); starting anyway", last_err)
    return True


_mutex_handle = None


def _wake_existing_instance(port: int, data_dir: str) -> None:
    """Ask an already-running instance to show its window via HTTP.

    /api/wakeup takes the running instance's local control token, which it
    writes to data_dir at startup (it may not have written it yet: retry).
    """
    import urllib.request
    import security
    if sys.platform.startswith("win"):
        # This process was just started by the user, so it may bring a window
        # to the front; the running one may not until it is handed that right:
        # handed to that process only (its 0600 pid file), never ASFW_ANY (audit #6).
        try:
            with open(_pid_file(data_dir, port), encoding="utf-8") as f:
                _allow_foreground(int(f.read().strip()))
        except (OSError, ValueError):
            pass
    # urllib takes a system proxy (Windows' registry, http_proxy on Linux) and
    # sends 127.0.0.1 through it, token and all: go straight to this PC (H5).
    open_url = urllib.request.build_opener(urllib.request.ProxyHandler({})).open
    for _ in range(10):
        try:
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/wakeup", data=b"{}", method="POST",
                headers={"Content-Type": "application/json",
                         "Authorization": f"Bearer {security.read_local_token(data_dir)}"},
            )
            open_url(req, timeout=0.5)
            return
        except Exception:
            time.sleep(0.5)


# ─── Main entry point ──────────────────────────────────────────────────────────

def launch_desktop(
    host: str,
    port: int,
    icon_path: str,
    data_dir: str,
    run_server_fn: Callable,
    stop_server_fn: Callable,
    wait_server_fn: Callable[[int, float], bool],
    get_ip_fn: Callable[[], str],
    admin_url_fn: Callable[[], str] | None = None,
    app_user_model_id: str = "TouchDashboard.TouchDashboard",
    background_color: str = "#000000",
) -> None:
    """
    Start the pywebview desktop window + pystray tray icon.
    Blocks the calling thread until the window is destroyed.

    Parameters
    ----------
    host / port          : uvicorn bind address
    icon_path            : absolute path to .ico / .png icon file
    data_dir             : user data directory (used for lockfile + storage)
    run_server_fn        : function(host, port) that starts uvicorn (blocking)
    stop_server_fn       : function() that signals uvicorn to exit
    wait_server_fn       : function(port, timeout) -> bool
    get_ip_fn            : function() -> LAN IP string
    admin_url_fn         : function() -> a one-time loopback link that makes the
                           browser opening it the PC's own user (admin cookie)
    app_user_model_id    : Windows AUMID for taskbar grouping
    background_color     : window fill shown before the page paints (the theme's ground)
    """
    import webview

    global _active_window

    # ── Windows: single-instance via named mutex ───────────────────────────────
    if sys.platform.startswith("win"):
        try:
            first = _windows_single_instance(port, data_dir)
        except OSError as exc:
            logger.warning("Single-instance mutex failed: %s; starting anyway", exc)
            first = True
        if not first:
            os._exit(0)
        _write_pid(data_dir, port)

    # ── Linux: single-instance via lockfile ────────────────────────────────────
    elif sys.platform.startswith("linux"):
        # Force X11 backend for GTK on Linux to prevent WebKit2GTK Wayland crashes (Error 71)
        # when using frameless windows with easy_drag
        os.environ["GDK_BACKEND"] = "x11"
        # Fix NVIDIA + XWayland GBM buffer allocation crash and compositor CPU bottleneck
        os.environ["WEBKIT_DISABLE_COMPOSITING_MODE"] = "1"
        os.environ["WEBKIT_DISABLE_DMABUF_RENDERER"] = "1"
        if not _acquire_linux_lock(data_dir, port):
            _wake_existing_instance(port, data_dir)
            os._exit(0)

    configure_windows_app_identity(app_user_model_id)

    # ── Pre-import PyGObject on Linux to prevent import race conditions ────────
    # mouse_battery.py imports GLib in a background thread, while pystray imports
    # Gtk in the main thread. If they happen concurrently, PyGObject crashes.
    if sys.platform.startswith("linux"):
        import pystray  # noqa: F401

    # ── Start FastAPI server, then open window ─────────────────────────────────
    srv_thread = threading.Thread(
        target=run_server_fn,
        kwargs={"host": host, "port": port},
        daemon=True,
        name="fastapi",
    )
    srv_thread.start()
    if not wait_server_fn(port, 10.0):
        logger.error(
            "FastAPI did not start on port %d; window may show blank page.", port
        )

    local_ip = get_ip_fn()

    # ── Quit callback (idempotent via threading.Event) ─────────────────────────
    _quit_called = threading.Event()

    def _do_quit() -> None:
        if _quit_called.is_set():
            return
        _quit_called.set()
        stop_server_fn()
        try:
            if window is not None:
                window.destroy()
        except Exception:
            pass
        import os, threading
        threading.Timer(1.0, lambda: os._exit(0)).start()

    # ── Build API and window ───────────────────────────────────────────────────
    api = DesktopApi(local_ip=local_ip, quit_fn=_do_quit, port=port)

    # Windows: pywebview's easy_drag on Edge Chromium listens on the whole page,
    # so dragging a fader or a slider with the mouse moved the window. The
    # title bar's strip (.titlebar-drag) drags it instead; its buttons are
    # siblings, not inside it, so they never start a drag. Linux drags through
    # GTK, patched to the title bar below.
    on_windows = sys.platform.startswith("win")
    if on_windows:
        webview.settings["DRAG_REGION_SELECTOR"] = ".titlebar-drag"
        webview.settings["DRAG_REGION_DIRECT_TARGET_ONLY"] = True

    global _window_title, _active_tray
    _window_title = f"Detent \u2014 {local_ip}"
    window = webview.create_window(
        title=_window_title,
        url=admin_url_fn() if admin_url_fn else f"http://127.0.0.1:{port}",
        js_api=api,
        width=1280,
        height=800,
        frameless=True,
        transparent=False,
        easy_drag=not on_windows,
        background_color=background_color,
    )
    assert window is not None
    _active_window = window
    if on_windows:
        window.events.shown += lambda: _set_windows_icon(_window_title, icon_path)

    # ── System tray ────────────────────────────────────────────────────────────
    tray = TrayManager(
        icon_path=icon_path,
        local_ip=local_ip,
        show_fn=window.show,
        hide_fn=window.hide,
        quit_fn=_do_quit,
        open_browser_fn=(lambda: webbrowser.open(admin_url_fn())) if admin_url_fn else None,
    )
    api._bind(window=window, tray=tray)
    _active_tray = tray
    tray.start()

    # ── Start WebKit2GTK / WebView2 main loop (blocks until all windows gone) ──
    # Force GTK backend on Linux — pywebview auto-selects Qt on KDE which would
    # bring back Chromium via QWebEngineView, defeating the whole point.
    gui: str | None = "gtk" if sys.platform.startswith("linux") else None
    
    # Monkey-patch GTK's easy_drag to use native window manager move drag
    # (begin_move_drag) restricted to the top titlebar. This allows dragging across
    # multi-monitor setups with different vertical offsets without KWin/XWayland
    # clamping to _NET_WORKAREA, prevents pointer escape freezes, and leaves
    # titlebar buttons fully interactive.
    if sys.platform.startswith("linux"):
        try:
            import webview.platforms.gtk as gtk_module
            from gi.repository import Gdk

            def patched_on_mouse_press(self, _, event):
                if event.button != 1:
                    return False

                win_width, win_height = self.window.get_size()

                # Dynamic rem calculation matching CSS clamp(12px, min(1.5vw, 2.2vh), 22px)
                vw = win_width * 0.015
                vh = win_height * 0.022
                rem = max(12.0, min(min(vw, vh), 22.0))
                titlebar_height = 3.5 * rem

                # Ignore clicks below titlebar
                if event.y > titlebar_height:
                    return False

                # Let clicks on interactive buttons pass through to WebKit:
                # - Left menu button: ~3.5rem (padding + button width) + safety margin
                # - Right window controls (min, max, close): ~8.9rem + safety margin
                left_btn_end = (1.0 + 2.5) * rem + 10
                right_btns_start = win_width - ((1.0 + 3 * 2.5 + 2 * 0.2) * rem + 15)
                if event.x < left_btn_end or event.x > right_btns_start:
                    return False

                # Double click toggles maximize
                if getattr(event, "type", None) == getattr(Gdk.EventType, "_2BUTTON_PRESS", 5):
                    if self.window.is_maximized():
                        self.window.unmaximize()
                    else:
                        self.window.maximize()
                    return True

                # Native window manager move drag: handled directly by KWin/Wayland.
                # Bypasses programmatic workarea clamping and captures cursor globally.
                self.move_progress = False
                self.window.begin_move_drag(
                    event.button,
                    int(event.x_root),
                    int(event.y_root),
                    event.time,
                )
                return True

            gtk_module.BrowserView.on_mouse_press = patched_on_mouse_press  # type: ignore[assignment]
            gtk_module.BrowserView.on_mouse_move = lambda self, _, event: None  # type: ignore[assignment]
        except Exception as exc:
            logger.warning("Could not monkey-patch GTK easy_drag: %s", exc)

    webview.start(gui=gui, private_mode=False, storage_path=data_dir, icon=icon_path)  # type: ignore[arg-type]

    # ── Cleanup after GTK loop exits ───────────────────────────────────────────
    _active_window = None
    tray.stop()
    stop_server_fn()  # idempotent — safe to call again
