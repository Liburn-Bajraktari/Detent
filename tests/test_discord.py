"""Discord IPC: camera / screen share events, leaving a call, and log redaction."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest

import discord_ipc
from discord_ipc import DiscordIPC


@pytest.fixture
def ipc():
    client = DiscordIPC("1", "secret")
    client.on_state_change = lambda: None
    return client


@pytest.mark.parametrize("evt, key", [("VIDEO_STATE_UPDATE", "video"), ("SCREENSHARE_STATE_UPDATE", "screenshare")])
def test_camera_and_screen_share_follow_discord(ipc, evt, key):
    # Discord's payload: {"active": bool, ...} (screen share adds pid / application).
    ipc._handle({"evt": evt, "data": {"active": True, "pid": 4242}})
    assert ipc.voice_state[key] is True
    ipc._handle({"evt": evt, "data": {"active": False}})
    assert ipc.voice_state[key] is False


def test_older_field_names_still_read():
    assert discord_ipc._event_active({"screenshare_enabled": True}, "screenshare_enabled") is True
    assert discord_ipc._event_active({"enabled": True}, "video_enabled") is True
    assert discord_ipc._event_active({}, "video_enabled") is False


def test_leaving_the_call_ends_camera_and_screen_share(ipc):
    ipc.voice_state.update(video=True, screenshare=True)
    ipc.voice_channel = {"id": "1", "users": {}}
    ipc._handle({"evt": "VOICE_CHANNEL_SELECT", "data": {"channel_id": None}})
    assert ipc.voice_channel is None
    assert ipc.voice_state["video"] is False and ipc.voice_state["screenshare"] is False


def test_errors_are_logged_without_the_access_token():
    reply = {"cmd": "AUTHENTICATE", "evt": "ERROR",
             "data": {"code": 4009, "message": "Invalid access token: MTQ1OTI0MjAzMzg3MjEwOTcxMA.JTy9qqki3W3QzHvUGHSV"}}
    logged = discord_ipc._redact(reply)
    assert "MTQ1OTI0" not in logged and "<redacted>" in logged and "4009" in logged


# ── Voice channel tracking ────────────────────────────────────────────────────
# Discord's VOICE_STATE_* events carry no channel id, so the client must follow
# exactly one channel: these replay what Discord sends when you switch channels,
# are moved by someone else, or hang up.

ME, FRIEND, OLD_FRIEND = "100", "200", "300"


def _vs(uid, name, mute=False):
    return {"user": {"id": uid, "username": name, "avatar": None}, "nick": None,
            "voice_state": {"self_mute": mute, "self_deaf": False}}


def _channel(cid, name, guild, *states):
    return {"cmd": "GET_SELECTED_VOICE_CHANNEL", "evt": None, "nonce": "GET_VC",
            "data": {"id": cid, "name": name, "guild_id": guild, "voice_states": list(states)}}


@pytest.fixture
def tracked():
    """An IPC client in channel A (guild G) with a friend, its sent commands recorded."""
    client = DiscordIPC("1", "secret")
    client.on_state_change = lambda: None
    client.user_id = ME
    sent = []
    client.send = lambda op, payload: sent.append(payload)
    client._request_channel()                                    # after AUTHENTICATE
    client._handle(_channel("A", "Lobby", "G", _vs(ME, "me"), _vs(OLD_FRIEND, "old")))
    client._handle(_channel("A", "Lobby", "G", _vs(ME, "me"), _vs(OLD_FRIEND, "old")))
    client._handle({"cmd": "GET_GUILD", "nonce": "GET_GUILD_VC", "data": {"id": "G", "name": "Squad"}})
    sent.clear()
    return client, sent


def _subs(sent, cmd):
    return sorted({p["args"]["channel_id"] for p in sent if p.get("cmd") == cmd})


def test_joining_subscribes_before_the_snapshot_is_used(tracked):
    client, _ = tracked
    assert client._vc_sub == "A" and not client._vc_pending
    assert set(client.voice_channel["users"]) == {ME, OLD_FRIEND}
    assert client.voice_channel["guild_name"] == "Squad"


def test_switching_channels_follows_only_the_new_one(tracked):
    client, sent = tracked
    client._handle({"evt": "VOICE_CHANNEL_SELECT", "data": {"channel_id": "B", "guild_id": "G"}})
    assert _subs(sent, "UNSUBSCRIBE") == ["A"] and _subs(sent, "SUBSCRIBE") == ["B"]
    assert sent[-1]["cmd"] == "GET_SELECTED_VOICE_CHANNEL"
    # Still on its way from channel A: must not turn up in B's list.
    client._handle({"evt": "VOICE_STATE_UPDATE", "data": _vs(OLD_FRIEND, "old", mute=True)})
    client._handle(_channel("B", "Gaming", "G", _vs(ME, "me"), _vs(FRIEND, "friend")))
    vc = client.voice_channel
    assert (vc["id"], vc["name"]) == ("B", "Gaming")
    assert set(vc["users"]) == {ME, FRIEND}
    assert vc["guild_name"] == "Squad"                           # same server: no flicker
    assert not any(p.get("cmd") == "GET_GUILD" for p in sent)
    # Events after the snapshot apply again.
    client._handle({"evt": "SPEAKING_START", "data": {"user_id": FRIEND}})
    assert vc["users"][FRIEND]["speaking"] is True


def test_being_moved_without_a_select_event(tracked):
    """Moved by someone else: our own VOICE_STATE_DELETE in the old channel is the only sign."""
    client, sent = tracked
    client._handle({"evt": "VOICE_STATE_DELETE", "data": {"user": {"id": ME}}})
    assert client._vc_pending and sent[-1]["cmd"] == "GET_SELECTED_VOICE_CHANNEL"
    assert set(client.voice_channel["users"]) == {ME, OLD_FRIEND}   # unchanged until we know
    client._handle(_channel("B", "AFK", "H", _vs(ME, "me")))         # where we are now
    assert _subs(sent, "UNSUBSCRIBE") == ["A"] and _subs(sent, "SUBSCRIBE") == ["B"]
    assert client.voice_channel["id"] == "A"                      # snapshot taken after subscribing
    client._handle(_channel("B", "AFK", "H", _vs(ME, "me")))
    assert client.voice_channel["id"] == "B" and set(client.voice_channel["users"]) == {ME}
    assert client.voice_channel["guild_name"] is None             # another server: asked for
    assert any(p.get("cmd") == "GET_GUILD" and p["args"]["guild_id"] == "H" for p in sent)


def test_refreshing_the_same_channel_keeps_speaking_and_subscriptions(tracked):
    client, sent = tracked
    client._handle({"evt": "SPEAKING_START", "data": {"user_id": OLD_FRIEND}})
    client._handle({"evt": "VOICE_CHANNEL_SELECT", "data": {"channel_id": "A", "guild_id": "G"}})
    client._handle(_channel("A", "Lobby", "G", _vs(ME, "me"), _vs(OLD_FRIEND, "old")))
    assert _subs(sent, "SUBSCRIBE") == [] and _subs(sent, "UNSUBSCRIBE") == []
    assert client.voice_channel["users"][OLD_FRIEND]["speaking"] is True
    assert client.voice_channel["guild_name"] == "Squad"


def test_hanging_up_stops_listening(tracked):
    client, sent = tracked
    client._handle({"evt": "VOICE_CHANNEL_SELECT", "data": {"channel_id": None}})
    assert client.voice_channel is None and client._vc_sub is None
    assert _subs(sent, "UNSUBSCRIBE") == ["A"]
    client._handle({"evt": "VOICE_STATE_DELETE", "data": {"user": {"id": ME}}})   # arrives late
    assert client.voice_channel is None


def test_events_naming_another_channel_are_ignored(tracked):
    client, _ = tracked
    client._handle({"evt": "SPEAKING_START", "data": {"user_id": OLD_FRIEND, "channel_id": "Z"}})
    assert client.voice_channel["users"][OLD_FRIEND]["speaking"] is False


def test_a_failed_channel_request_does_not_freeze_the_list(tracked):
    client, _ = tracked
    client._request_channel()
    client._handle({"cmd": "GET_SELECTED_VOICE_CHANNEL", "evt": "ERROR", "data": {"code": 1000}})
    client._handle({"evt": "VOICE_STATE_CREATE", "data": _vs(FRIEND, "friend")})
    assert FRIEND in client.voice_channel["users"]


def test_reconnecting_subscribes_again(tracked):
    client, sent = tracked
    client._close_transport = lambda: None
    client.close()
    assert client._vc_sub is None and not client._vc_pending
    client._request_channel()
    client._handle(_channel("A", "Lobby", "G", _vs(ME, "me")))
    assert _subs(sent, "SUBSCRIBE") == ["A"]


def test_authenticate_remembers_who_we_are():
    client = DiscordIPC("1", "secret", access_token="t")
    client.send = lambda op, payload: None
    client.recv = lambda: {"cmd": "AUTHENTICATE", "evt": None,
                           "data": {"user": {"id": 4242, "username": "me"}, "scopes": ["rpc"]}}
    client._authenticate()
    assert client.user_id == "4242" and client._vc_pending


# ── Audit #4 / #5 / #25 / H9: whose socket, what it may send, how much ────────

import json as _json
import logging
import os
import socket
import struct
import threading

import winpipe

linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="AF_UNIX peer credentials")


def _frame(obj, op=1):
    data = _json.dumps(obj).encode()
    return struct.pack("<II", op, len(data)) + data


@linux_only
def test_sockets_not_owned_by_this_user_are_not_tried(tmp_path, monkeypatch):
    mine = tmp_path / "discord-ipc-0"
    srv = socket.socket(socket.AF_UNIX)
    srv.bind(str(mine))
    (tmp_path / "discord-ipc-1").write_text("not a socket")
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    for v in ("TMPDIR", "TMP", "TEMP"):
        monkeypatch.delenv(v, raising=False)
    real_lstat = os.lstat
    monkeypatch.setattr(discord_ipc.os, "lstat", lambda p: real_lstat(p))
    paths = DiscordIPC("1", "s")._get_pipe_paths()
    assert str(mine) in paths and str(tmp_path / "discord-ipc-1") not in paths
    # Someone else's socket (another uid): left out.
    other = os.getuid() + 1
    monkeypatch.setattr(discord_ipc.os, "getuid", lambda: other)
    assert str(mine) not in DiscordIPC("1", "s")._get_pipe_paths()
    srv.close()


@linux_only
def test_a_peer_of_another_uid_never_gets_the_handshake_or_the_token(tmp_path, monkeypatch):
    path = tmp_path / "discord-ipc-0"
    srv = socket.socket(socket.AF_UNIX)
    srv.bind(str(path))
    srv.listen(1)
    got = []

    def serve():
        conn, _ = srv.accept()
        conn.settimeout(2)
        try:
            got.append(conn.recv(65536))
        except OSError:
            pass
        conn.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    ipc = DiscordIPC("1", "s", access_token="secret-token")
    monkeypatch.setattr(ipc, "_get_pipe_paths", lambda: [str(path)])
    monkeypatch.setattr(discord_ipc, "_peer_uid", lambda sock: os.getuid() + 1)
    assert ipc.connect() is False
    t.join(3)
    assert got == [b""] and not ipc.connected
    srv.close()


@linux_only
def test_only_a_ready_reply_leads_to_authenticate(tmp_path, monkeypatch):
    path = tmp_path / "discord-ipc-0"
    srv = socket.socket(socket.AF_UNIX)
    srv.bind(str(path))
    srv.listen(1)
    seen = []

    def serve():
        conn, _ = srv.accept()
        conn.settimeout(2)
        conn.recv(65536)                                  # the handshake
        conn.sendall(_frame({"evt": "NOT_READY", "data": {}}, op=1))
        try:
            seen.append(conn.recv(65536))
        except OSError:
            seen.append(b"")
        conn.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    ipc = DiscordIPC("1", "s", access_token="secret-token")
    monkeypatch.setattr(ipc, "_get_pipe_paths", lambda: [str(path)])
    assert ipc.connect() is False
    t.join(3)
    assert b"secret-token" not in b"".join(seen)
    srv.close()


def test_an_authorize_code_nobody_asked_for_is_ignored(ipc):
    exchanged = []
    ipc.exchange_code = lambda code: exchanged.append(code) or True
    ipc._authenticate = lambda: None
    ipc._handle({"cmd": "AUTHORIZE", "nonce": "AUTHORIZE_REQ", "data": {"code": "evil"}})
    assert exchanged == []
    sent = []
    ipc.send = lambda op, payload: sent.append(payload)
    ipc.request_authorize(["rpc"])
    nonce = sent[-1]["nonce"]
    assert len(nonce) >= 16 and nonce != "AUTHORIZE_REQ"
    ipc._handle({"cmd": "AUTHORIZE", "nonce": "wrong", "data": {"code": "evil"}})
    assert exchanged == []
    ipc._handle({"cmd": "AUTHORIZE", "nonce": nonce, "data": {"code": "good"}})
    assert exchanged == ["good"]
    ipc._handle({"cmd": "AUTHORIZE", "nonce": nonce, "data": {"code": "again"}})
    assert exchanged == ["good"]                           # once


class _Feed:
    """A socket whose recv hands out prepared chunks."""
    def __init__(self, chunks, delay=0.0):
        self.chunks, self.delay, self.timeouts, self.asked = list(chunks), delay, [], []

    def recv(self, n):
        import time
        self.asked.append(n)
        if self.delay:
            time.sleep(self.delay)
        if not self.chunks:
            return b""
        c = self.chunks.pop(0)
        assert len(c) <= n
        return c

    def settimeout(self, t):
        self.timeouts.append(t)

    def close(self):
        pass


def test_a_huge_frame_length_is_refused_before_reading_it(ipc):
    ipc._sock = _Feed([struct.pack("<II", 1, 0x40000000), b"x" * 10])
    assert ipc.recv() is None
    assert max(ipc._sock.asked) <= discord_ipc.RECV_CHUNK and len(ipc._sock.chunks) == 1   # body never read


def test_a_frame_that_trickles_in_past_the_deadline_fails(ipc, monkeypatch):
    payload = _json.dumps({"evt": "x"}).encode()
    chunks = [struct.pack("<II", 1, len(payload))] + [payload[i:i + 1] for i in range(len(payload))]
    ipc._sock = _Feed(chunks, delay=0.02)
    ipc._timeout = 0.1
    assert ipc.recv() in (None, {})


def test_the_access_token_never_reaches_the_debug_log(ipc, caplog):
    ipc._sock = _Feed([])
    ipc._sock.sendall = lambda data: None
    ipc.access_token = "tok-SECRET-12345"
    with caplog.at_level(logging.DEBUG, logger="discord_ipc"):
        ipc.send(1, {"cmd": "AUTHENTICATE", "args": {"access_token": ipc.access_token}, "nonce": "n"})
        ipc._auth_nonce = "n2"
        ipc._handle({"evt": "ERROR", "nonce": "n2", "data": {"message": "Invalid access token: tok-SECRET-12345"}})
    assert "tok-SECRET-12345" not in caplog.text


class _FakePipes:
    def __init__(self, server_sid=b"me", own_sid=b"me"):
        self.server_sid, self.own_sid, self.calls, self.closed = server_sid, own_sid, [], []

    def create_file(self, path, flags):
        self.calls.append((path, flags))
        return 7

    def server_pid(self, handle):
        return 1234

    def process_user_sid(self, pid):
        return self.server_sid

    def own_user_sid(self):
        return self.own_sid

    def close(self, handle):
        self.closed.append(handle)

    def to_file(self, handle):
        return f"file:{handle}"


def test_windows_pipes_open_anonymous_and_only_if_this_user_serves_them():
    api = _FakePipes()
    assert winpipe.open_pipe(r"\\.\pipe\discord-ipc-0", api=api) == "file:7"
    assert api.calls == [(r"\\.\pipe\discord-ipc-0", winpipe.SECURITY_SQOS_PRESENT | winpipe.SECURITY_ANONYMOUS)]
    squatter = _FakePipes(server_sid=b"someone-else")
    with pytest.raises(winpipe.PipeRefused):
        winpipe.open_pipe(r"\\.\pipe\discord-ipc-0", api=squatter)
    assert squatter.closed == [7]


def test_discord_opens_windows_pipes_through_winpipe(monkeypatch):
    opened = []
    monkeypatch.setattr(discord_ipc.sys, "platform", "win32")
    monkeypatch.setattr(discord_ipc.winpipe, "open_pipe", lambda p: opened.append(p) or (_ for _ in ()).throw(winpipe.PipeRefused("x")))
    ipc = DiscordIPC("1", "s", access_token="t")
    monkeypatch.setattr(ipc, "_get_pipe_paths", lambda: [r"\\.\pipe\discord-ipc-0"])
    monkeypatch.setattr(ipc, "check_vesktop_ipc", lambda: None)
    assert ipc.connect() is False and opened == [r"\\.\pipe\discord-ipc-0"]
