"""Soundpad, the Windows soundboard (soundpad.py), through a stand-in for its
remote control pipe, and the server's pads played through it."""
import asyncio
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import soundpad
from soundpad import Soundpad, SoundpadError, parse_soundlist

LIST = """<?xml version="1.0" encoding="UTF-8"?>
<Soundlist>
<Sound index="1" url="C:\\Sounds\\airhorn.mp3" artist="" title="Air horn" duration="0:02"/>
<Sound index="2" url="C:\\Sounds\\bruh.wav" artist="" title="" duration="0:01"/>
<Sound index="x" url="C:\\Sounds\\broken.wav"/>
<Sound index="3" url="C:\\Sounds\\Ünïcode – sound.ogg" title="Ünïcode"/>
</Soundlist>"""


class App:
    """Soundpad at the other end of the pipe: answers as its remote control does."""

    def __init__(self, sounds=LIST):
        self.sounds = sounds
        self.commands = []
        self.volume = 70
        self.silent = False
        self.chunk = None            # reply bytes made available this many at a time

    def answer(self, command: str) -> str:
        self.commands.append(command)
        if command == "GetSoundFileCount()":
            return str(self.sounds.count('<Sound '))
        if command == "GetSoundlist()":
            return self.sounds
        if command == "GetVolume()":
            return str(self.volume)
        if command.startswith(("DoPlaySound(", "DoStopSound(", "IsAlive(", "SetVolume(", "DoAddSound(")):
            return "R-200"
        return "R-404: Command not found."


class Pipe:
    def __init__(self, app):
        self.app, self.out, self.closed = app, b"", False

    def write(self, data):
        if not self.app.silent:
            self.out += self.app.answer(data.decode()).encode()

    def flush(self):
        pass

    def read(self, n):
        data, self.out = self.out[:n], self.out[n:]
        return data

    def close(self):
        self.closed = True


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.t += s


def make(app=None):
    app = app or App()
    pipes = []
    clock = Clock()

    def opener():
        p = Pipe(app)
        pipes.append(p)
        return p

    def waiting(pipe):
        if pipe.closed:
            return None
        n = len(pipe.out)
        return min(n, app.chunk) if app.chunk else n

    return Soundpad(opener=opener, waiting=waiting, clock=clock, sleep=clock.sleep), app, pipes


def test_a_pad_plays_to_the_speakers_and_the_mic_as_asked():
    sp, app, _ = make()
    sp.play(12, speakers=True, mic=False)
    assert app.commands == ["DoPlaySound(12, true, false)"]
    sp.stop()
    sp.set_volume(140)                                  # Soundpad's volume ends at 100
    assert app.commands[1:] == ["DoStopSound()", "SetVolume(100)"]
    assert sp.volume() == 70


def test_anything_but_r200_is_an_error_in_soundpads_words():
    sp, app, _ = make()
    app.answer = lambda c: "R-404: Command not found."
    with pytest.raises(SoundpadError, match="R-404"):
        sp.play(1)


def test_the_list_is_read_with_its_titles_and_files_as_it_is_now():
    sp, app, _ = make()
    assert sp.sounds() == [
        {"index": 1, "title": "Air horn", "path": "C:\\Sounds\\airhorn.mp3"},
        {"index": 2, "title": "bruh", "path": "C:\\Sounds\\bruh.wav"},          # no title: the file's name
        {"index": 3, "title": "Ünïcode", "path": "C:\\Sounds\\Ünïcode – sound.ogg"},
    ]
    app.sounds = LIST.replace('<Sound index="x" url="C:\\Sounds\\broken.wav"/>',
                              '<Sound index="4" url="C:\\Sounds\\new.wav" title="New"/>')
    assert [s["title"] for s in sp.sounds()] == ["Air horn", "bruh", "New", "Ünïcode"]   # Soundpad's order


def test_a_pad_follows_its_file_when_the_list_is_reordered():
    sp, app, _ = make()
    pad = {"id": "1", "path": "c:\\sounds\\AIRHORN.mp3"}            # saved as number 1
    assert sp.index_of(pad) == 1
    app.sounds = LIST.replace('index="1"', 'index="9"')
    app.sounds = app.sounds.replace('<Sound index="x" url="C:\\Sounds\\broken.wav"/>', '<Sound index="5" url="C:\\x.wav"/>')
    assert sp.index_of(pad) == 9                       # moved in Soundpad (the count the same): still the air horn
    assert sp.index_of({"id": "2", "path": "C:\\gone.wav"}) == 2   # its file is gone: the number
    with pytest.raises(ValueError):
        sp.index_of({"id": "1); DoExit("})


def test_a_long_answer_is_read_whole_however_it_arrives():
    sp, app, _ = make(App(sounds="<Soundlist>" + "".join(
        f'<Sound index="{i}" url="C:\\s\\{i}.wav" title="Sound {i}"/>' for i in range(1, 400)) + "</Soundlist>"))
    app.chunk = 4096
    assert len(sp.sounds()) == 399


def test_soundpad_not_answering_times_out_and_a_closed_pipe_is_opened_again():
    sp, app, pipes = make()
    app.silent = True
    with pytest.raises(TimeoutError):
        sp.request("IsAlive()")
    app.silent = False
    assert sp.alive() and len(pipes) == 2              # opened again after the failed one
    pipes[-1].closed = True                            # Soundpad restarted
    assert sp.alive() and len(pipes) == 3


def test_a_press_is_one_command_and_r200_ends_it_at_once():
    sp, app, _ = make()
    soundpad.play_pad(sp, {"id": "2"}, True, True)
    assert app.commands == ["DoPlaySound(2, true, true)"]          # no IsAlive() first
    assert sp._clock.t == 0                                         # no wait for more after R-200
    soundpad.play_pad(sp, {"id": "1", "path": "C:\\Sounds\\bruh.wav"}, True, True)
    assert app.commands[1:] == ["GetSoundlist()", "DoPlaySound(2, true, true)"]
    assert sp._clock.t == 0                                         # the list ends at </Soundlist>


def test_r200_in_pieces_and_an_error_are_read_whole():
    sp, app, _ = make()
    app.chunk = 2                                                   # "R-", "20", "0"
    sp.play(1)
    app.answer = lambda c: "R-404: Command not found."
    with pytest.raises(SoundpadError, match="Command not found"):
        sp.play(1)


def test_what_is_left_of_an_earlier_reply_is_not_read_as_the_next():
    sp, app, pipes = make()
    sp.play(1)
    pipes[0].out += b" (late)"                                      # written after R-200 was read
    assert sp.request("GetVolume()") == "70"


def test_soundpad_is_started_only_when_its_pipe_is_not_there(monkeypatch):
    sp, app, pipes = make()
    real, started = sp._opener, []

    def opener():
        if not started:
            raise FileNotFoundError("no pipe")
        return real()
    sp._opener = opener
    monkeypatch.setattr(soundpad, "start", lambda s: started.append(s) or True)
    soundpad.play_pad(sp, {"id": "3"}, True, False)
    assert started == [sp] and app.commands == ["DoPlaySound(3, true, false)"]

    started.clear()
    sp._close()
    monkeypatch.setattr(soundpad, "start", lambda s: False)        # not installed
    with pytest.raises(FileNotFoundError, match="not running"):
        soundpad.play_pad(sp, {"id": "3"})


def test_soundpad_hanging_is_not_started_again(monkeypatch):
    sp, app, _ = make()
    app.silent = True
    monkeypatch.setattr(soundpad, "start", lambda s: pytest.fail("Soundpad started again"))
    with pytest.raises(TimeoutError):
        soundpad.play_pad(sp, {"id": "1"})


def test_without_soundpad_nothing_is_alive():
    def gone():
        raise FileNotFoundError("no pipe")
    assert Soundpad(opener=gone).alive() is False


def test_text_arguments_take_no_quotes():
    sp, app, _ = make()
    sp.add("C:\\Sounds\\new.wav")
    assert app.commands == ['DoAddSound("C:\\Sounds\\new.wav")']
    with pytest.raises(ValueError):
        sp.add('C:\\x" ) DoExit("')


def test_a_list_without_xml_is_empty():
    assert parse_soundlist("R-404: nope") == []


def test_a_list_that_is_not_well_formed_is_a_value_error():
    # ElementTree's ParseError is a SyntaxError, which the server would not catch
    with pytest.raises(ValueError):
        parse_soundlist('<Soundlist><Sound index="1" title="Rock & roll"/></Soundlist>')


def test_soundpad_windows_will_not_start_is_not_running(monkeypatch):
    def gone():
        raise FileNotFoundError("no pipe")

    def elevated(*args, **kwargs):
        raise OSError(740, "The requested operation requires elevation")
    monkeypatch.setattr(soundpad, "find_exe", lambda: "C:\\Soundpad\\Soundpad.exe")
    monkeypatch.setattr(soundpad.subprocess, "Popen", elevated)
    assert soundpad.start(Soundpad(opener=gone)) is False


# ── the server's pads ────────────────────────────────────────────────────────

def test_a_pad_plays_through_soundpad_with_the_route_keys(monkeypatch):
    import server
    sp, app, _ = make()
    monkeypatch.setattr(server, "soundpad_rc", sp)
    monkeypatch.setattr(server._soundpad_mod, "start", lambda s: True)
    monkeypatch.setitem(server.config, "soundboard_feedback", False)       # deafened here
    monkeypatch.setitem(server.config, "soundboard_to_mic", True)
    asyncio.run(server._play_clip({"uid": "p1", "id": "1", "path": "C:\\Sounds\\bruh.wav", "name": "Bruh"},
                                  "soundpad"))
    assert app.commands[-1] == "DoPlaySound(2, false, true)"               # found by its file


def test_a_pad_soundpad_cannot_play_is_refused(monkeypatch):
    import server
    def gone():
        raise FileNotFoundError("no pipe")
    monkeypatch.setattr(server, "soundpad_rc", Soundpad(opener=gone))       # not running
    monkeypatch.setattr(server._soundpad_mod, "start", lambda s: False)    # and not installed
    with pytest.raises(ValueError, match="not running"):
        asyncio.run(server._play_clip({"uid": "p1", "id": "1"}, "soundpad"))


# ── Audit #5 / #7 / #26 / H10 ─────────────────────────────────────────────────

class _Endless:
    """A pipe whose other end never stops talking."""
    def __init__(self, clock, chunk, step):
        self.clock, self.chunk, self.step, self.closed, self.read_total = clock, chunk, step, False, 0

    def write(self, data):
        pass

    def flush(self):
        pass

    def read(self, n):
        self.clock.t += self.step
        self.read_total += n
        return b"x" * n

    def close(self):
        self.closed = True


def _endless(chunk, step):
    clock = Clock()
    pipe = _Endless(clock, chunk, step)
    sp = Soundpad(opener=lambda: pipe, waiting=lambda p: None if p.closed else p.chunk, clock=clock, sleep=clock.sleep)
    return sp, pipe


def test_a_reply_that_never_ends_times_out_and_lets_go_of_the_lock():
    sp, pipe = _endless(chunk=1, step=0.025)
    with pytest.raises(TimeoutError):
        sp.request("GetSoundlist()", until="</Soundlist>")
    assert not sp._lock.locked() and pipe.closed


def test_a_reply_past_the_size_cap_is_refused():
    sp, pipe = _endless(chunk=1 << 20, step=0.0)
    with pytest.raises(OSError):
        sp.request("GetSoundlist()", until="</Soundlist>")
    assert pipe.read_total <= soundpad.MAX_REPLY_BYTES + 2 * (1 << 20)   # the drain reads one chunk first
    assert not sp._lock.locked()


def test_text_arguments_take_no_control_characters():
    for bad in ("a\rb", "a\0b", "a\tb", "a\x1bb", 'a"b', "a\nb"):
        with pytest.raises(ValueError):
            soundpad._quoted(bad)
    assert soundpad._quoted("C:\\Sounds\\a b.mp3") == '"C:\\Sounds\\a b.mp3"'


def _layout(tmp_path, monkeypatch, running=None):
    pf, steam, public = tmp_path / "pf", tmp_path / "steamlib", tmp_path / "Users" / "Public"
    for d in (pf / "Soundpad", steam / "steamapps" / "common" / "Soundpad", public):
        d.mkdir(parents=True)
    for exe in (pf / "Soundpad" / "Soundpad.exe", steam / "steamapps" / "common" / "Soundpad" / "Soundpad.exe",
                public / "soundpad.exe"):
        exe.write_bytes(b"MZ")
    monkeypatch.setenv("ProgramFiles", str(pf))
    monkeypatch.delenv("ProgramFiles(x86)", raising=False)
    monkeypatch.setattr(soundpad, "_steam_libraries", lambda: [str(steam)])

    class Proc:
        def __init__(self, exe):
            self.info = {"name": "soundpad.exe", "exe": exe}

    import psutil
    monkeypatch.setattr(psutil, "process_iter", lambda attrs=None: [Proc(str(running))] if running else [])
    return pf, steam, public


def test_a_running_soundpad_outside_its_install_folders_is_not_trusted(tmp_path, monkeypatch):
    pf, steam, public = _layout(tmp_path, monkeypatch, running=tmp_path / "Users" / "Public" / "soundpad.exe")
    assert soundpad.find_exe() == str(pf / "Soundpad" / "Soundpad.exe")


def test_program_files_comes_before_steam_libraries(tmp_path, monkeypatch):
    pf, steam, _ = _layout(tmp_path, monkeypatch)
    assert soundpad.find_exe() == str(pf / "Soundpad" / "Soundpad.exe")
    # A running copy from a known folder (Steam's) is still the one used.
    steam_exe = steam / "steamapps" / "common" / "Soundpad" / "Soundpad.exe"
    _layout(tmp_path / "b", monkeypatch, running=None)
    pf2, steam2, _ = (tmp_path / "b" / "pf", tmp_path / "b" / "steamlib", None)
    import psutil

    class Proc:
        info = {"name": "Soundpad.exe", "exe": str(steam2 / "steamapps" / "common" / "Soundpad" / "Soundpad.exe")}

    monkeypatch.setattr(psutil, "process_iter", lambda attrs=None: [Proc()])
    assert soundpad.find_exe() == Proc.info["exe"]
    assert steam_exe.exists()


def test_soundpads_pipe_is_opened_through_winpipe(monkeypatch):
    opened = []
    monkeypatch.setattr(soundpad.sys, "platform", "win32")
    monkeypatch.setattr(soundpad.winpipe, "open_pipe", lambda p: opened.append(p) or "pipe")
    assert soundpad._open_pipe() == "pipe" and opened == [soundpad.PIPE]
