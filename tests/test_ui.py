"""Page-level rules that are easy to break and hard to see in review."""
import re
from pathlib import Path

import pytest

import macro_system

TEMPLATE = Path(__file__).resolve().parent.parent / "templates" / "index.html"


def _script() -> str:
    html = TEMPLATE.read_text(encoding="utf-8")
    return "\n".join(re.findall(r"<script>([\s\S]*?)</script>", html))


def test_no_native_dialogs():
    """alert/confirm/prompt draw unthemed system windows in the desktop window
    and the Android WebView; every question goes through tdConfirm/tdNotice."""
    code = re.sub(r"/\*[\s\S]*?\*/|(?<![:'\"])//[^\n]*", "", _script())
    calls = re.findall(r"(?<![\w.$])(?:window\.)?(alert|confirm|prompt)\s*\(", code)
    assert calls == []


def _recorded_key_names() -> set[str]:
    """Every name the key editor's recorder can save (CODE_TO_EVDEV + the patterns in evdevName)."""
    script = _script()
    table = script[script.index("const CODE_TO_EVDEV = {"):script.index("function evdevName")]
    names = {"KEY_" + v for v in re.findall(r":\s*'([A-Z0-9]+)'", table)}
    names |= {f"KEY_{c}" for c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"}
    names |= {f"KEY_KP{n}" for n in range(10)} | {f"KEY_F{n}" for n in range(1, 25)}
    return names


def test_recorded_keys_can_be_pressed_on_windows():
    missing = sorted(n for n in _recorded_key_names() if n not in macro_system._WIN_VK_MAP)
    assert missing == []


def test_recorded_keys_can_be_pressed_on_linux():
    evdev = pytest.importorskip("evdev")
    names = _recorded_key_names() | set(macro_system._KEY_ALIASES.values())
    assert sorted(n for n in names if not hasattr(evdev.ecodes, n)) == []


def test_old_browser_key_names_still_work():
    """Shortcuts recorded before the recorder used evdev names keep working."""
    assert macro_system.key_name("KEY_METALEFT") == "KEY_LEFTMETA"
    assert macro_system.key_name("key_arrowup") == "KEY_UP"
    assert macro_system.key_name("KEY_NUMPAD7") == "KEY_KP7"
    assert macro_system.key_name("KEY_L") == "KEY_L"


def _z_index(selector: str) -> int:
    """From the rule that sets it (others, like the ambient light's, share the selector)."""
    css = TEMPLATE.read_text(encoding="utf-8")
    for block in re.finditer(re.escape(selector) + r"\s*\{([^}]*)\}", css):
        z = re.search(r"z-index:\s*(\d+)", block.group(1))
        if z:
            return int(z.group(1))
    raise AssertionError(f"no z-index for {selector}")


def test_full_screen_clock_stays_under_the_lock_screen():
    """The clock is dismissed with a tap; the lock screen must cover it and cannot be."""
    assert _z_index("#clock-view") < _z_index("#lock-overlay")


def test_no_custom_property_transitions():
    """A transitioned custom property is animated on the main thread, repainting
    all that paints it on every frame: the ambient light's 1.4 s fade on body
    did, the whole page (1.2 s of raster per new track, traced as a tablet).
    Cross-fade layers by opacity instead, as .ambient does."""
    css = TEMPLATE.read_text(encoding="utf-8")
    faded = [item.strip() for value in re.findall(r"transition(?:-property)?\s*:\s*([^;]+);", css)
             for item in value.split(",") if item.strip().startswith("--")]
    assert faded == []


def test_screen_care_choices_match_what_the_server_accepts():
    """Settings → General → Screen care offers exactly the minutes save_config keeps."""
    import server
    html = TEMPLATE.read_text(encoding="utf-8")
    for picker_id, key in (("cfg-idle-dim", "idle_dim_min"), ("cfg-idle-clock", "idle_clock_min")):
        block = re.search(r'id="' + picker_id + r'"[^>]*>([\s\S]*?)</div>', html).group(1)
        offered = tuple(int(v) for v in re.findall(r'data-v="(\d+)"', block))
        assert offered == server.IDLE_CHOICES[key], key
        assert server.DEFAULT_CONFIG[key] in offered


def test_screen_share_key_is_a_push_key():
    """Discord does not report whether a screen share is running, so the key
    never shows a state: each press sinks and springs back (pressKey)."""
    code = _script()
    assert not re.search(r"btnDiscScreen[^;\n]*vid-active", code)
    assert "pressKey(dom.btnDiscScreen)" in code


def test_android_draws_round_corners():
    """Squircle corners (corner-shape) made a Redmi Pad 2 raster the page with
    MSAA and without partial raster: 6-7 fps in a Discord call, against 92-100
    with round corners. Every squircle rule is scoped to
    html[data-corners="squircle"], which themes.js does not set on Android."""
    css = TEMPLATE.read_text(encoding="utf-8")
    for m in re.finditer(r"corner-shape\s*:\s*squircle", css):
        head = css[:m.start()]
        if head.rstrip().endswith("@supports ("):
            continue   # the feature test itself
        brace = head.rindex("{")
        selector = head[max(head.rindex("}", 0, brace), head.rindex("{", 0, brace)) + 1:brace]
        assert '[data-corners="squircle"]' in selector, selector.strip()
    themes = (TEMPLATE.parent.parent / "static" / "themes.js").read_text(encoding="utf-8")
    assert re.search(r"dataset\.corners\s*=\s*/Android/\.test\(navigator\.userAgent\)\s*\?\s*'round'", themes)


def _phone_queries() -> tuple[str, str]:
    """The phone layout's media query as the styles and the head script write it."""
    html = TEMPLATE.read_text(encoding="utf-8")
    css = re.search(r"── Phones ─[\s\S]*?@media ([^{]+?)\s*\{", html).group(1)
    js = re.search(r"const PHONE_LAYOUT = matchMedia\('([^']+)'\)", html).group(1)
    return css, js


def _matches(query: str, width: int, height: int) -> bool:
    """A media query of max-width / max-height features joined by `and` and `,`."""
    def feature(f: str) -> bool:
        name, value = re.fullmatch(r"\((max-width|max-height):\s*([\d.]+)px\)", f.strip()).groups()
        return (width if name == "max-width" else height) <= float(value)
    return any(all(feature(f) for f in part.split(" and ")) for part in query.split(","))


def test_phone_layout_query_is_one_query():
    """The styles switch the layout and the script switches the rem, the frozen
    height and the zoom: the two must agree on what a phone is."""
    css, js = _phone_queries()
    assert css == js


@pytest.mark.parametrize("width,height,phone", [
    (1138, 711, False),   # the Redmi Pad 2
    (1138, 300, False),   # the same with the keyboard up (adjustResize shrinks the page)
    (1280, 800, False),   # the desktop window
    (390, 844, True),
    (360, 780, True),
    (844, 390, True),
    (932, 430, True),
])
def test_phone_layout_never_reaches_the_tablet_or_the_desktop_window(width, height, phone):
    """UI changes reach the tablet only through a new APK, so the phone layout
    must never apply to it, nor to the 1280 × 800 desktop window."""
    assert _matches(_phone_queries()[0], width, height) is phone


# ── Audit #12: server data never becomes markup ───────────────────────────────

WOW_JS = Path(__file__).resolve().parent.parent / "static" / "wow"


def _function(script: str, name: str) -> str:
    start = script.index(f"function {name}(")
    return script[start:script.index("\n        }\n", start)]


def test_set_icon_builds_the_element_and_takes_only_glyph_names():
    body = _function(_script(), "setIcon")
    assert "innerHTML" not in body and "createElement('i')" in body and "ICON_NAME.test" in body
    assert re.search(r"const ICON_NAME = /\^\[a-z0-9-\]\{1,64\}\$/i;", _script())


def test_the_macro_preview_shows_only_images_the_grid_would():
    assert "isKeyImage(icon)" in _function(_script(), "updateMacroPreview")


def test_a_config_sync_without_auth_ok_is_not_admin():
    assert re.search(r"function isAdmin\(\) \{ return myRole === 'admin'; \}", _script())


@pytest.mark.parametrize("path, raw", [
    ("modules/game.js", r"\$\{r\.more\}"),
    ("modules/game.js", r"\$\{v\[k\] \|\| 0\}"),
    ("modules/game.js", r"\+\$\{c\.keystone\.level\}"),
    ("modules/game.js", r"reduce\(\(a, b\) => a \+ b, 0\)"),
    ("modules/game.js", r"\$\{word\}"),
    ("modules/raid.js", r'value="\$\{s\.(pull_s|break_m)\}"'),
    ("core.js", r'value="\$\{s\}"|Shift\+\$\{s\}'),
    ("core.js", r'min="\$\{a\.lo\}"|max="\$\{a\.hi\}"|maxlength="\$\{a\.max_len'),
    ("core.js", r"\$\{slot\}"),
    ("core.js", r"querySelector\(`#\$\{id2\}`\)"),
])
def test_wow_page_numbers_and_names_are_coerced_or_escaped(path, raw):
    assert not re.search(raw, (WOW_JS / path).read_text(encoding="utf-8")), raw


def test_urls_from_messages_are_checked_before_use():
    script = _script()
    body = _function(script, "allowedUrl")
    assert "new URL(" in body and "u.protocol !== 'https:'" in body and "u.hostname !== host" in body
    assert "currentDiscordAuthUrl = discordAuthUrl(d.discord.auth_url);" in script
    assert "const url = apkUrl(d.update_apk_url) || APK_RELEASES_URL;" in script
    assert "d.discord.auth_url ||" not in script and "d.update_apk_url || 'https" not in script


def test_no_service_worker_is_registered():
    """H16: the do-nothing worker is gone; old registrations are removed."""
    assert "serviceWorker.register(" not in _script() and "r.unregister()" in _script()
