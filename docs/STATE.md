# STATE — security remediation (audit 2026-12-08)

Source of truth for the work: `docs/SECURITY-AUDIT-2026-12-08.md` (27 leads, H1–H26, tray label bug).
Raw artifacts: `/home/liburnb/security-audit-skill/Touch-Dashboard/run-2/`.
Nothing is committed; the user commits. Do not delete the audit doc. `AGENTS.md` is gitignored
(`.gitignore` line 37, from before this work): its updates live only on this PC.

## Completed (2026-12-08)
- All 27 leads fixed with regression tests, except the parts listed under Open. Every new test was
  run against an untouched `git archive HEAD` copy and fails or errors there.
- Hardening done: H1 H2 H4 (key rotation) H5 H6 H7 H8 H9 H10 H11 H12 H13 H14 H15 H16 H17 H18 H19
  H20 H21 H22 H23 H24 (Actions pinned) H25 H26; tray "Hide Dashboard" label fixed.
- Hermetic suite: 684 passed, 5 skipped. py_compile, `bash -n scripts/*.sh`, `node --check` (WoW JS,
  themes.js, inline scripts), `luac5.1 -p`, release.yml YAML + static checks, `javac` of `android/`
  against android-35 all pass. `build-android.sh v1.1.3` dry run built an APK (scratch, not installed).
- Batches: 1 (#1–#7) admin cookie, per-flow OAuth, private config, Discord IPC trust, `winpipe.py`,
  `Local\` mutex, Soundpad; 2 (#8–#11) WoW keys fail closed, NSRT parser, X11 PID check;
  3 (#12–#15) XSS sinks, URL checks, `open_url`, Android `http://appassets.androidplatform.net` +
  migration; 4 (#16–#17) file covers in memory, playerctl nonce markers; 5 (#18–#21) release.yml,
  updater anti-rollback + https redirects, weather https; 6 (#22–#24) pairing per IP, power off,
  socket caps (+ #25–#27 in batches 1–2).
- New files: `winpipe.py`, `android/assets/migrate.html`, `docs/STATE.md`.

## Decisions & constraints
1. #1: `/?admin=<one-time code>` → `td_admin` HttpOnly SameSite=Strict cookie (signed, key in
   `admin_session.key`); desktop window start URL, tray "Open in browser", `--server-only` logs a link.
2. #15: page at `http://appassets.androidplatform.net` (was https: WebView blocked the PC's http
   covers as mixed content; user chose http); localStorage carried over once (file://, then https).
3. #20: anti-rollback + https now; detached signature of SHA256SUMS after the user provisions a key.
4. #9/#23: tablets keep Paste (strict parser) and Power off (Popen, 5 s cooldown, Settings → Devices).
- #8: `type_blind` (WoW settings → General, off by default) for setups where the front window
  cannot be told.

## Open / blockers
- Fixed, not released (2026-12-19): tapping the WoW macro key on a touch screen also pressed the WoW
  page's Break key (the tap's click landed on the page as it grew out of the key). `static/wow/core.js`
  now swallows a click on the page whose pointer did not go down on it. Reaches tablets only with an APK
  release. Checked in the capture rig (centre tap sends nothing; a real Break tap still sends).
- Needs the user: signing key for SHA256SUMS (#20); PKCE (H4: spotipy's confidential flow has none,
  Battle.net/Discord support unverified); pinning Python deps / archlinux image / choco Inno Setup (H24).
- Deferred on purpose: dropping `Origin: null` (H3) until old apps are gone; blocking top-level
  navigation in the desktop window (#14, no pywebview hook; `open_url` is restricted instead).
- Tablet (2026-12-08): working tree built as v1.1.2 with the release key, `adb install -r` on the
  Redmi Pad, the PC running the working tree on 8888 (the installed Detent was quit through
  /api/exit; start it again, or keep this one, when done). Pairing kept across file → https → http,
  live data, YouTube cover and its colour shown. Not checked: Jellium's cover, Discord avatars,
  the app's self-update.
- Not verified on real hardware: Windows (named pipes + SID check, mutex, icons, PowerShell path,
  Soundpad), WoW under Proton (`_NET_WM_PID` → Wow.exe), lock
  detection on GNOME/Cinnamon with pinned senders, `pw-link --` / `gtk-launch --` on this PC.
- AUR host keys pinned from `ssh-keyscan`; fingerprints match ArchWiki's as remembered, but the wiki
  refused the automated check: confirm in a browser. The audit's suggested ed25519 key was wrong.

## Released
- v1.2.0 (2026-12-08, tag at 8fddeeb, with the APK; tablets must update): 9 assets, all OK against
  SHA256SUMS, Windows installer attached by CI, Codeberg mirror up. publish-aur failed at "Push to
  AUR" as every tag run does.
- After the release, CI fixes on main (in the next release): 34c1858 (Windows: /proc test skipped,
  icons refuse a link via lstat), 1634ad3 (file:// covers via url2pathname). Tests CI green on
  Linux and Windows at 1634ad3 (Windows: 653 passed, 36 skipped).

## Next step
- On the tablet: let the app update itself to v1.2.0 (the test build is labelled 1.1.2), check it
  stays paired and covers show (Jellium too).
- Open items above: SHA256SUMS signing key, PKCE, dependency pins, dropping `Origin: null` once
  no app before v1.2.0 connects.
