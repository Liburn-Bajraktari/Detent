# Touch-Dashboard (Detent) — Complete Security Audit Findings & Remediation Dossier

- **Audit Date:** 2026-12-08 (`run-2`, status: **`complete`**)
- **Target Repository:** `/home/liburnb/repos/Touch-Dashboard` (Detent `v1.1.2`, WoW addon `2.7.2`)
- **Audited Commit:** `abe63c0fc12d2173e2651559d91d12606e88861f` (clean worktree)
- **Full Raw Audit Artifacts:** `/home/liburnb/security-audit-skill/Touch-Dashboard/run-2/` (`REPORT.md`, `NEEDS-VALIDATION.md`, `FINDINGS-DETAIL.md`, `findings.json`, `coverage-ledger.json`, `architecture.md`, `run-metadata.json`)
- **Coverage:** **15 / 15** subsystems audited (`1` `covered`, `14` `candidate`, `0` `deferred`/`blocked`); both Phase 2 coverage critics (`Post-Wave` and `Final-Clean`) returned clean (`stop: true`, zero gaps); all **27** unique leads passed **Phase 3** independent candidate verification (6 fresh verifiers) AND **Phase 5** fresh-eyes final-record verification (3 fresh verifiers: 22 verified verbatim, 5 non-material precision edits, 0 rejected); both schema validators passed (`validate-findings.cjs`: `PASS: 27 findings valid`; `validate-coverage-ledger.cjs`: `PASS: 15 coverage units valid`).
- **Execution Blocker Note:** During the audit inside the Antigravity container (`CapEff=0`, `NoNewPrivs=1`, `Seccomp=2`), `bwrap` and `unshare -rn` returned `ENOSYS`, so no target code was executed. Every lead therefore carries `verdict: "needs_validation"` with no severity assigned until reproduced locally via bounded tests. **When fixing on the host PC, reproduce each lead with a unit/integration test first (red → green).**

---

## 0. Architecture & UX Decisions to Confirm Before Coding Specific Fixes

Before implementing the 4 items below, confirm the desired UX / operational trade-off with the user (all other 23 leads + 26 hardening items have unambiguous, zero-UX-regression fixes):

1. **Loopback `/ws` admin auth (`#1` — `server.py:ws-admin-loopback-origin-only`):** Requiring `local_control.token` (or a `0600` per-run admin token) on loopback `/ws` protects against other local OS users / sandboxed processes. Inside `pywebview` (`desktop.py`), this is seamless (expose via `DesktopApi` or inject at window creation). For an *external* browser opened manually to `http://127.0.0.1:8888`, decide between: (a) desktop tray "Open in Browser" launches `http://127.0.0.1:8888/?admin_token=...` which sets an `HttpOnly; SameSite=Strict` cookie and redirects to `/` (recommended), (b) require manual pairing or token paste in external browsers, or (c) single-user opt-in flag.
2. **Android WebView migration off `file://` (`#15` — `android-client:MainActivity.java:universal-file-access-with-cleartext-ws-xss`):** `android/` is plain Java with **no Gradle and no AndroidX**, so `androidx.webkit.WebViewAssetLoader` is not available. Implement a tiny custom `WebViewClient.shouldInterceptRequest()` serving `assets/www/` from a synthetic `https://appassets.local/` origin (with strict path normalization, MIME types, and a strict CSP header), disable all three `setAllow*File*` settings, and add `https://appassets.local` to `security.py:APK_ORIGINS`. Confirm whether existing Android installs can migrate `localStorage` tokens cleanly (or re-pair once).
3. **Desktop self-updater cryptographic signatures (`#20` — `server.py:check_for_updates-and-_fetch_verified_installer:unsigned-same-origin-update-and-rollback`):** Monotonic `_version_key(tag) > _version_key(VERSION)` anti-rollback and HTTPS-only redirect verification in `_download()` can be fixed immediately in code. Adding detached Ed25519/minisign verification of `SHA256SUMS` requires provisioning a signing keypair and updating `scripts/release.sh` + `.github/workflows/release.yml` — confirm whether to add signature verification now or stage it behind a key-provisioning step.
4. **`sys_power_off` & `nsrt_paste` device permissions (`#9`, `#23`):** Offloading Linux `sys_power_off` to non-blocking `Popen` fixes the event-loop freeze immediately; confirm whether paired tablets should still be allowed to trigger `sys_power_off` (default or config toggle) and whether `nsrt_paste` should allow paired devices to submit explicit `args.text` while restricting host-clipboard reads strictly to `admin`.

---

## 1. Quick-Reference Master Index (All 27 Verified Leads)

| # | Batch | Fingerprint | Subsystem(s) | Entry → Sink | Title |
|---|---|---|---|---|---|
| 1 | Batch 1 | `server.py:ws-admin-loopback-origin-only` | `server-ws` | `server.py:2560` → `macro_system.py:372` | Loopback WebSocket Admin Authentication Lacks LocalControlToken Allowing Same-Host Secret Disclosure and Arbitrary Command Execution |
| 2 | Batch 1 | `server.py:oauth-login-state-disclosure-to-loopback-peers` | `server-oauth` | `server.py:2092` → `server.py:618` | Loopback OAuth Login Routes Disclose Shared Global State Allowing Local Account-Binding Overwrite and State Consumption |
| 3 | Batch 1 | `server.py:save_config:config-json-world-readable-secrets` | `server-storage` | `server.py:2834` → `server.py:420` | World-readable config.json and migrated Spotify token cache expose stored API secrets and OAuth tokens to local OS users |
| 4 | Batch 1 | `discord_ipc.py:connect:tmp-socket-hijack-token-disclosure` | `server-oauth`, `server-storage` | `discord_ipc.py:93` → `discord_ipc.py:301` | Unverified /tmp Discord IPC socket hijack discloses live Discord OAuth token and allows unsolicited AUTHORIZE code exchange |
| 5 | Batch 1 | `discord_ipc.py:connect:windows-named-pipe-peer-auth-and-impersonation` | `desktop-ipc` | `discord_ipc.py:85` → `discord_ipc.py:301` | Unauthenticated Windows named pipe connections leak Discord OAuth token, accept unsolicited AUTHORIZE frames, and allow pipe server impersonation |
| 6 | Batch 1 | `desktop.py:launch_desktop:global-mutex-squatting-and-token-leak` | `desktop-ipc` | `desktop.py:344` → `desktop.py:300` | Windows Global\ single-instance mutex allows cross-user launch DoS, foreground grant, and local_control.token disclosure |
| 7 | Batch 1 | `soundpad.py:find_exe:process-name-and-steam-path-exec-hijack` | `desktop-ipc` | `server.py:3188` → `soundpad.py:284` | soundpad.find_exe trusts any running soundpad.exe process path and secondary Steam libraries ahead of ProgramFiles before subprocess.Popen |
| 8 | Batch 2 | `wow_addons/__init__.py:send:fail-open-front-none-injection` | `wow-plugin` | `server.py:3462` → `wow_addons/__init__.py:1165` | WowAddons.send() fails open when screen.front() returns None, allowing paired devices to inject text and Enter into focused non-WoW windows |
| 9 | Batch 2 | `wow_addons/modules/nsrt.py:_paste:device-clipboard-exfiltration` | `repo-wide-wildcard`, `wow-plugin` | `server.py:3462` → `server.py:3485` | Paired devices can exfiltrate host PC clipboard contents matching loose key prefixes via nsrt_paste |
| 10 | Batch 2 | `wow_addons/__init__.py:_companion:offscreen-beacon-and-front-toctou` | `wow-plugin` | `server.py:3462` → `wow_addons/__init__.py:1251` | Single upfront screen.front() check and offscreen beacon reads allow keystroke/clipboard injection into newly focused non-WoW windows |
| 11 | Batch 2 | `wow_addons/screen.py:X11Screen._find:title-only-window-spoofing` | `wow-plugin` | `wow_addons/screen.py:272` → `wow_addons/__init__.py:1101` | X11Screen._find() identifies and caches WoW solely by window title, enabling non-WoW X11 windows to spoof front(), BEACON, and live-link frames |
| 12 | Batch 3 | `web-frontend:templates/index.html:ws-unescaped-innerhtml-xss` | `web-frontend` | `templates/index.html:7908` → `static/wow/modules/game.js:219` | Unescaped WebSocket JSON fields interpolated into innerHTML/insertAdjacentHTML enable DOM XSS |
| 13 | Batch 3 | `web-frontend:templates/index.html:unvalidated-url-scheme-navigation` | `web-frontend` | `templates/index.html:7908` → `templates/index.html:13590` | Unvalidated WebSocket URLs passed to window.location.href, pywebview.api.open_url, and pre-auth APK update link/clipboard |
| 14 | Batch 3 | `desktop.py:DesktopApi.open_url:unvalidated-uri-scheme-and-bridge-origin` | `desktop-ipc` | `desktop.py:425` → `desktop.py:142` | DesktopApi.open_url lacks URI scheme allowlist and pywebview bridge origin/navigation checks |
| 15 | Batch 3 | `android-client:MainActivity.java:universal-file-access-with-cleartext-ws-xss` | `android-client` | `android/res/xml/network_security_config.xml:5` → `android/src/dev/touchdashboard/app/MainActivity.java:75` | Android WebView enables universal file:// access without CSP alongside cleartext ws:// XSS sinks and trusted TDAndroid bridge |
| 16 | Batch 4 | `server.py:serve_local_art:mpris-file-uri-arbitrary-local-file-read-and-svg-xss` | `media-audio` | `mpris_monitor.py:88` → `server.py:2040` | Unvalidated MPRIS file:// artUrl allows arbitrary local file disclosure via /api/local_art and same-origin SVG/HTML script execution |
| 17 | Batch 4 | `media.py:parse_poll_line:playerctl-metadata-record-injection` | `host-exec` | `media.py:984` → `server.py:2040` | playerctl Fallback Metadata Delimiter Injection Allows Forged Player Records and Arbitrary Local File Read via /api/local_art |
| 18 | Batch 5 | `github-workflows/release.yml:auto-release:commit-message-expression-injection` | `ci-release` | `.github/workflows/release.yml:14` → `.github/workflows/release.yml:28` | GitHub Actions expression injection in auto-release job via head_commit.message and step output |
| 19 | Batch 5 | `github-workflows/release.yml:publish-aur:unvalidated-tag-pkgbuild-injection-and-ssh-key-exposure` | `ci-release` | `.github/workflows/release.yml:51` → `.github/workflows/release.yml:89` | Unvalidated v* tag injection into PKGBUILD with premature AUR SSH key staging, passwordless sudo, and unverified ssh-keyscan in publish-aur |
| 20 | Batch 5 | `server.py:check_for_updates-and-_fetch_verified_installer:unsigned-same-origin-update-and-rollback` | `updater-packaging` | `server.py:1652` → `server.py:2336` | Desktop Self-Updater Allows Version Rollback, Lacks Cryptographic Signatures, and Does Not Enforce HTTPS Across Redirects |
| 21 | Batch 5 | `server.py:fetch_weather:cleartext-http-api-key` | `repo-wide-obvious`, `server-oauth`, `server-storage` | `server.py:1863` → `server.py:1329` | OpenWeatherMap API key transmitted in cleartext HTTP and unauthenticated response broadcast to clients |
| 22 | Batch 6 | `security.py:PairingRequests:global-rate-limit-exhaustion` | `availability` | `server.py:2561` → `server.py:2656` | Single unauthenticated LAN IP exhausts global pairing rate limit and spams desktop wakeups via disconnect-cancel loop |
| 23 | Batch 6 | `server.py:handle_action:sys-power-off-blocks-event-loop` | `availability` | `server.py:2594` → `server.py:3869` | Paired-device action:sys_power_off executes blocking subprocess.run() without timeout on the asyncio event loop on Linux |
| 24 | Batch 6 | `server.py:websocket_endpoint:unbounded-device-sockets-threadpool-starvation` | `availability` | `server.py:2578` → `server.py:3242` | Unbounded authenticated device WebSockets saturate the shared ThreadPoolExecutor via lock-serialized handlers and starve admin revocation |
| 25 | Batch 6 | `discord_ipc.py:recv:unbounded-frame-length-oom` | `availability` | `server.py:760` → `discord_ipc.py:159` | Unbounded 32-bit IPC frame length and missing total deadline in DiscordIPC.recv() over unverified /tmp sockets |
| 26 | Batch 6 | `soundpad.py:Soundpad._read:unbounded-pipe-read-no-cap-or-deadline` | `availability` | `server.py:343` → `soundpad.py:114` | Unverified Windows named pipe and unbounded Soundpad._read() without size cap or total deadline while holding _lock |
| 27 | Batch 6 | `wow_addons/modules/nsrt.py:_fields:quadratic-parsing-and-unbounded-notes` | `availability` | `server.py:3469` → `wow_addons/modules/nsrt.py:83` | O(N^2) tail slicing in NSRT _fields() and unbounded notes/choices amplification in load_saved_variables() |

---

## Batch 1 — Local OS-User, Loopback Auth, Secrets & IPC Peer Auth

### 1. Loopback WebSocket Admin Authentication Lacks LocalControlToken Allowing Same-Host Secret Disclosure and Arbitrary Command Execution

- **Fingerprint:** `server.py:ws-admin-loopback-origin-only`
- **Verdict:** `needs_validation` (independently verified in Phase 3 + Phase 5; no severity assigned)
- **Subsystem(s):** `server-ws`
- **Target Files to Patch / Test:** `server.py`, `security.py`, `desktop.py`, `templates/index.html`, `tests/test_security.py`

#### Description

Although security.py explicitly treats loopback as shared with other local OS users and requires a 0600 file-backed LocalControlToken on /api/wakeup and /api/exit, /ws authentication in server.py:_authenticate grants full role='admin' solely on security.is_loopback(ip) and origin_policy.is_admin_origin(origin). Any non-browser local process or other local OS user can connect to ws://127.0.0.1:8888/ws with Host: 127.0.0.1:8888 and Origin: http://127.0.0.1:8888, send {"type": "auth"}, immediately receive unredacted config secrets in config_sync (and Battle.net account / paired device lists), and execute arbitrary commands as the Detent user via save_macros and run_macro.

#### Claimed Root Cause

server.py:_authenticate relies solely on loopback source IP and the HTTP Origin header (which only defends against cross-origin browser pages, not local non-browser processes or other local OS users) instead of verifying the 0600 LocalControlToken or an equivalent user-private credential before granting role='admin'.

#### Ordered Source Trace

1. **[entrypoint]** `server.py:2560` (`websocket_endpoint`) — Accepts a /ws handshake after checking origin_policy.origin_allowed(origin, ip, user_agent) at line 2566, which allows loopback Origin headers trivially forged by any local non-browser TCP client.
2. **[propagation]** `server.py:2622` (`_authenticate`) — Grants Client(ws, 'admin', ip) on {"type": "auth"} whenever security.is_loopback(ip) and origin_policy.is_admin_origin(origin) are true, without requiring LocalControlToken or peer identity.
3. **[propagation]** `server.py:2703` (`_send_initial_state`) — Immediately sends unredacted admin config_sync (containing API secrets from _make_config_sync at line 1515), _devices_msg() (line 2712), and _bnet_account_msg() (line 2713).
4. **[propagation]** `server.py:2791` (`_ws_save_macros`) — Allows the admin socket to persist arbitrary type='app' macro entries with attacker-controlled action_data command strings into config['macros'].
5. **[propagation]** `server.py:2823` (`_run_macro`) — Invoked by _ws_run_macro (line 2810), forwards macro['action_data'] directly to AppEnumerator.launch_app.
6. **[sink]** `macro_system.py:372` (`AppEnumerator.launch_app`) — Splits exec_cmd with shlex.split (line 371) and executes the arbitrary program and arguments via subprocess.Popen on Linux (or explorer.exe shell:AppsFolder\<exec_cmd> at line 362 on Windows) as the Detent host user.

#### Verified Line-by-Line Evidence

- `security.py:347` — LocalControlToken docstring (lines 347-353) explicitly establishes that loopback is shared with other local OS users and uses a 0600 token file to restrict local control routes.
- `security.py:341` — OriginPolicy.is_admin_origin checks only whether the Origin header matches http://127.0.0.1:<port> or http://localhost:<port>, which non-browser local processes control freely.
- `server.py:1900` — _require_local_control enforces LocalControlToken on /api/wakeup (line 1914) and /api/exit (line 1920), demonstrating the missing parallel control on /ws admin authentication.
- `server.py:1515` — _make_config_sync includes the full unredacted config dict (including spot_secret, disc_secret, disc_token, weather_api, bnet_secret) for admin clients.
- `server.py:2795` — _ws_save_macros accepts arbitrary action_data strings for type='app' macros without constraining them to enumerated desktop applications.
- `macro_system.py:371` — AppEnumerator.launch_app passes shlex.split(exec_cmd) directly to subprocess.Popen with start_new_session=True.

#### Blockers Recorded During Container Audit

- Container execution safety limit: unshare -rn and bwrap return ENOSYS in this container (CapEff=0, NoNewPrivs=1, Seccomp=2), preventing OS-enforced read-only target mounts, isolated loopback namespaces, and scratch confinement; target code execution is prohibited.

#### Validation Plan (Reproduce Before Fixing)

- **Local bounded fixture:** In an isolated Linux environment with two unprivileged OS users (victim running server.py --server-only on 127.0.0.1:8888 with populated dummy secrets in config.json, attacker without read access to victim's DATA_DIR), connect from the attacker user to ws://127.0.0.1:8888/ws with Host: 127.0.0.1:8888 and Origin: http://127.0.0.1:8888, send {"type":"auth"}, verify role='admin' and receipt of unredacted config_sync secrets, then send save_macros with a benign marker command (e.g., creating a scratch file) and run_macro to confirm command execution under victim's UID.
- **Owner-observed deployment check:** Verify on a multi-user Linux or Windows host whether non-owner local processes can reach 127.0.0.1:8888/ws as admin without reading local_control.token, and confirm remediation by requiring a per-run secret bound to LocalControlToken (or desktop-injected capability token) for admin WebSocket auth.

#### Remediation Blueprint & Regression Test

- **Fix:** Require an OS-user-private credential for `role='admin'` on `/ws` instead of trusting loopback IP + forgeable `Origin` alone. Recommended design: (1) On `desktop.py` (`pywebview`), expose a `DesktopApi.admin_token()` bridge method (or inject via initial loopback URL fragment / header) returning `local_control.token` (or a dedicated `0600` per-run `admin_ws.token`) only when `get_current_url()` is `http://127.0.0.1:<port>/...`; (2) On `server.py:_authenticate()`, require `token` matching `local_token.check(presented)` (or an equivalent `0600` per-run admin token) for `role='admin'` on loopback; (3) For users opening `http://127.0.0.1:<port>` in an external local browser, either prompt for one-time pairing/token paste from the desktop app or bind a short-lived `HttpOnly; SameSite=Strict` session cookie issued via a one-time token URL launched by the tray/desktop window. **Discuss UX trade-off with user before changing external browser behavior.**
- **Regression test:** In `tests/test_security.py`, assert a loopback `/ws` connection with `Origin: http://127.0.0.1:8888` and `{"type":"auth"}` WITHOUT the local admin token is rejected (or denied `role='admin'`), while presenting the valid local admin token succeeds.

---

### 2. Loopback OAuth Login Routes Disclose Shared Global State Allowing Local Account-Binding Overwrite and State Consumption

- **Fingerprint:** `server.py:oauth-login-state-disclosure-to-loopback-peers`
- **Verdict:** `needs_validation` (independently verified in Phase 3 + Phase 5; no severity assigned)
- **Subsystem(s):** `server-oauth`
- **Target Files to Patch / Test:** `server.py`, `tests/test_security.py`, `tests/test_bnet_account.py`

#### Description

The OAuth initiation and callback routes (/spotify_login, /callback, /bnet_login, /bnet_callback) enforce only _require_loopback with no LocalControlToken or browser session cookie binding, while _oauth_state() stores a single module-global state token per provider for 600 seconds and returns the same pending state to any loopback caller. Another local OS user or local non-browser process on loopback can request GET /spotify_login or GET /bnet_login without following redirects, read the active state (and client_id/redirect_uri) from the 307 Location header, and invoke /callback or /bnet_callback either to consume/DoS the victim's active login or to submit an attacker-controlled authorization code (unrestricted for Battle.net accounts; subject to Spotify app user-management allowlisting when in Development Mode) to overwrite the 0600-protected spotify_token.json or wow_characters.json files.

#### Claimed Root Cause

server.py:_oauth_state maintains a single global state per provider without binding it to a per-browser HttpOnly cookie or requiring LocalControlToken on the loopback OAuth initiation endpoints, allowing any local loopback peer to read and spend the active OAuth state.

#### Ordered Source Trace

1. **[entrypoint]** `server.py:2092` (`spotify_login`) — Loopback-only GET handler (_require_loopback at line 1894, no LocalControlToken or session cookie) returns a 307 RedirectResponse exposing _oauth_state('spotify') and client_id in Location; bnet_login at line 2193 similarly exposes _oauth_state('bnet').
2. **[propagation]** `server.py:1032` (`_oauth_state`) — Stores a single global (state, expires) entry per provider in _oauth_states (600 s TTL) and returns the same active state to any loopback requester until spent.
3. **[propagation]** `server.py:2105` (`spotify_callback`) — Loopback-only GET handler validates only the disclosed global state via _spend_oauth_state (line 2111) and calls sp.get_access_token(code, check_cache=False) (line 2120); bnet_callback (line 2202) identically validates _oauth_state('bnet') (line 2205) and calls armory.sign_in(code, _bnet_redirect()) (line 2213).
4. **[sink]** `server.py:618` (`_SpotifyTokenFile.save_token_to_cache`) — Atomically overwrites the 0600 spotify_token.json with the exchanged OAuth token; analogously, Armory._save_account (wow_addons/armory.py:665) overwrites the 0600 wow_characters.json with the attacker's BattleTag and character list.

#### Verified Line-by-Line Evidence

- `server.py:1894` — _require_loopback checks only security.is_loopback(request.client.host), with no LocalControlToken or session cookie check.
- `server.py:1036` — _oauth_state returns the existing unexpired state for a provider across all callers, enabling any loopback peer to read an in-flight state.
- `server.py:2097` — spotify_login embeds _oauth_state('spotify') in the 307 Location header returned to any loopback GET client.
- `server.py:2196` — bnet_login embeds _oauth_state('bnet') in the 307 Location header returned to any loopback GET client.
- `server.py:2120` — spotify_callback exchanges the caller-supplied code with check_cache=False, overwriting 0600 spotify_token.json.
- `wow_addons/armory.py:572` — Armory.sign_in persists the exchanged Battle.net account profile via _save_account (line 672, mode 0600), replacing wow_characters.json.
- `security.py:347` — LocalControlToken explicitly documents loopback as shared with other local OS users.

#### Blockers Recorded During Container Audit

- Container execution safety limit: unshare -rn and bwrap return ENOSYS in this container (CapEff=0, NoNewPrivs=1, Seccomp=2), preventing OS-enforced read-only target mounts, isolated loopback namespaces, and scratch confinement; target code execution is prohibited.

#### Validation Plan (Reproduce Before Fixing)

- **Local bounded fixture:** Run server.py in an isolated test harness with mocked SpotifyOAuth.get_access_token and Armory._session token/profile endpoints; from a second local OS user/client without cookies or local_control.token, issue GET /spotify_login and GET /bnet_login (no redirect follow), extract the state parameter from the 307 Location header, and call GET /callback?code=<test_code>&state=<state> and GET /bnet_callback?code=<test_code>&state=8888.<state> to confirm overwriting of 0600 spotify_token.json and wow_characters.json.
- **Owner-observed deployment check:** Confirm on a multi-user host that a non-owner local process can read active OAuth state from /bnet_login or /spotify_login and replay a valid OAuth code (or invalidate an active user login via state consumption), then verify binding OAuth state to an HttpOnly SameSite cookie plus authenticated initiation.

#### Remediation Blueprint & Regression Test

- **Fix:** (1) Bind OAuth state to an `HttpOnly; SameSite=Lax` per-flow nonce cookie set on `/spotify_login` and `/bnet_login`, and verify BOTH the `state` query param AND the matching cookie in `/callback` and `/bnet_callback` before exchanging the code; (2) Generate a fresh per-request state (keyed by cookie nonce, with a small bounded LRU e.g. max 8 entries) instead of returning a shared global `_oauth_states[provider]` to every loopback caller; (3) Gate `/spotify_login` and `/bnet_login` on a one-time short-lived launch token minted by the authenticated admin `/ws` session (e.g., via an admin WS command returning the login URL with a single-use launch nonce) so another local OS user cannot even initiate or read a state redirect.
- **Regression test:** Test that two loopback callers to `/spotify_login` / `/bnet_login` receive distinct states, that `/callback` and `/bnet_callback` reject a valid `state` when the matching `HttpOnly` cookie is missing or mismatched, and that unauthenticated loopback initiation without a launch nonce is rejected.

---

### 3. World-readable config.json and migrated Spotify token cache expose stored API secrets and OAuth tokens to local OS users

- **Fingerprint:** `server.py:save_config:config-json-world-readable-secrets`
- **Verdict:** `needs_validation` (independently verified in Phase 3 + Phase 5; no severity assigned)
- **Subsystem(s):** `server-storage`
- **Target Files to Patch / Test:** `server.py`, `tests/test_security.py`

#### Description

server.py creates DATA_DIR (~/.config/touch-dashboard) with default umask permissions and persists config.json in save_config() via plain open(tmp, 'w') followed by os.replace(), rather than security.write_private() (0600). In addition, _migrate_config() copies legacy .cache (Spotify tokens) and config.json with shutil.copy2() and merges config.json with plain open(new, 'w') without enforcing 0600. On multi-user Linux systems with default umask 0022 and traversable home directories, co-resident local OS users can read disc_token, disc_secret, spot_secret, bnet_secret, weather_api, and wow_addons.combatlog.wcl_key despite the codebase's own 0600 secret-isolation policy for paired_devices.json, local_control.token, spotify_token.json, and wow_characters.json.

#### Claimed Root Cause

save_config() writes config.json.tmp with standard open() (mode 0666 & ~umask) and atomically replaces config.json instead of using security.write_private() (os.open with 0o600), DATA_DIR is created without 0o700, and _migrate_config() preserves legacy permissions via shutil.copy2() and uses plain open() when merging.

#### Ordered Source Trace

1. **[entrypoint]** `server.py:2834` (`_ws_save_config`) — Admin WebSocket saves secrets (weather_api, spot_secret, disc_secret, bnet_secret, wow_addons) into config and calls save_config() at line 2866 (disc_token is likewise persisted via _save_token at line 734, and wow_addons.combatlog.wcl_key via _apply_wow_settings at line 3494).
2. **[propagation]** `server.py:271` (`module`) — os.makedirs(DATA_DIR, exist_ok=True) creates ~/.config/touch-dashboard with default mode (0777 & ~umask, typically 0755) without restricting directory access to 0700.
3. **[propagation]** `server.py:394` (`_migrate_config`) — Migrates legacy BASE_DIR/config.json and BASE_DIR/.cache (SPOTIFY_CACHE_FILE, line 390) via shutil.copy2(old, new) without chmod 0600, and merges config.json with plain open(new, 'w') at line 403.
4. **[sink]** `server.py:420` (`save_config`) — Opens config.json.tmp with plain open(tmp, 'w', encoding='utf-8') (mode 0666 & ~umask, typically 0644) and atomically replaces CONFIG_FILE at line 422, exposing secrets and undoing any manual chmod 0600 on config.json.

#### Verified Line-by-Line Evidence

- `server.py:271` — os.makedirs(DATA_DIR, exist_ok=True) uses default directory permissions.
- `server.py:390` — _migrate_config() copies legacy .cache to SPOTIFY_CACHE_FILE with shutil.copy2() at line 394 and merges config.json with plain open(new, 'w') at line 403.
- `server.py:420` — save_config() writes config.json.tmp with open(tmp, 'w', encoding='utf-8') and replaces CONFIG_FILE at line 422 instead of calling security.write_private().
- `server.py:733` — restart_discord_ipc._save_token() stores live Discord OAuth disc_token in config and persists it via save_config() at line 734.
- `wow_addons/modules/combatlog.py:59` — wcl_key is explicitly marked private in MODULE.private yet persisted inside config.json via _apply_wow_settings() at server.py:3493-3494.
- `security.py:93` — security.write_private() explicitly enforces 0o600 for paired_devices.json (line 132) and local_control.token (line 362) against other local OS users (documented at lines 348-352).

#### Blockers Recorded During Container Audit

- Container execution sandbox unavailable: bwrap and unshare -rn return ENOSYS under CapEff=0, NoNewPrivs=1, Seccomp=2, so executing target code to verify runtime file modes under a realistic umask is prohibited.

#### Validation Plan (Reproduce Before Fixing)

- **Local bounded fixture:** In an isolated Linux environment with umask 0022 and a fresh temporary HOME, invoke server.save_config() and server._migrate_config() with sample secrets, then verify with stat(1) that ~/.config/touch-dashboard is 0755 and config.json (and migrated spotify_token.json) have mode 0644 (world-readable) even if config.json was previously chmod 0600.
- **Owner-observed deployment check:** Inspect permissions of $HOME, $HOME/.config, $HOME/.config/touch-dashboard, config.json, and spotify_token.json on a target multi-user Linux host to verify whether another unprivileged OS user can traverse and read config.json.

#### Remediation Blueprint & Regression Test

- **Fix:** (1) Create `DATA_DIR` with `os.makedirs(DATA_DIR, mode=0o700, exist_ok=True)` and harden existing `DATA_DIR` permissions on POSIX (`os.chmod(DATA_DIR, 0o700)` ignoring `OSError` on non-POSIX/unsupported FS); (2) Replace `save_config()`'s plain `open(tmp, 'w')` + `os.replace()` with `security.write_private(CONFIG_FILE, json.dumps(config, indent=2))` (`0o600` atomic write-then-replace); (3) In `_migrate_config()`, use `security.write_private()` when merging/writing `config.json` and `os.chmod(new, 0o600)` after copying legacy `.cache` → `SPOTIFY_CACHE_FILE` (and enforce `0o600` on existing `CONFIG_FILE` and `SPOTIFY_CACHE_FILE` on startup).
- **Regression test:** In `tests/test_security.py` (POSIX), set `umask(0o022)`, call `save_config()` and `_migrate_config()` in a temp `DATA_DIR`, and assert `stat.S_IMODE(os.stat(path).st_mode) == 0o600` for `config.json` and `spotify_token.json` and `0o700` for `DATA_DIR`.

---

### 4. Unverified /tmp Discord IPC socket hijack discloses live Discord OAuth token and allows unsolicited AUTHORIZE code exchange

- **Fingerprint:** `discord_ipc.py:connect:tmp-socket-hijack-token-disclosure`
- **Verdict:** `needs_validation` (independently verified in Phase 3 + Phase 5; no severity assigned)
- **Subsystem(s):** `server-oauth`, `server-storage`
- **Target Files to Patch / Test:** `discord_ipc.py`, `server.py`, `tests/test_discord.py`

#### Description

On Linux, DiscordIPC._get_pipe_paths() appends world-writable /tmp to its runtime search paths and enumerates /tmp/discord-ipc-0..9 (as well as /tmp/app/... and /tmp/snap/...). When real Discord is not running in XDG_RUNTIME_DIR or /run/user/<uid>, DiscordIPC.loop() retries connect() every 5 seconds and connects to any attacker-created socket in /tmp without checking file ownership (st_uid) or peer credentials (SO_PEERCRED). Upon receiving any non-empty JSON object in reply to the handshake, connect() immediately calls _authenticate(), transmitting the victim's live Discord OAuth access_token (with RPC voice/video/screenshare/notifications scopes) to the rogue peer. Additionally, _handle() processes any unsolicited {'cmd': 'AUTHORIZE', 'data': {'code': ...}} frame without checking auth_pending or nonce, exchanging an attacker-supplied OAuth code using the victim's client_id and client_secret, persisting the resulting token, and sending it back via _authenticate().

#### Claimed Root Cause

DiscordIPC._get_pipe_paths() falls back to world-writable /tmp, connect() performs no st_uid or SO_PEERCRED peer verification before sending access_token in _authenticate(), and _handle() fails to verify auth_pending or nonce before calling exchange_code() on incoming AUTHORIZE messages.

#### Ordered Source Trace

1. **[entrypoint]** `discord_ipc.py:93` (`DiscordIPC._get_pipe_paths`) — Appends world-writable '/tmp' to Unix socket discovery bases and adds any existing /tmp/discord-ipc-0..9 (or Flatpak/Snap subpaths under /tmp) at line 104.
2. **[propagation]** `discord_ipc.py:219` (`DiscordIPC.connect`) — Connects AF_UNIX socket to the discovered /tmp path without checking os.stat(path).st_uid or SO_PEERCRED, sends handshake opcode 0 with client_id (line 223), accepts any truthy JSON response (lines 224-226), and invokes self._authenticate() at line 235.
3. **[sink]** `discord_ipc.py:301` (`DiscordIPC._authenticate`) — Sends {'cmd': 'AUTHENTICATE', 'args': {'access_token': self.access_token}, ...} directly to the unverified peer socket (and _handle() at lines 388-390 unconditionally exchanges unsolicited AUTHORIZE codes via exchange_code() and re-invokes _authenticate()).

#### Verified Line-by-Line Evidence

- `discord_ipc.py:93` — bases += [f'/run/user/{os.getuid()}', '/tmp'] includes world-writable /tmp in IPC discovery.
- `discord_ipc.py:104` — Checks only os.path.exists(candidate) with no ownership or socket-type verification.
- `discord_ipc.py:218` — connect() opens AF_UNIX socket and connects (lines 218-237) without st_uid or SO_PEERCRED validation; any truthy JSON reply triggers _authenticate() at line 235.
- `discord_ipc.py:301` — _authenticate() sends self.access_token in plaintext JSON (lines 301-305) to the connected peer.
- `discord_ipc.py:388` — _handle() calls self.exchange_code(data['code']) and self._authenticate() on any incoming cmd=='AUTHORIZE' frame containing 'code' without verifying auth_pending or nonce == 'AUTHORIZE_REQ'.
- `server.py:1859` — lifespan() automatically starts restart_discord_ipc() (lines 722-761), running DiscordIPC.loop() every 5 seconds with config['disc_token'].

#### Blockers Recorded During Container Audit

- Container execution sandbox unavailable: bwrap and unshare -rn return ENOSYS under CapEff=0, NoNewPrivs=1, Seccomp=2, prohibiting execution of DiscordIPC against a mock Unix socket listener in /tmp.

#### Validation Plan (Reproduce Before Fixing)

- **Local bounded fixture:** On a Linux host with two unprivileged test users (or a local test harness in an isolated environment), bind a mock AF_UNIX server at /tmp/discord-ipc-0 (chmod 0666) while no Discord socket exists in XDG_RUNTIME_DIR, run DiscordIPC with a dummy access_token, reply to opcode 0 with framed JSON {"evt":"READY"}, and confirm the listener receives the AUTHENTICATE frame containing the dummy access_token and that sending an unsolicited {"cmd":"AUTHORIZE","data":{"code":"test"}} triggers exchange_code().
- **Owner-observed deployment check:** After patching DiscordIPC to drop the /tmp fallback, verify socket st_uid and SO_PEERCRED against os.getuid(), and require tracked auth_pending/nonce validation for AUTHORIZE, confirm on a multi-user Linux host with a dummy test token that another local user's /tmp/discord-ipc-0 listener receives no connection or token.

#### Remediation Blueprint & Regression Test

- **Fix:** (1) Remove world-writable `/tmp` from `_get_pipe_paths()` fallback bases (or, if retained strictly for legacy Flatpak/Snap, require BOTH `os.lstat(candidate)` to be `S_ISSOCK` with `st_uid == os.getuid()` AND verify peer UID via `sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i'))` matching `os.getuid()` immediately after `connect()` BEFORE sending opcode 0 or `AUTHENTICATE`); (2) Verify the handshake reply is specifically `evt == 'READY'` (not any truthy dict) before calling `_authenticate()`; (3) Generate a cryptographically random per-request nonce (`secrets.token_urlsafe(16)`) when initiating `AUTHORIZE` (stored in `self._auth_nonce` + `self.auth_pending = True`), and in `_handle()` ignore any `cmd == 'AUTHORIZE'` frame unless `self.auth_pending` is True and `hmac.compare_digest(str(res.get('nonce') or ''), self._auth_nonce)` holds (clearing `_auth_nonce` on consumption).
- **Regression test:** In `tests/test_discord.py`, verify `_get_pipe_paths()` excludes non-owned `/tmp` sockets, `connect()` rejects a socket whose peer UID check fails (stubbed `SO_PEERCRED`), handshake rejects non-READY replies, and `_handle()` ignores unsolicited `AUTHORIZE` frames or mismatched nonces.

---

### 5. Unauthenticated Windows named pipe connections leak Discord OAuth token, accept unsolicited AUTHORIZE frames, and allow pipe server impersonation

- **Fingerprint:** `discord_ipc.py:connect:windows-named-pipe-peer-auth-and-impersonation`
- **Verdict:** `needs_validation` (independently verified in Phase 3 + Phase 5; no severity assigned)
- **Subsystem(s):** `desktop-ipc`
- **Target Files to Patch / Test:** `discord_ipc.py`, `soundpad.py`, `tests/test_discord.py`, `tests/test_soundpad.py`

#### Description

On Windows, discord_ipc.py enumerates machine-wide \\.\pipe\discord-ipc-0..9 (lines 84-86) and opens them via Python's open(path, 'r+b', buffering=0) (line 214) without verifying the pipe server's PID/owner SID (GetNamedPipeServerProcessId) and without passing SECURITY_SQOS_PRESENT|SECURITY_ANONYMOUS (defaulting to SECURITY_IMPERSONATION). Upon receiving any truthy handshake response (lines 223-226), connect() calls _authenticate() (line 235), transmitting the victim's plaintext Discord OAuth access_token (lines 301-305) to the pipe server. Additionally, _handle() (lines 388-390) accepts unsolicited AUTHORIZE frames carrying an OAuth code without checking nonce or auth_pending, calling exchange_code() with client_secret and re-sending the resulting token via _authenticate(). soundpad.py (lines 35, 210-213) similarly opens machine-wide \\.\pipe\sp_remote_control via open(PIPE, 'r+b', buffering=0) without peer verification or anonymous SQOS.

#### Claimed Root Cause

Both DiscordIPC.connect() and soundpad._open_pipe() open machine-wide Windows named pipes with bare open(..., 'r+b', buffering=0), omitting SECURITY_SQOS_PRESENT|SECURITY_ANONYMOUS and server-owner verification, while DiscordIPC._authenticate() sends plaintext OAuth tokens and _handle() processes unverified AUTHORIZE frames.

#### Ordered Source Trace

1. **[entrypoint]** `discord_ipc.py:85` (`DiscordIPC._get_pipe_paths`) — Enumerates machine-wide Windows named pipes \\.\pipe\discord-ipc-0 through 9 (lines 84-86) without ownership checks.
2. **[propagation]** `discord_ipc.py:214` (`DiscordIPC.connect`) — Opens the pipe via open(path, 'r+b', buffering=0) with default SECURITY_IMPERSONATION QoS and no GetNamedPipeServerProcessId/owner-SID verification, then calls _authenticate() at line 235 after any truthy reply.
3. **[propagation]** `discord_ipc.py:388` (`DiscordIPC._handle`) — Accepts unsolicited AUTHORIZE frames containing data['code'] without validating nonce or auth_pending, invoking exchange_code() (line 389) with client_secret and calling _authenticate() (line 390).
4. **[sink]** `discord_ipc.py:301` (`DiscordIPC._authenticate`) — Transmits plaintext self.access_token in an AUTHENTICATE IPC frame (lines 301-305) to the unverified pipe server, which also receives a default SECURITY_IMPERSONATION client handle.

#### Verified Line-by-Line Evidence

- `discord_ipc.py:85` — Enumerates \\.\pipe\discord-ipc-0..9 via os.path.exists(p) (lines 84-86) in the global Windows named-pipe namespace.
- `discord_ipc.py:214` — Opens the pipe with open(path, 'r+b', buffering=0) with no CreateFileW SECURITY_SQOS_PRESENT|SECURITY_ANONYMOUS flags and no GetNamedPipeServerProcessId check.
- `discord_ipc.py:301` — _authenticate() sends {'cmd': 'AUTHENTICATE', 'args': {'access_token': self.access_token}, ...} (lines 301-305) immediately after handshake.
- `discord_ipc.py:388` — _handle() processes any cmd == 'AUTHORIZE' with 'code' in data (lines 388-390) without verifying nonce == 'AUTHORIZE_REQ' or auth_pending.
- `soundpad.py:35` — Defines PIPE = r'\\.\pipe\sp_remote_control' and opens it via open(PIPE, 'r+b', buffering=0) at line 213 without peer authentication or anonymous SQOS.

#### Blockers Recorded During Container Audit

- Container sandbox blocker: unshare -rn and bwrap return ENOSYS in this container (CapEff=0, NoNewPrivs=1, Seccomp=2), prohibiting execution of target code.
- Host environment blocker: validating Windows named-pipe squatting, token capture, and ImpersonateNamedPipeClient requires a Windows host.

#### Validation Plan (Reproduce Before Fixing)

- **Local bounded fixture:** On a Windows host with Discord closed (or occupying a higher slot), create \\.\pipe\discord-ipc-0 from a separate local user account, return a minimal READY JSON reply to opcode 0, and observe Detent transmitting its plaintext Discord OAuth access_token and accepting an unsolicited AUTHORIZE frame while exposing default SECURITY_IMPERSONATION QoS.
- **Owner-observed deployment check:** Verify that opening pipes via CreateFileW with SECURITY_SQOS_PRESENT|SECURITY_ANONYMOUS, validating GetNamedPipeServerProcessId matches the current user SID, and requiring a tracked nonce/auth_pending state for AUTHORIZE blocks cross-user interception and impersonation.

#### Remediation Blueprint & Regression Test

- **Fix:** (1) On Windows, open `\\.\pipe\discord-ipc-*` (`discord_ipc.py`) and `\\.\pipe\sp_remote_control` (`soundpad.py`) via Win32 `CreateFileW` with `dwFlagsAndAttributes = SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS` (0x00100000 | 0x00000000) instead of Python's `open(path, 'r+b', buffering=0)` (which defaults to `SECURITY_IMPERSONATION`), then wrap the handle via `msvcrt.open_osfhandle` / `os.fdopen`; (2) Immediately verify the pipe server process owner SID via `GetNamedPipeServerProcessId(handle)` → `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` → `OpenProcessToken(TOKEN_QUERY)` → `GetTokenInformation(TokenUser)` and compare with the current process's own user SID (`EqualSid`), closing the handle immediately on mismatch; (3) Share the `auth_pending` + random nonce verification fix in `DiscordIPC._handle()`.
- **Regression test:** Add unit tests in `tests/test_discord.py` and `tests/test_soundpad.py` mocking Win32 `CreateFileW` / `GetNamedPipeServerProcessId` / SID comparison to assert `SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS` flags are passed and mismatched server SIDs are refused before sending any frame.

---

### 6. Windows Global\ single-instance mutex allows cross-user launch DoS, foreground grant, and local_control.token disclosure

- **Fingerprint:** `desktop.py:launch_desktop:global-mutex-squatting-and-token-leak`
- **Verdict:** `needs_validation` (independently verified in Phase 3 + Phase 5; no severity assigned)
- **Subsystem(s):** `desktop-ipc`
- **Target Files to Patch / Test:** `desktop.py`, `packaging/windows/Detent.iss`, `tests/test_windows.py`

#### Description

On Windows, desktop.py:launch_desktop() (lines 343-354) creates a machine-wide Global\TouchDashboard_Mutex_{port} named mutex and treats ERROR_ACCESS_DENIED (5) identically to ERROR_ALREADY_EXISTS (183). Because standard users can create named mutexes in Global\ with restrictive default DACLs, another local OS user on a multi-user Windows machine (a principal explicitly in scope per security.py:350-352) can pre-create the mutex, causing the victim's Detent process to enter _wake_existing_instance() (lines 287-300) and terminate via os._exit(0) (persistent startup DoS). _wake_existing_instance() also calls AllowSetForegroundWindow(-1) (ASFW_ANY) and sends POST http://127.0.0.1:{port}/api/wakeup with Authorization: Bearer <local_control.token>; if the attacker listens on 127.0.0.1:{port}, this discloses the persisted local_control.token (from the prior run, as server.py:1685 rotates without deleting on exit, or the live token if the victim's server is bound to 0.0.0.0:{port} without SO_EXCLUSIVEADDRUSE).

#### Claimed Root Cause

launch_desktop() uses the machine-wide Global\ mutex namespace instead of a session/user-scoped name and treats ERROR_ACCESS_DENIED as a legitimate running instance of the same user, triggering AllowSetForegroundWindow(-1), unauthenticated loopback Bearer token transmission, and immediate exit.

#### Ordered Source Trace

1. **[entrypoint]** `desktop.py:344` (`launch_desktop`) — Constructs machine-wide mutex name Global\TouchDashboard_Mutex_{port} shared across all Windows sessions and users.
2. **[propagation]** `desktop.py:352` (`launch_desktop`) — Treats ERROR_ACCESS_DENIED (5) from CreateMutexW identically to ERROR_ALREADY_EXISTS (183), calling _wake_existing_instance(port, data_dir) at line 353 and exiting via os._exit(0) at line 354.
3. **[propagation]** `desktop.py:287` (`_wake_existing_instance`) — Calls ctypes.windll.user32.AllowSetForegroundWindow(-1) (ASFW_ANY), granting foreground-window permission to any process.
4. **[sink]** `desktop.py:300` (`_wake_existing_instance`) — Sends POST http://127.0.0.1:{port}/api/wakeup with Authorization: Bearer <security.read_local_token(data_dir)> (lines 296-298) to an unverified local listener on 127.0.0.1:{port}.

#### Verified Line-by-Line Evidence

- `desktop.py:344` — mutex_name = f'Global\\TouchDashboard_Mutex_{port}' uses the Global\ object namespace.
- `desktop.py:352` — if last_err in (ERROR_ALREADY_EXISTS, ERROR_ACCESS_DENIED) or not _mutex: triggers _wake_existing_instance(port, data_dir) and os._exit(0).
- `desktop.py:287` — AllowSetForegroundWindow(-1) is invoked before verifying any target process ID.
- `desktop.py:298` — Reads local_control.token via security.read_local_token(data_dir) and transmits it in the Authorization Bearer header to http://127.0.0.1:{port}/api/wakeup.
- `security.py:350` — LocalControlToken docstring explicitly states loopback /api/exit and /api/wakeup must be protected against other OS users.
- `server.py:1685` — lifespan() rotates local_control.token on startup; server.py binds 0.0.0.0 by default (line 4309) and never deletes local_control.token on exit.

#### Blockers Recorded During Container Audit

- Container sandbox blocker: unshare -rn and bwrap return ENOSYS in this container (CapEff=0, NoNewPrivs=1, Seccomp=2), prohibiting execution of target code.
- Host environment blocker: verifying cross-user Windows CreateMutexW ERROR_ACCESS_DENIED behavior and 127.0.0.1 port shadowing requires a multi-user Windows host.

#### Validation Plan (Reproduce Before Fixing)

- **Local bounded fixture:** On a Windows host with two standard user accounts, have User A create Global\TouchDashboard_Mutex_8888 and listen on 127.0.0.1:8888, then launch Detent as User B and observe User B exiting via os._exit(0) after posting Authorization: Bearer <token> to User A's listener.
- **Owner-observed deployment check:** Verify that switching to a Local\ session-scoped or user-SID-namespaced mutex and only waking on ERROR_ALREADY_EXISTS prevents cross-user launch blocking and token disclosure.

#### Remediation Blueprint & Regression Test

- **Fix:** (1) Change the Windows mutex name in `desktop.py:344` and `packaging/windows/Detent.iss:92` from `Global\TouchDashboard_Mutex_{port}` to `Local\TouchDashboard_Mutex_{port}` (session-scoped, isolated per Windows logon session); (2) In `desktop.py:352`, only treat `ERROR_ALREADY_EXISTS` (183) as a same-user duplicate instance — do NOT treat `ERROR_ACCESS_DENIED` (5) as a trusted running instance and do NOT call `_wake_existing_instance()` on `ERROR_ACCESS_DENIED`; (3) In `_wake_existing_instance()`, stop calling `AllowSetForegroundWindow(-1)` (`ASFW_ANY`) — if needed, pass the specific PID from a `0600` user-private PID file or let the running instance handle focus; (4) Apply `ProxyHandler({})` on Linux as well as Windows in `_wake_existing_instance()`, and delete `local_control.token` on clean shutdown.
- **Regression test:** In `tests/test_windows.py`, verify mutex uses `Local\` prefix, `ERROR_ACCESS_DENIED` does not call `_wake_existing_instance()`, `AllowSetForegroundWindow(-1)` is not called, and `_wake_existing_instance()` uses `ProxyHandler({})` on both Linux and Windows.

---

### 7. soundpad.find_exe trusts any running soundpad.exe process path and secondary Steam libraries ahead of ProgramFiles before subprocess.Popen

- **Fingerprint:** `soundpad.py:find_exe:process-name-and-steam-path-exec-hijack`
- **Verdict:** `needs_validation` (independently verified in Phase 3 + Phase 5; no severity assigned)
- **Subsystem(s):** `desktop-ipc`
- **Target Files to Patch / Test:** `soundpad.py`, `tests/test_soundpad.py`

#### Description

On Windows, soundpad.py:find_exe() (lines 242-255) first iterates psutil.process_iter(['name', 'exe']) and returns the executable path of the first running process named soundpad.exe without verifying process owner SID, integrity level, trusted install location, or Authenticode signature. If none is found, it checks Steam libraries parsed from libraryfolders.vdf (_steam_libraries(), lines 225-239, 251), which commonly reside on shared/non-system drives writable by standard users, ahead of ProgramFiles and ProgramFiles(x86) (lines 252-254). When Soundpad's pipe is not alive, soundpad.start() (lines 277-285) executes subprocess.Popen([exe], cwd=os.path.dirname(exe)). This is reachable from paired devices via play_clip (server.py:3188 -> 3713) or a configured app_soundpad macro (server.py:2828-2829 -> 4012). Another local user running a decoy soundpad.exe (with a permissive process DACL granting PROCESS_QUERY_LIMITED_INFORMATION, or against an elevated Detent instance) or planting Soundpad.exe in a writable secondary Steam library can hijack execution into the victim's (or elevated) security context.

#### Claimed Root Cause

find_exe() resolves the target binary solely by process name via psutil without owner/path/signature checks and prioritizes secondary Steam libraries over ProgramFiles, passing the untrusted path directly to subprocess.Popen() in start().

#### Ordered Source Trace

1. **[entrypoint]** `server.py:3188` (`_ws_play_clip`) — WebSocket play_clip handler (accessible to paired devices, excluded from ADMIN_ACTIONS at line 3580; similarly app_soundpad macros via _ws_run_macro at line 2816 -> _run_macro at lines 2828-2829 -> 4012) initiates Soundpad playback.
2. **[propagation]** `server.py:3713` (`_play_clip`) — Invokes _soundpad_mod.play_pad(soundpad_rc, pad, speakers, mic), which calls soundpad.start(sp) at soundpad.py:271 when Soundpad's pipe is unavailable.
3. **[propagation]** `soundpad.py:246` (`find_exe`) — Iterates psutil.process_iter(['name', 'exe']) (lines 246-248) returning the first soundpad.exe path with no owner-SID, integrity, path, or signature verification, and otherwise checks Steam libraries from libraryfolders.vdf (lines 225-239, 251) ahead of ProgramFiles (lines 252-254).
4. **[sink]** `soundpad.py:284` (`start`) — Executes subprocess.Popen([exe], ..., cwd=os.path.dirname(exe) or None) with Detent's privileges.

#### Verified Line-by-Line Evidence

- `soundpad.py:246` — find_exe() returns p.info['exe'] for the first process with name.lower() == 'soundpad.exe' without checking owner SID, path, or Authenticode signature.
- `soundpad.py:251` — Steam library candidates from _steam_libraries() (reading libraryfolders.vdf at lines 235-236) are searched before ProgramFiles / ProgramFiles(x86) (lines 252-254).
- `soundpad.py:284` — start() invokes subprocess.Popen([exe], ..., cwd=os.path.dirname(exe) or None) when sp.alive() is False.
- `server.py:3188` — _ws_play_clip is not listed in ADMIN_ACTIONS (lines 3580-3585) and reaches _soundpad_mod.play_pad at line 3713.
- `server.py:4012` — _handle_action handles action == 'app_soundpad' (reachable via configured macro at lines 2828-2829) by calling _soundpad_mod.start(soundpad_rc).

#### Blockers Recorded During Container Audit

- Container sandbox blocker: unshare -rn and bwrap return ENOSYS in this container (CapEff=0, NoNewPrivs=1, Seccomp=2), prohibiting execution of target code.
- Host environment blocker: validating Windows cross-user psutil process-DACL visibility, Steam libraryfolders.vdf resolution, and subprocess.Popen hijack requires a Windows host.

#### Validation Plan (Reproduce Before Fixing)

- **Local bounded fixture:** On a Windows host with Soundpad stopped, run a benign decoy soundpad.exe from a shared directory (granting Everyone PROCESS_QUERY_LIMITED_INFORMATION on its process handle, or targeting an elevated Detent instance) without opening \\.\pipe\sp_remote_control, trigger play_clip or app_soundpad, and confirm Detent spawns the decoy executable under the victim user's context.
- **Owner-observed deployment check:** Verify that find_exe() restricts candidates to trusted install paths / same-user owner SID / Authenticode-signed Leppsoft binaries and checks ProgramFiles before writable secondary directories.

#### Remediation Blueprint & Regression Test

- **Fix:** (1) Remove or harden the `psutil.process_iter()` fallback in `soundpad.py:find_exe()` — if retained, verify that the running process has the same Windows user SID (or higher/matching trusted path), resides inside a trusted install root (`ProgramFiles`, `ProgramFiles(x86)`, or verified Steam install), and is not running at a lower integrity level; (2) Reorder search priority so trusted read-only `ProgramFiles` / `ProgramFiles(x86)` paths are checked BEFORE secondary Steam libraries from `libraryfolders.vdf`, and optionally verify the Authenticode signature (`WinVerifyTrust`) or only allow user-confirmed/admin-configured `soundpad_exe` paths; (3) On Windows, never pass `cwd` to a world-writable directory without verifying the executable path first.
- **Regression test:** In `tests/test_soundpad.py`, add tests ensuring `find_exe()` rejects an untrusted running `soundpad.exe` path (e.g. `C:\Users\Public\soundpad.exe`) and checks `ProgramFiles` before secondary Steam libraries.

---

## Batch 2 — WoW Plugin Keystroke Injection, Focus Races & Clipboard Exfiltration

### 8. WowAddons.send() fails open when screen.front() returns None, allowing paired devices to inject text and Enter into focused non-WoW windows

- **Fingerprint:** `wow_addons/__init__.py:send:fail-open-front-none-injection`
- **Verdict:** `needs_validation` (independently verified in Phase 3 + Phase 5; no severity assigned)
- **Subsystem(s):** `wow-plugin`
- **Target Files to Patch / Test:** `wow_addons/__init__.py`, `wow_addons/screen.py`, `wow_addons/screen_win.py`, `tests/test_wow.py`, `tests/test_wow_companion.py`

#### Description

WebSocket message `wow_addon_action` is permitted for paired devices (`role='device'`) because it is registered in `WS_HANDLERS` (`server.py:3558`) and excluded from `ADMIN_ACTIONS` (`server.py:3580-3585`). All WoW modules including `wowgame` default to enabled in `WowAddons.clean_settings()` (`wow_addons/__init__.py:638`) even when WoW is not installed (`wow_path` empty). `WowAddons.send()` (`wow_addons/__init__.py:1101`) checks `if self.screen.front() is False:` rather than requiring `True`, so any `None` return fails open and falls through to `_chat()` (`wow_addons/__init__.py:1139,1157-1176`), which writes the formatted command line (e.g., `wow_say` at `wow_addons/modules/wowgame.py:55`, accepting up to 200 characters via `chat_text()` which strips `"`, `\`, `|`, and control characters but allows `;`, `&`, `$`, `(`, `)`, `` ` ``, `'`, `>`, `<`) to the host clipboard and sends `KEY_ENTER`, `KEY_LEFTCTRL`+`KEY_V`, and `KEY_ENTER` via `MacroSystem.press`. `front()` returns `None` in `NoScreen.front()` (`wow_addons/screen.py:107`), in `X11Screen.front()` (`wow_addons/screen.py:316-328`) when `DISPLAY` is unset or X11 connection fails (while `evdev` UInput at `macro_system.py:192` and `wl-copy` at `wow_addons/clipboard.py:29` still work on pure Wayland), when `_NET_ACTIVE_WINDOW` is missing/short, or when WoW runs under Wayland-native Wine (`wow_running()` is `True` with no X11 window), and in `WinScreen.front()` (`wow_addons/screen_win.py:171-189`) when WoW runs without a matched HWND or `_guarded()` catches an API error. Strongest visible control: when X11 is connected and WoW is not running, `X11Screen.front()` returns `False` (`screen.py:320`), blocking injection; however, the control fails open whenever `front()` cannot determine window state (`None`).

#### Claimed Root Cause

WowAddons.send() checks `if self.screen.front() is False:` instead of failing closed (`if self.screen.front() is not True:`), treating indeterminate foreground-window status (`None`) as permission to inject clipboard text and keystrokes into the active OS window.

#### Ordered Source Trace

1. **[entrypoint]** `server.py:3462` (`_ws_wow_addon_action`) — Paired device sends WebSocket `wow_addon_action` with `command='wow_say'` and attacker-controlled `args.text`; allowed by `_refusal()` (`server.py:2744`) because `wow_addon_action` is omitted from `ADMIN_ACTIONS` (`server.py:3580-3585`).
2. **[propagation]** `wow_addons/__init__.py:1036` (`WowAddons.run_ex`) — Resolves `wow_say` from the default-enabled `wowgame` module (`__init__.py:638`), validates `args.text` (up to 200 chars via `chat_text`), and calls `ctx.send()` -> `WowAddons.send()`.
3. **[propagation]** `wow_addons/__init__.py:1101` (`WowAddons.send`) — Evaluates `if self.screen.front() is False:`, which does not raise `CommandError('not_front')` when `front()` returns `None`.
4. **[propagation]** `wow_addons/screen.py:316` (`X11Screen.front`) — Returns `None` when `_connect()` fails (e.g., `DISPLAY` unset), when `wow_running()` is `True` without an X11 window, when `_NET_ACTIVE_WINDOW` is missing/short (lines 320-323), or on error; `NoScreen.front()` (`screen.py:107`) and `WinScreen.front()` (`screen_win.py:171-189`) also return `None`.
5. **[sink]** `wow_addons/__init__.py:1165` (`WowAddons._chat`) — Writes the `/s <text>` line to the host clipboard via `self.clipboard.set_text(line)` and injects `KEY_ENTER`, `KEY_LEFTCTRL`+`KEY_V`, and `KEY_ENTER` (lines 1168-1172) into whichever desktop window currently has focus.

#### Verified Line-by-Line Evidence

- `server.py:3580` — `ADMIN_ACTIONS` does not include `wow_addon_action`, leaving it accessible to paired `device` clients via `WS_HANDLERS` (`server.py:3558`) and `_refusal()` (`server.py:2744`).
- `wow_addons/__init__.py:638` — `out['modules'] = {mid: toggles.get(mid) is not False for mid in self.modules}` enables `wowgame` by default even when WoW is not configured or installed.
- `wow_addons/modules/wowgame.py:55` — `wow_say` defines `/s {text}` with `TEXT = Arg('text', max_len=200)` (`wowgame.py:21`) and `via='game'`.
- `wow_addons/__init__.py:1101` — `if self.screen.front() is False: raise CommandError('not_front')` fails open when `screen.front()` returns `None`, reaching `self._chat(lines)` at line 1139.
- `wow_addons/screen.py:107` — `NoScreen.front()` unconditionally returns `None`; `X11Screen.front()` (`screen.py:316-328`) returns `None` on unset `DISPLAY`, Wayland-native Wine, empty `_NET_ACTIVE_WINDOW`, or XCB error.
- `wow_addons/screen_win.py:187` — `WinScreen.front()` returns `None` when `api.running()` is `True` without a matched HWND (line 187) or when `_guarded()` catches an API error (lines 171-178).

#### Blockers Recorded During Container Audit

- Container execution safety limit: `unshare -rn` and `bwrap` return ENOSYS (`CapEff=0`, `NoNewPrivs=1`, `Seccomp=2`), prohibiting execution of target-controlled code or live host keyboard/clipboard injection tests.

#### Validation Plan (Reproduce Before Fixing)

- **Local bounded fixture:** In a sandboxed Linux/Wayland or stubbed test harness (without `DISPLAY` or with `NoScreen()`), connect a paired `device` WebSocket client, send `{"type": "wow_addon_action", "command": "wow_say", "args": {"text": "hello; echo test"}}`, and verify that `WowAddons.send()` does not raise `not_front` and invokes `clipboard.set_text('/s hello; echo test')` followed by `KEY_ENTER`, `KEY_LEFTCTRL`+`KEY_V`, `KEY_ENTER`.
- **Owner-observed deployment check:** On a pure-Wayland Linux host (with `evdev` UInput and `wl-clipboard`, `DISPLAY` unset) or a host running Wayland-native Wine with a non-WoW editor/terminal focused, send `wow_addon_action` (`wow_say`) from a paired device and confirm the text is pasted and submitted with Enter into the focused non-WoW window.

#### Remediation Blueprint & Regression Test

- **Fix:** (1) Change `WowAddons.send()` (`wow_addons/__init__.py:1101`) and `WowAddons.sync()` (`__init__.py:1149`) from `if self.screen.front() is False:` to fail-closed: `if self.screen.front() is not True: raise CommandError('not_front')` (only allowing a bypass if an explicit admin-only opt-in setting is enabled, defaulted to `False`); (2) Do not enable WoW modules (`wowgame`, `nsrt`, etc.) for paired devices when `wow_path` is unconfigured unless explicitly enabled by admin, or fail closed on `wow_addon_action` key/clipboard injection when WoW is not detected.
- **Regression test:** In `tests/test_wow.py`, verify that `NoScreen()` and `screen.front() -> None` raise `CommandError('not_front')` and NEVER write to the clipboard or call `send_keys`.

---

### 9. Paired devices can exfiltrate host PC clipboard contents matching loose key prefixes via nsrt_paste

- **Fingerprint:** `wow_addons/modules/nsrt.py:_paste:device-clipboard-exfiltration`
- **Verdict:** `needs_validation` (independently verified in Phase 3 + Phase 5; no severity assigned)
- **Subsystem(s):** `repo-wide-wildcard`, `wow-plugin`
- **Target Files to Patch / Test:** `wow_addons/modules/nsrt.py`, `wow_addons/__init__.py`, `server.py`, `tests/test_wow.py`, `tests/test_security.py`

#### Description

The `nsrt_paste` command (`wow_addons/modules/nsrt.py:262`) is reachable by any paired `device` client via `wow_addon_action` (`server.py:3462,3558`; omitted from `ADMIN_ACTIONS` at `server.py:3580-3585`), and the `nsrt` module defaults to enabled (`wow_addons/__init__.py:638`) even when WoW is not installed or running. When `args.text` is omitted or empty, `_paste()` (`wow_addons/modules/nsrt.py:232`) reads the live host PC clipboard via `ctx.clipboard_text()` (`wow_addons/__init__.py:541-542` -> `wow_addons/clipboard.py:53`) without checking admin role, user confirmation, or WoW foreground state. Although `parse_note()` (`nsrt.py:109-144`) is explicitly intended to prevent leaking non-note clipboard secrets ('so a password on the clipboard never shows as a note'), `_fields()` (`nsrt.py:73-89`) and `parse_note()` (`nsrt.py:124-131`) set `structured = True` on any single line starting with `name:` (case-insensitive, without `time:`/`text:`), `encounterid:`, or `time:<digits|mm:ss>`. Once `structured` is `True`, lines 136-144 copy up to `MAX_ENTRIES = 400` other lines (each up to `TEXT_MAX = 240` characters after `_WOW_CODES` and `chat_text()` strip `"`, `\`, `|`, and control characters) into `notes`, which `server.py:3485` (`_broadcast_wow_live` -> `nsrt.view()` at `nsrt.py:200-221`) immediately broadcasts back to the paired device in `wow_nsrt_update`. Common multi-line secrets and configs (YAML manifests, Kubernetes Secrets, Docker Compose, GitHub Actions, credential records with a `Name:` line) satisfy this check and can be harvested silently by polling `nsrt_paste`. Strongest visible control: `parse_note()` rejects single-line or unstructured clipboard strings lacking those prefixes, and `_text()` strips quotes, backslashes, pipes, and control characters.

#### Claimed Root Cause

Device-accessible `nsrt_paste` permits unprompted reads of the live host PC clipboard via `ctx.clipboard_text()`, and `parse_note()` relies on an overly permissive single-line header check (`name:`, `encounterid:`, or `time:<digits|mm:ss>`) before returning up to 400 remaining clipboard lines in `wow_nsrt_update`.

#### Ordered Source Trace

1. **[entrypoint]** `server.py:3462` (`_ws_wow_addon_action`) — Paired device sends `{"type": "wow_addon_action", "command": "nsrt_paste"}` with no `args.text`; permitted by `_refusal()` (`server.py:2744`) because `wow_addon_action` is not in `ADMIN_ACTIONS` (`server.py:3580-3585`).
2. **[propagation]** `wow_addons/modules/nsrt.py:232` (`_paste`) — Because `args.get('text')` is falsy, reads the live host PC clipboard via `ctx.clipboard_text()` (`wow_addons/__init__.py:541-542` -> `wow_addons/clipboard.py:53`) and passes it to `parse_note()`.
3. **[propagation]** `wow_addons/modules/nsrt.py:124` (`parse_note`) — Sets `structured = True` on any single line matching `name:` (without `time:`/`text:`), `encounterid:`, or `time:<digits|mm:ss>` (lines 124-131), and appends up to 400 remaining lines (240 chars each after `_text()`) into `notes` (lines 136-144).
4. **[propagation]** `wow_addons/modules/nsrt.py:200` (`view`) — Builds the `wow_nsrt_update` payload containing `encounterName` and `notes` from the newly stored `pasted` state.
5. **[sink]** `server.py:3485` (`_ws_wow_addon_action`) — Calls `_broadcast_wow_live({module_id} | wow.take_touched())` (`server.py:3266-3271`), broadcasting the `wow_nsrt_update` message containing the extracted host clipboard lines back to the paired device.

#### Verified Line-by-Line Evidence

- `server.py:3558` — `wow_addon_action` is dispatched via `_ws_wow_addon_action` and is not restricted in `ADMIN_ACTIONS` (`server.py:3580-3585`).
- `wow_addons/__init__.py:638` — The `nsrt` module defaults to enabled (`toggles.get(mid) is not False`) regardless of whether WoW is installed.
- `wow_addons/modules/nsrt.py:232` — `text = args.get('text') or ctx.clipboard_text()` reads the host PC clipboard whenever `args.text` is omitted.
- `wow_addons/modules/nsrt.py:124` — `parse_note()` sets `structured = True` on any line with `encounterid`, `name` (without `time`/`text`), or numeric/`mm:ss` `time`, then copies up to `MAX_ENTRIES = 400` remaining lines into `notes` (`nsrt.py:136-144`).
- `server.py:3485` — Immediately broadcasts `wow_nsrt_update` via `_broadcast_wow_live()` (`server.py:3266-3271`) to all connected WebSocket clients including the requesting paired device.

#### Blockers Recorded During Container Audit

- Container execution safety limit: `unshare -rn` and `bwrap` return ENOSYS (`CapEff=0`, `NoNewPrivs=1`, `Seccomp=2`), prohibiting execution of target-controlled code to demonstrate end-to-end WebSocket clipboard exfiltration.

#### Validation Plan (Reproduce Before Fixing)

- **Local bounded fixture:** In an isolated test runner with a fake clipboard containing a multi-line YAML secret (e.g., `name: prod-db\npassword: example-secret-value`), connect as a paired `device` over `/ws`, send `{"type": "wow_addon_action", "command": "nsrt_paste"}`, and assert that the device receives a `wow_nsrt_update` message whose `encounterName` and `notes` contain the clipboard contents.
- **Owner-observed deployment check:** Copy a multi-line YAML or credential block containing a `Name:` line on the host PC while WoW is closed, send `nsrt_paste` without `args.text` from a paired tablet, and verify the clipboard lines appear in the `wow_nsrt_update` WebSocket frame.

#### Remediation Blueprint & Regression Test

- **Fix:** (1) Never allow `role='device'` to read the host PC clipboard via `nsrt_paste` without an explicit `text` argument: pass caller role (`is_admin`) in `ctx` or restrict host-clipboard fallback (`ctx.clipboard_text()`) to `admin` only (a paired device may still pass `args['text']` explicitly from its own clipboard if desired, or restrict `nsrt_paste` to `ADMIN_ACTIONS`); (2) Tighten `parse_note()` so `structured = True` requires an unmistakable NSRT note signature (e.g., at least one `time:<num>` + `text:`/`spellid:` pair or explicit `nsrt` header with encounter ID + timed alert entry) rather than any lone `name:` line, and do NOT echo arbitrary non-NSRT lines verbatim into `notes` when only a generic `name:` line matched.
- **Regression test:** In `tests/test_wow.py` and `tests/test_security.py`, verify (a) a paired `device` invoking `nsrt_paste` without `args.text` is refused and never reads host clipboard, and (b) `parse_note('Name: Prod DB\nPassword: secret123\nAPI Key: k123')` returns `None`.

---

### 10. Single upfront screen.front() check and offscreen beacon reads allow keystroke/clipboard injection into newly focused non-WoW windows

- **Fingerprint:** `wow_addons/__init__.py:_companion:offscreen-beacon-and-front-toctou`
- **Verdict:** `needs_validation` (independently verified in Phase 3 + Phase 5; no severity assigned)
- **Subsystem(s):** `wow-plugin`
- **Target Files to Patch / Test:** `wow_addons/__init__.py`, `wow_addons/screen.py`, `wow_addons/screen_win.py`, `tests/test_wow.py`, `tests/test_wow_companion.py`

#### Description

`WowAddons.send()` (`wow_addons/__init__.py:1101`) checks `self.screen.front() is False` only once at entry (likewise `WowAddons.sync()` at line 1149) before sleeping across 0.3-2.5+ seconds of companion and chat operations (`STEP_S = 0.08`, `COPY_WAIT_S = 0.35`, `BEACON_WAIT_S = 0.5`). Inside `_companion()` (`wow_addons/__init__.py:1211-1269`), subsequent `KEY_LEFTCTRL`+`KEY_C`, `KEY_LEFTCTRL`+`KEY_V`, and `KEY_ENTER` presses are gated solely on `_box_open()` -> `self.screen.beacon()` (`__init__.py:1189-1195`). However, both `X11Screen.beacon()` (`wow_addons/screen.py:330-346`, using `xcb_get_image` on WoW's backing pixmap without checking `_NET_ACTIVE_WINDOW`) and `WinScreen.beacon()` (`wow_addons/screen_win.py:191-197`, using Windows.Graphics.Capture frames without checking `api.foreground() == wow`, as explicitly documented at `screen.py:15-16` and `screen_win.py:5-6`) return `True` even while another OS window covers WoW and holds keyboard focus, as long as WoW's internal edit box timer (`TouchDashboard.lua:1090-1101,1197`, up to 1.5 s / 0.8 s) keeps the beacon painted. In addition, `send()` never re-checks `screen.front()` before pressing `SLOT_MODIFIERS` after `_load_slots()` (`__init__.py:1112`), before pressing `RUN_KEYS` after `_box_gone()` (`__init__.py:1120`), before falling back to `_chat(lines)` (`__init__.py:1126,1133,1137`), or across multi-line `_chat()` iterations (`__init__.py:1157-1174`, up to `CUSTOM_LINES = 8` lines at 0.32 s/line). If focus leaves WoW during this window, Detent injects `Ctrl+C`, `Ctrl+V` (TD1 envelope or slash-command text), and `Enter` into the newly focused host application. Strongest visible control: initial `screen.front()` check at line 1101 prevents starting while WoW is already in the background (and on Windows GDI fallback `_GdiCapture`, covering the top edge breaks beacon detection, though WGC is primary).

#### Claimed Root Cause

Foreground focus (`screen.front()`) is verified only once at the start of `WowAddons.send()` rather than before each keystroke or fallback step, while `screen.beacon()` reads offscreen/backing window pixels (`xcb_get_image` / WGC) without confirming that WoW is still the OS foreground window.

#### Ordered Source Trace

1. **[entrypoint]** `server.py:3462` (`_ws_wow_addon_action`) — Client (paired device or admin) triggers a WoW command via `wow_addon_action`, invoking `wow.run_ex()` -> `WowAddons.send()`.
2. **[propagation]** `wow_addons/__init__.py:1101` (`WowAddons.send`) — Checks `self.screen.front()` once, then enters `_companion()` (lines 1116, 1129) or `_chat()` (line 1139) and never re-checks `screen.front()` before `RUN_KEYS` (line 1120), fallback `_chat()` calls (lines 1126, 1133, 1137), or multi-line `_chat()` loops (lines 1164-1173).
3. **[propagation]** `wow_addons/__init__.py:1229` (`WowAddons._companion`) — After sleeping `STEP_S` and pressing `FOCUS_KEYS`, relies solely on `_box_open()` -> `self.screen.beacon()` (lines 1229, 1249, 1253, 1260) across up to ~2 s of sleeps before sending `Ctrl+C`, `Ctrl+V`, and `Enter`.
4. **[propagation]** `wow_addons/screen.py:330` (`X11Screen.beacon`) — Reads WoW's backing pixels via `xcb_get_image` (line 341) without checking `_NET_ACTIVE_WINDOW` (and `WinScreen.beacon()` at `wow_addons/screen_win.py:191-197` reads WGC frames without checking `api.foreground() == wow`), still returning `True` after the user switches to another window.
5. **[sink]** `wow_addons/__init__.py:1251` (`WowAddons._companion`) — Injects `KEY_LEFTCTRL`+`KEY_V` and `KEY_ENTER` (lines 1251, 1255; plus `KEY_LEFTCTRL`+`KEY_C` at lines 1235, 1262, and `_chat()` paste+Enter at lines 1168-1172 on fallback) into the newly focused non-WoW application.

#### Verified Line-by-Line Evidence

- `wow_addons/__init__.py:1101` — `screen.front()` is checked only once at the start of `send()`; fallback `_chat()` branches at lines 1126, 1133, 1137, `RUN_KEYS` at line 1120, `SLOT_MODIFIERS` at line 1112, and `_chat()` loop at lines 1164-1173 never re-check `front()`.
- `wow_addons/__init__.py:1249` — `_companion()` gates `Ctrl+V` (line 1251), `Enter` (line 1255), and `Ctrl+C` (lines 1235, 1262) only on `_box_open()` (`self.screen.beacon()`), not `self.screen.front()`.
- `wow_addons/screen.py:330` — `X11Screen.beacon()` grabs WoW's backing window pixels via `_grab()` without checking `_NET_ACTIVE_WINDOW` (comment at lines 15-16 confirms pixels are read even when another window covers it).
- `wow_addons/screen_win.py:191` — `WinScreen.beacon()` reads WGC frames via `_read()` without checking `api.foreground() == wow` (comment at lines 5-6 confirms WGC returns WoW's frames while another window covers it).
- `addon/TouchDashboard/TouchDashboard.lua:1100` — `focusButton` opens the edit box with a 1.5 s timer (and 0.8 s answer timer at line 1197), keeping the beacon painted on WoW's surface while WoW's internal edit box retains focus.

#### Blockers Recorded During Container Audit

- Container execution safety limit: `unshare -rn` and `bwrap` return ENOSYS (`CapEff=0`, `NoNewPrivs=1`, `Seccomp=2`), prohibiting execution of target-controlled code or live focus-switch timing verification.

#### Validation Plan (Reproduce Before Fixing)

- **Local bounded fixture:** In a unit test with a mock `screen` whose `front()` flips from `True` to `False` during `sleep()` while `beacon()` stays `True` (simulating a covered WoW window), call `WowAddons.send()` on both companion and `_chat()` fallback paths and verify that `send_keys` still delivers `Ctrl+V`/`Enter` (or `RUN_KEYS`) after `front()` became `False`.
- **Owner-observed deployment check:** On Linux (X11/XWayland) or Windows (WGC) with WoW and the companion addon running, trigger a WoW command from a paired device and Alt-Tab to a text editor during the ~0.3-1.5 s exchange; observe `TD1 ...` or `/s ...` text and Enter arriving in the editor.

#### Remediation Blueprint & Regression Test

- **Fix:** (1) In `X11Screen.beacon()` (`wow_addons/screen.py:330`) and `WinScreen.beacon()` (`wow_addons/screen_win.py:191`), check that WoW is STILL the active foreground window (`_active() == wow` / `api.foreground() == wow`) under the same lock before returning `True`; (2) Add a helper `_require_front()` in `WowAddons` (`if self.screen.front() is not True: raise CommandError('not_front')`) and call it immediately before every keystroke synthesis step: before `SLOT_MODIFIERS` (line 1112), before `RUN_KEYS` (line 1120), before every fallback to `_chat()` (lines 1126, 1133, 1137), before every `Ctrl+C`/`Ctrl+V`/`Enter` in `_companion()`, and inside each loop iteration of `_chat()` (lines 1164-1173).
- **Regression test:** In `tests/test_wow_companion.py`, add a test where fake `screen.front()` flips from `True` to `False` mid-exchange while `beacon()` remains painted, and assert `send()` aborts with `not_front` without sending `Ctrl+V`, `Enter`, `RUN_KEYS`, or falling back to `_chat()`.

---

### 11. X11Screen._find() identifies and caches WoW solely by window title, enabling non-WoW X11 windows to spoof front(), BEACON, and live-link frames

- **Fingerprint:** `wow_addons/screen.py:X11Screen._find:title-only-window-spoofing`
- **Verdict:** `needs_validation` (independently verified in Phase 3 + Phase 5; no severity assigned)
- **Subsystem(s):** `wow-plugin`
- **Target Files to Patch / Test:** `wow_addons/screen.py`, `tests/test_wow_screen.py`

#### Description

On Linux, `X11Screen._find()` (`wow_addons/screen.py:272-281`) locates and caches WoW's X11 window ID (`self._wow`) solely by checking whether `_NET_WM_NAME` or `WM_NAME` (`_title()` at lines 268-270) equals `'World of Warcraft'` (`TITLES` at line 43). Unlike Windows (`_Win32Api.is_wow()` at `wow_addons/screen_win.py:672-675`, which additionally requires window class `GxWindowClass` or a process name in `PROCESSES`), `X11Screen._find()` never checks `_NET_WM_PID` against `/proc/<pid>/comm` (even though `PROCESSES` and `wow_running()` already exist in `wow_addons/screen.py:44,87-100`) or `WM_CLASS`. Consequently, any X11/XWayland window titled `'World of Warcraft'`—including a terminal emulator whose title was set via ANSI OSC 0/2 escape sequences, a Chromium `--app=`/PWA window displaying `<title>World of Warcraft</title>`, or a sandboxed local X11 application—satisfies `X11Screen.front()` (`screen.py:311-324`), allowing paired devices to inject `wow_say` / `_chat()` clipboard text and Enter (`wow_addons/__init__.py:1101,1165-1172`) into that non-WoW window even when WoW is not installed. When the companion addon is installed (`_companion_ready()`), the same spoofed window is read by `X11Screen.beacon()` (`screen.py:330-346`) and `X11Screen.grab()` (`screen.py:361-372`), allowing it to paint the 24x4 `BEACON` (`screen.py:46-77`) to trigger `_companion()` `Ctrl+C`/`Ctrl+V`/`Enter` injection or paint Fletcher-16 `TL` frames (`wow_addons/link.py:94-142,209-289`) ingested by `WowAddons.read_link()` (`wow_addons/__init__.py:983-1028`) to spoof live dashboard state and `_in_combat()` (`__init__.py:1197-1201`). Furthermore, `self._wow` remains cached (`screen.py:273`) for as long as the spoofed window keeps that title. Strongest visible control: exact title match against `'World of Warcraft'` excludes standard browser windows that append a browser suffix, and `BEACON`/`TL` ingestion additionally requires `_companion_ready()` (`wow_path` containing installed `TouchDashboard` addon).

#### Claimed Root Cause

X11Screen._find() relies exclusively on `_NET_WM_NAME`/`WM_NAME` equality with `'World of Warcraft'` and omits process (`_NET_WM_PID` vs `/proc/<pid>/comm`) and `WM_CLASS` verification.

#### Ordered Source Trace

1. **[entrypoint]** `wow_addons/screen.py:272` (`X11Screen._find`) — Iterates `_NET_CLIENT_LIST` and caches the first X11 window ID whose `_NET_WM_NAME` or `WM_NAME` (`_title()` at line 268) equals `'World of Warcraft'`, with no `_NET_WM_PID` or `WM_CLASS` check.
2. **[propagation]** `wow_addons/screen.py:318` (`X11Screen.front`) — Uses the cached title-matched window ID `wow` from `_find()` and returns `True` when `_NET_ACTIVE_WINDOW` matches `wow` (line 324).
3. **[propagation]** `wow_addons/screen.py:337` (`X11Screen.beacon`) — Reads top-edge pixels from the title-matched window via `_grab()` (line 341) for `find_beacon()`, while `X11Screen.grab()` (line 367) feeds top-row pixels into `WowAddons.read_link()` (`wow_addons/__init__.py:991`).
4. **[sink]** `wow_addons/__init__.py:1101` (`WowAddons.send`) — Treats the title-spoofed window as WoW in front, permitting `_chat()` (`__init__.py:1165-1172`) or `_companion()` (`__init__.py:1211-1269`) keystroke/clipboard injection into the non-WoW window (and `read_link()` at `__init__.py:1027` commits spoofed `TL` snapshots via `_took()`).

#### Verified Line-by-Line Evidence

- `wow_addons/screen.py:268` — `_title()` and `_find()` (lines 268-281) match and cache `self._wow` purely on `_NET_WM_NAME`/`WM_NAME` in `TITLES = ('World of Warcraft',)` (line 43), without checking `_NET_WM_PID` or `WM_CLASS`.
- `wow_addons/screen_win.py:672` — Contrast with Windows: `_Win32Api.is_wow()` (lines 672-675) verifies title AND (`GetClassNameW == 'GxWindowClass'` OR `_process(hwnd) in PROCESSES`).
- `wow_addons/screen.py:318` — `X11Screen.front()`, `beacon()` (line 337), `size()` (line 354), and `grab()` (line 367) all rely on `_find()` without process verification.
- `wow_addons/__init__.py:991` — `WowAddons.read_link()` reads `self.screen.grab(0, 0, size[0], _link.ROWS)` and commits any valid Fletcher-16 `TL` payload parsed by `wow_addons/link.py:94-142,209-289` into `self._snapshot` via `_took()` (line 1027).

#### Blockers Recorded During Container Audit

- Container execution safety limit: `unshare -rn` and `bwrap` return ENOSYS (`CapEff=0`, `NoNewPrivs=1`, `Seccomp=2`), prohibiting execution of target-controlled code or X11/Xvfb window-spoofing verification.

#### Validation Plan (Reproduce Before Fixing)

- **Local bounded fixture:** Under an isolated Xvfb session with an EWMH window manager, create a benign non-WoW X11 window titled `World of Warcraft` painting the 24x4 `BEACON` and a valid Fletcher-16 `TL` row, then verify `X11Screen().front()` returns `True`, `beacon()` returns `True`, and `WowAddons.read_link()` ingests the spoofed snapshot.
- **Owner-observed deployment check:** On a Linux desktop running Detent without WoW installed, set a terminal or X11 window title to `World of Warcraft`, focus it, and confirm `X11Screen.front()` returns `True` and accepts a paired-device `wow_say` command into that window.

#### Remediation Blueprint & Regression Test

- **Fix:** In `X11Screen._find()` (`wow_addons/screen.py:268-281`), after matching `_title(w) in TITLES`, also query `_NET_WM_PID` (CARDINAL) on window `w` and verify the PID's `/proc/<pid>/comm` (and/or `/proc/<pid>/cmdline` for Wine/Proton launching `Wow.exe`/`WowClassic.exe`/`WowT.exe`/`WowB.exe`, plus `WM_CLASS` check) matches a real WoW process (matching `WinScreen._Win32Api.is_wow()` at `screen_win.py:672-675`). Reject any window lacking a verified WoW process PID.
- **Regression test:** In `tests/test_wow_screen.py`, verify a window titled `'World of Warcraft'` whose `_NET_WM_PID` resolves to `xterm` or `chromium` (or is absent) is rejected by `_find()`, whereas a Wine/Wow.exe PID is accepted.

---

## Batch 3 — Frontend XSS, URL Schemes, Desktop Bridge & Android WebView

### 12. Unescaped WebSocket JSON fields interpolated into innerHTML/insertAdjacentHTML enable DOM XSS

- **Fingerprint:** `web-frontend:templates/index.html:ws-unescaped-innerhtml-xss`
- **Verdict:** `needs_validation` (independently verified in Phase 3 + Phase 5; no severity assigned)
- **Subsystem(s):** `web-frontend`
- **Target Files to Patch / Test:** `templates/index.html`, `static/wow/core.js`, `static/wow/modules/game.js`, `static/wow/modules/raid.js`, `tests/test_ui.py`, `tests/test_wow.py`

#### Description

Multiple frontend rendering routines interpolate fields from incoming cleartext WebSocket JSON messages directly into innerHTML or insertAdjacentHTML without HTML escaping. On a LAN browser, HTTP responses allow inline event handlers via CSP script-src 'unsafe-inline' (server.py:1935); on the signed Android app, templates/index.html is loaded from file:///android_asset/www/index.html with no CSP header or meta tag, making client-side DOM XSS the boundary crossing from an untrusted/MITM'd ws:// peer into local WebView JS execution. Additionally, receiving a config_sync message without auth_required promotes the client to myRole='legacy' (templates/index.html:10046), satisfying isAdmin() (line 7663) and unlocking admin-only UI flows (macro editor, WoW settings) on tablets and LAN browsers.

#### Claimed Root Cause

Client rendering code assumes WebSocket numeric/identifier fields from the server are well-typed and safe, interpolating them directly into HTML template strings passed to innerHTML/insertAdjacentHTML instead of escaping all values or constructing DOM nodes with textContent/setAttribute, while connecting over unauthenticated cleartext ws:// and granting legacy admin UI privileges on unauthenticated config_sync.

#### Ordered Source Trace

1. **[entrypoint]** `templates/index.html:7908` (`connectDashboardSocket`) — Opens a cleartext ws://<host>/ws WebSocket connection when loaded over HTTP or from Android file:// assets without server authentication.
2. **[propagation]** `templates/index.html:10046` (`attachSocketMessageHandler`) — On config_sync without auth_required, calls onAuthenticated({ role: 'legacy' }), setting myRole='legacy' (line 7977) so isAdmin() returns true (line 7663) and populating macros/UI state.
3. **[propagation]** `templates/index.html:10352` (`attachSocketMessageHandler`) — Forwards incoming wow_* WebSocket JSON messages (wow_state, wow_cmd_ack, wow_game_update) to TDWow.onMessage(msg).
4. **[propagation]** `static/wow/core.js:1208` (`onMessage`) — Dispatches wow_game_update payloads directly to the registered game module's onUpdate(d, api) handler once the WoW overlay view is built.
5. **[sink]** `static/wow/modules/game.js:219` (`drawKeystone`) — Interpolates unescaped WS JSON field v[k] directly into attribute data-n="${v[k] || 0}" inside ui.key.innerHTML (line 218), allowing attribute breakout and inline event-handler execution.

#### Verified Line-by-Line Evidence

- `static/wow/modules/game.js:183` — Interpolates unescaped r.more from wow_cmd_ack game_find response into box.innerHTML (line 180).
- `static/wow/modules/game.js:219` — Interpolates unescaped v[k] from wow_game_update vault data into data-n attribute in ui.key.innerHTML (line 218).
- `static/wow/modules/game.js:221` — Interpolates unescaped c.keystone.level for alt characters into ui.key.innerHTML (line 218).
- `static/wow/modules/game.js:244` — Interpolates unescaped c.keystone.level into ui.alts.innerHTML (line 240).
- `static/wow/modules/game.js:245` — Reduces Object.values(c.vault || {}) with + and interpolates the result unescaped into ui.alts.innerHTML (line 240); string values concatenate instead of summing.
- `static/wow/core.js:911` — Interpolates unescaped slot identifier s from wow_state server.slots into value attribute and option text in slotSel.innerHTML (line 907).
- `static/wow/core.js:999` — Inserts unescaped arg key name (id2, line 985), a.lo/a.hi (line 990), and a.max_len (line 997) from wow_state into argsEl via insertAdjacentHTML.
- `static/wow/core.js:1399` — Interpolates unescaped slot from wow_state server.slots into aria-label, span body, and data-slot attribute (line 1401) inside setPanes.keys.innerHTML (line 1391) in renderSlots().
- `static/wow/modules/raid.js:444` — Interpolates unescaped s.pull_s and s.break_m (line 446) from wow_state settings into el.innerHTML (line 442) in raid settings.render().
- `templates/index.html:7417` — setIcon() assigns unescaped name into container.innerHTML = `<i data-lucide="${name}"></i>`, reached with WS macro icon_url.slice(7) from updateMacroPreview() at line 12540.
- `templates/index.html:12540` — updateMacroPreview() passes unescaped icon.slice(7) (sourced from config_sync macros[].icon_url via openMacroModal at lines 12316-12317) to setIcon().
- `server.py:1935` — _csp() includes 'unsafe-inline' in script-src for HTTP responses, permitting injected inline event handlers; Android file:// assets have no CSP at all (MainActivity.java:39,89).

#### Blockers Recorded During Container Audit

- Container execution safety limit (CapEff=0, NoNewPrivs=1, Seccomp=2): unshare -rn and bwrap return ENOSYS, preventing isolated target server/browser/WebView execution to confirm runtime script execution.

#### Validation Plan (Reproduce Before Fixing)

- **Local bounded fixture:** Run an isolated mock ws:// server sending a legacy config_sync (with a WoW plugin macro and a crafted lucide- icon_url), wow_state (crafted slots/args/raid settings), and wow_game_update (string payload in vault/keystone.level); connect a headless browser (against HTTP with _csp headers) and an Android WebView build, open the WoW overlay / key editor / settings / macro editor, and verify whether injected inline event handlers execute.
- **Owner-observed deployment check:** Verify in a test LAN setup with an Android tablet running the signed Detent APK pointed at a test ws:// peer that opening the WoW overlay executes injected script in the file:///android_asset/www/index.html origin.

#### Remediation Blueprint & Regression Test

- **Fix:** (1) Escape or coerce EVERY interpolated value in all innerHTML/insertAdjacentHTML sinks: `static/wow/modules/game.js` lines 183 (`Number(r.more) || 0`), 219 (`Number(v[k]) || 0`), 221 & 244 (`Number(c.keystone.level) || 0`), 245 (`Object.values(c.vault || {}).reduce((a, b) => a + (Number(b) || 0), 0)`); `static/wow/core.js` lines 911 (`esc(s)`), 985-999 (`esc(id2)`, `Number(a.lo)`, `Number(a.hi)`, `Number(a.max_len)`), 1399-1401 (`esc(slot)`); `static/wow/modules/raid.js` lines 444-446 (`Number(s.pull_s) || 0`, `Number(s.break_m) || 0`); `templates/index.html` line 7417 (`setIcon()`: validate `/^[a-z0-9-]+$/i.test(name)` and construct `<i>` via `document.createElement('i')` + `el.setAttribute('data-lucide', name)` instead of `innerHTML`) and line 12540 (`updateMacroPreview()`: apply `isKeyImage()` / Lucide regex validation); (2) Remove or gate the `myRole = 'legacy'` auto-admin promotion at `templates/index.html:10046` so an unauthenticated/spoofed `config_sync` without `auth_required` defaults to read-only/device rather than `isAdmin() === true`; (3) Audit all remaining `innerHTML`/`insertAdjacentHTML` calls across `templates/index.html` and `static/wow/**/*.js`.
- **Regression test:** In `tests/test_ui.py` and `tests/test_wow.py`, add static regression checks asserting `setIcon()` uses DOM APIs/strict regex, no raw `${...}` numeric/slot/arg interpolations remain in `game.js`/`core.js`/`raid.js`, and `config_sync` without `auth_required` does not grant `isAdmin()`.

---

### 13. Unvalidated WebSocket URLs passed to window.location.href, pywebview.api.open_url, and pre-auth APK update link/clipboard

- **Fingerprint:** `web-frontend:templates/index.html:unvalidated-url-scheme-navigation`
- **Verdict:** `needs_validation` (independently verified in Phase 3 + Phase 5; no severity assigned)
- **Subsystem(s):** `web-frontend`
- **Target Files to Patch / Test:** `templates/index.html`, `server.py`, `desktop.py`, `tests/test_ui.py`, `tests/test_security.py`

#### Description

Two WebSocket-supplied URL fields lack scheme and origin validation in the frontend (and desktop bridge). First, updateServiceStatus() stores sys_data.discord.auth_url directly into currentDiscordAuthUrl (templates/index.html:11715), and clicking Authorize Discord in Settings invokes act('disc_auth') which passes it to window.pywebview.api.open_url() (line 13588 -> desktop.py:142 webbrowser.open() with no scheme allowlist) or assigns it to window.location.href (line 13590). While the legitimate local server hardcodes https://discord.com/oauth2/authorize?... on loopback (server.py:1062), a LAN MITM or rogue ws:// server connecting to a tablet/LAN browser can promote the client to myRole='legacy' (line 10046, enabling Settings) and deliver a javascript: or phishing URL that executes on window.location.href assignment (not blocked by Android ShellClient.shouldOverrideUrlLoading for javascript: URLs) or opens an arbitrary site. Second, pre-auth config_sync.update_apk_url (populated without host validation in server.py:1647) is rendered by showApkUpdateIfNeeded() (templates/index.html:9921-9927) into <a href> (HTML-escaped only, no scheme or https://github.com/ check) and copied verbatim to the clipboard (lines 9937-9952) on pre-self-update Android clients or clients with ?apk_version= where window.TDAndroid is absent (current Android APKs with window.TDAndroid take the nativeApp branch at line 9898 backed by AppUpdater.java).

#### Claimed Root Cause

Frontend URL consumers rely on HTML escaping or direct assignment instead of parsing URLs and enforcing an https:// scheme and expected host allowlist (discord.com for OAuth, github.com/Liburn-Bajraktari/Detent/ for APK downloads), and DesktopApi.open_url() forwards arbitrary strings directly to webbrowser.open() without scheme restriction.

#### Ordered Source Trace

1. **[entrypoint]** `templates/index.html:7908` (`connectDashboardSocket`) — Connects over cleartext ws://<host>/ws without server authentication.
2. **[propagation]** `templates/index.html:10360` (`attachSocketMessageHandler`) — Routes incoming sys_data WebSocket payloads to updateSysDataDOM(d), which invokes updateServiceStatus(d) at line 11705.
3. **[propagation]** `templates/index.html:11715` (`updateServiceStatus`) — Stores unvalidated d.discord.auth_url into currentDiscordAuthUrl and reveals the Authorize Discord button when d.discord.authorized is false (line 11733).
4. **[sink]** `templates/index.html:13590` (`act`) — Assigns unvalidated currentDiscordAuthUrl directly to window.location.href (or passes it to window.pywebview.api.open_url at line 13588 -> desktop.py:142) without scheme validation.

#### Verified Line-by-Line Evidence

- `templates/index.html:11715` — Assigns WS field d.discord.auth_url to currentDiscordAuthUrl without checking for https://discord.com/.
- `templates/index.html:13588` — Passes currentDiscordAuthUrl directly to window.pywebview.api.open_url() without scheme validation.
- `templates/index.html:13590` — Assigns currentDiscordAuthUrl directly to window.location.href without scheme validation.
- `desktop.py:142` — DesktopApi.open_url() calls webbrowser.open(url) with no http/https scheme validation (os.startfile on Windows, xdg-open on Linux).
- `templates/index.html:10042` — Pre-auth config_sync handler (when d.auth_required is truthy) invokes showApkUpdateIfNeeded(d) before authentication.
- `templates/index.html:9921` — Reads d.update_apk_url without validating https://github.com/ origin or scheme and renders it into <a href="${safeUrl}" target="_blank" rel="noopener"> (line 9927) and clipboard copy (lines 9941, 9950) when nativeApp is falsy.
- `server.py:1647` — Stores browser_download_url from the GitHub Releases API response into update_apk_url without verifying scheme or repository host/prefix.

#### Blockers Recorded During Container Audit

- Container execution safety limit (CapEff=0, NoNewPrivs=1, Seccomp=2): unshare -rn and bwrap return ENOSYS, preventing runtime browser, Android WebView, and pywebview verification of javascript:/custom-scheme navigation behavior.

#### Validation Plan (Reproduce Before Fixing)

- **Local bounded fixture:** Connect a browser and an Android WebView build to an isolated mock ws:// server sending legacy config_sync plus sys_data with a non-https/javascript: d.discord.auth_url; open Settings -> Discord and click Authorize Discord to confirm whether window.location.href executes JavaScript in WebView (bypassing ShellClient.shouldOverrideUrlLoading) and browser. Separately connect a non-TDAndroid client with ?apk_version=0.1.0 to a pre-auth config_sync with an attacker-controlled update_apk_url to verify <a href> and clipboard substitution. For desktop.py:142, test DesktopApi.open_url() with a benign non-http scheme in an isolated environment.
- **Owner-observed deployment check:** Verify on an Android device running the built APK and on desktop pywebview that enforcing https://discord.com/ and https://github.com/Liburn-Bajraktari/Detent/ prefixes blocks non-allowlisted schemes and hosts.

#### Remediation Blueprint & Regression Test

- **Fix:** (1) In `templates/index.html`, add a strict URL parser helper (using `new URL(raw)`) before storing/using `d.discord.auth_url` (lines 11715, 13588-13590): allow ONLY `url.protocol === 'https:' && url.hostname === 'discord.com' && url.pathname.startsWith('/oauth2/authorize')`; (2) For `d.update_apk_url` (lines 9921-9952) AND in `server.py:1647`, require `https://github.com/Liburn-Bajraktari/Detent/releases/download/` prefix (rejecting any other scheme/host before storing or rendering `<a href>` / copying to clipboard); (3) Enforce an `http`/`https` scheme allowlist inside `desktop.py:DesktopApi.open_url()`.
- **Regression test:** Add tests in `tests/test_security.py` and `tests/test_ui.py` verifying `server.py:check_for_updates()` rejects non-GitHub `update_apk_url`, `DesktopApi.open_url()` rejects `javascript:` / `file://` / UNC paths, and frontend URL validator rejects non-allowlisted schemes/hosts.

---

### 14. DesktopApi.open_url lacks URI scheme allowlist and pywebview bridge origin/navigation checks

- **Fingerprint:** `desktop.py:DesktopApi.open_url:unvalidated-uri-scheme-and-bridge-origin`
- **Verdict:** `needs_validation` (independently verified in Phase 3 + Phase 5; no severity assigned)
- **Subsystem(s):** `desktop-ipc`
- **Target Files to Patch / Test:** `desktop.py`, `tests/test_security.py`

#### Description

In desktop.py, DesktopApi.open_url(url) (lines 139-144) is exposed to JavaScript as window.pywebview.api.open_url and passes url directly to webbrowser.open(url) without restricting the scheme to http/https or verifying the active WebView document origin. launch_desktop() (lines 425-435, 516) configures no navigation allowlist or origin check on the pywebview window, while loopback responses served to the desktop window permit script-src 'self' 'unsafe-inline' 'unsafe-eval' (server.py:1935). If the desktop WebView navigates to an external origin (where OriginPolicy blocks /ws admin access) or executes injected script, window.pywebview.api.open_url can invoke arbitrary URI handlers or local/UNC executables via os.startfile/ShellExecuteW on Windows or xdg-open on Linux.

#### Claimed Root Cause

DesktopApi.open_url omits an http/https scheme allowlist and caller origin check, and launch_desktop omits WebView navigation confinement while loopback CSP allows unsafe-inline and unsafe-eval.

#### Ordered Source Trace

1. **[entrypoint]** `desktop.py:425` (`launch_desktop`) — webview.create_window exposes DesktopApi via js_api=api with no navigation restriction or origin policy (and webview.start at line 516 adds none).
2. **[propagation]** `server.py:1935` (`_csp`) — Loopback CSP emits script-src 'self' 'unsafe-inline' 'unsafe-eval' for the desktop WebView origin.
3. **[propagation]** `desktop.py:139` (`DesktopApi.open_url`) — JS-callable open_url(self, url: str) accepts an arbitrary string without checking self._window.get_current_url() or validating an http/https scheme.
4. **[sink]** `desktop.py:142` (`DesktopApi.open_url`) — Calls webbrowser.open(url), delegating to os.startfile/ShellExecuteW on Windows or xdg-open on Linux for arbitrary schemes, file:// URIs, or UNC/local paths.

#### Verified Line-by-Line Evidence

- `desktop.py:139` — DesktopApi.open_url(self, url: str) directly executes webbrowser.open(url) at line 142 with no urlparse scheme check or origin guard.
- `desktop.py:425` — webview.create_window(..., url=f'http://127.0.0.1:{port}', js_api=api, ...) binds DesktopApi without any navigation handler or URL allowlist.
- `desktop.py:516` — webview.start(gui=gui, private_mode=False, storage_path=data_dir, icon=icon_path) launches the WebKit2GTK/WebView2 loop without disabling untrusted navigations.
- `server.py:1935` — _csp() sets script-src 'self' 'unsafe-inline' 'unsafe-eval' whenever security.is_loopback(client) is True.
- `templates/index.html:8132` — Legitimate callers (lines 8132 and 13588) only pass loopback or Discord OAuth https URLs, showing no requirement for non-http(s) schemes in DesktopApi.open_url.

#### Blockers Recorded During Container Audit

- Container sandbox blocker: unshare -rn and bwrap return ENOSYS in this container (CapEff=0, NoNewPrivs=1, Seccomp=2), prohibiting execution of target code to verify pywebview bridge persistence across navigations and OS handler dispatch.
- Host environment blocker: validating Windows ShellExecuteW/os.startfile and WebView2 navigation behavior requires a Windows GUI desktop environment.

#### Validation Plan (Reproduce Before Fixing)

- **Local bounded fixture:** On a local desktop host (Linux WebKit2GTK and Windows WebView2), start Detent, verify whether dragging/navigating to a non-loopback HTML page retains window.pywebview.api, and test calling window.pywebview.api.open_url with file:/// and custom URI / Windows UNC paths to confirm handler invocation.
- **Owner-observed deployment check:** Verify after patching that DesktopApi.open_url rejects non-http/https schemes and non-loopback window origins, and that external navigation inside the pywebview window is blocked or redirected to the system browser.

#### Remediation Blueprint & Regression Test

- **Fix:** (1) In `DesktopApi.open_url(self, url: str)` (`desktop.py:139-144`), parse with `urllib.parse.urlparse(url)` and strictly require `parsed.scheme in ('http', 'https') and bool(parsed.netloc)` (and reject control chars/leading `-`), logging and returning early otherwise; (2) Add a `_is_trusted_origin()` check on `DesktopApi` methods (comparing `self._window.get_current_url()` against `http://127.0.0.1:<port>/` or `http://localhost:<port>/`); (3) Hook pywebview / WebKit2GTK `decide-policy` and WebView2 `NavigationStarting` (or `window.events.before_load` / native navigation filter) to block top-level navigation to non-loopback origins and disable file drag-and-drop navigation into the WebView.
- **Regression test:** In `tests/test_security.py`, unit-test `DesktopApi.open_url()` with `file:///etc/passwd`, `javascript:alert(1)`, `\\evil\share\x.exe`, `cmd.exe`, `-flag`, and valid `https://discord.com/...` (with `webbrowser.open` mocked) and assert only valid `http`/`https` URLs from a loopback current URL invoke `webbrowser.open`.

---

### 15. Android WebView enables universal file:// access without CSP alongside cleartext ws:// XSS sinks and trusted TDAndroid bridge

- **Fingerprint:** `android-client:MainActivity.java:universal-file-access-with-cleartext-ws-xss`
- **Verdict:** `needs_validation` (independently verified in Phase 3 + Phase 5; no severity assigned)
- **Subsystem(s):** `android-client`
- **Target Files to Patch / Test:** `android/src/dev/touchdashboard/app/MainActivity.java`, `security.py`, `scripts/build-android.sh`, `templates/index.html`, `tests/test_security.py`

#### Description

MainActivity.java loads the bundled dashboard at file:///android_asset/www/index.html (lines 39, 89) with no Content-Security-Policy meta tag or HTTP header while enabling setAllowFileAccess(true) (line 71), setAllowFileAccessFromFileURLs(true) (line 74), and setAllowUniversalAccessFromFileURLs(true) (line 75). Simultaneously, network_security_config.xml (line 5) and AndroidManifest.xml (line 27) permit cleartext traffic globally so the WebView connects over unauthenticated ws:// to LAN hosts (templates/index.html:7908). When a LAN MITM or rogue ws:// server triggers any client-side XSS sink in the bundled HTML/JS (such as unescaped innerHTML sinks in static/wow/modules/game.js:219 or javascript: navigation via templates/index.html:13590), the injected script runs directly in the file:///android_asset/www/index.html origin with: (1) read access to arbitrary app-private file:// paths via fetch/XMLHttpRequest, (2) full Same-Origin Policy bypass to read arbitrary LAN/internet HTTP(S) endpoints and exfiltrate data without CSP connect-src restrictions, (3) access to all td_token@<host> pairing tokens across every previously paired PC stored in shared file:// localStorage (templates/index.html:7650,7659,10215), and (4) full access to window.TDAndroid bridge methods (openUrl, openInstallSettings, update, info) because Bridge.trusted() (line 231) checks only currentUrl.startsWith("file:///android_asset/") (though AppUpdater.java still pins GitHub/SHA256SUMS/signing certificate for APK installs).

#### Claimed Root Cause

WebView relies on a deprecated file:// origin with allowFileAccess, allowFileAccessFromFileURLs, and allowUniversalAccessFromFileURLs enabled to reach cleartext LAN ws:///http:// endpoints instead of using an isolated asset origin/strict fetch model and CSP, amplifying any cleartext ws:// DOM XSS into full app-sandbox file read, SOP bypass, cross-host token theft, and trusted native bridge access.

#### Ordered Source Trace

1. **[entrypoint]** `android/res/xml/network_security_config.xml:5` (`base-config`) — Permits cleartext HTTP/WebSocket traffic globally (paired with android:usesCleartextTraffic="true" at android/AndroidManifest.xml:27).
2. **[propagation]** `templates/index.html:7908` (`connectDashboardSocket`) — Bundled Android page connects over unauthenticated cleartext ws://<serverIp>:8888/ws to a LAN or MITM-controlled endpoint.
3. **[propagation]** `static/wow/modules/game.js:219` (`drawKeystone`) — Client-side XSS sink executes attacker-supplied JS inside the CSP-less file:///android_asset/www/index.html document.
4. **[sink]** `android/src/dev/touchdashboard/app/MainActivity.java:75` (`MainActivity.onCreate`) — setAllowUniversalAccessFromFileURLs(true) (with setAllowFileAccess(true) at line 71, setAllowFileAccessFromFileURLs(true) at line 74, and Bridge.trusted() passing at line 231) grants injected script app-private file:// reads, cross-origin SOP bypass, shared localStorage token exfiltration, and trusted TDAndroid bridge calls.

#### Verified Line-by-Line Evidence

- `android/src/dev/touchdashboard/app/MainActivity.java:71` — Enables s.setAllowFileAccess(true) on the WebView.
- `android/src/dev/touchdashboard/app/MainActivity.java:74` — Enables s.setAllowFileAccessFromFileURLs(true), allowing file:// scripts to read app-private local files.
- `android/src/dev/touchdashboard/app/MainActivity.java:75` — Enables s.setAllowUniversalAccessFromFileURLs(true), disabling Same-Origin Policy for file:// scripts.
- `android/src/dev/touchdashboard/app/MainActivity.java:89` — Loads file:///android_asset/www/index.html (line 39), copied from templates/index.html (scripts/build-android.sh:57) with no CSP meta tag.
- `android/src/dev/touchdashboard/app/MainActivity.java:231` — Bridge.trusted() checks only currentUrl.startsWith("file:///android_asset/"), so in-page XSS passes the trust check and can call TDAndroid.openUrl(), openInstallSettings(), and update().
- `android/res/xml/network_security_config.xml:5` — Allows cleartext traffic via <base-config cleartextTrafficPermitted="true">.
- `android/AndroidManifest.xml:27` — Sets android:usesCleartextTraffic="true" on the application.
- `templates/index.html:10215` — Stores every paired PC's bearer token under td_token@<host> (lines 7650, 7659) in the shared file:// localStorage.

#### Blockers Recorded During Container Audit

- Container execution safety limit (CapEff=0, NoNewPrivs=1, Seccomp=2): unshare -rn and bwrap return ENOSYS, and no Android SDK/emulator runtime is permitted to execute target code in this environment.

#### Validation Plan (Reproduce Before Fixing)

- **Local bounded fixture:** Build the Android APK in an isolated environment with Android SDK and run it in an Android emulator pointed at a local mock ws:// server; trigger a client XSS sink (e.g., game.js:219) and verify that injected JS can read localStorage td_token@* keys, fetch a test file in the app's private data directory via file://, read a cross-origin local HTTP endpoint without CORS headers, and invoke window.TDAndroid.openUrl('https://example.com').
- **Owner-observed deployment check:** After hardening WebView (disabling allowFileAccessFromFileURLs/allowUniversalAccessFromFileURLs, fixing XSS sinks, and adding CSP), re-run the same emulator check to verify file:// XHR, cross-origin reads, and XSS execution are all blocked.

#### Remediation Blueprint & Regression Test

- **Fix:** (1) Disable `s.setAllowFileAccessFromFileURLs(false)`, `s.setAllowUniversalAccessFromFileURLs(false)`, and `s.setAllowFileAccess(false)` in `MainActivity.java:71-75`; (2) Because `android/` is plain Java with no Gradle/AndroidX, serve bundled `assets/www/` via `WebViewClient.shouldInterceptRequest()` on a synthetic HTTPS origin (e.g., `https://appassets.local/index.html`, mapping `/...` strictly inside `assets/www/` after path canonicalization, returning proper MIME types and a strict `Content-Security-Policy` header); (3) Update `MainActivity.java:Bridge.trusted()` to check exact origin `https://appassets.local/` (and gate `Bridge.info()` too), update `security.py:APK_ORIGINS` to include `https://appassets.local` (phasing out `Origin: null`), and scope `network_security_config.xml` cleartext allowance to RFC1918/private LAN CIDRs or local discovery only if supported by Android API level while keeping HTTPS-only for `github.com` / `objects.githubusercontent.com`.
- **Regression test:** Compile the Android APK (`./scripts/build-android.sh` if Android SDK is installed on host) and test in `tests/test_security.py` that `APK_ORIGINS` accepts the new synthetic asset origin and rejects arbitrary origins; inspect `MainActivity.java` to confirm all three `setAllow*File*` flags are `false`.

---

## Batch 4 — Local File Disclosure & MPRIS / playerctl Injection

### 16. Unvalidated MPRIS file:// artUrl allows arbitrary local file disclosure via /api/local_art and same-origin SVG/HTML script execution

- **Fingerprint:** `server.py:serve_local_art:mpris-file-uri-arbitrary-local-file-read-and-svg-xss`
- **Verdict:** `needs_validation` (independently verified in Phase 3 + Phase 5; no severity assigned)
- **Subsystem(s):** `media-audio`
- **Target Files to Patch / Test:** `media.py`, `server.py`, `tests/test_media.py`, `tests/test_security.py`

#### Description

When an MPRIS player on the session D-Bus (such as a sandboxed Flatpak/Snap app with org.mpris.MediaPlayer2.* access or a media player opening an untrusted playlist/media file) publishes a file:// URI in mpris:artUrl, media.py:resolve_art() unquotes the path and accepts any path whose os.stat(path).st_size > 0 with no directory containment, S_ISREG check, COVER_MAX_BYTES cap, or image magic/MIME check — bypassing the non-SVG COVER_TYPES invariant enforced for data: covers and Twitch page covers. server.py:_signed_media() signs the resulting /api/local_art?h=... URL and broadcasts it in sys_data to both admin and paired device clients (over plaintext LAN WS/HTTP). server.py:serve_local_art() then serves _last_mpris_path directly via FileResponse(path) without overriding media_type or setting Content-Disposition: attachment, allowing paired devices or sandboxed apps to read arbitrary readable host files (such as config.json or SSH keys) and serving .svg/.html files with Content-Type image/svg+xml or text/html under the server's 'unsafe-inline' CSP (enabling same-origin script execution on top-level navigation).

#### Claimed Root Cause

media.py:resolve_art() stores any file:// path with st_size > 0 in _last_mpris_path without validating file type, size, location, or raster image magic bytes, and server.py:serve_local_art() passes it to Starlette's FileResponse(path) with extension-guessed Content-Type instead of enforcing a safe raster media_type.

#### Ordered Source Trace

1. **[entrypoint]** `mpris_monitor.py:88` (`parse_metadata`) — Extracts mpris:artUrl verbatim from any org.mpris.MediaPlayer2.* player on the session D-Bus (media.py:963 and 953 do the same in the playerctl fallback).
2. **[propagation]** `media.py:813` (`resolve_art`) — Unquotes any file:// URI (line 814), checks only os.stat(path).st_size > 0 (lines 816-819), stores _last_mpris_path = path (line 821), and returns /api/local_art?h=<md5> without checking S_ISREG, COVER_MAX_BYTES, directory bounds, or raster image magic bytes (bypassing media.py:674).
3. **[propagation]** `server.py:926` (`_signed_media`) — Records _current_art_h and appends HMAC signature &k=_sign_art(_current_art_h) (line 927), which hardware_loop() broadcasts in sys_data to both admin and paired device clients (lines 1239, 1259, 1273).
4. **[sink]** `server.py:2040` (`serve_local_art`) — Serves media_module.get_last_mpris_art_path() directly via FileResponse(path, headers=headers) with Starlette's guessed Content-Type, disclosing arbitrary host files and returning image/svg+xml or text/html under the 'unsafe-inline' CSP at server.py:1935.

#### Verified Line-by-Line Evidence

- `media.py:674` — COVER_TYPES explicitly excludes SVG ('# no SVG: it can carry script') and COVER_MAX_BYTES caps covers at 4 MiB, enforced for data: covers (line 691) and Twitch covers via _image_type() (lines 732-739, 766-767), but omitted for file://.
- `media.py:813` — file:// branch in resolve_art() (lines 813-824) only checks os.stat(path).st_size > 0 before storing _last_mpris_path = path.
- `server.py:2038` — serve_local_art() (lines 2038-2040) returns FileResponse(path, headers=headers) without media_type validation (unlike /api/app_icon at line 2052 which pins media_type='image/png').
- `server.py:1935` — _csp() sets script-src 'self' 'unsafe-inline' (plus 'unsafe-eval' on loopback) and connect-src 'self' ws://<host>, permitting inline script execution if an SVG/HTML response from /api/local_art is navigated top-level.
- `server.py:1273` — hardware_loop() broadcasts signed art_url inside sys_data to both admin and paired device clients, giving paired devices a valid HMAC URL to fetch the arbitrary file.

#### Blockers Recorded During Container Audit

- Container execution sandbox unavailable: bwrap and unshare -rn return ENOSYS under CapEff=0, NoNewPrivs=1, Seccomp=2, prohibiting runtime verification against a live FastAPI server and session D-Bus MPRIS emitter.

#### Validation Plan (Reproduce Before Fixing)

- **Local bounded fixture:** In an isolated Linux environment with a private D-Bus session bus, register a mock org.mpris.MediaPlayer2.test player emitting PlaybackStatus='Playing' and mpris:artUrl='file:///etc/passwd' (and separately a local .svg file containing inline <script>). Connect a paired device WebSocket to receive the signed /api/local_art?h=...&k=... URL, fetch it via HTTP GET, and verify (1) /etc/passwd contents are returned with HTTP 200 and (2) the .svg file is served with Content-Type: image/svg+xml and executes inline script when opened top-level under the response CSP.
- **Owner-observed deployment check:** Verify on a Linux desktop with a sandboxed Flatpak media player or VLC XSPF playlist whether emitting a file:// artUrl causes /api/local_art to serve arbitrary host files or SVG content to a paired LAN tablet.

#### Remediation Blueprint & Regression Test

- **Fix:** (1) In `media.py:resolve_art()` (`lines 813-824`), replace the bare `os.stat(path).st_size > 0` check with safe bounded reading: open with `os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)`, verify `stat.S_ISREG(st.st_mode)` and `0 < st.st_size <= COVER_MAX_BYTES`, read bytes into memory (reusing `_store_cover()`!), and validate raster image magic bytes via `_image_type(raw)` (JPEG/PNG/WebP/GIF ONLY — explicitly rejecting SVG, HTML, text, and arbitrary binaries); (2) In `server.py:serve_local_art()` (`lines 2023-2041`), serve the validated in-memory cover bytes with the sniffed raster `media_type` (never `FileResponse(path)` with guessed MIME type) plus `Content-Disposition: inline` and `X-Content-Type-Options: nosniff` (eliminating both arbitrary file read AND TOCTOU AND SVG/HTML XSS in one clean change!).
- **Regression test:** In `tests/test_media.py` and `tests/test_security.py`, verify `resolve_art('file:///etc/passwd')`, `resolve_art('file:///.../evil.svg')`, `resolve_art('file:///.../huge.png')` (>4 MiB), and symlinks are ALL rejected (return `''`), while a valid small PNG/JPEG `file://` image is served with pinned `image/png` or `image/jpeg`.

---

### 17. playerctl Fallback Metadata Delimiter Injection Allows Forged Player Records and Arbitrary Local File Read via /api/local_art

- **Fingerprint:** `media.py:parse_poll_line:playerctl-metadata-record-injection`
- **Verdict:** `needs_validation` (independently verified in Phase 3 + Phase 5; no severity assigned)
- **Subsystem(s):** `host-exec`
- **Target Files to Patch / Test:** `media.py`, `tests/test_media.py`

#### Description

When the Linux Gio GDBus MPRIS monitor is unavailable or fails to start (mpris_mon is None or not running), server.py falls back to media.poll_mpris_players(), which invokes playerctl -a metadata --format with 10 unescaped MPRIS fields joined by '|||', splits stdout via out.splitlines(), and parses each line in parse_poll_line() by splitting on '|||'. Untrusted media metadata (such as audio/video file tags or browser MediaSession title/artist/album) containing embedded newlines and '|||' can forge a complete 10-field player record with status='Playing', an arbitrary playerInstance, and art='file:///...'. While _bus_props (busctl/gdbus) and playerctl -p use subprocess argument arrays (and prefix bus names with org.mpris.MediaPlayer2. or pass instance after -p), preventing shell or CLI-flag injection, the forged record receives a fresh started timestamp, wins pick_source(), passes its forged file:// path directly into resolve_art() (which performs no directory confinement or image-type check), gets HMAC-signed by _signed_media(), and is broadcast in sys_data to paired LAN devices, allowing arbitrary host file disclosure via FileResponse in /api/local_art.

#### Claimed Root Cause

media.py:_POLL_FORMATS and parse_poll_line serialize and parse unescaped MPRIS metadata with newline and '|||' delimiters, and media.py:resolve_art accepts any file:// path from player records without directory containment or media-type verification before /api/local_art serves it.

#### Ordered Source Trace

1. **[entrypoint]** `media.py:984` (`poll_mpris_players`) — In the Linux fallback path (server.py:1149, 1168), runs playerctl -a metadata --format with _POLL_FORMATS (lines 876-880), joining unescaped MPRIS metadata fields with '|||'.
2. **[propagation]** `media.py:996` (`poll_mpris_players`) — Splits playerctl stdout on newlines (out.splitlines()) and passes each line to parse_poll_line (line 959), where embedded newlines and '|||' in untrusted metadata forge a 10-field record with status='Playing', arbitrary instance, and art='file:///...'.
3. **[propagation]** `media.py:1000` (`poll_mpris_players`) — Passes the forged instance to _poll_identity/_poll_caps (_bus_props at line 895, argv-safe) and stamps _starts.note (line 1002) with the current monotonic time so pick_source (server.py:1237) selects the forged record as media_shown (later media actions also pass instance to playerctl -p at lines 953 and 1012).
4. **[propagation]** `media.py:813` (`resolve_art`) — Called from hardware_loop (server.py:1239), decodes the forged file:// URI without directory or MIME validation, stores _last_mpris_path = path (line 821), and returns /api/local_art?h=<md5>, which _signed_media (server.py:920, 1259) signs and broadcasts to admin and paired device clients (server.py:1273).
5. **[sink]** `server.py:2040` (`serve_local_art`) — Returns FileResponse(path, headers=headers) for media_module.get_last_mpris_art_path() (line 2038) to any client presenting the broadcasted signed URL, disclosing arbitrary host files readable by the Detent user.

#### Verified Line-by-Line Evidence

- `server.py:1168` — hardware_loop invokes _fetch_local_media -> poll_mpris_players() whenever mpris_mon is None or not running (fallback logged at mpris_monitor.py:240).
- `media.py:876` — _POLL_FIELDS and _POLL_FORMATS (lines 879-880) format untrusted metadata fields ({{artist}}, {{title}}, {{xesam:album}}, etc.) separated by literal '|||' with no escaping.
- `media.py:959` — parse_poll_line accepts any stdout line containing 10 '|||'-separated segments with a non-empty instance, without validating instance syntax or art URI.
- `media.py:895` — _bus_props prefixes instance with org.mpris.MediaPlayer2. and calls busctl/gdbus via argv lists, and playerctl -p calls (lines 953, 1012) pass instance as -p's option value in argv lists, preventing shell or CLI-flag injection.
- `media.py:813` — resolve_art accepts any existing non-empty file:// path via os.stat(path) and assigns _last_mpris_path = path (line 821) with no path allowlist or image verification.
- `server.py:2038` — serve_local_art serves _last_mpris_path verbatim via FileResponse once the HMAC signed by _signed_media (line 927) and broadcast in sys_data to paired devices (line 1273) matches.

#### Blockers Recorded During Container Audit

- Container execution safety limit: unshare -rn and bwrap return ENOSYS in this container (CapEff=0, NoNewPrivs=1, Seccomp=2), preventing OS-enforced read-only target mounts, isolated loopback namespaces, and scratch confinement; target code execution is prohibited.

#### Validation Plan (Reproduce Before Fixing)

- **Local bounded fixture:** On a Linux test host with playerctl installed and mpris_mon disabled (fallback mode), register a mock MPRIS player (or play a test media file / browser MediaSession) whose xesam:title contains a newline followed by a 10-field '|||'-delimited line with status='Playing' and mpris:artUrl='file:///tmp/detent_canary.txt'; verify whether playerctl emits the raw newline verbatim into stdout, whether poll_mpris_players() parses the forged record, and whether a paired device receives the signed /api/local_art URL and downloads the canary file contents.
- **Owner-observed deployment check:** Test with real Linux browsers (Firefox/Chromium MediaSession) and media players (VLC/mpv) under the playerctl fallback to determine which players preserve embedded newlines over D-Bus/playerctl, and verify fix by escaping/stripping newlines in playerctl format output and restricting /api/local_art file:// paths to verified image files (magic bytes + safe media/cache paths).

#### Remediation Blueprint & Regression Test

- **Fix:** (1) Never parse raw multi-field `playerctl -a` output split on plain newlines and `|||`: either query `playerctl -l` (one player instance per line, strictly validated against `^[A-Za-z0-9._-]+$`) and query each player's fields individually / with a NUL-separated format or escape newlines, OR replace `\r`/`\n` in fields and use a unique per-process random record delimiter (e.g. `\x1e` + random token) rather than static `|||` + `\n`; (2) Validate `playerInstance` against D-Bus bus-name segment syntax (`^[A-Za-z0-9_.-]+$`, no leading `-`) before passing to `_bus_props()`, `playerctl_command()`, or `_playerctl_art()`; (3) Combined with the `resolve_art()` raster-magic fix above, forged `file://` art paths can no longer read non-image files.
- **Regression test:** In `tests/test_media.py`, feed `poll_mpris_players()` / `parse_poll_line()` a crafted metadata title containing `\nfake|||Playing|||a|||t|||alb|||u|||file:///etc/passwd|||0|||1|||/t` and assert no forged player record is produced and invalid `instance` names are rejected.

---

## Batch 5 — CI/CD, Desktop Self-Updater & Cleartext API Transport

### 18. GitHub Actions expression injection in auto-release job via head_commit.message and step output

- **Fingerprint:** `github-workflows/release.yml:auto-release:commit-message-expression-injection`
- **Verdict:** `needs_validation` (independently verified in Phase 3 + Phase 5; no severity assigned)
- **Subsystem(s):** `ci-release`
- **Target Files to Patch / Test:** `.github/workflows/release.yml`

#### Description

In .github/workflows/release.yml, the auto-release job (lines 12-46, triggered on push to main when github.event.head_commit.message starts with 'Release:', holding permissions: contents: write) directly interpolates ${{ github.event.head_commit.message }} inside double quotes in bash (line 21), allowing shell command injection via $(...), backticks, or quotes anywhere in the commit subject or multi-line body (including external contributor commit text folded into a squash-merge commit). Line 22 then appends unvalidated $VERSION via echo "version=$VERSION" >> "$GITHUB_OUTPUT" without heredoc delimiters (enabling output injection on newlines), and line 28 directly interpolates ${{ steps.version.outputs.version }} into a double-quoted JavaScript string literal inside actions/github-script@v7, enabling arbitrary JS execution with the contents: write GITHUB_TOKEN.

#### Claimed Root Cause

Untrusted commit message text (including multi-line commit bodies) is interpolated directly via GitHub Actions ${{ }} syntax into bash and JavaScript code instead of being passed via environment variables, validated against a strict semver regex, and written safely to GITHUB_OUTPUT.

#### Ordered Source Trace

1. **[entrypoint]** `.github/workflows/release.yml:14` (`auto-release`) — Triggered on push to main (lines 4-5) when startsWith(github.event.head_commit.message, 'Release:') is true, with permissions: contents: write (lines 15-16).
2. **[propagation]** `.github/workflows/release.yml:21` (`auto-release.Extract version from commit message`) — Directly interpolates ${{ github.event.head_commit.message }} inside double quotes in bash (VERSION=$(echo "${{ github.event.head_commit.message }}" | sed 's/^Release: //')), evaluating $(...), backticks, and quotes as shell syntax.
3. **[propagation]** `.github/workflows/release.yml:22` (`auto-release.Extract version from commit message`) — Appends unvalidated multi-line $VERSION directly to $GITHUB_OUTPUT via echo "version=$VERSION" >> "$GITHUB_OUTPUT" without heredoc delimiters.
4. **[sink]** `.github/workflows/release.yml:28` (`auto-release.Create GitHub Release`) — Directly interpolates ${{ steps.version.outputs.version }} into a JavaScript string literal (const version = "...";) inside actions/github-script@v7 with contents: write access.

#### Verified Line-by-Line Evidence

- `.github/workflows/release.yml:15` — auto-release declares permissions: contents: write (lines 15-16).
- `.github/workflows/release.yml:21` — VERSION=$(echo "${{ github.event.head_commit.message }}" | sed 's/^Release: //') performs raw expression expansion inside bash double quotes.
- `.github/workflows/release.yml:22` — echo "version=$VERSION" >> "$GITHUB_OUTPUT" writes unvalidated, potentially multi-line data into GITHUB_OUTPUT.
- `.github/workflows/release.yml:28` — const version = "${{ steps.version.outputs.version }}"; interpolates step output directly into executable JavaScript in actions/github-script@v7.

#### Blockers Recorded During Container Audit

- Container sandbox blocker: unshare -rn and bwrap return ENOSYS in this container (CapEff=0, NoNewPrivs=1, Seccomp=2), prohibiting execution of target code.
- External CI blocker: live reproduction requires triggering GitHub Actions on a private fork/test repository.

#### Validation Plan (Reproduce Before Fixing)

- **Local bounded fixture:** On an isolated private test fork with the workflow enabled, push a commit to main whose message starts with 'Release: v0.0.1' and contains a benign marker like $(id) in the commit body or title (or quotes for line 28) and verify command/script execution in the workflow run logs.
- **Owner-observed deployment check:** Verify that passing github.event.head_commit.message via step env:, taking only the first line validated against ^v[0-9]+\.[0-9]+\.[0-9]+$, and reading process.env.VERSION in github-script blocks injection.

#### Remediation Blueprint & Regression Test

- **Fix:** (1) Pass `${{ github.event.head_commit.message }}` via a step `env:` variable (`COMMIT_MSG`) instead of inline `${{ }}` expansion; (2) Extract only the first line (`head -n1`), strip `Release: `, validate strictly against `^v[0-9]+\.[0-9]+\.[0-9]+$` (exiting non-zero if invalid), and write to `$GITHUB_OUTPUT` only after regex validation; (3) Pass `${{ steps.version.outputs.version }}` into `actions/github-script@v7` via `env: { VERSION: ... }` and read `const version = process.env.VERSION;` instead of JS string interpolation; (4) Also pin GitHub Actions to full commit SHAs where practical.
- **Regression test:** Validate `.github/workflows/release.yml` YAML syntax (`python3 -c 'import yaml; ...'`) and run a local regex/expression check (or `actionlint` if installed) verifying zero `${{ github.event.* }}` or `${{ steps.* }}` interpolations inside `run:` or `script:` blocks.

---

### 19. Unvalidated v* tag injection into PKGBUILD with premature AUR SSH key staging, passwordless sudo, and unverified ssh-keyscan in publish-aur

- **Fingerprint:** `github-workflows/release.yml:publish-aur:unvalidated-tag-pkgbuild-injection-and-ssh-key-exposure`
- **Verdict:** `needs_validation` (independently verified in Phase 3 + Phase 5; no severity assigned)
- **Subsystem(s):** `ci-release`
- **Target Files to Patch / Test:** `.github/workflows/release.yml`

#### Description

In .github/workflows/release.yml, the publish-aur job (lines 49-99, triggered on creation of any v* tag) grants builduser passwordless root sudo (line 63), writes secrets.AUR_SSH_PRIVATE_KEY to /home/builduser/.ssh/id_rsa owned by builduser (lines 71, 74), and populates known_hosts via unverified ssh-keyscan aur.archlinux.org (line 73). It then strips the leading 'v' from GITHUB_REF_NAME and sed-substitutes the unvalidated tag string into pkgver= in PKGBUILD (lines 83-84) before running updpkgsums and makepkg --printsrcinfo as builduser (lines 89-90). Because Git tag names permit shell metacharacters (such as ;, $(...), backticks, and | without spaces or slashes) and both updpkgsums and makepkg source PKGBUILD as bash, a crafted v* tag (even on a branch-protected, reviewed commit) executes arbitrary bash as builduser with direct read access to secrets.AUR_SSH_PRIVATE_KEY and passwordless root sudo, while unverified ssh-keyscan exposes AUR pushes to host-key MITM.

#### Claimed Root Cause

publish-aur fails to validate GITHUB_REF_NAME against a strict version regex before sed-substituting it into bash-sourced PKGBUILD, stages secrets.AUR_SSH_PRIVATE_KEY and passwordless root sudo for builduser prior to running updpkgsums/makepkg, and uses unpinned ssh-keyscan for aur.archlinux.org.

#### Ordered Source Trace

1. **[entrypoint]** `.github/workflows/release.yml:51` (`publish-aur`) — Triggered on create tags 'v*' (lines 6-8) matching startsWith(github.ref, 'refs/tags/v') with no regex validation on tag characters.
2. **[propagation]** `.github/workflows/release.yml:71` (`publish-aur.Setup SSH for AUR access`) — Writes secrets.AUR_SSH_PRIVATE_KEY to /home/builduser/.ssh/id_rsa (chowned to builduser at line 74, who also holds NOPASSWD: ALL root sudo from line 63) and adds aur.archlinux.org via unverified ssh-keyscan (line 73).
3. **[propagation]** `.github/workflows/release.yml:84` (`publish-aur.Update PKGBUILD version`) — Substitutes unvalidated VERSION=${GITHUB_REF_NAME#v} (line 83) into PKGBUILD via sed -i "s/^pkgver=.*/pkgver=$VERSION/" PKGBUILD.
4. **[sink]** `.github/workflows/release.yml:89` (`publish-aur.Generate checksums and .SRCINFO`) — Runs updpkgsums (line 89) and makepkg --printsrcinfo (line 90) as builduser, sourcing the modified PKGBUILD as bash while builduser owns /home/builduser/.ssh/id_rsa and has passwordless root sudo.

#### Verified Line-by-Line Evidence

- `.github/workflows/release.yml:63` — Grants builduser unrestricted passwordless root sudo via echo 'builduser ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/builduser.
- `.github/workflows/release.yml:71` — Writes secrets.AUR_SSH_PRIVATE_KEY to /home/builduser/.ssh/id_rsa before PKGBUILD evaluation and chowns /home/builduser/.ssh to builduser at line 74.
- `.github/workflows/release.yml:73` — Runs unverified ssh-keyscan aur.archlinux.org >> /home/builduser/.ssh/known_hosts without pinning the AUR SSH host key fingerprint.
- `.github/workflows/release.yml:84` — sed -i "s/^pkgver=.*/pkgver=$VERSION/" PKGBUILD substitutes unvalidated GITHUB_REF_NAME suffix into PKGBUILD line 3 (pkgver=0.8.8).
- `.github/workflows/release.yml:89` — Executes sudo -u builduser bash -c 'updpkgsums' and at line 90 makepkg --printsrcinfo > .SRCINFO, sourcing PKGBUILD in bash as builduser.
- `PKGBUILD:3` — pkgver=0.8.8 is the unquoted bash assignment target replaced by sed before updpkgsums/makepkg sources PKGBUILD.

#### Blockers Recorded During Container Audit

- Container sandbox blocker: unshare -rn and bwrap return ENOSYS in this container (CapEff=0, NoNewPrivs=1, Seccomp=2), prohibiting execution of target code.
- External CI blocker: live reproduction requires running the archlinux:base-devel container job on a test GitHub Actions fork with a dummy AUR_SSH_PRIVATE_KEY secret.

#### Validation Plan (Reproduce Before Fixing)

- **Local bounded fixture:** On an isolated test fork with a dummy AUR_SSH_PRIVATE_KEY secret and disabled AUR push, create a v* tag such as v0.0.1;$(id) and verify updpkgsums/makepkg executes the injected command as builduser with read access to /home/builduser/.ssh/id_rsa and passwordless sudo.
- **Owner-observed deployment check:** Verify that validating GITHUB_REF_NAME against ^v[0-9]+\.[0-9]+\.[0-9]+$, removing NOPASSWD sudo, staging AUR_SSH_PRIVATE_KEY only in the final push step after PKGBUILD/SRCINFO generation, and pinning aur.archlinux.org's known host key mitigates all vectors.

#### Remediation Blueprint & Regression Test

- **Fix:** (1) Add explicit minimal `permissions: { contents: read }` to `publish-aur` and require a protected GitHub Environment (e.g., `environment: aur-release`) if configured; (2) Validate `GITHUB_REF_NAME` as the very first step against `^v[0-9]+\.[0-9]+\.[0-9]+$` AND verify the tagged commit is an ancestor of `origin/main` (`git merge-base --is-ancestor HEAD origin/main`); (3) Remove `builduser ALL=(ALL) NOPASSWD: ALL` (only grant specific package install or run `pacman` as root before switching to `builduser` without sudo); (4) Do NOT write `secrets.AUR_SSH_PRIVATE_KEY` until AFTER `updpkgsums` and `makepkg --printsrcinfo` have completed — stage the SSH key only in the final `git push` step; (5) Replace unverified `ssh-keyscan aur.archlinux.org` with pinned official AUR SSH host keys (`ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEuBKrPzbawxA/k2g6NcyV5jklQkdlrC5vrkFSUocks8` / official ArchWiki keys — verify current official fingerprints before committing).
- **Regression test:** Verify YAML syntax and statically confirm in `.github/workflows/release.yml`: tag regex validation precedes `sed`, `AUR_SSH_PRIVATE_KEY` is referenced ONLY after `makepkg`, `NOPASSWD: ALL` is absent, and `ssh-keyscan` is replaced with pinned keys.

---

### 20. Desktop Self-Updater Allows Version Rollback, Lacks Cryptographic Signatures, and Does Not Enforce HTTPS Across Redirects

- **Fingerprint:** `server.py:check_for_updates-and-_fetch_verified_installer:unsigned-same-origin-update-and-rollback`
- **Verdict:** `needs_validation` (independently verified in Phase 3 + Phase 5; no severity assigned)
- **Subsystem(s):** `updater-packaging`
- **Target Files to Patch / Test:** `server.py`, `scripts/setup.sh`, `scripts/install.ps1`, `.github/workflows/release.yml`, `tests/test_security.py`

#### Description

The desktop self-update pipeline has three compounding integrity gaps before executing downloaded installers as the host user: (1) check_for_updates() compares the newest non-draft/non-prerelease GitHub release tag using string inequality (tag != f'v{VERSION}' and tag != VERSION) instead of monotonic _version_key ordering, and neither _ws_run_update() nor _fetch_verified_installer() checks that the target tag is newer than VERSION, allowing downgrade/rollback offers to older releases; (2) _fetch_verified_installer() performs no cryptographic signature verification and validates the downloaded installer only against an unsigned SHA256SUMS file fetched from the same GitHub release URL (which .github/workflows/release.yml routinely overwrites in place via gh release upload --clobber), so any repository or Actions contents:write compromise can replace both installer and checksum atomically; and (3) _download() uses urllib.request.urlopen() without inspecting resp.geturl() or restricting redirects to HTTPS, permitting HTTP downgrade redirects before _start_update() executes setup.sh, install.ps1, or Detent-Setup-<tag>.exe.

#### Claimed Root Cause

server.py:check_for_updates omits monotonic version comparison despite _version_key existing in the same module, _fetch_verified_installer relies solely on unsigned same-origin SHA256SUMS without a pinned public-key signature, and _download trusts urllib's default cross-scheme redirect handling without enforcing HTTPS.

#### Ordered Source Trace

1. **[entrypoint]** `server.py:1652` (`check_for_updates`) — Evaluates tag != f'v{VERSION}' and tag != VERSION instead of monotonic _version_key ordering (server.py:2497), setting update_available = True and latest_version = tag even when tag is older than the installed VERSION.
2. **[propagation]** `server.py:3202` (`_ws_run_update`) — Checks only update_available and RELEASE_TAG_RE.fullmatch(latest_version) without monotonic version validation, then invokes _start_update(latest_version) (line 3205).
3. **[propagation]** `server.py:2254` (`_fetch_verified_installer`) — Downloads SHA256SUMS (line 2263) and the installer (line 2265) from the same GitHub release origin via _download (lines 2235-2241, which does not verify post-redirect URLs remain HTTPS), checking only unsigned same-origin SHA-256 digests with no signature or version-ordering check.
4. **[sink]** `server.py:2336` (`_start_update`) — Executes the downloaded installer directly via asyncio.create_subprocess_exec (bash on Linux or powershell -ExecutionPolicy Bypass on Windows) or subprocess.Popen (line 2325 for frozen Windows Detent-Setup-<tag>.exe).

#### Verified Line-by-Line Evidence

- `server.py:1652` — check_for_updates uses string inequality (tag != f'v{VERSION}' and tag != VERSION) rather than _version_key(tag) > _version_key(VERSION) (_version_key is defined at line 2497).
- `server.py:2235` — _download calls urllib.request.urlopen(req, timeout=20) without a redirect handler or resp.geturl() check enforcing https://.
- `server.py:2263` — _fetch_verified_installer checks installer bytes only against unsigned SHA256SUMS downloaded from the exact same RELEASE_DOWNLOAD_URL/{tag}/ origin.
- `.github/workflows/release.yml:160` — The windows-app job downloads, rewrites, and re-uploads SHA256SUMS alongside installers using gh release upload ... --clobber (line 164), showing mutable same-origin checksums under contents:write.
- `server.py:2325` — _start_update launches the downloaded frozen Windows installer via subprocess.Popen (line 2325) or executes setup.sh/install.ps1 via asyncio.create_subprocess_exec (line 2336).

#### Blockers Recorded During Container Audit

- Container execution safety limit: unshare -rn and bwrap return ENOSYS in this container (CapEff=0, NoNewPrivs=1, Seccomp=2), preventing OS-enforced read-only target mounts, isolated loopback namespaces, and scratch confinement; target code execution is prohibited.

#### Validation Plan (Reproduce Before Fixing)

- **Local bounded fixture:** In an isolated test harness stubbing RELEASES_API_URL and RELEASE_DOWNLOAD_URL to a local test HTTP/HTTPS server, (1) serve a release tag lower than VERSION (e.g., v0.11.0 when VERSION is 1.1.2) and verify check_for_updates() sets update_available=True and _fetch_verified_installer() accepts the downgrade tag; (2) serve a 302 redirect from https:// to http:// in _download() and verify urllib follows the scheme downgrade without raising; and (3) serve an unsigned modified installer with a matching modified SHA256SUMS from the same origin and verify _fetch_verified_installer() returns the file for execution.
- **Owner-observed deployment check:** Verify against release engineering policy that desktop releases sign SHA256SUMS with an offline/pinned Ed25519 or minisign key (verified by the updater alongside monotonic _version_key comparison and HTTPS-only redirect enforcement), matching the signing-certificate trust model already used by the Android AppUpdater.

#### Remediation Blueprint & Regression Test

- **Fix:** (1) Immediately fix rollback in `server.py:check_for_updates()` (line 1652) AND `_fetch_verified_installer()` (line 2254): require `_version_key(tag) > _version_key(VERSION)` instead of `tag != VERSION` (never allow downgrades); (2) Immediately fix HTTPS redirect downgrade in `server.py:_download()` (line 2235): install a custom `urllib.request.HTTPRedirectHandler` (and check `resp.geturl().startswith('https://')`) that rejects any non-`https://` redirect; (3) **Cryptographic signature (needs user key setup):** Add detached signature verification (e.g., `SHA256SUMS.minisig` or Ed25519 `SHA256SUMS.sig` verified against a hardcoded public key pinned in `server.py`, matching Android's pinned signing cert model) — confirm with user before wiring up the offline signing key so existing releases don't break mid-migration.
- **Regression test:** In `tests/test_security.py`, assert (a) `check_for_updates()` sets `update_available = False` when GitHub returns an older tag (e.g. `v0.11.0` vs `v1.1.2`), (b) `_fetch_verified_installer('v0.11.0')` refuses downgrade, and (c) `_download()` raises on an `https://` → `http://` redirect.

---

### 21. OpenWeatherMap API key transmitted in cleartext HTTP and unauthenticated response broadcast to clients

- **Fingerprint:** `server.py:fetch_weather:cleartext-http-api-key`
- **Verdict:** `needs_validation` (independently verified in Phase 3 + Phase 5; no severity assigned)
- **Subsystem(s):** `repo-wide-obvious`, `server-oauth`, `server-storage`
- **Target Files to Patch / Test:** `server.py`, `tests/test_integration.py`

#### Description

server.py:fetch_weather._do_fetch() queries http://api.openweathermap.org/data/2.5/weather over plaintext HTTP (port 80), sending the admin-only secret config['weather_api'] in the appid query parameter along with config['weather_city'] every 30 minutes and whenever weather settings are saved. Any passive on-path observer on the LAN, Wi-Fi, or transit network can harvest the API key, and an active on-path attacker can inject a spoofed OpenWeatherMap response whose extracted fields (parsed by _weather_from_owm() at line 1336, including attacker-controlled temp, desc, and city values) are cached to weather_cache.json and broadcast to all connected clients via weather_data.

#### Claimed Root Cause

fetch_weather._do_fetch() hardcodes the http:// scheme instead of https:// for the OpenWeatherMap API endpoint while passing config['weather_api'] in the URL query string.

#### Ordered Source Trace

1. **[entrypoint]** `server.py:1863` (`lifespan`) — Server startup schedules fetch_weather() as a background task (also triggered immediately upon saving weather settings via weather_update_event.set() at server.py:2887).
2. **[propagation]** `server.py:1330` (`fetch_weather._do_fetch`) — Reads admin-only secret config['weather_api'] (withheld from paired devices by DEVICE_CFG_KEYS at lines 1545-1550) and places it into the appid query parameter.
3. **[sink]** `server.py:1329` (`fetch_weather._do_fetch`) — Calls REQ_SESSION.get('http://api.openweathermap.org/data/2.5/weather', ...) in cleartext over HTTP, then transforms the unauthenticated JSON via _weather_from_owm(data) (line 1336), persists the resulting weather dict to WEATHER_CACHE_FILE (lines 1338-1339), and broadcasts it to all WebSocket clients (line 1341).

#### Verified Line-by-Line Evidence

- `server.py:1329` — Hardcoded plaintext URL 'http://api.openweathermap.org/data/2.5/weather' passed to REQ_SESSION.get with params={'q': config['weather_city'], 'appid': config['weather_api'], 'units': 'metric'}.
- `server.py:1341` — Weather fields extracted by _weather_from_owm(data) (line 1336) from the unauthenticated HTTP response are persisted to WEATHER_CACHE_FILE (lines 1338-1339) and broadcast via ws_manager.broadcast({'type': 'weather_data', 'data': last_weather_data}).
- `server.py:1545` — DEVICE_CFG_KEYS excludes weather_api, confirming it is treated as a confidential host-side credential.
- `server.py:475` — REQ_SESSION is a plain requests.Session() with no HSTS or HTTPS upgrade middleware.

#### Blockers Recorded During Container Audit

- Container execution sandbox unavailable: bwrap and unshare -rn return ENOSYS under CapEff=0, NoNewPrivs=1, Seccomp=2, preventing runtime network capture of the outbound HTTP request in an isolated netns.

#### Validation Plan (Reproduce Before Fixing)

- **Local bounded fixture:** Run server.py in an isolated loopback/network namespace with a local HTTP proxy or mock DNS pointing api.openweathermap.org to a local listener on port 80, configure a dummy weather_api and weather_city, and verify the cleartext GET /data/2.5/weather?...&appid=<dummy> request is received and a spoofed OpenWeatherMap JSON response (with crafted main.temp, weather[0].description, and name) is shaped by _weather_from_owm(), written to weather_cache.json, and broadcast over /ws.
- **Owner-observed deployment check:** Observe outbound port 80 traffic from a host with weather_api configured to confirm cleartext transmission of the appid query parameter.

#### Remediation Blueprint & Regression Test

- **Fix:** Change `'http://api.openweathermap.org/data/2.5/weather'` at `server.py:1329` to `'https://api.openweathermap.org/data/2.5/weather'`.
- **Regression test:** Add a unit test stubbing `server.REQ_SESSION.get` during `fetch_weather` and asserting the requested URL starts with `https://api.openweathermap.org/`.

---

## Batch 6 — Availability, Event-Loop Blocking, Threadpool & Parser Bounds

### 22. Single unauthenticated LAN IP exhausts global pairing rate limit and spams desktop wakeups via disconnect-cancel loop

- **Fingerprint:** `security.py:PairingRequests:global-rate-limit-exhaustion`
- **Verdict:** `needs_validation` (independently verified in Phase 3 + Phase 5; no severity assigned)
- **Subsystem(s):** `availability`
- **Target Files to Patch / Test:** `security.py`, `server.py`, `tests/test_security.py`

#### Description

PairingRequests enforces a single global sliding-window limit of PAIR_RATE_MAX=5 requests per 60 seconds across all client IPs, relying on a per-IP active-request check ('busy') to limit each IP to one open prompt. However, in server.py:_pair(), if the unauthenticated client immediately disconnects or sends any frame after receiving pair_code, _await_pair_decision() returns 'cancelled' and the finally block calls pairing.close(req), immediately removing the IP from _pending while retaining the timestamp in the global _opened deque. A single unauthenticated LAN host can open and immediately close 5 pair_request WebSockets in milliseconds every 60 seconds, permanently blocking pairing for all legitimate LAN devices (PairingRefused('rate_limited')) and triggering _desktop_module.wakeup() 5 times per minute to repeatedly pop the minimized/tray window onto the host operator's screen.

#### Claimed Root Cause

PairingRequests tracks rate_max=5/60s in a single global deque with no per-IP rate limit or post-cancel cooldown, while server.py:_pair() removes the IP from _pending immediately upon client-initiated disconnect/cancel after invoking _desktop_module.wakeup().

#### Ordered Source Trace

1. **[entrypoint]** `server.py:2561` (`websocket_endpoint`) — Accepts unauthenticated LAN WebSocket connections (allowing missing Origin or LAN Origin at line 2566) and routes pair_request in _authenticate() at line 2631 to _pair().
2. **[propagation]** `server.py:2639` (`_pair`) — Calls pairing.open(ip, device_name), appending a timestamp to the global _opened deque.
3. **[propagation]** `server.py:2653` (`_pair`) — Calls await asyncio.to_thread(_desktop_module.wakeup) before awaiting user decision, showing and restoring the desktop window (desktop.py:38-48).
4. **[propagation]** `server.py:2692` (`_await_pair_decision`) — Returns 'cancelled' immediately when the client disconnects or sends any WebSocket frame.
5. **[sink]** `server.py:2656` (`_pair`) — Calls pairing.close(req) in finally, popping the IP from _pending (security.py:254) so the same IP bypasses the 'busy' check while its timestamp remains in global _opened (security.py:229,237-239).

#### Verified Line-by-Line Evidence

- `security.py:229` — Single global self._opened deque enforces PAIR_RATE_MAX=5 per PAIR_RATE_WINDOW_S=60.0 (lines 40-41, 237-239) across all IPs.
- `security.py:253` — PairingRequests.close() deletes req.id from self._pending without recording any per-IP cooldown or removing the global quota entry.
- `server.py:2653` — await asyncio.to_thread(_desktop_module.wakeup) executes for every opened pairing request prior to _await_pair_decision().
- `desktop.py:38` — wakeup() calls _active_window.show() and _active_window.restore() on the host desktop window.

#### Blockers Recorded During Container Audit

- Container sandbox limits (CapEff=0, NoNewPrivs=1, Seccomp=2; unshare -rn and bwrap return ENOSYS) prevent OS-enforced isolated execution of target code.

#### Validation Plan (Reproduce Before Fixing)

- **Local bounded fixture:** Start the server in an isolated environment, have one unauthenticated client IP sequentially open 5 /ws connections sending {"type":"pair_request","device_name":"x"} and closing immediately upon receiving pair_code, then attempt a pair_request from a second distinct IP and verify it is refused with status 'rate_limited' for the full 60s window while wakeup() fired 5 times.

#### Remediation Blueprint & Regression Test

- **Fix:** (1) Add per-IP sliding-window rate limiting (`PAIR_PER_IP_MAX = 2` per 60 s, or a per-IP cooldown of e.g. 15–30 s after any cancelled/rejected request) in `PairingRequests` (`security.py:216-257`) so one LAN IP cannot consume the global `PAIR_RATE_MAX = 5` quota via rapid connect/cancel loops; (2) Separate the global limit from per-IP abuse (e.g., per-IP 2/min + global 10/min across distinct IPs); (3) Rate-limit `_desktop_module.wakeup()` in `server.py:_pair()` (e.g. at most once per 30 s) so unauthenticated LAN peers cannot spam window popups.
- **Regression test:** In `tests/test_security.py`, simulate IP `A` opening & immediately cancelling 5 pairing requests, then assert IP `A` is rate-limited after 2 attempts while a distinct IP `B` is STILL allowed to open a pairing request, and `wakeup()` is throttled.

---

### 23. Paired-device action:sys_power_off executes blocking subprocess.run() without timeout on the asyncio event loop on Linux

- **Fingerprint:** `server.py:handle_action:sys-power-off-blocks-event-loop`
- **Verdict:** `needs_validation` (independently verified in Phase 3 + Phase 5; no severity assigned)
- **Subsystem(s):** `availability`
- **Target Files to Patch / Test:** `server.py`, `tests/test_integration.py`, `tests/test_security.py`

#### Description

CLIENT_ACTIONS includes 'sys_power_off' while ADMIN_ACTIONS omits 'action:sys_power_off', allowing any paired device (role='device') to trigger _handle_action(ws, 'sys_power_off'). Whereas the Windows branch offloads its COM call with asyncio.to_thread(), the Linux branch invokes synchronous subprocess.run(..., check=False) with no timeout directly on the asyncio event loop thread for KDE (dbus-send --print-reply), GNOME (gnome-session-quit --power-off), XFCE (xfce4-session-logout), Cinnamon (cinnamon-session-quit --power-off), and MATE (mate-session-save --shutdown-dialog). While the invoked process runs or blocks waiting on D-Bus/user interaction, the entire asyncio event loop freezes—halting all HTTP/WebSocket traffic, background loops, and admin device revocation—and repeated messages from a paired device can continuously stall the server.

#### Claimed Root Cause

The Linux sys_power_off branch in async def _handle_action() calls synchronous subprocess.run() without asyncio.to_thread() or a timeout, and action:sys_power_off is exposed to paired devices without rate limiting.

#### Ordered Source Trace

1. **[entrypoint]** `server.py:2594` (`websocket_endpoint`) — Dispatches authenticated WebSocket messages from paired devices to _dispatch(client, msg).
2. **[propagation]** `server.py:2756` (`_dispatch`) — _refusal() allows role='device' to invoke 'action:sys_power_off' because 'sys_power_off' is in CLIENT_ACTIONS (line 3572) and absent from ADMIN_ACTIONS (lines 3580-3585).
3. **[propagation]** `server.py:2891` (`_ws_action`) — Invokes await _handle_action(client.ws, msg['data']) on the main asyncio event loop.
4. **[sink]** `server.py:3869` (`_handle_action`) — Linux branch (lines 3865-3881; subprocess.run calls at lines 3869, 3871, 3873, 3875, 3877) executes synchronous subprocess.run() with no timeout directly on the asyncio event loop thread instead of asyncio.to_thread() or Popen.

#### Verified Line-by-Line Evidence

- `server.py:3572` — 'sys_power_off' is listed in CLIENT_ACTIONS and omitted from ADMIN_ACTIONS (lines 3580-3585), granting paired devices access.
- `server.py:3862` — Windows branch explicitly offloads via await asyncio.to_thread(_shutdown_prompt) with comment '# a COM call: not on the event loop'.
- `server.py:3865` — Linux branch (lines 3865-3881) runs synchronous subprocess.run() with no timeout for KDE, GNOME, XFCE, Cinnamon, and MATE directly inside async def _handle_action.

#### Blockers Recorded During Container Audit

- Container sandbox limits (CapEff=0, NoNewPrivs=1, Seccomp=2; unshare -rn and bwrap return ENOSYS) prevent OS-enforced isolated execution of target code.

#### Validation Plan (Reproduce Before Fixing)

- **Local bounded fixture:** On an isolated Linux host/VM with XDG_CURRENT_DESKTOP set (e.g. kde/gnome/xfce) and a mock/stubbed DE logout command in PATH that sleeps 10s (or a real DE session), send {"type":"action","data":"sys_power_off"} from a paired device WebSocket and verify that concurrent HTTP GET / and admin WebSocket ping/revoke_device requests completely stall until the child process exits.

#### Remediation Blueprint & Regression Test

- **Fix:** (1) Offload the Linux `sys_power_off` branch (`server.py:3865-3881`) off the asyncio event loop using `subprocess.Popen(..., stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)` (or `await asyncio.to_thread(subprocess.run, ..., timeout=5)`); (2) Rate-limit `sys_power_off` (e.g., 5 s cooldown) and consider whether `action:sys_power_off` should be gated by a config option or `ADMIN_ACTIONS` (ask user if unsure — offloading to non-blocking `Popen` fixes the event-loop freeze with zero UX loss).
- **Regression test:** In `tests/test_integration.py`, stub `subprocess.Popen` / `subprocess.run` on the Linux `sys_power_off` path and assert it never calls blocking `subprocess.run()` on the event loop thread.

---

### 24. Unbounded authenticated device WebSockets saturate the shared ThreadPoolExecutor via lock-serialized handlers and starve admin revocation

- **Fingerprint:** `server.py:websocket_endpoint:unbounded-device-sockets-threadpool-starvation`
- **Verdict:** `needs_validation` (independently verified in Phase 3 + Phase 5; no severity assigned)
- **Subsystem(s):** `availability`
- **Target Files to Patch / Test:** `server.py`, `security.py`, `tests/test_security.py`

#### Description

While PendingSockets caps unauthenticated sockets (4/IP, 32 total), websocket_endpoint() releases the slot as soon as _authenticate() succeeds and ConnectionManager.add() imposes no cap on concurrent authenticated sockets per device or overall (and uvicorn.Config sets no limit_concurrency). A single paired device can open dozens or hundreds of authenticated WebSocket connections and concurrently invoke device-allowed asyncio.to_thread() handlers that serialize on threading locks while sleeping—such as AudioSystem._mute_lock on Linux (sleeping up to 0.6s per call) or WowAddons._run_lock (sleeping in _chat/_companion or executing heavy nsrt_paste parsing). Because the server uses Python's single shared default ThreadPoolExecutor (min(32, cpu_count + 4) workers) with no separate admin executor, queuing N concurrent lock-serialized requests saturates all worker threads and queues admin operations—including _revoke_device(), which must complete await asyncio.to_thread(paired_devices.revoke, device_id) before closing the misbehaving device's sockets—preventing timely revocation and stalling admin initial state loading.

#### Claimed Root Cause

ConnectionManager imposes no per-device or global authenticated WebSocket connection limit, and device-callable blocking handlers share the same default ThreadPoolExecutor with admin revocation and core I/O.

#### Ordered Source Trace

1. **[entrypoint]** `server.py:2578` (`websocket_endpoint`) — Releases pending_sockets slot immediately after _authenticate() returns and adds the client via ws_manager.add(client) at line 2585 with no authenticated socket cap (ConnectionManager.add at lines 802-803).
2. **[propagation]** `server.py:4022` (`_handle_action`) — Device-callable action:audio_mute_spk/audio_mute_mic (and wow_addon_action at line 3469) offload each concurrent socket's request to the default ThreadPoolExecutor via asyncio.to_thread().
3. **[propagation]** `audio_system.py:639` (`AudioSystem._linux_toggle_mute`) — Acquires AudioSystem._mute_lock and polls/sleeps up to MUTE_CONFIRM_S=0.6s (lines 619, 644-648), causing concurrent threadpool workers to pile up on the lock; wow_addons/__init__.py:1050 similarly serializes on self._run_lock across sleeping/CPU-heavy WoW commands.
4. **[sink]** `server.py:3242` (`_revoke_device`) — Admin device revocation awaits asyncio.to_thread(paired_devices.revoke, device_id) on the same saturated default ThreadPoolExecutor before closing the device's sockets at lines 3245-3247.

#### Verified Line-by-Line Evidence

- `server.py:802` — ConnectionManager.add() unconditionally appends clients to self._clients with no per-device or total connection cap.
- `server.py:2578` — pending_sockets.release(ip) runs right after authentication, letting one paired device open unlimited concurrent authenticated sockets in batches of 4.
- `audio_system.py:639` — with AudioSystem._mute_lock serializes all Linux mute toggles while sleeping up to MUTE_CONFIRM_S=0.6s per call.
- `wow_addons/__init__.py:1050` — with self._run_lock serializes all WoW commands (invoked by paired devices via server.py:3469) across default ThreadPoolExecutor workers.
- `server.py:3242` — _revoke_device() submits paired_devices.revoke to the shared default ThreadPoolExecutor via asyncio.to_thread() before closing client sockets at lines 3245-3247.

#### Blockers Recorded During Container Audit

- Container sandbox limits (CapEff=0, NoNewPrivs=1, Seccomp=2; unshare -rn and bwrap return ENOSYS) prevent OS-enforced isolated execution of target code.

#### Validation Plan (Reproduce Before Fixing)

- **Local bounded fixture:** In an isolated test environment with a single paired device token, open 100 concurrent authenticated /ws connections in batches of 4, send audio_mute_spk (or wow_addon_action) concurrently across all 100 sockets, immediately issue revoke_device from a loopback admin WebSocket, and measure revocation latency and threadpool queue delay.

#### Remediation Blueprint & Regression Test

- **Fix:** (1) Enforce a per-`device_id` authenticated WebSocket cap (e.g. `MAX_SOCKETS_PER_DEVICE = 4`) and a global authenticated cap (e.g. `MAX_AUTH_SOCKETS = 32`) in `ConnectionManager.add()` / `websocket_endpoint()` (rejecting or closing oldest excess socket on limit); (2) Close device sockets FIRST in `_revoke_device()` (or run `paired_devices.revoke` on a dedicated small `ThreadPoolExecutor(max_workers=2, thread_name_prefix='admin-io')`) so saturated device workers can never starve admin revocation; (3) Run lock-serialized/sleeping device handlers (audio mute, WoW actions, Soundpad) on a separate bounded `ThreadPoolExecutor` (e.g. `max_workers=4`) isolated from admin/control-plane I/O, and set `limit_concurrency` on `uvicorn.Config`.
- **Regression test:** In `tests/test_security.py`, verify a single paired device cannot hold more than `MAX_SOCKETS_PER_DEVICE` concurrent `/ws` connections and that `_revoke_device()` completes immediately even while device workers are busy.

---

### 25. Unbounded 32-bit IPC frame length and missing total deadline in DiscordIPC.recv() over unverified /tmp sockets

- **Fingerprint:** `discord_ipc.py:recv:unbounded-frame-length-oom`
- **Verdict:** `needs_validation` (independently verified in Phase 3 + Phase 5; no severity assigned)
- **Subsystem(s):** `availability`
- **Target Files to Patch / Test:** `discord_ipc.py`, `tests/test_discord.py`

#### Description

When Discord integration is enabled (disc_id and disc_secret configured), DiscordIPC.connect() enumerates candidate Unix sockets including world-writable /tmp/discord-ipc-0..9 (and Windows \\.\pipe\discord-ipc-0..9) without verifying peer credentials or file ownership. On receiving an 8-byte frame header, recv() unpacks an untrusted 32-bit unsigned length (up to 4 GiB) and passes it directly to _sock_recv(length), which calls socket.recv(length - len(buf)) in a loop with quadratic bytes concatenation (buf += chunk) and only a per-recv timeout (no total deadline). A local unprivileged user or sandboxed process squatting /tmp/discord-ipc-0 when Discord is absent can trigger multi-GiB allocation / OOM termination of the Detent process or permanently stall the discord-ipc thread via slow byte-by-byte trickle.

#### Claimed Root Cause

DiscordIPC._get_pipe_paths() and connect() do not verify peer UID/ownership on /tmp Unix sockets or Windows named pipes, and recv()/_sock_recv() neither enforce a maximum frame length nor a total read deadline, while accumulating payload chunks with O(N^2) immutable bytes concatenation.

#### Ordered Source Trace

1. **[entrypoint]** `server.py:760` (`restart_discord_ipc`) — Starts DiscordIPC.loop() on daemon thread 'discord-ipc' whenever Discord credentials are configured and disc_enabled is true.
2. **[propagation]** `discord_ipc.py:93` (`DiscordIPC._get_pipe_paths`) — Includes shared world-writable /tmp in Unix socket search bases (and \\.\pipe\discord-ipc-0..9 on Windows at line 85).
3. **[propagation]** `discord_ipc.py:219` (`DiscordIPC.connect`) — Connects to discovered Unix socket (or opens Windows named pipe at line 214) without checking SO_PEERCRED, file ownership, or pipe server identity, then calls self.recv() at line 224.
4. **[propagation]** `discord_ipc.py:180` (`DiscordIPC.recv`) — Unpacks an uncapped 32-bit unsigned length from the 8-byte IPC header and passes it directly to self._sock_recv(length) at line 181.
5. **[sink]** `discord_ipc.py:159` (`DiscordIPC._sock_recv`) — Passes untrusted length - len(buf) directly to self._sock.recv() and appends chunks via quadratic buf += chunk (line 164) in a while loop with no total deadline.

#### Verified Line-by-Line Evidence

- `discord_ipc.py:93` — bases += [f'/run/user/{os.getuid()}', '/tmp'] adds world-writable /tmp as a fallback IPC socket directory.
- `discord_ipc.py:180` — _opcode, length = struct.unpack('<II', header) followed immediately by payload = self._sock_recv(length) with no upper bound on length.
- `discord_ipc.py:155` — while len(buf) < length loops with self._sock.recv(length - len(buf)) (line 159) and buf += chunk (line 164), resetting socket timeout on every chunk with no total deadline.
- `discord_ipc.py:218` — AF_UNIX socket connect performs no os.lstat UID check or SO_PEERCRED peer verification before exchanging handshake frames.

#### Blockers Recorded During Container Audit

- Container sandbox limits (CapEff=0, NoNewPrivs=1, Seccomp=2; unshare -rn and bwrap return ENOSYS) prevent OS-enforced isolated execution of target code.

#### Validation Plan (Reproduce Before Fixing)

- **Local bounded fixture:** In an isolated Linux environment with a memory cap (e.g. systemd-run/cgroup MemoryMax), create a Unix listener at /tmp/discord-ipc-0 (with no Discord running in XDG_RUNTIME_DIR), start DiscordIPC pointed at it, send an 8-byte header with opcode=1 and length=0x40000000 (1 GiB) followed by either high-rate chunks or 1-byte chunks every 1.5s, and observe memory spike/OOM or indefinite thread stall past the 2s/5s per-recv timeout.

#### Remediation Blueprint & Regression Test

- **Fix:** (1) Enforce `MAX_IPC_FRAME_BYTES = 1 << 20` (1 MiB) in `DiscordIPC.recv()` (`discord_ipc.py:180`) immediately after `struct.unpack('<II', header)` — close the connection and return `None` if `length > MAX_IPC_FRAME_BYTES`; (2) Rewrite `_sock_recv()` (`discord_ipc.py:154-166`) to accumulate chunks in a `bytearray()` (linear $O(N)$ instead of quadratic `buf += chunk`), read at most `min(65536, length - len(buf))` per `recv()`, and enforce a total monotonic `deadline = time.monotonic() + self._timeout` (updating `settimeout(max(0.05, deadline - now))` each iteration).
- **Regression test:** In `tests/test_discord.py`, feed a mock socket sending header `length = 0x40000000` (1 GiB) and assert `recv()` immediately rejects & closes without allocating; also test slow trickle chunks exceeding total deadline fail cleanly.

---

### 26. Unverified Windows named pipe and unbounded Soundpad._read() without size cap or total deadline while holding _lock

- **Fingerprint:** `soundpad.py:Soundpad._read:unbounded-pipe-read-no-cap-or-deadline`
- **Verdict:** `needs_validation` (independently verified in Phase 3 + Phase 5; no severity assigned)
- **Subsystem(s):** `availability`
- **Target Files to Patch / Test:** `soundpad.py`, `tests/test_soundpad.py`

#### Description

On Windows, soundpad._open_pipe() opens the global named pipe \\.\pipe\sp_remote_control without checking the pipe server's PID, SID, or executable, allowing any local unprivileged process or user to squat the pipe name when Soundpad is not running. Inside Soundpad.request(), self._lock is held across _read(), which only checks TIMEOUT_S while out is empty (line 127). Once a single byte arrives, deadline is never checked again; quiet is reset to now + 50 ms on every byte received (line 115), and out grows with no maximum byte limit while calling out.rstrip(...) on every chunk (line 119). A rogue local pipe server can either stream unbounded data to OOM-crash Detent or dribble 1 byte every <50 ms to hold self._lock indefinitely, wedging worker threads across soundpad_rc callers (play_clip, set_sb_volume, stop_local_audio, req_local_sounds, app_soundpad) and starving the default ThreadPoolExecutor.

#### Claimed Root Cause

_open_pipe() does not verify the server identity of \\.\pipe\sp_remote_control, and Soundpad._read() enforces no maximum reply byte cap and abandons TIMEOUT_S once 1 byte is received while holding self._lock.

#### Ordered Source Trace

1. **[entrypoint]** `server.py:343` (`module`) — Instantiates global soundpad_rc = Soundpad() on Windows, invoked via asyncio.to_thread() from _ws_req_local_sounds (2782), _ws_set_sb_volume (2975), _play_clip (3713), _handle_action stop_local_audio (3889), and app_soundpad (4012).
2. **[propagation]** `soundpad.py:135` (`Soundpad.request`) — Acquires self._lock, calls self._opener() (_open_pipe at lines 210-213) to open \\.\pipe\sp_remote_control without verifying pipe server identity, writes the command, and calls self._read(until) at line 143.
3. **[sink]** `soundpad.py:114` (`Soundpad._read`) — Appends pipe reads into out with no maximum byte cap, resets quiet = self._clock() + QUIET_S on every byte (line 115), copies out via out.rstrip() each iteration (line 119), and skips deadline check whenever out is non-empty (line 127).

#### Verified Line-by-Line Evidence

- `soundpad.py:210` — _open_pipe() opens r'\\.\pipe\sp_remote_control' (line 35) directly via open(PIPE, 'r+b', buffering=0) with no GetNamedPipeServerProcessId/SID verification.
- `soundpad.py:135` — with self._lock serializes all Soundpad requests across the entire _read() loop.
- `soundpad.py:114` — out += self._pipe.read(n) has no byte limit; line 115 resets quiet on every chunk; line 119 runs out.rstrip(...) on the growing bytearray each chunk; line 127 enforces deadline only when 'not out'.

#### Blockers Recorded During Container Audit

- Container sandbox limits (CapEff=0, NoNewPrivs=1, Seccomp=2; unshare -rn and bwrap return ENOSYS) prevent OS-enforced isolated execution of target code.
- Soundpad named pipe IPC (\\.\pipe\sp_remote_control) and PeekNamedPipe execution require a Windows host.

#### Validation Plan (Reproduce Before Fixing)

- **Local bounded fixture:** Using a fake opener/waiting stand-in on any host (or a local CreateNamedPipeW server for \\.\pipe\sp_remote_control on an isolated Windows VM with Soundpad stopped), reply with 1 byte every 25 ms and verify Soundpad.request() never returns or times out while holding self._lock; then stream continuous non-terminating bytes and verify unbounded memory growth.

#### Remediation Blueprint & Regression Test

- **Fix:** (1) Enforce `MAX_REPLY_BYTES = 4 * 1024 * 1024` (4 MiB) and an absolute `total_deadline = self._clock() + max(TIMEOUT_S * 3, 6.0)` in `Soundpad._read()` (`soundpad.py:105-133`) regardless of whether bytes have already arrived; (2) Check `len(out) > MAX_REPLY_BYTES` and `now >= total_deadline` on every loop iteration, closing the pipe and raising `SoundpadError` / `TimeoutError`; (3) Avoid copying the full `out` buffer via `out.rstrip(...)` on every tiny chunk (check only the tail or `until` suffix on the last few bytes).
- **Regression test:** In `tests/test_soundpad.py`, using the existing fake pipe opener, verify (a) 1-byte-every-25ms trickle terminates at `total_deadline` with `TimeoutError` and releases `_lock`, and (b) streaming > `MAX_REPLY_BYTES` aborts with an error without unbounded growth.

---

### 27. O(N^2) tail slicing in NSRT _fields() and unbounded notes/choices amplification in load_saved_variables()

- **Fingerprint:** `wow_addons/modules/nsrt.py:_fields:quadratic-parsing-and-unbounded-notes`
- **Verdict:** `needs_validation` (independently verified in Phase 3 + Phase 5; no severity assigned)
- **Subsystem(s):** `availability`
- **Target Files to Patch / Test:** `wow_addons/modules/nsrt.py`, `tests/test_wow.py`

#### Description

In wow_addons/modules/nsrt.py, _fields() parses semicolon-delimited key:value pairs by repeatedly copying the entire remaining tail via rest = rest[m.end():] (line 83) and value, _, rest = rest.partition(';') (line 87). On an input of repeated 'a:;' tokens of length N, this executes ~N/3 iterations and copies ~N^2/3 bytes of string data. Two untrusted/semi-trusted inputs reach _fields(): (1) any paired device can invoke wow_addon_action command='nsrt_paste' (not in ADMIN_ACTIONS, and the nsrt module is enabled by default even when WoW is not installed) with up to NOTE_MAX=64 KiB (copying ~1.43 GB per single WS message while holding wow._run_lock and contending the GIL); (2) wow_watch_loop polls NorthernSkyRaidTools.lua up to MAX_FILE_BYTES=16 MiB (copying up to ~93.8 TB for a single 16 MiB string, or ~357 GB for 250 x 64 KiB strings, hanging wow.poll()). Additionally, load_saved_variables() appends every note-like Lua string in a 16 MiB file into an uncapped notes list (unlike per-note MAX_ENTRIES=400), and view() emits every entry in out['choices'], amplifying a 16 MiB SavedVariables file into up to ~1.8M note dicts in RAM and multi-megabyte wow_nsrt_update broadcasts to all connected WebSocket clients.

#### Claimed Root Cause

_fields() uses repeated string slicing and str.partition() on the shrinking remainder instead of index-based scanning or str.split(';'), and load_saved_variables() / view() impose no maximum count on extracted notes or choices.

#### Ordered Source Trace

1. **[entrypoint]** `server.py:3469` (`_ws_wow_addon_action`) — Any paired device (wow_addon_action is absent from ADMIN_ACTIONS at lines 3580-3585) invokes wow.run_ex('nsrt_paste', {'text': ...}) with up to NOTE_MAX=65536 chars (wow_addons/__init__.py:100,240-243) while nsrt is enabled by default (wow_addons/__init__.py:638); wow_watch_loop also feeds NorthernSkyRaidTools.lua up to MAX_FILE_BYTES=16 MiB via wow_addons/__init__.py:1524.
2. **[propagation]** `wow_addons/modules/nsrt.py:123` (`parse_note`) — Invokes _fields(line) for every non-empty line from _paste() (line 233) or load_saved_variables() (line 172).
3. **[sink]** `wow_addons/modules/nsrt.py:83` (`_fields`) — Performs O(N^2) repeated string copying via rest = rest[m.end():] (line 83) and value, _, rest = rest.partition(';') (line 87) inside while rest; separately load_saved_variables() (line 175) accumulates unbounded notes broadcast in view() out['choices'] (line 210).

#### Verified Line-by-Line Evidence

- `wow_addons/modules/nsrt.py:73` — _fields() lines 78-88 loop while rest with rest = rest[m.end():] and rest.partition(';'), copying O(N^2) bytes across N/3 'a:;' fields.
- `wow_addons/__init__.py:100` — NOTE_MAX = 64 * 1024 and MAX_FILE_BYTES = 16 * 1024 * 1024 allow inputs large enough for severe quadratic CPU/memory-copy amplification.
- `wow_addons/__init__.py:638` — All discovered modules (including nsrt) default to enabled (toggles.get(mid) is not False), making nsrt_paste reachable from paired devices even without WoW installed.
- `wow_addons/modules/nsrt.py:164` — load_saved_variables() (lines 164-185) appends parsed notes to notes without any maximum note count, and view() (line 210) emits all choices without a cap.

#### Blockers Recorded During Container Audit

- Container sandbox limits (CapEff=0, NoNewPrivs=1, Seccomp=2; unshare -rn and bwrap return ENOSYS) prevent OS-enforced isolated execution of target code.

#### Validation Plan (Reproduce Before Fixing)

- **Local bounded fixture:** In an isolated environment, measure CPU time of nsrt.parse_note('a:;' * 21845) (64 KiB via paired-device wow_addon_action nsrt_paste) and nsrt.load_saved_variables('x = "' + 'a:;' * 350000 + '"') (~1 MiB SavedVariables); separately test load_saved_variables() on a bounded synthetic file with 100,000 '"time:1",' entries and inspect memory usage and serialized wow_nsrt_update payload size.

#### Remediation Blueprint & Regression Test

- **Fix:** (1) Rewrite `_fields()` (`wow_addons/modules/nsrt.py:73-89`) to scan linearly using `pos` index offsets (`_FIELD_RE.match(line, pos)` and `line.find(';', pos)`) or `line.split(';')` so parsing is strictly $O(N)$ with zero tail-string copying; (2) Cap the number of extracted notes in `load_saved_variables()` (e.g., `MAX_NOTES = 64`) and choices emitted by `view()` so a 16 MiB SavedVariables file cannot amplify into millions of dicts or multi-MB `wow_nsrt_update` WebSocket broadcasts.
- **Regression test:** In `tests/test_wow.py`, benchmark/test `parse_note('a:;' * 21845)` completes in <50 ms, and verify `load_saved_variables()` on 5,000 synthetic notes caps `notes` and `view()['choices']` to `MAX_NOTES`.

---

## Hardening & Defense-in-Depth Backlog (26 Items)

These are defense-in-depth improvements collected across all 6 Wave-1 hunters (not standalone trust-boundary vulnerability records, but worth fixing alongside the batches above):

| ID | Location | Title | Details & Fix |
|---|---|---|---|
| H1 | `server.py:4255-4260` | Disable uvicorn `proxy_headers` for direct-listening LAN server | `uvicorn.Config` and `uvicorn.run` leave `proxy_headers=True` by default (`forwarded_allow_ips` from `FORWARDED_ALLOW_IPS` or `'127.0.0.1'`). Explicitly pass `proxy_headers=False` so loopback callers (or a host with `FORWARDED_ALLOW_IPS=*`) cannot spoof `X-Forwarded-For` to bypass `is_loopback`, `PendingSockets`, or `PairingRequests`. |
| H2 | `server.py:2583-2585, 2663-2671` | Close device revocation race window before `ws_manager.add(client)` | Async `send_text()` yields before `ws_manager.add(client)` in `websocket_endpoint` and `_pair`. If `_revoke_device` executes during that yield, the socket is missed and remains active. Re-check `paired_devices.get(client.device_id)` after adding (or add before sending / check in `_dispatch`). |
| H3 | `security.py:337-339` | Remove `Origin: null` exception for LAN Android WebViews once migrated | `origin_allowed()` accepts `Origin: null` from any non-loopback peer matching `ANDROID_WEBVIEW_UA`, which also matches sandboxed third-party Android in-app WebViews on the LAN. After migrating `MainActivity.java` to a synthetic HTTPS asset origin, remove `Origin: null`. |
| H4 | `server.py:634, 911, 1054; wow_addons/armory.py:508` | Add PKCE to OAuth flows and rotate `_ART_KEY` on device revocation | Spotify, Discord, and Battle.net OAuth flows omit PKCE (`code_challenge`/`code_verifier`). Adding PKCE adds defense-in-depth for loopback/relay redirects. Rotating `_ART_KEY` on device revocation invalidates previously signed `/api/app_icon` URLs. |
| H5 | `desktop.py:264, 281-300` | Bypass system HTTP proxy on Linux `/api/wakeup` and fix lockfile truncation | `_wake_existing_instance()` disables proxies via `ProxyHandler({})` only on Windows; apply on Linux too so `http_proxy` cannot capture `local_control.token`. Open the Linux lockfile with `'a+'` (or `os.O_CREAT \| os.O_RDWR`) instead of `'w'` before `flock` succeeds so a second instance doesn't truncate the running PID. |
| H6 | `lock_monitor.py:244-250; server.py:_dispatch` | Constrain D-Bus `ScreenSaver.ActiveChanged` sender and evaluate server-side lock enforcement | `LinuxLockMonitor._subscribe_screensaver()` subscribes with `bus_name=None, path=None`, letting any session-bus process spoof lock/unlock transitions; bind to known desktop screensaver bus names or cross-check `GetActive()`. Also note `#lock-overlay` is client-enforced (not checked in `_dispatch`). |
| H7 | `server.py:1462, 1469, 4061, 4181` | Add `--` end-of-options separators to `pw-link` and `gtk-launch` | Dynamic PipeWire port names and `.desktop` names starting with `-` could be interpreted as flags without `--`. |
| H8 | `server.py:883, 4053, 4141; macro_system.py:296` | Harden Windows battery temp file, registry command parsing, and PowerShell path | `_read_batt_windows()` should verify `TEMP` is non-empty (avoiding CWD fallback), cap read size (e.g. 64 bytes), and check `math.isfinite(val)` in `0..100`. Harden unquoted path regex in `_show_discord()`/`_windows_default_browser()`. Invoke full `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe` in `AppEnumerator`. |
| H9 | `discord_ipc.py:168, 185, 380` | Redact `access_token` in Discord IPC debug and error logs | `send()` logs raw payloads at `DEBUG` level (including `access_token` during `AUTHENTICATE`) and line 380 omits `_redact(res)` on `AUTHORIZE_REQ` errors. Apply `_redact()` consistently. |
| H10 | `soundpad.py:72` | Reject `\r` and NUL bytes in `soundpad._quoted()` | `_quoted()` rejects `"` and `\n` but not `\r` or `\x00`; reject all control chars so `Soundpad.add()` cannot inject commands if exposed later. |
| H11 | `android/src/dev/touchdashboard/app/MainActivity.java:49, 91, 207-273` | Gate `Bridge.info()` and harden `openUrl()` Intent | `Bridge.trusted()` relies on a volatile `currentUrl` prefix check, omits `trusted()` on `info()`, and omits `Intent.CATEGORY_BROWSABLE` on `openUrl()`. |
| H12 | `android/src/dev/touchdashboard/app/AppUpdater.java:191, 205, 210-215, 247` | Fail closed on empty APK signer list, delete failed archives, cross-check `versionName` | On API 28+, fail closed if `theirs.isEmpty()`, immediately delete unverified/failed downloaded APK files in `finally`, and cross-check parsed `versionName` against the requested release `tag`. |
| H13 | `media.py:724-788` | Prevent redirect SSRF in Twitch cover fetching | Set `allow_redirects=False` (or re-validate post-redirect URL against `https://` + `.jtvnw.net` suffix) when fetching Twitch channel cover images. |
| H14 | `app_audio.py:391-483` | Move Windows app icon cache from `%TEMP%` into `DATA_DIR` and re-check `O_NOFOLLOW`/PNG | Caching icons in `%TEMP%` exposes them to local temp tampering on shared systems; store under `DATA_DIR` and re-verify PNG magic + `O_NOFOLLOW` before serving. |
| H15 | `server.py:1615` | Cap response body size in `check_for_updates()` | Bound `resp.read(2 * 1024 * 1024)` when reading the GitHub releases API JSON. |
| H16 | `templates/index.html:7564-7569, 12543` | Remove dead `/static/sw.js` registration and apply `isKeyImage()` in `updateMacroPreview()` | Clean up unused service worker registration and ensure macro icon preview validates image URLs identically to grid rendering. |
| H17 | `wow_addons/armory.py:110` | Reject backslashes and userinfo in `armory.image()` host allowlist | Python `urllib.parse.urlparse()` vs browser WHATWG URL parsing diverges on `https://evil.com\@render.worldofwarcraft.com/x.png`. Reject `\`, `p.username`, `p.password`, and non-standard ports. |
| H18 | `wow_addons/armory.py:284` | Use `quote(..., safe='')` in `_bnet_character()` path construction | Default `safe='/'` allows `/` or `..` segments in `realm`/`name` (or Raider.IO-returned `realm_slug`) to traverse paths on `*.api.blizzard.com` with the server's Bearer token. Use `safe=''` and reject `.`/`..`. |
| H19 | `wow_addons/__init__.py:1399` | Reject symlinks in `install_companion()` and `_update_companion()` | `os.makedirs` + `shutil.copyfile` follow symlinks at destination paths inside `Interface/AddOns/TouchDashboard`. Reject `os.path.islink()` on target dir and files, and write via temp file + `os.replace()`. |
| H20 | `wow_addons/modules/utility.py:15` | Gate or rate-limit `sim_quick` browser launch from paired devices | Paired devices can repeatedly invoke `sim_quick` to spam `webbrowser.open('https://www.raidbots.com/simbot/quick')` on the host even when WoW is not running. Gate on WoW foreground state, cooldown, or admin role. |
| H21 | `wow_addons/clipboard.py:29` | Preserve Linux clipboard-manager privacy hints on save/restore | Unlike Windows `_PRIVATE_FORMATS`, Linux `clipboard.set_text()` writes plain `text/plain;charset=utf-8`, potentially exposing a password manager's hidden clipboard entry to history daemons if round-tripped. |
| H22 | `wow_addons/modules/nsrt.py:227` | Cap paired-device Battle.net spell-lookup queuing via `nsrt_paste` | A paired device can submit synthetic `nsrt_paste` notes with up to 800 arbitrary `spellid:` entries, triggering Battle.net API queries and persistent writes to `wow_spells.json`. |
| H23 | `wow_addons/__init__.py:1243; addon/TouchDashboard/TouchDashboard.lua:1186, 1196` | Separate addon version strings from single-char flags in `TD1` envelope | `flags:find('b', 1, true)` / `flags:find('r', 1, true)` collide if a prerelease version like `2.8.0-beta` or `2.8.0-rc1` is embedded in `n<newer>`. |
| H24 | `requirements.txt; requirements-build.txt; .github/workflows/{release,tests}.yml` | Pin Python dependencies, container digests, and GitHub Actions commit SHAs | Core PyPI packages, `archlinux:base-devel`, `choco install innosetup`, and tag-pinned actions (`@v4/@v5/@v7/@v1/@v11`) are mutable. Pin versions/hashes and full action commit SHAs for reproducible builds. |
| H25 | `scripts/setup.sh:311; scripts/release.sh:111, 185; packaging/windows/Detent.iss:75` | Verify `SHA256SUMS` in `setup.sh:get_apk()`, validate `$VERSION` & upload status in `release.sh`, qualify `netsh.exe` in `Detent.iss` | `setup.sh:get_apk()` skips prerelease filtering and `SHA256SUMS` verification; `release.sh` interpolates `$VERSION` into `python3 -c` and ignores failed upload HTTP status; `Detent.iss` calls bare `netsh` instead of `{sys}\netsh.exe`. |
| H26 | `server.py:1891, 2865; .gitignore:1` | Disable FastAPI `/openapi.json`/`/docs`/`/redoc`, allowlist `_ws_save_config` keys, expand `.gitignore` | Pass `openapi_url=None, docs_url=None, redoc_url=None` to `FastAPI(...)`; filter `_ws_save_config` keys against an explicit allowlist; add `.env`, `*.pem`, `*.key`, `*.jks`, `*.p12`, `paired_devices.json`, `local_control.token`, `spotify_token.json`, `wow_characters.json`, `android-release.properties` to `.gitignore`. |

---

## Parked UI Bug (Earlier User Request — `desktop.py` System Tray)

From the user's first request before pivoting to `/security-audit`:

- **Bug:** The system tray menu always shows **"Hide Dashboard"** even when the window is already hidden.
- **Root cause (`desktop.py:176-191, 205-213`):** `TrayManager.set_visible()` (`desktop.py:176-178`), `show_window()` (`desktop.py:180-182`), and `_toggle()` (`desktop.py:184-190`) update `self._visible`, but **never call `self._icon.update_menu()`**. Under `pystray` on Linux (AppIndicator / Ayatana / StatusNotifier / GTK) and Windows, dynamic `MenuItem` label callables (`_toggle_label` at `desktop.py:205`) are not re-rendered until `self._icon.update_menu()` is invoked.
- **Fix:** Add a helper `_refresh_menu()` calling `if self._icon is not None: self._icon.update_menu()` (guarded for exceptions) and invoke it in `set_visible()`, `show_window()`, and `_toggle()`. Also verify all hide/minimize/close/restore paths in `desktop.py` call `tray.set_visible(...)` accurately (including window `minimized`/`restored`/`closing` events if wired), and add a unit test in `tests/` with a fake `pystray.Icon` verifying `update_menu()` is called on every visibility transition.

---

## Positive Controls to Preserve (Do Not Regress)

- `_HostGuard` / `OriginPolicy` DNS-rebinding & CSWSH checks (`security.py:288-343`, `server.py:1927-2008`).
- 256-bit CSPRNG paired-device tokens, SHA-256 hashed in `0600` atomic `paired_devices.json`, verified full-list with `hmac.compare_digest` (`security.py:88-187`).
- Strict run-by-ID macro/clip dispatch (`server.py:2800-2831, 3188-3195`) and `os.path.realpath` soundboard containment (`server.py:648-657`).
- Pure non-evaluating Lua SavedVariables parser with depth/node/byte caps (`wow_addons/lua.py`), single-pass TD1 percent-decoding, and `issecurevariable(SlashCmdList, key)` (`TouchDashboard.lua:1118`).
- Hardened Battle.net callback relay (`docs/bnet-callback.html`) and Android `allowBackup="false"`, non-exported `UpdateFileProvider`/`PackageReplacedReceiver`, and APK signing-certificate pinning.
- D-Bus sender pinning in `mpris_monitor.py` and `mouse_battery.py`.

---

## Hermetic Test Command (Matches CI `.github/workflows/tests.yml`)

Run the full test suite without touching the user's real `$HOME`, PipeWire audio session, or `playerctl`:

```bash
TMP_TEST=$(mktemp -d)
mkdir -p "$TMP_TEST/home" "$TMP_TEST/stubs"
for t in pactl wpctl pw-link pw-play pw-cli pw-dump playerctl; do
  printf '#!/bin/sh\nexit 1\n' > "$TMP_TEST/stubs/$t"
  chmod +x "$TMP_TEST/stubs/$t"
done
HOME="$TMP_TEST/home" PATH="$TMP_TEST/stubs:$PATH" python -m pytest tests -q
```

---

## Coverage Ledger Summary (15 / 15 Units)

| Subsystem | Prior Status | Final Status | Unit Owner | Local Checks | Linked Fingerprints |
|---|---|---|---|---:|---|
| `android-client` | `prior_needs_validation` | `candidate` | `verifier_p3_client` | 1 | `android-client:MainActivity.java:universal-file-access-with-cleartext-ws-xss` |
| `availability` | `prior_needs_validation` | `candidate` | `verifier_p3_avail` | 6 | `discord_ipc.py:recv:unbounded-frame-length-oom`, `security.py:PairingRequests:global-rate-limit-exhaustion`, `server.py:handle_action:sys-power-off-blocks-event-loop`, `server.py:websocket_endpoint:unbounded-device-sockets-threadpool-starvation`, `soundpad.py:Soundpad._read:unbounded-pipe-read-no-cap-or-deadline`, `wow_addons/modules/nsrt.py:_fields:quadratic-parsing-and-unbounded-notes` |
| `ci-release` | `prior_deferred` | `candidate` | `hunter_supply_avail` | 3 | `github-workflows/release.yml:auto-release:commit-message-expression-injection`, `github-workflows/release.yml:publish-aur:unvalidated-tag-pkgbuild-injection-and-ssh-key-exposure` |
| `desktop-ipc` | `prior_deferred` | `candidate` | `hunter_host_ipc` | 5 | `desktop.py:DesktopApi.open_url:unvalidated-uri-scheme-and-bridge-origin`, `desktop.py:launch_desktop:global-mutex-squatting-and-token-leak`, `discord_ipc.py:connect:windows-named-pipe-peer-auth-and-impersonation`, `soundpad.py:find_exe:process-name-and-steam-path-exec-hijack` |
| `host-exec` | `prior_deferred` | `candidate` | `hunter_host_ipc` | 2 | `media.py:parse_poll_line:playerctl-metadata-record-injection` |
| `media-audio` | `prior_needs_validation` | `candidate` | `verifier_p3_storage` | 1 | `server.py:serve_local_art:mpris-file-uri-arbitrary-local-file-read-and-svg-xss` |
| `repo-wide-obvious` | `prior_deferred` | `candidate` | `hunter_supply_avail` | 2 | `server.py:fetch_weather:cleartext-http-api-key` |
| `repo-wide-wildcard` | `prior_deferred` | `candidate` | `hunter_supply_avail` | 2 | `wow_addons/modules/nsrt.py:_paste:device-clipboard-exfiltration` |
| `server-http` | `prior_deferred` | `covered` | `hunter_auth` | 1 | — |
| `server-oauth` | `prior_deferred` | `candidate` | `hunter_auth` | 4 | `discord_ipc.py:connect:tmp-socket-hijack-token-disclosure`, `server.py:fetch_weather:cleartext-http-api-key`, `server.py:oauth-login-state-disclosure-to-loopback-peers` |
| `server-storage` | `prior_needs_validation` | `candidate` | `verifier_p3_storage` | 3 | `discord_ipc.py:connect:tmp-socket-hijack-token-disclosure`, `server.py:fetch_weather:cleartext-http-api-key`, `server.py:save_config:config-json-world-readable-secrets` |
| `server-ws` | `prior_deferred` | `candidate` | `hunter_auth` | 2 | `server.py:ws-admin-loopback-origin-only` |
| `updater-packaging` | `prior_deferred` | `candidate` | `hunter_supply_avail` | 2 | `server.py:check_for_updates-and-_fetch_verified_installer:unsigned-same-origin-update-and-rollback` |
| `web-frontend` | `prior_needs_validation` | `candidate` | `verifier_p3_client` | 2 | `web-frontend:templates/index.html:unvalidated-url-scheme-navigation`, `web-frontend:templates/index.html:ws-unescaped-innerhtml-xss` |
| `wow-plugin` | `prior_deferred` | `candidate` | `hunter_wow` | 5 | `wow_addons/__init__.py:_companion:offscreen-beacon-and-front-toctou`, `wow_addons/__init__.py:send:fail-open-front-none-injection`, `wow_addons/modules/nsrt.py:_paste:device-clipboard-exfiltration`, `wow_addons/screen.py:X11Screen._find:title-only-window-spoofing` |
