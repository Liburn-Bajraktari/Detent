# How installs find updates

Detent was called Touch Dashboard until v1.0.1. Installs from before the rename still look for files with the old names, and an install can't be changed once it's out. This page lists what each released version downloads, and why releases still publish one old name.

## What each version looks for

The repository was renamed from `Touch-Dashboard` to `Detent`, so GitHub redirects every old address (API, release downloads and raw files) to the new one. **Don't create a new repository named `Touch-Dashboard`**: the redirects would stop, and every install listed below that uses an old address would stop finding updates.

| Install | Versions | How it finds and downloads updates | Needs an old name? |
|---|---|---|---|
| Desktop (source install) | up to v0.8.2 | Codeberg's release list, then runs `setup.sh` / `install.ps1` from Codeberg's `main`, which downloads GitHub's `main` tarball | No |
| Desktop (source install) | v0.8.3 – v0.10.3 | The GitHub release list, then runs `setup.sh` / `install.ps1` from `main` on raw.githubusercontent.com. The current scripts install the newest release's `detent-<tag>` archive | No |
| Desktop (source install) | v0.11.0 and later | Downloads `setup.sh` / `install.ps1` from the newest release, checked against its `SHA256SUMS`. The script comes from that same release, so it always knows that release's archive name | No |
| Windows app (frozen) | v0.17.0 – v1.0.1 | Always the newest release: downloads **`TouchDashboard-Setup-<tag>.exe`** from it and checks it against `SHA256SUMS` | **Yes, permanently** |
| Windows app (frozen) | v1.0.2 and later | `Detent-Setup-<tag>.exe` from the newest release | No |
| Android app | before v0.11.1 | No self-update. The page shows a link (`update_apk_url`, any file name) to download and install by hand | No |
| Android app | v0.11.1 – v1.0.1 | Its bundled page picks a tag and its `AppUpdater` downloads **`TouchDashboard-<tag>.apk`** from it. The page takes the tag from `update_apk_url` only when that file has the old name, and otherwise asks for `req_apk_version` | Handled by the desktop (below) |
| Android app | v1.0.2 and later | `Detent-<tag>.apk` | No |
| WoW companion notice | up to v1.0.1 | Looks for `TouchDashboard-addon-<version>.zip` in the release list. It finds none in newer releases, so it just shows no in-game notice. The app's own update still brings the new companion | No |

Every download is checked against the release's `SHA256SUMS`, so an alias must be listed there too.

## The Android bridge: no old APK name in new releases

An Android app before v1.0.2 updates only to a tag whose release has `TouchDashboard-<tag>.apk`. v1.1.0 is the newest release with that file. It's byte-for-byte the same file as `Detent-v1.1.0.apk`, and its line is in `SHA256SUMS`.

- **Desktop v1.1.2 or newer** (`server.py`: `APK_BRIDGE_TAG`, `_with_apk_bridge`). It recognises these apps: they report a version below 1.0.2 in `auth`, or are too old to report one (an Android WebView without a version). While the real required version is newer than v1.1.0, it tells them that v1.1.0 is required and links `TouchDashboard-v1.1.0.apk`. The app updates to v1.1.0, which downloads by the Detent name, then updates to the newest release on its next prompt. Two updates in a row, and every one of them can complete.
- **Desktop v1.1.1 or older.** Its required version is v1.1.0 or older, and every such release with an APK has the old name. Its `update_apk_url` names `Detent-<tag>.apk` for newer releases, which the old page ignores. So it never asks an old app for a release without the old name.

So `scripts/release.sh` uploads only `Detent-<tag>.apk`. **Keep v1.1.0's `TouchDashboard-v1.1.0.apk` and its `SHA256SUMS`**: deleting them strands every app before v1.0.2.

## The one old name still published: `TouchDashboard-Setup-<tag>.exe`

A frozen Windows app from v0.17.0 to v1.0.1 always updates to the newest release and downloads only `TouchDashboard-Setup-<tag>.exe`. Nothing it reads can point it at another release or another file name. So the `windows-app` job in `.github/workflows/release.yml` copies the installer to that name and adds the copy to `SHA256SUMS`, in every release, with no manual step.

You can drop the copy once no Windows PC runs a frozen v0.17.0 – v1.0.1 (released 7 – 21 November 2026). There's no telemetry to tell, so this is a judgement call. A PC that's still on one of those versions afterwards fails its update with a download error and changes nothing. It can still be updated by hand: download `Detent-Setup-<tag>.exe` from the release and run it. The installer keeps the same Inno Setup `AppId`, so it upgrades the old install in place.
