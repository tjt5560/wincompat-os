# WCOS Offline First-Boot Wine Prefix & File-Association Handoff
<!-- SPDX-License-Identifier: MPL-2.0 -->

This document specifies the clean-room, offline-first session initialization contract
for fresh user sessions (Phase 5 bootable live ISO and fresh installs) implemented in
`compat/launcher/wcos_firstboot.py`, `compat/launcher/wcos-open`, and
`compat/launcher/wcos-run-helper`.

## 1. Zero-Network Wine Prefix Initialization

On first boot or fresh session login, `wcos-open init-session --json` (and
`wcos-run-helper` during lazy prefix setup) initializes the per-user Wine prefix
(`$HOME/.wcos/prefix`, mode `0700`) with **zero network requests**:

- **Gecko/Mono & menu-spam suppression:** `OFFLINE_WINEDLLOVERRIDES` sets
  `mscoree,mshtml=;winemenubuilder.exe=d`, and fresh skeleton prefixes receive an
  atomic `user.reg` (`WINE REGISTRY Version 2`) disabling `mscoree`, `mshtml`, and
  `winemenubuilder.exe` under `[Software\\Wine\\DllOverrides]`, plus a
  `.wcos-offline` JSON marker (`schema: "wcos-offline-prefix-v1"`,
  `network_downloads: false`).
- **Pre-baked template fast path:** When a read-only template matches
  `wine --version` (`.wcos-template-version`), it is copied atomically with
  `.wcos-copying` crash-recovery semantics; otherwise a clean offline skeleton
  (`drive_c/`, `dosdevices/c: -> ../drive_c`, `dosdevices/z: -> /`) is created.
- **Fail-closed integrity validation (`validate_prefix_dir`):** Refuses missing
  home (`app-data-missing`), read-only filesystems (`app-data-readonly`),
  unwritable directories (`app-data-unwritable`), and symlinked, non-directory, or
  corrupt/truncated `system.reg`/`user.reg` prefixes (`prefix-corrupt`) with
  structured error codes and actionable diagnostics.

## 2. Clean-Room `.exe` and `.msi` File-Association Handoff

`wcos-open init-session` atomically installs user-scoped Freedesktop metadata under
`XDG_DATA_HOME` (refusing symlinked or read-only XDG paths):

- `applications/wcos-open-windows.desktop` (`Exec=/usr/bin/wcos-open start %f`,
  `NoDisplay=true`, handling `application/vnd.microsoft.portable-executable`,
  `application/x-ms-dos-executable`, `application/x-msdownload`, and
  `application/x-msi`)
- `applications/mimeapps.list` (`[Default Applications]` and `[Added Associations]`,
  preserving unrelated user associations)
- `mime/packages/wcos-windows-exec.xml` (globs for `*.exe` and `*.msi`)

## 3. `.exe` vs `.msi` Dispatch Policy

- **`.exe` (PE/MZ):** Dispatched through `wcos-open start` -> `wcos-run` (mandatory
  security scan hook, app-scoped cgroup, and GPU-tier D3D selection).
- **`.msi` (Windows Installer / OLE2):** Detected fail-closed before launching Wine
  and refused with exit `2`, JSON `{"event": "refused", "code": "msi-unsupported", ...}`,
  and an actionable diagnostic explaining that `.msi` packages are refused until
  package-level scanning is enabled.

## 4. Bounded Offline Installer Preflight (`compat/launcher/installer_preflight.py`)

Before launching or prompting in Compatibility Center, `wcos-open status` and
`wcos-open start` run `installer_preflight.classify_installer()` with strictly bounded
offline I/O (`<= 1 MiB` head + tail window, `O_NOFOLLOW | O_NONBLOCK`, zero network
calls, zero execution):

- **Classifies:** `.msi` (OLE2 / `.msi`), Inno Setup (`inno`), NSIS (`nsis`),
  Setup `.exe` (`7z-sfx`, `wix-burn`, `installshield`, or setup filename heuristic),
  and regular PE `.exe` (`app-exe`), plus 32-bit (`x86`) vs 64-bit (`x64`) PE COFF
  architecture.
- **Graceful-alternative prompt:** `build_graceful_prompt()` attaches installer kind,
  architecture, and any **tested** alternative from `compat_center.json` (never
  fabricating untested alternatives) to `wcos-open status` and `ask` events.
- **Security invariant:** "Try anyway" (`wcos-open start --anyway`) for PE installers
  always executes through `wcos-run` and its mandatory security scan hook
  (`try_anyway_via: "wcos-run"`). `.msi` files remain refused fail-closed (`exit 2`,
  `msi-unsupported`, `can_try_anyway: false`).
