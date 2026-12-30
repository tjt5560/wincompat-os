# Wine + launcher + sudo in the systemd image (WCOS_WINE=1 variant)
<!-- SPDX-License-Identifier: MPL-2.0 -->

Status (2026-12-15, Kernel): built offline, **never booted**. Coordinator decision: the real 7-Zip
end-to-end run uses the systemd image (broker, scopes, A/B), with Wine, 7zr.exe and Compat's launcher
added. systemd is **not** added to rootfs-wine. The default build (`work/wcos-systemd.img`) is unchanged
until the coordinator approves switching; the variant is opt-in:

    WCOS_WINE=1 kernel/systemd-image/build-image.sh      # -> work/wcos-systemd-wine.img (+ one .prev)
    IMG_OUT=<path> ...                                    # optional other output path

The variant refuses `AB_TEST`, refuses to write a file named `wcos-systemd.img`/`wcos-systemd-abtest.img`,
and refuses to start with < 30 GB free on the work disk. It uses its own rootfs dir (`work/rootfs-wine`,
not to be confused with `kernel/boot/work/rootfs-wine`) and its own partition temp files, so it never
touches the base image's rootfs or output. The .deb cache `work/apt-cache` is shared.

## 1. Packages (official Debian archive, trixie, `--architectures=amd64,i386`, no recommends)

Base PKGS unchanged, plus `WINE_PKGS="wine,wine64,wine32:i386,fonts-dejavu-core,sudo,python3-yara"`.

Wine is pinned to one exact version: `WINE_VERSION="10.0~repack-6"`, added to the package list as
`WINE_PINS` (`wine`, `wine64`, `wine32:i386`, `libwine`, `libwine:i386`, each `=$WINE_VERSION`). If the
archive no longer carries that version, mmdebstrap stops. After install, `wine/wine_pin_check.py`
reads the staged rootfs's dpkg status and stops the build unless every Wine package is at the pinned
version (`fonts-wine` too, when installed) and Wine's Wayland driver is present for both architectures
(`winewayland.drv` and `winewayland.so` under `x86_64-windows`/`x86_64-unix` and `i386-windows`/`i386-unix`).

| Package | Version in the built image | Why |
|---|---|---|
| wine, wine64, wine32:i386, libwine (amd64+i386) | 10.0~repack-6 | same as kernel/boot/build-rootfs.sh (rootfs-wine 07526b5a). 7zr.exe is x86, so wine32:i386 is needed |
| fonts-dejavu-core | trixie | as in rootfs-wine |
| sudo | 1.9.16p2-3+deb13u5 | launcher rule (section 3) |
| python3-yara | 4.5.1-1+b3 | Security: real YARA engine (coordinator-approved) |
| python3 | 3.13.5 (≥ 3.11 for tomllib) | already in base |

Not added: Xvfb/x11 tools (console 7zr only; a GUI app needs a display decision), psmisc, binfmt-support.
Debian's `/usr/share/binfmts/wine*` files are inert without binfmt-support.
`/usr/bin/wine` -> `/etc/alternatives/wine` -> `/usr/bin/wine-stable` (script that execs `/usr/lib/wine/wine`).

### Desktop variant graphics stack (`WCOS_DESKTOP=1`)

`DESKTOP_GFX_PKGS` names the pieces a Wine Wayland app needs instead of relying on dependencies:
`libegl1`, `libegl-mesa0`, `libgbm1`, `libgles2`, `libgl1`, `libgl1-mesa-dri`, `mesa-libgallium` (llvmpipe
software rendering under QEMU TCG), `libwayland-egl1`, `xwayland`, `grim` and `wtype`, plus `libegl1`,
`libegl-mesa0`, `libgbm1`, `libgl1`, `libgl1-mesa-dri` and `libwayland-egl1` for `i386`, because Wine's 32-bit
`winewayland.so` also loads `libEGL.so.1`. `labwc` comes from `desktop/install-desktop.sh --packages`.
After the desktop install, `desktop/desktop_gfx_check.py` stops the build unless the staged rootfs has the
Mesa EGL vendor file, EGL/GL/GBM/Wayland-EGL and the gallium library for both architectures, the
`swrast`, `kms_swrast` and `virtio_gpu` DRI drivers, `dri_gbm.so`, and `labwc`, `Xwayland`, `grim` and `wtype`.
The 2026-12-29 testing-only desktop image (`ece0c1fd…`) already had every `amd64` piece; it lacked the
`i386` EGL/GL/GBM/gallium files, `grim` and `wtype`.

## 2. Launcher install (docs/compat/LAUNCHER.md section 6 + wcos-scan-step), copied unchanged

| Path | Mode | Source |
|---|---|---|
| /usr/bin/wcos-run | root 0755 | compat/launcher/wcos-run |
| /usr/libexec/wcos/wcos-run-helper, wcos-gate, wcos-scan-step | root 0755 | compat/launcher/ |
| /usr/libexec/wcos/wcos_scan.py | root 0644 | compat/launcher/ (existing base-image install, imported module) |
| /usr/libexec/wcos/wcos_fw.py 0755, fw_policy.py 0644 | root | security/firewall/ (existing base-image install) |
| /etc/wcos/firewall.toml | root 0644 | existing |
| /etc/wcos/launcher.conf | root 0644 | kernel/systemd-image/wine/launcher.conf: `run_as = "wcos-app"` only |
| /usr/lib/tmpfiles.d/wcos-wine.conf | 0644 | `/run/wcos/launcher` 0755 root; `/var/lib/wcos-app/.wcos` and `/var/lib/wcos-app/.wcos/prefix` 0700 wcos-app:wcos-app, both created at boot (the helper's WINEPREFIX is `<home>/.wcos/prefix`, and it starts `wineserver -p` before wine, so the prefix dir must exist). The prefix is left empty; no wineboot at build time |

Note: the room asked for 0755 on wcos_scan.py and fw_policy.py; they stay 0644 as in the base image,
because they are imported, never executed. Say so if Compat/Security want 0755 anyway.

## 3. sudo

`/etc/sudoers.d/wcos-launcher`, root:root **0440** (wine/wcos-launcher.sudoers), text verbatim from LAUNCHER.md section 6:

    Cmnd_Alias WCOS_RUN = /usr/libexec/wcos/wcos-run-helper
    Defaults!WCOS_RUN  env_reset, !setenv, !use_pty, !requiretty, secure_path="/usr/bin:/bin"
    %wcos-users ALL = (root) NOPASSWD: WCOS_RUN

- Validated with `visudo -cf` on the host (build-time check and test), and `visudo -c` inside the rootfs (whole config).
- Debian's `/etc/sudoers` keeps `Defaults env_reset` (the build fails if it is missing) and `@includedir /etc/sudoers.d`.
- Group `wcos-users` from `/usr/lib/sysusers.d/wcos-users.conf` (`g wcos-users -`, dynamic system gid; 991 in this build).
- App account `wcos-app` uid/gid 1001 (existing wcos-app.sysusers.conf) is **not** in wcos-users and has no sudo,
  so it cannot call the helper. Root (the test unit) uses Debian's `root ALL=(ALL:ALL) ALL`, and
  `Defaults!WCOS_RUN` applies to it too.
- Non-root interactive test account `wcos-user` (added 2026-12-15, answers former open question 3), declared in
  the same `/usr/lib/sysusers.d/wcos-users.conf` (variant only):

      u wcos-user 1002 "WCOS test user" /home/wcos-user /bin/sh
      m wcos-user wcos-users

  Own primary group `wcos-user` (gid 1002), member of `wcos-users`, **not** in `sudo` or `adm`, password locked
  (`!*` in /etc/shadow). Home `/home/wcos-user` is created at boot by tmpfiles
  (`d /home/wcos-user 0750 wcos-user wcos-user -` in wcos-wine.tmpfiles.conf), so it is not in the image file itself.
  `systemd-sysusers` runs at build time, so /etc/passwd and /etc/group already contain it (visible with debugfs).
  After sysusers the build checks: uid/gid 1002, home and shell, in wcos-users, not in sudo/adm, password locked,
  and wcos-app still not in wcos-users. Test runs use `runuser -u wcos-user -- wcos-run ...` from root, so the
  launcher goes through `sudo -n` as a non-root member of wcos-users.

## 4. Scope contract (unchanged, guest/wcos.slice)

`systemd-run --scope --slice=wcos.slice --unit=app-<id> --uid=1001 --gid=1001`, started by root (the helper);
cgroup `/sys/fs/cgroup/wcos.slice/app-<id>.scope`, firewall match `socket cgroupv2 level 2`. No Delegate=.
Wineserver scope `wineserver-1001.scope` in the same slice.

## 5. binfmt_misc

rootfs-wine registers `:wine:M::MZ::/usr/bin/wine:` from its test init only. The systemd image follows
LAUNCHER.md section 7 (coordinator interim decision): `/usr/lib/binfmt.d/wcos-wine.conf` =
`:wcos-wine:M::MZ::/usr/bin/wcos-run:F`, loaded by systemd-binfmt.service (binfmt_misc is built into the
kernel). wcos-pe is not registered in this image.

## 6. 7zr.exe

`/opt/wcos/apps/7zr.exe` root 0644 (the path wcos-launch-scan's 7zip mode expects), copied from
`kernel/boot/work/apps/7zr.exe` (written by compat/apps/fetch-apps.sh from the official pinned URL). The
build reads the pin from compat/apps/corpus.toml (`7zip-7zr-26.06`, sha256 e80db2da…891bc) and fails if the
source or the installed copy differ. Nothing is downloaded by build-image.sh except Debian packages.

## 7. YARA (Security)

python3-yara from the Debian archive; rules come from `kernel/boot/install-security.sh`, which already
installs `security/scanner-proto/rules/*` to `/usr/lib/wcos/security/rules/` (the engine's default is
`<module dir>/rules/wcos-test.yar`). The build **fails** if `python3 -c 'import yara'` fails in the chroot,
so the engine cannot fall back to SHA-only silently. The base image still has no python3-yara.

## 8. Size and time (trial build 2026-12-15 10:39 EST)

- ROOT_MB default for the variant: 2816 (base 1536). Image 2946 MB apparent (3,089,104,896 bytes; base is
  1,746,927,616), about 2.0 GB on disk (sparse). Stays under the script's 3 GB image limit.
- Rootfs tree 1976 MB; root ext4 has about 735 MB free for the Wine prefix and test data.
- Build time 60 s wall with the .debs already in work/apt-cache (a first, interrupted attempt had fetched
  them); a cold build adds the download of about 380 MB of .debs.
- Rebuild with wcos-user (2026-12-15 10:50 EST): 16 s wall (cached rootfs and .debs), 3,089,104,896 bytes
  apparent, about 2.0 GB on disk, sha256 b2ccb73e…457f; previous variant kept as wcos-systemd-wine.img.prev.

## 9. Open questions

Compat:
5. Other corpus apps / appdirs (only 7zr.exe now) and a display (Xvfb) for the GUI step later.
Security:
6. Confirm the rules layout (`/usr/lib/wcos/security/rules/wcos-test.yar` + hashes.json) is what the
   broker should load in this image.

## 10. Closed questions (Compat, 2026-12-15)

1. Prefix dirs: boot creates both `/var/lib/wcos-app/.wcos` and `/var/lib/wcos-app/.wcos/prefix` (tmpfiles,
   0700 wcos-app:wcos-app); the helper creates none.
2. No build-time prefix: the prefix dir is created empty at boot and the first Wine run initialises it.
   Compat's 7-Zip mode gives that first wineboot a long time budget. No timeout changes on the kernel side.
4. The `/usr/bin/wine` symlink chain is fine: the helper's symlink check covers only the exe path.

## Guest notepad under Wine's Wayland driver (opt-in smoke, 2026-12-29)

`kernel/systemd-image/guest_notepad_wayland_smoke.py` boots a desktop image once (throwaway overlay) with
`guest_notepad_wayland/` injected through `--extra-units`. Inside the guest, `wcos-notepad-wayland-test.service`
runs as `wcos-user`: it starts `labwc` with the headless backend and pixman renderer, copies the Wine prefix
template, sets `HKCU\Software\Wine\Drivers` `Graphics=wayland`, opens an empty file in Wine's built-in
`notepad.exe` (Wine LGPL code) with no `DISPLAY`, checks that the process mapped `winewayland.so`, waits for
the window on the output, types a line, presses Ctrl+S, checks the saved bytes, and takes a `grim`
screenshot. The screenshot travels back base64-encoded on the serial console and the wrapper verifies its
SHA-256.

- Opt-in only: `WCOS_GUEST_NOTEPAD=1 WCOS_NOTEPAD_GUEST_IMAGE=<desktop image>` while holding the heavy-job
  slot; optional `WCOS_NOTEPAD_GUEST_LOGDIR`, `WCOS_NOTEPAD_QEMU_TIMEOUT` (default 3000). Otherwise exit 77.
- `--stage DIR` writes the root overlay (exit 77 if the typing helper can't be built here);
  `--check-log SERIAL [--png-out FILE]` checks a log and recovers the screenshot.
- Typing uses the compat team's `wcos_vkbd_type.c` helper, built at stage time. Stock `wtype` sends a keymap
  that makes Wine 10.0's Wayland driver exit.
- The file is opened up front, so Ctrl+S saves without the Save As dialog; that dialog is not covered.
- First guest run (image `a193c05a…`, 2026-12-29 22:34 ET): all 7 steps PASS, 28 bytes saved, window drawn
  with title, menus and the typed line, `failed-units=[]`, `WCOS-SYSTEMD-OK`, image unchanged. One run is a
  smoke result, not a stability run.

## PE pre-run gate and scan service: staged, disabled (2026-12-29)

`kernel/boot/install-security.sh` installs Security's `pe_prerun_gate.py`, `pe_scan_service.py`,
`pe_scan_client.py` and `archive_scan_hook.py` (`PE_GATE_MODS`) into `/usr/lib/wcos/security` next to
`wcos_scan.py`, as root-owned `0644` files. Nothing turns them on: no unit, drop-in, preset, environment file
or binfmt entry names them, and nothing sets `WCOS_PE_GATE_PATH`. `kernel/boot/pe_gate_stage_check.py ROOTFS`
enforces both at install time and fails the build otherwise (`pe-gate: OK staged 4 modules, disabled ...`).
Turning the gate on for `wcos-binfmt` or starting the scan service is a separate, reviewed change. The current
image (`a193c05a…`) predates this and doesn't have these files yet; they arrive with the next rebuild.

## PE loader builds: gated and ungated (not the default MZ handler)

With `WCOS_WINE=1`, `build-image.sh` runs `peload/install-peload-variants.sh`, which compiles Compat's
`compat/peloader/src` twice (sources unchanged, static) into `/usr/lib/wcos/peload/`:

- `wcos-peload-ungated`: the plain build. `wcos-binfmt` is a relative symlink to it by default.
- `wcos-peload-gated`: built with `-DWCOS_PE_GATE_PATH="/usr/lib/wcos/security/pe_prerun_gate.py"`, so every run
  goes through Security's pre-run gate first (`python3-yara` is in the image; a blocked run exits 126).
- `wcos-peload-select gated|ungated|show`: root-only; repoints `wcos-binfmt` atomically, no rebuild.

Neither build is registered with binfmt_misc: `wcos-run` (Wine) stays the only MZ handler, and the gate stays off
for everything else (`pe_gate_stage_check.py` still passes). `peload/peload_variants_check.py` stops the build unless
both builds are present, only the gated one embeds the gate, the gate is staged, and the default is ungated.
Contract: `tests/test_peload_gated_variant_contract.py`. The default switches to gated only once the guest smokes
pass through the gated path. Not verified in a guest yet: the first image with this is the next rebuild.
