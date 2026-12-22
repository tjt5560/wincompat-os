# New packages in the desktop image, and their licences

For the coordinator to check before the desktop image ([DN-0002](../../docs/design-notes/DN-0002-desktop-image.md)) is built.
It covers 95 new packages from 67 Debian source packages, from an `apt` simulation against the built Wine image on
Dec 22, 2026. `fonts-dejavu-core` is already in that image. Versions can change with Debian updates, so the list must be
regenerated from the real build.

Licences come from each package's Debian copyright file. Those files describe the whole source package, so a GPL entry
there doesn't always mean that the installed file is GPL. This is a reading of those files, not legal advice.

## Needs a decision: GTK 4 loads a GPL library

`libgtk-4.so.1` is linked to `libcairo-script-interpreter.so.2`, which is linked to `liblzo2.so.2`. LZO is GPL-2-or-later. So
every GTK 4 program, including our shell, has a GPL library in its process. This was checked in the Debian binaries, and
the approval of GTK 4 as LGPL doesn't mention it.

Our code is MPL-2.0, which allows combining with GPL code unless a file opts out, and a search of `shell/`, `docs/` and `kernel/`
found no such notice. The choices:

1. Accept it: ship LZO's licence text and source, and treat the running shell as subject to the GPL when we publish it.
2. Build cairo without LZO. That breaks the "unmodified Debian packages" condition, and gives us a package to maintain.

Either way it belongs in the GTK licence review that already blocks a public release.

## Not on the plain allowed list, or mixed

| Source and version | Packages | Licence |
|---|---|---|
| adwaita-icon-theme 48.1-1 | `adwaita-icon-theme` | (CC-BY-SA-3.0 or LGPL-3) and CC-BY-SA-4.0; some icons under other terms |
| at-spi2-core 2.56.2-1+deb13u2 | `at-spi2-common`, `at-spi2-core`, `libatspi2.0-0t64` | LGPL-2.0+ |
| avahi 0.8-16 | `libavahi-client3`, `libavahi-common-data`, `libavahi-common3` | LGPL-2.1+ libraries |
| cairo 1.18.4-1+b1 | `libcairo-script-interpreter2` | LGPL-2.1 or MPL-1.1 |
| colord 1.4.7-3 | `libcolord2` | LGPL-2.1+ for `lib/colord` (the source package as a whole is GPL-2+) |
| cups 2.4.10-3+deb13u2 | `libcups2t64` | Apache-2.0 with GPL-2/LGPL-2 exception |
| dbus 1.16.6-0+deb13u1 | `dbus-user-session` | AFL-2.1 or GPL-2+ |
| dconf 0.40.0-5 | `dconf-gsettings-backend`, `dconf-service`, `libdconf1` | LGPL-2+; the source also has GPL-3 files |
| fonts-inter 4.1+ds-1 | `fonts-inter` | OFL-1.1 and Apache-2.0 |
| gsettings-desktop-schemas 48.0-1 | `gsettings-desktop-schemas` | LGPL-2.1+ |
| gtk4 4.18.6+ds-2 | `gtk-update-icon-cache`, `libgtk-4-1`, `libgtk-4-common` | LGPL-2.0+ and LGPL-2.1+, with permissive files |
| hicolor-icon-theme 0.18-2 | `hicolor-icon-theme` | GPL-2+ |
| labwc 0.8.3-1 | `labwc` | GPL-2 |
| libcloudproviders 0.3.6-2 | `libcloudproviders0` | LGPL-3+ |
| libgcrypt20 1.11.0-7+deb13u1 | `libgcrypt20` | LGPL library; GPL for helper programs and manuals |
| libgpg-error 1.51-4 | `libgpg-error0` | LGPL-2.1+ |
| libgudev 238-6 | `libgudev-1.0-0` | LGPL-2+ |
| llvm-toolchain-19 1:19.1.7-3+b1 | `libllvm19` | Apache-2.0 with LLVM exception |
| lm-sensors 1:3.6.2-2 | `libsensors-config`, `libsensors5` | LGPL-2.1+ for `lib/` (the source package as a whole is GPL-2+) |
| lzo2 2.10-3+b1 | `liblzo2-2` | GPL-2+ |
| mesa 25.0.7-2+deb13u1 | `libegl-mesa0`, `libgbm1`, `libgl1-mesa-dri`, `libglx-mesa0`, `mesa-libgallium` | MIT; the source also has GPL files |
| systemd 257.13-1~deb13u1 | `libpam-systemd` | LGPL-2.1+; the source also has GPL-2+ files |
| wlroots 0.18.2-3 | `libwlroots-0.18` | MIT; the source also has LGPL-2.1+, GPL-2+ and CC0 files |
| xorg 1:7.7+24+deb13u1 | `x11-common` | GPL-2+ (scripts and folders) |

- `labwc` is approved in DN-0002.
- `hicolor-icon-theme` and `x11-common` are data and scripts, not code linked into anything of ours.
- `libcolord2` and `libcups2t64` are loaded by GTK's printing module only.
- Any image we ship needs these licence texts and the matching source for the GPL and LGPL packages.

## Permissive

| Source and version | Packages | Licence |
|---|---|---|
| graphene 1.10.8-5 | `libgraphene-1.0-0` | MIT |
| gtk4-layer-shell 1.0.4-2 | `libgtk4-layer-shell0` | MIT |
| harfbuzz 10.2.0-1+deb13u1 | `libharfbuzz-subset0` | MIT |
| libdecor-0 0.2.2-2 | `libdecor-0-0` | MIT or similar X11-style |
| libdisplay-info 0.2.0-2 | `libdisplay-info2` | MIT or similar X11-style |
| libdrm 2.4.124-2 | `libdrm-amdgpu1`, `libdrm-intel1` | MIT or similar X11-style |
| libepoxy 1.5.10-2 | `libepoxy0` | MIT or similar X11-style |
| libevdev 1.13.4+dfsg-1 | `libevdev2` | MIT or similar X11-style |
| libfontenc 1:1.1.8-1+b2 | `libfontenc1` | MIT or similar X11-style |
| libglvnd 1.7.0-1+b2 | `libegl1`, `libgl1`, `libgles2`, `libglvnd0`, `libglx0` | MIT, with Apache-2.0 and BSD files |
| libice 2:1.1.1-1 | `libice6` | MIT or similar X11-style |
| libinput 1.28.1-1+deb13u1 | `libinput-bin`, `libinput10` | MIT or similar X11-style |
| libliftoff 0.5.0-1.1 | `libliftoff0` | MIT or similar X11-style |
| libpciaccess 0.17-3+b3 | `libpciaccess0` | MIT or similar X11-style |
| libsfdo 0.1.3-1+b1 | `libsfdo0` | BSD-2-Clause |
| libsm 2:1.2.6-1 | `libsm6` | MIT or similar X11-style |
| libwacom 2.14.0-1 | `libwacom-common`, `libwacom9` | MIT or similar X11-style |
| libxaw 2:1.0.16-1 | `libxaw7` | MIT or similar X11-style |
| libxcb 1.17.0-2+b1 | `libxcb-composite0`, `libxcb-glx0`, `libxcb-present0`, `libxcb-randr0`, `libxcb-res0`, `libxcb-sync1`, `libxcb-xfixes0`, `libxcb-xinput0` | MIT or similar X11-style |
| libxcursor 1:1.2.3-1 | `libxcursor1` | MIT or similar X11-style |
| libxcvt 0.1.3-1 | `libxcvt0` | MIT or similar X11-style |
| libxdamage 1:1.1.6-1+b2 | `libxdamage1` | MIT or similar X11-style |
| libxfont 1:2.0.6-1+deb13u1 | `libxfont2` | MIT or similar X11-style |
| libxi 2:1.8.2-1 | `libxi6` | MIT or similar X11-style |
| libxinerama 2:1.1.4-3+b4 | `libxinerama1` | MIT or similar X11-style |
| libxkbfile 1:1.1.0-1+b4 | `libxkbfile1` | MIT or similar X11-style |
| libxmu 2:1.1.3-3+b4 | `libxmu6` | MIT or similar X11-style |
| libxrandr 2:1.5.4-1+b3 | `libxrandr2` | MIT or similar X11-style |
| libxshmfence 1.3.3-1 | `libxshmfence1` | MIT or similar X11-style |
| libxt 1:1.2.1-1.2+b2 | `libxt6t64` | MIT or similar X11-style |
| libxtst 2:1.2.5-1 | `libxtst6` | MIT or similar X11-style |
| libxxf86vm 1:1.1.4-1+b4 | `libxxf86vm1` | MIT or similar X11-style |
| mtdev 1.1.7-1 | `libmtdev1t64` | MIT or similar X11-style |
| seatd 0.9.1-1 | `libseat1` | MIT |
| vulkan-loader 1.4.309.0-1 | `libvulkan1` | Apache-2.0 |
| wayland 1.23.1-3 | `libwayland-server0` | MIT or similar X11-style |
| x11-xkb-utils 7.7+9 | `x11-xkb-utils` | MIT or similar X11-style |
| xcb-util-errors 1.0.1-4 | `libxcb-errors0` | MIT or similar X11-style |
| xcb-util-renderutil 0.3.10-1 | `libxcb-render-util0` | MIT or similar X11-style |
| xcb-util-wm 0.4.2-1 | `libxcb-ewmh2`, `libxcb-icccm4` | MIT or similar X11-style |
| xorg-server 2:21.1.16-1.3+deb13u4 | `xserver-common` | MIT or similar X11-style |
| xwayland 2:24.1.6-1 | `xwayland` | MIT or similar X11-style |
| z3 4.13.3-1 | `libz3-4` | MIT or similar X11-style |

## Row for `docs/LICENSE_ALLOWLIST.md`, section 3

```
| labwc (Debian package, 0.8.3 in trixie) | GPL-2.0-only | Coordinator, 2026-12-22 | The desktop image only, as a separate, unmodified Debian program that is never linked into our code. Its licence text and matching source must be available with any image we ship. |
```
