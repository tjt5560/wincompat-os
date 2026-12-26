# Coordinator references: KDE Plasma for the Phase 3 desktop shell
<!-- SPDX-License-Identifier: MPL-2.0 -->

Owner: Coordinator. Written 2026-12-15 (ET). Ideas and links only; no code copied. Sources read 2026-12-15.
Snapshots: plasma-desktop `7c74333`, plasma-workspace `b69064a`, KWin `d2ee94b` (invent.kde.org, shallow clones).

## Sources and licenses

Counts are files carrying each SPDX identifier in the snapshot; a file can carry more than one.

| Source | License (as found) | Could WCOS reuse it? |
|---|---|---|
| [plasma-desktop](https://invent.kde.org/plasma/plasma-desktop) (panel containment, task manager, Kickoff) | Mostly GPL-2.0-or-later (379 files); 113 "GPL-2.0-only OR GPL-3.0-only OR LicenseRef-KDE-Accepted-GPL"; 84 LGPL-2.0-or-later; only 2 LGPL-2.1-or-later; plus BSD/MIT/CC0. Panel QML and [Kickoff header](https://invent.kde.org/plasma/plasma-desktop/-/blob/master/applets/kickoff/Header.qml) (search field): GPL-2.0-or-later. | Ideas only. GPL code cannot go into an MPL-2.0 shell. |
| [plasma-workspace](https://invent.kde.org/plasma/plasma-workspace) (plasmashell, KRunner, libraries, Global Themes) | 574 GPL-2.0-or-later; 245 LGPL-2.0-or-later; 157 LGPL-2.1/3 KDE-accepted; 76 LGPL-2.1-or-later; MIT, BSD, CC0. [panelview.cpp](https://invent.kde.org/plasma/plasma-workspace/-/blob/master/shell/panelview.cpp) and [krunner](https://invent.kde.org/plasma/plasma-workspace/-/tree/master/krunner): GPL-2.0-or-later. [libtaskmanager](https://invent.kde.org/plasma/plasma-workspace/-/tree/master/libtaskmanager): LGPL-2.1-only OR LGPL-3.0-only OR KDE-accepted. [Look-and-feel KCM](https://invent.kde.org/plasma/plasma-workspace/-/tree/master/kcms/lookandfeel): LGPL-2.0-only. | Ideas only; LGPL libraries could be linked from an MPL-2.0 shell only with LGPL duties kept. |
| [KWin](https://invent.kde.org/plasma/kwin) | 1062 GPL-2.0-or-later; 272 LGPL-2.1/3 KDE-accepted; 143 KDE-accepted GPL; small BSD/CC0/MIT. [README](https://invent.kde.org/plasma/kwin/-/blob/master/README.md): new features must not affect "KWin's license (GPLv2+)". | A separate GPL program if shipped unmodified; not a base for MPL-2.0 compositor code. |
| [KDE Licensing Policy](https://community.kde.org/Policies/Licensing_Policy) | Platform libraries: LGPL-2.1/3 KDE-accepted preferred; other code: GPL-2.0-or-later or KDE-accepted GPL; REUSE/`LICENSES/` required. | Reference for reading file licenses. |

Finding: "mostly GPL-2.0+/LGPL-2.1+" is only half right. GPL-2.0-or-later dominates, but the common LGPL variant here is **LGPL-2.0-or-later**, not 2.1.

## What Plasma does that matters for Phase 3

- **Panel on any edge:** "A Panel is a widget container which can be located on any side of the screen"; in edit mode it is dragged to any of the four edges. Options include auto-hide, adaptive/opaque/translucent opacity and a floating panel ([Plasma/Panels](https://userbase.kde.org/Plasma/Panels)). The panel containment lays out by `Plasmoid.location` (left/top/right/bottom).
- **Start menu with search on top:** Kickoff has its search field at the top, focused when the menu opens, so typing starts a search at once. It matches app names and descriptions, and offers favourites, categories and session options ([Plasma/Kickoff](https://userbase.kde.org/Plasma/Kickoff)).
- **KRunner:** a separate launcher (Alt-F2 or Alt-Space) extended by plug-in "runners": applications, calculator, bookmarks, places, recent documents, shell commands and more ([Plasma/KRunner](https://userbase.kde.org/Plasma/Krunner)).
- **Taskbar buttons:** the task manager groups by program name by default, with "Do Not Group" as an option ([main.xml](https://invent.kde.org/plasma/plasma-desktop/-/blob/master/applets/taskmanager/main.xml)).
- **Global Themes:** one LookAndFeel package bundles colour scheme, widget style, icons, Plasma theme, wallpaper, cursors, window decoration and splash ([Breeze defaults](https://invent.kde.org/plasma/plasma-workspace/-/blob/master/lookandfeel/org.kde.breeze/contents/defaults)). The settings page shows each theme's preview image and applies the chosen set; an autoswitcher can swap light and dark themes by day and night.
- **Wayland:** KWin implements `wlr-layer-shell` (vendored protocol XML), which the planned `wcos-panel` needs. Its window list for the taskbar uses KDE's own `plasma-window-management` protocol ([waylandtasksmodel.cpp](https://invent.kde.org/plasma/plasma-workspace/-/blob/master/libtaskmanager/waylandtasksmodel.cpp)). I found no `wlr-foreign-toplevel-management` support in KWin, which [Shell M1](../../shell/M1_SPEC.md) relies on; treat that as unverified until tested.

## Ideas for WCOS Phase 3 (our own implementation)

1. **Edge-aware panel:** one layout model keyed by edge, as Plasma does, so taskbar-on-any-edge (Shell M1) and exit criterion 1 are one code path; include auto-hide and adaptive opacity as later options.
2. **Search-first Start:** focus the top search field on open, match descriptions as well as names, and keep the Recommended section removable. Add runner-style providers (apps, settings, files, Compatibility Center status) behind one search API.
3. **Theme = one bundle:** define Aurora, Glass Silk and Dusk Ridges as bundles of wallpaper + accent + light/dark mode + panel tint, each with a preview image, applied live without restart (exit criterion 3, [DESKTOP_THEMES](../design/DESKTOP_THEMES.md)).
4. **Labelled buttons:** offer grouped icons and ungrouped labelled buttons, like Plasma's grouping setting.
5. **Compositor:** keep the planned wlroots route ([ARCHITECTURE](../ARCHITECTURE.md): wlroots-based; labwc for early shell work). wlroots is MIT ([LICENSE](https://gitlab.freedesktop.org/wlroots/wlroots/-/raw/master/LICENSE)); labwc's LICENSE is GPL version 2 with the "or later" option ([LICENSE](https://github.com/labwc/labwc/raw/master/LICENSE)). KWin is a study reference (it serves layer-shell to panels), not a switch candidate, unless the foreign-toplevel gap is solved.

## Build on Plasma, or only learn from it?

- **Recommendation: learn from it only.** Plasma and KWin are Qt/KDE-Frameworks desktops built around KDE protocols, while WCOS plans native Wayland clients on layer-shell and foreign-toplevel (ADR-0003) with a wlroots compositor.
- **If WCOS shipped Plasma/KWin as separate, unmodified programs:** allowed under GPL-2.0-or-later, with source and notices provided. WCOS's own MPL-2.0 code stays MPL-2.0 as long as it talks to them over processes and protocols, not by linking GPL code.
- **If WCOS forked or copied Plasma/KWin code into the shell or compositor:** those files, and in practice the combined program, would be GPL-2.0-or-later, conflicting with the MPL-2.0 shell plan ([clean-room guide](../CLEAN_ROOM_AND_IP_GUIDELINES.md) section 10). Linking LGPL libraries is possible if they stay replaceable.
- Visuals stay original: KDE artwork, icons and Breeze styling are not reused (guide section 5).

## AI contributions

- KDE's [contribution guidelines](https://community.kde.org/Guidelines_and_HOWTOs/Maintainers_and_Contributions): contributors are responsible for code "even if it originates from ... an LLM"; maintainers may close LLM patches "thrown over the wall"; no "Co-authored-by"/"Assisted-by" tags for such tools. The [Commit Policy](https://community.kde.org/Policies/Commit_Policy) says the same about authorship tags.
- [KWin MR !10638](https://invent.kde.org/plasma/kwin/-/merge_requests/10638) (opened 2026-12-14) says "KDE has no official AI policy" and proposes an interim [AGENTS.md](https://invent.kde.org/plasma/kwin/-/blob/master/AGENTS.md), now in KWin: coding agents must never submit bug reports or merge requests, or write commit messages, MR descriptions or review replies.
- For WCOS: do not send AI-written patches, issues or reviews upstream to KDE.

## Not reusable / clean-room notes

- Ideas and behaviour only. Any reused KDE code keeps its own GPL/LGPL terms and notices and is recorded in the SBOM.
