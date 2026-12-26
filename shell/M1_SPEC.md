<!-- SPDX-License-Identifier: MPL-2.0 -->
# Shell & UX — Milestone 1 spec (due M9)

**Goal:** a functional desktop, taskbar, Start menu and file Explorer that a Windows user can use
without instructions.

## 1. UX principles (apply to every team)

1. **Familiar defaults (all changeable, section 6):** bottom taskbar, Start button at the left (configurable to centred),
   Start menu with search-as-you-type, desktop icons, Explorer with a navigation pane, drive
   letters (C:, D:) shown for Windows-style paths, Ctrl+C/V/X/Z, Alt+Tab, Win key opens Start,
   Win+E opens Explorer, right-click context menus, double-click to open.
2. **Ease of use:** no terminal needed for any M1 task; every error has a plain-language message
   and one suggested action; settings have sane defaults so a first-time user changes nothing.
3. **Original look:** familiar layout, but no Microsoft icons, fonts, sounds, wallpapers or logos
   ([LEGAL_CLEANROOM.md](../docs/LEGAL_CLEANROOM.md) `Trade dress).
4. **Accessible from day one:** keyboard reachable, AT-SPI exposed, 200% scaling legible
   (full accessibility work is M3, but nothing in M1 may block it).

## 2. Components

| Component | Function in M1 | Notes |
|---|---|---|
| `wcos-panel` (taskbar) | Start button, search box, pinned + running apps (combined per app by default, **never-combine mode with labels**, section 6), on **any of the four screen edges**, tray (StatusNotifierItem), clock/calendar flyout, network/volume/battery | wlr-layer-shell surface anchored to the chosen edge with an exclusive zone; running windows via wlr-foreign-toplevel-management |
| `wcos-start` (Start menu) | pinned grid, All apps list, **Recommended section that can be removed entirely** (section 6), search across apps/settings/files with a **user-chosen** web provider, power menu | apps from XDG desktop entries incl. Wine-generated ones |
| `wcos-desktop` | wallpaper, icons (This Computer, Documents, Recycle Bin, shortcuts), drag-and-drop, context menu | background layer surface |
| `wcos-explorer` | browse, copy/move/rename/delete with progress and undo, Recycle Bin, drive list, address bar accepting `C:\Users\...` and POSIX paths, open-with, properties | maps C: to the compat prefix; uses GIO/KIO-like VFS library |
| Notifications | toasts + action centre list | freedesktop notifications spec |
| Session | login screen handoff, lock, logout, restart, shutdown | logind |

Mockup (UX iteration only, not product code): `shell/mockup/` (HTML/CSS/JS), screenshot baselines
in `shell/mockup/baseline/` (e.g. `shell/mockup/baseline/screenshot-start-open.png` and
`screenshot-desktop.png`). Each test run writes its screenshots to the git-ignored
`testing/results/shell-mockup/<run-id>/` (or `--out DIR`) and compares them pixel by pixel with
the baselines; `--update-baselines` refreshes them after an intentional mockup change.

### Interfaces

| With | Interface |
|---|---|
| Graphics | layer-shell, foreign-toplevel, xdg-activation, idle-inhibit, output management; compositor keybinding hand-off (Win key, Alt+Tab switcher drawn by shell) |
| Compat | Wine menu builder → `.desktop` + icon extraction; `.lnk`/`.url` parsing; file associations registry ↔ MIME; tray icons |
| Installer | first-boot hand-off (user account created, locale, keyboard) |
| Testing | accessibility tree for automated UI tests (dogtail/AT-SPI); screenshots with fixed clock (`?time=` trick in mockup becomes an env var) |

## 3. Acceptance criteria

1. **Task completion (usability study):** 8 of 10 Windows users, untrained, complete each of these in
   ≤ 2 min: launch an app from Start search, pin it to the taskbar, find a file in Documents,
   copy it to a USB stick, empty the Recycle Bin, change the wallpaper, shut down.
2. **Performance (reference laptop):** Start menu opens in ≤ 150 ms (p95) after the key press;
   search results update in ≤ 100 ms per keystroke for 2,000 indexed items; Explorer lists a
   10,000-file folder in ≤ 1 s; shell idle RAM ≤ 250 MB; idle CPU ≤ 1%.
3. **Stability:** zero shell crashes in a 72 h scripted soak; a crashed panel restarts within 2 s
   without losing open app windows.
4. **Windows apps integrated:** apps installed by corpus installers appear in Start with correct
   icon within 5 s of install; their tray icons appear; double-clicking an `.exe` in Explorer runs it.
5. **Keyboard:** every M1 function reachable without a mouse; Win, Win+E, Alt+Tab, Alt+F4,
   Win+D work.
6. **Scaling:** correct at 100%, 150%, 200% (automated screenshot diff against approved baselines).

## 3b. Additional acceptance criteria from section 6

7. **Personalization (owner's top requests):** every criterion P1–P12 in section 6 passes in
   the automated shell test (mockup today, native shell from M9).
8. **No ads, suggestions or network calls from the shell** by default (P11, P12).

## 4. Risks

| Risk | Mitigation |
|---|---|
| Toolkit choice slips | Closed: ADR-0003 accepted with GTK 4 on Dec 22, 2026 |
| Depends on compositor protocols (Graphics M1 at M8) | build against an existing wlroots compositor (labwc/sway) until `wcos-compositor` lands |
| Trade-dress claims if too close to Windows | legal review of every visual baseline before M9 |

## 5. Staffing assumption (M1)

6 engineers + 2 designers: 1 lead, 2 panel/Start, 2 Explorer/VFS, 1 integration (Wine menus,
associations), 1 UX designer, 1 visual designer. Usability studies via contracted research (10
participants per round, 2 rounds).

## 6. Personalization and UI design priorities (owner research input, Dec 14, 2026)

Source: the owner's summary of Feedback Hub items, surveys and common complaints from
2025–2026. **Vote counts are owner-reported and not independently verified.** Windows is a
*behaviour* reference only; no Microsoft code, assets or text are used
([clean-room guidelines](../docs/CLEAN_ROOM_AND_IP_GUIDELINES.md)). These priorities move into
Shell M1 (M9) instead of waiting for Settings in Shell M2 (M15): a minimal
**Settings › Personalization** page ships with M1.

| Rank | Request | Owner-reported votes | Where it lands |
|---|---|---|---|
| 1 | Movable taskbar (top, left, right, bottom) | `24k | P1–P3, Shell M1 |
| 2 | Recommended section in Start fully hideable/removable | `17k | P4–P5, Shell M1 |
| 3 | Search with the user's preferred provider, no forced engine | not reported | P8–P9, Shell M1 (choice screen: Installer M1) |
| 4 | Proper never-combine taskbar buttons (with labels) | not reported | P6–P7, Shell M1 |
| 5 | Zero ads/bloatware, easy local accounts | not reported | P11 (shell), [installer spec](../installer/M1_SPEC.md) |
| 6 | Customization (taskbar position, Start layout, …) | not reported | P10 and the one-place rule below |

### Design rules

- **Everything in one place:** one Settings › Personalization page (in the mockup, the Settings
  window opened from the taskbar) holds taskbar position, button combining, Start layout and
  search provider. No registry-style hunting, no hidden flags, no terminal.
- **Defaults stay familiar** (bottom taskbar, combined buttons, Recommended present but removable;
  whether Recommended should instead start **off** is a decision for the owner), and **every
  default is reversible** with a "Reset to defaults" button.
- **Settings are validated input:** an unreadable or hostile settings file falls back to defaults
  per key and never prevents the shell from starting (fuzz-tested).
- **No suggestion surfaces:** no ads, promoted tiles, "tips", sponsored results or upsells in
  the taskbar, Start, search, lock screen or notifications (ADR-0005).

### Acceptance criteria (P-series)

| # | Criterion |
|---|---|
| P1 | The taskbar can be placed on the **bottom, top, left or right** edge from Settings; it applies immediately without logout and persists across restarts. |
| P2 | On each edge the taskbar spans the full edge, windows and the desktop area never sit under it (maximised windows respect an exclusive zone), and the Start button, search, app buttons, tray and clock are all inside it and reachable. |
| P3 | Start and flyouts open next to the taskbar on whichever edge it is on and stay fully on screen (at 100%, 150%, 200% scaling). Keyboard (Win key, Alt+Tab) works on every edge. |
| P4 | The **Recommended** section can be switched off in Settings. When off it is **removed**, not merely emptied or hidden: it is absent from the accessibility tree, uses no space, makes no recent-item queries, and the Start menu shrinks to pinned apps. |
| P5 | Turning Recommended back on restores it; the choice persists. A "never show recent files anywhere" privacy switch clears the underlying history store as well. |
| P6 | **Never-combine mode** shows one taskbar button per window, with the window title as a visible label, in horizontal and vertical layouts (a vertical bar widens to fit labels). |
| P7 | In the default combined mode a button shows a count when an app has several windows; switching modes never loses or reorders pinned apps. |
| P8 | Start search always covers apps, settings and files on this computer first (≤ 100 ms per keystroke for 2,000 indexed items). |
| P9 | **Web search is off until the user chooses a provider**; the list is neutral (alphabetical or shuffled, nothing pre-selected, "None" and "custom URL" options). The web row appears only when a provider is set; changing or removing it applies immediately. No query is sent to anyone before the user presses Enter on the web row. |
| P10 | Taskbar position, combine mode, Recommended and search provider are all in **one** Settings page, with "Reset to defaults". |
| P11 | The shell shows no ads, promoted items, tips or upsells (string scan + screenshot review in CI). |
| P12 | The shell makes **no network requests** by itself (egress test); web search opens only on explicit user action. |
| P13 | **Text fits with any font.** With the preferred UI font missing, and with a wider or larger fallback font, no text overflows or is clipped in the taskbar (all four edges, including the clock) or Start; checked by an automated layout test on the native shell. Phase 3 test; not built yet. |

### Mockup status (Dec 14, 2026)

`shell/mockup` implements P1–P2, P4–P7, P9–P12 (and the local-search part of P8) and
renders them headlessly: 6 screenshots checked against the baselines in `shell/mockup/baseline/` and 18 automated cases in `python3 shell/mockup/screenshot.py`
(each toggle has its own cases, plus persistence, reset, 600 fuzz-style corrupt-settings payloads,
no-ads and zero-external-requests checks). P3 is covered for the mockup's 1366×768 viewport only;
scaling and keyboard checks, performance numbers and the native toolkit (ADR-0003) remain to do.
The mockup is UX evidence, not product code.
