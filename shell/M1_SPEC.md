# Shell & UX — Milestone 1 spec (due M9)

**Goal:** a functional desktop, taskbar, Start menu and file Explorer that a Windows user can use
without instructions.

## 1. UX principles (apply to every team)

1. **Familiar defaults:** bottom taskbar, Start button at the left (configurable to centred),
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
| `wcos-panel` (taskbar) | Start button, search box, pinned + running apps (grouped per app), tray (StatusNotifierItem), clock/calendar flyout, network/volume/battery | wlr-layer-shell bottom surface; running windows via wlr-foreign-toplevel-management |
| `wcos-start` (Start menu) | pinned grid, All apps list, recent files, search across apps/settings/files, power menu | apps from XDG desktop entries incl. Wine-generated ones |
| `wcos-desktop` | wallpaper, icons (This Computer, Documents, Recycle Bin, shortcuts), drag-and-drop, context menu | background layer surface |
| `wcos-explorer` | browse, copy/move/rename/delete with progress and undo, Recycle Bin, drive list, address bar accepting `C:\Users\...` and POSIX paths, open-with, properties | maps C: to the compat prefix; uses GIO/KIO-like VFS library |
| Notifications | toasts + action centre list | freedesktop notifications spec |
| Session | login screen handoff, lock, logout, restart, shutdown | logind |

Mockup (UX iteration only, not product code): `shell/mockup/` (HTML/CSS/JS), screenshots
`shell/mockup/screenshot-start-open.png` and `screenshot-desktop.png`, rendered by a test.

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

## 4. Risks

| Risk | Mitigation |
|---|---|
| Toolkit choice slips (ADR-0003 open) | 2-week spike in M1 month 1 with fixed scoring rubric |
| Depends on compositor protocols (Graphics M1 at M8) | build against an existing wlroots compositor (labwc/sway) until `wcos-compositor` lands |
| Trade-dress claims if too close to Windows | legal review of every visual baseline before M9 |

## 5. Staffing assumption (M1)

6 engineers + 2 designers: 1 lead, 2 panel/Start, 2 Explorer/VFS, 1 integration (Wine menus,
associations), 1 UX designer, 1 visual designer. Usability studies via contracted research (10
participants per round, 2 rounds).
