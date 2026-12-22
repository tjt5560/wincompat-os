# Listing other apps' windows (ADR-0003 follow-up, step 2)

- Date: 2026-12-22 (America/Toronto), Shell team
- Goal: prove, before the real taskbar, that a client can list and control other apps'
  windows on labwc 0.8.3.
- Code: [toplevels/](toplevels/). `toplevels.c` prints the registry globals, binds the
  window-list protocols and logs every event (`TL ...` lines). Commands on stdin:
  `activate N`, `minimize N`, `restore N`, `maximize N`, `unmaximize N`, `close N`, `quit`.
  `shared_conn.c` checks that the list can use GTK's own Wayland connection.
- Raw logs and screenshots: git-ignored `shell/spike/results/toplevels-20261222/`.

## Protocol descriptions and their licences

Both XML files are copied unmodified into `toplevels/protocols/`. The C bindings are
generated from them by `wayland-scanner` at build time (`make -C shell/spike/toplevels`).

| File | Source | Licence in the header | SHA-256 |
|---|---|---|---|
| wlr-foreign-toplevel-management-unstable-v1.xml | wlr-protocols, as vendored in the wayland-protocols-wlr 0.3.12 crate (MIT) | MIT permission notice (Expat style), Copyright 2018 Ilia Bozhinov | 4ecc4588858e29fe680a33521e1f22bcf22071d66d1553fe96b4ddec03d591d2 |
| ext-foreign-toplevel-list-v1.xml | Debian wayland-protocols 1.44, staging | MIT permission notice (Expat style), Copyright 2018-2023 | 402d97291a4041e377d9cc3930af7507bd9752edfc19810c2b4c8cf34aac3a3d |

MIT is on the Allowed list in [LICENSE_ALLOWLIST.md](../../docs/LICENSE_ALLOWLIST.md).

## What labwc 0.8.3 advertises

From the registry globals printed by the client in headless labwc:

| Global | Advertised version | Bound version |
|---|---|---|
| zwlr_foreign_toplevel_manager_v1 | 3 | 3 |
| ext_foreign_toplevel_list_v1 | 1 | 1 |
| wl_seat | 9 | 5 (for the activate request) |

ext_foreign_toplevel_list_v1 only reports title, app_id and an identifier. It has no state and
no activate, minimise or close requests, so a taskbar needs the wlr protocol for control.

## Evidence

Two xfce4-terminal windows, "Window A" and "Window B", then a third whose shell changes its
title. Log lines, shortened:

| Check | Result | Evidence |
|---|---|---|
| Initial list | proven | `TL INITIAL id=1 title="Window B" app_id="xfce4-terminal"`, `TL INITIAL id=2 title="Window A" app_id="xfce4-terminal"`, `TL INITIAL_LIST_DONE count=2` |
| Title and app_id | proven | same lines; ext list also sent `TL EXT_APP_ID id=1 app_id="xfce4-terminal"` |
| New window appears | proven | `TL NEW id=3 title="Terminal - Title One" app_id="xfce4-terminal"` |
| Title change | proven | `TL TITLE_CHANGE id=3 title="Terminal - Title Two"` (ext list: `TL EXT_TITLE id=3 title="Terminal - Title Two"`) |
| Activated state changes | proven | `activate 2`: `TL STATE id=1 ... activated=0`, `TL STATE id=2 ... activated=1` |
| Activate | proven, and seen | Window A came to the front with the focused title bar (01-activate-A.png) |
| Minimised state, minimise | proven, and seen | `minimize 1`: `TL STATE id=1 maximized=0 minimized=1`; Window B disappeared, only Window A left (02-minimize-A.png) |
| Restore | proven, and seen | `restore 1`: `minimized=0`, then `activated=1`; Window B back in front (03-restore-A.png) |
| Maximised state | proven, and seen | `maximize 2`: `TL STATE id=2 maximized=1 minimized=0 activated=0`; Window A filled the screen but stayed behind Window B (04-maximize-B.png). `unmaximize 2`: `maximized=0`, Window A back to its size (05-unmaximize-B.png) |
| Close request and removal | proven, and seen | `close 2`: `TL REMOVED id=2 title="Window A" app_id="xfce4-terminal"`; only Window B left (06-close-B.png) |
| Removal when the app closes its window | proven | terminating Window A's process gave `TL REMOVED` for it (automated test) |

Window numbers are assigned in the order the compositor reports windows, so id 1 was
Window B in this run. The screenshot file names say A or B by the window acted on.

Screenshots viewed (git-ignored):

- <repo>/shell/spike/results/toplevels-20261222/00-initial.png
- <repo>/shell/spike/results/toplevels-20261222/01-activate-A.png
- <repo>/shell/spike/results/toplevels-20261222/02-minimize-A.png
- <repo>/shell/spike/results/toplevels-20261222/03-restore-A.png
- <repo>/shell/spike/results/toplevels-20261222/04-maximize-B.png
- <repo>/shell/spike/results/toplevels-20261222/05-unmaximize-B.png
- <repo>/shell/spike/results/toplevels-20261222/06-close-B.png

## Shared Wayland connection with GTK

Proven in C. `shared_conn.c` is a GTK 4 application. It takes
`gdk_wayland_display_get_wl_display()` from GTK's default display and creates its registry on
that `wl_display`. It saw `zwlr_foreign_toplevel_manager_v1` version 3 and
`ext_foreign_toplevel_list_v1` version 1. With WAYLAND_DEBUG, every `get_registry` in the
process was on `wl_display#1`; no second connection was opened. The seat for `activate` can
come from the same registry, or from `gdk_wayland_seat_get_wl_seat()`. Not yet tried: binding
the manager and sending requests from inside a GTK layer-shell taskbar.

Rust route for the real taskbar, from the crate sources:

- `gdk4-wayland` 0.10.3 (MIT, matches gtk4 0.10.3) with its `wayland_crate` feature:
  `WaylandDisplay::wl_display()` builds a `wayland_client::Connection` with
  `Backend::from_foreign_display` on GTK's display, and `WaylandSeat::wl_seat()` gives the seat.
- `wayland-client` 0.31 (MIT), `wayland-backend` and `wayland-sys` (MIT).
- `wayland-protocols-wlr` 0.3.12 (MIT), feature `client`, has the wlr foreign-toplevel protocol.
- None of these crates is in gtk-rs's Cargo.lock yet. They would be added and checked before use.
  The unsafe FFI stays inside these crates; our code would not need `unsafe`.

## Not proven

- Fullscreen state and the parent event.
- More than one output, and output_enter/output_leave.
- Windows of other toolkits (Qt, iced) and X11 windows through Xwayland.
- A compositor other than labwc 0.8.3, and a real GPU session.
- Window list inside the Rust GTK taskbar (gtk-rs is not built yet).
- Behaviour when the compositor refuses a request; labwc accepted all requests sent.

## Automated test

    python3 shell/spike/tests/test_toplevels.py

It builds the clients, starts headless labwc with two terminals and checks the items in the
table above plus the shared connection. Exit 0 means all checks passed, 1 means a check
failed, and 77 means skipped. A skip prints `SKIP:` and names what is missing (labwc,
xfce4-terminal, wayland-scanner, gcc, pkg-config, make, or the wayland-client or gtk4
pkg-config files). Result on 2026-12-22: 15 checks passed. With an empty PATH: `SKIP: ...
missing: labwc, xfce4-terminal, wayland-scanner, gcc, pkg-config, make`, exit 77.
