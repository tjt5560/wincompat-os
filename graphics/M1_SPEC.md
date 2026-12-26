<!-- SPDX-License-Identifier: MPL-2.0 -->
# Graphics & Display — Milestone 1 (stub, due M8)

**Goal:** a basic compositor and window manager that runs the WCOS shell and Wine (Wayland driver + Xwayland) on reference hardware.

- **Design direction:** `wcos-compositor` built on wlroots (MIT); protocols: xdg-shell, xdg-decoration (server-side, Windows-like title bars), wlr-layer-shell, wlr-foreign-toplevel-management, xdg-activation, fractional-scale-v1, cursor-shape, text-input-v3, Xwayland.
- **Window management defaults (familiar):** snap to halves/quarters by dragging to edges, Win+arrows, Alt+Tab, minimize to taskbar, maximize by double-click on title bar.
- **Acceptance (draft):** 60 fps compositing on reference iGPU at 1440p with 10 windows; input latency ≤ 1 frame over baseline; runs 72 h soak; fractional scaling 125/150/200% correct; Xwayland apps and Wine Wayland apps both usable.
- **Depends on:** Drivers M1 (KMS/input), Kernel M1. **Feeds:** Shell M1, Compat (Wayland driver).
- **Staffing:** 6 (compositor 3, Mesa/driver liaison 1, Xwayland/Wine display 1, perf 1).
