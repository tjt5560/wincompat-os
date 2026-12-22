# ADR-0003: Native Wayland shell, not a Win32 explorer.exe

- Status: proposed, Dec 14, 2026 (decide by end of Shell M1 month 2)
- Options: (a) Win32 shell running on the compat layer (like ReactOS/Wine explorer.exe);
  (b) native Wayland clients using layer-shell for taskbar/Start/desktop plus a native file
  explorer; (c) web-tech shell (as in the mockup) inside a WebView.
- Proposal: (b). Native clients do not depend on Compat maturity, start fast and render well with
  DPI scaling, and the compositor (Graphics M1) supplies the needed protocols
  (wlr-layer-shell, wlr-foreign-toplevel-management, xdg-activation). The HTML mockup is for UX
  iteration only.
- Open question: toolkit (Qt 6/QML vs GTK 4 vs Rust Slint/iced). Decided by a 2-week spike that
  measures startup time, memory, accessibility (AT-SPI) and RTL/IME support.

## Toolkit spike status (Shell, 2026-12-21)

- Rubric fixed before measurement: [shell/spike/RUBRIC.md](../../shell/spike/RUBRIC.md).
- Results and gaps: [shell/spike/RESULTS.md](../../shell/spike/RESULTS.md). The spike is not
  finished: only non-final trial numbers exist for GTK 4 and Qt 6/QML, and the iced prototype is
  not built yet.
- Rust choice: iced (via iced_layershell, MIT). Slint has no layer-shell support of its own, and
  its third-party layer-shell adapters are AGPL or GPL, which the licence allow-list denies.
- Provisional leaning: GTK 4, subject to the final runs. Status stays **proposed**; accepting it
  is for the owner or coordinator.
