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
