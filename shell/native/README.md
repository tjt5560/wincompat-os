# wcos-shell: native taskbar (Rust, GTK 4)

Product code for the first real taskbar, installed later as `/usr/libexec/wcos/wcos-shell`.
Not in any image yet. See the status section for what has been run.

| File | What |
|---|---|
| src/main.rs | GTK application, taskbar, Start surface, `--toggle-start`, exit codes |
| src/geometry.rs | edges, Start size, ready-line rectangles (unit tests) |
| src/settings.rs | `~/.config/wcos/shell.conf` parsing, per-key fallback (unit tests) |
| src/windows.rs | window-list state (unit tests) |
| src/text.rs | untrusted titles and app IDs as bounded plain text (unit tests) |
| src/ready.rs | `WCOS-SHELL-READY`, `-START-OPEN` and `-CLOSE-ITEM` lines (unit tests) |
| src/theme.rs | the three themes' colours and the one style sheet, with contrast tests |
| src/start.rs | Start's search box and app list, desktop entries, opening apps |
| src/apps.rs | search order and compatibility notes (unit tests) |
| src/compat.rs | reads Compat's `compat_center.json`, format 1 (unit tests) |
| src/json.rs | Security's strict JSON reader, an exact copy checked by a test |
| src/toplevels.rs | zwlr_foreign_toplevel_manager_v1 on GTK's Wayland connection |
| tests/test_ready_format.py | ready-line format matches testing/smoke/desktop_screenshot.py; no unsafe |
| tests/live_shell_test.py | live headless labwc checks, exit 77 if something is missing |

## Behaviour

- Taskbar on any edge: `taskbar = bottom|top|left|right` in the settings file, or
  `WCOS_SHELL_EDGE`. Exclusive zone 52 px, 64 px on the left or right edge (mockup tokens).
- Start button, one button per open window with its title, real clock (HH:MM, date as tooltip).
  `WCOS_SHELL_TIME` fixes the clock text for screenshots.
- Window buttons: click activates the window, or minimises it if it is the active one. A click on
  a minimised window restores and activates it.
- Right-click a window button, or press the Menu key or Shift+F10 on it, for a menu with "Close window". It
  asks the window to close; the app can still ask to save, or stay open. Once drawn, the menu prints
  `WCOS-SHELL-CLOSE-ITEM X Y W H`.
- Titles and app IDs are shown with `set_text`/`Label::new`, never markup. Control characters,
  bidi overrides and isolates are removed, whitespace is collapsed, length is bounded, and labels
  ellipsize, so a larger fallback font shortens rather than overflows (P13, not yet measured).
- If the compositor lacks the protocol, the taskbar runs without the window list.
- `--toggle-start` uses GApplication single-instance over the session bus. The running instance
  receives the command line (`HANDLES_COMMAND_LINE`) and toggles Start. If this process is the
  primary one, no shell was running: it prints "no running shell" and exits 1 without showing a
  taskbar. If the session bus is missing, instances cannot find each other, so `--toggle-start`
  reports no running shell even if one runs. The taskbar itself still starts.
- `theme = aurora`, `glass-silk` or `dusk-ridges` in `~/.config/wcos/shell.conf` sets the look of the
  taskbar, Start and the close menu. A missing or bad value means `aurora`. The running shell applies
  a change when the file is replaced, and prints `WCOS-SHELL-THEME <name>` once it is drawn, also at
  startup. It does not change the desktop background or window title bars yet. The taskbar's edge is
  still read only at start.
- Start lists the apps from XDG desktop entries by name. Typing searches names, generic names,
  keywords and program names on this computer only; Enter opens the highlighted app, Down moves into
  the list, Escape closes Start. Entries with `NoDisplay` or `Terminal` are left out, because there is
  no terminal yet. The list is read again on opening Start if an app was added or removed.
- Windows apps (started through `wcos-run`, or with `X-WCOS-App=<Compat id>` in the desktop entry)
  show Compat's label from `/usr/share/wcos/compat_center.json` (`WCOS_COMPAT_DATA` for tests). Only
  an exact id gets a tested label; any other Windows app says "Not tested yet". An app with known
  problems also shows the summary and the one alternative. An unusable file means "Compatibility
  information unavailable", never a guess.
- An entry whose Exec is `wcos-run EXE` (or `wcos-open start EXE`) is started with Compat's `wcos-open`
  (`WCOS_OPEN` for tests), which runs `wcos-run` and its scan. Its reports become notices by the taskbar,
  one at a time: the question before an app with known problems, the crash notice, a blocked file, and
  an app that couldn't be opened. A blocked file can only be dismissed. The alternative gets an Open
  button only if it is installed. See docs/compat/COMPATIBILITY_CENTER.md section 7.3.
- If a Windows app's window is still open 5 seconds after "Close window", `wcos-open` is asked whether
  the app answers (SIGUSR1). Unless it does, a notice offers "End app", which `wcos-open` carries out
  (SIGUSR2). Windows are matched by app ID and program name; with two matches nothing is offered. A
  `wcos-open` from before these signals would be stopped by them, so ship both from the same commit.
- Compatibility Center, opened from Start: every tested app and every installed Windows app, with
  label, tested version, summary and alternative, and Open for installed ones.
- Not in Start yet: settings and files in search, pinned apps, app icons, Install for the alternative.
- Exit: 1 if the compositor closes the display, or if the bar was never built; 2 for an unknown
  option; 0 for a normal end.

## Ready-line position

A layer-shell client is not told its global position. The bar is anchored to its edge and to both
ends of that edge, so it spans the edge and touches it. The rectangle is computed from the GDK
monitor geometry (logical origin and size), the widget allocation (drawn thickness) and the GDK
surface scale, which includes fractional scales. Each edge is rounded separately. The Start
rectangle is computed from its placement next to the bar the same way. Both lines are printed
from the `after-paint` signal, flushed.

## Dependencies

See Cargo.toml and Cargo.lock.

## Build notes

- `build.rs`: gtk4-layer-shell replaces some libwayland-client functions, so the dynamic loader must
  find libgtk4-layer-shell before libwayland-client. `build.rs` emits
  `cargo:rustc-link-lib=dylib=gtk4-layer-shell`, which puts that library ahead of the libraries our
  dependencies ask for. Extra linker arguments would not work, because cargo adds those last.
- If the taskbar cannot be attached to the screen edge (`is_layer_window()` is false after
  `init_layer_shell()`), the shell prints "the taskbar can't be fixed to the screen edge; stopping"
  and exits with code 1, rather than showing an ordinary window.
- `tests/live_shell_test.py` checks the load order first: it reads the `NEEDED` entries of the binary
  with `readelf -d` and requires libgtk4-layer-shell to come before libwayland-client and libgtk-4.
  If that check fails, it stops before the live checks.

## Licence notices

Third-party licence texts that the vendored crates do not ship, and the BSD-2-Clause notice in
futures-channel, are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Status, Dec 22, 2026

- Cargo.lock has 94 third-party crates. field-offset is pinned to 0.3.6 and wayland-protocols to
  0.32.12, because the newer versions need Rust newer than 1.85.1.
- Dependencies are vendored in vendor/. Ten crates the Linux build does not compile are stubs (see
  docs/LICENSE_ALLOWLIST.md). vendor/ is 58,068,720 bytes unpacked (55.4 MiB), within the 60 MiB limit approved by the
  Coordinator on Dec 22, 2026 for shell/native/vendor/ only.
- On Debian 13 with Rust 1.85.1, GTK 4.18.6 and gtk4-layer-shell 1.0.4, these pass offline from
  vendor/ with an empty CARGO_HOME: fmt, clippy with warnings as errors, 18 unit tests and the
  release build. tests/test_ready_format.py passes (6 tests).
- The project licence gate passes with the approved target-lexicon 0.13.5 exception in
  testing/rust/deny.toml.
- tests/live_shell_test.py passed three times in a row (50 checks each) on Dec 22, 10:30-10:35 ET,
  under headless labwc 0.8.3: maximised windows on all four edges, window buttons, the Windows key,
  Escape in the search box, restart after a crash, and 150% and 200% scale.
- Two failures from the 08:23 ET run are fixed. Escape did not close Start while the search box had
  focus. At 150% scale the ready line was printed before the bar's size settled; it now waits until
  two readings 150 ms apart agree. That cause is a best guess.
- The close menu, Start's app list, the themes, the notices and the Compatibility Center pass lint, unit tests and the release build. Their
  live checks (tests/live_shell_test.py, testing/smoke/shell_themes.py) have not run yet, and nobody
  has looked at the two new themes or the new dark Aurora on a screen.
- Not tested: a guest image or virtio-gpu, right-to-left text, P13 (missing or larger fonts), Wine
  or X11 windows, fullscreen windows, more than one screen, input-method text.
