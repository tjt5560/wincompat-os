<!-- SPDX-License-Identifier: MPL-2.0 -->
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

## Files: the file manager (`wcos-explorer`), first slice

A second program in the same crate, built by the same `cargo build`. It shares the shell's text
cleaning, themes and settings through the library target `src/lib.rs`, which compiles the same
source files. App ID `org.wcos.Explorer`. Installed later as `/usr/bin/wcos-explorer`; not in any
image yet.

| File | What |
|---|---|
| src/bin/wcos-explorer.rs | starts the GTK application; `wcos-explorer [FOLDER]` |
| src/explorer.rs | the Files window |
| src/fsops.rs | file operations, plain Rust, no GTK (unit tests) |
| src/address.rs | address bar: POSIX paths and Windows drive paths (unit tests) |
| ../session/applications/org.wcos.Explorer.desktop | desktop entry, name "Files"; the image owner installs it later |

### Window

- Back, Forward, Up, and an address bar. Enter in the address bar goes to what was typed.
- Places on the left: Home, Recycle Bin, the Windows drives set up in the Wine prefix (C: and any
  other letter in `dosdevices`), "This computer (/)", and drives mounted under `/media`, `/mnt` or
  `/run/media`.
- A virtual column view (GtkColumnView) with Name, Size and Modified. Activating a folder opens it.
  Hidden files (names starting with a dot) are hidden; Ctrl+H shows them.
- Other files open with the default app through GIO. `.exe`, `.msi`, `.bat`, `.cmd`, `.com` and `.lnk`
  files are only started with `/usr/bin/wcos-open start <file>` (`WCOS_OPEN` overrides the path for
  tests). The file manager does not read `wcos-open`'s JSON reports yet, so the shell's notices
  ("ask", blocked, crash) are not shown from here.
- Keys: Delete moves to the Recycle Bin, Shift+Delete deletes permanently after a confirmation,
  Ctrl+Z undo, F2 rename, Ctrl+Shift+N new folder, Ctrl+C / Ctrl+X / Ctrl+V copy, cut and paste,
  Alt+Left / Alt+Right / Alt+Up, Backspace up, Enter open, Menu key or right-click for the menu.
- Operations run on a worker thread with a progress bar and Stop. Name conflicts ask: Skip, Keep
  both, Replace, or Stop. Closing the window stops a running operation.
- In the Recycle Bin: Restore, Delete permanently, Empty Recycle Bin (both after a confirmation).
- The theme comes from `theme` in `~/.config/wcos/shell.conf`, read at start.
- File names are untrusted: shown with plain labels (`use_markup(false)`), cleaned like window
  titles. Non-UTF-8 names are shown lossy but opened, copied and moved by their real bytes.

### File operations (src/fsops.rs)

- Symbolic links are never followed when copying, moving, recycling or deleting a tree: a link is
  copied or removed as a link. Files are opened with `O_NOFOLLOW`.
- A folder is never copied or moved into itself or one of its own folders, checked by device and
  inode, so symbolic links and bind mounts in the path don't hide it.
- Nothing that exists is replaced unless Replace was chosen. A copy is written under a hidden
  temporary name (`.wcos-files-tmp-...`) and renamed into place at the end, so a failed or stopped
  copy leaves nothing under the final name. Replace renames the old item aside first and puts it
  back if the new one can't be placed. The source is never deleted by a copy.
- A move that can't be a rename (EXDEV, also between bind mounts) copies, compares the copy with
  the source, puts it in place, and only then deletes the source.
- Recycle Bin: the home trash of the freedesktop.org Trash specification
  (`$XDG_DATA_HOME/Trash`, otherwise `~/.local/share/Trash`), with `files/` and `info/*.trashinfo`,
  the info file created first with a unique name. Items on another file system are copied in,
  checked, then removed. Restore refuses if something is now at the original place. Trash folders
  on other file systems (`$topdir/.Trash-$uid`) are not used or shown yet.
- If moving to the Recycle Bin fails because the disk is full, the item stays where it was and the
  window offers "Delete permanently" separately; it happens only if chosen.
- Undo for copy, move, rename, recycle and new folder. It refuses if anything it would touch
  changed since (device, inode, size, modification time, and the contents of folders), and after a
  Replace, because what was replaced can't be brought back. Permanent delete can't be undone.
- A full disk (ENOSPC) gives "There isn't enough space on the disk".

### Address bar

- POSIX: `/path`, `~/path`, or relative to the folder shown. `..` above `/` stays at `/`.
- Windows: `C:\Users\me`, `c:/users/me`, `C:`. The drive folder is `<prefix>/dosdevices/<letter>:`
  if it exists, otherwise `<prefix>/drive_c` for C:. The prefix is `$WINEPREFIX` if set, otherwise
  `<home>/.wcos/prefix` (docs/compat/LAUNCHER.md: one prefix per account).
- For Windows paths, if a part has no exact match, a match that differs only in letter case is used
  (not if several match). POSIX paths are case-sensitive.
- `..` that would go above the top of a drive is refused with a message.
- Not decided yet: Wine registry drive mappings beyond `dosdevices`, and `C:folder` (relative to
  the current folder on C:) is treated as a relative POSIX path. Network paths (`\\server\share`)
  are refused.

### Status

- Compile, lint and unit tests only. The window has not been opened: no live check has run.
- Not in this slice: properties, open-with, drag and drop, file search, thumbnails, sorting by
  column, cut/copy through the system clipboard (copy and cut are remembered inside the window),
  and notices from `wcos-open`.
