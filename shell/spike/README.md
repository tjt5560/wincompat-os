# ADR-0003 toolkit spike

Measured comparison of toolkits for native Wayland shell clients (taskbar and Start menu as
layer-shell surfaces). See [RUBRIC.md](RUBRIC.md) (fixed before measurement) and
[RESULTS.md](RESULTS.md).

| Path | What |
|---|---|
| gtk/ | GTK 4 + gtk4-layer-shell prototype (C) |
| qt/ | Qt 6/QML + layer-shell-qt prototype (C++/QML) |
| gtk-rs/ | Rust rewrite of the GTK 4 prototype (gtk4-rs), ADR-0003 follow-up step 1; builds and runs, see [RESULTS.md](RESULTS.md) section 12 |
| toplevels/ | window-list test client (C) and shared-connection proof, step 2; see [TOPLEVELS.md](TOPLEVELS.md) |
| harness/ | measurement harness and scoring (Python standard library) |
| tests/ | fast offline tests for the harness and scoring |
| results/ | raw JSON and screenshots (git-ignored) |

The iced prototype was removed on Dec 22, 2026, because it fails gate G4 and cannot be chosen. Its
code is in git history (for example at commit 1b53b8b) and its results stay in RESULTS.md.

## Build

    make -C shell/spike/gtk
    cmake -S shell/spike/qt -B shell/spike/qt/spike-build && cmake --build shell/spike/qt/spike-build
    cd shell/spike/gtk-rs && cargo build --release --locked --offline --target-dir gtk-rs-build
    make -C shell/spike/toplevels

Debian 13 packages: libgtk-4-dev libgtk4-layer-shell-dev qt6-declarative-dev
liblayershellqtinterface-dev layer-shell-qt qt6-wayland qml6-module-qtquick-controls
qml6-module-qtquick-layouts labwc grim wlr-randr wtype at-spi2-core python3-pyatspi dbus-daemon.

## Run

    python3 shell/spike/harness/spike_harness.py --candidates gtk,qt[,gtk-rs] --startup-runs 20 --repeats 5
    python3 shell/spike/harness/spike_harness.py --candidates gtk,qt --edges   # gate G6 only
    python3 shell/spike/harness/spike_harness.py --score shell/spike/results/<run-id>

Environment knobs shared by all prototypes: WCOS_SPIKE_TIME=HH:MM, WCOS_SPIKE_OPEN=1,
WCOS_SPIKE_RTL=1, WCOS_SPIKE_SCROLL=1, WCOS_SPIKE_EDGE=bottom|top|left|right. Each prints SPIKE_READY <monotonic ns> after the
taskbar's first frame.

## Test

    python3 shell/spike/tests/test_spike_harness.py
    python3 shell/spike/tests/test_toplevels.py   # exit 77 = skipped, names what is missing

## ADR-0003 follow-up (Dec 22, 2026)

ADR-0003 was accepted with GTK 4. Step 1 is a Rust rewrite of the GTK 4 prototype in gtk-rs/,
because Rust is the systems language (ADR-0004). It uses the same environment variables and
log lines as gtk/spike_gtk.c. It builds and
runs; what passed and what is still open is in [RESULTS.md](RESULTS.md) section 12.

- Crates, pinned exactly: gtk4 0.10.3 (feature v4_18) and gtk4-layer-shell 0.7.1. Newer ones
  (gtk4 0.11, gtk4-layer-shell 0.8 and later) need gtk4-rs 0.11, which needs Rust 1.92.
  field-offset is locked at 0.3.6, because 0.3.7 needs Rust 1.87.
- The bindings find the system libraries through pkg-config and link them dynamically unless
  SYSTEM_DEPS_*_LINK=static is set. Installed: libgtk-4-dev 4.18.6, libgtk4-layer-shell-dev 1.0.4,
  libglib2.0-dev, libcairo2-dev, libpango1.0-dev, libgdk-pixbuf-2.0-dev, libgraphene-1.0-dev, and
  the pkg-config files gtk4, gtk4-wayland, gtk4-layer-shell-0, glib-2.0, gio-2.0, cairo,
  pango, gdk-pixbuf-2.0 and graphene-1.0.
- Licence check: `python3 shell/spike/gtk-rs/licence_check.py` reads the resolved Linux graph
  (cargo metadata) and evaluates SPDX expressions by the allow-list rules. 70 packages. 69 are
  Allowed. target-lexicon 0.13.5 (`Apache-2.0 WITH LLVM-exception`, build-time only) is an approved
  exception for that crate and version only (docs/LICENSE_ALLOWLIST.md section 3). Any other version
  or crate still fails the check; `python3 shell/spike/tests/test_licence_check.py` tests that. The GTK libraries themselves are LGPL, covered by the
  existing coordinator OK for GTK 4.
- Unsafe policy (ADR-0004): the crate has `#![forbid(unsafe_code)]`. Time comes from GLib's
  `monotonic_time()` (CLOCK_MONOTONIC, microseconds), so no unsafe clock call is needed.
- The harness accepts `gtk-rs` as a candidate. It now also counts rustc, cc, gcc, clang, cmake,
  ninja and cargo test/check/clippy as heavy jobs, so a run during a build is non-final.
  Gates, weights and bands are unchanged.
- When the slot is the Shell team's:

      setsid nohup sh shell/spike/gtk-rs/run-checks.sh > shell/spike/results/gtk-rs-checks.log 2>&1 &

  It refuses to start (exit 2) if a build or another heavy job runs. It builds gtk and gtk-rs,
  checks the linked libraries, runs G6 and the final-quality measurements for both. Expected
  time: roughly 10-20 minutes, mostly the first Rust build plus about 4 minutes of
  measurements per candidate. First run: Dec 22, 05:10-05:22 ET (non-final).

Step 2, listing other apps' windows, is in [TOPLEVELS.md](TOPLEVELS.md).
