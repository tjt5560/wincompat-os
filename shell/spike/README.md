# ADR-0003 toolkit spike
<!-- SPDX-License-Identifier: MPL-2.0 -->

Measured comparison of toolkits for native Wayland shell clients (taskbar and Start menu as
layer-shell surfaces). See [RUBRIC.md](RUBRIC.md) (fixed before measurement) and
[RESULTS.md](RESULTS.md).

| Path | What |
|---|---|
| gtk/ | GTK 4 + gtk4-layer-shell prototype (C) |
| qt/ | Qt 6/QML + layer-shell-qt prototype (C++/QML) |
| toplevels/ | window-list test client (C) and shared-connection proof, step 2; see [TOPLEVELS.md](TOPLEVELS.md) |
| harness/ | measurement harness and scoring (Python standard library) |
| tests/ | fast offline tests for the harness and scoring |
| results/ | raw JSON and screenshots (git-ignored) |

The iced prototype was removed on Dec 22, 2026, because it fails gate G4 and cannot be chosen. Its
code is in git history (for example at commit 1b53b8b) and its results stay in RESULTS.md.

## Build

    make -C shell/spike/gtk
    cmake -S shell/spike/qt -B shell/spike/qt/spike-build && cmake --build shell/spike/qt/spike-build
    make -C shell/spike/toplevels

Debian 13 packages: libgtk-4-dev libgtk4-layer-shell-dev qt6-declarative-dev
liblayershellqtinterface-dev layer-shell-qt qt6-wayland qml6-module-qtquick-controls
qml6-module-qtquick-layouts labwc grim wlr-randr wtype at-spi2-core python3-pyatspi dbus-daemon.

## Run

    python3 shell/spike/harness/spike_harness.py --candidates gtk,qt --startup-runs 20 --repeats 5
    python3 shell/spike/harness/spike_harness.py --candidates gtk,qt --edges   # gate G6 only
    python3 shell/spike/harness/spike_harness.py --score shell/spike/results/<run-id>

Environment knobs shared by all prototypes: WCOS_SPIKE_TIME=HH:MM, WCOS_SPIKE_OPEN=1,
WCOS_SPIKE_RTL=1, WCOS_SPIKE_SCROLL=1, WCOS_SPIKE_EDGE=bottom|top|left|right. Each prints SPIKE_READY <monotonic ns> after the
taskbar's first frame.

## Test

    python3 shell/spike/tests/test_spike_harness.py
    python3 shell/spike/tests/test_toplevels.py   # exit 77 = skipped, names what is missing

## ADR-0003 follow-up (Dec 22, 2026)

ADR-0003 was accepted with GTK 4. Step 1 was a Rust rewrite of the GTK 4 prototype, because Rust is
the systems language (ADR-0004). It passed its gates (see [RESULTS.md](RESULTS.md) section 12), and
its code was removed on Dec 22, 2026, when the real taskbar in [shell/native](../native/README.md)
passed its live check. It is in git history, for example at commit b43b3d0.

The harness counts rustc, cc, gcc, clang, cmake, ninja and cargo test/check/clippy as heavy jobs, so
a run during a build is non-final.

Step 2, listing other apps' windows, is in [TOPLEVELS.md](TOPLEVELS.md).
