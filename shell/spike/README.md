# ADR-0003 toolkit spike

Measured comparison of toolkits for native Wayland shell clients (taskbar and Start menu as
layer-shell surfaces). See [RUBRIC.md](RUBRIC.md) (fixed before measurement) and
[RESULTS.md](RESULTS.md).

| Path | What |
|---|---|
| gtk/ | GTK 4 + gtk4-layer-shell prototype (C) |
| qt/ | Qt 6/QML + layer-shell-qt prototype (C++/QML) |
| iced/ | iced 0.13 + iced_layershell 0.13.7 prototype (Rust) |
| harness/ | measurement harness and scoring (Python standard library) |
| tests/ | fast offline tests for the harness and scoring |
| results/ | raw JSON and screenshots (git-ignored) |

## Build

    make -C shell/spike/gtk
    cmake -S shell/spike/qt -B shell/spike/qt/spike-build && cmake --build shell/spike/qt/spike-build
    cd shell/spike/iced && cargo build --release --locked --offline --target-dir iced-build

Debian 13 packages: libgtk-4-dev libgtk4-layer-shell-dev qt6-declarative-dev
liblayershellqtinterface-dev layer-shell-qt qt6-wayland qml6-module-qtquick-controls
qml6-module-qtquick-layouts labwc grim wlr-randr wtype at-spi2-core python3-pyatspi dbus-daemon.

## Run

    python3 shell/spike/harness/spike_harness.py --candidates gtk,qt,iced --startup-runs 20 --repeats 5
    python3 shell/spike/harness/spike_harness.py --candidates gtk,qt,iced --edges   # gate G6 only
    python3 shell/spike/harness/spike_harness.py --score shell/spike/results/<run-id>

Environment knobs shared by all prototypes: WCOS_SPIKE_TIME=HH:MM, WCOS_SPIKE_OPEN=1,
WCOS_SPIKE_RTL=1, WCOS_SPIKE_SCROLL=1, WCOS_SPIKE_EDGE=bottom|top|left|right. Each prints SPIKE_READY <monotonic ns> after the
taskbar's first frame.

## Test

    python3 shell/spike/tests/test_spike_harness.py
