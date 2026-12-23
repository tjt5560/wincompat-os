# Phase 3 sign-off record (DRAFT — box Exits 1, 2, 3, 5 PASS; awaiting test PC Exit 4 run)

**Status:** Updated 2026-12-23 (America/Toronto). Not signed off yet. All four box-side Phase 3 checks passed on the
rebuilt desktop testing image (`08096544…`) under software emulation on the box (Exits 1, 2, 3, and 5 PASS; Exit 4
box scroll numbers recorded for comparison only). Exit 4 (`desktop_reference.sh`, 60 fps reference run under
`QEMU_ACCEL=kvm`) remains queued for the test PC.

The criteria are copied in short form from [PHASES.md](PHASES.md), section "Phase 3", which stays the authority.

## What is being signed off

- **Image (provisional, pre-sign-off):** testing-only desktop image (`WCOS-TEST-ONLY`, DN-0002) built from commit
  `d06ff24` (`wcos-shell-071bc49`, `wcos-explorer-ca3ad05`, `/usr/lib/wcos/desktop_metadata.py`, `wcos-open`,
  `wcos-hung.exe`, `wcos-open-gate` staged disabled, `wcos-desktop-session` restart-loop fix, and `/etc/hosts`
  `127.0.1.1 wcos`).
  - SHA-256: `080965445bc14ff909df918f1d588b00f9bcc3ae470e54ca589be77dd00cbab6`
  - **Final sign-off image SHA-256:** _TBD — fill in once the test PC KVM reference run (`desktop_reference.sh`)
    completes on the final Phase 3 sign-off image._
- **What this image contains (and does not):** the desktop image is testing-only (`WCOS-TEST-ONLY`), excludes `grim`,
  and does not ship Notepad++ or its Start entry (the test injects both for Exit 2).

## Exit criteria

| # | Criterion | Evidence today (on `08096544…`, box TCG) | Still missing for sign-off |
|---|---|---|---|
| 1 | Boots straight to the desktop with taskbar and Start menu (screenshot) | **PASS** — `desktop_screenshot.py` (44 s, `testing/results/desktop-screenshot/20261223-101912-2528278`): `DESKTOP-SCREENSHOT: PASS` (desktop + Start screenshots captured). Previously passed on `37d3e07e…` and `a6b41156…` | Included in `desktop_reference.sh` on the test PC against the final sign-off image |
| 2 | Notepad++ opens from Start, is moved, minimised, restored, and closed from the taskbar in a scripted guest run | **PASS** — `desktop_window.py` (92 s, `testing/results/desktop-window/20261223-101956-2531850`): `DESKTOP-WINDOW: PASS` (desktop, start, menu, open, moved, minimised, restored, closed screenshots captured). Previously passed on `a6b41156…` | Included in `desktop_reference.sh` on the test PC against the final sign-off image |
| 3 | Switching among all three original themes (Aurora, Glass Silk, Dusk Ridges) works without restarting the shell (screenshot) | **PASS** — `shell_live.py` (136 s, `testing/results/shell-live/20261223-102128-2539522`): `SHELL-LIVE-THEMES: PASS` (live switching `aurora -> glass-silk -> dusk-ridges -> aurora`, `fresh-glass-silk`, `fresh-dusk-ridges`, and all 6 screenshots passed) | Included in `desktop_reference.sh` on the test PC against the final sign-off image |
| 4 | Scrolling at or near 60 fps on the reference session (frame timing recorded) | **Box recorded only (not proof):** `frames 384`, `fps 32.1`, `median_ms 26.67`, `p95_ms 40.0`, `over_33ms 130`, `longest_ms 66.67` (`QEMU tcg`, `-vga none -device virtio-gpu-pci`, software graphics). `SHELL-LIVE-SCROLL: RECORDED, not proof of 60 fps: this isn't the reference machine`. Box numbers cannot pass or fail Exit 4 | Run `desktop_reference.sh` (`shell_live.py --reference`, 3 consecutive runs, `QEMU_ACCEL=kvm`) on the test PC on the final sign-off image; record display setup and hardware vs software graphics (`>= 57 fps`, p95 `<= 20 ms`, max gap `<= 100 ms`) |
| 5 | No ads (P11) and no network requests from the shell or whole system while update checks are off (P12) | **PASS** — `network_quiet.py` (146 s, `testing/results/network-quiet/20261223-102344-2548687`): `NETWORK-QUIET: PASS` (`early: 0`, `off: 0`, `default: 0`, `manual: 0`, `end: 0` packets; controls verified: `control-name: 4` DNS packets for `updates.wcos-test.invalid` at `198.18.0.53`, `control-address: 1` TCP packet to `10.0.2.2:4443`). Static `shell_quiet.py --scan-only` and live seccomp `shell_quiet.py` also PASS | Rerun if the final sign-off image is rebuilt after `08096544…` |

## Run plan (Coordinator's ruling, 2026-12-22)

- **Box (emulation, `QEMU_ACCEL=tcg`):** run `desktop_screenshot.py`, `desktop_window.py`, `shell_live.py` (recording
  box scroll numbers), and `network_quiet.py` on the final sign-off desktop image, plus a clean fast-suite run
  (`make smoke`).
- **Test PC (KVM, `QEMU_ACCEL=kvm`, reference machine for Exit 4):** once the box checks pass, run
  `testing/smoke/desktop_reference.sh <image> <sha256> <out>` (covers Exits 1, 2, 3, and 3 consecutive `--reference`
  runs of Exit 4). Record display setup and whether graphics are hardware or software rendered.
- **Suite promotion:** `desktop_window.py`, `shell_live.py`, and `network_quiet.py` stay out of `testing/smoke/suite.toml`
  until each passes on the sign-off image.

## Sign-off run

### Box (emulation, `QEMU tcg`, `-vga none -device virtio-gpu-pci`, software graphics)

- Image SHA-256: `080965445bc14ff909df918f1d588b00f9bcc3ae470e54ca589be77dd00cbab6` (built from `d06ff24`)
- Commit under test (runner HEAD): `cabcfa0` (2026-12-23, 10:19–10:26 AM ET, 420 s total)
- `desktop_screenshot.py`: **PASS** (`44 s`, `testing/results/desktop-screenshot/20261223-101912-2528278`)
- `desktop_window.py`: **PASS** (`92 s`, `testing/results/desktop-window/20261223-101956-2531850`)
- `shell_live.py`: **`SHELL-LIVE-THEMES: PASS`** (`136 s`, `testing/results/shell-live/20261223-102128-2539522`); scroll recorded (`SHELL-LIVE-SCROLL: RECORDED, not proof of 60 fps: this isn't the reference machine`: `frames 384`, `fps 32.1`, `median_ms 26.67`, `p95_ms 40.0`, `over_33ms 130`, `longest_ms 66.67`)
- `network_quiet.py`: **PASS** (`146 s`, `testing/results/network-quiet/20261223-102344-2548687`; `0` packets in `early`/`off`/`default`/`manual`/`end`; controls fired: `control-name: 4`, `control-address: 1`)
- `make smoke` (fast suite): `81 passed, 0 failed, 0 skipped, 0 timed out` on `78a6cb4` (rerun on final sign-off commit)

### Test PC (KVM reference machine)

- Image SHA-256: _TBD — queued for test PC_
- Commit under test: _TBD_
- Display setup & graphics rendering (`hardware` vs `software`): _TBD_
- `desktop_reference.sh` summary (Exit 1, Exit 2, Exit 3, Exit 4 × 3 runs): _TBD — queued for test PC (`QEMU_ACCEL=kvm`)_

## Known limits, whatever the result

- The desktop image used for Phase 3 sign-off is testing-only (`WCOS-TEST-ONLY`, DN-0002) and does not ship Notepad++.
- Box scroll numbers are recorded for comparison only and never pass or fail Exit 4.
- GTK licence review remains an open gate before any public release, separate from Phase 3 exit criteria.

## Where each criterion stands

| # | State |
|---|---|
| 1 | **PASS** on `08096544…` (box); queued in `desktop_reference.sh` for final sign-off image |
| 2 | **PASS** on `08096544…` (box); queued in `desktop_reference.sh` for final sign-off image |
| 3 | **PASS** on `08096544…` (box); queued in `desktop_reference.sh` for final sign-off image |
| 4 | Open — box recorded (`32.1 fps`, software graphics); queued for test PC KVM reference run (`desktop_reference.sh`) |
| 5 | **PASS** on `08096544…` (box, 0 packets in all quiet phases, controls verified) |
