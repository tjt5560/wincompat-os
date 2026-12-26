# Phase 3 sign-off record — SIGNED OFF (Coordinator, 2026-12-23)
<!-- SPDX-License-Identifier: MPL-2.0 -->

**Status:** **SIGNED OFF (Coordinator, 2026-12-23, America/Toronto) — all 5/5 Phase 3 exit criteria PASS.** All five Phase 3 exit criteria passed
on the desktop testing image (`9ed1cf67c336fc5d…`, `wcos-shell-69e55d0`, built from `943de6c` / tested at commit
`b708e0d`) on the test PC under hardware virtualisation (`QEMU_ACCEL=kvm`), verified by
`testing/smoke/phase3_signoff_check.py` (`PHASE3-SIGNOFF: PASS (5/5 exits)`). Box-side software-emulation numbers from
the prior `871bd048…` run are kept below for comparison only.

The criteria are copied in short form from [PHASES.md](PHASES.md), section "Phase 3", which stays the authority.

## What is being signed off

- **Sign-off image:** testing-only desktop image (`WCOS-TEST-ONLY`, DN-0002) built from commit `943de6c`
  (`wcos-shell-69e55d0`, `wcos-explorer-ca3ad05`, `/usr/lib/wcos/gpu_tiers.py`, `/usr/lib/wcos/desktop_metadata.py`,
  `wcos-open`, `wcos-hung.exe`, `wcos-open-gate` staged disabled, `wcos-desktop-session` restart-loop fix, and
  `/etc/hosts` `127.0.1.1 wcos`).
  - **Final sign-off image SHA-256:** `9ed1cf67c336fc5d620a3bf54632d82395f13183a4886dc84d1c7756efc2fe90`
  - **Prior box-only comparison image SHA-256:** `871bd0481e3146041f3d9a8537b63b0afce025f691e3842e70a556c47ff4fceb`
    (built from `629b234`, `wcos-shell-fed4c8c`)
- **What this image contains (and does not):** the desktop image is testing-only (`WCOS-TEST-ONLY`), excludes `grim`,
  and does not ship Notepad++ or its Start entry (the test injects both for Exit 2).

## Exit criteria

| # | Criterion | Sign-off evidence (`9ed1cf67c336fc5d…`, test PC `QEMU kvm`) | Status |
|---|---|---|---|
| 1 | Boots straight to the desktop with taskbar and Start menu (screenshot) | **PASS** — `desktop_screenshot.py` via `desktop_reference.sh` (`picture exit=0`, `DESKTOP-SCREENSHOT: PASS`; desktop + Start screenshots captured in `testing/results/desktop-reference/20261223-165531-b708e0d/`). Also passed on box TCG (`871bd048…`, 47 s) | **PASS** |
| 2 | Notepad++ opens from Start, is moved, minimised, restored, and closed from the taskbar in a scripted guest run | **PASS** — `desktop_window.py` via `desktop_reference.sh` (`window exit=0`, `DESKTOP-WINDOW: PASS`; desktop, start, menu, open, moved, minimised, restored, closed screenshots captured). Also passed on box TCG (`871bd048…`, 99 s) | **PASS** |
| 3 | Switching among all three original themes (Aurora, Glass Silk, Dusk Ridges) works without restarting the shell (screenshot) | **PASS** — `shell_live.py --reference` via `desktop_reference.sh` (`themes-scroll-1/2/3`: 3/3 `SHELL-LIVE-THEMES: PASS`, live switching `aurora -> glass-silk -> dusk-ridges -> aurora` + fresh boots). Also passed on box TCG (`871bd048…`, 144 s) | **PASS** |
| 4 | Scrolling at or near 60 fps on the reference session (frame timing recorded) | **PASS (3/3 consecutive KVM reference runs)** — `desktop_reference.sh` on the test PC (`QEMU kvm`, `-vga none -device virtio-gpu-pci`, software graphics): Run 1 `frames 894, fps 75.0, median_ms 13.33, p95_ms 13.34, over_33ms 0, longest_ms 13.34`; Run 2 `frames 895, fps 75.0, median_ms 13.33, p95_ms 13.34, over_33ms 0, longest_ms 13.34`; Run 3 `frames 894, fps 75.0, median_ms 13.33, p95_ms 13.34, over_33ms 0, longest_ms 13.34` (all 3 `SHELL-LIVE-SCROLL: PASS`, exceeding `>= 57 fps`, `p95 <= 20 ms`, `longest <= 100 ms`). Box TCG comparison (`871bd048…`, not proof): `31.3 fps`, `p95_ms 40.0`, `longest_ms 106.67` | **PASS** |
| 5 | No ads (P11) and no network requests from the shell or whole system while update checks are off (P12) | **PASS** — `network_quiet.py` on `9ed1cf67c336fc5d…` (`QEMU kvm`, `NETWORK-QUIET: PASS`: `early: 0`, `off: 0`, `default: 0`, `manual: 0`, `end: 0` packets; controls verified: `control-name: 4` DNS packets for `updates.wcos-test.invalid` at `198.18.0.53`, `control-address: 1` TCP packet to `10.0.2.2:4443`). Static `shell_quiet.py --scan-only` and box TCG `network_quiet.py` (`871bd048…`) also PASS | **PASS** |

## Sign-off run

### Test PC (KVM reference machine, `QEMU kvm`, `-vga none -device virtio-gpu-pci`, software graphics)

- Image SHA-256: `9ed1cf67c336fc5d620a3bf54632d82395f13183a4886dc84d1c7756efc2fe90` (built from `943de6c`, `wcos-shell-69e55d0`)
- Commit under test: `3274c7264bf3e2d090bdf7e303e3360c192956b3` (clean working tree, 0 changed files)
- Display setup & graphics rendering: `-vga none -device virtio-gpu-pci (default)`, `QEMU kvm`, `software graphics`
- Archived artifacts on box: `testing/results/desktop-reference/20261223-165531-b708e0d/` (`results.tgz`, `machine.txt`, `summary.txt`, `picture.log`, `themes-scroll-{1,2,3}.log`, `window.log`, `network_quiet.log`)
- `desktop_reference.sh` summary:
  - `picture exit=0` (`DESKTOP-SCREENSHOT: PASS`)
  - `themes-scroll-1 exit=0`: `SHELL-LIVE-THEMES: PASS`, `SHELL-LIVE-SCROLL: PASS` (`frames 894, fps 75.0, median_ms 13.33, p95_ms 13.34, over_33ms 0, longest_ms 13.34`)
  - `themes-scroll-2 exit=0`: `SHELL-LIVE-THEMES: PASS`, `SHELL-LIVE-SCROLL: PASS` (`frames 895, fps 75.0, median_ms 13.33, p95_ms 13.34, over_33ms 0, longest_ms 13.34`)
  - `themes-scroll-3 exit=0`: `SHELL-LIVE-THEMES: PASS`, `SHELL-LIVE-SCROLL: PASS` (`frames 894, fps 75.0, median_ms 13.33, p95_ms 13.34, over_33ms 0, longest_ms 13.34`)
  - `window exit=0` (`DESKTOP-WINDOW: PASS`)
  - Verdict: `DESKTOP-REFERENCE: PASS`
- `network_quiet.py` (`QEMU_ACCEL=kvm` on `9ed1cf67c336fc5d…`): `NETWORK-QUIET: PASS` (`0` packets in `early`/`off`/`default`/`manual`/`end`; `control-name: 4`, `control-address: 1`)
- `python3 testing/smoke/phase3_signoff_check.py --ref-dir testing/results/desktop-reference/20261223-165531-b708e0d`:
  - `exit1: PASS — DESKTOP-SCREENSHOT: PASS`
  - `exit2: PASS — DESKTOP-WINDOW: PASS`
  - `exit3: PASS — all runs SHELL-LIVE-THEMES: PASS`
  - `exit4: PASS — 3/3 KVM reference runs passed`
  - `exit5: PASS — NETWORK-QUIET: PASS (0 quiet packets, controls verified)`
  - **`PHASE3-SIGNOFF: PASS (5/5 exits)`**

### Box (emulation comparison only, `QEMU tcg`, `-vga none -device virtio-gpu-pci`, software graphics)

- Image SHA-256: `871bd0481e3146041f3d9a8537b63b0afce025f691e3842e70a556c47ff4fceb` (built from `629b234`)
- Runner commits: Exits 1, 2, 5 on `629b234` (2026-12-23, 1:29–1:35 PM ET); Exit 3 + Exit 4 comparison on `1557541` (2026-12-23, 2:19–2:22 PM ET)
- `desktop_screenshot.py`: **PASS** (`47 s`)
- `desktop_window.py`: **PASS** (`99 s`)
- `shell_live.py`: **`SHELL-LIVE-THEMES: PASS`** (`144 s`); scroll recorded for comparison only (`frames 376`, `fps 31.3`, `median_ms 26.67`, `p95_ms 40.0`, `over_33ms 130`, `longest_ms 106.67`)
- `network_quiet.py`: **PASS** (`152 s`; `0` quiet packets; `control-name: 4`, `control-address: 1`)
- Fast smoke suite at `b708e0d` (`testing/results/20261223-152323-box-b601`): **94 passed, 0 failed, 0 skipped**

## Known limits, whatever the result

- The desktop image used for Phase 3 sign-off is testing-only (`WCOS-TEST-ONLY`, DN-0002) and does not ship Notepad++.
- Box scroll numbers are recorded for comparison only and never pass or fail Exit 4.
- GTK licence review remains an open gate before any public release, separate from Phase 3 exit criteria.

## Where each criterion stands

| # | State |
|---|---|
| 1 | **PASS** — `9ed1cf67c336fc5d…` (test PC KVM) and `871bd048…` (box TCG) |
| 2 | **PASS** — `9ed1cf67c336fc5d…` (test PC KVM) and `871bd048…` (box TCG) |
| 3 | **PASS** — `9ed1cf67c336fc5d…` (test PC KVM, 3/3 runs) and `871bd048…` (box TCG) |
| 4 | **PASS** — `9ed1cf67c336fc5d…` (test PC KVM, 3/3 consecutive runs at `75.0 fps`, `p95_ms 13.34`, `longest_ms 13.34`, `over_33ms 0`, software graphics) |
| 5 | **PASS** — `9ed1cf67c336fc5d…` (test PC KVM) and `871bd048…` (box TCG) |
