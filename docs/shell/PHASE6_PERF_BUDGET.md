<!-- SPDX-License-Identifier: MPL-2.0 -->
# Phase 6 Desktop Shell Performance & Resource Budget

Measured baseline and locked host-only regression budgets for the native GTK 4
desktop shell (`wcos-shell` at `4e127d6`, `wcos-explorer` at `635d0c1`) across
all six primary surfaces under headless `labwc` (`WLR_BACKENDS=headless`,
`WLR_RENDERER=pixman`, `GSK_RENDERER=cairo`, AT-SPI enabled).

## Cold-Start Latency (3-Run Range & Locked Budgets)

| Surface | Binary | Measured (3 runs) | Locked Budget |
| --- | --- | --- | --- |
| Taskbar (cold start) | `wcos-shell` | 661–862 ms | <= 2500 ms |
| Start menu | `wcos-shell` | 440–582 ms | <= 1500 ms |
| Settings (Personalization) | `wcos-shell` | 375–417 ms | <= 1500 ms |
| Compatibility Center | `wcos-shell` | 873–909 ms | <= 2000 ms |
| Security Status | `wcos-shell` | 338–343 ms | <= 1200 ms |
| Files (cold start) | `wcos-explorer` | 403–408 ms | <= 2000 ms |

## Steady-State Idle Memory & CPU (Post-All-Surfaces, 1.5 s Window)

| Process | Idle VmRSS (3 runs) | RSS Budget | Idle CPU (3 runs) | CPU Budget |
| --- | --- | --- | --- | --- |
| `wcos-shell` | 57.8–59.0 MiB | <= 96.0 MiB | 0.00% | <= 2.0% |
| `wcos-explorer` | 40.1–40.3 MiB | <= 80.0 MiB | 0.00% | <= 2.0% |

## Software-Rendering Note (`GSK_RENDERER=cairo`)

On non-GPU hosts and software-rendered VM sessions, GTK 4's default renderer
falls back to Mesa software LLVMpipe/lavapipe JIT, which raises steady-state
RSS to ~192–337 MiB for `wcos-shell` and ~177 MiB for `wcos-explorer`. Setting
`GSK_RENDERER=cairo` on software-rendered sessions avoids loading LLVMpipe and
keeps steady-state RSS at ~58–59 MiB (`wcos-shell`, ~29 MiB PSS) and ~40 MiB
(`wcos-explorer`, ~18 MiB PSS) with 0.00% idle CPU.

## Regression Gate

`shell/native/tests/test_perf_budget_live.py` enforces all latency, idle RSS,
and idle CPU budgets above, together with zero GTK/GLib warnings and zero
`AF_INET`/`AF_INET6` network syscalls, in ~7 seconds host-only (no QEMU).
