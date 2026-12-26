# Phase 6 Older-Hardware & Constrained-RAM Baseline and Tuning Report
<!-- SPDX-License-Identifier: MPL-2.0 -->

Date: 2026-12-23 (America/Toronto)
Kernel: `Linux 7.3.9-wcos` (QEMU `q35`, KVM acceleration, offline `-nic none`)
Wine layer: `wine-10.0` running as non-root `wcos-app` (`uid=1001`)
Parser / reproducer: `kernel/baseline/phase6_constrained_tuning.py`

## Scope and profiles tested

To validate WCOS on older x86-64 CPUs and tight memory budgets, two constrained
KVM profiles were benchmarked before and after tuning:

1. **Constrained 1 GiB profile:** `-cpu SandyBridge -smp 2 -m 1024M`
2. **Older-PC 4 GiB profile:** `-cpu SandyBridge -smp 2 -m 4096M`

Each run booted `bzImage-wcos` + `rootfs-wine.ext4` offline, initialized a
fresh Wine prefix, and executed four pinned Windows `.exe` apps from the
verified corpus (`7zip-7zr-26.06`, `sqlite-tools-3.55.0`, `jq-1.8.2`,
`ripgrep-16.0.0`) as non-root `wcos-app`.

## Tuning applied (`after` vs `before`)

| Layer | Before (default) | After (tuned) |
| --- | --- | --- |
| Kernel cmdline | Verbose serial console (`console=ttyS0`) | `quiet loglevel=3` |
| VM sysctl profile | Kernel defaults | `vm.swappiness=10`, `vm.vfs_cache_pressure=50`, `vm.dirty_ratio=10`, `vm.dirty_background_ratio=5` |
| Wine prefix init | Cold `wineboot -i` per fresh prefix | Pre-warmed template copy (`cp -a /usr/share/wcos/wine-prefix-template`) + persistent `wineserver -p30` |

## Measured KVM results (before vs after)

### 1. `SandyBridge`, 2 vCPU, `1024 MiB` RAM

| Metric | Before | After | Delta | Speedup |
| --- | ---: | ---: | ---: | ---: |
| Kernel boot to userspace (`uptime_s`) | `3.46 s` | `0.76 s` | `-78.0%` | `4.55x` |
| Wine prefix initialization | `10,308 ms` | `192 ms` | `-98.1%` | `53.69x` |
| Wine session total (prefix + 4 apps) | `10,781 ms` | `895 ms` | `-91.7%` | `12.05x` |
| End-to-end QEMU wall time | `23,386 ms` | `4,929 ms` | `-78.9%` | `4.74x` |
| RAM used at userspace entry (`after`) | — | `38,500 KiB` (`37.6 MiB`) | — | — |
| Available RAM after 4 Wine apps | `864,112 KiB` | `829,152 KiB` | `-4.0%` | — |

Per-app exit codes and timings (`1024 MiB`):
- `7zip-7zr-26.06`: `rc=0`, `283 ms` -> `425 ms`
- `sqlite-tools-3.55.0`: `rc=0`, `52 ms` -> `65 ms`
- `jq-1.8.2`: `rc=0`, `65 ms` -> `134 ms`
- `ripgrep-16.0.0`: `rc=0`, `73 ms` -> `79 ms`

### 2. `SandyBridge`, 2 vCPU, `4096 MiB` RAM

| Metric | Before | After | Delta | Speedup |
| --- | ---: | ---: | ---: | ---: |
| Kernel boot to userspace (`uptime_s`) | `3.90 s` | `0.77 s` | `-80.3%` | `5.06x` |
| Wine prefix initialization | `10,351 ms` | `139 ms` | `-98.7%` | `74.47x` |
| Wine session total (prefix + 4 apps) | `10,820 ms` | `800 ms` | `-92.6%` | `13.53x` |
| End-to-end QEMU wall time | `23,540 ms` | `3,980 ms` | `-83.1%` | `5.91x` |
| RAM used at userspace entry (`after`) | — | `76,320 KiB` (`74.5 MiB`) | — | — |
| Available RAM after 4 Wine apps | `3,770,688 KiB` | `3,817,788 KiB` | `+1.2%` | — |

Per-app exit codes and timings (`4096 MiB`):
- `7zip-7zr-26.06`: `rc=0`, `271 ms` -> `461 ms`
- `sqlite-tools-3.55.0`: `rc=0`, `62 ms` -> `66 ms`
- `jq-1.8.2`: `rc=0`, `63 ms` -> `62 ms`
- `ripgrep-16.0.0`: `rc=0`, `73 ms` -> `72 ms`

## Notes and honest caveats

- **Why the first app (`7zr.exe`) is ~140–190 ms slower in `after`:** In `before`,
  running `wineboot -i` for 10.3 s already faulted Wine's core DLLs into the
  guest page cache before `7zr.exe` launched. In `after`, the pre-warmed prefix
  copy completes in 139–192 ms, so `7zr.exe` pays the first-load DLL page-in
  cost; subsequent apps (`sqlite3.exe`, `jq.exe`, `rg.exe`) launch in 62–134 ms
  with `wineserver -p30` resident, and total Wine session time still drops by
  **91.7%–92.6%** (`12.05x–13.53x` faster).
- **Constrained-RAM headroom:** Even at `1024 MiB` total guest RAM on a 2-vCPU
  `SandyBridge` profile, Linux `7.3.9-wcos` enters userspace using `37.6 MiB`
  and finishes all four Wine apps with `810 MiB` (`829,152 KiB`) still
  available, with zero OOM kills and `rc=0` across all apps.
