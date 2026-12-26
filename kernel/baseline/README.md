# WCOS Hardware-Baseline Measurement
<!-- SPDX-License-Identifier: MPL-2.0 -->

Measures **boot time**, **idle RAM**, and **disk footprint** of a WCOS UEFI image against the
proposed minimum hardware target in `docs/roadmap/PHASES.md` (4 GiB RAM minimum / 8 GiB
recommended, 64 GiB storage, 64-bit x86 ~2012+).

## Quickstart

Live VM measurement (zero `sudo`, boots on a temporary overlay via `kernel/preview/run-wcos-vm.sh`):

```bash
python3 kernel/baseline/measure-hardware-baseline.py \
  --bundle kernel/preview/work/wcos-vm-preview-systemd-0.1.0-preview \
  --json-out kernel/baseline/work/baseline.json \
  --summary-out kernel/baseline/work/baseline.txt
```

Offline evaluation from an existing serial log + image:

```bash
python3 kernel/baseline/measure-hardware-baseline.py \
  --from-log kernel/preview/work/preview-boot.log \
  --disk-image kernel/preview/work/wcos-vm-preview-systemd-0.1.0-preview/wcos-systemd.qcow2 \
  --accel tcg \
  --json-out kernel/baseline/work/baseline.json
```

## Notes

- **TCG vs KVM boot time:** under TCG software emulation, boot time is recorded as `info`
  (informational) rather than gated against the 30 s KVM/bare-metal target.
- **Idle RAM:** uses guest `/proc/meminfo` (`WCOS-BASELINE: mem_total_kb=... mem_available_kb=...`)
  when emitted by the guest, and falls back to host QEMU RSS (`/proc/<pid>/status`) in live mode.
- **Outputs:** keep generated reports under git-ignored `kernel/baseline/work/`.
- **Unit test:** `python3 kernel/baseline/tests/test_hardware_baseline.py` (offline, < 1 s).

## Comparison Report

Compare multiple `wcos.hardware_baseline.v1` JSON runs (e.g. `systemd` vs `wine`, TCG vs KVM) into a
Markdown report with `PHASES.md` pass/fail gates and base-vs-Wine deltas:

```bash
python3 kernel/baseline/compare-baselines.py \
  kernel/baseline/work/baseline-box-guest-meminfo.json \
  kernel/baseline/work/baseline-box-wine-guest-meminfo.json \
  --out kernel/baseline/work/baseline-report.md
```

Use `--check <report.md>` to verify a checked-in report matches its JSON inputs without drift.
