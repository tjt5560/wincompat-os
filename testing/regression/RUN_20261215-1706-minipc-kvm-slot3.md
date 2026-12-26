# KVM slot3 repeats on the test mini PC, 2026-12-15 (Phase 1 exit 1)
<!-- SPDX-License-Identifier: MPL-2.0 -->

Tracked summary of the three KVM runs of `boot.qemu.slot3-security.kvm` (entry added in `81490c4`), run by Kernel on the test mini PC (WSL Debian, runner label `minipc-kvm`, QEMU accel `kvm`, `-machine q35,accel=kvm -cpu max -smp 4 -m 2G`). Full results are git-ignored, archived on the shared box in `testing/evidence/20261215-minipc-kvm-slot3/` (manifest `testing/evidence/20261215-minipc-kvm-slot3.sha256`, sha256 `7c8ea0d836348a0c01349e3325f0c38ac19bd5fa14e7a8e5abf0e0ee13426baa`). Values below were read from each run's `summary.json` and log. Times are America/Toronto.

- Image: `kernel/systemd-image/work/wcos-systemd.img` sha256 `574684c1cfe87c23673c32cc9e797c2c79fc2daa3bbe7123b170ba36b4855027`, unchanged before and after (checked by Kernel).
- Suite: `testing/smoke/suite.toml` sha256 `719a591ab61c571cda82b19463ff912e3467ce8af14e59253320b1984014b4ec`, identical to the suite at `81490c4`. The runs used a `git archive` tree, so `summary.json` has no git hash.
- Security limits (`5f65655`): broker-restart must finish within 2000 ms under KVM (8000 ms under TCG).

| run id | status | seconds | broker-restart | summary |
|---|---|---|---|---|
| `20261215-170649-minipc-kvm-0222` | pass | 25.75 | `restart_ms=932 limit_ms=2000 nrestarts=1 answer=clean virt=kvm` | 13 passed, 0 failed |
| `20261215-170724-minipc-kvm-b8b1` | pass | 25.65 | `restart_ms=936 limit_ms=2000 nrestarts=1 answer=clean virt=kvm` | 13 passed, 0 failed |
| `20261215-170855-minipc-kvm-4599` | pass | 25.77 | `restart_ms=928 limit_ms=2000 nrestarts=1 answer=clean virt=kvm` | 13 passed, 0 failed |

Result: 3 of 3 PASS. For comparison, the TCG run on the box (`ff3a8a5`, `20261215-105931-box-1b73`) took 87.42 s with `restart_ms=3870 limit_ms=8000`.

Note: a first attempt at run 3 was cut off by a tooling abort before any verdict (no result produced) and was rerun once; it is not counted as a failure or a flake.
