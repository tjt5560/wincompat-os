# Box: Phase 2 sign-off runs, 2026-12-22
<!-- SPDX-License-Identifier: MPL-2.0 -->

**All ten listed apps passed in three corpus runs in a row on the rebuilt preview image. Each run still counts as a failed
corpus run, because DB Browser crashed every time.** The fast run had 1 failure, outside the image. This is the box's half;
the test PC's is [here](RUN_20261222-minipc-kvm-signoff-24of24.md). Times are America/Toronto (EST).

- Commit `e226f1b`, clean checkout before and after. Emulation (`tcg`), default CPU setting `-cpu max`.
- Image `wcos-systemd-wine.img` `12fe644e67ca9f6daf257298149ab603b5170136238a7179e1c4cb6afe8afb58`, the same as on the
  test PC. The image, the older test root disk and the kernel had the same hashes after the runs.

## Corpus runs

| Run | Ended | Listed apps | All apps | Checks |
|---|---|---|---|---|
| `20261222-061845-904334` | 06:30 | 10 of 10 | 23 of 24 | 42 passed, 2 failed |
| `20261222-063059-930259` | 06:43 | 10 of 10 | 23 of 24 | 42 passed, 2 failed |
| `20261222-064303-941283` | 06:55 | 10 of 10 | 23 of 24 | 42 passed, 2 failed |

`corpus_signoff.py --criterion2` over the three: `CORPUS-CRITERION2: PASS`.

**The failure is the same each time:** DB Browser's window never appears, and Wine reports a page fault on read access to
`01E8FFF0` at `792E9E19`. DB Browser isn't one of the ten listed apps. The list was fixed in `cf061bd`, before the first run.
It passed in all four runs on the test PC, which don't use emulation. AVX2 under emulation is the likely cause, not a proven
one. See [the CPU comparison](RUN_20261222-box-tcg-db4s-cpu-models.md).

## CI tests and fast run

- `make test-ci`: exit 0. 282 tests OK (7 skipped), then 12 OK and 12 OK.
- `make smoke`: `20261222-065556-box-95f6`, 48 passed, 1 failed, 3 skipped. `compat.corpus` and `compat.launcher-unit` passed.
- **Failed:** `testing.change-gate.head~1`. `e226f1b` changes `compat/apps/overlay-boot.sh` with no test in the same commit
  and no `No-Test:` line. This was known before the run, and it isn't about the image.
- **Skipped:** `testing.fuzz-tools.python`, `kernel.initramfs.no-stale-ko` and `kernel.baseline.report-check`. Each needs a
  git-ignored file or tool that a clean checkout doesn't have.
- `testing.rust-check` isn't part of the fast run, so it has no result here.

## Other work on the box during the runs

Reported by the teams. No corpus check timed out, so nothing was rerun because of it.

| When | What |
|---|---|
| about 06:18 to 06:26 | Security's low-priority tests, during the first boot |
| about 06:18 | Testing's short suite and licence checks |
| about 06:20 | `rustfmt` 1.8.0 and `clippy` 0.1.85 installed |
| about 06:27 | Shell's maximised-window check, a few seconds |
| about 06:28 | Compat's launcher tests, low priority, about 20 seconds |
| about 06:43 | Testing's licence checks, a few seconds, during the third boot |

## Limits

- The image contains only `7zr.exe`. The other apps, the X server and `openssl` came from attached disks.
- `boot.qemu.wine-7zip` was not run on the box here. Its sign-off pass is from the test PC.

Logs: git-ignored, in `testing/evidence/20261222-box-signoff/` and `testing/results/corpus-signoff/`.
