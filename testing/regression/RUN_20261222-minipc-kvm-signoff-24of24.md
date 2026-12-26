# Test PC: Phase 2 sign-off run, 2026-12-22
<!-- SPDX-License-Identifier: MPL-2.0 -->

**Three corpus runs in a row passed on the rebuilt preview image. The full suite around them had 3 failures.** This is the
test PC's half. The box's three runs are not done. Times are America/Toronto (EST).

- Commit `e226f1b`, clean checkout before and after. KVM, `-cpu max`, 4 CPUs, 2 GB, QEMU 10.0.13, non-root.
- Image `wcos-systemd-wine.img` `12fe644e67ca9f6daf257298149ab603b5170136238a7179e1c4cb6afe8afb58`, converted from the
  preview archive. All input hashes were the same after the runs.

## Corpus runs

| Run | Where | Listed apps | All apps |
|---|---|---|---|
| `20261222-032953-61438` | inside the full suite | 10 of 10 | 24 of 24 |
| `20261222-033248-68043` | first of three | 10 of 10 | 24 of 24 |
| `20261222-033358-68118` | second | 10 of 10 | 24 of 24 |
| `20261222-033506-68183` | third | 10 of 10 | 24 of 24 |

`corpus_signoff.py --criterion2` over all four: `CORPUS-CRITERION2: PASS`. DB Browser and qView passed in every run. The
list was fixed in `cf061bd`, before the first of these runs.

## Full suite: 72 passed, 3 failed, 0 skipped

Run `20261222-031958-minipc-kvm-1c80`, 03:19 to 03:32. `boot.qemu.wine-7zip` read `summary 25 passed, 0 failed` with no skip.
It boots the older test root disk `ccb315dc`, not the preview image.

| Failure | Cause | State |
|---|---|---|
| `shell.mockup.render` | Different font files. All 6 screenshots differed by 1.09% to 1.44% with Debian's `fonts-inter`, which has the same name as the baseline font | Confirmed: with the exact baseline files, 6 of 6 match (at most 0.010% changed) and 18 behaviour tests pass. The test now checks file hashes |
| `testing.change-gate.head~1` | `e226f1b` changes `compat/apps/overlay-boot.sh` with no test in the same commit and no `No-Test:` line | A fault in that commit, not in the image. Later commits don't clear it for `e226f1b` |
| `testing.rust-check` | The iced prototype under `shell/spike/` fails the Rust gate | Open, see below |

**Rust check.** The first run stopped because the prototype's packages weren't on the machine. With them downloaded it still
fails: formatting, clippy, and the licence check (packages not vendored or not in the allow-list, two of them under
BSL-1.0). The prototype isn't in any image. The Rust GTK prototype added later isn't vendored either, so it should fail the
same gate; that hasn't been run.

## Limits

- The two `abtest` images were older copies, from the 2026-12-21 baseline: `6bd3eef6...` and `dad8a001...`.
- The image contains only `7zr.exe`. The other apps, the X server and `openssl` came from attached disks.
- These runs say nothing about emulation, where DB Browser has crashed.

Logs: git-ignored, in `testing/evidence/20261222-minipc-kvm-signoff/` and `testing/results/corpus-signoff-minipc-kvm/`.
