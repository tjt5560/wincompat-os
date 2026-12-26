# Phase 2 sign-off record (signed off 2026-12-22)
<!-- SPDX-License-Identifier: MPL-2.0 -->

**Result:** all ten listed apps passed in all six runs, three on each machine, on the same image. All 24 corpus apps passed
on the test PC. On the box 23 of 24 did: DB Browser crashed in all three runs.
**Decision (Coordinator), 2026-12-22 08:24 ET: Phase 2 is signed off.** All five exit criteria are met as recorded below.
What was signed off is that this image runs the corpus apps under the conditions stated here, not that they ship in it.
DB Browser is "Unstable": it passes with hardware acceleration and crashed in 3 of 3 emulated runs. That stays an open
issue. Criterion 1 rests on the older test root disk and was not rerun on the box at the sign-off commit.

The criteria are copied in short form from [PHASES.md](PHASES.md), section "Phase 2", which stays the authority.
Drafted 2026-12-22 (America/Toronto). "Evidence today" is what existed before the sign-off run.

## What is being signed off

- Image: the rebuilt preview Wine image from commit `46f9ecf`, taken from the preview archive.
  SHA-256 of the image converted to raw: `12fe644e67ca9f6daf257298149ab603b5170136238a7179e1c4cb6afe8afb58`, the same as
  the source image named in the archive's manifest. Commit under test on the test PC: `e226f1b`.
- The claim is **"this image runs the 24 corpus apps"**, not "these apps ship in it". Of the corpus, the image contains
  only `7zr.exe`. The sign-off test attaches the other apps on a separate disk, and borrows the X server, the window
  tools and the `openssl` command from the older test root disk. Nothing in the image is replaced.
- FLAC joined the corpus after `46f9ecf`. It is on the attached disk like the others.

## Exit criteria

| # | Criterion | Evidence today | Still missing |
|---|---|---|---|
| 1 | `boot.qemu.wine-7zip` at 23 passed, 0 failed or better; no skip among psftp and WinSCP | Met on the older test root disk `ccb315dc`: 25/0 in 3 of 3 runs on both machines (2026-12-17), and 25/0 again in the 2026-12-21 KVM baseline | A pass in the sign-off suite run. This test never boots the preview image |
| 2 | 5 to 10 apps green in 3 consecutive runs, same image, on the box and on the test PC | None on the preview image. The runs on `ccb315dc` (15 apps, 3 of 3 on both machines, 2026-12-17) used an older disk and don't count | Three corpus runs in a row on each machine, judged on the list below |
| 3 | A 32-bit GUI app (WinSCP) and a 32-bit console app pass in the guest | Met on `ccb315dc`: WinSCP and `7zr.exe`, both machines | The same two in the corpus sign-off test |
| 4 | The compatibility page lists every corpus app with its latest status, and a test fails if it is stale | `compat.compat-center` passes; the page lists 24 of 24 | See "Open gap" |
| 5 | `compat.corpus` and `compat.launcher-unit` pass in `make smoke` | Both passed in a full fast run on the box, 50 passed, 0 failed (`20261221-224152-box-b9b8`, tree not clean) | A full fast run on a clean tree at the sign-off commit |

`trend_report.py --phase2-check` read 10 of 10 PASS earlier on 2026-12-22, using only runs on the older test root disk.
It now also has one row per machine for the corpus sign-off runs, which fails unless the latest three used the image
pinned in `testing/smoke/corpus/signoff-image.txt`. Both rows now pass. The check as a whole still reads FAIL, on one row: it wants
0 failures in the latest fast run, which is stricter than criterion 5. See the box results below.

## Run plan (Coordinator's ruling, 2026-12-22)

- **Test PC (KVM):** the full non-root suite once, then three corpus runs in a row on the rebuilt image.
- **Box (emulation):** three corpus runs in a row on the same image. Default CPU setting, unless Compat's crash
  runs point to a better one. The CPU setting used goes in this record.
- **Judged with:** `corpus_signoff.py --criterion2`, once per machine. It fails if a run in between is left out.

### Apps that count for criterion 2

Fixed on 2026-12-22, before any run on the rebuilt image, and not changed afterwards. All ten must pass in all six runs.
The list the test reads is `testing/smoke/corpus/criterion2.txt`.

| App | Type |
|---|---|
| 7-Zip, installed from its 64-bit installer | installer |
| 7-Zip `7zr.exe` | 32-bit console |
| Notepad++ x64 | window |
| PuTTY | window |
| WinSCP | 32-bit window |
| SumatraPDF | window |
| KeePassXC | window |
| WinDirStat | window |
| curl | console |
| SQLite shell | console |

How they were chosen: well-known apps, a mix of window and console, and the two 32-bit apps criterion 3 needs. We
already knew that DB Browser crashes under emulation, and that qView crashes there with AVX2 off, and neither is on the
list. All 24 apps are still run and reported every time. A run where DB Browser fails is recorded as a failed corpus
run, even if the ten listed apps pass.

## Open gap

- **Closed 2026-12-22 by `aecbeab`.** The page now has a column per machine with the sign-off results, DB Browser is
  "Unstable", and the test fails if an app that failed a listed image run still shows as "Works". The "latest verified
  guest check" text for the other apps still cites older runs, and the page says so. The original gap was:
- **"Latest status".** The page's rows cite older runs on `ccb315dc`. It lists DB Browser as "Works", with the
  emulation crash under "Open issues". The rows need updating from the sign-off run.

## Known limits, whatever the result

- The apps are checked by short scripts, not by daily use.
- KVM results do not cover the DB Browser crash under emulation.
- "Graceful alternatives" is a Phase 2 deliverable that PHASES.md records as design only. It is not an exit criterion.

## Sign-off run

**Test PC (KVM, `-cpu max`): done.** Details in
[the run record](../../testing/regression/RUN_20261222-minipc-kvm-signoff-24of24.md).

- Three runs in a row, plus one inside the suite, on image `12fe644e`: all ten listed apps and all 24 corpus apps passed
  in every run. `--criterion2`: PASS. This covers WinSCP and `7zr.exe` for criterion 3.
- Criterion 1: `boot.qemu.wine-7zip` read 25 passed, 0 failed, no skip.
- Full suite at `e226f1b`: 72 passed, 3 failed, 0 skipped. One failure was font files on that machine, now confirmed. One
  is a commit without a test. One is open: the Rust check fails on the iced prototype. None involves the image.

**Box (emulation, default `-cpu max`): done.** Details in
[the run record](../../testing/regression/RUN_20261222-box-tcg-signoff-23of24.md).

- Three runs in a row on image `12fe644e`: `20261222-061845-904334`, `20261222-063059-930259` and `20261222-064303-941283`.
  All ten listed apps passed in every run, including WinSCP and `7zr.exe` for criterion 3. `--criterion2`: PASS.
- Each is recorded as a failed corpus run, 23 of 24, because DB Browser crashed with the same page fault every time.
- Criterion 5: in the clean fast run at `e226f1b` (`20261222-065556-box-95f6`), `compat.corpus` and `compat.launcher-unit`
  passed. The whole run had 48 passed, 1 failed, 3 skipped. The failure is `testing.change-gate.head~1`: that commit has
  no test and no `No-Test:` line. The Coordinator ruled before the run that criterion 5 is judged on those two tests only.

## Where each criterion stands

| # | State |
|---|---|
| 1 | Met on the test PC at the sign-off commit, on the older test root disk. Not rerun on the box |
| 2 | Met, with the list fixed beforehand |
| 3 | Met on both machines, on the preview image |
| 4 | Met. All 24 apps are listed with both machines' sign-off results (`aecbeab`), and the staleness test passes |
| 5 | Met, with one unrelated failure in the same run |
