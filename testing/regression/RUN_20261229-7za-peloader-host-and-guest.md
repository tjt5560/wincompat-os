# 7-Zip command line (7za) under the clean-room loader: host and guest evidence, 2026-12-29
<!-- SPDX-License-Identifier: MPL-2.0 -->

**Corpus evidence record, not a sign-off run.** It covers the pinned 7za running under `wcos-peload --run`
(the clean-room PE loader, no Wine) on the host and once inside a testing-only guest image. Times are
America/Toronto (EST). `testing/contracts/test_compat_corpus_7za_evidence_contract.py` checks every row
below against the journal commit it cites, so a result can't be listed here without a recorded run.

## Pins

- App: `7zip-7za-x64-26.06`, member SHA-256 `dd3757f31c97e33776f2590317d4fb12f2da075db3dbb1e3f94d0f2a01d84ffa` (from `compat/apps/corpus.toml`)
- Image SHA-256: `ece0c1fdfc06d22c539ffe7b8788dd801c03155bf74d626c61471abf2e8475ed` (testing-only desktop image, recorded in journal `bc64a862`)
- Host contract: `contracts.peloader-7za-archive-roundtrip` (`testing/contracts/test_peloader_7za_archive_roundtrip_contract.py`)
- Guest bundle: `compat/peloader/guest_7za_roundtrip/` (Compat `28459664`)

## Runs

| run | where | result | journal | journal says |
|---|---|---|---|---|
| host-clean-clone | host | PASS | `8c020f04` | `passed on a clean clone with the binary staged` |
| host-30x | host | 24/30 | `41614ff6` | `24 passed and 6 failed` |
| host-30x-after-fix | host | 30/30 | `17754aa0` | `30 passed and 0 failed` |
| guest-1x | guest | PASS | `e3f685fd` | `7ZA-ROUNDTRIP: RESULT GUEST PASS` |
| guest-2x-after-fix | guest | PASS | `2d312881` | `7ZA-ROUNDTRIP: RESULT GUEST PASS` |

## Verdict

- Host verdict: PASS
- Guest verdict: PASS
- Overall verdict: PASS

The host round trip was not stable before Compat's StackLimit fix (`52e2422e`). In 30 back-to-back runs, 6 failed,
always while reading a `.7z` back (`t` or `x`): a SIGSEGV, a `Data Error : #0`, or the loader stopping on an
invalid or freed MSVCRT allocation. Stress batches then showed it only with 7za's default threads (6 of 60 decode runs failed,
0 of 60 with `-mmt1`). The cause was the TEB `StackLimit` pointing at the install-time stack page, so 7za's stack
probe zeroed bytes in live frames. After the fix, the stress runner on a clean clone of `main` at `841b6a95`, using
the same reference archive (SHA-256 `0146a63a2207a164a9d643533948e94bc4b0c6b7fd974d153e461ef407cd1781`), passed
30 of 30 default-thread decodes and 30 of 30 default-thread encodes. The contract only allows host PASS because the
latest repeat run is a clean 30 of 30. The first guest boot ran before the fix. A second boot, on a newer testing-only image (SHA-256
`a193c05a96802114b4b0bae6960575ea86aee5db0cb875ced8f83385f9d48b55`, recorded in journal `2d312881`) with a clean clone of
`main` at `58127f78`, which includes the fix, also passed all 12 steps. Two guest boots are a smoke result, not a stability run.

Logs are git-ignored in `testing/evidence/20261229-7za-stress/`, `testing/evidence/20261229-7za-stress-after-fix/` and
`testing/evidence/20261229-7za-host-30x/` (the last one's `summary.txt` SHA-256
`6b67d224c295a6f27e7b3f45e703c812cdad9f0e21f0c1a82ca2bd65c6558216`). Kernel's guest serial and runner logs are
git-ignored under `kernel/systemd-image/work/7za-guest-run-20261229/`; the second guest run's logs are in
`testing/evidence/20261229-7za-guest-after-fix/`.
