# Test PC: first corpus sign-off trial and DB Browser under emulation, 2026-12-22
<!-- SPDX-License-Identifier: MPL-2.0 -->

**Not a sign-off run.** Everything here used the Dec 19 images. Times are America/Toronto (EST).

## Corpus sign-off trial (KVM): FAIL, 23 of 24 apps

- `QEMU_ACCEL=kvm python3 testing/smoke/corpus_signoff.py`, 00:26 to 00:27, non-root, test files not yet committed.
- Image `wcos-systemd-wine.img`, `2334b266d23420f4f7fcc17137cd245003a5063a901872437745ec6ea180d5a1`.
- Guest checks: `summary 43 passed, 1 failed (failed: age-encrypt-decrypt-verify)`. DB Browser and qView passed.
- Cause: a gap in the test, not in age or Wine. The check makes a throwaway key with the `openssl` command, and the image
  has only the library (`libssl3t64`, no `openssl` package). The test now borrows `openssl` from the older test root disk.
  **The fixed test has not been booted yet.**

## Same app overlay under software emulation, one boot each

Root disk `ccb315dc…`, overlay `99f88718…`, QEMU 10.0.13, `accel=tcg`, 4 CPUs, 2 GB.

| `-cpu` | Result | DB Browser (x86, Qt 5) | qView (x64, Qt 6) |
|---|---|---|---|
| `max` | 42 passed, 2 failed | FAIL, page fault reading `01E9FFF0` at `771A9E19` | PASS |
| `max,avx2=off` | 42 passed, 2 failed | PASS | FAIL, illegal instruction at `00006FFFF82758B0` |

- The `max` crash has the same addresses as the shared box's runs, so it is not specific to that machine.
- DB Browser passing with AVX2 off supports the AVX2 diagnosis. It is one boot, with no backtrace.
- AVX2 off alone is not a usable workaround: it breaks qView, which passed with `max` and in three KVM boots. A likely
  reason is that `max` still offers other features that Qt 6 pairs with AVX2, but that is a guess and untested.
- Three `max` boots were planned. Only one ran, because the machine was needed for the preview boot checks.

Log SHA-256: `max` `e4953f195248e5bf0715f884dd28d94c1a45819d111ca395d51325e332a94b60`, `avx2=off`
`a0a73416cd2a399b13c0eee4e3f2090fe023bba555c80810a335492bb3e6480c`. Logs are kept in the test PC's job folder.

## The three skips from the baseline

- `testing.fuzz-tools.python`: PASS (`20261222-002514-minipc-kvm-ce93`).
- `kernel.baseline.report-check`: PASS with the measurement files copied over (`20261222-002547-minipc-kvm-9862`).
- `shell.mockup.render`: now runs, but FAILS (`20261222-002501-minipc-kvm-b231`): 6 screenshots differ from their baselines,
  and the clock is wider than the taskbar on the left and right edges. The machine had only DejaVu fonts, and the baselines
  were made with Inter installed. Fonts are the likely cause; not confirmed, since the font install did not go through.
