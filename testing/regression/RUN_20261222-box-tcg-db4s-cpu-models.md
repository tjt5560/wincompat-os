# DB Browser under emulation: three CPU settings on the box, 2026-12-22
<!-- SPDX-License-Identifier: MPL-2.0 -->

**Not a sign-off run.** It used the older test disk, not the rebuilt preview image. Times are America/Toronto (EST).

- **Setup:** `compat/apps/overlay-boot.sh`, QEMU 10.0.13, `accel=tcg`, 4 CPUs, 2 GB, non-root `wcos-app`, Wine 10.0 (Debian 10.0~repack-6)
- **Root disk:** `ccb315dcb23dc71553a4b99e0cdc7d91076f0cd8f6a10a94402eaec030bb5493`
- **App overlay (first two runs):** `99f88718c4b7909528f02943356649d5b9cfe9461303dde3f0eca8b8c6370a61`
- **Probe overlay (third run):** `150a1aabac6d1cb2302a49171e186203e5c3e97701fe2074337381ff55663f78`

| `-cpu` | Time | Result | DB Browser (x86, Qt 5) | qView (x64, Qt 6) |
|---|---|---|---|---|
| `max,avx2=off` | 03:17 to 03:26 | 42 passed, 2 failed | PASS | FAIL, illegal instruction at `00006FFFF82758B0` |
| `Westmere` | 03:26 to 04:22 | 44 passed, 0 failed (24 of 24 apps) | PASS | PASS |
| `max`, DB Browser opened six times | 04:22 to 04:27 | 4 opened, 2 crashed | page fault reading `01B9FFF8` at `771A9E19`, on launches 1 and 3 | not run |

- **CPU features seen by the guest:** AVX2 on 0 of 4 CPUs in the first two runs and 4 of 4 in the third. `Westmere` also
  has no avx, fma or f16c. `max,avx2=off` still lists avx, fma, f16c, bmi1, bmi2 and vaes.
- **The `Westmere` time is not a speed figure.** The box was paused from about 03:28 to 04:16.

## What this shows

- With `max`, the DB Browser crash is intermittent: 2 of 6 launches here, at the same code address as in the earlier runs.
- It did not appear in either run without AVX2. That is one run each, so it supports the diagnosis and does not prove it.
- **QEMU's AVX2 emulation is still only the likely cause.** Wine's debugger started on both crashes but wrote no backtrace.
- The cause of qView's failure with only AVX2 off is not known. It passed with `max` and with `Westmere`.
- `Westmere` is the only emulated setting tried so far in which every check passed. It has one full run.

## Evidence (git-ignored)

| Run | Folder under `testing/evidence/` | `console.log` SHA-256 |
|---|---|---|
| `max,avx2=off` | `20261222-031724-box-db4s-avx2off` | `7acd35c1eec4eceb3e9b701a11bb2336d38d7948596ae353f9d421b230c955c2` |
| `Westmere` | `20261222-031724-box-db4s-noavx` | `4305f3cb6cdf7bf8017d9e2cdd1ed90b713d3dfa5e9407fad465d6e837d74b19` |
| probe | `20261222-031724-box-db4s-probe` | `bedd89da8728cf5c70bb7a05798a31b7070c1d74490e83dbc4bde7e7c5a06c1e` |
