# Test PC: DB Browser under emulation, second boot of each setting, 2026-12-22
<!-- SPDX-License-Identifier: MPL-2.0 -->

**Not a sign-off run.** Both boots gave the same result as the first ones. Times are America/Toronto (EST).

Same setup as [the first boots](RUN_20261222-minipc-corpus-kvm-23of24-and-tcg-avx2.md): root disk `ccb315dc`, overlay
`99f88718`, kernel `84c3120e`, QEMU 10.0.13, `accel=tcg`, 4 CPUs, 2 GB.

| `-cpu` | Time | Result | DB Browser (x86, Qt 5) | qView (x64, Qt 6) |
|---|---|---|---|---|
| `max` | 04:20 to 04:28 | 42 passed, 2 failed | FAIL, page fault reading `01E9FFF0` at `771A9E19` | PASS |
| `max,avx2=off` | 04:28 to 04:35 | 42 passed, 2 failed | PASS | FAIL, illegal instruction at `00006FFFF82758B0` |

- Each setting has now given the same result twice on this machine. The addresses match the shared box's runs too.
- With `max`, the crash is intermittent: the box's probe opened DB Browser 4 times out of 6
  ([record](RUN_20261222-box-tcg-db4s-cpu-models.md)). Two crashes in two boots here don't mean it always fails.
- The cause is still not proven. There is no backtrace.

Log SHA-256: `max` `2dbeaaf2e7afd13a1aec19c678bec3876cd3d6de5245273e209e7a562512b93e`, `avx2=off`
`08f8e3034fb13ed79d555b73aca62f5a04918907997514c42514e271cfd0a666`. Logs are git-ignored, in
`testing/evidence/20261222-minipc-tcg-db4s-repeat/`.
