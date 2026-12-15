# WCOS testing

Owner: TestBot. Spec: [M1_SPEC.md](M1_SPEC.md). Results are written to `testing/results/` (git-ignored).

| Piece | What |
|---|---|
| `smoke/suite.toml` | The smoke suite: one `[[test]]` per check (see the header of the file for fields) |
| `smoke/smoke.py` | Runner: runs tests, writes JUnit + JSON, supports `--list` |
| `ci_local.sh` | Local mirror of `.github/workflows/ci.yml` (no Docker/`act` on the reference box) |

## Smoke runner (`smoke/smoke.py`)

```sh
make smoke                                   # --tags fast
make smoke-all                               # --tags fast,slow (includes QEMU boots)
python3 testing/smoke/smoke.py --list        # what would run; nothing is executed
python3 testing/smoke/smoke.py --tags all --list
python3 testing/smoke/smoke.py --tags compat --only hello
python3 testing/smoke/smoke.py --suite other.toml --results-dir /tmp/results
python3 testing/smoke/smoke.py --runner minipc-whpx   # label the runner (or set WCOS_RUNNER)
```

- **Statuses:** `pass`, `fail`, `skip` (a `requires` tool is missing) and `timeout`. A timeout is
  its own status; its exit code is recorded as `124` (never null), it makes the process exit 1, and
  the test's whole process tree is killed (no orphaned QEMU). JUnit reports it as `<error type="timeout">`.
- **Tags:** `--tags a,b` selects tests having any of the tags; `--tags all` selects everything.
  `fast` runs on every change; `slow` (QEMU, kernel) on demand or nightly.
- **Run id:** `YYYYmmdd-HHMMSS-<runner>-<4 hex>`, created with an exclusive `mkdir`; concurrent runs never
  collide. `testing/results/latest` is switched atomically.
- **Output line format:** the counts are unchanged: `smoke: N passed, N failed, N skipped`; `, N timed out` is
  appended only when something timed out. Since schema 3 the line ends with `  [runner NAME, accel ACCEL]`
  after the results path.
- **Runner label (schema 3):** `--runner NAME`, else `$WCOS_RUNNER`, else `box` on Linux (the OS name
  elsewhere). Allowed: 1-40 chars of `[A-Za-z0-9._-]`, starting with a letter or digit; upper case is
  lower-cased; anything else is a usage error (exit 2) before any test runs. The label is part of the
  run directory name, so mini PC and shared-box runs are told apart by name, and is stored as
  `runner_label` plus a `machine` object:

  | `machine` key | Meaning |
  |---|---|
  | `runner` | the runner label (same as `runner_label`) |
  | `hostname`, `platform`, `os`, `os_release`, `arch` | host identity |
  | `cpu_model`, `cpus` | CPU model string (`/proc/cpuinfo`, or `PROCESSOR_IDENTIFIER` on Windows) and CPU count |
  | `qemu_accel`, `qemu_accel_source` | `$WCOS_QEMU_ACCEL` (e.g. `whpx`, `tcg`, `kvm`), else `tcg` on Linux / `unknown` elsewhere; source is `WCOS_QEMU_ACCEL` or `default` |

  JUnit `junit.xml` gets the same as `<property>` entries `runner_label`, `machine.hostname`,
  `machine.os`, `machine.platform`, `machine.cpu_model`, `machine.qemu_accel`. The final summary line
  gains `  [runner NAME, accel ACCEL]` after the results path. On the mini PC set e.g.
  `WCOS_RUNNER=minipc-whpx WCOS_QEMU_ACCEL=whpx` (or `minipc-tcg` / `tcg` for its fallback). The
  accelerator is whatever the caller declares; smoke.py does not detect it. Unit tests:
  `testing/ci/test_smoke_runner.py` (run by `make test-ci`).
- **`summary.json` (schema 3; schema 2 keys unchanged)** keeps the old keys (`run_id`, `tags`, `git`, `counts`, `results`);
  `counts` gains `timeout`. New fields, for reproducibility (M1 AC7):

| Field | Meaning |
|---|---|
| `git`, `git_full`, `branch` | short and full HEAD SHA |
| `dirty`, `dirty_file_count`, `dirty_files` | tree had uncommitted/untracked (non-ignored) paths (first 50 listed) |
| `dirty_diff_sha256` | hash of `git diff HEAD` (tracked changes only; untracked files are listed, not hashed) |
| `runner_host`, `runner_id`, `runner` | hostname; `$WCOS_RUNNER_ID` or `<host>-<8 hex of sha256(machine-id)>`; OS, Python, CPUs, KVM |
| `suite`, `suite_sha256` | suite file and its hash |
| `images` | sha256, size, resolved path and first user of each kernel/rootfs/initramfs image the *executed* tests reference (see below) |
| `started`, `finished` | ISO timestamps with offset |
| `rerun` | command line that repeats the run |

  **Which images are recorded:** paths under `kernel/boot/work/` that appear in an executed test's
  `cmd` and look like images (`bzImage*`, `vmlinuz*`, `*.ext4`, `*.img`, `*.qcow2`, `*.iso`,
  `initramfs*.cpio[.gz]`), plus `initramfs.cpio.gz` for tests that call `boot-test.sh`. A test that uses
  an image without naming it can list it: `images = ["kernel/boot/work/rootfs-x.ext4"]` (optional key;
  existing suites need no change). Hashes are taken after the tests ran and cached in
  `testing/results/.image-hash-cache.json` by (path, size, mtime), so large images are not rehashed.
  A skipped test contributes no image.

## Local CI mirror (`ci_local.sh`)

```sh
testing/ci_local.sh --job build-test          # CI job 1: fixtures, make test, compat smoke
testing/ci_local.sh --job boot                # prints SKIP: QEMU not allowed
testing/ci_local.sh --job boot --allow-qemu   # CI job 2, only if the guard below passes
testing/ci_local.sh --job all [--allow-qemu] [--rebuild-kernel]
```

| CI job (ci.yml) | Local steps |
|---|---|
| `build-test` | `make -B fixtures` → `make test` → `smoke.py --tags compat` (results copied to `smoke-results/`) |
| `boot` | with `--rebuild-kernel`: `kernel/boot/build-kernel.sh <VERSION>` in the worktree (slow; **not exercised so far**); otherwise reuse the main tree's `kernel/boot/work` (stand-in for the cache hit). Then `kernel/boot/boot-test.sh kernel/boot/work/bzImage-wcos` |

How it works:
- It tests **HEAD in a throw-away `git worktree`** under `testing/results/ci-local/<id>/worktree`, removed on exit.
  Uncommitted work in the main tree is not tested (the summary records how many paths were left out), so
  commit first to test a change. `--keep-worktree` keeps it for debugging.
- **Nothing is installed.** Missing tools make the job SKIP with the list of what is missing
  (`tools/install-deps.sh` installs them). No network is used except by `--rebuild-kernel`.
- **QEMU guard** (boot job): reports SKIP, never PASS, unless `--allow-qemu` is given **and** no
  `qemu-system*` process is running, no `build-kernel.sh`/kernel `make` is running, and no row of
  `docs/WORKBOARD.md` (other than TestBot's) mentions rebuild/kernel build. `--job all` also skips boot when
  `build-test` did not pass. The boot job writes into the main tree's `kernel/boot/work` (initramfs, boot
  logs), exactly like `make boot`.
- **Outputs** (git-ignored): `build-test.log`, `boot.log`, `smoke-results/`, `ci-local-summary.json`
  (git SHA, per-job and per-step status/seconds/exit/command, args, `overall`).
- **Exit codes:** `0` every selected job passed, `1` a job failed, `2` usage/environment error,
  `3` incomplete (nothing failed, but a job was skipped; this is **not** a pass).

Known differences from GitHub Actions: Debian host instead of ubuntu-24.04; no `apt-get install`,
`actions/cache` or `upload-artifact` (copied by the script instead); `make -B fixtures` forces the
rebuild that a fresh checkout can skip because of equal mtimes; the rebuilt fixtures are not
bit-identical to the committed ones (`fixtures_rebuilt_bit_identical` in the summary). The workflow
has still never run on GitHub. `ci.yml` does not run `make smoke` (the shell render test needs Playwright + Chrome).
