# WCOS testing
<!-- SPDX-License-Identifier: MPL-2.0 -->

Owner: Testing. Spec: [M1_SPEC.md](M1_SPEC.md). Results are written to `testing/results/` (git-ignored).

| Piece | What |
|---|---|
| `smoke/suite.toml` | The smoke suite: one `[[test]]` per check (see the header of the file for fields) |
| `smoke/smoke.py` | Runner: runs tests, writes JUnit + JSON, supports `--list` |
| `ci_local.sh` | Local mirror of `.github/workflows/ci.yml` (no Docker/`act` on the reference box) |

Optional suite key `forbid_stdout = ["..."]`: substrings that must NOT appear in the test's stdout+stderr. If one does, the entry fails with `forbidden output ...`, even when every `expect_stdout` string is present. Import mode applies it the same way.

## Smoke runner (`smoke/smoke.py`)

```sh
make smoke                                   # --tags fast
make smoke-all                               # --tags fast,slow (includes QEMU boots)
python3 testing/smoke/smoke.py --list        # what would run; nothing is executed
python3 testing/smoke/smoke.py --tags all --list
python3 testing/smoke/smoke.py --tags compat --only hello
python3 testing/smoke/smoke.py --suite other.toml --results-dir /tmp/results
python3 testing/smoke/smoke.py --runner minipc-whpx   # label the runner (or set WCOS_RUNNER)
python3 testing/smoke/smoke.py --tags fast --require-non-root   # refuse to run as root
```

- **Statuses:** `pass`, `fail`, `skip` (a `requires` tool is missing) and `timeout`. A timeout is
  its own status; its exit code is recorded as `124` (never null), it makes the process exit 1, and
  the test's whole process tree is killed (no orphaned QEMU). JUnit reports it as `<error type="timeout">`.
- **Tags:** `--tags a,b` selects tests having any of the tags; `--tags all` selects everything.
  `fast` runs on every change; `slow` (QEMU, kernel) on demand or nightly.
  `needs-image` marks entries that need a guest disk image built separately and absent from a fresh
  checkout (`kernel/systemd-image/work/wcos-systemd.img`, `wcos-systemd-wine.img`,
  `kernel/boot/work/rootfs-wine.ext4`): `boot.qemu.wine-7zip`, `boot.qemu.systemd-image`,
  `boot.qemu.slot3-security`, `boot.qemu.slot3-security.kvm`, `boot.qemu.pstore`,
  `phase1.launcher-scopes`, `phase1.boot-firewall`, `boot.qemu.launch-scan.standin` and
  `boot.qemu.launch-scan.7zip`. The public CI `build-test` job deselects them with
  `--exclude-tags needs-image`, because those checks are covered by the KVM runs on the test mini PC.
  Local runs (`make smoke-all`, `--tags slow`, `--tags compat`, ...) still select them.
- **Current size (2026-12-17):** the suite has 49 entries, 31 of them `fast`. The newest fast entries
  are `compat.compat-center` (Compat's App Compatibility Center freshness test),
  `kernel.boot.wine-prefix-template` and `kernel.systemd-image.nonroot-prebuilt`. The CI `build-test`
  compat step (`--tags compat --exclude-tags needs-image`) selects 15 entries. CI does not run
  `make fixtures`; the committed `compat/peloader/fixtures/bin/*.exe` stay pinned.
- **Non-root runs with prebuilt images:** since Kernel's non-root prebuilt-image change,
  `boot.qemu.wine-7zip` requires only `qemu-system-x86_64`, and `kernel.ab-rollback.bootcheck` and
  `kernel.ab-rollback.watchdog` require `qemu-system-x86_64`, `qemu-img` and `timeout`. When the
  prebuilt image (`kernel/boot/work/rootfs-wine.ext4`, or
  `kernel/systemd-image/work/wcos-systemd-abtest-<mode>.img`) is present, the scripts boot it without
  `sudo` or `mmdebstrap`. When it is missing and cannot be built without root, they print a `SKIP:`
  line and exit 77, which smoke.py records as SKIP. On the box (uid 1000, TCG) all three passed with
  `--require-non-root` on 2026-12-17 (results `20261217-172145-box-570e`, `20261217-172501-box-e0b8`,
  `20261217-172648-box-e3b9`).
- **Expected failures (`expected_failure`):** a `[[test]]` entry may set `expected_failure = "reason"`
  (non-empty string) or `expected_failure = true` to track a known quirk, for example a Phase 2 app
  compatibility issue. Omitted, `false` or `""` means a normal test; any other type or a blank string
  is a suite error (smoke.py exits before running). For a marked entry:
  - a result that would be `fail` or `timeout` becomes `xfail`; the result keeps the underlying
    reason in `reason` (prefixed `XFAIL (<reason>):`) and records `underlying_status`;
  - a result that would be `pass` becomes `xpass` (unexpected pass), and smoke.py prints a
    `smoke: WARNING: XPASS ...` line naming the tests, so the marker can be reviewed and removed;
  - a result that would be `skip` (missing `requires`, skip exit code) stays `skip`.

  Neither `xfail` nor `xpass` changes the exit code, so a fix landing before `suite.toml` is updated
  does not turn CI red. `--strict-xpass` makes any `xpass` exit 1 (and a `<failure type="xpass">` in
  JUnit). The console prints `XFAIL` / `XPASS` in the status column. The summary line stays
  `smoke: N passed, M failed, K skipped` when there are no xfails or xpasses, and appends
  `, X xfail` / `, Y xpass` (after `, T timed out`, if any) when they are non-zero. `summary.json`
  `counts` always includes `xfail` and `xpass` (0 when none); each marked result carries
  `expected_failure` (the reason, or `"expected failure"` for `true`), and unmarked results do not.
  In `junit.xml`, an `xfail` is `<skipped type="xfail" message="XFAIL ..."/>` and is counted in the
  suite's `skipped` attribute; an `xpass` is a passing `<testcase>` with `<system-out>XPASS: ...`.
  Suite `<property>` entries `xfail` and `xpass` give the counts. `--list` notes marked entries.
  Import mode applies the same rule to the judged log.
- **Run id:** `YYYYmmdd-HHMMSS-<runner>-<4 hex>`, created with an exclusive `mkdir`; concurrent runs never
  collide. `testing/results/latest` is switched atomically (local runs only; imports use
  `testing/results/latest-import`).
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
  | `qemu_accel`, `qemu_accel_source` | `$WCOS_QEMU_ACCEL` (e.g. `whpx`, `tcg`, `kvm`), else `$QEMU_ACCEL`, else `tcg` on Linux / `unknown` elsewhere; source is `WCOS_QEMU_ACCEL`, `QEMU_ACCEL` or `default` |
  | `qemu_accel_conflict` | only when `$WCOS_QEMU_ACCEL` and `$QEMU_ACCEL` are both set and differ (see below) |
  | `uid`, `euid`, `non_root` | the real and effective user ids of the run; `non_root` is `true` only when both are non-zero (`null` on platforms without `getuid`) |

  JUnit `junit.xml` gets the same as `<property>` entries `runner_label`, `machine.hostname`,
  `machine.os`, `machine.platform`, `machine.cpu_model`, `machine.qemu_accel`. The final summary line
  gains `  [runner NAME, accel ACCEL]` after the results path. On the mini PC set e.g.
  `WCOS_RUNNER=minipc-whpx WCOS_QEMU_ACCEL=whpx` (or `minipc-tcg` / `tcg` for its fallback). The
  run-level accelerator label is whatever the environment declares; smoke.py does not detect it
  itself, but each boot test also gets its own `accel` from its output (next item). Unit tests:
  `testing/ci/test_smoke_runner.py` (run by `make test-ci`).
- **Accelerator label when both variables are set:** `$WCOS_QEMU_ACCEL` is used when it is the only
  one set. If `$WCOS_QEMU_ACCEL` and `$QEMU_ACCEL` are both set and differ, `QEMU_ACCEL` wins, because
  the kernel UEFI scripts boot with `QEMU_ACCEL`. smoke.py then prints a warning on stderr and records
  both values and the chosen label in `machine.qemu_accel_conflict`.
- **Per-test `accel` (boot tests):** each result for a boot test (tagged `boot`, or named `boot.*`)
  has an `accel` field in `summary.json`, parsed from that test's own output: the `accel=` value on
  lines that announce the boot (`booting ... accel=tcg`, `(UEFI, accel=kvm, ...)`) or end a mini PC
  run (`WCOS-RUN: ... accel=kvm ...`). Values are lower-cased and `auto` is ignored. It is `unknown`
  when no such line exists (including skipped tests) and `mixed` when the lines disagree. The
  top-level `accel_mixed_tests` list names every test whose `accel` is `mixed` (empty if none), and
  the console then prints a warning naming them. Non-boot tests have no `accel` field.
- **Non-root runs:** `--require-non-root` refuses to run when uid or euid is 0 (or cannot be read):
  it prints `smoke: refusing to run as root ...` and exits 2 before creating a run directory. Every
  run records `machine.uid`, `machine.euid` and `machine.non_root`, so a normal-user run can be
  checked afterwards.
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

### Import mode: recording mini PC logs (`--import-log`)

smoke.py cannot reach the test mini PC. A bot runs the Kernel team's `kernel/minipc/run-wcos.ps1 -Test boot|wine`
there, copies the log back to the box (e.g. under `kernel/minipc/work/results/`, the Kernel team's git-ignored
folder), and smoke.py records that log **without running anything**:

```sh
python3 testing/smoke/smoke.py --import-log kernel/minipc/work/results/boot-<stamp>.log \
    --entry boot.qemu.wcos-kernel --exit-code 0 --runner minipc-whpx --machine-host test-pc
# several logs in one results folder: repeat the triple, in order
python3 testing/smoke/smoke.py \
    --import-log boot.log --entry boot.qemu.wcos-kernel --exit-code 0 \
    --import-log wine.log --entry boot.qemu.wine-7zip  --exit-code 0 --runner minipc-whpx
```

| Option | Meaning |
|---|---|
| `--import-log PATH` | log to judge (repeatable) |
| `--entry NAME` | exact suite entry whose `expect_exit`, `expect_stdout` and `skip_exit_code` judge the log (repeatable, paired in order) |
| `--exit-code N` | exit code the run reported on that machine (repeatable, paired in order) |
| `--runner NAME` | runner label, `minipc-whpx` or `minipc-tcg` for the PC (same rules as normal runs) |
| `--machine-host NAME` | `machine.hostname` of the machine that produced the log (default: the runner label) |

- The log is judged exactly as if the entry's `cmd` had printed it (CRLF is treated as LF). The `cmd` is
  not run and `requires` is ignored.
- The last non-empty line must be the trailer `WCOS-RUN: test=<boot|wine> accel=<whpx|tcg> exit=<N> secs=<NN>`
  (key=value pairs; extra keys and CRLF are tolerated). `secs` becomes the result's duration, `accel`
  becomes `machine.qemu_accel` with `qemu_accel_source: "log"`.
- **FAIL** when the trailer is missing (`no WCOS-RUN line`), malformed, or its `exit=` differs from
  `--exit-code` (`exit code mismatch: ...`), in addition to the entry's normal expectations.
- **Warning only** (console `WARN` line, `warnings` in summary.json, `<system-out>` in JUnit) when the
  runner label's accelerator suffix disagrees with the log's `accel`, e.g. `minipc-whpx` but `accel=tcg`.
- Output: the normal `testing/results/<ts>-<runner>-<hex>/` with `summary.json` (schema 3) and `junit.xml`,
  plus a byte-for-byte copy of each log (`<entry>.log`). summary.json adds `"mode": "import"` (normal runs:
  `"mode": "run"`), `warnings`, and `imports` (entry, source log path, its SHA-256, copied file name,
  `--exit-code`, parsed trailer). Each result also carries `source_log`, `source_log_sha256`, `copied_log`.
- An import points `testing/results/latest-import` at its results folder and never changes
  `testing/results/latest`, which keeps pointing at the newest run made on this machine.
- `machine.source` is `"import"` (`"local"` for normal runs). For imports, `platform`, `os`, `cpu_model`
  and `cpus` are null because the log does not carry them; `imported_on` is the host that ran the import.
- `images` is empty: the images are on the other machine. `--tags`, `--only` and `--list` cannot be
  combined with import mode. Usage errors exit 2; an unknown `--entry` exits 1 and writes no results.
- The imported file must contain the lines the entry expects. For the boot/Wine entries those include the
  host-side summary lines (`boot-test: 5 passed, 0 failed`, `wine-boot-test: 6 passed, 0 failed`), which
  `run-wcos.ps1` prints to the console, not into the serial log. Import the captured console output.
- Unit tests: `testing/ci/test_smoke_import.py` (run by `make test-ci`).

### Trend and flake report (`smoke/trend_report.py`)

`python3 testing/smoke/trend_report.py [--results-dir testing/results] [--recent N] [--window N] [--since YYYY-MM-DD] [--runner NAME]
[--format md|json|both] [--json-out PATH] [--md-out PATH] [--fail-on-flaky] [--fail-on-active-flaky]` reads
`<results-dir>/*/summary.json` and `<results-dir>/pc-jobs/*/result.json` offline (stdlib only) and prints a
Markdown report (JSON with `--format json`) with a Flaky Tests section, a Per-Test Summary table and a
PC Jobs Summary table.

- Runs are ordered by `started`, falling back to the time stamp in the run directory name. The `latest`
  symlink is skipped so its run is not counted twice. `--runner` filters on `runner_label` (older runs
  without it use the runner part of the directory name).
- Per test: runs, pass/fail/skip/xfail/xpass counts and rates, timeout and unknown statuses as "other",
  p50 and p95 seconds (linear interpolation between closest ranks) and the recent outcome sequence over
  the last N scanned runs (`--recent`, default 20; 0 = all runs).
- Flaky rule: a test is flaky when its recent sequence has at least one pass and at least one fail
  (timeout counts as fail; skip, xfail and xpass are ignored). The report gives the transition count and
  the recent pass/fail counts. `--fail-on-flaky` exits 1 when any test is flaky.
- **Post-fix flake status (`--window N`, default 5):** for any test that has both passed and failed
  historically, checks its last `N` non-skipped pass/fail/timeout runs (`0` = all runs). If all `N`
  are `pass`, `flake_status` is `resolved` (`resolved_flaky_tests`); otherwise it is `active`
  (`active_flaky_tests`). `--fail-on-active-flaky` exits 1 only when `active_flaky_tests` is non-empty.
- **Post-fix cutoff (`--since YYYY-MM-DD` or ISO-8601 timestamp):** ignores runs older than the given
  date/timestamp so post-fix flake windows can be audited cleanly without historical pre-fix failures
  (recorded as `since_filter` in JSON and in the Markdown header).
- Malformed, truncated or wrongly shaped JSON files are skipped with a warning on stderr. Exit codes:
  0 ok, 1 flaky with `--fail-on-flaky`, 2 usage error or missing results dir.
- Unit tests: `testing/ci/test_smoke_trend.py` (run by `make test-ci` and the `testing.smoke.trend-report`
  smoke entry).

#### Phase 2 check (`--phase2-check`)

`python3 testing/smoke/trend_report.py --phase2-check [--results-dir testing/results] [--corpus PATH] [--format text|md|json]`
checks the machine-verifiable Phase 2 criteria against the recorded `testing/results/*/summary.json` files
(offline, no QEMU). Exit 0 when every criterion passes, 1 when any fails, 2 on usage errors. Default format is
`text`. Criteria:

1. The latest 3 non-skipped `boot.qemu.wine-7zip` runs on `box` all pass.
2. The latest 3 non-skipped `boot.qemu.wine-7zip` runs on `minipc-kvm` all pass, with `accel=kvm` and
   `non_root=true` where those fields are recorded (older runs without them are not failed for that).
3. The latest non-skipped `boot.qemu.wine-7zip` run passes (Phase 2 exit 1).
4. The latest full fast smoke run (`tags` = `["fast"]`, no `--only`) has 0 failed and 0 timeout.
5. The latest non-skipped `compat.corpus`, `compat.launcher-unit` (exit 5) and `compat.compat-center`
   (exit 4 staleness test) results pass, and so does the latest `boot.qemu.systemd-image` run.

Each row lists the run IDs with status, commit, accel, `non_root` and, for wine-7zip, the `rootfs-wine.ext4`
sha256 prefix, and says whether the streak runs share the same image and commit. Skipped runs are ignored.

Runs in a streak must all use the same image; different images fail the row.

6. Older test root disk only: at least 5 corpus apps pass in each of the latest 3 non-skipped `boot.qemu.wine-7zip` runs on
   `box` and in each of the latest 3 on `minipc-kvm`. The row lists the count and names of the apps that
   qualify on both runners, and per runner. The 3 runs on a runner must use the same recorded `rootfs-wine.ext4`
   image. A `boot.qemu.wine-7zip` result other than pass in those runs fails the criterion.
7. Older test root disk only: in the latest non-skipped `boot.qemu.wine-7zip` run on `box` and on `minipc-kvm`, at
   least one 32-bit GUI app and at least one 32-bit console/CLI app pass. The row names them per runner.
8. Phase 2 exits 2 and 3, one row per machine: the latest 3 `corpus_signoff.py` runs pass `--criterion2` (the list
   includes a 32-bit GUI app and a 32-bit console app). Every run must be on the image pinned in
   `testing/smoke/corpus/signoff-image.txt`; a run on any other image fails the row. Each run's image is shown.
   The box's runs are read from `testing/results/corpus-signoff/` and must be emulated. The test PC's runs are copied
   to `testing/results/corpus-signoff-minipc-kvm/` and must be KVM. Copy every run, including failed ones.

Per-app outcomes come from the `WCOS-WINE: CHECK <name> PASS|FAIL|SKIP` lines of each run's
`boot.qemu.wine-7zip.log`. For new runs, `smoke.py` also records them in `summary.json` as
`"per_app": {"source": ..., "checks": {...}}` on the `boot.qemu.wine-7zip` result, and that copy is used when
present. Apps and their guest checks come from `compat/apps/corpus.toml` (`[[app]]` and `[[bundle]]`): the
check names are the hyphenated names written in each entry's `guest_check` and `status`. An app passes in a run
when at least one of its checks is recorded and all of them are PASS; a FAIL or SKIP on any of its checks means it
did not pass. 32-bit means `arch` is `x86` (or `win32`/`i386`); GUI means `kind = "gui"`, console means
`kind = "console"` or `"cli"`. `--corpus PATH` selects another corpus file; if the corpus cannot be read,
criteria 6 and 7 fail. Unit tests: `testing/ci/test_smoke_trend.py`.

### Make targets and suite lint

- `make smoke-trend` prints the offline smoke trend and flake report (see above) for `testing/results`.
  Pass options with `TREND_ARGS`, for example `make smoke-trend TREND_ARGS="--recent 50 --runner box"`.
- `testing/ci/test_suite_lint.py` lints `testing/smoke/suite.toml`: no duplicate test names; non-empty
  `name`, `cmd` and `tags`; a positive integer `timeout` when given; only known tags; a non-empty string
  `expected_failure` when given; and no new pinned-count expects such as `"8 passed, 0 failed"` or
  `"Ran 12 tests"`. The 17 pinned-count expects that existed before the lint have all been made count-free, so
  `LEGACY_PINNED_COUNTS` is now empty; do not add to it, use a count-free expect such as `" passed, 0 failed"` instead. It runs in
  `make test-ci` and as the `testing.smoke.suite-lint` smoke entry. `--lint [SUITE]` prints findings.

## App corpus sign-off (`smoke/corpus_signoff.py`, suite entry `boot.qemu.wine-corpus`)

Boots the systemd Wine image, the one the preview ships, and runs every app in `compat/apps/corpus.toml` inside it.
`boot.qemu.wine-7zip` does not cover this: it boots an older test root disk with fewer apps. A corpus app that is
missing, skipped or failing is a FAIL, and in the suite a missing image is a FAIL too. The image ships one app, no X
server and no `openssl` command, so the test attaches the apps and borrows those tools from `rootfs-wine.ext4`. It
therefore proves the image can run the apps, not that they ship in it.

```
QEMU_ACCEL=kvm WCOS_CORPUS_IMAGE_SHA256=<hash> python3 testing/smoke/corpus_signoff.py
```

Phase 2 exit criterion 2 needs three runs in a row. `--criterion2 DIR DIR DIR` judges finished run folders from one
machine without booting. Every app in `smoke/corpus/criterion2.txt` must pass in each run, on the same image, with no run
in between left out. Failures outside that list are printed but don't count towards the criterion.

## Desktop image boot test (`smoke/desktop_screenshot.py`)

For the testing-only desktop image ([DN-0002](../docs/design-notes/DN-0002-desktop-image.md)) and Phase 3's first exit
criterion. It first passed on December 22, 2026, on an image with an early version of the shell. The smoke suite runs it
when `WCOS_DESKTOP_IMAGE` names an image. Its unit tests run in `make test-ci`, with made-up pictures, a stand-in guest and an empty QEMU.

```sh
QEMU_ACCEL=kvm python3 testing/smoke/desktop_screenshot.py --image IMAGE    # exit 77 without an image
python3 testing/smoke/desktop_screenshot.py --verdict-only DIR              # judge a finished run again
```

1. **Pictures.** It waits for the taskbar, takes a picture with QEMU's `screendump`, presses the Windows key, waits for the
   Start menu and takes a second picture. The session prints two lines on the serial console, each after the part has been
   drawn, with its position in screen pixels: `WCOS-SHELL-READY X Y W H` and `WCOS-SHELL-START-OPEN X Y W H`. The lines alone
   can't pass it: the taskbar must be a strip along one screen edge with real content, and opening Start must change the
   menu's area and leave nearly everything else alone.
2. **Checks in the guest** (`smoke/desktop/guest_desktop.py`, copied in for that one boot):

| Check | What has to be true |
|---|---|
| `label` | The root filesystem is labelled `WCOS-TEST-ONLY` |
| `session`, `groups` | labwc and everything under it run as `wcos-user`, active on `seat0`, without the `video`, `input` or `tty` groups |
| `session-terminal` | Nothing in the session has a controlling terminal |
| `socket-owner`, `socket-folder` | `wcos-app` can connect to its display socket, but can't list, add, replace, delete or change anything in the folder |
| `desktop-socket`, `x11` | `wcos-app` is refused by labwc's own socket and by its X11 display |
| `terminal-app` | A program the session opens through the real launcher can't open `/dev/tty`, has no terminal and can't type into `tty1` |
| `terminal-control` | The same probe on a scratch terminal does find it, and can type into it while the kernel allows that |

3. **The image's own self-test** has to pass, with no failed units.

`terminal-app` puts a stand-in at the launcher's `wine` setting, so everything before Wine is real but no Windows code runs.
The session's `WCOS_APP_DISPLAY_CMD` points to a small wrapper that starts the real program and opens that app.

Until the real shell is in the image, `--placeholder` tests the four-colour stand-in instead: one picture, the same guest
checks, and its own verdict line (`DESKTOP-PLACEHOLDER`). It says nothing about Phase 3's exit criterion.

Not covered yet: restarting the session after labwc or the shell ends (DN-0002 test 5), the hidden Wayland interfaces
(DN-0003 test 1) and a real Windows app. The test doesn't judge whether the desktop looks right, so a person still has to
look at the two PNG files. Comparing against approved pictures comes once there is a real desktop to approve.

## Preview image contents (`preview/check_image_contents.py`)

`kernel/preview/verify-preview-release.sh` proves that a preview archive is intact. It can't tell whether the disk
image inside was built from the commit named in `MANIFEST.json`, because the packager records its own checkout. This
check reads the image and compares the files:

```sh
python3 testing/preview/check_image_contents.py kernel/preview/work/*.tar.zst   # archives or unpacked folders
```

It needs `qemu-img`, `debugfs` (e2fsprogs) and `zstd`, and uses no sudo, mount or QEMU boot. Exit 0 means every
checked file matches, 1 means a mismatch, 2 means the check couldn't run. The list of files comes from
`build-image.sh` and `install-security.sh` at the named commit. It also fails if the installed broker imports one of
our modules that isn't in the image, or if the manifest says the checkout had uncommitted changes. The kernel, Debian
packages, generated files and sources that aren't in git are not checked, and a pass doesn't show that the image boots.

Run it on every rebuilt archive, next to `verify-preview-release.sh --strict-release`. The archives are git-ignored,
so the suite runs only the unit tests: `testing.preview.image-contents-unit` and `testing.preview.broker-install`.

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
  `docs/WORKBOARD.md` (other than the Testing team's) mentions rebuild/kernel build. `--job all` also skips boot when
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
has run on GitHub Actions on the public GitHub mirror, run by the nightly public sync: runs 49462928740
and 49664281901 both failed on `build-test` (Compat's peloader CLI test, being fixed). Only the new
`rust` job hasn't run there yet; its first run comes after tonight's push (2026-12-15). `ci.yml` does not run `make smoke` (the shell render test needs Playwright + Chrome).

## Notepad++ worked from the taskbar (`smoke/desktop_window.py`)

Phase 3 exit 2. Compat's steps open Notepad++ and prove it uses the restricted Wayland socket; this test then works the
mouse from outside the guest (move, minimise, restore, Close) and judges each step by the picture. It opens Notepad++
through the launcher, not from Start. It needs the real taskbar with a Close item that reports its place on the serial
console (`WCOS-SHELL-CLOSE-ITEM X Y W H`). It has not run on an image yet, so it is not in the smoke suite; only its
unit tests run.

```
QEMU_ACCEL=kvm python3 testing/smoke/desktop_window.py --image IMAGE    # exit 77 without an image
```

## Switching themes and scrolling (`smoke/shell_themes.py`, `smoke/shell_scroll.py`)

Phase 3 exits 3 and 4. Their unit tests use small stand-in shells.

`shell_themes.py` runs the shell in a session without a screen and switches Aurora, Glass Silk, Dusk Ridges and back to
Aurora by replacing `shell.conf`, with Start open. The taskbar and Start must look clearly different in each theme, look
the same after switching back, and match a shell that starts in that theme. The shell may start only once. It needs a
shell that reads `theme = aurora`, `glass-silk` or `dusk-ridges` and prints `WCOS-SHELL-THEME <name>` once it is drawn.

`shell_scroll.py` scrolls Start's app list with a virtual touchpad and records when each frame reached the screen, as
the display server reports it. Without a real screen it only tries out the measurement and exits 77: an emulated or
virtual screen can't prove 60 fps. For proof, run it with `--real-display` from a text console on a real machine. That
mode hasn't been tried yet. `results.json` keeps the machine, graphics driver, screen mode and every frame time.

## No ads and no network requests by the shell (`smoke/shell_quiet.py`)

Phase 3 exit 5. `--scan-only` reads the shell's source text and is in the fast suite. Without it, the real shell runs in
a headless session where every attempt to open a network socket is refused and reported. That part needs the built
shell (`--bin PATH`), and a person must still look at the pictures it saves.
