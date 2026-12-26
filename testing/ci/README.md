# testing/ci: CI helpers, the CI parity image and ci-local
<!-- SPDX-License-Identifier: MPL-2.0 -->

## CI parity: one pinned image for GitHub and local runs

Every job in `.github/workflows/ci.yml` (build-test, boot, change-gate, fuzz, tsan, rust) runs inside one image
built from `testing/ci/container/Dockerfile`. Each job's steps live in `testing/ci/container/run-job.sh <job>`,
so GitHub and `make ci-local` run the same commands with the same toolchain.

| Piece | What |
|---|---|
| `container/Dockerfile` | `debian:trixie-20261218` (Debian 13 Trixie, matching the box and WCOS guest rootfs for GTK 4.18 + `libgtk4-layer-shell-dev`) pinned by digest; all apt packages from the Debian snapshot archive at `DEBIAN_SNAPSHOT` (`ca-certificates` alone comes from the live archive, to reach the https snapshot); Rust 1.85.1 + rustfmt + clippy, cargo-deny 0.18.3; Python pins from `requirements-ci.txt`. Versions are written to `/etc/wcos-ci/versions.txt` and printed at the start of every job. |
| `container/run-job.sh` | the steps of each ci.yml job, stopping at the first failing step (like Actions) |
| `requirements-ci.txt` | the single pinned Python dependency list (exact `==` pins): `dbus-next==0.2.3` for build-test. The image also installs the distro `python3-dbus-next` and `dbus` (dbus-daemon). |
| `ci_local.sh` | builds the image and runs the jobs at one exact commit, printing `ci-local: PASS <sha>` or `ci-local: FAIL <sha> (<jobs>)` |
| `test_ci_container.py` | keeps the pins exact and the job lists in ci.yml, run-job.sh and ci_local.sh identical |

**GitHub:** each job checks out, builds the image with `docker/build-push-action` (`load: true`, buildx GitHub
Actions cache `scope=wcos-ci`), then `docker run`s `run-job.sh <job>` with the checkout mounted at `/work`.
Nothing is pushed to a registry, so no login and no account are needed. The cost is an image build per job:
about 4 minutes cold (measured with podman on the test mini PC), much less on a cache hit.
Not yet verified on GitHub itself: the first push after this change is the first hosted run.

Host-side pieces that stay outside the image: tsan's `vm.mmap_rnd_bits=28` sysctl (a kernel setting), the
`actions/cache` of `kernel/boot/work` for boot (key now also includes the Dockerfile hash), and artifact uploads.

## make ci-local

    make ci-local                                   # = testing/ci/ci_local.sh
    testing/ci/ci_local.sh local [REV] [--base REF] [--jobs a,b] [--fuzz-seconds N] [--keep]

With podman or docker on the host it clones REV (default HEAD) into
`testing/results/ci-local/<sha12>/src` and runs every job; each job gets a fresh clone of the commit, like a
fresh GitHub checkout, so uncommitted work in the shared tree is never tested. `--base` is the change-gate base;
for a public push use the current public head (CI uses `github.event.before`). The default is `REV~1`.
The shared box has no container engine, so there `make ci-local` prints the test mini PC route and exits 2.

Output (git-ignored), per run: `<job>.log`, `steps.tsv`, `image.txt` (engine, image id, Dockerfile hash),
`versions.txt`, `smoke-results/`, `summary.json` and `summary.txt`, ending with:

    ci-local: build-test  PASS   123s
    ...
    ci-local: image sha256:...
    ci-local: PASS <full sha>          (or)   ci-local: FAIL <full sha> (<failed jobs>)

Exit 0 PASS, 1 FAIL, 2 usage or environment error.

### On the test mini PC (the heavy-job route)

Follow `docs/pc-runner/QUEUE.md`: one heavy job at a time (at any hour), and wait while a Compat
or Kernel job is queued.

1. Claim a queue row in `docs/pc-runner/QUEUE.md`.
2. Box: `testing/ci/ci_local.sh bundle <rev>` writes `testing/results/ci-local/<sha12>/wcos-<sha12>.bundle`.
3. Copy the bundle and `testing/ci/ci_local.sh` to the stage folder on the test mini PC.
4. WSL Debian (podman installed, see `docs/pc-runner/INSTALL_LOG.md`), preferably as the non-root `wcos`
   user (uid 1000, in the `kvm` group, rootless podman, job directory `/home/wcos/wcos-jobs`):
   `bash <stage>/ci_local.sh pc-job --bundle <stage>/wcos-<sha12>.bundle --sha <sha> --stage <stage> --base <ref>`
   It fetches the bundle into `${WCOS_JOBS_DIR:-$HOME/wcos-jobs}/testing-<sha12>/repo` (`--jobs-dir DIR`
   overrides it), checks out the exact commit, runs `ci_local.sh run` from that commit, and writes
   `<stage>/ci-local-<sha12>-results.tar.gz`. The kernel build cache for boot is
   `<jobs dir>/ci-local-cache/kernel-<config hash>` (the stand-in for `actions/cache`). As `wcos` the default
   is `/home/wcos/wcos-jobs`; as root it is `/root/wcos-jobs`.
5. Copy the archive back and run `testing/ci/ci_local.sh fetch <archive>` on the box: it unpacks into
   `testing/results/ci-local/<sha12>/pc-<stamp>/` and prints the result lines.
6. Empty the stage folder and remove the queue row.

## Coverage and known gaps

| ci.yml job | In ci-local | Notes |
|---|---|---|
| build-test | yes | `WCOS_REQUIRE_DBUS=1` (set in ci.yml, defaulted in run-job.sh) and a D-Bus check, `make test` (Rust gates left to rust), `smoke.py --tags compat --exclude-tags needs-image` |
| boot | yes | `make kernel` (cached by config hash) + `boot-test.sh` under TCG; no `/dev/kvm` is passed into the container, as on the runner |
| change-gate | yes | `make test-ci` + `check_change_ships_test.py --base`; `PR_BODY` is empty locally (push semantics) |
| fuzz | yes | 60 s libFuzzer (`--fuzz-seconds` to change), then `make fuzz-tools` / `make fuzz-python` |
| tsan | yes | ci_local.sh sets `vm.mmap_rnd_bits=28` on the host for the job when it may, and restores it |
| rust | yes | toolchain baked into the image instead of `rustup` at job time |

Known differences from the hosted runner:
- The runner image preinstalls many tools the image does not have. A test that skips when an optional tool or
  Python module is missing may skip in both, or behave differently if it relies on a runner-only tool.
- Network-dependent steps (`make kernel` downloads kernel sources, `make fuzz-tools` installs hypothesis and
  atheris from PyPI) can still drift in their downloads. `make fuzz-tools` now installs the exact pins in
  `requirements-fuzz.txt` (hypothesis 6.177.0, sortedcontainers 2.4.0, atheris 3.1.0) and upgrades a venv
  that has another version.
- Kernel, CPU and sanitizer runtime come from the host (WSL kernel on the test mini PC, Azure VM kernel on
  GitHub), so timing-sensitive or ASLR-sensitive results can still differ.
- In the fuzz job the peloader Makefile calls `clang`. The image (like the runner) has the distro `clang`
  package, which is clang-18, next to clang-19. The fuzz job in `run-job.sh` now puts a private
  `clang` -> `clang-19` link first on `PATH`, so the libFuzzer build uses clang-19 (checked on the box only;
  not yet run in the image).

The older `testing/ci_local.sh` runs the same jobs without a container from a worktree of HEAD (tools from the
host, missing ones SKIP). It is not a parity result.

## Test mini PC job queue helper (`testing/ci/pc_queue.py`)

`testing/ci/pc_queue.py` enforces the rules in `docs/pc-runner/QUEUE.md` (single heavy-job slot, git-bundle snapshots, commit-recorded results, and 7-day pruning):

1. **Check & claim the slot** (box):
   ```sh
   python3 testing/ci/pc_queue.py check
   python3 testing/ci/pc_queue.py claim --team Testing --job "full suite non-root" --est-min 25
   ```
2. **Prepare the bundle + manifest** (box; writes to git-ignored `testing/results/pc-jobs/<sha12>/`):
   ```sh
   python3 testing/ci/pc_queue.py prepare --team Testing --job "full suite non-root" --rev HEAD
   ```
3. **Run on the test mini PC** (WSL Debian, as a normal user or root — `ci_local.sh pc-job` defaults to `${WCOS_JOBS_DIR:-$HOME/wcos-jobs}`, or pass `--jobs-dir`):
   - Copy `wcos-<sha12>.bundle` and `testing/ci/ci_local.sh` to the stage folder.
   - Run the printed `bash ci_local.sh pc-job ...` command (or for direct smoke runs as a normal user: `QEMU_ACCEL=kvm python3 testing/smoke/smoke.py --tags all --runner minipc-kvm --require-non-root`).
4. **Fetch, record, clean stage, release** (box):
   ```sh
   testing/ci/ci_local.sh fetch <stage>/ci-local-<sha12>-results.tar.gz
   python3 testing/ci/pc_queue.py record --manifest testing/results/pc-jobs/<sha12>/job-manifest.json --status pass --results-dir testing/results/ci-local/<sha12>
   python3 testing/ci/pc_queue.py release --team Testing
   ```
   Empty the stage folder after copying results back.
5. **Prune old job folders (>7 days)** on the test mini PC (keeps `ci-local-cache`):
   ```sh
   python3 testing/ci/pc_queue.py prune-cmd --jobs-dir "$HOME/wcos-jobs"          # dry-run
   python3 testing/ci/pc_queue.py prune-cmd --jobs-dir "$HOME/wcos-jobs" --apply  # delete
   ```
