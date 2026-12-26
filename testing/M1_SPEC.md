# Testing & Compatibility — Milestone 1 spec (due M4)
<!-- SPDX-License-Identifier: MPL-2.0 -->

**Goal:** an automated test farm that runs the smoke suite on every change and reports results
within 20 minutes. It is the first team milestone because every other team's M1 gates on it.

## 1. Design

```text
 git push / PR ─► CI orchestrator ─► build job (kernel, wine, shell, images; cached)
                                   └► test jobs ─► runners: KVM VMs (QEMU) ×N
                                                             physical lab ×3 (PiKVM/IPMI + smart PDU)
 results ─► testing/results/<run>/{junit.xml,summary.json,logs,screenshots} ─► dashboard + PR status
```

| Component | M1 design | M0 state |
|---|---|---|
| Suite format | TOML (`testing/smoke/suite.toml`): name, cmd, expected exit, expected output substrings, required tools (else SKIP), tags (`fast`/`slow`/team), timeout | done |
| Runner | `testing/smoke/smoke.py`: runs, captures logs, writes JUnit XML + JSON summary, `latest` symlink | done |
| Boot tests | QEMU direct-kernel boot with serial markers (`kernel/boot/boot-test.sh`); M1 adds OVMF/UEFI disk-image boots | direct boot done |
| App tests | per-app scripts: launch via `wcos-run --json`, wait for window/stdout, scripted action, screenshot, exit | fixtures only |
| GUI checks | screenshot capture + perceptual diff against approved baselines; AT-SPI queries | mockup render check |
| Orchestrator | GitHub Actions (or Buildbot) with self-hosted KVM runners; `.github/workflows/ci.yml` is the draft | file only, never run |
| Physical lab | 3 machines (Intel laptop, AMD desktop + dGPU, low-end mini PC) with remote power + console + capture | none |
| Flake handling | auto-retry once; a test failing then passing is logged as flaky; > 2% flaky in 7 days → quarantine with owner ticket | planned |

## 2. Acceptance criteria

1. Every merge to main runs the fast suite in ≤ 20 min wall-clock (p90), including the build.
2. ≥ 60 smoke tests by M4: ≥ 10 kernel/boot, ≥ 25 compat (corpus seeds), ≥ 10 shell, ≥ 10
   installer/update/security, plus infrastructure self-tests.
3. Boot tests run on QEMU (BIOS + UEFI) and all 3 lab machines nightly; results visible per machine.
4. Flaky rate < 1% of test executions over a 14-day window.
5. Every failure links to logs, serial console, and a screenshot where relevant, retained 90 days.
6. A red main blocks merges (except reverts) and pages the owning team within 15 min.
7. Results are reproducible: each run records git SHA, image hashes, runner ID; any run can be
   re-executed from its summary.json. Every local run records `build_artifacts` (sha256, size and
   mtime of bzImage-wcos, initramfs.cpio.gz and rootfs-wine.ext4); per result, `booted_images` lists
   the `<kernel|initrd|rootfs> <path> sha256 <sha>` lines the boot printed.

## 3. Current results (this box)

The suite has **27 entries: 20 fast and 7 slow**. Latest runs, Dec 14, 2026 (America/Toronto), HEAD `be99ea4`:

- Fast suite at 23:41: 18 passed, 2 failed. `compat.corpus` failed on uncommitted corpus edits that were still
  in progress. `testing.tsan` failed while another build was running at the same time, then passed when re-run
  alone at 23:43. The last fully clean fast run was 23:23 (20/0, HEAD before the decision edits).
- `boot.qemu.wcos-kernel` at 23:26: PASS (4.56 s). It booted `initramfs.cpio.gz`, as recorded in `booted_initrd`.
- `boot.qemu.wine-7zip` at 23:33: PASS (191.68 s), with `WCOS-WINE: summary 19 passed, 0 failed`. That
  includes the four Notepad++ checks: window, Scintilla text, Save As and close.
- `boot.qemu.distro-kernel` at 23:14 and `boot.qemu.fwcheck` at 23:14 (53 passed, 0 failed): PASS.
- All of these are TCG runs on the box. The KVM rerun on the test mini PC is pending.

## 3a. Tests required by owner decisions (Dec 14, 2026)

See [ADR-0006](../docs/adr/0006-owner-decisions-2026-12-14.md). Each check becomes a smoke entry when its
feature lands, and none are marked passing before then.

| Decision | Smoke check | State |
|---|---|---|
| Scanner fails closed | A file whose scan errors or times out, or hits a dead scanner, is blocked, not allowed. Fault injection covers scanner crash, rules that fail to load, and IPC loss | pending the fail-closed hook |
| Security IPC on D-Bus | broker, Security Center and scan-hook calls go over D-Bus; the JSON-socket prototype tests stay until the port lands | pending the port |
| YARA plus SHA-256 signatures, no ClamAV | scanner tests use EICAR generated at test time plus synthetic samples only; no live malware | in place |
| Firewall denies inbound, allows outbound | guest boot asserts an unsolicited inbound connection is dropped and an outbound one succeeds | guest-verified at a2779a2 (inbound dropped, outbound TCP banner to 10.0.2.2); `phase1.boot-firewall` strict since 8a736cb |
| Anonymous update checks, on by default, easy opt-out | the captured update-check request carries no personal data (no user name, hostname, machine ID or account identifiers), and with opt-out on there is no request at all | pending the update client |
| First-boot search is a neutral choice | the first-boot screen shows no preselected engine | pending the screen |
| App corpus order | AppDB and corpus report rows for Notepad++ (done), then 7-Zip, PuTTY and WinSCP, then a simple browser or PDF reader if feasible | pending the AppDB |

Phase 1 exit checks live in testing/smoke/phase1/pending.sh (slow tag): `phase1.nonroot` (guest
`id -u` is not 0), `phase1.launcher-scopes` (two apps in two scopes, Compat hook) and
`phase1.boot-firewall` (Security hook). The scopes and firewall entries are strict
(`skip_exit_code = false`, SKIP lines forbidden) since 10ea028 and 8a736cb.

Phase 1 exit 6 closed on Dec 15, 2026: `make smoke-all` at 10ea028, run
`20261215-081157-box-0217` (08:11-08:22 ET, box, TCG), 32 passed, 0 failed, 0 skipped. Exit 1
(KVM repeat runs on the test mini PC) is still open. Durable summary: [RUN_20261215-081157-box-0217.md](regression/RUN_20261215-081157-box-0217.md).

## 3b. Reliability test layers (owner priorities, Dec 14, 2026)

Principles ([ADR-0004](../docs/adr/0004-reliability-and-fault-isolation.md)): every change ships a
test; QEMU is used heavily; boundaries are fuzzed; failures are injected; sanitizers are on.

| Layer | What | Tooling | State |
|---|---|---|---|
| Unit | pure logic next to the code | C test binaries, Python `unittest` | PE loader 29 checks, scanner 17 unit + 8 fault-injection + 60 archive, shell mockup 18 |
| Integration | components together | smoke entries (QEMU boots, Wine runs, scanner CLI) | 32 entries in the Dec 15 smoke-all; see section 3 |
| Sanitizer builds | ASan + UBSan for every C component; TSan for threaded ones | `make test` (ASan/UBSan peloader), CI matrix | peloader done; TSan when threaded code exists |
| Fuzzing | one target per untrusted-input boundary: PE loader (done), scanner rules and hash list (done), archive unpacker, IPC, manifests, settings and answer files (shell settings sanitiser fuzzed) | `make -C compat/peloader fuzz` (gcc, seeded, in smoke); libFuzzer via `make fuzz-libfuzzer` when clang exists; `security/scanner-proto/tests/fuzz_rules.py` | clang is installed and `peloader.fuzz.libfuzzer` runs in smoke; hypothesis and atheris live in the git-ignored `.venv-fuzz/` (`make fuzz-tools`) and `make fuzz-python` runs the 4 atheris targets plus a hypothesis check (smoke `testing.fuzz-tools.python`); 0.4 closed provisionally on local results: the CI gate counts as proven only after a green ci.yml run on the remote, which waits on the coordinator's safe sync; the standalone drivers need nothing extra |
| Fault injection | disk-full, EIO, EACCES, crash, power loss at each step of stateful operations | monkeypatch tests (quarantine, done); QEMU kill-and-restart and corrupt-slot tests (planned, need the systemd guest image) | partial |
| SMP | boots run `-smp 4` so ordering and locking bugs show up early | `QEMU_SMP` env, boot test asserts CPU count | done |
| Resource budgets | idle RAM/CPU, start-up and latency numbers from the team specs | farm benchmarks | not yet measured |
| Privacy checks | zero unsolicited network connections; no ad strings | shell mockup tests (done); QEMU egress test (planned) | partial |

### Additional acceptance criteria (8-13)

8. **Every change ships a test:** CI fails a change that edits source under `compat/`, `kernel/`,
   `security/` or `shell/` without touching a test or carrying a recorded exemption (DevEx adds the
   check; until then reviewers enforce it, [CONTRIBUTING.md](../CONTRIBUTING.md) section 6).
9. **Fuzz gates:** each fuzz target runs a short seeded budget on every change (60 s total at most)
   and a long budget nightly (at least 1M executions per target, persistent corpus); any crash,
   sanitizer report or hang blocks release and becomes a regression test with the reproducing input.
10. **Sanitizers:** the fast suite runs the C components under ASan+UBSan on every change.
11. **SMP:** all QEMU boot tests use at least 2 vCPUs (default 4); a nightly job runs 1, 2 and 8.
12. **Fault injection:** each stateful component (quarantine, updater, ruleset load, installer)
    has a test that injects a failure at every step and asserts "no data lost, no partial state".
13. **Supervision:** in the systemd guest, killing each supervised service with SIGKILL restores
    it within 2 s (shell panel, settings, search, security broker and workers, firewall manager).

## 4. Risks

| Risk | Mitigation |
|---|---|
| No KVM on current box → slow VMs | TCG works for small images today; budget KVM-capable runners in month 1 |
| App corpus licensing | store URL + hash, fetch at test time; legal sign-off per app |
| GUI tests are flaky | fixed clocks, fonts, DPI; wait-for-condition, never sleep |
| Farm becomes a bottleneck | sharding by tag; build cache; per-team budgets |
| Fuzzing tooling (no clang on the box; coverage-guided fuzzing needs it) | seeded standalone drivers in smoke now; libFuzzer targets use the same entry points once clang is installed; long runs nightly on the farm |
| Fault-injection and supervision tests need a systemd guest image | Kernel/Testing build it first (NEXT_ACTIONS, single best next action) |

## 5. Staffing assumption (M1)

5 engineers: 1 lead, 2 farm/infra (runners, lab hardware), 1 test framework, 1 app-corpus/AppDB
seed. Hardware budget: 3 lab machines + remote-management kit; 4 KVM runners (16 vCPU, 64 GB).

## 6. Phase 2 Testing items

- **PC smoke-all as a normal user (non-root).** The Phase 1 smoke-all runs on the test mini PC ran as root. Running as root hides the uid-zero launcher cases (`compat.launcher-unit` skips as root since Compat `8ae14ac`) and the page-0 mapping cases (the PE loader fix in `8ae14ac` is only exercised under a root runner). Both modes, root and normal user, need covering later.
  - **Status 2026-12-17:** the non-root `wcos` user exists in WSL Debian on the test mini PC (see `docs/pc-runner/INSTALL_LOG.md`). `smoke.py` records `machine.uid`, `machine.euid` and `machine.non_root`, and `--require-non-root` refuses root runs. The box-side queue helper `testing/ci/pc_queue.py` and `ci_local.sh pc-job` (jobs under `${WCOS_JOBS_DIR:-$HOME/wcos-jobs}`) are in place. On the box as uid 1000, `boot.qemu.wine-7zip` and `kernel.ab-rollback.{bootcheck,watchdog}` passed with `--require-non-root` using prebuilt images, and the fast suite passed 31/0/0. The full suite has been run as `wcos` on the test mini PC under KVM, but it was not green: 29 passed, 8 failed, 9 skipped (see the Testing journal entry of 5:32 PM ET, 2026-12-17).
