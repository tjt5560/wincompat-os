# Testing & Compatibility — Milestone 1 spec (due M4)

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
   re-executed from its summary.json.

## 3. Current results (this box)

`make smoke` (fast suite, Dec 14, 2026 21:14 America/Toronto, HEAD `7b04ce5` plus uncommitted
KernelBot/SecurityBot edits) → **8 passed, 0 failed, 0 skipped**: PE loader unit/ASan/CLI (29 unit
checks in each of the normal and ASan/UBSan builds, 25 CLI checks), 4 app-fixture runs, shell mockup
render + 18 behaviour cases, scanner prototype (**17 unit + 8 fault-injection + 60 archive-scan
tests**, seeded rule/hash fuzz), PE parser/loader fuzz (ASan/UBSan, 30,000 mutated inputs).

The suite now has **12 entries: 8 fast + 4 slow**. The slow ones are the kernel config check, the
QEMU boots of the distro kernel and the WCOS kernel, and `boot.qemu.wine-7zip`. The slow entries
were **not re-run by TestBot** for this update (KernelBot kernel rebuild in progress). The last
full `make smoke-all` results on record are other workers' runs at 21:10 and 21:12 (11/11, before
the Wine entry was added).

## 3b. Reliability test layers (owner priorities, Dec 14, 2026)

Principles ([ADR-0004](../docs/adr/0004-reliability-and-fault-isolation.md)): every change ships a
test; QEMU is used heavily; boundaries are fuzzed; failures are injected; sanitizers are on.

| Layer | What | Tooling | State |
|---|---|---|---|
| Unit | pure logic next to the code | C test binaries, Python `unittest` | PE loader 29 checks, scanner 17 unit + 8 fault-injection + 60 archive, shell mockup 18 |
| Integration | components together | smoke entries (QEMU boots, Wine runs, scanner CLI) | 12 entries (8 fast pass at 21:14; 4 slow not re-run during rebuild) |
| Sanitizer builds | ASan + UBSan for every C component; TSan for threaded ones | `make test` (ASan/UBSan peloader), CI matrix | peloader done; TSan when threaded code exists |
| Fuzzing | one target per untrusted-input boundary: PE loader (done), scanner rules and hash list (done), archive unpacker, IPC, manifests, settings and answer files (shell settings sanitiser fuzzed) | `make -C compat/peloader fuzz` (gcc, seeded, in smoke); libFuzzer via `make fuzz-libfuzzer` when clang exists; `security/scanner-proto/tests/fuzz_rules.py` | clang, hypothesis and atheris are not installed on the box; the standalone drivers need nothing extra |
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
