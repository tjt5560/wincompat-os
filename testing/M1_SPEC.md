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

## 3. Current results (M0, this box)

`make smoke-all` → 9 passed, 0 failed, 0 skipped (PE loader unit/ASan/CLI, 4 app fixtures, mockup
render, kernel config check, QEMU boot with distro kernel and with the WCOS kernel).

## 4. Risks

| Risk | Mitigation |
|---|---|
| No KVM on current box → slow VMs | TCG works for small images today; budget KVM-capable runners in month 1 |
| App corpus licensing | store URL + hash, fetch at test time; legal sign-off per app |
| GUI tests are flaky | fixed clocks, fonts, DPI; wait-for-condition, never sleep |
| Farm becomes a bottleneck | sharding by tag; build cache; per-team budgets |

## 5. Staffing assumption (M1)

5 engineers: 1 lead, 2 farm/infra (runners, lab hardware), 1 test framework, 1 app-corpus/AppDB
seed. Hardware budget: 3 lab machines + remote-management kit; 4 KVM runners (16 vCPU, 64 GB).
