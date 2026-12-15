# WCOS Workboard

Claim work here **before** editing. Add one line per claim, and remove your line when you're done.
Never edit paths another bot has claimed. Ask in the "WCOS Build Room" chat instead.

| Owner | Paths | What | Since (America/Toronto) |
|---|---|---|---|
| Kernel | kernel/systemd-image/ (ab-rollback-test.sh, build-image.sh AB_TEST path, work/wcos-systemd-abtest.img) | A/B rollback boots, bootcheck + watchdog modes | 2026-12-15 09:15 |
| Security | security/scanner-proto/, docs/security/ (broker-side app_id lookup from D-Bus peer pid -> /proc/<pid>/cgroup -> app-<id>.scope) | in progress | 2026-12-15 09:27 |

## Default ownership
- Kernel: kernel/ (config, boot scripts, rebuilds)
- Compat: compat/, docs/compat/
- Security: security/, docs/security/
- Testing: testing/, .github/workflows/, Makefile test targets
- Shared docs (docs/PROJECT_PLAN.md, docs/DEPENDENCIES.md, docs/NEXT_ACTIONS.md, README.md): claim them first, and keep edits small and additive.
