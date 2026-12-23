# Phase 4 sign-off record (DRAFT — pending guest verification and final `make smoke`)

**Status:** Drafted 2026-12-22 (America/Toronto). Not signed off yet. Host-side unit tests for the scanner,
fail-closed scan hook, D-Bus broker contract, A/B rollback scripts, and update-check privacy harness are in
`testing/smoke/suite.toml`. Guest-side verification on the rebuilt image (with `install-extras.sh`) and the final
clean `make smoke` run remain open.

The criteria are copied in short form from [PHASES.md](PHASES.md), section "Phase 4", which stays the authority.

## What is being signed off

- **Sign-off image SHA-256:** _TBD — fill in once the desktop/systemd image is rebuilt with `77e39f0`
  (`install-extras.sh --with-open-gate`, `wcos-update-check.path`, `wcos-update-install.path`, `/etc/hosts`
  `127.0.1.1 wcos`) and Phase 4 guest tests run on it._
- **Commit under test:** _TBD_
- **Scope:** Security IPC over D-Bus, fail-closed scanning (including Wine scan hook), YARA + SHA-256 detection
  (EICAR generated at test time + synthetic samples; ClamAV stays deferred per ADR-0006 #3), seccomp-sandboxed
  unprivileged engine worker, A/B automatic rollback, anonymous update checks with opt-out, and a clean `make smoke`.
  `wcos-open-gate.service` (DN-0005) stays staged disabled by default until DN-0006 + all 24 corpus apps pass.

## Exit criteria

| # | Criterion | Evidence today (host / prior runs) | Still missing for sign-off |
|---|---|---|---|
| 1 | Fail-closed smoke check passes: scanner crash, rules that fail to load, and IPC loss each leave the file blocked (Testing M1 §3a) | Host unit coverage in `suite.toml`: `security.scanner-proto`, `compat.launcher-scan-step`, `compat.launcher-launch-scan`, `compat.launcher-notready`, `compat.launcher-child-start` | Dedicated guest fail-closed smoke run on the sign-off image verifying crash, bad-rules, and IPC-loss cases end to end |
| 2 | D-Bus smoke checks pass for broker, CLI, and scan-hook calls | Host tests: `compat.launcher-scan-step-dbus`, `testing/contracts/test_security_broker_contract.py` (contract 1.2); guest broker observed live on `a6b41156…` (`wcos-security-broker.service` healthy, `PrivateTmp=disconnected`) | Live guest D-Bus smoke check on the sign-off image exercising broker, CLI, and scan-hook calls + open broker cases (A7, A8, L16, guest L11) |
| 3 | EICAR (plain, in zip/7z/cab) and 100% of synthetic detection samples are detected, with zero false positives on files shipped in the image | `security.scanner-proto` covers host scanner tests | Host/guest audit closing EICAR in `zip`/`7z`/`cab` + 100% synthetic sample detection + zero-FP scan across all files shipped in the sign-off image |
| 4 | Engine worker runs unprivileged under seccomp, shown in the guest | Host seccomp/worker tests in `security.scanner-proto` | Guest check on the sign-off image verifying the running engine worker UID/GID (`unprivileged`) and active `Seccomp` mode in `/proc/<pid>/status` |
| 5 | A/B rollback test passes: a corrupted slot B boots slot A automatically | `kernel.ab-rollback.bootcheck` and `kernel.ab-rollback.watchdog` in `suite.toml` (previously passed on Phase 1 systemd image) | Re-verify both A/B rollback tests on the Phase 4 sign-off image / current `main` and record exact results |
| 6 | Update-check test shows no personal data in the request, and no request at all after opt-out | Host harness + unit tests committed (`b9c77cf`, `security.update-privacy-unit` 4/4 PASS in `suite.toml`); `network_quiet.py` verifies whole-system silence when off | Guest run of `security/scanner-proto/guest_update_check/update_privacy_test.py --image <IMAGE>` + `network_quiet.py` PASS on the sign-off image |
| 7 | `make smoke` passes with 0 failed | Latest fast suite has 97 entries in `suite.toml` | Clean-tree `make smoke` at the sign-off commit with `0 failed` |

## Run plan

- **Box (emulation, `QEMU_ACCEL=tcg`):** run the Phase 4 guest checks (Exits 1–6) on the rebuilt sign-off image, plus
  a clean-tree `make smoke` (Exit 7).
- **Test PC (KVM, optional accelerator):** if any heavy guest scan (e.g., full image zero-FP scan or A/B rollback
  repeat) benefits from KVM, record machine, commit, and image SHA-256 alongside box results.
- **Suite promotion:** guest tests stay out of default fast `suite.toml` until they pass on a real image and are
  properly tagged (`slow` / `guest`).

## Sign-off run (to be filled in)

- Image SHA-256: _TBD_
- Commit under test: _TBD_
- Exit 1 (fail-closed smoke): _TBD_
- Exit 2 (D-Bus broker / CLI / scan-hook): _TBD_
- Exit 3 (EICAR plain/zip/7z/cab + synthetic samples + 0 FP on image): _TBD_
- Exit 4 (guest unprivileged + seccomp worker proof): _TBD_
- Exit 5 (`kernel.ab-rollback.bootcheck` & `kernel.ab-rollback.watchdog`): _TBD_
- Exit 6 (`update_privacy_test.py --image` & `network_quiet.py`): _TBD_
- Exit 7 (`make smoke` clean tree): _TBD_

## Known limits, whatever the result

- ClamAV remains deferred (ADR-0006 #3); detection uses YARA + SHA-256 with EICAR generated at test time and
  synthetic samples only (no live malware without owner approval).
- Real-time `fanotify` open gate (DN-0005) stays off by default until DN-0006 app-data partition and all 24 pinned
  corpus apps pass with it enabled.

## Where each criterion stands

| # | State |
|---|---|
| 1 | Open — host unit tests pass; awaiting guest fail-closed smoke run on rebuilt image |
| 2 | Open — contract/host tests pass; awaiting live guest D-Bus smoke run on rebuilt image |
| 3 | Open — awaiting EICAR archive (`zip`/`7z`/`cab`), synthetic-sample, and zero-FP image scan |
| 4 | Open — awaiting guest proof of unprivileged + seccomp worker |
| 5 | Open — `kernel.ab-rollback.*` in `suite.toml`; awaiting rerun on Phase 4 sign-off image |
| 6 | Open — host harness (`security.update-privacy-unit`) passing; awaiting guest run on rebuilt image |
| 7 | Open — awaiting clean-tree `make smoke` (0 failed) at sign-off commit |
