<!-- SPDX-License-Identifier: MPL-2.0 -->
# Built-in security suite — M2 to M4 roadmap specs (short)

Companion to [M1_SPEC.md](M1_SPEC.md). Architecture:
[docs/security/SECURITY_SUITE_ARCHITECTURE.md](../docs/security/SECURITY_SUITE_ARCHITECTURE.md).
Dates follow the 36-month plan in [docs/PROJECT_PLAN.md](../docs/PROJECT_PLAN.md).

## M2 (due M18, daily-driver alpha window M14–M18)

Scope:
- **Real-time protection:** fanotify permission events (`FAN_OPEN_EXEC_PERM` or
  `FAN_OPEN_PERM`, to be chosen after a guest test, because the first most likely misses programs Wine
  starts itself; and `FAN_CLOSE_WRITE`)
  dispatched by `wcos-secd` to the sandboxed engine; verdict cache; exclusions.
- **Process monitor:** BPF-LSM exec/fork/exit/rename/connect events; Wine process map (PID,
  prefix, wineserver, PE path) so Windows apps and native processes appear in one view.
- **Fail-closed real-time scanning (project-owner decision, 2026-12-14):** if a scan fails or cannot finish
  (engine unavailable, crash, timeout, protocol error), the access is **blocked** and the status
  shows protection as degraded. The earlier fail-open recommendation is superseded.
- **Behavioural rules v1:** simple, explainable rules (e.g. a process rapidly rewriting many
  documents; autorun writes), producing `suspicious` alerts.
- **Automatic definition updates:** signed manifests, A/B slots, automatic rollback, jittered
  schedule, offline update file.
- **Security Center UI v1** in Settings (Shell M2, M15): protection status, scan buttons,
  protection history, quarantine, firewall, updates, telemetry toggle (off). Original design.
- **AMSI-compatible provider stub** in the Wine fork (public AMSI docs only), forwarding buffers
  to the broker over D-Bus (project-owner decision, 2026-12-14; see the D-Bus migration plan in
  [ENGINE_BROKER_IPC.md](../docs/security/ENGINE_BROKER_IPC.md)).
- Privilege separation complete: unprivileged seccomp-sandboxed engine, minimal broker.

Acceptance (measurable):
1. Real-time: EICAR written to disk or downloaded is detected and quarantined within 2 s;
   executing an EICAR-bearing PE fixture is blocked.
2. Overhead: ≤ 5% on a standard compile workload and ≤ 10% on app launch time with real-time on.
3. Process monitor: sees ≥ 99% of exec events in a scripted workload of 10,000 execs, including
   Wine-launched Windows apps, and attributes each Wine process to its prefix.
4. Updates: a signed update activates without reboot; a corrupted or wrongly signed update is
   rejected; a crashing definition set is rolled back automatically within 5 minutes.
5. Engine sandbox: a deliberately crashing parser in a test worker cannot open files, exec, or
   use the network (seccomp test).
6. UI: 8 of 10 new users find protection status and run a quick scan without help in ≤ 2 min.
7. Kernel config proposal merged and verified in smoke tests.
8. Fail-closed: with the engine stopped or failing, an open or execute that needs a scan is
   blocked (not allowed), and the Security Center shows a visible degraded status.

Dependencies: Kernel (fanotify permissions, BPF-LSM, cgroup BPF), Compat (AMSI provider hook,
Wine process info), Shell (Settings, notifications), Installer/Updates (definition channel),
Testing (lab).

## M3 (due M30, public beta window M24–M28)

Scope:
- **Heuristics / ML:** static PE feature model trained on licensed corpora; combined scoring.
- **Ransomware protection:** controlled folders — only allowed apps may modify protected user
  folders (Documents, Pictures, Desktop, Wine prefix user folders); mass-change detection with
  automatic block; optional snapshots of protected folders for rollback (evaluate btrfs/snapper).
- **Exploit protection:** per-app settings for ASLR hardening, DEP/W^X (MDWE), CET shadow stacks
  where hardware and binaries support them, seccomp profiles; defaults stronger than typical
  consumer settings.
- **Sandboxing ties** with Security M2/M3: run suspicious downloads in a restricted sandbox.
- **Script-host scanning** through the AMSI-compatible provider.

Acceptance:
1. Detection: 100% of EICAR (generated at test time, plain and in archives) and of the synthetic
   detection corpus detected, with ≤ 0.01% false positives on the clean corpus (corpus refreshed
   quarterly). The earlier ≥ 98% real-malware lab-corpus target is not measurable: there is no
   malware-lab budget (project-owner decision, 2026-12-14).
2. Ransomware simulation (harmless simulator written by Testing) in 20 scenarios: ≥ 18 blocked
   before more than 50 user files are modified; protected-folder rollback restores originals.
3. Shadow stack enabled for supported native binaries on CET hardware; no regressions in the
   compat corpus.
4. Performance budgets from M2 still met with all protections on.

## M4 (due M36, 1.0 RC)

Scope:
- **Enterprise policy:** central configuration (managed settings file / MDM-style), enforced
  exclusions, scan schedules, update sources. Fail-closed is the default at every milestone
  (project-owner decision, 2026-12-14); enterprise policy may not switch it to fail-open.
- **Tamper protection:** suite services, definitions and policy protected from admin-less
  changes and from malware; IMA appraisal of suite binaries.
- **Cloud reputation (opt-in):** hash lookup for unknown files, privacy-preserving (no paths,
  rotating ID), only if telemetry policy allows.
- Integration with mature vulnerability response (Security M4).

Acceptance:
1. Policy applied and enforced on 100 managed test machines; local users cannot weaken it.
2. Tamper tests: simulated malware attempts to stop services, alter definitions or add exclusions
   fail without admin authentication; all attempts logged.
3. Cloud reputation, when enabled, adds measurable detection on unknown samples without sending
   file names, paths or contents; disabled by default.
4. Independent security review / penetration test of the suite passed or findings fixed.

## Privacy and reliability gates (owner priorities, Dec 14, 2026)

These apply on top of each milestone's scope and acceptance criteria; a milestone is not done
while a gate is open. Rationale: [ADR-0004](../docs/adr/0004-reliability-and-fault-isolation.md),
[ADR-0005](../docs/adr/0005-privacy-defaults.md), [architecture section 12](../docs/security/SECURITY_SUITE_ARCHITECTURE.md).

| Milestone | Privacy gate | Reliability gate |
|---|---|---|
| **M2** (M18) | Automatic definition updates are stateless anonymous GETs (no ID, no inventory); telemetry toggle ships **off**; Security Center has no ads, upsell, trial or scare content; behavioural rules run locally and never upload | Every service supervised (restart ≤ 2 s, watchdog); engine unavailable or scan failed ⇒ access **blocked**, with a visible degraded status (fail-closed, project-owner decision, 2026-12-14); crash loop after a definition update ⇒ automatic rollback ≤ 5 min; fuzz targets for fanotify event parsing, broker IPC, manifests and the AMSI-compatible provider; fault injection for update activation |
| **M3** (M30) | ML/heuristic models are signed files evaluated locally; no file data is uploaded for scoring; ransomware-protection snapshots stay local | Model or rule load failure ⇒ previous model kept, scan continues with signatures; protected-folder logic cannot block the whole desktop (bounded prompts, safe default allow-list for system components) |
| **M4** (M36) | Cloud reputation is opt-in only, off by default, separate consent from telemetry, and sends no names, paths or contents; policy files can only tighten privacy, never enable collection without a visible user-facing notice | Tamper protection cannot lock the user out (documented recovery path from the installer media); fail-closed stays the default (project-owner decision, 2026-12-14), it is not only an enterprise option |
