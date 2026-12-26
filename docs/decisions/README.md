# Decision notes
<!-- SPDX-License-Identifier: MPL-2.0 -->

Short notes of the rulings the teams work under, one Markdown file per decision. Teams **check
this folder before starting work** and **add a note whenever a ruling is made** (by tjt5560 or the
Coordinator). Longer design reasoning stays in the ADRs under [docs/adr/](../adr/); a note here
links to it.

## Format

File name: D-NNNN-short-slug.md, with the next free number.

Each note has:

- id: D-NNNN
- date: the day the ruling was made (YYYY-MM-DD)
- owner: who made the ruling (tjt5560 or Coordinator)
- status: accepted or superseded (a superseded note says which note replaces it, as "superseded by D-NNNN")
- Decision: what was decided, in one to four sentences
- Why: the reason
- Links: source commits (short hashes) or docs

When a ruling changes, do not rewrite the old note: mark it superseded by the new note and add the
new note. Claim docs/decisions/ in [WORKBOARD.md](../WORKBOARD.md) before adding notes, keep the
index below in step, and commit with the trailer "No-Test: docs only".

## Index

| Note | Title | Date | Owner | Status |
|---|---|---|---|---|
| [D-0001](D-0001-scanner-fail-mode.md) | Scanner fail mode is closed | 2026-12-14 | tjt5560 | accepted |
| [D-0002](D-0002-security-ipc-dbus.md) | Security IPC is D-Bus | 2026-12-14 | tjt5560 | accepted |
| [D-0003](D-0003-scanning-engine.md) | Scanning engine: YARA plus SHA-256 signatures | 2026-12-14 | tjt5560 | accepted |
| [D-0004](D-0004-firewall-defaults.md) | Firewall defaults: deny inbound, allow outbound | 2026-12-14 | tjt5560 | accepted |
| [D-0005](D-0005-product-name.md) | Product name stays WCOS for now | 2026-12-14 | tjt5560 | accepted |
| [D-0006](D-0006-next-apps.md) | Next apps to support | 2026-12-14 | tjt5560 | accepted |
| [D-0007](D-0007-malware-lab.md) | No malware lab for now | 2026-12-14 | tjt5560 | accepted |
| [D-0008](D-0008-search-provider.md) | Neutral search choice on first boot | 2026-12-14 | tjt5560 | accepted |
| [D-0009](D-0009-update-checks.md) | Update checks are anonymous and on by default | 2026-12-14 | tjt5560 | accepted |
| [D-0010](D-0010-ab-updates-timeline.md) | A/B updates stay on the current timeline | 2026-12-14 | tjt5560 | accepted |
| [D-0011](D-0011-funding.md) | Funding: open source and community | 2026-12-14 | tjt5560 | accepted |
| [D-0012](D-0012-licence-mpl-dco.md) | Project licence is MPL-2.0 with DCO | 2026-12-14 | tjt5560 | accepted |
| [D-0013](D-0013-local-ai-optional-package.md) | Local AI memory ships as an optional package | 2026-12-15 | tjt5560 | accepted |
| [D-0014](D-0014-installer-recommends-optional-packages.md) | The installer recommends optional packages | 2026-12-15 | tjt5560 | accepted |
| [D-0015](D-0015-friendly-assistant-interface.md) | The assistant has a friendly built-in interface | 2026-12-15 | tjt5560 | accepted |
| [D-0016](D-0016-live-usb-ai-off-by-default.md) | Live USB trial: the AI model is off by default | 2026-12-15 | tjt5560 | accepted |
| [D-0017](D-0017-ai-addon-sysext-format.md) | AI add-on format: systemd system extension | 2026-12-15 | Coordinator | accepted |
| [D-0018](D-0018-ai-addon-data-partition.md) | AI add-on data partition | 2026-12-15 | Coordinator | accepted |
| [D-0019](D-0019-ai-addon-first-run-page.md) | AI add-on offer after first boot | 2026-12-15 | Coordinator | accepted |
| [D-0020](D-0020-ai-addon-vault-encryption.md) | AI memory vault encryption | 2026-12-15 | Coordinator | accepted |
| [D-0021](D-0021-ai-addon-distribution.md) | AI add-on distribution | 2026-12-15 | Coordinator | accepted |
| [D-0022](D-0022-ai-addon-models-and-licences.md) | One model per tier, MIT/Apache only | 2026-12-15 | Coordinator | accepted |
| [D-0023](D-0023-ai-addon-no-windows-app-access.md) | Windows apps get no access to the AI add-on | 2026-12-15 | Coordinator | accepted |
| [D-0024](D-0024-ai-addon-assistant-or-memory-only.md) | Assistant-only and memory-only setups | 2026-12-15 | Coordinator | accepted |
| [D-0025](D-0025-ai-addon-notes-retention-backup.md) | AI memory notes retention and backup | 2026-12-15 | Coordinator | accepted |
| [D-0026](D-0026-ai-addon-signing-key.md) | AI add-on signing key | 2026-12-15 | Coordinator | accepted |
| [D-0027](D-0027-ai-low-tier-memory-only-trial.md) | Low-tier PCs get memory-only search in the trial | 2026-12-15 | Coordinator | accepted |
| [D-0028](D-0028-ai-top-tier-model-open.md) | Top-tier model stays open until speed tests | 2026-12-15 | Coordinator | accepted |
| [D-0029](D-0029-phase1-exit6-met.md) | Phase 1 Exit 6 met at e155d27 | 2026-12-15 | Coordinator | accepted |
| [D-0030](D-0030-rust-approved.md) | Rust approved; first crate is wcos-verify | 2026-12-15 | tjt5560 | accepted |
| [D-0031](D-0031-rust-vendoring-and-corpora.md) | Rust vendoring and corpus size | 2026-12-15 | Coordinator | accepted |
| [D-0032](D-0032-verifier-verdicts-broker-store.md) | Verifier returns verdicts; broker keeps the A/B store; Python stays the reference | 2026-12-15 | Coordinator | accepted |
| [D-0033](D-0033-verifier-exit-codes.md) | Verifier CLI exit codes 0/1/2 | 2026-12-15 | Coordinator | accepted |
| [D-0034](D-0034-ci-host.md) | CI host is GitHub Actions on the public mirror | 2026-12-15 | Coordinator | accepted |
| [D-0035](D-0035-gitleaks-config-owner.md) | Testing owns .gitleaks.toml | 2026-12-15 | Coordinator | accepted |
| [D-0036](D-0036-licence-allowlist.md) | Licence allow-list for third-party code | 2026-12-15 | Coordinator | accepted |
| [D-0037](D-0037-test-pc-build-runner.md) | The test PC is the heavy build and test runner | 2026-12-15 | tjt5560 | accepted |
| [D-0038](D-0038-phase1-closed.md) | Phase 1 closed | 2026-12-16 | Coordinator | accepted |
