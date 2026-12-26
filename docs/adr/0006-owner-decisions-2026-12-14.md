# ADR-0006: Owner decisions 2026-12-14
<!-- SPDX-License-Identifier: MPL-2.0 -->

- Status: accepted, Dec 14, 2026
- Context: several design choices were left open or set only as interim defaults by the
  coordinator. The project owner settled all of them on Dec 14, 2026. This ADR records each
  decision and a short reason. Where an older doc or spec says "pending" or "interim", this ADR
  wins.
- Related: [PRODUCT_DIRECTION.md](../PRODUCT_DIRECTION.md) "Decisions (2026-12-14)",
  [ROADMAP.md](../ROADMAP.md), [NEXT_ACTIONS.md](../NEXT_ACTIONS.md),
  [OPEN_SOURCE.md](../OPEN_SOURCE.md), [ADR-0005](0005-privacy-defaults.md)

## Decisions

| # | Topic | Decision | Why |
|---|---|---|---|
| 1 | Scanner fail mode | **Closed**: if a scan fails or cannot finish, the file is blocked, not allowed. Applies to M1 and beyond, including real-time scanning later. | A file the scanner could not check must not be treated as clean. This is the safer default. |
| 2 | Security IPC | **D-Bus** for the broker API used by the UI and CLI. | D-Bus is the standard on Linux desktops, fits a hybrid Linux/Windows-app system, and works well with systemd and polkit. |
| 3 | Scanning engine | **YARA** for custom rules plus a **lightweight signature approach based on SHA-256** hashes. Full **ClamAV** integration is deferred and kept as a future option. | Matches what the prototype already does, keeps a permissive engine licence (YARA is BSD-3-Clause), and avoids the GPL-2.0 and large-database costs of ClamAV for now. |
| 4 | Firewall defaults | **Deny inbound by default, allow outbound.** A simple per-app prompt or rule UI comes later. The firewall stays **quiet when healthy**. | Blocks unasked-for connections from outside without breaking apps that need the network. Fits "security that stays quiet when healthy". |
| 5 | Product name | Keep **"WCOS"** as the working name for now. Revisit before any major public marketing. | No need to choose a final name yet; a trademark search is still needed before marketing. |
| 6 | Next apps | **Notepad++** (done: 19/19 guest checks pass under Wine on the WCOS kernel in emulated QEMU), then **7-Zip** (in progress), **PuTTY**, **WinSCP**, and a simple **browser or PDF reader** if feasible. | Builds from apps that already work toward everyday tools, one verified app at a time. |
| 7 | Malware lab | **No budget for now.** Test only with **EICAR** (generated at test time) and **synthetic** samples. A real malware lab needs explicit future approval. | Avoids cost and risk while the scanner is still a prototype. |
| 8 | Search provider | A **neutral choice screen on first boot**; no default engine is forced. The user picks. | Confirms the ADR-0005 "no default engine, no search deal" policy. |
| 9 | Update checks | **Anonymous**, **on by default**, with an **easy opt-out**. No personal data. | Unpatched systems are the bigger risk, and the request carries no user data. Settles ADR-0005 item 7. |
| 10 | A/B updates | Stay on the **current timeline** (not moved to M14 yet). Revisit after the installer basics are solid. | The installer comes first; safe updates build on it. |
| 11 | Funding | **Open source and community**, with optional future **donations or sponsorships**. **No commercial plans** at this stage. | Keeps the project free of ads, bundled offers and search deals. Settles the funding note in ADR-0005. |

## Consequences

- Security work uses D-Bus, fail-closed behaviour, and YARA + SHA-256; ClamAV is not planned for now.
- No real malware is downloaded or stored; detection rates on real malware cannot be measured yet.
- Team specs under `security/`, `docs/security/`, `compat/`, `kernel/` and `testing/` are updated by
  their owners to match these decisions.
