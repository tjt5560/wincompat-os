# WCOS project plan (charter)
<!-- SPDX-License-Identifier: MPL-2.0 -->

Source: tjt5560's charter, Dec 14, 2026. "M" = month from project start (M0 = Dec 2026).

## Project summary

**WCOS** (working name) is a free, open-source operating system that runs many Windows applications while giving you a smoother, more private, and more transparent desktop experience.

WCOS aims to close that gap with:
- **Strong Windows application compatibility** so familiar programs just work
- **A clean, modern desktop** that feels smooth and responsive (fast scrolling, instant theme switching, thoughtful animations)
- **Privacy by default** — no forced accounts, telemetry only if you opt in
- **Built-in security** that protects without constant nagging
- **Easy to try** — excellent dual-boot and live experience so you can test it safely
- **Fully open source** with a clear clean-room process, so the community can trust and improve it

Full text: [README.md](../README.md#about-wcos).

## Architecture

Hybrid: **modified Linux kernel** (Rust microkernel later, if ever justified) + **Wine-derived
Win32/Win64 layer** + **first-party Windows-like shell** on a Wayland compositor. See
[ARCHITECTURE.md](ARCHITECTURE.md).

## User priorities (owner research input, Dec 14, 2026)

Source: the owner's summary of Feedback Hub items, surveys and common complaints from 2025–2026.
**Vote counts are owner-reported and not independently verified**; "not reported" means no count
was supplied. Windows is a behaviour reference only (clean-room rules unchanged).

| Rank | Priority | Votes (owner-reported) | Delivered by (team, milestone) | State on Dec 14, 2026 |
|---|---|---|---|---|
| 1 | Movable taskbar (top, left, right, bottom) | `24k | Shell M1 (M9), criteria P1–P3 | spec + working mockup, 6 test cases |
| 2 | Recommended section in Start fully hideable/removable | `17k | Shell M1 (M9), P4–P5 | spec + mockup (removed from the DOM, tested) |
| 3 | Search with the user's preferred provider; no forced engine | not reported | Shell M1 (P8–P9), Installer M1 first-boot choice screen (M12) | spec + mockup; provider policy needs the owner |
| 4 | Proper never-combine taskbar icons (with labels) | not reported | Shell M1, P6–P7 | spec + mockup (horizontal and vertical) |
| 5 | Zero ads, zero bloatware, easy local accounts (no forced online account) | not reported | Shell M1 (P11), Installer M1 (local account default, no bundled apps, M12), [ADR-0005](adr/0005-privacy-defaults.md) | specs; mockup test shows no ad surfaces |
| 6 | Minimal or no telemetry, strong privacy by default | not reported | Security M1 (M10) and ADR-0005 policy; Installer M1 privacy screen; suite architecture section 12 | policy + specs; shell makes zero network requests (tested) |
| 7 | Stability and reliability over flashy features | not reported | every team; [ADR-0004](adr/0004-reliability-and-fault-isolation.md); Testing M1 (M4) gates | fuzz, ASan/UBSan, fault injection and -smp 4 in smoke |
| 8 | Fast, responsive, low resource use | not reported | budgets in team specs (shell idle RAM ≤ 250 MB, suite idle CPU ≤ 0.5%), measured in the farm | budgets written, not yet measured |
| 9 | Familiar Windows-like UI for everyday users | not reported | Shell M1 principle 1; usability studies | unchanged |
| 10 | Customization (taskbar position, Start layout, …) | not reported | Shell M1 Personalization page (pulled forward from Settings in Shell M2, M15) | mockup page works |
| 11 | Built-in full security suite, no third-party AV | not reported | Security M1 (M10) scanner, quarantine, firewall; M2 (M18) real-time | prototype with fuzz and fault-injection tests |
| 12 | Reliable updates that don't break things | not reported | Installer M1 (A/B-ready layout, M12); A/B with automatic rollback on the current timeline (M20); the move to M14 was **not approved** (owner, Dec 14, 2026); definitions A/B in suite M2 | design in ARCHITECTURE.md "Update model" |

## Product direction (added Dec 14, 2026)
Official product goals, target users and design principles approved by tjt5560 live in `docs/PRODUCT_DIRECTION.md`. Desktop themes and feel: `docs/design/DESKTOP_THEMES.md`. Public-facing roadmap: [ROADMAP.md](ROADMAP.md).

## Reliability principles

Details in [ARCHITECTURE.md](ARCHITECTURE.md) "Reliability model" and ADR-0004. Honest framing:
WCOS stays Linux-based, not a microkernel, with no formal-verification claim; seL4 and MINIX 3 are
references for design habits, applied where Linux allows.

1. **Modularity:** clear interfaces, black-box components, no reaching into another team's internals.
2. **Fault isolation in three tiers:** kernel, supervised user-mode services (systemd restart and
   watchdog; MINIX 3-style self-healing), sandboxed apps; user-space drivers (FUSE, libinput,
   UIO/VFIO, libusb) and eBPF where practical; no out-of-tree kernel modules in M1–M2.
3. **Incremental, tested development:** every change ships a test; QEMU is used heavily; commits
   are small and bisectable.
4. **Strict error handling:** values not exceptions-as-flow (errno / `Result` / `ErrorOr`+`TRY`);
   a failure never looks like a success or a finding.
5. **Test at every boundary:** unit, integration, fault injection, fuzzing (PE loader, IPC, rule
   parser, settings files), sanitizers (ASan/UBSan).
6. **Features need a userland use case**; no feature "because we can".
7. **SMP from day one:** QEMU boots use `-smp 4`.
8. **Clean-room practices stay in force** ([CLEAN_ROOM_AND_IP_GUIDELINES.md](CLEAN_ROOM_AND_IP_GUIDELINES.md)).

## Explicit non-goals

- **No advertising or promotion surfaces** (no ads, suggested apps, sponsored search, upsells).
- **No telemetry by default.** Any data sharing is opt-in, itemised, and visible; diagnostics stay local.
- **No forced online account.** The default install is local and works offline.
- **No bundled third-party apps, trialware or "recommended software".**
- **No default search engine or search revenue deal** (confirmed by the owner, Dec 14, 2026: neutral choice screen on first boot).
- No microkernel or "verified OS" claims; no unbreakable-security marketing.

## Re-sequenced delivery order (revision of Dec 14, 2026)

Month numbers are the charter's and assume the staffed plan. The order of work *inside* them
changes so the high-vote items and privacy/stability land first. Items marked **proposed** move
a charter date and need the owner's approval.

| Wave | When | What lands (in priority order) | Moves |
|---|---|---|---|
| **0 Foundations** | now – M2 | Wine bring-up harness (done) and corpus growth; reliability and privacy ADRs; fuzz, sanitizer, fault-injection and `-smp 4` gates in smoke; shell personalization mockup and specs; systemd-based QEMU guest image (prerequisite for supervision, update and egress tests) | new: gates and guest image |
| **1 Core that must not break** | M1 – M9 | Testing M1 farm incl. fuzz/QEMU (M4); Kernel M1 (M6); Compat M1 (M6); **Shell M1: taskbar edges, removable Recommended, never-combine, search choice and the Personalization page are built before Explorer polish** (M9); Security M1 privacy defaults designed in | Shell Personalization page moves from M15 to M9 |
| **2 Daily-use trust** | M10 – M14 | Security M1 scanner, quarantine and firewall as supervised services (M10); Installer M1 with **local account default, privacy screen, search choice, no bundled apps** (M12); settings schema shared by shell and installer | none |
| **3 Updates you can trust** | M12 – M14 | A/B updates with automatic rollback and boot-health check | A/B stays at M20 on the current timeline; the proposed move to M14 was **not approved** (owner, Dec 14, 2026), revisit after installer basics are solid |
| **4 Alpha hardening** | M14 – M18 | Compat M2 coverage; Security M2 real-time protection with degraded-mode behaviour (**fail-closed**, owner decision Dec 14, 2026, for M1 and beyond) and signed anonymous definition updates; Settings and Security Center (M15–M18) | none |
| **5 Flashy / later** | M24 – M36 | DirectX/HDR/VRR/low-latency games (Graphics M3, M28); high-fidelity visual polish (Shell M3, M24); ML heuristics and cloud reputation (Security M3–M4, opt-in); differentiated shell features (M36) | explicitly after reliability and privacy gates are met |

Rule for conflicts: if a flashy item and a reliability or privacy gate compete for the same
people, the gate wins. No wave starts a feature whose predecessor's tests are red.

## Teams and milestones

| # | Team | M1 | M2 | M3 | M4 |
|---|---|---|---|---|---|
| 1 | Kernel & Core Systems | **M6** Bootable base kernel with process/memory/thread management hosting the compat layer | **M12** NT-style object manager, handle table, synchronization | **M24** Production scheduler, security model, crash dumps | **M36** Hardened kernel, Secure Boot/TPM |
| 2 | Win32/Win64 Compatibility | **M6** PE loader + core Win32 subset for simple apps | **M14** Broad Win32/COM/registry/installer coverage | **M24** DirectX translation, .NET, WinRT subset; high success on target corpus | **M36** Ongoing API chase + edge cases |
| 3 | Graphics & Display | **M8** Basic compositor and window manager | **M16** High-perf DirectX/Vulkan path, multi-monitor, DPI, fonts | **M28** HDR, VRR, low-latency games | **M36** Feature parity + optimizations |
| 4 | Shell & UX | **M9** Functional Explorer, taskbar, Start menu, desktop, **plus the owner's top customization requests (taskbar on any edge, removable Recommended, never-combine, search-provider choice) and a minimal Personalization/Privacy settings page** | **M15** Complete core shell (dialogs, menus, Settings) | **M24** High-fidelity polish + accessibility | **M36** Differentiated improvements, still familiar |
| 5 | Drivers & Hardware | **M6** Boot + basic I/O via base-kernel drivers | **M14** Excellent laptop/desktop support | **M26** Competitive GPU/storage; initial Windows driver layer | **M36** Broad coverage + driver updates |
| 6 | Testing & Compatibility | **M4** Automated test farm for smoke tests | **M12** Continuous regression + AppDB | **M24** Full 500+ app corpus on every change | **M36** Predictive testing + telemetry |
| 7 | Security & Trust + Built-in Security Suite | **M10** Secure Boot + code signing; **privacy by default (no cloud lookups, anonymous definition updates, no upsell UI), supervised services;** **suite:** on-demand and scheduled scanner (YARA rules / SHA-256, ClamAV-format optional), quarantine, nftables firewall with per-app rules | **M18** Sandboxing, privilege separation, rapid patches; **suite:** real-time fanotify scanning, process monitor (BPF-LSM) for native and Windows apps, behavioural rules, signed automatic definition updates (A/B rollback), Security Center UI v1 in Settings | **M30** Stronger-than-Windows defaults; **suite:** ML/heuristics, ransomware protection (controlled folders), exploit protection incl. CET/shadow stacks and W^X policy, sandboxing ties | **M36** Mature vuln response + enterprise features; **suite:** enterprise policy, tamper protection, opt-in cloud reputation |
| 8 | Installer/Updates/Deployment | **M12** Graphical installer, **local account by default, first-boot privacy screen (all off), neutral search choice** | **M20 (proposed: M14)** A/B atomic updates with automatic rollback | **M30** Enterprise tools | **M36** Polished first-boot/update experience |
| 9 | Legal/Clean-room | Processes from day one, ongoing ([CLEAN_ROOM_AND_IP_GUIDELINES.md](CLEAN_ROOM_AND_IP_GUIDELINES.md), canonical; summary in [LEGAL_CLEANROOM.md](LEGAL_CLEANROOM.md)) | | | |
| 10 | DevEx/Tooling/Infra | CI/CD, builds, debugging from day one | | | |

## Built-in security suite (added Dec 14, 2026)

tjt5560 asked for a complete built-in security suite comparable in scope to the protection Windows
users expect from Windows Defender or Bitdefender, as a first-class subsystem of team 7. Scope:
real-time file and process scanning; signature plus behavioural/heuristic detection; inbound and
outbound firewall; exploit protection and memory-safety features; scheduled and on-demand scans;
quarantine and remediation; automatic definition updates; kernel and process-model integration
covering Windows apps and native processes; low performance impact; an original but familiar
Security Center in Settings; opt-in, privacy-respecting telemetry.

| Milestone | Due | Deliverable (suite part) | Why this timing |
|---|---|---|---|
| M1 | M10 | Secure Boot + signing (original), on-demand/scheduled scanner, quarantine, nftables firewall | signing and installer (M12) share key handling; scanner usable before real-time hooks exist |
| M2 | M18 | real-time scanning, process monitor, behavioural rules, signed automatic definition updates, Security Center v1 | needs Settings (Shell M2, M15) and the update channel; part of the daily-driver alpha |
| M3 | M30 | ML/heuristics, ransomware protection, CET/shadow stacks, exploit-protection policy, sandboxing ties | builds on Security M2 sandboxing and Kernel M3 security model |
| M4 | M36 | enterprise policy, tamper protection, opt-in cloud reputation | aligns with enterprise tools (Installer M3) and 1.0 RC |

Integration points for the suite: first bootable system (M6–M9) is unchanged; M1 of the suite
(M10) follows it. Daily-driver alpha (M14–M18) requires suite M2 real-time protection and
Security Center v1. Public beta (M24–M28) requires suite M2 complete and M3 in progress. 1.0 RC
(M36) requires suite M4.

Documents: [security/M1_SPEC.md](../security/M1_SPEC.md),
[security/M2_M4_ROADMAP.md](../security/M2_M4_ROADMAP.md),
[security/SECURITY_SUITE_ARCHITECTURE.md](security/SECURITY_SUITE_ARCHITECTURE.md),
[security/KERNEL_CONFIG_PROPOSAL.md](security/KERNEL_CONFIG_PROPOSAL.md),
prototype [security/scanner-proto/](../security/scanner-proto/). Clean-room rules for the suite:
[CLEAN_ROOM_AND_IP_GUIDELINES.md](CLEAN_ROOM_AND_IP_GUIDELINES.md) section 13.

## Integration points

| Window | Integration milestone | Must be true (exit criteria) |
|---|---|---|
| **M6–M9** | First bootable system | Kernel M1 + Drivers M1 + Compat M1 + Graphics M1 (M8) + Shell M1 (M9): boots on QEMU and 2 reference PCs into the WCOS shell; the M1 app corpus (50 simple apps) launches from Explorer/Start; Testing M1 farm gates every merge |
| **M14–M18** | Daily-driver alpha | Compat M2, Drivers M2, Shell M2, Graphics M2, Security M2 (M18), Kernel M2: team members use WCOS as their main machine; installer (M12) and update channel exist; **A/B updates with automatic rollback (M20; proposed move to M14 not approved)**; privacy and reliability gates met (no telemetry by default, supervised services, fuzz and fault-injection suites green); built-in security suite M2 (real-time protection, Security Center v1) |
| **M24–M28** | Public beta | Compat M3 (DirectX/.NET), Graphics M3, Shell M3 incl. accessibility, Testing M3 (500+ apps per change), Kernel M3 crash dumps, A/B updates (M20) |
| **M36** | 1.0 RC | All M4s; Secure Boot/TPM-hardened kernel; mature vulnerability response |

## M0 bootstrap (done, Dec 14, 2026)

See README "Status". Key result: a WCOS-configured Linux 7.3.9 kernel boots in QEMU and executes a
Windows PE (`hello_min.exe`) via binfmt_misc and the clean-room loader prototype.

## Legal and IP

Clean-room, code, UI/asset, trademark, contribution and incident rules are defined in
[CLEAN_ROOM_AND_IP_GUIDELINES.md](CLEAN_ROOM_AND_IP_GUIDELINES.md). Licensing proposals are in
[OPEN_SOURCE.md](OPEN_SOURCE.md).

## Planning assumptions

- Staffing estimates per team are in each team's `M1_SPEC.md`; total M1 headcount ≈ 60 engineers
  plus legal and program management. **Today the project is one shared box and one AI assistant**;
  dates assume the staffed plan, not the current reality (see [NEXT_ACTIONS.md](NEXT_ACTIONS.md)).
- Dependencies and the critical path: [DEPENDENCIES.md](DEPENDENCIES.md).
