# WCOS project plan (charter)

Source: tjt5560's charter, Dec 14, 2026. "M" = month from project start (M0 = Dec 2026).

## Architecture

Hybrid: **modified Linux kernel** (Rust microkernel later, if ever justified) + **Wine-derived
Win32/Win64 layer** + **first-party Windows-like shell** on a Wayland compositor. See
[ARCHITECTURE.md](ARCHITECTURE.md).

## Teams and milestones

| # | Team | M1 | M2 | M3 | M4 |
|---|---|---|---|---|---|
| 1 | Kernel & Core Systems | **M6** Bootable base kernel with process/memory/thread management hosting the compat layer | **M12** NT-style object manager, handle table, synchronization | **M24** Production scheduler, security model, crash dumps | **M36** Hardened kernel, Secure Boot/TPM |
| 2 | Win32/Win64 Compatibility | **M6** PE loader + core Win32 subset for simple apps | **M14** Broad Win32/COM/registry/installer coverage | **M24** DirectX translation, .NET, WinRT subset; high success on target corpus | **M36** Ongoing API chase + edge cases |
| 3 | Graphics & Display | **M8** Basic compositor and window manager | **M16** High-perf DirectX/Vulkan path, multi-monitor, DPI, fonts | **M28** HDR, VRR, low-latency games | **M36** Feature parity + optimizations |
| 4 | Shell & UX | **M9** Functional Explorer, taskbar, Start menu, desktop | **M15** Complete core shell (dialogs, menus, Settings) | **M24** High-fidelity polish + accessibility | **M36** Differentiated improvements, still familiar |
| 5 | Drivers & Hardware | **M6** Boot + basic I/O via base-kernel drivers | **M14** Excellent laptop/desktop support | **M26** Competitive GPU/storage; initial Windows driver layer | **M36** Broad coverage + driver updates |
| 6 | Testing & Compatibility | **M4** Automated test farm for smoke tests | **M12** Continuous regression + AppDB | **M24** Full 500+ app corpus on every change | **M36** Predictive testing + telemetry |
| 7 | Security & Trust + Built-in Security Suite | **M10** Secure Boot + code signing; **suite:** on-demand and scheduled scanner (YARA rules / SHA-256, ClamAV-format optional), quarantine, nftables firewall with per-app rules | **M18** Sandboxing, privilege separation, rapid patches; **suite:** real-time fanotify scanning, process monitor (BPF-LSM) for native and Windows apps, behavioural rules, signed automatic definition updates (A/B rollback), Security Center UI v1 in Settings | **M30** Stronger-than-Windows defaults; **suite:** ML/heuristics, ransomware protection (controlled folders), exploit protection incl. CET/shadow stacks and W^X policy, sandboxing ties | **M36** Mature vuln response + enterprise features; **suite:** enterprise policy, tamper protection, opt-in cloud reputation |
| 8 | Installer/Updates/Deployment | **M12** Graphical installer | **M20** A/B atomic updates with rollback | **M30** Enterprise tools | **M36** Polished first-boot/update experience |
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
| **M14–M18** | Daily-driver alpha | Compat M2, Drivers M2, Shell M2, Graphics M2, Security M2 (M18), Kernel M2: team members use WCOS as their main machine; installer (M12) and update channel exist; built-in security suite M2 (real-time protection, Security Center v1) |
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
