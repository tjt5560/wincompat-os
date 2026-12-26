# Team dependencies and critical path
<!-- SPDX-License-Identifier: MPL-2.0 -->

Arrow `A --> B` means "B needs A's deliverable". Labels are the milestone that provides it.

```mermaid
flowchart LR
  LEGAL["9 Legal / Clean-room<br/>process: day 1"]
  DEVEX["10 DevEx<br/>CI, builds: day 1"]
  TEST1["6 Testing M1<br/>smoke farm (M4)"]
  KER1["1 Kernel M1<br/>bootable kernel (M6)"]
  DRV1["5 Drivers M1<br/>boot + basic I/O (M6)"]
  CMP1["2 Compat M1<br/>PE loader + Win32 subset (M6)"]
  GFX1["3 Graphics M1<br/>compositor + WM (M8)"]
  SHL1["4 Shell M1<br/>desktop, taskbar, Start, Explorer (M9)"]
  SEC1["7 Security M1<br/>Secure Boot + signing (M10)"]
  INS1["8 Installer M1<br/>graphical installer (M12)"]
  KER2["1 Kernel M2<br/>object manager, handles (M12)"]
  CMP2["2 Compat M2<br/>COM, registry, installers (M14)"]
  ALPHA(["Daily-driver alpha M14-18"])
  SS1["7 Security suite M1<br/>on-demand scanner, quarantine,<br/>nftables firewall (M10)"]
  SS2["7 Security suite M2<br/>real-time scan, process monitor,<br/>definition updates, Security Center v1 (M18)"]
  LAB["6 Testing<br/>isolated malware-sample lab (M8)"]
  BETA(["Public beta M24-28"])
  BOOT(["First bootable system M6-9"])
  GUEST["1 Kernel<br/>systemd UEFI guest image, -smp 4 (wave 0)"]
  SUPT["6 Testing<br/>service supervision tests<br/>(kill/restart within 2 s)"]
  UPDT["6 Testing / 8 Installer<br/>update, A/B rollback and<br/>installer power-loss tests"]
  EGRT["6 Testing<br/>no-egress-by-default tests"]
  GATES["6 Testing<br/>fuzz gates + -smp gates<br/>(M1 criteria 9, 11)"]
  SCHEMA2["4 Shell / 8 Installer<br/>shared settings schema<br/>(wave 2)"]
  BASM["systemd-boot automatic<br/>boot assessment (try counter)"]
  AB2["8 Installer M2<br/>A/B updates with automatic rollback<br/>(M20; move to M14 not approved)"]

  LEGAL --> CMP1 & SHL1 & DRV1
  DEVEX --> TEST1
  TEST1 --> KER1 & CMP1 & SHL1 & GFX1
  KER1 --> DRV1 & CMP1 & GFX1 & SEC1
  DRV1 --> GFX1
  CMP1 --> SHL1
  GFX1 --> SHL1
  KER1 & DRV1 & CMP1 & GFX1 & SHL1 --> BOOT
  SEC1 --> INS1
  SHL1 --> INS1
  KER1 --> KER2 --> CMP2
  CMP1 --> CMP2
  BOOT --> ALPHA
  INS1 & CMP2 --> ALPHA
  KER1 -->|"fanotify perms, BPF-LSM, nftables config (M8)"| SS1
  SEC1 --> SS1
  LAB -->|"detection-rate corpus"| SS1
  SS1 --> SS2
  CMP2 -->|"AMSI-compatible hook, Wine process info (M14)"| SS2
  SHL2["4 Shell M2<br/>Settings (M15)"] --> SS2
  INS1 -->|"signed definition update channel (M12)"| SS2
  SHL1 -.-> SHL2
  SS2 --> ALPHA
  ALPHA --> BETA
  GUEST -->|"supervision, update and egress tests need it"| SUPT & UPDT & EGRT
  GUEST --> AB2
  BASM -->|"boot counting for rollback"| AB2
  SEC1 -->|"signed slot images (M10)"| AB2
  SCHEMA2 --> SHL1 & INS1
  GATES -->|"merge gates (wave 0/1)"| TEST1
  SCHEMA2 -.->|"settings parser fuzz target"| GATES
```

Reliability, privacy and update dependencies from the re-sequenced plan (added Dec 14, 2026;
waves refer to [PROJECT_PLAN.md](PROJECT_PLAN.md) "Re-sequenced delivery order"):

- **systemd guest image** (Kernel, wave 0): prerequisite for the service supervision tests,
  the update / A/B rollback tests, the installer power-loss test and the no-egress-by-default tests.
  None of those tests is built yet.
- **A/B rollback** (Installer M2, M20; the proposed move to M14 was not approved on Dec 14, 2026): needs the systemd guest image, systemd-boot
  automatic boot assessment, and signed slot images from Security M1.
- **Settings schema** shared by shell and installer (wave 2): Shell M1 Personalization and the
  Installer M1 first-boot hand-off both read and write it; its parser is a fuzz target.
- **Fuzz and -smp gates** (Testing, wave 0/1) gate merges in the Testing M1 farm.

## Dependency table

| Consumer | Needs | From | Needed by | Contract / interface |
|---|---|---|---|---|
| All teams | clean-room rules, contribution process | Legal | day 1 | [LEGAL_CLEANROOM.md](LEGAL_CLEANROOM.md), [CONTRIBUTING.md](../CONTRIBUTING.md) |
| All teams | build + CI + artifact storage | DevEx | month 1 | `make` targets, CI workflow |
| Kernel, Compat, Shell, Graphics | smoke farm gating merges | Testing M1 | M4 | `testing/smoke/suite.toml` format, serial markers |
| Compat M1 | ntsync, futex_waitv, binfmt_misc, modify_ldt, IA32 | Kernel M1 | M4 (for compat integration testing) | `kernel/config/wcos.config` |
| Graphics M1 | DRM/KMS + input on reference HW | Drivers M1 | M6 | reference HW list |
| Shell M1 | layer-shell, foreign-toplevel, activation protocols | Graphics M1 | M8 (start against labwc/sway in M3) | Wayland protocols |
| Shell M1 | app menu entries, icons, associations, tray | Compat M1 | M7 | Wine menu builder output |
| Security M1 | signed kernel/UKI, module signing | Kernel M1 | M8 | kernel build hooks |
| Installer M1 | signed images, first-boot shell handoff | Security M1, Shell M1 | M10 | image format, OOBE API |
| Kernel M2 | NT object model requirements | Compat (wineserver profiling) | M8 | perf report of wineserver hot paths |
| Compat M2 | in-kernel handle table / object manager | Kernel M2 | M12 | ioctl ABI (to be specified) |
| Testing M2 (AppDB) | PE classification + import coverage | Compat (`wcos-peload --coverage`) | M8 | JSON output (to add) |
| Security suite M1 | fanotify permission events, BPF syscall/BPF-LSM, cgroup BPF, nftables, Landlock in the kernel config | Kernel | M8 (proposal now: [security/KERNEL_CONFIG_PROPOSAL.md](security/KERNEL_CONFIG_PROPOSAL.md)) | config fragment + verify-config; `/sys/kernel/security/lsm` lists `bpf` |
| Security suite M1 | signing keys / signed artifacts for definitions | Security M1 (Secure Boot + signing) | M10 | signing procedure, offline key |
| Security suite M1/M2 | isolated malware-sample lab with isolation policy | Testing | M8 | lab policy (no network, snapshots, no samples in git/CI); needed to measure detection rate on real malware |
| Security suite M2 | AMSI-compatible scan provider hook, Wine process/prefix/wineserver information | Compat M2 | M14 | provider DLL interface (public AMSI docs), process map inputs |
| Security suite M2 | Settings app hosting the Security Center page; notifications/tray status | Shell M2 | M15 | Settings page API, notification API |
| Security suite M2 | signed definition update channel (separate from OS images) | Installer/Updates M1 | M12 | signed manifest format, hosting/mirror |
| Security suite M3 | sandboxing primitives | Security M2 (sandboxing) | M18 | seccomp/Landlock profiles |
| Supervision, update/A/B, power-loss and egress tests | systemd-based UEFI QEMU guest image (`-smp 4`) | Kernel (wave 0) | before those tests can be built | guest boots to systemd `multi-user`; services are systemd units |
| A/B rollback (Installer M2, M20; move to M14 not approved) | systemd guest image; systemd-boot automatic boot assessment; signed slot images | Kernel, Security M1 | M20 (current timeline) | "corrupt slot B ⇒ boots slot A" in QEMU; signed manifest ([ARCHITECTURE.md](ARCHITECTURE.md) "Update model") |
| Shell M1 Personalization, Installer M1 first-boot hand-off | shared settings schema | Shell (wave 2) | M9 / M12 | validated `settings.toml`: unknown keys ignored, invalid values fall back to defaults, file fuzzed |
| All merges (Testing M1 farm) | fuzz gates (short seeded run per change, long nightly run) and `-smp` gates (boot tests with ≥ 2 vCPUs, default 4) | Testing | M4 | [testing/M1_SPEC.md](../testing/M1_SPEC.md) criteria 9 and 11 |

## Critical path to the first bootable system (M6–M9)

| Step | Team | Deliverable | Earliest end | Slack | Why critical |
|---|---|---|---|---|---|
| 1 | DevEx | CI + build cache + KVM runners | M1 | 0 | everything gates on CI |
| 2 | Testing | smoke farm (M1) | M4 | 0 | merge gate for all teams |
| 3 | Kernel | bootable kernel on reference HW | M6 | 1 mo | hosts Compat; Drivers/Graphics build on it |
| 4 | Drivers | DRM/KMS + input on reference HW | M6 | 1 mo | compositor needs it |
| 5 | Graphics | compositor + WM | M8 | 0 | shell surfaces need protocols |
| 6 | Shell | desktop, taskbar, Start, Explorer | M9 | 0 | defines "first bootable *system*" |
| — | Compat | Win32 subset (parallel to 4–6) | M6 | 3 mo | needed for app integration in shell by M7 |

The longest chain is **DevEx → Testing → Kernel → Drivers → Graphics → Shell** (≈ 9 months, no slack
on Graphics and Shell). Mitigation: Shell develops against an existing wlroots compositor from M3
so Graphics M1 slipping doesn't stall it; Graphics starts on QEMU virtio-gpu before reference HW.

## Critical path to the daily-driver alpha (M14–M18)

Kernel M2 (M12) → Compat M2 (M14) and Installer M1 (M12) after Security M1 (M10). Installer is the
tightest: it needs signed images (Security M1, M10) and the shell OOBE hand-off (Shell M1, M9), and
leaves 2 months of slack before M14.

## Built-in security suite dependencies (added Dec 14, 2026)

The suite (team 7, see [PROJECT_PLAN.md](PROJECT_PLAN.md) "Built-in security suite") depends on:

| Depends on | What | When needed | Risk if late |
|---|---|---|---|
| **Kernel** | `CONFIG_FANOTIFY_ACCESS_PERMISSIONS`, BPF syscall + `CONFIG_BPF_LSM` with `bpf` in the LSM list, cgroup BPF, nftables, Landlock (all missing from the current WCOS kernel build except base fanotify) | M8 for M2 design work; merged before suite M2 (M18) | real-time scanning and process monitor cannot be built |
| **Compat** | AMSI-compatible scan hook in the Wine fork; mapping Windows processes to PIDs, prefixes and wineserver | M14 | Windows apps covered only as ordinary Linux processes; no in-memory/script scanning |
| **Shell** | Settings page for Security Center v1, notifications and tray status | M15 | protection status not visible to users |
| **Installer/Updates** | definition update channel with signing and hosting | M12 | no automatic definition updates |
| **Testing** | isolated malware-sample lab and isolation policy; performance benchmarks | M8 | detection rates only measurable on EICAR/synthetic corpora |
| **Security M1 (own team)** | signing infrastructure reused for definitions | M10 | unsigned definitions |
| **Legal** | signature/engine licence review, clean-room rules (section 13 of the guidelines) | before shipping third-party feeds | licensing risk |

### Effect on the critical path

- **First bootable system (M6–M9):** unchanged. The suite's M1 is due M10, after it.
- **Daily-driver alpha (M14–M18):** the suite's M2 (M18) is now also required. Its longest chain is
  Kernel config (M8) → suite M1 (M10) → Installer M1 definition channel (M12) / Compat M2 (M14) /
  Shell M2 Settings (M15) → suite M2 (M18). Shell M2 Settings (M15) → suite M2 (M18) leaves
  3 months; the tightest new dependency was the malware lab (M8) for measured detection rates.
  The owner decided on Dec 14, 2026 that there is no malware-lab budget for now: testing uses only
  EICAR generated at test time and synthetic samples until a real lab gets explicit approval.
  If Settings slips, Security Center v1 can ship as a temporary standalone window.
- **Public beta (M24–M28):** suite M2 must be complete; suite M3 (M30) follows shortly after.

### Reliability and update dependencies (added Dec 14, 2026)

- **Foundations (wave 0):** the systemd UEFI guest image is on the path to the supervision, update,
  power-loss and egress tests; until it exists, those tests stay unbuilt. The fuzz and `-smp`
  gates sit on the Testing M1 merge gate (step 2 of the first-bootable-system path).
- **Shell M1 / Installer M1:** both depend on the shared settings schema (wave 2).
- **A/B updates (M20; proposed move to M14 not approved, Dec 14, 2026):** longest new chain is systemd guest image → boot assessment +
  Security M1 signing (M10) → A/B rollback test. Because the owner kept A/B on the current timeline,
  this chain stays at M20 and does not gate the daily-driver alpha. Revisit after the installer basics are solid.

### Test tooling dependencies (added Dec 14, 2026; Testing bd73fc5, 88652f9)

| Tool | Version | Source | Used by |
|---|---|---|---|
| clang | 19.1.7 | Debian apt | `make fuzz-libfuzzer`, `make tsan` |
| libclang-rt-19-dev | 19.x | Debian apt | libFuzzer and TSan runtimes |
| shellcheck | 0.10.0 | Debian apt | shell script lint in CI |
| hypothesis | 6.173.3 | PyPI, in git-ignored `.venv-fuzz/` | property tests |
| atheris | 3.1.0 | PyPI, in git-ignored `.venv-fuzz/` | Python fuzzing (no users yet) |
| pyyaml | pinned in `.venv-fuzz/` | PyPI | ci.yml validation |
| actionlint-py | pinned in `.venv-fuzz/` | PyPI | ci.yml lint |

All are free and open source; none is shipped in the OS image.
