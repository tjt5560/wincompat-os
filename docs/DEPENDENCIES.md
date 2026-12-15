# Team dependencies and critical path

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
  BOOT(["First bootable system M6-9"])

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
```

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
