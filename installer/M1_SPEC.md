# Installer / Updates / Deployment — Milestone 1 (due M12)

**Goal:** a graphical installer that a non-technical Windows user can complete in a few clicks
with sane defaults, producing a bootable, signed WCOS system.

## Ease-of-use principles
1. **Few clicks with sane defaults:** the default path is *Language → Install type (Replace disk /
   Alongside existing OS / Custom) → Account → Install*. Everything else (time zone, keyboard,
   locale, partition layout, encryption on, updates on) is auto-detected and shown on a single
   summary screen with "Change" links.
2. **Familiar:** wording and flow resemble a Windows setup/OOBE (region, keyboard, account name,
   password/PIN, privacy choices with clear defaults) without copying its text or visuals.
3. **Safe by default:** never touches an existing OS unless "Replace disk" is chosen and confirmed;
   detects BitLocker/Windows partitions and warns in plain language; "Alongside" shrinks safely.
4. **No terminal, no jargon:** no partition names, filesystems or mount points unless the user opens
   Custom.
5. **Recoverable:** a failed install leaves the disk unchanged or bootable, and shows one clear next step.

## Acceptance criteria (ease of use is measured, not assumed)
| # | Criterion | Target |
|---|---|---|
| 1 | Clicks/keypress screens on the default path from boot menu to installing (excluding typing name/password) | **≤ 6 clicks, ≤ 5 screens** |
| 2 | Untrained Windows users completing install unaided (usability study, 10 users) | **≥ 9/10** |
| 3 | Median time from installer start to first desktop on reference NVMe PC | **≤ 12 min**, user attention needed ≤ 3 min |
| 4 | Auto-detection correct (time zone via network/locale, keyboard from language, disk choice) | ≥ 95% across farm hardware matrix |
| 5 | "Alongside Windows" leaves Windows bootable (farm test with a licensed Windows image) | 100% of runs |
| 6 | Installer fully keyboard-operable and works with a screen reader | all screens |
| 7 | Every error screen: plain-language message + one action + "save log to USB" | 100% of error paths (fault-injection tests) |
| 8 | Install with Secure Boot enabled; result boots signed | both reference PCs |
| 9 | Unattended mode (answer file) for the test farm | installs in CI nightly |
| 10 | Localized | 10 languages at M1 |

## Design direction
- Live ISO/USB image boots to the installer (also usable as "try without installing").
- Backend: systemd-repart for partitioning (A/B-ready layout from day one so Installer M2 A/B
  updates need no repartition), ext4 or btrfs root (decide by M6), LUKS2 + TPM2 auto-unlock option.
- Frontend: same toolkit as the shell (ADR-0003); first-boot OOBE hand-off to Shell.

**Depends on:** Security M1 (signed images), Shell M1 (OOBE hand-off, toolkit), Drivers M1.
**Staffing:** 4 engineers + shared UX designer.
