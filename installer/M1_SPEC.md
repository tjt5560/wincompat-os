# Installer / Updates / Deployment — Milestone 1 (due M12)

**Goal:** a graphical installer that a non-technical Windows user can complete in a few clicks
with sane defaults, producing a bootable, signed WCOS system.

## Ease-of-use principles
1. **Few clicks with sane defaults:** the default path is *Language → Install type (Replace disk /
   Alongside existing OS / Custom) → Account (**local**, section "Local account, privacy and search choice") → Install*. Everything else (time zone, keyboard,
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

## Local account, privacy and search choice (owner priorities, Dec 14, 2026)

Source: the owner's research input (easy local accounts, no forced online account, minimal
telemetry and strong privacy by default, no bloatware, user-chosen search). Policy:
[ADR-0005](../docs/adr/0005-privacy-defaults.md). Windows setup/OOBE is a *behaviour* reference
only (what steps users expect); no Microsoft text or visuals are used.

1. **Local account by default.** The Account screen asks for a user name and a password or PIN
   (password optional only with an explicit "no password" choice and a plain warning). It never
   asks for an email address or online sign-in and never requires a network connection; the
   whole default install works offline. An online account can be linked later by an app or in
   Settings, but nothing in the OS needs one. There are no tricks to bypass (no hidden command,
   no "limited experience" wording).
2. **First-boot privacy screen with everything off.** One screen lists each data-sharing option
   as its own switch, **all off**: diagnostic reports, security cloud lookups, location, and any
   future opt-in feature. Pressing Continue without touching anything shares nothing. Each switch
   has a one-line description and a "what is sent" link. Update checks are shown on the same page
   as a separate "Updates" line; their default is **on** (owner decision, Dec 14, 2026; ADR-0005 item 7):
   anonymous, on by default, with an easy opt-out, and no personal data.
3. **Search provider choice screen.** Start searches this computer only until the user chooses a
   web provider here or later in Settings. The list is neutral (alphabetical or shuffled, nothing
   preselected, a "None, search this computer only" option, a custom URL option, and "Decide
   later"). WCOS ships with **no default engine and no search deal**. The choice is written to the
   same settings file the shell reads ([shell spec](../shell/M1_SPEC.md) section 6, P9).
4. **No bundled apps or offers.** No third-party app, trial, upsell or "recommended software"
   screen in the installer or first boot; the installed package list is reviewed in CI against an
   allow-list.
5. **Click budget:** installer default path stays ≤ 6 clicks and ≤ 5 screens (criterion 1);
   first boot adds at most **2 clicks** (Continue on the privacy screen, "Decide later" or one
   provider on the search screen).

### Additional acceptance criteria (11–17)
| # | Criterion | Target |
|---|---|---|
| 11 | Install and first boot complete with the network disabled and without any email or online sign-in prompt | 100% of runs (QEMU, no NIC) |
| 12 | Privacy screen: every switch is off on first display; Continue-without-changes leaves all off | UI test + egress test: no outbound connection during install and first boot except an explicit, user-enabled update check |
| 13 | Search screen: no entry preselected, order neutral, "None" and "Decide later" keep web search off, a chosen provider appears in the shell settings file | UI test |
| 14 | Installed package list equals the allow-list (no third-party apps) | CI diff, 100% |
| 15 | Installer power-loss injection at every phase (partitioning, copy, boot-entry write) leaves the disk unchanged or the previous system bootable | QEMU fault-injection test per phase |
| 16 | The A/B-ready layout is created by default and a slot can be re-imaged without touching user data | layout test; full A/B update with rollback is proposed to move to M14 (PROJECT_PLAN) |
| 17 | Settings files and answer files are validated input: malformed files fall back to defaults or stop with a one-line error, never a crash | fuzz test of the answer-file and settings parsers |

**Depends on:** Security M1 (signed images), Shell M1 (OOBE hand-off, toolkit, settings schema), Drivers M1, and the systemd guest image (Kernel/Testing) for the offline, egress and power-loss tests.
**Staffing:** 4 engineers + shared UX designer.
