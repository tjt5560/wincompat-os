# WCOS future structure: long-term "unbreakable" structure and seamless navigation
<!-- SPDX-License-Identifier: MPL-2.0 -->

> **Research and design targets for Phase 6 and later.** This document describes the structural
> qualities WCOS aims for once the core system is reliable: everything is easy to find, easy to
> get back from, consistent, simple by default, helpful when needed, and easy to maintain.
> It does not change the order or exit criteria of the early phases in [PHASES.md](PHASES.md),
> and it does not change any owner decision in [ADR-0006](../adr/0006-owner-decisions-2026-12-14.md).
> Created 2026-12-15 00:05 ET.

## Scope and timing

- **Early phases stay focused on reliability and core features.** Phases 1 to 5 deliver a
  reliable guest, working Windows apps, the first desktop, trustworthy security and updates, and
  a safe installer. The qualities in this document are **applied during polishing and
  refinement** (Phase 6, Polish & Ecosystem, and the Phase 7+ research horizon).
- Some groundwork is cheaper to lay early, for example one settings schema shared by the shell
  and the installer, and an A/B-ready disk layout. Where early work touches these areas, it
  should avoid choices that would block the targets below. It does not have to deliver them.
- The targets are **measurable signals**, not promises. Each one becomes a test or a recorded
  check before it is claimed as met.
- Related research: [OS UX lessons](../research/OS_UX_LESSONS.md), which lists the settings
  split, forced changes and nagging that users dislike in other systems.

## Summary of owning teams

| Area | Lead | Supporting |
|---|---|---|
| 1. Information architecture and discoverability | Coordinator (shell/) | Compat, Testing |
| 2. Resilience and recovery | Kernel | Security, Coordinator (installer/updates), Testing |
| 3. Consistency and muscle memory | Coordinator (shell/) | Compat, Security |
| 4. Progressive disclosure | Coordinator (shell/, installer/) | Security |
| 5. Contextual help and guidance | Coordinator (shell/) | Security, Compat |
| 6. Long-term maintainability | Coordinator | Kernel, Compat, Security, Testing |

---

## 1. Information architecture and discoverability

**Goals**
- Settings, files, apps and system tools can be found in more than one way: search, a clear
  visual hierarchy, and consistent locations.
- One universal search covers apps, files, settings and help.
- A user who does not know the name of something can still find it by browsing.

**Design principles**
- Every item has one home, reached by the same path every time. Search is a shortcut to that
  home, not a second copy of it.
- Names use the words users already use, plus common synonyms (for example "wallpaper" also
  finds the background setting).
- Search stays local to the computer unless the user chose a web provider. The first-boot
  search choice is neutral, with no engine pre-selected (ADR-0006 #8).
- Search history and queries stay on the device. Nothing about searches is reported unless the
  user opts in to telemetry.

**Example features for WCOS**
- A search box at the top of the Start menu that returns apps, files, settings pages and help
  topics in labelled groups.
- A settings app with a category tree on the left and a search field that jumps straight to a
  setting, including settings for Windows apps where they map to a WCOS setting.
- Breadcrumbs in the file manager and settings, so the user always sees where they are.
- "Recently used" and pinned items for the places a user returns to.

**Measurable signals**
- Any setting is reachable through search in **2 steps or fewer**: type, then open the result.
- Every settings page is reachable by browsing in **3 clicks or fewer** from the settings home.
- In a task test, users find 9 of 10 common settings within 30 seconds each.
- Universal search returns the right app, file or setting in the top 3 results for a fixed list
  of test queries, checked by an automated test.

**Owning teams:** Coordinator (shell/); Compat for Windows app entries; Testing for the search
and navigation checks.

---

## 2. Resilience and recovery

**Goals**
- There is always a clear "get me back" path: restore points, safe mode, update rollback and
  non-destructive troubleshooting.
- One failing component leaves the rest of the desktop usable.
- Recovery never destroys the user's files.

**Design principles**
- Prefer rollback over repair. Going back to the last known-good state should be easier than
  fixing a broken one.
- Recovery tools never delete user data without an explicit, confirmed choice.
- Degrade gracefully: if one part fails, show a small, clear notice and keep everything else
  working.
- Security stays trustworthy while recovering. The scanner fails closed (ADR-0006 #1), and the
  firewall keeps deny inbound / allow outbound and stays quiet when healthy (ADR-0006 #4).

**Example features for WCOS**
- **Update rollback from the boot menu in one action**, built on the A/B slots and
  `systemd-bless-boot` groundwork. A/B updates stay on the current timeline (ADR-0006 #10).
- Automatic rollback when a new slot fails its boot-health check.
- A **safe mode** entry in the boot menu that starts with basic graphics and no third-party
  startup items.
- **Restore points** for settings and system state, created before updates and before major
  changes.
- A troubleshooting page that runs checks and suggests fixes without changing anything until the
  user confirms.
- Separate processes for the taskbar, Start menu, file manager and notifications, supervised by
  systemd so a crashed part restarts on its own.

**Measurable signals**
- Rolling back the last update takes **one action from the boot menu**, and the previous slot
  boots with user files unchanged.
- A deliberately corrupted update slot boots the previous slot automatically in 100% of test
  runs.
- **The shell keeps working if the file manager crashes**: the taskbar, Start menu and other
  windows stay usable, and the file manager restarts within a few seconds.
- Safe mode reaches a usable desktop in 100% of fault-injection runs that stop the normal
  desktop from starting.
- No recovery action deletes user files in the fault-injection tests.

**Owning teams:** Kernel (boot slots, bless-boot, supervision); Coordinator (installer/updates,
recovery UI); Security (fail-closed scanner and firewall during recovery); Testing
(fault-injection tests).

---

## 3. Consistency and muscle memory

**Goals**
- Strong conventions across the desktop, so what users learn in one place works everywhere.
- No fragmentation between old and new interface styles.

**Design principles**
- One way to do each common task, in one place.
- **One settings app, with no legacy split** between an old and a new control panel.
- The same keyboard shortcuts, dialog layouts and button order everywhere, including in
  Windows apps where WCOS controls the surrounding window.
- Familiar Windows-like habits are kept where they help, using original WCOS design and no
  copied interface text or assets.

**Example features for WCOS**
- One settings app for system, personalization, privacy, apps and security.
- Shared dialogs for open, save and print, with the same layout for native and Windows apps
  where possible.
- Consistent right-click menus with the common actions in the same order.
- A design guide that lists the conventions, checked when new screens are added.

**Measurable signals**
- **Zero settings that exist in two places** with different controls, checked by a settings
  inventory.
- Every system dialog uses the shared components, checked by a UI audit.
- Common shortcuts (copy, paste, undo, find, close window) behave the same in native and
  Windows apps in a shortcut test matrix.

**Owning teams:** Coordinator (shell/); Compat for Windows app dialogs and shortcuts; Security
for the Security Center pages inside the one settings app.

---

## 4. Progressive disclosure

**Goals**
- Simple by default, powerful when needed.
- New users see only what they need; advanced users can reach every option without a terminal.

**Design principles**
- Default screens show the common choices. Advanced options sit behind a clearly labelled
  "Advanced" section on the same page.
- Defaults are safe and private: local account by default, every data-sharing option off.
- Hiding complexity never hides control. Nothing important is reachable only from a command
  line.

**Example features for WCOS**
- Installer default path with few clicks, and a Custom option for partitioning.
- Firewall page that shows a simple on/off status, with per-app rules in an advanced view (the
  per-app UI comes later, ADR-0006 #4).
- Security status that shows one clear "all good" state, with details on request, and stays
  quiet when healthy.
- Update settings with a simple schedule, and advanced options for timing and pausing.

**Measurable signals**
- The default installer path takes **6 clicks or fewer** (Installer M1 criterion 1).
- Every advanced option is reachable from the graphical interface in **3 clicks or fewer** from
  its simple view.
- First-time users complete common tasks without opening advanced options in a usability test.

**Owning teams:** Coordinator (shell/, installer/); Security for security and firewall views.

---

## 5. Contextual help and guidance

**Goals**
- Help appears when and where it is needed, in small amounts.
- Guided recovery explains what happened and what to do, and teaches without overwhelming.

**Design principles**
- Just-in-time, not just-in-case: short hints at the point of action, with a link to more detail.
- Plain language, no jargon, and one clear next step for every error.
- Help never nags. A dismissed hint does not come back unless the situation changes.
- Help content works offline.

**Example features for WCOS**
- Tooltips on settings that explain what a setting does and what changes.
- When the scanner blocks a file, a clear explanation of why and what the user can do
  (the file stays blocked, because the scanner fails closed).
- A guided recovery flow after a failed boot or update that walks through rollback or safe mode
  step by step.
- A local help index that universal search can find.

**Measurable signals**
- Every error screen shows a plain-language message and one action (Installer M1 criterion 7).
- Help for any settings page is reachable in **1 step** from that page.
- Help topics for common problems are found by universal search in the top 3 results.

**Owning teams:** Coordinator (shell/); Security for scanner and firewall messages; Compat for
Windows app compatibility messages.

---

## 6. Long-term maintainability

**Goals**
- A modular design, so new features do not break existing workflows.
- Clear extension points for community contributions without destabilizing the core.

**Design principles**
- Components talk through documented, versioned interfaces. Security IPC uses D-Bus
  (ADR-0006 #2).
- Existing workflows keep working across updates, or a change is announced with a migration
  path.
- Community extensions (themes, compatibility reports, tools) run outside the core and cannot
  break it.
- Contributions follow the MPL-2.0 licence and DCO sign-off. Funding stays community-based with
  optional donations (ADR-0006 #11).

**Example features for WCOS**
- A documented theme format, so community themes cannot change system behaviour.
- A settings schema shared by the shell and installer, validated on load, with defaults for
  unknown or broken values.
- Compatibility tests that run on every change, so a new feature cannot silently break an app
  that worked.
- A deprecation policy: features are marked, kept for a set period, and removed with release
  notes.

**Measurable signals**
- **Zero regressions** in the core workflow tests after a new feature lands, enforced by
  `make smoke` and the corpus checks.
- A broken or unknown settings value falls back to defaults and never crashes the shell
  (fuzz test).
- A faulty community theme is rejected or disabled, and the desktop keeps the previous theme.
- Every public extension point has documentation and at least one test.

**Owning teams:** Coordinator (architecture, shell/, installer/); Kernel, Compat and Security
for their interfaces; Testing for regression gates.

---

## Consistency with recorded decisions

| Decision | How this document treats it |
|---|---|
| ADR-0006 #1 scanner fails closed | Kept; blocked files are explained, never allowed through. |
| ADR-0006 #2 security IPC is D-Bus | Kept as the interface for security components. |
| ADR-0006 #4 firewall quiet when healthy | Kept; status is simple and silent unless action is needed. |
| ADR-0006 #8 neutral search choice | Kept; web search uses only the provider the user chose. |
| ADR-0006 #9 anonymous update checks, opt-out | Kept, separate from telemetry. |
| ADR-0006 #10 A/B updates on current timeline | Kept; rollback targets build on that work. |
| Product principle 1: telemetry opt-in only | Kept; search and help send nothing unless the user opts in. |

## Changelog
- **2026-12-15 00:05 ET:** created as research and design targets for Phase 6 and later.
