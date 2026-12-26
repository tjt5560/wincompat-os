# WCOS product direction (official, owner-approved Dec 14, 2026)
<!-- SPDX-License-Identifier: MPL-2.0 -->

The project owner approved these brainstorm directions as official product goals and design
principles. They guide prioritisation; they do not override the re-sequenced
delivery order or milestones in `PROJECT_PLAN.md`, and anything that needs new
scope still goes through the coordinator. Clean-room rules
(`CLEAN_ROOM_AND_IP_GUIDELINES.md`) apply to every item.

## Target users
1. People leaving Windows who still need specific Windows apps.
2. Privacy-conscious users.
3. Owners of older hardware who want a fast, lightweight system.
   - Proposed minimum hardware target (owner proposal, 2026-12-15; pending team
     validation): see [PHASES.md](roadmap/PHASES.md#proposed-minimum-hardware-target).
     *(Updated 2026-12-15 13:46 ET.)*
4. Power users who want control without fighting the OS.

## Design principles
1. **Privacy-first by default.** No telemetry unless the user opts in. No forced
   accounts, ever; a local account is the default and full experience.
2. **Smoother than Windows.** 60 fps momentum scrolling everywhere, instant theme
   switching with no restart, a lightweight shell that stays fast on old hardware.
   See `design/DESKTOP_THEMES.md`.
3. **Security that stays quiet when healthy.** The built-in suite protects by
   default and only speaks up when the user needs to act. No nag screens,
   no upsell, no alert noise.
4. **Honest compatibility.** Users always know what works before they rely on it.
5. **Easy to try, easy to recover.** Trying WCOS or getting back to a working
   system must never be scary.

## Product goals
### Experience
- **Excellent dual-boot / try-it experience:** live session to try without
  installing, safe side-by-side install next to Windows, clear way back.
- **Smart first-boot wizard based on user intent:** asks what the user wants to do
  (e.g. "keep using my Windows apps", "gaming", "privacy", "old laptop") and sets
  up defaults, apps and theme to match. Theme choice with live previews lives here.
- **One-click Windows-like vs Clean mode:** a familiar Windows-style layout, or a
  minimal clean layout, switchable at any time.
- **Themes:** three original themes ship (Aurora, Glass Silk, Dusk Ridges),
  switchable any time with previews; custom wallpapers supported; community
  themes planned for later.
- **Excellent DPI and font handling** for both native and Windows apps,
  including mixed-DPI multi-monitor setups.
- **Fast recovery:** quick rollback to a known-good state after a bad update or
  change.

### Apps
- **App Compatibility Center:** a friendly UI showing what works (and how well)
  for installed and popular Windows apps, with one-click reporting of results.
- **Graceful alternatives:** when a Windows app is known to be incompatible, unstable or
  missing important features, the Compatibility Center explains the status in plain language,
  offers the best native or Linux-friendly alternatives with a one-click install through the
  hybrid package manager, and keeps the original Windows app available as "Try anyway". The
  alternative is never forced, and the prompt never bypasses the security scan. Design:
  [compat/COMPATIBILITY_CENTER.md](compat/COMPATIBILITY_CENTER.md).
  *(Updated 2026-12-15 12:02 ET.)*
- **Hybrid package manager:** one place to install, update and remove both native
  Linux apps and Windows apps.
- **Strong sandboxing for Windows apps:** each app runs isolated by default
  (per-app scopes, firewall, filesystem limits), building on the S4 per-app
  firewall and launcher work.

### Community
- **Public compatibility database** fed by opt-in reports from the Compatibility
  Center.
- **Open-source contribution tiers:** clear paths for testers, compatibility
  reporters, theme makers and code contributors.

### Long-term / exploratory
- **Optional Rust microkernel path:** a research track only. The Linux kernel stays
  the shipping base; no work starts without an owner decision.

## Decisions (2026-12-14)
The project owner made these decisions on Dec 14, 2026. They are recorded in full in
[ADR-0006](adr/0006-owner-decisions-2026-12-14.md).

1. **Scanner fail mode: closed.** If a scan fails or cannot finish, the file is blocked, not
   allowed. This applies from M1 onward. It is the safer default.
2. **Security IPC: D-Bus.** D-Bus is the Linux standard and suits a hybrid system.
3. **Scanning engine: YARA for custom rules plus a lightweight signature approach based on
   SHA-256.** Full ClamAV integration is deferred and kept as a future option.
4. **Firewall defaults: deny inbound, allow outbound.** A simple per-app prompt or rule screen
   comes later. The firewall stays quiet when healthy.
5. **Product name: keep "WCOS" as the working name** for now. Revisit before any major public
   marketing.
6. **Next apps, in order:** Notepad++ (done: 19 of 19 guest checks pass under Wine on the WCOS
   kernel in emulated QEMU), then 7-Zip (in progress), PuTTY, WinSCP, and a simple browser or PDF
   reader if feasible.
7. **Malware lab: no budget for now.** Testing uses only EICAR (generated at test time) and
   synthetic samples. A real malware lab needs explicit future approval.
8. **Search provider: a neutral choice screen on first boot.** No default engine is forced; the
   user picks.
9. **Update checks: anonymous, on by default, with an easy opt-out.** No personal data is sent.
10. **A/B updates: stay on the current timeline**, not moved to M14 yet. Revisit after the
    installer basics are solid.
11. **Funding: open source and community**, with optional future donations or sponsorships. No
    commercial plans at this stage.

## Decision (2026-12-15): local AI memory is an optional package
The project owner (tjt5560) decided on Dec 15, 2026 how any local AI integration, such as the
private AI memory idea (idea 35 in `research/DIFFERENTIATORS.md`), would ship:
- It is not part of the base install. It ships as a separate, optional package, so the base OS
  stays as light as possible for anyone who opts out.
- It can be installed only after the user reads and acknowledges a plain-language trust notice
  that says what it stores, where it stores it and who can read it.
- Once installed it is still off by default until the user turns it on.
This sets how the feature ships, not when. The research verdict still applies: build it after
the undo and per-app activity log features.

## Decision (2026-12-15): the installer recommends optional packages
The project owner (tjt5560) decided on Dec 15, 2026 that the installer offers a short
"Recommended for this PC" step with optional packages:
- The base OS stays minimal. Everything on this step is optional and can be added or removed
  later from Settings.
- Recommendations come from a local hardware and use check (RAM, CPU, GPU, disk, whether a
  Windows install is next door). Nothing is sent off the PC to make them.
- Each package shows its size, what it does and why it is recommended, in plain words.
- AI packages (AI memory, a small local assistant model) are never pre-selected. Each still needs
  its trust notice acknowledged and stays off until the user turns it on (see the decision above).
  A local model is offered only when the hardware check says it will run well.
- The assistant must have a friendly, built-in interface that a non-technical user can use with no
  setup or commands: a chat panel opened from the taskbar or a keyboard shortcut, plain-language
  answers that show which memory notes they used, clear on, off and pause controls, and full
  keyboard and screen-reader support. It follows the shell's design language.

## UX lessons from other OSes
[docs/research/OS_UX_LESSONS.md](research/OS_UX_LESSONS.md) (2026-12-14) reviews what users love and
dislike in Windows 11, macOS and Linux desktops (Mint, Zorin OS, KDE Plasma), with sources.
It maps the lessons to concrete WCOS features: a familiar layout with a movable taskbar, window
snapping, file previews, fast search, one settings app, a local account by default, no ads, and
user-controlled updates. It also lists anti-patterns WCOS commits to never ship, and notes that
anti-cheat games are a likely compatibility limit. It follows ADR-0006 and does not change any decision.

## Settled items
- Telemetry: settled as opt-in only (principle 1).
- Licence: MPL-2.0 with DCO sign-off (Dec 14, 2026).
- Product name, search provider, update checks and funding: settled on Dec 14, 2026 (see
  "Decisions (2026-12-14)" above).
