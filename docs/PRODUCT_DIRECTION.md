# WCOS product direction (official, owner-approved Dec 14, 2026)

The project owner approved these brainstorm directions as official product goals and design
principles. They guide prioritisation; they do not override the re-sequenced
delivery order or milestones in `PROJECT_PLAN.md`, and anything that needs new
scope still goes through the coordinator. Clean-room rules
(`CLEAN_ROOM_AND_IP_GUIDELINES.md`) apply to every item.

## Target users
1. People leaving Windows who still need specific Windows apps.
2. Privacy-conscious users.
3. Owners of older hardware who want a fast, lightweight system.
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

## Open items this touches
- Telemetry: settled as opt-in only (principle 1).
- Licence, product name, search provider and update policy remain open decisions.
