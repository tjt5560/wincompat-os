# WCOS roadmap

> **This is a living document.** It is updated regularly as work lands and plans change.
> Timeframes are rough targets, not promises. Last updated: 2026-12-15 10:15 ET.

WCOS (working name) is a new operating system that runs your Windows apps, respects your privacy,
and stays fast and quiet. It is built on a Linux kernel with a Wine-based compatibility layer and
its own original desktop. Our guiding principles are in [PRODUCT_DIRECTION.md](PRODUCT_DIRECTION.md).

## Phases
**Current phase: Phase 1, Reliable Guest Environment** (as of 2026-12-14, late evening ET). Phase 0 is done.
Phase 1 progress (2026-12-15 10:15 ET): exits 2 to 6 pass in emulated QEMU on the build machine. Exit 5 (A/B updates mark a healthy boot good and roll back a bad one) passes in both the boot-check and watchdog modes, with one unexplained, rare stall after a watchdog reset that the test now recovers from automatically. Still open: exit 1 (repeat runs on the test PC with hardware virtualization).

The phases, in order: 0 Foundations · 1 Reliable Guest Environment · 2 Core Compatibility Expansion · 3 Desktop Shell v1 · 4 Security & Updates Hardening · 5 Installer & Dual-Boot Excellence · 6 Polish & Ecosystem.

Deliverables, teams and measurable exit criteria for each phase: [roadmap/PHASES.md](roadmap/PHASES.md).

---

## ✅ Completed (recent wins)
- **WCOS boots.** Our own configured Linux kernel starts up in a virtual machine and passes its
  start-up self-checks.
- **First Windows apps run.** 7-Zip runs inside WCOS through the compatibility layer, and
  Notepad and Minesweeper open real windows in early tests.
- **Fast on real hardware.** On a real PC with hardware virtualization, WCOS boots in about one
  second, and the 7-Zip test runs roughly five times faster than in our build environment.
- **Per-app firewall works.** Each Windows app can be allowed or blocked from the network on its
  own, and that is verified inside a running WCOS system.
- **Hardened security base.** Kernel security modules (app sandboxing, lockdown, process
  protection, integrity measurement) are switched on and checked on every boot.
- **Automated testing.** Every change runs through an automated suite of boot, compatibility and
  security tests.
- **Desktop look decided.** Three original themes (Aurora, Glass Silk, Dusk Ridges) chosen.
- **Product direction set.** Privacy-first, smoother-than-Windows, quiet security.
- **Notepad++ works end to end** (2026-12-14). It opens its window, reads back its text, saves a
  file with Save As and closes cleanly under Wine on the WCOS kernel in emulated QEMU, passing
  19 of 19 checks. It is the first real Windows GUI app verified end to end.
- **Open product and security decisions settled** (2026-12-14). The project owner decided the
  scanner fail mode, security IPC, scanning engine, firewall defaults, working name, app order,
  malware testing, search provider, update checks, A/B update timing and funding. See
  [Decisions](#decisions-2026-12-14) below.
- **The first app list passes in the test system** (2026-12-15). 7-Zip, PuTTY, WinSCP, the
  SumatraPDF reader and Notepad++ all pass their checks under Wine on the WCOS kernel in emulated
  QEMU (24 of 24 checks), along with a few command-line tools (curl, SQLite, jq, ripgrep, NASM).
  Not yet rerun on real hardware.
- **Apps run as a normal user, with firewall defaults at boot** (2026-12-15). In emulated QEMU,
  Windows apps run as an ordinary (non-admin) account, the firewall blocks unsolicited inbound
  connections and allows outbound from the moment the system boots, and two apps start in
  separate containers. The full automated suite passed 32 of 32 on a clean tree.

## 🔨 Now / in progress
- **Reliability on real PCs:** rerun the current system on the test PC with hardware
  virtualization, 10 boots in a row and 3 full app runs, until they pass every time.
- **Updates that roll back:** two update slots are set up in the test system; the team is now
  running the test that a bad boot falls back to the good slot and a healthy boot is marked good.
- **Safe app launcher:** apps already start in their own containers; next, the security service
  works out which app is asking, so each app gets its own firewall rules and scan decisions.
- **Built-in security suite, first pieces:** file scanner (YARA rules plus SHA-256 signatures,
  blocking any file it cannot fully scan), quarantine and per-app firewall (inbound blocked by
  default, outbound allowed).
- **Stronger testing:** fuzz tests for more untrusted inputs; the automated build checks count as
  proven only after a green run on the shared remote.

## ⏭️ Next (near-term)
- **The WCOS desktop:** taskbar you can put on any screen edge, Start menu with search at the top,
  no ads and no "Recommended" clutter (fully removable), labelled taskbar buttons.
- **Smooth by design:** 60 fps momentum scrolling everywhere and instant theme switching.
- **First-boot setup:** pick your theme with live previews, choose your search provider, local
  account by default, and every privacy option off unless you turn it on. The search screen is
  neutral, with no engine pre-selected. Anonymous update checks are on by default and easy to
  turn off.
- **Try it safely:** a test kit you can boot and try without touching your current system.
- **A first set of everyday apps** confirmed working, with a simple list of what works.

## 🗺️ Later (mid-term)
- **Installer and dual-boot:** install next to Windows safely, with an easy way back.
- **Updates you can trust:** two-slot updates that roll back automatically if anything goes wrong.
  They stay on the current timeline; the timing is revisited once the installer basics are solid.
- **Real-time protection** that stays silent when everything is healthy, plus a Security Center
  in Settings.
- **App Compatibility Center:** see at a glance which of your apps work and how well, and report
  results in one click.
- **One-click layout switch:** a familiar Windows-like layout or a minimal Clean mode.
- **Smart setup:** first boot asks what you want to do (keep your Windows apps, gaming, privacy,
  older laptop) and sets things up to match.
- **One app store for everything:** install and update native and Windows apps in one place.
- **Sharp text everywhere:** strong high-DPI and font handling, including mixed monitors.
- **Fast recovery:** get back to a working system quickly after a bad change.
- **Custom wallpapers** and broad laptop and desktop hardware support.

## 🔭 Future / research
- **Gaming and graphics:** DirectX, HDR and low-latency gaming support.
- **Broader app coverage:** .NET and more complex apps, tested against hundreds of apps on every
  change.
- **Public compatibility database** built from opt-in community reports.
- **Community themes** and open contribution paths for testers, reporters, theme makers and
  developers.
- **Stronger protection:** ransomware-protected folders and advanced exploit protection.
- **Rust microkernel:** a research track only. WCOS ships on Linux unless research proves a
  clear benefit.

---

## Decisions (2026-12-14)
The project owner settled these on 2026-12-14. Details are in
[PRODUCT_DIRECTION.md](PRODUCT_DIRECTION.md#decisions-2026-12-14) and
[ADR-0006](adr/0006-owner-decisions-2026-12-14.md).

- **Scanner fail mode:** closed. If a scan fails, the file is blocked. Applies from M1 onward.
- **Security IPC:** D-Bus.
- **Scanning engine:** YARA for custom rules plus SHA-256 signatures. Full ClamAV integration is a
  future option.
- **Firewall defaults:** inbound denied, outbound allowed. A simple per-app prompt or rule screen
  comes later. Quiet when healthy.
- **Product name:** "WCOS" stays the working name; revisited before any major public marketing.
- **Next apps:** Notepad++, 7-Zip, PuTTY, WinSCP, then a simple browser or PDF reader if feasible.
  All five (with SumatraPDF as the PDF reader) pass in emulated tests as of 2026-12-15.
- **Malware testing:** no malware-lab budget for now. Only EICAR (generated at test time) and
  synthetic tests; a real malware lab needs explicit future approval.
- **Search provider:** neutral choice screen on first boot, no default engine forced.
- **Update checks:** anonymous, on by default, easy opt-out, no personal data.
- **A/B updates:** stay on the current timeline (not moved to M14 yet); revisited after installer
  basics are solid.
- **Funding:** open source and community, with optional future donations or sponsorships. No
  commercial plans at this stage.
- **Licence:** already decided earlier on 2026-12-14: MPL-2.0 with DCO sign-off.

## Changelog
- **2026-12-15 10:15 ET:** Phase 1 exit 5 (update rollback) now passes; only exit 1 remains open.
- **2026-12-15 09:26 ET:** added the first app list (7-Zip, PuTTY, WinSCP, SumatraPDF, Notepad++) and
  normal-user apps, boot-time firewall and separate app containers to Completed, all from
  emulated tests; Now focuses on real-PC repeat runs, update rollback and per-app identity;
  noted which Phase 1 exits are still open.
- **2026-12-15 00:02 ET:** added the Phases section near the top, pointing to the new
  [phased plan](roadmap/PHASES.md); current phase is Phase 1.
- **2026-12-14 23:42 ET:** recorded the project owner's 11 decisions; replaced "Still being
  decided" with a Decisions list; added Notepad++ end to end to Completed; set the app order in
  Now / in progress.
- **2026-12-14:** roadmap published as a living document.

## Our promises
- No ads, no bundled apps, no forced online account.
- No telemetry unless you opt in.
- Original design and code, built clean-room; no Microsoft code or assets.
