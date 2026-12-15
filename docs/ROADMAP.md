# WCOS roadmap

> **This is a living document.** It is updated regularly as work lands and plans change.
> Timeframes are rough targets, not promises. Last updated: December 14, 2026.

WCOS (working name) is a new operating system that runs your Windows apps, respects your privacy,
and stays fast and quiet. It is built on a Linux kernel with a Wine-based compatibility layer and
its own original desktop. Our guiding principles are in [PRODUCT_DIRECTION.md](PRODUCT_DIRECTION.md).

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

## 🔨 Now / in progress
- **More real apps:** getting Notepad++ running end to end, alongside 7-Zip.
- **Safe app launcher:** every Windows app starts in its own isolated container, with its own
  firewall rules, from one consistent launcher.
- **Reliability on real PCs:** repeated boot and app runs on real hardware until they pass every
  time.
- **Built-in security suite, first pieces:** file scanner, quarantine and per-app firewall.

## ⏭️ Next (near-term)
- **The WCOS desktop:** taskbar you can put on any screen edge, Start menu with search at the top,
  no ads and no "Recommended" clutter (fully removable), labelled taskbar buttons.
- **Smooth by design:** 60 fps momentum scrolling everywhere and instant theme switching.
- **First-boot setup:** pick your theme with live previews, choose your search provider, local
  account by default, and every privacy option off unless you turn it on.
- **Try it safely:** a test kit you can boot and try without touching your current system.
- **A first set of everyday apps** confirmed working, with a simple list of what works.

## 🗺️ Later (mid-term)
- **Installer and dual-boot:** install next to Windows safely, with an easy way back.
- **Updates you can trust:** two-slot updates that roll back automatically if anything goes wrong.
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

## Still being decided
Product name, licence, default search provider options, and how update checks work (privacy-first,
so likely opt-in). These will appear here once settled.

## Our promises
- No ads, no bundled apps, no forced online account.
- No telemetry unless you opt in.
- Original design and code, built clean-room; no Microsoft code or assets.
