<!-- SPDX-License-Identifier: MPL-2.0 -->
# OS UX lessons: what users love and dislike in other desktop systems

- Date: 2026-12-14
- Owner of this doc: Coordinator
- Status: research input for product direction. It does **not** change any recorded decision.
  Where this doc touches a decided topic, [ADR-0006](../adr/0006-owner-decisions-2026-12-14.md),
  [ADR-0005](../adr/0005-privacy-defaults.md) and [PRODUCT_DIRECTION.md](../PRODUCT_DIRECTION.md) win.
- Clean-room: this doc describes competitor features in our own words so we can learn from them.
  WCOS must not copy their icons, wording, layouts or assets
  (see [CLEAN_ROOM_AND_IP_GUIDELINES.md](../CLEAN_ROOM_AND_IP_GUIDELINES.md)).

## 1. Purpose

WCOS aims to run Windows apps on a familiar desktop without the parts of Windows that people
complain about. This doc collects what users tend to love and dislike in Windows 11, macOS and
popular Linux desktops (Linux Mint, Zorin OS and KDE Plasma), then turns those findings into
concrete things WCOS should adopt or avoid, mapped to the team area that would build them.

## 2. Method and limits

- Sources: a small set of published reviews and comparisons (Ars Technica, The Verge, PC Gamer,
  How-To Geek, XDA, TechRadar, PCWorld), one Reddit thread, one Linux gaming guide and vendor
  documentation (Apple Support). All were read on 2026-12-14 and are listed under
  [Sources](#9-sources).
- Each source is summarised in our own words. No statistics are taken from them.
- Limits: this is not a user study. Reviews are written by enthusiasts, and forum threads show
  individual opinions, not representative data. Some sources date from the Windows 11 launch in
  2021 and may not reflect every later change. Where a point has no source, it is marked as a
  *commonly reported sentiment*.
- Findings are about the experience, not about copying any design.

## 3. Per-OS findings

### 3.1 Windows 11

| Loved | Why it matters for WCOS |
|---|---|
| Broad app and hardware compatibility | Windows runs the widest range of desktop software and peripherals; critics of the Mac point out that Windows has far more choice in programs and hardware [S12]. WCOS exists to keep that app library available. |
| Snap Layouts and window management | The Verge called the window-snapping additions one of the best parts of Windows 11, because they made snapping easy to discover [S2]. PC Gamer called Snap Layouts the release's best new feature and praised the grid layouts, hover picker and keyboard shortcut [S3]. |
| Familiar taskbar and Start menu | The Verge described Windows 11 as feeling like the same familiar Windows underneath its new look, and liked the simplified Start menu [S2]. Familiarity lowers the cost of switching. |
| Gaming support | Windows is the default platform for PC games. How-To Geek notes that people who want to play games often do not see a Mac or Linux as an option [S15], and many anti-cheat systems depend on Windows kernel drivers [S11]. |

| Disliked | Evidence |
|---|---|
| Forced Microsoft account | Ars Technica noted that Windows 11 Home requires a Microsoft account and internet access during setup, and that the old offline local-account route no longer worked [S1]. |
| Ads, telemetry and bloat | XDA described Windows as increasingly bloated and ad-filled, with suggestions in the Start menu and promotions reaching File Explorer and Settings, and data collection that stays on even after opting out of the basics [S8]. A Reddit user complained about constant ads, background telemetry-type processes and apps installing themselves [S10]. |
| Updates that interrupt | How-To Geek praised Linux Mint for never showing a forced update screen at boot or shutdown, which implies how disruptive Windows updates can feel [S6]. |
| Settings split across places | The Verge noted that some settings still drop the user into old Control Panel-style windows [S2]. XDA argued the overlap between Settings and Control Panel has gone on too long [S8]. |
| Inconsistent UI | XDA found the Windows 11 experience still inconsistent, especially in Settings [S8]. Ars Technica's review headline called out regressions alongside the new design [S1]. |
| Reduced taskbar flexibility | The Verge noted the taskbar can no longer be moved to the sides or top [S2]; XDA made the same complaint and contrasted it with KDE Plasma's movable panels [S9]. |
| Hardware requirements that exclude older PCs | The Verge reported that the CPU requirements left out millions of PCs sold during the Windows 10 era [S4]. Ars Technica said the processor list limited official support to computers a few years old [S1]. |
| Nagging and pushed defaults | The Verge disliked links in widgets opening in the vendor's own browser and the extra steps needed to change the default browser [S2]. |

### 3.2 macOS

| Loved | Why it matters for WCOS |
|---|---|
| Polish and consistency | A commonly reported sentiment: users often describe macOS as visually consistent and carefully finished. Our sources discuss its design choices but do not measure polish directly. |
| Quick Look previews | Apple's guide describes Quick Look as a fast, full-size preview of nearly any file without opening it, triggered with the Space bar in the file manager [S13]. |
| Spotlight-style search | Apple's guide describes Spotlight as a single keyboard-opened search over apps, files and more, which also previews results, calculates, converts units and changes some settings [S14]. XDA praised KDE's similar launcher for finding settings and apps quickly [S9]. |
| Stability on controlled hardware | A commonly reported sentiment: people often credit macOS stability to Apple controlling both hardware and software. That control has a cost (see "limited hardware choice" below). |
| Smooth animations | A commonly reported sentiment. Ars Technica noted in passing that one macOS animation was "very satisfying", which hints at how much motion quality shapes impressions [S5]. |
| Continuity and device integration | Ars Technica described Continuity features such as iPhone Mirroring and planned drag-and-drop file transfer between phone and Mac [S5]. PCWorld noted that Apple products work harmoniously with each other [S12]. |
| Local account without a forced online sign-in | The owner's brief lists "no forced account in older versions" as a loved trait. We did not find a source that confirms this for current macOS, so it is recorded as a commonly reported sentiment. WCOS already commits to a local account by default regardless. |

| Disliked | Evidence |
|---|---|
| Walled garden | PCWorld described Apple products as working well together but tending to get in the way of other hardware and software [S12]. |
| Limited hardware choice and lock-in | PCWorld contrasted the wide choice of Windows PCs with Macs, and said upgrading a Mac is rarely practical [S12]. Ars Technica listed which Mac models each macOS release drops, which leaves older machines without updates [S5]. |
| Less flexible window management for power users | Ars Technica welcomed the window tiling added in macOS 15, but said it was still fairly basic compared with Windows 11's range of layouts, though possibly by design [S5]. |
| Occasional rigidity | A commonly reported sentiment: some users find macOS opinionated about how things should be done. |

### 3.3 Linux desktops (Mint, Zorin OS, KDE Plasma)

| Loved | Why it matters for WCOS |
|---|---|
| No ads or telemetry | How-To Geek said Mint's Start-style menu has no ads or bloatware, and that Mint has no telemetry and no ads [S6]. XDA said Linux desktops have no ads and that their telemetry is easy to opt out of [S8]. |
| User control over updates | How-To Geek said Mint applies updates in the background and never shows a forced update screen at boot or shutdown [S6]. Mint's update automation is a setting the user can configure [S16]. |
| High customizability | How-To Geek found Mint more flexible than Windows and praised its customizable menu [S6]. XDA highlighted KDE Plasma's movable panels, custom tiling layouts and configurable context menus [S9]. |
| Lightweight performance | A commonly reported sentiment: lighter Linux desktops are often chosen to keep older PCs useful. How-To Geek's piece on choice mentions keeping older Windows 10 PCs out of e-waste [S15]. |
| Privacy | Follows from no ads and easy-to-disable telemetry [S6][S8]. |
| Familiar Windows-like layouts | How-To Geek said Mint's default layout looks a little like Windows, so the author knew where to find things [S6]. TechRadar judged Zorin even more familiar for Windows users, with a taskbar and Start-style menu [S7]. |
| Community-driven | A commonly reported sentiment: community development is widely seen as a strength of Linux distributions. |

| Disliked | Evidence |
|---|---|
| App compatibility gaps (Adobe, some professional tools, anti-cheat games) | How-To Geek could not run Adobe apps on Mint and found that the Windows compatibility layer supports a limited set of apps [S6]. For games, Easy Anti-Cheat and BattlEye work on Linux only when the game developer opts in, and kernel-level anti-cheat has no Linux path at all [S11]. |
| Driver and hardware friction | How-To Geek's Mint install detected the graphics card through Driver Manager, but a drawing tablet never worked because its maker only ships Windows and macOS drivers [S6]. |
| Occasional need for the terminal | A commonly reported sentiment. How-To Geek liked using the terminal for packages [S6], but beginners often do not; guides that ask users to tweak text files are a barrier for switchers [S15]. |
| Fragmentation | How-To Geek argued that the number of distributions and desktops overwhelms newcomers, who fear picking the wrong one [S15]. XDA noted Linux is not consistent across distributions, though each desktop is consistent within itself [S8]. |
| Risky manual dual-boot | How-To Geek described an early dual-boot attempt that went wrong and wiped a partition, and said newer Ubuntu-based installers now offer a simple dual-boot option [S6]. |

## 4. Cross-cutting themes

1. **Familiarity is a feature.** People switching from Windows want to know where things are
   [S6][S7]. Layout changes that remove options (such as moving the taskbar) draw complaints [S2][S9].
2. **Control builds trust.** Users resent accounts, ads, suggestions and updates they did not
   choose [S1][S8][S10]. Linux desktops win goodwill by leaving those choices to the user [S6].
3. **Consistency beats novelty.** Split settings and mixed old and new UI make a system feel
   unfinished [S2][S8].
4. **Apps decide whether people can switch.** Missing professional apps and games are the most
   common reason people stay on Windows or dual-boot [S6][S11][S15].
5. **Window management and search are daily wins.** Good snapping and fast keyboard search are
   praised wherever they appear [S2][S3][S5][S9][S14].
6. **Older hardware still matters.** Requirements that retire working PCs frustrate users [S1][S4].
7. **Polish is felt in motion and small details**, such as previews, animations and smooth
   scrolling (commonly reported sentiment).

## 5. What WCOS adopts and avoids

Each row names the area that would own the work: Shell, Compat, Security, Installer, Updates,
Kernel or Coordinator. Milestone timing stays as set in [ROADMAP.md](../ROADMAP.md); this table
does not re-sequence anything.

| Lesson | WCOS response | Area |
|---|---|---|
| Windows apps are why people stay [S6][S12] | Keep verifying apps in the decided order: Notepad++ (done), 7-Zip, PuTTY, WinSCP, then a browser or PDF reader (ADR-0006 #6). | Compat |
| Users need to know what works before relying on it [S6] | **App Compatibility Center**: per-app status taken from the tested app corpus and guest checks, with plain labels (works, works with issues, not working, not tested) and one-click reporting. Never claim an app works unless it was tested. Later, feed a public database from opt-in reports only. | Compat, Testing |
| Anti-cheat games are a real limit [S11] | Be honest: games that need Windows kernel-level anti-cheat are expected **not** to work under a Wine-based layer, and others depend on the developer enabling Linux support. Gaming is a future roadmap item; the Compatibility Center should mark these games clearly. | Compat |
| Familiar layout lowers switching cost [S6][S7] | Windows-like default layout: taskbar with Start button, pinned and running apps, tray; Start menu with search at the top. One-click switch to Clean mode (product goal). | Shell |
| Removing taskbar options annoys users [S2][S9] | Taskbar can sit on any of the four screen edges (already in the shell spec). | Shell |
| Snap Layouts are loved [S2][S3] | Window snapping with edge and corner snapping, a layout picker on the maximize button, a keyboard shortcut, and remembered layouts. Use our own layout names and visuals. | Shell |
| Quick Look is convenient [S13] | Space-bar file preview in the file manager for images, text, PDFs and media, without opening the app. | Shell |
| Spotlight-style search is fast [S14][S9] | Search-as-you-type across apps, settings and local files, opened from Start or a shortcut; results can be previewed. Web search uses the provider the user picked on the **neutral first-boot choice screen** (ADR-0006 #8). No default engine. | Shell, Installer |
| Settings split and inconsistent UI frustrate users [S2][S8] | **One settings app** for all settings, with one visual language across shell, settings and security screens. No legacy second control panel. Search inside Settings. | Shell |
| Forced accounts are resented [S1] | **Local account by default** and the full experience; an online account is never required (ADR-0005). First boot works offline. | Installer |
| Ads, suggestions and bloat are top complaints [S8][S10] | No ads, suggestions, promoted apps or bundled extras anywhere: taskbar, Start, search, lock screen, notifications, file manager, Settings. The Start "Recommended" section can be removed entirely. | Shell |
| Telemetry without clear consent [S8] | **Telemetry and usage data: opt-in only**, off by default. | All |
| Users want control over updates [S6] | Updates download in the background; the user chooses when to install and restart. No forced restart while the user is working. Two-slot (A/B) updates with rollback stay on the **current timeline** (ADR-0006 #10). | Updates |
| Hardware requirements retire working PCs [S1][S4] | Keep modest hardware requirements and stay light enough for older PCs, one of the target user groups. Publish tested hardware honestly. | Kernel, Installer |
| Nagging and pushed defaults [S2] | No nag screens, no repeated prompts to change defaults, and defaults the user chose are respected. | All |
| Smooth, polished feel (macOS) | 60 fps momentum scrolling everywhere, instant theme switching with no restart, consistent and short animations, with a reduce-motion option. | Shell |
| Polish through previews | First boot shows the three original themes as live previews; Settings > Personalize previews before applying (design/DESKTOP_THEMES.md). | Shell, Installer |
| Customizability (Linux, KDE) [S6][S9] | Themes, custom wallpapers, taskbar position and labelled or combined taskbar buttons; sensible defaults so newcomers are not overwhelmed. | Shell |
| Driver friction [S6] | Detect hardware at install and report clearly what works; keep a hardware list from test results. Use only drivers we are licensed to ship. | Kernel, Installer |
| Terminal sometimes needed | Every everyday setting reachable in the GUI; no registry-style hunting or hidden flags (shell spec). The terminal stays available for power users. | Shell |
| Fragmentation and choice overload [S15] | One WCOS edition path with clear defaults; community themes and layouts later, but never a maze of editions. | Coordinator |
| Risky dual-boot [S6] | Live session to try without installing; guided side-by-side install next to Windows that never touches other partitions without explicit confirmation; clear way back. | Installer |
| Security should not nag | Firewall **denies inbound and allows outbound** by default and stays **quiet when healthy** (ADR-0006 #4). Scanner **fails closed**: a file it cannot fully scan is blocked, not allowed (ADR-0006 #1). A blocked file is explained plainly, with a clear next step, so safety does not feel like nagging. | Security |
| Continuity between devices (macOS) [S5] | Not planned. Any phone or device link would be a later, optional feature and is out of scope for now. | — |
| Transparent, community-led project | Public roadmap kept up to date; funding from the community plus optional donations, with no ads and no commercial plans (ADR-0006 #11). | Coordinator |

### Update checks are not telemetry

These are two different things, and WCOS treats them differently:

- **Anonymous update checks: on by default, with an easy opt-out** (ADR-0006 #9). They only ask
  whether updates exist and carry no personal data. They exist because unpatched systems are the
  bigger risk.
- **Telemetry and usage data: opt-in only**, off unless the user turns them on (product principle 1).

Turning off update checks must never be bundled with, or confused with, a telemetry setting.

## 6. Anti-patterns WCOS commits to never ship

1. Ads, promoted apps, sponsored suggestions or upsells anywhere in the OS.
2. A required online account, or setup that cannot finish offline.
3. Telemetry or usage reporting that is on by default or hidden.
4. Forced restarts or update screens that interrupt work.
5. Settings split across two or more places with overlapping options.
6. Nag prompts that repeat after the user has declined or chosen.
7. Links or searches that ignore the user's chosen browser or search provider.
8. Removing long-standing layout options (such as taskbar position) without an alternative.
9. Bundled third-party apps or trials.
10. Claiming compatibility that has not been tested.
11. Hardware cut-offs that retire working PCs without a clear reason.
12. Dark patterns in first boot, such as pre-selected privacy options or a pre-selected search
    engine.

## 7. Consistency check with recorded decisions

| Decision | How this doc treats it |
|---|---|
| ADR-0006 #1 scanner fails closed | Kept; section 5 asks for a clear explanation when a file is blocked. |
| ADR-0006 #4 firewall deny inbound, allow outbound, quiet when healthy | Kept. |
| ADR-0006 #6 app order | Kept unchanged. |
| ADR-0006 #8 neutral search choice on first boot | Kept; search uses the user's choice. |
| ADR-0006 #9 anonymous update checks on by default, opt-out | Kept, and separated from opt-in telemetry. |
| ADR-0006 #10 A/B updates on current timeline | Kept; no change proposed. |
| ADR-0006 #11 community funding, optional donations, no commercial plans | Kept; supports "no ads". |
| Product principle 1: local account default, telemetry opt-in only | Kept. |

## 8. Open questions for the owner (tjt5560)

1. Should the App Compatibility Center show a separate "anti-cheat / not supported" status for
   games, so expectations are clear early?
2. Should WCOS offer a Quick Look-style preview in the first file manager release, or later?
3. How far should window snapping go in the first desktop release: edge snapping only, or a full
   layout picker?
4. Is a reduce-motion option needed from the first desktop release?
5. Should this research be repeated with a structured user survey later, to replace the
   "commonly reported sentiment" items with real evidence?

### Long-term structure and navigation (Phase 6+)
[roadmap/FUTURE_STRUCTURE.md](../roadmap/FUTURE_STRUCTURE.md) turns these lessons into long-term
research and design targets: findability through universal search, clear recovery paths (restore
points, safe mode, one-action update rollback), one consistent settings app, simple defaults with
advanced options close by, just-in-time help, and a modular design for community contributions.
Early phases stay focused on reliability and core features; these qualities are applied during
polishing and refinement.

## 9. Sources

All sources were opened on 2026-12-14.

- [S1] Ars Technica, "Windows 11: The Ars Technica review": https://arstechnica.com/gadgets/2021/10/windows-11-the-ars-technica-review/
- [S2] The Verge, "Windows 11 review: a familiar home that's still being renovated": https://www.theverge.com/22708762/microsoft-windows-11-review
- [S3] PC Gamer, "Snap Layouts are Windows 11's best new feature": https://www.pcgamer.com/snap-layouts-are-windows-11s-best-new-feature/
- [S4] The Verge, "Windows 11 will leave millions of PCs behind, and Microsoft is struggling to explain why": https://www.theverge.com/2021/6/29/22555371/microsoft-windows-11-cpu-support-hardware-requirements
- [S5] Ars Technica, "macOS 15 Sequoia: The Ars Technica review": https://arstechnica.com/gadgets/2024/09/macos-15-sequoia-the-ars-technica-review/
- [S6] How-To Geek, "I tried replacing Windows with Linux Mint, here's how it went": https://www.howtogeek.com/tried-replacing-windows-with-linux-mint-heres-how-it-went/
- [S7] TechRadar, "Hands on: I tried the latest version of Zorin OS": https://www.techradar.com/pro/zorin-os-17-review
- [S8] XDA, "The 4 reasons why Windows 11 users are switching to Linux": https://www.xda-developers.com/4-things-microsoft-needs-to-prioritize-on-windows-if-they-want-to-stop-bleeding-users-to-linux/
- [S9] XDA, "I used KDE Plasma for a month and realized Windows 11 is still years behind on the features that matter": https://www.xda-developers.com/windows-11-is-years-behind-kde-plasma-for-useful-features/
- [S10] Reddit r/Windows11, "Has Windows Become Invasive?": https://www.reddit.com/r/Windows11/comments/193d4p0/has_windows_become_invasive/
- [S11] Can I Play on Linux?, "Anti-Cheat on Linux: EAC, BattlEye, and Kernel-Level Systems": https://caniplayonlinux.com/guides/eac-and-battleye-on-linux/
- [S12] PCWorld, "Why I will never buy a Mac": https://www.pcworld.com/article/2127892/why-i-will-never-buy-a-mac.html
- [S13] Apple Support, "View and edit files with Quick Look on Mac": https://support.apple.com/guide/mac-help/use-quick-look-to-preview-files-mh14119/mac
- [S14] Apple Support, "Find what you need with Spotlight on Mac": https://support.apple.com/guide/mac-help/find-what-you-need-with-spotlight-mchlp1008/mac
- [S15] How-To Geek, "Linux gives users too much choice, and that its biggest weakness": https://www.howtogeek.com/linux-gives-users-too-much-choice-and-that-its-biggest-weakness/
- [S16] Linux Mint Forums, "When do automatic updates happen?": https://forums.linuxmint.com/viewtopic.php?t=431111
