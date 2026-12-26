# WCOS differentiators: research and brainstorm
<!-- SPDX-License-Identifier: MPL-2.0 -->

| | |
|---|---|
| Status | Research draft for review, Dec 15, 2026 (updated the same evening: idea 35, OS-level private AI memory) |
| Scope | What WCOS can offer that no other desktop OS does. Ideas only, clean-room, nothing here changes a decision or the roadmap order. |
| Read first | `PRODUCT_DIRECTION.md`, `ROADMAP.md`, `research/OS_UX_LESSONS.md`, `ARCHITECTURE.md`, `compat/COMPATIBILITY_CENTER.md`, `compat/LAUNCHER.md`, `security/SECURITY_SUITE_ARCHITECTURE.md`, `roadmap/FUTURE_STRUCTURE.md` |
| Method | Web research Dec 15, 2026. Every source in section 8 was fetched and read for this document; figures are quoted from those pages. Anything not backed by a source is labelled **(guess)** or **(not verified)**. |

---

## 0. Executive summary

**The gap nobody fills.** Every OS we looked at solves part of the "leave Windows but keep my
Windows apps" problem, and none solves all of it:

- Zorin OS sends you to a Linux alternative or to Wine when you open an installer [C1].
- WinApps and WinBoat run a real Windows VM and show its apps as windows [C3][C4].
- Slipgate and Operese move files and settings and suggest Linux alternatives [C6][C7].
- Bazzite, openSUSE and NixOS can roll back the system [C10][C11][C13].

These are separate tools from separate projects. None of them owns the whole path, from the old
Windows PC to the first launch of each app, through a safe, reversible and honest daily routine.
WCOS is unusual because it **owns every layer that path touches**: its own Wine-derived layer, a
launcher that puts each Windows app in its own systemd scope with its own firewall rules and a
fail-closed scan (`compat/LAUNCHER.md`, `compat/SCAN_HOOK.md`), a Compatibility Center with
evidence-based tiers (`compat/COMPATIBILITY_CENTER.md`), A/B updates and its own shell.

**The pitch in one line:** *Bring your PC with you, and every Windows app gets a safe, reversible
way to run.*

**Top 5 recommendations** (section 6):

1. **Bring your PC with you.** The installer reads the Windows install next door, re-homes your
   *actual Windows apps* (not just files) into WCOS app profiles, and lets you test them in the
   live session before you install anything.
2. **Every app has a way to run (the Continuity Ladder).** One launcher icon per app. WCOS picks
   the best route it has evidence for: Wine, a tuned profile, a pinned runtime, your own Windows VM
   in a window, or "open in Windows" for dual-booters. It tells you honestly which one it used.
3. **Undo for apps and files.** Snapshot an app's profile before every install, update or settings
   change. Version every file a Windows app overwrites. One click undoes it.
4. **Safer than running it on Windows.** Every Windows app gets a plain-language activity receipt
   (network, files, autostart), a one-switch "offline" mode, and an OS-level privacy ledger. This
   is possible because each app already runs in its own scope.
5. **Family and small-office controls with no account that also govern Windows apps.** Per-app
   screen time and allow-lists, kept local, including Windows games and tools.

**Also seriously considered: OS-level private AI memory (idea 35, section 6.7).** This is a
local-first knowledge layer, stored as readable Markdown plus a graph the user owns, so on-device
assistants remember files, apps and history across sessions. No shipping OS offers that in a
user-readable, user-owned form. Windows Recall shows how fast this kind of feature becomes a
surveillance target [R1][R2]. **Verdict:** a conditional sixth pick and the strongest "AI" idea in
this document. It should ship only as opt-in, explicit-capture (no screenshots), encrypted,
inspectable and fully deletable. Build it after picks 3 and 4, because it depends on their
receipts and per-app controls. Of the 15 reference projects, ten have licences the allow-list
permits (gstack, mem0, memos, gbrain, cognee, graphiti, and the four Obsidian-related theme repos).
AFFiNE is partly allowed (MIT parts only). Joplin, basic-memory, Logseq and AppFlowy are
AGPL or mixed and are for ideas only
(section 6.7.4).

**What not to compete on (yet):** kernel-anti-cheat games, Microsoft 365 under Wine, and HDR.
The evidence says a small Wine-based team cannot win these head-on (section 1.3). The Ladder
(pick 2) turns them into honest routes instead of failures.

**Numbers:** 35 ideas scored (section 4) and 108 fetched sources (section 8).

---

## 1. Real user pain

### 1.1 Windows 10/11

| Pain | Evidence |
|---|---|
| **Forced Microsoft account** | In Oct 2025 Microsoft disabled the `start ms-cxh:localonly` workaround after it had already removed "bypassnro" earlier that year. Using the command now resets setup [W1]. |
| **Unwanted AI** | Windows president Pavan Davuluri said Windows is "evolving into an agentic OS" and drew overwhelmingly negative replies. Tom's Hardware summarised them as "No one wants this; we are fed up with AI everything; Windows needs tuning for performance; and Linux is looking good" [W4]. He later replied "We know we have a lot of work to do" [W5]. Turning off Recall and Copilot for a device relies on policy settings such as AllowRecallEnablement, documented for Pro, Enterprise and Education editions [W15]. |
| **Recall's privacy model** | Recall stores screenshots of the active screen and a searchable text database of almost everything you do. It is opt-in since its April 2025 relaunch, and Ars warned it will be "on high alert for a bait-and-switch" [W2]. It needs a Copilot+ PC with a 40+ TOPS NPU [W3]. |
| **Ads and pushed content** | Users report the Start menu recommending random games and apps [W12]. |
| **Changes made without consent** | Neowin reported Windows 11 turning on OneDrive folder backup by default during setup, "without asking permission" [W6]. |
| **Forced restarts** | A Microsoft Q&A thread titled "Furious About Forced Windows Update Reboot – Critical Work Lost" (July 2025) [W7]. |
| **End of support and its cost** | Consumer ESU: free with settings sync, 1,000 Rewards points, or a one-time $30 USD, through Oct 12, 2027 [W8]. Business ESU: $61 USD per device for year one, and the price doubles each year for up to three years [W9]. |
| **Working PCs retired** | Canalys estimated about 240 million PCs could become unusable because of Windows 11 compatibility rules [W10]. |
| **Parental controls need a cloud account** | Microsoft's answer: "parental control cannot be enabled on a local user"; the child needs a Microsoft account [W11]. |
| **Migration tooling withdrawn** | Microsoft pulled the PC-to-PC migration feature from Windows 11 Release Preview builds in Sept 2026 [W13]. |
| **Security that blocks without a choice** | Smart App Control blocks any app that is unsigned or has an invalid signature [W14]. |

### 1.2 macOS

| Pain | Evidence |
|---|---|
| Harder to run unsigned or unnotarized software | Sequoia removed Control-click to override Gatekeeper. Users must go to System Settings > Privacy & Security [M1]. |
| Hardware cut-offs | macOS Tahoe is the last release for Intel Macs, and Rosetta 2 is being phased out [M2]. |
| Upgrade pricing, no later upgrades | Notebookcheck lists Apple charging $1,200 for 4 TB of storage against about $459 for a brand-name 4 TB M.2 SSD [M3]. |
| What macOS does well, and WCOS should learn from | On-device AI first, with a verifiable private cloud as a fallback [M4]. Time Machine backs up automatically [M5]. Little Snitch's per-app network alerts are a popular paid add-on [M6]. |

### 1.3 Linux desktops, and why Windows switchers go back

**Interest is real.** Linux reached 5.03% of US desktops on StatCounter in June 2025 [L24].
Zorin OS 18 passed 1 million downloads, with over 78% coming from Windows systems according to
Zorin's own figures, which Tom's Hardware calls "not a perfect proxy" [L25][L26]. On Steam, Linux
was 4.18% in November 2026 against 93.57% for Windows [L1][L2]. KDE and the End of 10 campaign are
actively recruiting Windows 10 users [L27][L28].

**Why they go back, by evidence:**

| Reason | Evidence | Can WCOS fix it? |
|---|---|---|
| **Kernel anti-cheat games** | Are We Anti-Cheat Yet lists 636 of 1,167 tracked games (54%) as Broken and 52 as Denied [L3]. EA blocked Apex Legends on Linux, calling Linux "a path for a variety of impactful exploits and cheats" [L5][L6]. Battlefield 6 requires Secure Boot [L7][L8]. EA is only "exploring" Javelin support for SteamOS [L9]. | No, not alone. Route around it honestly (ideas 6, 21). |
| **Microsoft Office** | CodeWeavers stopped fixing Office 2016 and Microsoft 365 bugs from CrossOver 26. Its reasons were Microsoft updates that keep breaking support, 2FA sign-in, and Office licence activation on a Windows 10 bottle, where "any reimplementation that we attempt could be legally suspect" [L10][L11]. | Not through Wine. Use the VM rung (idea 5) or a web or native alternative. |
| **Adobe and creative apps** | Community projects now report Photoshop 2025 to 2027 as "stable for day-to-day work" in beta [L12], and Affinity runs through Wine guides [L13]. | Partly. Track it in the Compatibility Center, never claim it untested. |
| **NVIDIA, mixed DPI, multiple monitors** | One developer gave up after four hours on Kubuntu with an NVIDIA laptop and an external monitor ("Moving windows felt like dragging them through treacle") and went back to Windows 11 [L14]. A CachyOS user left over HDR "washed-out gray veil", OLED VRR flicker and blurry XWayland at 145% scaling [L15]. Another wrote "No fiddling with Nvidia drivers on Linux and games with anticheat aren't a hassle" [L16]. | Partly. DPI is already a product goal. Wine 11.12 added Wayland fractional scaling [L19]. |
| **Missing vendor utilities** | "Hardware manufacturers (MSI, ASUS, Corsair, etc.) completely ignore Linux"; fans, AIO and RGB tools are "semi-optimal" community workarounds [L15]. | Maybe a little (idea 30). |
| **Screen sharing and capture on Wayland** | In the LTT Linux Challenge thread, a commenter agreed with Linus about Wayland display capture: "if Zoom or Teams or Hubstaff wont work...your computer is not working" [L17]. | Yes, through compositor work in our own shell. |
| **HDR** | HDR finally "working well" on Ubuntu 25.04 and Fedora 42 in April 2025 [L18], but NVIDIA HDR is still reported as rough [L15]. | Later (already "Beyond Phase 6"). |
| **Accessibility** | Orca is "basically only one screen reader we can use". GTK 4 screen-reader support broke "until Wayland actually happened" [L20]. | Yes for our shell. Wine apps are an open question (idea 28). |
| **Too much choice and package fragmentation** | "Linux gives users too much choice, and that its biggest weakness" [L22]. Flatpak and Snap are "splitting the desktop in two" [L23]. | Yes. One edition and one hybrid package manager are already planned. |
| **Dual-boot is still hard** | The Register's Pop!_OS 24.04 review: "it's not easy to dual boot" [L29]. | Yes. Already a Phase 5 goal; ideas 2 and 32 extend it. |
| **General "left Linux" data** | In a Linux.org.ru poll, 77% had not left. Of the rest, 10% went to macOS, 8% went to Windows, 8% cited missing applications and 8% cited bugs or reliability [L21]. This is a small self-selected forum poll. | Context only. |

**LTT outcome:** the three hosts mostly stayed on Linux in some form, with dual-booting for
incompatible games, and some waited for SteamOS to support NVIDIA [L17]. **Takeaway (our
reading):** people stay when a fallback exists for the few things that don't work. They leave when
one blocker has no route.

---

## 2. The competition

| OS | What it does best | Gap for "leaving Windows, still need Windows apps" |
|---|---|---|
| **Windows 11** | Runs everything, including anti-cheat games and Office. Controlled folder access protects against ransomware [W16]. | Forced account [W1], AI push [W4], ads [W12], changes without consent [W6], hardware cut-off [W10]. |
| **macOS** | Polish. On-device AI with a private cloud fallback [M4]. Time Machine [M5]. | Locked hardware and pricing [M3], Intel cut-off [M2]. Windows apps only through paid tools such as CrossOver [C25]. |
| **ChromeOS / Flex** | Simple, revives old PCs. Powerwash resets in minutes [C19]. | Flex cannot run Windows VMs through Parallels and supports only some Android VPN apps [C18]. |
| **Zorin OS** | The best Windows-switcher on-ramp today. Its installer detector covers 240+ apps and points to Linux versions or alternatives [C1]. Wine-based Windows App Support [C2]. | Wine is bolted on. No per-app sandbox, receipts or undo, and no VM fallback (from public docs). |
| **Linux Mint** | Familiar, conservative. Timeshift snapshots are part of setup [C12]. | Windows apps are left to the user. |
| **Ubuntu / Kubuntu** | Ecosystem, LTS, vendor support. | Snap vs Flatpak split [L23]. No Windows-app story. |
| **Fedora (incl. Atomic)** | Upstream-first. Atomic desktops [C15]. | No Windows-app story. |
| **Bazzite** | Gaming, image-based rollbacks from the updater or GRUB [C10]. | Gaming-first. Windows desktop apps are left to the user. |
| **SteamOS** | The best Linux gaming experience. Now on third-party AMD handhelds [C16] and coming to DIY desktops, with NVIDIA work underway [C17]. | Game-centric. Valve says only Steam Deck and Legion Go S have "fully baked" support [C16]. |
| **Pop!_OS (COSMIC)** | New Rust desktop with automatic tiling [L29]. | Dual-boot "not easy" [L29]. No Windows-app story. |
| **elementary OS** | Design. Pay-what-you-want AppCenter funding model [C20]. | Not aimed at Windows-app users. |
| **KDE neon / KDE Linux** | Newest Plasma. KDE Linux ships /usr as a read-only image [C14]. | Alpha. No Windows-app story. |
| **openSUSE / NixOS** | Best system rollback: boot a snapper snapshot from GRUB [C11], NixOS generations [C13]. | Power-user oriented. |
| **Add-on tools** | WinApps and WinBoat (Windows VM apps in windows; WinBoat is beta and needs KVM, 4 GB RAM, 32 GB disk) [C3][C4][C5]. Bottles (prefixes, versioning) [C21]. CrossOver (paid Wine) [C25]. Slipgate (migration, 130+ apps) [C6]. Operese (in-place migration, alpha) [C7][C8]. tuxready (readiness scan) [C9]. OpenSnitch (app firewall) [C22]. | Each is a separate tool with its own setup. None is integrated into the OS's launcher, security and compatibility data. |

**Gaps no one fills (our synthesis):**

1. **App-level migration of actual Windows apps** into a compatibility layer, rather than
   alternatives (Slipgate, Zorin) or files (Microsoft's own tool, now pulled [W13]). Operese says
   it migrates "programs" but is alpha. We did not verify what that means for Windows-only apps [C7].
2. **One launcher with a fallback chain**: Wine, then VM, then dual-boot, then alternative, with
   honest status. Today this is three to five separate tools.
3. **Undo at the app level and at the file level for Windows apps.** System rollback exists
   [C10][C11][C13], and Bottles has manual restore points [C21], but nothing is automatic, per app
   and tied to updates.
4. **Windows apps that are more private and more contained than on Windows itself**, with
   evidence the user can read.
5. **No-account family controls that reach Windows apps.** Windows needs a Microsoft account [W11].
   GNOME 50 added local screen-time limits for native sessions [C23], not per Windows app.

---

## 3. Already planned (do not re-propose as new)

From the repo docs: privacy by default and opt-in telemetry (ADR-0005), local account, no ads
(`research/OS_UX_LESSONS.md` section 6), the **Compatibility Center** with tiers, graceful
alternatives and "Try anyway" (`compat/COMPATIBILITY_CENTER.md`), the **hybrid package manager**,
**Windows-like vs Clean mode**, **try-it / dual-boot** (Phase 5), **A/B updates with automatic
rollback** (Phase 4), **restore points and safe mode** (`roadmap/FUTURE_STRUCTURE.md` section 2),
**per-app sandboxing and firewall** (S4, `security/FIREWALL.md`), **ransomware-protected folders**
(Beyond Phase 6), **excellent DPI handling**, **HDR and low latency** (Beyond Phase 6), the
**public compatibility database**, and the **Rust microkernel research track**. Ideas below are
marked **Planned** (already in docs), **Builds on** (extends a planned item) or **New**.

---

## 4. Brainstorm: 35 ideas, scored

Scales: **Value** (to target users) 1 to 5. **Unique** 5 = nobody does it, 1 = common. **Feas.**
is feasibility for a small team on Linux plus Wine, 5 = easy. **Effort**: S (weeks), M (1 to 3
months), L (a quarter or more), XL (multi-quarter or depends on partners). All scores are the
author's judgement **(guess)**, informed by the sources cited.

| # | Idea | Area | Plan status | Value | Unique (who already does it) | Feas. | Legal / clean-room risk | Effort |
|---|---|---|---|---|---|---|---|---|
| 1 | **Import from the Windows next door**: read the Windows partition, list installed apps, reinstall each into a WCOS app profile (from the user's own installer or the vendor URL), carry over per-user settings/AppData, files and browser profiles | Compat / migration | Builds on dual-boot + Compatibility Center | 5 | 4: Slipgate and Operese move files and settings and install *Linux* apps [C6][C7]. We found no tool that re-homes the Windows apps themselves | 3 | **Medium.** Never copy Windows system files, fonts [X2] or activation data [L10]. The user reinstalls their own licences. Some app EULAs limit transfers, so show a notice | L |
| 2 | **Try with your own apps**: in the live session, launch apps already installed on the Windows partition read-only (overlay), so the user sees the real result before installing | Compat / try-it | Builds on try-it (Phase 5) | 5 | 5: none found | 2 | Low to medium. Read-only mount, never write to the Windows volume, BitLocker-aware | L |
| 3 | **Readiness report from inside Windows**: small portable tool that lists apps, hardware and BitLocker key status, matched to WCOS compat data | Migration | New | 4 | 2: tuxready, Compatibility-Checker-for-Linux [C9] | 4 | Low. Our own Windows exe, built clean-room. Code signing may cost money (needs owner decision) | M |
| 4 | **Continuity Ladder**: one icon per app. The route is chosen from evidence (native alt, Wine, tuned profile, pinned runtime, own VM, open in Windows) and is always shown | Compat | Builds on Compatibility Center `route` field | 5 | 4: Zorin does alternatives plus Wine [C1], WinApps and WinBoat do VM only [C3][C4]. Nobody unifies them | 3 | Medium (see 5) | L |
| 5 | **Bring-your-own-Windows VM rung**: the user's licensed Windows in a managed VM, apps shown as normal windows, shared folders scanned, VM scoped by the firewall | Compat | New | 4 | 2: WinApps, WinBoat [C3][C4][C5] | 3 | **Medium.** Never ship or download Windows for the user. The user supplies the licence (The Register notes you must license it [C5]). The RDP-based app windows go through open-source FreeRDP, as WinApps does [C3]. Get legal review of virtualization terms | L |
| 6 | **"Open in Windows" handoff** for blocked games and apps on dual-boot PCs: set the next boot entry, reboot, return | Gaming / compat | New | 4 | 3: scripts exist. KDE's request is still open [C26] | 4 | Low | S |
| 7 | **App profiles as first-class objects**: Windows version, DLL overrides, DPI, input, permissions, snapshots, exportable as recipes with no binaries | Compat | Builds on one-prefix-per-app | 4 | 2: Bottles [C21], CrossOver [C25], Lutris | 5 | Low | M |
| 8 | **Per-app undo**: automatic snapshot of an app's profile before install, update or settings change. "Roll this app back to yesterday" | Reliability | Builds on restore points | 5 | 3: Bottles has manual restore points ("states") [C21]. System-level only elsewhere [C10][C11] | 4 | Low | M |
| 9 | **Versioned writes**: any user file a Windows app overwrites or deletes gets a copy-on-write version. Mass-change patterns pause the app (ransomware-style) | Reliability / security | Builds on "ransomware-protected folders" and the fanotify dispatcher | 5 | 4: Windows CFA *blocks* untrusted writes [W16]. Time Machine backs up on a schedule [M5]. Nobody versions per-app writes automatically (as far as we found) | 3 | Low | L |
| 10 | **Whole-system time travel**: one timeline for system, settings and apps | Reliability | **Planned** (A/B, restore points) | 4 | 2: NixOS [C13], snapper [C11], Bazzite [C10] | 3 | Low | L |
| 11 | **App activity receipts**: per Windows app, a plain list of network destinations, files touched outside its folder, autostart attempts and blocked actions | Security / privacy | Builds on S4 firewall + Wine process map | 4 | 4: Little Snitch [M6] and OpenSnitch [C22] show network only | 4 | Low | M |
| 12 | **Per-app offline switch**: one toggle for "no network" or "only its update server" | Privacy | Builds on S4 per-app firewall | 4 | 3: OpenSnitch [C22], Little Snitch [M6] | 5 | Low | S |
| 13 | **Install diff and clean uninstall**: show what an installer changed. Removing the app removes its profile and leaves nothing behind | Reliability | Builds on one-prefix-per-app | 4 | 3: third-party uninstallers on Windows **(not verified)** | 5 | Low | S |
| 14 | **Verified installs**: catalog of vendor download URLs with pinned SHA-256, scanned and with a recipe. Stops fake download sites | Security | Builds on hash-pinned corpus | 4 | 3: package managers with hashed manifests exist **(not verified for Windows)** | 4 | Low to medium. Link to vendors, never redistribute installers whose licence forbids it | M |
| 15 | **Privacy ledger**: OS-level list of every OS-started connection and why (by default only the anonymous update check, ADR-0006 #9) | Privacy | Builds on ADR-0005/0006 | 4 | 4: no OS shows this by default as far as we found | 5 | Low | S |
| 16 | **Windows-words search**: typing "Control Panel", "Device Manager", "msconfig" or "ipconfig" opens the WCOS equivalent with a one-line explanation | Switcher UX | New | 4 | 3 **(guess)** | 5 | Low to medium. Use Windows names only as search keywords (nominative use). No Microsoft icons, UI or text | S |
| 17 | **Private local helper (opt-in)**: offline model that explains errors and compatibility failures. Off by default, no screenshots | AI | New | 3 | 3: Apple on-device plus private cloud [M4]. Copilot+ needs 40+ TOPS NPU [W3]. Linux third-party apps such as Newelle [C24] | 3 | Low. Check model licences | L |
| 18 | **"Explain this crash"**: local, plain-language triage of Wine logs against known fixes. No AI needed | Compat | New | 4 | 4 | 4 | Low | M |
| 19 | **Mixed-DPI and fractional scaling for Windows apps** | Feel | **Planned** (excellent DPI) | 5 | 3. Wine 11.12 adds Wayland fractional scaling [L19] | 3 | Low | L |
| 20 | **HDR/VRR for Windows apps** | Gaming | **Planned** (Beyond Phase 6) | 3 | 2 | 2 | Low | XL |
| 21 | **Attested integrity mode** for online games: measured boot, signed immutable image, attestation an anti-cheat vendor could check | Gaming | New (long bet) | 5 | 4: Valve is best placed. EA is "exploring" SteamOS [L9] | 1 | Medium. Anti-cheat SDK terms. Never reverse-engineer anti-cheat | XL |
| 22 | **Anti-cheat status in the Compatibility Center** | Gaming | **Planned** (tier `not_working` notes anti-cheat) | 4 | 2: Are We Anti-Cheat Yet [L3] | 5 | Low to medium. Check the data licence before importing | S |
| 23 | **Old-PC revive profile**: measured at install, chooses lighter effects and memory settings, shows the support promise | Old hardware | Builds on minimum-hardware target | 4 | 3: Zorin Lite (Neowin [C1]), Mint XFCE | 4 | Low | M |
| 24 | **Hardware support-lifetime pledge** per tested model | Old hardware | Builds on anti-pattern #11 | 3 | 3 | 4 | Low | S |
| 25 | **No-account family controls that reach Windows apps**: per-app screen time and allow-lists, Windows games included, all local | Families | New | 4 | 3: GNOME 50 local screen time [C23]. Windows needs a child Microsoft account [W11] | 4 | Low | M |
| 26 | **Trusted-helper remote assist**: direct encrypted link or LAN, no vendor account | Families | New | 3 | 2 **(guess: several open-source tools exist)** | 3 | Low to medium. Security review | M |
| 27 | **Small-office kit**: policy packs (allowed Windows apps, per-app firewall policy, offline update mirror) to move 5 to 20 PCs off Windows 10 without ESU | Small business | New | 4 | 3 **(not verified)** | 3 | Low | L |
| 28 | **Accessibility bridge for Windows apps**: expose Wine apps' accessibility tree to AT-SPI so Orca can read them | Accessibility | New | 4 | 4 **(state of Wine's support not verified)** | 2 | Low. Use public specs only | XL |
| 29 | **Same shortcuts, clipboard and drag-drop** across Windows and native apps | Feel | **Planned** (FUTURE_STRUCTURE section 3) | 4 | 2 | 3 | Low | M |
| 30 | **Vendor utility runner**: allow chosen Windows peripheral apps (mouse, RGB) limited USB HID access inside their sandbox | Hardware | New | 3 | 4 | 2 | Medium. Firmware-flash risk, vendor EULAs. Kernel drivers cannot work | L |
| 31 | **Printer and scanner import**: read the printers set up in Windows, check driverless (IPP) support, set them up, warn before install | Hardware | New | 4 | 3 | 3 | Low | M |
| 32 | **BitLocker-safe dual-boot guard**: no resize until the user confirms the recovery key; detect hibernated or Fast Startup Windows | Install | Builds on Phase 5 (BitLocker is a listed risk) | 4 | 2 **(guess)** | 4 | Low | S |
| 33 | **Shared library between Windows and WCOS** on dual-boot PCs | Install | New | 3 | 2 | 4 | Low | M |
| 35 | **OS-level private AI memory**: opt-in, local-first knowledge layer (Markdown vault plus a temporal knowledge graph) that on-device assistants query over a permissioned D-Bus API. Explicit sources only, no screen capture | AI / privacy | New (no AI memory in the repo docs) | 4 | 4: Recall stores screenshots in an encrypted store with no human-readable export [R3]. Apple's on-device semantic index is not user-readable [R6]. ChromeOS AI is mostly cloud Gemini tied to a Google account [R8][R9]. Libraries such as mem0, graphiti and basic-memory exist but none is an OS layer (section 6.7) | 3 | **Medium.** AGPL references are ideas only (6.7.4). Main risk is privacy and security, not IP | L to XL |
| 34 | **Runtime pin**: pin an app to a known-good Wine build so OS updates never break a working app | Compat / reliability | New | 5 | 3: Bottles and Lutris runners, Steam's per-game Proton version | 4 | Low | M |

**Wild ideas considered and dropped:** loading Windows kernel drivers (not feasible, high legal
and security risk); reimplementing Office or anti-cheat licence or activation checks (CodeWeavers
calls this "legally suspect" [L10]); shipping a Windows look-alike theme with Microsoft assets
(trademark and copyright risk; see the Wubuntu coverage [X4]).

---

## 5. How the ideas cluster

| Cluster | Ideas | Why it is defensible for WCOS specifically |
|---|---|---|
| **Arrive** | 1, 2, 3, 31, 32, 33 | Needs a compat layer, an installer and compat data together. Migration-only tools lack the layer, and distros lack app-level migration. |
| **Always runs** | 4, 5, 6, 7, 34, 18, 22 | Needs control of the launcher and the compat data. WCOS has both (`compat/LAUNCHER.md`, `compat/COMPATIBILITY_CENTER.md`). |
| **Never lose anything** | 8, 9, 10, 13 | One profile per app plus our own launch path make automatic snapshots cheap. |
| **Private AI, done safely** | 17, 35 | Only an OS that already has per-app scopes, receipts and a privacy ledger can give an assistant memory and still show the user what it holds and who reads it. |
| **Safer than on Windows** | 11, 12, 14, 15 | Every Windows app already runs in its own scope with its own firewall rules and a fail-closed scan. |
| **People and places** | 23, 24, 25, 26, 27, 28 | Per-app scopes let policies act at the app level, including Windows apps. |

---

## 6. Top recommendations

### Pick 1: Bring your PC with you (ideas 1, 2, 3)

**Pitch.** The moment that decides a switch is the first hour. WCOS should be the only OS where
"install alongside Windows" ends with *your* apps on the desktop: the installer reads the Windows
partition next door, inventories installed programs, matches each against the Compatibility
Center, and offers to re-home it as a WCOS app profile. It reinstalls from the user's own installer
or the vendor's download, then copies that app's per-user settings and the user's files and browser
profiles. Apps that can't run get the planned graceful alternative. Even before installing, the
live session can **launch the apps already installed on Windows**, read-only, so the user sees the
real result for their own apps on their own PC.

**Evidence.** Windows switchers are numerous: Zorin OS 18 passed 1M downloads, most from Windows
[L25][L26]. Business ESU costs $61 per device and doubles each year [W9], and an estimated 240M
PCs could be retired [W10]. Microsoft pulled its own PC-to-PC migration from Release Preview
[W13]. Existing Windows-to-Linux migrators move files and settings and install *Linux*
alternatives (Slipgate, 130+ apps [C6]) or are alpha (Operese [C7][C8]). The research found no
tool that re-homes the Windows apps themselves under a compatibility layer, and no live session
that test-runs the user's own installed apps. Missing apps rank among the top reasons people leave
Linux [L21].

**Prototype.** (a) A read-only NTFS inventory of Program Files and the uninstall registry hives
for 10 apps in the pinned corpus. (b) Match each to `compat_status` entries. (c) For two apps
(Notepad++ and 7-Zip, already green), reinstall into a fresh profile and copy their settings
folders. Notepad++ settings handling is already studied in `compat/LAUNCHER.md` section 13. Success
means both start with the user's settings in one click, and the Windows volume's checksum is
unchanged. (d) Live-session spike: launch SumatraPDF from a read-only Windows folder through an
overlay profile.

**Fit.** It runs through the normal launch path (`compat/LAUNCHER.md`), so every re-homed app gets
its scope, firewall rules and fail-closed scan (ADR-0006 #1, `compat/SCAN_HOOK.md` section 6). It
feeds the Compatibility Center data model (`compat/COMPATIBILITY_CENTER.md` section 7) and extends
Phase 5's "Alongside Windows" install, which already lists BitLocker as a risk (`ROADMAP.md` Phase
5). **Risk:** never copy Windows system files, Microsoft fonts [X2] or licence activation state
[L10]. Show a short notice that some app licences limit moving to a new machine.

### Pick 2: Every app has a way to run, the Continuity Ladder (ideas 4, 5, 6, 34)

**Pitch.** Switchers don't leave over the 90% that works. They leave over the one app that
doesn't. WCOS should promise that every Windows app has a route, shown honestly. One icon per app.
Behind it is an ordered ladder: (1) native or web alternative if the user chose it, (2) Wine, (3) a
tuned profile, (4) a **pinned runtime** that OS updates never change, (5) the user's **own
licensed Windows in a managed VM**, with the app shown as a normal window, and (6) **"Open in
Windows"** on dual-boot PCs for anti-cheat games. The Compatibility Center records which rung works
for which app version, and the user always sees which rung is in use.

**Evidence.** About 89.7% of Windows games at least launch on Linux (ProtonDB, via TechPowerUp)
[L4], but 54% of anti-cheat games are Broken [L3], and big titles are blocked on purpose
[L5][L7]. CrossOver ended Office support and points users to "a different solution" [L10].
WinApps and WinBoat prove the VM-window approach works, but they are separate tools and WinBoat is
still beta [C3][C4][C5]. The LTT hosts stayed on Linux largely because dual-boot covered the gaps
[L17]. KDE still has no built-in "reboot into other OS" [C26].

**Prototype.** Extend the `route` field in `compat/COMPATIBILITY_CENTER.md` section 7 (today
`wine` or `proton`) with `wine_pinned`, `vm` and `windows_boot`. Build `wcos-run --route vm`,
which starts a user-provided VM through FreeRDP and puts the VM in its own `wcos.slice` scope so
the firewall policy applies. Success: one app on each rung launches from the same Start entry, and
the Start label shows the rung.

**Fit.** It is the natural next step for the Compatibility Center's "honest compatibility"
principle (`PRODUCT_DIRECTION.md` principle 4) and its "Try anyway" path. The VM is just another
scoped process for `security/FIREWALL.md`. **Risks:** WCOS never supplies Windows. Licensing
terms for running Windows in a VM need legal review **(not verified here)**. Kernel anti-cheat in
VMs is expected to fail (our expectation **(guess)**: anti-cheat tooling commonly checks for VMs),
so games get `windows_boot`, not `vm`.

### Pick 3: Undo for apps and files (ideas 8, 9, 13)

**Pitch.** "Easy to recover" is already a principle. WCOS can take it from the system level down
to the **app** and the **file**. Before any install, update or settings change, WCOS snapshots that
app's profile automatically, so "Roll Photoshop back to Tuesday" is one click. And because Windows
apps only reach the user's files through WCOS-controlled paths, **every file a Windows app
overwrites or deletes keeps a version**. If an app starts rewriting many files quickly, WCOS pauses
it and asks. Ransomware becomes an inconvenience, and so does a buggy app or a bad save.

**Evidence.** System rollback is common on Linux, but it is system-wide and, for snapper and
Timeshift, excludes personal files [C10][C11][C12][C13]. Bottles offers manual restore points
[C21]. Windows' Controlled Folder Access *blocks* untrusted apps instead of versioning their writes
[W16]. Time Machine works on a schedule [M5]. CrossOver's experience shows how often app updates
break things [L10].

**Prototype.** Use btrfs or overlay snapshots of one app profile around `wcos-run` installs and
updates for 7-Zip. Add a fanotify pre-modify copy for writes from one app scope into
`~/Documents`, then measure overhead on the minimum-hardware PC. Success: undo restores the
profile in under 5 s and recovers every overwritten file in a synthetic mass-rename test (no real
malware, per ADR-0006 #7).

**Fit.** It builds on the planned restore points (`roadmap/FUTURE_STRUCTURE.md` section 2), A/B
updates (`ARCHITECTURE.md` reliability model), the fanotify real-time dispatcher and Wine process
map in `security/SECURITY_SUITE_ARCHITECTURE.md`, and the "ransomware-protected folders" item
in Beyond Phase 6. The design should honour "recovery never deletes user files" and the fail-closed
scanner.

### Pick 4: Safer than running it on Windows (ideas 11, 12, 15)

**Pitch.** On Windows, a desktop app can see your files and the network as much as you can. On
WCOS every Windows app already runs in its own scope with its own firewall rules and a launch scan.
Make that **visible and controllable**: each app gets a plain-language receipt ("talked to 3
servers; read 2 files outside its folder; tried to add itself to startup and was stopped"), a
one-switch **offline mode**, and an **OS privacy ledger** that shows every connection WCOS itself
made (by default only the anonymous update check). That gives WCOS a claim no other OS makes:
*your Windows apps are more private here than on Windows.*

**Evidence.** Users are fed up with data grabs and consent-free changes [W4][W6]. Recall's
screenshot database shows the distrust [W2]. Little Snitch's per-app connection alerts have been a
paid macOS staple "for more than 20 years" [M6], and OpenSnitch does the same for native Linux
apps [C22]. Neither covers file access or autostart for Windows apps.

**Prototype.** Read nftables counters per `wcos.slice/app-*.scope` cgroup (`compat/LAUNCHER.md`
section 8, `security/FIREWALL.md`) and fanotify events from the secd Wine process map. Render a
receipt for Notepad++ and PuTTY. Add an "offline" toggle that writes a per-app drop rule. Success:
the receipt matches a packet capture, and the toggle takes effect on the next launch with no
prompts while healthy.

**Fit.** It is consistent with "security that stays quiet when healthy" (receipts are pull, not
push), ADR-0006 #4 (deny inbound, allow outbound by default), ADR-0005 privacy, and the planned
per-app rule screen. The receipt data stays local (no telemetry).

### Pick 5: No-account family and small-office controls that reach Windows apps (ideas 25, 27)

**Pitch.** Parents on Windows must create a Microsoft account for their child to get controls
[W11]. Small offices pay $61 per PC, doubling yearly, to keep Windows 10 patched [W9]. WCOS can
offer **local-only** controls that act at the level people think in: *this app, this much, these
hours*, Windows apps included. Examples: "Minecraft Launcher: 1 h on school days", "Only these 6
Windows apps may run on the front-desk PC, and only the accounting app may use the network". It is
the same per-app scope machinery, with a family or office face.

**Evidence.** Microsoft's account requirement [W11]. GNOME 50 now has local screen-time limits
and bedtime for whole sessions [C23], which shows demand for local controls, but they cover the
session and native apps rather than individual Windows apps. ESU pricing [W9]. End of 10 points
people to repair cafés and local shops [L27], a channel for small offices **(our inference)**.

**Prototype.** Use a systemd timer plus per-scope CPU freeze (cgroup freezer) for one Windows app
in a child account, and a TOML policy pack that allow-lists app ids (the id rule in
`compat/LAUNCHER.md` section 3) and maps them to firewall rules. Success: limits apply offline,
survive reboot, and need no account.

**Fit.** It builds directly on the app id, scope and firewall contracts, with the local account
by default (ADR-0005) and progressive disclosure (`roadmap/FUTURE_STRUCTURE.md` section 4).

### 6.7 Conditional pick 6: OS-level private AI memory (idea 35)

**Pitch.** Assistants today forget everything between sessions, or they remember in a vendor's
cloud. WCOS could offer an **OS memory layer the user owns**: a folder of plain Markdown notes
("what I decided, which files belong to which project, which Windows app I use for invoices") plus
a knowledge graph built from them. Any on-device assistant the user allows can query it through one
permissioned local API. Nothing goes to the cloud, the user can open, edit, grep, back up or delete
every memory with a text editor, and every read shows up in a receipt. Recall reinvented as
something the user would actually trust: **explicit, readable, owned, local.**

#### 6.7.1 How the incumbents do it

| | Windows Recall | macOS / Apple Intelligence | ChromeOS / Gemini | WCOS proposal |
|---|---|---|---|---|
| What is captured | Screenshots of the active screen every few seconds, OCR'd into a database [R1][W2] | An on-device semantic index that organises personal information from across apps [R6] | Mostly page-level help: Help me read summarises and answers questions about a page [R9] | Only what the user or an allowed app explicitly saves, plus opt-in file and app metadata. **No screen capture.** |
| Where processing runs | On device, but needs a Copilot+ PC with a 40+ TOPS NPU [W3] | On device first. Bigger requests go to Private Cloud Compute, which Apple says does not store or retain data and which researchers can verify [R5][M4] | Help me read uses Gemini in the cloud. The first on-device AI came on one 50-TOPS-NPU Chromebook Plus [R8] | On device only. No cloud fallback in the base product. |
| Account needed | Windows Hello biometric sign-in [R3] | Apple device. No extra account in the cited sources | Signed in to a Google Account, Chromebook Plus only [R9] | None (local account, ADR-0005) |
| Can the user read it? | Only through the Recall app. The cited sources describe no plain-text export (**not verified** beyond them) | No user-readable form in the cited sources | n/a | **Yes: plain Markdown files plus a graph view** |
| History | June 2024: researcher Kevin Beaumont found the database stored in plain text, "trivial" for malware to extract [R1]. Microsoft made it opt-in, added Windows Hello and more encryption [R2], and delayed launch. Sept 2024 redesign: VBS Enclave keys, app and website filters, retention controls, sensitive-content filtering on by default [R3]. Relaunched April 2025, opt-in [W2]. Signal [R4], Brave and AdGuard [R7] then shipped Recall blocking by default | Positioned as privacy-first [R5][R10] | Cloud plus Google AI Pro trial bundling [R8] | Learn from all three |

**Lessons:** (1) A capture-everything design invites attack and backlash, even when it runs on
device [R1]. (2) Apps and browsers will protect their users from an OS memory if they don't trust
it [R4][R7], so WCOS must offer apps a respected "never remember me" flag. (3) Verifiability is
Apple's strongest card [R5]. Our version of it is plain files and open source. (4) Hardware gates
(NPU and premium-tier requirements [W3][R8]) clash with WCOS's older-hardware audience, so the
memory store itself must work with **no model at all** (keyword and graph search). Models are
optional on top.

#### 6.7.2 Design sketch (ideas only)

- **Storage:** `~/Memory/` holds Markdown files with front-matter (source, date, app, sensitivity).
  Links become graph edges. Facts carry valid-from and valid-to times so "what's true now" and
  "what was true then" both work, an idea taken from graphiti's temporal graphs. The index is a
  rebuildable cache. Delete it, and the Markdown is still the truth.
- **Sources are opt-in one by one:** "notes I save", "files in this folder", "which apps I used
  (names only)", "assistant conversations". Off by default: screen contents, keystrokes, browser
  history, clipboard, and **all Windows apps** (each needs its own switch).
- **Access:** a `wcos-memoryd` service over D-Bus (ADR-0006 #2), supervised by systemd like the
  other tier-1 services (`ARCHITECTURE.md`). Every client app needs a per-app grant, read-only by
  default. Windows apps in `wcos.slice` scopes are denied by default, with no API, no file access
  and no exceptions in the first version.
- **Encryption:** the vault is encrypted at rest with a key unlocked at login (for example
  systemd-homed or fscrypt-style per-user keys, **to evaluate**). It is locked when the session
  locks. Backups are encrypted.
- **Inspectability:** a "Memory" page in Settings lists every memory with its source and every
  read, using the same receipt format as pick 4. Every entry has edit and forget. "Forget
  everything" securely deletes the vault and index. A pause switch sits in the tray.
- **Exclusions:** per app, per folder, per website, and a sensitivity filter (passwords, card
  numbers, health) **before** anything is written. An app-side "do not remember" hint, so apps like
  Signal don't need DRM tricks [R4].
- **No network:** `wcos-memoryd` gets a deny-all firewall rule (`security/FIREWALL.md`). The privacy
  ledger (idea 15) proves it.

#### 6.7.3 Risks and mitigations

| Risk | Mitigation |
|---|---|
| **Surveillance target**: malware, other users, abusive partners, employers or forensics read a ready-made log of the user's life [R1] | Off by default. Explicit sources only. Encrypted at rest and locked with the session. No screen capture. Short default retention. Visible tray indicator while recording. "Forget everything" really deletes |
| Malicious or compromised app queries the memory | Per-app grants, read receipts, rate limits, deny-by-default for Windows apps, and the fail-closed approach the security suite already uses (ADR-0006 #1) |
| Sensitive data written by mistake | Filter before writing. Exclusion lists. Easy edit and forget. Sensitive-content filtering on by default, as Microsoft eventually did [R3] |
| Brand risk: "WCOS ships Recall" | Lead with "it is a folder of notes you own", not "AI that watches you". Never enable it by update. Agentic-OS backlash shows the cost of pushing AI [W4] |
| Old hardware can't run models | Memory works with no model. Models are optional add-ons, chosen in the first-boot wizard only on capable PCs |
| Legal (data protection, discovery) | Local-only storage, user-controlled retention. Get counsel before any business or family-shared mode (**not researched**) |

#### 6.7.4 Reference projects: licences against `docs/LICENSE_ALLOWLIST.md`

The licences below were read from each repository's LICENSE file on Dec 15, 2026 (top-level and
default branch; the `dev` branch for Joplin, which is its default). None of the 15 repos lacks a licence. Custom licences have no official SPDX ID, so they are written as LicenseRef- names. Dependencies were not checked. Allowed list: MIT, Apache-2.0, BSD, ISC, Zlib,
Unicode-3.0, MPL-2.0, NCSA. Denied: GPL or AGPL in statically linked userspace code, SSPL, and
unknown licences. "Needs Coordinator OK" covers LGPL, CC0 and anything unusual.

| # | Project | Repo link | SPDX licence ID | Allow-list status (`docs/LICENSE_ALLOWLIST.md`) | Idea it offers (ideas only) |
|---|---|---|---|---|---|
| 1 | gstack | https://github.com/garrytan/gstack | MIT | **Allowed** | A set of role-based slash commands for coding agents (`/review`, `/qa` in a real browser, `/gstack-ship`), plus a guard that catches destructive commands. The idea for WCOS: a developer mode where agent actions are reviewed, checked for destructive steps, and shipped with evidence. Not an AI-memory tool. |
| 2 | AFFiNE | https://github.com/toeverything/AFFiNE | Mixed: MIT for everything outside `packages/backend` and `packages/common/native`. Those two directories: LicenseRef-AFFiNE-EE (custom "AFFiNE Enterprise Edition (EE) license", production use needs a subscription agreement). Third-party parts keep their own licences | **MIT parts: Allowed. EE parts: not allowed** (unusual licence with proprietary terms) | Local-first docs, whiteboards and linked pages in one workspace. |
| 3 | AppFlowy | https://github.com/AppFlowy-IO/AppFlowy | AGPL-3.0 | **Not allowed in our code** (AGPL in statically linked userspace code is denied). Ideas only | "Data privacy first" Notion alternative with a native client. |
| 4 | mem0 | https://github.com/mem0ai/mem0 | Apache-2.0 | **Allowed** | Memory layer for agents. Fuses semantic, keyword and entity matching, and ranks by time. |
| 5 | memos | https://github.com/usememos/memos | MIT | **Allowed** | Self-hosted Markdown notes as a personal timeline. All data in one folder. |
| 6 | Joplin | https://github.com/laurent22/joplin | Mixed (default branch `dev`): AGPL-3.0-or-later by default. `packages/server`: LicenseRef-Joplin-Server-Personal-Use (custom "JOPLIN SERVER PERSONAL USE LICENSE" v.1). The older `master` branch top-level LICENSE still says MIT | **Not allowed in our code** (AGPL; server licence is proprietary terms). Ideas only | Markdown notes with optional end-to-end encrypted sync. |
| 7 | Logseq | https://github.com/logseq/logseq | AGPL-3.0 | **Not allowed in our code.** Ideas only | Privacy-first outliner over Markdown/Org files, with links between blocks and newer database-backed graphs. |
| 8 | gbrain | https://github.com/garrytan/gbrain | MIT | **Allowed** | Cited memory over plain Markdown, shared by several agents through MCP or CLI. Keyless local mode with a typed knowledge graph. |
| 9 | cognee | https://github.com/topoteretes/cognee | Apache-2.0 | **Allowed** | Turns documents, code and conversations into a self-hosted knowledge graph. Can run small local models on the CPU. |
| 10 | graphiti | https://github.com/getzep/graphiti | Apache-2.0 | **Allowed** | Framework for temporal knowledge graphs (facts with valid-from and valid-to times). Works with locally hosted model servers. |
| 11 | Minimal (Obsidian theme) | https://github.com/kepano/obsidian-minimal | MIT | **Allowed** | UI minimalism: a quiet theme that hides chrome by default, with many colour-scheme presets and settings exposed in a normal settings panel. Lesson for the WCOS "Clean mode" look and for a memory viewer. |
| 12 | basic-memory | https://github.com/basicmachines-co/basic-memory | AGPL-3.0 | **Not allowed in our code** (AGPL). Ideas only. Using it as a separate program would need a Coordinator ruling | Local-first Markdown files that people and AI both read and write. Wikilinks form a knowledge graph. MCP. |
| 13 | Flexoki | https://github.com/kepano/flexoki | MIT | **Allowed** | An ink-and-paper colour scheme for reading and writing, ported to many apps. Lesson: one consistent, low-glare palette for text-heavy surfaces such as a Markdown memory vault. |
| 14 | Minimal Theme Settings | https://github.com/kepano/obsidian-minimal-settings | MIT | **Allowed** | Theme options (colour scheme, fonts, backgrounds, light/dark styles) switched from a settings panel or hotkeys. Lesson: simple, reversible appearance controls with live changes. |
| 15 | Hider | https://github.com/kepano/obsidian-hider | MIT | **Allowed** | Lets users hide UI parts one by one (ribbon, tab bar, status bar, scrollbars, tooltips and more), by toggle or hotkey. Lesson for progressive disclosure and Clean mode: hide clutter without removing the feature. |

Even for allowed projects, the clean-room rules (`CLEAN_ROOM_AND_IP_GUIDELINES.md`) and SBOM and
notice duties still apply. Several of these projects can use cloud LLM APIs by default, so any
reuse must keep them strictly local **(our reading of the READMEs)**.

#### 6.7.5 Evidence, prototype, fit

**Evidence.** Demand: Apple and Google both build personal-context AI into the OS [R6][R8]. The
popularity of local Markdown memory tools [G4][G5] (gbrain's repository showed about 34,000 stars in
a search snippet, **not independently verified**) suggests developers want memory they own. Risk:
Recall's 2024 history [R1][R2][R3] and the agentic-OS backlash [W4].

**Prototype (after picks 3 and 4 exist).** `wcos-memoryd` prototype: a Markdown vault, a SQLite or
graph index rebuilt from it, a D-Bus `Query` / `Remember` / `Forget` API with per-app grants, a
deny-all firewall rule, and a Settings list view. Success: (1) a test assistant answers "which
files did I mark for the tax project?" with no model, using graph and keyword search only; (2)
deleting a Markdown file removes the fact from answers; (3) a Windows app in a scope cannot reach
the service; (4) the privacy ledger shows zero connections from the service; (5) "Forget
everything" leaves no recoverable vault file in a forensic check.

**Fit.** D-Bus IPC (ADR-0006 #2), systemd supervision (`ARCHITECTURE.md` reliability model), the
per-app firewall (`security/FIREWALL.md`), receipts and the ledger (pick 4), local account and
opt-in data (ADR-0005), and "security that stays quiet when healthy" (`PRODUCT_DIRECTION.md`
principle 3). The repo has no AI or memory feature planned today, so this needs an owner decision.

**Scores (idea 35):** Value 4, Unique 4, Feasibility 3, legal/IP risk Medium (privacy risk High
if done badly), Effort L to XL. **Why conditional and not top 5:** its value depends on assistants
the user actually runs, it carries the highest trust risk in the document, and it reuses the
machinery of picks 3 and 4. Done the way 6.7.2 describes, it could become WCOS's most visible
"only here" feature.

### Honourable mentions

- **Windows-words search (16)**: smallest effort, high daily value for switchers. A good quick win
  for Phase 3 Start search.
- **BitLocker-safe dual-boot guard (32)**: cheap, and it removes a scary failure from Phase 5.
- **Attested integrity mode (21)**: the only route to kernel-anti-cheat games. It depends on
  vendors (EA is only exploring SteamOS [L9]), so keep it as a watch item, not a plan.
- **Private local helper (17)**: the natural first client of the memory layer (6.7), and only as strictly opt-in and offline. It conflicts with the
  older-hardware target, and the agentic-OS backlash [W4] says not to lead with AI.

---

## 7. Clean-room, trademark and licence flags

| Risk | Where it applies | Guidance |
|---|---|---|
| Copying Microsoft code or symbols | Compat work for picks 1, 2 | Follow Wine's rules: never look at Microsoft source, even "public" source, and never disassemble Microsoft code [X1]. See `CLEAN_ROOM_AND_IP_GUIDELINES.md`. |
| Licence activation reimplementation | Office and other DRM'd apps | Do not reimplement activation. CodeWeavers judged this "legally suspect" [L10]. Route such apps to the VM rung. |
| Microsoft fonts and assets | Migration (pick 1), themes | Windows fonts may not be copied or redistributed. Segoe UI Variable is not licensable outside Microsoft products [X2]. Never import fonts or icons from the Windows partition. |
| GUI look and feel | Windows-like mode | Apple v. Microsoft held that copyright protects specific expression, not overall "look and feel" [X3]. This is US law only and not legal advice. Keep original designs; Wubuntu/Winux shows the reputational and trademark risk of copying [X4]. |
| "Windows" trademark | Words search (16), marketing | Use Windows names only to describe compatibility or as search keywords. Never in product names or logos. The working name review is already pending (ADR-0006 #5). |
| Windows licensing in VMs | Pick 2 VM rung | The user brings and activates their own licence [C5]. Get legal review of virtualization terms before shipping. |
| App EULAs on transfer | Pick 1 | Reinstall from the user's own installer or the vendor. Show a notice. Never redistribute installers the licence forbids. |
| Anti-cheat | Idea 21 | Partnership only. Never bypass or reverse-engineer. |
| Patents | Snapshots and ransomware heuristics (pick 3) | **Not researched here.** Do a patent search before shipping the mass-change detector. |

---

## 8. Sources

All fetched Dec 15, 2026.

**Windows**
- [W1] The Verge, "Microsoft is plugging more holes that let you use Windows 11 without an online account": https://www.theverge.com/news/793579/microsoft-windows-11-local-account-bypass-workaround-changes
- [W2] Ars Technica, "In depth with Windows 11 Recall": https://arstechnica.com/gadgets/2025/04/in-depth-with-windows-11-recall-and-what-microsoft-has-and-hasnt-fixed/
- [W3] Microsoft, "Copilot+ PCs & Windows PCs: Differences?": https://www.microsoft.com/en-us/windows/learning-center/copilot-plus-pcs-windows-pcs-differences
- [W4] Tom's Hardware, agentic OS backlash: https://www.tomshardware.com/software/windows/top-microsoft-execs-boast-about-windows-evolving-into-an-agentic-os-provokes-furious-backlash
- [W5] Windows Central, "We know we have a lot of work to do": https://www.windowscentral.com/microsoft/windows-11/windows-president-addresses-current-state-of-windows-11-after-ai-backlash-we-know-we-have-a-lot-of-work-to-do
- [W6] Neowin, OneDrive folder backup enabled without permission: https://www.neowin.net/news/windows-11-is-now-automatically-enabling-onedrive-folder-backup-without-asking-permission/
- [W7] Microsoft Q&A, "Furious About Forced Windows Update Reboot – Critical Work Lost": https://learn.microsoft.com/en-us/answers/questions/4370448/furious-about-forced-windows-update-reboot-critica
- [W8] Microsoft, Windows 10 Extended Security Updates (consumer): https://www.microsoft.com/en-us/windows/extended-security-updates?r=1
- [W9] Microsoft Learn, ESU program for Windows 10: https://learn.microsoft.com/en-us/windows/whats-new/extended-security-updates
- [W10] Tom's Hardware, 240 million PCs (Canalys): https://www.tomshardware.com/software/windows/microsofts-draconian-windows-11-restrictions-will-send-an-estimated-240-million-pcs-to-the-landfill-when-windows-10-hits-end-of-life-in-2025
- [W11] Microsoft Q&A, child account without a Microsoft account: https://learn.microsoft.com/en-us/answers/questions/4039515/how-can-i-create-an-account-of-a-child-without-mak
- [W12] Reddit r/Windows11, Start recommends random games or apps: https://www.reddit.com/r/Windows11/comments/1kqwmci/windows_11_now_recommends_me_random_games_or_apps/
- [W13] Neowin, PC migration feature pulled: https://www.neowin.net/news/windows-11s-long-tested-pc-migration-feature-is-being-pulled-by-microsoft/
- [W14] Microsoft Support, Smart App Control FAQ: https://support.microsoft.com/en-us/windows/security/threat-malware-protection/smart-app-control-frequently-asked-questions
- [W15] Microsoft Learn, WindowsAI Policy CSP: https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowsai
- [W16] Microsoft Learn, Controlled folder access: https://learn.microsoft.com/en-us/defender-endpoint/controlled-folders
- [W17] The Verge, Microsoft moving antivirus out of the kernel (anti-cheat "more complicated"): https://www.theverge.com/news/692637/microsoft-windows-kernel-antivirus-changes

**macOS**
- [M1] Ars Technica, Sequoia Gatekeeper changes: https://arstechnica.com/gadgets/2024/08/macos-15-sequoia-makes-you-jump-through-more-hoops-to-disable-gatekeeper-app-checks/
- [M2] Ars Technica, end of Intel Mac support and Rosetta 2: https://arstechnica.com/gadgets/2025/06/apple-details-the-end-of-intel-mac-support-and-a-phaseout-for-rosetta-2/
- [M3] Notebookcheck, Apple RAM and SSD prices: https://www.notebookcheck.net/Even-before-Mac-price-hikes-Here-s-how-overpriced-Apple-s-RAM-and-SSD-prices-are.1324553.0.html
- [M4] Apple Security Research, Private Cloud Compute: https://security.apple.com/blog/private-cloud-compute/
- [M5] Apple Support, Back up your Mac with Time Machine: https://support.apple.com/en-us/104984
- [M6] Objective Development, Little Snitch: https://www.obdev.at/products/littlesnitch/index.html

**Linux, gaming and switcher experience**
- [L1] Steam Hardware & Software Survey: https://store.steampowered.com/hwsurvey/Steam-Hardware-Software-Survey/
- [L2] GamingOnLinux, Steam Survey November 2026: https://www.gamingonlinux.com/2026/12/linux-steamos-jump-back-above-4-percent-on-the-steam-survey-for-november-2026/
- [L3] Are We Anti-Cheat Yet?: https://areweanticheatyet.com/
- [L4] TechPowerUp, "Almost 90% of Windows Games Run on Linux": https://www.techpowerup.com/342337/almost-90-of-windows-games-run-on-linux-notes-report
- [L5] The Verge, Apex Legends removes Linux and Steam Deck support: https://www.theverge.com/2024/10/31/24284644/apex-legends-loses-linux-steam-deck-support-anti-cheat
- [L6] PC Gamer, Apex Legends and Linux cheats: https://www.pcgamer.com/games/battle-royale/apex-legends-ditches-steam-deck-support-ea-says-linux-is-a-path-for-a-variety-of-impactful-exploits-and-cheats/
- [L7] EA, Battlefield 6 Secure Boot information: https://www.ea.com/games/battlefield/battlefield-6/news/secure-boot-information
- [L8] TechSpot, Battlefield 6 Secure Boot shuts out Linux: https://www.techspot.com/news/108925-battlefield-6-anti-cheat-system-requires-secure-boot.html
- [L9] GamingOnLinux, EA exploring Javelin for SteamOS: https://www.gamingonlinux.com/2026/12/electronic-arts-ea-are-exploring-bringing-javelin-anticheat-support-to-steamos/
- [L10] CodeWeavers forum, "No longer supporting Microsoft Office 365/Microsoft Copilot 365": https://www.codeweavers.com/compatibility/crossover/forum/microsoft-office-365?msg=343162
- [L11] Phoronix, CrossOver 25.1 and Office: https://www.phoronix.com/news/CrossOver-25.1-Released
- [L12] Neutron Wiki, Photoshop on Linux: https://neutronproject.org/wiki/photoshop/status/overview/
- [L13] AffinityOnLinux FAQ: https://github.com/seapear/AffinityOnLinux/wiki/FAQ
- [L14] Josh Karamuth, "Nvidia, Kubuntu, and My Reluctant Return to Windows 11": https://joshkaramuth.com/blog/linux-nvidia-still-sucks/
- [L15] Reddit r/cachyos, "Why I'm moving my main rig back to Windows": https://www.reddit.com/r/cachyos/comments/1ut2ao1/feedback_after_12_years_why_im_moving_my_main_rig/
- [L16] Reddit r/Windows11, "Moved back to Windows 11 from Linux": https://www.reddit.com/r/Windows11/comments/1g4mlxk/moved_back_to_windows_11_from_linux/
- [L17] Linus Tech Tips forum, Linux Challenge Pt 4: https://linustechtips.com/topic/1639083-who-is-staying-on-linux-who-is-going-back-to-windows-linux-challenge-pt-4/
- [L18] Phoronix, HDR on Ubuntu 25.04 and Fedora 42: https://www.phoronix.com/review/linux-hdr-2025
- [L19] Phoronix, Wine 11.12 Wayland fractional scaling: https://www.phoronix.com/news/Wine-11.12-Released
- [L20] LWN, screen readers in modern GNOME: https://lwn.net/Articles/1025127/
- [L21] Linux.org.ru poll, "Have you left Linux, and why?": https://www.linux.org.ru/polls/polls/18028249
- [L22] How-To Geek, "Linux gives users too much choice": https://www.howtogeek.com/linux-gives-users-too-much-choice-and-that-its-biggest-weakness/
- [L23] XDA, Flatpak and Snap splitting the desktop: https://www.xda-developers.com/linuxs-app-problem-app-stores-refuse-merge/
- [L24] PCWorld, Linux crosses 5% US share: https://www.pcworld.com/article/2851606/linux-market-share-just-crossed-5-percent-hitting-a-new-milestone.html
- [L25] Tom's Hardware, Zorin OS 18 downloads from Windows: https://www.tomshardware.com/software/linux/in-the-wake-of-windows-10-eol-over-780-000-windows-users-skip-11-for-linux-says-zorin-os-developers-distro-hits-unprecedented-1-million-downloads-in-five-weeks
- [L26] Zorin blog, 1 million downloads of Zorin OS 18: https://blog.zorin.com/2025/11/18/test-the-upgrade-from-zorin-os-17-to-18-and-celebrating-1-million-downloads-of-zorin-os-18/
- [L27] End of 10: https://endof10.org/
- [L28] KDE for Windows 10 Exiles: https://kde.org/for/w10-exiles/
- [L29] The Register, Pop!_OS 24.04 with COSMIC: https://www.theregister.com/software/2025/12/22/the-reg-tests-out-pop-os-2404-with-epoch-1-of-cosmic/1843595
- [L30] GamingOnLinux, NTSYNC in Linux 6.14: https://www.gamingonlinux.com/2025/01/ntsync-for-proton-wine-now-in-linux-kernel-6-14-that-should-make-many-steamos-users-happy/

**Competitors and tools**
- [C1] Neowin, Zorin OS 18.1 app database and Lite: https://www.neowin.net/news/zorin-os-181-arrives-to-lure-windows-users-with-a-massive-app-database-and-lite-revival/
- [C2] Zorin Help, Windows App Support: https://help.zorin.com/docs/apps-games/windows-app-support/
- [C3] WinApps README: https://github.com/winapps-org/winapps/ (read via https://raw.githubusercontent.com/winapps-org/winapps/main/README.md)
- [C4] WinBoat README: https://github.com/winboat-org/winboat (read via https://raw.githubusercontent.com/winboat-org/winboat/main/README.md)
- [C5] The Register, WinApps and WinBoat hands-on: https://www.theregister.com/software/2026/02/14/contain-your-windows-apps-inside-linux-windows/4334445
- [C6] Defenestra, Slipgate: https://defenestra.io/products/slipgate/
- [C7] Operese on Codeberg: https://codeberg.org/Operese/operese
- [C8] NLnet, Operese: https://nlnet.nl/project/Operese/
- [C9] tuxready README: https://github.com/Hanocybous/tuxready (read via https://raw.githubusercontent.com/Hanocybous/tuxready/main/README.md)
- [C10] Bazzite docs, Rollbacks: https://docs.bazzite.gg/Installing_and_Managing_Software/Updates_Rollbacks_and_Rebasing/rolling_back_system_updates/
- [C11] openSUSE, Snapper and Btrfs: https://doc.opensuse.org/documentation/tumbleweed/snapper/
- [C12] Linux Mint Installation Guide, System snapshots: https://linuxmint-installation-guide.readthedocs.io/en/latest/timeshift.html
- [C13] NixOS Wiki, overview: https://wiki.nixos.org/wiki/Overview_of_the_NixOS_Linux_distribution
- [C14] KDE Linux, History & Architecture: https://linux.kde.org/docs/background/
- [C15] Fedora Atomic Desktops: https://fedoraproject.org/atomic-desktops/
- [C16] Ars Technica, SteamOS 3.7 on other handhelds: https://arstechnica.com/gadgets/2025/05/steamos-3-7-brings-valves-gaming-os-to-other-handhelds-and-generic-amd-pcs/
- [C17] The Verge, SteamOS for desktop and NVIDIA: https://www.theverge.com/games/953411/valve-steamos-desktop-nvidia
- [C18] Google, Differences between ChromeOS Flex and ChromeOS: https://support.google.com/chromeosflex/answer/11542901?hl=en
- [C19] Google, Reset your Chromebook (Powerwash): https://support.google.com/chromebook/answer/183084?hl=en
- [C20] elementary Developer Docs, Monetizing your app: https://docs.elementary.io/develop/appcenter/monetizing-your-app
- [C21] Bottles docs, Versioning: https://docs.usebottles.com/bottles/versioning
- [C22] OpenSnitch README: https://github.com/evilsocket/opensnitch (read via https://raw.githubusercontent.com/evilsocket/opensnitch/master/README.md)
- [C23] OMG! Ubuntu, GNOME 50 released: https://www.omgubuntu.co.uk/2026/03/gnome-50-released
- [C24] OMG! Ubuntu, Newelle AI assistant: https://www.omgubuntu.co.uk/2025/08/newelle-ai-assistant-ubuntu-linux-desktop
- [C25] CodeWeavers, CrossOver: https://www.codeweavers.com/crossover
- [C26] KDE Bugzilla 348860, choose which GRUB entry to start after reboot: https://bugs.kde.org/show_bug.cgi?id=348860

**Legal and clean-room**
- [X1] Wine Clean Room Guidelines (wiki on gitlab.winehq.org): https://gitlab.winehq.org/iamahuman/wine/-/wikis/Clean-Room-Guidelines
- [X2] Microsoft Learn, Font redistribution FAQ: https://learn.microsoft.com/en-us/typography/fonts/font-faq
- [X3] Apple Computer, Inc. v. Microsoft Corp., 35 F.3d 1435 (9th Cir. 1994): https://law.justia.com/cases/federal/appellate-courts/F3/35/1435/605245/
- [X4] The Register, Wubuntu: https://www.theregister.com/software/2024/12/05/wubuntu-the-lovechild-of-windows-and-linux-nobody-asked-for/1541244

**Private AI memory: incumbents (added for idea 35)**
- [R1] The Verge, "Windows AI feature that screenshots everything labeled a security 'disaster'": https://www.theverge.com/2024/6/3/24170305/microsoft-windows-recall-ai-screenshots-security-privacy-issues
- [R2] Ars Technica, "Microsoft is reworking Recall after researchers point out its security problems": https://arstechnica.com/gadgets/2024/06/microsoft-makes-recall-feature-off-by-default-after-security-and-privacy-backlash/
- [R3] Windows Experience Blog, "Update on Recall security and privacy architecture" (Sept 27, 2024): https://blogs.windows.com/windowsexperience/2024/09/27/update-on-recall-security-and-privacy-architecture/
- [R4] Signal blog, "By Default, Signal Doesn't Recall": https://signal.org/blog/signal-doesnt-recall/
- [R5] Apple Support, "Apple Intelligence and privacy on iPhone": https://support.apple.com/guide/iphone/apple-intelligence-and-privacy-iphe3f499e0e/ios
- [R6] Apple Developer, WWDC24 Platforms State of the Union (on-device semantic index): https://developer.apple.com/videos/play/wwdc2024/102/
- [R7] The Verge, "Microsoft's controversial Recall feature is now blocked by Brave and AdGuard": https://www.theverge.com/news/713676/brave-adguard-windows-recall-block-microsoft
- [R8] Ars Technica, "Google brings new Gemini features to Chromebooks, debuts first on-device AI": https://arstechnica.com/google/2025/06/google-brings-new-gemini-features-to-chromebooks-debuts-first-on-device-ai/
- [R9] Chromebook Help, "Help me read on Chromebook Plus": https://support.google.com/chromebook/answer/16352596?hl=en
- [R10] Apple Newsroom, "Our longstanding privacy commitment with Siri": https://www.apple.com/newsroom/2025/01/our-longstanding-privacy-commitment-with-siri/

**Private AI memory: reference projects (licence files read Dec 15, 2026)**
- [G1] mem0: https://github.com/mem0ai/mem0 (LICENSE: https://raw.githubusercontent.com/mem0ai/mem0/main/LICENSE)
- [G2] cognee: https://github.com/topoteretes/cognee (LICENSE: https://raw.githubusercontent.com/topoteretes/cognee/main/LICENSE)
- [G3] graphiti: https://github.com/getzep/graphiti (LICENSE: https://raw.githubusercontent.com/getzep/graphiti/main/LICENSE)
- [G4] basic-memory: https://github.com/basicmachines-co/basic-memory (LICENSE: https://raw.githubusercontent.com/basicmachines-co/basic-memory/main/LICENSE)
- [G5] gbrain: https://github.com/garrytan/gbrain (LICENSE: https://raw.githubusercontent.com/garrytan/gbrain/master/LICENSE)
- [G6] logseq: https://github.com/logseq/logseq (LICENSE: https://raw.githubusercontent.com/logseq/logseq/master/LICENSE.md)
- [G7] AppFlowy: https://github.com/AppFlowy-IO/AppFlowy (LICENSE: https://raw.githubusercontent.com/AppFlowy-IO/AppFlowy/main/LICENSE)
- [G8] AFFiNE: https://github.com/toeverything/AFFiNE (LICENSE: https://raw.githubusercontent.com/toeverything/AFFiNE/master/LICENSE; EE licence: https://raw.githubusercontent.com/toeverything/AFFiNE/canary/packages/backend/server/LICENSE)
- [G9] memos: https://github.com/usememos/memos (LICENSE: https://raw.githubusercontent.com/usememos/memos/main/LICENSE)
- [G10] joplin: https://github.com/laurent22/joplin (LICENSE on dev: https://raw.githubusercontent.com/laurent22/joplin/dev/LICENSE; server licence: https://raw.githubusercontent.com/laurent22/joplin/dev/packages/server/LICENSE.md; old master LICENSE: https://raw.githubusercontent.com/laurent22/joplin/master/LICENSE)
- [G11] gstack: https://github.com/garrytan/gstack (LICENSE: https://raw.githubusercontent.com/garrytan/gstack/main/LICENSE)
- [G12] Minimal theme: https://github.com/kepano/obsidian-minimal (LICENSE: https://raw.githubusercontent.com/kepano/obsidian-minimal/master/LICENSE)
- [G13] Flexoki: https://github.com/kepano/flexoki (LICENSE: https://raw.githubusercontent.com/kepano/flexoki/main/LICENSE)
- [G14] Minimal Theme Settings: https://github.com/kepano/obsidian-minimal-settings (LICENSE: https://raw.githubusercontent.com/kepano/obsidian-minimal-settings/main/LICENSE)
- [G15] Hider: https://github.com/kepano/obsidian-hider (LICENSE: https://raw.githubusercontent.com/kepano/obsidian-hider/master/LICENSE)

### Limits of this research
- Scores are judgements, not measurements. "Nobody does it" means we found no product doing it
  in this research. It is not proof.
- Reddit and forum posts are individual experiences, used as illustrations, not statistics.
- Several Reddit pages and one Reuters page could not be fetched. They are not cited.
- Reference-project licences are from top-level LICENSE files only. Sub-directories and dependencies need a full review before any reuse.
- No patent search was done. Legal notes are not legal advice.
