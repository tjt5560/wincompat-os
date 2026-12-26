# WCOS App Compatibility Center: the graceful-alternative flow
<!-- SPDX-License-Identifier: MPL-2.0 -->

> **Design document.** It makes the "graceful alternative" flow an official part of the App
> Compatibility Center design. It describes intended behaviour. **Only the
> generated status page and data file exist so far (section 7.2).** It follows the product direction in
> [PRODUCT_DIRECTION.md](../PRODUCT_DIRECTION.md), the privacy defaults in
> [ADR-0005](../adr/0005-privacy-defaults.md), the trademark and asset rules in
> [CLEAN_ROOM_AND_IP_GUIDELINES.md](../CLEAN_ROOM_AND_IP_GUIDELINES.md) (sections 5 and 6), and
> the phase plan in [roadmap/PHASES.md](../roadmap/PHASES.md). Created 2026-12-15 12:00 ET by
> the Coordinator, at the project owner's request.

## Related work

- **Compatibility list skeleton (Testing):** \`testing/appdb/gen_list.py\` builds one row per
  corpus app (\`compat/apps/corpus.toml\`) with its latest guest status (\`pass\`, \`fail\`, \`skip\`,
  \`not-run\`, \`no-check\`). This is the Phase 2 "App Compatibility Center skeleton" in PHASES.md.
  The status tiers in section 2 below are the user-facing labels built on top of it.
- **App Compatibility Center goal:** [PRODUCT_DIRECTION.md](../PRODUCT_DIRECTION.md) "Apps"
  ("a friendly UI showing what works (and how well) ... with one-click reporting"),
  [ROADMAP.md](../ROADMAP.md) ("see at a glance which of your apps work and how well"), and the
  public compatibility database fed by opt-in reports.
- **Status labels:** [research/OS_UX_LESSONS.md](../research/OS_UX_LESSONS.md) proposes the plain
  labels "works, works with issues, not working, not tested", the rule "never claim an app works
  unless it was tested", and honest marking of anti-cheat games.
- **Launch path:** every Windows app starts through \`wcos-run\`, and the security scan runs
  before Wine ([compat/LAUNCHER.md](LAUNCHER.md) section 10a, [compat/SCAN_HOOK.md](SCAN_HOOK.md)).
- **Hybrid package manager:** "one place to install, update and remove both native Linux apps
  and Windows apps" (PRODUCT_DIRECTION "Apps"; ROADMAP "One app store for everything"). It does
  not exist yet. This flow only assumes it can install a named native package and report success
  or failure.

## 1. Purpose

Some Windows apps will not run well, or at all, on WCOS. When that happens, the user should not
hit a dead end. The Compatibility Center should tell the user plainly what is known, offer a
native or Linux-friendly app that does the same job and can be installed with one click, and
still let the user try the original Windows app.

The flow has four parts:

1. **Explain the status** in plain language.
2. **Offer the best alternative or alternatives** (native Linux apps, or a web app where that is
   the best fit).
3. **Install the alternative** through the hybrid package manager with one click or very low
   friction.
4. **Keep the original Windows version available** as an optional **"Try anyway"** choice.

## 2. Status tiers

The tiers are user-facing labels. They map to the generator's raw check results, and they are
only as good as the evidence behind them. An app is never labelled "Works" unless it was
tested.

| Tier | Label shown | What it means to the user | Evidence behind it |
|---|---|---|---|
| \`works\` | **Works** | Tested on WCOS, and the checks for its main features passed. | Generator \`pass\` from a recorded guest run, or reviewed opt-in reports that agree. |
| \`works_with_issues\` | **Works with issues** | It runs, but some features are missing, slow or behave differently. The detail line says which. | Generator \`pass\` with known limits recorded by Compat, or mixed reports. |
| \`unstable\` | **Unstable** | It starts, but crashes, hangs or fails often. Save your work often if you use it. | Repeated crash or failure evidence; generator \`fail\` on some checks while others pass. |
| \`not_working\` | **Not working** | It does not install, start or do its main job on WCOS. | Generator \`fail\` on install or start checks; a known blocker (for example a kernel-level anti-cheat driver). |
| \`unknown\` | **Not tested yet** | WCOS has no results for this app. It may or may not work. | Generator \`not-run\` or \`no-check\`, or no matching entry. |

Mapping note: the generator's \`skip\` maps to **Not tested yet** unless another run has a
result. \`unknown\` is never presented as a problem. It only offers "Report how it went" after
use.

**When the alternative flow is offered:** for \`unstable\`, \`not_working\`, and
\`works_with_issues\` when an important feature is missing. For \`works\`, no alternative is
suggested. For \`unknown\`, no alternative is pushed; the app page may list alternatives under
"Other apps for this task" without a prompt.

Each status has a one-sentence plain explanation written by Compat (field \`status_summary\`),
for example: "This version of the installer stops before it finishes on WCOS." or "Editing
works; exporting to some formats does not."

## 3. What the user sees

A graceful-alternative prompt (or panel) always contains:

1. The app name and its status label.
2. The plain-language explanation.
3. Up to three alternatives, best first, each with a short reason ("works well for photo
   editing", "runs in your browser") and an **Install** button if it is not installed, or
   **Open** if it is.
4. **Try anyway**: runs the original Windows app or installer through the normal launch path.
5. **Not now** (or closing the prompt): does nothing else and is remembered for this app.
6. A link to **Details** in the Compatibility Center.

Installing an alternative:
- One click on **Install** hands the package id to the hybrid package manager. A confirmation
  appears only if the install needs a password, extra disk space above a set threshold, or
  network access that is currently off. Otherwise it installs and offers **Open**.
- The Windows app is not removed or changed when an alternative is installed.
- If the install fails, the prompt says so plainly and keeps **Try anyway** and **Details**
  available.

## 4. Integration points

| Where | Trigger | What is shown | User's choices |
|---|---|---|---|
| **Installer launch / first run** | The user opens a Windows installer (\`.exe\`/\`.msi\`) or starts an installed Windows app for the first time, and its entry is \`unstable\`, \`not_working\`, or \`works_with_issues\` with an important feature missing. | A prompt before the app window appears: status, explanation, alternatives with **Install**, **Try anyway**. | Install an alternative; Try anyway; Not now. "Don't ask again for this app" is available. |
| **After a crash or repeated failure** | An app exits abnormally (crash, hang ended by the user, or a launch that fails) **2 times within 10 minutes**. The threshold is a default and can be tuned after testing. Not shown for \`works\` apps unless the failures repeat, and never while the app is still running. | A quiet notification, not a modal dialog: "This app stopped twice in the last few minutes." with alternatives and **Try anyway** for the next launch. | Install or open an alternative; Try anyway; Dismiss; **Mute for this app**. Muted apps never show this prompt again until the user unmutes them in the Compatibility Center. |
| **System search results** | The user searches in Start for an app whose entry is \`unstable\`, \`not_working\`, or \`works_with_issues\` with an important feature missing. | The Windows app stays in the results with a small status label. Below it, one line: "Alternative: <name>" with **Install** or **Open**. | Open the Windows app as usual; install or open the alternative; open Details. Search results are local; web search stays the user's choice (ADR-0005 #6). |
| **Compatibility Center UI** | The user opens the Compatibility Center, from Settings, from a prompt's **Details** link, or from an app's context menu. | A list of installed and known Windows apps with status labels and explanations. Each app page shows its status history, its alternatives, **Install**/**Open**, **Try anyway**, the mute setting, and **Report how it went**. | Everything above, plus changing mute settings and sending an opt-in report. |

Rules for every integration point:
- A prompt appears at most once per app per trigger type until the status changes, unless the
  user opens it.
- Prompts never block the desktop, never appear during a game or full-screen app, and never
  take focus from work in progress.
- Dismissing or muting is remembered locally only.

### 4.1 Fit with the launch path and the security scan

The security scan gate runs before Wine: \`wcos-run\` scans the executable, and only a \`clean\`
verdict proceeds; any other result prints \`wcos-run: blocked: <file>: <reason>\` and exits 126
([LAUNCHER.md](LAUNCHER.md) section 10a).

- **The alternative prompt never bypasses, replaces, delays or weakens the security scan.**
  **Try anyway** starts the app through the normal \`wcos-run\` path, so the scan runs exactly as
  it would without the prompt.
- The first-run prompt is shown by the shell or launcher front end **before** the launch is
  requested, based only on the compatibility entry. It does not read scan results and does not
  decide whether a file is safe.
- If the scan blocks a file, the user sees the security block message. **No alternative prompt
  is shown for a blocked file**, and no compatibility label is shown in place of a security
  result. A compatibility status is never a security verdict, and a security verdict is never
  shown as a compatibility status.
- If the scanner is not ready, the existing behaviour applies (the launch waits or is blocked,
  as defined in SCAN_HOOK.md). The compatibility prompt does not change it.
- Installing an alternative goes through the hybrid package manager and its own verification.
  Opening the installed alternative uses the normal native launch.

## 5. Example mappings

These are starting examples for Compat to review. Each alternative still needs its own check on
WCOS before the Center recommends it as tested. Listing an app here does not mean the Windows
app has been tested.

| Windows app | Alternatives | Notes |
|---|---|---|
| Adobe Photoshop | GIMP, Krita, Photopea (web) | Photopea runs in the browser; say so, and say that files are opened in the web app. |
| Microsoft Office (Word, Excel, PowerPoint) | LibreOffice, OnlyOffice | Mention file-format differences for complex documents. |
| Adobe Illustrator | Inkscape | |
| Adobe Premiere Pro | Kdenlive, Shotcut | |
| Microsoft Outlook | Thunderbird | Calendar and contacts support depends on the account type; say so if relevant. |
| Notepad++ | Kate, or a native Notepad++ build if one exists | Notepad++ currently runs on WCOS under Wine (verified in the guest), so no alternative is suggested while its status is **Works**. The mapping is kept for the case where a future version or feature does not work. |
| Paint.NET | Pinta | |
| Apple iTunes | Rhythmbox, Strawberry | Device sync features may differ; say so. |
| Microsoft Visio | draw.io / diagrams.net (desktop or web) | |
| Games | Proton / Steam route, not an alternative app | Games go through the gaming route (Proton, a Wine-based compatibility tool used by Steam). Games that need Windows kernel-level anti-cheat are expected not to work; mark them clearly (OS_UX_LESSONS). Gaming is a future roadmap item. |

**Trademarks and assets.** Product names above are used only to identify the products
(nominative use). The Center shows names as plain text: no logos, no icons taken from the
vendors, and no Microsoft, Adobe or other vendor assets, artwork or copied wording
(CLEAN_ROOM_AND_IP_GUIDELINES sections 5 and 6). Alternative apps are shown with their own
openly licensed icons only if their licence allows it; otherwise with a generic category icon.

## 6. Principles

1. **Never force the alternative.** The Windows app stays available. **Try anyway** is always
   offered unless the security scan blocks the file, which is a security decision, not a
   compatibility one. No default button installs an alternative on the user's behalf, and no
   timer or repeated prompt wears the user down.
2. **Honest, non-judgmental language.** Say what is known and how it is known. Do not blame the
   user, mock the app, or overstate either the Windows app or the alternative.
3. **One-click reporting** so the compatibility database improves (section 6.2).
4. **Privacy-first and smooth.** Local by default, opt-in only, no ads, no nagging, and no
   interruptions that break the user's flow (section 6.3).

### 6.1 Sample UI copy

| Situation | Good wording | Bad wording |
|---|---|---|
| Not working | "This app doesn't work on WCOS yet. Inkscape is a free drawing app you can install now. You can still try this app." | "This app is broken. Switch to Inkscape." |
| Unstable | "This app stopped twice in the last few minutes. Kdenlive is a video editor that runs natively on WCOS." | "Your app keeps crashing because you use Windows software." |
| Works with issues | "This app runs, but exporting to PDF doesn't work yet." | "Limited support. Some things may not work." |
| Not tested | "WCOS hasn't tested this app yet." | "This app is unsupported." |
| Offering an alternative | "Alternative: LibreOffice (install)" | "Recommended: get LibreOffice instead!" |
| Try anyway | "Try anyway" | "Run at your own risk" |
| Report | "Report how it went (shows what will be sent)" | "Help us improve" with no detail |

Rules for copy: use the status label plus one sentence; name the alternative and what it is
for; never use "broken", "bad", "wrong choice" or scare wording; never claim an alternative is
"the same" as the Windows app.

### 6.2 One-click reporting

- **Opt-in only.** Nothing is sent unless the user clicks **Send report** on a report they can
  see first. Telemetry is off by default (ADR-0005 #1).
- **Shows exactly what will be sent** before sending, field by field.
- **Sent fields (proposed):** app id, app version, WCOS version, Wine version, status the user
  observed, which check or feature failed (from a fixed list), whether an alternative was
  installed, and an optional short comment written by the user.
- **Never sent:** file contents, personal file or folder paths, user names, document names,
  account details, hardware serials or a persistent device or installation id.
- Crash details used for the failure prompt stay local (ADR-0005 #2, diagnostics are
  local-only) unless the user chooses to report.
- Reports feed the public compatibility database only after review, as described in
  PRODUCT_DIRECTION "Community".

### 6.3 Privacy-first and smooth UX

- ADR-0005 #3 forbids advertising and promotion surfaces, including "suggested apps".
  Alternatives are shown only as a compatibility aid, for an app the user chose that is known to
  have problems. They are never sponsored, never ranked by payment, and never shown as general
  recommendations elsewhere.
- All status and mapping data is stored locally. No lookup is sent when an app is launched.
- Prompts are quiet, dismissible and mutable per app, in line with "security that stays quiet
  when healthy" and "no nag screens".
- Keyboard and screen-reader accessible; follows the shell's theme and scaling.

## 7. Data model sketch

Format is not decided; TOML or JSON are both fine. Field names are proposals.

**App status entry** (\`compat_status\`):

| Field | Meaning |
|---|---|
| \`app_id\` | Stable id, matching \`compat/apps/corpus.toml\` \`id\` where the app is in the corpus. |
| \`name\` | Display name (plain text). |
| \`match\` | How to recognise the app: product name / version info from the PE resources, and optionally a publisher string. No file hashes of user files are stored or sent. |
| \`versions\` | Version range the status applies to. |
| \`tier\` | \`works\`, \`works_with_issues\`, \`unstable\`, \`not_working\`, \`unknown\`. |
| \`status_summary\` | One plain-language sentence shown to the user. |
| \`missing_features\` | List of important features known not to work (for \`works_with_issues\`). |
| \`evidence\` | Source of the status: recorded guest run id and generator result, or reviewed report count. |
| \`alternatives\` | Ordered list of \`alt_id\` values, best first. Empty for games that use \`route\`. |
| \`route\` | \`wine\` (default), or \`proton\` for games. |
| \`updated\` | Date of the last status change. |

**Alternative entry** (\`alternative\`):

| Field | Meaning |
|---|---|
| \`alt_id\` | Stable id, for example \`gimp\`. |
| \`name\` | Display name (plain text). |
| \`kind\` | \`native\`, \`web\`, or \`proton_route\`. |
| \`package\` | Package id for the hybrid package manager (native apps). |
| \`url\` | Web address, only for \`web\` alternatives. |
| \`reason\` | Short plain-language reason shown next to the name. |
| \`verified\` | Whether the alternative itself was checked on WCOS, with the run id. |
| \`license\` | Licence of the alternative, for the details page. |

**Local user state** (per user, never sent):

| Field | Meaning |
|---|---|
| \`app_id\` | App the setting applies to. |
| \`muted\` | Crash/failure prompt muted for this app. |
| \`dismissed_triggers\` | Trigger types dismissed for the current status. |
| \`last_status_seen\` | Status at the time of dismissal, so a changed status can prompt again once. |
| \`try_anyway_count\` | Local count, used only to avoid repeat prompts. |
| \`failure_times\` | Local timestamps of recent failures, for the 2-in-10-minutes threshold. |

### 7.1 Ownership

| Team | Owns |
|---|---|
| **Compat** | The compatibility database and the alternative mappings: status entries, tiers per app, \`status_summary\` text, alternatives and their order. |
| **Security** | The scan gate. Compatibility prompts and **Try anyway** never change scan behaviour (section 4.1). |
| **Testing** | Corpus reporting: the generated status list (\`testing/appdb/\`), recorded runs and evidence that status entries cite. |
| Coordinator | Shell surfaces (prompts, search results, Compatibility Center UI) once a shell owner is decided; this design document. |
| Kernel | Nothing specific to this flow; the hybrid package manager owner is not decided yet. |

### 7.2 The file the desktop reads (format 1, proposed)

`compat/apps/compat_center.json` is generated from `corpus.toml` by `gen_compat_center.py --write`. It holds the tested
apps only. It isn't in any image yet, and Shell hasn't agreed to the format yet.

| Field, per app | Meaning |
|---|---|
| `id`, `name`, `version`, `arch`, `kind` | `name` is plain text for search results. `kind` is `gui`, `console` or `installer`. |
| `exe` | File name of the program, for recognising an installed app. Two apps can share one (32-bit and 64-bit Notepad++). |
| `sha256` | SHA-256 of the exact program file we tested. |
| `status`, `label` | Tier key and the label to show (section 2). They describe the tested `version`, not every version. |
| `summary` | One sentence to show under the label. |
| `alternative` | `null`, or `id`, `name` and `reason` of **one** app to suggest. |
| `min_gpu_tier` | Minimum `wcos-hwcheck.py` GPU tier (`none`, `Desktop-only`, or `Full`; see [GPU_TIER_COMPATIBILITY.md](GPU_TIER_COMPATIBILITY.md)). |
| `d3d_backend` | Expected Direct3D backend (`none`, `wined3d`, or `dxvk`). |
| `gpu_fallback_note` | Plain-language note explaining WineD3D/software fallback on lower GPU tiers (empty for non-GUI tools). |

- An app that isn't in the file is "Not tested yet". Never guess a label from a similar name.
- An alternative is only listed for an app with known problems, and only if it Works and passed every recorded image run.
  So it is always another app in this file, a Windows app today. There are no native ones until one has been tested.
- There is no install information, because the package manager doesn't exist yet.
- A reader must refuse a `format` it doesn't know, and show no labels rather than wrong ones.

### 7.3 Starting an app from the desktop (`wcos-open`)

`compat/launcher/wcos-open` holds the logic for the question before a start, **Try anyway**, and the crash notice. The
desktop runs it as the desktop user, reads one JSON object from stdout and draws the window. It isn't in any image yet,
and the desktop doesn't call it yet.

| Command | Use |
|---|---|
| `wcos-open start EXE [ARGS...]` | Every normal start. |
| `wcos-open start --anyway EXE [ARGS...]` | The user chose **Try anyway**. |
| `wcos-open later EXE` | The user chose "Not now". Don't ask again until the status changes. |
| `wcos-open mute EXE`, `unmute EXE` | Turn the question and the crash notice off or on for this app. |

| `event` | Meaning | Other fields |
|---|---|---|
| `ask` | The app is Unstable or Doesn't work. **Nothing was started.** | `app` |
| `responding` | Answer to `SIGUSR1`. The app is still running. | `responding` (`true`, `false`, or `null` if it can't tell) |
| `ended` | The app has closed. | `code`, `crashed`, `ended_by_user`, `hung`, `app`, `notice` (`null`, or `crashes` and `text`). `crashes` includes hangs. |
| `blocked` | Exit code 126: the scan or the display check refused it. Show only the desktop's own block message. | `file`, `reason` |
| `not-started` | The launcher refused it for another reason. | `file`, `code` |

`start` prints its last line when the app **closes**, except for `ask`, so the desktop must not wait for it. `app` has the
fields of section 7.2. An untested app has `id` `null` and the label "Not tested yet".

- **The scan can't be skipped.** The only program `wcos-open` starts is `/usr/bin/wcos-run`, and `--anyway` is not passed
  on. A blocked file stays blocked however often it is tried, gets no label or alternative, and never counts as a crash.
- **`reason` is not proof.** An app can exit with 126 and print the same text (LAUNCHER.md section 5).
- **The label needs the exact file we tested**, by name and SHA-256. Another version is "Not tested yet".
- **What counts as a crash:** an exit code for a crash signal, or Wine's "Unhandled ... starting debugger" line together
  with an exit code other than 0. An ordinary error code doesn't count. Neither does TERM or KILL from anywhere else,
  because those also happen at sign-out. A stuck app that the user ends counts too (below).
- **The notice** comes at the second crash within 10 minutes, once per app until its status changes, and never while
  another copy started this way is open.
- **Kept locally** in `~/.local/state/wcos/apps/`, readable only by the user: times of recent crashes and the answers
  given. An untested app is stored under a hash of its path, not the path. If the folder can't be used, apps still start.
- **Not covered:** "works with issues" never asks, because the data has no list of missing features. An app started
  another way, such as from a terminal, isn't counted.

**Ending a stuck app.** A window that stays open after Close isn't proof of a hang: the app may be asking "Save
changes?". So the desktop only says what the user did, and `wcos-open` asks Wine. The desktop signals the process it got
from `wcos-open start`:

| Signal | Meaning |
|---|---|
| `SIGUSR1` | "Is it responding?" Send it when a window is still there 5 seconds after Close. If the answer is `true`, show nothing. |
| `SIGUSR2` | The user chose "End app". `wcos-open` checks once more, then ends the app whatever the answer is. |
| `SIGTERM` | Sign-out or shutdown. Passed on to the app, never counted. |

- It counts only if that last check says the app is stuck **and** `wcos-open` had to end it. If the app closes by itself
  first, responds again, or the check fails, it doesn't count.
- The check is `/usr/lib/wcos/wcos-hung.exe` (source in `compat/launcher/hung/`), started through `wcos-run` and scanned
  like any other program. It uses Wine's own rule: no window message read for more than 5 seconds, and not waiting for
  one. A long calculation that freezes the window looks the same as a hang. The check has 15 seconds to answer.
- Windows are matched by program name, so a stuck copy beside a working copy of the same program gives "can't tell".
- If the app started another program and closed, its windows have no `wcos-open` process left, so they can't be ended
  this way.
- **Not tried in Wine yet.** The unit tests use stand-ins for `wcos-run` and for the check's answer.

## 8. Phase placement

The owner's expected split (Phase 2 skeleton, Phase 3 and 6 polish) fits the phase definitions
in [roadmap/PHASES.md](../roadmap/PHASES.md):

- **Phase 2 (Core Compatibility Expansion): skeleton.** Phase 2 already delivers the App
  Compatibility Center skeleton (a generated list of each app's status from corpus results) and
  its goal includes "users can see compatibility status". This flow adds: the data model
  (section 7), the status tiers (section 2), the first-run / installer-launch prompt, and
  **Try anyway**. Phase 2 is mostly command-line and generated output, so the "prompt" can be a
  text prompt or a generated panel until the desktop exists.
- **Phase 3 (Desktop Shell v1): first UI polish.** The desktop, Start menu with search and the
  shell exist here, so search-result integration and the crash/repeated-failure notification
  belong here, together with the first graphical Compatibility Center view. One caveat: PHASES.md
  notes that shell work is held until the owner decides on a shell owner, so this part waits for
  that decision.
- **Phase 6 (Polish & Ecosystem): reporting loop and final polish.** Phase 6 covers broader
  testing, community contribution paths for reporters and the published compatibility list. The
  opt-in one-click reporting loop to the public database, more mappings, copy review and UI
  polish belong here.

## 9. Open questions

1. Who owns the hybrid package manager, and which package format it uses? The one-click install
   depends on it.
2. Should web alternatives (Photopea, diagrams.net web) be offered at all by default, given that
   files are opened in a web app? If offered, the prompt should say that clearly.
3. Are the thresholds (2 failures within 10 minutes) right? Testing can tune them once real
   crash data exists locally.
4. Should anti-cheat games get a separate status label (open question 1 in OS_UX_LESSONS)?

## Changelog

- **2026-12-23 11:28 ET:** section 7.2: added top-level `gpu_tiers` catalog and per-app `min_gpu_tier`, `d3d_backend`, and `gpu_fallback_note` aligned with `wcos-hwcheck.py` ([GPU_TIER_COMPATIBILITY.md](GPU_TIER_COMPATIBILITY.md)).
- **2026-12-15 12:00 ET:** document created; graceful-alternative flow added as an official part
  of the App Compatibility Center design.
- **2026-12-22 14:21 ET:** section 7.3: a stuck app that the user ends counts towards the notice.
- **2026-12-22 12:23 ET:** section 7.3 added (`wcos-open`), and `sha256` in section 7.2.
- **2026-12-22 10:33 ET:** section 7.2 added: the generated file the desktop reads (format 1, proposed).
