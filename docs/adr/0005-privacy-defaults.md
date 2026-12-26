# ADR-0005: Privacy defaults
<!-- SPDX-License-Identifier: MPL-2.0 -->

- Status: accepted (policy), Dec 14, 2026; the open items 6, 7 and funding were settled by the
  project owner on Dec 14, 2026 (see [ADR-0006](0006-owner-decisions-2026-12-14.md))
- Context: the top owner-reported complaints include forced online accounts, ads and
  suggestions, forced search engines, bloatware and telemetry. WCOS positions itself as the
  opposite: familiar, quiet, private.
- Related: [ADR-0004](0004-reliability-and-fault-isolation.md), [installer/M1_SPEC.md](../../installer/M1_SPEC.md),
  [shell/M1_SPEC.md](../../shell/M1_SPEC.md), [security suite architecture](../security/SECURITY_SUITE_ARCHITECTURE.md) section 12

## Decision

1. **Telemetry is off by default and opt-in, itemised.** There is no network telemetry in a
   default install. First-boot setup shows one privacy screen with every item **off**; each item
   is a separate switch with a plain-language description and "what is sent" link. Declining is
   never re-prompted automatically.
2. **Diagnostics are local-only.** Crash reports, logs and protection history are written to local
   files the user can open, export or delete. Sending a report is a manual action that shows the
   exact content first. (Optional, opt-in crash upload may be added later; see 1.)
3. **No advertising or promotion surfaces anywhere:** no ads, "suggested apps", promoted Start
   tiles, lock-screen tips, notification marketing or sponsored search results. No advertising ID.
4. **No bundled third-party apps or trialware.** The image contains OS components, our own apps
   and Wine-based compatibility pieces only. Apps arrive when the user installs them.
5. **Local account by default; an online account is optional and never required.** The installer
   creates a local user with a name and password or PIN. Signing in to any online service is an
   app-level choice, not an OS gate, and nothing on the default path requires internet access.
6. **Search is the user's choice.** Start searches apps, settings and files on the computer. Web
   search is **off until the user picks a provider** on the first-boot choice screen (alphabetical
   or randomised order, no pre-selected entry, a "None" option, and a custom URL option) or later
   in Settings. WCOS ships with **no default engine and no revenue-share deal**.
   **Decided (project owner, Dec 14, 2026):** confirmed. First boot shows a neutral choice screen
   and no default engine is forced; the user picks.
7. **Update checks are stateless and anonymous.** Plain HTTPS GET of static signed manifests; no
   device or installation ID, no inventory, no cookies; users can pick a mirror, switch checks to
   manual, or update from a file. **Decided (project owner, Dec 14, 2026):** on by default,
   anonymous, with an easy opt-out, and no personal data.
8. **The security suite does not phone home** (cloud lookups and sample upload are opt-in; see the
   suite architecture section 12).
9. **Settings are visible in one place** (Settings › Privacy lists every outbound feature and its
   state) and every default can be changed without a terminal.

## Enforcement (tests, not promises)

| Check | Where | Status (Dec 14, 2026) |
|---|---|---|
| The shell mockup makes zero external network requests and has no ad/suggestion elements | `shell/mockup/screenshot.py` cases `no_external_network_requests`, `no_ads_or_suggestion_surfaces` | passing |
| Default install makes no outbound connection except the optional update fetch | QEMU guest egress test (nftables log counters) | planned, needs the systemd guest image |
| Update request contains only method, path and a fixed User-Agent | `security/scanner-proto/tests/test_update_check.py` (also carries the unavoidable `Host` and `Connection` lines) | passing against a local stand-in (Dec 22, 2026); not yet in the image |
| First-boot privacy screen: all switches off by default | installer/OOBE UI test | planned (Installer M1) |
| No string "sponsored", "promoted", "upgrade" etc. in shipped UI | string-resource scan in CI | planned |
| Package list review: no third-party app packages in the image | SBOM diff check in CI | planned |

## Consequences

- No telemetry means less data on crashes and hardware. We compensate with the app corpus,
  the test farm, the isolated malware lab and voluntary, content-visible bug reports.
- Without revenue-share search deals or bundled offers, the project needs another funding story
  (OPEN_SOURCE.md governance discussion). **Decided (project owner, Dec 14, 2026):** open source
  and community, with optional future donations or sponsorships; no commercial plans at this stage.
- Legal: privacy review (PIPEDA, GDPR) is still required before any opt-in collection endpoint
  exists; the default state avoids most of that surface.
- Wine itself may contact network resources for some apps; Wine's own update and Gecko/Mono
  download prompts are disabled or replaced by offline packages in the WCOS prefix template.
