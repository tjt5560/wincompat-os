<!-- SPDX-License-Identifier: MPL-2.0 -->
# Open source: licensing and governance proposal

Status: **decided Dec 14, 2026:** the repository is published under **MPL-2.0** ([LICENSE](../LICENSE))
with a **DCO** sign-off ([CONTRIBUTING.md](../CONTRIBUTING.md)). Wine stays LGPL-2.1-or-later in its own
components, and the Linux kernel stays GPL-2.0-only; those are not relicensed. The per-component table
below is the original proposal; where it differs, the decision above wins for first-party code. SPDX
headers and a `LICENSES/` folder are still to be added.

## 1. Goals

- Ship a fully open-source OS that users can inspect, rebuild and modify.
- Stay license-compatible with the projects we build on: Linux (GPL-2.0-only), Wine
  (LGPL-2.1-or-later), Mesa (MIT), DXVK (zlib), vkd3d-proton (LGPL-2.1+), wlroots (MIT).
- Make it easy to send fixes **upstream** (especially to Wine) without relicensing.

## 2. Proposed licenses per component

| Component | License | Reason |
|---|---|---|
| Kernel patches (`kernel/` patches, drivers) | GPL-2.0-only | required by Linux |
| Compat layer (Wine fork, `compat/` incl. peloader) | **LGPL-2.1-or-later** | identical to Wine so code can move both ways |
| Shell, compositor, installer, settings, tools | **MPL-2.0** *(alternative: LGPL-2.1+)* | file-level copyleft, compatible with (L)GPL via its secondary-license clause, business-friendly |
| Build/test scripts, CI, docs tooling | MIT | maximum reuse |
| Documentation, specs | CC-BY-4.0 | standard for docs |
| Artwork (wallpapers, icons, sounds) | CC-BY-SA-4.0 | keeps derivatives open |

Rules: every source file starts with an SPDX header (`SPDX-License-Identifier: LGPL-2.1-or-later`);
a `LICENSES/` folder holds the texts (REUSE spec); CI runs `reuse lint` (DevEx M1). The M0 code
in this repo should be tagged LGPL-2.1-or-later (compat) and MIT (scripts) once tjt5560 confirms.

## 3. Contributor terms

- **DCO** (Developer Certificate of Origin, `Signed-off-by` on every commit) instead of a CLA:
  lower friction, matches Linux and Wine practice, keeps no single party able to relicense.
- Clean-room declaration and declaration of taint for all contributors, plus a provenance field in
  every PR ([CLEAN_ROOM_AND_IP_GUIDELINES.md](CLEAN_ROOM_AND_IP_GUIDELINES.md), section 7).

## 4. Governance

| Phase | Model |
|---|---|
| Now → public beta (M24) | **Benevolent maintainer**: tjt5560 (project lead) has final say; team leads are maintainers of their directories (`MAINTAINERS` / CODEOWNERS) |
| Public beta → 1.0 | **Technical Steering Committee** of 5–7 (team leads + 2 seats elected by contributors with ≥ 20 merged PRs in 12 months); RFC process for cross-team changes (docs/rfcs/, 2-week comment period, TSC vote) |
| After 1.0 | consider a neutral foundation (e.g. hosting at an existing open-source foundation) holding trademarks and infrastructure, so the name and domain are protected and not tied to one company |

Also: public roadmap (this repo's `docs/PROJECT_PLAN.md`), public meeting notes, a Code of
Conduct (Contributor Covenant 2.1), security disclosure policy (Security M2), trademark policy
(name usable for unmodified builds; forks must rename).

## 5. Ease of use is part of the open-source promise

Open source only helps users if the product is easy: one ISO download, a few-clicks installer with
sane defaults (Installer M1), Windows-like defaults (Shell M1 principles), no terminal needed for
everyday tasks, and plain-language errors. These are tracked as acceptance criteria, not wishes.

## 5b. Related architecture decisions

Licensing sits alongside two accepted design decisions that shape what we ship and how:

- [ADR-0004: Reliability model and fault isolation on a Linux base](adr/0004-reliability-and-fault-isolation.md)
  (WCOS stays Linux-based, not a microkernel; three fault-isolation tiers; tests at every boundary).
- [ADR-0005: Privacy defaults](adr/0005-privacy-defaults.md) (telemetry off by default, no ads,
  no bundled apps, local account by default). Being open source lets users check these claims.

## 6. Decisions

1. **Decided:** MPL-2.0 for first-party code.
2. **Decided:** DCO instead of a CLA.
3. **Decided Dec 14, 2026:** Keep "WCOS" as the working name for now. Revisit before any major
   public marketing; a trademark search is still needed before then.

## 7. Funding

**Decided Dec 14, 2026:** WCOS is an open-source, community project. Optional donations or
sponsorships may be considered later. There are no commercial plans at this stage, and no ads,
bundled offers or search revenue deals.
