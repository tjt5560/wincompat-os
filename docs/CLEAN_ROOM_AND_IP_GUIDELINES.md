<!-- SPDX-License-Identifier: MPL-2.0 -->
# WCOS Clean-Room and Intellectual Property Guidelines

| | |
|---|---|
| Status | **Canonical and authoritative** for clean-room, copyright, trademark, asset and licensing rules |
| Version | 1.0, Dec 14, 2026 |
| Owner | Legal/Clean-room team (team 9 in the charter); project lead approves changes |
| Supersedes | Where this document and [LEGAL_CLEANROOM.md](LEGAL_CLEANROOM.md) differ, **this document wins**. LEGAL_CLEANROOM.md is now a short summary that points here. |
| Related | [OPEN_SOURCE.md](OPEN_SOURCE.md) (licensing and governance; section 10 below repeats its table), [CONTRIBUTING.md](../CONTRIBUTING.md), [pull request template](../.github/pull_request_template.md) |

> **Not legal advice.** This document sets project policy. It is not legal advice to the project
> or to contributors. Before accepting outside contributions, making a public release, choosing a
> name, or responding to any IP claim, **get advice from qualified counsel** in the relevant
> jurisdictions.

Applies to every employee, contractor, outside contributor and AI assistant that writes or
reviews code, specs, UI, assets, documentation or branding for WCOS.

---

## 1. Principles

1. **Original implementation only.** WCOS code is written by us or taken from open-source
   projects under licenses we comply with (Wine, Linux, Mesa, …). Nothing else.
2. **Learn what Windows *does*, never copy how it is *expressed*.** Public documentation,
   published specifications and black-box testing of behaviour are the allowed routes.
3. **Separate those who look inside from those who write.** Anyone who has seen internals may
   describe behaviour in a checked specification, but never implements that area.
4. **Document everything.** Every clean-room step leaves an audit trail that an auditor who was
   not involved could follow.
5. **Familiar, not identical.** WCOS should feel familiar to Windows users through layout and
   conventions, while every asset, name and visual expression is our own.

## 2. Allowed and forbidden sources

### 2.1 Allowed sources

| Source | Notes |
|---|---|
| Public Microsoft documentation: Microsoft Learn / MSDN API reference, driver and SDK docs | Cite the URL and access date |
| Published specifications: **PE/COFF format**, **[MS-*] protocol specifications** (Open Specifications), ECMA-335 (CLI), UEFI, ACPI, USB, PCI, and similar public standards | Record the spec version |
| Published books and articles that describe behaviour | Cite title, author, edition, pages |
| **Black-box testing**: writing our own test programs, running them on a properly licensed Windows (or ReactOS) installation, and recording inputs and observable outputs | Keep the test and its recorded output (see 3.5) |
| Open-source code under a compatible license, with its license kept | See section 4.4 for Wine |
| Gatekeeper-approved clean-room specifications (section 3) | Cite the spec ID |

### 2.2 Forbidden sources

- Microsoft source code in any form: **leaked** Windows source (for example the Windows NT 4.0
  / Windows 2000 leaks), **"Shared Source"** and academic program source, the **Windows Research
  Kernel (WRK)**, NDA or partner source drops, and source seen at a previous employer.
- **Decompiled or disassembled code** from Microsoft binaries (DLLs, drivers, the kernel, fonts,
  assets), whether produced by us or found online. This includes decompiler pseudo-code and
  symbol-level dumps.
- Snippets from forums, blogs, paste sites, AI output or other projects that appear to come from
  any of the above.
- Microsoft assets: icons, themes, wallpapers, sounds, cursors, fonts and logos (section 5).
- Proprietary binaries or assets committed to the repository (test apps are fetched by URL and
  hash, per the M1 compat spec).

Merely *reading* MSDN is not taint. *Studying source or disassembly* is (section 3.3).

## 3. Clean-room process

### 3.1 Roles and separation

| Role | Who | May | May not |
|---|---|---|---|
| **Implementation ("clean") team** | All WCOS implementers and reviewers of code | Implement from allowed sources (2.1) and from gatekeeper-approved specs | See Microsoft source, disassembly or decompilation of the area they work on; contact the analysis team directly about the subject; read analysis notes, drafts or raw logs |
| **Analysis ("dirty") team** | Separate people, approved by the project lead and Legal for each case | Observe Windows behaviour; where lawful and approved, examine internals with debuggers or disassemblers; write *functional specifications* describing what the system does, in plain language, tables and diagrams | Write, review or discuss WCOS implementation code in that area; include code, pseudo-code, register-level or symbol-level structure, or copied text |
| **Gatekeeper** | A Legal/Clean-room reviewer who is not an analyst or implementer for the case | Review every analysis-team spec and every returned question; release approved specs; keep the audit log | Approve their own work |
| **Auditor** | Legal or an outside auditor | Inspect the audit trail, access logs and provenance records | — |

Rules of separation:

- A person is on **at most one** of the analysis and implementation teams for a given area.
- Analysts and implementers use **separate repositories and chat channels**. Implementers have no
  read access to the analysis repository.
- Analysts do not attend implementation design reviews for their area, and vice versa.
- Once a person has been an analyst for an area, they may not move to implementation in that
  area (section 3.3).

### 3.2 When analysis by a separate team is allowed

Clean-room analysis by a separate team is **an exception, not the default**. It needs written
approval per case from the project lead and Legal, recorded in the audit log, and only when:
- the behaviour cannot be established from public documentation or black-box testing, and
- it is needed for interoperability, and
- counsel has confirmed that the planned method is lawful in the relevant jurisdictions.

Implementers themselves never disassemble or decompile Microsoft binaries.

### 3.3 Taint rules

A person is **tainted for an area** if, for that area, they have:
- seen, read or worked with Microsoft source code (leaked, Shared Source, WRK, NDA or employer
  source), or
- disassembled, decompiled or stepped through Microsoft binaries to learn their internals, or
- been on the analysis team, or read analysis material that was not released by the gatekeeper.

Consequences:
1. A tainted person **may not implement or review code** in that area (Compat, Kernel or Drivers,
   depending on the exposure). They may work in unrelated areas (for example Shell, Installer,
   docs) after Legal review.
2. Taint is about exposure, not intent. Accidental exposure counts.
3. Anyone who becomes tainted must **self-report promptly** to the gatekeeper, stop work in the
   affected area, and record it (section 11).
4. Every contributor files a **declaration of taint** before contributing (section 7.3).

### 3.4 Specification flow

1. Implementation team files a **request** (question, area, why public docs and black-box tests are
   insufficient). Recorded with an ID, e.g. `CR-2026-0007`.
2. Project lead and Legal approve or reject (3.2).
3. Analysis team writes a **functional specification**: observable behaviour, inputs, outputs,
   error conditions, edge cases. It contains no code or pseudo-code.
4. **Gatekeeper review**: checks for copied expression, implementation detail and scope. May send
   it back. Releases only the approved version.
5. The approved spec is placed in a read-only location visible to implementers, with its ID,
   version and approval record.
6. Implementers write code from the approved spec and allowed sources, citing the spec ID in the
   commit or PR provenance field.
7. Questions about a released spec go **through the gatekeeper** in writing. Answers are logged.

### 3.5 Audit trail

Kept in a separate, access-logged, append-only location (e.g. a private audit repository or
document store), retained for the life of the project plus the period counsel advises:

| Record | Contents |
|---|---|
| Contributor declarations | Signed clean-room declaration, taint declaration, DCO acceptance (section 7) |
| Team assignments | Who is on which team per area, dates, approvals |
| Case approvals | Request, approval or rejection, counsel advice reference |
| Specifications | Every draft and released version, reviewer comments, release record |
| Black-box tests | Test source, Windows version, inputs, recorded outputs, date, operator |
| Q&A | Questions and answers passed through the gatekeeper |
| Access logs | Who accessed analysis material and when |
| Provenance | PR provenance fields and cited sources (section 7.4) |
| Incidents | Incident reports and outcomes (section 11) |

## 4. Code rules

1. **No Microsoft source** in any form (2.2).
2. **No decompiled or disassembled snippets**, including in comments, docs, issues or chat.
3. **No leaked code.** Do not search for, download or keep leaked source.
4. **Original implementation.** Write code yourself from allowed sources. Do not translate
   decompiled code, and do not reproduce distinctive internal structure that only source or
   disassembly would reveal.
5. **Wine code only under its LGPL terms.** Wine is LGPL-2.1-or-later. Use it as a fork or
   library, keep its copyright and license notices, mark modified files, provide source for our
   modifications, and keep it replaceable (shared libraries / PE modules, dynamic linking). Details:
   [compat/WINE_INTEGRATION.md](compat/WINE_INTEGRATION.md) section 2.
6. **Other third-party code** only under licenses compatible with the component it goes into
   (section 10), with notices kept and a record in the SBOM. Accepted licences, Coordinator-OK
   exceptions and vendored crates are recorded in [LICENSE_ALLOWLIST.md](LICENSE_ALLOWLIST.md).
7. **Cite sources** for non-obvious Windows behaviour: doc URL, spec ID or black-box test ID, in
   the commit message, code comment or PR provenance field.
8. **AI-assisted code** must follow the same rules. Contributors are responsible for what they
   submit, including that it is not copied from non-compatible or tainted sources, and they
   disclose substantial AI assistance in the provenance field.
9. **Upstream code** from Wine and Linux brings its own expectations; follow them when sending
   changes upstream (Wine also refuses contributions from people who have seen Windows source).

## 5. UI and asset rules

| Asset | Rule |
|---|---|
| Icons | Original artwork, or from open-licensed sets whose license permits redistribution (record license and source) |
| Themes / visual style | Original. Borrow conventions (taskbar at the bottom, window controls at the top right), not Microsoft's specific artwork or pixel layout |
| Wallpapers | Original or openly licensed, with source and license recorded |
| Sounds / startup chimes | Original compositions or openly licensed recordings |
| Fonts | Openly licensed fonts, e.g. **SIL OFL 1.1** (Inter, Noto and similar), with license files shipped. **No Microsoft fonts**, including Segoe UI, Segoe UI Symbol, Segoe MDL2/Fluent icons and **Marlett** (the symbol font Windows uses for window controls). Draw window-control glyphs ourselves or use an OFL icon font |
| Cursors | Original or openly licensed cursor themes; no Microsoft cursors |
| Text / wording | Familiar labels are fine (Start, Explorer, Task Manager names as common words are a product decision subject to trademark review), but do not copy Microsoft's dialog or installer text |

**Familiar, not a pixel-perfect copy.** Familiar layout, conventions, shortcuts and interaction
patterns help Windows users feel at home, and that is a project goal ([shell/M1_SPEC.md](../shell/M1_SPEC.md)
section 1). Copying the visual expression exactly is not. Designers should make deliberate,
documented differences in artwork, iconography and styling, and Legal reviews every visual
baseline before a public release.

Each asset gets a row in an **asset register** (`legal/ASSET_REGISTER.md`, to be created):
file, author, source, license, date.

## 6. Trademark and branding rules

1. **"Windows" is not part of our product name**, logo, domain, package names or slogans.
2. **No Microsoft logos**, the Windows flag-like logo, its four-pane window motif, or designs
   confusingly similar to them.
3. **No confusingly similar names** (for example names built on "Win", "Windows", "Micro-" or
   misspellings such as "Windoz").
4. **Nominative fair use is allowed**: factual compatibility statements such as "runs Windows
   applications" or "compatible with Windows software", in plain text, without Microsoft logos.
5. **Disclaimer** on the website, README and about screen of releases, e.g.:
   > "[Product name] is an independent open-source project and is not affiliated with, endorsed
   > by, or sponsored by Microsoft Corporation. Windows is a trademark of Microsoft Corporation."
   Counsel should approve the final wording.
6. **Trademark search before naming.** Before choosing a name:
   1. shortlist names;
   2. search trademark registers (e.g. USPTO, EUIPO, CIPO for Canada, WIPO Global Brand
      Database), domains, app stores and open-source project names;
   3. have counsel run a clearance search;
   4. record the result; only then adopt the name.

   "WCOS" is a working name only and has not been cleared.
7. Forks and redistributors follow the trademark policy in [OPEN_SOURCE.md](OPEN_SOURCE.md)
   section 4 (unmodified builds may use the name; forks must rename).

## 7. Contribution requirements

### 7.1 DCO sign-off
Every commit carries `Signed-off-by: Name <email>` (`git commit -s`), certifying the
[Developer Certificate of Origin 1.1](https://developercertificate.org/). There is no CLA
([OPEN_SOURCE.md](OPEN_SOURCE.md) section 3, pending tjt5560's approval).

### 7.2 Originality certification
With each PR, the contributor certifies:
> "I certify that this contribution is my original work, or is taken from sources whose license
> permits it and which I have identified, and that it was not derived from Microsoft source code,
> leaked code, or decompiled or disassembled Microsoft binaries."

### 7.3 Declaration of taint
Before their first contribution, and again if their status changes, each contributor signs:
> "I declare that I [have / have not] had access to Microsoft source code (including leaked
> source, Shared Source or the Windows Research Kernel), and that I [have / have not]
> disassembled or decompiled Microsoft binaries. If yes, I have described the area and date."

Declarations are stored in the audit trail (3.5), not in public commits.

### 7.4 Provenance field
Every PR fills in the provenance section of the [PR template](../.github/pull_request_template.md):
- sources used (doc URLs, spec IDs, black-box test IDs);
- third-party code or assets included, with license and origin;
- whether AI assistance was used substantially;
- confirmation of DCO sign-off, originality certification and current taint declaration.

PRs without provenance are not reviewed.

## 8. Precedents and practices (summary, not legal advice)

Outcomes depend on jurisdiction and facts, and later cases can change the picture. Counsel must
assess how any of these apply to WCOS.

| Precedent | Year | What happened (brief) | Takeaway for WCOS |
|---|---|---|---|
| *Apple Computer, Inc. v. Microsoft Corp.* (9th Cir.) | 1994 | Apple sued over GUI elements in Windows. The court treated most elements as unprotectable ideas, licensed, or protected only thinly against virtually identical copying. | Ideas, layouts and conventions are generally not protected the way specific expression is; still, do not copy expression closely. |
| *Google LLC v. Oracle America, Inc.* (U.S. Supreme Court) | 2021 | Google's reimplementation of Java SE API declarations in Android was held to be fair use. | Reimplementing an API can be defensible, but it is fact-specific; it does not license copying implementation code. |
| *Lotus Development Corp. v. Borland International, Inc.* (1st Cir.) | 1995 | Borland's copying of Lotus 1-2-3's menu command hierarchy was held not to be copyrightable, as a method of operation. | Menu hierarchies and command structures can be treated as methods of operation; the U.S. Supreme Court split 4-4 in 1996, leaving the 1st Circuit ruling in place there. |
| *Sega Enterprises Ltd. v. Accolade, Inc.* (9th Cir.) | 1992 | Accolade's disassembly of Sega code to make compatible games was held to be fair use where it was the only way to get at unprotected ideas. | Reverse engineering for interoperability can be lawful in some circumstances; in WCOS it is reserved for an approved, separate analysis team. |
| *Sony Computer Entertainment, Inc. v. Connectix Corp.* (9th Cir.) | 2000 | Connectix's reverse engineering of the PlayStation BIOS to build an emulator was held to be fair use. | Same idea applied to making a compatible platform; again, only in a controlled clean-room process. |
| Phoenix Technologies IBM PC BIOS clean room | 1984 | Phoenix produced a compatible PC BIOS by having one group write a functional specification and a separate group implement it. | The classic clean-room model: separate analysis and implementation, specs as the only bridge. |
| Wine project | ongoing | Wine reimplements the Win32 API from public documentation and testing; its FAQ and contribution rules say people who have seen Windows source code should not contribute. | Keep contributors who have seen Windows source away from compatibility code, and prefer docs and black-box tests. |
| ReactOS project | 2006 audit | After questions were raised about possible use of disassembly in development, ReactOS stopped development temporarily in 2006 and audited its source code. | Even the suspicion of disassembly-derived code can halt a project; keep the audit trail strong from day one. |

## 9. Contributor checklist

Before your first contribution:
- [ ] Read this document and [CONTRIBUTING.md](../CONTRIBUTING.md).
- [ ] Sign the clean-room declaration and the **declaration of taint** (7.3).
- [ ] Agree to the DCO.

For every change:
- [ ] Used only allowed sources (2.1); cited them.
- [ ] No Microsoft source, leaked code, or decompiled/disassembled snippets anywhere in the change.
- [ ] Any Wine or third-party code keeps its license and notices.
- [ ] Any UI asset is original or openly licensed, recorded in the asset register; no Microsoft
      assets, Segoe or Marlett.
- [ ] No "Windows" or Microsoft branding in names, logos or artwork.
- [ ] New files have an SPDX header for their component license.
- [ ] Commits signed off (`git commit -s`).
- [ ] PR provenance section filled in, originality certification ticked.
- [ ] Tests run (`make test`, `make smoke`); evidence pasted in the PR.

## 10. Licensing recommendations for the open-source release

Consistent with [OPEN_SOURCE.md](OPEN_SOURCE.md) section 2, pending tjt5560's approval:

| Component | Recommended license | Reason |
|---|---|---|
| Kernel patches and drivers | GPL-2.0-only | Required by Linux |
| Compat layer (Wine fork, `compat/` including `peloader`) | **LGPL-2.1-or-later** | Same as Wine, so code can move both ways |
| Shell, compositor, installer, settings, tools | MPL-2.0 (alternative: LGPL-2.1+) | File-level copyleft, compatible with (L)GPL through its secondary-license clause |
| Build/test scripts, CI, tooling | MIT | Maximum reuse |
| Documentation and specs | CC-BY-4.0 | Standard for docs |
| Artwork | CC-BY-SA-4.0 | Keeps derivatives open |

Release checklist for licensing:
- SPDX header in every file; `LICENSES/` folder with license texts (REUSE); `reuse lint` in CI.
- Ship Wine's license and notices; provide complete corresponding source for LGPL/GPL parts,
  including our modifications, from the same place as binaries.
- Keep LGPL libraries replaceable by users (dynamic linking, no lockdown that prevents running a
  rebuilt library; Secure Boot must allow user-enrolled keys, see `security/M1_SPEC.md`).
- SBOM for every release image, including fonts and assets with their licenses.
- DCO sign-offs present on all commits.

## 11. Enforcement and incidents

### 11.1 Enforcement
- Reviewers check provenance and source citations on every PR; PRs missing them are returned.
- Clean-room-sensitive areas (compat/, kernel/, drivers/, assets, branding) need two approvals.
- Legal spot-audits 5% of PRs in sensitive areas each month and reviews visual baselines before
  public releases.
- Repeated or deliberate violations lead to removal of the contribution and, at the project
  lead's decision, loss of contribution rights.

### 11.2 If tainted code or assets are suspected or found
1. **Report** privately to the gatekeeper / Legal (never in a public issue, PR or chat) as soon as
   it is noticed.
2. **Contain:** stop merges in the affected area; mark the affected files, commits and releases.
3. **Investigate:** Legal traces the history (authors, sources, PRs, audit records) and decides
   whether the material is tainted. Keep evidence; do not delete history.
4. **Quarantine:** remove the affected code from active branches and, if already released, from
   distribution where feasible, with counsel's advice.
5. **Rewrite:** a different, untainted implementer rewrites the affected code from allowed
   sources or a gatekeeper-approved spec. The original author does not review the rewrite.
6. **Record:** write an incident report (what, when, who, impact, fix) in the audit trail.
7. **Prevent:** fix the process gap (missing declaration, review miss, tool output) and update
   these guidelines if needed.
8. **Disclose** to affected downstream users if counsel advises it.

## 12. Change control

Changes to this document need approval from the Legal/Clean-room lead and the project lead, and
counsel review for substantive changes. Dependent documents (LEGAL_CLEANROOM.md, CONTRIBUTING.md,
the PR template) must be updated in the same change.

## 13. Security suite (added Dec 14, 2026)

The built-in security suite ([security/M1_SPEC.md](../security/M1_SPEC.md),
[architecture](security/SECURITY_SUITE_ARCHITECTURE.md)) is held to every rule above, plus:

1. **No vendor security-product material.** No code, signatures, rule sets, heuristics,
   proprietary detection-name lists, databases, assets, icons, sounds, screenshots or UI layouts
   from Microsoft Defender, Bitdefender or any other security vendor, whether copied directly or
   extracted from their products or update packages.
2. **No reverse engineering of vendor engines or clients.** Do not disassemble, decompile, debug
   or unpack them to learn how they detect or present things. Public documentation, published
   research papers and our own experiments are the allowed sources. Any exception follows the
   separate analysis-team process in section 3.
3. **Interoperability through public documentation only.** Compatibility interfaces that Windows
   apps call, such as the AMSI scan API, are implemented from Microsoft's public API
   documentation. Implementing a documented interface is interoperability; it does not permit
   using Microsoft implementation code.
4. **Familiar, not copied, UI.** Generic security concepts (protection status, quick/full scan,
   quarantine list, firewall on/off, update status) may be used. Icons, illustrations, colours,
   wording and layout of the Security Center are original. Do not use vendor product names
   ("Defender", "Bitdefender", etc.) in product names, UI labels or marketing except factual
   comparisons, subject to trademark review (section 6).
5. **Third-party engines, rules and signature feeds only under their licences.** Record each
   engine, rule set and feed with its source and licence in the SBOM. Current findings: the YARA
   engine is BSD-3-Clause; the ClamAV engine is GPL-2.0; the official ClamAV signature databases
   ship a GPL v2 `COPYING` file (verified by unpacking them). Community YARA rule sets and
   malware-sample sources have varying terms and must be checked one by one. See
   [security/M1_SPEC.md](../security/M1_SPEC.md) section 6.
6. **Our own rules and signatures** are written by the project from samples we are licensed to
   analyse, or taken from sources that permit redistribution, with provenance recorded.
7. **Malware samples** are handled only under the Testing lab isolation policy, never committed
   to git, and never redistributed. The harmless EICAR test file is generated at test time and
   not stored in the repository.
8. **Telemetry** follows the opt-in design in the architecture document; privacy review before
   any collection.
9. **Contributions** to `security/` follow section 7 (DCO, originality certification, taint
   declaration, provenance), and state the licence of any rules or signatures they add.

## Appendix A. Contributor declaration and certification (template)

```text
WCOS contributor declaration

Name:
Email / handle:
Date:

1. Clean-room: I have read and will follow the WCOS Clean-Room and IP Guidelines.
2. Taint: I have / have not had access to Microsoft source code (leaked, Shared Source, WRK,
   other). I have / have not disassembled or decompiled Microsoft binaries.
   If yes, area and approximate date:
3. DCO: I agree to certify my contributions under the Developer Certificate of Origin 1.1.
4. Originality: I certify that my contributions will be my original work or from sources whose
   license permits it and which I identify, and not derived from Microsoft source, leaked code,
   or decompiled or disassembled Microsoft binaries.

Signature:
```
