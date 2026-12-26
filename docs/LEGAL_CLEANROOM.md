<!-- SPDX-License-Identifier: MPL-2.0 -->
# Legal and clean-room process (summary)

> **The canonical, authoritative document is
> [CLEAN_ROOM_AND_IP_GUIDELINES.md](CLEAN_ROOM_AND_IP_GUIDELINES.md).** This page is a short
> summary for quick reference. If the two differ, the canonical document wins.

Applies to every contributor, employee, contractor and AI assistant, from day one. Questions go
to the Legal/Clean-room team before work starts, not after. This is a process document, not legal
advice; counsel must review it before the first external contribution.

## 1. Hard rules

1. **No Microsoft source code, ever.** This includes leaked source (e.g. historical Windows source
   leaks), source shared under NDA or "shared source"/academic programs, decompiled code, and code
   copied from projects known to contain such material. Anyone who has seen Microsoft source (leaked, Shared Source, WRK or other) **or has disassembled
   or decompiled Microsoft binaries** is tainted for that area and may not implement or review code
   there (canonical doc, section 3.3). They may work in other areas after Legal review.
2. **No disassembly or decompilation by implementers.** Implementers must not disassemble,
   decompile, or step through Microsoft binaries (DLLs, drivers, kernel) to learn how they work.
   A separate analysis team may do so only with per-case approval (canonical doc, section 3.2).
3. **Documented sources only.** Implementation may be based on:
   - public Microsoft documentation (Microsoft Learn/MSDN, published specifications such as the
     PE/COFF format, [MS-*] open specifications under the Open Specifications Promise);
   - public standards (ECMA-335, UEFI, ACPI, USB, PCI, etc.);
   - published books and articles describing *behaviour*;
   - black-box testing: writing our own test programs, running them on licensed Windows, and
     recording observable behaviour (this is how Wine's conformance tests work);
   - existing open-source code under compatible licenses, keeping its license (Wine, Linux, Mesa…).
4. **Trace every non-obvious behaviour to a source.** Commit messages or code comments cite the
   doc URL or the black-box test that established it.
5. **Trade dress:** no Microsoft logos, icons, fonts (Segoe etc.), sounds, wallpapers or product
   names in the UI or marketing. "Runs Windows applications" is a factual compatibility statement
   and is allowed; "Windows" in our product name is not.
6. **Third-party binaries in tests:** only redistributable apps, or download-at-test-time with hash
   pinning; never commit proprietary binaries. Our own fixtures (built from our source) are fine.

## 2. Two-team (clean-room) procedure for black-box investigations

When behaviour can only be learned by deeper investigation of Windows binaries (rare; needs Legal
approval per case):

| Role | May | May not |
|---|---|---|
| **Analysis ("dirty") team** (separate people, approved per case by the project lead and Legal) | observe the binary (including debugger/disassembly where lawful in their jurisdiction) and write a *functional specification* in plain language | write or review WCOS code in that area; include code, pseudo-code or symbol-level structure in the spec |
| **Gatekeeper** (Legal/Clean-room reviewer, not an analyst or implementer for the case) | review every spec for copied expression before release | — |
| **Implementation ("clean") team** | implement from the reviewed spec + public docs | read investigation notes other than the released spec; talk to investigators about the topic |

Analysis material lives in a separate repository with access logs; the audit trail is described in
canonical doc section 3.5. Every contributor files a declaration of taint, and every PR carries a
provenance field (canonical doc section 7).

## 3. Process

- **Onboarding:** every contributor signs the clean-room declaration (no exposure to leaked source,
  agrees to rules above) and the DCO (see [CONTRIBUTING.md](../CONTRIBUTING.md)).
- **Review:** PRs touching compat/kernel/drivers need a reviewer check "sources cited"; Legal
  spot-audits 5% of such PRs monthly.
- **Incident:** report privately, contain, investigate, quarantine, rewrite by a different
  untainted engineer, record, fix the process gap (canonical doc, section 11.2).
- **Upstreams:** Wine and Linux have their own clean-room and DCO/sign-off expectations; follow
  them when contributing upstream (Wine also refuses contributions from people who saw Windows
  source).

## 4. M0 compliance record

- `compat/peloader` was written from the public PE Format specification and the public Win32 API
  docs for the 14 shimmed functions; no Microsoft binaries were disassembled. Test fixtures are
  compiled from our own C source with mingw-w64 (whose import libraries are its own clean
  implementation).
- The shell mockup uses original CSS shapes and system fonts; no Microsoft assets.
