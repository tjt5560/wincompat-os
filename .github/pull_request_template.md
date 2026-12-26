<!-- SPDX-License-Identifier: MPL-2.0 -->
<!--
WCOS pull request. Rules: docs/CLEAN_ROOM_AND_IP_GUIDELINES.md (canonical clean-room and IP
guidelines) and CONTRIBUTING.md. PRs without provenance are not reviewed.
-->

## What and why


## Areas touched
- [ ] compat/  - [ ] kernel/  - [ ] drivers/  - [ ] graphics/  - [ ] shell/  - [ ] testing/
- [ ] security/  - [ ] installer/  - [ ] docs/  - [ ] assets / UI  - [ ] branding / naming

## Test evidence
<!-- Paste the summary line of `make test` / `make smoke` / `make smoke-all`. -->
```
```
- [ ] `make test` passes
- [ ] `make smoke` passes (and `make smoke-all` if kernel/boot changed)
- [ ] New or changed behaviour has a test (regression test for bug fixes)

## Provenance
**Sources used** (public docs with URL, spec IDs such as PE/COFF or [MS-*], black-box test IDs,
gatekeeper-approved clean-room spec IDs):
-

**Third-party code or assets included** (name, origin/URL, license, files):
- [ ] None
- Third-party items:

**AI assistance**
- [ ] No substantial AI assistance
- [ ] Substantial AI assistance used (describe briefly):

## Certifications
- [ ] Every commit is signed off (`Signed-off-by:`) under the Developer Certificate of Origin 1.1.
- [ ] **Originality:** I certify that this contribution is my original work, or is taken from
      sources whose license permits it and which I have identified above, and that it was not
      derived from Microsoft source code, leaked code, or decompiled or disassembled Microsoft
      binaries.
- [ ] **Taint:** my declaration of taint is on file and current, and I am not tainted for any area
      this PR changes.
- [ ] No Microsoft assets (icons, themes, wallpapers, sounds, cursors, fonts such as Segoe or
      Marlett) and no "Windows" or Microsoft branding in names or artwork.

## Reviewer checks (maintainers)
- [ ] Provenance complete and sources cited for non-obvious Windows behaviour
- [ ] Licenses and notices kept for any third-party code
- [ ] Second approval obtained if this touches a clean-room-sensitive area
