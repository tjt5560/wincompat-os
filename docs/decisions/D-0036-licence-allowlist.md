# D-0036: Licence allow-list for third-party code
<!-- SPDX-License-Identifier: MPL-2.0 -->

- id: D-0036
- date: 2026-12-15
- owner: Coordinator
- status: accepted

## Decision
**Allowed:** MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, Zlib, Unicode-3.0, MPL-2.0, NCSA. **Needs a Coordinator OK:** LGPL, CC0, and anything unusual. **Denied:** GPL or AGPL in statically linked userspace code, SSPL, and anything with no licence or an unknown one. Existing approved LGPL exceptions (Wine, the 7-Zip test corpus) are listed in section 3 of the allow-list.

## Why
Starting policy set by the Coordinator; the clean-room and IP guidelines win if the two differ.

## Links
- [LICENSE_ALLOWLIST.md](../LICENSE_ALLOWLIST.md) sections 1 and 3
- commits 8b62a3c, 569d2a2
