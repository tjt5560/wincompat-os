# D-0003: Scanning engine: YARA plus SHA-256 signatures
<!-- SPDX-License-Identifier: MPL-2.0 -->

- id: D-0003
- date: 2026-12-14
- owner: tjt5560
- status: accepted

## Decision
**YARA** for custom rules plus a **lightweight signature approach based on SHA-256** hashes. Full **ClamAV** integration is deferred and kept as a future option.

## Why
Matches the prototype, keeps a permissive engine licence (YARA is BSD-3-Clause), and avoids the GPL-2.0 and large-database costs of ClamAV for now.

## Links
- [ADR-0006](../adr/0006-owner-decisions-2026-12-14.md), commit a2427f6
- [ROADMAP.md](../ROADMAP.md), section "Decisions (2026-12-14)"
