# D-0001: Scanner fail mode is closed
<!-- SPDX-License-Identifier: MPL-2.0 -->

- id: D-0001
- date: 2026-12-14
- owner: tjt5560
- status: accepted

## Decision
**Closed**: if a scan fails or cannot finish, the file is blocked, not allowed. Applies to M1 and beyond, including real-time scanning later.

## Why
A file the scanner could not check must not be treated as clean.

## Links
- [ADR-0006](../adr/0006-owner-decisions-2026-12-14.md), commit a2427f6
- [ROADMAP.md](../ROADMAP.md), section "Decisions (2026-12-14)"
