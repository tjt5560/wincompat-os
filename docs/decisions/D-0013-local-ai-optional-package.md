# D-0013: Local AI memory ships as an optional package
<!-- SPDX-License-Identifier: MPL-2.0 -->

- id: D-0013
- date: 2026-12-15
- owner: tjt5560
- status: accepted

## Decision
Any local AI integration is **not part of the base install**. It ships as a separate, optional package, can be installed only after the user reads and acknowledges a plain-language trust notice (what it stores, where, who can read it), and once installed is still **off by default** until the user turns it on. This sets how it ships, not when: it is built after the undo and per-app activity log features.

## Why
Keeps the base OS as light as possible for anyone who opts out.

## Links
- [PRODUCT_DIRECTION.md](../PRODUCT_DIRECTION.md), section "Decision (2026-12-15): local AI memory is an optional package"; commit c89745f
