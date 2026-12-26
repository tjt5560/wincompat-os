# D-0004: Firewall defaults: deny inbound, allow outbound
<!-- SPDX-License-Identifier: MPL-2.0 -->

- id: D-0004
- date: 2026-12-14
- owner: tjt5560
- status: accepted

## Decision
**Deny inbound by default, allow outbound.** A simple per-app prompt or rule UI comes later. The firewall stays **quiet when healthy**.

## Why
Blocks unasked-for connections from outside without breaking apps that need the network.

## Links
- [ADR-0006](../adr/0006-owner-decisions-2026-12-14.md), commit a2427f6
- [ROADMAP.md](../ROADMAP.md), section "Decisions (2026-12-14)"
