# D-0014: The installer recommends optional packages
<!-- SPDX-License-Identifier: MPL-2.0 -->

- id: D-0014
- date: 2026-12-15
- owner: tjt5560
- status: accepted

## Decision
The installer offers a short **"Recommended for this PC"** step with optional packages. The base OS stays minimal; everything there is optional and can be added or removed later from Settings. Recommendations come from a local hardware and use check, with nothing sent off the PC. Each package shows its size, what it does and why it is recommended. AI packages are **never pre-selected**, each still needs its trust notice acknowledged and stays off until turned on, and a local model is offered only when the hardware check says it will run well.

## Why
Lets users add useful extras without forcing anything on them.

## Links
- [PRODUCT_DIRECTION.md](../PRODUCT_DIRECTION.md), section "Decision (2026-12-15): the installer recommends optional packages"; commit 5c9a91e
