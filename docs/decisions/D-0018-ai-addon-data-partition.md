# D-0018: AI add-on data partition
<!-- SPDX-License-Identifier: MPL-2.0 -->

- id: D-0018
- date: 2026-12-15
- owner: Coordinator
- status: accepted

## Decision
AI add-on data goes on a **shared data partition outside the A/B slots**, so it survives slot switches and rollbacks. **Pending Kernel** review of the layout.

## Why
Data must not be lost or duplicated when the system switches slots. Coordinator ruling 2 of 10 on the optional local AI add-on, 2026-12-15.

## Notes
The data partition location is still listed as open in the roadmap.

## Links
- [ROADMAP.md](../ROADMAP.md), sections "Later" and "Still being decided"
- [research/LOCAL_MODELS.md](../research/LOCAL_MODELS.md)
