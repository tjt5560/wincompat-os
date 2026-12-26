# D-0017: AI add-on format: systemd system extension
<!-- SPDX-License-Identifier: MPL-2.0 -->

- id: D-0017
- date: 2026-12-15
- owner: Coordinator
- status: accepted

## Decision
The optional local AI add-on is packaged as a **systemd system extension (sysext)**. LGPL is OK for it because it is a separate component, not linked into WCOS code.

## Why
Keeps the add-on separate from the base system and removable. Coordinator ruling 1 of 10 on the optional local AI add-on, 2026-12-15.

## Links
- [ROADMAP.md](../ROADMAP.md), sections "Later" and "Still being decided"
- [research/LOCAL_MODELS.md](../research/LOCAL_MODELS.md)
