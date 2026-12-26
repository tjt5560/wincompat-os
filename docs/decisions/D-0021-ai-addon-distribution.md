# D-0021: AI add-on distribution
<!-- SPDX-License-Identifier: MPL-2.0 -->

- id: D-0021
- date: 2026-12-15
- owner: Coordinator
- status: accepted

## Decision
Add-ons **stay off the main ISO**. They download online, and offline installs use a **separate add-on image**. The trial stick may carry that image as an **extra partition**.

## Why
Keeps the main ISO small for everyone who opts out. Coordinator ruling 5 of 10 on the optional local AI add-on, 2026-12-15.

## Notes
How add-on files get onto a trial stick is still listed as open in the roadmap.

## Links
- [ROADMAP.md](../ROADMAP.md), sections "Later" and "Still being decided"
- [research/LOCAL_MODELS.md](../research/LOCAL_MODELS.md)
