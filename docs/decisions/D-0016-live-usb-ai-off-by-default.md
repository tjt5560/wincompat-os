# D-0016: Live USB trial: the AI model is off by default
<!-- SPDX-License-Identifier: MPL-2.0 -->

- id: D-0016
- date: 2026-12-15
- owner: tjt5560
- status: accepted

## Decision
The live USB supports a local AI add-on trial, and the **AI model is off by default when the live USB boots**. The user turns it on explicitly after the trust notice.

## Why
Owner decision: trying the OS from a USB stick must not start an AI model the user did not ask for.

## Links
- [ROADMAP.md](../ROADMAP.md), section "Later": optional local AI add-on
