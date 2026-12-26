# D-0034: CI host is GitHub Actions on the public mirror
<!-- SPDX-License-Identifier: MPL-2.0 -->

- id: D-0034
- date: 2026-12-15
- owner: Coordinator
- status: accepted

## Decision
CI is **GitHub Actions on the public GitHub mirror**, run by the nightly public sync. The private repo stays local with no remote.

## Why
Resolves the open git remote / CI host blocker; public repos get GitHub Actions for free.

## Links
- [NEXT_ACTIONS.md](../NEXT_ACTIONS.md), blockers table
- commits 42b857c, ffb0fc2, 3247558
