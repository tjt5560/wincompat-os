# D-0031: Rust vendoring and corpus size
<!-- SPDX-License-Identifier: MPL-2.0 -->

- id: D-0031
- date: 2026-12-15
- owner: Coordinator
- status: accepted

## Decision
Vendoring Rust dependencies is OK. **Each new vendored crate needs a ruling**, and every vendored crate gets a row in the licence allow-list. **Corpora over 1 MB stay out of git.**

## Why
Keeps dependencies and licences reviewable and the repository small.

## Links
- [LICENSE_ALLOWLIST.md](../LICENSE_ALLOWLIST.md) section 2
- commit 8c37668
