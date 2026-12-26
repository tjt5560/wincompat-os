# D-0032: Verifier returns verdicts; broker keeps the A/B store; Python stays the reference
<!-- SPDX-License-Identifier: MPL-2.0 -->

- id: D-0032
- date: 2026-12-15
- owner: Coordinator
- status: accepted

## Decision
The verifier **only returns verdicts** and never installs anything; the **broker keeps the A/B store**. **Python stays the reference** implementation.

## Why
Keeps the privileged update state in one place and gives the Rust verifier a reference to be checked against.

## Links
- [security/rust-verifier/DESIGN.md](../../security/rust-verifier/DESIGN.md) sections 1 and 9 (Q4)
- commit 8c37668
