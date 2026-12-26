# D-0033: Verifier CLI exit codes 0/1/2
<!-- SPDX-License-Identifier: MPL-2.0 -->

- id: D-0033
- date: 2026-12-15
- owner: Coordinator
- status: accepted

## Decision
The wcos-verify CLI uses exit codes **0 (verified), 1 (rejected), 2 (usage or internal error)**.

## Why
Lets the broker tell a rejected bundle apart from a tool or usage failure. The Python tools exit 2 on every failure.

## Links
- [security/rust-verifier/DESIGN.md](../../security/rust-verifier/DESIGN.md) sections 5 and 9 (Q5)
- [contracts/verifier-cli.md](../contracts/verifier-cli.md)
