# D-0030: Rust approved; first crate is wcos-verify
<!-- SPDX-License-Identifier: MPL-2.0 -->

- id: D-0030
- date: 2026-12-15
- owner: tjt5560
- status: accepted

## Decision
Rust is approved for WCOS components. The **first Rust component is wcos-verify**, Security's signed definitions-bundle verifier, built after Testing's Rust gates were in place.

## Why
In line with ADR-0004's rule for new parsers and services.

## Links
- [security/rust-verifier/DESIGN.md](../../security/rust-verifier/DESIGN.md)
- commits a0bf8fd (design), c4a3e1a (gates), 8c37668 (crate)
