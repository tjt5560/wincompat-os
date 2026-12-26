# D-0035: Testing owns .gitleaks.toml
<!-- SPDX-License-Identifier: MPL-2.0 -->

- id: D-0035
- date: 2026-12-15
- owner: Coordinator
- status: accepted

## Decision
**Testing owns .gitleaks.toml**, the secret-scanner configuration used by the privacy lint.

## Why
Testing maintains the privacy and CI checks; changes to allow-lists are reviewed there.

## Links
- commits dc5e26e, 7ad7180
