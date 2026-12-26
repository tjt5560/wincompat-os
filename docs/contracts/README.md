<!-- SPDX-License-Identifier: MPL-2.0 -->
# Interface contracts

A contract is the written agreement at a **boundary between teams**: a command line, a file
format, an IPC message or a shared file layout. Contracts are **versioned**, so a change at a
boundary is visible to everyone who depends on it.

## What each contract records

| Field | Meaning |
|---|---|
| version | `MAJOR.MINOR`. A breaking change raises MAJOR; an additive, compatible change raises MINOR. |
| owner | The team that provides the interface and proposes changes to it. |
| consumers | The teams or components that rely on it. |
| status | draft, active or superseded |
| test | A test that checks the contract, normally under `testing/contracts/`. |

A change to a contract is cross-team work: it needs a design note and one objection round
([docs/design-notes/](../design-notes/)) before the change lands, and the consumers are told in the
WCOS Build Room. Contract tests live in Testing's area and are reviewed by Testing.

## Index

| Contract | Version | Owner | Consumers | Status | Test |
|---|---|---|---|---|---|
| [verifier-cli](verifier-cli.md) | 1.0 | Security | Security (broker), Testing | active | `testing/contracts/test_verifier_cli_contract.py` |
| [security-broker](security-broker.md) | 1.2 | Security | Compat (launcher), Kernel (image), Testing | active | `testing/contracts/test_security_broker_contract.py` |
