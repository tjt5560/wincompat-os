# Contract: wcos-verify command line
<!-- SPDX-License-Identifier: MPL-2.0 -->

| | |
|---|---|
| version | 1.0 |
| owner | Security |
| consumers | Security (the broker, once it calls the CLI), Testing (parity and smoke checks) |
| status | active |
| test | `testing/contracts/test_verifier_cli_contract.py` |
| source | [security/rust-verifier/DESIGN.md](../../security/rust-verifier/DESIGN.md) section 5, [src/main.rs](../../security/rust-verifier/src/main.rs), [tests/cli.rs](../../security/rust-verifier/tests/cli.rs) |

Decisions behind it: [D-0032](../decisions/D-0032-verifier-verdicts-broker-store.md) (the verifier
returns verdicts, the broker keeps the A/B store, Python stays the reference) and
[D-0033](../decisions/D-0033-verifier-exit-codes.md) (exit codes 0/1/2).

## Invocation

```text
wcos-verify defs --source DIR [--keys DIR] [--highest-sequence N] [--last-time T] [--now T]
wcos-verify --version
```

- `--keys` defaults to the read-only `/usr/lib/wcos/security/keys`.
- Giving any of `--highest-sequence`, `--last-time` or `--now` turns on the apply-time policy;
  the missing ones default to 0, 0 and the system clock. T is Unix seconds or
  `YYYY-MM-DDTHH:MM:SSZ`.

## Exit codes and output

| Exit | Meaning | stdout | stderr |
|---|---|---|---|
| 0 | verified | `wcos-verify: ok sequence=<n> version=<v> key_id=<id> files=<n>` followed by a newline | empty |
| 1 | rejected | empty | `wcos-verify: <code>: <message>` |
| 2 | usage or operational error | empty | `wcos-verify: usage: ...` or `wcos-verify: io: ...` |

- `--version` exits 0 and prints `wcos-verify <crate version>`.
- Rejection codes on exit 1 are the stable codes of the Python reference verifier:
  `bad_signature_file`, `unknown_key`, `bad_signature`, `bad_manifest`,
  `unsupported_engine`, `rollback`, `expired`, `not_yet_valid`, `clock`,
  `file_mismatch`, `corrupt`. The code `io` is exit 2.
- Output never echoes untrusted manifest text unescaped.
- Any non-zero exit is a failure for the caller. The verifier installs nothing.

## Version history

| Version | Date | Change |
|---|---|---|
| 1.0 | 2026-12-16 | First written contract, recording the CLI as implemented in 8c37668. |
