# Security-suite prototype: on-demand scanner + quarantine (M0)

First working piece of the built-in security suite ([M1 spec](../M1_SPEC.md),
[architecture](../../docs/security/SECURITY_SUITE_ARCHITECTURE.md)). Python 3, standard library
plus the optional `yara` module (`sudo apt-get install yara python3-yara`). Without YARA the
SHA-256 engine still works.

| File | Purpose |
|---|---|
| `wcos_scan.py` | CLI: `scan PATH... [--quarantine] [--store DIR] [--json]`, `quarantine list\|restore\|delete` |
| `quarantine.py` | move-to-quarantine (scrambled, mode 0600, store 0700), list, restore (exact content, mode, mtime; refuses overwrite), delete |
| `rules/wcos-test.yar` | our own YARA rules: EICAR (as hex, so the file does not contain the literal string) and a harmless synthetic marker |
| `rules/hashes.json` | SHA-256 block list containing only the EICAR test file hash |
| `tests/test_scanner.py` | 17 unit/CLI tests (incl. corrupt rule/hash file regressions) |
| `tests/test_fault_injection.py` | 8 fault-injection tests: ENOSPC/EIO/EACCES injected at every step of quarantine and restore; the user's file is never lost and the store never holds partial entries |
| `tests/fuzz_rules.py` | seeded fuzz of the hash-list loader, the YARA rule parser, `scan_file` on mutated PE/EICAR/noise, and the CLI error contract (exit 2, no traceback) |
| `tests/smoke.sh` | smoke entry (suite test `security.scanner-proto`) |

Exit codes of `scan`: 0 nothing detected, 1 detections found, 2 error.

## EICAR handling

The EICAR test file is the industry-standard **harmless** file used to test anti-malware
products. The tests build it at run time from split pieces, write it only into a temporary
directory, and delete that directory afterwards. No raw EICAR file is committed, and no source
file contains the contiguous test string.

## Run

```sh
security/scanner-proto/tests/smoke.sh
python3 security/scanner-proto/wcos_scan.py scan ~/Downloads
```

## Limits (prototype)

No archive/installer unpacking, no real-time scanning, no broker, no privilege separation yet.
XOR scrambling is obfuscation, not encryption. Rules are test rules only, not a malware database.
