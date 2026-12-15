# Security-suite prototype: on-demand scanner + quarantine (M0)

First working piece of the built-in security suite ([M1 spec](../M1_SPEC.md),
[architecture](../../docs/security/SECURITY_SUITE_ARCHITECTURE.md)). Python 3, standard library
plus the optional `yara` module (`sudo apt-get install yara python3-yara`). Without YARA the
SHA-256 engine still works.

| File | Purpose |
|---|---|
| `wcos_scan.py` | CLI: `scan PATH... [--quarantine] [--store DIR] [--json]`, `quarantine list\|restore\|delete` |
| `archive_scan.py` | bounded in-memory unpacking of zip, 7z and cab (stdlib only) with depth, member-count, expanded-size, per-member, ratio, dictionary-size and time limits; fails closed with stable reason codes |
| `wcos_broker.py`, `engine_worker.py`, `ipc.py`, `sandbox.py` | privilege-separated skeleton: broker owns files and quarantine, a sandboxed unprivileged worker scans an fd; Unix-socket service with SO_PEERCRED; see [ENGINE_BROKER_IPC.md](../../docs/security/ENGINE_BROKER_IPC.md) |
| `quarantine.py` | move-to-quarantine (scrambled, mode 0600, store 0700), list, restore (exact content, mode, mtime; refuses overwrite), delete |
| `rules/wcos-test.yar` | our own YARA rules: EICAR (as hex, so the file does not contain the literal string) and a harmless synthetic marker |
| `rules/hashes.json` | SHA-256 block list containing only the EICAR test file hash |
| `tests/test_archive.py` | 60 tests: every format x every limit, truncation, lying sizes, overlapping zip entries, encrypted, unsupported codecs, nesting, mutation fuzz, CLI exit codes |
| `tests/archive_fixtures.py` | test-time archive writers (zip via stdlib; minimal 7z and cab writers); nothing is committed as a binary |
| `VERDICT_FORMAT.md` | the frozen v1 JSON verdict format, archive limits and reason codes |
| `tests/test_broker.py` | 31 tests: sandbox probes (EPERM for open/socket/exec/fork/write), scrubbed env, crash/hang/garbage replies fail closed, framing, service, CLI |
| `tests/test_quarantine_hardening.py` | 23 regression tests for the review findings: restore symlinks and no-clobber, id collisions, fsync ordering, scan-to-quarantine TOCTOU, hostile metadata, fail-closed rule loading, store errors, robust listing |
| `tests/fuzz_archive.py`, `tests/fuzz_ipc.py`, `tests/fuzz_common.py` | fuzz targets for the unpacker and the broker IPC (frame parser, verdict validator, service loop). Seeded loop by default (`--iterations`, `--seed`); `--atheris` or `WCOS_FUZZ_ENGINE=atheris` uses atheris when installed. No manifest target: no manifest parser exists yet |
| `tests/test_scanner.py` | 17 unit/CLI tests (incl. corrupt rule/hash file regressions) |
| `tests/test_fault_injection.py` | 8 fault-injection tests: ENOSPC/EIO/EACCES injected at every step of quarantine and restore; the user's file is never lost and the store never holds partial entries |
| `tests/fuzz_rules.py` | seeded fuzz of the hash-list loader, the YARA rule parser, `scan_file` on mutated PE/EICAR/noise, and the CLI error contract (exit 2, no traceback) |
| `tests/smoke.sh` | smoke entry (suite test `security.scanner-proto`) |

Exit codes of `scan`: 0 nothing detected and everything scanned, 1 detections found, 2 error,
3 nothing detected but something was unscannable (archive over a limit, encrypted, unsupported or
corrupt). Unscannable is never reported as clean.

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

## Archive reader validation

The tests use writers from `tests/archive_fixtures.py`. Because those and the readers come from the
same author, the readers were also checked once (Dec 14, 2026) against archives made by independent
writers in a throwaway venv (`py7zr` 1.1.4 for 7z in LZMA, LZMA2, BCJ+LZMA2, delta+LZMA2, BZip2,
Deflate and Copy, plus AES with and without header encryption; `cabarchive` for cab, stored and
compressed): all members were read and EICAR was found. Those libraries are not repo dependencies.

## Limits (prototype)

Archives: zip (stored, deflate, bzip2, lzma), 7z (copy, LZMA, LZMA2, deflate, bzip2, BCJ/delta
filters, encoded headers) and cab (stored, MSZIP). Not supported, so reported "unscannable" and
never clean: encrypted members, 7z BCJ2/PPMd/AES, cab LZX/Quantum and multi-cabinet sets, tar/rar/iso,
and installers or self-extractors that need to be run (NSIS, Inno, MSI). No real-time scanning. Broker/engine split is a skeleton (deny-list seccomp, no systemd units, no uid drop here).
XOR scrambling is obfuscation, not encryption. Rules are test rules only, not a malware database.
