# Security-suite prototype: on-demand scanner + quarantine (M0)
<!-- SPDX-License-Identifier: MPL-2.0 -->

First working piece of the built-in security suite ([M1 spec](../M1_SPEC.md),
[architecture](../../docs/security/SECURITY_SUITE_ARCHITECTURE.md)). Python 3, standard library
plus the optional `yara` module (`sudo apt-get install yara python3-yara`). Without YARA the
SHA-256 engine still works.

| File | Purpose |
|---|---|
| `wcos_scan.py` | CLI: `scan PATH... [--quarantine] [--store DIR] [--json]`, `quarantine list\|restore\|delete` |
| `archive_scan.py` | bounded in-memory unpacking of zip, 7z and cab (stdlib only) with depth, member-count, expanded-size, per-member, ratio, dictionary-size and time limits; fails closed with stable reason codes |
| `wcos_broker.py`, `engine_worker.py`, `ipc.py`, `sandbox.py` | privilege-separated skeleton: broker owns files and quarantine, a sandboxed unprivileged worker scans an fd; Unix-socket service with SO_PEERCRED; see [ENGINE_BROKER_IPC.md](../../docs/security/ENGINE_BROKER_IPC.md). Security IPC is D-Bus (project-owner decision, 2026-12-14); this JSON-over-Unix-socket prototype stays until every client has moved to D-Bus |
| `wcos_dbus.py`, `dbus/org.wcos.Security1.conf`, `dbus/broker.example.json` | D-Bus front `org.wcos.Security1` (agreed scan-hook interface): `Scan(h, a{sv})`, `ScanPath`, `Version`/`Capabilities`/`State`, `Degraded`/`DefinitionsChanged`, per-call peer credentials, verdict cache, system-bus policy. Needs the Debian package `python3-dbus-next`; same sandboxed engine behind it |
| `tests/test_dbus_broker.py`, `tests/private_bus.py`, `tests/dbus_helpers.py`, `tests/hook_client.py` | 26 tests on a private `dbus-daemon` (skip without it): EICAR, clean, BadFd, TooLarge, peer-credential and ScanPath denial, engine crash/hang/unavailable fail closed, Degraded + State, cache and DefinitionsChanged, context allow-list, Busy/Timeout, fd leaks, the policy file enforced by a real daemon, CLI. `hook_client.py` is a reference client for the launcher's rules |
| `tests/fake_broker.py`, `tests/test_fake_broker.py` | fake `org.wcos.Security1` on a private bus for the launcher's scan-hook tests (scriptable modes, `--state`, stdin control, call log; usage in ENGINE_BROKER_IPC.md, "Fake broker for the launcher tests") and its 12 tests |
| `systemd/wcos-security-broker.service`, `dbus/org.wcos.Security1.service` | systemd unit for the D-Bus broker (`Type=dbus`, SIGHUP reload, restart on failure, hardening, `system.slice`) and the system-bus activation file; install paths and the guest install list are in ENGINE_BROKER_IPC.md, "Service unit and bus activation" |
| `tests/test_broker_unit.py` | 8 tests for the unit and activation file: static checks, `systemd-analyze verify`, and a `Scan` call that auto-starts the real broker on a private `dbus-daemon` (skips cleanly without the tools) |
| `quarantine.py` | move-to-quarantine (scrambled, mode 0600, store 0700), list, restore (exact content, mode, mtime; refuses overwrite), delete |
| `rules/wcos-test.yar` | our own YARA rules: EICAR (as hex, so the file does not contain the literal string) and a harmless synthetic marker |
| `rules/hashes.json` | SHA-256 block list containing only the EICAR test file hash |
| `tests/test_archive.py` | 60 tests: every format x every limit, truncation, lying sizes, overlapping zip entries, encrypted, unsupported codecs, nesting, mutation fuzz, CLI exit codes |
| `tests/archive_fixtures.py` | test-time archive writers (zip via stdlib; minimal 7z and cab writers); nothing is committed as a binary |
| `VERDICT_FORMAT.md` | the frozen v1 JSON verdict format, archive limits and reason codes |
| `tests/test_broker.py` | 31 tests: sandbox probes (EPERM for open/socket/exec/fork/write), scrubbed env, crash/hang/garbage replies fail closed, framing, service, CLI |
| `definitions.py`, `wcos_defs.py` | signed definition updates (S6): strict manifest parser, Ed25519 verification, rollback counter, A/B slots, atomic apply, automatic rollback; format and open decisions in docs/security/DEFINITIONS_UPDATE.md |
| `wcos_update_check.py`, `systemd/wcos-update-check.*` | anonymous update check, on by default, `off` means no request at all; reports only, no server chosen yet; see docs/security/UPDATE_CHECK.md |
| `tests/test_config_reload.py` | 8 tests: SIGHUP re-reads `broker.json`; valid file applied (allow-list, limits, engine timeout, cache size), invalid/missing/FIFO/oversized/duplicate-key file rejected with the previous config kept; real broker process on a private bus |
| `tests/test_seccomp_filter.py` | 9 tests: the engine's seccomp program through a classic-BPF interpreter: every denied call, x32 and wrong arch, TIOCSTI/TIOCLINUX denied with any high bits, other ioctls allowed, signals only to the worker itself |
| `tests/test_rust_verifier_backend.py` | 13 tests: the optional Rust `wcos-verify` second verdict on apply (`--rust-verifier BIN`): agreement, Rust rejects, metadata mismatch, exit 2, signal, timeout (process group killed), bad output, missing/relative/non-executable binary; every failure leaves the store unchanged. The real-binary cases build the crate offline and skip without cargo |
| `tests/test_definitions.py`, `tests/defs_fixtures.py` | 42 tests: manifest/signature/key parsers, tampering, replay and clock rollback, crash at each apply step, ENOSPC/EIO, tampering at rest, health-check rollback, scanner and CLI integration. Keys are generated per run |
| `tests/test_update_check.py` | 19 tests against a stand-in HTTPS server on this machine: exact request bytes, no request once off, damaged settings, untrusted answers |
| `tests/test_quarantine_hardening.py` | 28 regression tests for the review findings: restore symlinks and no-clobber, id collisions, fsync ordering, scan-to-quarantine TOCTOU, hostile metadata, fail-closed rule loading, store errors, robust listing, exit-code rule (errors and failed quarantines exit 2) |
| `tests/fuzz_archive.py`, `tests/fuzz_ipc.py`, `tests/fuzz_common.py` | fuzz targets for the unpacker and the broker IPC (frame parser, verdict validator, service loop). Seeded loop by default (`--iterations`, `--seed`); `--atheris` or `WCOS_FUZZ_ENGINE=atheris` uses atheris when installed. `tests/fuzz_manifest.py` fuzzes the definition manifest, signature and key parsers |
| `tests/test_scanner.py` | 18 unit/CLI tests (incl. corrupt rule/hash file regressions and both sides of the 24 MiB hash list limit) |
| `tests/test_fault_injection.py` | 8 fault-injection tests: ENOSPC/EIO/EACCES injected at every step of quarantine and restore; the user's file is never lost and the store never holds partial entries |
| `tests/fuzz_rules.py` | seeded fuzz of the hash-list loader, the YARA rule parser, `scan_file` on mutated PE/EICAR/noise, and the CLI error contract (exit 2, no traceback) |
| `tests/measure_engine_load.py`, `tests/test_engine_load.py` | engine load-time benchmark on synthetic rules and hashes (results in [ENGINE_LOAD_BENCHMARK.md](../../docs/security/ENGINE_LOAD_BENCHMARK.md)) and its 7 tests |
| `tests/smoke.sh` | smoke entry (suite test `security.scanner-proto`) |

Exit codes of `scan`: 0 nothing detected and everything scanned, 1 detections found, 2 error
(including any per-file `error` verdict and any failed quarantine: fail-closed, project-owner decision, 2026-12-14),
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

## Broker service: bus activation, journal lines, engine start failures

**Bus re-activation is intended.** The broker is bus-activated (`dbus/org.wcos.Security1.service`,
`SystemdService=wcos-security-broker.service`). After a plain `systemctl stop` or a kill, the next
`Scan` from an allowed caller starts the broker again. A stopped broker is therefore not "scanning is
off": the next launch brings it back, and every launch still needs a real "clean" verdict. The only way
to make the broker impossible to reach is to stop **and** mask the unit (`systemctl stop` +
`systemctl mask wcos-security-broker.service`). Under that condition activation fails and the launch
hook (`wcos_scan.py` through `wcos-run`) blocks the launch with exit status 126 and the reason
`scan unavailable` (SCAN_HOOK section 6). A broker that is up but degraded (engine not running) also
blocks, with `scanner degraded` or `scan engine unavailable`. Nothing turns a missing or degraded
broker into an allow.

**Journal lines** (the unit's stdout and stderr go to the journal; `journalctl -u wcos-security-broker`):

| Line | When |
|---|---|
| `READY state=ok defs_version=...` | the broker owns the bus name; `state=degraded` adds `reason=...` |
| `STATE degraded reason=...` / `STATE ok` | every change of the `State` property, with the reason |
| `RELOAD signal=HUP defs_version=... state=ok config=...` | a SIGHUP (`systemctl reload`) was handled: `broker.json` re-read (`config=reloaded changed=...`, or `config=rejected kept=previous reason=...` when the file is bad and the old config stays, or `config=unchanged` without `--config`), engine restarted, cache dropped, `DefinitionsChanged` sent. `RELOAD signal=HUP failed: ...` if the reload itself failed |
| `wcos-broker: engine start failed: <reason>; worker <exit status N / killed by signal N / still running>; stderr: <last lines>` | the engine did not come up (one line per failure) |
| `wcos-broker: engine[<pid>] stderr: <line>` | each line the engine wrote to stderr, as it arrives (ASCII only, 300 characters, at most 50 lines per engine process) |

The engine's setup (warm-up and sandbox) now reports its own failure: `engine_worker.py` sends
`hello ok=false` with `worker setup failed: <exception>` and prints the traceback to stderr, so the
broker log shows the cause instead of only a dead socket. `WCOS_BROKER_DEBUG=1` still lets the engine
write straight to the broker's stderr. To check the engine by hand on a machine: run
`python3 -B /usr/lib/wcos/security/wcos_broker.py status` as root (prints the sandbox the engine got, or
the failure with the lines above).

## Limits (prototype)

Archives: zip (stored, deflate, bzip2, lzma), 7z (copy, LZMA, LZMA2, deflate, bzip2, BCJ/delta
filters, BCJ2, encoded headers) and cab (stored, MSZIP, LZX). Not supported, so reported "unscannable" and
never clean: encrypted members, 7z PPMd/AES, cab Quantum and multi-cabinet sets. Also "unscannable": an
archive with another archive hidden outside its listed members, or a zip whose headers disagree.
An archive behind other data, such as a self-extracting `.exe`, is found and scanned like any other, and
the file is "unscannable" if it can't be read. Packed data that no file entry lists is scanned as
`(unlisted data)`.
**Not unpacked and can come out clean:** installers with their own format (MSI, NSIS, Inno Setup),
programs packed with UPX or similar, tar/rar/iso, gzip/xz/zstd and any other format we don't recognise,
and an embedded 7z or cab whose header is damaged so that it doesn't look like one. Only their raw bytes
are checked. In the broker's engine, the archives in one file get 12 s in total; a slower one is "unscannable". BCJ2 and LZX are unpacked by our own Python code. It was
compared with libarchive on real files (two LZX, one BCJ2) and on generated ones: all LZX results agreed;
for BCJ2 libarchive refused some generated samples that ours unpacked correctly.
No real-time scanning. Broker/engine split is a skeleton (allow-list seccomp, no uid drop here). The D-Bus broker has a systemd unit and bus activation file, not yet installed in the guest.
XOR scrambling is obfuscation, not encryption. Rules are test rules only, not a malware database.
