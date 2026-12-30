<!-- SPDX-License-Identifier: MPL-2.0 -->
# Pre-run PE scan gate (interface for `wcos-peload --run`)

Status: gate and host contract shipped in `security/scanner-proto/`. **Not wired into the loader
yet**; that is Compat's step, using the interface below. Offline only: no network, no telemetry.

## What it does

`security/scanner-proto/pe_prerun_gate.py` decides whether one Windows executable may run.
It opens the file without following symlinks, reads it (max 256 MiB) into a private `0700`
snapshot, checks the `MZ`/`PE\0\0` headers, then scans that exact snapshot with the offline
scanner (`wcos_scan.py`: SHA-256 block list plus YARA). If the file has an overlay, the overlay
is scanned too (see Overlays). It never modifies, moves or quarantines the input, and it deletes
the snapshot and any extracted overlay members before returning.

## Overlays

The overlay is the data after the end of the last section's raw data. Zero padding is ignored,
and so is an Authenticode certificate table at the end of the file (the security data
directory); non-zero data after that certificate table blocks as `unscannable`.

- **zip or 7z overlay** (the archive starts the overlay, optionally after a 7z SFX config block
  `;!@Install@!UTF-8!` ... `;!@InstallEnd@!`): the gate writes the overlay into its private
  snapshot dir and hands it to the archive scan hook (`archive_scan_hook.py inspect`, then
  `extract-many` for every file member), so the hook's limits apply unchanged (entry count,
  total and per-member size, compression ratio, nested depth via the scanner). Every member is
  extracted to a private dir and scanned with the same `--rules`/`--hashes`/`--definitions`.
  A malicious member gives `malicious` (detection `WCOS_PE_Overlay_Member_Blocked` when only the
  hook caught it). `overlay_members_scanned` is the number of members scanned.
- **Cannot be inspected** (encrypted data or headers, an unsupported codec such as PPMd, a
  truncated archive, trailing data after the archive, a limit exceeded): `unscannable`, blocked.
- **Any other overlay** (unknown format, including NSIS/Inno-style installers and a config
  block without an archive): `unscannable`, blocked.

## Imported DLLs

With `--with-imports` the gate also reads the exe's import table and delay-import table and
looks for each named DLL in the exe's own directory (case-insensitive match). Each DLL found is
opened with the same no-follow, regular-file and 256 MiB rules and gets the full gate, overlays
included; the DLLs it imports are followed the same way (all from the exe's directory, each
name once, at most 128 DLLs). A block on any DLL blocks the whole verdict, with the most severe
reason winning (`malicious`, then `unscannable`, then the rest) and the DLL named in `detail`.

- Names on the system list (`kernel32.dll`, `user32.dll`, `msvcrt.dll`, `api-ms-win-*`, ...,
  provided by the loader or Wine) are skipped when no such file sits next to the exe. If a file
  with a system name does sit there, it is gated like any other DLL.
- A non-system DLL that is not next to the exe is counted in `dlls_not_found` and does not block;
  the loader resolves (or fails to resolve) it on its own.
- `ambiguous_dll_name` (two files differing only in case), `bad_import_table` (an import RVA
  outside the file, a runaway table) and `bad_import_name` (a path, a drive or a leading dot in
  a DLL name) block with exit `2`; `too_many_dlls` blocks past 128 DLLs.
- DLLs loaded at run time by name (`LoadLibrary`) are not covered; that needs the loader.

## Call

```bash
python3 security/scanner-proto/pe_prerun_gate.py check [--rules R]... [--hashes H] \
    [--definitions STORE --keys KEYS] [--with-imports] /path/to/app.exe
```

Run it as a separate process (do not link it in). Use the same `--definitions`/`--keys` as the
installed scanner so the gate and on-demand scans agree. `wcos-peload --run` should pass
`--with-imports`, since the loader maps sibling DLLs from the exe's directory.

## Result

One line of JSON on stdout, integers only (safe for the shell's strict reader):

| Field | Meaning |
|---|---|
| `schema` | `wcos-pe-prerun-gate-v1` |
| `decision` | `allow` or `block` |
| `reason` | `clean`, `malicious`, `unscannable`, or a fail-closed code (below) |
| `sha256` | SHA-256 of the bytes that were scanned (null only when the file could not be read) |
| `size` | byte count of the scanned bytes |
| `machine` | PE machine (`x86-64`, `i386`, `arm64`) or null |
| `detections` | sorted rule / block-list names (empty unless `malicious`) |
| `engines` | engines that ran, must include `sha256` and `yara` for an `allow` |
| `overlay_members_scanned` | integer; archive members in the overlay that were scanned (0 when there is no overlay) |
| `dlls_scanned` | integer; sibling DLLs that got the full gate (0 without `--with-imports`) |
| `dlls_blocked` | integer; DLLs (or DLL import tables) that blocked |
| `dlls_not_found` | integer; non-system imported DLLs not present next to the exe |
| `network_io`, `telemetry_enabled` | always `false` |
| `detail` | optional short, path-scrubbed hint for logs; never show it as the main message |

Exit codes: `0` allow; `1` malicious; `3` unscannable; `2` every other block.

Fail-closed codes (all exit `2`, decision `block`): `not_pe`, `too_large`, `symlink`,
`not_regular_file`, `unreadable`, `unsafe_path`, `scanner_missing`, `scanner_timeout`,
`scanner_error`, `scanner_mismatch`, `scanner_degraded` (YARA unavailable or an engine missing),
and with `--with-imports` also `ambiguous_dll_name`, `bad_import_table`, `bad_import_name`,
`too_many_dlls`.

## Rules for the loader

1. Run the gate before mapping anything. Run the program **only** when the exit code is `0`
   **and** `decision == "allow"` **and** `reason == "clean"`. Anything else, including a gate
   crash, a non-JSON line or a timeout on your side, means do not run.
2. After the gate allows, hash the exact bytes you map (or read the file once, hash, then map
   from that buffer) and refuse to run if the hash differs from `sha256`. This closes the window
   where the file is swapped between scan and run.
3. Exit with a distinct code when blocked (suggested `126`) and print one plain line such as
   `wcos-peload: blocked by security scan (malicious)`. Do not print matched content.
4. Never offer a bypass flag in release builds. A developer-only override must be off by
   default and must be visible in the run's output.
5. Do not cache an `allow` across runs unless the cache key is the SHA-256 and the definitions
   version; re-scan after a definitions update.

## What it does not cover

- DLLs the program loads at run time by name (`LoadLibrary`) or from other directories are not
  scanned by this gate.
- Behaviour after start is the job of the process monitor, not this gate.

## Tests

`security/scanner-proto/tests/test_pe_prerun_gate_contract.py`: pinned `7za.exe` is allowed;
a PE32+ built at test time with EICAR in its code section is blocked; a clean synthetic PE is
allowed but blocked once its hash is on the block list; a PE with an unreadable overlay is
`unscannable`; non-PE, symlink, directory, missing and oversized inputs, and every scanner
problem fail closed; the verdict is integer-only and the gate imports no network modules.
`security/scanner-proto/tests/test_pe_prerun_gate_overlay_contract.py`: clean 7z (with and
without an SFX config block) and zip overlays are allowed with the member count; padding and a
certificate table are not overlay data; EICAR inside a 7z or zip overlay is `malicious`;
encrypted, encrypted-header, PPMd, truncated, trailing-data, over-ratio, unknown-format and
after-certificate overlays are `unscannable`.
`security/scanner-proto/tests/test_pe_prerun_gate_imports_contract.py`: import and delay-import
parsing; a clean exe with clean sibling DLLs (followed transitively) is allowed; an EICAR
sibling DLL, a delay-load DLL with an encrypted overlay, a symlinked DLL, a non-PE `.dll`, a
case-ambiguous name, a malformed import table and a sibling file shadowing a system DLL all block.
