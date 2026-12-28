# Precompiled YARA rules: design note
<!-- SPDX-License-Identifier: MPL-2.0 -->

Status, 2026-12-24: **implemented and hardened (`security/scanner-proto/precompiled_rules.py`, wired fail-closed into
`wcos_scan.py`, `engine_worker.py`, and `wcos_dbus.py`).** Optional at runtime: when no signed pack is present or any
check fails, the engine compiles signed source rules with `includes=False`. Full-size (>10 s guest start) rule packs
remain gated on real publisher keys and update hosting ([DEFINITIONS_UPDATE.md](DEFINITIONS_UPDATE.md), section 6).

## Why

The engine compiles its YARA rules at every start. In [our benchmark](ENGINE_LOAD_BENCHMARK.md), 50,000 synthetic rules
took 9.3 s to compile and 0.16 s to load already compiled. Until the engine is ready, a launch waits or is blocked.

## Proposal in short

1. The definitions publisher compiles the rules and signs the result as a separate, optional **compiled pack**.
2. The pack names the exact definition set and the exact YARA build it is for.
3. If the pack is missing, damaged or for another build, the engine compiles the signed source rules, as it does today.
   A pack can only make a start faster. It never decides which rules apply, and the source is always shipped.

## What the YARA library does and doesn't check

Checked on YARA 4.5.2 with 100 synthetic rules, loading each file in its own process:

| Compiled file | Result |
|---|---|
| Intact | loads and detects |
| Format version byte changed | refused |
| Cut short, 40 random lengths | 29 refused, **11 crashed** |
| One random bit flipped, 300 times | 47 refused, **56 crashed**, 196 passed our one-rule check, **1 loaded and gave wrong results** |

- The file has a format version, but no checksum and no YARA release number (`libyara/arena.c`, tag v4.5.2). The library
  can't tell us that a file is intact or from the right build, so we must check both before it sees the file.
- "Passed our one-rule check" doesn't mean harmless: the flip may have broken one of the 99 rules we didn't test.
- Compiling the same rules in three separate processes gave identical files. That was one machine and one build.
- Compiled rules include bytecode that the library runs. A crafted file should be treated as able to run code.

## Who compiles

**The publisher, on the machine that prepares the release, using the YARA package from the WCOS image.** A second person or
machine compiles the same source again and compares SHA-256 before signing, because nobody can review a compiled file.

The alternative is compiling on the device at update time and caching the result. It needs no publisher work and always
matches the local build, but the device has no signing key. Anyone able to write to the definition store could change the
cache and its recorded hash together. Today such a change to the rules is caught by the signature, so this would weaken
an existing protection. Rejected for that reason.

## How a pack is tied to the signed definitions

A pack is two files plus the compiled rules: `pack.json`, `pack.sig` and `rules.bin`. `pack.json` has exactly these keys:

| Key | Meaning |
|---|---|
| format, type | 1, `wcos-compiled-rules` |
| definitions_sha256 | SHA-256 of the exact `manifest.json` it was compiled from |
| yara_build | see below |
| size, sha256 | of `rules.bin`; size at most 128 MiB |
| rule_count | must match after loading |
| key_id | must be the signing key, and still trusted |

- The signature is Ed25519 over `"WCOS-COMPILED-RULES-v1\0"` plus the bytes of `pack.json`. The different prefix means a
  definitions signature can't be reused for a pack, or the reverse.
- Because the pack names one manifest, an old pack can't bring back old rules. Expiry and rollback protection stay with the
  definitions, which are verified first, exactly as now.
- A separate pack leaves the definitions format, the Rust verifier and offline bundles unchanged. A pack for a new YARA
  build can also ship without a new definition set. Offline bundles simply don't carry one, since 50,000 compiled rules
  are about 49 MB and a bundle unpacks to at most 32 MiB.

## Loading, in order

1. Verify the active definition set as today.
2. Check the pack's signature, `definitions_sha256` and `yara_build`. On any mismatch, go to the fallback.
3. The broker copies `rules.bin` into a sealed in-memory file, then checks size and SHA-256 **on that copy** and passes it
   to the worker. The checked bytes are then the loaded bytes, even if the file on disk changes.
4. The worker applies its sandbox first and loads the pack second, so the library parses it without file, network or
   program-start access. A throwaway trial did this with 20,000 rules in about 0.12 s, and the last rule detected its marker.
   Source compilation still happens before the sandbox, as today.
5. Check `rule_count`, then run the usual readiness steps.

## When something is wrong

| Case | What happens |
|---|---|
| YARA version or build changed | `yara_build` differs: ignore the pack and compile the source |
| Pack damaged, cut short or altered | hash or signature fails: ignore the pack, log it, compile the source |
| Pack missing | compile the source |
| Pack is valid but the worker crashes or fails while loading it | restart once without the pack, and don't try that pack again until the definitions, the pack or YARA change. This is remembered across restarts (below) |
| Source rules also fail to verify or compile | existing behaviour: previous definition set, or no engine, and launches stay blocked |

No case scans with fewer rules or allows a launch because a pack failed. Falling back costs time: at 50,000 rules the start
goes back to about 10 s on the build box, and an emulated guest could pass the broker's 20 s wait or 60 s start limit.
Launches would then be blocked, not allowed. The fallback time in the guest must therefore be measured before this ships.

**Remembering a bad pack.** The broker saves a record in `/var/lib/wcos-sec/` (root only) before it tries a pack, and clears
it once the worker has loaded the pack. The record names the pack hash, the definitions manifest hash and `yara_build`. If a
matching record is still there at the next start, that pack is skipped, even after a broker crash or a reboot. If the record
can't be read or written, the pack is skipped too. The cost is that a power cut during loading also makes that pack skipped.

`yara_build` is the CPU architecture plus the SHA-256 of the `libyara` library file. A version number isn't enough: a
distribution can patch the library without changing it. The cost is that every `libyara` package update needs new packs.
For A/B system updates, the publisher ships one pack for each image still in use.

## Tests it would need

- Every row of the table above, each checking that the full rule set is still active.
- A pack for another definition set, one signed with the definitions prefix, and one signed by a revoked key.
- `rules.bin` swapped on disk after the check.
- A pack that crashes the worker is not tried again after a worker restart, a broker restart or a broker crash mid-load.
- Cut-short and bit-flipped packs never reach the YARA library.
- The same detections from the pack and from the source, over a fixed set of synthetic files.

## Review outcome (coordinator, 2026-12-22)

1. Rebuilding the pack for every `libyara` update is accepted.
2. One retry without the pack is right, and the "don't try again" record must survive an engine restart.
3. The trigger for building this is a start of more than 10 s, measured in the guest with the full rule set.

The real signing key and update hosting are still open
([DEFINITIONS_UPDATE.md](DEFINITIONS_UPDATE.md), section 6). This note adds no new key, but nothing can ship before them.

## Related finding, fixed

The source loader used to accept YARA's `include`, so a signed rule file could load content from outside the signed set.
Rules now compile with `includes=False`: an update containing an `include` is rejected and the old set stays. A compiled
pack must be built the same way.

## Hardening & load-time invariants enforced in code

- `pack.json` rejects `rule_count < 1`, duplicate keys, lone surrogates, unknown/missing keys, and sizes above 128 MiB.
- `pack.sig` rejects non-ASCII, embedded newlines/tabs, non-canonical spacing, key ID mismatches, and non-64-byte Ed25519 signatures.
- `copy_rules_to_sealed_memfd()` pre-checks `st_size == size` before `memfd_create()`, re-verifies exact byte count and SHA-256 on the copied bytes, applies `F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`, and confirms the seals with `F_GET_SEALS` (`verify_memfd_seals()`).
- `BadPackGuard.is_skipped()` fails closed (`True`) on unreadable, symlinked, group/world-writable (`mode & 0o022`), truncated/oversized, wrong-typed (`format` not exact `int == 1`), or malformed-hash skip records.
- `load_rules_with_fallback()` reports monotonic millisecond timings (`verify_ms`, `memfd_copy_ms`, `load_ms`, `total_ms`) against `ENGINE_LOAD_BUDGET_MS` (10,000 ms) so load-time regressions surface immediately in tests and diagnostics.

## Read-only inspection (`wcos_defs.py pack-status`)

`wcos_defs.py pack-status --store DIR --keys DIR --compiled-pack-dir DIR [--skip-record FILE] [--json]` inspects an optional signed compiled rule pack against the store's active verified definition slot without modifying the store, pack directory, or skip record and without loading `rules.bin` into YARA. Existing `wcos_defs.py status` output is unchanged.

It returns structured JSON (`schema: "wcos.defs.pack_status.v1"`) with `status` in `absent`, `valid`, `skipped`, `mismatch`, or `invalid`, along with the exact `reason`, `rule_count`, `pack_yara_build`, `local_yara_build`, and `yara_build_match`.

### Security Center optional `--pack-status`

`security_center_status.py --pack-status --compiled-pack-dir DIR [--pack-skip-record FILE]` is disabled by default and leaves default `status.json` output unchanged when omitted. When enabled, it reuses `wcos_defs.py`'s read-only `inspect_pack_status(...)` without modifying the definitions store or calling `yara.load()`, and embeds the sanitized `pack_status` object (`schema: "wcos.defs.pack_status.v1"`, `status` in `absent|valid|skipped|mismatch|invalid|unknown`, `reason`, `rule_count`, `pack_yara_build`, `local_yara_build`, `yara_build_match`, `pack_sha256`, `pack_size`, `skip_record_checked`, `skipped`). Because compiled packs are an optional startup optimization (the scanner falls back to verified source rules), an `absent` or `valid` pack leaves `overall` as `protected`, and `skipped`, `mismatch`, `invalid`, or `unknown` never mark core protection `degraded` (at most `attention`).
