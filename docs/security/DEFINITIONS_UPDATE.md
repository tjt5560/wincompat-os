# Signed definition updates (S6): format, procedures, open decisions
<!-- SPDX-License-Identifier: MPL-2.0 -->

Status on Dec 14, 2026: client prototype built and tested in `security/scanner-proto/` (`definitions.py`,
`wcos_defs.py`). No real signing key exists and no update hosting is chosen; both are the project owner's decisions
(section 6). Tests use a throwaway key generated at test time; no private key is ever committed.

## 1. What a definition set is

A directory with these files (extra files are ignored and never installed):

```text
manifest.json     UTF-8 JSON, at most 1 MiB, signed byte for byte
manifest.sig      one line: wcos-sig-v1 <key_id> <base64 of the 64-byte Ed25519 signature>
hashes.json       the SHA-256 block list (required)
rules/NAME.yar    YARA rules (NAME: letters, digits, . _ -, up to 100 chars; .yar or .yara)
```

`manifest.json` has exactly these keys; unknown or missing keys, wrong types and duplicate JSON keys are rejected:

| Key | Rule |
|---|---|
| format | integer 1 |
| type | "wcos-definitions" |
| sequence | integer 1..2^53, strictly increasing across releases. This, not the version string, is the rollback counter |
| version | label for humans, [0-9A-Za-z][0-9A-Za-z._+-]{0,63} |
| created, expires | UTC timestamps like 2026-12-14T12:00:00Z; expires is after created and at most 120 days later |
| key_id | 16 hex characters: first 8 bytes of SHA-256 of the raw public key. Must equal the key that signed |
| min_engine | integer; the client refuses a set that needs a newer engine API than it has (currently 1) |
| files | 1..1000 objects with exactly path, size (0..64 MiB), sha256 (64 lowercase hex), license, source. Paths unique, only the shapes above. Total at most 256 MiB. hashes.json must be listed, and the engine refuses one over 24 MiB (about 300,000 entries), so such a set fails step 7 below |

`license` and `source` are required for every file so the provenance of each rule file is recorded
(CLEAN_ROOM_AND_IP_GUIDELINES section 13).

## 2. Verification order (the client)

1. Parse the signature file strictly (exact magic, 16-hex key id, base64 of exactly 64 bytes, one line).
2. Look the key up in the trusted key directory (`<key_id>.pub`; a `<key_id>.revoked` file removes it). Unknown key: reject.
3. Verify Ed25519 over `"WCOS-DEFS-MANIFEST-v1\0" + manifest bytes` (domain separation, so a signature made for another purpose
   cannot be replayed here). **The manifest is not parsed until the signature is valid.**
4. Strict parse (size, depth and shape limits; any deviation is an error). The manifest key_id must equal the signer.
5. Policy: sequence greater than the highest ever applied (rollback protection, kept even after a rollback);
   not expired; not created in the future beyond one day of skew; system clock not earlier than the last time recorded
   (stops resurrecting an old set by setting the clock back); min_engine supported.
6. Copy each listed file with `O_NOFOLLOW` opens, bounded reads, exact size and SHA-256. Symlinks, missing or altered files reject the set.
7. Test-load the staged set (rules must compile, block list must parse). Optional health check: start the sandboxed engine on it and require
   it to detect a generated EICAR file.
   Optional second verdict (Dec 16, 2026): with `--rust-verifier BIN` the Rust `wcos-verify` CLI also checks the staged copy with
   the same policy inputs; the set is installed only if both verifiers accept and agree, and a missing or failing binary rejects it
   (`verifier_unavailable`, `verifier_disagree`). Python stays the reference (coordinator ruling Q4).
8. Install into the inactive slot, then commit by atomically replacing `state.json` (the only commit point), fsyncing files and directories.
   If the health check fails after the commit the client rolls back to the previous set by itself; the failed sequence number stays burned.

At scan time `wcos_scan.py scan --definitions STORE --keys DIR` re-verifies the active slot (signature and every file hash). If the active
slot was modified on disk it falls back to the previous slot and says so; if neither verifies, the scan exits 2. An expired set still scans
with a warning (protection degraded is better than none; the UI must show it). Whether to block instead is open (section 6).

## 3. Store layout and atomicity

```text
STORE/state.json        {v, active, previous, highest_sequence, last_time, slots{A,B: sequence}}  (commit point)
STORE/slots/A, slots/B  verified copies of sets; never edited in place
STORE/lock              flock; a concurrent apply fails with code busy
```

A crash at any point leaves either the previous set active and valid, or the new one fully committed; staging leftovers are cleaned up on the next run.
`tests/test_definitions.py` kills the update at each of the six steps and simulates ENOSPC and EIO.

## 4. Commands

```text
wcos_defs.py verify   --source DIR --keys DIR            check only
wcos_defs.py apply    --source DIR --store DIR --keys DIR [--health-check] [--json]
wcos_defs.py status   --store DIR --keys DIR [--json]
wcos_defs.py rollback --store DIR --keys DIR [--json]
```

Every failure exits 2 with one line `wcos-defs: <code>: <message>`. Codes: bad_signature, bad_signature_file, unknown_key, bad_manifest,
rollback, expired, not_yet_valid, clock, unsupported_engine, file_mismatch, validation_failed, health_check_failed, no_definitions, busy, corrupt, io.

## 5. Signature backend and publisher

Ed25519 via the Python `cryptography` package if importable, otherwise the `openssl pkeyutl -verify -rawin` CLI (OpenSSL 3). Both are tested
against the same vectors. `WCOS_ED25519_BACKEND=openssl|cryptography` forces one. The standard library has no Ed25519. A production client
(C or Rust) would use libsodium or the same OpenSSL primitive. The client contains no signing code; the only publisher tooling is the test fixture
`tests/defs_fixtures.py`.

## 6. Open decisions (project owner)

1. **Real signing key:** generate offline (hardware token or an air-gapped machine), keep a second offline recovery key, ship the public keys in the
   image under /usr/lib/wcos/security/keys (read-only, covered by the verified /usr; the client default since Dec 15, 2026, previously /etc/wcos/security/keys). Nothing real exists yet. Rotation: ship a new .pub in an OS update and sign sets with it; revocation is the .revoked file.
2. **Update hosting:** static HTTPS hosting or a mirror (cost, domain, who operates it). Download, install and the 4-hour schedule
   are built (`UPDATE_CHECK.md`) and tested against a stand-in server only.
3. **Exit codes: decided (project-owner decision, 2026-12-14).** Every error exits 2, including per-file scan errors and failed quarantines (fail-closed).
4. **Expired definitions:** warn and keep scanning (current) or refuse. The 120-day maximum validity is a guess.
   Coordinator interim position (pending the project owner, Dec 15, 2026): expired definitions warn and do not block.
5. **Rule licensing:** which third-party rule sets may be redistributed; each file carries license and source in the manifest.
6. **Production hardening:** root-owned store, engine maps the active slot read-only, IMA/dm-verity coverage (M3 to M4). ClamAV databases are not needed: detection is YARA + lightweight SHA-256, and ClamAV is deferred (project-owner decision, 2026-12-14).
7. **Sample upload:** coordinator interim position (pending the project owner, Dec 15, 2026): no sample upload at all.
