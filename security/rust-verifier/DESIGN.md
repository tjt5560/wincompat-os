# Rust signed-update and definition verifier: design note

Status: design only, Dec 15, 2026. tjt5560 approved this as the first Rust component (relayed by the
coordinator). No code yet: Testing first adds the `cargo fmt --check`, `clippy -D warnings` and `cargo test`
gates to the Makefile and CI (ADR-0004).

References: [M1 spec section 2](../M1_SPEC.md), [architecture sections 6, 7, 7.1](../../docs/security/SECURITY_SUITE_ARCHITECTURE.md), [DEFINITIONS_UPDATE.md](../../docs/security/DEFINITIONS_UPDATE.md), [ADR-0004](../../docs/adr/0004-reliability-and-fault-isolation.md), [clean-room guidelines section 13](../../docs/CLEAN_ROOM_AND_IP_GUIDELINES.md).

## 1. Scope

The crate `wcos-verify` decides whether a signed artifact is authentic, intact and allowed by
policy. It returns a verdict and parsed metadata and never installs anything.

In scope, in order:
1. **Definition bundles** (S6 format): `manifest.json`, `manifest.sig`, the listed rule and hash
   files, and the trusted public keys. Byte-for-byte compatible with the Python client in
   `security/scanner-proto/definitions.py`.
2. **OS update slot manifests** (later): the signed description of an inactive A/B slot that the
   updater checks before writing it. No such format exists in the repo yet; Installer/Updates owns
   it. Under the approved slot design the signed UKI plus dm-verity already protect a booted slot,
   so this use may be small or unnecessary (Q6).

Out of scope: network fetch, mirrors, TLS and the update schedule (update client); installing,
staging, the A/B store, `state.json` and rollback execution (broker/Python client); key generation,
signing or any private-key handling; parsing or compiling rule contents (YARA, `hashes.json`), which
is the sandboxed engine's job (the verifier only checks size and SHA-256); health checks.

## 2. Input formats (taken from `definitions.py`)

A definition set is a directory. Extra files are ignored.

| File | Format | Limit |
|---|---|---|
| `manifest.json` | UTF-8 JSON object, **signed byte for byte as stored** | 1 MiB (`MAX_MANIFEST`) |
| `manifest.sig` | ASCII line `wcos-sig-v1 <key_id> <base64 of 64 bytes>\n`: exactly three fields separated by single spaces, exactly one `\n`, no CR | 512 bytes (`MAX_SIG`) |
| `<key_id>.pub` | `ed25519 <base64 of 32 bytes>`; tokens split on any whitespace run, leading/trailing whitespace allowed | 256 bytes (`MAX_KEYFILE`) |
| `<key_id>.revoked` | presence removes that key (content ignored) | none |
| listed files | `hashes.json`, `rules/NAME.yar` or `.yara` | 64 MiB each, 256 MiB total |

- `key_id` = first 8 bytes of SHA-256 of the raw 32-byte public key, 16 lowercase hex. A
  `<key_id>.pub` whose name does not match its key is an error (`corrupt`).
- Signature input = `"WCOS-DEFS-MANIFEST-v1\0"` + exact manifest bytes (domain separation).
- **The signature is checked before the manifest is parsed.** Order in `verify_and_parse`:
  manifest size, signature file, key lookup (`unknown_key`), signature (`bad_signature`), strict
  parse, manifest `key_id` equals signer (`bad_manifest`), `min_engine <= 1` (`unsupported_engine`).

`manifest.json` keys, all required, no others allowed; duplicate keys, floats, `NaN`/`Infinity`,
booleans where integers are expected and wrong types are rejected (`bad_manifest`):

| Key | Rule |
|---|---|
| `format` | integer, must be 1 (parsed range 1..2^31) |
| `type` | string `"wcos-definitions"` |
| `sequence` | integer 1..2^53; the monotonic rollback counter |
| `version` | string `[0-9A-Za-z][0-9A-Za-z._+-]{0,63}` (label only) |
| `created`, `expires` | `YYYY-MM-DDTHH:MM:SSZ`, valid calendar date, seconds 00..59; `0 < expires - created <= 120 days` |
| `key_id` | 16 lowercase hex |
| `min_engine` | integer 1..1000 |
| `files` | array of 1..1000 objects, each with exactly `path`, `size`, `sha256`, `license`, `source` |

File entry: `path` matches `^(hashes\.json|rules/[A-Za-z0-9][A-Za-z0-9._-]{0,100}\.(yar|yara))$`;
paths unique; `size` integer 0..64 MiB; `sha256` 64 lowercase hex; `license`
`[A-Za-z0-9][A-Za-z0-9.+-]{0,63}`; `source` 1..256 printable ASCII (0x20..0x7e). The set must list
`hashes.json` and at least one `rules/` file.

Canonicalisation: **there is none.** The signature covers the stored bytes, so whitespace, key
order and escaping may vary; the verifier never re-serialises. The Rust JSON layer must therefore
accept exactly what Python `json` accepts after UTF-8 decoding (Q1).

Apply-time policy in `DefinitionStore.apply` (caller supplies the inputs, see section 5):
`now < last_time - 86400` gives `clock`; `expires <= now` gives `expired`; `created > now + 86400`
gives `not_yet_valid`; `sequence <= highest_sequence` gives `rollback`. Each listed file is then
opened without following symlinks, read bounded, and must match `size` and `sha256` (`file_mismatch`).

Format quirks found in the Python code (open questions, not guessed; all checked on the box):
- Python regex `$` also matches before a final `\n`, so `path`, `version`, `license`, `sha256`
  and `key_id` values ending in one newline are accepted.
- Python `\d` and `strptime` accept Unicode digits, so timestamps with e.g. full-width digits parse.
- Python base64 `validate=True` accepts non-canonical trailing bits.
- A UTF-8 BOM is rejected; trailing whitespace after the JSON is accepted; `1e2` is rejected as a
  float; a lone surrogate escape such as `\ud800` decodes to a lone surrogate.
- Rule-file names: the regex allows 1 + 100 characters before the extension, while
  DEFINITIONS_UPDATE.md says "up to 100 chars".

## 3. Key handling

- **Trust anchors** are public keys only, shipped in the verified read-only `/usr`
  (`/usr/lib/wcos/security/keys/` proposed), so the signed UKI and dm-verity vouch for them
  (M1 spec section 2). The Python default is `/etc/wcos/security/keys`, and `/etc` is writable
  and outside the verified `/usr`; see Q3.
- Keys load whole or not at all, as `load_keys` does; no usable key is `unknown_key`.
- **Rotation:** ship a new `.pub` in an OS slot update, sign new sets with it, keep the old key
  until all supported releases have moved. A definition update can never add or remove anchors.
- **Revocation:** a `<key_id>.revoked` marker delivered by OS update. If the last usable key is
  revoked, the baseline definitions shipped in `/usr` are the fallback (proposal).
- **A/B store:** `STORE/slots/{A,B}` plus `state.json` (`highest_sequence`, `last_time`, active and
  previous slot). The store stays owned by the broker; the verifier only reads.
- **Rollback protection:** `sequence` must be strictly greater than `highest_sequence`, which is
  never lowered, even after a rollback. The counter is writable state, so root or offline disk
  access can reset it; that is left to tamper protection (M4).
- **Test vs production keys:** tests and fuzzing generate throwaway keys at run time and delete
  them; no private key is committed. Production private keys are generated and held offline
  (hardware token or air-gapped machine, tjt5560's decision) and never sit on the shared box or
  CI runners. The crate has no signing or key-generation code.

## 4. Threat model

| Attacker capability | Mitigation | Test |
|---|---|---|
| Tampered manifest, signature or listed file | Ed25519 over domain + exact bytes, before parsing; manifest `key_id` equals signer; exact size and SHA-256 per file | flip bytes in manifest, signature, file; wrong key; other domain string; truncate or append a file |
| Replay or downgrade of an old signed set | `sequence > highest_sequence`; expired and future-dated sets refused; clock rollback detected | apply N then N, then N-1; expired; created far in the future; `now` before `last_time` |
| Truncated input | strict parsers; exact lengths (64-byte signature, 32-byte key); listed size must match | cut every input at every length up to a bound |
| Oversized input | size limits checked before reading fully (1 MiB, 512 B, 256 B, 64 MiB, 256 MiB) | limit, limit+1, huge sparse file |
| Malicious manifest fields (deep nesting, duplicate keys, huge numbers, odd Unicode) | strict schema, exact key sets, integer ranges, bounded depth; every error is a typed `Err` | unit vectors plus fuzz target; differential test against Python |
| Path traversal in file names (`../`, absolute, symlink, NUL) | allow-list regex for `path`; open relative to the set directory with `O_NOFOLLOW` on each component; regular files only | `../x`, `/x`, `rules/../x.yar`, symlink to outside, FIFO (must not hang) |
| Time of check / time of use (file swapped between verify and install) | verify from the same open file descriptor that is copied; the broker re-verifies the staged copy before commit (`verify_set(staging)` in Python) | swap file between steps in a fault-injection test |
| Unknown or revoked key; signature reused from another purpose | key must be trusted and not revoked; domain-separation prefix | unknown id, revoked id, id/key mismatch; sign without or with another prefix |

## 5. API and CLI surface

```text
TrustKeys { /* key_id -> [u8; 32], revoked removed */ }
Policy { highest_sequence, last_time, now, engine_api }
VerifyError: BadSignatureFile UnknownKey BadSignature BadManifest UnsupportedEngine
             Rollback Expired NotYetValid Clock FileMismatch Corrupt Io
verify_bundle(dir, keys, policy?) -> Result<Manifest, VerifyError>
```

Without a policy it checks signature, manifest and files only (like `wcos_defs.py verify`); with
one it also applies the apply-time policy. The library never writes files. Sketch only; names may change.

CLI `wcos-verify`, for the Python broker to call as a subprocess:

```text
wcos-verify defs --source DIR --keys DIR [--highest-sequence N] [--last-time T] [--now T]
wcos-verify --version
```

Exit codes and stable lines:
- 0 verified: stdout `wcos-verify: ok sequence=<n> version=<v> key_id=<id> files=<n>`
- 1 rejected: empty stdout; stderr `wcos-verify: <code>: <message>`, codes as in Python
- 2 usage or internal error: stderr `wcos-verify: usage: ...` or `wcos-verify: io: ...`

This differs from the Python tools, which exit 2 on every failure (tjt5560's decision,
Dec 14, 2026). Any non-zero exit is a failure for the broker, but this needs a decision (Q5).
Output never echoes untrusted manifest text unescaped.

## 6. Dependency plan

| Crate | Licence (from crates.io metadata, to confirm from vendored files) | Why |
|---|---|---|
| `ed25519-dalek` (pure-Rust backend, no `rand`) | BSD-3-Clause | Ed25519 verification |
| `sha2` | MIT OR Apache-2.0 | SHA-256 for key ids and file hashes |
| `serde` + `serde_json` | MIT OR Apache-2.0 | JSON manifest parsing (with a duplicate-key check) |
| `base64` | MIT OR Apache-2.0 | signature and key file decoding |

Kept minimal: no async, no network, no CLI framework; transitive crates are checked too. Plan: pin exact versions in `Cargo.lock`, vendor into `security/rust-verifier/vendor/` with
`.cargo/config.toml` `source.vendored-sources`, build `--locked --offline`. Licences go into the
SBOM and are checked against the project's accepted licences. Note that `docs/DEPENDENCIES.md`
lists team deliverables, not licences, so the allow-list must come from `docs/OPEN_SOURCE.md` and
the clean-room guidelines, or be added (Q7). Vendoring needs crates.io access once; nothing is
downloaded until the gates land.

Toolchain on the box (checked Dec 15, 2026, 6:41 PM ET): `cargo 1.85.1 (d73d2caf9 2024-12-31)`,
`rustc 1.85.1 (4eb161250 2025-03-15)` (Debian `1.85.1+dfsg1-1+deb13u1`, x86_64), `clippy 0.1.85`,
`rustfmt 1.8.0`. `cargo-fuzz`, `rustup` and nightly are **not** installed; no local crate cache.
Nothing was installed.

## 7. Testing

- **Unit tests:** every schema rule, limit and error code (`unwrap`/`expect` only in tests).
- **Cross-check with Python:** a harness generates throwaway keys and definition sets at test
  time (like `tests/defs_fixtures.py`) and mutates them (byte flips, truncation, field changes, section 2 quirks). Python `verify_set` and `wcos-verify` must agree on accept/reject and
  error code for every case; any difference is a bug or a recorded Q1/Q2 decision.
- **Fuzz target from day one:** `fuzz_manifest` over manifest, signature and key bytes, asserting
  no panic and the invariants of `tests/fuzz_manifest.py`. `cargo-fuzz` needs nightly, which is not
  installed; until then a stable-toolchain harness seeded from the Python corpus can run in smoke (Q8).
- **No panics:** `#![forbid(unsafe_code)]` and `#![deny(clippy::unwrap_used, clippy::expect_used,
  clippy::panic)]` outside tests; `Result` and `?` everywhere (ADR-0004 section 5).
- **CLI smoke test:** exit codes and the exact stdout/stderr lines in section 5.

## 8. Open questions / decisions needed

1. **Q1 Parser parity:** must Rust reproduce Python `json` exactly (lone surrogate escapes, number
   literal edge cases), or do we first tighten the format to a documented subset?
2. **Q2 Python quirks:** keep or fix the trailing-newline regex match, Unicode digits in timestamps
   and non-canonical base64? Recommendation: fix both to ASCII-only strict matching before any real
   signed set exists.
3. **Q3 Key location:** move trust anchors from `/etc/wcos/security/keys` to read-only `/usr`
   (covered by dm-verity)? Who owns that change?
4. **Q4 Division of work:** confirm the verifier only returns verdicts and the broker keeps the A/B
   store; decide whether Python later calls the CLI or stays the reference.
5. **Q5 Exit codes:** 0/1/2 as proposed, or 0/2 to match the Python decision.
6. **Q6 OS slot manifests:** is a separate signed manifest needed at all, given the signed UKI with
   embedded dm-verity root hash? Needs Installer/Updates.
7. **Q7 Licence allow-list:** which document is meant by "checked against DEPENDENCIES.md", since
   `docs/DEPENDENCIES.md` has no licence list?
8. **Q8 Fuzz tooling:** install `cargo-fuzz` plus nightly (Testing/DevEx), or use a stable harness?
9. **Expired definitions:** coordinator interim position is warn, do not block; the verifier reports
   `expired` only in policy mode and the caller decides.
