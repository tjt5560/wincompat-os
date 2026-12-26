<!-- SPDX-License-Identifier: MPL-2.0 -->
# Rust signed-update and definition verifier: design note

Status: implemented Dec 15, 2026 (section 9); the design text below is kept as written. Originally: design only, Dec 15, 2026. tjt5560 approved this as the first Rust component (relayed by the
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

Tightened format (decided and applied to the Python verifier on Dec 15, 2026; Rust must match):
- Every regex-checked field is matched in full, so no value may end in a newline (`path`, `version`,
  `license`, `source`, `sha256`, `key_id`, timestamps, key-file names). Python now uses `fullmatch`.
- Timestamps and digit fields take ASCII digits `0-9` only.
- Base64 in `manifest.sig` and key files is canonical: strict decode, re-encode, compare.
- Lone surrogates anywhere in decoded JSON strings or keys are rejected, as is non-UTF-8 input.
  A UTF-8 BOM stays rejected; trailing whitespace after the JSON stays accepted.
- A rule-file name is at most 100 characters before `.yar`/`.yara`, as DEFINITIONS_UPDATE.md says.
`tests/test_definitions.py` (`TightenedFormat`) has a regression test for each rule.

## 3. Key handling

- **Trust anchors** are public keys only, shipped in the verified read-only `/usr`
  (`/usr/lib/wcos/security/keys/`), so the signed UKI and dm-verity vouch for them (M1 spec
  section 2). Since Dec 15, 2026 this is also the Python default (was `/etc/wcos/security/keys`,
  which is writable); `--keys DIR` still overrides it.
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
  time (like `tests/defs_fixtures.py`) and mutates them (byte flips, truncation, field changes, tightened-format cases). Python `verify_set` and `wcos-verify` must agree on accept/reject and
  error code for every case; any difference is a bug or a recorded Q1/Q2 decision.
- **Fuzz target from day one:** `fuzz_manifest` over manifest, signature and key bytes, asserting
  no panic and the invariants of `tests/fuzz_manifest.py`. Per Testing, it is a plain
  `libfuzzer-sys` harness under the crate's `fuzz/` folder, built on stable Rust 1.85.1, with a
  checked-in seed corpus. `cargo-fuzz` and nightly are not needed.
- **No panics:** `#![forbid(unsafe_code)]` and `#![deny(clippy::unwrap_used, clippy::expect_used,
  clippy::panic)]` outside tests; `Result` and `?` everywhere (ADR-0004 section 5).
- **CLI smoke test:** exit codes and the exact stdout/stderr lines in section 5.

## 8. Open questions / decisions needed

Resolved on Dec 15, 2026:
- **Q1/Q2 Parser parity and Python quirks:** the format is tightened (section 2): full matches, ASCII
  digits, canonical base64, no lone surrogates, no non-UTF-8, rule names of at most 100 characters.
  The Python verifier enforces it now; Rust must accept exactly the same inputs.
- **Q3 Key location:** trust anchors live in `/usr/lib/wcos/security/keys`; the Python default moved
  there, and `--keys` overrides still work.
- **Q8 Fuzz tooling:** a plain `libfuzzer-sys` harness under `fuzz/`, on stable 1.85.1, with a
  checked-in seed corpus (per Testing).

Still open:
4. **Q4 Division of work:** confirm the verifier only returns verdicts and the broker keeps the A/B
   store; decide whether Python later calls the CLI or stays the reference.
5. **Q5 Exit codes:** 0/1/2 as proposed, or 0/2 to match the Python decision.
6. **Q6 OS slot manifests:** is a separate signed manifest needed at all, given the signed UKI with
   embedded dm-verity root hash? Needs Installer/Updates.
7. **Q7 Licence allow-list:** which document is meant by "checked against DEPENDENCIES.md", since
   `docs/DEPENDENCIES.md` has no licence list?
9. **Expired definitions:** coordinator interim position is warn, do not block; the verifier reports
   `expired` only in policy mode and the caller decides.

## 9. Implementation (Dec 15, 2026)

- **Layout:** `src/` (library `wcos_verify` plus the `wcos-verify` binary), `tests/` (Rust tests and
  `parity.py`), `fuzz/` (libfuzzer-sys target `fuzz_manifest`, seed corpus in `fuzz/corpus/fuzz_manifest/`),
  `vendor/` (every dependency, for `--offline --locked`), `.cargo/config.toml` (vendored source).
- **Dependencies:** ed25519-dalek 2.2.0 (no default features), sha2 0.10.9, libc 0.2.191 (open-flag constants
  only). No serde or base64 crate: a hand-written strict JSON reader and canonical base64 accept exactly what
  the Python verifier accepts. Every vendored crate has a row in docs/LICENSE_ALLOWLIST.md section 2. Three
  upstream example `.pem` files in `vendor/ed25519-2.2.3/tests/` are removed (the repo ignores `*.pem`), and
  dropped from that crate's `.cargo-checksum.json` file list; the package checksum is unchanged.
- **Parity with Python:** `PYTHONDONTWRITEBYTECODE=1 python3 security/rust-verifier/tests/parity.py` runs
  each case through Python (`verify_set`, or `DefinitionStore.apply` for policy cases) and the CLI, with a
  throwaway key, and requires the same verdict and error code. Differences found and fixed while building it:
  a directory where a file is expected is `io` in Python (an `OSError` from `fdopen`), so Rust returns `io` too.
- **Exit codes:** 0/1/2 as in section 5 (Q5 still open): `io` is 2, every other code is 1.
- **Signature check:** `verify_strict` (canonical S, no small-order key or R). It accepts every signature the
  publisher's normal signing makes; it can only be stricter than OpenSSL for crafted small-order keys, which a
  trust anchor never is.
- **Symlinks:** each directory below the set is opened with `O_DIRECTORY|O_NOFOLLOW` and the next component is
  resolved through `/proc/self/fd/N`, so a swapped directory is not followed. Without `/proc` a path walk with
  the same flags is used, which leaves a small swap window between steps; the broker's re-verify of the staged
  copy still covers it.
- **Not done here:** OS slot manifests (Q6). (The smoke entry for `parity.py` landed as
  `security.rust-verifier.parity`; the broker integration is section 10.)

## 10. Follow-up (Dec 16, 2026)

- **Broker backend (Q4):** `definitions.RustVerifier` in `security/scanner-proto/` runs this CLI on the staged
  copy during `DefinitionStore.apply` (`wcos_defs.py apply --rust-verifier BIN`). Optional; Python stays the
  default and the reference and keeps the A/B store, `state.json` and rollback. The update is installed only if
  both accept it and agree on sequence, version, key_id and file count. A missing, non-absolute or non-executable
  binary, a timeout, a signal, exit 2 or unparseable output is `verifier_unavailable`; Rust rejecting what Python
  accepted, or different metadata, is `verifier_disagree`. Both reject the update (fail closed). Tests:
  `security/scanner-proto/tests/test_rust_verifier_backend.py` (fake binaries for every failure mode, plus the
  real binary built offline when cargo is present).
- **Vendor trim:** fiat-crypto, getrandom and r-efi are stubs (only needed for a cfg or targets WCOS never builds);
  the vendor folder went from 17,105,547 to 12,929,613 bytes. Method and table: docs/LICENSE_ALLOWLIST.md,
  "Trimmed vendored set"; script: `tools/stub_vendored_crate.py`.
