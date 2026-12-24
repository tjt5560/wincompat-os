// SPDX-License-Identifier: MPL-2.0
//! `wcos-verify`: verifies WCOS signed definition bundles (S6 format) and returns a verdict.
//!
//! It never installs, writes or signs anything. Order of checks, as in the Python reference
//! (`security/scanner-proto/definitions.py`): manifest size, signature file, key lookup,
//! Ed25519 signature over `DOMAIN + manifest bytes` (before any parsing), strict manifest
//! parse, manifest `key_id` equals signer, `min_engine`; then, with a [`Policy`], clock,
//! expiry, not-yet-valid and rollback; then every listed file's size and SHA-256.
//! See `security/rust-verifier/DESIGN.md`.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

mod b64;
mod error;
pub mod json;
mod keys;
mod manifest;
mod verify;

pub use error::{Code, VerifyError};
pub use keys::{key_id_of, TrustKeys, DEFAULT_KEYS_DIR};
pub use manifest::{
    is_allowed_path, parse_key_file, parse_manifest, parse_sig_file, parse_ts, FileEntry, Manifest,
    CLOCK_SKEW, DOMAIN, ENGINE_API, FORMAT, MAX_FILES, MAX_FILE_SIZE, MAX_KEYFILE, MAX_MANIFEST,
    MAX_SEQUENCE, MAX_SIG, MAX_TOTAL, MAX_VALIDITY, SIG_MAGIC,
};
pub use verify::{check_policy, ed25519_verify, verify_and_parse, verify_bundle, Policy};

/// Lowercase hex of bytes.
pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        s.push(char::from(
            HEX.get(usize::from(b >> 4)).copied().unwrap_or(b'0'),
        ));
        s.push(char::from(
            HEX.get(usize::from(b & 15)).copied().unwrap_or(b'0'),
        ));
    }
    s
}

/// Canonical base64 helpers, exposed for tests and the fuzz harness.
pub mod base64 {
    pub use crate::b64::{decode_canonical, encode};
}
