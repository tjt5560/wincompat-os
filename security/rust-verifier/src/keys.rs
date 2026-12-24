// SPDX-License-Identifier: MPL-2.0
//! Trust anchors: `<key_id>.pub` files in a read-only directory, `<key_id>.revoked` markers.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::error::{Code, VerifyError};
use crate::manifest::{is_key_id, parse_key_file, MAX_KEYFILE};

/// Default trust-anchor directory: inside the verified, read-only `/usr`.
pub const DEFAULT_KEYS_DIR: &str = "/usr/lib/wcos/security/keys";

/// First 8 bytes of SHA-256 of the raw public key, as 16 lowercase hex characters.
pub fn key_id_of(public_key: &[u8; 32]) -> String {
    let digest = Sha256::digest(public_key);
    crate::hex_lower(digest.get(..8).unwrap_or_default())
}

/// Trusted Ed25519 public keys by key id; revoked keys are never present.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustKeys {
    keys: BTreeMap<String, [u8; 32]>,
}

impl TrustKeys {
    /// Build from raw public keys (ids computed). For tests and embedding callers.
    pub fn from_public_keys<I: IntoIterator<Item = [u8; 32]>>(keys: I) -> Self {
        TrustKeys {
            keys: keys.into_iter().map(|k| (key_id_of(&k), k)).collect(),
        }
    }

    /// Load a key directory whole or not at all, like the Python `load_keys`.
    /// Errors: `io` (directory unreadable), `corrupt` (bad name, non-regular file, bad key,
    /// id mismatch), `unknown_key` (no usable key left).
    pub fn load(dir: &Path) -> Result<Self, VerifyError> {
        let io = |e: std::io::Error| {
            VerifyError::new(
                Code::Io,
                format!("cannot read key directory {}: {e}", dir.display()),
            )
        };
        let mut names = Vec::new();
        for entry in fs::read_dir(dir).map_err(io)? {
            names.push(entry.map_err(io)?.file_name());
        }
        names.sort();
        let mut keys = BTreeMap::new();
        for name in names {
            let bytes = name.as_bytes();
            let Some(kid) = bytes.strip_suffix(b".pub") else {
                continue;
            };
            let path = dir.join(&name);
            let shown = bytes.escape_ascii();
            if !is_key_id(kid) {
                return Err(VerifyError::new(
                    Code::Corrupt,
                    format!("bad key file name '{shown}'"),
                ));
            }
            let meta = fs::symlink_metadata(&path).map_err(io)?;
            if !meta.file_type().is_file() {
                return Err(VerifyError::new(
                    Code::Corrupt,
                    format!("bad key file name '{shown}'"),
                ));
            }
            let mut data = Vec::new();
            fs::File::open(&path)
                .and_then(|f| f.take(MAX_KEYFILE as u64 + 1).read_to_end(&mut data))
                .map_err(io)?;
            let raw = parse_key_file(&data)?;
            let kid = String::from_utf8_lossy(kid).into_owned();
            if key_id_of(&raw) != kid {
                return Err(VerifyError::new(
                    Code::Corrupt,
                    format!("key file {kid}.pub does not match its id"),
                ));
            }
            let revoked = dir.join(format!("{kid}.revoked"));
            if fs::symlink_metadata(revoked).is_err() {
                keys.insert(kid, raw);
            }
        }
        if keys.is_empty() {
            return Err(VerifyError::new(
                Code::UnknownKey,
                format!("no usable trusted keys in {}", dir.display()),
            ));
        }
        Ok(TrustKeys { keys })
    }

    /// The raw key for an id, if trusted.
    pub fn get(&self, key_id: &str) -> Option<&[u8; 32]> {
        self.keys.get(key_id)
    }

    /// Number of usable keys.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// True if no key is usable.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}
