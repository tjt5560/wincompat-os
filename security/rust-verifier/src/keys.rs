// SPDX-License-Identifier: MPL-2.0
//! Trust anchors: `<key_id>.pub` files in a read-only directory, `<key_id>.revoked` markers.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::error::{Code, VerifyError};
use crate::manifest::{is_key_id, parse_key_file, MAX_KEYFILE};

/// Default trust-anchor directory: inside the verified, read-only `/usr`.
pub const DEFAULT_KEYS_DIR: &str = "/usr/lib/wcos/security/keys";

/// Hard upper bound on entries scanned in a trust-anchor directory.
pub const MAX_KEY_DIR_ENTRIES: usize = 1024;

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
                format!(
                    "cannot read key directory {}: {e}",
                    crate::scrub_user_path(&dir.display().to_string())
                ),
            )
        };
        if let Err(reason) = crate::validate_safe_dir_path(dir) {
            return Err(VerifyError::new(
                Code::Io,
                format!("invalid key directory: {reason}"),
            ));
        }
        let mut names = Vec::new();
        for entry in fs::read_dir(dir).map_err(io)? {
            if names.len() >= MAX_KEY_DIR_ENTRIES {
                return Err(VerifyError::new(
                    Code::Corrupt,
                    format!("key directory exceeds {MAX_KEY_DIR_ENTRIES} entries"),
                ));
            }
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
            if (meta.mode() & 0o444) == 0 {
                return Err(VerifyError::new(
                    Code::Io,
                    format!("key file '{shown}' is not readable"),
                ));
            }
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(
                    libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOCTTY,
                )
                .open(&path)
                .map_err(|e| {
                    if e.raw_os_error() == Some(libc::ELOOP) {
                        VerifyError::new(Code::Corrupt, format!("bad key file name '{shown}'"))
                    } else {
                        io(e)
                    }
                })?;
            let fd_meta = file.metadata().map_err(io)?;
            if !fd_meta.file_type().is_file()
                || (fd_meta.dev(), fd_meta.ino()) != (meta.dev(), meta.ino())
            {
                return Err(VerifyError::new(
                    Code::Corrupt,
                    format!("bad key file name '{shown}'"),
                ));
            }
            if (fd_meta.mode() & 0o444) == 0 {
                return Err(VerifyError::new(
                    Code::Io,
                    format!("key file '{shown}' is not readable"),
                ));
            }
            let mut data = Vec::new();
            file.take((MAX_KEYFILE as u64).saturating_add(1))
                .read_to_end(&mut data)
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
                format!(
                    "no usable trusted keys in {}",
                    crate::scrub_user_path(&dir.display().to_string())
                ),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_key_dirs_and_entry_flood() {
        assert_eq!(TrustKeys::load(Path::new("")).unwrap_err().code(), Code::Io);
        assert_eq!(
            TrustKeys::load(Path::new("/tmp/../etc"))
                .unwrap_err()
                .code(),
            Code::Io
        );
        assert_eq!(
            TrustKeys::load(Path::new("/proc/self")).unwrap_err().code(),
            Code::Io
        );
        assert_eq!(
            TrustKeys::load(Path::new("/tmp/a\x07b"))
                .unwrap_err()
                .code(),
            Code::Io
        );

        let dir = std::env::temp_dir().join(format!("wcos-keys-flood-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        for i in 0..=MAX_KEY_DIR_ENTRIES {
            fs::write(dir.join(format!("n{i:04}.txt")), b"").unwrap();
        }
        assert_eq!(TrustKeys::load(&dir).unwrap_err().code(), Code::Corrupt);
        let _ = fs::remove_dir_all(&dir);
    }
}
