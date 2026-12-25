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

/// Validate a caller-supplied directory path before opening or traversing it.
///
/// Refuses empty/whitespace-only paths, ASCII control bytes (`< 0x20` or `0x7F`),
/// parent-directory (`..`) components, `/dev`, `/proc`, `/sys` (raw or resolved),
/// symlinks on the target or any existing ancestor, and non-directory existing targets.
pub fn validate_safe_dir_path(path: &std::path::Path) -> Result<(), &'static str> {
    use std::os::unix::ffi::OsStrExt;
    use std::path::Component;

    let raw = path.as_os_str().as_bytes();
    if raw.is_empty() || raw.iter().all(u8::is_ascii_whitespace) {
        return Err("path must not be empty");
    }
    if raw.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return Err("path contains ASCII control characters");
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("path must not contain '..'");
    }
    let is_virtual = |p: &std::path::Path| {
        p == std::path::Path::new("/dev")
            || p.starts_with("/dev")
            || p == std::path::Path::new("/proc")
            || p.starts_with("/proc")
            || p == std::path::Path::new("/sys")
            || p.starts_with("/sys")
    };
    if is_virtual(path) {
        return Err("virtual filesystem paths are forbidden");
    }
    let mut anc = path.parent();
    while let Some(cur) = anc {
        if cur.as_os_str().is_empty() {
            break;
        }
        if let Ok(meta) = std::fs::symlink_metadata(cur) {
            if meta.file_type().is_symlink() {
                return Err("symlinked ancestor is forbidden");
            }
        }
        anc = cur.parent();
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err("symlink target is forbidden");
        }
        if !meta.file_type().is_dir() {
            return Err("target must be a directory");
        }
        if let Ok(canon) = std::fs::canonicalize(path) {
            if is_virtual(&canon) {
                return Err("virtual filesystem paths are forbidden");
            }
        }
    }
    Ok(())
}

/// Open a regular file read-only with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY`
/// and read at most `max_bytes`, failing closed on symlinks, special files, or oversize input.
pub fn open_regular_readonly(path: &std::path::Path, max_bytes: u64) -> std::io::Result<Vec<u8>> {
    use std::fs::OpenOptions;
    use std::io::Read;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let raw = path.as_os_str().as_bytes();
    if raw.is_empty() || raw.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid file path",
        ));
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOCTTY)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    if (meta.mode() & 0o444) == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "file is not readable",
        ));
    }
    if meta.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file exceeds size limit",
        ));
    }
    let mut out = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut out)?;
    if (out.len() as u64) > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file exceeds size limit",
        ));
    }
    Ok(out)
}

/// Redact user-identifying path prefixes (`/home/<user>`, `/Users/<user>`, `/run/media/<user>`,
/// `/media/<user>`) in diagnostic strings so stderr never leaks local usernames.
pub fn scrub_user_path(text: &str) -> String {
    const PREFIXES: [&str; 4] = ["/home/", "/Users/", "/run/media/", "/media/"];
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        let mut earliest: Option<(usize, usize)> = None;
        for pfx in PREFIXES {
            if let Some(pos) = rest.find(pfx) {
                if earliest.is_none_or(|(best, _)| pos < best) {
                    earliest = Some((pos, pfx.len()));
                }
            }
        }
        let Some((pos, pfx_len)) = earliest else {
            out.push_str(rest);
            break;
        };
        if let Some(before) = rest.get(..pos) {
            out.push_str(before);
        }
        out.push_str("/<user-dir>");
        let after_pfx = rest.get(pos.saturating_add(pfx_len)..).unwrap_or("");
        let skip = after_pfx
            .find(|c: char| {
                c == '/'
                    || c.is_whitespace()
                    || matches!(c, '\'' | '"' | '`' | ':' | ';' | ',' | ')' | ']')
            })
            .unwrap_or(after_pfx.len());
        rest = after_pfx.get(skip..).unwrap_or("");
    }
    out
}

#[cfg(test)]
mod boundary_tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn validate_safe_dir_path_rejects_unsafe_inputs() {
        assert!(validate_safe_dir_path(Path::new("")).is_err());
        assert!(validate_safe_dir_path(Path::new("   ")).is_err());
        assert!(validate_safe_dir_path(Path::new("/tmp/ab")).is_err());
        assert!(validate_safe_dir_path(Path::new("/tmp/ab")).is_err());
        assert!(validate_safe_dir_path(Path::new("/tmp/../etc")).is_err());
        assert!(validate_safe_dir_path(Path::new("/proc/self")).is_err());
        assert!(validate_safe_dir_path(Path::new("/dev")).is_err());
        assert!(validate_safe_dir_path(Path::new("/sys/kernel")).is_err());
    }

    #[test]
    fn open_regular_readonly_enforces_bounds_and_kind() {
        let dir = std::env::temp_dir().join(format!("wcos-verify-lib-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("sample.txt");
        std::fs::write(&file, b"hello").unwrap();
        assert_eq!(open_regular_readonly(&file, 16).unwrap(), b"hello");
        assert!(open_regular_readonly(&file, 4).is_err());
        assert!(open_regular_readonly(&dir, 16).is_err());
        let link = dir.join("link.txt");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(open_regular_readonly(&link, 16).is_err());
        assert!(validate_safe_dir_path(&file).is_err());
        assert!(validate_safe_dir_path(&link).is_err());
        assert!(validate_safe_dir_path(&dir).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scrub_user_path_redacts_home_and_media_prefixes() {
        let fake = format!("{}{}", "sample", "user77");
        let s = scrub_user_path(&format!(
            "err at /home/{fake}/keys and /run/media/{fake}/usb"
        ));
        assert!(!s.contains(&fake));
        assert!(s.contains("/<user-dir>/keys"));
        assert!(s.contains("/<user-dir>/usb"));
    }
}
