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
fn has_dotdot_segment(raw: &[u8]) -> bool {
    raw.split(|&b| b == b'/' || b == b'\\')
        .any(|seg| seg == b"..")
}

fn is_virtual_fs_bytes(raw: &[u8]) -> bool {
    let trimmed = match raw.iter().position(|&b| b != b'/' && b != b'\\') {
        Some(pos) if pos > 0 => raw.get(pos..).unwrap_or_default(),
        _ => return false,
    };
    for root in [b"dev".as_slice(), b"proc".as_slice(), b"sys".as_slice()] {
        if trimmed == root {
            return true;
        }
        if let Some(rest) = trimmed.strip_prefix(root) {
            if matches!(rest.first(), Some(b'/' | b'\\')) {
                return true;
            }
        }
    }
    false
}

pub fn validate_safe_dir_path(path: &std::path::Path) -> Result<(), &'static str> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::path::Component;

    let raw = path.as_os_str().as_bytes();
    if raw.is_empty() || raw.iter().all(u8::is_ascii_whitespace) {
        return Err("path must not be empty");
    }
    if raw.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return Err("path contains ASCII control characters");
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) || has_dotdot_segment(raw) {
        return Err("path must not contain '..'");
    }
    let is_virtual = |p: &std::path::Path| {
        is_virtual_fs_bytes(p.as_os_str().as_bytes())
            || p == std::path::Path::new("/dev")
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
        if (meta.mode() & 0o444) == 0 {
            return Err("directory is not readable");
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
    if raw.is_empty()
        || raw.iter().all(u8::is_ascii_whitespace)
        || raw.iter().any(|&b| b < 0x20 || b == 0x7f)
        || has_dotdot_segment(raw)
        || is_virtual_fs_bytes(raw)
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid file path",
        ));
    }
    let lmeta = std::fs::symlink_metadata(path)?;
    if !lmeta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    if (lmeta.mode() & 0o444) == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "file is not readable",
        ));
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOCTTY)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || (meta.dev(), meta.ino()) != (lmeta.dev(), lmeta.ino()) {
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

/// Redact POSIX (`/home/<user>`, `/Users/<user>`, `/run/media/<user>`, `/media/<user>`,
/// `/mnt/<user>`) and Windows (`C:\Users\<user>`, `C:\\Users\\<user>`, `C:/Users/<user>`)
/// user-identifying path prefixes in diagnostic strings so stderr never leaks local usernames.
pub(crate) fn decode_pct_ascii(token: &str) -> String {
    let bytes = token.as_bytes();
    let mut out = String::with_capacity(token.len());
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            if let (Some(&u), Some(b'0'), Some(b'0'), Some(&h1), Some(&h2)) = (
                bytes.get(i + 1),
                bytes.get(i + 2),
                bytes.get(i + 3),
                bytes.get(i + 4),
                bytes.get(i + 5),
            ) {
                if matches!(u, b'u' | b'U') {
                    if let (Some(d1), Some(d2)) =
                        ((h1 as char).to_digit(16), (h2 as char).to_digit(16))
                    {
                        let val = ((d1 << 4) | d2) as u8;
                        if (0x21..=0x7E).contains(&val) {
                            out.push(val as char);
                            i = i.saturating_add(6);
                            continue;
                        }
                    }
                }
            }
            if let (Some(&h1), Some(&h2)) = (bytes.get(i + 1), bytes.get(i + 2)) {
                if let (Some(d1), Some(d2)) = ((h1 as char).to_digit(16), (h2 as char).to_digit(16))
                {
                    let val = ((d1 << 4) | d2) as u8;
                    if (0x21..=0x7E).contains(&val) {
                        out.push(val as char);
                        i = i.saturating_add(3);
                        continue;
                    }
                }
            }
        } else if b == b'&' {
            if let Some(tail) = token.get(i..) {
                const ENTITIES: [(&str, char); 6] = [
                    ("&#92;", '\\'),
                    ("&#47;", '/'),
                    ("&#x5c;", '\\'),
                    ("&#x2f;", '/'),
                    ("&bsol;", '\\'),
                    ("&sol;", '/'),
                ];
                let mut matched = false;
                for (ent, ch) in ENTITIES {
                    if tail
                        .get(..ent.len())
                        .is_some_and(|s| s.eq_ignore_ascii_case(ent))
                    {
                        out.push(ch);
                        i = i.saturating_add(ent.len());
                        matched = true;
                        break;
                    }
                }
                if matched {
                    continue;
                }
            }
        }
        if let Some(ch) = token.get(i..).and_then(|s| s.chars().next()) {
            out.push(ch);
            i = i.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }
    out
}

pub(crate) fn scrub_percent_encoded_tokens(text: &str, scrub: impl Fn(&str) -> String) -> String {
    if !text.contains('%') && !text.contains('\\') && !text.contains('&') {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    while let Some(rest) = text.get(i..) {
        if rest.is_empty() {
            break;
        }
        let Some(first) = rest.chars().next() else {
            break;
        };
        if first.is_whitespace() {
            let mut end = first.len_utf8();
            for ch in rest.get(end..).unwrap_or("").chars() {
                if !ch.is_whitespace() {
                    break;
                }
                end = end.saturating_add(ch.len_utf8());
            }
            if let Some(ws) = rest.get(..end) {
                out.push_str(ws);
            }
            i = i.saturating_add(end);
        } else {
            let mut end = first.len_utf8();
            for ch in rest.get(end..).unwrap_or("").chars() {
                if ch.is_whitespace() {
                    break;
                }
                end = end.saturating_add(ch.len_utf8());
            }
            if let Some(tok) = rest.get(..end) {
                if tok.contains('%') || tok.contains('\\') || tok.contains('&') {
                    let mut dec = decode_pct_ascii(tok);
                    for _ in 0..2 {
                        let nxt = decode_pct_ascii(&dec);
                        if nxt == dec {
                            break;
                        }
                        dec = nxt;
                    }
                    let sub = scrub(&dec);
                    if sub != dec {
                        out.push_str(&sub);
                    } else if dec.contains('\\') {
                        let norm = dec.replace('\\', "/");
                        let sub_norm = scrub(&norm);
                        if sub_norm != norm {
                            out.push_str(&sub_norm);
                        } else {
                            out.push_str(tok);
                        }
                    } else {
                        out.push_str(tok);
                    }
                } else {
                    out.push_str(tok);
                }
            }
            i = i.saturating_add(end);
        }
    }
    out
}

pub fn scrub_user_path(text: &str) -> String {
    let pre = scrub_percent_encoded_tokens(text, scrub_user_path_raw);
    scrub_user_path_raw(&pre)
}

fn scrub_user_path_raw(text: &str) -> String {
    const PREFIXES: [&str; 5] = ["/home/", "/Users/", "/run/media/", "/media/", "/mnt/"];
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    while let Some(rest) = text.get(i..) {
        if rest.is_empty() {
            break;
        }
        let mut matched_posix: Option<usize> = None;
        for pfx in PREFIXES {
            if rest
                .get(..pfx.len())
                .is_some_and(|s| s.eq_ignore_ascii_case(pfx))
            {
                matched_posix = Some(pfx.len());
                break;
            }
        }
        if matched_posix.is_none()
            && rest
                .get(..5)
                .is_some_and(|s| s.eq_ignore_ascii_case("/root"))
            && (i == 0
                || bytes.get(i.saturating_sub(1)).is_none_or(|&b| {
                    !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
                })
                || bytes
                    .get(..i)
                    .and_then(|pfx| pfx.get(pfx.len().checked_sub(16)?..))
                    .is_some_and(|tail| tail.eq_ignore_ascii_case(b"file://localhost")))
        {
            match bytes.get(i.saturating_add(5)) {
                Some(&b'/' | &b'\\') => {
                    matched_posix = Some(6);
                }
                None => {
                    out.push_str("/<user-dir>");
                    i = i.saturating_add(5);
                    continue;
                }
                Some(&next_b)
                    if !(next_b.is_ascii_alphanumeric() || matches!(next_b, b'_' | b'-')) =>
                {
                    out.push_str("/<user-dir>");
                    i = i.saturating_add(5);
                    continue;
                }
                _ => {}
            }
        }
        if let Some(pfx_len) = matched_posix {
            out.push_str("/<user-dir>");
            i = i.saturating_add(pfx_len);
            while let Some(&b) = bytes.get(i) {
                if matches!(b, b'/' | b'\\')
                    || b.is_ascii_whitespace()
                    || matches!(b, b'\'' | b'"' | b'`' | b':' | b';' | b',' | b')' | b']')
                {
                    break;
                }
                i = i.saturating_add(1);
            }
            continue;
        }
        if let (Some(&drive), Some(b':'), Some(&first_sep)) = (
            bytes.get(i),
            bytes.get(i.saturating_add(1)),
            bytes.get(i.saturating_add(2)),
        ) {
            if drive.is_ascii_alphabetic() && matches!(first_sep, b'\\' | b'/') {
                let (after_first, sep_str) =
                    if first_sep == b'\\' && bytes.get(i.saturating_add(3)) == Some(&b'\\') {
                        (i.saturating_add(4), "\\\\")
                    } else if first_sep == b'\\' {
                        (i.saturating_add(3), "\\")
                    } else {
                        (i.saturating_add(3), "/")
                    };
                let users_end = after_first.saturating_add(5);
                if text
                    .get(after_first..users_end)
                    .is_some_and(|s| s.eq_ignore_ascii_case("Users"))
                    && text
                        .get(users_end..)
                        .is_some_and(|s| s.starts_with(sep_str))
                {
                    out.push_str("/<user-dir>");
                    i = users_end.saturating_add(sep_str.len());
                    while let Some(&b) = bytes.get(i) {
                        if b == b'\\'
                            || b == b'/'
                            || b.is_ascii_whitespace()
                            || matches!(b, b'\'' | b'"' | b'`' | b':' | b';' | b',' | b')' | b']')
                        {
                            break;
                        }
                        i = i.saturating_add(1);
                    }
                    continue;
                }
            }
        }
        if let Some(ch) = rest.chars().next() {
            out.push(ch);
            i = i.saturating_add(ch.len_utf8());
        } else {
            break;
        }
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
        assert!(validate_safe_dir_path(Path::new("/tmp\\..\\etc")).is_err());
        assert!(validate_safe_dir_path(Path::new("//proc/self")).is_err());
        assert!(validate_safe_dir_path(Path::new("///dev/null")).is_err());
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
            "err at /home/{fake}/keys /run/media/{fake}/usb /mnt/{fake}/iso C:\\Users\\{fake}\\defs C:/Users/{fake}/k"
        ));
        assert!(!s.contains(&fake));
        assert!(s.contains("/<user-dir>/keys"));
        assert!(s.contains("/<user-dir>/usb"));
        assert!(s.contains("/<user-dir>/iso"));
        assert!(s.contains("/<user-dir>\\defs"));
        assert!(s.contains("/<user-dir>/k"));
        let mixed = scrub_user_path(&format!(
            "err /HOME/{fake}/x /ROOT/{fake}/y /rootfs-wine/bin/wine"
        ));
        assert!(!mixed.contains(&fake));
        assert!(mixed.contains("/<user-dir>/x"));
        assert!(mixed.contains("/<user-dir>/y"));
        assert!(mixed.contains("/rootfs-wine/bin/wine"));
        let bare = scrub_user_path("at /root /ROOT. (/root) [/root] {/root} /root& /root= /root~ /rootfs/etc/fstab /root-cert.pem");
        assert!(!bare.contains("/root "));
        assert!(!bare.contains("/ROOT."));
        assert!(!bare.contains("(/root)"));
        assert!(!bare.contains("[/root]"));
        assert!(!bare.contains("{/root}"));
        assert!(!bare.contains("/root&"));
        assert!(!bare.contains("/root="));
        assert!(!bare.contains("/root~"));
        assert!(bare.contains("/rootfs/etc/fstab"));
        assert!(bare.contains("/root-cert.pem"));
        assert_eq!(scrub_user_path("/root"), "/<user-dir>");
        let uri = scrub_user_path("file://localhost/root/secret.txt file://localhost/root file://localhost/rootfs/etc/fstab file://localhost/root-cert.pem");
        assert!(!uri.contains("localhost/root/"));
        assert!(!uri.contains("localhost/root "));
        assert!(uri.contains("file://localhost/<user-dir>"));
        assert!(uri.contains("file://localhost/rootfs/etc/fstab"));
        assert!(uri.contains("file://localhost/root-cert.pem"));
        let enc = scrub_user_path("/home%2Falice/x /home%2falice/x %2Fhome%2Falice/x file:///%72oot/secret.txt file:///%72ootfs/etc/fstab /%72oot-cert.pem");
        assert!(!enc.to_ascii_lowercase().contains("alice"));
        assert!(!enc.contains("%72oot/"));
        assert!(enc.contains("file:///%72ootfs/etc/fstab"));
        assert!(enc.contains("/%72oot-cert.pem"));
        let dbl = scrub_user_path("/home%252Falice/x /home%252falice/x %252Fhome%252Falice/x file:///%2572oot/secret.txt %252Frootfs/etc/os-release file:///%2572ootfs/etc/os-release %252Froot-cert.pem 100%2525 ok");
        assert!(!dbl.to_ascii_lowercase().contains("alice"));
        assert!(!dbl.contains("%2572oot/"));
        assert!(dbl.contains("%252Frootfs/etc/os-release"));
        assert!(dbl.contains("file:///%2572ootfs/etc/os-release"));
        assert!(dbl.contains("%252Froot-cert.pem"));
        assert!(dbl.contains("100%2525 ok"));
        let bsl = scrub_user_path("/home%5Calice/x /home%5calice/x %5Chome%5Calice%5Cx file:///%5Croot%5Csecret.txt /home%255Calice/x /%5Crootfs /rootfs%5Cetc /root-cert.pem");
        assert!(!bsl.to_ascii_lowercase().contains("alice"));
        assert!(!bsl.contains("%5Croot%5C"));
        assert!(bsl.contains("/%5Crootfs"));
        assert!(bsl.contains("/rootfs%5Cetc"));
        assert!(bsl.contains("/root-cert.pem"));
        let lit = scrub_user_path("/home\\alice/x /home\\alice\\Documents\\notes.txt \\home\\alice\\x /Users\\alice\\x \\Users\\alice\\x /root\\secret.txt /rootfs /root-cert.pem /rootfs\\etc");
        assert!(!lit.to_ascii_lowercase().contains("alice"));
        assert!(!lit.contains("/root\\"));
        assert!(!lit.contains("secret.txt"));
        let lit_uri = scrub_user_path("file:///root\\secret.txt /rootfs\\etc");
        assert!(!lit_uri.contains("secret.txt"));
        assert!(lit_uri.contains("/rootfs\\etc"));
        let enc_rt = scrub_user_path(
            "/root%5csecret.txt /root%2fsecret.txt /root%255csecret.txt /rootfs%5cetc",
        );
        assert!(!enc_rt.contains("secret.txt"));
        assert!(enc_rt.contains("/rootfs%5cetc"));
        let uni = scrub_user_path("/home%u005calice/x /home%u002falice/x /home&#92;alice/x /home&bsol;alice/x /root%u005csecret.txt /root&#92;secret.txt /rootfs /root-cert.pem /rootfs\\etc /rootfs%u005cetc");
        assert!(!uni.to_ascii_lowercase().contains("alice"));
        assert!(!uni.contains("secret.txt"));
        assert!(uni.contains("/rootfs "));
        assert!(uni.contains("/root-cert.pem"));
        assert!(uni.contains("/rootfs\\etc"));
        assert!(uni.contains("/rootfs%u005cetc"));
        assert!(lit.contains("/rootfs "));
        assert!(lit.contains("/root-cert.pem"));
        assert!(lit.contains("/rootfs\\etc"));
    }
}
