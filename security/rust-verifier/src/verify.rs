// SPDX-License-Identifier: MPL-2.0
//! Signature check, apply-time policy and on-disk bundle verification.

use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::error::{Code, VerifyError};
use crate::keys::TrustKeys;
use crate::manifest::{
    parse_manifest, parse_sig_file, Manifest, CLOCK_SKEW, DOMAIN, ENGINE_API, MAX_FILES,
    MAX_FILE_SIZE, MAX_MANIFEST, MAX_SIG,
};

/// Apply-time policy inputs, supplied by the caller (the broker keeps the A/B store state).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    /// Highest sequence ever applied; never lowered.
    pub highest_sequence: u64,
    /// Last time (Unix seconds) definitions were applied.
    pub last_time: i64,
    /// Current time (Unix seconds).
    pub now: i64,
}

/// True only for a valid Ed25519 signature (strict verification: canonical S, no small-order
/// key or R). Never fails loudly: a key that is not a valid point simply does not verify.
pub fn ed25519_verify(public_key: &[u8; 32], signature: &[u8; 64], message: &[u8]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(public_key) else {
        return false;
    };
    vk.verify_strict(message, &Signature::from_bytes(signature))
        .is_ok()
}

/// Signature first (over the exact bytes), then the strict parse.
pub fn verify_and_parse(
    manifest: &[u8],
    sig_file: &[u8],
    keys: &TrustKeys,
) -> Result<Manifest, VerifyError> {
    if manifest.len() > MAX_MANIFEST {
        return Err(VerifyError::new(Code::BadManifest, "manifest too large"));
    }
    let (kid, sig) = parse_sig_file(sig_file)?;
    let Some(public_key) = keys.get(&kid) else {
        return Err(VerifyError::new(
            Code::UnknownKey,
            format!("manifest is signed by unknown or revoked key {kid}"),
        ));
    };
    let mut msg = Vec::with_capacity(DOMAIN.len().saturating_add(manifest.len()));
    msg.extend_from_slice(DOMAIN);
    msg.extend_from_slice(manifest);
    if !ed25519_verify(public_key, &sig, &msg) {
        return Err(VerifyError::new(
            Code::BadSignature,
            "signature does not match the manifest",
        ));
    }
    let m = parse_manifest(manifest)?;
    if m.key_id != kid {
        return Err(VerifyError::new(
            Code::BadManifest,
            "manifest key_id differs from the signing key",
        ));
    }
    if m.min_engine > ENGINE_API {
        return Err(VerifyError::new(
            Code::UnsupportedEngine,
            format!(
                "definitions need engine API {}, have {ENGINE_API}",
                m.min_engine
            ),
        ));
    }
    Ok(m)
}

/// Apply-time policy, in the Python `DefinitionStore.apply` order: clock, expired, not yet valid, rollback.
pub fn check_policy(m: &Manifest, p: &Policy) -> Result<(), VerifyError> {
    if p.now < p.last_time.saturating_sub(CLOCK_SKEW) {
        return Err(VerifyError::new(
            Code::Clock,
            "the system clock is behind the last time definitions were applied; refusing",
        ));
    }
    if m.expires_ts <= p.now {
        return Err(VerifyError::new(
            Code::Expired,
            format!("manifest expired at {}", m.expires),
        ));
    }
    if m.created_ts > p.now.saturating_add(CLOCK_SKEW) {
        return Err(VerifyError::new(
            Code::NotYetValid,
            format!("manifest is dated {}, in the future", m.created),
        ));
    }
    if m.sequence <= p.highest_sequence {
        return Err(VerifyError::new(
            Code::Rollback,
            format!(
                "sequence {} is not newer than {} (replay or downgrade)",
                m.sequence, p.highest_sequence
            ),
        ));
    }
    Ok(())
}

fn fd_path(f: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", f.as_raw_fd()))
}

/// Open `root/rel` read-only without following a symlink in any component below `root`.
/// Each directory is opened with O_DIRECTORY|O_NOFOLLOW and the next component is resolved
/// through that open descriptor (via /proc/self/fd), so a directory swapped for a symlink after
/// the check is not followed. The last component is opened with O_NOFOLLOW|O_NONBLOCK, so a
/// FIFO cannot block. Without /proc, a path walk with lstat checks is used (small race window,
/// documented in DESIGN.md).
fn is_safe_rel_path(rel: &str) -> bool {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.ends_with('/')
        || rel.contains('\\')
        || rel.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return false;
    }
    rel.split('/')
        .all(|c| !c.is_empty() && c != "." && c != "..")
}

fn open_under(root: &Path, rel: &str) -> std::io::Result<File> {
    if !is_safe_rel_path(rel) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid relative bundle path",
        ));
    }
    let mut comps: Vec<&str> = rel.split('/').collect();
    let Some(last) = comps.pop() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "empty relative bundle path",
        ));
    };
    let dir_flags = libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NOCTTY;
    let file_flags = libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOCTTY;
    let root_dir = OpenOptions::new()
        .read(true)
        .custom_flags(dir_flags)
        .open(root)?;
    if Path::new("/proc/self/fd").is_dir() {
        let mut cur = root_dir;
        for c in comps {
            cur = OpenOptions::new()
                .read(true)
                .custom_flags(dir_flags)
                .open(fd_path(&cur).join(c))?;
        }
        return OpenOptions::new()
            .read(true)
            .custom_flags(file_flags)
            .open(fd_path(&cur).join(last));
    }
    let mut p = root.to_path_buf();
    for c in comps {
        p.push(c);
        OpenOptions::new()
            .read(true)
            .custom_flags(dir_flags)
            .open(&p)?;
    }
    p.push(last);
    OpenOptions::new()
        .read(true)
        .custom_flags(file_flags)
        .open(p)
}

/// Bounded read of a regular file (manifest or signature). Open failure or oversize is `io`;
/// a directory is `io` and any other non-regular file `file_mismatch`, as in the Python `read_exact`.
fn read_small(root: &Path, rel: &str, limit: usize) -> Result<Vec<u8>, VerifyError> {
    let f = open_under(root, rel)
        .map_err(|e| VerifyError::new(Code::Io, format!("cannot open {rel}: {e}")))?;
    let meta = f
        .metadata()
        .map_err(|e| VerifyError::new(Code::Io, format!("cannot stat {rel}: {e}")))?;
    // Python opens a directory, then fails in fdopen with IsADirectoryError, an OSError: io.
    if meta.is_dir() {
        return Err(VerifyError::new(Code::Io, format!("{rel} is a directory")));
    }
    if !meta.file_type().is_file() {
        return Err(VerifyError::new(
            Code::FileMismatch,
            format!("{rel} is not a regular file"),
        ));
    }
    if (meta.mode() & 0o444) == 0 {
        return Err(VerifyError::new(Code::Io, format!("{rel} is not readable")));
    }
    let mut data = Vec::new();
    f.take((limit as u64).saturating_add(1))
        .read_to_end(&mut data)
        .map_err(|e| VerifyError::new(Code::Io, format!("cannot read {rel}: {e}")))?;
    if data.len() > limit {
        return Err(VerifyError::new(
            Code::Io,
            format!("{rel} has the wrong size"),
        ));
    }
    Ok(data)
}

/// Stream a listed file: it must be a regular file of exactly `size` bytes with this SHA-256.
fn check_listed(root: &Path, rel: &str, size: u64, sha256: &str) -> Result<(), VerifyError> {
    let mismatch = |msg: String| VerifyError::new(Code::FileMismatch, msg);
    let f = open_under(root, rel).map_err(|e| mismatch(format!("cannot open {rel}: {e}")))?;
    let meta = f
        .metadata()
        .map_err(|e| mismatch(format!("cannot stat {rel}: {e}")))?;
    // Python opens a directory, then fails in fdopen with IsADirectoryError, an OSError: io.
    if meta.is_dir() {
        return Err(VerifyError::new(Code::Io, format!("{rel} is a directory")));
    }
    if !meta.file_type().is_file() {
        return Err(mismatch(format!("{rel} is not a regular file")));
    }
    if (meta.mode() & 0o444) == 0 {
        return Err(VerifyError::new(Code::Io, format!("{rel} is not readable")));
    }
    if size > MAX_FILE_SIZE {
        return Err(mismatch(format!("{rel} exceeds maximum file size")));
    }
    let cap = size.min(MAX_FILE_SIZE);
    let mut reader = f.take(cap.saturating_add(1));
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    let mut total: u64 = 0;
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(mismatch(format!("cannot read {rel}: {e}"))),
        };
        hasher.update(buf.get(..n).unwrap_or_default());
        total = total.saturating_add(n as u64);
    }
    if total != size {
        return Err(mismatch(format!("{rel} has the wrong size")));
    }
    let hex = crate::hex_lower(&hasher.finalize());
    if hex != sha256 {
        return Err(mismatch(format!("{rel} does not match its manifest hash")));
    }
    Ok(())
}

/// Verify a definition-set directory: signature, manifest, optional policy, every listed file.
/// Like the Python `verify_set` (no policy) or the checks `DefinitionStore.apply` makes
/// before staging (with policy). Reads only; never writes.
pub fn verify_bundle(
    dir: &Path,
    keys: &TrustKeys,
    policy: Option<&Policy>,
) -> Result<Manifest, VerifyError> {
    if let Err(reason) = crate::validate_safe_dir_path(dir) {
        return Err(VerifyError::new(
            Code::Io,
            format!("invalid bundle directory: {reason}"),
        ));
    }
    let mb = read_small(dir, "manifest.json", MAX_MANIFEST)?;
    let sb = read_small(dir, "manifest.sig", MAX_SIG)?;
    let m = verify_and_parse(&mb, &sb, keys)?;
    if m.files.len() > MAX_FILES {
        return Err(VerifyError::new(
            Code::BadManifest,
            "manifest lists too many files",
        ));
    }
    if let Some(p) = policy {
        check_policy(&m, p)?;
    }
    for f in &m.files {
        check_listed(dir, &f.path, f.size, &f.sha256)?;
    }
    Ok(m)
}

#[cfg(test)]
mod boundary_tests {
    use super::*;

    #[test]
    fn open_under_and_verify_bundle_reject_invalid_paths() {
        let dir = std::env::temp_dir().join(format!("wcos-verify-open-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        for bad in [
            "",
            "/etc/passwd",
            "../x",
            "a/../b",
            "a/./b",
            "a//b",
            "a\x00b",
            "a\nb",
            "a\\..\\b",
            "rules\\a.yar",
        ] {
            assert!(open_under(&dir, bad).is_err(), "{bad:?}");
        }

        let keys = TrustKeys::default();
        for bad_dir in ["", "   ", "/tmp/../etc", "/proc/self", "/tmp/a\x07b"] {
            assert_eq!(
                verify_bundle(Path::new(bad_dir), &keys, None)
                    .unwrap_err()
                    .code(),
                Code::Io,
                "{bad_dir:?}"
            );
        }

        assert!(!ed25519_verify(&[0u8; 32], &[0u8; 64], b"msg"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
