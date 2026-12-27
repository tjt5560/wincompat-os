// SPDX-License-Identifier: MPL-2.0
//! Stable error codes, the same strings the Python reference verifier uses.

use std::fmt;

/// Why a bundle was rejected. `as_str` gives the stable code printed by the CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Code {
    /// `manifest.sig` is malformed or too large.
    BadSignatureFile,
    /// The signing key is not trusted, is revoked, or no usable key exists.
    UnknownKey,
    /// The Ed25519 signature does not match the manifest bytes.
    BadSignature,
    /// The manifest is not valid strict JSON or breaks a schema rule.
    BadManifest,
    /// The manifest needs a newer engine API.
    UnsupportedEngine,
    /// `sequence` is not newer than the highest sequence ever applied.
    Rollback,
    /// The manifest has expired.
    Expired,
    /// The manifest is dated in the future.
    NotYetValid,
    /// The clock is behind the last time definitions were applied.
    Clock,
    /// A listed file is missing, not a regular file, or has the wrong size or hash.
    FileMismatch,
    /// The trust store holds an inconsistent key file.
    Corrupt,
    /// An operating-system error (missing directory, unreadable file).
    Io,
}

impl Code {
    /// The stable code string, for example `bad_signature`.
    pub fn as_str(self) -> &'static str {
        match self {
            Code::BadSignatureFile => "bad_signature_file",
            Code::UnknownKey => "unknown_key",
            Code::BadSignature => "bad_signature",
            Code::BadManifest => "bad_manifest",
            Code::UnsupportedEngine => "unsupported_engine",
            Code::Rollback => "rollback",
            Code::Expired => "expired",
            Code::NotYetValid => "not_yet_valid",
            Code::Clock => "clock",
            Code::FileMismatch => "file_mismatch",
            Code::Corrupt => "corrupt",
            Code::Io => "io",
        }
    }

    /// True for operational errors (CLI exit 2) rather than verdicts (CLI exit 1).
    pub fn is_operational(self) -> bool {
        matches!(self, Code::Io)
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A typed rejection: a stable code plus a message that never echoes raw untrusted text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyError {
    code: Code,
    message: String,
}

/// Hard upper bound on a single [`VerifyError`] message in UTF-8 bytes.
pub const MAX_MESSAGE_BYTES: usize = 512;

const POSIX_USER_PREFIXES: [&str; 5] = ["/home/", "/Users/", "/run/media/", "/media/", "/mnt/"];

fn is_path_sep_or_delim(b: u8, sep: u8) -> bool {
    b == sep
        || b.is_ascii_whitespace()
        || matches!(b, b'\'' | b'"' | b'`' | b')' | b']' | b':' | b',' | b';')
}

/// Scrub POSIX (`/home/<u`, `/Users/<u`, `/run/media/<u`, `/media/<u`, `/mnt/<u`)
/// and Windows (`C:\Users\<u`, `C:\\Users\\<u`) user-path PII segments.
pub fn scrub_user_paths(raw: &str) -> String {
    let pre = crate::scrub_percent_encoded_tokens(raw, scrub_user_paths_raw);
    scrub_user_paths_raw(&pre)
}

fn scrub_user_paths_raw(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    while let Some(rest) = raw.get(i..) {
        if rest.is_empty() {
            break;
        }
        let mut matched_posix: Option<&str> = None;
        for prefix in POSIX_USER_PREFIXES {
            if rest
                .get(..prefix.len())
                .is_some_and(|s| s.eq_ignore_ascii_case(prefix))
            {
                matched_posix = Some(prefix);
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
                    out.push_str("/<user-dir>");
                    i = i.saturating_add(6);
                    while let Some(&b) = bytes.get(i) {
                        if is_path_sep_or_delim(b, b'/') || b == b'\\' {
                            break;
                        }
                        i = i.saturating_add(1);
                    }
                    continue;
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
        if let Some(prefix) = matched_posix {
            out.push_str(prefix);
            i = i.saturating_add(prefix.len());
            let start = i;
            while let Some(&b) = bytes.get(i) {
                if is_path_sep_or_delim(b, b'/') {
                    break;
                }
                i = i.saturating_add(1);
            }
            if i > start {
                out.push_str("<user>");
            }
            continue;
        }
        // Windows drive-letter Users path (single/escaped-double backslashes or forward slash).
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
                if raw
                    .get(after_first..users_end)
                    .is_some_and(|s| s.eq_ignore_ascii_case("Users"))
                    && raw.get(users_end..).is_some_and(|s| s.starts_with(sep_str))
                {
                    let user_start = users_end.saturating_add(sep_str.len());
                    if let Some(prefix) = raw.get(i..user_start) {
                        out.push_str(prefix);
                    }
                    i = user_start;
                    while let Some(&b) = bytes.get(i) {
                        if is_path_sep_or_delim(b, b'\\') || b == b'/' {
                            break;
                        }
                        i = i.saturating_add(1);
                    }
                    if i > user_start {
                        out.push_str("<user>");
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

fn sanitize_message(raw: String) -> String {
    let scrubbed = scrub_user_paths(&raw);
    let mut out = String::with_capacity(scrubbed.len().min(MAX_MESSAGE_BYTES));
    for ch in scrubbed.chars() {
        let safe = if ch.is_control() { '?' } else { ch };
        if out.len().saturating_add(safe.len_utf8()) > MAX_MESSAGE_BYTES {
            break;
        }
        out.push(safe);
    }
    out
}

impl VerifyError {
    /// New error with a code and single-line, length-bounded, control-char-free message.
    pub fn new(code: Code, message: impl Into<String>) -> Self {
        VerifyError {
            code,
            message: sanitize_message(message.into()),
        }
    }

    /// The stable code.
    pub fn code(&self) -> Code {
        self.code
    }

    /// The human-readable message.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for VerifyError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_control_chars_and_bounds_length() {
        let e = VerifyError::new(Code::BadManifest, "line1\nline2\r\x1b[31m\x7f");
        assert!(!e.message().chars().any(|c| c.is_ascii_control()));
        assert_eq!(e.message(), "line1?line2??[31m?");

        let huge = "a".repeat(MAX_MESSAGE_BYTES + 100);
        let bounded = VerifyError::new(Code::Io, huge);
        assert_eq!(bounded.message().len(), MAX_MESSAGE_BYTES);

        let multi = "\u{00e9}".repeat(MAX_MESSAGE_BYTES);
        let bounded_utf8 = VerifyError::new(Code::Io, multi);
        assert!(bounded_utf8.message().len() <= MAX_MESSAGE_BYTES);
        assert!(Code::Io.is_operational());
        assert!(!Code::BadSignature.is_operational());
    }

    #[test]
    fn scrubs_posix_and_windows_user_paths() {
        let msg = VerifyError::new(
            Code::Io,
            "failed /home/alice/bundle /Users/bob/key /run/media/carol/usb /media/dave/iso /mnt/erin/disk C:\\Users\\frank\\defs c:\\Users\\grace\\m",
        );
        let text = msg.message();
        for tok in ["alice", "bob", "carol", "dave", "erin", "frank", "grace"] {
            assert!(!text.contains(tok), "leaked {tok} in {text:?}");
        }
        assert!(text.contains("/home/<user>/bundle"));
        assert!(text.contains("/Users/<user>/key"));
        assert!(text.contains("/run/media/<user>/usb"));
        assert!(text.contains("/media/<user>/iso"));
        assert!(text.contains("/mnt/<user>/disk"));
        assert!(text.contains("C:\\Users\\<user>\\defs"));
        assert!(text.contains("c:\\Users\\<user>\\m"));
        let fake2 = format!("{}{}", "sample", "user88");
        let mixed = VerifyError::new(
            Code::Io,
            format!("err /HOME/{fake2}/a /ROOT/{fake2}/b /rootfs-wine/bin/w"),
        );
        let mt = mixed.message();
        assert!(!mt.contains(&fake2));
        assert!(mt.contains("/home/<user>/a"));
        assert!(mt.contains("/<user-dir>/b"));
        assert!(mt.contains("/rootfs-wine/bin/w"));
        let bare = VerifyError::new(
            Code::Io,
            "bare /root /ROOT. (/root) [/root] {/root} /root& /root= /root~ /rootfs/etc/fstab /root-cert.pem",
        );
        let bt = bare.message();
        assert!(!bt.contains("/root "));
        assert!(!bt.contains("/ROOT."));
        assert!(!bt.contains("(/root)"));
        assert!(!bt.contains("[/root]"));
        assert!(!bt.contains("{/root}"));
        assert!(!bt.contains("/root&"));
        assert!(!bt.contains("/root="));
        assert!(!bt.contains("/root~"));
        assert!(bt.contains("/rootfs/etc/fstab"));
        assert!(bt.contains("/root-cert.pem"));
        assert_eq!(scrub_user_paths("/root"), "/<user-dir>");
        let uri = scrub_user_paths("file://localhost/root/secret.txt file://localhost/root file://localhost/rootfs/etc/fstab file://localhost/root-cert.pem");
        assert!(!uri.contains("localhost/root/"));
        assert!(!uri.contains("localhost/root "));
        assert!(uri.contains("file://localhost/<user-dir>"));
        assert!(uri.contains("file://localhost/rootfs/etc/fstab"));
        assert!(uri.contains("file://localhost/root-cert.pem"));
        let enc = scrub_user_paths("/home%2Falice/x /home%2falice/x %2Fhome%2Falice/x file:///%72oot/secret.txt file:///%72ootfs/etc/fstab /%72oot-cert.pem");
        assert!(!enc.to_ascii_lowercase().contains("alice"));
        assert!(!enc.contains("%72oot/"));
        assert!(enc.contains("file:///%72ootfs/etc/fstab"));
        assert!(enc.contains("/%72oot-cert.pem"));
        let dbl = scrub_user_paths("/home%252Falice/x /home%252falice/x %252Fhome%252Falice/x file:///%2572oot/secret.txt %252Frootfs/etc/os-release file:///%2572ootfs/etc/os-release %252Froot-cert.pem 100%2525 ok");
        assert!(!dbl.to_ascii_lowercase().contains("alice"));
        assert!(!dbl.contains("%2572oot/"));
        assert!(dbl.contains("%252Frootfs/etc/os-release"));
        assert!(dbl.contains("file:///%2572ootfs/etc/os-release"));
        assert!(dbl.contains("%252Froot-cert.pem"));
        assert!(dbl.contains("100%2525 ok"));
        let bsl = scrub_user_paths("/home%5Calice/x /home%5calice/x %5Chome%5Calice%5Cx file:///%5Croot%5Csecret.txt /home%255Calice/x /%5Crootfs /rootfs%5Cetc /root-cert.pem");
        assert!(!bsl.to_ascii_lowercase().contains("alice"));
        assert!(!bsl.contains("%5Croot%5C"));
        assert!(bsl.contains("/%5Crootfs"));
        assert!(bsl.contains("/rootfs%5Cetc"));
        assert!(bsl.contains("/root-cert.pem"));
        let lit = scrub_user_paths("/home\\alice/x /home\\alice\\Documents\\notes.txt \\home\\alice\\x /Users\\alice\\x \\Users\\alice\\x /root\\secret.txt /rootfs /root-cert.pem /rootfs\\etc");
        assert!(!lit.to_ascii_lowercase().contains("alice"));
        assert!(!lit.contains("/root\\"));
        assert!(!lit.contains("secret.txt"));
        let lit_uri = scrub_user_paths("file:///root\\secret.txt /rootfs\\etc");
        assert!(!lit_uri.contains("secret.txt"));
        assert!(lit_uri.contains("/rootfs\\etc"));
        let enc_rt = scrub_user_paths(
            "/root%5csecret.txt /root%2fsecret.txt /root%255csecret.txt /rootfs%5cetc",
        );
        assert!(!enc_rt.contains("secret.txt"));
        assert!(enc_rt.contains("/rootfs%5cetc"));
        let uni = scrub_user_paths("/home%u005calice/x /home%u002falice/x /home&#92;alice/x /home&bsol;alice/x /root%u005csecret.txt /root&#92;secret.txt /rootfs /root-cert.pem /rootfs\\etc /rootfs%u005cetc");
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
