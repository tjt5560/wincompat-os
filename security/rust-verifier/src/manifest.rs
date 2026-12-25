// SPDX-License-Identifier: MPL-2.0
//! Strict manifest schema, signature-file and key-file parsers (format 1), matching
//! `security/scanner-proto/definitions.py` after the tightened-format change.

use crate::b64;
use crate::error::{Code, VerifyError};
use crate::json::{self, Value};

/// The only supported manifest format.
pub const FORMAT: i64 = 1;
/// The engine API this verifier implements; a manifest may require a newer one (`min_engine`).
pub const ENGINE_API: i64 = 1;
/// Domain-separation prefix of the signed message.
pub const DOMAIN: &[u8] = b"WCOS-DEFS-MANIFEST-v1\0";
/// First field of `manifest.sig`.
pub const SIG_MAGIC: &str = "wcos-sig-v1";
/// Largest accepted `manifest.json`.
pub const MAX_MANIFEST: usize = 1 << 20;
/// Largest accepted `manifest.sig`.
pub const MAX_SIG: usize = 512;
/// Largest accepted `<key_id>.pub`.
pub const MAX_KEYFILE: usize = 256;
/// Most file entries in a manifest.
pub const MAX_FILES: usize = 1000;
/// Largest listed file.
pub const MAX_FILE_SIZE: u64 = 64 << 20;
/// Largest total of all listed files.
pub const MAX_TOTAL: u64 = 256 << 20;
/// Longest allowed `expires - created`, in seconds.
pub const MAX_VALIDITY: i64 = 120 * 86400;
/// Allowed clock skew, in seconds.
pub const CLOCK_SKEW: i64 = 86400;
/// Largest `sequence`.
pub const MAX_SEQUENCE: i64 = 1 << 53;

const TOP_KEYS: [&str; 9] = [
    "format",
    "type",
    "sequence",
    "version",
    "created",
    "expires",
    "key_id",
    "min_engine",
    "files",
];
const FILE_KEYS: [&str; 5] = ["path", "size", "sha256", "license", "source"];

/// One listed file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    /// `hashes.json` or `rules/NAME.yar` / `.yara`.
    pub path: String,
    /// Exact size in bytes.
    pub size: u64,
    /// Lowercase hex SHA-256.
    pub sha256: String,
    /// SPDX-like licence label.
    pub license: String,
    /// Printable-ASCII provenance note.
    pub source: String,
}

/// A manifest that passed every schema rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// Always [`FORMAT`].
    pub format: i64,
    /// Monotonic rollback counter, 1..=2^53.
    pub sequence: u64,
    /// Label only.
    pub version: String,
    /// `YYYY-MM-DDTHH:MM:SSZ`.
    pub created: String,
    /// `YYYY-MM-DDTHH:MM:SSZ`.
    pub expires: String,
    /// `created` as Unix seconds.
    pub created_ts: i64,
    /// `expires` as Unix seconds.
    pub expires_ts: i64,
    /// Signing key id (16 lowercase hex).
    pub key_id: String,
    /// Minimum engine API, 1..=1000.
    pub min_engine: i64,
    /// Listed files, in manifest order.
    pub files: Vec<FileEntry>,
}

fn bad(msg: &str) -> VerifyError {
    VerifyError::new(Code::BadManifest, format!("manifest rejected: {msg}"))
}

fn is_alnum(c: u8) -> bool {
    c.is_ascii_alphanumeric()
}

/// `[0-9a-f]{16}`, full match.
pub fn is_key_id(s: &[u8]) -> bool {
    s.len() == 16 && s.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// `FIRST REST{0,max_rest}`, ASCII only, full match.
fn label(s: &str, max_rest: usize, rest_ok: fn(u8) -> bool) -> bool {
    let b = s.as_bytes();
    match b.split_first() {
        Some((&first, rest)) => {
            is_alnum(first) && rest.len() <= max_rest && rest.iter().all(|&c| rest_ok(c))
        }
        None => false,
    }
}

fn is_version(s: &str) -> bool {
    label(s, 63, |c| {
        is_alnum(c) || matches!(c, b'.' | b'_' | b'+' | b'-')
    })
}

fn is_license(s: &str) -> bool {
    label(s, 63, |c| is_alnum(c) || matches!(c, b'.' | b'+' | b'-'))
}

fn is_source(s: &str) -> bool {
    (1..=256).contains(&s.len()) && s.bytes().all(|c| (0x20..=0x7e).contains(&c))
}

/// `hashes\.json|rules/[A-Za-z0-9][A-Za-z0-9._-]{0,99}\.(yar|yara)`, full match.
pub fn is_allowed_path(p: &str) -> bool {
    if p == "hashes.json" {
        return true;
    }
    let Some(rest) = p.strip_prefix("rules/") else {
        return false;
    };
    [".yar", ".yara"].iter().any(|ext| {
        rest.strip_suffix(ext)
            .is_some_and(|name| label(name, 99, |c| is_alnum(c) || matches!(c, b'.' | b'_' | b'-')))
    })
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

/// Parse `YYYY-MM-DDTHH:MM:SSZ` (ASCII digits, valid calendar date, seconds 00..59) to Unix seconds.
pub fn parse_ts(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 20 {
        return None;
    }
    for (i, &c) in b.iter().enumerate() {
        let ok = match i {
            4 | 7 => c == b'-',
            10 => c == b'T',
            13 | 16 => c == b':',
            19 => c == b'Z',
            _ => c.is_ascii_digit(),
        };
        if !ok {
            return None;
        }
    }
    let num = |a: usize, z: usize| -> i64 {
        b.get(a..z)
            .unwrap_or_default()
            .iter()
            .fold(0i64, |acc, &c| acc * 10 + i64::from(c - b'0'))
    };
    let (y, mo, d, h, mi, se) = (
        num(0, 4),
        num(5, 7),
        num(8, 10),
        num(11, 13),
        num(14, 16),
        num(17, 19),
    );
    let dim = match mo {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(y) => 29,
        2 => 28,
        _ => return None,
    };
    if y < 1 || d < 1 || d > dim || h > 23 || mi > 59 || se > 59 {
        return None;
    }
    Some(days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + se)
}

fn get<'a>(obj: &'a [(String, Value)], key: &str) -> Result<&'a Value, VerifyError> {
    obj.iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v)
        .ok_or_else(|| bad("missing key"))
}

fn exact_keys(obj: &[(String, Value)], want: &[&str]) -> bool {
    // Keys are unique (the JSON layer refuses duplicates), so equal length plus containment is set equality.
    obj.len() == want.len() && want.iter().all(|w| obj.iter().any(|(k, _)| k == w))
}

fn int(v: &Value, lo: i64, hi: i64, what: &str) -> Result<i64, VerifyError> {
    match v {
        Value::Int(Some(n)) if lo <= *n && *n <= hi => Ok(*n),
        _ => Err(bad(&format!("{what} must be an integer in {lo}..{hi}"))),
    }
}

fn string<'a>(v: &'a Value, ok: fn(&str) -> bool, what: &str) -> Result<&'a str, VerifyError> {
    match v {
        Value::Str(s) if ok(s) => Ok(s),
        _ => Err(bad(what)),
    }
}

/// Strict, fail-closed manifest parse. Every failure is `bad_manifest`.
pub fn parse_manifest(data: &[u8]) -> Result<Manifest, VerifyError> {
    if data.len() > MAX_MANIFEST {
        return Err(bad("manifest too large"));
    }
    let text = std::str::from_utf8(data).map_err(|_| bad("not valid UTF-8"))?;
    let doc = json::parse(text).map_err(bad)?;
    let Value::Obj(top) = &doc else {
        return Err(bad("unexpected or missing top-level keys"));
    };
    if !exact_keys(top, &TOP_KEYS) {
        return Err(bad("unexpected or missing top-level keys"));
    }
    let format = int(get(top, "format")?, 1, 1 << 31, "format")?;
    if format != FORMAT {
        return Err(bad("unsupported manifest format"));
    }
    if !matches!(get(top, "type")?, Value::Str(t) if t == "wcos-definitions") {
        return Err(bad("wrong manifest type"));
    }
    let sequence = int(get(top, "sequence")?, 1, MAX_SEQUENCE, "sequence")?;
    let min_engine = int(get(top, "min_engine")?, 1, 1000, "min_engine")?;
    let version = string(get(top, "version")?, is_version, "bad version string")?;
    let key_id = string(
        get(top, "key_id")?,
        |s| is_key_id(s.as_bytes()),
        "bad key_id",
    )?;
    let ts = |k: &str| -> Result<(String, i64), VerifyError> {
        match get(top, k)? {
            Value::Str(s) => parse_ts(s)
                .map(|t| (s.clone(), t))
                .ok_or_else(|| bad("timestamp must be YYYY-MM-DDTHH:MM:SSZ")),
            _ => Err(bad("timestamp must be YYYY-MM-DDTHH:MM:SSZ")),
        }
    };
    let (created, created_ts) = ts("created")?;
    let (expires, expires_ts) = ts("expires")?;
    let validity = expires_ts.saturating_sub(created_ts);
    if !(0 < validity && validity <= MAX_VALIDITY) {
        return Err(bad(
            "expires must be after created and within the maximum validity",
        ));
    }
    let Value::Arr(list) = get(top, "files")? else {
        return Err(bad("files must be a list of 1..1000 entries"));
    };
    if !(1..=MAX_FILES).contains(&list.len()) {
        return Err(bad("files must be a list of 1..1000 entries"));
    }
    let mut files: Vec<FileEntry> = Vec::with_capacity(list.len());
    let mut total: u64 = 0;
    for item in list {
        let Value::Obj(f) = item else {
            return Err(bad("unexpected or missing keys in a file entry"));
        };
        if !exact_keys(f, &FILE_KEYS) {
            return Err(bad("unexpected or missing keys in a file entry"));
        }
        let path = string(get(f, "path")?, is_allowed_path, "path not allowed")?;
        if files.iter().any(|e| e.path == path) {
            return Err(bad("duplicate path"));
        }
        let size = int(get(f, "size")?, 0, 64 << 20, "size")?.unsigned_abs();
        total = total.saturating_add(size);
        if total > MAX_TOTAL {
            return Err(bad("total size over limit"));
        }
        let sha256 = string(get(f, "sha256")?, is_hex64, "bad sha256")?;
        let license = string(get(f, "license")?, is_license, "bad license identifier")?;
        let source = string(get(f, "source")?, is_source, "bad source")?;
        files.push(FileEntry {
            path: path.to_owned(),
            size,
            sha256: sha256.to_owned(),
            license: license.to_owned(),
            source: source.to_owned(),
        });
    }
    if !files.iter().any(|f| f.path == "hashes.json")
        || !files.iter().any(|f| f.path.starts_with("rules/"))
    {
        return Err(bad(
            "a set must contain hashes.json and at least one rules/*.yar file",
        ));
    }
    Ok(Manifest {
        format,
        sequence: sequence.unsigned_abs(),
        version: version.to_owned(),
        created,
        expires,
        created_ts,
        expires_ts,
        key_id: key_id.to_owned(),
        min_engine,
        files,
    })
}

fn sig_malformed() -> VerifyError {
    VerifyError::new(Code::BadSignatureFile, "signature file is malformed")
}

/// `wcos-sig-v1 <key_id> <base64 of 64 bytes>\n` to (key_id, signature).
pub fn parse_sig_file(data: &[u8]) -> Result<(String, [u8; 64]), VerifyError> {
    if data.len() > MAX_SIG {
        return Err(VerifyError::new(
            Code::BadSignatureFile,
            "signature file too large",
        ));
    }
    if !data.is_ascii() {
        return Err(sig_malformed());
    }
    let body = data.strip_suffix(b"\n").ok_or_else(sig_malformed)?;
    if body.contains(&b'\n') {
        return Err(sig_malformed());
    }
    let parts: Vec<&[u8]> = body.split(|&c| c == b' ').collect();
    let [magic, kid, sig64] = parts.as_slice() else {
        return Err(sig_malformed());
    };
    let raw = b64::decode_canonical(sig64).ok_or_else(sig_malformed)?;
    if *magic != SIG_MAGIC.as_bytes() || !is_key_id(kid) {
        return Err(sig_malformed());
    }
    let sig: [u8; 64] = raw.as_slice().try_into().map_err(|_| sig_malformed())?;
    let kid = String::from_utf8(kid.to_vec()).map_err(|_| sig_malformed())?;
    Ok((kid, sig))
}

/// Python's `str.isspace()` for ASCII characters (what `str.split()` splits on).
fn py_ascii_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r' | 0x1c..=0x1f)
}

/// `ed25519 <base64 of 32 bytes>` (any whitespace runs around and between) to the raw key.
pub fn parse_key_file(data: &[u8]) -> Result<[u8; 32], VerifyError> {
    let malformed = || VerifyError::new(Code::Corrupt, "key file is not 'ed25519 <base64>'");
    if data.len() > MAX_KEYFILE {
        return Err(VerifyError::new(Code::Corrupt, "key file too large"));
    }
    if !data.is_ascii() {
        return Err(malformed());
    }
    let tokens: Vec<&[u8]> = data
        .split(|&c| py_ascii_space(c))
        .filter(|t| !t.is_empty())
        .collect();
    let [kind, key64] = tokens.as_slice() else {
        return Err(malformed());
    };
    let raw = b64::decode_canonical(key64).ok_or_else(malformed)?;
    if *kind != b"ed25519" {
        return Err(VerifyError::new(
            Code::Corrupt,
            "key file is not a 32-byte ed25519 key",
        ));
    }
    raw.as_slice()
        .try_into()
        .map_err(|_| VerifyError::new(Code::Corrupt, "key file is not a 32-byte ed25519 key"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps() {
        assert_eq!(parse_ts("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_ts("2026-12-14T12:00:00Z"), Some(1_797_249_600));
        assert_eq!(parse_ts("2000-02-29T23:59:59Z"), Some(951_868_799));
        assert_eq!(parse_ts("0001-01-01T00:00:00Z"), Some(-62_135_596_800));
        assert_eq!(parse_ts("9999-12-31T23:59:59Z"), Some(253_402_300_799));
        for bad in [
            "2026-12-14T12:00:00Z\n",
            "2026-12-14 12:00:00Z",
            "2026-12-14T12:00:60Z",
            "2026-12-14T24:00:00Z",
            "2026-12-14T12:60:00Z",
            "2026-02-29T00:00:00Z",
            "1900-02-29T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-00-01T00:00:00Z",
            "2026-01-00T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "0000-01-01T00:00:00Z",
            "2026-12-14T12:00:00z",
            "\u{ff12}\u{ff10}\u{ff12}\u{ff16}-12-14T12:00:00Z",
        ] {
            assert_eq!(parse_ts(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn paths() {
        for ok in [
            "hashes.json",
            "rules/a.yar",
            "rules/a.yara",
            "rules/a.yar.yar",
            "rules/a..yar",
            "rules/A-b_c.d.yar",
        ] {
            assert!(is_allowed_path(ok), "{ok}");
        }
        let n100 = format!("rules/{}.yar", "r".repeat(100));
        let n101 = format!("rules/{}.yara", "r".repeat(101));
        assert!(is_allowed_path(&n100));
        assert!(!is_allowed_path(&n101));
        for bad in [
            "rules/../x.yar",
            "/etc/x.yar",
            "bin/x.yar",
            "rules/x.sh",
            "rules/a/b.yar",
            "rules/.x.yar",
            "rules/a\0.yar",
            "rules/.yar",
            "rules/x.yar\n",
            "hashes.json\n",
            "rules/x.YAR",
            "rules/\u{e9}.yar",
            "",
        ] {
            assert!(!is_allowed_path(bad), "{bad:?}");
        }
    }

    #[test]
    fn labels() {
        assert!(is_version("2026.12.1"));
        assert!(is_version(&"v".repeat(64)));
        assert!(!is_version(&"v".repeat(65)));
        assert!(!is_version("../x"));
        assert!(!is_version("1\n"));
        assert!(is_license("CC0-1.0"));
        assert!(!is_license("GPL 2; rm"));
        assert!(is_source(&"s".repeat(256)));
        assert!(!is_source(&"s".repeat(257)));
        assert!(!is_source("x\ny"));
        assert!(!is_source(""));
    }

    #[test]
    fn sig_file_parser() {
        let good = b64::encode(&[0u8; 64]);
        let kid = "0123456789abcdef";
        assert!(parse_sig_file(format!("{SIG_MAGIC} {kid} {good}\n").as_bytes()).is_ok());
        for b in [
            String::new(),
            "\n".into(),
            format!("{SIG_MAGIC} {kid} {good}"),
            format!("{SIG_MAGIC} {kid} {good}\n\n"),
            format!("wrong {kid} {good}\n"),
            format!("{SIG_MAGIC} {} {good}\n", &kid[..15]),
            format!("{SIG_MAGIC} {kid} {}\n", &good[..good.len() - 4]),
            format!("{SIG_MAGIC} {kid} !!!\n"),
            "x".repeat(1000),
            format!("{SIG_MAGIC}  {kid} {good}\n"),
            format!("{SIG_MAGIC} {kid}\n {good}\n"),
            format!("{SIG_MAGIC} {kid} {good}\r\n"),
        ] {
            let e = parse_sig_file(b.as_bytes()).unwrap_err();
            assert_eq!(e.code(), Code::BadSignatureFile, "{b:?}");
        }
        assert_eq!(
            parse_sig_file(b"\xff\xfe").unwrap_err().code(),
            Code::BadSignatureFile
        );
    }

    #[test]
    fn key_file_parser() {
        let k = b64::encode(&[7u8; 32]);
        assert_eq!(
            parse_key_file(format!("ed25519 {k}\n").as_bytes()).unwrap(),
            [7u8; 32]
        );
        assert_eq!(
            parse_key_file(format!("\x1c ed25519\t\x0b{k}\x1f\r\n").as_bytes()).unwrap(),
            [7u8; 32]
        );
        for b in [
            "rsa AAAA".to_string(),
            format!("ed25519 {k} x"),
            "ed25519".to_string(),
            format!("ed25519 {}", b64::encode(&[7u8; 31])),
        ] {
            assert_eq!(
                parse_key_file(b.as_bytes()).unwrap_err().code(),
                Code::Corrupt,
                "{b:?}"
            );
        }
        assert_eq!(
            parse_key_file(&[b' '; 257]).unwrap_err().code(),
            Code::Corrupt
        );
        assert_eq!(
            parse_key_file("ed25519\u{a0}x".as_bytes())
                .unwrap_err()
                .code(),
            Code::Corrupt
        );
    }

    #[test]
    fn control_chars_rejected_in_manifest_fields() {
        assert!(!is_version("1.0\x07"));
        assert!(!is_version("1.0\x7f"));
        assert!(!is_license("MPL-2.0\x1b"));
        assert!(!is_source("ok\x00source"));
        assert!(!is_source("ok\x7fsource"));
        assert!(!is_allowed_path("rules/a\x07.yar"));
        assert!(!is_key_id(b"0123456789abcde\x07"));
        assert!(parse_ts("2026-12-25T00:00:00\x07").is_none());
    }

    #[test]
    fn baremetal_traversal_and_backslash_paths_rejected() {
        for bad in [
            "../hashes.json",
            "..\\hashes.json",
            "rules/../a.yar",
            "rules\\..\\a.yar",
            "rules\\a.yar",
            "rules/.hidden.yar",
            "/home/alice/rules/a.yar",
            "C:\\Users\\alice\\hashes.json",
            "hashes.json\x00",
        ] {
            assert!(!is_allowed_path(bad), "expected reject for {bad:?}");
        }
    }
}
