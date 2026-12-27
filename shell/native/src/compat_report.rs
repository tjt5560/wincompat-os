// SPDX-License-Identifier: MPL-2.0
//! Opt-in offline Compatibility Center report builder & privacy redactor.
//!
//! Matches `compat/apps/compat_report.py` (`schema = "wcos-compat-report-v1"`):
//!   - Strictly opt-in: saving refuses fail-closed unless `opt_in == true`.
//!   - Transparent preview: exact JSON is generated and shown before any write.
//!   - Zero network calls: local atomic `0600` file export only, refusing symlinks
//!     and `/dev`, `/proc`, `/sys`.

use std::env;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

pub const SCHEMA: &str = "wcos-compat-report-v1";
pub const MAX_COMMENT_CHARS: usize = 500;
pub const MAX_REPORT_BYTES: usize = 16 * 1024;
pub const MAX_FAILED_CHECKS: usize = 64;
const O_NOFOLLOW_NONBLOCK_CLOEXEC: i32 = 0x20000 | 0x800 | 0x80000;
pub const WCOS_VERSION: &str = "wcos-live";
pub const WINE_VERSION: &str = "wine-offline";

pub const ALLOWED_STATUSES: &[(&str, &str)] = &[
    ("works", "Works"),
    ("works_with_issues", "Works with issues"),
    ("unstable", "Unstable"),
    ("not_working", "Not working"),
];

const ALLOWED_GPU_TIERS: &[&str] = &[
    "Full",
    "virtual-kms",
    "Desktop-only",
    "virtual-basic",
    "Unsupported",
    "unknown",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportRequest {
    pub app_id: String,
    pub app_version: String,
    pub gpu_tier: String,
    pub observed_status: String,
    pub failed_checks: Vec<String>,
    pub alternative_installed: bool,
    pub comment: String,
}

fn sanitize_id(raw: &str, fallback: &str, max_len: usize) -> String {
    let s: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(max_len)
        .collect();
    if s.is_empty() {
        fallback.to_string()
    } else {
        s
    }
}

fn sanitize_version(raw: &str) -> String {
    let s: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
        .take(40)
        .collect();
    if s.is_empty() {
        "unknown".to_string()
    } else {
        s
    }
}

fn sanitize_status(raw: &str) -> &'static str {
    match raw {
        "works" => "works",
        "works_with_issues" => "works_with_issues",
        "unstable" => "unstable",
        "not_working" => "not_working",
        _ => "works_with_issues",
    }
}

fn sanitize_gpu_tier(raw: &str) -> &'static str {
    for &t in ALLOWED_GPU_TIERS {
        if t == raw {
            return t;
        }
    }
    "unknown"
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn is_path_stop(c: char) -> bool {
    c.is_whitespace() || matches!(c, '"' | '\'' | ')' | '>' | ',' | ';' | '<' | '|')
}

fn redact_emails(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes.get(i) == Some(&b'@') && i > 0 {
            let mut start = i;
            while start > 0 && bytes.get(start - 1).copied().is_some_and(is_token_char) {
                start -= 1;
            }
            let mut end = i + 1;
            while bytes
                .get(end)
                .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
            {
                end += 1;
            }
            let domain = &s[i + 1..end];
            if start < i && domain.contains('.') && domain.len() >= 4 {
                let keep_back = i - start;
                if out.len() >= keep_back {
                    out.truncate(out.len() - keep_back);
                }
                out.push_str("[REDACTED-EMAIL]");
                i = end;
                continue;
            }
        }
        let Some(ch) = s[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn report_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.saturating_sub(b'0')),
        b'a'..=b'f' => Some(b.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(b.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}

fn report_decode_percent_once_with_spans(raw: &str) -> (String, Vec<usize>, bool) {
    let bytes = raw.as_bytes();
    let mut decoded = String::with_capacity(raw.len());
    let mut orig_starts = Vec::with_capacity(raw.len().saturating_add(1));
    let mut changed = false;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes.get(i) == Some(&b'%') {
            if let Some(u6) = bytes.get(i..i.saturating_add(6)) {
                if u6.eq_ignore_ascii_case(b"%u005c") {
                    decoded.push('\\');
                    orig_starts.push(i);
                    i = i.saturating_add(6);
                    changed = true;
                    continue;
                }
                if u6.eq_ignore_ascii_case(b"%u002f") {
                    decoded.push('/');
                    orig_starts.push(i);
                    i = i.saturating_add(6);
                    changed = true;
                    continue;
                }
            }
            if let (Some(&hi_b), Some(&lo_b)) = (
                bytes.get(i.saturating_add(1)),
                bytes.get(i.saturating_add(2)),
            ) {
                if let (Some(hi), Some(lo)) = (report_hex_nibble(hi_b), report_hex_nibble(lo_b)) {
                    let val = (hi << 4) | lo;
                    if (0x20..0x7F).contains(&val) {
                        decoded.push(char::from(val));
                        orig_starts.push(i);
                        i = i.saturating_add(3);
                        changed = true;
                        continue;
                    }
                }
            }
        }
        if bytes.get(i) == Some(&b'&') {
            if let Some(e5) = bytes.get(i..i.saturating_add(5)) {
                if e5 == b"&#92;" {
                    decoded.push('\\');
                    orig_starts.push(i);
                    i = i.saturating_add(5);
                    changed = true;
                    continue;
                }
                if e5 == b"&#47;" || e5.eq_ignore_ascii_case(b"&sol;") {
                    decoded.push('/');
                    orig_starts.push(i);
                    i = i.saturating_add(5);
                    changed = true;
                    continue;
                }
            }
            if let Some(e6) = bytes.get(i..i.saturating_add(6)) {
                if e6.eq_ignore_ascii_case(b"&#x5c;") || e6.eq_ignore_ascii_case(b"&bsol;") {
                    decoded.push('\\');
                    orig_starts.push(i);
                    i = i.saturating_add(6);
                    changed = true;
                    continue;
                }
                if e6.eq_ignore_ascii_case(b"&#x2f;") {
                    decoded.push('/');
                    orig_starts.push(i);
                    i = i.saturating_add(6);
                    changed = true;
                    continue;
                }
            }
        }
        let Some(ch) = raw.get(i..).and_then(|s| s.chars().next()) else {
            break;
        };
        decoded.push(ch);
        for off in 0..ch.len_utf8() {
            orig_starts.push(i.saturating_add(off));
        }
        i = i.saturating_add(ch.len_utf8());
    }
    orig_starts.push(raw.len());
    (decoded, orig_starts, changed)
}

fn report_decode_percent_with_spans(raw: &str) -> (String, Vec<usize>) {
    let (mut decoded, mut orig_starts, mut changed) = report_decode_percent_once_with_spans(raw);
    for _ in 0..3 {
        if !changed || (!decoded.contains('%') && !decoded.contains('&')) {
            break;
        }
        let (next_decoded, step_starts, next_changed) =
            report_decode_percent_once_with_spans(&decoded);
        if !next_changed {
            break;
        }
        let mut composed = Vec::with_capacity(step_starts.len());
        for idx in step_starts {
            composed.push(orig_starts.get(idx).copied().unwrap_or(raw.len()));
        }
        decoded = next_decoded;
        orig_starts = composed;
        changed = next_changed;
    }
    (decoded, orig_starts)
}

fn report_match_unix_user_prefix(rest: &str) -> Option<usize> {
    if !matches!(rest.as_bytes().first(), Some(b'/') | Some(b'\\')) {
        return None;
    }
    let tail = rest.get(1..)?;
    for mid in [
        "home",
        "Users",
        "root",
        "workspace",
        "run/media",
        "run\\media",
        "media",
    ] {
        if let Some(after) = tail.strip_prefix(mid) {
            if matches!(after.as_bytes().first(), Some(b'/') | Some(b'\\')) {
                return Some(1usize.saturating_add(mid.len()).saturating_add(1));
            }
        }
    }
    None
}

fn redact_unix_paths_percent_aware(s: &str) -> String {
    let (decoded, orig_starts) = report_decode_percent_with_spans(s);
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let dec_bytes = decoded.as_bytes();
    let mut i = 0usize;
    while i < decoded.len() {
        let Some(rest) = decoded.get(i..) else {
            break;
        };
        if dec_bytes.get(i).is_some_and(|b| b.is_ascii_alphabetic())
            && dec_bytes.get(i.saturating_add(1)) == Some(&b':')
            && matches!(dec_bytes.get(i.saturating_add(2)), Some(b'\\') | Some(b'/'))
            && dec_bytes
                .get(i.saturating_add(3)..i.saturating_add(8))
                .is_some_and(|w| w.eq_ignore_ascii_case(b"users"))
            && matches!(dec_bytes.get(i.saturating_add(8)), Some(b'\\') | Some(b'/'))
        {
            let mut end = i.saturating_add(9);
            while end < decoded.len() {
                let Some(ch) = decoded.get(end..).and_then(|tail| tail.chars().next()) else {
                    break;
                };
                if is_path_stop(ch) {
                    break;
                }
                end = end.saturating_add(ch.len_utf8());
            }
            if end > i.saturating_add(9) {
                spans.push((i, end));
                i = end;
                continue;
            }
        }
        let is_root = matches!(dec_bytes.get(i), Some(b'/') | Some(b'\\'))
            && dec_bytes
                .get(i.saturating_add(1)..i.saturating_add(5))
                .is_some_and(|w| w.eq_ignore_ascii_case(b"root"));
        if is_root {
            let after = i.saturating_add(5);
            let next_ch = decoded.get(after..).and_then(|tail| tail.chars().next());
            if matches!(next_ch, Some('/') | Some('\\')) {
                let mut end = after;
                while end < decoded.len() {
                    let Some(ch) = decoded.get(end..).and_then(|tail| tail.chars().next()) else {
                        break;
                    };
                    if is_path_stop(ch) || matches!(ch, ']' | '`') {
                        break;
                    }
                    end = end.saturating_add(ch.len_utf8());
                }
                spans.push((i, end));
                i = end;
                continue;
            }
            if next_ch.is_none()
                || next_ch.is_some_and(|c| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-')))
            {
                spans.push((i, after));
                i = after;
                continue;
            }
        }
        if let Some(pfx_len) = report_match_unix_user_prefix(rest) {
            let mut end = i.saturating_add(pfx_len);
            while end < decoded.len() {
                let Some(ch) = decoded.get(end..).and_then(|tail| tail.chars().next()) else {
                    break;
                };
                if is_path_stop(ch) {
                    break;
                }
                end = end.saturating_add(ch.len_utf8());
            }
            if end > i.saturating_add(pfx_len) {
                spans.push((i, end));
                i = end;
                continue;
            }
        }
        let Some(ch) = rest.chars().next() else {
            break;
        };
        i = i.saturating_add(ch.len_utf8());
    }
    if spans.is_empty() {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut cursor = 0usize;
    for (d_start, d_end) in spans {
        let o_start = orig_starts.get(d_start).copied().unwrap_or(s.len());
        let o_end = orig_starts.get(d_end).copied().unwrap_or(s.len());
        if o_start < cursor || o_end < o_start {
            continue;
        }
        if let Some(chunk) = s.get(cursor..o_start) {
            out.push_str(chunk);
        }
        out.push_str("[REDACTED-PATH]");
        cursor = o_end;
    }
    if let Some(tail) = s.get(cursor..) {
        out.push_str(tail);
    }
    out
}

fn redact_unix_paths(s: &str) -> String {
    if s.contains('%') || s.contains('\\') || s.contains('&') {
        return redact_unix_paths_percent_aware(s);
    }
    const PREFIXES: &[&str] = &[
        "/home/",
        "/Users/",
        "/root/",
        "/workspace/",
        "/run/media/",
        "/media/",
    ];
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        let rest = &s[i..];
        let is_root = s
            .as_bytes()
            .get(i..i.saturating_add(5))
            .is_some_and(|w| w.eq_ignore_ascii_case(b"/root"));
        if is_root {
            let after = i.saturating_add(5);
            let next_ch = s.get(after..).and_then(|tail| tail.chars().next());
            if matches!(next_ch, Some('/') | Some('\\')) {
                let mut end = after;
                while end < s.len() {
                    let Some(ch) = s.get(end..).and_then(|tail| tail.chars().next()) else {
                        break;
                    };
                    if is_path_stop(ch) || matches!(ch, ']' | '`') {
                        break;
                    }
                    end = end.saturating_add(ch.len_utf8());
                }
                out.push_str("[REDACTED-PATH]");
                i = end;
                continue;
            }
            if next_ch.is_none()
                || next_ch.is_some_and(|c| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-')))
            {
                out.push_str("[REDACTED-PATH]");
                i = after;
                continue;
            }
        }
        if let Some(prefix) = PREFIXES.iter().find(|p| rest.starts_with(*p)) {
            let mut end = i + prefix.len();
            while end < s.len() {
                let Some(ch) = s[end..].chars().next() else {
                    break;
                };
                if is_path_stop(ch) {
                    break;
                }
                end += ch.len_utf8();
            }
            if end > i + prefix.len() {
                out.push_str("[REDACTED-PATH]");
                i = end;
                continue;
            }
        }
        let Some(ch) = rest.chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_windows_paths(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    let bytes = s.as_bytes();
    while i < bytes.len() {
        let win_user = i + 9 < bytes.len()
            && matches!(
                bytes.get(i..i + 9),
                Some([d, b':', b'\\', rest @ ..])
                    if d.is_ascii_alphabetic() && rest.eq_ignore_ascii_case(b"Users\\")
            );
        let unc = i + 3 < bytes.len()
            && matches!(
                bytes.get(i..i + 3),
                Some([b'\\', b'\\', host]) if host.is_ascii_alphanumeric()
            );
        if win_user || unc {
            let mut end = i + if win_user { 9 } else { 2 };
            while end < s.len() {
                let Some(ch) = s[end..].chars().next() else {
                    break;
                };
                if is_path_stop(ch) {
                    break;
                }
                end += ch.len_utf8();
            }
            out.push_str("[REDACTED-PATH]");
            i = end;
            continue;
        }
        let Some(ch) = s[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_ipv4_word(w: &str) -> bool {
    let parts: Vec<&str> = w.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    parts.iter().all(|p| {
        !p.is_empty()
            && p.len() <= 3
            && p.bytes().all(|b| b.is_ascii_digit())
            && p.parse::<u8>().is_ok()
    })
}

fn is_uuid_word(w: &str) -> bool {
    if w.len() != 36 {
        return false;
    }
    let b = w.as_bytes();
    for (idx, &ch) in b.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn is_mac_word(w: &str) -> bool {
    if w.len() != 17 {
        return false;
    }
    let sep = w.as_bytes()[2];
    if sep != b':' && sep != b'-' {
        return false;
    }
    for (idx, &ch) in w.as_bytes().iter().enumerate() {
        if idx % 3 == 2 {
            if ch != sep {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn is_api_token(w: &str) -> bool {
    (w.starts_with("ghp_") && w.len() >= 24)
        || (w.starts_with("github_pat_") && w.len() >= 31)
        || (w.starts_with("sk-") && w.len() >= 19)
        || (w.starts_with("AKIA") && w.len() == 20)
}

fn redact_tokens_and_addrs(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        let Some(ch) = s[i..].chars().next() else {
            break;
        };
        if ch.is_whitespace() {
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        let mut end = i;
        while end < s.len() {
            let Some(c) = s[end..].chars().next() else {
                break;
            };
            if c.is_whitespace() {
                break;
            }
            end += c.len_utf8();
        }
        let raw_word = &s[i..end];
        let trimmed =
            raw_word.trim_matches(|c: char| matches!(c, ',' | '.' | ';' | ')' | '(' | '"' | '\''));
        let lower = trimmed.to_ascii_lowercase();
        let replacement = if is_api_token(trimmed) {
            Some("[REDACTED-TOKEN]")
        } else if is_ipv4_word(trimmed) {
            Some("[REDACTED-IP]")
        } else if is_uuid_word(trimmed) {
            Some("[REDACTED-ID]")
        } else if is_mac_word(trimmed) {
            Some("[REDACTED-MAC]")
        } else if lower.starts_with("password=")
            || lower.starts_with("password:")
            || lower.starts_with("passwd=")
            || lower.starts_with("secret=")
            || lower.starts_with("secret:")
            || lower.starts_with("token=")
            || lower.starts_with("token:")
            || lower.starts_with("api_key=")
            || lower.starts_with("apikey=")
            || lower.starts_with("authorization:")
        {
            Some("[REDACTED-SECRET]")
        } else {
            None
        };
        if let Some(rep) = replacement {
            out.push_str(rep);
        } else {
            out.push_str(raw_word);
        }
        i = end;
    }
    out
}

fn redact_local_user_tokens(mut s: String) -> String {
    for key in ["USER", "LOGNAME", "USERNAME"] {
        if let Ok(val) = env::var(key) {
            let v = val.trim();
            let low = v.to_ascii_lowercase();
            if v.len() >= 3 && !matches!(low.as_str(), "box" | "root" | "user" | "wcos-user") {
                s = s.replace(v, "[REDACTED-HOST]");
            }
        }
    }
    s
}

/// Scrub PII, personal paths, emails, IPs, MACs, UUIDs, and tokens from user comment text.
pub fn redact_comment(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if (c >= ' ' || c == '\n' || c == '\t') && c != '\x7f' {
                c
            } else {
                ' '
            }
        })
        .collect();
    let s = redact_emails(&cleaned);
    let s = redact_unix_paths(&s);
    let s = redact_windows_paths(&s);
    let s = redact_tokens_and_addrs(&s);
    let s = redact_local_user_tokens(s);
    let trimmed = s.trim();
    if trimmed.chars().count() > MAX_COMMENT_CHARS {
        let mut cut: String = trimmed.chars().take(MAX_COMMENT_CHARS - 3).collect();
        while cut.ends_with(' ') {
            cut.pop();
        }
        cut.push_str("...");
        cut
    } else {
        trimmed.to_string()
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", u32::from(c)));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Build the exact, transparent `wcos-compat-report-v1` JSON preview shown before any save.
pub fn build_report_preview(req: &ReportRequest) -> String {
    let app_id = sanitize_id(&req.app_id, "unknown-app", 80);
    let app_version = sanitize_version(&req.app_version);
    let gpu_tier = sanitize_gpu_tier(&req.gpu_tier);
    let observed_status = sanitize_status(&req.observed_status);
    let comment = redact_comment(&req.comment);

    let checks_json: String = if req.failed_checks.is_empty() {
        "[]".to_string()
    } else {
        let items: Vec<String> = req
            .failed_checks
            .iter()
            .take(MAX_FAILED_CHECKS)
            .map(|c| {
                let scrubbed: String = c.chars().filter(|ch| !ch.is_control()).take(120).collect();
                json_escape(&scrubbed)
            })
            .collect();
        format!("[{}]", items.join(", "))
    };

    format!(
        "{{\n  \"schema\": {},\n  \"app_id\": {},\n  \"app_version\": {},\n  \"wcos_version\": {},\n  \"wine_version\": {},\n  \"gpu_tier\": {},\n  \"observed_status\": {},\n  \"failed_checks\": {},\n  \"alternative_installed\": {},\n  \"comment\": {}\n}}\n",
        json_escape(SCHEMA),
        json_escape(&app_id),
        json_escape(&app_version),
        json_escape(WCOS_VERSION),
        json_escape(WINE_VERSION),
        json_escape(gpu_tier),
        json_escape(observed_status),
        checks_json,
        if req.alternative_installed { "true" } else { "false" },
        json_escape(&comment),
    )
}

pub fn default_report_path(app_id: &str) -> PathBuf {
    let dir = if let Ok(custom) = env::var("WCOS_COMPAT_REPORT_DIR") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            PathBuf::from(trimmed)
        } else {
            config_reports_dir()
        }
    } else {
        config_reports_dir()
    };
    let safe_name = sanitize_id(app_id, "compat-report", 64);
    dir.join(format!("{safe_name}.json"))
}

fn config_reports_dir() -> PathBuf {
    if let Ok(xdg) = env::var("XDG_CONFIG_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("wcos").join("compat-reports");
        }
    }
    if let Ok(home) = env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home)
                .join(".config")
                .join("wcos")
                .join("compat-reports");
        }
    }
    PathBuf::from("/tmp/wcos-compat-reports")
}

fn has_disallowed_path_component(path: &Path) -> bool {
    let s = path.to_string_lossy();
    s.is_empty()
        || s.bytes().any(|b| b < 0x20 || b == 0x7F)
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || s.replace('\\', "/").split('/').any(|seg| seg == "..")
}

fn has_symlink_ancestor(path: &Path) -> bool {
    for anc in path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc == Path::new("/") {
            break;
        }
        if let Ok(meta) = fs::symlink_metadata(anc) {
            if meta.file_type().is_symlink() {
                return true;
            }
        }
    }
    false
}

fn is_forbidden_system_path(path: &Path) -> bool {
    let s = path.to_string_lossy();
    let vfs = format!("/{}", s.trim_start_matches('/'));
    vfs == "/dev"
        || vfs.starts_with("/dev/")
        || vfs == "/proc"
        || vfs.starts_with("/proc/")
        || vfs == "/sys"
        || vfs.starts_with("/sys/")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReportPathStatus {
    Ready,
    ForbiddenSystemPath,
    SymlinkTarget,
    CorruptExistingReport,
    UnwritablePath(String),
}

fn nearest_existing_ancestor(mut dir: &Path) -> Option<&Path> {
    loop {
        if fs::symlink_metadata(dir).is_ok() {
            return Some(dir);
        }
        dir = dir.parent()?;
    }
}

fn dir_is_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".wcos-report-probe.{}", std::process::id()));
    let _ = fs::remove_file(&probe);
    let opened = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW_NONBLOCK_CLOEXEC)
        .open(&probe);
    match opened {
        Ok(f) => {
            drop(f);
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

fn existing_report_is_valid(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.file_type().is_file() || meta.len() > MAX_REPORT_BYTES as u64 {
        return false;
    }
    let Ok(file) = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW_NONBLOCK_CLOEXEC)
        .open(path)
    else {
        return false;
    };
    let Ok(fmeta) = file.metadata() else {
        return false;
    };
    if !fmeta.file_type().is_file() || fmeta.len() > MAX_REPORT_BYTES as u64 {
        return false;
    }
    let mut buf = Vec::new();
    if file
        .take((MAX_REPORT_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() > MAX_REPORT_BYTES
    {
        return false;
    }
    let Ok(raw) = String::from_utf8(buf) else {
        return false;
    };
    let Ok(crate::json::Value::Obj(entries)) = crate::json::parse(&raw) else {
        return false;
    };
    entries
        .iter()
        .any(|(k, v)| k == "schema" && matches!(v, crate::json::Value::Str(s) if s == SCHEMA))
}

/// Inspect a local report destination before writing so the UI can show a plain-language
/// recovery banner for symlinks, system paths, unwritable folders, or corrupt saved files.
pub fn inspect_report_path(path: &Path) -> ReportPathStatus {
    if has_disallowed_path_component(path) {
        return ReportPathStatus::UnwritablePath("Invalid report destination path.".into());
    }
    if is_forbidden_system_path(path) {
        return ReportPathStatus::ForbiddenSystemPath;
    }
    if has_symlink_ancestor(path) {
        return ReportPathStatus::SymlinkTarget;
    }
    let Some(parent) = path.parent() else {
        return ReportPathStatus::UnwritablePath("Invalid report destination path.".into());
    };
    if is_forbidden_system_path(parent) {
        return ReportPathStatus::ForbiddenSystemPath;
    }

    let mut target_exists = false;
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return ReportPathStatus::SymlinkTarget;
        }
        if !meta.file_type().is_file() {
            return ReportPathStatus::UnwritablePath(
                "Destination path is not a regular file.".into(),
            );
        }
        target_exists = true;
    }

    if let Ok(pmeta) = fs::symlink_metadata(parent) {
        if pmeta.file_type().is_symlink() {
            return ReportPathStatus::SymlinkTarget;
        }
        if !pmeta.file_type().is_dir() {
            return ReportPathStatus::UnwritablePath(
                "Report folder path is not a directory.".into(),
            );
        }
        if !dir_is_writable(parent) {
            return ReportPathStatus::UnwritablePath("Report folder is not writable.".into());
        }
    } else if let Some(anc) = nearest_existing_ancestor(parent) {
        if let Ok(ameta) = fs::symlink_metadata(anc) {
            if ameta.file_type().is_symlink() {
                return ReportPathStatus::SymlinkTarget;
            }
            if !ameta.file_type().is_dir() {
                return ReportPathStatus::UnwritablePath(
                    "Report folder ancestor is not a directory.".into(),
                );
            }
            if !dir_is_writable(anc) {
                return ReportPathStatus::UnwritablePath(
                    "Report folder cannot be created here.".into(),
                );
            }
        }
    } else {
        return ReportPathStatus::UnwritablePath("Report folder path is not accessible.".into());
    }

    if target_exists && !existing_report_is_valid(path) {
        return ReportPathStatus::CorruptExistingReport;
    }
    ReportPathStatus::Ready
}

/// Plain-language recovery banner copy for corrupt, symlinked, blocked, or unwritable report paths.
pub fn report_path_recovery_banner(status: &ReportPathStatus) -> Option<(&'static str, String)> {
    match status {
        ReportPathStatus::Ready => None,
        ReportPathStatus::ForbiddenSystemPath => Some((
            "Report destination blocked",
            "System paths such as /dev, /proc, and /sys cannot store compatibility reports. Choose a regular folder under your home directory or clear WCOS_COMPAT_REPORT_DIR.".to_string(),
        )),
        ReportPathStatus::SymlinkTarget => Some((
            "Report destination refused",
            "For safety, Compatibility Center will not overwrite or write through a symbolic link. Remove the link or choose a regular folder for local reports.".to_string(),
        )),
        ReportPathStatus::CorruptExistingReport => Some((
            "Existing report file is unreadable",
            "The saved report at this path is damaged or not a valid wcos-compat-report-v1 file. Saving a new opt-in report will safely replace it with a clean 0600 file.".to_string(),
        )),
        ReportPathStatus::UnwritablePath(_) => Some((
            "Report folder is not writable",
            "Compatibility Center cannot write to the report path. Check folder permissions or pick a writable folder in WCOS_COMPAT_REPORT_DIR, then try saving again.".to_string(),
        )),
    }
}

/// Map a save-time failure into plain-language recovery banner copy without raw OS errno jargon.
pub fn recovery_banner_for_save_error(err: &str) -> (&'static str, String) {
    let lower = err.to_ascii_lowercase();
    if lower.contains("opt-in") {
        (
            "Opt-in required before saving",
            "Turn on the local save switch above after reviewing the redacted preview, then choose Save local report.".to_string(),
        )
    } else if lower.contains("symbolic link") {
        (
            "Report destination refused",
            "For safety, Compatibility Center will not overwrite or write through a symbolic link. Remove the link or choose a regular folder for local reports.".to_string(),
        )
    } else if lower.contains("system path") || lower.contains("system directory") {
        (
            "Report destination blocked",
            "System paths such as /dev, /proc, and /sys cannot store compatibility reports. Choose a regular folder under your home directory or clear WCOS_COMPAT_REPORT_DIR.".to_string(),
        )
    } else {
        (
            "Report folder is not writable",
            "Compatibility Center cannot write to the report path. Check folder permissions or pick a writable folder in WCOS_COMPAT_REPORT_DIR, then try saving again.".to_string(),
        )
    }
}

/// Atomically write the redacted report JSON with mode `0600` ONLY when `opt_in == true`.
/// Refuses `/dev`, `/proc`, `/sys`, non-regular targets, and symlinks fail-closed.
pub fn save_report_opt_in(path: &Path, json_text: &str, opt_in: bool) -> Result<(), String> {
    if !opt_in {
        return Err("Opt-in confirmation is required before saving a report.".into());
    }
    if json_text.len() > MAX_REPORT_BYTES {
        return Err("Report payload exceeds maximum allowed size.".into());
    }
    if has_disallowed_path_component(path) {
        return Err("Invalid report destination path.".into());
    }
    if is_forbidden_system_path(path) {
        return Err("Refusing to write to a system path.".into());
    }
    if has_symlink_ancestor(path) {
        return Err("Refusing to write through a symbolic link folder.".into());
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err("Refusing to overwrite a symbolic link.".into());
        }
        if !meta.file_type().is_file() {
            return Err("Refusing to overwrite a non-regular report path.".into());
        }
    }
    let parent = path
        .parent()
        .ok_or_else(|| "Invalid report destination path.".to_string())?;
    if is_forbidden_system_path(parent) {
        return Err("Refusing to write inside a system directory.".into());
    }
    {
        use std::os::unix::fs::PermissionsExt;
        let mut anc = parent;
        while !anc.exists() {
            let Some(p) = anc.parent() else {
                break;
            };
            if p.as_os_str().is_empty() {
                break;
            }
            anc = p;
        }
        if let Ok(meta) = fs::symlink_metadata(anc) {
            if meta.file_type().is_symlink() {
                return Err("Refusing to write through a symbolic link folder.".into());
            }
            if !meta.file_type().is_dir() {
                return Err("Report folder path is not a directory.".into());
            }
            if (meta.permissions().mode() & 0o222) == 0 {
                return Err(
                    "Could not create report folder: target directory is read-only.".into(),
                );
            }
        }
    }
    fs::create_dir_all(parent).map_err(|e| {
        format!(
            "Could not create report folder: {}",
            crate::text::scrub_user_path(&e.to_string())
        )
    })?;
    if let Ok(meta) = fs::symlink_metadata(parent) {
        if meta.file_type().is_symlink() {
            return Err("Refusing to write through a symbolic link folder.".into());
        }
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "Invalid report file name.".to_string())?;
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));
    let _ = fs::remove_file(&tmp_path);

    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(0x20000) // O_NOFOLLOW (Rust OpenOptions sets O_CLOEXEC + create_new sets O_EXCL)
        .open(&tmp_path)
        .map_err(|e| {
            format!(
                "Could not open temporary report file: {}",
                crate::text::scrub_user_path(&e.to_string())
            )
        })?;
    f.write_all(json_text.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            format!(
                "Could not write report file: {}",
                crate::text::scrub_user_path(&e.to_string())
            )
        })?;
    drop(f);

    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!(
            "Could not enforce 0600 permissions on report file: {}",
            crate::text::scrub_user_path(&e.to_string())
        )
    })?;
    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!(
            "Could not finalize report file: {}",
            crate::text::scrub_user_path(&e.to_string())
        )
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn preview_emits_exact_v1_schema_and_redacts_pii() {
        let req = ReportRequest {
            app_id: "sqlitebrowser-3.13.1-x86".into(),
            app_version: "3.13.1".into(),
            gpu_tier: "Desktop-only".into(),
            observed_status: "unstable".into(),
            failed_checks: vec![],
            alternative_installed: true,
            comment: "Crashed opening /home/alice/test.db for alice@example.com from 192.168.1.42 token=secret123".into(),
        };
        let json = build_report_preview(&req);
        assert!(json.contains("\"schema\": \"wcos-compat-report-v1\""));
        assert!(json.contains("\"app_id\": \"sqlitebrowser-3.13.1-x86\""));
        assert!(json.contains("\"alternative_installed\": true"));
        assert!(!json.contains("alice@example.com"));
        assert!(!json.contains("/home/alice"));
        assert!(!json.contains("192.168.1.42"));
        assert!(!json.contains("secret123"));
        assert!(json.contains("[REDACTED-PATH]"));
        assert!(json.contains("[REDACTED-EMAIL]"));
        assert!(json.contains("[REDACTED-IP]"));
        assert!(json.contains("[REDACTED-SECRET]"));
    }

    #[test]
    fn save_refuses_without_opt_in_and_refuses_symlinks_and_dev() {
        let tmp = env::temp_dir().join(format!("wcos-compat-report-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let target = tmp.join("report.json");
        assert!(save_report_opt_in(&target, "{}\n", false).is_err());
        assert!(!target.exists());

        assert!(save_report_opt_in(Path::new("/dev/null"), "{}\n", true).is_err());

        let real = tmp.join("real.json");
        fs::write(&real, "keep").unwrap();
        let link = tmp.join("link.json");
        symlink(&real, &link).unwrap();
        assert!(save_report_opt_in(&link, "{}\n", true).is_err());

        save_report_opt_in(&target, "{\"schema\":\"wcos-compat-report-v1\"}\n", true).unwrap();
        let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn inspect_and_recovery_banner_handle_corrupt_symlink_and_unwritable_paths() {
        let tmp = env::temp_dir().join(format!(
            "wcos-compat-report-recovery-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        // 1. Fresh writable path is Ready with no recovery banner.
        let fresh = tmp.join("fresh.json");
        assert_eq!(inspect_report_path(&fresh), ReportPathStatus::Ready);
        assert!(report_path_recovery_banner(&ReportPathStatus::Ready).is_none());

        // 2. Corrupt existing report triggers plain-language recovery banner, and opt-in save replaces it cleanly with 0600.
        let corrupt = tmp.join("corrupt.json");
        fs::write(&corrupt, "{truncated json").unwrap();
        let st = inspect_report_path(&corrupt);
        assert_eq!(st, ReportPathStatus::CorruptExistingReport);
        let (title, body) = report_path_recovery_banner(&st).unwrap();
        assert!(title.contains("unreadable"));
        assert!(body.contains("wcos-compat-report-v1"));
        assert!(body.contains("0600"));

        let valid_json = build_report_preview(&ReportRequest {
            app_id: "sample-app".into(),
            app_version: "1.0".into(),
            gpu_tier: "Desktop-only".into(),
            observed_status: "works".into(),
            failed_checks: vec![],
            alternative_installed: false,
            comment: "Clean run".into(),
        });
        save_report_opt_in(&corrupt, &valid_json, true).unwrap();
        let mode = fs::metadata(&corrupt).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(inspect_report_path(&corrupt), ReportPathStatus::Ready);

        // 3. Symlink target & symlink parent dir both refuse with SymlinkTarget banner.
        let link_file = tmp.join("link.json");
        symlink(&corrupt, &link_file).unwrap();
        assert_eq!(
            inspect_report_path(&link_file),
            ReportPathStatus::SymlinkTarget
        );
        let real_dir = tmp.join("real-dir");
        fs::create_dir_all(&real_dir).unwrap();
        let link_dir = tmp.join("link-dir");
        symlink(&real_dir, &link_dir).unwrap();
        let through_link = link_dir.join("out.json");
        assert_eq!(
            inspect_report_path(&through_link),
            ReportPathStatus::SymlinkTarget
        );
        let err = save_report_opt_in(&through_link, &valid_json, true).unwrap_err();
        let (sym_title, sym_body) = recovery_banner_for_save_error(&err);
        assert!(sym_title.contains("refused"));
        assert!(sym_body.contains("symbolic link"));

        // 4. System path is blocked.
        assert_eq!(
            inspect_report_path(Path::new("/dev/null")),
            ReportPathStatus::ForbiddenSystemPath
        );
        let (sys_title, _) =
            report_path_recovery_banner(&ReportPathStatus::ForbiddenSystemPath).unwrap();
        assert!(sys_title.contains("blocked"));

        // 5. Directory at target path is unwritable.
        let dir_target = tmp.join("as-dir.json");
        fs::create_dir_all(&dir_target).unwrap();
        assert!(matches!(
            inspect_report_path(&dir_target),
            ReportPathStatus::UnwritablePath(_)
        ));
        assert!(save_report_opt_in(&dir_target, &valid_json, true).is_err());

        // 6. Read-only parent directory is unwritable and maps to plain-language banner.
        let ro_dir = tmp.join("ro-dir");
        fs::create_dir_all(&ro_dir).unwrap();
        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555)).unwrap();
        let ro_target = ro_dir.join("report.json");
        let ro_st = inspect_report_path(&ro_target);
        assert!(matches!(ro_st, ReportPathStatus::UnwritablePath(_)));
        let (ro_title, ro_body) = report_path_recovery_banner(&ro_st).unwrap();
        assert!(ro_title.contains("not writable"));
        assert!(!ro_body.contains("os error"));
        let save_err = save_report_opt_in(&ro_target, &valid_json, true).unwrap_err();
        let (se_title, se_body) = recovery_banner_for_save_error(&save_err);
        assert!(se_title.contains("not writable"));
        assert!(!se_body.contains("os error"));

        // Restore permissions before cleanup.
        let _ = fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o755));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn rejects_traversal_and_oversized_report_save() {
        assert!(matches!(
            inspect_report_path(Path::new("/tmp/../etc/report.json")),
            ReportPathStatus::UnwritablePath(_)
        ));
        assert!(save_report_opt_in(Path::new("/tmp/../etc/report.json"), "{}", true).is_err());
        let huge = "x".repeat(MAX_REPORT_BYTES + 1);
        assert!(
            save_report_opt_in(Path::new("/tmp/wcos-oversized-test.json"), &huge, true).is_err()
        );
    }

    #[test]
    fn strict_parity_rejects_control_char_paths_and_bounds_failed_checks() {
        assert!(matches!(
            inspect_report_path(Path::new("/tmp/bad\npath.json")),
            ReportPathStatus::UnwritablePath(_)
        ));
        assert!(save_report_opt_in(Path::new("/tmp/bad\x7fpath.json"), "{}", true).is_err());
        let req = ReportRequest {
            app_id: "sample".into(),
            app_version: "1.0".into(),
            gpu_tier: "Full".into(),
            observed_status: "works".into(),
            failed_checks: vec!["chk\x07ok".into(); MAX_FAILED_CHECKS + 10],
            alternative_installed: false,
            comment: String::new(),
        };
        let preview = build_report_preview(&req);
        assert!(preview.contains("chkok"));
        assert!(!preview.contains(r"\u0007"));
        assert_eq!(preview.matches("chkok").count(), MAX_FAILED_CHECKS);
    }

    #[test]
    fn redacts_removable_usb_media_paths_and_clamps_comment() {
        let raw =
            "Crashed launching /run/media/alice/WCOS-USB/app.exe and /media/bob/drive/log.txt";
        let out = redact_comment(raw);
        assert!(!out.contains("alice"));
        assert!(!out.contains("bob"));
        assert!(!out.contains("/run/media/"));
        assert!(!out.contains("/media/"));
        assert!(out.contains("[REDACTED-PATH]"));
    }

    #[test]
    fn write_report_refuses_0o555_ancestor_with_zero_residue() {
        use std::os::unix::fs::PermissionsExt;
        let base =
            std::env::temp_dir().join(format!("wcos-compat-report-ro-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o555)).unwrap();
        let target = base.join("nested").join("sub").join("report.json");
        let res = save_report_opt_in(&target, "{\"ok\":true}", true);
        let entries: Vec<_> = fs::read_dir(&base).unwrap().collect();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let _ = fs::remove_dir_all(&base);
        assert!(res.is_err());
        assert!(
            entries.is_empty(),
            "must leave zero subdirs or .tmp residue"
        );
    }

    #[test]
    fn redact_comment_handles_multibyte_utf8_after_windows_drive_without_panic() {
        let raw = "Opened C:\\aaaa\u{00e9}\\file.txt and C:\\Users\\alice\\report.log";
        let out = redact_comment(raw);
        assert!(out.contains("C:\\aaaa\u{00e9}\\file.txt"));
        assert!(!out.contains("alice"));
        assert!(out.contains("[REDACTED-PATH]"));
    }

    #[test]
    fn redact_comment_redacts_bare_and_subpath_root_case_insensitively_and_preserves_rootfs() {
        let raw = "bare /root and (/ROOT) and [/root] and /root. and /root! and /ROOT? and /root} /root& /root= /root# /root@ /root% /root+ /root* /root~ and /Root/secret/a.txt; keep /rootfs/etc/os-release and /root-cert.pem";
        let out = redact_comment(raw);
        assert!(!out.contains("/root "), "bare /root leaked: {out}");
        assert!(!out.contains("/root!"), "exclamation /root leaked: {out}");
        assert!(!out.contains("/ROOT?"), "question /ROOT leaked: {out}");
        assert!(!out.contains("/ROOT"), "bare /ROOT leaked: {out}");
        assert!(!out.contains("[/root]"), "bracketed /root leaked: {out}");
        assert!(!out.contains("/root."), "period /root leaked: {out}");
        assert!(!out.contains("/Root/secret"), "subpath /Root leaked: {out}");
        assert!(
            out.contains("/rootfs/etc/os-release"),
            "rootfs mangled: {out}"
        );
        assert!(out.contains("/root-cert.pem"), "root-cert mangled: {out}");
        let enc = "encoded /home%2Falice/x and /home%2falice/x and %2Fhome%2Falice/x and file:///%72oot/secret.txt; keep file:///%72ootfs/etc/os-release and %2Frootfs/etc/os-release and %2Froot-cert.pem";
        let enc_out = redact_comment(enc);
        assert!(
            !enc_out.contains("alice"),
            "percent-encoded home leaked: {enc_out}"
        );
        assert!(
            !enc_out.contains("%72oot/"),
            "percent-encoded root leaked: {enc_out}"
        );
        assert!(
            enc_out.contains("file:///%72ootfs/etc/os-release"),
            "encoded rootfs mangled: {enc_out}"
        );
        assert!(
            enc_out.contains("%2Frootfs/etc/os-release"),
            "encoded /rootfs mangled: {enc_out}"
        );
        assert!(
            enc_out.contains("%2Froot-cert.pem"),
            "encoded /root-cert.pem mangled: {enc_out}"
        );
        let dbl = "double /home%252Falice/x and /home%252falice/x and %252Fhome%252Falice/x and file:///%2572oot/secret.txt; keep file:///%2572ootfs/etc/os-release and %252Frootfs/etc/os-release and %252Froot-cert.pem and 100%2525 ok";
        let dbl_out = redact_comment(dbl);
        assert!(
            !dbl_out.contains("alice"),
            "double-encoded home leaked: {dbl_out}"
        );
        assert!(
            !dbl_out.contains("%2572oot/"),
            "double-encoded root leaked: {dbl_out}"
        );
        assert!(
            dbl_out.contains("file:///%2572ootfs/etc/os-release"),
            "double-encoded rootfs mangled: {dbl_out}"
        );
        assert!(
            dbl_out.contains("%252Frootfs/etc/os-release"),
            "double-encoded /rootfs mangled: {dbl_out}"
        );
        assert!(
            dbl_out.contains("%252Froot-cert.pem"),
            "double-encoded /root-cert.pem mangled: {dbl_out}"
        );
        assert!(
            dbl_out.contains("100%2525 ok"),
            "100%2525 ok mangled: {dbl_out}"
        );
        let bsl = "bsl /home%5Calice/x and /home%5calice/x and %5Chome%5Calice%5Cx and file:///%5Croot%5Csecret.txt and /home%255Calice/x and C:%5CUsers%5Calice%5Cx; keep /rootfs and /root-cert.pem and /%5Crootfs and /rootfs%5Cetc";
        let bsl_out = redact_comment(bsl);
        assert!(
            !bsl_out.to_lowercase().contains("alice"),
            "encoded-backslash home leaked: {bsl_out}"
        );
        assert!(
            !bsl_out.to_lowercase().contains("secret.txt"),
            "encoded-backslash root leaked: {bsl_out}"
        );
        assert!(
            bsl_out.contains("/%5Crootfs"),
            "/%5Crootfs mangled: {bsl_out}"
        );
        assert!(
            bsl_out.contains("/rootfs%5Cetc"),
            "/rootfs%5Cetc mangled: {bsl_out}"
        );
        let lit = r"lit /home\alice/x and /home\alice\Documents\notes.txt and \home\alice\x and /Users\alice\x and \Users\alice\x and /root\secret.txt and file:///root\secret.txt; keep /rootfs and /root-cert.pem and /rootfs\etc";
        let lit_out = redact_comment(lit);
        assert!(
            !lit_out.to_lowercase().contains("alice"),
            "literal-backslash user path leaked: {lit_out}"
        );
        assert!(
            !lit_out.to_lowercase().contains("secret.txt"),
            "literal-backslash root path leaked: {lit_out}"
        );
        assert!(lit_out.contains("/rootfs"), "/rootfs mangled: {lit_out}");
        assert!(
            lit_out.contains("/root-cert.pem"),
            "/root-cert.pem mangled: {lit_out}"
        );
        assert!(
            lit_out.contains(r"/rootfs\etc"),
            "/rootfs\\etc mangled: {lit_out}"
        );
    }

    #[test]
    fn redact_comment_redacts_unicode_and_entity_separators_and_preserves_rootfs() {
        let raw = r"A=/home%u005calice/x B=/home%u002falice/x C=/home&#92;alice/x D=/home&bsol;alice/x E=/root%u005csecret.txt F=/root&#92;secret.txt G=/root&bsol;secret.txt H=/rootfs I=/root-cert.pem J=/rootfs\etc K=/rootfs%u005cetc L=/rootfs&#92;etc";
        let out = redact_comment(raw);
        assert!(!out.to_lowercase().contains("alice"), "leaked alice: {out}");
        assert!(
            !out.to_lowercase().contains("secret.txt"),
            "leaked secret.txt: {out}"
        );
        assert!(out.contains("H=/rootfs"));
        assert!(out.contains("I=/root-cert.pem"));
        assert!(out.contains(r"J=/rootfs\etc"));
        assert!(out.contains("K=/rootfs%u005cetc"));
        assert!(out.contains("L=/rootfs&#92;etc"));
    }
}
