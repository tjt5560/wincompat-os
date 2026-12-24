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
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const SCHEMA: &str = "wcos-compat-report-v1";
pub const MAX_COMMENT_CHARS: usize = 500;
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
        if bytes[i] == b'@' && i > 0 {
            let mut start = i;
            while start > 0 && is_token_char(bytes[start - 1]) {
                start -= 1;
            }
            let mut end = i + 1;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'.' | b'-'))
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
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_unix_paths(s: &str) -> String {
    const PREFIXES: &[&str] = &["/home/", "/Users/", "/root/", "/workspace/"];
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        let rest = &s[i..];
        if let Some(prefix) = PREFIXES.iter().find(|p| rest.starts_with(*p)) {
            let mut end = i + prefix.len();
            while end < s.len() {
                let ch = s[end..].chars().next().unwrap();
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
        let ch = rest.chars().next().unwrap();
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
            && bytes[i].is_ascii_alphabetic()
            && bytes[i + 1] == b':'
            && bytes[i + 2] == b'\\'
            && s[i + 3..].len() >= 6
            && s[i + 3..i + 9].eq_ignore_ascii_case("Users\\");
        let unc = i + 3 < bytes.len()
            && bytes[i] == b'\\'
            && bytes[i + 1] == b'\\'
            && bytes[i + 2].is_ascii_alphanumeric();
        if win_user || unc {
            let mut end = i + if win_user { 9 } else { 2 };
            while end < s.len() {
                let ch = s[end..].chars().next().unwrap();
                if is_path_stop(ch) {
                    break;
                }
                end += ch.len_utf8();
            }
            out.push_str("[REDACTED-PATH]");
            i = end;
            continue;
        }
        let ch = s[i..].chars().next().unwrap();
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
        let ch = s[i..].chars().next().unwrap();
        if ch.is_whitespace() {
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        let mut end = i;
        while end < s.len() {
            let c = s[end..].chars().next().unwrap();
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
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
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
        let items: Vec<String> = req.failed_checks.iter().map(|c| json_escape(c)).collect();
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

fn is_forbidden_system_path(path: &Path) -> bool {
    let s = path.to_string_lossy();
    s == "/dev"
        || s.starts_with("/dev/")
        || s == "/proc"
        || s.starts_with("/proc/")
        || s == "/sys"
        || s.starts_with("/sys/")
}

/// Atomically write the redacted report JSON with mode `0600` ONLY when `opt_in == true`.
/// Refuses `/dev`, `/proc`, `/sys`, and symlinks fail-closed.
pub fn save_report_opt_in(path: &Path, json_text: &str, opt_in: bool) -> Result<(), String> {
    if !opt_in {
        return Err("Opt-in confirmation is required before saving a report.".into());
    }
    if is_forbidden_system_path(path) {
        return Err("Refusing to write to a system path.".into());
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err("Refusing to overwrite a symbolic link.".into());
        }
    }
    let parent = path
        .parent()
        .ok_or_else(|| "Invalid report destination path.".to_string())?;
    if is_forbidden_system_path(parent) {
        return Err("Refusing to write inside a system directory.".into());
    }
    fs::create_dir_all(parent).map_err(|e| format!("Could not create report folder: {e}"))?;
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
        .custom_flags(0x20000) // O_NOFOLLOW on Linux x86_64/aarch64
        .open(&tmp_path)
        .map_err(|e| format!("Could not open temporary report file: {e}"))?;
    f.write_all(json_text.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            format!("Could not write report file: {e}")
        })?;
    drop(f);

    let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("Could not finalize report file: {e}")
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
}
