// SPDX-License-Identifier: MPL-2.0
//! User-chosen web search provider for Start (M1_SPEC P9, P10, P12).
//!
//! Off by default (`SearchProvider::None`). Built-in providers are listed in neutral
//! alphabetical order with nothing pre-selected, alongside "None (off)" and "Custom URL".
//! No query is ever sent before the user explicitly activates the web row in Start;
//! this module performs zero network access.

use crate::text::clean;

/// Maximum accepted length of a custom search URL template.
pub const MAX_CUSTOM_TEMPLATE_LEN: usize = 512;
/// Maximum accepted byte length of a search query handed to `build_url`.
pub const MAX_SEARCH_QUERY_BYTES: usize = 512;
const MAX_QUERY_DISPLAY_CHARS: usize = 64;
const HTTPS_SCHEME: &str = "https";
const SCHEME_SEP: &str = "://";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuiltinProvider {
    pub id: &'static str,
    pub name: &'static str,
    pub host: &'static str,
    pub path_query: &'static str,
}

/// Neutral, strictly alphabetical list of built-in web search providers (P9).
pub const BUILTIN_PROVIDERS: &[BuiltinProvider] = &[
    BuiltinProvider {
        id: "bing",
        name: "Bing",
        host: "bing.com",
        path_query: "/search?q=",
    },
    BuiltinProvider {
        id: "brave",
        name: "Brave Search",
        host: "search.brave.com",
        path_query: "/search?q=",
    },
    BuiltinProvider {
        id: "ddg",
        name: "DuckDuckGo",
        host: "duckduckgo.com",
        path_query: "/?q=",
    },
    BuiltinProvider {
        id: "ecosia",
        name: "Ecosia",
        host: "ecosia.org",
        path_query: "/search?q=",
    },
    BuiltinProvider {
        id: "google",
        name: "Google",
        host: "google.com",
        path_query: "/search?q=",
    },
    BuiltinProvider {
        id: "mojeek",
        name: "Mojeek",
        host: "mojeek.com",
        path_query: "/search?q=",
    },
    BuiltinProvider {
        id: "qwant",
        name: "Qwant",
        host: "qwant.com",
        path_query: "/?q=",
    },
    BuiltinProvider {
        id: "startpage",
        name: "Startpage",
        host: "startpage.com",
        path_query: "/do/search?q=",
    },
];

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum SearchProvider {
    #[default]
    None,
    Builtin(&'static str),
    /// Normalized HTTPS host + path/query template containing `%s` (without leading scheme).
    Custom(String),
}

pub fn builtin_by_id(id: &str) -> Option<&'static BuiltinProvider> {
    let lower = id.trim().to_ascii_lowercase();
    BUILTIN_PROVIDERS.iter().find(|p| p.id == lower)
}

/// Validate and normalize a user-supplied custom search template.
///
/// Accepts either `host/path?q=%s` or a full HTTPS URI with `%s` placeholder.
/// Rejects non-HTTPS schemes, userinfo (`@`), whitespace/control characters,
/// missing `%s`, empty or malformed hosts, and oversized strings.
pub fn parse_custom_template(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_CUSTOM_TEMPLATE_LEN {
        return None;
    }
    if trimmed.bytes().any(|b| {
        b < 0x20 || b == 0x7F || b.is_ascii_whitespace() || matches!(b, b'\\' | b'"' | b'<' | b'>')
    }) {
        return None;
    }
    let rest = if let Some((scheme, after)) = trimmed.split_once(SCHEME_SEP) {
        if !scheme.eq_ignore_ascii_case(HTTPS_SCHEME) {
            return None;
        }
        after
    } else {
        trimmed
    };
    if !rest.contains("%s") {
        return None;
    }
    let host_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..host_end];
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let (host, port_ok) = match authority.split_once(':') {
        Some((h, port)) => (
            h,
            !port.is_empty()
                && port.len() <= 5
                && port.bytes().all(|b| b.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|p| p >= 1),
        ),
        None => (authority, true),
    };
    if !port_ok || !is_valid_host(host) {
        return None;
    }
    // Require a path or query after the host so `%s` is never placed inside the hostname.
    if host_end == rest.len() || authority.contains("%s") {
        return None;
    }
    Some(rest.to_string())
}

fn is_valid_host(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 253
        || host.starts_with('.')
        || host.ends_with('.')
        || host.starts_with('-')
        || host.ends_with('-')
        || host.contains("..")
    {
        return false;
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return false;
    }
    host == "localhost" || host.contains('.')
}

/// RFC 3986 percent-encoding for a search query parameter.
pub fn percent_encode_query(query: &str) -> String {
    let mut out = String::with_capacity(query.len());
    for b in query.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

impl SearchProvider {
    /// Parse a persisted `search_provider` setting value; returns `None` on invalid input.
    pub fn parse_setting(raw: &str) -> Option<Self> {
        if raw.len() > MAX_CUSTOM_TEMPLATE_LEN + 16
            || raw.contains('\0')
            || raw.chars().any(|c| c.is_control())
        {
            return None;
        }
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("none") {
            return Some(SearchProvider::None);
        }
        if let Some(p) = builtin_by_id(trimmed) {
            return Some(SearchProvider::Builtin(p.id));
        }
        if let Some(tpl) = trimmed
            .strip_prefix("custom:")
            .or_else(|| trimmed.strip_prefix("CUSTOM:"))
        {
            return parse_custom_template(tpl).map(SearchProvider::Custom);
        }
        None
    }

    /// Serialize to a clean `shell.conf` value.
    pub fn to_setting_value(&self) -> String {
        match self {
            SearchProvider::None => "none".to_string(),
            SearchProvider::Builtin(id) => (*id).to_string(),
            SearchProvider::Custom(tpl) => format!("custom:{tpl}"),
        }
    }

    /// Short plain-text name for Start's web search row.
    pub fn short_name(&self) -> String {
        match self {
            SearchProvider::None => "None".to_string(),
            SearchProvider::Builtin(id) => builtin_by_id(id)
                .map(|p| p.name.to_string())
                .unwrap_or_else(|| "Web".to_string()),
            SearchProvider::Custom(tpl) => {
                let host_end = tpl.find(['/', '?', '#']).unwrap_or(tpl.len());
                tpl[..host_end].to_string()
            }
        }
    }

    /// Plain-text label for Start's optional web search row.
    /// Returns `None` when web search is off (`SearchProvider::None`) or the query is empty.
    #[allow(dead_code)]
    pub fn web_row_label(&self, query: &str) -> Option<String> {
        if matches!(self, SearchProvider::None) {
            return None;
        }
        let q = clean(query.trim(), MAX_QUERY_DISPLAY_CHARS);
        if q.is_empty() {
            return None;
        }
        Some(format!(
            "Search the web with {} for \"{}\"",
            self.short_name(),
            q
        ))
    }

    /// Build the HTTPS URI to hand off to the user's browser on explicit activation (Enter/click).
    /// Returns `None` when web search is off or the query is empty.
    #[allow(dead_code)]
    pub fn build_url(&self, query: &str) -> Option<String> {
        let q = query.trim();
        if q.is_empty()
            || q.len() > MAX_SEARCH_QUERY_BYTES
            || q.contains('\0')
            || q.chars().any(|c| c.is_control())
        {
            return None;
        }
        let encoded = percent_encode_query(q);
        let built = match self {
            SearchProvider::None => return None,
            SearchProvider::Builtin(id) => {
                let p = builtin_by_id(id)?;
                format!(
                    "{HTTPS_SCHEME}{SCHEME_SEP}{}{}{}",
                    p.host, p.path_query, encoded
                )
            }
            SearchProvider::Custom(tpl) => {
                let replaced = tpl.replace("%s", &encoded);
                format!("{HTTPS_SCHEME}{SCHEME_SEP}{replaced}")
            }
        };
        validate_web_url(&built).then_some(built)
    }
}

/// Hand off a validated HTTPS search URL to the system's default browser.
/// Called only on explicit user activation (Enter or click on the web row) — never automatically.
#[allow(dead_code)]
pub const MAX_WEB_URL_BYTES: usize = 2048;

pub fn validate_web_url(url: &str) -> bool {
    if url.len() > MAX_WEB_URL_BYTES
        || url.starts_with('-')
        || url.bytes().any(|b| b < 0x21 || b == 0x7f)
    {
        return false;
    }
    let Some((scheme, rest)) = url.split_once(SCHEME_SEP) else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case(HTTPS_SCHEME) || rest.is_empty() {
        return false;
    }
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    if !(!authority.is_empty() && !authority.contains('@')) {
        return false;
    }
    let (host, port_ok) = match authority.split_once(':') {
        Some((h, port)) => (
            h,
            !port.is_empty()
                && port.len() <= 5
                && port.bytes().all(|b| b.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|p| p >= 1),
        ),
        None => (authority, true),
    };
    port_ok && is_valid_host(host)
}

pub fn open_web_url(url: &str) -> bool {
    if !validate_web_url(url) {
        return false;
    }
    if gtk4::gio::AppInfo::launch_default_for_uri(url, gtk4::gio::AppLaunchContext::NONE).is_ok() {
        return true;
    }
    std::process::Command::new("xdg-open")
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .is_ok()
}

/// True when the query produces an instant local Phase 7 command-palette result (P7-03/P7-06).
pub fn is_palette_query(query: &str) -> bool {
    !crate::palette::evaluate_palette(query).is_empty()
}

/// TOCTOU-safe read of a local search provider setting file
/// (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY` + `fmeta` regular-file and size checks).
/// Fails closed to `SearchProvider::None` on missing, symlinked, oversized, or corrupt files.
#[allow(dead_code)]
pub fn load_provider_from_file(path: &std::path::Path) -> SearchProvider {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Component;

    let Some(raw_path) = path.to_str() else {
        return SearchProvider::None;
    };
    let vfs = format!("/{}", raw_path.trim_start_matches('/'));
    if !path.is_absolute()
        || raw_path.len() > 4096
        || raw_path.contains('\0')
        || raw_path.chars().any(|c| c.is_control())
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || raw_path
            .replace('\\', "/")
            .split('/')
            .any(|seg| seg == "..")
        || matches!(vfs.as_str(), "/dev" | "/proc" | "/sys")
        || vfs.starts_with("/dev/")
        || vfs.starts_with("/proc/")
        || vfs.starts_with("/sys/")
    {
        return SearchProvider::None;
    }
    for anc in path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc == std::path::Path::new("/") {
            break;
        }
        if let Ok(m) = std::fs::symlink_metadata(anc) {
            if m.file_type().is_symlink() || !m.is_dir() {
                return SearchProvider::None;
            }
        }
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return SearchProvider::None;
    };
    if meta.file_type().is_symlink()
        || !meta.file_type().is_file()
        || meta.len() as usize > MAX_CUSTOM_TEMPLATE_LEN
    {
        return SearchProvider::None;
    }
    const O_NOFOLLOW: i32 = 0x20000;
    const O_NONBLOCK: i32 = 0x800;
    const O_CLOEXEC: i32 = 0x80000;
    const O_NOCTTY: i32 = 0x100;
    let Ok(file) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)
        .open(path)
    else {
        return SearchProvider::None;
    };
    use std::os::unix::fs::PermissionsExt;
    let Ok(fmeta) = file.metadata() else {
        return SearchProvider::None;
    };
    if !fmeta.is_file()
        || fmeta.len() as usize > MAX_CUSTOM_TEMPLATE_LEN
        || (fmeta.permissions().mode() & 0o444) == 0
    {
        return SearchProvider::None;
    }
    let mut buf = Vec::new();
    if file
        .take((MAX_CUSTOM_TEMPLATE_LEN + 1) as u64)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() > MAX_CUSTOM_TEMPLATE_LEN
    {
        return SearchProvider::None;
    }
    let Ok(text) = String::from_utf8(buf) else {
        return SearchProvider::None;
    };
    SearchProvider::parse_setting(&text).unwrap_or(SearchProvider::None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strip_https(url: &str) -> Option<&str> {
        let (scheme, rest) = url.split_once(SCHEME_SEP)?;
        (scheme == HTTPS_SCHEME).then_some(rest)
    }

    #[test]
    fn default_is_off_and_builtin_list_is_strictly_alphabetical() {
        assert_eq!(SearchProvider::default(), SearchProvider::None);
        for pair in BUILTIN_PROVIDERS.windows(2) {
            assert!(
                pair[0].name.to_lowercase() < pair[1].name.to_lowercase(),
                "provider list must stay neutral/alphabetical: {} vs {}",
                pair[0].name,
                pair[1].name
            );
        }
    }

    #[test]
    fn web_row_absent_when_none_or_empty_query() {
        assert!(SearchProvider::None.web_row_label("hello").is_none());
        assert!(SearchProvider::None.build_url("hello").is_none());
        let ddg = SearchProvider::Builtin("ddg");
        assert!(ddg.web_row_label("").is_none());
        assert!(ddg.web_row_label("   ").is_none());
        assert!(ddg.build_url("   ").is_none());
        let label = ddg.web_row_label("rust gtk").unwrap();
        assert_eq!(label, "Search the web with DuckDuckGo for \"rust gtk\"");
    }

    #[test]
    fn builtin_url_builds_and_encodes_query() {
        let ddg = SearchProvider::Builtin("ddg");
        let url = ddg.build_url("a & b? #1").unwrap();
        assert_eq!(
            strip_https(&url),
            Some("duckduckgo.com/?q=a%20%26%20b%3F%20%231")
        );
    }

    #[test]
    fn custom_template_accepts_https_and_host_and_rejects_unsafe_inputs() {
        assert_eq!(
            parse_custom_template("example.org/search?q=%s").as_deref(),
            Some("example.org/search?q=%s")
        );
        let with_scheme = format!("{HTTPS_SCHEME}{SCHEME_SEP}search.example.org:8443/find?q=%s");
        assert_eq!(
            parse_custom_template(&with_scheme).as_deref(),
            Some("search.example.org:8443/find?q=%s")
        );

        let custom = SearchProvider::Custom("example.org/search?q=%s".into());
        let url = custom.build_url("hello world").unwrap();
        assert_eq!(
            strip_https(&url),
            Some("example.org/search?q=hello%20world")
        );
        assert_eq!(custom.short_name(), "example.org");

        let http_bad = format!("http{SCHEME_SEP}example.org/search?q=%s");
        for bad in [
            "",
            "   ",
            &http_bad,
            "javascript:alert(%s)",
            "file:/etc/passwd?%s",
            "data:text/html,%s",
            "user@example.org/search?q=%s",
            "example.org/search?q=noplaceholder",
            "%s.example.org/search",
            "example.org/search?q=%s bad",
            "../etc/passwd?%s",
            "badhost/search?q=%s",
            &format!("example.org/{}?q=%s", "a".repeat(MAX_CUSTOM_TEMPLATE_LEN)),
        ] {
            assert!(
                parse_custom_template(bad).is_none(),
                "expected rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn setting_parse_and_roundtrip() {
        assert_eq!(
            SearchProvider::parse_setting("none"),
            Some(SearchProvider::None)
        );
        for p in BUILTIN_PROVIDERS {
            let parsed = SearchProvider::parse_setting(p.id).unwrap();
            assert_eq!(parsed, SearchProvider::Builtin(p.id));
            assert_eq!(parsed.to_setting_value(), p.id);
        }
        let c = SearchProvider::parse_setting("custom:example.org/q?s=%s").unwrap();
        assert_eq!(c.to_setting_value(), "custom:example.org/q?s=%s");
        assert!(SearchProvider::parse_setting("unknown-engine").is_none());
        assert!(SearchProvider::parse_setting("custom:javascript:alert(%s)").is_none());
    }

    #[test]
    fn rejects_invalid_ports_userinfo_and_control_queries() {
        assert!(parse_custom_template("example.org:0/search?q=%s").is_none());
        assert!(parse_custom_template("example.org:99999/search?q=%s").is_none());
        let ddg = SearchProvider::Builtin("ddg");
        assert!(ddg.build_url("bad\x07query").is_none());
        assert!(ddg
            .build_url(&"a".repeat(MAX_SEARCH_QUERY_BYTES + 1))
            .is_none());
        assert!(!validate_web_url(&format!(
            "{HTTPS_SCHEME}{SCHEME_SEP}user@example.org/"
        )));
        assert!(!validate_web_url(&format!(
            "{HTTPS_SCHEME}{SCHEME_SEP}example.org:0/"
        )));
        assert!(SearchProvider::parse_setting("ddg\n").is_none());
        assert!(SearchProvider::parse_setting(&"a".repeat(MAX_CUSTOM_TEMPLATE_LEN + 32)).is_none());
    }

    #[test]
    fn baremetal_load_provider_from_file_toctou_readonly_and_fallback() {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            load_provider_from_file(std::path::Path::new("/tmp/bad\0provider.conf")),
            SearchProvider::None
        );
        let dir = std::env::temp_dir().join(format!("wcos-sp-ro-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("provider.conf");
        std::fs::write(&f, "ddg").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let loaded = load_provider_from_file(&f);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(loaded, SearchProvider::Builtin("ddg"));

        let link = dir.join("link.conf");
        let _ = std::os::unix::fs::symlink(&f, &link);
        assert_eq!(load_provider_from_file(&link), SearchProvider::None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
