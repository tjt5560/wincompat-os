// SPDX-License-Identifier: MPL-2.0
//! Compatibility labels for Windows apps, from Compat's `compat_center.json` (format 1,
//! docs/compat/COMPATIBILITY_CENTER.md section 7.2). Plain Rust, no GTK.
//!
//! A file that can't be read, or has a format this code doesn't know, gives no labels at all.

use std::collections::HashMap;

use crate::json::{self, Value};
use crate::text::clean;

pub const DATA_FILE: &str = "/usr/share/wcos/compat_center.json";
pub const MAX_DATA_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_APP_RECORD_ID_LEN: usize = 128;
pub const MAX_MIME_TYPES_PER_APP: usize = 64;
pub const MAX_CATALOG_APPS: usize = 4096;
pub const MAX_GPU_TIERS: usize = 32;
const FORMAT: i64 = 1;

/// Shown for a Windows app with no entry in the file. Never guessed from a similar name.
pub const NOT_TESTED: &str = "Not tested yet";
/// Shown for every Windows app when the file can't be used.
pub const UNAVAILABLE: &str = "Compatibility information unavailable";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Works,
    WorksWithIssues,
    Unstable,
    NotWorking,
    Unknown,
}

impl Status {
    fn parse(s: &str) -> Option<Status> {
        match s {
            "works" => Some(Status::Works),
            "works_with_issues" => Some(Status::WorksWithIssues),
            "unstable" => Some(Status::Unstable),
            "not_working" => Some(Status::NotWorking),
            "unknown" => Some(Status::Unknown),
            _ => None,
        }
    }

    /// The app has known problems, so Start explains them and names the alternative.
    pub fn has_problems(self) -> bool {
        matches!(
            self,
            Status::WorksWithIssues | Status::Unstable | Status::NotWorking
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Alternative {
    /// Compat's id, to find it among the installed apps.
    pub id: String,
    pub name: String,
    pub reason: String,
}
impl Alternative {
    pub fn line(&self) -> String {
        format!("Alternative: {}. {}", self.name, self.reason)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub name: String,
    /// `x86` or `x64`.
    pub arch: String,
    pub status: Status,
    /// The label to show, in Compat's words.
    pub label: String,
    /// The version that was tested. The label isn't about any other version.
    pub version: String,
    pub summary: String,
    pub alternative: Option<Alternative>,
    /// Normalized lowercase window class from `compat_center.json` (`StartupWMClass`).
    pub startup_wm_class: Option<String>,
    /// Validated MIME types the app can open, when declared in `compat_center.json`.
    pub mime_types: Vec<String>,
    /// Whether the app runs in a terminal rather than as a desktop window.
    pub terminal: bool,
    /// Whether Compat verified GUI desktop readiness for this app.
    pub wayland_ready: bool,
    /// Minimum GPU tier from `compat_center.json` (`Full`, `Desktop-only`, `virtual-kms`, etc.).
    pub min_gpu_tier: Option<String>,
    /// Direct3D backend (`dxvk`, `wined3d`, `software`, or `none`).
    pub d3d_backend: Option<String>,
    /// Plain-language graphics fallback note from `compat_center.json`.
    pub gpu_fallback_note: Option<String>,
}

/// One GPU tier entry from the top-level `gpu_tiers` catalog in `compat_center.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GpuTierInfo {
    pub tier: String,
    pub rank: i64,
    pub d3d_backend: String,
    pub vulkan_dxvk: bool,
    pub label: String,
    pub fallback_note: String,
}

/// Parsed Compatibility Center catalog: per-app records plus optional GPU tier descriptions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Catalog {
    pub records: Records,
    pub gpu_tiers: Vec<GpuTierInfo>,
}

const VALID_GPU_TIERS: &[&str] = &[
    "Full",
    "virtual-kms",
    "Desktop-only",
    "virtual-basic",
    "Unsupported",
    "none",
];

const VALID_D3D_BACKENDS: &[&str] = &["dxvk", "wined3d", "software", "none"];

impl Record {
    /// Short plain-language desktop-integration summary for Compatibility Center and Start.
    pub fn desktop_status_line(&self) -> Option<String> {
        if self.terminal {
            Some("Command-line app".into())
        } else if self.wayland_ready {
            if self.mime_types.is_empty() {
                Some("Desktop app".into())
            } else {
                Some("Desktop app · Opens associated files".into())
            }
        } else if !self.mime_types.is_empty() {
            Some("Opens associated files".into())
        } else {
            None
        }
    }

    /// Plain-language graphics tier and DXVK/WineD3D backend line for Compatibility Center.
    /// Returns None when GPU metadata is absent or `"none"` (fail-closed: never guesses).
    pub fn gpu_status_line(&self) -> Option<String> {
        let tier = self.min_gpu_tier.as_deref().filter(|t| *t != "none");
        let backend = self.d3d_backend.as_deref().filter(|b| *b != "none");
        fn backend_label(b: &str) -> &str {
            match b {
                "dxvk" => "DXVK / Vulkan",
                "wined3d" => "WineD3D / OpenGL",
                "software" => "Software",
                other => other,
            }
        }
        fn tier_label(t: &str) -> &str {
            match t {
                "Full" => "Full GPU tier",
                "Desktop-only" => "Desktop-only tier",
                "virtual-kms" => "Virtual display tier",
                "virtual-basic" => "Basic virtual display",
                "Unsupported" => "Unsupported GPU",
                other => other,
            }
        }
        match (tier, backend) {
            (Some(t), Some(b)) => Some(format!(
                "Graphics: {} ({})",
                tier_label(t),
                backend_label(b)
            )),
            (Some(t), None) => Some(format!("Graphics: {}", tier_label(t))),
            (None, Some(b)) => Some(format!("Graphics: {}", backend_label(b))),
            (None, None) => None,
        }
    }
}

pub type Records = HashMap<String, Record>;

pub fn field<'a>(obj: &'a Value, key: &str) -> Option<&'a Value> {
    match obj {
        Value::Obj(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
        _ => None,
    }
}

pub fn string(obj: &Value, key: &str, max: usize) -> Option<String> {
    match field(obj, key) {
        Some(Value::Str(s)) => Some(clean(s, max)).filter(|s| !s.is_empty()),
        _ => None,
    }
}

/// None if the field is missing or malformed, Some(None) if there is no alternative.
pub fn alternative(app: &Value) -> Option<Option<Alternative>> {
    Some(match field(app, "alternative")? {
        Value::Null => None,
        a => Some(Alternative {
            id: string(a, "id", 100)?,
            name: string(a, "name", 80)?,
            reason: string(a, "reason", 240)?,
        }),
    })
}

fn optional_bool(obj: &Value, key: &str) -> Option<bool> {
    match field(obj, key) {
        None => Some(false),
        Some(Value::Bool(b)) => Some(*b),
        _ => None,
    }
}

fn valid_wm_class(raw: &str) -> Option<String> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return None;
    }
    let cleaned = clean(raw, 128).trim().to_lowercase();
    if cleaned.is_empty()
        || cleaned.contains('/')
        || cleaned.contains('\\')
        || cleaned.contains("..")
    {
        return None;
    }
    Some(cleaned)
}

fn valid_mime_type(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let (ty, sub) = trimmed.split_once('/')?;
    if ty.is_empty() || sub.is_empty() || sub.contains('/') || trimmed.len() > 128 {
        return None;
    }
    let ok = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'+' | b'_'))
    };
    if !ok(ty) || !ok(sub) {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

fn optional_startup_wm_class(obj: &Value) -> Option<Option<String>> {
    match field(obj, "startup_wm_class") {
        None | Some(Value::Null) => Some(None),
        Some(Value::Str(s)) => valid_wm_class(s).map(Some),
        _ => None,
    }
}

fn optional_mime_types(obj: &Value) -> Option<Vec<String>> {
    match field(obj, "mime_types") {
        None => Some(Vec::new()),
        Some(Value::Arr(items)) => {
            if items.len() > MAX_MIME_TYPES_PER_APP {
                return None;
            }
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let Value::Str(s) = item else {
                    return None;
                };
                let mime = valid_mime_type(s)?;
                if !out.contains(&mime) {
                    out.push(mime);
                }
            }
            Some(out)
        }
        _ => None,
    }
}

fn optional_enum(obj: &Value, key: &str, allowed: &[&str]) -> Option<Option<String>> {
    match field(obj, key) {
        None | Some(Value::Null) => Some(None),
        Some(Value::Str(s)) => {
            if allowed.contains(&s.as_str()) {
                Some(Some(s.clone()))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn optional_clean_note(obj: &Value, key: &str, max: usize) -> Option<Option<String>> {
    match field(obj, key) {
        None | Some(Value::Null) => Some(None),
        Some(Value::Str(s)) => {
            let cleaned = clean(s, max);
            if cleaned.is_empty() {
                Some(None)
            } else {
                Some(Some(cleaned))
            }
        }
        _ => None,
    }
}

fn parse_gpu_tiers(doc: &Value) -> Result<Vec<GpuTierInfo>, &'static str> {
    let Some(val) = field(doc, "gpu_tiers") else {
        return Ok(Vec::new());
    };
    let Value::Arr(items) = val else {
        return Err("gpu_tiers must be an array");
    };
    if items.len() > MAX_GPU_TIERS {
        return Err("gpu_tiers exceeds maximum length");
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let tier = match field(item, "tier") {
            Some(Value::Str(s)) if VALID_GPU_TIERS.contains(&s.as_str()) && s != "none" => {
                s.clone()
            }
            _ => return Err("gpu_tiers entry has invalid tier"),
        };
        let rank = match field(item, "rank") {
            Some(Value::Int(Some(n))) => *n,
            _ => return Err("gpu_tiers entry has invalid rank"),
        };
        let d3d_backend = match field(item, "d3d_backend") {
            Some(Value::Str(s)) if VALID_D3D_BACKENDS.contains(&s.as_str()) && s != "none" => {
                s.clone()
            }
            _ => return Err("gpu_tiers entry has invalid d3d_backend"),
        };
        let vulkan_dxvk = match field(item, "vulkan_dxvk") {
            Some(Value::Bool(b)) => *b,
            _ => return Err("gpu_tiers entry has invalid vulkan_dxvk"),
        };
        let label = string(item, "label", 80).ok_or("gpu_tiers entry has invalid label")?;
        let fallback_note = string(item, "fallback_note", 320)
            .ok_or("gpu_tiers entry has invalid fallback_note")?;
        out.push(GpuTierInfo {
            tier,
            rank,
            d3d_backend,
            vulkan_dxvk,
            label,
            fallback_note,
        });
    }
    Ok(out)
}

fn record(app: &Value) -> Option<(String, Record)> {
    let id = match field(app, "id") {
        Some(Value::Str(s))
            if !s.is_empty()
                && s.len() <= MAX_APP_RECORD_ID_LEN
                && !s.contains('\0')
                && !s.chars().any(|c| c.is_control()) =>
        {
            s.clone()
        }
        _ => return None,
    };
    let status = match field(app, "status") {
        Some(Value::Str(s)) => Status::parse(s)?,
        _ => return None,
    };
    let alternative = alternative(app)?;
    let startup_wm_class = optional_startup_wm_class(app)?;
    let mime_types = optional_mime_types(app)?;
    let terminal = optional_bool(app, "terminal")?;
    let wayland_ready = optional_bool(app, "wayland_ready")?;
    let min_gpu_tier = optional_enum(app, "min_gpu_tier", VALID_GPU_TIERS)?;
    let d3d_backend = optional_enum(app, "d3d_backend", VALID_D3D_BACKENDS)?;
    let gpu_fallback_note = optional_clean_note(app, "gpu_fallback_note", 280)?;
    Some((
        id,
        Record {
            name: string(app, "name", 80)?,
            arch: string(app, "arch", 20)?,
            status,
            label: string(app, "label", 40)?,
            version: string(app, "version", 40)?,
            summary: string(app, "summary", 240)?,
            // Only for an app with known problems, whatever the file says.
            alternative: alternative.filter(|_| status.has_problems()),
            startup_wm_class,
            mime_types,
            terminal,
            wayland_ready,
            min_gpu_tier,
            d3d_backend,
            gpu_fallback_note,
        },
    ))
}

/// Match a compositor window `app_id` against `compat_center.json` records by `startup_wm_class`.
/// Refuses ambiguous matches (for example x64 + x86 builds sharing one executable name) unless
/// `compat_id_hint` disambiguates them, and never guesses across mismatched classes.
#[allow(dead_code)]
pub fn match_window<'a>(
    records: &'a Records,
    app_id: &str,
    compat_id_hint: Option<&str>,
) -> Option<(&'a str, &'a Record)> {
    let wanted = valid_wm_class(app_id)?;
    if let Some(hint) = compat_id_hint {
        let (id, rec) = records.get_key_value(hint)?;
        return (rec.startup_wm_class.as_deref() == Some(wanted.as_str()))
            .then_some((id.as_str(), rec));
    }
    let mut matches = records
        .iter()
        .filter(|(_, r)| r.startup_wm_class.as_deref() == Some(wanted.as_str()));
    let first = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    Some((first.0.as_str(), first.1))
}

/// Read the whole catalog (app records + optional GPU tier catalog). One bad entry refuses
/// the file: a wrong label is worse than none.
pub fn parse_catalog(text: &str) -> Result<Catalog, &'static str> {
    if (text.len() as u64) > MAX_DATA_BYTES || text.contains('\0') {
        return Err("compat catalog exceeds size limit or contains NUL");
    }
    let doc = json::parse(text)?;
    if field(&doc, "format") != Some(&Value::Int(Some(FORMAT))) {
        return Err("unknown format");
    }
    let gpu_tiers = parse_gpu_tiers(&doc)?;
    let Some(Value::Arr(apps)) = field(&doc, "apps") else {
        return Err("no app list");
    };
    if apps.len() > MAX_CATALOG_APPS {
        return Err("app list exceeds maximum length");
    }
    let mut out = Records::new();
    for app in apps {
        let (id, rec) = record(app).ok_or("an entry is incomplete")?;
        if out.insert(id, rec).is_some() {
            return Err("an app is listed twice");
        }
    }
    Ok(Catalog {
        records: out,
        gpu_tiers,
    })
}

/// Read the whole file. One bad entry refuses the file: a wrong label is worse than none.
#[allow(dead_code)]
pub fn parse(text: &str) -> Result<Records, &'static str> {
    parse_catalog(text).map(|c| c.records)
}

/// TOCTOU-safe read of `compat_center.json` (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY`
/// + `fmeta` regular-file and `MAX_DATA_BYTES` checks). Returns `None` cleanly on any error
///   so Start falls back to `UNAVAILABLE` without panicking on read-only Live USB boots.
#[allow(dead_code)]
pub fn load_records_from_file(path: &std::path::Path) -> Option<Records> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Component;

    let raw_path = path.to_str()?;
    let replaced = raw_path.replace('\\', "/");
    let vfs = format!("/{}", replaced.trim_start_matches('/'));
    if !path.is_absolute()
        || raw_path.len() > 4096
        || raw_path.contains('\0')
        || raw_path.chars().any(|c| c.is_control())
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || replaced.split('/').any(|seg| seg == "..")
        || matches!(vfs.as_str(), "/dev" | "/proc" | "/sys")
        || vfs.starts_with("/dev/")
        || vfs.starts_with("/proc/")
        || vfs.starts_with("/sys/")
    {
        return None;
    }
    for anc in path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc == std::path::Path::new("/") {
            break;
        }
        if let Ok(m) = std::fs::symlink_metadata(anc) {
            if m.file_type().is_symlink() || !m.is_dir() {
                return None;
            }
        }
    }
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() > MAX_DATA_BYTES {
        return None;
    }
    const O_NOFOLLOW: i32 = 0x20000;
    const O_NONBLOCK: i32 = 0x800;
    const O_CLOEXEC: i32 = 0x80000;
    const O_NOCTTY: i32 = 0x100;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)
        .open(path)
        .ok()?;
    use std::os::unix::fs::PermissionsExt;
    let fmeta = file.metadata().ok()?;
    if !fmeta.is_file() || fmeta.len() > MAX_DATA_BYTES || (fmeta.permissions().mode() & 0o444) == 0
    {
        return None;
    }
    let mut buf = Vec::new();
    file.take(MAX_DATA_BYTES + 1).read_to_end(&mut buf).ok()?;
    if (buf.len() as u64) > MAX_DATA_BYTES {
        return None;
    }
    let text = String::from_utf8(buf).ok()?;
    parse(&text).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const REAL: &str = include_str!("../../../compat/apps/compat_center.json");

    fn one(status: &str, alternative: &str) -> String {
        format!(
            r#"{{"format": 1, "apps": [{{"id": "a", "name": "A", "arch": "x64", "status": "{status}", "label": "L",
               "version": "1", "summary": "S", "alternative": {alternative}}}]}}"#
        )
    }

    #[test]
    fn reads_the_file_compat_generates() {
        let recs = parse(REAL).expect("compat_center.json");
        let npp = &recs["notepadpp-x64-8.9.9.1"];
        assert_eq!((npp.status, npp.label.as_str()), (Status::Works, "Works"));
        assert_eq!(npp.version, "8.9.9.1");
        assert_eq!(npp.startup_wm_class.as_deref(), Some("notepad++.exe"));
        assert!(npp.mime_types.iter().any(|m| m == "text/plain"));
        assert!(!npp.terminal);
        assert!(npp.wayland_ready);
        assert_eq!(
            npp.desktop_status_line().as_deref(),
            Some("Desktop app · Opens associated files")
        );

        let seven_zip = &recs["7zip-7za-x64-26.06"];
        assert!(seven_zip.terminal);
        assert!(!seven_zip.wayland_ready);
        assert!(seven_zip.mime_types.is_empty());
        assert_eq!(
            seven_zip.desktop_status_line().as_deref(),
            Some("Command-line app")
        );

        for r in recs.values() {
            assert!(r.alternative.is_none() || r.status.has_problems());
            assert!(r.startup_wm_class.is_some());
        }
    }

    #[test]
    fn rejects_malformed_desktop_metadata_and_matches_windows_safely() {
        let bad_mime = one("works", "null").replace(
            r#""alternative": null"#,
            r#""alternative": null, "mime_types": ["not-a-mime"]"#,
        );
        assert!(parse(&bad_mime).is_err());

        let bad_wm = one("works", "null").replace(
            r#""alternative": null"#,
            r#""alternative": null, "startup_wm_class": "../evil.exe""#,
        );
        assert!(parse(&bad_wm).is_err());

        let bad_flag = one("works", "null").replace(
            r#""alternative": null"#,
            r#""alternative": null, "wayland_ready": "yes""#,
        );
        assert!(parse(&bad_flag).is_err());

        let recs = parse(REAL).expect("compat_center.json");
        // Unique startup_wm_class matches directly.
        let (id, rec) = match_window(&recs, "DB Browser for SQLite.exe", None)
            .expect("unique GUI app should match case-insensitively");
        assert_eq!(id, "sqlitebrowser-3.13.1-x86");
        assert!(!rec.wayland_ready);

        // Co-installed x64 + x86 Notepad++ share startup_wm_class: ambiguous without hint.
        assert_eq!(match_window(&recs, "notepad++.exe", None), None);
        let (id, _) = match_window(&recs, "notepad++.exe", Some("notepadpp-x64-8.9.9.1"))
            .expect("explicit compat_id hint should disambiguate");
        assert_eq!(id, "notepadpp-x64-8.9.9.1");

        // Spoofed app_id with a valid hint must still be refused.
        assert_eq!(
            match_window(&recs, "spoofed.exe", Some("notepadpp-x64-8.9.9.1")),
            None
        );
    }

    #[test]
    fn refuses_what_it_does_not_know() {
        assert!(parse(&one("works", "null")).is_ok());
        assert!(parse(&one("works", "null").replace("\"format\": 1", "\"format\": 2")).is_err());
        assert!(parse(&one("works", "null").replace("\"format\": 1,", "")).is_err());
        assert!(parse(&one("splendid", "null")).is_err());
        assert!(parse(&one("works", "\"text\"")).is_err());
        assert!(parse(r#"{"format": 1}"#).is_err());
        assert!(parse("").is_err());
    }

    #[test]
    fn alternative_only_with_problems() {
        let alt = r#"{"id": "b", "name": "B", "reason": "R"}"#;
        let get = |s| parse(&one(s, alt)).unwrap()["a"].alternative.clone();
        assert_eq!(get("works"), None);
        assert_eq!(get("unknown"), None);
        assert_eq!(get("unstable").unwrap().name, "B");
    }

    #[test]
    fn text_is_cleaned() {
        let t = one("works", "null").replace("\"L\"", "\"Wo\\u202erks\\n\"");
        assert_eq!(parse(&t).unwrap()["a"].label, "Works");
    }

    #[test]
    fn empty_corrupt_truncated_and_duplicate_compat_json_fail_closed() {
        // Valid empty apps list returns empty Records cleanly.
        let empty = parse(r#"{"format": 1, "apps": []}"#).expect("valid empty apps list");
        assert!(empty.is_empty());

        // Empty, whitespace, truncated, wrong-type, and duplicate-ID payloads fail closed.
        let bad_payloads = [
            "",
            "   
	  ",
            "{}",
            r#"{"format": 1, "apps": null}"#,
            r#"{"format": 1, "apps": {}}"#,
            r#"{"format": 1, "apps": [{"id": "a""#,
            r#"{"format": 1, "apps": []} trailing"#,
            r#"{"format": 1, "apps": [
                {"id": "dup", "name": "A", "arch": "x64", "status": "works", "label": "Works", "version": "1", "summary": "S", "alternative": null},
                {"id": "dup", "name": "B", "arch": "x64", "status": "works", "label": "Works", "version": "1", "summary": "S", "alternative": null}
            ]}"#,
        ];
        for bad in bad_payloads {
            assert!(parse(bad).is_err(), "expected Err for payload: {bad:?}");
        }
    }

    #[test]
    fn reads_gpu_tier_metadata_and_fails_closed_when_malformed_or_absent() {
        let cat = parse_catalog(REAL).expect("real compat_center.json catalog");
        assert_eq!(cat.gpu_tiers.len(), 5);
        assert_eq!(cat.gpu_tiers[0].tier, "Full");
        assert_eq!(cat.gpu_tiers[0].d3d_backend, "dxvk");
        assert!(cat.gpu_tiers[0].vulkan_dxvk);

        let npp = &cat.records["notepadpp-x64-8.9.9.1"];
        assert_eq!(npp.min_gpu_tier.as_deref(), Some("Desktop-only"));
        assert_eq!(npp.d3d_backend.as_deref(), Some("wined3d"));
        assert_eq!(
            npp.gpu_status_line().as_deref(),
            Some("Graphics: Desktop-only tier (WineD3D / OpenGL)")
        );
        assert!(npp
            .gpu_fallback_note
            .as_deref()
            .is_some_and(|n| n.contains("WineD3D")));

        let seven_zip = &cat.records["7zip-7za-x64-26.06"];
        assert_eq!(seven_zip.min_gpu_tier.as_deref(), Some("none"));
        assert_eq!(seven_zip.d3d_backend.as_deref(), Some("none"));
        assert_eq!(seven_zip.gpu_status_line(), None);
        assert_eq!(seven_zip.gpu_fallback_note, None);

        // Absent GPU metadata in older format-1 JSON stays None (fail-closed: never guesses).
        let legacy = parse_catalog(&one("works", "null")).expect("legacy format-1");
        assert!(legacy.gpu_tiers.is_empty());
        assert_eq!(legacy.records["a"].gpu_status_line(), None);
        assert_eq!(legacy.records["a"].gpu_fallback_note, None);

        // Unknown tier, unknown backend, wrong-type note, or malformed gpu_tiers fail closed.
        let bad_tier = one("works", "null").replace(
            r#""alternative": null"#,
            r#""alternative": null, "min_gpu_tier": "Ultra""#,
        );
        assert!(parse_catalog(&bad_tier).is_err());

        let bad_backend = one("works", "null").replace(
            r#""alternative": null"#,
            r#""alternative": null, "d3d_backend": "metal""#,
        );
        assert!(parse_catalog(&bad_backend).is_err());

        let bad_note = one("works", "null").replace(
            r#""alternative": null"#,
            r#""alternative": null, "gpu_fallback_note": 42"#,
        );
        assert!(parse_catalog(&bad_note).is_err());

        let bad_tiers = r#"{"format": 1, "gpu_tiers": [{"tier": "Bogus"}], "apps": []}"#;
        assert!(parse_catalog(bad_tiers).is_err());
    }

    #[test]
    fn rejects_nul_oversized_and_control_char_compat_catalog() {
        assert!(parse_catalog("{\0}").is_err());
        let bad_id = r#"{"format": 1, "apps": [{"id": "bad\nid", "name": "A", "arch": "x64", "status": "works", "label": "Works", "version": "1", "summary": "S", "alternative": null}]}"#;
        assert!(parse_catalog(bad_id).is_err());
    }

    #[test]
    fn strict_parity_bounds_catalog_and_rejects_control_wm_class() {
        assert!(valid_wm_class("notepad++.exe").is_some());
        assert!(valid_wm_class("bad\x07.exe").is_none());
        assert!(valid_wm_class("bad\x7f.exe").is_none());
        assert!(valid_wm_class("..evil.exe").is_none());
        let too_many_tiers = format!(
            r#"{{"format": 1, "gpu_tiers": [{}], "apps": []}}"#,
            vec![
                r#"{"tier":"Full","rank":1,"d3d_backend":"dxvk","vulkan_dxvk":true,"label":"Full","fallback_note":"None"}"#;
                MAX_GPU_TIERS + 1
            ]
            .join(",")
        );
        assert!(parse_catalog(&too_many_tiers).is_err());
    }

    #[test]
    fn baremetal_load_records_from_file_toctou_readonly_and_fallback() {
        use std::os::unix::fs::PermissionsExt;
        assert!(load_records_from_file(std::path::Path::new("/tmp/bad\0compat.json")).is_none());

        let dir = std::env::temp_dir().join(format!("wcos-compat-ro-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("compat_center.json");
        std::fs::write(&f, r#"{"format":1,"apps":[]}"#).unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let loaded = load_records_from_file(&f);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(loaded.is_some());

        let link = dir.join("link.json");
        let _ = std::os::unix::fs::symlink(&f, &link);
        assert!(load_records_from_file(&link).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
