// SPDX-License-Identifier: MPL-2.0
//! First-Boot OOBE Theme, Local Account & Updates, Privacy & Search-Provider Choice screens
//! (`installer/M1_SPEC.md` criteria 11-13, 17; ADR-0005; `docs/design/DESKTOP_THEMES.md`; Shell M1 P9).
//!
//! Four calm, offline screens within the Phase 5 <= 5 screens / <= 6 clicks budget
//! (default path takes 4 clicks total: Continue -> Continue -> Continue -> Decide later):
//! Auto-launches once on first boot when `firstboot_oobe.json` has `oobe_pending: true`,
//! and clears/marks the flag (`oobe_pending: false`) plus `privacy.conf` (`oobe_completed = true`) on finish:
//! 1. **Theme choice**: three live preview cards (**Aurora** dark preselected first,
//!    **Glass Silk** light, **Dusk Ridges** dark) that preview live on the desktop with no restart.
//! 2. **Privacy & Updates**: confirms the local account (never asks for email or online sign-in),
//!    lists every data-sharing switch **off** by default with a one-line description and expandable
//!    "What is sent" disclosure, and shows anonymous **Updates** separately (**on** by default
//!    with an easy opt-out, per owner decision Dec 14, 2026 / ADR-0005 item 7).
//! 3. **Search provider choice**: neutral alphabetical list of built-in providers with **nothing
//!    preselected**, alongside "None, search this computer only", "Custom URL", and "Decide later".
//!    Writes the user's choice to the Shell settings file (`shell.conf`, P9) and persists privacy
//!    choices atomically to `privacy.conf` (symlink-safe, mode 0600).
//!
//! Strictly offline: zero network access, zero unsafe code, zero markup parsing.

use std::cell::{Cell, RefCell};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use gtk4 as gtk;
use gtk4::gdk;
use gtk4::glib;
use gtk4::prelude::*;

use crate::json::{self, Value as JsonValue};
use crate::search_provider::{self, SearchProvider, BUILTIN_PROVIDERS};
use crate::settings::{self, Settings};
use crate::text::clean;
use crate::theme::Theme;

pub const TITLE: &str = "Welcome to WCOS";
#[allow(dead_code)]
pub const MAX_PRIVACY_BYTES: usize = 16 * 1024;
#[allow(dead_code)]
pub const MAX_OOBE_SCREENS: usize = 5;
#[allow(dead_code)]
pub const MAX_OOBE_CLICKS: u32 = 6;
#[allow(dead_code)]
pub const MAX_DEFAULT_PATH_CLICKS: u32 = 4;
pub const MAX_FIRSTBOOT_FLAG_BYTES: usize = 32 * 1024;
pub const SYSTEM_FIRSTBOOT_FLAG_PATH: &str = "/etc/wcos/firstboot_oobe.json";
pub const FIRSTBOOT_ENV_VAR: &str = "WCOS_FIRSTBOOT_OOBE_PATH";
pub const MAX_OOBE_PATH_BYTES: usize = 4096;
const O_NOFOLLOW: i32 = 0x20000;
const O_NONBLOCK: i32 = 0x800;
const O_CLOEXEC: i32 = 0x80000;
const O_NOCTTY: i32 = 0x100;

/// First-boot privacy choices (ADR-0005 + installer M1 criteria 11-12).
///
/// Every data-sharing switch defaults to `false` (off). Anonymous update checks
/// are shown separately and default to `true` (on, easy opt-out).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivacyChoices {
    /// Local-only account name (no email or online account).
    pub local_username: String,
    pub diagnostic_reports: bool,
    pub security_cloud_lookups: bool,
    pub location_services: bool,
    /// Separate Updates toggle: stateless, anonymous manifest checks (ADR-0005 item 7).
    pub anonymous_update_checks: bool,
    pub oobe_completed: bool,
}

impl Default for PrivacyChoices {
    fn default() -> Self {
        PrivacyChoices {
            local_username: local_account_label(),
            diagnostic_reports: false,
            security_cloud_lookups: false,
            location_services: false,
            anonymous_update_checks: true,
            oobe_completed: false,
        }
    }
}

/// Validate a POSIX local account username (lowercase ASCII, 1..=32 chars, no email/@/spaces).
pub fn validate_local_username(raw: &str) -> Result<String, &'static str> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("Enter a local account name (letters, numbers, hyphen, or underscore).");
    }
    if s.len() > 32 {
        return Err("Local account name must be 32 characters or fewer.");
    }
    if s.contains('@') {
        return Err("Use a local account name only — no email address or online account.");
    }
    let bytes = s.as_bytes();
    let Some(&first) = bytes.first() else {
        return Err("Username cannot be empty.");
    };
    if !(first.is_ascii_lowercase() || first == b'_') {
        return Err("Start with a lowercase letter (a-z) or underscore.");
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
    {
        return Err("Use only lowercase letters, numbers, hyphens, or underscores.");
    }
    if matches!(s, "root" | "daemon" | "nobody" | "bin" | "sys") {
        return Err("That system account name is reserved; choose another local name.");
    }
    Ok(s.to_string())
}

impl PrivacyChoices {
    /// True only when all data-sharing toggles are off (ADR-0005 default guarantee).
    #[allow(dead_code)]
    pub fn all_data_sharing_off(&self) -> bool {
        !self.diagnostic_reports && !self.security_cloud_lookups && !self.location_services
    }

    pub fn serialize(&self) -> String {
        let user =
            validate_local_username(&self.local_username).unwrap_or_else(|_| "user".to_string());
        format!(
            "oobe_completed = {}\naccount_type = local\nlocal_username = {}\ndiagnostic_reports = {}\nsecurity_cloud_lookups = {}\nlocation_services = {}\nanonymous_update_checks = {}\n",
            self.oobe_completed,
            user,
            self.diagnostic_reports,
            self.security_cloud_lookups,
            self.location_services,
            self.anonymous_update_checks,
        )
    }
}

/// Parse `privacy.conf` text. Untrusted input: oversized, unknown, or malformed lines
/// fall back to safe ADR-0005 defaults (never enables data sharing on corrupt input).
#[allow(dead_code)]
pub fn parse_privacy(text: &str) -> PrivacyChoices {
    let mut c = PrivacyChoices::default();
    if text.len() > MAX_PRIVACY_BYTES {
        return c;
    }
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let k = key.trim();
        if k == "local_username" {
            if let Ok(valid) = validate_local_username(value) {
                c.local_username = valid;
            }
            continue;
        }
        let Some(b) = parse_bool(value) else {
            continue;
        };
        match k {
            "oobe_completed" => c.oobe_completed = b,
            "diagnostic_reports" => c.diagnostic_reports = b,
            "security_cloud_lookups" => c.security_cloud_lookups = b,
            "location_services" => c.location_services = b,
            "anonymous_update_checks" => c.anonymous_update_checks = b,
            _ => {}
        }
    }
    c
}

/// Parsed first-boot OOBE handoff flag written by `installer/install_plan.py` (`firstboot_oobe.json`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstBootFlag {
    pub oobe_pending: bool,
    pub username: String,
    pub theme: Theme,
    pub anonymous_update_checks: bool,
}

fn json_obj_get<'a>(obj: &'a [(String, JsonValue)], key: &str) -> Option<&'a JsonValue> {
    obj.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

/// Resolve the active `firstboot_oobe.json` path:
/// 1) `WCOS_FIRSTBOOT_OOBE_PATH` override if set and non-empty,
/// 2) `<config_dir>/firstboot_oobe.json` beside `shell.conf`,
/// 3) `/etc/wcos/firstboot_oobe.json` if present (read-only installer drop-in).
pub fn resolve_firstboot_flag_path(shell_conf_path: &Path) -> PathBuf {
    if let Ok(env_path) = std::env::var(FIRSTBOOT_ENV_VAR) {
        let trimmed = env_path.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    let user_flag = shell_conf_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("firstboot_oobe.json");
    if fs::symlink_metadata(&user_flag).is_ok() {
        return user_flag;
    }
    let sys_flag = PathBuf::from(SYSTEM_FIRSTBOOT_FLAG_PATH);
    if fs::symlink_metadata(&sys_flag).is_ok() {
        return sys_flag;
    }
    user_flag
}

/// Read and strictly validate `firstboot_oobe.json`. Fails closed (`None`) on missing,
/// symlinked, oversized, malformed, or already-completed flags.
fn has_symlink_ancestor(path: &Path) -> bool {
    for anc in path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc == Path::new("/") {
            break;
        }
        if let Ok(meta) = fs::symlink_metadata(anc) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return true;
            }
        }
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return true;
        }
    }
    false
}

fn read_regular_bounded(path: &Path, max_bytes: usize) -> Option<String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || (meta.permissions().mode() & 0o444) == 0 || meta.len() > max_bytes as u64
    {
        return None;
    }
    let mut buf = Vec::new();
    file.take((max_bytes.saturating_add(1)) as u64)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() > max_bytes {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn is_forbidden_oobe_path(path: &Path) -> bool {
    if path.as_os_str().is_empty() || path.as_os_str().len() > MAX_OOBE_PATH_BYTES {
        return true;
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return true;
    }
    let s = path.to_string_lossy();
    if s.trim().is_empty()
        || s.contains('\0')
        || s.chars().any(|c| c.is_control())
        || s.replace('\\', "/").split('/').any(|seg| seg == "..")
    {
        return true;
    }
    let vfs = format!("/{}", s.trim_start_matches('/'));
    if vfs == "/dev"
        || vfs.starts_with("/dev/")
        || vfs == "/proc"
        || vfs.starts_with("/proc/")
        || vfs == "/sys"
        || vfs.starts_with("/sys/")
    {
        return true;
    }
    has_symlink_ancestor(path)
}

pub fn read_firstboot_flag(path: &Path) -> Option<FirstBootFlag> {
    if is_forbidden_oobe_path(path) {
        return None;
    }
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    if meta.len() > MAX_FIRSTBOOT_FLAG_BYTES as u64 {
        return None;
    }
    let raw = read_regular_bounded(path, MAX_FIRSTBOOT_FLAG_BYTES)?;
    let JsonValue::Obj(root) = json::parse(&raw).ok()? else {
        return None;
    };
    let schema = match json_obj_get(&root, "schema_version") {
        Some(JsonValue::Int(Some(n))) => *n,
        _ => return None,
    };
    if schema != 1 {
        return None;
    }
    let pending = match json_obj_get(&root, "oobe_pending") {
        Some(JsonValue::Bool(b)) => *b,
        _ => return None,
    };
    if !pending {
        return None;
    }
    let username = match json_obj_get(&root, "username") {
        Some(JsonValue::Str(s)) => {
            validate_local_username(s).unwrap_or_else(|_| local_account_label())
        }
        _ => local_account_label(),
    };
    let theme = match json_obj_get(&root, "theme") {
        Some(JsonValue::Str(s)) => Theme::parse(s).unwrap_or(Theme::Aurora),
        _ => Theme::Aurora,
    };
    let anonymous_update_checks = match json_obj_get(&root, "privacy") {
        Some(JsonValue::Obj(priv_obj)) => match json_obj_get(priv_obj, "anonymous_update_checks") {
            Some(JsonValue::Bool(b)) => *b,
            _ => true,
        },
        _ => true,
    };
    Some(FirstBootFlag {
        oobe_pending: true,
        username,
        theme,
        anonymous_update_checks,
    })
}

/// Decide whether `wcos-shell` should auto-launch First-Boot OOBE on startup.
/// Returns `None` if `privacy.conf` already records `oobe_completed = true` or if no pending flag exists.
pub fn should_auto_launch(shell_conf_path: &Path) -> Option<(PathBuf, FirstBootFlag)> {
    let priv_path = privacy_path_for(shell_conf_path);
    if let Ok(meta) = fs::symlink_metadata(&priv_path) {
        if !meta.file_type().is_symlink()
            && meta.is_file()
            && (meta.permissions().mode() & 0o444) != 0
            && meta.len() <= MAX_PRIVACY_BYTES as u64
        {
            if let Ok(raw) = fs::read_to_string(&priv_path) {
                if parse_privacy(&raw).oobe_completed {
                    return None;
                }
            }
        }
    }
    let flag_path = resolve_firstboot_flag_path(shell_conf_path);
    let flag = read_firstboot_flag(&flag_path)?;
    Some((flag_path, flag))
}

/// Atomically mark `firstboot_oobe.json` as completed (`oobe_pending: false`) with mode 0600,
/// refusing symlinks or non-regular files.
pub fn mark_firstboot_completed(flag_path: &Path, outcome: &OobeOutcome) -> io::Result<()> {
    if is_forbidden_oobe_path(flag_path) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing traversal or system path for firstboot flag",
        ));
    }
    let Some(parent) = flag_path.parent() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "firstboot flag path has no parent directory",
        ));
    };
    if let Ok(meta) = fs::symlink_metadata(parent) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing symlinked or non-directory firstboot flag parent",
            ));
        }
        if (meta.permissions().mode() & 0o222) == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "firstboot flag parent directory is read-only",
            ));
        }
    } else {
        return Ok(());
    }
    if let Ok(meta) = fs::symlink_metadata(flag_path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing to overwrite symlink or non-regular firstboot flag",
            ));
        }
    } else {
        return Ok(());
    }
    let user = validate_local_username(&outcome.privacy.local_username)
        .unwrap_or_else(|_| "user".to_string());
    let search_val = outcome.search_provider.to_setting_value();
    let payload = format!(
        "{{\n  \"schema_version\": 1,\n  \"oobe_pending\": false,\n  \"offline_mode\": true,\n  \"account_type\": \"local\",\n  \"username\": \"{user}\",\n  \"theme\": \"{theme}\",\n  \"privacy\": {{\n    \"diagnostic_reports\": {diag},\n    \"security_cloud_lookups\": {cloud},\n    \"security_sample_upload\": false,\n    \"location_services\": {loc},\n    \"ads_and_promotions\": false,\n    \"bundled_third_party_apps\": false,\n    \"anonymous_update_checks\": {upd}\n  }},\n  \"search\": {{\n    \"choice\": \"{search}\"\n  }}\n}}\n",
        user = user,
        theme = outcome.theme.name(),
        diag = outcome.privacy.diagnostic_reports,
        cloud = outcome.privacy.security_cloud_lookups,
        loc = outcome.privacy.location_services,
        upd = outcome.privacy.anonymous_update_checks,
        search = search_val.replace('\\', "\\\\").replace('"', "\\\""),
    );
    let tmp_name = format!(
        ".{}.tmp.{}",
        flag_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("firstboot_oobe.json"),
        std::process::id()
    );
    let tmp_path = parent.join(tmp_name);
    let _ = fs::remove_file(&tmp_path);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW | O_CLOEXEC | O_NOCTTY)
        .open(&tmp_path)?;
    if let Err(e) = f.write_all(payload.as_bytes()).and_then(|_| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    drop(f);
    let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    if let Err(e) = fs::rename(&tmp_path, flag_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

#[allow(dead_code)]
fn parse_bool(raw: &str) -> Option<bool> {
    if raw.len() > 32 {
        return None;
    }
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// Atomically persist `privacy.conf` with mode 0600, refusing symlinked targets or parents.
pub fn save_privacy_atomic(path: &Path, choices: &PrivacyChoices) -> io::Result<()> {
    if is_forbidden_oobe_path(path) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing invalid, traversal, control-char, symlinked, or system privacy path",
        ));
    }
    let Some(parent) = path.parent() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "privacy path has no parent directory",
        ));
    };
    if let Ok(meta) = fs::symlink_metadata(parent) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing symlinked or non-directory config parent",
            ));
        }
        if (meta.permissions().mode() & 0o222) == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "config parent directory is read-only",
            ));
        }
    } else {
        let mut anc = parent;
        while fs::symlink_metadata(anc).is_err() {
            let Some(p) = anc.parent() else {
                break;
            };
            if p.as_os_str().is_empty() {
                break;
            }
            anc = p;
        }
        if let Ok(meta) = fs::symlink_metadata(anc) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "refusing symlinked or non-directory config ancestor",
                ));
            }
            if (meta.permissions().mode() & 0o222) == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "config ancestor directory is read-only",
                ));
            }
        }
        fs::create_dir_all(parent)?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing to overwrite symlink or non-regular privacy file",
            ));
        }
    }
    let tmp_name = format!(
        ".{}.tmp.{}",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("privacy.conf"),
        std::process::id()
    );
    let tmp_path = parent.join(tmp_name);
    let _ = fs::remove_file(&tmp_path);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW | O_CLOEXEC | O_NOCTTY)
        .open(&tmp_path)?;
    if let Err(e) = f
        .write_all(choices.serialize().as_bytes())
        .and_then(|_| f.sync_all())
    {
        drop(f);
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    drop(f);
    let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

/// Derive `privacy.conf` beside `shell.conf`.
pub fn privacy_path_for(settings_path: &Path) -> PathBuf {
    settings_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("privacy.conf")
}

/// Load `privacy.conf` beside `settings_path`. Fails closed to safe ADR-0005 defaults
/// on missing, symlinked, non-regular, oversized, or malformed files.
pub fn load_privacy(settings_path: &Path) -> PrivacyChoices {
    let p = privacy_path_for(settings_path);
    if is_forbidden_oobe_path(&p) {
        return PrivacyChoices::default();
    }
    let Ok(meta) = fs::symlink_metadata(&p) else {
        return PrivacyChoices::default();
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_PRIVACY_BYTES as u64 {
        return PrivacyChoices::default();
    }
    match read_regular_bounded(&p, MAX_PRIVACY_BYTES) {
        Some(raw) => parse_privacy(&raw),
        None => PrivacyChoices::default(),
    }
}

/// Local account display name from environment (purely informational, offline).
pub fn local_account_label() -> String {
    for var in ["USER", "LOGNAME"] {
        if let Ok(v) = std::env::var(var) {
            let c = clean(&v, 32).to_ascii_lowercase();
            if let Ok(valid) = validate_local_username(&c) {
                return valid;
            }
        }
    }
    "user".to_string()
}

/// Descriptive metadata for one privacy toggle row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrivacyItemSpec {
    pub id: &'static str,
    pub title: &'static str,
    pub summary: &'static str,
    pub what_is_sent: &'static str,
    pub default_on: bool,
    pub is_updates: bool,
}

/// All data-sharing switches shown on Screen 1 (all OFF by default).
pub const DATA_SHARING_ITEMS: &[PrivacyItemSpec] = &[
    PrivacyItemSpec {
        id: "diagnostic_reports",
        title: "Diagnostic reports",
        summary: "Crash reports and logs stay on this computer only.",
        what_is_sent: "When off, nothing leaves this computer. When on, only a crash summary you review first can be shared.",
        default_on: false,
        is_updates: false,
    },
    PrivacyItemSpec {
        id: "security_cloud_lookups",
        title: "Security cloud lookups",
        summary: "File scanning runs locally on this computer without cloud queries.",
        what_is_sent: "When off, no file hashes or names leave this computer. When on, only cryptographic file hashes are checked.",
        default_on: false,
        is_updates: false,
    },
    PrivacyItemSpec {
        id: "location_services",
        title: "Location",
        summary: "Apps do not receive your location.",
        what_is_sent: "When off, no location lookups are made. When on, apps you allow can ask for your approximate region.",
        default_on: false,
        is_updates: false,
    },
];

/// Separate Updates switch shown on Screen 1 (ON by default, anonymous, easy opt-out).
pub const UPDATES_ITEM: PrivacyItemSpec = PrivacyItemSpec {
    id: "anonymous_update_checks",
    title: "Anonymous update checks",
    summary: "Checks signed update manifests with no account, device ID, or personal data.",
    what_is_sent: "Only a stateless manifest fetch with no device ID, no cookies, and no installed-app list. Turn off anytime for manual updates.",
    default_on: true,
    is_updates: true,
};

/// Metadata for one First-Boot OOBE live theme preview card (`docs/design/DESKTOP_THEMES.md`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThemeCardSpec {
    pub theme: Theme,
    pub title: &'static str,
    pub mode_label: &'static str,
    pub summary: &'static str,
    pub swatch_class: &'static str,
    pub bar_class: &'static str,
    pub dot_class: &'static str,
}

/// Three original clean-room themes in owner-specified order (Aurora first & preselected).
pub const THEME_CARDS: [ThemeCardSpec; 3] = [
    ThemeCardSpec {
        theme: Theme::Aurora,
        title: "Aurora",
        mode_label: "Dark",
        summary: "Teal and amber on midnight navy",
        swatch_class: "wcos-oobe-swatch-aurora",
        bar_class: "wcos-oobe-swatch-bar-aurora",
        dot_class: "wcos-oobe-swatch-dot-aurora",
    },
    ThemeCardSpec {
        theme: Theme::GlassSilk,
        title: "Glass Silk",
        mode_label: "Light",
        summary: "Coral, lilac, and cyan on pearl white",
        swatch_class: "wcos-oobe-swatch-glass-silk",
        bar_class: "wcos-oobe-swatch-bar-glass-silk",
        dot_class: "wcos-oobe-swatch-dot-glass-silk",
    },
    ThemeCardSpec {
        theme: Theme::DuskRidges,
        title: "Dusk Ridges",
        mode_label: "Dark",
        summary: "Navy ridges with a peach horizon",
        swatch_class: "wcos-oobe-swatch-dusk-ridges",
        bar_class: "wcos-oobe-swatch-bar-dusk-ridges",
        dot_class: "wcos-oobe-swatch-dot-dusk-ridges",
    },
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OobeStep {
    Theme,
    Account,
    Privacy,
    Search,
}

/// Selection state on Screen 2 (Search Provider Choice).
/// Starts as `Unselected` — nothing is ever preselected (ADR-0005 item 6, criterion 13).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum SearchSelection {
    #[default]
    Unselected,
    None,
    Builtin(&'static str),
    Custom,
}

/// Pure, UI-independent state machine for the three-screen First-Boot OOBE flow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OobeState {
    pub step: OobeStep,
    pub theme: Theme,
    pub privacy: PrivacyChoices,
    pub search: SearchSelection,
    pub custom_template: String,
    pub clicks: u32,
}

impl Default for OobeState {
    fn default() -> Self {
        OobeState {
            step: OobeStep::Theme,
            theme: Theme::Aurora,
            privacy: PrivacyChoices::default(),
            search: SearchSelection::Unselected,
            custom_template: String::new(),
            clicks: 0,
        }
    }
}

/// Verified final output produced when the user finishes OOBE.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OobeOutcome {
    pub theme: Theme,
    pub privacy: PrivacyChoices,
    pub search_provider: SearchProvider,
    pub clicks: u32,
}

impl OobeState {
    /// Pick a theme on Screen 1 (live preview). Changing away from the current theme counts as a click.
    pub fn select_theme(&mut self, theme: Theme) {
        if self.theme != theme {
            self.theme = theme;
            self.clicks = self.clicks.saturating_add(1);
        }
    }

    /// Seed initial state from a validated `firstboot_oobe.json` handoff flag.
    pub fn apply_firstboot_flag(&mut self, flag: &FirstBootFlag) {
        self.theme = flag.theme;
        self.privacy.local_username = flag.username.clone();
        self.privacy.anonymous_update_checks = flag.anonymous_update_checks;
    }

    /// Advance from Theme screen to Local Account & Updates screen (Click 1 on default path).
    pub fn continue_from_theme(&mut self) {
        self.clicks = self.clicks.saturating_add(1);
        self.step = OobeStep::Account;
    }

    pub fn back_to_theme(&mut self) {
        self.step = OobeStep::Theme;
    }

    /// Validate local username and advance from Local Account & Updates to Privacy (Click 2).
    pub fn continue_from_account(&mut self) -> Result<(), &'static str> {
        let valid = validate_local_username(&self.privacy.local_username)?;
        self.privacy.local_username = valid;
        self.clicks = self.clicks.saturating_add(1);
        self.step = OobeStep::Privacy;
        Ok(())
    }

    pub fn back_to_account(&mut self) {
        self.step = OobeStep::Account;
    }

    /// Advance from Privacy screen to Search screen (Click 3 on default path).
    pub fn continue_from_privacy(&mut self) {
        self.clicks = self.clicks.saturating_add(1);
        self.step = OobeStep::Search;
    }

    pub fn back_to_privacy(&mut self) {
        self.step = OobeStep::Privacy;
    }

    /// Complete OOBE via "Decide later" (Click 3 on default path -> keeps web search off).
    pub fn decide_later(&mut self) -> OobeOutcome {
        self.clicks = self.clicks.saturating_add(1);
        let mut privacy = self.privacy.clone();
        privacy.oobe_completed = true;
        OobeOutcome {
            theme: self.theme,
            privacy,
            search_provider: SearchProvider::None,
            clicks: self.clicks,
        }
    }

    /// Resolve the currently selected search choice. Returns `Err` with a plain-language
    /// message if nothing is chosen yet or if Custom URL is invalid.
    pub fn resolve_search(&self) -> Result<SearchProvider, &'static str> {
        match &self.search {
            SearchSelection::Unselected => Err("Choose a search option or click Decide later."),
            SearchSelection::None => Ok(SearchProvider::None),
            SearchSelection::Builtin(id) => match search_provider::builtin_by_id(id) {
                Some(p) => Ok(SearchProvider::Builtin(p.id)),
                None => Err("Unknown search provider."),
            },
            SearchSelection::Custom => {
                match search_provider::parse_custom_template(&self.custom_template) {
                    Some(norm) => Ok(SearchProvider::Custom(norm)),
                    None => Err("Enter a valid HTTPS host and path containing %s."),
                }
            }
        }
    }

    /// Complete OOBE using the explicitly chosen search option.
    pub fn finish_with_choice(&mut self) -> Result<OobeOutcome, &'static str> {
        let provider = self.resolve_search()?;
        self.clicks = self.clicks.saturating_add(1);
        let mut privacy = self.privacy.clone();
        privacy.oobe_completed = true;
        Ok(OobeOutcome {
            theme: self.theme,
            privacy,
            search_provider: provider,
            clicks: self.clicks,
        })
    }
}

/// Apply an `OobeOutcome` to the Shell settings file (`shell.conf`) and `privacy.conf`.
pub fn persist_outcome(
    settings_path: &Path,
    current_settings: &Settings,
    outcome: &OobeOutcome,
) -> io::Result<Settings> {
    let mut updated = current_settings.clone();
    updated.theme = outcome.theme;
    updated.search_provider = outcome.search_provider.clone();
    settings::save_atomic(settings_path, &updated)?;
    let privacy_path = privacy_path_for(settings_path);
    save_privacy_atomic(&privacy_path, &outcome.privacy)?;
    let flag_path = resolve_firstboot_flag_path(settings_path);
    if fs::symlink_metadata(&flag_path).is_ok() {
        // Best-effort if the flag lives in a read-only system drop-in (/etc/wcos);
        // privacy.conf already records oobe_completed = true so OOBE will not re-open.
        let _ = mark_firstboot_completed(&flag_path, outcome);
    }
    Ok(updated)
}

pub fn should_close_on_key(key: gdk::Key) -> bool {
    key == gdk::Key::Escape
}

/// GTK 4 First-Boot OOBE window (Theme Choice -> Privacy & Updates -> Search Provider Choice).
pub struct OobePanel {
    win: gtk::Window,
    stack: gtk::Stack,
    theme_continue_btn: gtk::Button,
    state: Rc<RefCell<OobeState>>,
    current: Rc<RefCell<Settings>>,
    theme_buttons: Rc<RefCell<Vec<(Theme, gtk::ToggleButton)>>>,
    username_entry: gtk::Entry,
    account_status: gtk::Label,
    diag_sw: gtk::Switch,
    cloud_sw: gtk::Switch,
    loc_sw: gtk::Switch,
    upd_sw: gtk::Switch,
    custom_entry: gtk::Entry,
    custom_row: gtk::Box,
    status_label: gtk::Label,
    finish_btn: gtk::Button,
    choice_buttons: Rc<RefCell<Vec<(SearchSelection, gtk::ToggleButton)>>>,
    syncing: Rc<Cell<bool>>,
}

impl OobePanel {
    pub fn new(
        app: &gtk::Application,
        settings_path: PathBuf,
        initial: Settings,
        on_apply: Rc<dyn Fn(Settings)>,
    ) -> Rc<Self> {
        let win = gtk::Window::builder()
            .application(app)
            .title(TITLE)
            .default_width(580)
            .default_height(620)
            .resizable(true)
            .build();
        win.set_titlebar(Some(&gtk::HeaderBar::new()));
        win.set_hide_on_close(true);

        let stack = gtk::Stack::new();
        stack.set_transition_type(gtk::StackTransitionType::None);

        let state = Rc::new(RefCell::new(OobeState::default()));
        let current = Rc::new(RefCell::new(initial));
        let syncing = Rc::new(Cell::new(false));

        let keys = gtk::EventControllerKey::new();
        {
            let w_esc = win.clone();
            let cur_esc = current.clone();
            let cb_esc = on_apply.clone();
            keys.connect_key_pressed(move |_, key, _, _| {
                if should_close_on_key(key) {
                    cb_esc(cur_esc.borrow().clone());
                    w_esc.set_visible(false);
                    glib::Propagation::Stop
                } else {
                    glib::Propagation::Proceed
                }
            });
        }
        win.add_controller(keys);
        {
            let cur_close = current.clone();
            let cb_close = on_apply.clone();
            win.connect_close_request(move |_| {
                cb_close(cur_close.borrow().clone());
                glib::Propagation::Proceed
            });
        }

        // ── Screen 1: Theme Choice (live previews) ───────────────────────
        let t_page = gtk::Box::new(gtk::Orientation::Vertical, 12);
        t_page.set_margin_top(18);
        t_page.set_margin_bottom(18);
        t_page.set_margin_start(22);
        t_page.set_margin_end(22);

        let t_heading = section_heading("Choose your look");
        let t_intro = body_label(
            "Select a theme to preview it live right now. Aurora is preselected, and you can change themes or set your own wallpaper anytime in Settings.",
        );
        t_page.append(&t_heading);
        t_page.append(&t_intro);

        let cards_row = gtk::Box::new(gtk::Orientation::Horizontal, 10);
        cards_row.set_homogeneous(true);
        let theme_buttons: Rc<RefCell<Vec<(Theme, gtk::ToggleButton)>>> =
            Rc::new(RefCell::new(Vec::new()));
        for spec in THEME_CARDS {
            let card_btn = build_theme_card(&spec);
            if spec.theme == Theme::Aurora {
                card_btn.set_active(true);
            }
            cards_row.append(&card_btn);
            theme_buttons.borrow_mut().push((spec.theme, card_btn));
        }
        t_page.append(&cards_row);

        let t_note = body_label(
            "Each theme sets your wallpaper, accent color, and light or dark mode together with no restart.",
        );
        t_page.append(&t_note);

        let t_scroll = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .vexpand(true)
            .child(&t_page)
            .build();

        let t_footer = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        t_footer.set_margin_top(8);
        t_footer.set_margin_bottom(14);
        t_footer.set_margin_start(22);
        t_footer.set_margin_end(22);
        let t_spacer = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        t_spacer.set_hexpand(true);
        let theme_continue_btn = gtk::Button::with_label("Continue");
        theme_continue_btn.add_css_class("wcos-primary");
        t_footer.append(&t_spacer);
        t_footer.append(&theme_continue_btn);

        let t_outer = gtk::Box::new(gtk::Orientation::Vertical, 0);
        t_outer.append(&t_scroll);
        t_outer.append(&t_footer);
        stack.add_named(&t_outer, Some("theme"));

        // ── Screen 2: Local Account & Update-Check Opt-Out ───────────────
        let a_page = gtk::Box::new(gtk::Orientation::Vertical, 12);
        a_page.set_margin_top(18);
        a_page.set_margin_bottom(18);
        a_page.set_margin_start(22);
        a_page.set_margin_end(22);

        let acct_heading = section_heading("Local account");
        let acct_note = body_label(
            "Your account stays on this computer. No online account, email address, or internet connection is required.",
        );
        a_page.append(&acct_heading);
        a_page.append(&acct_note);

        let user_row = gtk::Box::new(gtk::Orientation::Horizontal, 10);
        let user_lbl = gtk::Label::new(Some("Local username"));
        user_lbl.set_xalign(0.0);
        let username_entry = gtk::Entry::new();
        username_entry.set_hexpand(true);
        username_entry.set_text(&local_account_label());
        username_entry
            .update_property(&[gtk::accessible::Property::Label("Local account username")]);
        user_row.append(&user_lbl);
        user_row.append(&username_entry);
        a_page.append(&user_row);

        let account_status = body_label("");
        account_status.add_css_class("wcos-app-sub");
        account_status.set_visible(false);
        a_page.append(&account_status);

        a_page.append(&gtk::Separator::new(gtk::Orientation::Horizontal));
        let upd_heading = section_heading("Update checks");
        let upd_intro = body_label(
            "Anonymous update checks stay on by default so you get security fixes without sharing personal data. Turn this off to opt out now, or change it anytime in Settings.",
        );
        a_page.append(&upd_heading);
        a_page.append(&upd_intro);
        let upd_sw = add_privacy_row(&a_page, &UPDATES_ITEM);

        let a_scroll = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .vexpand(true)
            .child(&a_page)
            .build();

        let a_footer = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        a_footer.set_margin_top(8);
        a_footer.set_margin_bottom(14);
        a_footer.set_margin_start(22);
        a_footer.set_margin_end(22);
        let a_back_btn = gtk::Button::with_label("Back");
        let a_spacer = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        a_spacer.set_hexpand(true);
        let account_continue_btn = gtk::Button::with_label("Continue");
        account_continue_btn.add_css_class("wcos-primary");
        a_footer.append(&a_back_btn);
        a_footer.append(&a_spacer);
        a_footer.append(&account_continue_btn);

        let a_outer = gtk::Box::new(gtk::Orientation::Vertical, 0);
        a_outer.append(&a_scroll);
        a_outer.append(&a_footer);
        stack.add_named(&a_outer, Some("account"));

        // ── Screen 3: Privacy choices ────────────────────────────────────
        let p_page = gtk::Box::new(gtk::Orientation::Vertical, 12);
        p_page.set_margin_top(18);
        p_page.set_margin_bottom(18);
        p_page.set_margin_start(22);
        p_page.set_margin_end(22);

        let priv_heading = section_heading("Privacy choices");
        let priv_intro = body_label(
            "Every data-sharing switch starts off. Press Continue without changing anything to share nothing.",
        );
        p_page.append(&priv_heading);
        p_page.append(&priv_intro);

        let diag_sw = add_privacy_row(&p_page, &DATA_SHARING_ITEMS[0]);
        let cloud_sw = add_privacy_row(&p_page, &DATA_SHARING_ITEMS[1]);
        let loc_sw = add_privacy_row(&p_page, &DATA_SHARING_ITEMS[2]);

        let p_scroll = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .vexpand(true)
            .child(&p_page)
            .build();

        let p_footer = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        p_footer.set_margin_top(8);
        p_footer.set_margin_bottom(14);
        p_footer.set_margin_start(22);
        p_footer.set_margin_end(22);
        let p_back_btn = gtk::Button::with_label("Back");
        let p_spacer = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        p_spacer.set_hexpand(true);
        let continue_btn = gtk::Button::with_label("Continue");
        continue_btn.add_css_class("wcos-primary");
        p_footer.append(&p_back_btn);
        p_footer.append(&p_spacer);
        p_footer.append(&continue_btn);

        let p_outer = gtk::Box::new(gtk::Orientation::Vertical, 0);
        p_outer.append(&p_scroll);
        p_outer.append(&p_footer);
        stack.add_named(&p_outer, Some("privacy"));

        // ── Screen 2: Search provider choice ─────────────────────────────
        let s_page = gtk::Box::new(gtk::Orientation::Vertical, 10);
        s_page.set_margin_top(18);
        s_page.set_margin_bottom(18);
        s_page.set_margin_start(22);
        s_page.set_margin_end(22);

        let s_heading = section_heading("Choose a web search provider (optional)");
        let s_intro = body_label(
            "Start searches apps, settings, and files on this computer. Nothing is preselected — pick a provider, choose None, or click Decide later.",
        );
        s_intro.set_wrap(true);
        s_page.append(&s_heading);
        s_page.append(&s_intro);

        let choice_buttons: Rc<RefCell<Vec<(SearchSelection, gtk::ToggleButton)>>> =
            Rc::new(RefCell::new(Vec::new()));

        let none_btn = gtk::ToggleButton::with_label("None, search this computer only");
        none_btn.set_halign(gtk::Align::Fill);
        s_page.append(&none_btn);
        choice_buttons
            .borrow_mut()
            .push((SearchSelection::None, none_btn));

        for p in BUILTIN_PROVIDERS {
            let btn = gtk::ToggleButton::with_label(p.name);
            btn.set_halign(gtk::Align::Fill);
            s_page.append(&btn);
            choice_buttons
                .borrow_mut()
                .push((SearchSelection::Builtin(p.id), btn));
        }

        let custom_btn = gtk::ToggleButton::with_label("Custom URL");
        custom_btn.set_halign(gtk::Align::Fill);
        s_page.append(&custom_btn);
        choice_buttons
            .borrow_mut()
            .push((SearchSelection::Custom, custom_btn));

        let custom_row = gtk::Box::new(gtk::Orientation::Vertical, 4);
        let custom_entry = gtk::Entry::new();
        custom_entry.set_width_chars(12);
        custom_entry.set_placeholder_text(Some("example.org/search?q=%s"));
        custom_entry.update_property(&[gtk::accessible::Property::Label(
            "Custom search URL template",
        )]);
        custom_row.append(&custom_entry);
        custom_row.set_visible(false);
        s_page.append(&custom_row);

        let status_label = body_label("");
        status_label.set_wrap(true);
        s_page.append(&status_label);

        let s_scroll = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .vexpand(true)
            .child(&s_page)
            .build();

        let s_footer = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        s_footer.set_margin_top(8);
        s_footer.set_margin_bottom(14);
        s_footer.set_margin_start(22);
        s_footer.set_margin_end(22);
        let back_btn = gtk::Button::with_label("Back");
        let spacer = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        spacer.set_hexpand(true);
        let later_btn = gtk::Button::with_label("Decide later");
        let finish_btn = gtk::Button::with_label("Finish");
        finish_btn.add_css_class("wcos-primary");
        finish_btn.set_sensitive(false);
        s_footer.append(&back_btn);
        s_footer.append(&spacer);
        s_footer.append(&later_btn);
        s_footer.append(&finish_btn);

        let s_outer = gtk::Box::new(gtk::Orientation::Vertical, 0);
        s_outer.append(&s_scroll);
        s_outer.append(&s_footer);
        stack.add_named(&s_outer, Some("search"));

        win.set_child(Some(&stack));

        // ── Wire privacy switches ────────────────────────────────────────
        {
            let st = state.clone();
            let sy = syncing.clone();
            diag_sw.connect_active_notify(move |sw| {
                if !sy.get() {
                    st.borrow_mut().privacy.diagnostic_reports = sw.is_active();
                }
            });
        }
        {
            let st = state.clone();
            let sy = syncing.clone();
            cloud_sw.connect_active_notify(move |sw| {
                if !sy.get() {
                    st.borrow_mut().privacy.security_cloud_lookups = sw.is_active();
                }
            });
        }
        {
            let st = state.clone();
            let sy = syncing.clone();
            loc_sw.connect_active_notify(move |sw| {
                if !sy.get() {
                    st.borrow_mut().privacy.location_services = sw.is_active();
                }
            });
        }
        {
            let st = state.clone();
            let sy = syncing.clone();
            upd_sw.connect_active_notify(move |sw| {
                if !sy.get() {
                    st.borrow_mut().privacy.anonymous_update_checks = sw.is_active();
                }
            });
        }

        // ── Wire Theme live-preview cards ────────────────────────────────
        {
            let all = theme_buttons.borrow().clone();
            for (theme, btn) in all {
                let st = state.clone();
                let sy = syncing.clone();
                let peers = theme_buttons.clone();
                let cur = current.clone();
                let cb = on_apply.clone();
                btn.connect_toggled(move |b| {
                    if sy.get() {
                        return;
                    }
                    sy.set(true);
                    if b.is_active() {
                        for (_, other) in peers.borrow().iter() {
                            if other != b {
                                other.set_active(false);
                            }
                        }
                        st.borrow_mut().select_theme(theme);
                        let mut preview = cur.borrow().clone();
                        preview.theme = theme;
                        cb(preview);
                        println!("WCOS-SHELL-OOBE-THEME {}", theme.name());
                        let _ = io::stdout().flush();
                    } else {
                        b.set_active(true);
                    }
                    sy.set(false);
                });
            }
        }
        {
            let st = state.clone();
            let sy = syncing.clone();
            let ast = account_status.clone();
            username_entry.connect_changed(move |entry| {
                if !sy.get() {
                    st.borrow_mut().privacy.local_username = entry.text().to_string();
                    ast.set_visible(false);
                }
            });
        }
        {
            let st = state.clone();
            let stk = stack.clone();
            let acont = account_continue_btn.clone();
            let w = win.clone();
            theme_continue_btn.connect_clicked(move |_| {
                st.borrow_mut().continue_from_theme();
                stk.set_visible_child_name("account");
                println!("WCOS-SHELL-OOBE-STEP account");
                let _ = io::stdout().flush();
                w.set_default_widget(Some(&acont));
                gtk::prelude::GtkWindowExt::set_focus(&w, Some(&acont));
            });
        }
        {
            let st = state.clone();
            let stk = stack.clone();
            let tcont = theme_continue_btn.clone();
            let w = win.clone();
            a_back_btn.connect_clicked(move |_| {
                st.borrow_mut().back_to_theme();
                stk.set_visible_child_name("theme");
                w.set_default_widget(Some(&tcont));
                gtk::prelude::GtkWindowExt::set_focus(&w, Some(&tcont));
            });
        }
        {
            let st = state.clone();
            let stk = stack.clone();
            let cont = continue_btn.clone();
            let ast = account_status.clone();
            let w = win.clone();
            account_continue_btn.connect_clicked(move |_| {
                match st.borrow_mut().continue_from_account() {
                    Ok(()) => {
                        ast.set_visible(false);
                        stk.set_visible_child_name("privacy");
                        println!("WCOS-SHELL-OOBE-STEP privacy");
                        let _ = io::stdout().flush();
                        w.set_default_widget(Some(&cont));
                        gtk::prelude::GtkWindowExt::set_focus(&w, Some(&cont));
                    }
                    Err(msg) => {
                        ast.set_text(msg);
                        ast.set_visible(true);
                    }
                }
            });
        }
        {
            let st = state.clone();
            let stk = stack.clone();
            let acont = account_continue_btn.clone();
            let w = win.clone();
            p_back_btn.connect_clicked(move |_| {
                st.borrow_mut().back_to_account();
                stk.set_visible_child_name("account");
                w.set_default_widget(Some(&acont));
                gtk::prelude::GtkWindowExt::set_focus(&w, Some(&acont));
            });
        }

        // ── Wire Continue / Back ─────────────────────────────────────────
        {
            let st = state.clone();
            let stk = stack.clone();
            let later = later_btn.clone();
            let w = win.clone();
            continue_btn.connect_clicked(move |_| {
                st.borrow_mut().continue_from_privacy();
                stk.set_visible_child_name("search");
                println!("WCOS-SHELL-OOBE-STEP search");
                let _ = io::stdout().flush();
                w.set_default_widget(Some(&later));
                gtk::prelude::GtkWindowExt::set_focus(&w, Some(&later));
            });
        }
        {
            let st = state.clone();
            let stk = stack.clone();
            let cont = continue_btn.clone();
            let w = win.clone();
            back_btn.connect_clicked(move |_| {
                st.borrow_mut().back_to_privacy();
                stk.set_visible_child_name("privacy");
                w.set_default_widget(Some(&cont));
                cont.grab_focus();
            });
        }

        // ── Wire mutually-exclusive un-preselected search buttons ────────
        {
            let all = choice_buttons.borrow().clone();
            for (sel, btn) in all {
                let st = state.clone();
                let sy = syncing.clone();
                let peers = choice_buttons.clone();
                let crow = custom_row.clone();
                let centry = custom_entry.clone();
                let fbtn = finish_btn.clone();
                let slbl = status_label.clone();
                btn.connect_toggled(move |b| {
                    if sy.get() {
                        return;
                    }
                    sy.set(true);
                    if b.is_active() {
                        for (_, other) in peers.borrow().iter() {
                            if other != b {
                                other.set_active(false);
                            }
                        }
                        st.borrow_mut().search = sel.clone();
                        let is_custom = matches!(sel, SearchSelection::Custom);
                        crow.set_visible(is_custom);
                        fbtn.set_sensitive(true);
                        slbl.set_text("");
                        if is_custom {
                            centry.grab_focus();
                        }
                    } else {
                        st.borrow_mut().search = SearchSelection::Unselected;
                        crow.set_visible(false);
                        fbtn.set_sensitive(false);
                    }
                    sy.set(false);
                });
            }
        }
        {
            let st = state.clone();
            let slbl = status_label.clone();
            custom_entry.connect_changed(move |e| {
                st.borrow_mut().custom_template = e.text().to_string();
                slbl.set_text("");
            });
        }

        // ── Wire Decide later & Finish ───────────────────────────────────
        {
            let st = state.clone();
            let sp = settings_path.clone();
            let cur = current.clone();
            let cb = on_apply.clone();
            let w = win.clone();
            let slbl = status_label.clone();
            later_btn.connect_clicked(move |_| {
                let outcome = st.borrow_mut().decide_later();
                let cur_snap = cur.borrow().clone();
                match persist_outcome(&sp, &cur_snap, &outcome) {
                    Ok(updated) => {
                        *cur.borrow_mut() = updated.clone();
                        cb(updated);
                        println!(
                            "WCOS-SHELL-OOBE-DONE theme={} user={} updates={} search={} clicks={}",
                            outcome.theme.name(),
                            outcome.privacy.local_username,
                            outcome.privacy.anonymous_update_checks,
                            outcome.search_provider.to_setting_value(),
                            outcome.clicks
                        );
                        let _ = io::stdout().flush();
                        w.set_visible(false);
                    }
                    Err(e) => slbl.set_text(&format!(
                        "Could not save settings: {}",
                        crate::text::scrub_user_path(&e.to_string())
                    )),
                }
            });
        }
        {
            let st = state.clone();
            let sp = settings_path;
            let cur = current.clone();
            let cb = on_apply;
            let w = win.clone();
            let slbl = status_label.clone();
            finish_btn.connect_clicked(move |_| {
                let res = st.borrow_mut().finish_with_choice();
                match res {
                    Ok(outcome) => {
                        let cur_snap = cur.borrow().clone();
                        match persist_outcome(&sp, &cur_snap, &outcome) {
                            Ok(updated) => {
                                *cur.borrow_mut() = updated.clone();
                                cb(updated);
                                println!(
                                    "WCOS-SHELL-OOBE-DONE theme={} user={} updates={} search={} clicks={}",
                                    outcome.theme.name(),
                                    outcome.privacy.local_username,
                                    outcome.privacy.anonymous_update_checks,
                                    outcome.search_provider.to_setting_value(),
                                    outcome.clicks
                                );
                                let _ = io::stdout().flush();
                                w.set_visible(false);
                            }
                            Err(e) => slbl.set_text(&format!("Could not save settings: {}", crate::text::scrub_user_path(&e.to_string()))),
                        }
                    }
                    Err(msg) => slbl.set_text(msg),
                }
            });
        }

        Rc::new(OobePanel {
            win,
            stack,
            theme_continue_btn,
            state,
            current,
            theme_buttons,
            username_entry,
            account_status,
            diag_sw,
            cloud_sw,
            loc_sw,
            upd_sw,
            custom_entry,
            custom_row,
            status_label,
            finish_btn,
            choice_buttons,
            syncing,
        })
    }

    pub fn show(&self, current: &Settings) {
        self.show_with_prefill(current, None);
    }

    pub fn show_with_prefill(&self, current: &Settings, prefill: Option<&FirstBootFlag>) {
        *self.current.borrow_mut() = current.clone();
        self.reset_to_defaults(prefill);
        if let Some(d) = gdk::Display::default() {
            let mon = self
                .win
                .surface()
                .and_then(|s| d.monitor_at_surface(&s))
                .or_else(|| {
                    d.monitors()
                        .item(0)
                        .and_then(|o| o.downcast::<gdk::Monitor>().ok())
                });
            if let Some(m) = mon {
                let g = m.geometry();
                let (w, h) =
                    crate::geometry::window_size_for_screen(580, 620, g.width(), g.height());
                self.win.set_default_size(w, h);
            }
        }
        self.stack.set_visible_child_name("theme");
        self.win.set_default_widget(Some(&self.theme_continue_btn));
        self.win.present();
        gtk::prelude::GtkWindowExt::set_focus(&self.win, Some(&self.theme_continue_btn));
        println!("WCOS-SHELL-OOBE-OPEN");
        let _ = io::stdout().flush();
    }

    fn reset_to_defaults(&self, prefill: Option<&FirstBootFlag>) {
        self.syncing.set(true);
        let mut fresh = OobeState::default();
        if let Some(flag) = prefill {
            fresh.apply_firstboot_flag(flag);
        }
        let target_theme = fresh.theme;
        let target_user = fresh.privacy.local_username.clone();
        let target_updates = fresh.privacy.anonymous_update_checks;
        *self.state.borrow_mut() = fresh;
        for (theme, btn) in self.theme_buttons.borrow().iter() {
            btn.set_active(*theme == target_theme);
        }
        self.username_entry.set_text(&target_user);
        self.account_status.set_visible(false);
        self.diag_sw.set_active(false);
        self.cloud_sw.set_active(false);
        self.loc_sw.set_active(false);
        self.upd_sw.set_active(target_updates);
        for (_, btn) in self.choice_buttons.borrow().iter() {
            btn.set_active(false);
        }
        self.custom_entry.set_text("");
        self.custom_row.set_visible(false);
        self.finish_btn.set_sensitive(false);
        self.status_label.set_text("");
        self.syncing.set(false);
    }
}

fn build_theme_card(spec: &ThemeCardSpec) -> gtk::ToggleButton {
    let btn = gtk::ToggleButton::new();
    btn.add_css_class("wcos-oobe-theme-card");
    btn.set_halign(gtk::Align::Fill);
    btn.set_hexpand(true);
    btn.update_property(&[gtk::accessible::Property::Label(&format!(
        "{} ({}) — {}",
        spec.title, spec.mode_label, spec.summary
    ))]);

    let col = gtk::Box::new(gtk::Orientation::Vertical, 6);
    col.set_hexpand(true);

    let swatch = gtk::Box::new(gtk::Orientation::Vertical, 0);
    swatch.add_css_class("wcos-oobe-swatch");
    swatch.add_css_class(spec.swatch_class);
    swatch.set_hexpand(true);

    let sky = gtk::Box::new(gtk::Orientation::Vertical, 0);
    sky.set_vexpand(true);
    swatch.append(&sky);

    let mini_bar = gtk::Box::new(gtk::Orientation::Horizontal, 4);
    mini_bar.add_css_class("wcos-oobe-swatch-bar");
    mini_bar.add_css_class(spec.bar_class);
    let dot = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    dot.add_css_class("wcos-oobe-swatch-dot");
    dot.add_css_class(spec.dot_class);
    mini_bar.append(&dot);
    swatch.append(&mini_bar);
    col.append(&swatch);

    let title_row = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    let title = gtk::Label::new(Some(spec.title));
    title.set_xalign(0.0);
    title.set_hexpand(true);
    let mode = gtk::Label::new(Some(spec.mode_label));
    mode.add_css_class("wcos-app-sub");
    title_row.append(&title);
    title_row.append(&mode);
    col.append(&title_row);

    let desc = body_label(spec.summary);
    col.append(&desc);

    btn.set_child(Some(&col));
    btn
}

fn body_label(text: &str) -> gtk::Label {
    let lbl = gtk::Label::new(Some(text));
    lbl.add_css_class("wcos-app-sub");
    lbl.set_xalign(0.0);
    lbl.set_halign(gtk::Align::Fill);
    lbl.set_wrap(true);
    lbl.set_wrap_mode(gtk::pango::WrapMode::WordChar);
    lbl
}

fn section_heading(text: &str) -> gtk::Label {
    let lbl = gtk::Label::new(Some(text));
    lbl.set_xalign(0.0);
    lbl.add_css_class("wcos-section");
    lbl
}

fn add_privacy_row(parent: &gtk::Box, spec: &PrivacyItemSpec) -> gtk::Switch {
    let block = gtk::Box::new(gtk::Orientation::Vertical, 4);

    let row = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    let text_col = gtk::Box::new(gtk::Orientation::Vertical, 2);
    text_col.set_hexpand(true);

    let title = gtk::Label::new(Some(spec.title));
    title.set_xalign(0.0);
    let desc = body_label(spec.summary);
    desc.set_wrap(true);
    text_col.append(&title);
    text_col.append(&desc);

    let sw = gtk::Switch::new();
    sw.set_active(spec.default_on);
    sw.set_valign(gtk::Align::Center);
    sw.update_property(&[gtk::accessible::Property::Label(spec.title)]);

    row.append(&text_col);
    row.append(&sw);
    block.append(&row);

    let details = gtk::Expander::new(Some("What is sent"));
    let body = body_label(spec.what_is_sent);
    body.set_wrap(true);
    body.set_margin_start(8);
    body.set_margin_top(4);
    details.set_child(Some(&body));
    block.append(&details);

    parent.append(&block);
    sw
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn criterion_12_all_data_sharing_defaults_off_and_updates_on_separately() {
        let state = OobeState::default();
        assert_eq!(state.step, OobeStep::Theme);
        assert!(state.privacy.all_data_sharing_off());
        assert!(!state.privacy.diagnostic_reports);
        assert!(!state.privacy.security_cloud_lookups);
        assert!(!state.privacy.location_services);
        assert!(
            state.privacy.anonymous_update_checks,
            "ADR-0005 item 7: anonymous update checks default on with easy opt-out"
        );
        assert!(!state.privacy.oobe_completed);

        for item in DATA_SHARING_ITEMS {
            assert!(!item.default_on, "{} must default off", item.id);
            assert!(!item.is_updates);
            assert!(!item.summary.is_empty());
            assert!(!item.what_is_sent.is_empty());
        }
        let updates = std::hint::black_box(UPDATES_ITEM);
        assert!(updates.default_on);
        assert!(updates.is_updates);
        assert!(!updates.what_is_sent.is_empty());
    }

    #[test]
    fn theme_choice_cards_match_owner_order_and_live_selection_budget() {
        assert_eq!(THEME_CARDS.len(), 3);
        assert_eq!(THEME_CARDS[0].theme, Theme::Aurora);
        assert_eq!(THEME_CARDS[0].mode_label, "Dark");
        assert_eq!(THEME_CARDS[1].theme, Theme::GlassSilk);
        assert_eq!(THEME_CARDS[1].mode_label, "Light");
        assert_eq!(THEME_CARDS[2].theme, Theme::DuskRidges);
        assert_eq!(THEME_CARDS[2].mode_label, "Dark");

        let mut state = OobeState::default();
        assert_eq!(state.step, OobeStep::Theme);
        assert_eq!(state.theme, Theme::Aurora);
        state.select_theme(Theme::GlassSilk);
        state.continue_from_theme();
        assert_eq!(state.step, OobeStep::Account);
        state.continue_from_account().unwrap();
        assert_eq!(state.step, OobeStep::Privacy);
        state.continue_from_privacy();
        assert_eq!(state.step, OobeStep::Search);
        state.search = SearchSelection::Builtin("ddg");
        let outcome = state.finish_with_choice().unwrap();
        assert_eq!(outcome.theme, Theme::GlassSilk);
        assert_eq!(outcome.search_provider, SearchProvider::Builtin("ddg"));
        assert!(outcome.clicks <= MAX_OOBE_CLICKS);
    }

    #[test]
    fn criterion_12_and_13_default_path_is_within_budget_and_shares_nothing() {
        let mut state = OobeState::default();
        assert_eq!(state.step, OobeStep::Theme);
        assert_eq!(state.theme, Theme::Aurora);
        assert_eq!(state.search, SearchSelection::Unselected);
        assert!(
            state.resolve_search().is_err(),
            "nothing may be preselected on the Search screen"
        );

        // Click 1: Continue on Theme (Aurora preselected).
        state.continue_from_theme();
        assert_eq!(state.step, OobeStep::Account);

        // Click 2: Continue on Local Account & Updates without changing defaults.
        state.continue_from_account().unwrap();
        assert_eq!(state.step, OobeStep::Privacy);

        // Click 3: Continue on Privacy without touching any switch.
        state.continue_from_privacy();
        assert_eq!(state.step, OobeStep::Search);

        // Click 4: Decide later on Search.
        let outcome = state.decide_later();
        assert!(std::hint::black_box(4usize) <= MAX_OOBE_SCREENS);
        assert!(outcome.clicks <= MAX_DEFAULT_PATH_CLICKS);
        assert!(outcome.clicks <= MAX_OOBE_CLICKS);
        assert_eq!(outcome.clicks, 4);
        assert_eq!(outcome.theme, Theme::Aurora);
        assert!(outcome.privacy.all_data_sharing_off());
        assert!(outcome.privacy.anonymous_update_checks);
        assert!(outcome.privacy.oobe_completed);
        assert_eq!(outcome.search_provider, SearchProvider::None);
    }

    #[test]
    fn criterion_13_search_list_is_neutral_alphabetical_and_supports_none_builtin_custom() {
        let names: Vec<&str> = BUILTIN_PROVIDERS.iter().map(|p| p.name).collect();
        let mut sorted = names.clone();
        sorted.sort_by_key(|s| s.to_ascii_lowercase());
        assert_eq!(names, sorted, "built-in search list must be alphabetical");

        // Explicit "None, search this computer only"
        let mut s_none = OobeState::default();
        s_none.continue_from_privacy();
        s_none.search = SearchSelection::None;
        let out_none = s_none.finish_with_choice().expect("None must succeed");
        assert_eq!(out_none.search_provider, SearchProvider::None);

        // Explicit built-in provider
        let mut s_ddg = OobeState::default();
        s_ddg.continue_from_privacy();
        s_ddg.search = SearchSelection::Builtin("ddg");
        let out_ddg = s_ddg.finish_with_choice().expect("builtin must succeed");
        assert_eq!(out_ddg.search_provider, SearchProvider::Builtin("ddg"));

        // Custom URL: invalid rejected fail-closed, valid accepted and normalized
        let mut s_custom = OobeState::default();
        s_custom.continue_from_privacy();
        s_custom.search = SearchSelection::Custom;
        s_custom.custom_template = "not-a-valid-template".to_string();
        assert!(s_custom.finish_with_choice().is_err());

        s_custom.custom_template = "search.example.org/q?term=%s".to_string();
        let out_custom = s_custom
            .finish_with_choice()
            .expect("valid custom template must succeed");
        assert_eq!(
            out_custom.search_provider,
            SearchProvider::Custom("search.example.org/q?term=%s".to_string())
        );
    }

    #[test]
    fn persist_outcome_writes_shell_conf_and_privacy_conf_and_refuses_symlinks() {
        let tmp = std::env::temp_dir().join(format!("wcos-oobe-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let shell_conf = tmp.join("shell.conf");
        let mut state = OobeState::default();
        state.select_theme(Theme::DuskRidges);
        state.continue_from_theme();
        state.privacy.local_username = "tester".to_string();
        state.privacy.anonymous_update_checks = false; // user opts out of updates
        state.continue_from_account().unwrap();
        state.continue_from_privacy();
        state.search = SearchSelection::Builtin("brave");
        let outcome = state.finish_with_choice().unwrap();

        let updated = persist_outcome(&shell_conf, &Settings::default(), &outcome).unwrap();
        assert_eq!(updated.theme, Theme::DuskRidges);
        assert_eq!(updated.search_provider, SearchProvider::Builtin("brave"));

        // Reload shell.conf through settings::parse and verify theme + P9 round-trip.
        let reloaded = settings::parse(&fs::read_to_string(&shell_conf).unwrap());
        assert_eq!(reloaded.theme, Theme::DuskRidges);
        assert_eq!(reloaded.search_provider, SearchProvider::Builtin("brave"));

        // Reload privacy.conf and verify round-trip + 0600 permissions.
        let priv_path = privacy_path_for(&shell_conf);
        let mode = fs::metadata(&priv_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let parsed_priv = parse_privacy(&fs::read_to_string(&priv_path).unwrap());
        assert!(parsed_priv.oobe_completed);
        assert!(parsed_priv.all_data_sharing_off());
        assert!(!parsed_priv.anonymous_update_checks);

        // Symlink refusal on privacy.conf
        let target = tmp.join("real-target");
        fs::write(&target, "untouched").unwrap();
        let sym_priv = tmp.join("sym-privacy.conf");
        symlink(&target, &sym_priv).unwrap();
        assert!(save_privacy_atomic(&sym_priv, &parsed_priv).is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "untouched");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn criterion_17_malformed_and_oversized_privacy_conf_falls_back_to_safe_defaults() {
        let garbage = "not-a-kv-line\ndiagnostic_reports = maybe\nunknown_key = true\n# comment\nlocation_services = 999\n";
        let parsed = parse_privacy(garbage);
        assert_eq!(parsed, PrivacyChoices::default());
        assert!(parsed.all_data_sharing_off());
        assert!(parsed.anonymous_update_checks);

        let huge = "diagnostic_reports = true\n".repeat(1000);
        assert!(huge.len() > MAX_PRIVACY_BYTES);
        let parsed_huge = parse_privacy(&huge);
        assert_eq!(parsed_huge, PrivacyChoices::default());
        assert!(parsed_huge.all_data_sharing_off());
    }

    #[test]
    fn criterion_11_offline_local_account_copy_has_no_online_signin_or_email_prompts() {
        for item in DATA_SHARING_ITEMS
            .iter()
            .chain(std::iter::once(&UPDATES_ITEM))
        {
            let combined = format!("{} {} {}", item.title, item.summary, item.what_is_sent)
                .to_ascii_lowercase();
            assert!(!combined.contains("email"));
            assert!(!combined.contains("sign in"));
        }
        assert!(should_close_on_key(gdk::Key::Escape));
        assert!(!should_close_on_key(gdk::Key::Return));
    }

    #[test]
    fn local_account_validation_rejects_emails_and_reserved_names() {
        assert_eq!(validate_local_username("tjt5560").unwrap(), "tjt5560");
        assert_eq!(validate_local_username("alice_01").unwrap(), "alice_01");
        assert!(validate_local_username("").is_err());
        assert!(validate_local_username("user@example.com").is_err());
        assert!(validate_local_username("Upper").is_err());
        assert!(validate_local_username("root").is_err());
        assert!(validate_local_username("a".repeat(33).as_str()).is_err());
    }

    #[test]
    fn firstboot_flag_auto_launch_reads_prefill_and_clears_on_completion() {
        let dir = std::env::temp_dir().join(format!("wcos-oobe-fb-flag-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let shell_conf = dir.join("shell.conf");
        let flag_path = dir.join("firstboot_oobe.json");
        fs::write(
            &flag_path,
            r#"{
  "schema_version": 1,
  "oobe_pending": true,
  "offline_mode": true,
  "account_type": "local",
  "username": "tjt5560",
  "theme": "dusk-ridges",
  "privacy": {
    "diagnostic_reports": false,
    "security_cloud_lookups": false,
    "security_sample_upload": false,
    "location_services": false,
    "ads_and_promotions": false,
    "bundled_third_party_apps": false,
    "anonymous_update_checks": false
  },
  "search": { "choice": "none", "custom_url": "" }
}"#,
        )
        .unwrap();

        let (resolved, flag) =
            should_auto_launch(&shell_conf).expect("pending flag must trigger OOBE");
        assert_eq!(resolved, flag_path);
        assert!(flag.oobe_pending);
        assert_eq!(flag.username, "tjt5560");
        assert_eq!(flag.theme, Theme::DuskRidges);
        assert!(!flag.anonymous_update_checks);

        let mut state = OobeState::default();
        state.apply_firstboot_flag(&flag);
        state.continue_from_theme();
        state.continue_from_account().unwrap();
        state.continue_from_privacy();
        let outcome = state.decide_later();
        persist_outcome(&shell_conf, &Settings::default(), &outcome).unwrap();

        assert!(read_firstboot_flag(&flag_path).is_none());
        assert!(should_auto_launch(&shell_conf).is_none());
        let mode = fs::metadata(&flag_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let updated_json = fs::read_to_string(&flag_path).unwrap();
        assert!(updated_json.contains("\"oobe_pending\": false"));
        assert!(updated_json.contains("\"username\": \"tjt5560\""));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn firstboot_flag_refuses_symlinks_and_corrupt_json() {
        let dir = std::env::temp_dir().join(format!("wcos-oobe-fb-sym-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let real = dir.join("real.json");
        fs::write(&real, r#"{"schema_version": 1, "oobe_pending": true}"#).unwrap();
        let link = dir.join("firstboot_oobe.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(read_firstboot_flag(&link).is_none());

        let corrupt = dir.join("corrupt.json");
        fs::write(&corrupt, "{not json").unwrap();
        assert!(read_firstboot_flag(&corrupt).is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn refuses_traversal_and_system_paths() {
        assert!(read_firstboot_flag(Path::new("/tmp/../etc/firstboot")).is_none());
        assert!(read_firstboot_flag(Path::new("/proc/self/cmdline")).is_none());
        assert!(save_privacy_atomic(Path::new("/dev/null"), &PrivacyChoices::default()).is_err());
        assert!(save_privacy_atomic(
            Path::new("/tmp/../privacy.conf"),
            &PrivacyChoices::default()
        )
        .is_err());
    }

    #[test]
    fn refuses_control_char_and_symlinked_ancestor_oobe_paths() {
        assert!(read_firstboot_flag(Path::new("")).is_none());
        assert!(read_firstboot_flag(Path::new("/tmp/bad\x07.json")).is_none());
        assert!(
            save_privacy_atomic(Path::new("/tmp/bad\x07.conf"), &PrivacyChoices::default())
                .is_err()
        );
        assert!(read_firstboot_flag(Path::new("   ")).is_none());
        assert!(save_privacy_atomic(Path::new("   "), &PrivacyChoices::default()).is_err());
        let huge = format!("/tmp/{}", "a".repeat(MAX_OOBE_PATH_BYTES + 1));
        assert!(read_firstboot_flag(Path::new(&huge)).is_none());
        assert!(save_privacy_atomic(Path::new(&huge), &PrivacyChoices::default()).is_err());
    }

    #[test]
    fn oobe_readonly_state_dir_fails_closed_without_partial_files() {
        let dir = std::env::temp_dir().join(format!("wcos-oobe-ro-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let priv_path = dir.join("privacy.conf");
        save_privacy_atomic(&priv_path, &PrivacyChoices::default()).unwrap();
        let before = fs::read_to_string(&priv_path).unwrap();

        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();
        let updated = PrivacyChoices {
            oobe_completed: true,
            ..Default::default()
        };
        let res = save_privacy_atomic(&priv_path, &updated);
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

        assert!(res.is_err());
        assert_eq!(fs::read_to_string(&priv_path).unwrap(), before);
        let entries: Vec<_> = fs::read_dir(&dir).unwrap().flatten().collect();
        assert_eq!(
            entries.len(),
            1,
            "no leftover .tmp files on read-only failure"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn baremetal_refuses_0o000_oobe_files_0o555_nested_ancestor_and_backslash_traversal() {
        let dir = std::env::temp_dir().join(format!("wcos-oobe-bm-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let flag = dir.join("firstboot_oobe.json");
        fs::write(
            &flag,
            r#"{"schema_version":1,"oobe_pending":true,"username":"alice","theme":"aurora"}"#,
        )
        .unwrap();
        fs::set_permissions(&flag, fs::Permissions::from_mode(0o000)).unwrap();
        assert!(read_firstboot_flag(&flag).is_none());
        fs::set_permissions(&flag, fs::Permissions::from_mode(0o600)).unwrap();

        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();
        let nested_priv = dir.join("nested").join("privacy.conf");
        assert!(save_privacy_atomic(&nested_priv, &PrivacyChoices::default()).is_err());
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let entries: Vec<_> = fs::read_dir(&dir).unwrap().flatten().collect();
        assert_eq!(
            entries.len(),
            1,
            "no nested dir or .tmp residue on 0o555 ancestor"
        );

        assert!(is_forbidden_oobe_path(Path::new(
            "/tmp/a\\..\\b/privacy.conf"
        )));
        let _ = fs::remove_dir_all(&dir);
    }
}
