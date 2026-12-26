// SPDX-License-Identifier: MPL-2.0
//! Shell settings. The file is untrusted input: an unreadable or hostile file falls back to
//! defaults per key and never stops the shell (M1_SPEC section 6, "Settings are validated input").
//!
//! Format: one `key = value` per line, `#` starts a comment.
//! Keys: `taskbar`, `theme`, `pinned`, `reduce_motion`, `combine_buttons`,
//! `show_recommended`, `hide_recent_files`, `search_provider`, `wallpaper`.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path};

use crate::clipboard::RetentionPolicy;
use crate::geometry::Edge;
use crate::night_light::{self, ScheduleMode};
use crate::pinned;
use crate::search_provider::SearchProvider;
use crate::theme::Theme;
use crate::wallpaper::WallpaperChoice;

/// Largest settings file read, in bytes. Anything longer is ignored as a whole.
pub const MAX_SETTINGS_BYTES: usize = 64 * 1024;
/// Maximum accepted byte length of a settings or recent-history path.
pub const MAX_SETTINGS_PATH_BYTES: usize = 4096;
const O_NOFOLLOW: i32 = 0x20000;
const O_NONBLOCK: i32 = 0x800;
const O_CLOEXEC: i32 = 0x80000;
const O_NOCTTY: i32 = 0x100;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub taskbar: Edge,
    pub theme: Theme,
    pub pinned: Vec<String>,
    pub reduce_motion: bool,
    /// P6/P7: true = combine windows per app with count; false = never-combine with labels.
    pub combine_buttons: bool,
    /// P4/P5: optional Recommended section in Start (off = removed completely).
    pub show_recommended: bool,
    /// P5: "never show recent files anywhere" privacy switch.
    pub hide_recent_files: bool,
    /// P9: user-chosen web search provider (off by default).
    pub search_provider: SearchProvider,
    /// Per-theme default or validated custom local wallpaper path.
    pub wallpaper: WallpaperChoice,
    /// P7-04: clipboard history retention window (session, 1h, 1d).
    pub clipboard_retention: RetentionPolicy,
    /// P7-11: manual night light toggle.
    pub night_light: bool,
    /// P7-11: night light warmth in Kelvin (2700..=6500).
    pub night_light_kelvin: u16,
    /// P7-11: night light schedule (off, sunset, or HH:MM-HH:MM).
    pub night_light_schedule: ScheduleMode,
    /// P7-11: optional automatic light/dark theme switch.
    pub auto_dark_theme: bool,
    /// P7-10: quick-settings Do Not Disturb toggle.
    pub do_not_disturb: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            taskbar: Edge::Bottom,
            theme: Theme::Aurora,
            pinned: pinned::default_pinned_ids(),
            reduce_motion: false,
            combine_buttons: true,
            show_recommended: false,
            hide_recent_files: false,
            search_provider: SearchProvider::None,
            wallpaper: WallpaperChoice::ThemeDefault,
            clipboard_retention: RetentionPolicy::Session,
            night_light: false,
            night_light_kelvin: night_light::DEFAULT_NIGHT_KELVIN,
            night_light_schedule: ScheduleMode::Off,
            auto_dark_theme: false,
            do_not_disturb: false,
        }
    }
}

impl Settings {
    /// Serialize settings into clean `key = value` lines that round-trip through `parse()`.
    pub fn serialize(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("taskbar = {}\n", self.taskbar.name()));
        out.push_str(&format!("theme = {}\n", self.theme.name()));
        out.push_str(&format!("pinned = {}\n", self.pinned.join(", ")));
        out.push_str(&format!("reduce_motion = {}\n", self.reduce_motion));
        out.push_str(&format!("combine_buttons = {}\n", self.combine_buttons));
        out.push_str(&format!("show_recommended = {}\n", self.show_recommended));
        out.push_str(&format!("hide_recent_files = {}\n", self.hide_recent_files));
        out.push_str(&format!(
            "search_provider = {}\n",
            self.search_provider.to_setting_value()
        ));
        out.push_str(&format!(
            "wallpaper = {}\n",
            self.wallpaper.to_setting_value()
        ));
        out.push_str(&format!(
            "clipboard_retention = {}\n",
            self.clipboard_retention.to_setting_value()
        ));
        out.push_str(&format!("night_light = {}\n", self.night_light));
        out.push_str(&format!(
            "night_light_kelvin = {}\n",
            night_light::clamp_kelvin(self.night_light_kelvin)
        ));
        out.push_str(&format!(
            "night_light_schedule = {}\n",
            self.night_light_schedule.to_setting_value()
        ));
        out.push_str(&format!("auto_dark_theme = {}\n", self.auto_dark_theme));
        out.push_str(&format!("do_not_disturb = {}\n", self.do_not_disturb));
        out
    }
}

/// Recovery status returned when loading `shell.conf` from disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingsLoadStatus {
    /// File was present and every non-comment entry parsed cleanly.
    Clean,
    /// First run: file does not exist yet.
    Missing,
    /// File exists but is empty or whitespace-only.
    Empty,
    /// File is a symlink, non-regular, oversized, or unreadable.
    Unreadable,
    /// File contained one or more malformed lines or invalid values; bad keys fell back to defaults.
    Malformed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingsLoadReport {
    pub settings: Settings,
    pub status: SettingsLoadStatus,
}

impl SettingsLoadReport {
    /// Plain-language recovery banner text when fallback occurred, or `None` on normal load.
    pub fn recovery_notice(&self) -> Option<&'static str> {
        match self.status {
            SettingsLoadStatus::Clean | SettingsLoadStatus::Missing => None,
            SettingsLoadStatus::Empty => Some(
                "Your settings file was empty, so defaults (Aurora theme, bottom taskbar) are active. Saving any change writes a clean file.",
            ),
            SettingsLoadStatus::Unreadable => Some(
                "Your settings file could not be read safely, so defaults (Aurora theme, bottom taskbar) are active. Your personal files were not changed.",
            ),
            SettingsLoadStatus::Malformed => Some(
                "Some entries in your settings file were invalid and fell back to defaults (Aurora theme). Valid settings were kept and your files were not changed.",
            ),
        }
    }
}

/// Parse settings text and report whether any line or known-key value was malformed.
pub fn parse_checked(text: &str) -> (Settings, bool) {
    let mut s = Settings::default();
    if text.len() > MAX_SETTINGS_BYTES || text.contains('\0') {
        return (s, true);
    }
    let mut had_invalid = false;
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            had_invalid = true;
            continue;
        };
        match key.trim() {
            "taskbar" => match Edge::parse(value) {
                Some(edge) => s.taskbar = edge,
                None => had_invalid = true,
            },
            "theme" => match Theme::parse(value) {
                Some(theme) => s.theme = theme,
                None => had_invalid = true,
            },
            "pinned" => match pinned::parse_pinned_ids(value) {
                Some(ids) => s.pinned = ids,
                None => had_invalid = true,
            },
            "reduce_motion" => match parse_bool(value) {
                Some(b) => s.reduce_motion = b,
                None => had_invalid = true,
            },
            "combine_buttons" => match parse_bool(value) {
                Some(b) => s.combine_buttons = b,
                None => had_invalid = true,
            },
            "show_recommended" => match parse_bool(value) {
                Some(b) => s.show_recommended = b,
                None => had_invalid = true,
            },
            "hide_recent_files" => match parse_bool(value) {
                Some(b) => s.hide_recent_files = b,
                None => had_invalid = true,
            },
            "search_provider" => match SearchProvider::parse_setting(value) {
                Some(p) => s.search_provider = p,
                None => had_invalid = true,
            },
            "wallpaper" => match WallpaperChoice::parse_setting(value) {
                Some(w) => s.wallpaper = w,
                None => had_invalid = true,
            },
            "clipboard_retention" => match RetentionPolicy::from_setting_value(value) {
                Some(p) => s.clipboard_retention = p,
                None => had_invalid = true,
            },
            "night_light" => match parse_bool(value) {
                Some(b) => s.night_light = b,
                None => had_invalid = true,
            },
            "night_light_kelvin" => match value.trim().parse::<u16>() {
                Ok(k) if (night_light::MIN_KELVIN..=night_light::MAX_KELVIN).contains(&k) => {
                    s.night_light_kelvin = k;
                }
                _ => had_invalid = true,
            },
            "night_light_schedule" => match ScheduleMode::from_setting_value(value) {
                Some(m) => s.night_light_schedule = m,
                None => had_invalid = true,
            },
            "auto_dark_theme" => match parse_bool(value) {
                Some(b) => s.auto_dark_theme = b,
                None => had_invalid = true,
            },
            "do_not_disturb" => match parse_bool(value) {
                Some(b) => s.do_not_disturb = b,
                None => had_invalid = true,
            },
            _ => {}
        }
    }
    (s, had_invalid)
}

/// Parse settings text. Unknown keys and invalid values keep the default for that key.
#[allow(dead_code)]
pub fn parse(text: &str) -> Settings {
    parse_checked(text).0
}

/// Read `shell.conf` safely without following symlinks, returning defaults and a plain-language
/// recovery status on missing, empty, oversized, symlinked, or malformed files.
fn is_safe_settings_path(path: &Path) -> bool {
    if path.as_os_str().is_empty() || path.as_os_str().len() > MAX_SETTINGS_PATH_BYTES {
        return false;
    }
    let s = path.to_string_lossy();
    if s.trim().is_empty() || s.contains('\0') || s.chars().any(|c| c.is_control()) {
        return false;
    }
    if path.components().any(|c| matches!(c, Component::ParentDir))
        || s.replace('\\', "/").split('/').any(|seg| seg == "..")
    {
        return false;
    }
    let vfs = format!("/{}", s.trim_start_matches('/'));
    for sys_prefix in ["/dev/", "/proc/", "/sys/"] {
        if vfs.starts_with(sys_prefix) || vfs == sys_prefix[..sys_prefix.len() - 1] {
            return false;
        }
    }
    for anc in path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc == Path::new("/") {
            break;
        }
        if let Ok(meta) = fs::symlink_metadata(anc) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return false;
            }
        }
    }
    true
}

pub fn load_from_path(path: &Path) -> SettingsLoadReport {
    if !is_safe_settings_path(path) {
        return SettingsLoadReport {
            settings: Settings::default(),
            status: SettingsLoadStatus::Unreadable,
        };
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return SettingsLoadReport {
                settings: Settings::default(),
                status: SettingsLoadStatus::Missing,
            };
        }
        Err(_) => {
            return SettingsLoadReport {
                settings: Settings::default(),
                status: SettingsLoadStatus::Unreadable,
            };
        }
    };
    if meta.file_type().is_symlink()
        || !meta.file_type().is_file()
        || meta.len() as usize > MAX_SETTINGS_BYTES
    {
        return SettingsLoadReport {
            settings: Settings::default(),
            status: SettingsLoadStatus::Unreadable,
        };
    }
    let Ok(file) = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)
        .open(path)
    else {
        return SettingsLoadReport {
            settings: Settings::default(),
            status: SettingsLoadStatus::Unreadable,
        };
    };
    let Ok(fmeta) = file.metadata() else {
        return SettingsLoadReport {
            settings: Settings::default(),
            status: SettingsLoadStatus::Unreadable,
        };
    };
    use std::os::unix::fs::PermissionsExt;
    if !fmeta.is_file() || fmeta.len() as usize > MAX_SETTINGS_BYTES {
        return SettingsLoadReport {
            settings: Settings::default(),
            status: SettingsLoadStatus::Unreadable,
        };
    }
    if (fmeta.permissions().mode() & 0o444) == 0 {
        return SettingsLoadReport {
            settings: Settings::default(),
            status: SettingsLoadStatus::Unreadable,
        };
    }
    let mut buf = Vec::new();
    if file
        .take((MAX_SETTINGS_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() > MAX_SETTINGS_BYTES
    {
        return SettingsLoadReport {
            settings: Settings::default(),
            status: SettingsLoadStatus::Unreadable,
        };
    }
    let Ok(text) = String::from_utf8(buf) else {
        return SettingsLoadReport {
            settings: Settings::default(),
            status: SettingsLoadStatus::Unreadable,
        };
    };
    if text.trim().is_empty() {
        return SettingsLoadReport {
            settings: Settings::default(),
            status: SettingsLoadStatus::Empty,
        };
    }
    let (settings, had_invalid) = parse_checked(&text);
    SettingsLoadReport {
        settings,
        status: if had_invalid {
            SettingsLoadStatus::Malformed
        } else {
            SettingsLoadStatus::Clean
        },
    }
}

/// Atomically persist settings to `path`, refusing symlinked targets or parent directories.
#[allow(dead_code)]
pub fn save_atomic(path: &Path, settings: &Settings) -> io::Result<()> {
    if !is_safe_settings_path(path) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "settings path is disallowed",
        ));
    }
    let Some(parent) = path.parent() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "settings path has no parent directory",
        ));
    };
    {
        use std::os::unix::fs::PermissionsExt;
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
        if let Ok(am) = fs::symlink_metadata(anc) {
            if am.file_type().is_symlink()
                || !am.file_type().is_dir()
                || (am.permissions().mode() & 0o222) == 0
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "settings directory is read-only or not a real directory",
                ));
            }
        }
    }
    if let Ok(meta) = fs::symlink_metadata(parent) {
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "settings directory is not a real directory",
            ));
        }
    } else {
        fs::create_dir_all(parent)?;
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "settings target is not a regular file",
            ));
        }
    }
    let tmp = parent.join(format!(".shell.conf.tmp.{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW | O_CLOEXEC | O_NOCTTY)
        .open(&tmp)?;
    let data = settings.serialize();
    if let Err(e) = f.write_all(data.as_bytes()).and_then(|_| f.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    drop(f);
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// Plain-English offline message for settings save failures without leaking raw paths.
#[allow(dead_code)]
pub fn friendly_save_error(err: &io::Error) -> &'static str {
    if err.raw_os_error() == Some(30) {
        return "Settings could not be saved because the drive is read-only. Your changes stay active for this session.";
    }
    match err.kind() {
        io::ErrorKind::PermissionDenied => {
            "Settings could not be saved because the settings folder is not writable. Your changes stay active for this session."
        }
        _ => "Settings could not be saved right now. Your changes stay active for this session.",
    }
}

/// P5 privacy switch: remove `$XDG_DATA_HOME/recently-used.xbel` if it is a regular file.
/// Refuses symlinks so an attacker cannot redirect deletion. Returns `Ok(true)` if removed.
#[allow(dead_code)]
pub fn clear_recent_history(data_dir: &Path) -> io::Result<bool> {
    if !is_safe_settings_path(data_dir) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "recent history directory is disallowed",
        ));
    }
    if let Ok(dmeta) = fs::symlink_metadata(data_dir) {
        if dmeta.file_type().is_symlink() || !dmeta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "recent history directory is a symlink",
            ));
        }
    }
    let target = data_dir.join("recently-used.xbel");
    match fs::symlink_metadata(&target) {
        Ok(meta) if meta.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "recent history path is a symlink",
        )),
        Ok(meta) if meta.file_type().is_file() => {
            fs::remove_file(&target)?;
            Ok(true)
        }
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "recent history path is not a regular file",
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn parse_bool(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "1" | "on" => Some(true),
        "false" | "no" | "0" | "off" => Some(false),
        _ => None,
    }
}

/// Apply an override such as the `WCOS_SHELL_EDGE` environment variable, if it is valid.
pub fn with_edge_override(mut s: Settings, value: Option<&str>) -> Settings {
    if let Some(edge) = value.and_then(Edge::parse) {
        s.taskbar = edge;
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_valid_values() {
        assert_eq!(parse("").taskbar, Edge::Bottom);
        assert_eq!(parse("taskbar = left\n").taskbar, Edge::Left);
        assert_eq!(parse("# comment\n  taskbar=TOP  # c\n").taskbar, Edge::Top);
    }

    #[test]
    fn theme() {
        assert_eq!(parse("theme = glass-silk\n").theme, Theme::GlassSilk);
        assert_eq!(parse("theme=dusk-ridges # c").theme, Theme::DuskRidges);
        for missing_or_bad in ["", "theme =", "theme = neon", "theme"] {
            assert_eq!(parse(missing_or_bad).theme, Theme::Aurora);
        }
    }

    #[test]
    fn hostile_input_falls_back() {
        for bad in [
            "taskbar = diagonal",
            "taskbar",
            "= right",
            "taskbar = \u{202e}left",
            "\0\0\0",
            "taskbar = right; rm -rf",
        ] {
            let e = parse(bad).taskbar;
            assert!(e == Edge::Bottom, "{bad:?} gave {e:?}");
        }
        let huge = "taskbar = left\n".repeat(MAX_SETTINGS_BYTES);
        assert_eq!(parse(&huge).taskbar, Edge::Bottom);
    }

    #[test]
    fn last_valid_key_wins_and_override() {
        assert_eq!(
            parse("taskbar=left\ntaskbar=bogus\ntaskbar=right").taskbar,
            Edge::Right
        );
        let s = with_edge_override(parse("taskbar=left"), Some("top"));
        assert_eq!(s.taskbar, Edge::Top);
        let s = with_edge_override(parse("taskbar=left"), Some("nope"));
        assert_eq!(s.taskbar, Edge::Left);
    }

    #[test]
    fn pinned_defaults_override_empty_and_hostile() {
        assert_eq!(parse("").pinned, vec!["wcos-explorer.desktop"]);
        assert_eq!(parse("pinned =\n").pinned, Vec::<String>::new());
        assert_eq!(
            parse("pinned = wcos-explorer.desktop, notes.desktop # comment\n").pinned,
            vec!["wcos-explorer.desktop", "notes.desktop"]
        );
        assert_eq!(
            parse("pinned = ../bad.desktop, ;rm -rf /\n").pinned,
            vec!["wcos-explorer.desktop"]
        );
    }

    #[test]
    fn reduce_motion_defaults_and_validation() {
        assert!(!parse("").reduce_motion);
        assert!(parse("reduce_motion = true\n").reduce_motion);
        assert!(parse("reduce_motion = YES # accessibility\n").reduce_motion);
        assert!(!parse("reduce_motion = false\n").reduce_motion);
        assert!(!parse("reduce_motion = maybe\n").reduce_motion);
    }

    #[test]
    fn p1_p10_per_key_fallback_preserves_valid_siblings_and_size_boundary() {
        // P10 defaults: bottom taskbar, Aurora theme, reduce_motion off, combine on, Files pinned.
        let def = Settings::default();
        assert_eq!(def.taskbar, Edge::Bottom);
        assert_eq!(def.theme, Theme::Aurora);
        assert!(!def.reduce_motion);
        assert!(def.combine_buttons);
        assert!(!def.show_recommended);
        assert!(!def.hide_recent_files);
        assert_eq!(def.pinned, vec!["wcos-explorer.desktop"]);

        // Invalid sibling values fall back per key without clobbering valid keys.
        let mixed = "\
taskbar = right
theme = not-a-real-theme
reduce_motion = true
combine_buttons = false
show_recommended = true
hide_recent_files = maybe
pinned = ../escape.desktop
unknown_key = anything
";
        let s = parse(mixed);
        assert_eq!(s.taskbar, Edge::Right);
        assert_eq!(s.theme, Theme::Aurora);
        assert!(s.reduce_motion);
        assert!(!s.combine_buttons);
        assert!(s.show_recommended);
        assert!(!s.hide_recent_files);
        assert_eq!(s.pinned, vec!["wcos-explorer.desktop"]);

        // Exact MAX_SETTINGS_BYTES is accepted; MAX_SETTINGS_BYTES + 1 falls back completely.
        let prefix = "taskbar = top\n";
        let exact = format!("{prefix}{}", "#".repeat(MAX_SETTINGS_BYTES - prefix.len()));
        assert_eq!(exact.len(), MAX_SETTINGS_BYTES);
        assert_eq!(parse(&exact).taskbar, Edge::Top);
        let over = format!("{exact}#");
        assert_eq!(over.len(), MAX_SETTINGS_BYTES + 1);
        assert_eq!(parse(&over).taskbar, Edge::Bottom);
    }

    #[test]
    fn serialize_round_trips_and_save_atomic_refuses_symlinks() {
        let custom = Settings {
            taskbar: Edge::Left,
            theme: Theme::GlassSilk,
            pinned: vec!["wcos-explorer.desktop".into(), "notes.desktop".into()],
            reduce_motion: true,
            combine_buttons: false,
            show_recommended: true,
            hide_recent_files: true,
            search_provider: SearchProvider::Builtin("ddg"),
            wallpaper: WallpaperChoice::Custom(std::path::PathBuf::from("/tmp/example.png")),
            clipboard_retention: RetentionPolicy::OneHour,
            night_light: true,
            night_light_kelvin: 3600,
            night_light_schedule: ScheduleMode::Custom {
                start_minute: 21 * 60,
                end_minute: 7 * 60,
            },
            auto_dark_theme: true,
            do_not_disturb: true,
        };
        assert_eq!(parse(&custom.serialize()), custom);

        let dir = std::env::temp_dir().join(format!("wcos-settings-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("shell.conf");
        save_atomic(&path, &custom).expect("save_atomic writes cleanly");
        assert_eq!(parse(&fs::read_to_string(&path).unwrap()), custom);

        // Symlinked target must be refused fail-closed.
        let link = dir.join("link.conf");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(save_atomic(&link, &Settings::default()).is_err());

        // P5 clear_recent_history removes regular files, ignores missing, refuses symlinks.
        let data = dir.join("data");
        fs::create_dir_all(&data).unwrap();
        assert!(!clear_recent_history(&data).unwrap());
        let xbel = data.join("recently-used.xbel");
        fs::write(&xbel, "<xbel/>").unwrap();
        assert!(clear_recent_history(&data).unwrap());
        assert!(!xbel.exists());
        std::os::unix::fs::symlink(&path, &xbel).unwrap();
        assert!(clear_recent_history(&data).is_err());
        assert!(path.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn search_provider_defaults_off_roundtrips_and_rejects_hostile() {
        assert_eq!(parse("").search_provider, SearchProvider::None);
        let s = parse("search_provider = ddg\n");
        assert_eq!(s.search_provider, SearchProvider::Builtin("ddg"));
        assert_eq!(parse(&s.serialize()), s);

        let c = parse("search_provider = custom:example.org/search?q=%s\n");
        assert_eq!(
            c.search_provider,
            SearchProvider::Custom("example.org/search?q=%s".into())
        );
        assert_eq!(parse(&c.serialize()), c);

        for bad in [
            "search_provider = bogus",
            "search_provider = custom:javascript:alert(%s)",
            "search_provider = custom:example.org/no-placeholder",
        ] {
            assert_eq!(
                parse(bad).search_provider,
                SearchProvider::None,
                "{bad:?} should fall back to None"
            );
        }
    }

    #[test]
    fn wallpaper_defaults_to_theme_roundtrips_and_rejects_bad_paths() {
        assert_eq!(parse("").wallpaper, WallpaperChoice::ThemeDefault);
        let s = parse("wallpaper = /home/user/Pictures/lake.png\n");
        assert_eq!(
            s.wallpaper,
            WallpaperChoice::Custom(std::path::PathBuf::from("/home/user/Pictures/lake.png"))
        );
        assert_eq!(parse(&s.serialize()), s);

        for bad in [
            "wallpaper = relative.png",
            "wallpaper = /tmp/../etc/passwd.png",
            "wallpaper = /home/user/script.sh",
        ] {
            assert_eq!(parse(bad).wallpaper, WallpaperChoice::ThemeDefault);
        }
    }

    #[test]
    fn load_from_path_recovers_gracefully_from_missing_empty_malformed_and_oversized() {
        let dir = std::env::temp_dir().join(format!("wcos-settings-rec-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let missing = load_from_path(&dir.join("absent.conf"));
        assert_eq!(missing.status, SettingsLoadStatus::Missing);
        assert_eq!(missing.recovery_notice(), None);
        assert_eq!(missing.settings.theme, Theme::Aurora);

        let empty_p = dir.join("empty.conf");
        fs::write(
            &empty_p, "   
	
",
        )
        .unwrap();
        let empty = load_from_path(&empty_p);
        assert_eq!(empty.status, SettingsLoadStatus::Empty);
        assert!(empty.recovery_notice().unwrap().contains("empty"));

        let bad_p = dir.join("bad.conf");
        fs::write(
            &bad_p,
            "theme = not-a-theme
not_a_key_value_line
taskbar = left
",
        )
        .unwrap();
        let bad = load_from_path(&bad_p);
        assert_eq!(bad.status, SettingsLoadStatus::Malformed);
        assert!(bad.recovery_notice().unwrap().contains("invalid"));
        assert_eq!(bad.settings.theme, Theme::Aurora);
        assert_eq!(bad.settings.taskbar, Edge::Left);

        let big_p = dir.join("big.conf");
        fs::write(&big_p, "a".repeat(MAX_SETTINGS_BYTES + 16)).unwrap();
        let big = load_from_path(&big_p);
        assert_eq!(big.status, SettingsLoadStatus::Unreadable);
        assert!(big
            .recovery_notice()
            .unwrap()
            .contains("could not be read safely"));

        let clean_p = dir.join("clean.conf");
        fs::write(
            &clean_p,
            "theme = dusk-ridges
taskbar = bottom
",
        )
        .unwrap();
        let clean = load_from_path(&clean_p);
        assert_eq!(clean.status, SettingsLoadStatus::Clean);
        assert_eq!(clean.recovery_notice(), None);
        assert_eq!(clean.settings.theme, Theme::DuskRidges);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_traversal_and_system_settings_paths() {
        assert_eq!(
            load_from_path(Path::new("/tmp/../etc/passwd")).status,
            SettingsLoadStatus::Unreadable
        );
        assert_eq!(
            load_from_path(Path::new("/proc/self/cmdline")).status,
            SettingsLoadStatus::Unreadable
        );
        assert!(save_atomic(Path::new("/dev/null"), &Settings::default()).is_err());
        assert!(clear_recent_history(Path::new("/tmp/../etc")).is_err());
        assert_eq!(
            load_from_path(Path::new("   ")).status,
            SettingsLoadStatus::Unreadable
        );
        assert_eq!(
            load_from_path(Path::new("/tmp/bad\x07.conf")).status,
            SettingsLoadStatus::Unreadable
        );
        let huge = format!("/tmp/{}", "a".repeat(MAX_SETTINGS_PATH_BYTES + 1));
        assert_eq!(
            load_from_path(Path::new(&huge)).status,
            SettingsLoadStatus::Unreadable
        );
        assert!(parse_checked("theme = aurora\0").1);
    }

    #[test]
    fn save_atomic_readonly_dir_fails_closed_without_partial_files() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("wcos-settings-ro-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let conf = dir.join("shell.conf");
        save_atomic(&conf, &Settings::default()).unwrap();
        let before = fs::read_to_string(&conf).unwrap();

        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();
        let next = Settings {
            reduce_motion: true,
            ..Default::default()
        };
        let err = save_atomic(&conf, &next).unwrap_err();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

        let msg = friendly_save_error(&err);
        assert!(msg.contains("not writable") || msg.contains("read-only"));
        assert!(!msg.contains("wcos-settings-ro"));
        assert_eq!(fs::read_to_string(&conf).unwrap(), before);
        let entries: Vec<_> = fs::read_dir(&dir).unwrap().flatten().collect();
        assert_eq!(
            entries.len(),
            1,
            "zero leftover .tmp files on read-only settings dir"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
