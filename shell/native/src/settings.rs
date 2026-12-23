// SPDX-License-Identifier: MPL-2.0
//! Shell settings. The file is untrusted input: an unreadable or hostile file falls back to
//! defaults per key and never stops the shell (M1_SPEC section 6, "Settings are validated input").
//!
//! Format: one `key = value` per line, `#` starts a comment.
//! Keys: `taskbar`, `theme`, `pinned`, `reduce_motion`, `combine_buttons`,
//! `show_recommended`, `hide_recent_files`, `search_provider`, `wallpaper`.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

use crate::geometry::Edge;
use crate::pinned;
use crate::search_provider::SearchProvider;
use crate::theme::Theme;
use crate::wallpaper::WallpaperChoice;

/// Largest settings file read, in bytes. Anything longer is ignored as a whole.
pub const MAX_SETTINGS_BYTES: usize = 64 * 1024;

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
        out
    }
}

/// Parse settings text. Unknown keys and invalid values keep the default for that key.
pub fn parse(text: &str) -> Settings {
    let mut s = Settings::default();
    if text.len() > MAX_SETTINGS_BYTES {
        return s;
    }
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key.trim() {
            "taskbar" => s.taskbar = Edge::parse(value).unwrap_or(s.taskbar),
            "theme" => s.theme = Theme::parse(value).unwrap_or(s.theme),
            "pinned" => {
                if let Some(ids) = pinned::parse_pinned_ids(value) {
                    s.pinned = ids;
                }
            }
            "reduce_motion" => {
                if let Some(b) = parse_bool(value) {
                    s.reduce_motion = b;
                }
            }
            "combine_buttons" => {
                if let Some(b) = parse_bool(value) {
                    s.combine_buttons = b;
                }
            }
            "show_recommended" => {
                if let Some(b) = parse_bool(value) {
                    s.show_recommended = b;
                }
            }
            "hide_recent_files" => {
                if let Some(b) = parse_bool(value) {
                    s.hide_recent_files = b;
                }
            }
            "search_provider" => {
                if let Some(p) = SearchProvider::parse_setting(value) {
                    s.search_provider = p;
                }
            }
            "wallpaper" => {
                if let Some(w) = WallpaperChoice::parse_setting(value) {
                    s.wallpaper = w;
                }
            }
            _ => {}
        }
    }
    s
}

/// Atomically persist settings to `path`, refusing symlinked targets or parent directories.
#[allow(dead_code)]
pub fn save_atomic(path: &Path, settings: &Settings) -> io::Result<()> {
    let Some(parent) = path.parent() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "settings path has no parent directory",
        ));
    };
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
    let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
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

/// P5 privacy switch: remove `$XDG_DATA_HOME/recently-used.xbel` if it is a regular file.
/// Refuses symlinks so an attacker cannot redirect deletion. Returns `Ok(true)` if removed.
#[allow(dead_code)]
pub fn clear_recent_history(data_dir: &Path) -> io::Result<bool> {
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
}
