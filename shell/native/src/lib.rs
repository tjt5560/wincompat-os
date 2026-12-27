// SPDX-License-Identifier: MPL-2.0
//! Code shared by `wcos-shell` and `wcos-explorer`: the file manager's operation core and
//! address bar, `wcos-open` report parsing, and the shell's text cleaning, themes and settings.
//!
//! The modules are the same source files the shell binary compiles itself, so nothing is copied.
//! No network access. No unsafe code.
#![forbid(unsafe_code)]

#[path = "audio_mixer.rs"]
pub mod audio_mixer;
#[path = "auto_tiling.rs"]
pub mod auto_tiling;
#[path = "batch_rename.rs"]
pub mod batch_rename;
#[path = "capture.rs"]
pub mod capture;
#[path = "clipboard.rs"]
pub mod clipboard;
#[path = "color_picker.rs"]
pub mod color_picker;
#[path = "compat.rs"]
pub mod compat;
#[path = "controller_launcher.rs"]
pub mod controller_launcher;
#[path = "custom_zones.rs"]
pub mod custom_zones;
#[path = "events.rs"]
pub mod events;
#[path = "files_polish.rs"]
pub mod files_polish;
#[path = "files_tabs_archive.rs"]
pub mod files_tabs_archive;
#[path = "folder_search_tags.rs"]
pub mod folder_search_tags;
#[path = "geometry.rs"]
pub mod geometry;
#[path = "hot_corners.rs"]
pub mod hot_corners;
#[path = "hwcheck.rs"]
pub mod hwcheck;
#[path = "night_light.rs"]
pub mod night_light;
#[path = "phone_link_ui.rs"]
pub mod phone_link_ui;
#[path = "privacy_tray.rs"]
pub mod privacy_tray;
#[path = "quick_look.rs"]
pub mod quick_look;
#[path = "setup_migration.rs"]
pub mod setup_migration;
#[path = "snippets_cheatsheet.rs"]
pub mod snippets_cheatsheet;
#[path = "virtual_desktops.rs"]
pub mod virtual_desktops;
#[path = "window_overview.rs"]
pub mod window_overview;
// Security's strict reader, kept identical to security/rust-verifier/src/json.rs by a test.
#[allow(dead_code)]
#[path = "json.rs"]
pub mod json;
#[path = "palette.rs"]
pub mod palette;
#[path = "pinned.rs"]
pub mod pinned;
#[path = "registry.rs"]
pub mod registry;
#[path = "search_provider.rs"]
pub mod search_provider;
#[path = "security_status.rs"]
pub mod security_status;
#[path = "settings.rs"]
pub mod settings;
#[path = "system_check.rs"]
pub mod system_check;
#[path = "system_check_view.rs"]
pub mod system_check_view;
#[path = "text.rs"]
pub mod text;
#[path = "theme.rs"]
pub mod theme;
#[path = "timing.rs"]
pub mod timing;
#[path = "tray.rs"]
pub mod tray;
#[path = "wallpaper.rs"]
pub mod wallpaper;

pub mod address;
pub mod fsops;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_library_boundary_invariants_hold() {
        assert_eq!(text::clean("hello\x00\x07world", 32), "helloworld");
        assert_eq!(timing::sanitize_surface_label("bad\nline"), "badline");
        assert_eq!(
            wallpaper::validate_custom_path("/proc/self/fake.png"),
            Err(wallpaper::WallpaperError::NotRegularFile)
        );
        assert!(system_check::parse_system_check_report_json("{\"pii_scrubbed\":false}").is_err());
        assert!(fsops::is_forbidden_system_path(std::path::Path::new("   ")));
        assert!(!hwcheck::is_safe_hwcheck_path(std::path::Path::new("   ")));
        assert!(!folder_search_tags::is_safe_folder_path(
            std::path::Path::new("   ")
        ));
        assert_eq!(geometry::Edge::parse("bottom\n"), None);
    }
}
