// SPDX-License-Identifier: MPL-2.0
//! Phase 7 Tier 1 (`P7-09`): Taskbar/tray privacy indicators reader for
//! Security's `wcos-privacy-indicators-v1` snapshot.
//!
//! Pure Rust, zero GTK, zero `unsafe`, zero network access. Quiet when idle;
//! names the active app(s) using microphone, camera, or screen capture (including
//! Windows apps via Wine); fails closed (`Degraded`) on malformed or symlinked input.

use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path};

use crate::json::{self, Value};
use crate::text;
use crate::theme::Theme;

/// Default snapshot path written by `security/scanner-proto/privacy_indicators.py`.
pub const DEFAULT_PRIVACY_INDICATORS_PATH: &str = "/run/wcos/privacy-indicators.json";
/// Environment override for tests and isolated sessions.
pub const ENV_PRIVACY_INDICATORS_FILE: &str = "WCOS_PRIVACY_INDICATORS_FILE";
/// Expected schema identifier.
pub const SCHEMA_ID: &str = "wcos-privacy-indicators-v1";
/// Hard byte cap for reading the local snapshot (256 KiB).
pub const MAX_PRIVACY_JSON_BYTES: u64 = 256 * 1024;
pub const MAX_PRIVACY_PATH_BYTES: usize = 4096;
pub const MAX_SESSIONS_PER_CHANNEL: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivePrivacyChannel {
    pub channel: &'static str,
    pub label: &'static str,
    pub apps: Vec<String>,
}

/// Tray presentation state for `P7-09` privacy indicators.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrivacyBadge {
    /// No active mic/camera/screen capture — tray stays completely quiet.
    Quiet,
    /// One or more sensitive devices are actively in use.
    Active {
        channels: Vec<ActivePrivacyChannel>,
        summary: String,
        detail: String,
    },
    /// Probe reported degraded or snapshot file was malformed/symlinked (fail-closed).
    Degraded { reason: String },
}

fn obj_get<'a>(entries: &'a [(String, Value)], key: &str) -> Option<&'a Value> {
    entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn val_str(v: &Value) -> Option<&str> {
    match v {
        Value::Str(s) => Some(s.as_str()),
        _ => None,
    }
}

fn val_bool(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        _ => None,
    }
}

/// Parse a `wcos-privacy-indicators-v1` JSON snapshot into a `PrivacyBadge`.
pub fn parse_snapshot(raw: &str) -> PrivacyBadge {
    if raw.trim().is_empty() || raw.len() > MAX_PRIVACY_JSON_BYTES as usize || raw.contains('\0') {
        return PrivacyBadge::Degraded {
            reason: "Privacy indicator feed refused".to_string(),
        };
    }
    let Ok(Value::Obj(root)) = json::parse(raw) else {
        return PrivacyBadge::Degraded {
            reason: "Privacy indicator feed unreadable".to_string(),
        };
    };

    if obj_get(&root, "schema").and_then(val_str) != Some(SCHEMA_ID) {
        return PrivacyBadge::Degraded {
            reason: "Privacy indicator schema mismatch".to_string(),
        };
    }
    if obj_get(&root, "telemetry_enabled").and_then(val_bool) != Some(false) {
        return PrivacyBadge::Degraded {
            reason: "Privacy indicator telemetry flag invalid".to_string(),
        };
    }
    let status = obj_get(&root, "status").and_then(val_str).unwrap_or("");
    let Some(Value::Obj(indicators)) = obj_get(&root, "indicators") else {
        return PrivacyBadge::Degraded {
            reason: "Privacy indicator payload missing channels".to_string(),
        };
    };

    let channel_defs: [(&'static str, &'static str); 4] = [
        ("microphone", "Mic"),
        ("camera", "Camera"),
        ("location", "Location"),
        ("screen_capture", "Screen"),
    ];

    let mut active_channels = Vec::new();
    for (key, label) in channel_defs {
        let Some(Value::Obj(ch_obj)) = obj_get(indicators, key) else {
            continue;
        };
        let is_active = obj_get(ch_obj, "active")
            .and_then(val_bool)
            .unwrap_or(false);
        if !is_active {
            continue;
        }
        let mut apps = Vec::new();
        if let Some(Value::Arr(sessions)) = obj_get(ch_obj, "sessions") {
            for sess in sessions.iter().take(MAX_SESSIONS_PER_CHANNEL) {
                if let Value::Obj(sf) = sess {
                    let raw_app = obj_get(sf, "app_name")
                        .and_then(val_str)
                        .unwrap_or("Unknown app");
                    let clean = text::clean(raw_app, 48);
                    let name = if clean.is_empty() {
                        "Unknown app".to_string()
                    } else {
                        clean
                    };
                    if !apps.contains(&name) {
                        apps.push(name);
                    }
                }
            }
        }
        if apps.is_empty() {
            apps.push("Active app".to_string());
        }
        active_channels.push(ActivePrivacyChannel {
            channel: key,
            label,
            apps,
        });
    }

    if !active_channels.is_empty() {
        let labels: Vec<&str> = active_channels.iter().map(|c| c.label).collect();
        let summary = format!("In use: {}", labels.join(" + "));
        let detail_parts: Vec<String> = active_channels
            .iter()
            .map(|c| format!("{}: {}", c.label, c.apps.join(", ")))
            .collect();
        return PrivacyBadge::Active {
            channels: active_channels,
            summary,
            detail: detail_parts.join("  |  "),
        };
    }

    match status {
        "idle" => PrivacyBadge::Quiet,
        "degraded" => PrivacyBadge::Degraded {
            reason: "Privacy monitor probe degraded".to_string(),
        },
        _ => PrivacyBadge::Degraded {
            reason: "Privacy indicator status unrecognized".to_string(),
        },
    }
}

/// Read a local `wcos-privacy-indicators-v1` file safely (refuses symlinks and oversized files).
/// Missing file returns `PrivacyBadge::Quiet` so desktops without the daemon stay calm.
fn is_safe_snapshot_path(path: &Path) -> bool {
    if path.as_os_str().is_empty() || path.as_os_str().len() > MAX_PRIVACY_PATH_BYTES {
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

pub fn load_from_path(path: &Path) -> PrivacyBadge {
    if !is_safe_snapshot_path(path) {
        return PrivacyBadge::Degraded {
            reason: "Privacy indicator feed refused".to_string(),
        };
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return PrivacyBadge::Quiet,
        Err(_) => {
            return PrivacyBadge::Degraded {
                reason: "Privacy indicator feed unavailable".to_string(),
            }
        }
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_PRIVACY_JSON_BYTES {
        return PrivacyBadge::Degraded {
            reason: "Privacy indicator feed refused".to_string(),
        };
    }
    const O_NOFOLLOW: i32 = 0x20000;
    const O_NONBLOCK: i32 = 0x800;
    const O_CLOEXEC: i32 = 0x80000;
    const O_NOCTTY: i32 = 0x100;
    let Ok(file) = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)
        .open(path)
    else {
        return PrivacyBadge::Degraded {
            reason: "Privacy indicator feed unreadable".to_string(),
        };
    };
    let Ok(fmeta) = file.metadata() else {
        return PrivacyBadge::Degraded {
            reason: "Privacy indicator feed unreadable".to_string(),
        };
    };
    use std::os::unix::fs::PermissionsExt;
    if !fmeta.is_file()
        || (fmeta.permissions().mode() & 0o444) == 0
        || fmeta.len() > MAX_PRIVACY_JSON_BYTES
    {
        return PrivacyBadge::Degraded {
            reason: "Privacy indicator feed refused".to_string(),
        };
    }
    let mut buf = Vec::new();
    if file
        .take(MAX_PRIVACY_JSON_BYTES + 1)
        .read_to_end(&mut buf)
        .is_err()
    {
        return PrivacyBadge::Degraded {
            reason: "Privacy indicator feed unreadable".to_string(),
        };
    }
    if (buf.len() as u64) > MAX_PRIVACY_JSON_BYTES {
        return PrivacyBadge::Degraded {
            reason: "Privacy indicator feed refused".to_string(),
        };
    }
    match String::from_utf8(buf) {
        Ok(s) => parse_snapshot(&s),
        Err(_) => PrivacyBadge::Degraded {
            reason: "Privacy indicator feed unreadable".to_string(),
        },
    }
}

/// Load from `WCOS_PRIVACY_INDICATORS_FILE` if set, otherwise `/run/wcos/privacy-indicators.json`.
pub fn load_default() -> PrivacyBadge {
    if let Ok(p) = std::env::var(ENV_PRIVACY_INDICATORS_FILE) {
        if !p.trim().is_empty() {
            return load_from_path(Path::new(p.trim()));
        }
    }
    load_from_path(Path::new(DEFAULT_PRIVACY_INDICATORS_PATH))
}

impl PrivacyBadge {
    /// Convert to optional `(summary_line, detail_line)` for `TrayStatus` (quiet = `None`).
    pub fn tray_lines(&self) -> (Option<String>, Option<String>) {
        match self {
            PrivacyBadge::Quiet => (None, None),
            PrivacyBadge::Active {
                summary, detail, ..
            } => (Some(summary.clone()), Some(detail.clone())),
            PrivacyBadge::Degraded { reason } => (
                Some("Privacy indicator degraded".to_string()),
                Some(reason.clone()),
            ),
        }
    }
}

/// Keyboard-only navigation keys for the Privacy Indicators tray popover (`P7-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrivacyTrayNavKey {
    Up,
    Down,
    OpenSecurityCenter,
    Escape,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivacyTrayFocusState {
    pub open: bool,
    pub selected_channel: usize,
}

impl Default for PrivacyTrayFocusState {
    fn default() -> Self {
        Self {
            open: true,
            selected_channel: 0,
        }
    }
}

impl PrivacyTrayFocusState {
    /// Returns `true` when `OpenSecurityCenter` is activated.
    pub fn handle_key(&mut self, key: PrivacyTrayNavKey, badge: &PrivacyBadge) -> bool {
        if !self.open {
            return false;
        }
        let count = match badge {
            PrivacyBadge::Active { channels, .. } => channels.len(),
            PrivacyBadge::Quiet | PrivacyBadge::Degraded { .. } => 0,
        };
        if count == 0 {
            self.selected_channel = 0;
        } else if self.selected_channel >= count {
            self.selected_channel = count - 1;
        }
        match key {
            PrivacyTrayNavKey::Escape => {
                self.open = false;
                false
            }
            PrivacyTrayNavKey::Up => {
                self.selected_channel = self.selected_channel.saturating_sub(1);
                false
            }
            PrivacyTrayNavKey::Down => {
                if self.selected_channel + 1 < count {
                    self.selected_channel += 1;
                }
                false
            }
            PrivacyTrayNavKey::OpenSecurityCenter => true,
        }
    }
}

impl PrivacyBadge {
    /// Accessible status banner for Quiet (empty), Active, and Degraded (error) states.
    pub fn accessible_status_banner(&self) -> String {
        match self {
            PrivacyBadge::Quiet => {
                "No apps are using your microphone, camera, or screen right now.".to_string()
            }
            PrivacyBadge::Active {
                summary, detail, ..
            } => format!("{summary} — {detail}"),
            PrivacyBadge::Degraded { reason } => {
                format!("Privacy indicator degraded: {}", text::clean(reason, 120))
            }
        }
    }
}

/// HiDPI and theme-fallback metrics for the Privacy Indicators tray badge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrivacyTrayLayoutMetrics {
    pub theme: Theme,
    pub scale_percent: u16,
    pub dot_px: u32,
    pub focus_outline_px: u32,
    pub active_badge_hex: &'static str,
}

impl PrivacyTrayLayoutMetrics {
    pub fn for_scale(scale_percent: u16, theme: Option<Theme>) -> Self {
        let clamped = if scale_percent == 0 {
            100
        } else {
            scale_percent.clamp(100, 300)
        };
        let resolved = theme.unwrap_or_default();
        let active_badge_hex = if resolved.is_dark() {
            "#fbbf24"
        } else {
            "#b45309"
        };
        Self {
            theme: resolved,
            scale_percent: clamped,
            dot_px: ((10u32 * u32::from(clamped) + 50) / 100).max(10),
            focus_outline_px: ((2u32 * u32::from(clamped) + 50) / 100).max(2),
            active_badge_hex,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_snapshot_stays_quiet() {
        let idle = r#"{
          "schema": "wcos-privacy-indicators-v1",
          "schema_version": 1,
          "timestamp_unix": 1700000000,
          "telemetry_enabled": false,
          "status": "idle",
          "indicators": {
            "microphone": {"active": false, "count": 0, "sessions": []},
            "camera": {"active": false, "count": 0, "sessions": []},
            "screen_capture": {"active": false, "count": 0, "sessions": []}
          },
          "probes": {"pipewire": {"status": "ok", "reason": ""}, "portal": {"status": "ok", "reason": ""}}
        }"#;
        assert_eq!(parse_snapshot(idle), PrivacyBadge::Quiet);
        assert_eq!(parse_snapshot(idle).tray_lines(), (None, None));
    }

    #[test]
    fn active_snapshot_names_channels_and_windows_apps() {
        let active = r#"{
          "schema": "wcos-privacy-indicators-v1",
          "schema_version": 1,
          "timestamp_unix": 1700000000,
          "telemetry_enabled": false,
          "status": "active",
          "indicators": {
            "microphone": {"active": true, "count": 1, "sessions": [{"app_name": "Zoom.exe"}]},
            "camera": {"active": false, "count": 0, "sessions": []},
            "screen_capture": {"active": true, "count": 1, "sessions": [{"app_name": "OBS"}]}
          }
        }"#;
        let badge = parse_snapshot(active);
        let (line, detail) = badge.tray_lines();
        assert_eq!(line.as_deref(), Some("In use: Mic + Screen"));
        assert_eq!(detail.as_deref(), Some("Mic: Zoom.exe  |  Screen: OBS"));
    }

    #[test]
    fn malformed_or_symlinked_snapshot_fails_closed_degraded() {
        assert!(matches!(
            parse_snapshot("{bad json"),
            PrivacyBadge::Degraded { .. }
        ));

        let dir = std::env::temp_dir().join(format!("wcos-priv-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("real.json");
        fs::write(&target, "{}").unwrap();
        let link = dir.join("link.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(matches!(
            load_from_path(&link),
            PrivacyBadge::Degraded { .. }
        ));
        assert_eq!(
            load_from_path(&dir.join("missing.json")),
            PrivacyBadge::Quiet
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn privacy_tray_keyboard_nav_banners_and_hidpi_theme_fallback_work() {
        let quiet = PrivacyBadge::Quiet;
        assert!(quiet
            .accessible_status_banner()
            .contains("No apps are using"));
        let deg = PrivacyBadge::Degraded {
            reason: "probe offline".to_string(),
        };
        assert!(deg.accessible_status_banner().contains("probe offline"));

        let mut focus = PrivacyTrayFocusState::default();
        focus.handle_key(PrivacyTrayNavKey::Down, &quiet);
        focus.handle_key(PrivacyTrayNavKey::Up, &quiet);
        assert!(focus.handle_key(PrivacyTrayNavKey::OpenSecurityCenter, &quiet));
        assert!(!focus.handle_key(PrivacyTrayNavKey::Escape, &quiet));
        assert!(!focus.open);

        let dark_m = PrivacyTrayLayoutMetrics::for_scale(200, None);
        assert_eq!(dark_m.theme, Theme::Aurora);
        assert_eq!(dark_m.dot_px, 20);
        assert_eq!(dark_m.active_badge_hex, "#fbbf24");
        let light_m = PrivacyTrayLayoutMetrics::for_scale(100, Some(Theme::GlassSilk));
        assert_eq!(light_m.active_badge_hex, "#b45309");
    }

    #[test]
    fn all_four_channels_including_location_and_keyboard_navigation_work() {
        let snap = r#"{
          "schema": "wcos-privacy-indicators-v1",
          "schema_version": 1,
          "timestamp_unix": 1700000000,
          "telemetry_enabled": false,
          "status": "active",
          "indicators": {
            "microphone": {"active": true, "count": 1, "sessions": [{"app_name": "Zoom.exe"}]},
            "camera": {"active": true, "count": 1, "sessions": [{"app_name": "Webcam.exe"}]},
            "location": {"active": true, "count": 1, "sessions": [{"app_name": "Maps.exe"}]},
            "screen_capture": {"active": true, "count": 1, "sessions": [{"app_name": "OBS"}]}
          }
        }"#;
        let badge = parse_snapshot(snap);
        match &badge {
            PrivacyBadge::Active {
                channels,
                summary,
                detail,
            } => {
                assert_eq!(channels.len(), 4);
                assert_eq!(summary, "In use: Mic + Camera + Location + Screen");
                assert!(detail.contains("Mic: Zoom.exe"));
                assert!(detail.contains("Camera: Webcam.exe"));
                assert!(detail.contains("Location: Maps.exe"));
                assert!(detail.contains("Screen: OBS"));
            }
            other => panic!("expected Active with 4 channels, got {other:?}"),
        }
        let mut focus = PrivacyTrayFocusState::default();
        assert!(!focus.handle_key(PrivacyTrayNavKey::Down, &badge));
        assert_eq!(focus.selected_channel, 1);
        assert!(!focus.handle_key(PrivacyTrayNavKey::Down, &badge));
        assert_eq!(focus.selected_channel, 2);
        assert!(!focus.handle_key(PrivacyTrayNavKey::Down, &badge));
        assert_eq!(focus.selected_channel, 3);
        assert!(focus.handle_key(PrivacyTrayNavKey::OpenSecurityCenter, &badge));
        assert!(!focus.handle_key(PrivacyTrayNavKey::Escape, &badge));
        assert!(!focus.open);
    }

    #[test]
    fn refuses_traversal_and_system_paths_in_load_from_path() {
        assert!(matches!(
            load_from_path(Path::new("/tmp/../etc/passwd")),
            PrivacyBadge::Degraded { .. }
        ));
        assert!(matches!(
            load_from_path(Path::new("/proc/self/cmdline")),
            PrivacyBadge::Degraded { .. }
        ));
        assert!(matches!(
            load_from_path(Path::new("/dev/null")),
            PrivacyBadge::Degraded { .. }
        ));
    }

    #[test]
    fn rejects_control_char_path_and_nul_snapshot() {
        assert!(matches!(
            load_from_path(Path::new("/tmp/bad\x07.json")),
            PrivacyBadge::Degraded { .. }
        ));
        assert!(matches!(
            parse_snapshot("{\"schema\":\"wcos-privacy-indicators-v1\"}\0"),
            PrivacyBadge::Degraded { .. }
        ));
        assert!(matches!(
            parse_snapshot("   "),
            PrivacyBadge::Degraded { .. }
        ));
        assert!(matches!(
            load_from_path(Path::new("   ")),
            PrivacyBadge::Degraded { .. }
        ));
        let huge = format!("/tmp/{}", "a".repeat(MAX_PRIVACY_PATH_BYTES + 1));
        assert!(matches!(
            load_from_path(Path::new(&huge)),
            PrivacyBadge::Degraded { .. }
        ));
    }

    #[test]
    fn baremetal_missing_parent_dir_stays_quiet_and_truncated_json_degrades() {
        let missing = Path::new("/tmp/wcos-nonexistent-privacy-node-dir/privacy-indicators.json");
        assert_eq!(load_from_path(missing), PrivacyBadge::Quiet);
        assert!(matches!(
            parse_snapshot(r#"{"schema":"wcos-privacy-indicators-v1""#),
            PrivacyBadge::Degraded { .. }
        ));
    }
}
