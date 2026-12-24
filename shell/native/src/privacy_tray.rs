// SPDX-License-Identifier: MPL-2.0
//! Phase 7 Tier 1 (`P7-09`): Taskbar/tray privacy indicators reader for
//! Security's `wcos-privacy-indicators-v1` snapshot.
//!
//! Pure Rust, zero GTK, zero `unsafe`, zero network access. Quiet when idle;
//! names the active app(s) using microphone, camera, or screen capture (including
//! Windows apps via Wine); fails closed (`Degraded`) on malformed or symlinked input.

use std::fs;
use std::path::Path;

use crate::json::{self, Value};
use crate::text;

/// Default snapshot path written by `security/scanner-proto/privacy_indicators.py`.
pub const DEFAULT_PRIVACY_INDICATORS_PATH: &str = "/run/wcos/privacy-indicators.json";
/// Environment override for tests and isolated sessions.
pub const ENV_PRIVACY_INDICATORS_FILE: &str = "WCOS_PRIVACY_INDICATORS_FILE";
/// Expected schema identifier.
pub const SCHEMA_ID: &str = "wcos-privacy-indicators-v1";
/// Hard byte cap for reading the local snapshot (256 KiB).
pub const MAX_PRIVACY_JSON_BYTES: u64 = 256 * 1024;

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
    Degraded {
        reason: String,
    },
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

    let channel_defs: [(&'static str, &'static str); 3] = [
        ("microphone", "Mic"),
        ("camera", "Camera"),
        ("screen_capture", "Screen"),
    ];

    let mut active_channels = Vec::new();
    for (key, label) in channel_defs {
        let Some(Value::Obj(ch_obj)) = obj_get(indicators, key) else {
            continue;
        };
        let is_active = obj_get(ch_obj, "active").and_then(val_bool).unwrap_or(false);
        if !is_active {
            continue;
        }
        let mut apps = Vec::new();
        if let Some(Value::Arr(sessions)) = obj_get(ch_obj, "sessions") {
            for sess in sessions {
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
pub fn load_from_path(path: &Path) -> PrivacyBadge {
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
    match fs::read_to_string(path) {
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
        assert_eq!(load_from_path(&dir.join("missing.json")), PrivacyBadge::Quiet);
        let _ = fs::remove_dir_all(&dir);
    }
}
