// SPDX-License-Identifier: MPL-2.0
//! Phase 7 Tier 1 (`P7-10`): Per-app volume mixer and quick-settings toggle model.
//!
//! Pure Rust, zero GTK, zero `unsafe`, zero network access. Parses local PipeWire
//! stream snapshots via the crate's strict JSON parser (`crate::json`), tags Windows
//! apps running under Wine (`wine`/`wine64`/`wcos-open`/`.exe`), and builds safe
//! `wpctl` argument vectors without shell interpolation.

use crate::json::{self, Value};
use crate::text;
use crate::theme::Theme;

/// Maximum streams tracked in the per-app volume mixer.
pub const MAX_AUDIO_STREAMS: usize = 32;
/// Maximum PipeWire JSON snapshot size parsed in bytes.
pub const MAX_AUDIO_JSON_BYTES: usize = 256 * 1024;
/// Standard maximum volume percentage (0..=100).
pub const MAX_VOLUME_PCT: u8 = 100;
/// Maximum accepted byte length for client name/binary classification.
pub const MAX_CLIENT_FIELD_BYTES: usize = 256;

/// Clamp a volume percentage into `0..=MAX_VOLUME_PCT`.
pub fn clamp_volume(pct: u8) -> u8 {
    pct.min(MAX_VOLUME_PCT)
}

/// Returns `true` when an audio stream belongs to a Windows app running via Wine.
pub fn is_windows_audio_client(app_name: &str, binary: &str) -> bool {
    if app_name.len() > MAX_CLIENT_FIELD_BYTES
        || binary.len() > MAX_CLIENT_FIELD_BYTES
        || app_name.contains('\0')
        || binary.contains('\0')
        || app_name.chars().any(|c| c.is_control())
        || binary.chars().any(|c| c.is_control())
    {
        return false;
    }
    let b = binary.trim().to_ascii_lowercase();
    let n = app_name.trim().to_ascii_lowercase();
    b.contains("wine")
        || b.ends_with(".exe")
        || b.contains("wcos-open")
        || n.ends_with(".exe")
        || n.starts_with("wine ")
}

/// A single playback stream shown in the sound flyout mixer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppAudioStream {
    pub id: u32,
    pub app_name: String,
    pub binary: String,
    pub is_windows_app: bool,
    pub volume_pct: u8,
    pub muted: bool,
    pub corked: bool,
}

/// Per-app volume mixer state with master output control.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudioMixer {
    pub master_volume_pct: u8,
    pub master_muted: bool,
    pub output_device: String,
    pub streams: Vec<AppAudioStream>,
}

impl Default for AudioMixer {
    fn default() -> Self {
        Self {
            master_volume_pct: 75,
            master_muted: false,
            output_device: "Speakers".to_string(),
            streams: Vec::new(),
        }
    }
}

fn obj_get<'a>(entries: &'a [(String, Value)], key: &str) -> Option<&'a Value> {
    entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn value_str(v: &Value) -> Option<&str> {
    match v {
        Value::Str(s) => Some(s.as_str()),
        _ => None,
    }
}

fn value_u32(v: &Value) -> Option<u32> {
    match v {
        Value::Int(Some(n)) => u32::try_from(*n).ok(),
        _ => None,
    }
}

fn value_bool(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        _ => None,
    }
}

impl AudioMixer {
    /// Degraded offline state for bare-metal hosts with no ALSA/PipeWire audio hardware.
    pub fn baremetal_unavailable() -> Self {
        Self {
            master_volume_pct: 0,
            master_muted: true,
            output_device: "No audio output detected".to_string(),
            streams: Vec::new(),
        }
    }

    /// Read-only check for ALSA sound cards under `sound_sysfs` (e.g. `/sys/class/sound`).
    /// Returns `false` fail-closed when absent, empty, symlinked, or unreadable.
    pub fn detect_output_available_in(sound_sysfs: &std::path::Path) -> bool {
        use std::os::unix::fs::PermissionsExt;
        let Some(raw) = sound_sysfs.to_str() else {
            return false;
        };
        if !sound_sysfs.is_absolute()
            || raw.len() > 4096
            || raw.contains('\0')
            || raw.chars().any(|c| c.is_control())
            || raw.replace('\\', "/").split('/').any(|seg| seg == "..")
        {
            return false;
        }
        let Ok(meta) = std::fs::symlink_metadata(sound_sysfs) else {
            return false;
        };
        if meta.file_type().is_symlink()
            || !meta.is_dir()
            || (meta.permissions().mode() & 0o444) == 0
        {
            return false;
        }
        let Ok(entries) = std::fs::read_dir(sound_sysfs) else {
            return false;
        };
        entries.flatten().any(|e| {
            e.file_name().to_str().is_some_and(|n| {
                n.starts_with("card") && n[4..].bytes().all(|b| b.is_ascii_digit()) && n.len() > 4
            })
        })
    }

    /// Parse a bounded local PipeWire / WCOS audio snapshot JSON array into stream entries.
    /// Malformed or oversized input fails closed with an empty stream list.
    pub fn parse_streams_json(raw: &str) -> Vec<AppAudioStream> {
        if raw.is_empty()
            || raw.len() > MAX_AUDIO_JSON_BYTES
            || raw
                .bytes()
                .any(|b| (b < 0x20 && b != b'\n' && b != b'\r' && b != b'\t') || b == 0x7F)
        {
            return Vec::new();
        }
        let Ok(Value::Arr(nodes)) = json::parse(raw) else {
            return Vec::new();
        };

        let mut streams: Vec<AppAudioStream> = Vec::new();
        for node in nodes {
            if streams.len() >= MAX_AUDIO_STREAMS {
                break;
            }
            let Value::Obj(fields) = node else {
                continue;
            };
            let Some(id) = obj_get(&fields, "id").and_then(value_u32) else {
                continue;
            };
            if id == 0 || streams.iter().any(|s| s.id == id) {
                continue;
            }
            let Some(Value::Obj(info)) = obj_get(&fields, "info") else {
                continue;
            };
            let Some(Value::Obj(props)) = obj_get(info, "props") else {
                continue;
            };
            let media_class = obj_get(props, "media.class")
                .and_then(value_str)
                .unwrap_or("");
            if media_class != "Stream/Output/Audio" {
                continue;
            }

            let raw_name = obj_get(props, "application.name")
                .and_then(value_str)
                .or_else(|| obj_get(props, "node.name").and_then(value_str))
                .unwrap_or("App");
            let raw_bin = obj_get(props, "application.process.binary")
                .and_then(value_str)
                .unwrap_or("");
            let app_name = text::clean(raw_name, text::MAX_APP_ID_CHARS);
            let binary = text::clean(raw_bin, text::MAX_APP_ID_CHARS);
            let volume_pct = obj_get(info, "volume_pct")
                .and_then(value_u32)
                .map(|v| clamp_volume(u8::try_from(v.min(255)).unwrap_or(u8::MAX)))
                .unwrap_or(100);
            let muted = obj_get(info, "muted").and_then(value_bool).unwrap_or(false);
            let state = obj_get(info, "state")
                .and_then(value_str)
                .unwrap_or("running");
            let corked = !state.eq_ignore_ascii_case("running");

            streams.push(AppAudioStream {
                id,
                is_windows_app: is_windows_audio_client(&app_name, &binary),
                app_name: if app_name.is_empty() {
                    "App".to_string()
                } else {
                    app_name
                },
                binary,
                volume_pct,
                muted,
                corked,
            });
        }
        streams
    }

    pub fn set_master_volume(&mut self, pct: u8) {
        self.master_volume_pct = clamp_volume(pct);
        if self.master_volume_pct > 0 && self.master_muted {
            self.master_muted = false;
        }
    }

    pub fn toggle_master_mute(&mut self) -> bool {
        self.master_muted = !self.master_muted;
        self.master_muted
    }

    pub fn set_app_volume(&mut self, id: u32, pct: u8) -> bool {
        let Some(s) = self.streams.iter_mut().find(|s| s.id == id) else {
            return false;
        };
        s.volume_pct = clamp_volume(pct);
        if s.volume_pct > 0 && s.muted {
            s.muted = false;
        }
        true
    }

    pub fn toggle_app_mute(&mut self, id: u32) -> Option<bool> {
        let s = self.streams.iter_mut().find(|s| s.id == id)?;
        s.muted = !s.muted;
        Some(s.muted)
    }

    /// Effective output percentage for a stream after applying master & app mute/volume.
    pub fn effective_app_volume(&self, id: u32) -> Option<u8> {
        let s = self.streams.iter().find(|s| s.id == id)?;
        if self.master_muted || s.muted {
            return Some(0);
        }
        let scaled = (u16::from(clamp_volume(self.master_volume_pct))
            * u16::from(clamp_volume(s.volume_pct)))
            / 100;
        Some(u8::try_from(scaled.min(100)).unwrap_or(100))
    }
}

/// Safe `wpctl` target selector (never accepts arbitrary shell strings).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WpctlTarget {
    DefaultAudioSink,
    StreamId(u32),
}

impl WpctlTarget {
    fn as_arg(self) -> String {
        match self {
            Self::DefaultAudioSink => "@DEFAULT_AUDIO_SINK@".to_string(),
            Self::StreamId(id) => id.to_string(),
        }
    }
}

/// Build an argv list for `wpctl set-volume` with clamped percentage.
pub fn wpctl_set_volume_argv(target: WpctlTarget, pct: u8) -> Vec<String> {
    let clamped = clamp_volume(pct);
    vec![
        "wpctl".to_string(),
        "set-volume".to_string(),
        target.as_arg(),
        format!("{clamped}%"),
    ]
}

/// Build an argv list for `wpctl set-mute`.
pub fn wpctl_set_mute_argv(target: WpctlTarget, muted: bool) -> Vec<String> {
    vec![
        "wpctl".to_string(),
        "set-mute".to_string(),
        target.as_arg(),
        if muted { "1" } else { "0" }.to_string(),
    ]
}

/// Quick-settings toggle state shown in the tray/sound flyout (`P7-10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuickSettingsState {
    pub wifi_enabled: bool,
    pub bluetooth_enabled: bool,
    pub night_light_enabled: bool,
    pub do_not_disturb: bool,
}

impl Default for QuickSettingsState {
    fn default() -> Self {
        Self {
            wifi_enabled: true,
            bluetooth_enabled: false,
            night_light_enabled: false,
            do_not_disturb: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuickTile {
    pub id: &'static str,
    pub label: &'static str,
    pub active: bool,
    pub status_text: &'static str,
}

impl QuickSettingsState {
    pub fn toggle_wifi(&mut self) -> bool {
        self.wifi_enabled = !self.wifi_enabled;
        self.wifi_enabled
    }

    pub fn toggle_bluetooth(&mut self) -> bool {
        self.bluetooth_enabled = !self.bluetooth_enabled;
        self.bluetooth_enabled
    }

    pub fn toggle_night_light(&mut self) -> bool {
        self.night_light_enabled = !self.night_light_enabled;
        self.night_light_enabled
    }

    pub fn toggle_do_not_disturb(&mut self) -> bool {
        self.do_not_disturb = !self.do_not_disturb;
        self.do_not_disturb
    }

    pub fn tiles(&self) -> [QuickTile; 4] {
        [
            QuickTile {
                id: "wifi",
                label: "Wi-Fi",
                active: self.wifi_enabled,
                status_text: if self.wifi_enabled { "On" } else { "Off" },
            },
            QuickTile {
                id: "bluetooth",
                label: "Bluetooth",
                active: self.bluetooth_enabled,
                status_text: if self.bluetooth_enabled { "On" } else { "Off" },
            },
            QuickTile {
                id: "night-light",
                label: "Night light",
                active: self.night_light_enabled,
                status_text: if self.night_light_enabled {
                    "On"
                } else {
                    "Off"
                },
            },
            QuickTile {
                id: "do-not-disturb",
                label: "Do not disturb",
                active: self.do_not_disturb,
                status_text: if self.do_not_disturb { "On" } else { "Off" },
            },
        ]
    }
}

/// Keyboard-only navigation keys for the Per-App Volume Mixer (`P7-10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AudioMixerNavKey {
    Up,
    Down,
    VolumeUp,
    VolumeDown,
    ToggleMute,
    Escape,
}

/// Focus index `0` is Master output; `1..=streams.len()` are per-app streams.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudioMixerFocusState {
    pub open: bool,
    pub selected_row: usize,
}

impl Default for AudioMixerFocusState {
    fn default() -> Self {
        Self {
            open: true,
            selected_row: 0,
        }
    }
}

impl AudioMixerFocusState {
    pub fn clamp_to(&mut self, mixer: &AudioMixer) {
        let max_row = mixer.streams.len();
        if self.selected_row > max_row {
            self.selected_row = max_row;
        }
    }

    pub fn handle_key(&mut self, key: AudioMixerNavKey, mixer: &mut AudioMixer) {
        if !self.open {
            return;
        }
        self.clamp_to(mixer);
        match key {
            AudioMixerNavKey::Escape => {
                self.open = false;
            }
            AudioMixerNavKey::Up => {
                self.selected_row = self.selected_row.saturating_sub(1);
            }
            AudioMixerNavKey::Down => {
                if self.selected_row < mixer.streams.len() {
                    self.selected_row += 1;
                }
            }
            AudioMixerNavKey::VolumeUp => {
                if self.selected_row == 0 {
                    mixer.set_master_volume(mixer.master_volume_pct.saturating_add(5));
                } else if let Some(s) = mixer.streams.get_mut(self.selected_row - 1) {
                    s.volume_pct = clamp_volume(s.volume_pct.saturating_add(5));
                }
            }
            AudioMixerNavKey::VolumeDown => {
                if self.selected_row == 0 {
                    mixer.set_master_volume(mixer.master_volume_pct.saturating_sub(5));
                } else if let Some(s) = mixer.streams.get_mut(self.selected_row - 1) {
                    s.volume_pct = clamp_volume(s.volume_pct.saturating_sub(5));
                }
            }
            AudioMixerNavKey::ToggleMute => {
                if self.selected_row == 0 {
                    mixer.master_muted = !mixer.master_muted;
                } else if let Some(s) = mixer.streams.get_mut(self.selected_row - 1) {
                    s.muted = !s.muted;
                }
            }
        }
    }
}

impl AudioMixer {
    /// Empty and error status banner for the Per-App Volume Mixer flyout.
    pub fn status_banner(&self, snapshot_error: Option<&str>) -> String {
        if let Some(err) = snapshot_error
            .map(|e| text::clean(&text::scrub_user_path(e), 120))
            .filter(|e| !e.is_empty())
        {
            return format!("Audio service unavailable: {err}");
        }
        if self.master_muted {
            return format!("{} is muted.", text::clean(&self.output_device, 48));
        }
        if self.streams.is_empty() {
            return "No apps are playing audio right now.".to_string();
        }
        format!("{} active app audio stream(s).", self.streams.len())
    }
}

/// HiDPI and theme-fallback metrics for the Per-App Volume Mixer flyout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AudioMixerLayoutMetrics {
    pub theme: Theme,
    pub scale_percent: u16,
    pub slider_height_px: u32,
    pub focus_outline_px: u32,
}

impl AudioMixerLayoutMetrics {
    pub fn for_scale(scale_percent: u16, theme: Option<Theme>) -> Self {
        let clamped = if scale_percent == 0 {
            100
        } else {
            scale_percent.clamp(100, 300)
        };
        Self {
            theme: theme.unwrap_or_default(),
            scale_percent: clamped,
            slider_height_px: (36u32 * u32::from(clamped) + 50) / 100,
            focus_outline_px: ((2u32 * u32::from(clamped) + 50) / 100).max(2),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pipewire_streams_and_flags_windows_apps() {
        let sample = r#"[
          {
            "id": 42,
            "info": {
              "state": "running",
              "volume_pct": 80,
              "muted": false,
              "props": {
                "media.class": "Stream/Output/Audio",
                "application.name": "foobar2000.exe",
                "application.process.binary": "wine64-preloader"
              }
            }
          },
          {
            "id": 43,
            "info": {
              "state": "running",
              "volume_pct": 120,
              "muted": false,
              "props": {
                "media.class": "Stream/Output/Audio",
                "application.name": "WCOS Media",
                "application.process.binary": "wcos-media"
              }
            }
          },
          {
            "id": 99,
            "info": {
              "state": "running",
              "props": {
                "media.class": "Stream/Input/Audio",
                "application.name": "Mic"
              }
            }
          }
        ]"#;
        let streams = AudioMixer::parse_streams_json(sample);
        assert_eq!(streams.len(), 2);
        assert!(streams[0].is_windows_app);
        assert_eq!(streams[0].volume_pct, 80);
        assert!(!streams[1].is_windows_app);
        assert_eq!(streams[1].volume_pct, 100); // clamped
    }

    #[test]
    fn malformed_json_fails_closed_empty() {
        assert!(AudioMixer::parse_streams_json("{not valid").is_empty());
        assert!(AudioMixer::parse_streams_json("").is_empty());
    }

    #[test]
    fn master_and_per_app_volume_and_mute_compute_effective_output() {
        let mut mixer = AudioMixer::default();
        mixer.set_master_volume(50);
        mixer.streams.push(AppAudioStream {
            id: 7,
            app_name: "Game.exe".into(),
            binary: "wine64".into(),
            is_windows_app: true,
            volume_pct: 80,
            muted: false,
            corked: false,
        });
        assert_eq!(mixer.effective_app_volume(7), Some(40));
        assert_eq!(mixer.toggle_app_mute(7), Some(true));
        assert_eq!(mixer.effective_app_volume(7), Some(0));
        assert!(mixer.set_app_volume(7, 60)); // unmutes
        assert_eq!(mixer.effective_app_volume(7), Some(30));
        mixer.toggle_master_mute();
        assert_eq!(mixer.effective_app_volume(7), Some(0));
    }

    #[test]
    fn wpctl_argv_builders_clamp_and_never_use_shell() {
        assert_eq!(
            wpctl_set_volume_argv(WpctlTarget::DefaultAudioSink, 150),
            vec!["wpctl", "set-volume", "@DEFAULT_AUDIO_SINK@", "100%"]
        );
        assert_eq!(
            wpctl_set_mute_argv(WpctlTarget::StreamId(42), true),
            vec!["wpctl", "set-mute", "42", "1"]
        );
    }

    #[test]
    fn quick_settings_tiles_reflect_toggles() {
        let mut qs = QuickSettingsState::default();
        assert!(qs.toggle_night_light());
        assert!(qs.toggle_do_not_disturb());
        let tiles = qs.tiles();
        assert_eq!(tiles.len(), 4);
        assert_eq!(tiles[2].id, "night-light");
        assert!(tiles[2].active);
        assert_eq!(tiles[3].id, "do-not-disturb");
        assert!(tiles[3].active);
    }

    #[test]
    fn mixer_keyboard_nav_empty_error_and_hidpi_fallback_work() {
        let mut mixer = AudioMixer::default();
        assert!(mixer
            .status_banner(None)
            .contains("No apps are playing audio"));
        assert!(mixer
            .status_banner(Some("PipeWire disconnected"))
            .contains("PipeWire disconnected"));

        let mut focus = AudioMixerFocusState::default();
        focus.handle_key(AudioMixerNavKey::VolumeUp, &mut mixer);
        assert_eq!(mixer.master_volume_pct, 80);
        focus.handle_key(AudioMixerNavKey::ToggleMute, &mut mixer);
        assert!(mixer.master_muted);
        assert!(mixer.status_banner(None).contains("muted"));
        focus.handle_key(AudioMixerNavKey::Escape, &mut mixer);
        assert!(!focus.open);

        let layout = AudioMixerLayoutMetrics::for_scale(150, None);
        assert_eq!(layout.theme, Theme::Aurora);
        assert_eq!(layout.slider_height_px, 54);
    }

    #[test]
    fn rejects_nul_oversized_and_duplicate_audio_streams() {
        assert!(AudioMixer::parse_streams_json("[\0]").is_empty());
        assert!(!is_windows_audio_client("wine\0app", "wine64"));
        let huge = "a".repeat(MAX_CLIENT_FIELD_BYTES + 1);
        assert!(!is_windows_audio_client(&huge, "wine64"));
        let dup = r#"[
            {"id":7,"info":{"props":{"media.class":"Stream/Output/Audio","application.name":"A"},"volume_pct":80,"muted":false,"state":"running"}},
            {"id":7,"info":{"props":{"media.class":"Stream/Output/Audio","application.name":"B"},"volume_pct":40,"muted":false,"state":"running"}}
        ]"#;
        let parsed = AudioMixer::parse_streams_json(dup);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].app_name, "A");
    }

    #[test]
    fn strict_parity_rejects_control_chars_and_zero_stream_id() {
        assert!(!is_windows_audio_client("wine\x07app", "wine64"));
        assert!(!is_windows_audio_client("app", "wine\x1b64"));
        assert!(AudioMixer::parse_streams_json("[\x07]").is_empty());
        let zero_id = r#"[{"id":0,"info":{"props":{"media.class":"Stream/Output/Audio","application.name":"Bad"},"volume_pct":80,"muted":false,"state":"running"}}]"#;
        assert!(AudioMixer::parse_streams_json(zero_id).is_empty());
    }

    #[test]
    fn baremetal_missing_audio_hardware_degrades_cleanly() {
        let missing = std::path::Path::new("/tmp/wcos-missing-sound-sysfs-dir");
        assert!(!AudioMixer::detect_output_available_in(missing));
        let deg = AudioMixer::baremetal_unavailable();
        assert_eq!(deg.output_device, "No audio output detected");
        assert!(deg.master_muted);
        assert!(deg.streams.is_empty());

        let tmp = std::env::temp_dir().join(format!("wcos-snd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        assert!(!AudioMixer::detect_output_available_in(&tmp));
        std::fs::create_dir_all(tmp.join("card0")).unwrap();
        assert!(AudioMixer::detect_output_available_in(&tmp));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn checked_conversions_reject_negative_and_overflow_values() {
        assert_eq!(value_u32(&Value::Int(Some(-1))), None);
        assert_eq!(value_u32(&Value::Int(Some(i64::from(u32::MAX) + 1))), None);
        assert_eq!(value_u32(&Value::Int(Some(42))), Some(42));
    }
}
