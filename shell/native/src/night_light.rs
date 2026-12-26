// SPDX-License-Identifier: MPL-2.0
//! Phase 7 Tier 1 (`P7-11`): Night light warmth and automatic dark mode schedule.
//!
//! Pure Rust, zero GTK, zero `unsafe`, zero network access (no geolocation requests).
//! Computes target color temperature (2700K..=6500K), RGB gamma multipliers, and optional
//! automatic light/dark theme switching that respects the user's chosen WCOS themes.

use crate::theme::Theme;

/// Warmest allowed night-light color temperature in Kelvin.
pub const MIN_KELVIN: u16 = 2700;
/// Neutral daylight color temperature in Kelvin.
pub const MAX_KELVIN: u16 = 6500;
/// Default comfortable evening warmth in Kelvin.
pub const DEFAULT_NIGHT_KELVIN: u16 = 4000;
/// Default offline sunset window start (20:00 local time, in minutes since midnight).
pub const DEFAULT_SUNSET_MINUTE: u16 = 20 * 60;
/// Default offline sunrise window end (06:30 local time, in minutes since midnight).
pub const DEFAULT_SUNRISE_MINUTE: u16 = 6 * 60 + 30;
/// Gentle transition ramp at schedule boundaries, in minutes.
pub const TRANSITION_RAMP_MINUTES: u16 = 30;
/// Maximum accepted byte length for a schedule setting value.
pub const MAX_SCHEDULE_SETTING_BYTES: usize = 32;
/// Number of minutes in a day (strict upper bound for local time-of-day).
pub const MAX_MINUTE_OF_DAY: u16 = 1440;

/// Clamp a color temperature into `MIN_KELVIN..=MAX_KELVIN`.
pub fn clamp_kelvin(k: u16) -> u16 {
    k.clamp(MIN_KELVIN, MAX_KELVIN)
}

/// Schedule mode for Night Light and automatic dark mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScheduleMode {
    /// Manual toggle only.
    Off,
    /// Offline local evening-to-morning window (20:00..06:30), zero network/location calls.
    SunsetToSunrise,
    /// User-chosen custom schedule in minutes since midnight (`0..1440`).
    Custom { start_minute: u16, end_minute: u16 },
}

impl Default for ScheduleMode {
    fn default() -> Self {
        Self::Off
    }
}

fn format_hhmm(mins: u16) -> String {
    let m = mins % 1440;
    format!("{:02}:{:02}", m / 60, m % 60)
}

fn parse_hhmm(s: &str) -> Option<u16> {
    if s.is_empty()
        || s.len() > 5
        || s.contains('\0')
        || s.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    let (h_str, m_str) = s.split_once(':')?;
    if h_str.is_empty()
        || h_str.len() > 2
        || m_str.len() != 2
        || !h_str.bytes().all(|b| b.is_ascii_digit())
        || !m_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let h: u16 = h_str.parse().ok()?;
    let m: u16 = m_str.parse().ok()?;
    if h >= 24 || m >= 60 {
        return None;
    }
    Some(h * 60 + m)
}

impl ScheduleMode {
    pub fn to_setting_value(self) -> String {
        match self {
            Self::Off => "off".to_string(),
            Self::SunsetToSunrise => "sunset".to_string(),
            Self::Custom {
                start_minute,
                end_minute,
            } => format!("{}-{}", format_hhmm(start_minute), format_hhmm(end_minute)),
        }
    }

    pub fn from_setting_value(raw: &str) -> Option<Self> {
        if raw.len() > MAX_SCHEDULE_SETTING_BYTES
            || raw.contains('\0')
            || raw.chars().any(|c| c.is_control())
        {
            return None;
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        match trimmed.to_ascii_lowercase().as_str() {
            "off" | "manual" => Some(Self::Off),
            "sunset" | "sunset-to-sunrise" => Some(Self::SunsetToSunrise),
            _ => {
                let (a, b) = trimmed.split_once('-')?;
                let start_minute = parse_hhmm(a)?;
                let end_minute = parse_hhmm(b)?;
                if start_minute == end_minute {
                    return None;
                }
                Some(Self::Custom {
                    start_minute,
                    end_minute,
                })
            }
        }
    }

    pub fn window(self) -> Option<(u16, u16)> {
        match self {
            Self::Off => None,
            Self::SunsetToSunrise => Some((DEFAULT_SUNSET_MINUTE, DEFAULT_SUNRISE_MINUTE)),
            Self::Custom {
                start_minute,
                end_minute,
            } => Some((start_minute % 1440, end_minute % 1440)),
        }
    }
}

/// Configuration for Night Light and automatic light/dark switching.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NightLightConfig {
    pub enabled: bool,
    pub warmth_kelvin: u16,
    pub schedule: ScheduleMode,
    pub auto_dark_theme: bool,
    /// Light theme used during daytime when `auto_dark_theme` is enabled.
    pub day_theme: Theme,
    /// Dark theme used at night when `auto_dark_theme` is enabled (respects Aurora or Dusk Ridges).
    pub night_theme: Theme,
}

impl Default for NightLightConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            warmth_kelvin: DEFAULT_NIGHT_KELVIN,
            schedule: ScheduleMode::Off,
            auto_dark_theme: false,
            day_theme: Theme::GlassSilk,
            night_theme: Theme::Aurora,
        }
    }
}

/// Computed night-light state at a specific local minute of the day.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct NightLightEvaluation {
    pub active: bool,
    pub target_kelvin: u16,
    pub effective_theme: Theme,
    pub gamma_rgb: (f32, f32, f32),
}

/// Returns `true` when `now_minute` (`0..1440`) falls inside `[start, end)` with overnight wrap.
pub fn is_minute_in_window(now_minute: u16, start: u16, end: u16) -> bool {
    let now = now_minute % 1440;
    let s = start % 1440;
    let e = end % 1440;
    match s.cmp(&e) {
        std::cmp::Ordering::Less => now >= s && now < e,
        std::cmp::Ordering::Greater => now >= s || now < e,
        std::cmp::Ordering::Equal => false,
    }
}

/// Distance in minutes elapsed since `start` (mod 1440).
fn minutes_since(now: u16, start: u16) -> u16 {
    (now % 1440 + 1440 - (start % 1440)) % 1440
}

/// Distance in minutes remaining until `end` (mod 1440).
fn minutes_until(now: u16, end: u16) -> u16 {
    (end % 1440 + 1440 - (now % 1440)) % 1440
}

/// Clean-room RGB multiplier approximation for a color temperature in `2700K..=6500K`.
/// At `6500K` returns `(1.0, 1.0, 1.0)`; warmer temperatures gently reduce green and blue.
pub fn kelvin_to_gamma_rgb(kelvin: u16) -> (f32, f32, f32) {
    let k = clamp_kelvin(kelvin) as f32;
    let t = (k - MIN_KELVIN as f32) / (MAX_KELVIN as f32 - MIN_KELVIN as f32);
    // Smooth perceptual curve: red stays 1.0, green 0.72..1.0, blue 0.44..1.0.
    let g = (0.72 + 0.28 * t).clamp(0.0, 1.0);
    let b = (0.44 + 0.56 * t).clamp(0.0, 1.0);
    (1.0, g, b)
}

impl NightLightConfig {
    /// Evaluate night-light warmth and effective theme for `now_minute_of_day` (`0..1440`).
    pub fn evaluate(&self, now_minute_of_day: u16, current_theme: Theme) -> NightLightEvaluation {
        let now = now_minute_of_day % 1440;
        let warmth = clamp_kelvin(self.warmth_kelvin);

        let (active, target_kelvin) = if let Some((start, end)) = self.schedule.window() {
            if is_minute_in_window(now, start, end) {
                let into = minutes_since(now, start);
                let left = minutes_until(now, end);
                let ramp = TRANSITION_RAMP_MINUTES.max(1);
                let factor = if into < ramp {
                    f32::from(into) / f32::from(ramp)
                } else if left < ramp {
                    f32::from(left) / f32::from(ramp)
                } else {
                    1.0
                };
                let delta = f32::from(MAX_KELVIN - warmth) * factor;
                let k = crate::geometry::round_f64_to_u16(f64::from(f32::from(MAX_KELVIN) - delta));
                (true, clamp_kelvin(k))
            } else if self.enabled {
                (true, warmth)
            } else {
                (false, MAX_KELVIN)
            }
        } else if self.enabled {
            (true, warmth)
        } else {
            (false, MAX_KELVIN)
        };

        let effective_theme = if self.auto_dark_theme {
            if active {
                // Respect user's chosen dark theme (Aurora or Dusk Ridges).
                match current_theme {
                    Theme::DuskRidges => Theme::DuskRidges,
                    Theme::Aurora => Theme::Aurora,
                    Theme::GlassSilk => self.night_theme,
                }
            } else {
                self.day_theme
            }
        } else {
            current_theme
        };

        NightLightEvaluation {
            active,
            target_kelvin,
            effective_theme,
            gamma_rgb: kelvin_to_gamma_rgb(target_kelvin),
        }
    }
}

/// TOCTOU-safe read of a local Night Light schedule file
/// (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY` + `fmeta` regular-file and size checks).
/// Falls back cleanly to `ScheduleMode::Off` on missing, symlinked, oversized, or corrupt files.
#[allow(dead_code)]
pub fn load_schedule_from_file(path: &std::path::Path) -> ScheduleMode {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Component;

    let Some(raw) = path.to_str() else {
        return ScheduleMode::Off;
    };
    let vfs = format!("/{}", raw.trim_start_matches('/'));
    if !path.is_absolute()
        || raw.len() > 4096
        || raw.contains('\0')
        || raw.chars().any(|c| c.is_control())
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || raw.replace('\\', "/").split('/').any(|seg| seg == "..")
        || matches!(vfs.as_str(), "/dev" | "/proc" | "/sys")
        || vfs.starts_with("/dev/")
        || vfs.starts_with("/proc/")
        || vfs.starts_with("/sys/")
    {
        return ScheduleMode::Off;
    }
    for anc in path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc == std::path::Path::new("/") {
            break;
        }
        if let Ok(m) = std::fs::symlink_metadata(anc) {
            if m.file_type().is_symlink() || !m.is_dir() {
                return ScheduleMode::Off;
            }
        }
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return ScheduleMode::Off;
    };
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.len() > MAX_SCHEDULE_SETTING_BYTES as u64
    {
        return ScheduleMode::Off;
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
        return ScheduleMode::Off;
    };
    use std::os::unix::fs::PermissionsExt;
    let Ok(fmeta) = file.metadata() else {
        return ScheduleMode::Off;
    };
    if !fmeta.is_file()
        || fmeta.len() > MAX_SCHEDULE_SETTING_BYTES as u64
        || (fmeta.permissions().mode() & 0o444) == 0
    {
        return ScheduleMode::Off;
    }
    let mut buf = Vec::new();
    if file
        .take((MAX_SCHEDULE_SETTING_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() > MAX_SCHEDULE_SETTING_BYTES
    {
        return ScheduleMode::Off;
    }
    let Ok(text) = String::from_utf8(buf) else {
        return ScheduleMode::Off;
    };
    ScheduleMode::from_setting_value(&text).unwrap_or(ScheduleMode::Off)
}

/// TOCTOU-safe atomic save of a Night Light schedule; fails closed on read-only Live USB dirs
/// with zero partial `.tmp` files and clean offline copy (no raw user paths).
#[allow(dead_code)]
pub fn save_schedule_atomic(
    path: &std::path::Path,
    mode: ScheduleMode,
) -> Result<(), &'static str> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Component;

    let Some(raw) = path.to_str() else {
        return Err("Night light schedule path is invalid.");
    };
    use std::os::unix::fs::PermissionsExt;
    let vfs = format!("/{}", raw.trim_start_matches('/'));
    if !path.is_absolute()
        || raw.len() > 4096
        || raw.contains('\0')
        || raw.chars().any(|c| c.is_control())
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || raw.replace('\\', "/").split('/').any(|seg| seg == "..")
        || matches!(vfs.as_str(), "/dev" | "/proc" | "/sys")
        || vfs.starts_with("/dev/")
        || vfs.starts_with("/proc/")
        || vfs.starts_with("/sys/")
    {
        return Err("Night light schedule path is invalid.");
    }
    let Some(parent) = path.parent() else {
        return Err("Night light settings folder is unavailable.");
    };
    for anc in path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc == std::path::Path::new("/") {
            break;
        }
        if let Ok(m) = std::fs::symlink_metadata(anc) {
            if m.file_type().is_symlink() || !m.is_dir() {
                return Err("Night light settings folder is not a safe local directory.");
            }
        }
    }
    if let Ok(pm) = std::fs::symlink_metadata(parent) {
        if (pm.permissions().mode() & 0o222) == 0 {
            return Err(
                "Storage is read-only. Night light changes stay active for this session only.",
            );
        }
    }
    if let Ok(m) = std::fs::symlink_metadata(path) {
        if m.file_type().is_symlink() || !m.is_file() {
            return Err("Night light schedule file is not a regular local file.");
        }
    }
    const O_NOFOLLOW: i32 = 0x20000;
    const O_CLOEXEC: i32 = 0x80000;
    const O_NOCTTY: i32 = 0x100;
    let tmp = parent.join(format!(".wcos-nightlight.tmp.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut f = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW | O_CLOEXEC | O_NOCTTY)
        .open(&tmp)
    {
        Ok(f) => f,
        Err(e) if e.raw_os_error() == Some(30) => {
            return Err(
                "Storage is read-only. Night light changes stay active for this session only.",
            );
        }
        Err(_) => {
            return Err(
                "Could not save night light schedule. Changes stay active for this session only.",
            );
        }
    };
    let val = mode.to_setting_value();
    if f.write_all(val.as_bytes()).is_err() || f.sync_all().is_err() {
        drop(f);
        let _ = std::fs::remove_file(&tmp);
        return Err(
            "Could not save night light schedule. Changes stay active for this session only.",
        );
    }
    drop(f);
    if std::fs::rename(&tmp, path).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err(
            "Could not save night light schedule. Changes stay active for this session only.",
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overnight_window_wraps_cleanly_across_midnight() {
        assert!(is_minute_in_window(22 * 60, 20 * 60, 6 * 60 + 30));
        assert!(is_minute_in_window(2 * 60, 20 * 60, 6 * 60 + 30));
        assert!(!is_minute_in_window(12 * 60, 20 * 60, 6 * 60 + 30));
        assert!(!is_minute_in_window(6 * 60 + 30, 20 * 60, 6 * 60 + 30));
    }

    #[test]
    fn schedule_mode_setting_values_round_trip() {
        let custom = ScheduleMode::Custom {
            start_minute: 21 * 60 + 30,
            end_minute: 7 * 60,
        };
        assert_eq!(custom.to_setting_value(), "21:30-07:00");
        assert_eq!(
            ScheduleMode::from_setting_value("21:30-07:00"),
            Some(custom)
        );
        assert_eq!(
            ScheduleMode::from_setting_value("sunset"),
            Some(ScheduleMode::SunsetToSunrise)
        );
        assert_eq!(ScheduleMode::from_setting_value("25:00-07:00"), None);
        assert_eq!(ScheduleMode::from_setting_value("08:00-08:00"), None);
    }

    #[test]
    fn sunset_schedule_ramps_warmth_and_switches_theme_respecting_choice() {
        let cfg = NightLightConfig {
            enabled: false,
            warmth_kelvin: 3500,
            schedule: ScheduleMode::SunsetToSunrise,
            auto_dark_theme: true,
            day_theme: Theme::GlassSilk,
            night_theme: Theme::DuskRidges,
        };
        // Midday: inactive, light theme, neutral 6500K.
        let noon = cfg.evaluate(12 * 60, Theme::GlassSilk);
        assert!(!noon.active);
        assert_eq!(noon.target_kelvin, MAX_KELVIN);
        assert_eq!(noon.effective_theme, Theme::GlassSilk);
        assert_eq!(noon.gamma_rgb, (1.0, 1.0, 1.0));

        // 15 minutes into sunset ramp (20:15): halfway warm, dark theme active.
        let ramp = cfg.evaluate(20 * 60 + 15, Theme::GlassSilk);
        assert!(ramp.active);
        assert_eq!(ramp.target_kelvin, 5000);
        assert_eq!(ramp.effective_theme, Theme::DuskRidges);

        // Full night (23:00): target 3500K, reduced blue channel.
        let night = cfg.evaluate(23 * 60, Theme::GlassSilk);
        assert!(night.active);
        assert_eq!(night.target_kelvin, 3500);
        assert!(night.gamma_rgb.2 < night.gamma_rgb.1);
        assert!(night.gamma_rgb.1 < night.gamma_rgb.0);
    }

    #[test]
    fn manual_toggle_works_even_with_schedule_off() {
        let cfg = NightLightConfig {
            enabled: true,
            warmth_kelvin: 2000, // clamped to 2700K
            schedule: ScheduleMode::Off,
            auto_dark_theme: false,
            ..NightLightConfig::default()
        };
        let eval = cfg.evaluate(10 * 60, Theme::Aurora);
        assert!(eval.active);
        assert_eq!(eval.target_kelvin, MIN_KELVIN);
        assert_eq!(eval.effective_theme, Theme::Aurora);
    }

    #[test]
    fn rejects_nul_control_signed_and_oversized_schedules() {
        assert_eq!(ScheduleMode::from_setting_value("sunset\0"), None);
        assert_eq!(ScheduleMode::from_setting_value("20:00-06:30\n"), None);
        assert_eq!(ScheduleMode::from_setting_value("+20:00-06:30"), None);
        let huge = "a".repeat(MAX_SCHEDULE_SETTING_BYTES + 1);
        assert_eq!(ScheduleMode::from_setting_value(&huge), None);
        assert_eq!(ScheduleMode::from_setting_value(""), None);
        assert_eq!(ScheduleMode::from_setting_value("   "), None);
        assert_eq!(ScheduleMode::from_setting_value("20:00 - 06:30"), None);
    }

    #[test]
    fn baremetal_night_light_toctou_load_and_readonly_save_fail_closed() {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            load_schedule_from_file(std::path::Path::new("/tmp/bad\0nl.conf")),
            ScheduleMode::Off
        );
        let dir = std::env::temp_dir().join(format!("wcos-nl-ro-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("night_light.conf");
        save_schedule_atomic(&f, ScheduleMode::SunsetToSunrise).unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        assert_eq!(load_schedule_from_file(&f), ScheduleMode::SunsetToSunrise);
        let err = save_schedule_atomic(&dir.join("out.conf"), ScheduleMode::Off).unwrap_err();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(err.contains("this session only"));
        assert!(!err.contains("wcos-nl-ro"));

        let link = dir.join("link.conf");
        let _ = std::os::unix::fs::symlink(&f, &link);
        assert_eq!(load_schedule_from_file(&link), ScheduleMode::Off);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
