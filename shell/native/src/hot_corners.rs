// SPDX-License-Identifier: MPL-2.0
//! Phase 7 Tier 2 (P7-16): Hot corners and libinput trackpad gestures.
//!
//! Each screen corner can be assigned an action (`WindowOverview`, `ShowDesktop`,
//! `LockScreen`, `ToggleStart`), all `Off` by default. Three-finger swipes map to
//! overview and virtual-desktop switching through libinput gesture events.
//! Pure Rust, no GTK, no network, safe Rust only.

use crate::geometry::WorkArea;

/// Default corner dwell delay in milliseconds to prevent accidental edge triggers.
pub const DEFAULT_CORNER_DWELL_MS: u16 = 120;
pub const MAX_CORNER_DWELL_MS: u16 = 1000;
/// Default corner hot-zone size in logical pixels.
pub const DEFAULT_CORNER_MARGIN_PX: i32 = 4;
pub const MAX_CORNER_MARGIN_PX: i32 = 24;
/// Default libinput swipe distance threshold in logical pixels.
pub const DEFAULT_SWIPE_THRESHOLD_PX: i32 = 48;
pub const MIN_SWIPE_THRESHOLD_PX: i32 = 16;
pub const MAX_SWIPE_THRESHOLD_PX: i32 = 256;
/// Maximum accepted byte length for a corner action name.
pub const MAX_CORNER_ACTION_LEN: usize = 32;

/// The four corners of a monitor work area.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Corner {
    TopLeft,
    TopRight,
    BottomLeft,
    BottomRight,
}

/// Action triggered when the pointer dwells in a hot corner. Defaults to `Off`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CornerAction {
    #[default]
    Off,
    WindowOverview,
    ShowDesktop,
    LockScreen,
    ToggleStart,
}

impl CornerAction {
    pub fn parse(s: &str) -> Option<Self> {
        if s.len() > MAX_CORNER_ACTION_LEN || s.contains('\0') || s.chars().any(|c| c.is_control())
        {
            return None;
        }
        match s.trim().to_ascii_lowercase().as_str() {
            "off" | "none" | "" => Some(Self::Off),
            "overview" | "window_overview" => Some(Self::WindowOverview),
            "show_desktop" | "desktop" => Some(Self::ShowDesktop),
            "lock" | "lock_screen" => Some(Self::LockScreen),
            "start" | "toggle_start" => Some(Self::ToggleStart),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::WindowOverview => "overview",
            Self::ShowDesktop => "show_desktop",
            Self::LockScreen => "lock",
            Self::ToggleStart => "start",
        }
    }
}

/// Per-corner configuration. All four corners are `Off` by default.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HotCornerConfig {
    pub top_left: CornerAction,
    pub top_right: CornerAction,
    pub bottom_left: CornerAction,
    pub bottom_right: CornerAction,
    pub dwell_ms: u16,
    pub trigger_margin_px: i32,
}

impl Default for HotCornerConfig {
    fn default() -> Self {
        Self {
            top_left: CornerAction::Off,
            top_right: CornerAction::Off,
            bottom_left: CornerAction::Off,
            bottom_right: CornerAction::Off,
            dwell_ms: DEFAULT_CORNER_DWELL_MS,
            trigger_margin_px: DEFAULT_CORNER_MARGIN_PX,
        }
    }
}

impl HotCornerConfig {
    pub fn action_for(&self, corner: Corner) -> CornerAction {
        match corner {
            Corner::TopLeft => self.top_left,
            Corner::TopRight => self.top_right,
            Corner::BottomLeft => self.bottom_left,
            Corner::BottomRight => self.bottom_right,
        }
    }

    pub fn set_action(&mut self, corner: Corner, action: CornerAction) {
        match corner {
            Corner::TopLeft => self.top_left = action,
            Corner::TopRight => self.top_right = action,
            Corner::BottomLeft => self.bottom_left = action,
            Corner::BottomRight => self.bottom_right = action,
        }
    }

    pub fn clamped_margin(&self) -> i32 {
        self.trigger_margin_px.clamp(1, MAX_CORNER_MARGIN_PX)
    }

    pub fn clamped_dwell_ms(&self) -> u16 {
        self.dwell_ms.min(MAX_CORNER_DWELL_MS)
    }
}

/// Hit-test `(px, py)` against the four corners of `area`.
pub fn detect_corner(area: WorkArea, px: i32, py: i32, margin_px: i32) -> Option<Corner> {
    if area.width <= 0 || area.height <= 0 {
        return None;
    }
    if area.x.checked_add(area.width).is_none() || area.y.checked_add(area.height).is_none() {
        return None;
    }
    let m = margin_px.clamp(1, MAX_CORNER_MARGIN_PX);
    let right_edge = area.x.saturating_add(area.width);
    let bottom_edge = area.y.saturating_add(area.height);
    let left = px >= area.x && px < area.x.saturating_add(m);
    let right = px >= right_edge.saturating_sub(m) && px <= right_edge;
    let top = py >= area.y && py < area.y.saturating_add(m);
    let bottom = py >= bottom_edge.saturating_sub(m) && py <= bottom_edge;

    match (left, right, top, bottom) {
        (true, _, true, _) => Some(Corner::TopLeft),
        (_, true, true, _) => Some(Corner::TopRight),
        (true, _, _, true) => Some(Corner::BottomLeft),
        (_, true, _, true) => Some(Corner::BottomRight),
        _ => None,
    }
}

/// Stateful hot-corner dwell and re-arm tracker (prevents repeated firing while parked).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HotCornerTracker {
    active_corner: Option<Corner>,
    entered_at_ms: u64,
    fired: bool,
}

impl HotCornerTracker {
    pub fn update(
        &mut self,
        cfg: &HotCornerConfig,
        area: WorkArea,
        px: i32,
        py: i32,
        now_ms: u64,
    ) -> Option<CornerAction> {
        let hit = detect_corner(area, px, py, cfg.clamped_margin());
        match hit {
            None => {
                self.active_corner = None;
                self.fired = false;
                None
            }
            Some(corner) => {
                if self.active_corner != Some(corner) {
                    self.active_corner = Some(corner);
                    self.entered_at_ms = now_ms;
                    self.fired = false;
                } else if now_ms < self.entered_at_ms {
                    self.entered_at_ms = now_ms;
                }
                let action = cfg.action_for(corner);
                if action == CornerAction::Off || self.fired {
                    return None;
                }
                if now_ms.saturating_sub(self.entered_at_ms) >= u64::from(cfg.clamped_dwell_ms()) {
                    self.fired = true;
                    Some(action)
                } else {
                    None
                }
            }
        }
    }
}

/// Cardinal swipe direction from a libinput touchpad gesture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwipeDirection {
    Up,
    Down,
    Left,
    Right,
}

/// Shell action triggered by a multi-finger trackpad swipe.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum GestureAction {
    #[default]
    None,
    OpenOverview,
    CloseOverview,
    NextDesktop,
    PrevDesktop,
}

/// Libinput three-finger trackpad gesture mapping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LibinputGestureConfig {
    pub enabled: bool,
    pub three_finger_up: GestureAction,
    pub three_finger_down: GestureAction,
    pub three_finger_left: GestureAction,
    pub three_finger_right: GestureAction,
    pub natural_swipe: bool,
    pub threshold_px: i32,
}

impl Default for LibinputGestureConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            three_finger_up: GestureAction::OpenOverview,
            three_finger_down: GestureAction::CloseOverview,
            three_finger_left: GestureAction::NextDesktop,
            three_finger_right: GestureAction::PrevDesktop,
            natural_swipe: true,
            threshold_px: DEFAULT_SWIPE_THRESHOLD_PX,
        }
    }
}

/// Evaluate a completed libinput swipe gesture `(fingers, dx, dy)` against `cfg`.
pub fn evaluate_swipe(fingers: u8, dx: i32, dy: i32, cfg: &LibinputGestureConfig) -> GestureAction {
    if !cfg.enabled || (fingers != 3 && fingers != 4) {
        return GestureAction::None;
    }
    let thresh = cfg
        .threshold_px
        .clamp(MIN_SWIPE_THRESHOLD_PX, MAX_SWIPE_THRESHOLD_PX);
    let abs_dx = dx.saturating_abs();
    let abs_dy = dy.saturating_abs();
    if abs_dx < thresh && abs_dy < thresh {
        return GestureAction::None;
    }
    let dir = if abs_dx >= abs_dy {
        let eff_dx = if cfg.natural_swipe {
            dx
        } else {
            dx.saturating_neg()
        };
        if eff_dx < 0 {
            SwipeDirection::Left
        } else {
            SwipeDirection::Right
        }
    } else if dy < 0 {
        SwipeDirection::Up
    } else {
        SwipeDirection::Down
    };
    match dir {
        SwipeDirection::Up => cfg.three_finger_up,
        SwipeDirection::Down => cfg.three_finger_down,
        SwipeDirection::Left => cfg.three_finger_left,
        SwipeDirection::Right => cfg.three_finger_right,
    }
}

/// TOCTOU-safe read of a persisted hot-corner action
/// (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY` + `fmeta` regular-file and size checks).
/// Falls back cleanly to `CornerAction::Off` on missing, symlinked, or corrupt files.
#[allow(dead_code)]
pub fn load_corner_action_from_file(path: &std::path::Path) -> CornerAction {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Component;

    let Some(raw) = path.to_str() else {
        return CornerAction::Off;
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
        return CornerAction::Off;
    }
    for anc in path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc == std::path::Path::new("/") {
            break;
        }
        if let Ok(m) = std::fs::symlink_metadata(anc) {
            if m.file_type().is_symlink() || !m.is_dir() {
                return CornerAction::Off;
            }
        }
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return CornerAction::Off;
    };
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.len() as usize > MAX_CORNER_ACTION_LEN
    {
        return CornerAction::Off;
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
        return CornerAction::Off;
    };
    use std::os::unix::fs::PermissionsExt;
    let Ok(fmeta) = file.metadata() else {
        return CornerAction::Off;
    };
    if !fmeta.is_file()
        || fmeta.len() as usize > MAX_CORNER_ACTION_LEN
        || (fmeta.permissions().mode() & 0o444) == 0
    {
        return CornerAction::Off;
    }
    let mut buf = Vec::new();
    if file
        .take((MAX_CORNER_ACTION_LEN + 1) as u64)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() > MAX_CORNER_ACTION_LEN
    {
        return CornerAction::Off;
    }
    let Ok(text) = String::from_utf8(buf) else {
        return CornerAction::Off;
    };
    CornerAction::parse(&text).unwrap_or(CornerAction::Off)
}

/// TOCTOU-safe atomic save of a hot-corner action; fails closed on read-only Live USB dirs
/// with zero partial `.tmp` files and clean offline copy (no raw user paths).
#[allow(dead_code)]
pub fn save_corner_action_atomic(
    path: &std::path::Path,
    action: CornerAction,
) -> Result<(), &'static str> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Component;

    let Some(raw) = path.to_str() else {
        return Err("Hot corners settings path is invalid.");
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
        return Err("Hot corners settings path is invalid.");
    }
    let Some(parent) = path.parent() else {
        return Err("Hot corners settings folder is unavailable.");
    };
    for anc in path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc == std::path::Path::new("/") {
            break;
        }
        if let Ok(m) = std::fs::symlink_metadata(anc) {
            if m.file_type().is_symlink() || !m.is_dir() {
                return Err("Hot corners settings folder is not a safe local directory.");
            }
        }
    }
    if let Ok(pm) = std::fs::symlink_metadata(parent) {
        if (pm.permissions().mode() & 0o222) == 0 {
            return Err(
                "Storage is read-only. Hot corner changes stay active for this session only.",
            );
        }
    }
    if let Ok(m) = std::fs::symlink_metadata(path) {
        if m.file_type().is_symlink() || !m.is_file() {
            return Err("Hot corners settings file is not a regular local file.");
        }
    }
    const O_NOFOLLOW: i32 = 0x20000;
    const O_CLOEXEC: i32 = 0x80000;
    const O_NOCTTY: i32 = 0x100;
    let tmp = parent.join(format!(".wcos-hotcorners.tmp.{}", std::process::id()));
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
                "Storage is read-only. Hot corner changes stay active for this session only.",
            );
        }
        Err(_) => {
            return Err(
                "Could not save hot corner settings. Changes stay active for this session only.",
            );
        }
    };
    if f.write_all(action.name().as_bytes()).is_err() || f.sync_all().is_err() {
        drop(f);
        let _ = std::fs::remove_file(&tmp);
        return Err(
            "Could not save hot corner settings. Changes stay active for this session only.",
        );
    }
    drop(f);
    if std::fs::rename(&tmp, path).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err(
            "Could not save hot corner settings. Changes stay active for this session only.",
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::geometry::{work_area, Edge};

    #[test]
    fn hot_corners_default_all_off_and_require_dwell_and_rearm() {
        let area = work_area(1920, 1080, Edge::Bottom);
        let mut cfg = HotCornerConfig::default();
        assert_eq!(cfg.top_left, CornerAction::Off);
        assert_eq!(cfg.top_right, CornerAction::Off);
        assert_eq!(cfg.bottom_left, CornerAction::Off);
        assert_eq!(cfg.bottom_right, CornerAction::Off);

        let mut tracker = HotCornerTracker::default();
        // Off corner never fires.
        assert_eq!(tracker.update(&cfg, area, 0, 0, 0), None);
        assert_eq!(tracker.update(&cfg, area, 0, 0, 500), None);

        // Enable top-left overview: requires dwell_ms and fires once until pointer leaves.
        cfg.set_action(Corner::TopLeft, CornerAction::WindowOverview);
        assert_eq!(tracker.update(&cfg, area, 100, 100, 600), None);
        assert_eq!(tracker.update(&cfg, area, 1, 1, 700), None);
        assert_eq!(tracker.update(&cfg, area, 1, 1, 780), None);
        assert_eq!(
            tracker.update(&cfg, area, 1, 1, 820),
            Some(CornerAction::WindowOverview)
        );
        // Parked in corner does not re-fire.
        assert_eq!(tracker.update(&cfg, area, 1, 1, 1200), None);
        // Leaving re-arms.
        assert_eq!(tracker.update(&cfg, area, 200, 200, 1300), None);
        assert_eq!(tracker.update(&cfg, area, 1, 1, 1400), None);
        assert_eq!(
            tracker.update(&cfg, area, 1, 1, 1525),
            Some(CornerAction::WindowOverview)
        );
    }

    #[test]
    fn three_finger_libinput_swipes_map_to_overview_and_desktops() {
        let mut cfg = LibinputGestureConfig::default();
        assert_eq!(evaluate_swipe(3, 0, -80, &cfg), GestureAction::OpenOverview);
        assert_eq!(evaluate_swipe(3, 0, 80, &cfg), GestureAction::CloseOverview);
        assert_eq!(evaluate_swipe(3, -80, 10, &cfg), GestureAction::NextDesktop);
        assert_eq!(evaluate_swipe(3, 80, 10, &cfg), GestureAction::PrevDesktop);
        // Below threshold or wrong finger count -> None.
        assert_eq!(evaluate_swipe(3, 10, -10, &cfg), GestureAction::None);
        assert_eq!(evaluate_swipe(2, 0, -100, &cfg), GestureAction::None);
        // Disabled -> None.
        cfg.enabled = false;
        assert_eq!(evaluate_swipe(3, 0, -100, &cfg), GestureAction::None);
    }

    #[test]
    fn rejects_nul_action_and_handles_i32_min_swipe() {
        assert_eq!(CornerAction::parse("lock\0"), None);
        assert_eq!(CornerAction::parse("start\n"), None);
        let huge = "a".repeat(MAX_CORNER_ACTION_LEN + 1);
        assert_eq!(CornerAction::parse(&huge), None);
        let cfg = LibinputGestureConfig {
            natural_swipe: false,
            ..Default::default()
        };
        assert_eq!(
            evaluate_swipe(3, i32::MIN, 0, &cfg),
            GestureAction::PrevDesktop
        );
        let overflow_area = WorkArea {
            x: i32::MAX,
            y: 0,
            width: 100,
            height: 100,
        };
        assert_eq!(detect_corner(overflow_area, i32::MAX, 0, 4), None);
    }

    #[test]
    fn baremetal_hot_corners_unsettled_geometry_and_readonly_state_fail_closed() {
        use std::os::unix::fs::PermissionsExt;
        assert!(detect_corner(
            WorkArea {
                x: 0,
                y: 0,
                width: 0,
                height: 720
            },
            0,
            0,
            4
        )
        .is_none());
        assert!(detect_corner(
            WorkArea {
                x: 0,
                y: 0,
                width: -50,
                height: 720
            },
            0,
            0,
            4
        )
        .is_none());

        let dir = std::env::temp_dir().join(format!("wcos-hc-ro-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("corner.conf");
        save_corner_action_atomic(&f, CornerAction::WindowOverview).unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        assert_eq!(
            load_corner_action_from_file(&f),
            CornerAction::WindowOverview
        );
        let err =
            save_corner_action_atomic(&dir.join("out.conf"), CornerAction::LockScreen).unwrap_err();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(err.contains("this session only"));
        assert!(!err.contains("wcos-hc-ro"));

        let link = dir.join("link.conf");
        let _ = std::os::unix::fs::symlink(&f, &link);
        assert_eq!(load_corner_action_from_file(&link), CornerAction::Off);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
