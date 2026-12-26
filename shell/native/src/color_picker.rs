// SPDX-License-Identifier: MPL-2.0
//! Phase 7 Tier 2 (P7-17): Screen color picker — magnifier loupe state, hex/RGB/HSL
//! formatting, bounded local color history, and shell-free pixel capture argv.
//!
//! Pure Rust, no GTK, no network, safe Rust only.

use std::path::{Component, Path, PathBuf};

/// Maximum picked colors kept in local history.
pub const MAX_COLOR_HISTORY: usize = 24;
/// Default odd pixel grid dimension for the magnifier loupe (9x9 pixels).
pub const LOUPE_GRID_SIZE: usize = 9;
/// Maximum accepted byte length for color format / hex strings.
pub const MAX_COLOR_INPUT_LEN: usize = 32;
/// Maximum accepted pixel coordinate for single-pixel capture.
pub const MAX_CAPTURE_COORD: i32 = 32_768;
/// Maximum accepted byte length for a pixel-capture output path.
pub const MAX_CAPTURE_PATH_BYTES: usize = 4096;

/// Output format copied to the clipboard when a color is picked.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ColorFormat {
    #[default]
    Hex,
    HexLower,
    Rgb,
    Hsl,
}

impl ColorFormat {
    pub fn parse(s: &str) -> Option<Self> {
        if s.len() > MAX_COLOR_INPUT_LEN || s.contains('\0') || s.chars().any(|c| c.is_control()) {
            return None;
        }
        match s.trim().to_ascii_lowercase().as_str() {
            "hex" | "hex_upper" => Some(Self::Hex),
            "hex_lower" => Some(Self::HexLower),
            "rgb" => Some(Self::Rgb),
            "hsl" => Some(Self::Hsl),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Hex => "hex",
            Self::HexLower => "hex_lower",
            Self::Rgb => "rgb",
            Self::Hsl => "hsl",
        }
    }
}

/// An sRGB 8-bit color sampled from the screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RgbColor {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl RgbColor {
    pub const fn new(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }

    /// Parse `#RRGGBB` or `RRGGBB`.
    pub fn parse_hex(s: &str) -> Option<Self> {
        if s.len() > MAX_COLOR_INPUT_LEN || s.contains('\0') || s.chars().any(|c| c.is_control()) {
            return None;
        }
        let trimmed = s.trim().strip_prefix('#').unwrap_or(s.trim());
        if trimmed.len() != 6 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let r = u8::from_str_radix(&trimmed[0..2], 16).ok()?;
        let g = u8::from_str_radix(&trimmed[2..4], 16).ok()?;
        let b = u8::from_str_radix(&trimmed[4..6], 16).ok()?;
        Some(Self { r, g, b })
    }

    /// Convert sRGB to integer `(hue_deg 0..=359, sat_pct 0..=100, light_pct 0..=100)`.
    pub fn to_hsl(self) -> (u16, u8, u8) {
        let r = f64::from(self.r) / 255.0;
        let g = f64::from(self.g) / 255.0;
        let b = f64::from(self.b) / 255.0;
        let max = r.max(g).max(b);
        let min = r.min(g).min(b);
        let delta = max - min;
        let l = (max + min) / 2.0;

        let s = if delta < 1e-9 {
            0.0
        } else {
            delta / (1.0 - (2.0 * l - 1.0).abs())
        };

        let mut h = if delta < 1e-9 {
            0.0
        } else if (max - r).abs() < 1e-9 {
            60.0 * (((g - b) / delta).rem_euclid(6.0))
        } else if (max - g).abs() < 1e-9 {
            60.0 * (((b - r) / delta) + 2.0)
        } else {
            60.0 * (((r - g) / delta) + 4.0)
        };
        if h < 0.0 {
            h += 360.0;
        }
        let h_int = crate::geometry::round_f64_to_u16(h) % 360;
        let s_int = u8::try_from(crate::geometry::round_f64_to_u16(
            (s * 100.0).clamp(0.0, 100.0),
        ))
        .unwrap_or(100);
        let l_int = u8::try_from(crate::geometry::round_f64_to_u16(
            (l * 100.0).clamp(0.0, 100.0),
        ))
        .unwrap_or(100);
        (h_int, s_int, l_int)
    }

    /// Approximate luma in basis points (`0..=10_000`) for choosing loupe crosshair contrast.
    pub fn luma_bp(self) -> u16 {
        let num =
            2126u32 * u32::from(self.r) + 7152u32 * u32::from(self.g) + 722u32 * u32::from(self.b);
        u16::try_from(num / 255).unwrap_or(u16::MAX)
    }

    pub fn format(self, fmt: ColorFormat) -> String {
        match fmt {
            ColorFormat::Hex => format!("#{:02X}{:02X}{:02X}", self.r, self.g, self.b),
            ColorFormat::HexLower => format!("#{:02x}{:02x}{:02x}", self.r, self.g, self.b),
            ColorFormat::Rgb => format!("rgb({}, {}, {})", self.r, self.g, self.b),
            ColorFormat::Hsl => {
                let (h, s, l) = self.to_hsl();
                format!("hsl({h}, {s}%, {l}%)")
            }
        }
    }
}

/// Live magnifier loupe sample under the cursor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoupeSample {
    pub center_x: i32,
    pub center_y: i32,
    pub grid_size: usize,
    pub center_color: RgbColor,
}

/// Interactive state for the screen color picker overlay and local history.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ColorPickerState {
    pub open: bool,
    pub format: ColorFormat,
    pub hovered: Option<LoupeSample>,
    pub history: Vec<RgbColor>,
}

impl ColorPickerState {
    pub fn open(&mut self) {
        self.open = true;
    }

    pub fn close(&mut self) {
        self.open = false;
        self.hovered = None;
    }

    pub fn set_format(&mut self, fmt: ColorFormat) {
        self.format = fmt;
    }

    pub fn update_hover(&mut self, x: i32, y: i32, color: RgbColor) {
        self.hovered = Some(LoupeSample {
            center_x: x.clamp(0, MAX_CAPTURE_COORD),
            center_y: y.clamp(0, MAX_CAPTURE_COORD),
            grid_size: LOUPE_GRID_SIZE,
            center_color: color,
        });
    }

    /// Click to pick the currently hovered pixel: saves to bounded local history,
    /// returns the formatted color string for clipboard copy, and closes the loupe.
    pub fn pick_current(&mut self) -> Option<String> {
        if !self.open {
            return None;
        }
        let color = self.hovered?.center_color;
        self.record_history(color);
        let text = color.format(self.format);
        self.close();
        Some(text)
    }

    pub fn record_history(&mut self, color: RgbColor) {
        self.history.retain(|&c| c != color);
        self.history.insert(0, color);
        if self.history.len() > MAX_COLOR_HISTORY {
            self.history.truncate(MAX_COLOR_HISTORY);
        }
    }

    pub fn clear_history(&mut self) {
        self.history.clear();
    }
}

/// Build a shell-free `grim` argv to sample a single pixel at `(x, y)` into `output_path`.
fn is_forbidden_capture_path(s: &str) -> bool {
    let vfs = format!("/{}", s.trim_start_matches('/'));
    matches!(vfs.as_str(), "/dev" | "/proc" | "/sys")
        || vfs.starts_with("/dev/")
        || vfs.starts_with("/proc/")
        || vfs.starts_with("/sys/")
}

fn has_symlink_ancestor(path: &Path) -> bool {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp);
        if let Ok(meta) = std::fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return true;
            }
        }
    }
    false
}

pub fn pixel_capture_argv(x: i32, y: i32, output_path: &Path) -> Result<Vec<String>, String> {
    if x < 0 || y < 0 || x > MAX_CAPTURE_COORD || y > MAX_CAPTURE_COORD {
        return Err("pixel coordinates out of bounds".into());
    }
    if !output_path.is_absolute() {
        return Err("capture output path must be absolute".into());
    }
    if output_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err("capture output path must not contain traversal".into());
    }
    let s = output_path
        .to_str()
        .ok_or_else(|| "capture output path must be valid UTF-8".to_string())?;
    if s.trim().is_empty() || s.len() > MAX_CAPTURE_PATH_BYTES {
        return Err("capture output path is empty or exceeds length cap".into());
    }
    if s.contains("..") || s.contains('\0') || s.chars().any(|c| c.is_control()) {
        return Err("capture output path must not contain traversal, NUL, or control chars".into());
    }
    if is_forbidden_capture_path(s) {
        return Err("capture output path must not target /dev, /proc, or /sys".into());
    }
    if let Ok(meta) = std::fs::symlink_metadata(output_path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err("capture output path must not be a symlink or non-regular file".into());
        }
    }
    if has_symlink_ancestor(output_path) {
        return Err("capture output path must not traverse a symlinked ancestor".into());
    }
    Ok(vec![
        "grim".into(),
        "-g".into(),
        format!("{x},{y} 1x1"),
        "-t".into(),
        "ppm".into(),
        s.into(),
    ])
}

/// Reject unsettled monitor dimensions (`<= 0` or `> MAX_CAPTURE_COORD`) and out-of-bounds
/// capture coordinates before invoking single-pixel capture.
#[allow(dead_code)]
pub fn sanitize_capture_point(
    x: i32,
    y: i32,
    monitor_w: i32,
    monitor_h: i32,
) -> Option<(i32, i32)> {
    if monitor_w <= 0
        || monitor_h <= 0
        || monitor_w > MAX_CAPTURE_COORD
        || monitor_h > MAX_CAPTURE_COORD
        || x < 0
        || y < 0
        || x >= monitor_w
        || y >= monitor_h
    {
        None
    } else {
        Some((x, y))
    }
}

/// TOCTOU-safe read of local color-picker history (`#RRGGBB` lines).
/// Falls back cleanly to an empty history on missing, symlinked, oversized, or corrupt files.
#[allow(dead_code)]
pub fn load_color_history_from_file(path: &Path) -> Vec<RgbColor> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    const MAX_HISTORY_BYTES: u64 = 4096;
    let Some(raw) = path.to_str() else {
        return Vec::new();
    };
    if !path.is_absolute()
        || raw.len() > MAX_CAPTURE_PATH_BYTES
        || raw.contains('\0')
        || raw.chars().any(|c| c.is_control())
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || raw.replace('\\', "/").split('/').any(|seg| seg == "..")
        || is_forbidden_capture_path(raw)
    {
        return Vec::new();
    }
    for anc in path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc == Path::new("/") {
            break;
        }
        if let Ok(m) = std::fs::symlink_metadata(anc) {
            if m.file_type().is_symlink() || !m.is_dir() {
                return Vec::new();
            }
        }
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return Vec::new();
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_HISTORY_BYTES {
        return Vec::new();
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
        return Vec::new();
    };
    use std::os::unix::fs::PermissionsExt;
    let Ok(fmeta) = file.metadata() else {
        return Vec::new();
    };
    if !fmeta.is_file()
        || fmeta.len() > MAX_HISTORY_BYTES
        || (fmeta.permissions().mode() & 0o444) == 0
    {
        return Vec::new();
    }
    let mut buf = Vec::new();
    if file
        .take(MAX_HISTORY_BYTES + 1)
        .read_to_end(&mut buf)
        .is_err()
        || (buf.len() as u64) > MAX_HISTORY_BYTES
    {
        return Vec::new();
    }
    let Ok(text) = String::from_utf8(buf) else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|ln| RgbColor::parse_hex(ln.trim()))
        .take(MAX_COLOR_HISTORY)
        .collect()
}

/// TOCTOU-safe atomic save of color-picker history; fails closed on read-only Live USB dirs
/// with zero partial `.tmp` files and clean offline copy (no raw user paths).
#[allow(dead_code)]
pub fn save_color_history_atomic(path: &Path, colors: &[RgbColor]) -> Result<(), &'static str> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let Some(raw) = path.to_str() else {
        return Err("Color history path is invalid.");
    };
    use std::os::unix::fs::PermissionsExt;
    if !path.is_absolute()
        || raw.len() > MAX_CAPTURE_PATH_BYTES
        || raw.contains('\0')
        || raw.chars().any(|c| c.is_control())
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || raw.replace('\\', "/").split('/').any(|seg| seg == "..")
        || is_forbidden_capture_path(raw)
    {
        return Err("Color history path is invalid.");
    }
    let Some(parent) = path.parent() else {
        return Err("Color history folder is unavailable.");
    };
    for anc in path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc == Path::new("/") {
            break;
        }
        if let Ok(m) = std::fs::symlink_metadata(anc) {
            if m.file_type().is_symlink() || !m.is_dir() {
                return Err("Color history folder is not a safe local directory.");
            }
        }
    }
    if let Ok(pm) = std::fs::symlink_metadata(parent) {
        if (pm.permissions().mode() & 0o222) == 0 {
            return Err("Storage is read-only. Picked colors stay active for this session only.");
        }
    }
    if let Ok(m) = std::fs::symlink_metadata(path) {
        if m.file_type().is_symlink() || !m.is_file() {
            return Err("Color history file is not a regular local file.");
        }
    }
    const O_NOFOLLOW: i32 = 0x20000;
    const O_CLOEXEC: i32 = 0x80000;
    const O_NOCTTY: i32 = 0x100;
    let tmp = parent.join(format!(".wcos-colors.tmp.{}", std::process::id()));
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
            return Err("Storage is read-only. Picked colors stay active for this session only.");
        }
        Err(_) => {
            return Err(
                "Could not save color history. Picked colors stay active for this session only.",
            );
        }
    };
    let payload: String = colors
        .iter()
        .take(MAX_COLOR_HISTORY)
        .map(|c| c.format(ColorFormat::Hex))
        .collect::<Vec<_>>()
        .join("\n");
    if f.write_all(payload.as_bytes()).is_err() || f.sync_all().is_err() {
        drop(f);
        let _ = std::fs::remove_file(&tmp);
        return Err(
            "Could not save color history. Picked colors stay active for this session only.",
        );
    }
    drop(f);
    if std::fs::rename(&tmp, path).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err(
            "Could not save color history. Picked colors stay active for this session only.",
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn color_formats_and_hex_round_trip() {
        let teal = RgbColor::new(0x18, 0xA9, 0x99);
        assert_eq!(teal.format(ColorFormat::Hex), "#18A999");
        assert_eq!(teal.format(ColorFormat::HexLower), "#18a999");
        assert_eq!(teal.format(ColorFormat::Rgb), "rgb(24, 169, 153)");
        assert_eq!(RgbColor::parse_hex("#18a999"), Some(teal));
        assert_eq!(RgbColor::parse_hex("nope"), None);

        let pure_red = RgbColor::new(255, 0, 0);
        assert_eq!(pure_red.format(ColorFormat::Hsl), "hsl(0, 100%, 50%)");
        assert!(RgbColor::new(255, 255, 255).luma_bp() > RgbColor::new(0, 0, 0).luma_bp());
    }

    #[test]
    fn picker_loupe_copies_formatted_color_and_bounds_history() {
        let mut picker = ColorPickerState::default();
        picker.open();
        picker.set_format(ColorFormat::Rgb);
        picker.update_hover(420, 310, RgbColor::new(10, 20, 30));
        assert_eq!(picker.pick_current().as_deref(), Some("rgb(10, 20, 30)"));
        assert!(!picker.open);
        assert_eq!(picker.history, vec![RgbColor::new(10, 20, 30)]);

        for i in 0..40u8 {
            picker.record_history(RgbColor::new(i, i, i));
        }
        assert_eq!(picker.history.len(), MAX_COLOR_HISTORY);
        assert_eq!(picker.history[0], RgbColor::new(39, 39, 39));
    }

    #[test]
    fn pixel_capture_argv_validates_coords_and_path() {
        assert!(pixel_capture_argv(-1, 0, Path::new("/tmp/p.ppm")).is_err());
        assert!(pixel_capture_argv(10, 20, Path::new("rel.ppm")).is_err());
        assert!(pixel_capture_argv(10, 20, Path::new("/tmp/../p.ppm")).is_err());
        let argv = pixel_capture_argv(10, 20, Path::new("/run/user/1000/pick.ppm")).unwrap();
        assert_eq!(
            argv,
            vec![
                "grim",
                "-g",
                "10,20 1x1",
                "-t",
                "ppm",
                "/run/user/1000/pick.ppm"
            ]
        );
    }

    #[test]
    fn rejects_nul_control_system_paths_and_huge_coords() {
        assert_eq!(ColorFormat::parse("hex\0"), None);
        assert_eq!(ColorFormat::parse("rgb\n"), None);
        assert_eq!(RgbColor::parse_hex("#18A999\0"), None);
        assert!(pixel_capture_argv(MAX_CAPTURE_COORD + 1, 0, Path::new("/tmp/p.ppm")).is_err());
        assert!(pixel_capture_argv(10, 20, Path::new("/dev/null")).is_err());
        assert!(pixel_capture_argv(10, 20, Path::new("/proc/self/mem")).is_err());
        assert!(pixel_capture_argv(10, 20, Path::new("/tmp/p\n.ppm")).is_err());
        assert!(pixel_capture_argv(10, 20, Path::new("/tmp")).is_err());
        let mut picker = ColorPickerState::default();
        picker.update_hover(-50, MAX_CAPTURE_COORD + 500, RgbColor::new(1, 2, 3));
        let hovered = picker.hovered.unwrap();
        assert_eq!(hovered.center_x, 0);
        assert_eq!(hovered.center_y, MAX_CAPTURE_COORD);
    }

    #[test]
    fn baremetal_color_picker_unsettled_geometry_and_readonly_history_fail_closed() {
        use std::os::unix::fs::PermissionsExt;
        assert!(sanitize_capture_point(0, 0, 0, 720).is_none());
        assert!(sanitize_capture_point(0, 0, 1280, -1).is_none());
        assert!(sanitize_capture_point(1280, 0, 1280, 720).is_none());
        assert_eq!(sanitize_capture_point(10, 20, 1280, 720), Some((10, 20)));

        let dir = std::env::temp_dir().join(format!("wcos-cp-ro-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("colors.txt");
        let teal = RgbColor::new(0x14, 0xB8, 0xA6);
        save_color_history_atomic(&f, &[teal]).unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        assert_eq!(load_color_history_from_file(&f), vec![teal]);
        let err = save_color_history_atomic(&dir.join("out.txt"), &[teal]).unwrap_err();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(err.contains("this session only"));
        assert!(!err.contains("wcos-cp-ro"));

        let link = dir.join("link.txt");
        let _ = std::os::unix::fs::symlink(&f, &link);
        assert!(load_color_history_from_file(&link).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
