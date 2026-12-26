// SPDX-License-Identifier: MPL-2.0
//! Clean-room per-theme default wallpapers and fail-closed custom local wallpaper validation
//! (docs/design/DESKTOP_THEMES.md, M1_SPEC section 6).
//!
//! Three original theme wallpapers (Aurora, Glass Silk, Dusk Ridges) are rendered natively via
//! multi-layer CSS gradients with zero copied assets and zero network access. Users may also pick
//! a local PNG, JPEG, or WebP file; symlinks, non-regular files, oversized files, and unsupported
//! or corrupt formats are refused and fall back cleanly to the active theme's default wallpaper.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};

use crate::theme::Theme;

/// Maximum accepted custom wallpaper file size (16 MiB).
pub const MAX_WALLPAPER_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum accepted length of a wallpaper path in settings or UI input.
pub const MAX_PATH_LEN: usize = 1024;

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum WallpaperChoice {
    #[default]
    ThemeDefault,
    Custom(PathBuf),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageFormat {
    Png,
    Jpeg,
    Webp,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WallpaperError {
    EmptyOrTooLong,
    RelativePath,
    InvalidChars,
    ParentTraversal,
    NotFound,
    Symlink,
    NotRegularFile,
    TooLarge { bytes: u64 },
    UnsupportedFormat,
    Unreadable(String),
}

impl fmt::Display for WallpaperError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyOrTooLong => write!(f, "Enter a local image file path."),
            Self::RelativePath => write!(
                f,
                "Wallpaper path must be an absolute path starting with /."
            ),
            Self::InvalidChars => {
                write!(f, "Wallpaper path contains unsupported control characters.")
            }
            Self::ParentTraversal => write!(f, "Wallpaper path may not contain '..' segments."),
            Self::NotFound => write!(f, "Wallpaper file was not found."),
            Self::Symlink => write!(f, "Symbolic links are not allowed for custom wallpapers."),
            Self::NotRegularFile => write!(f, "Wallpaper path must point to a regular image file."),
            Self::TooLarge { bytes } => write!(
                f,
                "Wallpaper file is too large ({} MB; maximum is {} MB).",
                bytes / (1024 * 1024),
                MAX_WALLPAPER_BYTES / (1024 * 1024)
            ),
            Self::UnsupportedFormat => {
                write!(
                    f,
                    "Unsupported or corrupt image (use a valid PNG, JPEG, or WebP file)."
                )
            }
            Self::Unreadable(e) => write!(f, "Could not read wallpaper file: {e}"),
        }
    }
}

/// Original clean-room CSS background composition for each theme's default wallpaper.
pub fn theme_wallpaper_css(theme: Theme) -> &'static str {
    match theme {
        // Aurora (dark): teal and warm amber light ribbons over midnight navy.
        Theme::Aurora => concat!(
            "radial-gradient(ellipse at 18% 22%, rgba(45, 212, 191, 0.42) 0%, rgba(45, 212, 191, 0.0) 56%), ",
            "radial-gradient(ellipse at 82% 28%, rgba(245, 158, 11, 0.28) 0%, rgba(245, 158, 11, 0.0) 52%), ",
            "radial-gradient(ellipse at 52% 78%, rgba(20, 184, 166, 0.24) 0%, rgba(11, 26, 54, 0.0) 60%), ",
            "linear-gradient(155deg, #061024 0%, #0b1a36 48%, #102549 100%)"
        ),
        // Glass Silk (light): coral, lilac, and cyan glass folds over pearl white.
        Theme::GlassSilk => concat!(
            "radial-gradient(ellipse at 20% 24%, rgba(224, 107, 121, 0.28) 0%, rgba(224, 107, 121, 0.0) 54%), ",
            "radial-gradient(ellipse at 78% 26%, rgba(167, 139, 250, 0.28) 0%, rgba(167, 139, 250, 0.0) 54%), ",
            "radial-gradient(ellipse at 54% 82%, rgba(56, 189, 248, 0.24) 0%, rgba(56, 189, 248, 0.0) 58%), ",
            "linear-gradient(145deg, #fbf9fb 0%, #f4eff7 52%, #eef4f8 100%)"
        ),
        // Dusk Ridges (dark): layered navy ridges with a warm peach horizon glow.
        Theme::DuskRidges => concat!(
            "radial-gradient(ellipse at 50% 88%, rgba(255, 181, 156, 0.42) 0%, rgba(255, 181, 156, 0.0) 54%), ",
            "linear-gradient(168deg, rgba(16, 28, 56, 0.0) 52%, rgba(20, 36, 72, 0.82) 52.5%, rgba(14, 26, 54, 0.94) 100%), ",
            "linear-gradient(194deg, rgba(16, 28, 56, 0.0) 60%, rgba(29, 49, 88, 0.78) 60.5%, rgba(18, 32, 64, 0.95) 100%), ",
            "linear-gradient(180deg, #101c38 0%, #1d3158 56%, #344a75 100%)"
        ),
    }
}

pub fn theme_wallpaper_label(theme: Theme) -> &'static str {
    match theme {
        Theme::Aurora => "Theme default (Aurora)",
        Theme::GlassSilk => "Theme default (Glass Silk)",
        Theme::DuskRidges => "Theme default (Dusk Ridges)",
    }
}

fn extension_format(path: &Path) -> Option<ImageFormat> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    match ext.as_str() {
        "png" => Some(ImageFormat::Png),
        "jpg" | "jpeg" => Some(ImageFormat::Jpeg),
        "webp" => Some(ImageFormat::Webp),
        _ => None,
    }
}

fn magic_format(header: &[u8]) -> Option<ImageFormat> {
    if header.len() >= 8 && header[..8] == [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A] {
        return Some(ImageFormat::Png);
    }
    if header.len() >= 3 && header[..3] == [0xFF, 0xD8, 0xFF] {
        return Some(ImageFormat::Jpeg);
    }
    if header.len() >= 12 && &header[..4] == b"RIFF" && &header[8..12] == b"WEBP" {
        return Some(ImageFormat::Webp);
    }
    None
}

/// Syntax-only validation for `shell.conf` parsing (before touching the filesystem).
fn parse_path_syntax(raw: &str) -> Result<PathBuf, WallpaperError> {
    if raw.len() > MAX_PATH_LEN {
        return Err(WallpaperError::EmptyOrTooLong);
    }
    if raw.bytes().any(|b| b < 0x20 || b == 0x7F) || raw.chars().any(|c| c.is_control()) {
        return Err(WallpaperError::InvalidChars);
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_PATH_LEN {
        return Err(WallpaperError::EmptyOrTooLong);
    }
    let path = PathBuf::from(trimmed);
    if !path.is_absolute() {
        return Err(WallpaperError::RelativePath);
    }
    if path.components().any(|c| matches!(c, Component::ParentDir))
        || trimmed.replace('\\', "/").split('/').any(|seg| seg == "..")
    {
        return Err(WallpaperError::ParentTraversal);
    }
    let vfs = format!("/{}", trimmed.trim_start_matches('/'));
    for sys_prefix in ["/dev/", "/proc/", "/sys/"] {
        if vfs.starts_with(sys_prefix) || vfs == sys_prefix[..sys_prefix.len() - 1] {
            return Err(WallpaperError::NotRegularFile);
        }
    }
    if extension_format(&path).is_none() {
        return Err(WallpaperError::UnsupportedFormat);
    }
    Ok(path)
}

/// Full fail-closed validation of a custom local wallpaper path:
/// absolute, no `..`, no symlinks (target or immediate parent), regular file,
/// non-empty and <= 16 MiB, supported extension matching actual magic bytes.
pub fn validate_custom_path(raw: &str) -> Result<(PathBuf, ImageFormat), WallpaperError> {
    let path = parse_path_syntax(raw)?;
    let expected = extension_format(&path).ok_or(WallpaperError::UnsupportedFormat)?;

    for anc in path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc == Path::new("/") {
            break;
        }
        match fs::symlink_metadata(anc) {
            Ok(meta) if meta.file_type().is_symlink() => return Err(WallpaperError::Symlink),
            Ok(meta) if !meta.file_type().is_dir() => return Err(WallpaperError::NotFound),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(WallpaperError::NotFound);
            }
            Err(e) => return Err(WallpaperError::Unreadable(e.to_string())),
        }
    }

    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(WallpaperError::NotFound),
        Err(e) => return Err(WallpaperError::Unreadable(e.to_string())),
    };
    if meta.file_type().is_symlink() {
        return Err(WallpaperError::Symlink);
    }
    if !meta.file_type().is_file() {
        return Err(WallpaperError::NotRegularFile);
    }
    let len = meta.len();
    if len == 0 {
        return Err(WallpaperError::UnsupportedFormat);
    }
    if len > MAX_WALLPAPER_BYTES {
        return Err(WallpaperError::TooLarge { bytes: len });
    }

    const O_NOFOLLOW: i32 = 0x20000;
    const O_NONBLOCK: i32 = 0x800;
    const O_CLOEXEC: i32 = 0x80000;
    const O_NOCTTY: i32 = 0x100;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)
        .open(&path)
        .map_err(|e| WallpaperError::Unreadable(e.to_string()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| WallpaperError::Unreadable(e.to_string()))?;
    use std::os::unix::fs::PermissionsExt;
    if !fmeta.file_type().is_file() {
        return Err(WallpaperError::NotRegularFile);
    }
    if (fmeta.permissions().mode() & 0o444) == 0 {
        return Err(WallpaperError::Unreadable(
            "wallpaper file is not readable".into(),
        ));
    }
    if fmeta.len() == 0 {
        return Err(WallpaperError::UnsupportedFormat);
    }
    if fmeta.len() > MAX_WALLPAPER_BYTES {
        return Err(WallpaperError::TooLarge { bytes: fmeta.len() });
    }
    let mut header = [0u8; 12];
    let n = file
        .read(&mut header)
        .map_err(|e| WallpaperError::Unreadable(e.to_string()))?;
    let detected = magic_format(&header[..n]).ok_or(WallpaperError::UnsupportedFormat)?;
    if detected != expected {
        return Err(WallpaperError::UnsupportedFormat);
    }
    Ok((path, detected))
}

impl WallpaperChoice {
    /// Parse a persisted `wallpaper` setting value; invalid syntax falls back to `None`.
    pub fn parse_setting(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("default") {
            return Some(Self::ThemeDefault);
        }
        parse_path_syntax(trimmed).ok().map(Self::Custom)
    }

    pub fn to_setting_value(&self) -> String {
        match self {
            Self::ThemeDefault => "default".to_string(),
            Self::Custom(p) => p.to_string_lossy().into_owned(),
        }
    }

    #[allow(dead_code)]
    pub fn summary(&self, theme: Theme) -> String {
        match self {
            Self::ThemeDefault => theme_wallpaper_label(theme).to_string(),
            Self::Custom(p) => {
                let name = p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("custom image");
                format!("Custom: {}", crate::text::clean(name, 64))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::Write;
    use std::os::unix::fs::symlink;

    fn temp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("wcos-wp-test-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn all_three_themes_have_distinct_clean_room_gradients() {
        let a = theme_wallpaper_css(Theme::Aurora);
        let g = theme_wallpaper_css(Theme::GlassSilk);
        let d = theme_wallpaper_css(Theme::DuskRidges);
        assert_ne!(a, g);
        assert_ne!(a, d);
        assert_ne!(g, d);
        for css in [a, g, d] {
            assert!(css.contains("gradient("));
        }
    }

    #[test]
    fn validates_png_jpeg_webp_and_rejects_corrupt_or_mismatched() {
        let dir = temp_dir("formats");

        let png = dir.join("ok.png");
        fs::write(&png, b"\x89PNG\r\n\x1a\n0000").unwrap();
        assert_eq!(
            validate_custom_path(png.to_str().unwrap()),
            Ok((png.clone(), ImageFormat::Png))
        );

        let jpg = dir.join("ok.jpg");
        fs::write(&jpg, b"\xFF\xD8\xFF\xE00000").unwrap();
        assert_eq!(
            validate_custom_path(jpg.to_str().unwrap()),
            Ok((jpg.clone(), ImageFormat::Jpeg))
        );

        let webp = dir.join("ok.webp");
        fs::write(&webp, b"RIFF\x00\x00\x00\x00WEBP").unwrap();
        assert_eq!(
            validate_custom_path(webp.to_str().unwrap()),
            Ok((webp.clone(), ImageFormat::Webp))
        );

        // Corrupt bytes in .png
        let corrupt = dir.join("corrupt.png");
        fs::write(&corrupt, b"not a real png").unwrap();
        assert_eq!(
            validate_custom_path(corrupt.to_str().unwrap()),
            Err(WallpaperError::UnsupportedFormat)
        );

        // Mismatched magic (.png extension with JPEG bytes)
        let mismatch = dir.join("wrong.png");
        fs::write(&mismatch, b"\xFF\xD8\xFF\xE0").unwrap();
        assert_eq!(
            validate_custom_path(mismatch.to_str().unwrap()),
            Err(WallpaperError::UnsupportedFormat)
        );

        // Unsupported extension (.svg)
        let svg = dir.join("vector.svg");
        fs::write(&svg, b"<svg/>").unwrap();
        assert_eq!(
            validate_custom_path(svg.to_str().unwrap()),
            Err(WallpaperError::UnsupportedFormat)
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_symlinks_directories_relative_traversal_missing_and_oversized() {
        let dir = temp_dir("safety");
        let real = dir.join("real.png");
        fs::write(&real, b"\x89PNG\r\n\x1a\n0000").unwrap();

        // Symlinked file
        let link = dir.join("link.png");
        symlink(&real, &link).unwrap();
        assert_eq!(
            validate_custom_path(link.to_str().unwrap()),
            Err(WallpaperError::Symlink)
        );

        // Symlinked parent dir
        let link_dir = dir.join("linked-dir");
        symlink(&dir, &link_dir).unwrap();
        assert_eq!(
            validate_custom_path(link_dir.join("real.png").to_str().unwrap()),
            Err(WallpaperError::Symlink)
        );

        // Directory masquerading as .png
        let fake_dir = dir.join("folder.png");
        fs::create_dir_all(&fake_dir).unwrap();
        assert_eq!(
            validate_custom_path(fake_dir.to_str().unwrap()),
            Err(WallpaperError::NotRegularFile)
        );

        // Oversized (> 16 MiB)
        let big = dir.join("huge.png");
        {
            let mut f = File::create(&big).unwrap();
            f.write_all(b"\x89PNG\r\n\x1a\n").unwrap();
            f.set_len(MAX_WALLPAPER_BYTES + 1).unwrap();
        }
        assert!(matches!(
            validate_custom_path(big.to_str().unwrap()),
            Err(WallpaperError::TooLarge { .. })
        ));

        // Relative, traversal, missing, control chars
        assert_eq!(
            validate_custom_path("relative/photo.png"),
            Err(WallpaperError::RelativePath)
        );
        assert_eq!(
            validate_custom_path("/tmp/../etc/photo.png"),
            Err(WallpaperError::ParentTraversal)
        );
        assert_eq!(
            validate_custom_path(dir.join("missing.png").to_str().unwrap()),
            Err(WallpaperError::NotFound)
        );
        assert_eq!(
            validate_custom_path("/tmp/bad\nname.png"),
            Err(WallpaperError::InvalidChars)
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn setting_parse_and_roundtrip() {
        assert_eq!(
            WallpaperChoice::parse_setting("default"),
            Some(WallpaperChoice::ThemeDefault)
        );
        assert_eq!(
            WallpaperChoice::parse_setting(""),
            Some(WallpaperChoice::ThemeDefault)
        );
        let c = WallpaperChoice::parse_setting("/home/user/Pictures/sky.png").unwrap();
        assert_eq!(c.to_setting_value(), "/home/user/Pictures/sky.png");
        assert!(WallpaperChoice::parse_setting("relative.png").is_none());
        assert!(WallpaperChoice::parse_setting("/home/user/file.exe").is_none());
    }

    #[test]
    fn rejects_system_pseudo_fs_and_symlinked_grandparent() {
        assert_eq!(
            validate_custom_path("/proc/self/fake.png"),
            Err(WallpaperError::NotRegularFile)
        );
        assert_eq!(
            validate_custom_path("/dev/fake.png"),
            Err(WallpaperError::NotRegularFile)
        );
        let dir = temp_dir("grandparent");
        let real_sub = dir.join("real/sub");
        fs::create_dir_all(&real_sub).unwrap();
        fs::write(real_sub.join("bg.png"), b"\x89PNG\r\n\x1a\n0000").unwrap();
        let link_gp = dir.join("linked_gp");
        symlink(dir.join("real"), &link_gp).unwrap();
        assert_eq!(
            validate_custom_path(link_gp.join("sub/bg.png").to_str().unwrap()),
            Err(WallpaperError::Symlink)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_leading_or_trailing_control_chars() {
        assert_eq!(
            validate_custom_path("/tmp/ok.png\n"),
            Err(WallpaperError::InvalidChars)
        );
        assert_eq!(
            validate_custom_path("\x07/tmp/ok.png"),
            Err(WallpaperError::InvalidChars)
        );
    }

    #[test]
    fn baremetal_wallpaper_readonly_usb_oversized_and_nul_path_handling() {
        use std::os::unix::fs::PermissionsExt;
        let huge = format!("/tmp/{}.png", "a".repeat(4200));
        assert!(validate_custom_path(&huge).is_err());
        assert!(validate_custom_path("/tmp/bad\0wall.png").is_err());

        let dir = std::env::temp_dir().join(format!("wcos-wp-ro-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let png = dir.join("aurora.png");
        fs::write(
            &png,
            [
                0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0x0d,
            ],
        )
        .unwrap();
        fs::set_permissions(&png, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();
        let res = validate_custom_path(png.to_str().unwrap());
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(res.is_ok());
        let _ = fs::remove_dir_all(&dir);
    }
}
