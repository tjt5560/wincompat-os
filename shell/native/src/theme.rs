// SPDX-License-Identifier: MPL-2.0
//! The three original themes (docs/design/DESKTOP_THEMES.md), for the taskbar and Start. Colours are
//! taken by eye from the project's own wallpaper art. One style sheet, one set of colours per theme.

use std::fs;
use std::io::Read;
use std::path::{Component, Path};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Theme {
    #[default]
    Aurora,
    GlassSilk,
    DuskRidges,
}

struct Palette {
    dark: bool,
    /// Taskbar and Start.
    base: &'static str,
    /// Menus and text fields, which sit on top of `base`.
    raised: &'static str,
    text: &'static str,
    muted: &'static str,
    line: &'static str,
    /// Highlights, the focus outline and the Start mark.
    accent: &'static str,
}

/// Transitions are off so a theme change is complete in the first frame drawn with it.
const RULES: &str = "
window.wcos-bar, window.wcos-start, window.wcos-notice, window.wcos-center, window.wcos-tray { background-color: alpha(@wcos_base,0.96); color: @wcos_text; font-family: Inter, \"Noto Sans\", \"DejaVu Sans\", sans-serif; font-size: 14px; }
button, entry, row { transition: none; }
button { background: transparent; color: @wcos_text; border: none; border-radius: 6px; padding: 4px 10px; box-shadow: none; }
button:hover { background-color: alpha(@wcos_accent,0.14); }
button:focus-visible { outline: 2px solid @wcos_accent; }
button.wcos-active { background-color: alpha(@wcos_accent,0.20); }
button.wcos-minimized { color: @wcos_muted; }
#wcos-start-button { font-weight: 600; }
#wcos-start-mark { background-color: @wcos_accent; border-radius: 3px; min-width: 14px; min-height: 14px; }
.wcos-clock { padding: 0 10px; }
entry { background-color: @wcos_raised; color: @wcos_text; border: 1px solid @wcos_line; border-radius: 6px; }
entry:focus-visible, entry:focus-within { outline: 2px solid @wcos_accent; outline-offset: 1px; }
switch:focus-visible { outline: 2px solid @wcos_accent; outline-offset: 2px; }
expander > title:focus-visible { outline: 2px solid @wcos_accent; outline-offset: 2px; }
entry image { color: @wcos_muted; }
popover.wcos-menu > contents { background-color: @wcos_raised; color: @wcos_text; border: 1px solid @wcos_line; border-radius: 8px; padding: 4px; font-family: Inter, \"Noto Sans\", \"DejaVu Sans\", sans-serif; font-size: 14px; }
listview.wcos-app-list { background: transparent; color: @wcos_text; }
listview.wcos-app-list > row { padding: 6px 8px; border-radius: 6px; }
listview.wcos-app-list > row:hover { background-color: alpha(@wcos_accent,0.14); }
listview.wcos-app-list > row:selected { background-color: alpha(@wcos_accent,0.20); color: @wcos_text; }
listview.wcos-app-list > row:focus-visible { outline: 2px solid @wcos_accent; outline-offset: -2px; }
window.wcos-notice { border: 1px solid @wcos_line; }
.wcos-title { font-weight: 600; font-size: 16px; }
button.wcos-action { background-color: alpha(@wcos_accent,0.14); border: 1px solid @wcos_line; }
button.wcos-action:hover { background-color: alpha(@wcos_accent,0.20); }
.wcos-center headerbar { background: @wcos_raised; color: @wcos_text; box-shadow: none; border-bottom: 1px solid @wcos_line; }
.wcos-center list { background: transparent; color: @wcos_text; }
.wcos-center list > row { padding: 6px 8px; border-radius: 6px; }
.wcos-center list > row:hover { background-color: alpha(@wcos_accent,0.14); }
.wcos-center list > row:selected { background-color: alpha(@wcos_accent,0.20); color: @wcos_text; }
.wcos-center list > row:focus-visible { outline: 2px solid @wcos_accent; outline-offset: -2px; }
.wcos-app-note { color: @wcos_muted; font-size: 12px; }
.wcos-status-badge { background-color: @wcos_raised; color: @wcos_text; border: 1px solid @wcos_line; border-radius: 999px; padding: 1px 8px; font-size: 12px; font-weight: 600; }
button.wcos-filter-active { background-color: alpha(@wcos_accent,0.20); border: 1px solid @wcos_line; font-weight: 600; }
label.wcos-usb-comparison-row:focus { outline: 2px solid @wcos_accent; outline-offset: -2px; border-radius: 3px; }
label.wcos-usb-comparison-row selection { background-color: alpha(@wcos_accent,0.20); color: @wcos_text; }
label.wcos-firmware-pci-row { padding: 4px 6px; }
label.wcos-firmware-pci-row:focus { outline: 2px solid @wcos_accent; outline-offset: -2px; border-radius: 3px; }
label.wcos-firmware-pci-row selection { background-color: alpha(@wcos_accent,0.20); color: @wcos_text; }
.wcos-placeholder { color: @wcos_muted; }
.wcos-security-btn { font-size: 13px; padding: 4px 8px; }
button.wcos-security-alert { background-color: alpha(@wcos_accent,0.20); border: 1px solid @wcos_line; font-weight: 600; }
.wcos-pinned-btn { font-weight: 500; padding: 4px 10px; }
.wcos-pinned-sep { background-color: alpha(@wcos_line,0.45); min-width: 1px; min-height: 1px; margin: 6px 2px; }
window.wcos-bar-vertical .wcos-clock { padding: 4px 2px; font-size: 13px; }
window.wcos-bar-vertical .wcos-security-btn { padding: 4px 3px; font-size: 12px; }
window.wcos-bar-vertical .wcos-pinned-btn { padding: 4px 3px; font-size: 13px; }
window.wcos-wallpaper { background: transparent; }
.wcos-wallpaper-preview { border: 1px solid @wcos_line; border-radius: 8px; }
button.wcos-clock-btn { padding: 2px 6px; font-weight: 500; }
window.wcos-bar-vertical button.wcos-clock-btn { padding: 4px 2px; }
window.wcos-tray { border: 1px solid @wcos_line; border-radius: 10px; }
.wcos-tray-time { font-size: 22px; font-weight: 600; }
button.wcos-tray-btn { background-color: alpha(@wcos_accent,0.14); border: 1px solid @wcos_line; padding: 4px 8px; font-size: 13px; }
button.wcos-tray-btn:hover { background-color: alpha(@wcos_accent,0.20); }
.wcos-tray-card { background-color: @wcos_raised; border: 1px solid @wcos_line; border-radius: 8px; padding: 8px 10px; }
.wcos-cal-head { color: @wcos_muted; font-size: 12px; font-weight: 600; padding: 2px 0; }
.wcos-cal-day { padding: 4px 2px; border-radius: 6px; font-size: 13px; }
.wcos-cal-today { background-color: alpha(@wcos_accent,0.20); border: 1px solid @wcos_line; font-weight: 700; }
";

impl Theme {
    pub fn parse(value: &str) -> Option<Theme> {
        match value.trim() {
            "aurora" => Some(Theme::Aurora),
            "glass-silk" => Some(Theme::GlassSilk),
            "dusk-ridges" => Some(Theme::DuskRidges),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Theme::Aurora => "aurora",
            Theme::GlassSilk => "glass-silk",
            Theme::DuskRidges => "dusk-ridges",
        }
    }

    /// Whether GTK's own parts (scroll bars, tooltips) should use their dark look.
    pub fn is_dark(self) -> bool {
        self.palette().dark
    }

    fn palette(self) -> Palette {
        match self {
            Theme::Aurora => Palette {
                dark: true,
                base: "#0b1a36",
                raised: "#172948",
                text: "#eef4fb",
                muted: "#b3c0d4",
                line: "#6b80a6",
                accent: "#2dd4bf",
            },
            Theme::GlassSilk => Palette {
                dark: false,
                base: "#f8f6f7",
                raised: "#ffffff",
                text: "#2a2333",
                muted: "#5f5568",
                line: "#94889a",
                accent: "#c2414f",
            },
            Theme::DuskRidges => Palette {
                dark: true,
                base: "#273d67",
                raised: "#182c54",
                text: "#f6f1f2",
                muted: "#cdd3e2",
                line: "#8b98b8",
                accent: "#ffb59c",
            },
        }
    }

    pub fn css(self) -> String {
        let p = self.palette();
        let wp = crate::wallpaper::theme_wallpaper_css(self);
        let wp_a = crate::wallpaper::theme_wallpaper_css(Theme::Aurora);
        let wp_g = crate::wallpaper::theme_wallpaper_css(Theme::GlassSilk);
        let wp_d = crate::wallpaper::theme_wallpaper_css(Theme::DuskRidges);
        let pa = Theme::Aurora.palette();
        let pg = Theme::GlassSilk.palette();
        let pd = Theme::DuskRidges.palette();
        format!(
            "@define-color wcos_base {};\n@define-color wcos_raised {};\n@define-color wcos_text {};\n\
             @define-color wcos_muted {};\n@define-color wcos_line {};\n@define-color wcos_accent {};\n{RULES}\n             .wcos-wallpaper-surface {{ background-image: {wp}; }}\n             .wcos-oobe-theme-card {{ padding: 8px; border-radius: 10px; border: 2px solid alpha(@wcos_line, 0.45); background: alpha(@wcos_raised, 0.65); }}\n             .wcos-oobe-theme-card:checked {{ border-color: @wcos_accent; background: alpha(@wcos_accent, 0.14); }}\n             .wcos-oobe-theme-card:focus-visible {{ outline: 2px solid @wcos_accent; outline-offset: 2px; }}\n             .wcos-oobe-swatch {{ min-height: 76px; border-radius: 6px; border: 1px solid alpha(@wcos_line, 0.4); }}\n             .wcos-oobe-swatch-aurora {{ background-image: {wp_a}; }}\n             .wcos-oobe-swatch-glass-silk {{ background-image: {wp_g}; }}\n             .wcos-oobe-swatch-dusk-ridges {{ background-image: {wp_d}; }}\n             .wcos-oobe-swatch-bar {{ min-height: 16px; padding: 3px 6px; border-radius: 0 0 5px 5px; }}\n             .wcos-oobe-swatch-bar-aurora {{ background: alpha({}, 0.88); }}\n             .wcos-oobe-swatch-bar-glass-silk {{ background: alpha({}, 0.88); }}\n             .wcos-oobe-swatch-bar-dusk-ridges {{ background: alpha({}, 0.88); }}\n             .wcos-oobe-swatch-dot {{ min-width: 10px; min-height: 10px; border-radius: 3px; }}\n             .wcos-oobe-swatch-dot-aurora {{ background: {}; }}\n             .wcos-oobe-swatch-dot-glass-silk {{ background: {}; }}\n             .wcos-oobe-swatch-dot-dusk-ridges {{ background: {}; }}\n",
            p.base, p.raised, p.text, p.muted, p.line, p.accent,
            pa.base, pg.base, pd.base,
            pa.accent, pg.accent, pd.accent,
        )
    }
}

/// Upper bound on an offline community theme pack JSON file (64 KiB).
pub const MAX_THEME_PACK_BYTES: u64 = 64 * 1024;
#[allow(dead_code)]
pub const MAX_THEME_PACK_PATH_BYTES: usize = 4096;

/// A validated offline community theme pack rendered through the shell's single stylesheet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommunityTheme {
    pub name: String,
    pub dark: bool,
    pub css: String,
}

/// Result of attempting to load a community theme pack with guaranteed fallback to the
/// previously active built-in theme.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ThemePackLoad {
    Accepted(CommunityTheme),
    Rejected { kept: Theme, reason: &'static str },
}

fn is_valid_hex_color(s: &str) -> bool {
    s.len() == 7 && s.starts_with('#') && s.as_bytes()[1..].iter().all(|b| b.is_ascii_hexdigit())
}

fn parse_rgb_hex(hex: &str) -> Option<[f64; 3]> {
    if !is_valid_hex_color(hex) {
        return None;
    }
    let r = u8::from_str_radix(&hex[1..3], 16).ok()?;
    let g = u8::from_str_radix(&hex[3..5], 16).ok()?;
    let b = u8::from_str_radix(&hex[5..7], 16).ok()?;
    Some([
        f64::from(r) / 255.0,
        f64::from(g) / 255.0,
        f64::from(b) / 255.0,
    ])
}

fn mix_rgb([tr, tg, tb]: [f64; 3], [ur, ug, ub]: [f64; 3], share: f64) -> [f64; 3] {
    let inv = 1.0 - share;
    [
        tr * share + ur * inv,
        tg * share + ug * inv,
        tb * share + ub * inv,
    ]
}

fn relative_luminance(c: [f64; 3]) -> f64 {
    let l = c.map(|v| {
        if v <= 0.04045 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    });
    let [r, g, b] = l;
    0.2126 * r + 0.7152 * g + 0.0722 * b
}

fn contrast_ratio(a: [f64; 3], b: [f64; 3]) -> f64 {
    let (x, y) = (relative_luminance(a), relative_luminance(b));
    (x.max(y) + 0.05) / (x.min(y) + 0.05)
}

fn obj_field<'a>(
    entries: &'a [(String, crate::json::Value)],
    key: &str,
) -> Option<&'a crate::json::Value> {
    entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

/// Validate and render an offline community theme pack JSON file.
///
/// Refuses symlinks, non-regular files, empty or oversized files, malformed JSON,
/// missing or invalid tokens, dark/light luminance mismatches, and WCAG 2.1 AA
/// contrast failures. On any rejection, returns `ThemePackLoad::Rejected` preserving
/// `fallback` unchanged with zero panics.
#[allow(dead_code)]
fn is_safe_theme_pack_path(path: &Path) -> bool {
    if path.as_os_str().is_empty() || path.as_os_str().len() > MAX_THEME_PACK_PATH_BYTES {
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

pub fn load_community_theme_pack(path: &Path, fallback: Theme) -> ThemePackLoad {
    let reject = |reason: &'static str| ThemePackLoad::Rejected {
        kept: fallback,
        reason,
    };

    if !is_safe_theme_pack_path(path) {
        return reject("theme pack path is disallowed");
    }

    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return reject("theme pack file is missing or unreadable"),
    };
    if meta.file_type().is_symlink() {
        return reject("theme pack cannot be a symlink");
    }
    if !meta.file_type().is_file() {
        return reject("theme pack must be a regular local file");
    }
    if meta.len() == 0 {
        return reject("theme pack file is empty");
    }
    if meta.len() > MAX_THEME_PACK_BYTES {
        return reject("theme pack exceeds 64 KiB size limit");
    }

    use std::os::unix::fs::OpenOptionsExt;
    const O_NOFOLLOW: i32 = 0x20000;
    const O_NONBLOCK: i32 = 0x800;
    const O_CLOEXEC: i32 = 0x80000;
    const O_NOCTTY: i32 = 0x100;
    let Ok(file) = fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)
        .open(path)
    else {
        return reject("theme pack file is missing or unreadable");
    };
    let Ok(fmeta) = file.metadata() else {
        return reject("theme pack file is missing or unreadable");
    };
    use std::os::unix::fs::PermissionsExt;
    if !fmeta.is_file() || fmeta.len() > MAX_THEME_PACK_BYTES {
        return reject("theme pack must be a regular local file");
    }
    if (fmeta.permissions().mode() & 0o444) == 0 {
        return reject("theme pack file is missing or unreadable");
    }
    let mut buf = Vec::new();
    if file
        .take(MAX_THEME_PACK_BYTES + 1)
        .read_to_end(&mut buf)
        .is_err()
    {
        return reject("theme pack file is missing or unreadable");
    }
    if (buf.len() as u64) > MAX_THEME_PACK_BYTES {
        return reject("theme pack exceeds 64 KiB size limit");
    }
    let raw = match String::from_utf8(buf) {
        Ok(s) => s,
        Err(_) => return reject("theme pack is not valid UTF-8"),
    };
    if raw.contains('\0') {
        return reject("theme pack is not valid JSON");
    }
    let parsed = match crate::json::parse(&raw) {
        Ok(v) => v,
        Err(_) => return reject("theme pack is not valid JSON"),
    };
    let crate::json::Value::Obj(entries) = parsed else {
        return reject("theme pack root must be a JSON object");
    };

    let dark = match obj_field(&entries, "dark") {
        Some(crate::json::Value::Bool(b)) => *b,
        _ => return reject("theme pack missing boolean 'dark' token"),
    };

    let get_hex = |key: &str| -> Option<&str> {
        match obj_field(&entries, key) {
            Some(crate::json::Value::Str(s)) if is_valid_hex_color(s) => Some(s.as_str()),
            _ => None,
        }
    };
    let (Some(base), Some(raised), Some(text), Some(muted), Some(line), Some(accent)) = (
        get_hex("base"),
        get_hex("raised"),
        get_hex("text"),
        get_hex("muted"),
        get_hex("line"),
        get_hex("accent"),
    ) else {
        return reject("theme pack missing or invalid #rrggbb color token");
    };

    let name = match obj_field(&entries, "name") {
        None => "Community theme".to_string(),
        Some(crate::json::Value::Str(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed.len() > 64 || trimmed.chars().any(|c| c.is_control()) {
                return reject("theme pack name is invalid");
            }
            trimmed.to_string()
        }
        _ => return reject("theme pack name must be a string"),
    };

    let (
        Some(base_rgb),
        Some(raised_rgb),
        Some(text_rgb),
        Some(muted_rgb),
        Some(line_rgb),
        Some(accent_rgb),
    ) = (
        parse_rgb_hex(base),
        parse_rgb_hex(raised),
        parse_rgb_hex(text),
        parse_rgb_hex(muted),
        parse_rgb_hex(line),
        parse_rgb_hex(accent),
    )
    else {
        return reject("theme pack color token could not be parsed");
    };

    let base_lum = relative_luminance(base_rgb);
    if (dark && base_lum >= 0.25) || (!dark && base_lum <= 0.60) {
        return reject("theme pack dark/light flag does not match base luminance");
    }

    for under in [base_rgb, raised_rgb] {
        let lit = mix_rgb(accent_rgb, under, 0.20);
        for fg in [text_rgb, muted_rgb] {
            if contrast_ratio(fg, under) < 4.5 || contrast_ratio(fg, lit) < 4.5 {
                return reject("theme pack fails WCAG AA text contrast (4.5:1)");
            }
        }
        if contrast_ratio(accent_rgb, under) < 3.0 || contrast_ratio(line_rgb, under) < 3.0 {
            return reject("theme pack fails WCAG AA UI contrast (3.0:1)");
        }
    }

    let wp = crate::wallpaper::theme_wallpaper_css(fallback);
    let css = format!(
        "@define-color wcos_base {base};
@define-color wcos_raised {raised};
         @define-color wcos_text {text};
@define-color wcos_muted {muted};
         @define-color wcos_line {line};
@define-color wcos_accent {accent};
         {RULES}
.wcos-wallpaper-surface {{ background-image: {wp}; }}
"
    );
    ThemePackLoad::Accepted(CommunityTheme { name, dark, css })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Theme; 3] = [Theme::Aurora, Theme::GlassSilk, Theme::DuskRidges];

    fn rgb(hex: &str) -> [f64; 3] {
        assert!(hex.len() == 7 && hex.starts_with('#'), "{hex}");
        [1, 3, 5].map(|i| f64::from(u8::from_str_radix(&hex[i..i + 2], 16).unwrap()) / 255.0)
    }

    fn mix(top: [f64; 3], under: [f64; 3], share: f64) -> [f64; 3] {
        [0, 1, 2].map(|i| top[i] * share + under[i] * (1.0 - share))
    }

    /// WCAG contrast ratio.
    fn contrast(a: [f64; 3], b: [f64; 3]) -> f64 {
        let lum = |c: [f64; 3]| {
            let l = c.map(|v| {
                if v <= 0.04045 {
                    v / 12.92
                } else {
                    ((v + 0.055) / 1.055).powf(2.4)
                }
            });
            0.2126 * l[0] + 0.7152 * l[1] + 0.0722 * l[2]
        };
        let (x, y) = (lum(a), lum(b));
        (x.max(y) + 0.05) / (x.min(y) + 0.05)
    }

    #[test]
    fn names_round_trip_and_bad_ones_are_refused() {
        for t in ALL {
            assert_eq!(Theme::parse(t.name()), Some(t));
        }
        for bad in ["", "Aurora", "glass silk", "aurora; x", "../aurora"] {
            assert_eq!(Theme::parse(bad), None, "{bad:?}");
        }
        assert_eq!(Theme::default(), Theme::Aurora);
    }

    #[test]
    fn text_is_readable_in_every_theme() {
        for t in ALL {
            let p = t.palette();
            for under in [p.base, p.raised] {
                let under = rgb(under);
                // The strongest highlight a text can sit on.
                let lit = mix(rgb(p.accent), under, 0.20);
                for text in [p.text, p.muted] {
                    for bg in [under, lit] {
                        let c = contrast(rgb(text), bg);
                        assert!(c >= 4.5, "{t:?}: {text} has contrast {c:.2}");
                    }
                }
                let c = contrast(rgb(p.accent), under);
                assert!(c >= 3.0, "{t:?}: focus outline has contrast {c:.2}");
            }
            let c = contrast(rgb(p.line), rgb(p.raised));
            assert!(c >= 3.0, "{t:?}: field border has contrast {c:.2}");
        }
    }

    #[test]
    fn every_colour_used_is_defined() {
        for t in ALL {
            let css = t.css();
            for used in css.split("@wcos_").skip(1) {
                let end = used.find(|c: char| !c.is_ascii_lowercase()).unwrap();
                let define = format!("@define-color wcos_{} #", &used[..end]);
                assert!(css.contains(&define), "{define}");
            }
        }
    }

    #[test]
    fn security_panel_and_taskbar_indicator_styles_meet_contrast() {
        for t in ALL {
            let css = t.css();
            assert!(css.contains(".wcos-security-btn"), "{t:?}");
            assert!(css.contains(".wcos-pinned-btn"), "{t:?}");
            assert!(
                css.contains("window.wcos-bar-vertical .wcos-clock"),
                "{t:?}"
            );
            assert!(css.contains("button.wcos-security-alert"), "{t:?}");
            assert!(css.contains("window.wcos-center"), "{t:?}");
            assert!(css.contains("window.wcos-tray"), "{t:?}");
            assert!(css.contains(".wcos-cal-today"), "{t:?}");
            let p = t.palette();
            let base = rgb(p.base);
            let alert_bg = mix(rgb(p.accent), base, 0.20);
            assert!(
                contrast(rgb(p.text), alert_bg) >= 4.5,
                "{t:?}: security alert button text contrast below 4.5"
            );
            assert!(
                contrast(rgb(p.line), base) >= 3.0,
                "{t:?}: security alert button border contrast below 3.0"
            );
            assert!(css.contains("button:focus-visible"), "{t:?}");
            assert!(css.contains("entry:focus-visible"), "{t:?}");
            assert!(css.contains("switch:focus-visible"), "{t:?}");
            assert!(css.contains("expander > title:focus-visible"), "{t:?}");
        }
    }

    fn temp_dir_for(label: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("wcos-theme-pack-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn valid_pack_json() -> &'static str {
        r##"{
            "name": "Midnight Pine",
            "dark": true,
            "base": "#0b1a36",
            "raised": "#172948",
            "text": "#eef4fb",
            "muted": "#b3c0d4",
            "line": "#6b80a6",
            "accent": "#2dd4bf"
        }"##
    }

    #[test]
    fn community_theme_pack_valid_is_accepted() {
        let dir = temp_dir_for("valid");
        let pack = dir.join("pine.json");
        fs::write(&pack, valid_pack_json()).unwrap();

        match load_community_theme_pack(&pack, Theme::Aurora) {
            ThemePackLoad::Accepted(theme) => {
                assert_eq!(theme.name, "Midnight Pine");
                assert!(theme.dark);
                assert!(theme.css.contains("@define-color wcos_base #0b1a36;"));
                assert!(theme.css.contains("@define-color wcos_accent #2dd4bf;"));
            }
            ThemePackLoad::Rejected { reason, .. } => panic!("expected accepted, got: {reason}"),
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn community_theme_pack_rejects_malformed_empty_missing_and_oversized_keeping_fallback() {
        let dir = temp_dir_for("malformed");

        // Missing file preserves previous built-in theme (GlassSilk).
        let missing = dir.join("does-not-exist.json");
        assert!(matches!(
            load_community_theme_pack(&missing, Theme::GlassSilk),
            ThemePackLoad::Rejected {
                kept: Theme::GlassSilk,
                ..
            }
        ));

        // Empty file preserves previous built-in theme (DuskRidges).
        let empty = dir.join("empty.json");
        fs::write(&empty, "").unwrap();
        assert!(matches!(
            load_community_theme_pack(&empty, Theme::DuskRidges),
            ThemePackLoad::Rejected {
                kept: Theme::DuskRidges,
                ..
            }
        ));

        // Malformed JSON preserves previous built-in theme (GlassSilk).
        let bad_json = dir.join("broken.json");
        fs::write(&bad_json, "{ not valid json").unwrap();
        assert!(matches!(
            load_community_theme_pack(&bad_json, Theme::GlassSilk),
            ThemePackLoad::Rejected {
                kept: Theme::GlassSilk,
                ..
            }
        ));

        // Oversized (> 64 KiB) file preserves previous built-in theme (Aurora).
        let huge = dir.join("huge.json");
        fs::write(&huge, " ".repeat((MAX_THEME_PACK_BYTES as usize) + 16)).unwrap();
        assert!(matches!(
            load_community_theme_pack(&huge, Theme::Aurora),
            ThemePackLoad::Rejected {
                kept: Theme::Aurora,
                ..
            }
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn community_theme_pack_rejects_missing_or_invalid_tokens_and_low_contrast_keeping_fallback() {
        let dir = temp_dir_for("tokens");

        let cases = [
            // Missing required token (`accent`).
            r##"{"dark":true,"base":"#0b1a36","raised":"#172948","text":"#eef4fb","muted":"#b3c0d4","line":"#6b80a6"}"##,
            // Wrong type for `dark`.
            r##"{"dark":"true","base":"#0b1a36","raised":"#172948","text":"#eef4fb","muted":"#b3c0d4","line":"#6b80a6","accent":"#2dd4bf"}"##,
            // Invalid hex format.
            r##"{"dark":true,"base":"#0b1a36","raised":"#172948","text":"white","muted":"#b3c0d4","line":"#6b80a6","accent":"#2dd4bf"}"##,
            // Low contrast text on base (WCAG AA failure).
            r##"{"dark":true,"base":"#0b1a36","raised":"#172948","text":"#182c54","muted":"#182c54","line":"#6b80a6","accent":"#2dd4bf"}"##,
            // Light base flagged as dark.
            r##"{"dark":true,"base":"#f8f6f7","raised":"#ffffff","text":"#2a2333","muted":"#5f5568","line":"#94889a","accent":"#c2414f"}"##,
        ];

        for (i, payload) in cases.iter().enumerate() {
            let p = dir.join(format!("bad-{i}.json"));
            fs::write(&p, payload).unwrap();
            assert!(
                matches!(
                    load_community_theme_pack(&p, Theme::DuskRidges),
                    ThemePackLoad::Rejected {
                        kept: Theme::DuskRidges,
                        ..
                    }
                ),
                "case {i} should have been rejected"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn community_theme_pack_rejects_symlink_even_to_valid_pack_keeping_fallback() {
        let dir = temp_dir_for("symlink");
        let real = dir.join("real.json");
        let link = dir.join("link.json");
        fs::write(&real, valid_pack_json()).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();

        match load_community_theme_pack(&link, Theme::GlassSilk) {
            ThemePackLoad::Rejected { kept, reason } => {
                assert_eq!(kept, Theme::GlassSilk);
                assert!(reason.contains("symlink"), "unexpected reason: {reason}");
            }
            ThemePackLoad::Accepted(_) => panic!("symlinked theme pack must be rejected"),
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_traversal_and_system_theme_pack_paths() {
        let huge = format!("/tmp/{}", "a".repeat(MAX_THEME_PACK_PATH_BYTES + 1));
        for bad in [
            "/tmp/../etc/passwd",
            "/proc/self/cmdline",
            "/dev/null",
            "   ",
            "/tmp/bad\x07.json",
            huge.as_str(),
        ] {
            assert!(matches!(
                load_community_theme_pack(Path::new(bad), Theme::Aurora),
                ThemePackLoad::Rejected {
                    kept: Theme::Aurora,
                    ..
                }
            ));
        }
    }

    #[test]
    fn baremetal_theme_pack_oversized_nul_and_readonly_usb_fallback() {
        use std::os::unix::fs::PermissionsExt;
        let huge = format!("/tmp/{}.json", "a".repeat(4200));
        assert!(matches!(
            load_community_theme_pack(Path::new(&huge), Theme::Aurora),
            ThemePackLoad::Rejected {
                kept: Theme::Aurora,
                ..
            }
        ));
        assert!(matches!(
            load_community_theme_pack(Path::new("/tmp/bad\0theme.json"), Theme::Aurora),
            ThemePackLoad::Rejected {
                kept: Theme::Aurora,
                ..
            }
        ));
        let dir = std::env::temp_dir().join(format!("wcos-theme-ro-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let empty = dir.join("empty.json");
        fs::write(&empty, b"").unwrap();
        fs::set_permissions(&empty, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();
        let res = load_community_theme_pack(&empty, Theme::Aurora);
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(matches!(
            res,
            ThemePackLoad::Rejected {
                kept: Theme::Aurora,
                ..
            }
        ));
        let _ = fs::remove_dir_all(&dir);
    }
}
