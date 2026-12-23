// SPDX-License-Identifier: MPL-2.0
//! The three original themes (docs/design/DESKTOP_THEMES.md), for the taskbar and Start. Colours are
//! taken by eye from the project's own wallpaper art. One style sheet, one set of colours per theme.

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
}
