// SPDX-License-Identifier: MPL-2.0
//! Shell settings. The file is untrusted input: an unreadable or hostile file falls back to
//! defaults per key and never stops the shell (M1_SPEC section 6, "Settings are validated input").
//!
//! Format: one `key = value` per line, `#` starts a comment. Used: `taskbar`, `theme`, `pinned`, `reduce_motion`.

use crate::geometry::Edge;
use crate::pinned;
use crate::theme::Theme;

/// Largest settings file read, in bytes. Anything longer is ignored as a whole.
pub const MAX_SETTINGS_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub taskbar: Edge,
    pub theme: Theme,
    pub pinned: Vec<String>,
    pub reduce_motion: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            taskbar: Edge::Bottom,
            theme: Theme::Aurora,
            pinned: pinned::default_pinned_ids(),
            reduce_motion: false,
        }
    }
}

/// Parse settings text. Unknown keys and invalid values keep the default for that key.
pub fn parse(text: &str) -> Settings {
    let mut s = Settings::default();
    if text.len() > MAX_SETTINGS_BYTES {
        return s;
    }
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key.trim() {
            "taskbar" => s.taskbar = Edge::parse(value).unwrap_or(s.taskbar),
            "theme" => s.theme = Theme::parse(value).unwrap_or(s.theme),
            "pinned" => {
                if let Some(ids) = pinned::parse_pinned_ids(value) {
                    s.pinned = ids;
                }
            }
            "reduce_motion" => {
                if let Some(b) = parse_bool(value) {
                    s.reduce_motion = b;
                }
            }
            _ => {}
        }
    }
    s
}

fn parse_bool(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "1" | "on" => Some(true),
        "false" | "no" | "0" | "off" => Some(false),
        _ => None,
    }
}

/// Apply an override such as the `WCOS_SHELL_EDGE` environment variable, if it is valid.
pub fn with_edge_override(mut s: Settings, value: Option<&str>) -> Settings {
    if let Some(edge) = value.and_then(Edge::parse) {
        s.taskbar = edge;
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_valid_values() {
        assert_eq!(parse("").taskbar, Edge::Bottom);
        assert_eq!(parse("taskbar = left\n").taskbar, Edge::Left);
        assert_eq!(parse("# comment\n  taskbar=TOP  # c\n").taskbar, Edge::Top);
    }

    #[test]
    fn theme() {
        assert_eq!(parse("theme = glass-silk\n").theme, Theme::GlassSilk);
        assert_eq!(parse("theme=dusk-ridges # c").theme, Theme::DuskRidges);
        for missing_or_bad in ["", "theme =", "theme = neon", "theme"] {
            assert_eq!(parse(missing_or_bad).theme, Theme::Aurora);
        }
    }

    #[test]
    fn hostile_input_falls_back() {
        for bad in [
            "taskbar = diagonal",
            "taskbar",
            "= right",
            "taskbar = \u{202e}left",
            "\0\0\0",
            "taskbar = right; rm -rf",
        ] {
            let e = parse(bad).taskbar;
            assert!(e == Edge::Bottom, "{bad:?} gave {e:?}");
        }
        let huge = "taskbar = left\n".repeat(MAX_SETTINGS_BYTES);
        assert_eq!(parse(&huge).taskbar, Edge::Bottom);
    }

    #[test]
    fn last_valid_key_wins_and_override() {
        assert_eq!(
            parse("taskbar=left\ntaskbar=bogus\ntaskbar=right").taskbar,
            Edge::Right
        );
        let s = with_edge_override(parse("taskbar=left"), Some("top"));
        assert_eq!(s.taskbar, Edge::Top);
        let s = with_edge_override(parse("taskbar=left"), Some("nope"));
        assert_eq!(s.taskbar, Edge::Left);
    }

    #[test]
    fn pinned_defaults_override_empty_and_hostile() {
        assert_eq!(parse("").pinned, vec!["wcos-explorer.desktop"]);
        assert_eq!(
            parse(
                "pinned =
"
            )
            .pinned,
            Vec::<String>::new()
        );
        assert_eq!(
            parse(
                "pinned = wcos-explorer.desktop, notes.desktop # comment
"
            )
            .pinned,
            vec!["wcos-explorer.desktop", "notes.desktop"]
        );
        assert_eq!(
            parse(
                "pinned = ../bad.desktop, ;rm -rf /
"
            )
            .pinned,
            vec!["wcos-explorer.desktop"]
        );
    }

    #[test]
    fn reduce_motion_defaults_and_validation() {
        assert!(!parse("").reduce_motion);
        assert!(parse("reduce_motion = true\n").reduce_motion);
        assert!(parse("reduce_motion = YES # accessibility\n").reduce_motion);
        assert!(!parse("reduce_motion = false\n").reduce_motion);
        assert!(!parse("reduce_motion = maybe\n").reduce_motion);
    }

    #[test]
    fn p1_p10_per_key_fallback_preserves_valid_siblings_and_size_boundary() {
        // P10 defaults: bottom taskbar, Aurora theme, reduce_motion off, Files pinned.
        let def = Settings::default();
        assert_eq!(def.taskbar, Edge::Bottom);
        assert_eq!(def.theme, Theme::Aurora);
        assert!(!def.reduce_motion);
        assert_eq!(def.pinned, vec!["wcos-explorer.desktop"]);

        // Invalid sibling values fall back per key without clobbering valid keys.
        let mixed = "taskbar = right
theme = not-a-real-theme
reduce_motion = true
pinned = ../escape.desktop
unknown_key = anything
";
        let s = parse(mixed);
        assert_eq!(s.taskbar, Edge::Right);
        assert_eq!(s.theme, Theme::Aurora);
        assert!(s.reduce_motion);
        assert_eq!(s.pinned, vec!["wcos-explorer.desktop"]);

        // Exact MAX_SETTINGS_BYTES is accepted; MAX_SETTINGS_BYTES + 1 falls back completely.
        let prefix = "taskbar = top
";
        let exact = format!("{prefix}{}", "#".repeat(MAX_SETTINGS_BYTES - prefix.len()));
        assert_eq!(exact.len(), MAX_SETTINGS_BYTES);
        assert_eq!(parse(&exact).taskbar, Edge::Top);
        let over = format!("{exact}#");
        assert_eq!(over.len(), MAX_SETTINGS_BYTES + 1);
        assert_eq!(parse(&over).taskbar, Edge::Bottom);
    }
}
