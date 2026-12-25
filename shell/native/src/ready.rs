// SPDX-License-Identifier: MPL-2.0
//! Ready lines for the screenshot test (testing/smoke/desktop_screenshot.py and
//! desktop_window.py), physical pixels.

use crate::geometry::{Edge, Rect};
use crate::theme::Theme;
use std::io::Write;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    Taskbar,
    StartOpen,
    /// The Close entry in a window button's menu.
    CloseItem,
    /// The clock/calendar/notification tray flyout.
    TrayOpen,
}

pub fn ready_line(part: Part, r: Rect) -> String {
    let name = match part {
        Part::Taskbar => "WCOS-SHELL-READY",
        Part::StartOpen => "WCOS-SHELL-START-OPEN",
        Part::CloseItem => "WCOS-SHELL-CLOSE-ITEM",
        Part::TrayOpen => "WCOS-SHELL-TRAY-OPEN",
    };
    format!("{name} {} {} {} {}", r.x, r.y, r.w, r.h)
}

pub fn theme_line(theme: Theme) -> String {
    format!("WCOS-SHELL-THEME {}", theme.name())
}

pub fn edge_line(edge: Edge) -> String {
    format!("WCOS-SHELL-EDGE {}", edge.name())
}

/// Maximum byte length of a sanitized ready-line token.
pub const MAX_READY_MODE_BYTES: usize = 128;

fn is_unsafe_ready_char(ch: char) -> bool {
    ch.is_control()
        || ch.is_whitespace()
        || matches!(
            ch,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

/// Strip control, whitespace, and BiDi override characters so a ready line stays single-line.
pub fn sanitize_ready_token(mode: &str) -> String {
    let mut out = String::new();
    for ch in mode.chars() {
        if is_unsafe_ready_char(ch) {
            continue;
        }
        if out.len() + ch.len_utf8() > MAX_READY_MODE_BYTES {
            break;
        }
        out.push(ch);
    }
    if out.is_empty() {
        "unknown".to_string()
    } else {
        out
    }
}

pub fn wallpaper_line(mode: &str) -> String {
    format!("WCOS-SHELL-WALLPAPER {}", sanitize_ready_token(mode))
}

pub fn tray_closed_line() -> &'static str {
    "WCOS-SHELL-TRAY-CLOSED"
}

pub fn emit(part: Part, r: Rect) {
    print(&ready_line(part, r));
}

pub fn emit_theme(theme: Theme) {
    print(&theme_line(theme));
}

pub fn emit_edge(edge: Edge) {
    print(&edge_line(edge));
}

pub fn emit_wallpaper(mode: &str) {
    print(&wallpaper_line(mode));
}

pub fn emit_tray_closed() {
    print(tray_closed_line());
}

/// Print a line and flush, so a reader of the serial console sees it at once.
fn print(line: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format() {
        let r = Rect {
            x: 0,
            y: 748,
            w: 1280,
            h: 52,
        };
        assert_eq!(
            ready_line(Part::Taskbar, r),
            "WCOS-SHELL-READY 0 748 1280 52"
        );
        assert_eq!(
            ready_line(
                Part::StartOpen,
                Rect {
                    x: 6,
                    y: 182,
                    w: 420,
                    h: 560
                }
            ),
            "WCOS-SHELL-START-OPEN 6 182 420 560"
        );
        assert_eq!(
            ready_line(Part::CloseItem, r),
            "WCOS-SHELL-CLOSE-ITEM 0 748 1280 52"
        );
        assert_eq!(theme_line(Theme::GlassSilk), "WCOS-SHELL-THEME glass-silk");
        assert_eq!(edge_line(Edge::Top), "WCOS-SHELL-EDGE top");
        assert_eq!(edge_line(Edge::Left), "WCOS-SHELL-EDGE left");
        assert_eq!(
            wallpaper_line("theme:aurora"),
            "WCOS-SHELL-WALLPAPER theme:aurora"
        );
        assert_eq!(wallpaper_line("custom"), "WCOS-SHELL-WALLPAPER custom");
        assert_eq!(
            ready_line(Part::TrayOpen, r),
            "WCOS-SHELL-TRAY-OPEN 0 748 1280 52"
        );
        assert_eq!(tray_closed_line(), "WCOS-SHELL-TRAY-CLOSED");
    }

    #[test]
    fn wallpaper_line_strips_newlines_and_bounds_token() {
        let line = wallpaper_line("custom\nWCOS-SHELL-READY 0 0 1 1\x00");
        assert!(!line.contains('\n'));
        assert!(!line.contains('\0'));
        assert_eq!(wallpaper_line("\r\n\t\x00"), "WCOS-SHELL-WALLPAPER unknown");
        let long = wallpaper_line(&"a".repeat(MAX_READY_MODE_BYTES + 50));
        assert_eq!(
            long.len(),
            "WCOS-SHELL-WALLPAPER ".len() + MAX_READY_MODE_BYTES
        );
        assert_eq!(
            wallpaper_line("custom\u{202E}evil\u{2066}"),
            "WCOS-SHELL-WALLPAPER customevil"
        );
        assert_eq!(wallpaper_line("   "), "WCOS-SHELL-WALLPAPER unknown");
    }
}
