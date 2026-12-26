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

pub const MAX_READY_COORD: i32 = 32_768;
pub const MAX_READY_PATH_BYTES: usize = 4096;

/// Clamp unsettled, negative, or oversized bare-metal DRM/Wayland coordinates on a `Rect`
/// without overflow or underflow.
#[allow(dead_code)]
pub fn sanitize_ready_rect(r: Rect) -> Rect {
    Rect {
        x: r.x.clamp(0, MAX_READY_COORD),
        y: r.y.clamp(0, MAX_READY_COORD),
        w: r.w.clamp(0, MAX_READY_COORD),
        h: r.h.clamp(0, MAX_READY_COORD),
    }
}

/// Probe whether a ready-log parent directory is writable on a bare-metal Live USB
/// without leaving `.tmp` residue. Returns clean offline copy with no raw user paths on `0o555`/`EROFS`.
#[allow(dead_code)]
pub fn check_ready_log_dir_writable(log_path: &std::path::Path) -> Result<(), &'static str> {
    use std::os::unix::fs::OpenOptionsExt;

    let raw = log_path.to_string_lossy();
    if raw.trim().is_empty()
        || raw.len() > MAX_READY_PATH_BYTES
        || !log_path.is_absolute()
        || raw.contains('\0')
        || raw.chars().any(|c| c.is_control())
        || log_path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        || raw.replace('\\', "/").split('/').any(|seg| seg == "..")
    {
        return Err("Ready log path is not allowed.");
    }
    let vfs = format!("/{}", raw.trim_start_matches('/'));
    for sys in ["/dev/", "/proc/", "/sys/"] {
        if vfs.starts_with(sys) || vfs == sys[..sys.len() - 1] {
            return Err("System paths are not allowed for ready logs.");
        }
    }
    let mut cur = std::path::PathBuf::new();
    for comp in log_path.components() {
        cur.push(comp);
        if let Ok(meta) = std::fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return Err("Symlinked ready log paths are not allowed.");
            }
        }
    }
    let Some(dir) = log_path.parent() else {
        return Err("Ready log folder is unavailable.");
    };
    let Ok(meta) = std::fs::symlink_metadata(dir) else {
        return Err("Ready log folder is unavailable.");
    };
    use std::os::unix::fs::PermissionsExt;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("Ready log folder must be a regular directory.");
    }
    if (meta.permissions().mode() & 0o222) == 0 {
        return Err("Live USB session is read-only; ready telemetry stays on stdout only.");
    }
    const O_NOFOLLOW: i32 = 0x20000;
    const O_CLOEXEC: i32 = 0x80000;
    const O_NOCTTY: i32 = 0x100;
    let probe = dir.join(format!(".wcos-ready-probe-{}.tmp", std::process::id()));
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(O_NOFOLLOW | O_CLOEXEC | O_NOCTTY)
        .open(&probe)
    {
        Ok(f) => {
            drop(f);
            let _ = std::fs::remove_file(&probe);
            Ok(())
        }
        Err(_) => Err("Live USB session is read-only; ready telemetry stays on stdout only."),
    }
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
    #[test]
    fn baremetal_ready_geometry_clamp_and_readonly_dir_fail_closed() {
        use std::os::unix::fs::PermissionsExt;

        let clamped = sanitize_ready_rect(Rect {
            x: -50,
            y: 99_999,
            w: -1,
            h: 80_000,
        });
        assert_eq!(
            clamped,
            Rect {
                x: 0,
                y: MAX_READY_COORD,
                w: 0,
                h: MAX_READY_COORD,
            }
        );

        let base = std::env::temp_dir().join(format!("wcos-ready-bm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        assert!(check_ready_log_dir_writable(&base.join("ready.log")).is_ok());

        let ro = base.join("ro");
        std::fs::create_dir_all(&ro).unwrap();
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o555)).unwrap();
        let res = check_ready_log_dir_writable(&ro.join("ready.log"));
        let leftovers: Vec<_> = std::fs::read_dir(&ro).unwrap().flatten().collect();
        let _ = std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o755));
        assert!(res.is_err());
        let err = res.unwrap_err();
        assert!(err.contains("read-only") && !err.contains(&base.to_string_lossy().to_string()));
        assert!(
            leftovers.is_empty(),
            "read-only probe must leave zero .tmp residue"
        );

        assert!(
            check_ready_log_dir_writable(std::path::Path::new("/proc/self/ready.log")).is_err()
        );
        assert!(
            check_ready_log_dir_writable(std::path::Path::new("/tmp/bad\0/ready.log")).is_err()
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}
