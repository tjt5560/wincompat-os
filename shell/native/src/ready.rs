// SPDX-License-Identifier: MPL-2.0
//! Ready lines for the screenshot test (testing/smoke/desktop_screenshot.py and
//! desktop_window.py), physical pixels.

use crate::geometry::Rect;
use std::io::Write;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    Taskbar,
    StartOpen,
    /// The Close entry in a window button's menu.
    CloseItem,
}

pub fn ready_line(part: Part, r: Rect) -> String {
    let name = match part {
        Part::Taskbar => "WCOS-SHELL-READY",
        Part::StartOpen => "WCOS-SHELL-START-OPEN",
        Part::CloseItem => "WCOS-SHELL-CLOSE-ITEM",
    };
    format!("{name} {} {} {} {}", r.x, r.y, r.w, r.h)
}

/// Print a ready line and flush, so a reader of the serial console sees it at once.
pub fn emit(part: Part, r: Rect) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{}", ready_line(part, r));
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
    }
}
