// SPDX-License-Identifier: MPL-2.0
//! Taskbar and Start menu geometry, in logical pixels unless the name says physical.
//! Plain Rust, no GTK, so it is unit-tested without a display.

/// Screen edge the taskbar sits on (M1_SPEC P1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Edge {
    Bottom,
    Top,
    Left,
    Right,
}

impl Edge {
    pub fn parse(s: &str) -> Option<Edge> {
        match s.trim().to_ascii_lowercase().as_str() {
            "bottom" => Some(Edge::Bottom),
            "top" => Some(Edge::Top),
            "left" => Some(Edge::Left),
            "right" => Some(Edge::Right),
            _ => None,
        }
    }

    /// Left or right edge: the bar is vertical.
    pub fn vertical(self) -> bool {
        matches!(self, Edge::Left | Edge::Right)
    }

    /// Canonical lowercase name for config files and ready lines.
    pub fn name(self) -> &'static str {
        match self {
            Edge::Bottom => "bottom",
            Edge::Top => "top",
            Edge::Left => "left",
            Edge::Right => "right",
        }
    }

    /// Thickness of the bar and its exclusive zone, logical pixels (mockup: 52 px, 64 px vertical).
    pub fn thickness(self) -> i32 {
        if self.vertical() {
            64
        } else {
            52
        }
    }

    /// Layer-shell anchors for a taskbar spanning this screen edge.
    pub fn bar_anchors(self) -> BarAnchors {
        match self {
            Edge::Bottom => BarAnchors {
                bottom: true,
                top: false,
                left: true,
                right: true,
            },
            Edge::Top => BarAnchors {
                bottom: false,
                top: true,
                left: true,
                right: true,
            },
            Edge::Left => BarAnchors {
                bottom: true,
                top: true,
                left: true,
                right: false,
            },
            Edge::Right => BarAnchors {
                bottom: true,
                top: true,
                left: false,
                right: true,
            },
        }
    }

    /// Screen edge the Start menu sits against alongside this taskbar edge.
    pub fn start_side(self, rtl: bool) -> Edge {
        if self.vertical() {
            Edge::Top
        } else if rtl {
            Edge::Right
        } else {
            Edge::Left
        }
    }

    /// Screen edge notices sit against alongside this taskbar edge (opposite Start).
    pub fn notice_side(self, rtl: bool) -> Edge {
        if self.vertical() {
            Edge::Bottom
        } else if rtl {
            Edge::Left
        } else {
            Edge::Right
        }
    }

    /// Direction a taskbar popover opens (away from the screen edge).
    pub fn menu_side(self) -> Edge {
        match self {
            Edge::Bottom => Edge::Top,
            Edge::Top => Edge::Bottom,
            Edge::Left => Edge::Right,
            Edge::Right => Edge::Left,
        }
    }
}

/// Which of the four screen edges a layer-shell taskbar is anchored to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BarAnchors {
    pub bottom: bool,
    pub top: bool,
    pub left: bool,
    pub right: bool,
}

/// A rectangle in whole pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

/// Size and position of the Start menu next to the taskbar, logical pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StartPlacement {
    pub width: i32,
    pub height: i32,
    /// Gap between the menu and the taskbar.
    pub gap: i32,
    /// Gap between the menu and the screen edge where Start sits.
    pub side_margin: i32,
}

pub const START_WIDTH: i32 = 420;
pub const START_HEIGHT: i32 = 560;
pub const START_GAP: i32 = 6;
const MIN_START: i32 = 120;
pub const TRAY_WIDTH: i32 = 360;
pub const TRAY_HEIGHT: i32 = 540;
const MIN_TRAY: i32 = 220;

/// Size the Start menu so it stays fully on screen next to the taskbar (P3), including when
/// scaling makes the logical screen small (150% and 200%).
///
/// `screen_w` and `screen_h` are the output size in logical pixels.
pub fn start_placement(edge: Edge, screen_w: i32, screen_h: i32) -> StartPlacement {
    let gap = START_GAP;
    let side_margin = START_GAP;
    let thick = edge.thickness();
    let (avail_w, avail_h) = if edge.vertical() {
        (
            screen_w - thick - gap - side_margin,
            screen_h - 2 * side_margin,
        )
    } else {
        (
            screen_w - 2 * side_margin,
            screen_h - thick - gap - side_margin,
        )
    };
    StartPlacement {
        width: START_WIDTH.min(avail_w).max(MIN_START.min(avail_w.max(1))),
        height: START_HEIGHT.min(avail_h).max(MIN_START.min(avail_h.max(1))),
        gap,
        side_margin,
    }
}

/// Where the taskbar is on the screen, in physical pixels.
///
/// A layer-shell client is not told its global position. We derive it: the bar is anchored to
/// its edge and to both ends of that edge, so it spans the whole edge and touches it. The
/// output's logical origin and size come from GDK's monitor geometry, the drawn size from the
/// widget's allocation, and the scale from the GDK surface (fractional scales included).
/// Edges are rounded separately so neighbouring rectangles share an edge.
#[allow(clippy::too_many_arguments)]
pub fn taskbar_rect(
    edge: Edge,
    mon_x: i32,
    mon_y: i32,
    mon_w: i32,
    mon_h: i32,
    alloc_w: i32,
    alloc_h: i32,
    scale: f64,
) -> Rect {
    let s = if scale.is_finite() && scale > 0.0 {
        scale
    } else {
        1.0
    };
    let px = |v: f64| v.round() as i32;
    let (lx, ly, lw, lh) = match edge {
        Edge::Bottom => (mon_x, mon_y + mon_h - alloc_h, mon_w, alloc_h),
        Edge::Top => (mon_x, mon_y, mon_w, alloc_h),
        Edge::Left => (mon_x, mon_y, alloc_w, mon_h),
        Edge::Right => (mon_x + mon_w - alloc_w, mon_y, alloc_w, mon_h),
    };
    let (lx, ly, lw, lh) = (lx as f64, ly as f64, lw as f64, lh as f64);
    let x0 = px(lx * s);
    let y0 = px(ly * s);
    Rect {
        x: x0,
        y: y0,
        w: px((lx + lw) * s) - x0,
        h: px((ly + lh) * s) - y0,
    }
}

/// Where the Start menu is, in physical pixels, from its placement and the taskbar rectangle.
/// `rtl` mirrors the horizontal position on a horizontal bar.
#[allow(clippy::too_many_arguments)]
pub fn start_rect(
    edge: Edge,
    rtl: bool,
    bar: Rect,
    mon_x: i32,
    mon_y: i32,
    mon_w: i32,
    place: StartPlacement,
    scale: f64,
) -> Rect {
    let s = if scale.is_finite() && scale > 0.0 {
        scale
    } else {
        1.0
    };
    let px = |v: f64| v.round() as i32;
    let gap = place.gap as f64 * s;
    let side = place.side_margin as f64 * s;
    let w = px(place.width as f64 * s);
    let h = px(place.height as f64 * s);
    let (mx, my) = (px(mon_x as f64 * s), px(mon_y as f64 * s));
    let mw = px((mon_x + mon_w) as f64 * s) - mx;
    let (x, y) = match edge {
        Edge::Bottom => {
            let x = if rtl {
                mx + mw - side as i32 - w
            } else {
                mx + side as i32
            };
            (x, bar.y - gap.round() as i32 - h)
        }
        Edge::Top => {
            let x = if rtl {
                mx + mw - side as i32 - w
            } else {
                mx + side as i32
            };
            (x, bar.y + bar.h + gap.round() as i32)
        }
        Edge::Left => (bar.x + bar.w + gap.round() as i32, my + side as i32),
        Edge::Right => (bar.x - gap.round() as i32 - w, my + side as i32),
    };
    Rect { x, y, w, h }
}

/// Size the clock/calendar/notification tray flyout so it stays on screen next to the taskbar
/// across 100%, 150%, and 200% scaling on all four taskbar edges.
pub fn tray_placement(edge: Edge, screen_w: i32, screen_h: i32) -> StartPlacement {
    let gap = START_GAP;
    let side_margin = START_GAP;
    let thick = edge.thickness();
    let (avail_w, avail_h) = if edge.vertical() {
        (
            screen_w - thick - gap - side_margin,
            screen_h - 2 * side_margin,
        )
    } else {
        (
            screen_w - 2 * side_margin,
            screen_h - thick - gap - side_margin,
        )
    };
    StartPlacement {
        width: TRAY_WIDTH.min(avail_w).max(MIN_TRAY.min(avail_w.max(1))),
        height: TRAY_HEIGHT.min(avail_h).max(MIN_TRAY.min(avail_h.max(1))),
        gap,
        side_margin,
    }
}

/// Where the tray flyout is, in physical pixels, anchored on the clock/notice corner of the taskbar.
#[allow(clippy::too_many_arguments)]
pub fn tray_rect(
    edge: Edge,
    rtl: bool,
    bar: Rect,
    mon_x: i32,
    mon_y: i32,
    mon_w: i32,
    mon_h: i32,
    place: StartPlacement,
    scale: f64,
) -> Rect {
    let s = if scale.is_finite() && scale > 0.0 {
        scale
    } else {
        1.0
    };
    let px = |v: f64| v.round() as i32;
    let gap = (place.gap as f64 * s).round() as i32;
    let side = (place.side_margin as f64 * s).round() as i32;
    let w = px(place.width as f64 * s);
    let h = px(place.height as f64 * s);
    let (mx, my) = (px(mon_x as f64 * s), px(mon_y as f64 * s));
    let mw = px((mon_x + mon_w) as f64 * s) - mx;
    let mh = px((mon_y + mon_h) as f64 * s) - my;
    let (x, y) = match edge {
        Edge::Bottom => {
            let x = if rtl { mx + side } else { mx + mw - side - w };
            (x, bar.y - gap - h)
        }
        Edge::Top => {
            let x = if rtl { mx + side } else { mx + mw - side - w };
            (x, bar.y + bar.h + gap)
        }
        Edge::Left => (bar.x + bar.w + gap, my + mh - side - h),
        Edge::Right => (bar.x - gap - w, my + mh - side - h),
    };
    Rect { x, y, w, h }
}

/// Clamp a preferred regular window size to the monitor's logical work area so windows stay
/// fully on screen at 100%, 150%, and 200% scaling without GTK allocation warnings.
pub fn window_size_for_screen(
    pref_w: i32,
    pref_h: i32,
    screen_w: i32,
    screen_h: i32,
) -> (i32, i32) {
    let max_w = if screen_w >= 324 {
        screen_w - 24
    } else {
        screen_w.max(1)
    };
    let max_h = if screen_h >= 308 {
        screen_h - 68
    } else {
        screen_h.max(1)
    };
    (pref_w.clamp(1, max_w), pref_h.clamp(1, max_h))
}

/// Where an item in a popup of the taskbar is, in physical pixels.
///
/// `mon` is the output's logical origin and size, `bar_size` the taskbar's drawn logical size, and
/// `item` the item's logical rectangle relative to the taskbar's top-left corner. An item above or
/// left of the bar has negative offsets.
pub fn popup_item_rect(
    edge: Edge,
    mon: Rect,
    bar_size: (i32, i32),
    item: (f64, f64, f64, f64),
    scale: f64,
) -> Rect {
    let s = if scale.is_finite() && scale > 0.0 {
        scale
    } else {
        1.0
    };
    let ox = if edge == Edge::Right {
        mon.x + mon.w - bar_size.0
    } else {
        mon.x
    };
    let oy = if edge == Edge::Bottom {
        mon.y + mon.h - bar_size.1
    } else {
        mon.y
    };
    let px = |v: f64| (v * s).round() as i32;
    let (x, y, w, h) = item;
    let (x0, y0) = (px(ox as f64 + x), px(oy as f64 + y));
    Rect {
        x: x0,
        y: y0,
        w: px(ox as f64 + x + w) - x0,
        h: px(oy as f64 + y + h) - y0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn popup_items_are_placed_from_the_bar() {
        let mon = Rect {
            x: 0,
            y: 0,
            w: 1280,
            h: 720,
        };
        let at = |edge, size, item, scale| {
            let r = popup_item_rect(edge, mon, size, item, scale);
            (r.x, r.y, r.w, r.h)
        };
        let above = (100.0, -40.0, 120.0, 32.0);
        assert_eq!(
            at(Edge::Bottom, (1280, 52), above, 1.0),
            (100, 628, 120, 32)
        );
        assert_eq!(
            at(Edge::Bottom, (1280, 52), above, 1.5),
            (150, 942, 180, 48)
        );
        assert_eq!(
            at(Edge::Top, (1280, 52), (100.0, 60.0, 120.0, 32.0), 1.0),
            (100, 60, 120, 32)
        );
        assert_eq!(
            at(Edge::Right, (64, 720), (-130.0, 50.0, 120.0, 32.0), 1.0),
            (1086, 50, 120, 32)
        );
    }

    #[test]
    fn edge_parsing() {
        assert_eq!(Edge::parse("top"), Some(Edge::Top));
        assert_eq!(Edge::parse(" Right "), Some(Edge::Right));
        assert_eq!(Edge::parse("middle"), None);
        assert!(Edge::Left.vertical() && !Edge::Top.vertical());
    }

    #[test]
    fn bottom_bar_at_100_150_200() {
        // 1280x800 logical output
        let r = taskbar_rect(Edge::Bottom, 0, 0, 1280, 800, 1280, 52, 1.0);
        assert_eq!(
            r,
            Rect {
                x: 0,
                y: 748,
                w: 1280,
                h: 52
            }
        );
        // 150%: logical 853x533, scale 1.5 -> physical edges 1280x800
        let r = taskbar_rect(Edge::Bottom, 0, 0, 853, 533, 853, 52, 1.5);
        assert_eq!(r.x, 0);
        assert_eq!(r.y + r.h, 800);
        assert_eq!(r.w, 1280);
        assert_eq!(r.h, 78);
        let r = taskbar_rect(Edge::Bottom, 0, 0, 640, 400, 640, 52, 2.0);
        assert_eq!(
            r,
            Rect {
                x: 0,
                y: 696,
                w: 1280,
                h: 104
            }
        );
    }

    #[test]
    fn other_edges_and_offset_monitor() {
        assert_eq!(
            taskbar_rect(Edge::Top, 0, 0, 1280, 800, 1280, 52, 1.0),
            Rect {
                x: 0,
                y: 0,
                w: 1280,
                h: 52
            }
        );
        assert_eq!(
            taskbar_rect(Edge::Left, 0, 0, 1280, 800, 64, 800, 1.0),
            Rect {
                x: 0,
                y: 0,
                w: 64,
                h: 800
            }
        );
        assert_eq!(
            taskbar_rect(Edge::Right, 100, 50, 1280, 800, 64, 800, 1.0),
            Rect {
                x: 1316,
                y: 50,
                w: 64,
                h: 800
            }
        );
    }

    #[test]
    fn start_shrinks_to_available_height() {
        let p = start_placement(Edge::Bottom, 1280, 800);
        assert_eq!((p.width, p.height), (420, 560));
        // 200% on 1280x800: logical 640x400
        let p = start_placement(Edge::Bottom, 640, 400);
        assert_eq!(p.height, 400 - 52 - 6 - 6);
        assert!(p.height < START_HEIGHT);
        // narrow screen
        let p = start_placement(Edge::Left, 300, 800);
        assert_eq!(p.width, 300 - 64 - 6 - 6);
    }

    #[test]
    fn start_sits_next_to_bar() {
        let bar = taskbar_rect(Edge::Bottom, 0, 0, 1280, 800, 1280, 52, 1.0);
        let p = start_placement(Edge::Bottom, 1280, 800);
        let r = start_rect(Edge::Bottom, false, bar, 0, 0, 1280, p, 1.0);
        assert_eq!(
            r,
            Rect {
                x: 6,
                y: 748 - 6 - 560,
                w: 420,
                h: 560
            }
        );
        let r = start_rect(Edge::Bottom, true, bar, 0, 0, 1280, p, 1.0);
        assert_eq!(r.x, 1280 - 6 - 420);
        let bar = taskbar_rect(Edge::Top, 0, 0, 1280, 800, 1280, 52, 1.0);
        let r = start_rect(Edge::Top, false, bar, 0, 0, 1280, p, 1.0);
        assert_eq!(r.y, 58);
    }

    #[test]
    fn edge_anchors_sides_and_names_cover_all_four_edges() {
        for (edge, name, anchors, menu, start_ltr, start_rtl, notice_ltr, notice_rtl) in [
            (
                Edge::Bottom,
                "bottom",
                BarAnchors {
                    bottom: true,
                    top: false,
                    left: true,
                    right: true,
                },
                Edge::Top,
                Edge::Left,
                Edge::Right,
                Edge::Right,
                Edge::Left,
            ),
            (
                Edge::Top,
                "top",
                BarAnchors {
                    bottom: false,
                    top: true,
                    left: true,
                    right: true,
                },
                Edge::Bottom,
                Edge::Left,
                Edge::Right,
                Edge::Right,
                Edge::Left,
            ),
            (
                Edge::Left,
                "left",
                BarAnchors {
                    bottom: true,
                    top: true,
                    left: true,
                    right: false,
                },
                Edge::Right,
                Edge::Top,
                Edge::Top,
                Edge::Bottom,
                Edge::Bottom,
            ),
            (
                Edge::Right,
                "right",
                BarAnchors {
                    bottom: true,
                    top: true,
                    left: false,
                    right: true,
                },
                Edge::Left,
                Edge::Top,
                Edge::Top,
                Edge::Bottom,
                Edge::Bottom,
            ),
        ] {
            assert_eq!(edge.name(), name);
            assert_eq!(Edge::parse(name), Some(edge));
            assert_eq!(edge.bar_anchors(), anchors);
            assert_eq!(edge.menu_side(), menu);
            assert_eq!(edge.start_side(false), start_ltr);
            assert_eq!(edge.start_side(true), start_rtl);
            assert_eq!(edge.notice_side(false), notice_ltr);
            assert_eq!(edge.notice_side(true), notice_rtl);
        }
    }

    #[test]
    fn p2_p3_all_four_edges_and_start_stay_on_screen_at_100_150_200_scaling() {
        let cases = [
            (1280, 800, 1.0_f64),
            (853, 533, 1.5_f64),
            (640, 400, 2.0_f64),
        ];
        for (mw, mh, scale) in cases {
            let phys_w = (mw as f64 * scale).round() as i32;
            let phys_h = (mh as f64 * scale).round() as i32;
            for edge in [Edge::Bottom, Edge::Top, Edge::Left, Edge::Right] {
                let (bw, bh) = if edge.vertical() { (64, mh) } else { (mw, 52) };
                let bar = taskbar_rect(edge, 0, 0, mw, mh, bw, bh, scale);
                let place = start_placement(edge, mw, mh);
                let start = start_rect(edge, false, bar, 0, 0, mw, place, scale);

                // P2: taskbar spans its full edge and stays inside monitor bounds.
                if edge.vertical() {
                    assert_eq!(bar.h, phys_h, "vertical bar height for {edge:?} @ {scale}");
                } else {
                    assert_eq!(bar.w, phys_w, "horizontal bar width for {edge:?} @ {scale}");
                }
                assert!(
                    bar.x >= 0 && bar.y >= 0 && bar.x + bar.w <= phys_w && bar.y + bar.h <= phys_h
                );

                // P3: Start stays fully on screen and never overlaps the taskbar.
                assert!(
                    start.x >= 0
                        && start.y >= 0
                        && start.x + start.w <= phys_w
                        && start.y + start.h <= phys_h,
                    "Start out of bounds for {edge:?} @ {scale}: {start:?} in {phys_w}x{phys_h}"
                );
                let overlaps = start.x < bar.x + bar.w
                    && start.x + start.w > bar.x
                    && start.y < bar.y + bar.h
                    && start.y + start.h > bar.y;
                assert!(!overlaps, "Start overlapped taskbar for {edge:?} @ {scale}");
            }
        }
    }

    #[test]
    fn tray_stays_on_screen_across_all_edges_and_scales() {
        for &(scale, lw, lh) in &[(1.0, 1280, 720), (1.5, 853, 480), (2.0, 640, 360)] {
            let pw = (lw as f64 * scale).round() as i32;
            let ph = (lh as f64 * scale).round() as i32;
            for edge in [Edge::Bottom, Edge::Top, Edge::Left, Edge::Right] {
                let (bw, bh) = if edge.vertical() {
                    (edge.thickness(), lh)
                } else {
                    (lw, edge.thickness())
                };
                let bar = taskbar_rect(edge, 0, 0, lw, lh, bw, bh, scale);
                let place = tray_placement(edge, lw, lh);
                let tr = tray_rect(edge, false, bar, 0, 0, lw, lh, place, scale);
                assert!(tr.x >= 0, "{edge:?}@{scale}: x={}", tr.x);
                assert!(tr.y >= 0, "{edge:?}@{scale}: y={}", tr.y);
                assert!(
                    tr.x + tr.w <= pw,
                    "{edge:?}@{scale}: right={} > {pw}",
                    tr.x + tr.w
                );
                assert!(
                    tr.y + tr.h <= ph,
                    "{edge:?}@{scale}: bottom={} > {ph}",
                    tr.y + tr.h
                );
                assert!(tr.w > 0 && tr.h > 0, "{edge:?}@{scale}: empty rect");
            }
        }
    }

    #[test]
    fn window_size_clamps_for_150_and_200_percent_scaling() {
        // 100% on 1280x720 keeps preferred sizes unchanged.
        assert_eq!(window_size_for_screen(540, 560, 1280, 720), (540, 560));
        assert_eq!(window_size_for_screen(600, 620, 1280, 720), (600, 620));
        assert_eq!(window_size_for_screen(960, 600, 1280, 720), (960, 600));
        // 150% on 1280x720 (853x480 logical).
        assert_eq!(window_size_for_screen(540, 560, 853, 480), (540, 412));
        assert_eq!(window_size_for_screen(600, 620, 853, 480), (600, 412));
        assert_eq!(window_size_for_screen(960, 600, 853, 480), (829, 412));
        // 200% on 1280x720 (640x360 logical).
        assert_eq!(window_size_for_screen(540, 560, 640, 360), (540, 292));
        assert_eq!(window_size_for_screen(600, 620, 640, 360), (600, 292));
        assert_eq!(window_size_for_screen(960, 600, 640, 360), (616, 292));
        // Very small logical screens never panic or go non-positive.
        let (w, h) = window_size_for_screen(960, 600, 200, 150);
        assert_eq!((w, h), (200, 150));
    }
}
