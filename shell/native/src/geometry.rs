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

/// Maximum byte length accepted by `Edge::parse`.
pub const MAX_EDGE_PARSE_BYTES: usize = 32;
/// Maximum display scale factor accepted by physical-pixel rect calculations.
pub const MAX_SCALE_FACTOR: f64 = 8.0;

/// Convert a finite `f64` (truncated toward zero) to `i32` with saturation
/// using IEEE-754 bit extraction and checked integer conversions (zero `as`).
pub fn trunc_f64_to_i32(v: f64) -> i32 {
    if !v.is_finite() {
        return if v.is_nan() {
            0
        } else if v.is_sign_negative() {
            i32::MIN
        } else {
            i32::MAX
        };
    }
    let clamped = v.trunc().clamp(f64::from(i32::MIN), f64::from(i32::MAX));
    let bits = clamped.to_bits();
    let neg = (bits >> 63) != 0;
    let exp_bits = (bits >> 52) & 0x7ff;
    if exp_bits < 1023 {
        return 0;
    }
    let exp = exp_bits - 1023;
    let mantissa = (bits & ((1u64 << 52) - 1)) | (1u64 << 52);
    let shift = 52u64.saturating_sub(exp);
    let mag = if shift >= 64 { 0 } else { mantissa >> shift };
    if neg {
        if mag >= (1u64 << 31) {
            i32::MIN
        } else {
            -i32::try_from(mag).unwrap_or(i32::MAX)
        }
    } else {
        i32::try_from(mag).unwrap_or(i32::MAX)
    }
}

/// Round a finite `f64` to the nearest `i32` with saturation (zero `as`).
pub fn round_f64_to_i32(v: f64) -> i32 {
    trunc_f64_to_i32(v.round())
}

/// Round a finite `f64` to the nearest `u16` clamped to `0..=u16::MAX` (zero `as`).
pub fn round_f64_to_u16(v: f64) -> u16 {
    if !v.is_finite() || v <= 0.0 {
        return 0;
    }
    let n = round_f64_to_i32(v.clamp(0.0, f64::from(u16::MAX)));
    u16::try_from(n).unwrap_or(u16::MAX)
}

impl Edge {
    pub fn parse(s: &str) -> Option<Edge> {
        if s.len() > MAX_EDGE_PARSE_BYTES
            || s.contains('\0')
            || s.chars()
                .any(|c| c.is_control() && !matches!(c, ' ' | '\t'))
        {
            return None;
        }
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
            screen_w
                .saturating_sub(thick)
                .saturating_sub(gap)
                .saturating_sub(side_margin),
            screen_h.saturating_sub(2 * side_margin),
        )
    } else {
        (
            screen_w.saturating_sub(2 * side_margin),
            screen_h
                .saturating_sub(thick)
                .saturating_sub(gap)
                .saturating_sub(side_margin),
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
        scale.clamp(0.25, MAX_SCALE_FACTOR)
    } else {
        1.0
    };
    let px = round_f64_to_i32;
    let (lx, ly, lw, lh) = match edge {
        Edge::Bottom => (
            mon_x,
            mon_y.saturating_add(mon_h).saturating_sub(alloc_h),
            mon_w,
            alloc_h,
        ),
        Edge::Top => (mon_x, mon_y, mon_w, alloc_h),
        Edge::Left => (mon_x, mon_y, alloc_w, mon_h),
        Edge::Right => (
            mon_x.saturating_add(mon_w).saturating_sub(alloc_w),
            mon_y,
            alloc_w,
            mon_h,
        ),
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
        scale.clamp(0.25, MAX_SCALE_FACTOR)
    } else {
        1.0
    };
    let px = round_f64_to_i32;
    let gap = px(place.gap as f64 * s);
    let side = px(place.side_margin as f64 * s);
    let w = px(place.width as f64 * s);
    let h = px(place.height as f64 * s);
    let (mx, my) = (px(mon_x as f64 * s), px(mon_y as f64 * s));
    let mw = px((mon_x + mon_w) as f64 * s) - mx;
    let (x, y) = match edge {
        Edge::Bottom => {
            let x = if rtl { mx + mw - side - w } else { mx + side };
            (x, bar.y - gap - h)
        }
        Edge::Top => {
            let x = if rtl { mx + mw - side - w } else { mx + side };
            (x, bar.y + bar.h + gap)
        }
        Edge::Left => (bar.x + bar.w + gap, my + side),
        Edge::Right => (bar.x - gap - w, my + side),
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
            screen_w
                .saturating_sub(thick)
                .saturating_sub(gap)
                .saturating_sub(side_margin),
            screen_h.saturating_sub(2 * side_margin),
        )
    } else {
        (
            screen_w.saturating_sub(2 * side_margin),
            screen_h
                .saturating_sub(thick)
                .saturating_sub(gap)
                .saturating_sub(side_margin),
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
        scale.clamp(0.25, MAX_SCALE_FACTOR)
    } else {
        1.0
    };
    let px = round_f64_to_i32;
    let gap = px(place.gap as f64 * s);
    let side = px(place.side_margin as f64 * s);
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
    let max_h = if screen_h >= 240 {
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
        scale.clamp(0.25, MAX_SCALE_FACTOR)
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
    let px = |v: f64| round_f64_to_i32(v * s);
    let clean = |v: f64| if v.is_finite() { v } else { 0.0 };
    let (x, y, w, h) = (clean(item.0), clean(item.1), clean(item.2), clean(item.3));
    let (x0, y0) = (px(ox as f64 + x), px(oy as f64 + y));
    Rect {
        x: x0,
        y: y0,
        w: px(ox as f64 + x + w) - x0,
        h: px(oy as f64 + y + h) - y0,
    }
}

/// Usable desktop area after reserving the taskbar exclusive zone (P7-01).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkArea {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

/// Compute the desktop work area for a logical screen size and taskbar edge.
pub fn work_area(screen_w: i32, screen_h: i32, edge: Edge) -> WorkArea {
    let t = edge.thickness();
    match edge {
        Edge::Bottom => WorkArea {
            x: 0,
            y: 0,
            width: screen_w.max(1),
            height: screen_h.saturating_sub(t).max(1),
        },
        Edge::Top => WorkArea {
            x: 0,
            y: t.min(screen_h.saturating_sub(1)),
            width: screen_w.max(1),
            height: screen_h.saturating_sub(t).max(1),
        },
        Edge::Left => WorkArea {
            x: t.min(screen_w.saturating_sub(1)),
            y: 0,
            width: screen_w.saturating_sub(t).max(1),
            height: screen_h.max(1),
        },
        Edge::Right => WorkArea {
            x: 0,
            y: 0,
            width: screen_w.saturating_sub(t).max(1),
            height: screen_h.max(1),
        },
    }
}

/// Built-in Phase 7 snap layouts offered by the hover picker (P7-01).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapLayout {
    Halves,
    TwoThirds,
    ThreeColumns,
    LeftHalfRightQuarters,
    FourQuarters,
    CenterFocus,
}

/// All 6 built-in snap layouts in picker display order.
pub const SNAP_LAYOUTS: &[SnapLayout] = &[
    SnapLayout::Halves,
    SnapLayout::TwoThirds,
    SnapLayout::ThreeColumns,
    SnapLayout::LeftHalfRightQuarters,
    SnapLayout::FourQuarters,
    SnapLayout::CenterFocus,
];

/// One concrete snap zone rectangle inside a `WorkArea`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapZone {
    pub layout: SnapLayout,
    pub index: u8,
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

impl SnapLayout {
    pub fn index(self) -> u8 {
        match self {
            SnapLayout::Halves => 0,
            SnapLayout::TwoThirds => 1,
            SnapLayout::ThreeColumns => 2,
            SnapLayout::LeftHalfRightQuarters => 3,
            SnapLayout::FourQuarters => 4,
            SnapLayout::CenterFocus => 5,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            SnapLayout::Halves => "Split 50 / 50",
            SnapLayout::TwoThirds => "Split 67 / 33",
            SnapLayout::ThreeColumns => "Three columns",
            SnapLayout::LeftHalfRightQuarters => "Half + two quarters",
            SnapLayout::FourQuarters => "Four quarters",
            SnapLayout::CenterFocus => "Center focus 25 / 50 / 25",
        }
    }

    /// Compute exact non-overlapping zone rectangles tiling `area`.
    pub fn zones(self, area: WorkArea) -> Vec<SnapZone> {
        let (x, y, w, h) = (area.x, area.y, area.width.max(4), area.height.max(4));
        let half_w = w / 2;
        let rem_w = w - half_w;
        let half_h = h / 2;
        let rem_h = h - half_h;
        let make = |index: u8, zx: i32, zy: i32, zw: i32, zh: i32| SnapZone {
            layout: self,
            index,
            x: zx,
            y: zy,
            width: zw.max(1),
            height: zh.max(1),
        };
        match self {
            SnapLayout::Halves => vec![make(0, x, y, half_w, h), make(1, x + half_w, y, rem_w, h)],
            SnapLayout::TwoThirds => {
                let major = i32::try_from((i64::from(w) * 2) / 3).unwrap_or(w);
                let minor = w - major;
                vec![make(0, x, y, major, h), make(1, x + major, y, minor, h)]
            }
            SnapLayout::ThreeColumns => {
                let c1 = w / 3;
                let c2 = w / 3;
                let c3 = w - c1 - c2;
                vec![
                    make(0, x, y, c1, h),
                    make(1, x + c1, y, c2, h),
                    make(2, x + c1 + c2, y, c3, h),
                ]
            }
            SnapLayout::LeftHalfRightQuarters => vec![
                make(0, x, y, half_w, h),
                make(1, x + half_w, y, rem_w, half_h),
                make(2, x + half_w, y + half_h, rem_w, rem_h),
            ],
            SnapLayout::FourQuarters => vec![
                make(0, x, y, half_w, half_h),
                make(1, x + half_w, y, rem_w, half_h),
                make(2, x, y + half_h, half_w, rem_h),
                make(3, x + half_w, y + half_h, rem_w, rem_h),
            ],
            SnapLayout::CenterFocus => {
                let side = w / 4;
                let mid = w - side * 2;
                vec![
                    make(0, x, y, side, h),
                    make(1, x + side, y, mid, h),
                    make(2, x + side + mid, y, side, h),
                ]
            }
        }
    }
}

/// Clamped screen-space geometry of the Snap Layouts hover picker popup (P7-01).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapPickerPopup {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

pub const SNAP_PICKER_WIDTH: i32 = 348;
pub const SNAP_PICKER_HEIGHT: i32 = 164;

/// State machine for the Snap Layouts hover picker (P7-01).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SnapPickerState {
    pub open: bool,
    pub target_window_id: Option<u64>,
    pub popup: Option<SnapPickerPopup>,
    pub hovered: Option<(SnapLayout, u8)>,
}

impl SnapPickerState {
    /// Open the hover picker anchored near `(anchor_x, anchor_y)`, clamped inside `area`.
    pub fn open_for_window(
        &mut self,
        window_id: u64,
        anchor_x: i32,
        anchor_y: i32,
        area: WorkArea,
    ) {
        let pw = SNAP_PICKER_WIDTH.min(area.width.max(1));
        let ph = SNAP_PICKER_HEIGHT.min(area.height.max(1));
        let max_x = area.x.saturating_add(area.width.saturating_sub(pw).max(0));
        let max_y = area.y.saturating_add(area.height.saturating_sub(ph).max(0));
        let px = anchor_x.saturating_sub(pw / 2).clamp(area.x, max_x);
        let py = anchor_y.saturating_add(8).clamp(area.y, max_y);
        self.open = true;
        self.target_window_id = Some(window_id);
        self.popup = Some(SnapPickerPopup {
            x: px,
            y: py,
            width: pw,
            height: ph,
        });
        self.hovered = None;
    }

    pub fn set_hover(&mut self, layout: SnapLayout, zone_index: u8) {
        if self.open {
            self.hovered = Some((layout, zone_index));
        }
    }

    /// Resolve the currently hovered zone into a concrete `SnapZone` and close the picker.
    pub fn confirm_hover(&mut self, area: WorkArea) -> Option<(u64, SnapZone)> {
        if !self.open {
            return None;
        }
        let win_id = self.target_window_id?;
        let (layout, idx) = self.hovered?;
        let zone = layout.zones(area).into_iter().find(|z| z.index == idx)?;
        self.dismiss();
        Some((win_id, zone))
    }

    pub fn dismiss(&mut self) {
        self.open = false;
        self.target_window_id = None;
        self.popup = None;
        self.hovered = None;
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

    #[test]
    fn p7_snap_layouts_tile_work_area_without_overlap_or_gaps() {
        let area = work_area(1920, 1080, Edge::Bottom);
        assert_eq!(
            area,
            WorkArea {
                x: 0,
                y: 0,
                width: 1920,
                height: 1028
            }
        );
        for &layout in SNAP_LAYOUTS {
            let zones = layout.zones(area);
            assert!(zones.len() >= 2);
            let total_area: i64 = zones
                .iter()
                .map(|z| i64::from(z.width) * i64::from(z.height))
                .sum();
            assert_eq!(
                total_area,
                i64::from(area.width) * i64::from(area.height),
                "layout {layout:?}"
            );
            for z in &zones {
                assert!(z.x >= area.x && z.y >= area.y);
                assert!(z.x + z.width <= area.x + area.width);
                assert!(z.y + z.height <= area.y + area.height);
            }
        }
    }

    #[test]
    fn p7_snap_picker_clamps_inside_work_area_and_confirms_zone() {
        let area = work_area(1280, 720, Edge::Bottom);
        let mut picker = SnapPickerState::default();
        picker.open_for_window(42, 1275, 715, area);
        assert!(picker.open);
        let pop = picker.popup.unwrap();
        assert!(pop.x >= area.x && pop.x + pop.width <= area.x + area.width);
        assert!(pop.y >= area.y && pop.y + pop.height <= area.y + area.height);
        picker.set_hover(SnapLayout::FourQuarters, 3);
        let (win_id, zone) = picker.confirm_hover(area).unwrap();
        assert_eq!(win_id, 42);
        assert_eq!(zone.layout, SnapLayout::FourQuarters);
        assert_eq!(zone.index, 3);
        assert!(!picker.open);
    }

    #[test]
    fn saturating_geometry_and_edge_parse_bounds() {
        assert_eq!(Edge::parse(&"bottom".repeat(10)), None);
        assert_eq!(Edge::parse("bottom\0"), None);
        let p = start_placement(Edge::Bottom, i32::MIN, i32::MIN);
        assert!(p.width >= 1 && p.height >= 1);
        let wa = work_area(i32::MIN, i32::MIN, Edge::Top);
        assert!(wa.width >= 1 && wa.height >= 1);
        let big = WorkArea {
            x: 0,
            y: 0,
            width: i32::MAX,
            height: 1000,
        };
        let zones = SnapLayout::TwoThirds.zones(big);
        assert_eq!(zones.len(), 2);
        assert!(zones[0].width > 0 && zones[1].width > 0);
        let mut picker = SnapPickerState::default();
        picker.open_for_window(1, i32::MAX, i32::MAX, big);
        assert!(picker.open);
        let r = popup_item_rect(
            Edge::Bottom,
            Rect {
                x: 0,
                y: 0,
                w: 1280,
                h: 720,
            },
            (1280, 52),
            (f64::NAN, f64::INFINITY, 10.0, 10.0),
            1.0,
        );
        assert_eq!((r.w, r.h), (10, 10));
        assert_eq!(Edge::parse("bottom\n"), None);
        let clamped_bar = taskbar_rect(Edge::Bottom, 0, 0, 1920, 1080, 1920, 52, 1e300);
        assert!(clamped_bar.w > 0 && clamped_bar.h > 0);
    }

    #[test]
    fn baremetal_screens_fractional_hidpi_and_multimonitor_stay_in_bounds() {
        // Bare-metal physical screens (1024x600, 1280x720, 1366x768, 1920x1080)
        // at 100%, 125%, 150%, 175%, and 200% scaling across primary & offset monitors.
        let screens = [(1024, 600), (1280, 720), (1366, 768), (1920, 1080)];
        let scales = [1.0_f64, 1.25, 1.5, 1.75, 2.0];
        let origins = [(0, 0), (1920, 0), (-1280, 120)];

        for &(phys_w, phys_h) in &screens {
            for &scale in &scales {
                let lw = ((phys_w as f64) / scale).floor() as i32;
                let lh = ((phys_h as f64) / scale).floor() as i32;
                let wa = work_area(lw, lh, Edge::Bottom);

                // OOBE (580x620) and System Check (560x520) dialogs stay strictly inside work area.
                for &(pw, ph) in &[(580, 620), (560, 520), (540, 560)] {
                    let (w, h) = window_size_for_screen(pw, ph, lw, lh);
                    assert!(
                        w >= 1 && w <= lw && h >= 1 && h <= wa.height,
                        "dialog ({pw}x{ph}) -> ({w}x{h}) exceeded work area ({lw}x{}) for {phys_w}x{phys_h}@{scale}",
                        wa.height
                    );
                }

                // Taskbar, Start menu, and Tray/Quick Settings flyout across all 4 edges & multi-monitor origins.
                for &(mx, my) in &origins {
                    let px_x0 = (mx as f64 * scale).round() as i32;
                    let px_y0 = (my as f64 * scale).round() as i32;
                    let px_x1 = ((mx + lw) as f64 * scale).round() as i32;
                    let px_y1 = ((my + lh) as f64 * scale).round() as i32;

                    for edge in [Edge::Bottom, Edge::Top, Edge::Left, Edge::Right] {
                        let (bw, bh) = if edge.vertical() {
                            (edge.thickness(), lh)
                        } else {
                            (lw, edge.thickness())
                        };
                        let bar = taskbar_rect(edge, mx, my, lw, lh, bw, bh, scale);
                        assert!(
                            bar.x >= px_x0 && bar.y >= px_y0 && bar.x + bar.w <= px_x1 && bar.y + bar.h <= px_y1,
                            "bar out of bounds for {phys_w}x{phys_h}@{scale} origin=({mx},{my}) edge={edge:?}: {bar:?}"
                        );

                        let sp = start_placement(edge, lw, lh);
                        let sr = start_rect(edge, false, bar, mx, my, lw, sp, scale);
                        assert!(
                            sr.w > 0 && sr.h > 0 && sr.x >= px_x0 && sr.y >= px_y0 && sr.x + sr.w <= px_x1 && sr.y + sr.h <= px_y1,
                            "Start out of bounds for {phys_w}x{phys_h}@{scale} origin=({mx},{my}) edge={edge:?}: {sr:?}"
                        );
                        let start_overlaps = sr.x < bar.x + bar.w
                            && sr.x + sr.w > bar.x
                            && sr.y < bar.y + bar.h
                            && sr.y + sr.h > bar.y;
                        assert!(
                            !start_overlaps,
                            "Start overlapped bar for {phys_w}x{phys_h}@{scale} edge={edge:?}"
                        );

                        let tp = tray_placement(edge, lw, lh);
                        let tr = tray_rect(edge, false, bar, mx, my, lw, lh, tp, scale);
                        assert!(
                            tr.w > 0 && tr.h > 0 && tr.x >= px_x0 && tr.y >= px_y0 && tr.x + tr.w <= px_x1 && tr.y + tr.h <= px_y1,
                            "Tray out of bounds for {phys_w}x{phys_h}@{scale} origin=({mx},{my}) edge={edge:?}: {tr:?}"
                        );
                        let tray_overlaps = tr.x < bar.x + bar.w
                            && tr.x + tr.w > bar.x
                            && tr.y < bar.y + bar.h
                            && tr.y + tr.h > bar.y;
                        assert!(
                            !tray_overlaps,
                            "Tray overlapped bar for {phys_w}x{phys_h}@{scale} edge={edge:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn ieee_f64_conversions_match_rounding_truncation_and_saturation() {
        assert_eq!(trunc_f64_to_i32(0.0), 0);
        assert_eq!(trunc_f64_to_i32(-0.0), 0);
        assert_eq!(trunc_f64_to_i32(0.9), 0);
        assert_eq!(trunc_f64_to_i32(-0.9), 0);
        assert_eq!(trunc_f64_to_i32(42.7), 42);
        assert_eq!(trunc_f64_to_i32(-42.7), -42);
        assert_eq!(trunc_f64_to_i32(f64::NAN), 0);
        assert_eq!(trunc_f64_to_i32(f64::INFINITY), i32::MAX);
        assert_eq!(trunc_f64_to_i32(f64::NEG_INFINITY), i32::MIN);
        assert_eq!(trunc_f64_to_i32(f64::from(i32::MAX)), i32::MAX);
        assert_eq!(trunc_f64_to_i32(f64::from(i32::MIN)), i32::MIN);
        assert_eq!(round_f64_to_i32(1920.0 * 1.5), 2880);
        assert_eq!(round_f64_to_i32(-3.6), -4);
        assert_eq!(round_f64_to_u16(-5.0), 0);
        assert_eq!(round_f64_to_u16(f64::NAN), 0);
        assert_eq!(round_f64_to_u16(359.6), 360);
        assert_eq!(round_f64_to_u16(99_999.0), u16::MAX);
    }
}
