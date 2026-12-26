// SPDX-License-Identifier: MPL-2.0
//! Phase 7 Tier 2 (P7-14): One-click auto-tiling with window stacks (tabbed tiles).
//!
//! Per-desktop toggle between `Floating` (default, familiar for Windows switchers) and
//! `AutoTile`, plus drag-to-stack so any window can be dropped onto another to form a
//! tabbed stack. Pure Rust, no GTK, no network, safe Rust only.

use crate::geometry::WorkArea;

/// Hard cap on tiled windows tracked on a single virtual desktop.
pub const MAX_TILED_WINDOWS_PER_DESKTOP: usize = 32;
/// Hard cap on virtual desktops tracked by `AutoTilingManager`.
pub const MAX_TILING_DESKTOPS: usize = 64;
/// Hard cap on tabbed windows inside one stack.
pub const MAX_STACK_TABS: usize = 12;
/// Default outer/inner gap between tiles in logical pixels.
pub const DEFAULT_TILE_GAP_PX: i32 = 8;
/// Maximum allowed gap between tiles in logical pixels.
pub const MAX_TILE_GAP_PX: i32 = 32;
/// Height of the stack tab strip when a tile holds 2 or more windows.
pub const STACK_TAB_BAR_HEIGHT_PX: i32 = 32;
/// Default master column width in basis points (55%).
pub const DEFAULT_MASTER_RATIO_BP: u16 = 5500;
pub const MIN_MASTER_RATIO_BP: u16 = 3000;
pub const MAX_MASTER_RATIO_BP: u16 = 7500;

/// Per-desktop layout mode. Always defaults to `Floating`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DesktopLayoutMode {
    #[default]
    Floating,
    AutoTile,
}

/// A single tile slot that can hold one window or a tabbed stack of windows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowStack {
    pub id: u64,
    pub window_ids: Vec<u64>,
    pub active_tab: usize,
}

impl WindowStack {
    pub fn single(id: u64, window_id: u64) -> Self {
        Self {
            id,
            window_ids: vec![window_id],
            active_tab: 0,
        }
    }

    pub fn is_stacked(&self) -> bool {
        self.window_ids.len() > 1
    }

    pub fn active_window_id(&self) -> Option<u64> {
        self.window_ids.get(self.active_tab).copied()
    }

    pub fn push_window(&mut self, window_id: u64) -> Result<(), String> {
        if let Some(pos) = self.window_ids.iter().position(|&w| w == window_id) {
            self.active_tab = pos;
            return Ok(());
        }
        if self.window_ids.len() >= MAX_STACK_TABS {
            return Err(format!("window stack reached max {MAX_STACK_TABS} tabs"));
        }
        self.window_ids.push(window_id);
        self.active_tab = self.window_ids.len() - 1;
        Ok(())
    }

    pub fn remove_window(&mut self, window_id: u64) -> bool {
        if let Some(pos) = self.window_ids.iter().position(|&w| w == window_id) {
            self.window_ids.remove(pos);
            if self.window_ids.is_empty() {
                self.active_tab = 0;
            } else if self.active_tab >= self.window_ids.len() {
                self.active_tab = self.window_ids.len() - 1;
            }
            return true;
        }
        false
    }

    pub fn select_tab(&mut self, index: usize) -> bool {
        if index < self.window_ids.len() {
            self.active_tab = index;
            true
        } else {
            false
        }
    }

    pub fn cycle_next(&mut self) -> Option<u64> {
        if self.window_ids.is_empty() {
            return None;
        }
        self.active_tab = (self.active_tab + 1) % self.window_ids.len();
        self.active_window_id()
    }

    /// Content geometry inside `outer`, reserving space for the tab bar when stacked.
    pub fn content_rect(&self, outer: WorkArea) -> WorkArea {
        if !self.is_stacked() {
            return outer;
        }
        if outer.width <= 0 || outer.height <= 0 {
            return WorkArea {
                x: outer.x,
                y: outer.y,
                width: 0,
                height: 0,
            };
        }
        let bar_h = STACK_TAB_BAR_HEIGHT_PX.min((outer.height - 1).max(0));
        WorkArea {
            x: outer.x,
            y: outer.y.saturating_add(bar_h),
            width: outer.width,
            height: (outer.height - bar_h).max(1),
        }
    }
}

/// Computed placement for one tile/stack in `AutoTile` mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TilePlacement {
    pub stack_id: u64,
    pub active_window_id: u64,
    pub tab_window_ids: Vec<u64>,
    pub outer_rect: WorkArea,
    pub content_rect: WorkArea,
    pub show_tab_bar: bool,
}

/// Auto-tiling state for one virtual desktop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesktopTilingState {
    pub desktop_id: u32,
    pub mode: DesktopLayoutMode,
    pub master_ratio_bp: u16,
    pub gap_px: i32,
    pub stacks: Vec<WindowStack>,
    next_stack_id: u64,
}

impl DesktopTilingState {
    pub fn new(desktop_id: u32) -> Self {
        Self {
            desktop_id,
            mode: DesktopLayoutMode::Floating,
            master_ratio_bp: DEFAULT_MASTER_RATIO_BP,
            gap_px: DEFAULT_TILE_GAP_PX,
            stacks: Vec::new(),
            next_stack_id: 1,
        }
    }

    /// One-click toggle between `Floating` and `AutoTile`.
    pub fn toggle_mode(&mut self) -> DesktopLayoutMode {
        self.mode = match self.mode {
            DesktopLayoutMode::Floating => DesktopLayoutMode::AutoTile,
            DesktopLayoutMode::AutoTile => DesktopLayoutMode::Floating,
        };
        self.mode
    }

    pub fn set_master_ratio_bp(&mut self, bp: u16) {
        self.master_ratio_bp = bp.clamp(MIN_MASTER_RATIO_BP, MAX_MASTER_RATIO_BP);
    }

    pub fn set_gap_px(&mut self, gap_px: i32) {
        self.gap_px = gap_px.clamp(0, MAX_TILE_GAP_PX);
    }

    pub fn total_windows(&self) -> usize {
        self.stacks.iter().map(|s| s.window_ids.len()).sum()
    }

    pub fn add_window(&mut self, window_id: u64) -> bool {
        if self
            .stacks
            .iter()
            .any(|s| s.window_ids.contains(&window_id))
        {
            return true;
        }
        if self.total_windows() >= MAX_TILED_WINDOWS_PER_DESKTOP {
            return false;
        }
        let sid = self.next_stack_id;
        self.next_stack_id = self.next_stack_id.saturating_add(1);
        self.stacks.push(WindowStack::single(sid, window_id));
        true
    }

    pub fn remove_window(&mut self, window_id: u64) -> bool {
        let mut removed = false;
        for stack in &mut self.stacks {
            if stack.remove_window(window_id) {
                removed = true;
                break;
            }
        }
        if removed {
            self.stacks.retain(|s| !s.window_ids.is_empty());
        }
        removed
    }

    /// Drag `dragged_win_id` onto `target_win_id` to stack them as tabs in the target tile.
    pub fn stack_window_onto(
        &mut self,
        dragged_win_id: u64,
        target_win_id: u64,
    ) -> Result<u64, String> {
        if dragged_win_id == target_win_id {
            return Err("cannot stack a window onto itself".into());
        }
        let target_stack_idx = self
            .stacks
            .iter()
            .position(|s| s.window_ids.contains(&target_win_id))
            .ok_or_else(|| "target window not present on desktop".to_string())?;

        // Check capacity before removing dragged_win_id from its current stack.
        let Some(target_stack) = self.stacks.get(target_stack_idx) else {
            return Err("target window stack not found".to_string());
        };
        let already_in_target = target_stack.window_ids.contains(&dragged_win_id);
        if !already_in_target && target_stack.window_ids.len() >= MAX_STACK_TABS {
            return Err(format!("window stack reached max {MAX_STACK_TABS} tabs"));
        }

        self.remove_window(dragged_win_id);
        // Re-locate target stack index after possible removal of an earlier empty stack.
        let target_stack = self
            .stacks
            .iter_mut()
            .find(|s| s.window_ids.contains(&target_win_id))
            .ok_or_else(|| "target stack disappeared".to_string())?;
        target_stack.push_window(dragged_win_id)?;
        Ok(target_stack.id)
    }

    /// Pull a window out of a multi-tab stack into its own tile.
    pub fn unstack_window(&mut self, window_id: u64) -> bool {
        let Some(stack_idx) = self
            .stacks
            .iter()
            .position(|s| s.window_ids.contains(&window_id) && s.is_stacked())
        else {
            return false;
        };
        if let Some(stack) = self.stacks.get_mut(stack_idx) {
            stack.remove_window(window_id);
        }
        let sid = self.next_stack_id;
        self.next_stack_id = self.next_stack_id.saturating_add(1);
        self.stacks
            .insert(stack_idx + 1, WindowStack::single(sid, window_id));
        true
    }

    /// Compute master-stack tile placements inside `area`.
    /// Returns an empty list in `Floating` mode so floating windows are never moved.
    pub fn layout(&self, area: WorkArea) -> Vec<TilePlacement> {
        if self.mode == DesktopLayoutMode::Floating
            || self.stacks.is_empty()
            || area.width <= 0
            || area.height <= 0
        {
            return Vec::new();
        }

        let gap = self
            .gap_px
            .clamp(0, MAX_TILE_GAP_PX)
            .min(area.width.saturating_sub(2).max(0) / 4)
            .min(area.height.saturating_sub(2).max(0) / 4);
        let inner_x = area.x.saturating_add(gap);
        let inner_y = area.y.saturating_add(gap);
        let inner_w = area.width.saturating_sub(gap.saturating_mul(2)).max(1);
        let inner_h = area.height.saturating_sub(gap.saturating_mul(2)).max(1);

        let mut out = Vec::with_capacity(self.stacks.len());
        if self.stacks.len() == 1 {
            let Some(s) = self.stacks.first() else {
                return out;
            };
            if let Some(active_id) = s.active_window_id() {
                let outer = WorkArea {
                    x: inner_x,
                    y: inner_y,
                    width: inner_w,
                    height: inner_h,
                };
                out.push(TilePlacement {
                    stack_id: s.id,
                    active_window_id: active_id,
                    tab_window_ids: s.window_ids.clone(),
                    outer_rect: outer,
                    content_rect: s.content_rect(outer),
                    show_tab_bar: s.is_stacked(),
                });
            }
            return out;
        }

        // Master column on the left, remaining stacks stacked vertically on the right.
        let usable_w = inner_w.saturating_sub(gap).max(2);
        let clamped_ratio = self
            .master_ratio_bp
            .clamp(MIN_MASTER_RATIO_BP, MAX_MASTER_RATIO_BP);
        let master_w = i32::try_from(
            ((i64::from(usable_w) * i64::from(clamped_ratio)) / 10_000)
                .clamp(1, i64::from(usable_w - 1)),
        )
        .unwrap_or(1);
        let side_w = usable_w.saturating_sub(master_w).max(1);
        let side_x = inner_x.saturating_add(master_w).saturating_add(gap);

        let Some(master) = self.stacks.first() else {
            return out;
        };
        if let Some(active_id) = master.active_window_id() {
            let outer = WorkArea {
                x: inner_x,
                y: inner_y,
                width: master_w,
                height: inner_h,
            };
            out.push(TilePlacement {
                stack_id: master.id,
                active_window_id: active_id,
                tab_window_ids: master.window_ids.clone(),
                outer_rect: outer,
                content_rect: master.content_rect(outer),
                show_tab_bar: master.is_stacked(),
            });
        }

        let side_count = i32::try_from(self.stacks.len().saturating_sub(1)).unwrap_or(i32::MAX);
        let side_gap = if side_count > 1 {
            gap.min((inner_h / (side_count * 4)).max(0))
        } else {
            0
        };
        let total_gaps = side_gap.saturating_mul((side_count - 1).max(0));
        let usable_h = inner_h.saturating_sub(total_gaps).max(side_count);
        let base_h = (usable_h / side_count).max(1);
        let bottom_y = inner_y.saturating_add(inner_h);

        let mut cursor_y = inner_y;
        for (i, stack) in self.stacks[1..].iter().enumerate() {
            let is_last = i + 1 == self.stacks.len() - 1;
            let remaining_h = bottom_y.saturating_sub(cursor_y).max(1);
            let h = if is_last {
                remaining_h
            } else {
                base_h.min(remaining_h)
            };
            if let Some(active_id) = stack.active_window_id() {
                let outer = WorkArea {
                    x: side_x,
                    y: cursor_y,
                    width: side_w,
                    height: h,
                };
                out.push(TilePlacement {
                    stack_id: stack.id,
                    active_window_id: active_id,
                    tab_window_ids: stack.window_ids.clone(),
                    outer_rect: outer,
                    content_rect: stack.content_rect(outer),
                    show_tab_bar: stack.is_stacked(),
                });
            }
            cursor_y = cursor_y.saturating_add(h).saturating_add(side_gap);
        }
        out
    }
}

/// Manages independent per-desktop auto-tiling state across all virtual desktops.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AutoTilingManager {
    desktops: Vec<DesktopTilingState>,
}

impl AutoTilingManager {
    pub fn try_desktop_mut(&mut self, desktop_id: u32) -> Option<&mut DesktopTilingState> {
        if let Some(idx) = self
            .desktops
            .iter()
            .position(|d| d.desktop_id == desktop_id)
        {
            return self.desktops.get_mut(idx);
        }
        if self.desktops.len() >= MAX_TILING_DESKTOPS {
            return None;
        }
        self.desktops.push(DesktopTilingState::new(desktop_id));
        self.desktops.last_mut()
    }

    pub fn desktop_mut(&mut self, desktop_id: u32) -> Option<&mut DesktopTilingState> {
        let idx = if let Some(idx) = self
            .desktops
            .iter()
            .position(|d| d.desktop_id == desktop_id)
        {
            idx
        } else if self.desktops.len() >= MAX_TILING_DESKTOPS {
            if let Some(evict) = self
                .desktops
                .iter()
                .position(|d| d.mode == DesktopLayoutMode::Floating && d.stacks.is_empty())
            {
                if let Some(slot) = self.desktops.get_mut(evict) {
                    *slot = DesktopTilingState::new(desktop_id);
                }
                evict
            } else {
                self.desktops.len().checked_sub(1)?
            }
        } else {
            let idx = self.desktops.len();
            self.desktops.push(DesktopTilingState::new(desktop_id));
            idx
        };
        self.desktops.get_mut(idx)
    }

    pub fn mode_for(&self, desktop_id: u32) -> DesktopLayoutMode {
        self.desktops
            .iter()
            .find(|d| d.desktop_id == desktop_id)
            .map(|d| d.mode)
            .unwrap_or(DesktopLayoutMode::Floating)
    }

    pub fn toggle_desktop(&mut self, desktop_id: u32) -> DesktopLayoutMode {
        self.desktop_mut(desktop_id)
            .map(DesktopTilingState::toggle_mode)
            .unwrap_or(DesktopLayoutMode::Floating)
    }
}

/// Reject zero, negative, or implausibly large unsettled DRM/Wayland work areas before tiling.
#[allow(dead_code)]
pub fn sanitize_tiling_work_area(area: WorkArea) -> Option<WorkArea> {
    if area.width <= 0 || area.height <= 0 || area.width > 32_768 || area.height > 32_768 {
        None
    } else {
        Some(area)
    }
}

/// TOCTOU-safe read of a persisted desktop tiling mode
/// (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY` + `fmeta` regular-file and size checks).
/// Falls back cleanly to `DesktopLayoutMode::Floating` on missing, symlinked, or corrupt files.
#[allow(dead_code)]
pub fn load_tiling_mode_from_file(path: &std::path::Path) -> DesktopLayoutMode {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Component;

    const MAX_MODE_BYTES: u64 = 64;
    let Some(raw) = path.to_str() else {
        return DesktopLayoutMode::Floating;
    };
    let vfs = format!("/{}", raw.trim_start_matches('/'));
    if !path.is_absolute()
        || raw.len() > 4096
        || raw.contains('\0')
        || raw.chars().any(|c| c.is_control())
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || raw.replace('\\', "/").split('/').any(|seg| seg == "..")
        || matches!(vfs.as_str(), "/dev" | "/proc" | "/sys")
        || vfs.starts_with("/dev/")
        || vfs.starts_with("/proc/")
        || vfs.starts_with("/sys/")
    {
        return DesktopLayoutMode::Floating;
    }
    for anc in path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc == std::path::Path::new("/") {
            break;
        }
        if let Ok(m) = std::fs::symlink_metadata(anc) {
            if m.file_type().is_symlink() || !m.is_dir() {
                return DesktopLayoutMode::Floating;
            }
        }
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return DesktopLayoutMode::Floating;
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_MODE_BYTES {
        return DesktopLayoutMode::Floating;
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
        return DesktopLayoutMode::Floating;
    };
    use std::os::unix::fs::PermissionsExt;
    let Ok(fmeta) = file.metadata() else {
        return DesktopLayoutMode::Floating;
    };
    if !fmeta.is_file() || fmeta.len() > MAX_MODE_BYTES || (fmeta.permissions().mode() & 0o444) == 0
    {
        return DesktopLayoutMode::Floating;
    }
    let mut buf = Vec::new();
    if file.take(MAX_MODE_BYTES + 1).read_to_end(&mut buf).is_err()
        || (buf.len() as u64) > MAX_MODE_BYTES
    {
        return DesktopLayoutMode::Floating;
    }
    let Ok(text) = String::from_utf8(buf) else {
        return DesktopLayoutMode::Floating;
    };
    match text.trim().to_ascii_lowercase().as_str() {
        "autotile" | "auto_tile" | "auto-tile" => DesktopLayoutMode::AutoTile,
        _ => DesktopLayoutMode::Floating,
    }
}

/// TOCTOU-safe atomic save of desktop tiling mode; fails closed on read-only Live USB dirs
/// with zero partial `.tmp` files and clean offline copy (no raw user paths).
#[allow(dead_code)]
pub fn save_tiling_mode_atomic(
    path: &std::path::Path,
    mode: DesktopLayoutMode,
) -> Result<(), &'static str> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Component;

    let Some(raw) = path.to_str() else {
        return Err("Auto-tiling settings path is invalid.");
    };
    use std::os::unix::fs::PermissionsExt;
    let vfs = format!("/{}", raw.trim_start_matches('/'));
    if !path.is_absolute()
        || raw.len() > 4096
        || raw.contains('\0')
        || raw.chars().any(|c| c.is_control())
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || raw.replace('\\', "/").split('/').any(|seg| seg == "..")
        || matches!(vfs.as_str(), "/dev" | "/proc" | "/sys")
        || vfs.starts_with("/dev/")
        || vfs.starts_with("/proc/")
        || vfs.starts_with("/sys/")
    {
        return Err("Auto-tiling settings path is invalid.");
    }
    let Some(parent) = path.parent() else {
        return Err("Auto-tiling settings folder is unavailable.");
    };
    for anc in path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc == std::path::Path::new("/") {
            break;
        }
        if let Ok(m) = std::fs::symlink_metadata(anc) {
            if m.file_type().is_symlink() || !m.is_dir() {
                return Err("Auto-tiling settings folder is not a safe local directory.");
            }
        }
    }
    if let Ok(pm) = std::fs::symlink_metadata(parent) {
        if (pm.permissions().mode() & 0o222) == 0 {
            return Err("Storage is read-only. Tiling mode stays active for this session only.");
        }
    }
    if let Ok(m) = std::fs::symlink_metadata(path) {
        if m.file_type().is_symlink() || !m.is_file() {
            return Err("Auto-tiling settings file is not a regular local file.");
        }
    }
    const O_NOFOLLOW: i32 = 0x20000;
    const O_CLOEXEC: i32 = 0x80000;
    const O_NOCTTY: i32 = 0x100;
    let tmp = parent.join(format!(".wcos-tiling.tmp.{}", std::process::id()));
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
            return Err("Storage is read-only. Tiling mode stays active for this session only.");
        }
        Err(_) => {
            return Err("Could not save tiling mode. Changes stay active for this session only.");
        }
    };
    let val = match mode {
        DesktopLayoutMode::Floating => "floating",
        DesktopLayoutMode::AutoTile => "auto_tile",
    };
    if f.write_all(val.as_bytes()).is_err() || f.sync_all().is_err() {
        drop(f);
        let _ = std::fs::remove_file(&tmp);
        return Err("Could not save tiling mode. Changes stay active for this session only.");
    }
    drop(f);
    if std::fs::rename(&tmp, path).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err("Could not save tiling mode. Changes stay active for this session only.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::geometry::{work_area, Edge};

    fn overlaps(a: WorkArea, b: WorkArea) -> bool {
        a.x < b.x + b.width && a.x + a.width > b.x && a.y < b.y + b.height && a.y + a.height > b.y
    }

    #[test]
    fn defaults_to_floating_and_toggles_per_desktop_independently() {
        let mut mgr = AutoTilingManager::default();
        assert_eq!(mgr.mode_for(1), DesktopLayoutMode::Floating);
        assert_eq!(mgr.mode_for(2), DesktopLayoutMode::Floating);

        assert_eq!(mgr.toggle_desktop(2), DesktopLayoutMode::AutoTile);
        assert_eq!(mgr.mode_for(1), DesktopLayoutMode::Floating);
        assert_eq!(mgr.mode_for(2), DesktopLayoutMode::AutoTile);
    }

    #[test]
    fn auto_tile_produces_non_overlapping_master_stack_rects_inside_work_area() {
        let area = work_area(1920, 1080, Edge::Bottom);
        let mut desk = DesktopTilingState::new(1);
        desk.add_window(1);
        desk.add_window(2);
        desk.add_window(3);
        desk.add_window(4);

        // Floating mode does not override window geometry.
        assert!(desk.layout(area).is_empty());

        desk.toggle_mode();
        let placements = desk.layout(area);
        assert_eq!(placements.len(), 4);
        for (i, p) in placements.iter().enumerate() {
            let r = p.outer_rect;
            assert!(r.width > 0 && r.height > 0);
            assert!(r.x >= area.x && r.y >= area.y);
            assert!(r.x + r.width <= area.x + area.width);
            assert!(r.y + r.height <= area.y + area.height);
            assert!(!p.show_tab_bar);
            for other in &placements[i + 1..] {
                assert!(!overlaps(r, other.outer_rect));
            }
        }
    }

    #[test]
    fn drag_to_stack_creates_tabs_and_unstack_restores_separate_tile() {
        let area = work_area(1280, 720, Edge::Bottom);
        let mut desk = DesktopTilingState::new(1);
        desk.toggle_mode();
        desk.add_window(10);
        desk.add_window(20);
        desk.add_window(30);

        let stack_id = desk.stack_window_onto(20, 10).unwrap();
        let placements = desk.layout(area);
        assert_eq!(placements.len(), 2);
        let stacked = placements.iter().find(|p| p.stack_id == stack_id).unwrap();
        assert!(stacked.show_tab_bar);
        assert_eq!(stacked.tab_window_ids, vec![10, 20]);
        assert_eq!(stacked.active_window_id, 20);
        assert_eq!(
            stacked.content_rect.height,
            stacked.outer_rect.height - STACK_TAB_BAR_HEIGHT_PX
        );

        assert_eq!(desk.stacks[0].cycle_next(), Some(10));
        assert!(desk.unstack_window(20));
        assert_eq!(desk.layout(area).len(), 3);
    }

    #[test]
    fn content_rect_and_layout_fail_closed_on_zero_area() {
        let mut s = WindowStack::single(1, 10);
        s.push_window(20).unwrap();
        let zero = WorkArea {
            x: 0,
            y: 0,
            width: 0,
            height: 0,
        };
        assert_eq!(s.content_rect(zero), zero);

        let mut dt = DesktopTilingState::new(1);
        dt.toggle_mode();
        dt.add_window(10);
        assert!(dt.layout(zero).is_empty());
    }

    #[test]
    fn strict_parity_caps_desktops_and_avoids_coordinate_overflow() {
        let mut mgr = AutoTilingManager::default();
        for id in 0..MAX_TILING_DESKTOPS as u32 {
            assert!(mgr.try_desktop_mut(id).is_some());
        }
        assert!(mgr.try_desktop_mut(9999).is_none());

        let mut dt = DesktopTilingState::new(1);
        dt.toggle_mode();
        dt.set_gap_px(999);
        assert_eq!(dt.gap_px, MAX_TILE_GAP_PX);
        dt.add_window(1);
        dt.add_window(2);
        let extreme = WorkArea {
            x: i32::MAX - 10,
            y: i32::MAX - 10,
            width: 1920,
            height: 1080,
        };
        let placements = dt.layout(extreme);
        assert_eq!(placements.len(), 2);
        assert!(placements
            .iter()
            .all(|p| p.outer_rect.width >= 1 && p.outer_rect.height >= 1));
    }

    #[test]
    fn baremetal_auto_tiling_unsettled_geometry_and_readonly_state_fail_closed() {
        use std::os::unix::fs::PermissionsExt;
        assert!(sanitize_tiling_work_area(WorkArea {
            x: 0,
            y: 0,
            width: 0,
            height: 720
        })
        .is_none());
        assert!(sanitize_tiling_work_area(WorkArea {
            x: 0,
            y: 0,
            width: 1280,
            height: -5
        })
        .is_none());
        assert!(sanitize_tiling_work_area(WorkArea {
            x: 0,
            y: 0,
            width: 50_000,
            height: 720
        })
        .is_none());
        assert!(sanitize_tiling_work_area(WorkArea {
            x: 0,
            y: 0,
            width: 1920,
            height: 1080
        })
        .is_some());

        let dir = std::env::temp_dir().join(format!("wcos-at-ro-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("tiling.conf");
        save_tiling_mode_atomic(&f, DesktopLayoutMode::AutoTile).unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        assert_eq!(load_tiling_mode_from_file(&f), DesktopLayoutMode::AutoTile);
        let err = save_tiling_mode_atomic(&dir.join("out.conf"), DesktopLayoutMode::Floating)
            .unwrap_err();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(err.contains("this session only"));
        assert!(!err.contains("wcos-at-ro"));

        let link = dir.join("link.conf");
        let _ = std::os::unix::fs::symlink(&f, &link);
        assert_eq!(
            load_tiling_mode_from_file(&link),
            DesktopLayoutMode::Floating
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
