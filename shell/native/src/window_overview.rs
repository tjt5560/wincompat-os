// SPDX-License-Identifier: MPL-2.0
//! Phase 7 Tier 2 (P7-12): Window overview — scaled thumbnails of all open windows,
//! grouped by virtual desktop, opened from a taskbar button, shortcut, or hot corner.
//!
//! Pure Rust, no GTK, no network, safe Rust only. Respects `reduce_motion` by setting
//! animation duration to 0 ms when reduced motion is active.

use std::path::{Component, Path};

use crate::geometry::WorkArea;
use crate::text::{clean_app_id, clean_title};

/// Hard cap on windows laid out in overview so a runaway app cannot exhaust memory.
pub const MAX_OVERVIEW_WINDOWS: usize = 64;
/// Hard cap on virtual desktops shown in the overview strip.
pub const MAX_OVERVIEW_DESKTOPS: usize = 16;
/// Hard cap on thumbnail output path bytes.
pub const MAX_THUMBNAIL_PATH_BYTES: usize = 4096;
/// Default overview open/close animation duration in milliseconds when motion is enabled.
pub const OVERVIEW_ANIMATION_MS: u16 = 150;
/// Outer padding and inter-card gap in logical pixels.
pub const OVERVIEW_PADDING_PX: i32 = 24;
pub const OVERVIEW_GAP_PX: i32 = 16;
/// Minimum thumbnail card width/height in logical pixels when space allows.
pub const MIN_CARD_WIDTH_PX: i32 = 96;
pub const MIN_CARD_HEIGHT_PX: i32 = 64;

/// How the user opened the window overview.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverviewTrigger {
    TaskbarButton,
    Shortcut,
    HotCorner,
}

/// Where a window card's thumbnail pixels come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThumbnailSource {
    /// Captured from the Wayland compositor (e.g. wlr-screencopy / ext-image-copy-capture).
    CompositorCapture { width: u32, height: u32 },
    /// Fallback when the compositor has not delivered a frame yet (e.g. minimized window).
    Placeholder,
}

/// Input descriptor for a single open window shown in the overview.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverviewWindowInput {
    pub window_id: u64,
    pub desktop_id: u32,
    pub title: String,
    pub app_id: String,
    pub minimized: bool,
    pub always_on_top: bool,
    pub thumbnail: ThumbnailSource,
}

/// Positioned thumbnail card produced by the overview layout engine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverviewWindowCard {
    pub window_id: u64,
    pub desktop_id: u32,
    pub title: String,
    pub app_id: String,
    pub minimized: bool,
    pub always_on_top: bool,
    pub rect: WorkArea,
    pub thumbnail: ThumbnailSource,
}

/// Windows grouped under one virtual desktop in the overview.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesktopOverviewGroup {
    pub desktop_id: u32,
    pub desktop_name: String,
    pub active: bool,
    pub cards: Vec<OverviewWindowCard>,
}

/// Complete computed overview frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverviewLayout {
    pub animation_ms: u16,
    pub groups: Vec<DesktopOverviewGroup>,
}

/// Interactive state for the window overview overlay.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OverviewState {
    pub open: bool,
    pub trigger: Option<OverviewTrigger>,
    pub reduce_motion: bool,
    pub filter_desktop_id: Option<u32>,
    pub selected_window_id: Option<u64>,
    pub groups: Vec<DesktopOverviewGroup>,
}

/// Compute the animation duration in milliseconds respecting `reduce_motion`.
pub fn overview_animation_ms(reduce_motion: bool) -> u16 {
    if reduce_motion {
        0
    } else {
        OVERVIEW_ANIMATION_MS
    }
}

/// Compute a responsive, non-overlapping grid of scaled thumbnail rects inside `area`.
///
/// Every returned `WorkArea` stays strictly inside `area` with non-negative dimensions.
pub fn layout_thumbnail_grid(count: usize, area: WorkArea) -> Vec<WorkArea> {
    let capped = count.min(MAX_OVERVIEW_WINDOWS);
    if capped == 0 || area.width <= 0 || area.height <= 0 {
        return Vec::new();
    }

    let pad_x = OVERVIEW_PADDING_PX.min((area.width - 1).max(0) / 4);
    let pad_y = OVERVIEW_PADDING_PX.min((area.height - 1).max(0) / 4);
    let inner_x = area.x.saturating_add(pad_x);
    let inner_y = area.y.saturating_add(pad_y);
    let inner_w = (area.width - pad_x * 2).max(1);
    let inner_h = (area.height - pad_y * 2).max(1);

    // Choose columns to keep cards close to a 16:10 aspect ratio.
    let mut best_cols = 1usize;
    let mut best_score = i64::MAX;
    for cols in 1..=capped {
        let rows = capped.div_ceil(cols);
        let cell_w = (inner_w as i64) / (cols as i64);
        let cell_h = (inner_h as i64) / (rows as i64);
        // Target ratio cell_w / cell_h ~= 16 / 10 => |cell_w * 10 - cell_h * 16|.
        let score = (cell_w * 10 - cell_h * 16).abs();
        if score < best_score {
            best_score = score;
            best_cols = cols;
        }
    }

    let cols = i32::try_from(best_cols).unwrap_or(i32::MAX);
    let rows = i32::try_from(capped.div_ceil(best_cols)).unwrap_or(i32::MAX);
    let gap_x = if cols > 1 {
        OVERVIEW_GAP_PX.min((inner_w / (cols * 4)).max(0))
    } else {
        0
    };
    let gap_y = if rows > 1 {
        OVERVIEW_GAP_PX.min((inner_h / (rows * 4)).max(0))
    } else {
        0
    };

    let cell_w = ((inner_w - gap_x * (cols - 1)) / cols).max(1);
    let cell_h = ((inner_h - gap_y * (rows - 1)) / rows).max(1);

    // Cap a single window thumbnail to 70% of inner dimensions so overview visibly zooms out.
    let (card_w, card_h) = if capped == 1 {
        let w = ((inner_w * 7) / 10).max(MIN_CARD_WIDTH_PX.min(inner_w));
        let h = ((inner_h * 7) / 10).max(MIN_CARD_HEIGHT_PX.min(inner_h));
        (w.min(inner_w), h.min(inner_h))
    } else {
        (cell_w, cell_h)
    };

    let mut rects = Vec::with_capacity(capped);
    for idx in 0..capped {
        let row_usize = idx / best_cols;
        let row = i32::try_from(row_usize).unwrap_or(i32::MAX);
        let col = i32::try_from(idx % best_cols).unwrap_or(i32::MAX);
        let row_count = if row == rows - 1 {
            i32::try_from(capped.saturating_sub(row_usize.saturating_mul(best_cols)))
                .unwrap_or(cols)
        } else {
            cols
        };
        let row_total_w = row_count * card_w + gap_x * (row_count - 1).max(0);
        let row_start_x = inner_x + ((inner_w - row_total_w) / 2).max(0);
        let total_h = rows * card_h + gap_y * (rows - 1).max(0);
        let start_y = inner_y + ((inner_h - total_h) / 2).max(0);

        let x = row_start_x + col * (card_w + gap_x);
        let y = start_y + row * (card_h + gap_y);
        let w = card_w.min((area.x + area.width - x).max(1));
        let h = card_h.min((area.y + area.height - y).max(1));
        rects.push(WorkArea {
            x,
            y,
            width: w,
            height: h,
        });
    }
    rects
}

/// Group open windows by virtual desktop and lay out scaled thumbnails for each group.
pub fn build_overview_layout(
    desktops: &[(u32, String, bool)],
    windows: &[OverviewWindowInput],
    area: WorkArea,
    reduce_motion: bool,
) -> OverviewLayout {
    let mut groups = Vec::new();
    let mut remaining_budget = MAX_OVERVIEW_WINDOWS;

    for (desktop_id, raw_name, active) in desktops.iter().take(MAX_OVERVIEW_DESKTOPS) {
        let name = {
            let cleaned = clean_title(raw_name);
            if cleaned.is_empty() {
                format!("Desktop {desktop_id}")
            } else {
                cleaned
            }
        };
        let matching: Vec<&OverviewWindowInput> = windows
            .iter()
            .filter(|w| w.desktop_id == *desktop_id)
            .take(remaining_budget)
            .collect();
        remaining_budget = remaining_budget.saturating_sub(matching.len());

        let rects = layout_thumbnail_grid(matching.len(), area);
        let mut cards = Vec::with_capacity(matching.len());
        for (win, rect) in matching.into_iter().zip(rects.into_iter()) {
            cards.push(OverviewWindowCard {
                window_id: win.window_id,
                desktop_id: win.desktop_id,
                title: clean_title(&win.title),
                app_id: clean_app_id(&win.app_id),
                minimized: win.minimized,
                always_on_top: win.always_on_top,
                rect,
                thumbnail: win.thumbnail,
            });
        }
        groups.push(DesktopOverviewGroup {
            desktop_id: *desktop_id,
            desktop_name: name,
            active: *active,
            cards,
        });
    }

    OverviewLayout {
        animation_ms: overview_animation_ms(reduce_motion),
        groups,
    }
}

/// Build a shell-free compositor thumbnail capture argv for a local output path.
///
/// Rejects relative paths, `..` traversal, or empty paths.
fn is_forbidden_thumbnail_path(s: &str) -> bool {
    let vfs = format!("/{}", s.trim_start_matches('/'));
    matches!(vfs.as_str(), "/dev" | "/proc" | "/sys")
        || vfs.starts_with("/dev/")
        || vfs.starts_with("/proc/")
        || vfs.starts_with("/sys/")
}

pub fn compositor_thumbnail_argv(output_path: &Path) -> Result<Vec<String>, String> {
    if !output_path.is_absolute() || output_path.as_os_str().len() > MAX_THUMBNAIL_PATH_BYTES {
        return Err("thumbnail output path must be absolute and bounded".into());
    }
    if output_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err("thumbnail output path must not contain traversal".into());
    }
    let s = output_path
        .to_str()
        .ok_or_else(|| "thumbnail output path must be valid UTF-8".to_string())?;
    if s.trim().is_empty()
        || s.contains("..")
        || s.contains('\0')
        || s.chars().any(|c| c.is_control())
    {
        return Err(
            "thumbnail output path must not contain traversal, NUL, or control chars".into(),
        );
    }
    if is_forbidden_thumbnail_path(s) {
        return Err("thumbnail output path must not target /dev, /proc, or /sys".into());
    }
    for anc in output_path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc == Path::new("/") {
            break;
        }
        if let Ok(meta) = std::fs::symlink_metadata(anc) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err("thumbnail output path has symlink or non-directory ancestor".into());
            }
        }
    }
    if let Ok(meta) = std::fs::symlink_metadata(output_path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err("thumbnail output path must not be a symlink or non-regular file".into());
        }
    }
    Ok(vec![
        "grim".into(),
        "-s".into(),
        "0.25".into(),
        "-t".into(),
        "png".into(),
        s.into(),
    ])
}

impl OverviewState {
    pub fn open_with_layout(
        &mut self,
        trigger: OverviewTrigger,
        layout: OverviewLayout,
        reduce_motion: bool,
    ) {
        self.open = true;
        self.trigger = Some(trigger);
        self.reduce_motion = reduce_motion;
        self.filter_desktop_id = None;
        self.groups = layout.groups;
        self.selected_window_id = self.visible_window_ids().first().copied();
    }

    pub fn close(&mut self) {
        self.open = false;
        self.trigger = None;
        self.selected_window_id = None;
    }

    pub fn animation_duration_ms(&self) -> u16 {
        overview_animation_ms(self.reduce_motion)
    }

    pub fn set_filter_desktop(&mut self, desktop_id: Option<u32>) {
        self.filter_desktop_id = desktop_id;
        let ids = self.visible_window_ids();
        if self
            .selected_window_id
            .is_none_or(|sel| !ids.contains(&sel))
        {
            self.selected_window_id = ids.first().copied();
        }
    }

    pub fn visible_window_ids(&self) -> Vec<u64> {
        let mut out = Vec::new();
        for g in &self.groups {
            if let Some(filter) = self.filter_desktop_id {
                if g.desktop_id != filter {
                    continue;
                }
            }
            for card in &g.cards {
                out.push(card.window_id);
            }
        }
        out
    }

    pub fn select_next(&mut self) -> Option<u64> {
        let ids = self.visible_window_ids();
        if ids.is_empty() {
            self.selected_window_id = None;
            return None;
        }
        let next = match self
            .selected_window_id
            .and_then(|id| ids.iter().position(|&x| x == id))
        {
            Some(pos) => ids.get((pos + 1) % ids.len()).copied(),
            None => ids.first().copied(),
        };
        self.selected_window_id = next;
        next
    }

    pub fn select_prev(&mut self) -> Option<u64> {
        let ids = self.visible_window_ids();
        if ids.is_empty() {
            self.selected_window_id = None;
            return None;
        }
        let prev = match self
            .selected_window_id
            .and_then(|id| ids.iter().position(|&x| x == id))
        {
            Some(pos) => ids.get((pos + ids.len() - 1) % ids.len()).copied(),
            None => ids.first().copied(),
        };
        self.selected_window_id = prev;
        prev
    }

    pub fn confirm_selection(&mut self) -> Option<u64> {
        if !self.open {
            return None;
        }
        let picked = self.selected_window_id;
        self.close();
        picked
    }
}

/// Verify a thumbnail output folder is writable without leaving partial files on read-only Live USB boots.
#[allow(dead_code)]
pub fn check_thumbnail_dir_writable(dir: &Path) -> Result<(), &'static str> {
    use std::os::unix::fs::OpenOptionsExt;

    let Some(s) = dir.to_str() else {
        return Err("Thumbnail folder is unavailable. Using placeholder cards.");
    };
    if !dir.is_absolute()
        || s.len() > MAX_THUMBNAIL_PATH_BYTES
        || s.contains('\0')
        || s.chars().any(|c| c.is_control())
        || dir.components().any(|c| matches!(c, Component::ParentDir))
        || s.replace('\\', "/").split('/').any(|seg| seg == "..")
        || is_forbidden_thumbnail_path(s)
    {
        return Err("Thumbnail folder is not a safe local directory. Using placeholder cards.");
    }
    let Ok(meta) = std::fs::symlink_metadata(dir) else {
        return Err("Thumbnail folder is unavailable. Using placeholder cards.");
    };
    use std::os::unix::fs::PermissionsExt;
    if meta.file_type().is_symlink() || !meta.is_dir() || (meta.permissions().mode() & 0o222) == 0 {
        return Err("Thumbnail folder is not a safe local directory. Using placeholder cards.");
    }
    const O_NOFOLLOW: i32 = 0x20000;
    const O_CLOEXEC: i32 = 0x80000;
    const O_NOCTTY: i32 = 0x100;
    let probe = dir.join(format!(".wcos-thumb-probe.{}", std::process::id()));
    let _ = std::fs::remove_file(&probe);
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
        Err(_) => Err("Thumbnail folder is read-only. Using placeholder cards."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::geometry::{work_area, Edge};

    fn rects_overlap(a: WorkArea, b: WorkArea) -> bool {
        a.x < b.x + b.width && a.x + a.width > b.x && a.y < b.y + b.height && a.y + a.height > b.y
    }

    #[test]
    fn thumbnail_grid_stays_in_bounds_and_never_overlaps() {
        let area = work_area(1920, 1080, Edge::Bottom);
        for count in [1usize, 2, 4, 6, 9, 16] {
            let rects = layout_thumbnail_grid(count, area);
            assert_eq!(rects.len(), count);
            for (i, r) in rects.iter().enumerate() {
                assert!(r.width > 0 && r.height > 0);
                assert!(r.x >= area.x && r.y >= area.y);
                assert!(r.x + r.width <= area.x + area.width);
                assert!(r.y + r.height <= area.y + area.height);
                for other in &rects[i + 1..] {
                    assert!(!rects_overlap(*r, *other), "overlap for count={count}");
                }
            }
        }
    }

    #[test]
    fn reduce_motion_disables_overview_animation() {
        assert_eq!(overview_animation_ms(false), OVERVIEW_ANIMATION_MS);
        assert_eq!(overview_animation_ms(true), 0);
    }

    #[test]
    fn overview_groups_windows_by_desktop_and_supports_keyboard_selection() {
        let area = work_area(1280, 720, Edge::Bottom);
        let desktops = vec![
            (1, "Work".to_string(), true),
            (2, "Personal".to_string(), false),
        ];
        let windows = vec![
            OverviewWindowInput {
                window_id: 10,
                desktop_id: 1,
                title: "Files".into(),
                app_id: "org.wcos.Explorer".into(),
                minimized: false,
                always_on_top: false,
                thumbnail: ThumbnailSource::CompositorCapture {
                    width: 320,
                    height: 180,
                },
            },
            OverviewWindowInput {
                window_id: 20,
                desktop_id: 1,
                title: "Notes".into(),
                app_id: "notes".into(),
                minimized: false,
                always_on_top: true,
                thumbnail: ThumbnailSource::CompositorCapture {
                    width: 320,
                    height: 180,
                },
            },
            OverviewWindowInput {
                window_id: 30,
                desktop_id: 2,
                title: "Music".into(),
                app_id: "music".into(),
                minimized: true,
                always_on_top: false,
                thumbnail: ThumbnailSource::Placeholder,
            },
        ];

        let layout = build_overview_layout(&desktops, &windows, area, true);
        assert_eq!(layout.animation_ms, 0);
        assert_eq!(layout.groups.len(), 2);
        assert_eq!(layout.groups[0].cards.len(), 2);
        assert_eq!(layout.groups[1].cards.len(), 1);

        let mut st = OverviewState::default();
        st.open_with_layout(OverviewTrigger::HotCorner, layout, true);
        assert!(st.open);
        assert_eq!(st.animation_duration_ms(), 0);
        assert_eq!(st.selected_window_id, Some(10));
        assert_eq!(st.select_next(), Some(20));
        assert_eq!(st.select_next(), Some(30));
        assert_eq!(st.select_next(), Some(10));
        assert_eq!(st.select_prev(), Some(30));

        st.set_filter_desktop(Some(1));
        assert_eq!(st.visible_window_ids(), vec![10, 20]);
        assert_eq!(st.selected_window_id, Some(10));
        assert_eq!(st.confirm_selection(), Some(10));
        assert!(!st.open);
    }

    #[test]
    fn overview_caps_windows_and_validates_capture_path() {
        let area = work_area(1280, 720, Edge::Bottom);
        let rects = layout_thumbnail_grid(MAX_OVERVIEW_WINDOWS + 20, area);
        assert_eq!(rects.len(), MAX_OVERVIEW_WINDOWS);

        assert!(compositor_thumbnail_argv(Path::new("relative.png")).is_err());
        assert!(compositor_thumbnail_argv(Path::new("/tmp/../escape.png")).is_err());
        let argv = compositor_thumbnail_argv(Path::new("/run/user/1000/thumb.png")).unwrap();
        assert_eq!(argv[0], "grim");
        assert_eq!(
            argv.last().map(String::as_str),
            Some("/run/user/1000/thumb.png")
        );
    }

    #[test]
    fn compositor_thumbnail_argv_rejects_system_control_and_symlink_paths() {
        assert!(compositor_thumbnail_argv(Path::new("/dev/null")).is_err());
        assert!(compositor_thumbnail_argv(Path::new("/proc/self/cmdline")).is_err());
        assert!(compositor_thumbnail_argv(Path::new("/sys/kernel/notes")).is_err());
        assert!(compositor_thumbnail_argv(Path::new("/tmp/thumb\n.png")).is_err());
        let huge = format!("/tmp/{}.png", "a".repeat(MAX_THUMBNAIL_PATH_BYTES + 1));
        assert!(compositor_thumbnail_argv(Path::new(&huge)).is_err());
    }

    #[test]
    fn baremetal_overview_unsettled_geometry_and_readonly_thumbnail_dir_fail_closed() {
        use std::os::unix::fs::PermissionsExt;
        assert!(layout_thumbnail_grid(
            4,
            WorkArea {
                x: 0,
                y: 0,
                width: 0,
                height: 0
            }
        )
        .is_empty());
        assert!(layout_thumbnail_grid(
            4,
            WorkArea {
                x: 0,
                y: 0,
                width: -100,
                height: 800
            }
        )
        .is_empty());
        let tiny = layout_thumbnail_grid(
            3,
            WorkArea {
                x: 0,
                y: 0,
                width: 64,
                height: 48,
            },
        );
        assert_eq!(tiny.len(), 3);
        for r in tiny {
            assert!(r.width > 0 && r.height > 0);
            assert!(r.x + r.width <= 64 && r.y + r.height <= 48);
        }

        let dir = std::env::temp_dir().join(format!("wcos-wo-ro-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let err = check_thumbnail_dir_writable(&dir).unwrap_err();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(err.contains("placeholder cards"));
        assert!(!err.contains("wcos-wo-ro"));
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
