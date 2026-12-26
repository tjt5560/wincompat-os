// SPDX-License-Identifier: MPL-2.0
//! Phase 7 Tier 2 (P7-15): Virtual desktops and snap groups.
//!
//! Named virtual desktops (backed by `labwc` desktops), moving a window between desktops
//! from its window menu, and remembering snapped window groups so hovering a taskbar
//! button offers restoring the whole group together.
//!
//! Pure Rust, no GTK, no network, safe Rust only.

use crate::geometry::WorkArea;
use crate::text::{clean_app_id, clean_title};

/// Hard cap on virtual desktops.
pub const MAX_VIRTUAL_DESKTOPS: usize = 16;
/// Maximum display length for a desktop name.
pub const MAX_DESKTOP_NAME_LEN: usize = 48;
/// Hard cap on remembered snap groups across all desktops.
pub const MAX_SNAP_GROUPS: usize = 32;
/// Maximum windows in a single snap group.
pub const MAX_SNAP_GROUP_MEMBERS: usize = 8;
/// Maximum windows assigned to a single virtual desktop.
pub const MAX_WINDOWS_PER_DESKTOP: usize = 256;

/// One named virtual desktop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VirtualDesktop {
    pub id: u32,
    pub name: String,
    pub window_ids: Vec<u64>,
}

/// One snapped window belonging to a `SnapGroup`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapGroupMember {
    pub window_id: u64,
    pub app_id: String,
    pub zone_index: u8,
    pub rect: WorkArea,
}

/// A remembered set of snapped windows that can be restored together from the taskbar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapGroup {
    pub id: u64,
    pub desktop_id: u32,
    pub label: String,
    pub layout_name: String,
    pub members: Vec<SnapGroupMember>,
}

impl SnapGroup {
    pub fn contains_window(&self, window_id: u64) -> bool {
        self.members.iter().any(|m| m.window_id == window_id)
    }
}

/// What hovering a taskbar button shows for a window (including its snap group if any).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskbarHoverPreview {
    pub window_id: u64,
    pub group_id: Option<u64>,
    pub group_label: Option<String>,
    pub restore_window_ids: Vec<u64>,
}

/// Manages named virtual desktops, window-to-desktop assignment, and snap groups.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VirtualDesktopManager {
    pub desktops: Vec<VirtualDesktop>,
    pub active_desktop_id: u32,
    pub snap_groups: Vec<SnapGroup>,
    next_desktop_id: u32,
    next_group_id: u64,
}

impl Default for VirtualDesktopManager {
    fn default() -> Self {
        Self {
            desktops: vec![VirtualDesktop {
                id: 1,
                name: "Desktop 1".into(),
                window_ids: Vec::new(),
            }],
            active_desktop_id: 1,
            snap_groups: Vec::new(),
            next_desktop_id: 2,
            next_group_id: 1,
        }
    }
}

fn sanitize_desktop_name(raw: Option<&str>, fallback_id: u32) -> String {
    if raw.is_some_and(|s| s.contains('\0')) {
        return format!("Desktop {fallback_id}");
    }
    let cleaned = raw.map(clean_title).unwrap_or_default();
    if cleaned.is_empty() {
        return format!("Desktop {fallback_id}");
    }
    cleaned.chars().take(MAX_DESKTOP_NAME_LEN).collect()
}

impl VirtualDesktopManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn create_desktop(&mut self, name: Option<&str>) -> Option<u32> {
        if self.desktops.len() >= MAX_VIRTUAL_DESKTOPS {
            return None;
        }
        let id = self.next_desktop_id;
        self.next_desktop_id = self.next_desktop_id.saturating_add(1);
        self.desktops.push(VirtualDesktop {
            id,
            name: sanitize_desktop_name(name, id),
            window_ids: Vec::new(),
        });
        Some(id)
    }

    pub fn rename_desktop(&mut self, desktop_id: u32, name: &str) -> bool {
        let Some(desk) = self.desktops.iter_mut().find(|d| d.id == desktop_id) else {
            return false;
        };
        desk.name = sanitize_desktop_name(Some(name), desktop_id);
        true
    }

    /// Remove a desktop and migrate its windows + snap groups to the fallback desktop.
    /// Refuses to remove the last remaining desktop.
    pub fn remove_desktop(&mut self, desktop_id: u32) -> bool {
        if self.desktops.len() <= 1 {
            return false;
        }
        let Some(idx) = self.desktops.iter().position(|d| d.id == desktop_id) else {
            return false;
        };
        let removed = self.desktops.remove(idx);
        let fallback_idx = idx
            .saturating_sub(1)
            .min(self.desktops.len().saturating_sub(1));
        let Some(fallback) = self.desktops.get_mut(fallback_idx) else {
            return false;
        };
        let fallback_id = fallback.id;

        for win_id in removed.window_ids {
            if fallback.window_ids.len() >= MAX_WINDOWS_PER_DESKTOP {
                break;
            }
            if !fallback.window_ids.contains(&win_id) {
                fallback.window_ids.push(win_id);
            }
        }
        for group in &mut self.snap_groups {
            if group.desktop_id == desktop_id {
                group.desktop_id = fallback_id;
            }
        }
        if self.active_desktop_id == desktop_id {
            self.active_desktop_id = fallback_id;
        }
        true
    }

    pub fn switch_to(&mut self, desktop_id: u32) -> bool {
        if self.desktops.iter().any(|d| d.id == desktop_id) {
            self.active_desktop_id = desktop_id;
            true
        } else {
            false
        }
    }

    pub fn switch_next(&mut self) -> u32 {
        if self.desktops.is_empty() {
            return self.active_desktop_id;
        }
        let pos = self
            .desktops
            .iter()
            .position(|d| d.id == self.active_desktop_id)
            .unwrap_or(0);
        let next = self
            .desktops
            .get((pos + 1) % self.desktops.len())
            .map_or(self.active_desktop_id, |d| d.id);
        self.active_desktop_id = next;
        next
    }

    pub fn switch_prev(&mut self) -> u32 {
        if self.desktops.is_empty() {
            return self.active_desktop_id;
        }
        let pos = self
            .desktops
            .iter()
            .position(|d| d.id == self.active_desktop_id)
            .unwrap_or(0);
        let prev = self
            .desktops
            .get((pos + self.desktops.len() - 1) % self.desktops.len())
            .map_or(self.active_desktop_id, |d| d.id);
        self.active_desktop_id = prev;
        prev
    }

    pub fn desktop_of_window(&self, window_id: u64) -> Option<u32> {
        self.desktops
            .iter()
            .find(|d| d.window_ids.contains(&window_id))
            .map(|d| d.id)
    }

    pub fn assign_window(&mut self, window_id: u64, desktop_id: u32) -> bool {
        if !self.desktops.iter().any(|d| d.id == desktop_id) {
            return false;
        }
        for d in &mut self.desktops {
            d.window_ids.retain(|&w| w != window_id);
        }
        if let Some(target) = self.desktops.iter_mut().find(|d| d.id == desktop_id) {
            if target.window_ids.len() >= MAX_WINDOWS_PER_DESKTOP {
                return false;
            }
            target.window_ids.push(window_id);
        }
        true
    }

    /// Move a window to another desktop (e.g. from its window menu).
    /// Also removes it from any snap group on the old desktop so groups stay coherent.
    pub fn move_window_to_desktop(&mut self, window_id: u64, target_desktop_id: u32) -> bool {
        let prev = self.desktop_of_window(window_id);
        if !self.assign_window(window_id, target_desktop_id) {
            return false;
        }
        if prev != Some(target_desktop_id) {
            self.detach_window_from_groups(window_id);
        }
        true
    }

    /// Menu entries for "Move to Desktop…": `(desktop_id, desktop_name, is_current)`.
    pub fn desktop_menu_targets(&self, window_id: u64) -> Vec<(u32, String, bool)> {
        let current = self.desktop_of_window(window_id);
        self.desktops
            .iter()
            .map(|d| (d.id, d.name.clone(), current == Some(d.id)))
            .collect()
    }

    /// Remember a snapped set of 2..=8 windows on `desktop_id`.
    pub fn record_snap_group(
        &mut self,
        desktop_id: u32,
        layout_name: &str,
        members: Vec<SnapGroupMember>,
    ) -> Option<u64> {
        if !self.desktops.iter().any(|d| d.id == desktop_id) {
            return None;
        }
        let mut unique = Vec::new();
        for mut m in members.into_iter().take(MAX_SNAP_GROUP_MEMBERS) {
            if !unique
                .iter()
                .any(|u: &SnapGroupMember| u.window_id == m.window_id)
            {
                m.app_id = clean_app_id(&m.app_id);
                unique.push(m);
            }
        }
        if unique.len() < 2 {
            return None;
        }
        for m in &unique {
            self.assign_window(m.window_id, desktop_id);
            self.detach_window_from_groups(m.window_id);
        }
        if self.snap_groups.len() >= MAX_SNAP_GROUPS {
            self.snap_groups.remove(0);
        }
        let id = self.next_group_id;
        self.next_group_id = self.next_group_id.saturating_add(1);
        let label = format!("Group ({} windows)", unique.len());
        self.snap_groups.push(SnapGroup {
            id,
            desktop_id,
            label,
            layout_name: clean_title(layout_name),
            members: unique,
        });
        Some(id)
    }

    fn detach_window_from_groups(&mut self, window_id: u64) {
        for group in &mut self.snap_groups {
            group.members.retain(|m| m.window_id != window_id);
            group.label = format!("Group ({} windows)", group.members.len());
        }
        self.snap_groups.retain(|g| g.members.len() >= 2);
    }

    /// Remove a closed window from its desktop and dissolve any snap group that shrinks below 2.
    pub fn remove_window(&mut self, window_id: u64) {
        for d in &mut self.desktops {
            d.window_ids.retain(|&w| w != window_id);
        }
        self.detach_window_from_groups(window_id);
    }

    /// Build the taskbar hover preview for `window_id`, including its snap group when present.
    pub fn hover_preview_for_window(&self, window_id: u64) -> TaskbarHoverPreview {
        if let Some(group) = self
            .snap_groups
            .iter()
            .find(|g| g.contains_window(window_id))
        {
            return TaskbarHoverPreview {
                window_id,
                group_id: Some(group.id),
                group_label: Some(group.label.clone()),
                restore_window_ids: group.members.iter().map(|m| m.window_id).collect(),
            };
        }
        TaskbarHoverPreview {
            window_id,
            group_id: None,
            group_label: None,
            restore_window_ids: vec![window_id],
        }
    }

    /// Restore a snap group: switches to its desktop and returns all member windows to activate.
    pub fn restore_snap_group(&mut self, group_id: u64) -> Option<(u32, Vec<SnapGroupMember>)> {
        let group = self.snap_groups.iter().find(|g| g.id == group_id)?.clone();
        self.switch_to(group.desktop_id);
        Some((group.desktop_id, group.members))
    }
}

/// Clamp a snap-group member rectangle into an active monitor work area.
/// Returns `None` when monitor geometry is unsettled (`width <= 0 || height <= 0`)
/// or the member rect has non-positive dimensions.
#[allow(dead_code)]
pub fn clamp_snap_rect_to_work_area(rect: WorkArea, area: WorkArea) -> Option<WorkArea> {
    if area.width <= 0 || area.height <= 0 || rect.width <= 0 || rect.height <= 0 {
        return None;
    }
    let max_x = area.x.saturating_add(area.width);
    let max_y = area.y.saturating_add(area.height);
    let x = rect.x.clamp(area.x, max_x.saturating_sub(1));
    let y = rect.y.clamp(area.y, max_y.saturating_sub(1));
    let w = rect.width.min(max_x.saturating_sub(x).max(1));
    let h = rect.height.min(max_y.saturating_sub(y).max(1));
    Some(WorkArea {
        x,
        y,
        width: w,
        height: h,
    })
}

/// TOCTOU-safe atomic save of virtual desktop names; fails closed on read-only Live USB dirs
/// with zero partial `.tmp` files and clean offline copy (no raw user paths).
#[allow(dead_code)]
pub fn save_desktop_names_atomic(
    path: &std::path::Path,
    names: &[String],
) -> Result<(), &'static str> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Component;

    let Some(raw) = path.to_str() else {
        return Err("Desktop state path is invalid.");
    };
    if !path.is_absolute()
        || raw.len() > 4096
        || raw.contains('\0')
        || raw.chars().any(|c| c.is_control())
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || raw.replace('\\', "/").split('/').any(|seg| seg == "..")
    {
        return Err("Desktop state path is invalid.");
    }
    let vfs = format!("/{}", raw.trim_start_matches('/'));
    for sys in ["/dev/", "/proc/", "/sys/"] {
        if vfs.starts_with(sys) || vfs == sys[..sys.len() - 1] {
            return Err("Desktop state path is invalid.");
        }
    }
    let Some(parent) = path.parent() else {
        return Err("Desktop state folder is unavailable.");
    };
    for anc in path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc == std::path::Path::new("/") {
            break;
        }
        if let Ok(m) = std::fs::symlink_metadata(anc) {
            if m.file_type().is_symlink() || !m.is_dir() {
                return Err("Desktop state folder is not a safe local directory.");
            }
        }
    }
    if let Ok(m) = std::fs::symlink_metadata(path) {
        if m.file_type().is_symlink() || !m.is_file() {
            return Err("Desktop state file is not a regular local file.");
        }
    }
    if let Ok(pm) = std::fs::symlink_metadata(parent) {
        use std::os::unix::fs::PermissionsExt;
        if pm.file_type().is_symlink() || !pm.is_dir() || (pm.permissions().mode() & 0o222) == 0 {
            return Err(
                "Desktop state folder is read-only; desktop names stay for this session only.",
            );
        }
    }
    const O_NOFOLLOW: i32 = 0x20000;
    const O_CLOEXEC: i32 = 0x80000;
    const O_NOCTTY: i32 = 0x100;
    let tmp = parent.join(format!(".wcos-desktops.tmp.{}", std::process::id()));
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
            return Err(
                "Storage is read-only. Virtual desktop names stay active for this session only.",
            );
        }
        Err(_) => {
            return Err(
                "Could not save virtual desktop names. Changes stay active for this session only.",
            );
        }
    };
    let payload: String = names
        .iter()
        .take(MAX_VIRTUAL_DESKTOPS)
        .map(|n| {
            clean_title(n)
                .chars()
                .take(MAX_DESKTOP_NAME_LEN)
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("\n");
    if f.write_all(payload.as_bytes()).is_err() || f.sync_all().is_err() {
        drop(f);
        let _ = std::fs::remove_file(&tmp);
        return Err(
            "Could not save virtual desktop names. Changes stay active for this session only.",
        );
    }
    drop(f);
    if std::fs::rename(&tmp, path).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err(
            "Could not save virtual desktop names. Changes stay active for this session only.",
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_lifecycle_renaming_migration_and_last_desktop_guard() {
        let mut mgr = VirtualDesktopManager::new();
        assert_eq!(mgr.desktops.len(), 1);
        assert!(!mgr.remove_desktop(1));

        let d2 = mgr.create_desktop(Some("Work")).unwrap();
        assert!(mgr.rename_desktop(1, "Personal"));
        assert_eq!(mgr.desktops[0].name, "Personal");
        assert_eq!(mgr.desktops[1].name, "Work");

        assert!(mgr.assign_window(101, d2));
        assert_eq!(mgr.switch_next(), d2);
        assert_eq!(mgr.switch_prev(), 1);

        // Removing Work migrates window 101 back to Personal.
        assert!(mgr.remove_desktop(d2));
        assert_eq!(mgr.desktops.len(), 1);
        assert_eq!(mgr.desktop_of_window(101), Some(1));
    }

    #[test]
    fn move_window_from_menu_and_snap_group_hover_restore() {
        let mut mgr = VirtualDesktopManager::new();
        let d2 = mgr.create_desktop(Some("Code")).unwrap();

        let members = vec![
            SnapGroupMember {
                window_id: 10,
                app_id: "org.wcos.Explorer".into(),
                zone_index: 0,
                rect: WorkArea {
                    x: 0,
                    y: 0,
                    width: 960,
                    height: 1028,
                },
            },
            SnapGroupMember {
                window_id: 20,
                app_id: "notes".into(),
                zone_index: 1,
                rect: WorkArea {
                    x: 960,
                    y: 0,
                    width: 960,
                    height: 1028,
                },
            },
        ];
        let gid = mgr
            .record_snap_group(d2, "Left/Right Halves", members)
            .unwrap();

        let menu = mgr.desktop_menu_targets(10);
        assert_eq!(
            menu,
            vec![(1, "Desktop 1".into(), false), (d2, "Code".into(), true)]
        );

        // Hovering either window's taskbar button previews the whole snap group.
        let preview = mgr.hover_preview_for_window(20);
        assert_eq!(preview.group_id, Some(gid));
        assert_eq!(preview.restore_window_ids, vec![10, 20]);

        // Restoring the group switches to its desktop and returns both members.
        assert_eq!(mgr.active_desktop_id, 1);
        let (target_desk, restored) = mgr.restore_snap_group(gid).unwrap();
        assert_eq!(target_desk, d2);
        assert_eq!(mgr.active_desktop_id, d2);
        assert_eq!(restored.len(), 2);

        // Moving one window to Desktop 1 detaches it and dissolves the 2-window group.
        assert!(mgr.move_window_to_desktop(10, 1));
        assert_eq!(mgr.desktop_of_window(10), Some(1));
        assert!(mgr.snap_groups.is_empty());
        assert_eq!(mgr.hover_preview_for_window(20).group_id, None);
    }

    #[test]
    fn enforces_per_desktop_window_cap_and_saturating_ids() {
        let mut mgr = VirtualDesktopManager::new();
        for w in 1..=(MAX_WINDOWS_PER_DESKTOP as u64) {
            assert!(mgr.assign_window(w, 1));
        }
        assert!(!mgr.assign_window(999_999, 1));
        assert_eq!(mgr.desktops[0].window_ids.len(), MAX_WINDOWS_PER_DESKTOP);
        let d2 = mgr.create_desktop(Some("Bad\0Name")).unwrap();
        assert_eq!(mgr.desktops[1].name, format!("Desktop {d2}"));
        assert!(mgr.assign_window(777_777, d2));
        assert!(mgr.remove_desktop(d2));
        assert_eq!(mgr.desktops[0].window_ids.len(), MAX_WINDOWS_PER_DESKTOP);
    }

    #[test]
    fn baremetal_unsettled_geometry_and_readonly_desktop_state_fail_closed() {
        use std::os::unix::fs::PermissionsExt;
        let zero = WorkArea {
            x: 0,
            y: 0,
            width: 0,
            height: 0,
        };
        let neg = WorkArea {
            x: 0,
            y: 0,
            width: -10,
            height: 720,
        };
        let r = WorkArea {
            x: 50,
            y: 50,
            width: 400,
            height: 300,
        };
        assert!(clamp_snap_rect_to_work_area(r, zero).is_none());
        assert!(clamp_snap_rect_to_work_area(r, neg).is_none());
        let clamped = clamp_snap_rect_to_work_area(
            WorkArea {
                x: 2000,
                y: 2000,
                width: 500,
                height: 500,
            },
            WorkArea {
                x: 0,
                y: 0,
                width: 1280,
                height: 720,
            },
        )
        .unwrap();
        assert!(clamped.x + clamped.width <= 1280 && clamped.y + clamped.height <= 720);

        let dir = std::env::temp_dir().join(format!("wcos-vd-ro-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let err =
            save_desktop_names_atomic(&dir.join("desktops.txt"), &["Work".into()]).unwrap_err();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(err.contains("this session only"));
        assert!(!err.contains("wcos-vd-ro"));
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
