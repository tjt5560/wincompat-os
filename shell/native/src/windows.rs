// SPDX-License-Identifier: MPL-2.0
//! Window-list state, independent of Wayland and GTK.
//!
//! The compositor sends title, app ID and state, then `done`. Changes are collected as
//! pending values and applied on `done`, so a button never shows half of an update.

use crate::text::{clean_app_id, clean_title};

/// Most windows tracked. Extra windows are ignored rather than growing without bound.
pub const MAX_WINDOWS: usize = 512;
/// Maximum bytes decoded from a Wayland foreign-toplevel state array.
pub const MAX_STATE_BYTES: usize = 256;
/// Maximum valid snap layout index.
pub const MAX_SNAP_LAYOUT_INDEX: u8 = 16;
/// Maximum valid snap zone index.
pub const MAX_SNAP_ZONE_INDEX: u8 = 16;

use crate::text;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Window {
    pub id: u64,
    pub title: String,
    pub app_id: String,
    pub activated: bool,
    pub minimized: bool,
    pub maximized: bool,
    pub fullscreen: bool,
    /// P7-02: pinned above regular windows.
    pub always_on_top: bool,
    /// P7-01: active snap layout + zone index, if snapped.
    pub snap_zone: Option<(u8, u8)>,
}

#[derive(Clone, Debug, Default)]
struct Pending {
    title: Option<String>,
    app_id: Option<String>,
    state: Option<(bool, bool, bool, bool)>,
}

#[derive(Clone, Debug)]
struct Entry {
    win: Window,
    pending: Pending,
    announced: bool,
}

/// What a click on a window button should ask the compositor to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClickAction {
    Activate,
    Minimize,
}

/// Extended window action for Phase 7 window management (P7-01, P7-02).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowAction {
    Activate,
    Minimize,
    ToggleAlwaysOnTop,
    SnapToZone(u8, u8),
}

#[derive(Debug, Default)]
pub struct WindowList {
    entries: Vec<Entry>,
    next_id: u64,
}

/// State bits from zwlr_foreign_toplevel_handle_v1.state.
const STATE_MAXIMIZED: u32 = 0;
const STATE_MINIMIZED: u32 = 1;
const STATE_ACTIVATED: u32 = 2;
const STATE_FULLSCREEN: u32 = 3;

pub fn decode_state(bytes: &[u8]) -> (bool, bool, bool, bool) {
    let (mut max, mut min, mut act, mut full) = (false, false, false, false);
    let bounded = &bytes[..bytes.len().min(MAX_STATE_BYTES)];
    for chunk in bounded.chunks_exact(4) {
        let v = u32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        match v {
            STATE_MAXIMIZED => max = true,
            STATE_MINIMIZED => min = true,
            STATE_ACTIVATED => act = true,
            STATE_FULLSCREEN => full = true,
            _ => {}
        }
    }
    (max, min, act, full)
}

impl WindowList {
    pub fn new() -> Self {
        WindowList {
            entries: Vec::new(),
            next_id: 1,
        }
    }

    /// A new toplevel appeared. Returns its id, or None if the list is full.
    pub fn add(&mut self) -> Option<u64> {
        if self.entries.len() >= MAX_WINDOWS {
            return None;
        }
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.entries.push(Entry {
            win: Window {
                id,
                ..Window::default()
            },
            pending: Pending::default(),
            announced: false,
        });
        Some(id)
    }

    fn entry(&mut self, id: u64) -> Option<&mut Entry> {
        self.entries.iter_mut().find(|e| e.win.id == id)
    }

    pub fn set_title(&mut self, id: u64, title: &str) {
        if let Some(e) = self.entry(id) {
            e.pending.title = Some(clean_title(title));
        }
    }

    pub fn set_app_id(&mut self, id: u64, app_id: &str) {
        if let Some(e) = self.entry(id) {
            e.pending.app_id = Some(clean_app_id(app_id));
        }
    }

    pub fn set_state(&mut self, id: u64, state: &[u8]) {
        if let Some(e) = self.entry(id) {
            e.pending.state = Some(decode_state(state));
        }
    }

    /// Apply pending changes. Returns true if anything visible changed.
    pub fn done(&mut self, id: u64) -> bool {
        let Some(e) = self.entry(id) else {
            return false;
        };
        let before = e.win.clone();
        if let Some(t) = e.pending.title.take() {
            e.win.title = t;
        }
        if let Some(a) = e.pending.app_id.take() {
            e.win.app_id = a;
        }
        if let Some((max, min, act, full)) = e.pending.state.take() {
            e.win.maximized = max;
            e.win.minimized = min;
            e.win.activated = act;
            e.win.fullscreen = full;
        }
        let changed = !e.announced || before != e.win;
        e.announced = true;
        changed
    }

    /// Toggle Always on Top for a tracked window (P7-02). Returns the new state.
    pub fn toggle_always_on_top(&mut self, id: u64) -> Option<bool> {
        let e = self.entry(id)?;
        e.win.always_on_top = !e.win.always_on_top;
        Some(e.win.always_on_top)
    }

    /// Explicitly set Always on Top for a tracked window (P7-02).
    pub fn set_always_on_top(&mut self, id: u64, on: bool) -> bool {
        let Some(e) = self.entry(id) else {
            return false;
        };
        e.win.always_on_top = on;
        true
    }

    /// IDs of all announced windows currently pinned Always on Top (P7-02).
    pub fn always_on_top_ids(&self) -> Vec<u64> {
        self.entries
            .iter()
            .filter(|e| e.announced && e.win.always_on_top)
            .map(|e| e.win.id)
            .collect()
    }

    /// Record or clear a window's active Snap Layout zone (P7-01).
    pub fn set_snap_zone(&mut self, id: u64, zone: Option<(u8, u8)>) -> bool {
        if let Some((layout, idx)) = zone {
            if layout >= MAX_SNAP_LAYOUT_INDEX || idx >= MAX_SNAP_ZONE_INDEX {
                return false;
            }
        }
        let Some(e) = self.entry(id) else {
            return false;
        };
        e.win.snap_zone = zone;
        true
    }

    pub fn remove(&mut self, id: u64) -> bool {
        let n = self.entries.len();
        self.entries.retain(|e| e.win.id != id);
        n != self.entries.len()
    }

    /// Windows in the order they appeared.
    pub fn windows(&self) -> Vec<Window> {
        self.entries
            .iter()
            .filter(|e| e.announced)
            .map(|e| e.win.clone())
            .collect()
    }

    pub fn get(&self, id: u64) -> Option<Window> {
        self.entries
            .iter()
            .find(|e| e.win.id == id)
            .map(|e| e.win.clone())
    }

    /// Click: minimise the active window, otherwise activate (and unminimise) it.
    pub fn click_action(&self, id: u64) -> Option<ClickAction> {
        self.get(id).map(|w| {
            if w.activated && !w.minimized {
                ClickAction::Minimize
            } else {
                ClickAction::Activate
            }
        })
    }
}

/// A taskbar button representing either one window (P6 never-combine) or a combined
/// group of windows sharing the same non-empty `app_id` (P7 combine mode).
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub struct TaskButton {
    /// Primary window id to activate or open a menu for.
    pub primary_id: u64,
    /// Display label, with ` (N)` suffix when combined across multiple windows.
    pub label: String,
    /// Number of windows represented by this button.
    pub count: usize,
    /// True if any represented window is active and not minimized.
    pub activated: bool,
    /// True only if every represented window is minimized.
    pub minimized: bool,
}

/// Group open windows into taskbar buttons according to P6/P7 `combine_buttons`.
#[allow(dead_code)]
pub fn group_for_taskbar(windows: &[Window], combine: bool) -> Vec<TaskButton> {
    if !combine {
        return windows
            .iter()
            .map(|w| TaskButton {
                primary_id: w.id,
                label: text::window_label(&w.title, &w.app_id),
                count: 1,
                activated: w.activated && !w.minimized,
                minimized: w.minimized,
            })
            .collect();
    }
    let mut out: Vec<(String, Vec<&Window>)> = Vec::new();
    for w in windows {
        let key = w.app_id.trim().to_ascii_lowercase();
        if !key.is_empty() {
            if let Some((_, group)) = out.iter_mut().find(|(k, _)| k == &key) {
                group.push(w);
                continue;
            }
        }
        out.push((key, vec![w]));
    }
    out.into_iter()
        .map(|(_, group)| {
            let active = group.iter().find(|w| w.activated && !w.minimized);
            let primary = active.copied().unwrap_or(group[0]);
            let base = if group.len() > 1 && !primary.app_id.is_empty() {
                text::window_label("", &primary.app_id)
            } else {
                text::window_label(&primary.title, &primary.app_id)
            };
            let label = if group.len() > 1 {
                format!("{base} ({})", group.len())
            } else {
                base
            };
            TaskButton {
                primary_id: primary.id,
                label,
                count: group.len(),
                activated: active.is_some(),
                minimized: group.iter().all(|w| w.minimized),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(bits: &[u32]) -> Vec<u8> {
        bits.iter().flat_map(|b| b.to_ne_bytes()).collect()
    }

    #[test]
    fn add_then_done_lists_window() {
        let mut l = WindowList::new();
        let id = l.add().unwrap();
        assert!(l.windows().is_empty(), "not listed before done");
        l.set_title(id, "Window A");
        l.set_app_id(id, "xfce4-terminal");
        assert!(l.done(id));
        let w = &l.windows()[0];
        assert_eq!(
            (w.title.as_str(), w.app_id.as_str()),
            ("Window A", "xfce4-terminal")
        );
    }

    #[test]
    fn title_change_applies_on_done() {
        let mut l = WindowList::new();
        let id = l.add().unwrap();
        l.set_title(id, "One");
        l.done(id);
        l.set_title(id, "Two\u{202e}");
        assert_eq!(l.get(id).unwrap().title, "One");
        assert!(l.done(id));
        assert_eq!(l.get(id).unwrap().title, "Two");
        assert!(!l.done(id), "no change");
    }

    #[test]
    fn state_and_click_action() {
        let mut l = WindowList::new();
        let a = l.add().unwrap();
        let b = l.add().unwrap();
        l.set_state(a, &state(&[2]));
        l.set_state(b, &state(&[1]));
        l.done(a);
        l.done(b);
        assert!(l.get(a).unwrap().activated);
        assert!(l.get(b).unwrap().minimized);
        assert_eq!(l.click_action(a), Some(ClickAction::Minimize));
        assert_eq!(l.click_action(b), Some(ClickAction::Activate));
        l.set_state(a, &state(&[0]));
        l.done(a);
        assert!(l.get(a).unwrap().maximized && !l.get(a).unwrap().activated);
        assert_eq!(l.click_action(a), Some(ClickAction::Activate));
        assert_eq!(l.click_action(999), None);
    }

    #[test]
    fn remove_and_limit() {
        let mut l = WindowList::new();
        let a = l.add().unwrap();
        l.done(a);
        assert!(l.remove(a));
        assert!(!l.remove(a));
        assert!(l.windows().is_empty());
        for _ in 0..MAX_WINDOWS {
            assert!(l.add().is_some());
        }
        assert!(l.add().is_none());
    }

    #[test]
    fn odd_state_bytes_ignored() {
        assert_eq!(decode_state(&[1, 0, 0]), (false, false, false, false));
    }

    #[test]
    fn taskbar_error_states_and_focus_order_remain_consistent() {
        let mut list = WindowList::new();
        // Unknown window operations fail safely without panicking.
        assert_eq!(list.get(999), None);
        assert_eq!(list.click_action(999), None);
        assert!(!list.remove(999));
        assert!(!list.done(999));

        // Rapid add / empty-title / control-char / remove cycle keeps remaining windows valid.
        let id1 = list.add().expect("id1");
        list.set_title(
            id1, "   
	  ",
        );
        list.set_app_id(id1, "notepad++.exe");
        assert!(list.done(id1));

        let id2 = list.add().expect("id2");
        list.set_title(id2, "Files");
        list.set_app_id(id2, "wcos-explorer");
        assert!(list.done(id2));

        let shown = list.windows();
        assert_eq!(shown.len(), 2);
        assert_eq!(shown[0].id, id1);
        assert_eq!(shown[1].id, id2);
        // Removing id1 twice returns true then false, leaving id2 intact and clickable.
        assert!(list.remove(id1));
        assert!(!list.remove(id1));
        assert_eq!(list.windows().len(), 1);
        assert!(list.click_action(id2).is_some());
        assert_eq!(list.click_action(id1), None);
    }

    #[test]
    fn p6_p7_multiple_windows_same_app_id_keep_distinct_entries_and_labels() {
        let mut list = WindowList::new();
        let w1 = list.add().expect("w1");
        list.set_app_id(w1, "notepad++.exe");
        list.set_title(w1, "notes.txt - Notepad++");
        assert!(list.done(w1));

        let w2 = list.add().expect("w2");
        list.set_app_id(w2, "notepad++.exe");
        list.set_title(w2, "todo.txt - Notepad++");
        assert!(list.done(w2));

        let shown = list.windows();
        assert_eq!(shown.len(), 2);
        assert_eq!(shown[0].app_id, "notepad++.exe");
        assert_eq!(shown[1].app_id, "notepad++.exe");
        assert_ne!(shown[0].title, shown[1].title);
        assert!(list.remove(w1));
        assert_eq!(list.windows().len(), 1);
        assert_eq!(list.windows()[0].id, w2);
    }

    #[test]
    fn p6_p7_group_for_taskbar_combines_and_uncombines_cleanly() {
        let mut l = WindowList::new();
        let a1 = l.add().unwrap();
        l.set_title(a1, "Doc 1 - Notepad");
        l.set_app_id(a1, "org.wcos.Notes");
        l.set_state(a1, &state(&[1])); // minimized
        l.done(a1);

        let a2 = l.add().unwrap();
        l.set_title(a2, "Doc 2 - Notepad");
        l.set_app_id(a2, "org.wcos.Notes");
        l.set_state(a2, &state(&[2])); // activated
        l.done(a2);

        let b1 = l.add().unwrap();
        l.set_title(b1, "Files");
        l.set_app_id(b1, "org.wcos.Explorer");
        l.done(b1);

        let wins = l.windows();
        // P7 combined: two Notes windows merge with count badge, active window is primary.
        let combined = group_for_taskbar(&wins, true);
        assert_eq!(combined.len(), 2);
        assert_eq!(combined[0].count, 2);
        assert_eq!(combined[0].primary_id, a2);
        assert!(combined[0].label.ends_with("(2)"));
        assert!(combined[0].activated);
        assert!(!combined[0].minimized);
        assert_eq!(combined[1].count, 1);
        assert_eq!(combined[1].label, "Files");

        // P6 never-combine: every window gets its own button with its full title.
        let uncombined = group_for_taskbar(&wins, false);
        assert_eq!(uncombined.len(), 3);
        assert_eq!(uncombined[0].label, "Doc 1 - Notepad");
        assert!(uncombined[0].minimized);
        assert_eq!(uncombined[1].label, "Doc 2 - Notepad");
        assert!(uncombined[1].activated);
        assert_eq!(uncombined[2].label, "Files");
    }

    #[test]
    fn p7_always_on_top_toggle_and_snap_zone_tracking() {
        let mut l = WindowList::new();
        let w1 = l.add().unwrap();
        l.set_title(w1, "Calculator");
        l.done(w1);
        let w2 = l.add().unwrap();
        l.set_title(w2, "Notes");
        l.done(w2);

        assert!(l.always_on_top_ids().is_empty());
        assert_eq!(l.toggle_always_on_top(w1), Some(true));
        assert_eq!(l.always_on_top_ids(), vec![w1]);
        assert!(l.set_snap_zone(w1, Some((0, 1))));
        assert_eq!(l.windows().iter().find(|w| w.id == w1).unwrap().snap_zone, Some((0, 1)));
        assert_eq!(l.toggle_always_on_top(w1), Some(false));
        assert!(l.always_on_top_ids().is_empty());
        assert_eq!(l.toggle_always_on_top(9999), None);
    }

    #[test]
    fn bounds_state_decode_and_rejects_out_of_range_snap_zone() {
        let mut oversized = vec![0u8; MAX_STATE_BYTES + 16];
        // Put STATE_FULLSCREEN (3) past MAX_STATE_BYTES; it must be ignored.
        oversized[MAX_STATE_BYTES..MAX_STATE_BYTES + 4].copy_from_slice(&3u32.to_ne_bytes());
        let (_max, _min, _act, full) = decode_state(&oversized);
        assert!(!full);

        let mut list = WindowList::new();
        let id = list.add().unwrap();
        assert!(!list.set_snap_zone(id, Some((MAX_SNAP_LAYOUT_INDEX, 0))));
        assert!(!list.set_snap_zone(id, Some((0, MAX_SNAP_ZONE_INDEX))));
        assert!(list.set_snap_zone(id, Some((0, 1))));
    }
}
