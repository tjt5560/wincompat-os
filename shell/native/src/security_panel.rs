// SPDX-License-Identifier: MPL-2.0
//! Read-only Security status window (DN-0001, DN-0004).
//!
//! Displays plain-text status from `SecurityClient` (no markup, no polling, no actions).
//! A local 60-second timer re-evaluates definition expiry against the system clock so
//! "Out of date" appears without a new D-Bus call (F11).

use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path};
use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use gtk4 as gtk;
use gtk4::gdk;
use gtk4::glib::{self, ControlFlow};
use gtk4::prelude::*;

use crate::security_status::{ClientState, DisplayModel, SecurityClient};
use crate::start::small_label;

pub const TITLE: &str = "Security Status";

pub(crate) fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn plain_label(class: &str, text: &str) -> gtk::Label {
    let l = small_label(class);
    l.set_use_markup(false);
    l.set_ellipsize(gtk::pango::EllipsizeMode::None);
    l.set_wrap(true);
    l.set_wrap_mode(gtk::pango::WrapMode::WordChar);
    l.set_text(text);
    l
}

pub struct SecurityPanel {
    win: gtk::ApplicationWindow,
    scroll: gtk::ScrolledWindow,
    body: gtk::Box,
    client: Rc<SecurityClient>,
    activity_search: std::cell::RefCell<Option<gtk::Entry>>,
    activity_outcome: std::cell::RefCell<Vec<gtk::ToggleButton>>,
}

impl SecurityPanel {
    pub fn new(app: &gtk::Application, client: Rc<SecurityClient>) -> Rc<Self> {
        let win = gtk::ApplicationWindow::new(app);
        win.add_css_class("wcos-center");
        win.set_title(Some(TITLE));
        win.set_default_size(520, 620);
        win.set_hide_on_close(true);
        win.set_titlebar(Some(&gtk::HeaderBar::new()));

        let body = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(10)
            .accessible_role(gtk::AccessibleRole::Region)
            .build();
        body.update_property(&[gtk::accessible::Property::Label("Security status details")]);
        body.set_margin_start(14);
        body.set_margin_end(14);
        body.set_margin_top(14);
        body.set_margin_bottom(14);

        let scroll = gtk::ScrolledWindow::new();
        scroll.set_hscrollbar_policy(gtk::PolicyType::Never);
        scroll.set_vexpand(true);
        scroll.set_focusable(true);
        scroll.update_property(&[gtk::accessible::Property::Label("Security status details")]);
        scroll.set_child(Some(&body));
        win.set_child(Some(&scroll));

        let keys = gtk::EventControllerKey::new();
        let win_esc = win.clone();
        let app_f1 = app.clone();
        keys.connect_key_pressed(move |_, key, _, _| {
            if should_close_on_key(key) {
                win_esc.set_visible(false);
                glib::Propagation::Stop
            } else if key == gdk::Key::F1 {
                app_f1.activate_action("show-shortcuts", None);
                glib::Propagation::Stop
            } else {
                glib::Propagation::Proceed
            }
        });
        win.add_controller(keys);

        let panel = Rc::new(Self {
            win,
            scroll,
            body,
            client: client.clone(),
            activity_search: std::cell::RefCell::new(None),
            activity_outcome: std::cell::RefCell::new(Vec::new()),
        });

        let find = gtk::EventControllerKey::new();
        find.set_propagation_phase(gtk::PropagationPhase::Capture);
        let weak_find = Rc::downgrade(&panel);
        find.connect_key_pressed(move |_, key, _, modifiers| {
            let ctrl = modifiers.contains(gdk::ModifierType::CONTROL_MASK);
            let other = modifiers.intersects(
                gdk::ModifierType::ALT_MASK
                    | gdk::ModifierType::SHIFT_MASK
                    | gdk::ModifierType::SUPER_MASK,
            );
            if ctrl && !other && (key == gdk::Key::f || key == gdk::Key::F) {
                if let Some(p) = weak_find.upgrade() {
                    let entry = p.activity_search.borrow().clone();
                    if let Some(entry) = entry {
                        entry.grab_focus();
                        entry.select_region(0, -1);
                        return glib::Propagation::Stop;
                    }
                }
            }
            glib::Propagation::Proceed
        });
        panel.win.add_controller(find);

        let weak = Rc::downgrade(&panel);
        client.add_on_change(move |state| {
            if let Some(p) = weak.upgrade() {
                p.render(state);
            }
        });

        // Local clock refresh only (no D-Bus call) so F11 "Out of date" updates while open.
        let weak_tick = Rc::downgrade(&panel);
        glib::timeout_add_local(Duration::from_secs(60), move || {
            let Some(p) = weak_tick.upgrade() else {
                return ControlFlow::Break;
            };
            if p.win.is_visible() {
                let state = p.client.state();
                p.render(&state);
            }
            ControlFlow::Continue
        });

        panel.render(&panel.client.state());
        panel
    }

    pub fn show(&self) {
        self.render(&self.client.state());
        if let Some(mon) = WidgetExt::display(&self.win)
            .monitors()
            .item(0)
            .and_downcast::<gdk::Monitor>()
        {
            let g = mon.geometry();
            let (w, h) = crate::geometry::window_size_for_screen(520, 620, g.width(), g.height());
            self.win.set_default_size(w, h);
        }
        self.win.present();
        self.scroll.grab_focus();
    }

    fn clear_body(&self) {
        while let Some(child) = self.body.first_child() {
            self.body.remove(&child);
        }
    }

    fn render(&self, state: &ClientState) {
        let previous_search = self.activity_search.borrow_mut().take();
        let mut search_query = String::new();
        let mut search_position = 0;
        let mut search_focused = false;
        if let Some(previous) = previous_search {
            search_query = previous.text().to_string();
            search_position = previous.position();
            let mut focus = gtk::prelude::RootExt::focus(&self.win);
            while let Some(widget) = focus {
                if widget == *previous.upcast_ref::<gtk::Widget>() {
                    search_focused = true;
                    break;
                }
                focus = widget.parent();
            }
        }
        let mut previous_outcome = 0u32;
        let mut outcome_focused = None;
        for (index, previous) in std::mem::take(&mut *self.activity_outcome.borrow_mut())
            .into_iter()
            .enumerate()
        {
            if previous.is_active() {
                previous_outcome = u32::try_from(index).unwrap_or(0);
            }
            let mut focus = gtk::prelude::RootExt::focus(&self.win);
            while let Some(widget) = focus {
                if widget == *previous.upcast_ref::<gtk::Widget>() {
                    outcome_focused = Some(index);
                    break;
                }
                focus = widget.parent();
            }
        }
        self.clear_body();
        let dm = DisplayModel::from_state(state, now_unix());
        self.body
            .append(&plain_label("wcos-title", &dm.engine_line));
        if let Some(notice) = local_snapshot_recovery_notice(state) {
            let banner = gtk::Box::builder()
                .orientation(gtk::Orientation::Vertical)
                .spacing(2)
                .accessible_role(gtk::AccessibleRole::Region)
                .build();
            banner.add_css_class("wcos-tray-card");
            banner.update_property(&[gtk::accessible::Property::Label(
                "Security status recovery notice",
            )]);
            banner.append(&plain_label("wcos-app-name", "Safe fallback active"));
            banner.append(&plain_label("wcos-app-note", notice));
            self.body.append(&banner);
        }
        if let Some(defs) = &dm.defs_line {
            self.body.append(&plain_label("wcos-app-note", defs));
        }

        if let Some(det_status) = &dm.detections_status {
            self.body.append(&plain_label("wcos-app-note", det_status));
        }
        for d in &dm.detections {
            let card = gtk::Box::new(gtk::Orientation::Vertical, 2);
            card.append(&plain_label("wcos-app-name", &d.app_line));
            card.append(&plain_label("wcos-app-note", &d.time_text));
            card.append(&plain_label("wcos-app-note", &d.names_line));
            self.body.append(&card);
        }
        if let Some(total) = &dm.detections_total_note {
            self.body.append(&plain_label("wcos-app-note", total));
        }
        if let Some(dropped) = &dm.detections_dropped_note {
            self.body.append(&plain_label("wcos-app-note", dropped));
        }

        if let Some(section) = &dm.not_inspected {
            self.body
                .append(&plain_label("wcos-app-name", &section.heading));
            for entry in &section.entries {
                let card = gtk::Box::new(gtk::Orientation::Vertical, 2);
                card.append(&plain_label("wcos-app-name", &entry.app_line));
                card.append(&plain_label("wcos-app-note", &entry.time_text));
                card.append(&plain_label("wcos-app-note", &entry.note));
                self.body.append(&card);
            }
            if let Some(dropped) = &section.dropped_note {
                self.body.append(&plain_label("wcos-app-note", dropped));
            }
        }
        // BEGIN monitoring health display
        if let Some(section) = monitoring_health::from_env() {
            self.body
                .append(&gtk::Separator::new(gtk::Orientation::Horizontal));
            let card = gtk::Box::builder()
                .orientation(gtk::Orientation::Vertical)
                .spacing(2)
                .accessible_role(gtk::AccessibleRole::Region)
                .build();
            card.add_css_class("wcos-tray-card");
            card.update_property(&[gtk::accessible::Property::Label(
                "Event monitoring (read-only)",
            )]);
            card.append(&plain_label(
                "wcos-app-name",
                "Event monitoring (read-only)",
            ));
            for (index, line) in section.lines.iter().enumerate() {
                let class = if section.degraded && index == 0 {
                    "wcos-app-name"
                } else {
                    "wcos-app-note"
                };
                card.append(&plain_label(class, line));
            }
            self.body.append(&card);
        }
        // END monitoring health display
        // BEGIN optional diagnostics display
        let opt_diag = optional_diagnostics_from_env();
        for section in [
            opt_diag.firewall_live.as_ref(),
            opt_diag.hardware_diagnostics.as_ref(),
            opt_diag.pack_status.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            self.body
                .append(&gtk::Separator::new(gtk::Orientation::Horizontal));
            let card = gtk::Box::builder()
                .orientation(gtk::Orientation::Vertical)
                .spacing(2)
                .accessible_role(gtk::AccessibleRole::Region)
                .build();
            card.add_css_class("wcos-tray-card");
            card.update_property(&[gtk::accessible::Property::Label(section.heading)]);
            card.append(&plain_label("wcos-app-name", section.heading));
            let highlight =
                section.severity != crate::security_status::optional_diagnostics::Severity::Pass;
            for (index, line) in section.lines.iter().enumerate() {
                let class = if highlight && index == 0 {
                    "wcos-app-name"
                } else {
                    "wcos-app-note"
                };
                card.append(&plain_label(class, line));
            }
            self.body.append(&card);
        }
        // END optional diagnostics display
        if let Some(section) = app_permissions::from_env() {
            self.body
                .append(&gtk::Separator::new(gtk::Orientation::Horizontal));
            self.body
                .append(&plain_label("wcos-app-name", "App permissions (read-only)"));
            match section {
                app_permissions::Section::Error(message) => {
                    self.body.append(&plain_label("wcos-app-note", message));
                }
                app_permissions::Section::Apps(apps) => {
                    if apps.is_empty() {
                        self.body.append(&plain_label(
                            "wcos-app-note",
                            "No apps have recorded permissions. Unlisted apps are denied access.",
                        ));
                    }
                    for app in apps {
                        let card = gtk::Box::new(gtk::Orientation::Vertical, 2);
                        card.add_css_class("wcos-tray-card");
                        card.append(&plain_label("wcos-app-name", &app.title));
                        card.append(&plain_label("wcos-app-note", &app.allowed));
                        card.append(&plain_label("wcos-app-note", &app.denied));
                        if let Some(ask) = &app.ask {
                            card.append(&plain_label("wcos-app-note", ask));
                        }
                        self.body.append(&card);
                    }
                }
            }
        }
        if let Some(section) = app_receipts::from_env() {
            self.body
                .append(&gtk::Separator::new(gtk::Orientation::Horizontal));
            self.body
                .append(&plain_label("wcos-app-name", "App activity (read-only)"));
            match section {
                app_receipts::Section::Error(message) => {
                    self.body.append(&plain_label("wcos-app-note", message));
                }
                app_receipts::Section::Activity(activity) => {
                    self.body
                        .append(&plain_label("wcos-app-note", &activity.overview));
                    if !activity.receipts.is_empty() {
                        self.body
                            .append(&plain_label("wcos-app-note", &activity.events));
                        self.body
                            .append(&plain_label("wcos-app-note", &activity.outcomes));
                    }
                    let search = gtk::Entry::new();
                    search.set_placeholder_text(Some("App name, event, or summary"));
                    search.set_tooltip_text(Some("Search app activity (Ctrl+F)"));
                    search.set_focusable(true);
                    search.set_can_focus(true);
                    search.set_hexpand(true);
                    search.set_max_length(256);
                    search.update_property(&[gtk::accessible::Property::Label(
                        "Search app activity",
                    )]);
                    let search_label = plain_label("wcos-app-note", "Search app activity (Ctrl+F)");
                    search_label.set_mnemonic_widget(Some(&search));
                    self.body.append(&search_label);
                    self.body.append(&search);

                    let mut outcome_labels = vec!["All"];
                    outcome_labels.extend(
                        app_receipts::OUTCOME_FILTERS
                            .iter()
                            .map(|(_, label)| *label),
                    );
                    let previous_label = usize::try_from(previous_outcome)
                        .ok()
                        .and_then(|i| outcome_labels.get(i))
                        .copied()
                        .unwrap_or("All");
                    let outcome_heading = plain_label(
                        "wcos-app-note",
                        &format!("Filter by outcome: {previous_label}"),
                    );
                    self.body.append(&outcome_heading);
                    let outcome_grid = gtk::FlowBox::new();
                    outcome_grid.set_selection_mode(gtk::SelectionMode::None);
                    outcome_grid.set_min_children_per_line(2);
                    outcome_grid.set_max_children_per_line(4);
                    outcome_grid.set_column_spacing(4);
                    outcome_grid.set_row_spacing(4);
                    let mut outcome_buttons: Vec<gtk::ToggleButton> = Vec::new();
                    for (index, label) in outcome_labels.iter().enumerate() {
                        let button = gtk::ToggleButton::with_label(label);
                        button.set_use_underline(false);
                        button.add_css_class("wcos-security-btn");
                        button.add_css_class("wcos-action");
                        button.set_focusable(true);
                        button.set_can_focus(true);
                        button.update_property(&[gtk::accessible::Property::Description(
                            "Filter app activity by outcome",
                        )]);
                        if let Some(first) = outcome_buttons.first() {
                            button.set_group(Some(first));
                        }
                        if u32::try_from(index).ok() == Some(previous_outcome) {
                            button.set_active(true);
                        }
                        if button.is_active() {
                            button.add_css_class("wcos-filter-active");
                        }
                        outcome_grid.insert(&button, -1);
                        outcome_buttons.push(button);
                    }
                    self.body.append(&outcome_grid);
                    let selected_outcome = Rc::new(std::cell::Cell::new(previous_outcome));
                    let current_outcome = selected_outcome.clone();

                    let filter_status = plain_label("wcos-app-note", "");
                    filter_status.set_visible(false);
                    self.body.append(&filter_status);
                    let mut cards = Vec::new();
                    for receipt in activity.receipts {
                        let card = gtk::Box::new(gtk::Orientation::Vertical, 2);
                        card.add_css_class("wcos-tray-card");
                        card.append(&plain_label("wcos-app-name", &receipt.title));
                        card.append(&plain_label("wcos-app-note", &receipt.event));
                        if !receipt.summary.is_empty() {
                            card.append(&plain_label("wcos-app-note", &receipt.summary));
                        }
                        self.body.append(&card);
                        cards.push((receipt, card));
                    }
                    let apply = move |query: &str| {
                        let mut matched = 0usize;
                        let outcome = current_outcome.get();
                        for (receipt, card) in &cards {
                            let visible = app_receipts::matches(receipt, query)
                                && app_receipts::matches_outcome(receipt, outcome);
                            card.set_visible(visible);
                            if visible {
                                matched = matched.saturating_add(1);
                            }
                        }
                        if query.trim().is_empty() && outcome == 0 {
                            filter_status.set_text("");
                            filter_status.set_visible(false);
                        } else if matched == 0 && outcome != 0 {
                            filter_status.set_text(
                                "No app activity matches your filters. Clear the search and choose All to show all activity receipts.",
                            );
                            filter_status.set_visible(true);
                        } else if matched == 0 {
                            filter_status.set_text(
                                "No app activity matches your search. Clear the search to show all activity receipts.",
                            );
                            filter_status.set_visible(true);
                        } else {
                            filter_status.set_text(&format!(
                                "Matching activity receipts: {matched} of {}.",
                                cards.len()
                            ));
                            filter_status.set_visible(true);
                        }
                    };
                    search.set_text(&search_query);
                    search.set_position(search_position);
                    apply(&search_query);
                    let apply = Rc::new(apply);
                    let apply_search = apply.clone();
                    search.connect_changed(move |entry| apply_search(entry.text().as_str()));
                    for (index, button) in outcome_buttons.iter().enumerate() {
                        let selected_outcome = selected_outcome.clone();
                        let weak_search = search.downgrade();
                        let apply = apply.clone();
                        let outcome_heading = outcome_heading.clone();
                        let label = button.label().unwrap_or_default();
                        let index = u32::try_from(index).unwrap_or(u32::MAX);
                        button.connect_toggled(move |button| {
                            if button.is_active() {
                                button.add_css_class("wcos-filter-active");
                                outcome_heading.set_text(&format!("Filter by outcome: {label}"));
                            } else {
                                button.remove_css_class("wcos-filter-active");
                            }
                            if button.is_active() {
                                selected_outcome.set(index);
                                if let Some(search) = weak_search.upgrade() {
                                    apply(search.text().as_str());
                                }
                            }
                        });
                    }
                    if let Some(button) = outcome_focused.and_then(|i| outcome_buttons.get(i)) {
                        button.grab_focus();
                    }
                    *self.activity_outcome.borrow_mut() = outcome_buttons;
                    *self.activity_search.borrow_mut() = Some(search.clone());
                    if search_focused {
                        search.grab_focus_without_selecting();
                    }
                }
            }
        }
    }
}

const MAX_SNAPSHOT_BYTES: u64 = 64 * 1024;
pub const MAX_SNAPSHOT_PATH_BYTES: usize = 4096;

/// Inspect an optional local security status snapshot file (`WCOS_SECURITY_STATUS_FILE`)
/// without following symlinks, returning a plain-language fallback notice if missing, empty,
/// oversized, symlinked, or malformed.
fn is_safe_snapshot_path(path: &Path) -> bool {
    if path.as_os_str().is_empty() || path.as_os_str().len() > MAX_SNAPSHOT_PATH_BYTES {
        return false;
    }
    let s = path.to_string_lossy();
    if s.trim().is_empty() || s.contains('\0') || s.chars().any(|c| c.is_control()) {
        return false;
    }
    if path.components().any(|c| matches!(c, Component::ParentDir))
        || s.replace('\\', "/").split('/').any(|seg| seg == "..")
    {
        return false;
    }
    let vfs = format!("/{}", s.trim_start_matches('/'));
    for sys_prefix in ["/dev/", "/proc/", "/sys/"] {
        if vfs.starts_with(sys_prefix) || vfs == sys_prefix[..sys_prefix.len() - 1] {
            return false;
        }
    }
    for anc in path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc == Path::new("/") {
            break;
        }
        if let Ok(meta) = fs::symlink_metadata(anc) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return false;
            }
        }
    }
    true
}

pub(crate) fn inspect_snapshot_file(path: &Path) -> Option<&'static str> {
    if !is_safe_snapshot_path(path) {
        return Some(
            "Local security status snapshot is not a safe regular file and was ignored. Fail-closed protection defaults remain in place.",
        );
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Some(
                "Local security status snapshot is missing. Fail-closed protection defaults remain in place and your desktop stays usable.",
            );
        }
        Err(_) => {
            return Some(
                "Local security status snapshot could not be opened. Fail-closed protection defaults remain in place and your desktop stays usable.",
            );
        }
    };
    if meta.file_type().is_symlink()
        || !meta.file_type().is_file()
        || meta.len() > MAX_SNAPSHOT_BYTES
    {
        return Some(
            "Local security status snapshot is not a safe regular file and was ignored. Fail-closed protection defaults remain in place.",
        );
    }
    if meta.len() == 0 {
        return Some(
            "Local security status snapshot is empty. Fail-closed protection defaults remain in place and your desktop stays usable.",
        );
    }
    const O_NOFOLLOW: i32 = 0x20000;
    const O_NONBLOCK: i32 = 0x800;
    const O_CLOEXEC: i32 = 0x80000;
    const O_NOCTTY: i32 = 0x100;
    let Ok(file) = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)
        .open(path)
    else {
        return Some(
            "Local security status snapshot could not be read as text. Fail-closed protection defaults remain in place.",
        );
    };
    let Ok(fmeta) = file.metadata() else {
        return Some(
            "Local security status snapshot could not be read as text. Fail-closed protection defaults remain in place.",
        );
    };
    use std::os::unix::fs::PermissionsExt;
    if !fmeta.is_file()
        || (fmeta.permissions().mode() & 0o444) == 0
        || fmeta.len() > MAX_SNAPSHOT_BYTES
    {
        return Some(
            "Local security status snapshot is not a safe regular file and was ignored. Fail-closed protection defaults remain in place.",
        );
    }
    let mut buf = Vec::new();
    if file
        .take(MAX_SNAPSHOT_BYTES + 1)
        .read_to_end(&mut buf)
        .is_err()
        || (buf.len() as u64) > MAX_SNAPSHOT_BYTES
    {
        return Some(
            "Local security status snapshot is not a safe regular file and was ignored. Fail-closed protection defaults remain in place.",
        );
    }
    let Ok(text) = String::from_utf8(buf) else {
        return Some(
            "Local security status snapshot could not be read as text. Fail-closed protection defaults remain in place.",
        );
    };
    if text.contains('\0') {
        return Some(
            "Local security status snapshot is malformed and was ignored. Fail-closed protection defaults remain in place.",
        );
    }
    if text.trim().is_empty() {
        return Some(
            "Local security status snapshot is empty. Fail-closed protection defaults remain in place and your desktop stays usable.",
        );
    }
    match crate::json::parse(&text) {
        Ok(crate::json::Value::Obj(_)) => None,
        _ => Some(
            "Local security status snapshot is malformed and was ignored. Fail-closed protection defaults remain in place.",
        ),
    }
}

fn local_snapshot_recovery_notice(state: &ClientState) -> Option<&'static str> {
    if let Ok(path) = std::env::var("WCOS_SECURITY_STATUS_FILE") {
        if !path.trim().is_empty() {
            if let Some(msg) = inspect_snapshot_file(Path::new(&path)) {
                return Some(msg);
            }
        }
    }
    if matches!(state, ClientState::Unavailable) {
        return Some(
            "The security status service is not reachable right now. Fail-closed protection defaults remain in place and your desktop stays usable.",
        );
    }
    None
}

fn should_close_on_key(key: gdk::Key) -> bool {
    key == gdk::Key::Escape
}

// BEGIN app permissions reader
mod app_permissions {
    use std::collections::BTreeSet;
    use std::fs::{self, OpenOptions};
    use std::io::Read;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::path::{Component, Path};

    use crate::json::Value;

    pub const MAX_BYTES: u64 = 64 * 1024;
    const MAX_APPS: usize = 1024;
    pub const DEGRADED: &str =
        "Error: App permissions are unavailable because the permissions data is degraded. No permissions are shown.";
    pub const MALFORMED: &str =
        "Error: App permissions could not be read because the security status report is missing or invalid. No permissions are shown.";

    const CAPABILITIES: [(&str, &str); 10] = [
        ("microphone", "Microphone"),
        ("camera", "Camera"),
        ("screen_capture", "Screen capture"),
        ("network", "Network"),
        ("documents", "Documents"),
        ("downloads", "Downloads"),
        ("pictures", "Pictures"),
        ("removable_drives", "Removable drives"),
        ("usb_hid", "USB input devices"),
        ("autostart", "Start automatically"),
    ];

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct App {
        pub title: String,
        pub allowed: String,
        pub denied: String,
        pub ask: Option<String>,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum Section {
        Apps(Vec<App>),
        Error(&'static str),
    }

    fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
        match v {
            Value::Obj(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn req<'a>(v: &'a Value, key: &str) -> Result<&'a Value, ()> {
        get(v, key).ok_or(())
    }

    fn string<'a>(v: &'a Value, key: &str) -> Result<&'a str, ()> {
        match req(v, key)? {
            Value::Str(s) => Ok(s.as_str()),
            _ => Err(()),
        }
    }

    fn array<'a>(v: &'a Value, key: &str) -> Result<&'a [Value], ()> {
        match req(v, key)? {
            Value::Arr(a) => Ok(a.as_slice()),
            _ => Err(()),
        }
    }

    fn ensure(condition: bool) -> Result<(), ()> {
        if condition {
            Ok(())
        } else {
            Err(())
        }
    }

    fn expect_value(v: &Value, key: &str, expected: Value) -> Result<(), ()> {
        ensure(req(v, key)? == &expected)
    }

    fn text_is(v: &Value, key: &str, expected: &str) -> Result<(), ()> {
        ensure(string(v, key)? == expected)
    }

    fn valid_id(id: &str) -> bool {
        let mut bytes = id.bytes();
        let Some(first) = bytes.next() else {
            return false;
        };
        id.len() <= 96
            && (first.is_ascii_lowercase() || first.is_ascii_digit())
            && bytes.all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
            })
    }

    fn joined(prefix: &str, items: &[&str]) -> String {
        if items.is_empty() {
            format!("{prefix}: None")
        } else {
            format!("{prefix}: {}", items.join(", "))
        }
    }

    fn parse_apps(root: &Value, p: &Value) -> Result<Vec<App>, ()> {
        text_is(root, "schema", "wcos.security_center.status.v1")?;
        expect_value(root, "schema_version", Value::Int(Some(1)))?;
        expect_value(root, "telemetry_enabled", Value::Bool(false))?;
        expect_value(root, "network_io", Value::Bool(false))?;
        ensure(matches!(
            string(root, "overall")?,
            "protected" | "attention" | "degraded"
        ))?;
        text_is(p, "status", "ok")?;
        expect_value(p, "read_only", Value::Bool(true))?;
        expect_value(p, "fail_closed", Value::Bool(false))?;
        text_is(p, "reason", "")?;

        let summary = req(p, "summary")?;
        text_is(summary, "schema", "wcos-app-permissions-v1")?;
        expect_value(summary, "schema_version", Value::Int(Some(1)))?;
        expect_value(summary, "telemetry_enabled", Value::Bool(false))?;
        text_is(summary, "default_policy", "deny")?;
        let caps = array(summary, "capabilities")?;
        ensure(caps.len() == CAPABILITIES.len())?;
        for (actual, (key, _)) in caps.iter().zip(CAPABILITIES.iter()) {
            ensure(matches!(actual, Value::Str(s) if s == key))?;
        }

        let apps = array(summary, "apps")?;
        ensure(apps.len() <= MAX_APPS)?;
        let mut ids = BTreeSet::new();
        let mut grants = BTreeSet::new();
        let mut out = Vec::with_capacity(apps.len());
        for app in apps {
            let id = string(app, "app_id")?;
            ensure(valid_id(id) && ids.insert(id))?;
            let name = string(app, "display_name")?;
            ensure(
                !name.trim().is_empty()
                    && name.chars().count() <= 128
                    && !name.chars().any(char::is_control),
            )?;
            let name = crate::text::clean(name, 128);
            ensure(!name.is_empty())?;
            ensure(matches!(
                string(app, "origin")?,
                "linux" | "wine" | "system"
            ))?;
            ensure(matches!(req(app, "updated_unix")?, Value::Int(Some(n)) if *n >= 0))?;
            let states = req(app, "capabilities")?;
            match states {
                Value::Obj(fields) => ensure(fields.len() == CAPABILITIES.len())?,
                _ => return Err(()),
            }
            let mut allowed = Vec::new();
            let mut denied = Vec::new();
            let mut ask = Vec::new();
            for (key, label) in CAPABILITIES {
                match string(states, key)? {
                    "allow" => {
                        allowed.push(label);
                        grants.insert((id, key));
                    }
                    "deny" => denied.push(label),
                    "ask" => ask.push(label),
                    _ => return Err(()),
                }
            }
            out.push(App {
                title: format!("{name} ({id})"),
                allowed: joined("Allowed", &allowed),
                denied: joined("Denied", &denied),
                ask: if ask.is_empty() {
                    None
                } else {
                    Some(joined("Ask first", &ask))
                },
            });
        }

        let listed = array(p, "granted_permissions")?;
        let mut reported = BTreeSet::new();
        for grant in listed {
            let id = string(grant, "app_id")?;
            let cap = string(grant, "capability")?;
            ensure(reported.insert((id, cap)))?;
        }
        ensure(reported == grants)?;
        let count = i64::try_from(grants.len()).map_err(|_| ())?;
        expect_value(p, "granted_count", Value::Int(Some(count)))?;
        Ok(out)
    }

    /// Older reports without `app_permissions` keep their existing display.
    pub fn parse_report(text: &str) -> Option<Section> {
        let Ok(root @ Value::Obj(_)) = crate::json::parse(text) else {
            return Some(Section::Error(MALFORMED));
        };
        let mut permission_problem = false;
        let mut bad_reasons = false;
        if let Some(reasons) = get(&root, "reasons") {
            match reasons {
                Value::Arr(items) => {
                    for item in items {
                        match item {
                            Value::Str(s) => {
                                if s.starts_with("app_permissions") {
                                    permission_problem = true;
                                }
                            }
                            _ => bad_reasons = true,
                        }
                    }
                }
                _ => bad_reasons = true,
            }
        }
        let Some(p) = get(&root, "app_permissions") else {
            return if permission_problem {
                Some(Section::Error(DEGRADED))
            } else {
                None
            };
        };
        if permission_problem || string(p, "status") == Ok("degraded") {
            return Some(Section::Error(DEGRADED));
        }
        if bad_reasons || get(&root, "reasons").is_none() {
            return Some(Section::Error(MALFORMED));
        }
        Some(match parse_apps(&root, p) {
            Ok(apps) => Section::Apps(apps),
            Err(()) => Section::Error(MALFORMED),
        })
    }

    pub(super) fn read_report(path: &Path) -> Option<String> {
        let s = path.to_str()?;
        if s.trim().is_empty() || s.len() > 4096 || s.chars().any(char::is_control) {
            return None;
        }
        if path.components().any(|c| matches!(c, Component::ParentDir))
            || s.replace('\\', "/").split('/').any(|seg| seg == "..")
        {
            return None;
        }
        let vfs = format!("/{}", s.trim_start_matches('/'));
        for prefix in ["/dev", "/proc", "/sys"] {
            if vfs == prefix
                || vfs
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
            {
                return None;
            }
        }
        for anc in path.ancestors().skip(1) {
            if anc.as_os_str().is_empty() || anc == Path::new("/") {
                break;
            }
            let meta = fs::symlink_metadata(anc).ok()?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return None;
            }
        }
        let meta = fs::symlink_metadata(path).ok()?;
        if !meta.file_type().is_file() || meta.len() > MAX_BYTES {
            return None;
        }
        const O_NOFOLLOW: i32 = 0x20000;
        const O_NONBLOCK: i32 = 0x800;
        const O_CLOEXEC: i32 = 0x80000;
        const O_NOCTTY: i32 = 0x100;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)
            .open(path)
            .ok()?;
        let meta = file.metadata().ok()?;
        if !meta.is_file() || (meta.permissions().mode() & 0o444) == 0 || meta.len() > MAX_BYTES {
            return None;
        }
        let mut buf = Vec::new();
        file.take(MAX_BYTES + 1).read_to_end(&mut buf).ok()?;
        if u64::try_from(buf.len()).ok()? > MAX_BYTES {
            return None;
        }
        let text = String::from_utf8(buf).ok()?;
        if text.contains('\0') {
            return None;
        }
        Some(text)
    }

    pub fn load(path: &Path) -> Option<Section> {
        match read_report(path) {
            Some(text) => parse_report(&text),
            None => Some(Section::Error(MALFORMED)),
        }
    }

    pub fn from_env() -> Option<Section> {
        let value = std::env::var_os("WCOS_SECURITY_STATUS_FILE")?;
        match value.to_str() {
            Some(s) if s.trim().is_empty() => None,
            Some(s) => load(Path::new(s)),
            None => Some(Section::Error(MALFORMED)),
        }
    }
}
// END app permissions reader

// BEGIN app receipts reader
mod app_receipts {
    use std::collections::BTreeMap;
    use std::path::Path;

    use crate::json::Value;

    const MAX_RECEIPTS: usize = 100;
    pub const DEGRADED: &str =
        "Error: App activity is unavailable because the activity data is degraded. No activity receipts are shown.";
    pub const MALFORMED: &str =
        "Error: App activity could not be read because the activity data is invalid. No activity receipts are shown.";

    const EVENTS: [(&str, &str); 6] = [
        ("device_access", "Device access"),
        ("permission_denied", "Permission denied"),
        ("scan_verdict", "Scan result"),
        ("sandbox_run", "Sandbox run"),
        ("file_touch_summary", "File access"),
        ("network_egress", "Network access"),
    ];
    const OUTCOMES: [(&str, &str); 7] = [
        ("allowed", "Allowed"),
        ("denied", "Denied"),
        ("started", "Started"),
        ("stopped", "Stopped"),
        ("clean", "Clean"),
        ("quarantined", "Moved to quarantine"),
        ("info", "Information"),
    ];

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Receipt {
        pub title: String,
        pub event: String,
        pub summary: String,
        pub outcome: &'static str,
    }

    pub const OUTCOME_FILTERS: [(&str, &str); 7] = [
        ("allowed", "Allowed"),
        ("clean", "Clean"),
        ("denied", "Denied"),
        ("started", "Started"),
        ("stopped", "Stopped"),
        ("quarantined", "Moved to quarantine"),
        ("info", "Information"),
    ];

    /// Zero shows every outcome. Other indices match one stored outcome exactly.
    pub fn matches_outcome(receipt: &Receipt, selected: u32) -> bool {
        if selected == 0 {
            return true;
        }
        usize::try_from(selected)
            .ok()
            .and_then(|index| index.checked_sub(1))
            .and_then(|index| OUTCOME_FILTERS.get(index))
            .is_some_and(|(key, _)| receipt.outcome == *key)
    }

    /// Match a literal, case-insensitive query against the displayed receipt fields.
    pub fn matches(receipt: &Receipt, query: &str) -> bool {
        let needle = query.trim().to_lowercase();
        needle.is_empty()
            || [&receipt.title, &receipt.event, &receipt.summary]
                .iter()
                .any(|field| field.to_lowercase().contains(&needle))
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Activity {
        pub overview: String,
        pub events: String,
        pub outcomes: String,
        pub receipts: Vec<Receipt>,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum Section {
        Activity(Activity),
        Error(&'static str),
    }

    fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
        match v {
            Value::Obj(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn ensure(ok: bool) -> Result<(), ()> {
        if ok {
            Ok(())
        } else {
            Err(())
        }
    }

    fn string<'a>(v: &'a Value, key: &str) -> Result<&'a str, ()> {
        match get(v, key) {
            Some(Value::Str(s)) => Ok(s.as_str()),
            _ => Err(()),
        }
    }

    fn count(v: &Value) -> Result<i64, ()> {
        match v {
            Value::Int(Some(n)) if *n >= 0 => Ok(*n),
            _ => Err(()),
        }
    }

    fn number(v: &Value, key: &str) -> Result<i64, ()> {
        count(get(v, key).ok_or(())?)
    }

    fn expect(v: &Value, key: &str, expected: Value) -> Result<(), ()> {
        ensure(get(v, key) == Some(&expected))
    }

    fn exact_fields(v: &Value, required: &[&str], optional: &[&str]) -> Result<(), ()> {
        let Value::Obj(fields) = v else {
            return Err(());
        };
        ensure(required.iter().all(|key| get(v, key).is_some()))?;
        ensure(
            fields.iter().all(|(key, _)| {
                required.contains(&key.as_str()) || optional.contains(&key.as_str())
            }),
        )
    }

    fn label(table: &[(&str, &'static str)], key: &str) -> Result<&'static str, ()> {
        table
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, label)| *label)
            .ok_or(())
    }

    fn counts<'a>(
        p: &'a Value,
        key: &str,
        table: &[(&str, &'static str)],
        total: i64,
    ) -> Result<BTreeMap<&'a str, i64>, ()> {
        let Some(Value::Obj(fields)) = get(p, key) else {
            return Err(());
        };
        let mut out = BTreeMap::new();
        let mut sum: i64 = 0;
        for (name, value) in fields {
            label(table, name)?;
            let n = count(value)?;
            sum = sum.checked_add(n).ok_or(())?;
            out.insert(name.as_str(), n);
        }
        ensure(sum == total)?;
        Ok(out)
    }

    fn describe(prefix: &str, map: &BTreeMap<&str, i64>, table: &[(&str, &'static str)]) -> String {
        let parts: Vec<String> = map
            .iter()
            .map(|(key, n)| {
                let name = table
                    .iter()
                    .find(|(k, _)| k == key)
                    .map(|(_, label)| *label)
                    .unwrap_or(key);
                format!("{name}: {n}")
            })
            .collect();
        if parts.is_empty() {
            format!("{prefix}: None")
        } else {
            format!("{prefix}: {}", parts.join(", "))
        }
    }

    fn check_visible(
        totals: &BTreeMap<&str, i64>,
        visible: &BTreeMap<&str, i64>,
        truncated: bool,
    ) -> Result<(), ()> {
        for (key, n) in visible {
            ensure(*n <= totals.get(key).copied().unwrap_or(0))?;
        }
        if !truncated {
            for (key, n) in totals {
                ensure(*n == visible.get(key).copied().unwrap_or(0))?;
            }
        }
        Ok(())
    }

    fn display_text(r: &Value, key: &str, fallback: &str, max: usize) -> Result<String, ()> {
        let Some(value) = get(r, key) else {
            return Ok(fallback.to_string());
        };
        let Value::Str(s) = value else {
            return Err(());
        };
        ensure(!s.chars().any(char::is_control))?;
        let cleaned = crate::text::clean(&crate::text::scrub_user_path(s), max);
        if cleaned.is_empty() {
            Ok(fallback.to_string())
        } else {
            Ok(cleaned)
        }
    }

    fn valid_id(id: &str) -> bool {
        let mut bytes = id.bytes();
        let Some(first) = bytes.next() else {
            return false;
        };
        id.len() <= 96
            && (first.is_ascii_lowercase() || first.is_ascii_digit())
            && bytes.all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
            })
    }

    fn parse_activity(root: &Value, p: &Value) -> Result<Activity, ()> {
        ensure(string(root, "schema")? == "wcos.security_center.status.v1")?;
        expect(root, "schema_version", Value::Int(Some(1)))?;
        expect(root, "telemetry_enabled", Value::Bool(false))?;
        expect(root, "network_io", Value::Bool(false))?;
        ensure(matches!(
            string(root, "overall")?,
            "protected" | "attention" | "degraded"
        ))?;
        exact_fields(
            p,
            &[
                "status",
                "read_only",
                "fail_closed",
                "reason",
                "schema",
                "total_count",
                "returned_count",
                "truncated",
                "by_event_type",
                "by_outcome",
                "receipts",
            ],
            &[],
        )?;
        ensure(string(p, "status")? == "ok")?;
        expect(p, "read_only", Value::Bool(true))?;
        expect(p, "fail_closed", Value::Bool(false))?;
        ensure(string(p, "reason")?.is_empty())?;
        ensure(string(p, "schema")? == "wcos-app-receipt-v1")?;

        let Some(Value::Arr(rows)) = get(p, "receipts") else {
            return Err(());
        };
        ensure(rows.len() <= MAX_RECEIPTS)?;
        let total = number(p, "total_count")?;
        let returned = number(p, "returned_count")?;
        ensure(returned == i64::try_from(rows.len()).map_err(|_| ())? && returned <= total)?;
        let truncated = match get(p, "truncated") {
            Some(Value::Bool(b)) => *b,
            _ => return Err(()),
        };
        ensure(truncated == (returned < total))?;
        ensure(total == 0 || returned > 0)?;

        let events = counts(p, "by_event_type", &EVENTS, total)?;
        let outcomes = counts(p, "by_outcome", &OUTCOMES, total)?;
        let mut seen_events: BTreeMap<&str, i64> = BTreeMap::new();
        let mut seen_outcomes: BTreeMap<&str, i64> = BTreeMap::new();
        let mut receipts = Vec::with_capacity(rows.len());
        let mut previous: Option<i64> = None;

        for r in rows {
            exact_fields(
                r,
                &[
                    "schema",
                    "schema_version",
                    "telemetry_enabled",
                    "timestamp_unix",
                    "app_id",
                    "event_type",
                    "outcome",
                ],
                &["app_name", "resource", "summary"],
            )?;
            ensure(string(r, "schema")? == "wcos-app-receipt-v1")?;
            expect(r, "schema_version", Value::Int(Some(1)))?;
            expect(r, "telemetry_enabled", Value::Bool(false))?;
            let timestamp = number(r, "timestamp_unix")?;
            if let Some(prev) = previous {
                ensure(timestamp <= prev)?;
            }
            previous = Some(timestamp);
            let id = string(r, "app_id")?;
            ensure(valid_id(id))?;
            let event_key = string(r, "event_type")?;
            let outcome_key = string(r, "outcome")?;
            let event = label(&EVENTS, event_key)?;
            let outcome = label(&OUTCOMES, outcome_key)?;
            for (map, key) in [
                (&mut seen_events, event_key),
                (&mut seen_outcomes, outcome_key),
            ] {
                let n = map.entry(key).or_insert(0);
                *n = n.checked_add(1).ok_or(())?;
            }
            let name = display_text(r, "app_name", id, 128)?;
            let resource = display_text(r, "resource", "unknown", 64)?;
            let summary = display_text(r, "summary", "", 240)?;
            let time =
                crate::security_status::format_unix_time(u64::try_from(timestamp).map_err(|_| ())?);
            receipts.push(Receipt {
                title: format!("{name} ({id})"),
                event: format!("{event} · {outcome} · {resource} · {time}"),
                summary,
                outcome: OUTCOMES
                    .iter()
                    .find(|(key, _)| *key == outcome_key)
                    .map(|(key, _)| *key)
                    .unwrap_or(""),
            });
        }
        check_visible(&events, &seen_events, truncated)?;
        check_visible(&outcomes, &seen_outcomes, truncated)?;

        let overview = if total == 0 {
            "No app activity has been recorded.".to_string()
        } else if truncated {
            format!("Showing the {returned} most recent of {total} activity receipts.")
        } else if total == 1 {
            "Showing 1 activity receipt.".to_string()
        } else {
            format!("Showing {total} activity receipts.")
        };
        Ok(Activity {
            overview,
            events: describe("By event type", &events, &EVENTS),
            outcomes: describe("By outcome", &outcomes, &OUTCOMES),
            receipts,
        })
    }

    /// Reports without activity data keep their existing display. Unreadable reports
    /// already produce an error in the app permissions section.
    pub fn parse_report(text: &str) -> Option<Section> {
        let Ok(root @ Value::Obj(_)) = crate::json::parse(text) else {
            return None;
        };
        let mut problem = false;
        let mut bad_reasons = true;
        if let Some(Value::Arr(items)) = get(&root, "reasons") {
            bad_reasons = false;
            for item in items {
                match item {
                    Value::Str(s) => {
                        if s.starts_with("app_receipts") {
                            problem = true;
                        }
                    }
                    _ => bad_reasons = true,
                }
            }
        }
        let Some(p) = get(&root, "app_receipts") else {
            return if problem {
                Some(Section::Error(DEGRADED))
            } else {
                None
            };
        };
        if problem || string(p, "status") == Ok("degraded") {
            return Some(Section::Error(DEGRADED));
        }
        if bad_reasons {
            return Some(Section::Error(MALFORMED));
        }
        Some(match parse_activity(&root, p) {
            Ok(activity) => Section::Activity(activity),
            Err(()) => Section::Error(MALFORMED),
        })
    }

    pub fn load(path: &Path) -> Option<Section> {
        super::app_permissions::read_report(path).and_then(|text| parse_report(&text))
    }

    pub fn from_env() -> Option<Section> {
        let value = std::env::var_os("WCOS_SECURITY_STATUS_FILE")?;
        let s = value.to_str()?;
        if s.trim().is_empty() {
            None
        } else {
            load(Path::new(s))
        }
    }
}
// END app receipts reader

// BEGIN monitoring health reader
mod monitoring_health {
    use crate::json::Value;
    use std::collections::BTreeSet;
    use std::path::Path;

    pub const INVALID: &str =
        "Monitoring health is unknown because the monitoring data is invalid or incomplete.";

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Section {
        pub degraded: bool,
        pub lines: Vec<String>,
    }

    fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
        match v {
            Value::Obj(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn ensure(ok: bool) -> Result<(), ()> {
        if ok {
            Ok(())
        } else {
            Err(())
        }
    }

    fn string<'a>(v: &'a Value, key: &str) -> Result<&'a str, ()> {
        match get(v, key) {
            Some(Value::Str(s)) => Ok(s.as_str()),
            _ => Err(()),
        }
    }

    fn number(v: &Value, key: &str) -> Result<i64, ()> {
        match get(v, key) {
            Some(Value::Int(Some(n))) if *n >= 0 => Ok(*n),
            _ => Err(()),
        }
    }

    fn strings(v: &Value, key: &str) -> Result<Vec<String>, ()> {
        let Some(Value::Arr(items)) = get(v, key) else {
            return Err(());
        };
        items
            .iter()
            .map(|item| match item {
                Value::Str(s) => Ok(s.clone()),
                _ => Err(()),
            })
            .collect()
    }

    fn parse(root: &Value, m: &Value) -> Result<Section, ()> {
        ensure(string(root, "schema")? == "wcos.security_center.status.v1")?;
        ensure(get(root, "schema_version") == Some(&Value::Int(Some(1))))?;
        ensure(get(root, "telemetry_enabled") == Some(&Value::Bool(false)))?;
        ensure(get(root, "network_io") == Some(&Value::Bool(false)))?;
        let overall = string(root, "overall")?;
        ensure(matches!(overall, "protected" | "attention" | "degraded"))?;
        let root_reasons = strings(root, "reasons")?;
        let reasons = strings(m, "reasons")?;
        let reason_set: BTreeSet<&str> = reasons.iter().map(String::as_str).collect();
        ensure(reason_set.len() == reasons.len())?;
        let reported: BTreeSet<&str> = root_reasons
            .iter()
            .map(String::as_str)
            .filter(|r| r.starts_with("monitoring"))
            .collect();
        ensure(reported == reason_set)?;
        let status = string(m, "status")?;

        let unavailable = [
            (
                "monitoring_health_missing",
                "The monitoring health record is missing.",
            ),
            (
                "monitoring_health_unreadable",
                "The monitoring health record could not be read.",
            ),
            (
                "monitoring_health_malformed",
                "The monitoring health record is damaged.",
            ),
            (
                "monitoring_health_not_private",
                "The monitoring health record does not have the required private access settings.",
            ),
            (
                "monitoring_health_invalid_path",
                "The location configured for the monitoring health record is not allowed.",
            ),
        ];
        let Value::Obj(fields) = m else {
            return Err(());
        };
        let required = [
            "status",
            "reasons",
            "dropped_events",
            "output_failures",
            "last_output_failure",
            "pending_events",
            "state",
        ];
        ensure(required.iter().all(|key| get(m, key).is_some()))?;
        ensure(fields.iter().all(|(key, _)| {
            required.contains(&key.as_str())
                || matches!(
                    key.as_str(),
                    "rotation_lost_segments" | "rotation_lost_events"
                )
        }))?;

        if let Some((_, message)) = unavailable
            .iter()
            .find(|(code, _)| reason_set.contains(code))
        {
            ensure(reason_set.len() == 1 && status == "degraded" && overall == "degraded")?;
            for key in [
                "dropped_events",
                "output_failures",
                "last_output_failure",
                "pending_events",
                "state",
            ] {
                ensure(get(m, key) == Some(&Value::Null))?;
            }
            ensure(fields.len() == required.len())?;
            return Ok(Section {
                degraded: true,
                lines: vec![
                    "Security status: degraded.".into(),
                    format!("Monitoring is degraded. {message}"),
                    "Dropped events, output failures, and rotation loss are unknown.".into(),
                ],
            });
        }

        let dropped = number(m, "dropped_events")?;
        let failures = number(m, "output_failures")?;
        let pending = number(m, "pending_events")?;
        let last = string(m, "last_output_failure")?;
        let failure_text = match last {
            "" => None,
            "output_unavailable" => Some("The event output was unavailable."),
            "output_full" => Some("The event output was full."),
            "write_failed" => Some("Writing monitoring events failed."),
            "shutdown_timeout" => Some("Monitoring timed out while shutting down."),
            _ => return Err(()),
        };
        ensure(failures > 0 || failure_text.is_none())?;
        let state = string(m, "state")?;
        ensure(matches!(state, "running" | "stopped"))?;

        let rotation = match (
            get(m, "rotation_lost_segments"),
            get(m, "rotation_lost_events"),
        ) {
            (None, None) => None,
            (Some(_), Some(_)) => Some((
                number(m, "rotation_lost_segments")?,
                number(m, "rotation_lost_events")?,
            )),
            _ => return Err(()),
        };
        let mut expected = BTreeSet::new();
        if dropped > 0 {
            expected.insert("monitoring_events_dropped");
        }
        if failures > 0 {
            expected.insert("monitoring_output_failed");
        }
        if let Some((segments, events)) = rotation {
            if segments > 0 {
                expected.insert("monitoring_rotation_loss");
            } else {
                ensure(events == 0)?;
            }
        }
        ensure(reason_set == expected)?;
        let degraded = !expected.is_empty();
        if degraded {
            ensure(status == "degraded" && overall == "degraded")?;
        } else {
            ensure(status == "ok")?;
            ensure(pending == 0)?;
        }

        let mut lines = Vec::new();
        if degraded {
            lines.push("Security status: degraded.".into());
            lines.push(
                "Monitoring is degraded. Some security events may not have been recorded.".into(),
            );
        } else if state == "stopped" {
            lines.push("No monitoring problems were recorded before monitoring stopped.".into());
        } else {
            lines.push(
                "Monitoring is healthy. No lost events or output failures were recorded.".into(),
            );
        }
        lines.push(
            if state == "running" {
                "Event monitoring state: running."
            } else {
                "Event monitoring state: stopped."
            }
            .into(),
        );
        lines.push(format!("Dropped events: {dropped}"));
        lines.push(format!("Output failures: {failures}"));
        if let Some(message) = failure_text {
            lines.push(format!("Last output failure: {message}"));
        }
        if pending > 0 {
            lines.push(format!("Events still pending at shutdown: {pending}"));
        }
        match rotation {
            Some((segments, events)) => {
                lines.push(format!(
                    "Rotation loss: {events} unread events in {segments} removed event files."
                ));
            }
            None => lines.push("Rotation loss: not reported.".into()),
        }
        lines.push("Counts accumulate across restarts that use the same monitoring record.".into());
        Ok(Section { degraded, lines })
    }

    fn invalid() -> Section {
        Section {
            degraded: true,
            lines: vec!["Security status: degraded.".into(), INVALID.into()],
        }
    }

    pub fn parse_report(text: &str) -> Option<Section> {
        let Ok(root @ Value::Obj(_)) = crate::json::parse(text) else {
            // The app permissions section already reports unreadable reports.
            return None;
        };
        let Some(m) = get(&root, "monitoring") else {
            if let Some(Value::Arr(items)) = get(&root, "reasons") {
                if items
                    .iter()
                    .any(|item| matches!(item, Value::Str(s) if s.starts_with("monitoring")))
                {
                    return Some(invalid());
                }
            }
            return None;
        };
        Some(parse(&root, m).unwrap_or_else(|()| invalid()))
    }

    pub fn load(path: &Path) -> Option<Section> {
        super::app_permissions::read_report(path).and_then(|text| parse_report(&text))
    }

    pub fn from_env() -> Option<Section> {
        let value = std::env::var_os("WCOS_SECURITY_STATUS_FILE")?;
        let s = value.to_str()?;
        if s.trim().is_empty() {
            None
        } else {
            load(Path::new(s))
        }
    }
}
// END monitoring health reader

fn optional_diagnostics_from_env() -> crate::security_status::optional_diagnostics::Report {
    let Some(value) = std::env::var_os("WCOS_SECURITY_STATUS_FILE") else {
        return crate::security_status::optional_diagnostics::Report::default();
    };
    let Some(s) = value.to_str() else {
        return crate::security_status::optional_diagnostics::Report::default();
    };
    if s.trim().is_empty() {
        return crate::security_status::optional_diagnostics::Report::default();
    }
    match app_permissions::read_report(std::path::Path::new(s)) {
        Some(text) => crate::security_status::optional_diagnostics::parse_report(&text),
        None => crate::security_status::optional_diagnostics::Report::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_closes_security_panel_and_other_keys_proceed() {
        assert!(should_close_on_key(gdk::Key::Escape));
        assert!(!should_close_on_key(gdk::Key::Return));
        assert!(!should_close_on_key(gdk::Key::Tab));
        assert!(!should_close_on_key(gdk::Key::q));
    }

    #[test]
    fn snapshot_file_inspection_fails_closed_with_plain_language_notice() {
        let dir = std::env::temp_dir().join(format!("wcos-sec-snap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        assert!(inspect_snapshot_file(&dir.join("absent.json"))
            .unwrap()
            .contains("missing"));

        let empty_p = dir.join("empty.json");
        fs::write(&empty_p, "").unwrap();
        assert!(inspect_snapshot_file(&empty_p).unwrap().contains("empty"));

        let bad_p = dir.join("bad.json");
        fs::write(&bad_p, "{not valid json").unwrap();
        assert!(inspect_snapshot_file(&bad_p).unwrap().contains("malformed"));

        let ok_p = dir.join("ok.json");
        fs::write(&ok_p, r#"{"engine": "ready"}"#).unwrap();
        assert_eq!(inspect_snapshot_file(&ok_p), None);

        // Symlink and oversized snapshots must also fail closed with plain-language notices.
        let sym_p = dir.join("sym.json");
        std::os::unix::fs::symlink(&ok_p, &sym_p).unwrap();
        let sym_notice = inspect_snapshot_file(&sym_p).unwrap();
        assert!(sym_notice.contains("regular file"));

        let big_p = dir.join("big.json");
        fs::write(&big_p, vec![b' '; (MAX_SNAPSHOT_BYTES + 1) as usize]).unwrap();
        let big_notice = inspect_snapshot_file(&big_p).unwrap();
        assert!(big_notice.contains("regular file"));

        let unavail_notice = local_snapshot_recovery_notice(&ClientState::Unavailable).unwrap();
        assert!(unavail_notice.contains("not reachable"));

        for msg in [
            inspect_snapshot_file(&dir.join("absent.json")).unwrap(),
            inspect_snapshot_file(&empty_p).unwrap(),
            inspect_snapshot_file(&bad_p).unwrap(),
            sym_notice,
            big_notice,
            unavail_notice,
        ] {
            for jargon in [
                "os error",
                "errno",
                "EACCES",
                "ENOENT",
                "org.freedesktop.DBus",
                "GDBus",
                "zbus",
            ] {
                assert!(
                    !msg.contains(jargon),
                    "recovery notice leaked jargon {jargon}: {msg}"
                );
            }
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_traversal_and_system_snapshot_paths() {
        assert!(inspect_snapshot_file(Path::new("/tmp/../etc/passwd"))
            .unwrap()
            .contains("not a safe regular file"));
        assert!(inspect_snapshot_file(Path::new("/proc/self/cmdline"))
            .unwrap()
            .contains("not a safe regular file"));
        assert!(inspect_snapshot_file(Path::new("/dev/null"))
            .unwrap()
            .contains("not a safe regular file"));
    }

    #[test]
    fn rejects_control_char_path_and_nul_snapshot_body() {
        assert!(inspect_snapshot_file(Path::new("/tmp/snap\x07.json"))
            .unwrap()
            .contains("not a safe regular file"));
        let dir = std::env::temp_dir().join(format!("wcos-sec-nul-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let nul_p = dir.join("nul.json");
        fs::write(&nul_p, "{\"engine\":\"ready\"}\0").unwrap();
        assert!(inspect_snapshot_file(&nul_p).unwrap().contains("malformed"));
        assert!(inspect_snapshot_file(Path::new("   "))
            .unwrap()
            .contains("not a safe regular file"));
        let huge = format!("/tmp/{}", "a".repeat(MAX_SNAPSHOT_PATH_BYTES + 1));
        assert!(inspect_snapshot_file(Path::new(&huge))
            .unwrap()
            .contains("not a safe regular file"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn baremetal_snapshot_truncated_non_utf8_and_missing_fail_closed() {
        let dir = std::env::temp_dir().join(format!("wcos-secpanel-bm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let trunc = dir.join("trunc.json");
        std::fs::write(&trunc, r#"{"engine":"ready""#).unwrap();
        let msg = inspect_snapshot_file(&trunc).expect("truncated JSON must return notice");
        assert!(msg.contains("Fail-closed protection defaults"));

        let bin = dir.join("raw.json");
        std::fs::write(&bin, [0xffu8, 0xfe, 0x00, 0x41]).unwrap();
        let msg2 = inspect_snapshot_file(&bin).expect("non-UTF-8 must return notice");
        assert!(msg2.contains("Fail-closed protection defaults"));

        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn app_permissions_legacy_and_invalid_reports() {
        assert_eq!(app_permissions::parse_report(r#"{"engine":"ready"}"#), None);
        assert_eq!(
            app_permissions::parse_report("{broken"),
            Some(app_permissions::Section::Error(app_permissions::MALFORMED))
        );
        assert_eq!(
            app_permissions::parse_report(r#"{"app_permissions":null}"#),
            Some(app_permissions::Section::Error(app_permissions::MALFORMED))
        );
        assert_eq!(
            app_permissions::parse_report(r#"{"app_permissions":{"status":"degraded"}}"#),
            Some(app_permissions::Section::Error(app_permissions::DEGRADED))
        );
    }
}
