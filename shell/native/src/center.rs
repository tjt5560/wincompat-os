// SPDX-License-Identifier: MPL-2.0
//! The Compatibility Center: an ordinary window listing the Windows apps we tested and the ones
//! installed here, with Compat's label, explanation, status filter, graceful-alternative cards,
//! opt-in redacted report-export preview, and contextual shortcuts help.
//! It reads local files only and makes zero network calls.

use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use gtk4 as gtk;
use gtk4::gdk;
use gtk4::glib;
use gtk4::prelude::*;

use crate::apps::{
    center_rows_with_hwcheck, center_summary_line, matches_center_row, CenterFilter, CenterRow,
};
use crate::compat::{GpuTierInfo, Status};
use crate::compat_report::{
    build_report_preview, default_report_path, inspect_report_path, recovery_banner_for_save_error,
    report_path_recovery_banner, save_report_opt_in, ReportRequest, ALLOWED_STATUSES,
};
use crate::hwcheck::{read_current_report, HwcheckReport};
use crate::launch::Launcher;
use crate::shortcuts::{ShortcutContext, ShortcutsOverlay};
use crate::start::{installed, read_catalog_checked, small_label, CatalogLoadState};

pub const TITLE: &str = "Compatibility Center";
/// Maximum app rows rendered in Compatibility Center.
pub const MAX_CENTER_ROWS: usize = 2048;
/// Maximum GPU tier cards rendered in Compatibility Center.
pub const MAX_CENTER_GPU_TIERS: usize = 16;
/// Maximum byte length accepted for a Compatibility Center search query.
pub const MAX_CENTER_QUERY_BYTES: usize = 128;
/// Maximum byte length accepted for a Compatibility Center report comment.
pub const MAX_REPORT_COMMENT_BYTES: i32 = 500;
/// Maximum byte length accepted for a Compat app identifier.
pub const MAX_COMPAT_ID_BYTES: usize = 64;

/// Strip control chars / NUL and cap length for Compatibility Center search display.
pub fn sanitize_center_query(raw: &str) -> String {
    let mut bounded = String::new();
    for ch in raw.chars() {
        if ch.is_control() {
            continue;
        }
        if bounded.len() + ch.len_utf8() > MAX_CENTER_QUERY_BYTES {
            break;
        }
        bounded.push(ch);
    }
    crate::text::clean(bounded.trim(), 60)
}

pub struct Center {
    app: gtk::Application,
    win: gtk::ApplicationWindow,
    search: gtk::SearchEntry,
    summary: gtk::Label,
    catalog_banner: gtk::Box,
    catalog_banner_note: gtk::Label,
    hwcheck_banner: gtk::Box,
    hwcheck_title: gtk::Label,
    hwcheck_note: gtk::Label,
    gpu_expander: gtk::Expander,
    gpu_tiers_box: gtk::Box,
    list: gtk::ListBox,
    placeholder_label: gtk::Label,
    filter: Rc<Cell<CenterFilter>>,
    filter_buttons: Vec<(CenterFilter, gtk::Button)>,
    rows: Rc<RefCell<Vec<CenterRow>>>,
    launcher: Weak<Launcher>,
    shortcuts: Rc<RefCell<Option<Rc<ShortcutsOverlay>>>>,
}

/// Plain-language offline empty-state copy for Compatibility Center.
pub fn empty_state_message(total_rows: usize, tab: CenterFilter, query: &str) -> String {
    if total_rows == 0 {
        return "The local compatibility catalog isn't available yet. Apps you install still appear in Start, and you can check back after updating the system.".to_string();
    }
    let shown_q = sanitize_center_query(query);
    if !shown_q.is_empty() {
        return format!(
            "No apps match \"{shown_q}\". Try a shorter name, clear the search box, or switch back to All."
        );
    }
    match tab {
        CenterFilter::Installed => "No tracked Windows apps are installed yet. Install a Windows app or open All to browse the offline catalog.".to_string(),
        CenterFilter::WithProblems => "No apps with known issues in this catalog.".to_string(),
        CenterFilter::NotTested => "Every app in this catalog has a recorded test result.".to_string(),
        CenterFilter::Works => "No apps are marked Works in this catalog yet.".to_string(),
        CenterFilter::All => "No apps to show.".to_string(),
    }
}

fn wrapped(class: &str, text: &str) -> gtk::Label {
    let l = small_label(class);
    l.set_use_markup(false);
    l.set_ellipsize(gtk::pango::EllipsizeMode::None);
    l.set_wrap(true);
    l.set_wrap_mode(gtk::pango::WrapMode::WordChar);
    l.set_text(text);
    l
}

/// Validate a Compat ID token (ASCII alphanumerics, `-`, `_`, `.`; no `..` or control chars).
pub fn is_valid_compat_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_COMPAT_ID_BYTES
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Sanitize an app identifier before constructing an offline report filename.
pub fn sanitize_report_app_id(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_COMPAT_ID_BYTES));
    for ch in raw.chars() {
        if out.len() >= MAX_COMPAT_ID_BYTES {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        } else if ch == ' ' && !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "unknown-app".to_string()
    } else {
        trimmed.to_string()
    }
}

fn extract_version(tested: Option<&str>) -> String {
    if let Some(t) = tested {
        if let Some(rest) = t.strip_prefix("Version ") {
            let raw_v = rest.split(',').next().unwrap_or("").trim();
            let cleaned = crate::text::clean(raw_v, 64);
            if !cleaned.is_empty() {
                return cleaned;
            }
        }
    }
    "unknown".to_string()
}

fn extract_gpu_tier(gpu_note: Option<&str>) -> String {
    if let Some(raw_n) = gpu_note {
        let cleaned = crate::text::clean(raw_n, 256);
        let n = cleaned.as_str();
        if n.contains("Full GPU tier") {
            return "Full".to_string();
        }
        if n.contains("Desktop-only tier") {
            return "Desktop-only".to_string();
        }
        if n.contains("Virtual display tier") {
            return "virtual-kms".to_string();
        }
        if n.contains("Basic virtual display") {
            return "virtual-basic".to_string();
        }
        if n.contains("Unsupported GPU") {
            return "Unsupported".to_string();
        }
    }
    "Desktop-only".to_string()
}

fn default_status_key(status: Status) -> &'static str {
    match status {
        Status::Works => "works",
        Status::WorksWithIssues => "works_with_issues",
        Status::Unstable => "unstable",
        Status::NotWorking => "not_working",
        Status::Unknown => "works_with_issues",
    }
}

fn show_report_preview_window(app: &gtk::Application, r: &CenterRow) {
    let app_id = sanitize_report_app_id(r.compat_id.as_deref().unwrap_or(&r.name));
    let app_version = extract_version(r.tested.as_deref());
    let gpu_tier = extract_gpu_tier(r.gpu_note.as_deref());
    let alt_installed = r.alternative_installed.is_some();

    let dlg = gtk::ApplicationWindow::new(app);
    dlg.add_css_class("wcos-center");
    dlg.set_title(Some(&format!("Export Report — {}", r.name)));
    let (dw, dh) = WidgetExt::display(&dlg)
        .monitors()
        .item(0)
        .and_downcast::<gdk::Monitor>()
        .map(|mon| {
            let g = mon.geometry();
            crate::geometry::window_size_for_screen(560, 520, g.width(), g.height())
        })
        .unwrap_or((560, 520));
    dlg.set_default_size(dw, dh);
    dlg.set_titlebar(Some(&gtk::HeaderBar::new()));

    let body = gtk::Box::new(gtk::Orientation::Vertical, 10);
    body.set_margin_start(14);
    body.set_margin_end(14);
    body.set_margin_top(12);
    body.set_margin_bottom(12);

    body.append(&wrapped(
        "wcos-app-name",
        &format!("Opt-in local report preview for {}", r.name),
    ));
    body.append(&wrapped(
        "wcos-app-note",
        "Nothing is sent over the network. Review the exact redacted JSON below before choosing whether to save it locally.",
    ));

    let status_keys: Vec<&str> = ALLOWED_STATUSES.iter().map(|(k, _)| *k).collect();
    let status_labels: Vec<&str> = ALLOWED_STATUSES.iter().map(|(_, l)| *l).collect();
    let status_dropdown = gtk::DropDown::from_strings(&status_labels);
    status_dropdown.update_property(&[gtk::accessible::Property::Label("Observed status")]);
    let initial_idx = status_keys
        .iter()
        .position(|k| *k == default_status_key(r.status))
        .and_then(|i| u32::try_from(i).ok())
        .unwrap_or(1);
    status_dropdown.set_selected(initial_idx);

    let status_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    status_row.append(&wrapped("wcos-app-note", "Observed status:"));
    status_row.append(&status_dropdown);
    body.append(&status_row);

    let comment_entry = gtk::Entry::new();
    comment_entry.set_max_length(MAX_REPORT_COMMENT_BYTES);
    comment_entry.set_placeholder_text(Some(
        "Optional note (emails, paths, IPs, and tokens are automatically redacted)",
    ));
    comment_entry.update_property(&[gtk::accessible::Property::Label("Optional report note")]);
    body.append(&comment_entry);

    body.append(&wrapped(
        "wcos-app-note",
        "Exact JSON preview (wcos-compat-report-v1):",
    ));

    let preview_buf = gtk::TextBuffer::new(None);
    let preview_view = gtk::TextView::with_buffer(&preview_buf);
    preview_view.set_editable(false);
    preview_view.set_cursor_visible(false);
    preview_view.set_monospace(true);
    preview_view.set_wrap_mode(gtk::WrapMode::WordChar);
    preview_view.update_property(&[gtk::accessible::Property::Label(
        "Redacted report JSON preview",
    )]);

    let preview_scroll = gtk::ScrolledWindow::new();
    preview_scroll.set_vexpand(true);
    preview_scroll.set_min_content_height(200);
    preview_scroll.set_child(Some(&preview_view));
    body.append(&preview_scroll);

    let dest_path = default_report_path(&app_id);
    body.append(&wrapped(
        "wcos-app-note",
        &format!(
            "Destination file (0600): {}",
            crate::text::scrub_user_path(&dest_path.display().to_string())
        ),
    ));

    let report_recovery_banner = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(2)
        .accessible_role(gtk::AccessibleRole::Region)
        .build();
    report_recovery_banner.add_css_class("wcos-tray-card");
    report_recovery_banner.update_property(&[gtk::accessible::Property::Label(
        "Report export recovery notice",
    )]);
    let report_recovery_title = wrapped("wcos-app-name", "");
    let report_recovery_note = wrapped("wcos-app-note", "");
    report_recovery_banner.append(&report_recovery_title);
    report_recovery_banner.append(&report_recovery_note);
    if let Some((title, note)) = report_path_recovery_banner(&inspect_report_path(&dest_path)) {
        report_recovery_title.set_text(title);
        report_recovery_note.set_text(&note);
        report_recovery_banner.set_visible(true);
    } else {
        report_recovery_banner.set_visible(false);
    }
    body.append(&report_recovery_banner);

    let opt_in_row = gtk::Box::new(gtk::Orientation::Horizontal, 10);
    let opt_in_lbl = wrapped(
        "wcos-app-note",
        "Save this redacted report locally (offline only, nothing is sent)",
    );
    opt_in_lbl.set_hexpand(true);
    let opt_in_check = gtk::Switch::new();
    opt_in_check.set_active(false);
    opt_in_check.set_valign(gtk::Align::Center);
    opt_in_check.update_property(&[gtk::accessible::Property::Label(
        "Opt in to save redacted report locally",
    )]);
    opt_in_row.append(&opt_in_lbl);
    opt_in_row.append(&opt_in_check);
    body.append(&opt_in_row);

    let result_label = wrapped("wcos-app-note", "");
    result_label.set_visible(false);
    body.append(&result_label);

    let btn_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    btn_row.set_halign(gtk::Align::End);
    let close_btn = gtk::Button::with_label("Close");
    let save_btn = gtk::Button::with_label("Save local report");
    save_btn.add_css_class("wcos-primary");
    save_btn.set_sensitive(false);
    btn_row.append(&close_btn);
    btn_row.append(&save_btn);
    body.append(&btn_row);

    dlg.set_child(Some(&body));

    let rebuild_preview = {
        let app_id = app_id.clone();
        let app_version = app_version.clone();
        let gpu_tier = gpu_tier.clone();
        let status_dropdown = status_dropdown.clone();
        let comment_entry = comment_entry.clone();
        let preview_buf = preview_buf.clone();
        Rc::new(move || {
            let idx = usize::try_from(status_dropdown.selected()).unwrap_or(usize::MAX);
            let status_key = ALLOWED_STATUSES
                .get(idx)
                .map(|(k, _)| *k)
                .unwrap_or("works_with_issues");
            let req = ReportRequest {
                app_id: app_id.clone(),
                app_version: app_version.clone(),
                gpu_tier: gpu_tier.clone(),
                observed_status: status_key.to_string(),
                failed_checks: Vec::new(),
                alternative_installed: alt_installed,
                comment: comment_entry.text().to_string(),
            };
            let json = build_report_preview(&req);
            preview_buf.set_text(&json);
            json
        })
    };
    let _ = rebuild_preview();

    {
        let rebuild = rebuild_preview.clone();
        status_dropdown.connect_selected_notify(move |_| {
            let _ = rebuild();
        });
    }
    {
        let rebuild = rebuild_preview.clone();
        comment_entry.connect_changed(move |_| {
            let _ = rebuild();
        });
    }
    {
        let save_btn = save_btn.clone();
        opt_in_check.connect_state_set(move |_, active| {
            save_btn.set_sensitive(active);
            glib::Propagation::Proceed
        });
    }
    {
        let dlg_close = dlg.clone();
        close_btn.connect_clicked(move |_| dlg_close.close());
    }
    {
        let rebuild = rebuild_preview.clone();
        let opt_in_check = opt_in_check.clone();
        let result_label = result_label.clone();
        let report_recovery_banner = report_recovery_banner.clone();
        let report_recovery_title = report_recovery_title.clone();
        let report_recovery_note = report_recovery_note.clone();
        let dest_path = dest_path.clone();
        save_btn.connect_clicked(move |_| {
            let json = rebuild();
            match save_report_opt_in(&dest_path, &json, opt_in_check.is_active()) {
                Ok(()) => {
                    report_recovery_banner.set_visible(false);
                    result_label.set_text(&format!(
                        "Saved local report (0600): {}",
                        crate::text::scrub_user_path(&dest_path.display().to_string())
                    ));
                    result_label.set_visible(true);
                }
                Err(err) => {
                    let (title, note) = recovery_banner_for_save_error(&err);
                    report_recovery_title.set_text(title);
                    report_recovery_note.set_text(&note);
                    report_recovery_banner.set_visible(true);
                    result_label.set_visible(false);
                }
            }
        });
    }

    let keys = gtk::EventControllerKey::new();
    let dlg_esc = dlg.clone();
    keys.connect_key_pressed(move |_, key, _, _| {
        if key == gdk::Key::Escape {
            dlg_esc.close();
            glib::Propagation::Stop
        } else {
            glib::Propagation::Proceed
        }
    });
    dlg.add_controller(keys);
    dlg.present();
    status_dropdown.grab_focus();
}

impl Center {
    pub fn new(app: &gtk::Application, launcher: &Rc<Launcher>) -> Rc<Center> {
        let win = gtk::ApplicationWindow::new(app);
        win.add_css_class("wcos-center");
        win.set_title(Some(TITLE));
        win.set_default_size(640, 640);
        win.set_hide_on_close(true);

        let header = gtk::HeaderBar::new();
        let shortcuts_btn = gtk::Button::with_label("Shortcuts");
        shortcuts_btn.update_property(&[gtk::accessible::Property::Label(
            "Open keyboard shortcuts and help",
        )]);
        header.pack_end(&shortcuts_btn);
        win.set_titlebar(Some(&header));

        let search = gtk::SearchEntry::new();
        search.set_placeholder_text(Some("Search Windows apps, notes, or alternatives"));
        search.update_property(&[gtk::accessible::Property::Label(
            "Search Compatibility Center",
        )]);
        let filter = Rc::new(Cell::new(CenterFilter::All));
        let filter_bar = gtk::FlowBox::new();
        filter_bar.set_selection_mode(gtk::SelectionMode::None);
        filter_bar.set_column_spacing(6);
        filter_bar.set_row_spacing(6);
        filter_bar.set_homogeneous(false);
        let mut filter_buttons = Vec::new();
        for tab in CenterFilter::ALL {
            let b = gtk::Button::with_label(tab.label());
            if tab == CenterFilter::All {
                b.add_css_class("wcos-filter-active");
            }
            filter_bar.insert(&b, -1);
            filter_buttons.push((tab, b));
        }

        let summary = wrapped("wcos-app-note", "");
        let hwcheck_title = wrapped("wcos-app-name", "");
        let hwcheck_note = wrapped("wcos-app-note", "");
        let catalog_banner = gtk::Box::new(gtk::Orientation::Vertical, 2);
        catalog_banner.add_css_class("wcos-tray-card");
        catalog_banner.set_visible(false);
        let catalog_banner_title = wrapped("wcos-app-name", "Compatibility catalog unavailable");
        let catalog_banner_note = wrapped("wcos-app-note", "");
        catalog_banner.append(&catalog_banner_title);
        catalog_banner.append(&catalog_banner_note);

        let hwcheck_banner = gtk::Box::new(gtk::Orientation::Vertical, 2);
        hwcheck_banner.add_css_class("wcos-tray-card");
        hwcheck_banner.set_visible(false);
        hwcheck_banner.append(&hwcheck_title);
        hwcheck_banner.append(&hwcheck_note);
        let gpu_tiers_box = gtk::Box::new(gtk::Orientation::Vertical, 6);
        gpu_tiers_box.set_margin_top(6);
        let gpu_expander = gtk::Expander::new(Some("Graphics tiers (DXVK vs WineD3D)"));
        gpu_expander.set_use_markup(false);
        gpu_expander.set_visible(false);
        gpu_expander.set_child(Some(&gpu_tiers_box));
        let list = gtk::ListBox::new();
        list.set_selection_mode(gtk::SelectionMode::Single);
        list.set_activate_on_single_click(false);
        list.update_property(&[gtk::accessible::Property::Label(
            "Compatibility Center apps",
        )]);
        let placeholder_label = wrapped("wcos-app-note", "No apps to show.");
        placeholder_label.set_margin_top(12);
        placeholder_label.set_margin_bottom(12);
        placeholder_label.set_margin_start(8);
        placeholder_label.set_margin_end(8);
        placeholder_label.set_visible(false);
        let scroll = gtk::ScrolledWindow::new();
        scroll.set_hscrollbar_policy(gtk::PolicyType::Never);
        crate::scroll::enable_smooth_scroll(&scroll, "center");
        scroll.set_vexpand(true);
        scroll.set_child(Some(&list));

        let body = gtk::Box::new(gtk::Orientation::Vertical, 10);
        body.set_margin_start(12);
        body.set_margin_end(12);
        body.set_margin_top(12);
        body.set_margin_bottom(12);
        body.append(&wrapped(
            "wcos-app-note",
            "Labels describe the version we tested. Other versions may behave differently.",
        ));
        body.append(&search);
        body.append(&filter_bar);
        body.append(&summary);
        body.append(&catalog_banner);
        body.append(&hwcheck_banner);
        body.append(&gpu_expander);
        body.append(&placeholder_label);
        body.append(&scroll);
        win.set_child(Some(&body));

        {
            let win_stop = win.clone();
            search.connect_stop_search(move |s| {
                if !s.text().is_empty() {
                    s.set_text("");
                } else {
                    win_stop.set_visible(false);
                }
            });
        }

        let rows: Rc<RefCell<Vec<CenterRow>>> = Rc::default();
        {
            let (rows, search, filter) = (rows.clone(), search.clone(), filter.clone());
            list.set_filter_func(move |row| {
                let query = sanitize_center_query(&search.text());
                usize::try_from(row.index())
                    .ok()
                    .and_then(|i| {
                        rows.borrow()
                            .get(i)
                            .map(|r| matches_center_row(r, filter.get(), &query))
                    })
                    .unwrap_or(false)
            });
        }

        let center = Rc::new(Center {
            app: app.clone(),
            win: win.clone(),
            search: search.clone(),
            summary,
            catalog_banner,
            catalog_banner_note,
            hwcheck_banner,
            hwcheck_title,
            hwcheck_note,
            gpu_expander,
            gpu_tiers_box,
            list: list.clone(),
            placeholder_label,
            filter: filter.clone(),
            filter_buttons,
            rows,
            launcher: Rc::downgrade(launcher),
            shortcuts: Rc::default(),
        });

        {
            let c = Rc::downgrade(&center);
            shortcuts_btn.connect_clicked(move |_| {
                if let Some(c) = c.upgrade() {
                    c.open_shortcuts();
                }
            });
        }

        let keys = gtk::EventControllerKey::new();
        {
            let win_esc = win.clone();
            let c = Rc::downgrade(&center);
            keys.connect_key_pressed(move |_, key, _, _| {
                if key == gdk::Key::Escape {
                    win_esc.set_visible(false);
                    glib::Propagation::Stop
                } else if key == gdk::Key::F1 {
                    if let Some(c) = c.upgrade() {
                        c.open_shortcuts();
                    }
                    glib::Propagation::Stop
                } else {
                    glib::Propagation::Proceed
                }
            });
        }
        win.add_controller(keys);

        let c = Rc::downgrade(&center);
        search.connect_search_changed(move |_| {
            if let Some(c) = c.upgrade() {
                c.apply_filter();
            }
        });
        for &(tab, ref button) in &center.filter_buttons {
            let c = Rc::downgrade(&center);
            button.connect_clicked(move |_| {
                if let Some(c) = c.upgrade() {
                    c.set_filter(tab);
                }
            });
        }
        center
    }

    fn open_shortcuts(&self) {
        let mut slot = self.shortcuts.borrow_mut();
        let overlay = slot
            .get_or_insert_with(|| ShortcutsOverlay::new(&self.app))
            .clone();
        drop(slot);
        overlay.show(ShortcutContext::CompatAndSettings);
    }

    fn set_filter(&self, tab: CenterFilter) {
        self.filter.set(tab);
        for (t, b) in &self.filter_buttons {
            if *t == tab {
                b.add_css_class("wcos-filter-active");
            } else {
                b.remove_css_class("wcos-filter-active");
            }
        }
        self.apply_filter();
    }

    fn apply_filter(&self) {
        self.list.invalidate_filter();
        let query = sanitize_center_query(&self.search.text());
        let tab = self.filter.get();
        let rows = self.rows.borrow();
        let shown = rows
            .iter()
            .filter(|r| matches_center_row(r, tab, &query))
            .count();
        self.summary.set_text(&center_summary_line(&rows, shown));
        self.placeholder_label
            .set_text(&empty_state_message(rows.len(), tab, &query));
        self.placeholder_label.set_visible(shown == 0);
    }

    fn row(self: &Rc<Self>, r: &CenterRow) -> gtk::ListBoxRow {
        let text = gtk::Box::new(gtk::Orientation::Vertical, 4);
        text.set_hexpand(true);

        let top = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        top.append(&wrapped("wcos-app-name", &r.name));
        let badge = gtk::Label::new(Some(&r.label));
        badge.set_use_markup(false);
        badge.add_css_class("wcos-status-badge");
        badge.set_valign(gtk::Align::Center);
        top.append(&badge);
        if let Some(gpu_badge_text) = r.gpu_fit_badge.as_deref() {
            let gpu_badge = gtk::Label::new(Some(gpu_badge_text));
            gpu_badge.set_use_markup(false);
            gpu_badge.add_css_class("wcos-status-badge");
            gpu_badge.set_valign(gtk::Align::Center);
            top.append(&gpu_badge);
        }
        text.append(&top);

        let notes = [
            r.tested.as_deref(),
            r.desktop_note.as_deref(),
            r.gpu_note.as_deref(),
            r.gpu_fit_hint.as_deref(),
            r.gpu_fallback_note.as_deref(),
            Some(r.summary.as_str()),
        ];
        for note in notes.into_iter().flatten() {
            text.append(&wrapped("wcos-app-note", note));
        }

        // Graceful-alternative card (offline catalog, P11/P12 quiet).
        if let Some(alt) = &r.alternative {
            let alt_card = gtk::Box::new(gtk::Orientation::Vertical, 4);
            alt_card.add_css_class("wcos-tray-card");
            alt_card.set_margin_top(4);
            alt_card.append(&wrapped(
                "wcos-app-name",
                &format!("Alternative available: {}", alt.name),
            ));
            alt_card.append(&wrapped("wcos-app-note", &alt.reason));

            let alt_actions = gtk::Box::new(gtk::Orientation::Horizontal, 6);
            if let Some(alt_app) = r.alternative_installed.clone() {
                let open_alt = gtk::Button::with_label(&format!("Open {}", alt.name));
                open_alt.add_css_class("wcos-action");
                open_alt.update_property(&[gtk::accessible::Property::Label(&format!(
                    "Open alternative {}",
                    alt.name
                ))]);
                let launcher = self.launcher.clone();
                open_alt.connect_clicked(move |_| {
                    if let Some(l) = launcher.upgrade() {
                        l.open(&alt_app);
                    }
                });
                alt_actions.append(&open_alt);
            } else {
                let view_alt = gtk::Button::with_label("View in catalog");
                view_alt.add_css_class("wcos-action");
                view_alt.update_property(&[gtk::accessible::Property::Label(&format!(
                    "View alternative {} in catalog",
                    alt.name
                ))]);
                let weak_c = Rc::downgrade(self);
                let alt_name = alt.name.clone();
                view_alt.connect_clicked(move |_| {
                    if let Some(c) = weak_c.upgrade() {
                        c.set_filter(CenterFilter::All);
                        c.search.set_text(&alt_name);
                    }
                });
                alt_actions.append(&view_alt);
            }
            alt_card.append(&alt_actions);
            text.append(&alt_card);
        }

        let quiet_note = wrapped("wcos-app-note", "");
        quiet_note.set_visible(false);
        text.append(&quiet_note);

        let actions = gtk::Box::new(gtk::Orientation::Vertical, 4);
        actions.set_valign(gtk::Align::Center);
        if let Some(app) = r.installed.clone() {
            let open = gtk::Button::with_label("Open");
            open.add_css_class("wcos-action");
            open.update_property(&[gtk::accessible::Property::Label(&format!(
                "Open {}",
                r.name
            ))]);
            let launcher = self.launcher.clone();
            let open_app = app.clone();
            open.connect_clicked(move |_| {
                if let Some(l) = launcher.upgrade() {
                    l.open(&open_app);
                }
            });
            actions.append(&open);

            if let Some((exe, _)) = app.command.clone() {
                let unmute = gtk::Button::with_label("Unmute notices");
                unmute.set_visible(false);
                unmute.update_property(&[gtk::accessible::Property::Label(&format!(
                    "Unmute notices for {}",
                    r.name
                ))]);
                let launcher = self.launcher.clone();
                let unmute_btn = unmute.clone();
                let note_lbl = quiet_note.clone();
                unmute.connect_clicked(move |_| {
                    if let Some(l) = launcher.upgrade() {
                        l.unmute(&app);
                        unmute_btn.set_visible(false);
                        note_lbl.set_visible(false);
                    }
                });
                actions.append(&unmute);

                if let Some(l) = self.launcher.upgrade() {
                    let badge_lbl = badge.clone();
                    let note_lbl = quiet_note.clone();
                    let unmute_btn = unmute.clone();
                    l.query_status(&exe, move |report| {
                        badge_lbl.set_text(&report.app.label);
                        if let Some(summary) = report.prompt.quiet_summary() {
                            note_lbl.set_text(&summary);
                            note_lbl.set_visible(true);
                        } else {
                            note_lbl.set_visible(false);
                        }
                        unmute_btn.set_visible(report.prompt.muted);
                    });
                }
            }
        }

        if r.compat_id.is_some() {
            let report_btn = gtk::Button::with_label("Report issue…");
            report_btn.add_css_class("wcos-action");
            report_btn.update_property(&[gtk::accessible::Property::Label(&format!(
                "Export opt-in compatibility report for {}",
                r.name
            ))]);
            let app_clone = self.app.clone();
            let row_clone = r.clone();
            report_btn.connect_clicked(move |_| {
                show_report_preview_window(&app_clone, &row_clone);
            });
            actions.append(&report_btn);
        }

        let line = gtk::Box::new(gtk::Orientation::Horizontal, 10);
        line.append(&text);
        if actions.first_child().is_some() {
            line.append(&actions);
        }
        let row = gtk::ListBoxRow::new();
        row.set_child(Some(&line));
        let a11y_label = match r.gpu_fit_badge.as_deref() {
            Some(gpu_badge) => format!("{}: {}, {}", r.name, r.label, gpu_badge),
            None => format!("{}: {}", r.name, r.label),
        };
        row.update_property(&[gtk::accessible::Property::Label(&a11y_label)]);
        row
    }

    fn render_hwcheck(&self, report: Option<&HwcheckReport>) {
        match report {
            Some(r) => {
                self.hwcheck_title.set_text(&r.banner_title());
                self.hwcheck_note.set_text(&r.banner_note());
                self.hwcheck_banner.set_visible(true);
            }
            None => {
                self.hwcheck_title.set_text("");
                self.hwcheck_note.set_text("");
                self.hwcheck_banner.set_visible(false);
            }
        }
    }

    fn render_gpu_tiers(&self, tiers: &[GpuTierInfo]) {
        while let Some(child) = self.gpu_tiers_box.first_child() {
            self.gpu_tiers_box.remove(&child);
        }
        if tiers.is_empty() {
            self.gpu_expander.set_visible(false);
            return;
        }
        for tier in tiers.iter().take(MAX_CENTER_GPU_TIERS) {
            let card = gtk::Box::new(gtk::Orientation::Vertical, 2);
            card.add_css_class("wcos-tray-card");
            card.append(&wrapped("wcos-app-name", &tier.label));
            card.append(&wrapped("wcos-app-note", &tier.fallback_note));
            self.gpu_tiers_box.append(&card);
        }
        self.gpu_expander.set_visible(true);
    }

    /// Read everything again and show the window, at one app if its Compat ID is given.
    pub fn show(self: &Rc<Self>, id: Option<&str>) {
        self.search.set_text("");
        self.set_filter(CenterFilter::All);
        let hwcheck = read_current_report();
        self.render_hwcheck(hwcheck.as_ref());
        let catalog = match read_catalog_checked() {
            CatalogLoadState::Loaded(c) => {
                self.catalog_banner_note.set_text("");
                self.catalog_banner.set_visible(false);
                Some(c)
            }
            CatalogLoadState::Fallback { reason } => {
                self.catalog_banner_note.set_text(reason);
                self.catalog_banner.set_visible(true);
                None
            }
        };
        self.render_gpu_tiers(
            catalog
                .as_ref()
                .map(|c| c.gpu_tiers.as_slice())
                .unwrap_or(&[]),
        );
        let mut rows = center_rows_with_hwcheck(
            catalog.as_ref().map(|c| &c.records),
            &installed(),
            hwcheck.as_ref(),
        );
        rows.truncate(MAX_CENTER_ROWS);
        // The filter reads `rows`, so set it before the list changes.
        self.list.remove_all();
        *self.rows.borrow_mut() = rows;
        let snapshot: Vec<CenterRow> = self.rows.borrow().clone();
        for r in &snapshot {
            self.list.append(&self.row(r));
        }
        self.apply_filter();
        if let Some(mon) = WidgetExt::display(&self.win)
            .monitors()
            .item(0)
            .and_downcast::<gdk::Monitor>()
        {
            let g = mon.geometry();
            let (w, h) = crate::geometry::window_size_for_screen(640, 640, g.width(), g.height());
            self.win.set_default_size(w, h);
        }
        self.win.present();
        let at = id.filter(|s| is_valid_compat_id(s)).and_then(|id| {
            let rows = self.rows.borrow();
            rows.iter().position(|r| r.compat_id.as_deref() == Some(id))
        });
        match at
            .and_then(|i| i32::try_from(i).ok())
            .and_then(|i| self.list.row_at_index(i))
        {
            Some(row) => {
                self.list.select_row(Some(&row));
                row.grab_focus();
            }
            None => {
                self.search.grab_focus();
            }
        }
    }
}

/// Clamp Compatibility Center window size to active DRM/Wayland monitor geometry.
/// Returns safe fallback `(920, 640)` when monitor dimensions are unsettled (`<= 0` or `> 32_768`).
#[allow(dead_code)]
pub fn clamp_center_window_size(monitor_w: i32, monitor_h: i32) -> (i32, i32) {
    if monitor_w <= 0 || monitor_h <= 0 || monitor_w > 32_768 || monitor_h > 32_768 {
        return (920, 640);
    }
    let w = 960.min((monitor_w - 48).max(320).min(monitor_w));
    let h = 680.min((monitor_h - 48).max(240).min(monitor_h));
    (w, h)
}

/// Probe whether a Compatibility Center report export folder is writable on bare-metal Live USB boots,
/// leaving zero partial files and returning clean offline copy with no raw user paths.
#[allow(dead_code)]
pub fn check_center_report_dir_writable(dir: &std::path::Path) -> Result<(), &'static str> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Component;

    let Some(raw) = dir.to_str() else {
        return Err("Report folder is invalid. Choose another writable folder.");
    };
    use std::os::unix::fs::PermissionsExt;
    let vfs = format!("/{}", raw.trim_start_matches('/'));
    if !dir.is_absolute()
        || raw.len() > 4096
        || raw.contains('\0')
        || raw.chars().any(|c| c.is_control())
        || dir.components().any(|c| matches!(c, Component::ParentDir))
        || raw.replace('\\', "/").split('/').any(|seg| seg == "..")
        || matches!(vfs.as_str(), "/dev" | "/proc" | "/sys")
        || vfs.starts_with("/dev/")
        || vfs.starts_with("/proc/")
        || vfs.starts_with("/sys/")
    {
        return Err("Report folder is invalid. Choose another writable folder.");
    }
    for anc in dir.ancestors() {
        if anc.as_os_str().is_empty() || anc == std::path::Path::new("/") {
            break;
        }
        let Ok(m) = std::fs::symlink_metadata(anc) else {
            return Err("Report folder is unavailable. Choose another writable folder.");
        };
        if m.file_type().is_symlink() || !m.is_dir() {
            return Err("Report folder is not a safe local directory.");
        }
    }
    if let Ok(dm) = std::fs::symlink_metadata(dir) {
        if (dm.permissions().mode() & 0o222) == 0 {
            return Err("Storage is read-only. Save the compatibility report to Desktop or another writable drive.");
        }
    }
    const O_NOFOLLOW: i32 = 0x20000;
    const O_CLOEXEC: i32 = 0x80000;
    const O_NOCTTY: i32 = 0x100;
    let probe = dir.join(format!(".wcos-center-probe.{}", std::process::id()));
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
        Err(e) if e.raw_os_error() == Some(30) => {
            Err("Storage is read-only. Save the compatibility report to Desktop or another writable drive.")
        }
        Err(_) => {
            Err("Report folder is not writable. Save the compatibility report to Desktop or another writable drive.")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_state_messages_are_plain_language_and_offline() {
        let missing = empty_state_message(0, CenterFilter::All, "");
        assert!(missing.contains("isn't available yet"));
        let miss = empty_state_message(24, CenterFilter::All, "no-such-app");
        assert!(miss.contains("No apps match \"no-such-app\""));
        assert!(miss.contains("clear the search box"));
        let installed = empty_state_message(24, CenterFilter::Installed, "");
        assert!(installed.contains("No tracked Windows apps are installed yet"));
        for msg in [missing, miss, installed] {
            assert!(!msg.contains("http") && !msg.contains("://"));
        }
    }

    #[test]
    fn empty_state_sanitizes_control_char_and_oversized_queries() {
        let ctrl_only = empty_state_message(10, CenterFilter::All, "\x00\x07\x1b\n");
        assert_eq!(ctrl_only, "No apps to show.");
        let long_q = "a".repeat(MAX_CENTER_QUERY_BYTES * 2);
        let cleaned = sanitize_center_query(&long_q);
        assert!(cleaned.len() <= 60);
        assert!(!cleaned.is_empty());
        assert!(is_valid_compat_id("7-zip_24.09"));
        assert!(!is_valid_compat_id("../etc/passwd"));
        assert!(!is_valid_compat_id("app\x07id"));
        assert_eq!(sanitize_report_app_id("../../Evil\x07 App!"), "evil-app");
        assert_eq!(sanitize_report_app_id("\x00\x07///"), "unknown-app");
        assert_eq!(extract_version(Some("Version 1.2\x07\n, tested")), "1.2");
        assert_eq!(extract_version(Some("Version \x07\x1b, tested")), "unknown");
    }

    #[test]
    fn baremetal_center_unsettled_geometry_and_readonly_report_dir_fail_closed() {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(clamp_center_window_size(0, 720), (920, 640));
        assert_eq!(clamp_center_window_size(1280, -1), (920, 640));
        assert_eq!(clamp_center_window_size(99_999, 720), (920, 640));
        let (w, h) = clamp_center_window_size(640, 480);
        assert!(w > 0 && w <= 640 && h > 0 && h <= 480);

        let dir = std::env::temp_dir().join(format!("wcos-center-ro-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let err = check_center_report_dir_writable(&dir).unwrap_err();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(err.contains("writable drive"));
        assert!(!err.contains("wcos-center-ro"));
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
