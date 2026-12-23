// SPDX-License-Identifier: MPL-2.0
//! The Compatibility Center: an ordinary window listing the Windows apps we tested and the ones
//! installed here, with Compat's label, explanation, status filter, and suggested alternative.
//! It reads local files only.

use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use gtk4 as gtk;
use gtk4::gdk;
use gtk4::glib;
use gtk4::prelude::*;

use crate::apps::{
    center_rows_with_hwcheck, center_summary_line, matches_center_row, CenterFilter, CenterRow,
};
use crate::compat::GpuTierInfo;
use crate::hwcheck::{read_current_report, HwcheckReport};
use crate::launch::Launcher;
use crate::start::{installed, read_catalog, small_label};

pub const TITLE: &str = "Compatibility Center";

pub struct Center {
    win: gtk::ApplicationWindow,
    search: gtk::SearchEntry,
    summary: gtk::Label,
    hwcheck_banner: gtk::Box,
    hwcheck_title: gtk::Label,
    hwcheck_note: gtk::Label,
    gpu_expander: gtk::Expander,
    gpu_tiers_box: gtk::Box,
    list: gtk::ListBox,
    filter: Rc<Cell<CenterFilter>>,
    filter_buttons: Vec<(CenterFilter, gtk::Button)>,
    rows: Rc<RefCell<Vec<CenterRow>>>,
    launcher: Weak<Launcher>,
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

impl Center {
    pub fn new(app: &gtk::Application, launcher: &Rc<Launcher>) -> Rc<Center> {
        let win = gtk::ApplicationWindow::new(app);
        win.add_css_class("wcos-center");
        win.set_title(Some(TITLE));
        win.set_default_size(600, 620);
        win.set_hide_on_close(true);
        win.set_titlebar(Some(&gtk::HeaderBar::new()));

        let search = gtk::SearchEntry::new();
        search.set_placeholder_text(Some("Search Windows apps, notes, or alternatives"));
        let filter = Rc::new(Cell::new(CenterFilter::All));
        let filter_bar = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        let mut filter_buttons = Vec::new();
        for tab in CenterFilter::ALL {
            let b = gtk::Button::with_label(tab.label());
            if tab == CenterFilter::All {
                b.add_css_class("wcos-filter-active");
            }
            filter_bar.append(&b);
            filter_buttons.push((tab, b));
        }

        let summary = wrapped("wcos-app-note", "");
        let hwcheck_title = wrapped("wcos-app-name", "");
        let hwcheck_note = wrapped("wcos-app-note", "");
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
        list.set_placeholder(Some(&wrapped("wcos-app-note", "No apps to show")));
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
        body.append(&hwcheck_banner);
        body.append(&gpu_expander);
        body.append(&scroll);
        win.set_child(Some(&body));

        // SearchEntry intercepts Escape as "stop-search": clear non-empty text first,
        // or close the window when empty so keyboard-only users can always dismiss with Escape.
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
        let keys = gtk::EventControllerKey::new();
        let win_esc = win.clone();
        keys.connect_key_pressed(move |_, key, _, _| {
            if key == gdk::Key::Escape {
                win_esc.set_visible(false);
                glib::Propagation::Stop
            } else {
                glib::Propagation::Proceed
            }
        });
        win.add_controller(keys);

        let rows: Rc<RefCell<Vec<CenterRow>>> = Rc::default();
        {
            let (rows, search, filter) = (rows.clone(), search.clone(), filter.clone());
            list.set_filter_func(move |row| {
                let query = search.text();
                rows.borrow()
                    .get(row.index() as usize)
                    .is_some_and(|r| matches_center_row(r, filter.get(), &query))
            });
        }

        let center = Rc::new(Center {
            win,
            search: search.clone(),
            summary,
            hwcheck_banner,
            hwcheck_title,
            hwcheck_note,
            gpu_expander,
            gpu_tiers_box,
            list: list.clone(),
            filter: filter.clone(),
            filter_buttons,
            rows,
            launcher: Rc::downgrade(launcher),
        });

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
        let query = self.search.text();
        let tab = self.filter.get();
        let rows = self.rows.borrow();
        let shown = rows
            .iter()
            .filter(|r| matches_center_row(r, tab, &query))
            .count();
        self.summary.set_text(&center_summary_line(&rows, shown));
    }

    fn row(&self, r: &CenterRow) -> gtk::ListBoxRow {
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

        let alternative = r.alternative.as_ref().map(|a| a.line());
        let notes = [
            r.tested.as_deref(),
            r.desktop_note.as_deref(),
            r.gpu_note.as_deref(),
            r.gpu_fit_hint.as_deref(),
            r.gpu_fallback_note.as_deref(),
            Some(r.summary.as_str()),
            alternative.as_deref(),
        ];
        for note in notes.into_iter().flatten() {
            text.append(&wrapped("wcos-app-note", note));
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
        if let (Some(alt), Some(alt_app)) = (&r.alternative, r.alternative_installed.clone()) {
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
            actions.append(&open_alt);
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
        for tier in tiers {
            let card = gtk::Box::new(gtk::Orientation::Vertical, 2);
            card.add_css_class("wcos-tray-card");
            card.append(&wrapped("wcos-app-name", &tier.label));
            card.append(&wrapped("wcos-app-note", &tier.fallback_note));
            self.gpu_tiers_box.append(&card);
        }
        self.gpu_expander.set_visible(true);
    }

    /// Read everything again and show the window, at one app if its Compat ID is given.
    pub fn show(&self, id: Option<&str>) {
        self.search.set_text("");
        self.set_filter(CenterFilter::All);
        let hwcheck = read_current_report();
        self.render_hwcheck(hwcheck.as_ref());
        let catalog = read_catalog();
        self.render_gpu_tiers(
            catalog
                .as_ref()
                .map(|c| c.gpu_tiers.as_slice())
                .unwrap_or(&[]),
        );
        let rows = center_rows_with_hwcheck(
            catalog.as_ref().map(|c| &c.records),
            &installed(),
            hwcheck.as_ref(),
        );
        // The filter reads `rows`, so set it before the list changes.
        self.list.remove_all();
        *self.rows.borrow_mut() = rows;
        for r in self.rows.borrow().iter() {
            self.list.append(&self.row(r));
        }
        self.apply_filter();
        if let Some(mon) = WidgetExt::display(&self.win)
            .monitors()
            .item(0)
            .and_downcast::<gdk::Monitor>()
        {
            let g = mon.geometry();
            let (w, h) = crate::geometry::window_size_for_screen(600, 620, g.width(), g.height());
            self.win.set_default_size(w, h);
        }
        self.win.present();
        let at = id.and_then(|id| {
            let rows = self.rows.borrow();
            rows.iter().position(|r| r.compat_id.as_deref() == Some(id))
        });
        match at.and_then(|i| self.list.row_at_index(i as i32)) {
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
