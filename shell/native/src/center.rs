// SPDX-License-Identifier: MPL-2.0
//! The Compatibility Center: an ordinary window listing the Windows apps we tested and the ones
//! installed here, with Compat's label and explanation. It reads local files only.

use std::cell::RefCell;
use std::rc::{Rc, Weak};

use gtk4 as gtk;
use gtk4::prelude::*;

use crate::apps::{center_rows, CenterRow};
use crate::launch::Launcher;
use crate::start::{installed, read_records, small_label};

pub const TITLE: &str = "Compatibility Center";

pub struct Center {
    win: gtk::ApplicationWindow,
    search: gtk::SearchEntry,
    list: gtk::ListBox,
    rows: Rc<RefCell<Vec<CenterRow>>>,
    launcher: Weak<Launcher>,
}

fn wrapped(class: &str, text: &str) -> gtk::Label {
    let l = small_label(class);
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
        win.set_default_size(560, 600);
        win.set_hide_on_close(true);
        win.set_titlebar(Some(&gtk::HeaderBar::new()));

        let search = gtk::SearchEntry::new();
        search.set_placeholder_text(Some("Search Windows apps"));
        let list = gtk::ListBox::new();
        list.set_selection_mode(gtk::SelectionMode::Single);
        list.set_activate_on_single_click(false);
        list.set_placeholder(Some(&wrapped("wcos-app-note", "No apps to show")));
        let scroll = gtk::ScrolledWindow::new();
        scroll.set_hscrollbar_policy(gtk::PolicyType::Never);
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
        body.append(&scroll);
        win.set_child(Some(&body));

        let rows: Rc<RefCell<Vec<CenterRow>>> = Rc::default();
        {
            let (rows, search) = (rows.clone(), search.clone());
            list.set_filter_func(move |row| {
                let query = search.text().to_lowercase();
                rows.borrow().get(row.index() as usize).is_some_and(|r| {
                    let text = format!("{} {}", r.name, r.label).to_lowercase();
                    query.split_whitespace().all(|w| text.contains(w))
                })
            });
        }
        let l = list.clone();
        search.connect_search_changed(move |_| l.invalidate_filter());
        Rc::new(Center {
            win,
            search,
            list,
            rows,
            launcher: Rc::downgrade(launcher),
        })
    }

    fn row(&self, r: &CenterRow) -> gtk::ListBoxRow {
        let text = gtk::Box::new(gtk::Orientation::Vertical, 2);
        text.set_hexpand(true);
        text.append(&wrapped("wcos-app-name", &r.name));
        text.append(&wrapped("wcos-app-label", &r.label));
        let alternative = r.alternative.as_ref().map(|a| a.line());
        let notes = [
            r.tested.as_deref(),
            Some(r.summary.as_str()),
            alternative.as_deref(),
        ];
        for note in notes.into_iter().flatten() {
            text.append(&wrapped("wcos-app-note", note));
        }
        let line = gtk::Box::new(gtk::Orientation::Horizontal, 10);
        line.append(&text);
        if let Some(app) = r.installed.clone() {
            let open = gtk::Button::with_label("Open");
            open.add_css_class("wcos-action");
            open.set_valign(gtk::Align::Center);
            open.update_property(&[gtk::accessible::Property::Label(&format!(
                "Open {}",
                r.name
            ))]);
            let launcher = self.launcher.clone();
            open.connect_clicked(move |_| {
                if let Some(l) = launcher.upgrade() {
                    l.open(&app);
                }
            });
            line.append(&open);
        }
        let row = gtk::ListBoxRow::new();
        row.set_child(Some(&line));
        row.update_property(&[gtk::accessible::Property::Label(&format!(
            "{}: {}",
            r.name, r.label
        ))]);
        row
    }

    /// Read everything again and show the window, at one app if its Compat ID is given.
    pub fn show(&self, id: Option<&str>) {
        self.search.set_text("");
        let rows = center_rows(read_records().as_ref(), &installed());
        // The filter reads `rows`, so set it before the list changes.
        self.list.remove_all();
        *self.rows.borrow_mut() = rows;
        for r in self.rows.borrow().iter() {
            self.list.append(&self.row(r));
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
