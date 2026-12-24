// SPDX-License-Identifier: MPL-2.0
//! Read-only Security status window (DN-0001, DN-0004).
//!
//! Displays plain-text status from `SecurityClient` (no markup, no polling, no actions).
//! A local 60-second timer re-evaluates definition expiry against the system clock so
//! "Out of date" appears without a new D-Bus call (F11).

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
}

impl SecurityPanel {
    pub fn new(app: &gtk::Application, client: Rc<SecurityClient>) -> Rc<Self> {
        let win = gtk::ApplicationWindow::new(app);
        win.add_css_class("wcos-center");
        win.set_title(Some(TITLE));
        win.set_default_size(520, 480);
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
        });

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
            let (w, h) = crate::geometry::window_size_for_screen(520, 480, g.width(), g.height());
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
        self.clear_body();
        let dm = DisplayModel::from_state(state, now_unix());
        self.body
            .append(&plain_label("wcos-title", &dm.engine_line));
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
    }
}

fn should_close_on_key(key: gdk::Key) -> bool {
    key == gdk::Key::Escape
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
}
