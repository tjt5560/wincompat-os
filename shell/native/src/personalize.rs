// SPDX-License-Identifier: MPL-2.0
//! Unified Settings > Personalization window (M1_SPEC P1, P4, P5, P6/P7, P10; Phase 3 Exit 3).
//!
//! One page with all shell personalization controls in plain text:
//! - Live theme switching (Aurora, Glass Silk, Dusk Ridges) with no restart
//! - Taskbar screen edge (Bottom, Top, Left, Right) applied immediately
//! - Taskbar combine-buttons toggle (preserving pinned apps and order)
//! - Start menu Recommended section toggle and recent-files privacy switch + clear
//! - Reduce motion toggle
//! - Reset to defaults button
//!
//! Strictly offline: zero network access, zero markup parsing, symlink-safe atomic writes.

use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::rc::Rc;

use gtk4 as gtk;
use gtk4::gdk;
use gtk4::glib;
use gtk4::prelude::*;

use crate::geometry::Edge;
use crate::settings::{self, Settings};
use crate::start::small_label;
use crate::theme::Theme;

pub const TITLE: &str = "Personalization";

pub fn theme_display_name(t: Theme) -> &'static str {
    match t {
        Theme::Aurora => "Aurora (Dark)",
        Theme::GlassSilk => "Glass Silk (Light)",
        Theme::DuskRidges => "Dusk Ridges (Dark)",
    }
}

pub fn edge_display_name(e: Edge) -> &'static str {
    match e {
        Edge::Bottom => "Bottom",
        Edge::Top => "Top",
        Edge::Left => "Left",
        Edge::Right => "Right",
    }
}

pub fn should_close_on_key(key: gdk::Key) -> bool {
    key == gdk::Key::Escape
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

fn section_heading(text: &str) -> gtk::Label {
    plain_label("wcos-center-section", text)
}

fn switch_row(title: &str, subtitle: &str) -> (gtk::Box, gtk::Switch) {
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    let col = gtk::Box::new(gtk::Orientation::Vertical, 2);
    col.set_hexpand(true);
    col.append(&plain_label("wcos-center-name", title));
    col.append(&plain_label("wcos-center-note", subtitle));
    let sw = gtk::Switch::new();
    sw.set_valign(gtk::Align::Center);
    sw.update_property(&[gtk::accessible::Property::Label(title)]);
    row.append(&col);
    row.append(&sw);
    (row, sw)
}

pub struct PersonalizationPanel {
    win: gtk::ApplicationWindow,
    state: RefCell<Settings>,
    syncing: Cell<bool>,
    theme_buttons: Vec<(Theme, gtk::ToggleButton)>,
    edge_buttons: Vec<(Edge, gtk::ToggleButton)>,
    combine_switch: gtk::Switch,
    recommended_switch: gtk::Switch,
    hide_recent_switch: gtk::Switch,
    reduce_motion_switch: gtk::Switch,
    status_label: gtk::Label,
    settings_path: PathBuf,
    data_dir: PathBuf,
    on_apply: Box<dyn Fn(Settings)>,
}

impl PersonalizationPanel {
    pub fn new(
        app: &gtk::Application,
        initial: Settings,
        settings_path: PathBuf,
        data_dir: PathBuf,
        on_apply: impl Fn(Settings) + 'static,
    ) -> Rc<Self> {
        let win = gtk::ApplicationWindow::new(app);
        win.add_css_class("wcos-center");
        win.set_title(Some(TITLE));
        win.set_default_size(540, 560);
        win.set_hide_on_close(true);
        win.set_titlebar(Some(&gtk::HeaderBar::new()));

        let body = gtk::Box::new(gtk::Orientation::Vertical, 12);
        body.set_margin_start(16);
        body.set_margin_end(16);
        body.set_margin_top(14);
        body.set_margin_bottom(16);

        body.append(&plain_label(
            "wcos-center-note",
            "Changes apply immediately without restarting the desktop and are saved locally.",
        ));

        // 1. Live theme selector (Aurora, Glass Silk, Dusk Ridges)
        body.append(&section_heading("Theme"));
        let theme_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let mut theme_buttons = Vec::new();
        let mut first_theme: Option<gtk::ToggleButton> = None;
        for t in [Theme::Aurora, Theme::GlassSilk, Theme::DuskRidges] {
            let b = gtk::ToggleButton::with_label(theme_display_name(t));
            b.set_hexpand(true);
            b.update_property(&[gtk::accessible::Property::Label(theme_display_name(t))]);
            if let Some(ref group) = first_theme {
                b.set_group(Some(group));
            } else {
                first_theme = Some(b.clone());
            }
            theme_row.append(&b);
            theme_buttons.push((t, b));
        }
        body.append(&theme_row);

        // 2. Taskbar edge (P1)
        body.append(&section_heading("Taskbar position"));
        let edge_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let mut edge_buttons = Vec::new();
        let mut first_edge: Option<gtk::ToggleButton> = None;
        for e in [Edge::Bottom, Edge::Top, Edge::Left, Edge::Right] {
            let b = gtk::ToggleButton::with_label(edge_display_name(e));
            b.set_hexpand(true);
            b.update_property(&[gtk::accessible::Property::Label(edge_display_name(e))]);
            if let Some(ref group) = first_edge {
                b.set_group(Some(group));
            } else {
                first_edge = Some(b.clone());
            }
            edge_row.append(&b);
            edge_buttons.push((e, b));
        }
        body.append(&edge_row);

        // 3. Taskbar combine mode (P6/P7)
        body.append(&section_heading("Taskbar buttons"));
        let (combine_row, combine_switch) = switch_row(
            "Combine taskbar buttons",
            "Group multiple windows of the same app with a count badge; turn off to show every window with its title.",
        );
        body.append(&combine_row);

        // 4. Start menu & privacy (P4/P5)
        body.append(&section_heading("Start menu and privacy"));
        let (rec_row, recommended_switch) = switch_row(
            "Show Recommended in Start",
            "Off by default. Turning this off removes the Recommended section completely.",
        );
        body.append(&rec_row);

        let (priv_row, hide_recent_switch) = switch_row(
            "Never show recent files anywhere",
            "Hides recent files across Start and Files.",
        );
        body.append(&priv_row);

        let clear_btn = gtk::Button::with_label("Clear recent files history");
        clear_btn.set_halign(gtk::Align::Start);
        clear_btn.update_property(&[gtk::accessible::Property::Label(
            "Clear recent files history",
        )]);
        body.append(&clear_btn);

        // 5. Accessibility / motion
        body.append(&section_heading("Motion"));
        let (motion_row, reduce_motion_switch) = switch_row(
            "Reduce motion",
            "Disables scroll and panel animations immediately.",
        );
        body.append(&motion_row);

        // 6. Reset to defaults (P10)
        body.append(&section_heading("Defaults"));
        let reset_btn = gtk::Button::with_label("Reset to defaults");
        reset_btn.set_halign(gtk::Align::Start);
        reset_btn.update_property(&[gtk::accessible::Property::Label("Reset to defaults")]);
        body.append(&reset_btn);

        let status_label = plain_label("wcos-center-note", "");
        body.append(&status_label);

        let scroll = gtk::ScrolledWindow::new();
        scroll.set_hscrollbar_policy(gtk::PolicyType::Never);
        scroll.set_vexpand(true);
        scroll.set_child(Some(&body));
        win.set_child(Some(&scroll));

        let keys = gtk::EventControllerKey::new();
        let win_esc = win.clone();
        keys.connect_key_pressed(move |_, key, _, _| {
            if should_close_on_key(key) {
                win_esc.set_visible(false);
                glib::Propagation::Stop
            } else {
                glib::Propagation::Proceed
            }
        });
        win.add_controller(keys);

        let panel = Rc::new(Self {
            win,
            state: RefCell::new(initial.clone()),
            syncing: Cell::new(false),
            theme_buttons,
            edge_buttons,
            combine_switch,
            recommended_switch,
            hide_recent_switch,
            reduce_motion_switch,
            status_label,
            settings_path,
            data_dir,
            on_apply: Box::new(on_apply),
        });
        panel.sync_widgets(&initial);

        // Wire theme toggle buttons
        for (t, btn) in &panel.theme_buttons {
            let t = *t;
            let weak = Rc::downgrade(&panel);
            btn.connect_toggled(move |b| {
                if !b.is_active() {
                    return;
                }
                if let Some(p) = weak.upgrade() {
                    p.update_setting(move |s| s.theme = t);
                }
            });
        }

        // Wire taskbar edge buttons
        for (e, btn) in &panel.edge_buttons {
            let e = *e;
            let weak = Rc::downgrade(&panel);
            btn.connect_toggled(move |b| {
                if !b.is_active() {
                    return;
                }
                if let Some(p) = weak.upgrade() {
                    p.update_setting(move |s| s.taskbar = e);
                }
            });
        }

        // Wire switches
        {
            let weak = Rc::downgrade(&panel);
            panel.combine_switch.connect_state_set(move |_, active| {
                if let Some(p) = weak.upgrade() {
                    p.update_setting(move |s| s.combine_buttons = active);
                }
                glib::Propagation::Proceed
            });
        }
        {
            let weak = Rc::downgrade(&panel);
            panel
                .recommended_switch
                .connect_state_set(move |_, active| {
                    if let Some(p) = weak.upgrade() {
                        p.update_setting(move |s| s.show_recommended = active);
                    }
                    glib::Propagation::Proceed
                });
        }
        {
            let weak = Rc::downgrade(&panel);
            panel
                .hide_recent_switch
                .connect_state_set(move |_, active| {
                    if let Some(p) = weak.upgrade() {
                        p.update_setting(move |s| s.hide_recent_files = active);
                    }
                    glib::Propagation::Proceed
                });
        }
        {
            let weak = Rc::downgrade(&panel);
            panel
                .reduce_motion_switch
                .connect_state_set(move |_, active| {
                    if let Some(p) = weak.upgrade() {
                        p.update_setting(move |s| s.reduce_motion = active);
                    }
                    glib::Propagation::Proceed
                });
        }

        // Wire Clear recent files history (P5)
        {
            let weak = Rc::downgrade(&panel);
            clear_btn.connect_clicked(move |_| {
                if let Some(p) = weak.upgrade() {
                    match settings::clear_recent_history(&p.data_dir) {
                        Ok(true) => p.status_label.set_text("Cleared recent files history."),
                        Ok(false) => p
                            .status_label
                            .set_text("Recent files history is already empty."),
                        Err(e) => p
                            .status_label
                            .set_text(&format!("Could not clear recent files history: {e}")),
                    }
                }
            });
        }

        // Wire Reset to defaults (P10)
        {
            let weak = Rc::downgrade(&panel);
            reset_btn.connect_clicked(move |_| {
                if let Some(p) = weak.upgrade() {
                    let def = Settings::default();
                    p.sync_widgets(&def);
                    p.commit(def, "Restored default personalization settings.");
                }
            });
        }

        panel
    }

    pub fn show(&self, current: &Settings) {
        self.sync_widgets(current);
        self.win.present();
    }

    pub fn sync_external(&self, current: &Settings) {
        self.sync_widgets(current);
    }

    fn sync_widgets(&self, s: &Settings) {
        self.syncing.set(true);
        *self.state.borrow_mut() = s.clone();
        for (t, btn) in &self.theme_buttons {
            btn.set_active(*t == s.theme);
        }
        for (e, btn) in &self.edge_buttons {
            btn.set_active(*e == s.taskbar);
        }
        self.combine_switch.set_active(s.combine_buttons);
        self.recommended_switch.set_active(s.show_recommended);
        self.hide_recent_switch.set_active(s.hide_recent_files);
        self.reduce_motion_switch.set_active(s.reduce_motion);
        self.syncing.set(false);
    }

    fn update_setting(&self, mutate: impl FnOnce(&mut Settings)) {
        if self.syncing.get() {
            return;
        }
        let mut next = self.state.borrow().clone();
        mutate(&mut next);
        self.commit(next, "Saved.");
    }

    fn commit(&self, next: Settings, ok_msg: &str) {
        *self.state.borrow_mut() = next.clone();
        match settings::save_atomic(&self.settings_path, &next) {
            Ok(()) => self.status_label.set_text(ok_msg),
            Err(e) => self
                .status_label
                .set_text(&format!("Applied live, but could not save settings: {e}")),
        }
        (self.on_apply)(next);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_names_cover_all_themes_and_edges() {
        assert_eq!(theme_display_name(Theme::Aurora), "Aurora (Dark)");
        assert_eq!(theme_display_name(Theme::GlassSilk), "Glass Silk (Light)");
        assert_eq!(theme_display_name(Theme::DuskRidges), "Dusk Ridges (Dark)");
        assert_eq!(edge_display_name(Edge::Bottom), "Bottom");
        assert_eq!(edge_display_name(Edge::Top), "Top");
        assert_eq!(edge_display_name(Edge::Left), "Left");
        assert_eq!(edge_display_name(Edge::Right), "Right");
    }

    #[test]
    fn escape_closes_personalization_window() {
        assert!(should_close_on_key(gdk::Key::Escape));
        assert!(!should_close_on_key(gdk::Key::Return));
        assert!(!should_close_on_key(gdk::Key::Tab));
    }
}
