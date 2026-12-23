// SPDX-License-Identifier: MPL-2.0
//! Unified Settings > Personalization window (M1_SPEC P1, P4, P5, P6/P7, P10; Phase 3 Exit 3).
//!
//! One page with all shell personalization controls in plain text:
//! - Live theme switching (Aurora, Glass Silk, Dusk Ridges) with no restart
//! - Per-theme default wallpapers and safe custom local wallpaper selector
//! - Taskbar screen edge (Bottom, Top, Left, Right) applied immediately
//! - Taskbar combine-buttons toggle (preserving pinned apps and order)
//! - Start menu Recommended section toggle and recent-files privacy switch + clear
//! - Web search provider selector (P9: off by default, neutral alphabetical list, Custom URL)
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
use crate::search_provider::{self, SearchProvider, BUILTIN_PROVIDERS};
use crate::settings::{self, Settings};
use crate::start::small_label;
use crate::theme::Theme;
use crate::wallpaper::{self, WallpaperChoice};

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

pub fn provider_dropdown_labels() -> Vec<&'static str> {
    let mut labels = Vec::with_capacity(BUILTIN_PROVIDERS.len() + 2);
    labels.push("None (off)");
    for p in BUILTIN_PROVIDERS {
        labels.push(p.name);
    }
    labels.push("Custom URL");
    labels
}

pub fn custom_dropdown_index() -> u32 {
    (BUILTIN_PROVIDERS.len() + 1) as u32
}

pub fn provider_to_dropdown_index(provider: &SearchProvider) -> u32 {
    match provider {
        SearchProvider::None => 0,
        SearchProvider::Builtin(id) => BUILTIN_PROVIDERS
            .iter()
            .position(|p| p.id == *id)
            .map(|i| (i + 1) as u32)
            .unwrap_or(0),
        SearchProvider::Custom(_) => custom_dropdown_index(),
    }
}

pub fn dropdown_index_to_builtin(idx: u32) -> Option<SearchProvider> {
    if idx == 0 {
        return Some(SearchProvider::None);
    }
    let bi = (idx as usize).checked_sub(1)?;
    BUILTIN_PROVIDERS
        .get(bi)
        .map(|p| SearchProvider::Builtin(p.id))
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
    wallpaper_summary: gtk::Label,
    wallpaper_preview_stack: gtk::Stack,
    wallpaper_preview_pic: gtk::Picture,
    wallpaper_entry: gtk::Entry,
    edge_buttons: Vec<(Edge, gtk::ToggleButton)>,
    combine_switch: gtk::Switch,
    recommended_switch: gtk::Switch,
    hide_recent_switch: gtk::Switch,
    reduce_motion_switch: gtk::Switch,
    search_dropdown: gtk::DropDown,
    custom_search_row: gtk::Box,
    custom_search_entry: gtk::Entry,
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

        // 1b. Wallpaper (per-theme clean-room default or validated local custom image)
        body.append(&section_heading("Wallpaper"));
        let wallpaper_summary = plain_label("wcos-center-note", "");
        body.append(&wallpaper_summary);

        let wallpaper_preview_stack = gtk::Stack::new();
        wallpaper_preview_stack.set_size_request(220, 72);
        wallpaper_preview_stack.set_halign(gtk::Align::Start);
        wallpaper_preview_stack.add_css_class("wcos-wallpaper-preview");
        wallpaper_preview_stack.set_overflow(gtk::Overflow::Hidden);

        let preview_theme_box = gtk::Box::new(gtk::Orientation::Vertical, 0);
        preview_theme_box.add_css_class("wcos-wallpaper-surface");
        preview_theme_box.set_hexpand(true);
        preview_theme_box.set_vexpand(true);
        wallpaper_preview_stack.add_named(&preview_theme_box, Some("theme"));

        let wallpaper_preview_pic = gtk::Picture::new();
        wallpaper_preview_pic.set_content_fit(gtk::ContentFit::Cover);
        wallpaper_preview_pic.set_can_shrink(true);
        wallpaper_preview_pic.set_hexpand(true);
        wallpaper_preview_pic.set_vexpand(true);
        wallpaper_preview_stack.add_named(&wallpaper_preview_pic, Some("custom"));
        body.append(&wallpaper_preview_stack);

        let wp_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let wallpaper_entry = gtk::Entry::new();
        wallpaper_entry.set_hexpand(true);
        wallpaper_entry.set_width_chars(12);
        wallpaper_entry
            .set_placeholder_text(Some("/path/to/wallpaper.png (PNG, JPEG, WebP, max 16 MB)"));
        wallpaper_entry
            .update_property(&[gtk::accessible::Property::Label("Custom wallpaper path")]);
        let wp_apply_btn = gtk::Button::with_label("Apply");
        wp_apply_btn.update_property(&[gtk::accessible::Property::Label("Apply custom wallpaper")]);
        let wp_default_btn = gtk::Button::with_label("Use theme default");
        wp_default_btn.update_property(&[gtk::accessible::Property::Label(
            "Use theme default wallpaper",
        )]);
        wp_row.append(&wallpaper_entry);
        wp_row.append(&wp_apply_btn);
        wp_row.append(&wp_default_btn);
        body.append(&wp_row);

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

        // 5. Web search provider (P9: off by default, neutral alphabetical list + Custom URL)
        body.append(&section_heading("Web search"));
        body.append(&plain_label(
            "wcos-center-note",
            "Start always searches apps, settings, and files on this computer first. Web search is off until you choose a provider.",
        ));
        let provider_labels = provider_dropdown_labels();
        let search_dropdown = gtk::DropDown::from_strings(&provider_labels);
        search_dropdown.set_halign(gtk::Align::Start);
        search_dropdown.update_property(&[gtk::accessible::Property::Label("Web search provider")]);
        body.append(&search_dropdown);

        let custom_search_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let custom_search_entry = gtk::Entry::new();
        custom_search_entry.set_hexpand(true);
        custom_search_entry.set_width_chars(12);
        custom_search_entry.set_placeholder_text(Some("example.org/search?q=%s (HTTPS only)"));
        custom_search_entry.update_property(&[gtk::accessible::Property::Label(
            "Custom search URL template",
        )]);
        let custom_apply_btn = gtk::Button::with_label("Apply");
        custom_apply_btn.update_property(&[gtk::accessible::Property::Label(
            "Apply custom search provider",
        )]);
        custom_search_row.append(&custom_search_entry);
        custom_search_row.append(&custom_apply_btn);
        custom_search_row.set_visible(false);
        body.append(&custom_search_row);

        // 6. Accessibility / motion
        body.append(&section_heading("Motion"));
        let (motion_row, reduce_motion_switch) = switch_row(
            "Reduce motion",
            "Disables scroll and panel animations immediately.",
        );
        body.append(&motion_row);

        // 7. Reset to defaults (P10)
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
            wallpaper_summary,
            wallpaper_preview_stack,
            wallpaper_preview_pic,
            wallpaper_entry,
            edge_buttons,
            combine_switch,
            recommended_switch,
            hide_recent_switch,
            reduce_motion_switch,
            search_dropdown,
            custom_search_row,
            custom_search_entry,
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
                    let cur = p.state.borrow().clone();
                    p.sync_wallpaper_preview(&cur);
                }
            });
        }

        // Wire custom wallpaper Apply & Use theme default
        {
            let weak = Rc::downgrade(&panel);
            let apply_wp = Rc::new(move || {
                let Some(p) = weak.upgrade() else {
                    return;
                };
                let raw = p.wallpaper_entry.text();
                match wallpaper::validate_custom_path(&raw) {
                    Ok((path, _)) => {
                        if gdk::Texture::from_file(&gtk::gio::File::for_path(&path)).is_ok() {
                            p.wallpaper_entry.set_text(&path.to_string_lossy());
                            p.update_setting(move |s| {
                                s.wallpaper = WallpaperChoice::Custom(path);
                            });
                            let cur = p.state.borrow().clone();
                            p.sync_wallpaper_preview(&cur);
                        } else {
                            p.status_label.set_text(
                                "Image could not be decoded; keeping the current wallpaper.",
                            );
                        }
                    }
                    Err(e) => {
                        p.status_label.set_text(&e.to_string());
                    }
                }
            });
            let cb1 = apply_wp.clone();
            wp_apply_btn.connect_clicked(move |_| cb1());
            panel.wallpaper_entry.connect_activate(move |_| apply_wp());
        }
        {
            let weak = Rc::downgrade(&panel);
            wp_default_btn.connect_clicked(move |_| {
                if let Some(p) = weak.upgrade() {
                    p.wallpaper_entry.set_text("");
                    p.update_setting(|s| s.wallpaper = WallpaperChoice::ThemeDefault);
                    let cur = p.state.borrow().clone();
                    p.sync_wallpaper_preview(&cur);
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

        // Wire Web search provider dropdown & Custom URL (P9)
        {
            let weak = Rc::downgrade(&panel);
            panel.search_dropdown.connect_selected_notify(move |dd| {
                let Some(p) = weak.upgrade() else {
                    return;
                };
                if p.syncing.get() {
                    return;
                }
                let idx = dd.selected();
                if idx == custom_dropdown_index() {
                    p.custom_search_row.set_visible(true);
                    p.status_label
                        .set_text("Enter an HTTPS host and path containing %s, then click Apply.");
                    p.custom_search_entry.grab_focus();
                } else if let Some(prov) = dropdown_index_to_builtin(idx) {
                    p.custom_search_row.set_visible(false);
                    p.update_setting(move |s| s.search_provider = prov);
                }
            });
        }
        {
            let weak = Rc::downgrade(&panel);
            let apply_custom = Rc::new(move || {
                let Some(p) = weak.upgrade() else {
                    return;
                };
                let raw = p.custom_search_entry.text();
                match search_provider::parse_custom_template(&raw) {
                    Some(tpl) => {
                        p.custom_search_entry.set_text(&tpl);
                        p.update_setting(move |s| s.search_provider = SearchProvider::Custom(tpl));
                    }
                    None => {
                        p.status_label.set_text(
                            "Enter a valid HTTPS host and path containing %s for the query.",
                        );
                    }
                }
            });
            let cb1 = apply_custom.clone();
            custom_apply_btn.connect_clicked(move |_| cb1());
            panel
                .custom_search_entry
                .connect_activate(move |_| apply_custom());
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
        if let Some(mon) = WidgetExt::display(&self.win)
            .monitors()
            .item(0)
            .and_downcast::<gdk::Monitor>()
        {
            let g = mon.geometry();
            let (w, h) = crate::geometry::window_size_for_screen(540, 560, g.width(), g.height());
            self.win.set_default_size(w, h);
        }
        self.win.present();
        if let Some((_, btn)) = self
            .theme_buttons
            .iter()
            .find(|(_, b)| b.is_active())
            .or_else(|| self.theme_buttons.first())
        {
            btn.grab_focus();
        }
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
        self.sync_wallpaper_preview(s);
        for (e, btn) in &self.edge_buttons {
            btn.set_active(*e == s.taskbar);
        }
        self.combine_switch.set_active(s.combine_buttons);
        self.recommended_switch.set_active(s.show_recommended);
        self.hide_recent_switch.set_active(s.hide_recent_files);
        self.reduce_motion_switch.set_active(s.reduce_motion);
        self.search_dropdown
            .set_selected(provider_to_dropdown_index(&s.search_provider));
        match &s.search_provider {
            SearchProvider::Custom(tpl) => {
                self.custom_search_entry.set_text(tpl);
                self.custom_search_row.set_visible(true);
            }
            _ => {
                self.custom_search_row.set_visible(false);
            }
        }
        self.syncing.set(false);
    }

    fn sync_wallpaper_preview(&self, s: &Settings) {
        self.wallpaper_summary
            .set_text(&s.wallpaper.summary(s.theme));
        match &s.wallpaper {
            WallpaperChoice::ThemeDefault => {
                self.wallpaper_entry.set_text("");
                self.wallpaper_preview_pic
                    .set_paintable(Option::<&gdk::Texture>::None);
                self.wallpaper_preview_stack.set_visible_child_name("theme");
            }
            WallpaperChoice::Custom(path) => {
                self.wallpaper_entry.set_text(&path.to_string_lossy());
                let ok = wallpaper::validate_custom_path(&path.to_string_lossy())
                    .ok()
                    .and_then(|(valid, _)| {
                        gdk::Texture::from_file(&gtk::gio::File::for_path(&valid)).ok()
                    });
                if let Some(tex) = ok {
                    self.wallpaper_preview_pic.set_paintable(Some(&tex));
                    self.wallpaper_preview_stack
                        .set_visible_child_name("custom");
                } else {
                    self.wallpaper_summary.set_text(&format!(
                        "{} (custom file unavailable)",
                        wallpaper::theme_wallpaper_label(s.theme)
                    ));
                    self.wallpaper_preview_pic
                        .set_paintable(Option::<&gdk::Texture>::None);
                    self.wallpaper_preview_stack.set_visible_child_name("theme");
                }
            }
        }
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

    #[test]
    fn search_provider_dropdown_is_neutral_and_maps_all_states() {
        let labels = provider_dropdown_labels();
        assert_eq!(labels.first().copied(), Some("None (off)"));
        assert_eq!(labels.last().copied(), Some("Custom URL"));
        assert_eq!(labels.len(), BUILTIN_PROVIDERS.len() + 2);
        assert_eq!(provider_to_dropdown_index(&SearchProvider::None), 0);
        assert_eq!(dropdown_index_to_builtin(0), Some(SearchProvider::None));
        for (i, p) in BUILTIN_PROVIDERS.iter().enumerate() {
            let idx = (i + 1) as u32;
            assert_eq!(
                provider_to_dropdown_index(&SearchProvider::Builtin(p.id)),
                idx
            );
            assert_eq!(
                dropdown_index_to_builtin(idx),
                Some(SearchProvider::Builtin(p.id))
            );
        }
        assert_eq!(
            provider_to_dropdown_index(&SearchProvider::Custom("example.org/?q=%s".into())),
            custom_dropdown_index()
        );
        assert!(dropdown_index_to_builtin(custom_dropdown_index()).is_none());
    }
}
