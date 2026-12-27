// SPDX-License-Identifier: MPL-2.0
//! wcos-shell: the WCOS taskbar and Start's app list and search (Shell M1).
//!
//! GTK 4 + gtk4-layer-shell, in Rust (ADR-0003, ADR-0004). Original look in three
//! themes (theme.rs); no Microsoft assets. No network access. No unsafe code in this crate.
//!
//! `wcos-shell`                start the taskbar (single instance on the session bus)
//! `wcos-shell --toggle-start` open or close Start in the running instance
//!
//! Not finished: tray, calendar.
#![forbid(unsafe_code)]

mod apps;
#[allow(dead_code)]
mod audio_mixer;
#[allow(dead_code)]
mod auto_tiling;
#[allow(dead_code)]
mod batch_rename;
#[allow(dead_code)]
mod capture;
mod center;
#[allow(dead_code)]
mod clipboard;
#[allow(dead_code)]
mod color_picker;
mod compat;
mod compat_report;
#[allow(dead_code)]
mod controller_launcher;
#[allow(dead_code)]
mod custom_zones;
mod events;
#[allow(dead_code)]
mod files_polish;
#[allow(dead_code)]
mod files_tabs_archive;
#[allow(dead_code)]
mod folder_search_tags;
#[allow(dead_code)]
mod geometry;
#[allow(dead_code)]
mod hot_corners;
mod hwcheck;
#[allow(dead_code)]
mod phone_link_ui;
#[allow(dead_code)]
mod privacy_tray;
#[allow(dead_code)]
mod quick_look;
#[allow(dead_code)]
mod setup_migration;
#[allow(dead_code)]
mod snippets_cheatsheet;
#[allow(dead_code)]
mod virtual_desktops;
#[allow(dead_code)]
mod window_overview;
// Security's strict reader, kept identical to security/rust-verifier/src/json.rs by a test.
mod install_handoff;
#[allow(dead_code)]
mod json;
#[allow(dead_code)]
mod launch;
#[allow(dead_code)]
mod local_files;
#[allow(dead_code)]
mod night_light;
#[allow(dead_code)]
mod notice;
mod oobe;
#[allow(dead_code)]
mod palette;
#[allow(dead_code)]
mod personalize;
mod pinned;
#[allow(dead_code)]
mod ready;
#[allow(dead_code)]
mod scroll;
#[allow(dead_code)]
mod search_provider;
#[allow(dead_code)]
mod security_panel;
mod security_status;
mod settings;
mod shortcuts;
#[allow(dead_code)]
mod start;
#[allow(dead_code)]
mod system_check;
#[allow(dead_code)]
mod system_check_view;
mod system_check_window;
mod text;
#[allow(dead_code)]
mod theme;
mod timing;
mod toplevels;
mod tray;
mod tray_flyout;
mod wallpaper;
#[allow(dead_code)]
mod windows;

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

use gtk::gdk;
use gtk::gio;
use gtk::glib::{self, ControlFlow};
use gtk::prelude::*;
use gtk4 as gtk;
use gtk4_layer_shell::{Edge as LsEdge, KeyboardMode, Layer, LayerShell};

use geometry::{Edge, Rect};
use ready::Part;
use windows::Window;

const APP_ID: &str = "org.wcos.Shell";
/// From docs/compat/COMPATIBILITY_CENTER.md section 7.3.
const CLOSE_WAIT: Duration = Duration::from_secs(5);
const ACTION_TOGGLE_START: &str = "toggle-start";
const ACTION_SHOW_SECURITY: &str = "show-security";
const ACTION_SHOW_PERSONALIZATION: &str = "show-personalization";
const ACTION_SHOW_OOBE: &str = "show-oobe";
const ACTION_SHOW_INSTALL: &str = "show-install";
const ACTION_SHOW_CENTER: &str = "show-center";
const ACTION_SHOW_SHORTCUTS: &str = "show-shortcuts";
const ACTION_TOGGLE_TRAY: &str = "toggle-tray";
const MAX_CLI_ARGS: usize = 32;
const MAX_CLI_ARG_BYTES: usize = 64;
const MAX_SHELL_TIME_BYTES: usize = 32;
const KNOWN_CLI_FLAGS: &[&str] = &[
    "--toggle-start",
    "--show-security",
    "--show-personalization",
    "--toggle-tray",
    "--show-oobe",
    "--show-install",
    "--show-center",
    "--show-shortcuts",
    "--snap-picker",
    "--clipboard-history",
    "--screenshot",
    "--window-overview",
    "--zone-editor",
    "--toggle-auto-tile",
    "--new-desktop",
    "--color-picker",
    "--shortcuts-cheatsheet",
    "--big-screen",
];

fn is_known_cli_flag(flag: &str) -> bool {
    KNOWN_CLI_FLAGS.contains(&flag)
}

fn scrub_cli_user_path(raw: &str) -> String {
    crate::text::scrub_user_path(raw).replace("/<user-dir>", "<user-path>")
}

#[allow(dead_code)]
fn read_bounded_regular_file(path: &std::path::Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    use std::io::Read;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    const O_NOFOLLOW_LOCAL: i32 = 0x20000;
    const O_NONBLOCK_LOCAL: i32 = 0x800;
    const O_CLOEXEC_LOCAL: i32 = 0x80000;
    const O_NOCTTY_LOCAL: i32 = 0x100;
    let raw_s = path.to_string_lossy();
    if !path.is_absolute()
        || raw_s.trim().is_empty()
        || raw_s.len() > 4096
        || raw_s.contains('\0')
        || raw_s.chars().any(|c| c.is_control())
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        || raw_s.replace('\\', "/").split('/').any(|seg| seg == "..")
    {
        return Err(format!(
            "refusing invalid file path: {}",
            scrub_cli_user_path(&raw_s)
        ));
    }
    for sys in ["/dev/", "/proc/", "/sys/"] {
        if raw_s.starts_with(sys) || raw_s == sys[..sys.len() - 1] {
            return Err("refusing system pseudo-filesystem path".to_string());
        }
    }
    for anc in path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc == std::path::Path::new("/") {
            break;
        }
        if let Ok(meta) = std::fs::symlink_metadata(anc) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "refusing symlinked ancestor path: {}",
                    scrub_cli_user_path(&raw_s)
                ));
            }
        }
    }
    if let Ok(pre) = std::fs::symlink_metadata(path) {
        if pre.file_type().is_symlink() || !pre.is_file() || (pre.permissions().mode() & 0o444) == 0
        {
            return Err(format!(
                "refusing non-regular or unreadable file: {}",
                scrub_cli_user_path(&raw_s)
            ));
        }
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW_LOCAL | O_NONBLOCK_LOCAL | O_CLOEXEC_LOCAL | O_NOCTTY_LOCAL)
        .open(path)
        .map_err(|_| format!("unable to open file: {}", scrub_cli_user_path(&raw_s)))?;
    let meta = file
        .metadata()
        .map_err(|_| format!("unable to stat file: {}", scrub_cli_user_path(&raw_s)))?;
    if !meta.is_file() || (meta.permissions().mode() & 0o444) == 0 {
        return Err(format!(
            "refusing non-regular or unreadable file: {}",
            scrub_cli_user_path(&raw_s)
        ));
    }
    if meta.len() > max_bytes as u64 {
        return Err("file exceeds maximum size limit".to_string());
    }
    let mut buf = Vec::new();
    file.take((max_bytes.saturating_add(1)) as u64)
        .read_to_end(&mut buf)
        .map_err(|_| format!("failed reading file: {}", scrub_cli_user_path(&raw_s)))?;
    if buf.len() > max_bytes {
        return Err("file exceeds maximum size limit".to_string());
    }
    Ok(buf)
}

#[allow(dead_code)]
fn check_shell_config_dir_writable(dir: &std::path::Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let raw_s = dir.to_string_lossy();
    if !dir.is_absolute()
        || raw_s.trim().is_empty()
        || raw_s.len() > 4096
        || raw_s.contains('\0')
        || raw_s.chars().any(|c| c.is_control())
        || dir
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        || raw_s.replace('\\', "/").split('/').any(|seg| seg == "..")
    {
        return Err(format!(
            "config directory path is invalid: {}",
            scrub_cli_user_path(&raw_s)
        ));
    }
    for sys in ["/dev/", "/proc/", "/sys/"] {
        if raw_s.starts_with(sys) || raw_s == sys[..sys.len() - 1] {
            return Err("refusing system pseudo-filesystem config directory".to_string());
        }
    }
    for anc in dir.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc == std::path::Path::new("/") {
            break;
        }
        if let Ok(meta) = std::fs::symlink_metadata(anc) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "config directory has symlinked ancestor: {}",
                    scrub_cli_user_path(&raw_s)
                ));
            }
        }
    }
    let mut target = dir;
    while std::fs::symlink_metadata(target).is_err() {
        let Some(p) = target.parent() else {
            break;
        };
        if p.as_os_str().is_empty() {
            break;
        }
        target = p;
    }
    let meta = std::fs::symlink_metadata(target).map_err(|_| {
        format!(
            "config directory unavailable: {}",
            scrub_cli_user_path(&raw_s)
        )
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(format!(
            "config path is not a directory: {}",
            scrub_cli_user_path(&raw_s)
        ));
    }
    if (meta.permissions().mode() & 0o222) == 0 {
        return Err(format!(
            "config directory is read-only: {}",
            scrub_cli_user_path(&raw_s)
        ));
    }
    Ok(())
}

fn validate_cli_args(args: &[String]) -> Result<(), String> {
    if args.len() > MAX_CLI_ARGS {
        return Err(format!("too many options (max {MAX_CLI_ARGS})"));
    }
    for a in args {
        if a.is_empty()
            || a.trim().is_empty()
            || a.len() > MAX_CLI_ARG_BYTES
            || a.contains('\0')
            || a.chars().any(|c| c.is_control())
        {
            return Err("invalid, oversized, or control characters in option".to_string());
        }
        if !is_known_cli_flag(a) {
            return Err(format!(
                "unknown option {}",
                scrub_cli_user_path(&text::clean(a, 64))
            ));
        }
    }
    Ok(())
}

pub fn ls_edge(e: Edge) -> LsEdge {
    match e {
        Edge::Bottom => LsEdge::Bottom,
        Edge::Top => LsEdge::Top,
        Edge::Left => LsEdge::Left,
        Edge::Right => LsEdge::Right,
    }
}

fn label_accessible(w: &impl IsA<gtk::Accessible>, name: &str) {
    w.update_property(&[gtk::accessible::Property::Label(name)]);
}

/// Run `done` once a window or popover that was just shown has been drawn. It can get a new frame
/// clock each time it is shown, so the clock is looked up on the first frame.
fn after_next_paint(w: &impl IsA<gtk::Widget>, done: impl Fn() + 'static) {
    let done = Rc::new(done);
    w.add_tick_callback(move |w, clock| {
        if !w.is_visible() {
            return ControlFlow::Break;
        }
        if w.width() == 0 || w.height() == 0 {
            return ControlFlow::Continue;
        }
        let handler: Rc<RefCell<Option<glib::SignalHandlerId>>> = Rc::default();
        let own = handler.clone();
        let done = done.clone();
        let id = clock.connect_after_paint(move |clock| {
            if let Some(id) = own.borrow_mut().take() {
                clock.disconnect(id);
                done();
            }
        });
        *handler.borrow_mut() = Some(id);
        ControlFlow::Break
    });
}

fn menu_position(edge: Edge) -> gtk::PositionType {
    match edge.menu_side() {
        Edge::Top => gtk::PositionType::Top,
        Edge::Bottom => gtk::PositionType::Bottom,
        Edge::Right => gtk::PositionType::Right,
        Edge::Left => gtk::PositionType::Left,
    }
}

fn apply_bar_edge(bar: &gtk::ApplicationWindow, edge: Edge) {
    let a = edge.bar_anchors();
    bar.set_anchor(LsEdge::Bottom, a.bottom);
    bar.set_anchor(LsEdge::Top, a.top);
    bar.set_anchor(LsEdge::Left, a.left);
    bar.set_anchor(LsEdge::Right, a.right);
    let thick = edge.thickness();
    bar.set_exclusive_zone(thick);
    if edge.vertical() {
        bar.add_css_class("wcos-bar-vertical");
        bar.set_size_request(thick, -1);
        bar.set_default_size(thick, -1);
    } else {
        bar.remove_css_class("wcos-bar-vertical");
        bar.set_size_request(-1, thick);
        bar.set_default_size(-1, thick);
    }
}

fn apply_row_margins(row: &gtk::Box, vertical: bool) {
    if vertical {
        row.set_margin_start(2);
        row.set_margin_end(2);
        row.set_margin_top(6);
        row.set_margin_bottom(6);
    } else {
        row.set_margin_start(6);
        row.set_margin_end(6);
        row.set_margin_top(0);
        row.set_margin_bottom(0);
    }
}

fn apply_start_anchors(win: &gtk::ApplicationWindow, edge: Edge, rtl: bool) {
    for all in [LsEdge::Bottom, LsEdge::Top, LsEdge::Left, LsEdge::Right] {
        win.set_anchor(all, false);
        win.set_margin(all, 0);
    }
    win.set_anchor(ls_edge(edge), true);
    win.set_anchor(ls_edge(edge.start_side(rtl)), true);
}

/// The menu for window buttons: a popover with one entry, opening away from the screen edge.
fn build_menu(edge: Edge, parent: &gtk::Box) -> (gtk::Popover, gtk::Button) {
    let close = gtk::Button::builder()
        .accessible_role(gtk::AccessibleRole::MenuItem)
        .label("Close window")
        .build();
    label_accessible(&close, "Close window");
    let menu = gtk::Popover::builder()
        .accessible_role(gtk::AccessibleRole::Menu)
        .has_arrow(false)
        .child(&close)
        .position(menu_position(edge))
        .build();
    menu.add_css_class("wcos-menu");
    menu.set_parent(parent);
    (menu, close)
}

struct Shell {
    edge: Cell<Edge>,
    rtl: bool,
    bar: gtk::ApplicationWindow,
    wallpaper_win: gtk::ApplicationWindow,
    wallpaper_stack: gtk::Stack,
    wallpaper_pic: gtk::Picture,
    active_wallpaper: RefCell<wallpaper::WallpaperChoice>,
    row: gtk::Box,
    start_text: gtk::Label,
    pinned_box: gtk::Box,
    pinned_sep: gtk::Box,
    pinned_ids: RefCell<Vec<String>>,
    tasks: gtk::Box,
    scroll: gtk::ScrolledWindow,
    security_btn: gtk::Button,
    security_label: gtk::Label,
    security_client: Rc<security_status::SecurityClient>,
    security_panel: Rc<security_panel::SecurityPanel>,
    personalize_panel: RefCell<Option<Rc<personalize::PersonalizationPanel>>>,
    oobe_panel: RefCell<Option<Rc<oobe::OobePanel>>>,
    install_handoff: RefCell<Option<Rc<install_handoff::InstallHandoffWindow>>>,
    shortcuts_overlay: RefCell<Option<Rc<shortcuts::ShortcutsOverlay>>>,
    current_settings: RefCell<settings::Settings>,
    combine_buttons: Cell<bool>,
    last_windows: RefCell<Vec<Window>>,
    clock_btn: gtk::Button,
    clock: gtk::Label,
    tray_history: Rc<RefCell<tray::TrayHistory>>,
    tray_flyout: RefCell<Option<Rc<tray_flyout::TrayFlyout>>>,
    start: RefCell<Option<gtk::ApplicationWindow>>,
    start_list: RefCell<Option<Rc<start::StartList>>>,
    /// The menu of a window button. One menu, reused; it hangs off the bar, not off the button,
    /// because the buttons are made again whenever the window list changes.
    menu: gtk::Popover,
    menu_close: gtk::Button,
    /// Window the open menu belongs to.
    menu_window: Cell<Option<u64>>,
    launcher: Rc<launch::Launcher>,
    toplevels: RefCell<Option<Rc<RefCell<toplevels::Toplevels>>>>,
    ready_sent: Cell<bool>,
    provider: gtk::CssProvider,
    theme: Cell<theme::Theme>,
    /// Kept only so the settings file stays watched.
    settings_watch: RefCell<Option<gio::FileMonitor>>,
}

impl Shell {
    fn monitor_geometry(&self, win: &gtk::ApplicationWindow) -> Option<(i32, i32, i32, i32, f64)> {
        let surface = win.surface()?;
        let display = WidgetExt::display(win);
        let monitor = display
            .monitor_at_surface(&surface)
            .or_else(|| display.monitors().item(0).and_downcast::<gdk::Monitor>())?;
        let g = monitor.geometry();
        Some((g.x(), g.y(), g.width(), g.height(), surface.scale()))
    }

    fn bar_rect(&self) -> Option<Rect> {
        let (mx, my, mw, mh, scale) = self.monitor_geometry(&self.bar)?;
        Some(geometry::taskbar_rect(
            self.edge.get(),
            mx,
            my,
            mw,
            mh,
            self.bar.width(),
            self.bar.height(),
            scale,
        ))
    }

    /// Print the taskbar's ready line once its rectangle has stopped changing. With fractional
    /// scaling the first frame is drawn at the next whole scale, before the real one arrives.
    fn announce_bar(self: &Rc<Self>, last: Option<Rect>) {
        let now = self.bar_rect();
        if now.is_some() && now == last {
            if let Some(r) = now {
                ready::emit(Part::Taskbar, r);
            }
            return;
        }
        let me = self.clone();
        glib::timeout_add_local_once(Duration::from_millis(150), move || me.announce_bar(now));
    }

    fn start_rect(&self) -> Option<Rect> {
        let start = self.start.borrow().clone()?;
        let (mx, my, mw, mh, scale) = self.monitor_geometry(&start)?;
        let bar = self.bar_rect()?;
        let mut place = geometry::start_placement(self.edge.get(), mw, mh);
        // Report the size it was drawn at, which can be larger if the content needs more room.
        (place.width, place.height) = (start.width(), start.height());
        Some(geometry::start_rect(
            self.edge.get(),
            self.rtl,
            bar,
            mx,
            my,
            mw,
            place,
            scale,
        ))
    }

    fn clock_time_and_date(&self) -> (String, String) {
        let now = glib::DateTime::now_local().ok();
        let date = now
            .as_ref()
            .and_then(|d| d.format("%A, %-d %B %Y").ok())
            .map(|s| s.to_string())
            .unwrap_or_default();
        if let Ok(fixed) = std::env::var("WCOS_SHELL_TIME") {
            if !fixed.trim().is_empty()
                && fixed.len() <= MAX_SHELL_TIME_BYTES
                && !fixed.contains('\0')
                && !fixed.chars().any(|c| c.is_control())
            {
                return (text::clean(&fixed, MAX_SHELL_TIME_BYTES), date);
            }
        }
        let time = now
            .as_ref()
            .and_then(|d| d.format("%H:%M").ok())
            .map(|s| s.to_string())
            .unwrap_or_default();
        (time, date)
    }

    fn build_tray_status(&self) -> tray::TrayStatus {
        let (time_text, date_text) = self.clock_time_and_date();
        let sec_state = self.security_client.state();
        let dm = security_status::DisplayModel::from_state(&sec_state, security_panel::now_unix());
        let theme_name = match self.theme.get() {
            theme::Theme::Aurora => "Aurora",
            theme::Theme::GlassSilk => "Glass Silk",
            theme::Theme::DuskRidges => "Dusk Ridges",
        };
        let wp_note = match &*self.active_wallpaper.borrow() {
            wallpaper::WallpaperChoice::ThemeDefault => "Theme default".to_string(),
            wallpaper::WallpaperChoice::Custom(p) => p
                .file_name()
                .map(|n| format!("Custom ({})", text::clean(&n.to_string_lossy(), 32)))
                .unwrap_or_else(|| "Custom".to_string()),
        };
        tray::TrayStatus {
            time_text,
            date_text,
            security_line: dm.engine_line,
            security_detail: dm.defs_line,
            theme_line: format!("Theme: {theme_name}  |  Wallpaper: {wp_note}"),
            privacy_line: privacy_tray::load_default().tray_lines().0,
            privacy_detail: privacy_tray::load_default().tray_lines().1,
        }
    }

    fn update_clock(&self) {
        let (time, date) = self.clock_time_and_date();
        self.clock.set_text(&time);
        let tip = if date.is_empty() {
            "Calendar and notifications".to_string()
        } else {
            format!("{date} - Calendar and notifications")
        };
        self.clock_btn.set_tooltip_text(Some(&tip));
        if let Some(tray) = self.tray_flyout.borrow().as_ref() {
            if tray.is_open() {
                tray.update_status(self.build_tray_status());
            }
        }
    }

    fn update_security_indicator(&self, state: &security_status::ClientState) {
        let ind = security_status::taskbar_indicator(state, security_panel::now_unix());
        let text = if self.edge.get().vertical() {
            ind.compact_label
        } else {
            ind.label
        };
        self.security_label.set_text(text);
        self.security_btn.set_tooltip_text(Some(&ind.tooltip));
        label_accessible(&self.security_btn, &ind.accessible_name);
        if ind.attention {
            self.security_btn.add_css_class("wcos-security-alert");
        } else {
            self.security_btn.remove_css_class("wcos-security-alert");
        }
    }

    fn show_security(&self) {
        self.close_start();
        self.close_tray();
        self.security_panel.show();
    }

    fn close_tray(&self) {
        if let Some(t) = self.tray_flyout.borrow().as_ref() {
            t.hide();
        }
    }

    fn toggle_tray(self: &Rc<Self>) {
        let Some(tray) = self.tray_flyout.borrow().clone() else {
            return;
        };
        if tray.is_open() {
            tray.hide();
            return;
        }
        self.close_start();
        tray.update_status(self.build_tray_status());
        tray.show();
        let me = self.clone();
        let tray_for_rect = tray.clone();
        after_next_paint(tray.window(), move || {
            if tray_for_rect.is_open() {
                if let Some(bar) = me.bar_rect() {
                    if let Some(r) = tray_for_rect.rect(bar) {
                        ready::emit(Part::TrayOpen, r);
                    }
                }
            }
        });
    }

    fn rebuild_tasks(self: &Rc<Self>, list: &[Window]) {
        if let Some(id) = self.menu_window.get() {
            if !list.iter().any(|w| w.id == id) {
                self.menu.popdown();
            }
        }
        *self.last_windows.borrow_mut() = list.to_vec();
        while let Some(child) = self.tasks.first_child() {
            self.tasks.remove(&child);
        }
        let buttons = windows::group_for_taskbar(list, self.combine_buttons.get());
        for w in buttons {
            let label = w.label;
            let l = gtk::Label::new(Some(&label));
            l.set_ellipsize(gtk::pango::EllipsizeMode::End);
            l.set_max_width_chars(18);
            l.set_xalign(if self.rtl { 1.0 } else { 0.0 });
            let b = gtk::Button::new();
            b.set_child(Some(&l));
            label_accessible(&b, &label);
            b.set_tooltip_text(Some(&label));
            if w.activated && !w.minimized {
                b.add_css_class("wcos-active");
            }
            if w.minimized {
                b.add_css_class("wcos-minimized");
            }
            let id = w.primary_id;
            let me = self.clone();
            b.connect_clicked(move |_| {
                if let Some(tl) = me.toplevels.borrow().as_ref() {
                    tl.borrow_mut().click(id);
                }
            });
            // Right-click, the Menu key or Shift+F10 opens the button's menu.
            let right = gtk::GestureClick::builder()
                .button(gdk::BUTTON_SECONDARY)
                .build();
            let me = self.clone();
            right.connect_released(move |g, _, _, _| {
                if let Some(b) = g.widget() {
                    me.open_menu(&b, id);
                }
            });
            b.add_controller(right);
            let keys = gtk::EventControllerKey::new();
            let me = self.clone();
            keys.connect_key_pressed(move |c, key, _, mods| {
                let menu_key = key == gdk::Key::Menu
                    || (key == gdk::Key::F10 && mods.contains(gdk::ModifierType::SHIFT_MASK));
                match c.widget() {
                    Some(b) if menu_key => {
                        me.open_menu(&b, id);
                        glib::Propagation::Stop
                    }
                    _ => glib::Propagation::Proceed,
                }
            });
            b.add_controller(keys);
            self.tasks.append(&b);
        }
    }

    fn open_menu(self: &Rc<Self>, button: &gtk::Widget, id: u64) {
        let Some(at) = self
            .menu
            .parent()
            .and_then(|parent| button.compute_bounds(&parent))
        else {
            return;
        };
        self.menu.set_pointing_to(Some(&gdk::Rectangle::new(
            geometry::trunc_f64_to_i32(f64::from(at.x())),
            geometry::trunc_f64_to_i32(f64::from(at.y())),
            geometry::trunc_f64_to_i32(f64::from(at.width())),
            geometry::trunc_f64_to_i32(f64::from(at.height())),
        )));
        self.menu_window.set(Some(id));
        self.menu.popup();
        self.menu_close.grab_focus();
        let me = self.clone();
        after_next_paint(&self.menu, move || {
            if let Some(r) = me.close_item_rect() {
                ready::emit(Part::CloseItem, r);
            }
        });
    }

    /// Where the menu's Close entry is on the screen.
    fn close_item_rect(&self) -> Option<Rect> {
        let (mx, my, mw, mh, scale) = self.monitor_geometry(&self.bar)?;
        let popup = self.menu.surface().and_downcast::<gdk::Popup>()?;
        let (tx, ty) = self.menu.surface_transform();
        let item = self.menu_close.compute_bounds(&self.menu)?;
        let mon = Rect {
            x: mx,
            y: my,
            w: mw,
            h: mh,
        };
        Some(geometry::popup_item_rect(
            self.edge.get(),
            mon,
            (self.bar.width(), self.bar.height()),
            (
                popup.position_x() as f64 + tx + item.x() as f64,
                popup.position_y() as f64 + ty + item.y() as f64,
                item.width() as f64,
                item.height() as f64,
            ),
            scale,
        ))
    }

    /// The screen edge Start sits against, besides the taskbar.
    fn start_side(&self) -> LsEdge {
        ls_edge(self.edge.get().start_side(self.rtl))
    }

    /// Fit Start to the screen as it is now; the scale may have changed since it was last open.
    fn place_start(&self, win: &gtk::ApplicationWindow) {
        let place = self
            .monitor_geometry(&self.bar)
            .map(|(_, _, mw, mh, _)| geometry::start_placement(self.edge.get(), mw, mh))
            .unwrap_or(geometry::StartPlacement {
                width: geometry::START_WIDTH,
                height: geometry::START_HEIGHT,
                gap: geometry::START_GAP,
                side_margin: geometry::START_GAP,
            });
        win.set_margin(ls_edge(self.edge.get()), place.gap);
        win.set_margin(self.start_side(), place.side_margin);
        win.set_default_size(place.width, place.height);
    }

    /// Print the ready line once this opening of Start has been drawn.
    fn announce_start(self: &Rc<Self>, win: &gtk::ApplicationWindow) {
        let me = self.clone();
        after_next_paint(win, move || {
            if let Some(r) = me.start_rect() {
                ready::emit(Part::StartOpen, r);
            }
        });
    }

    fn build_start(self: &Rc<Self>, app: &gtk::Application) -> gtk::ApplicationWindow {
        let win = gtk::ApplicationWindow::new(app);
        win.add_css_class("wcos-start");
        win.set_decorated(false);
        win.set_title(Some("Start"));
        win.init_layer_shell();
        win.set_layer(Layer::Top);
        apply_start_anchors(&win, self.edge.get(), self.rtl);
        win.set_keyboard_mode(KeyboardMode::Exclusive);
        win.set_namespace(Some("wcos-start"));

        let me_sec = self.clone();
        let me_pers = self.clone();
        let me_short = self.clone();
        let me = self.clone();
        let list = start::StartList::new(
            self.launcher.clone(),
            move || me_sec.show_security(),
            move || me_pers.show_personalization(),
            move || me_short.show_shortcuts(),
            self.current_settings.borrow().hide_recent_files,
            self.current_settings.borrow().search_provider.clone(),
            move || me.close_start(),
        );
        list.root.set_margin_start(10);
        list.root.set_margin_end(10);
        list.root.set_margin_top(10);
        list.root.set_margin_bottom(10);
        // Typing works wherever the focus is in Start.
        list.search.set_key_capture_widget(Some(&win));
        win.set_child(Some(&list.root));

        // The search box keeps Escape for itself and reports it as "stop search", after any
        // input method has had its turn. The key handler below covers focus elsewhere in Start.
        let me = self.clone();
        list.search.connect_stop_search(move |_| me.close_start());
        let keys = gtk::EventControllerKey::new();
        let me = self.clone();
        keys.connect_key_pressed(move |_, key, _, _| {
            if key == gdk::Key::Escape {
                me.close_start();
                glib::Propagation::Stop
            } else if key == gdk::Key::F1 {
                me.close_start();
                me.show_shortcuts();
                glib::Propagation::Stop
            } else {
                glib::Propagation::Proceed
            }
        });
        win.add_controller(keys);

        *self.start_list.borrow_mut() = Some(list);
        win
    }

    fn start_is_open(&self) -> bool {
        self.start
            .borrow()
            .as_ref()
            .map(|w| w.is_visible())
            .unwrap_or(false)
    }

    fn apply_wallpaper(self: &Rc<Self>, choice: &wallpaper::WallpaperChoice, theme: theme::Theme) {
        *self.active_wallpaper.borrow_mut() = choice.clone();
        match choice {
            wallpaper::WallpaperChoice::ThemeDefault => {
                self.wallpaper_pic
                    .set_paintable(Option::<&gdk::Texture>::None);
                self.wallpaper_stack.set_visible_child_name("theme");
                ready::emit_wallpaper(&format!("theme:{}", theme.name()));
            }
            wallpaper::WallpaperChoice::Custom(path) => {
                let loaded = wallpaper::validate_custom_path(&path.to_string_lossy())
                    .ok()
                    .and_then(|(valid, _)| {
                        read_bounded_regular_file(
                            &valid,
                            usize::try_from(wallpaper::MAX_WALLPAPER_BYTES).unwrap_or(usize::MAX),
                        )
                        .ok()
                        .and_then(|bytes| {
                            gdk::Texture::from_bytes(&glib::Bytes::from_owned(bytes)).ok()
                        })
                    });
                if let Some(tex) = loaded {
                    self.wallpaper_pic.set_paintable(Some(&tex));
                    self.wallpaper_stack.set_visible_child_name("custom");
                    ready::emit_wallpaper("custom");
                } else {
                    eprintln!(
                        "wcos-shell: custom wallpaper unavailable or invalid, falling back to {} default",
                        theme.name()
                    );
                    self.wallpaper_pic
                        .set_paintable(Option::<&gdk::Texture>::None);
                    self.wallpaper_stack.set_visible_child_name("theme");
                    ready::emit_wallpaper(&format!("theme:{}", theme.name()));
                }
            }
        }
        let _ = &self.wallpaper_win;
    }

    /// Restyle everything the shell shows, and say so once it has been drawn.
    fn show_theme(self: &Rc<Self>, theme: theme::Theme) {
        self.theme.set(theme);
        if let Some(s) = gtk::Settings::default() {
            s.set_gtk_application_prefer_dark_theme(theme.is_dark());
        }
        self.provider.load_from_string(&theme.css());
        let me = self.clone();
        after_redraw(&self.bar, move || {
            let me2 = me.clone();
            // A newer change says so itself.
            let say = move || {
                if me2.theme.get() == theme {
                    ready::emit_theme(theme);
                }
            };
            let start = me.start.borrow().clone();
            match start {
                Some(w) if w.is_visible() => after_redraw(&w, say),
                _ => say(),
            }
        });
    }

    /// Move the taskbar (and its popups, Start menu, and notices) to another screen edge live.
    fn set_edge(self: &Rc<Self>, edge: Edge) {
        if self.edge.get() == edge {
            return;
        }
        self.edge.set(edge);
        self.menu.popdown();
        self.menu.set_position(menu_position(edge));

        let vertical = edge.vertical();
        let dir = if vertical {
            gtk::Orientation::Vertical
        } else {
            gtk::Orientation::Horizontal
        };
        apply_bar_edge(&self.bar, edge);

        self.row.set_orientation(dir);
        apply_row_margins(&self.row, vertical);
        self.start_text.set_visible(!vertical);
        self.pinned_box.set_orientation(dir);
        self.pinned_sep.set_orientation(dir);
        self.tasks.set_orientation(dir);
        self.tasks.set_hexpand(!vertical);
        self.tasks.set_vexpand(vertical);
        self.scroll.set_policy(
            if vertical {
                gtk::PolicyType::Never
            } else {
                gtk::PolicyType::Automatic
            },
            if vertical {
                gtk::PolicyType::Automatic
            } else {
                gtk::PolicyType::Never
            },
        );
        self.scroll.set_hexpand(!vertical);
        self.scroll.set_vexpand(vertical);
        if vertical {
            self.security_btn.set_halign(gtk::Align::Center);
            self.security_btn.set_valign(gtk::Align::Fill);
            self.clock_btn.set_halign(gtk::Align::Center);
            self.clock_btn.set_valign(gtk::Align::Fill);
        } else {
            self.security_btn.set_halign(gtk::Align::Fill);
            self.security_btn.set_valign(gtk::Align::Center);
            self.clock_btn.set_halign(gtk::Align::Fill);
            self.clock_btn.set_valign(gtk::Align::Center);
        }

        self.rebuild_pinned();
        self.update_security_indicator(&self.security_client.state());
        self.launcher.set_edge(edge);
        if let Some(t) = self.tray_flyout.borrow().as_ref() {
            t.set_edge(edge);
        }

        if let Some(start_win) = self.start.borrow().clone() {
            apply_start_anchors(&start_win, edge, self.rtl);
            self.place_start(&start_win);
            if start_win.is_visible() {
                self.announce_start(&start_win);
            }
        }

        let me = self.clone();
        after_redraw(&self.bar, move || {
            if me.edge.get() == edge {
                ready::emit_edge(edge);
                me.announce_bar(None);
            }
        });
    }

    fn show_personalization(&self) {
        let current = self.current_settings.borrow().clone();
        if let Some(p) = self.personalize_panel.borrow().as_ref() {
            p.show(&current);
        }
    }

    fn show_oobe(&self) {
        self.close_start();
        let current = self.current_settings.borrow().clone();
        if let Some(o) = self.oobe_panel.borrow().as_ref() {
            o.show(&current);
        }
    }

    fn show_install(&self) {
        self.close_start();
        let current = self.current_settings.borrow().clone();
        if let Some(w) = self.install_handoff.borrow().as_ref() {
            w.show(&current);
        }
    }

    fn show_center(&self) {
        self.close_start();
        self.launcher.show_center(None);
    }

    fn show_shortcuts(&self) {
        self.close_start();
        if let Some(s) = self.shortcuts_overlay.borrow().as_ref() {
            s.show(shortcuts::ShortcutContext::All);
        }
    }

    fn maybe_auto_launch_oobe(&self) {
        if let Some((_, flag)) = oobe::should_auto_launch(&settings_path()) {
            self.close_start();
            let current = self.current_settings.borrow().clone();
            if let Some(o) = self.oobe_panel.borrow().as_ref() {
                println!("WCOS-SHELL-OOBE-AUTOLAUNCH");
                let _ = std::io::Write::flush(&mut std::io::stdout());
                o.show_with_prefill(&current, Some(&flag));
            }
        }
    }

    fn apply_settings_live(self: &Rc<Self>, next: settings::Settings, from_disk: bool) {
        *self.current_settings.borrow_mut() = next.clone();
        let theme_changed = next.theme != self.theme.get();
        if theme_changed {
            self.show_theme(next.theme);
        }
        if theme_changed || next.wallpaper != *self.active_wallpaper.borrow() {
            self.apply_wallpaper(&next.wallpaper, next.theme);
        }
        if next.taskbar != self.edge.get() {
            self.set_edge(next.taskbar);
        }
        if next.pinned != *self.pinned_ids.borrow() {
            *self.pinned_ids.borrow_mut() = next.pinned.clone();
            self.rebuild_pinned();
        }
        if next.combine_buttons != self.combine_buttons.get() {
            self.combine_buttons.set(next.combine_buttons);
            let wins = self.last_windows.borrow().clone();
            self.rebuild_tasks(&wins);
        }
        scroll::apply_motion_setting(next.reduce_motion);
        if let Some(l) = self.start_list.borrow().as_ref() {
            l.set_hide_recent_files(next.hide_recent_files);
            l.set_search_provider(next.search_provider.clone());
        }
        if from_disk {
            if let Some(p) = self.personalize_panel.borrow().as_ref() {
                p.sync_external(&next);
            }
        }
    }

    /// Apply changed theme, pinned apps, and taskbar screen edge while running.
    fn watch_settings(self: &Rc<Self>) {
        let file = gio::File::for_path(settings_path());
        let monitor =
            match file.monitor_file(gio::FileMonitorFlags::WATCH_MOVES, gio::Cancellable::NONE) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!(
                        "wcos-shell: settings changes won't show until the next start: {}",
                        scrub_cli_user_path(&e.to_string())
                    );
                    return;
                }
            };
        let me = self.clone();
        let waiting = Rc::new(Cell::new(false));
        monitor.connect_changed(move |_, _, _, _| {
            // One replaced file gives several events; read it once they have settled.
            if waiting.replace(true) {
                return;
            }
            let (me, waiting) = (me.clone(), waiting.clone());
            glib::timeout_add_local_once(Duration::from_millis(50), move || {
                waiting.set(false);
                let next = load_settings();
                me.apply_settings_live(next, true);
            });
        });
        *self.settings_watch.borrow_mut() = Some(monitor);
    }

    fn rebuild_pinned(self: &Rc<Self>) {
        while let Some(child) = self.pinned_box.first_child() {
            self.pinned_box.remove(&child);
        }
        let installed: Vec<(String, String)> = start::installed()
            .into_iter()
            .map(|a| (a.id, a.name))
            .collect();
        let ids = self.pinned_ids.borrow().clone();
        let items = pinned::resolve_pinned(&ids, &installed);
        let vertical = self.edge.get().vertical();
        self.pinned_box.set_visible(!items.is_empty());
        self.pinned_sep.set_visible(!items.is_empty());
        for item in items {
            let text = pinned::button_label(&item.label, vertical);
            let label = gtk::Label::new(Some(&text));
            label.set_use_markup(false);
            label.set_ellipsize(gtk::pango::EllipsizeMode::End);
            let btn = gtk::Button::new();
            btn.set_widget_name(&format!("wcos-pinned-{}", item.id));
            btn.add_css_class("wcos-pinned-btn");
            if vertical {
                btn.set_halign(gtk::Align::Center);
            } else {
                btn.set_valign(gtk::Align::Center);
            }
            btn.set_child(Some(&label));
            label_accessible(&btn, &item.label);
            btn.set_tooltip_text(Some(&item.label));
            let launcher = self.launcher.clone();
            btn.connect_clicked(move |_| {
                launcher.open_pinned(&item);
            });
            self.pinned_box.append(&btn);
        }
    }

    /// A window still open some seconds after "Close window" may only be asking to save, so
    /// `wcos-open` is asked whether the app still answers.
    fn watch_close(self: &Rc<Self>, id: u64) {
        let me = self.clone();
        glib::timeout_add_local_once(CLOSE_WAIT, move || {
            let find = move |me: &Shell| {
                let tl = me.toplevels.borrow().clone()?;
                let w = tl.borrow().window(id);
                w
            };
            if let Some(w) = find(&me) {
                let me2 = me.clone();
                me.launcher.check(
                    &w.app_id,
                    &text::window_label(&w.title, &w.app_id),
                    move || find(&me2).is_some(),
                );
            }
        });
    }

    fn close_start(&self) {
        if let Some(w) = self.start.borrow().as_ref() {
            w.set_visible(false);
        }
        self.bar.child_focus(gtk::DirectionType::TabForward);
    }

    fn toggle_start(self: &Rc<Self>, app: &gtk::Application) {
        if self.start.borrow().is_none() {
            let w = self.build_start(app);
            *self.start.borrow_mut() = Some(w);
        }
        if self.start_is_open() {
            self.close_start();
            return;
        }
        self.close_tray();
        let fresh = self
            .start
            .borrow()
            .clone()
            .unwrap_or_else(|| self.bar.clone());
        self.place_start(&fresh);
        let list = self.start_list.borrow().clone();
        if let Some(l) = &list {
            l.refresh();
        }
        fresh.present();
        self.announce_start(&fresh);
        if let Some(l) = &list {
            l.search.grab_focus();
        }
    }
}

/// Call `done` after the next frame of a window that is already on screen.
fn after_redraw(w: &gtk::ApplicationWindow, done: impl Fn() + 'static) {
    w.queue_draw();
    after_next_paint(w, done);
}

fn settings_path() -> std::path::PathBuf {
    glib::user_config_dir().join("wcos").join("shell.conf")
}

fn load_settings_report() -> settings::SettingsLoadReport {
    let mut report = settings::load_from_path(&settings_path());
    let over = std::env::var("WCOS_SHELL_EDGE").ok();
    report.settings = settings::with_edge_override(report.settings, over.as_deref());
    report
}

fn load_settings() -> settings::Settings {
    load_settings_report().settings
}

fn build_bar(app: &gtk::Application, shell_slot: &Rc<RefCell<Option<Rc<Shell>>>>) {
    let load_report = load_settings_report();
    let cfg = load_report.settings.clone();
    let initial_recovery_notice = load_report.recovery_notice();
    let edge = cfg.taskbar;
    let rtl = gtk::Widget::default_direction() == gtk::TextDirection::Rtl;

    let provider = gtk::CssProvider::new();
    if let Some(display) = gdk::Display::default() {
        gtk::style_context_add_provider_for_display(
            &display,
            &provider,
            gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
        );
        display.connect_closed(|_, _| {
            eprintln!("wcos-shell: the compositor closed the connection");
            std::process::exit(1);
        });
    }

    let bar = gtk::ApplicationWindow::new(app);
    bar.add_css_class("wcos-bar");
    bar.set_decorated(false);
    bar.set_title(Some("Taskbar"));
    bar.init_layer_shell();
    if !bar.is_layer_window() {
        // An ordinary window would be covered by maximised apps, so don't pretend to be a taskbar.
        eprintln!("wcos-shell: the taskbar can't be fixed to the screen edge; stopping");
        std::process::exit(1);
    }
    bar.set_layer(Layer::Top);
    let vertical = edge.vertical();
    apply_bar_edge(&bar, edge);
    bar.set_keyboard_mode(KeyboardMode::OnDemand);
    bar.set_namespace(Some("wcos-taskbar"));

    let dir = if vertical {
        gtk::Orientation::Vertical
    } else {
        gtk::Orientation::Horizontal
    };
    let row = gtk::Box::new(dir, 4);
    apply_row_margins(&row, vertical);

    let start_btn = gtk::Button::new();
    start_btn.set_widget_name("wcos-start-button");
    let sb = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    let mark = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    mark.set_widget_name("wcos-start-mark");
    mark.set_valign(gtk::Align::Center);
    sb.append(&mark);
    let start_text = gtk::Label::new(Some("Start"));
    start_text.set_visible(!vertical);
    sb.append(&start_text);
    start_btn.set_child(Some(&sb));
    label_accessible(&start_btn, "Start");
    start_btn.set_tooltip_text(Some("Start"));
    row.append(&start_btn);

    let pinned_box = gtk::Box::new(dir, 2);
    pinned_box.set_widget_name("wcos-pinned-apps");
    row.append(&pinned_box);

    let pinned_sep = gtk::Box::new(dir, 0);
    pinned_sep.add_css_class("wcos-pinned-sep");
    row.append(&pinned_sep);

    let tasks = gtk::Box::new(dir, 2);
    tasks.set_hexpand(!vertical);
    tasks.set_vexpand(vertical);
    let scroll = gtk::ScrolledWindow::new();
    scroll.set_policy(
        if vertical {
            gtk::PolicyType::Never
        } else {
            gtk::PolicyType::Automatic
        },
        if vertical {
            gtk::PolicyType::Automatic
        } else {
            gtk::PolicyType::Never
        },
    );
    scroll.set_child(Some(&tasks));
    scroll.set_hexpand(!vertical);
    scroll.set_vexpand(vertical);
    row.append(&scroll);

    let security_label = gtk::Label::new(Some(if vertical { "Sec" } else { "Security" }));
    security_label.set_use_markup(false);
    security_label.set_ellipsize(gtk::pango::EllipsizeMode::End);
    let security_btn = gtk::Button::new();
    security_btn.set_widget_name("wcos-security-button");
    security_btn.add_css_class("wcos-security-btn");
    if vertical {
        security_btn.set_halign(gtk::Align::Center);
    } else {
        security_btn.set_valign(gtk::Align::Center);
    }
    security_btn.set_child(Some(&security_label));
    label_accessible(&security_btn, "Security Status");
    row.append(&security_btn);

    let clock = gtk::Label::new(None);
    clock.add_css_class("wcos-clock");
    clock.set_use_markup(false);
    clock.set_ellipsize(gtk::pango::EllipsizeMode::End);
    let clock_btn = gtk::Button::new();
    clock_btn.set_widget_name("wcos-clock-button");
    clock_btn.add_css_class("wcos-clock-btn");
    if vertical {
        clock_btn.set_halign(gtk::Align::Center);
    } else {
        clock_btn.set_valign(gtk::Align::Center);
    }
    clock_btn.set_child(Some(&clock));
    label_accessible(&clock_btn, "Clock and notifications");
    row.append(&clock_btn);

    bar.set_child(Some(&row));

    let (menu, menu_close) = build_menu(edge, &row);

    let security_client = security_status::SecurityClient::connect_system();
    let security_panel = security_panel::SecurityPanel::new(app, security_client.clone());

    let wallpaper_win = gtk::ApplicationWindow::new(app);
    wallpaper_win.add_css_class("wcos-wallpaper");
    wallpaper_win.set_decorated(false);
    wallpaper_win.set_title(Some("Wallpaper"));
    wallpaper_win.set_can_focus(false);
    wallpaper_win.set_focusable(false);
    wallpaper_win.init_layer_shell();
    wallpaper_win.set_layer(Layer::Background);
    wallpaper_win.set_keyboard_mode(KeyboardMode::None);
    wallpaper_win.set_exclusive_zone(-1);
    wallpaper_win.set_namespace(Some("wcos-wallpaper"));
    for side in [LsEdge::Top, LsEdge::Bottom, LsEdge::Left, LsEdge::Right] {
        wallpaper_win.set_anchor(side, true);
    }
    let wallpaper_stack = gtk::Stack::new();
    wallpaper_stack.set_hexpand(true);
    wallpaper_stack.set_vexpand(true);
    let wp_theme_box = gtk::Box::new(gtk::Orientation::Vertical, 0);
    wp_theme_box.add_css_class("wcos-wallpaper-surface");
    wp_theme_box.set_hexpand(true);
    wp_theme_box.set_vexpand(true);
    wallpaper_stack.add_named(&wp_theme_box, Some("theme"));
    let wallpaper_pic = gtk::Picture::new();
    wallpaper_pic.set_content_fit(gtk::ContentFit::Cover);
    wallpaper_pic.set_can_shrink(true);
    wallpaper_pic.set_hexpand(true);
    wallpaper_pic.set_vexpand(true);
    wallpaper_stack.add_named(&wallpaper_pic, Some("custom"));
    wallpaper_win.set_child(Some(&wallpaper_stack));

    let shell = Rc::new(Shell {
        edge: Cell::new(edge),
        rtl,
        bar: bar.clone(),
        wallpaper_win: wallpaper_win.clone(),
        wallpaper_stack,
        wallpaper_pic,
        active_wallpaper: RefCell::new(cfg.wallpaper.clone()),
        row: row.clone(),
        start_text,
        pinned_box,
        pinned_sep,
        pinned_ids: RefCell::new(cfg.pinned.clone()),
        tasks,
        scroll,
        security_btn: security_btn.clone(),
        security_label,
        security_client: security_client.clone(),
        security_panel,
        personalize_panel: RefCell::new(None),
        oobe_panel: RefCell::new(None),
        install_handoff: RefCell::new(None),
        shortcuts_overlay: RefCell::new(None),
        current_settings: RefCell::new(cfg.clone()),
        combine_buttons: Cell::new(cfg.combine_buttons),
        last_windows: RefCell::new(Vec::new()),
        clock_btn: clock_btn.clone(),
        clock,
        tray_history: Rc::new(RefCell::new(tray::TrayHistory::new())),
        tray_flyout: RefCell::new(None),
        start: RefCell::new(None),
        start_list: RefCell::new(None),
        launcher: launch::Launcher::new(app, edge, rtl),
        menu: menu.clone(),
        menu_close: menu_close.clone(),
        menu_window: Cell::new(None),
        toplevels: RefCell::new(None),
        ready_sent: Cell::new(false),
        provider,
        theme: Cell::new(cfg.theme),
        settings_watch: RefCell::new(None),
    });
    {
        let weak = Rc::downgrade(&shell);
        let p = personalize::PersonalizationPanel::new(
            app,
            cfg.clone(),
            initial_recovery_notice,
            settings_path(),
            glib::user_data_dir(),
            move |next| {
                if let Some(s) = weak.upgrade() {
                    s.apply_settings_live(next, false);
                }
            },
        );
        *shell.personalize_panel.borrow_mut() = Some(p);
    }
    {
        let weak = Rc::downgrade(&shell);
        let o = oobe::OobePanel::new(
            app,
            settings_path(),
            cfg.clone(),
            Rc::new(move |next| {
                if let Some(s) = weak.upgrade() {
                    s.apply_settings_live(next, false);
                }
            }),
        );
        *shell.oobe_panel.borrow_mut() = Some(o);
        let ih = install_handoff::InstallHandoffWindow::new(app, settings_path());
        *shell.install_handoff.borrow_mut() = Some(ih);
        let so = shortcuts::ShortcutsOverlay::new(app);
        *shell.shortcuts_overlay.borrow_mut() = Some(so);
    }
    {
        let weak_sec = Rc::downgrade(&shell);
        let weak_pers = Rc::downgrade(&shell);
        let flyout = tray_flyout::TrayFlyout::new(
            app,
            edge,
            rtl,
            shell.tray_history.clone(),
            shell.build_tray_status(),
            tray_flyout::TrayCallbacks {
                on_open_security: Box::new(move || {
                    if let Some(s) = weak_sec.upgrade() {
                        s.show_security();
                    }
                }),
                on_open_personalization: Box::new(move || {
                    if let Some(s) = weak_pers.upgrade() {
                        s.show_personalization();
                    }
                }),
                on_closed: Box::new(|| {
                    ready::emit_tray_closed();
                }),
            },
        );
        *shell.tray_flyout.borrow_mut() = Some(flyout);
    }
    {
        let weak = Rc::downgrade(&shell);
        shell.launcher.set_on_notice_record(move |card| {
            if let Some(s) = weak.upgrade() {
                let (time_text, _) = s.clock_time_and_date();
                let detail = card.lines.join(" ");
                s.tray_history.borrow_mut().push(
                    &card.title,
                    &detail,
                    &time_text,
                    tray::TraySource::Notice,
                );
                if let Some(t) = s.tray_flyout.borrow().as_ref() {
                    t.refresh_notifications();
                }
            }
        });
    }
    {
        let me = shell.clone();
        clock_btn.connect_clicked(move |_| me.toggle_tray());
    }
    shell.show_theme(cfg.theme);
    shell.apply_wallpaper(&cfg.wallpaper, cfg.theme);
    wallpaper_win.present();
    shell.rebuild_pinned();
    shell.watch_settings();
    shell.update_clock();
    shell.update_security_indicator(&security_client.state());
    {
        let me = Rc::downgrade(&shell);
        security_client.add_on_change(move |state| {
            if let Some(s) = me.upgrade() {
                s.update_security_indicator(state);
                if let Some(t) = s.tray_flyout.borrow().as_ref() {
                    if t.is_open() {
                        t.update_status(s.build_tray_status());
                    }
                }
            }
        });
    }
    {
        let me = shell.clone();
        security_btn.connect_clicked(move |_| me.show_security());
    }
    {
        let me = shell.clone();
        menu.connect_closed(move |_| me.menu_window.set(None));
        let me = shell.clone();
        menu_close.connect_clicked(move |_| {
            let id = me.menu_window.get();
            me.menu.popdown();
            if let (Some(id), Some(tl)) = (id, me.toplevels.borrow().as_ref()) {
                tl.borrow_mut().close(id);
                me.watch_close(id);
            }
        });
    }
    {
        let me = shell.clone();
        let mut sec_ticks: u8 = 0;
        glib::timeout_add_seconds_local(1, move || {
            me.update_clock();
            // Local-only 60s expiry refresh (F11) without any D-Bus call.
            sec_ticks = sec_ticks.wrapping_add(1);
            if sec_ticks >= 60 {
                sec_ticks = 0;
                me.update_security_indicator(&me.security_client.state());
            }
            // GTK reads the shared socket too, so events for the window list may already be queued.
            if let Some(tl) = me.toplevels.borrow().as_ref() {
                tl.borrow_mut().pump();
            }
            ControlFlow::Continue
        });
    }
    {
        let me = shell.clone();
        let app = app.clone();
        start_btn.connect_clicked(move |_| me.toggle_start(&app));
    }

    WidgetExt::realize(&bar);
    if let Some(fc) = bar.frame_clock() {
        let me = shell.clone();
        fc.connect_after_paint(move |_| {
            if !me.ready_sent.replace(true) {
                me.announce_bar(None);
                let weak = Rc::downgrade(&me);
                glib::idle_add_local_once(move || {
                    if let Some(s) = weak.upgrade() {
                        s.maybe_auto_launch_oobe();
                    }
                });
            }
        });
    }
    bar.present();
    // Single login-time GetStatus call after the bar is shown so startup painting never waits.
    shell.security_client.start();

    // Window list, after the bar exists. Missing protocol: no list, bar still works.
    {
        let me = shell.clone();
        let tl = toplevels::Toplevels::start(Box::new(move |list| me.rebuild_tasks(list)));
        *shell.toplevels.borrow_mut() = tl;
    }
    *shell_slot.borrow_mut() = Some(shell);
}

fn main() -> glib::ExitCode {
    let pre_args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    if pre_args.len() == 1
        && pre_args.first().map(String::as_str) == Some(system_check_window::SHOW_SYSTEM_CHECK_FLAG)
    {
        return system_check_window::run();
    }
    if let Err(msg) = validate_cli_args(&pre_args) {
        eprintln!("wcos-shell: {}", scrub_cli_user_path(&msg));
        eprintln!(
            "Usage: wcos-shell [--toggle-start | --show-security | --show-personalization | --toggle-tray | --show-oobe | --show-install | --show-center | --show-shortcuts | --snap-picker | --clipboard-history | --screenshot | --window-overview | --zone-editor | --toggle-auto-tile | --new-desktop | --color-picker | --shortcuts-cheatsheet | --big-screen]"
        );
        return glib::ExitCode::from(2);
    }
    let app = gtk::Application::builder()
        .application_id(APP_ID)
        .flags(gio::ApplicationFlags::HANDLES_COMMAND_LINE)
        .build();
    let slot: Rc<RefCell<Option<Rc<Shell>>>> = Rc::new(RefCell::new(None));
    let failed = Rc::new(Cell::new(false));

    {
        let slot = slot.clone();
        app.connect_startup(move |app| {
            let toggle = gio::SimpleAction::new(ACTION_TOGGLE_START, None);
            let slot_toggle = slot.clone();
            let app2 = app.clone();
            toggle.connect_activate(move |_, _| {
                if let Some(s) = slot_toggle.borrow().as_ref() {
                    s.toggle_start(&app2);
                }
            });
            app.add_action(&toggle);

            let show_sec = gio::SimpleAction::new(ACTION_SHOW_SECURITY, None);
            let slot_sec = slot.clone();
            show_sec.connect_activate(move |_, _| {
                if let Some(s) = slot_sec.borrow().as_ref() {
                    s.show_security();
                }
            });
            app.add_action(&show_sec);

            let show_pers = gio::SimpleAction::new(ACTION_SHOW_PERSONALIZATION, None);
            let slot_pers = slot.clone();
            show_pers.connect_activate(move |_, _| {
                if let Some(s) = slot_pers.borrow().as_ref() {
                    s.show_personalization();
                }
            });
            app.add_action(&show_pers);

            let toggle_tray = gio::SimpleAction::new(ACTION_TOGGLE_TRAY, None);
            let slot_tray = slot.clone();
            toggle_tray.connect_activate(move |_, _| {
                if let Some(s) = slot_tray.borrow().as_ref() {
                    s.toggle_tray();
                }
            });
            app.add_action(&toggle_tray);

            let show_oobe = gio::SimpleAction::new(ACTION_SHOW_OOBE, None);
            let slot_oobe = slot.clone();
            show_oobe.connect_activate(move |_, _| {
                if let Some(s) = slot_oobe.borrow().as_ref() {
                    s.show_oobe();
                }
            });
            app.add_action(&show_oobe);
            let show_inst = gio::SimpleAction::new(ACTION_SHOW_INSTALL, None);
            let slot_inst = slot.clone();
            show_inst.connect_activate(move |_, _| {
                if let Some(s) = slot_inst.borrow().as_ref() {
                    s.show_install();
                }
            });
            app.add_action(&show_inst);
            let show_ctr = gio::SimpleAction::new(ACTION_SHOW_CENTER, None);
            let slot_ctr = slot.clone();
            show_ctr.connect_activate(move |_, _| {
                if let Some(s) = slot_ctr.borrow().as_ref() {
                    s.show_center();
                }
            });
            app.add_action(&show_ctr);
            let show_sc = gio::SimpleAction::new(ACTION_SHOW_SHORTCUTS, None);
            let slot_sc = slot.clone();
            show_sc.connect_activate(move |_, _| {
                if let Some(s) = slot_sc.borrow().as_ref() {
                    s.show_shortcuts();
                }
            });
            app.add_action(&show_sc);
        });
    }
    {
        let slot = slot.clone();
        let failed = failed.clone();
        app.connect_command_line(move |app, cmd| {
            let args: Vec<String> = cmd
                .arguments()
                .iter()
                .skip(1)
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            let toggle = args.iter().any(|a| a == "--toggle-start");
            let show_sec = args.iter().any(|a| a == "--show-security");
            let show_pers = args.iter().any(|a| a == "--show-personalization");
            let toggle_tray = args.iter().any(|a| a == "--toggle-tray");
            let show_oobe = args.iter().any(|a| a == "--show-oobe");
            let show_install = args.iter().any(|a| a == "--show-install");
            let show_center = args.iter().any(|a| a == "--show-center");
            let show_shortcuts = args.iter().any(|a| a == "--show-shortcuts");
            let snap_picker = args.iter().any(|a| a == "--snap-picker");
            let clipboard_history = args.iter().any(|a| a == "--clipboard-history");
            let screenshot = args.iter().any(|a| a == "--screenshot");
            let window_overview = args.iter().any(|a| a == "--window-overview");
            let zone_editor = args.iter().any(|a| a == "--zone-editor");
            let toggle_auto_tile = args.iter().any(|a| a == "--toggle-auto-tile");
            let new_desktop = args.iter().any(|a| a == "--new-desktop");
            let color_picker = args.iter().any(|a| a == "--color-picker");
            let shortcuts_cheatsheet = args.iter().any(|a| a == "--shortcuts-cheatsheet");
            let big_screen = args.iter().any(|a| a == "--big-screen");
            if let Err(msg) = validate_cli_args(&args) {
                eprintln!("wcos-shell: {}", crate::text::scrub_user_path(&msg));
                eprintln!(
                    "Usage: wcos-shell [--toggle-start | --show-security | --show-personalization | --toggle-tray | --show-oobe | --show-install | --show-center | --show-shortcuts | --snap-picker | --clipboard-history | --screenshot | --window-overview | --zone-editor | --toggle-auto-tile | --new-desktop | --color-picker | --shortcuts-cheatsheet | --big-screen]"
                );
                return glib::ExitCode::from(2);
            }
            if toggle
                || show_sec
                || show_pers
                || toggle_tray
                || show_oobe
                || show_install
                || show_center
                || show_shortcuts
                || snap_picker
                || clipboard_history
                || screenshot
                || window_overview
                || zone_editor
                || toggle_auto_tile
                || new_desktop
                || color_picker
                || shortcuts_cheatsheet
                || big_screen
            {
                if cmd.is_remote() {
                    if toggle {
                        app.activate_action(ACTION_TOGGLE_START, None);
                    }
                    if show_sec {
                        app.activate_action(ACTION_SHOW_SECURITY, None);
                    }
                    if show_pers {
                        app.activate_action(ACTION_SHOW_PERSONALIZATION, None);
                    }
                    if toggle_tray {
                        app.activate_action(ACTION_TOGGLE_TRAY, None);
                    }
                    if show_oobe {
                        app.activate_action(ACTION_SHOW_OOBE, None);
                    }
                    if show_install {
                        app.activate_action(ACTION_SHOW_INSTALL, None);
                    }
                    if show_center {
                        app.activate_action(ACTION_SHOW_CENTER, None);
                    }
                    if show_shortcuts {
                        app.activate_action(ACTION_SHOW_SHORTCUTS, None);
                    }
                    if snap_picker {
                        app.activate_action(ACTION_SHOW_SHORTCUTS, None);
                    }
                    if clipboard_history {
                        app.activate_action(ACTION_TOGGLE_START, None);
                    }
                    if screenshot {
                        app.activate_action(ACTION_TOGGLE_TRAY, None);
                    }
                    if window_overview || zone_editor || toggle_auto_tile || new_desktop || color_picker || shortcuts_cheatsheet || big_screen {
                        app.activate_action(ACTION_TOGGLE_START, None);
                    }
                    return glib::ExitCode::SUCCESS;
                }
                eprintln!("wcos-shell: no running shell to open Start in");
                failed.set(true);
                return glib::ExitCode::from(1);
            }
            if cmd.is_remote() {
                // A second normal start: the running shell stays, nothing new is opened.
                return glib::ExitCode::SUCCESS;
            }
            if slot.borrow().is_none() {
                build_bar(app, &slot);
            }
            glib::ExitCode::SUCCESS
        });
    }
    let code = app.run();
    if failed.get() {
        return glib::ExitCode::from(1);
    }
    let remote_action = std::env::args().skip(1).any(|a| is_known_cli_flag(&a));
    if !remote_action && slot.borrow().is_none() && code == glib::ExitCode::SUCCESS {
        // GTK could not start (no display, registration failure) and never built the bar.
        eprintln!("wcos-shell: the taskbar did not start");
        return glib::ExitCode::from(1);
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_args_validate_known_flags_and_reject_bad_or_oversized_argv() {
        assert!(validate_cli_args(&[]).is_ok());
        assert!(validate_cli_args(&["--toggle-start".to_string()]).is_ok());
        assert!(validate_cli_args(&["--unknown-flag".to_string()]).is_err());
        assert!(validate_cli_args(&["".to_string()]).is_err());
        assert!(validate_cli_args(&["--toggle-start\x07".to_string()]).is_err());
        assert!(validate_cli_args(&["   ".to_string()]).is_err());
        assert!(validate_cli_args(&["a".repeat(MAX_CLI_ARG_BYTES + 1)]).is_err());
        let too_many: Vec<String> = (0..=MAX_CLI_ARGS)
            .map(|_| "--toggle-start".to_string())
            .collect();
        assert!(validate_cli_args(&too_many).is_err());
        let err = validate_cli_args(&["/home/alice/secret".to_string()]).unwrap_err();
        assert!(!err.contains("alice"), "raw username leaked: {err}");
        assert!(
            err.contains("<user-path>"),
            "missing redaction marker: {err}"
        );
        let root_err = validate_cli_args(&["/ROOT/secret".to_string()]).unwrap_err();
        assert!(!root_err.contains("/ROOT"), "raw /ROOT leaked: {root_err}");
        assert!(
            root_err.contains("<user-path>"),
            "missing redaction marker: {root_err}"
        );
        assert_eq!(
            scrub_cli_user_path("keep /rootfs/etc/os-release and /root-cert.pem; scrub /root."),
            "keep /rootfs/etc/os-release and /root-cert.pem; scrub <user-path>."
        );
    }

    #[test]
    fn config_dir_writable_check_refuses_readonly_and_symlink_dirs() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let base =
            std::env::temp_dir().join(format!("wcos-shell-main-ro-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let rw_dir = base.join("rw");
        let ro_dir = base.join("ro");
        let sym_dir = base.join("sym");
        std::fs::create_dir_all(&rw_dir).unwrap();
        std::fs::create_dir_all(&ro_dir).unwrap();
        symlink(&rw_dir, &sym_dir).unwrap();
        std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o555)).unwrap();

        assert!(check_shell_config_dir_writable(&rw_dir).is_ok());
        assert!(check_shell_config_dir_writable(&ro_dir).is_err());
        assert!(check_shell_config_dir_writable(&sym_dir).is_err());

        let _ = std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o755));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn baremetal_bounded_regular_reader_and_nested_0o555_config_dir_fail_closed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("wcos-main-bm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("wall.png");
        std::fs::write(&f, b"pngdata").unwrap();

        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o000)).unwrap();
        let err = read_bounded_regular_file(&f, 1024).unwrap_err();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(err.contains("unreadable"));
        assert_eq!(read_bounded_regular_file(&f, 1024).unwrap(), b"pngdata");
        assert!(read_bounded_regular_file(&f, 4).is_err());

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let nested_err = check_shell_config_dir_writable(&dir.join("nested")).unwrap_err();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(nested_err.contains("read-only"));
        assert!(check_shell_config_dir_writable(std::path::Path::new("/tmp/a\\..\\b")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
