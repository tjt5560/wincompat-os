// SPDX-License-Identifier: MPL-2.0
//! GTK4 layer-shell calendar flyout and plain-text notification/status tray.
//!
//! Opens from the taskbar clock button (or `--toggle-tray`), anchors next to the clock across
//! all four taskbar edges, stays legible at 100%/150%/200% scaling, is keyboard-reachable,
//! closes on Escape, and renders plain text only (`use_markup = false`, zero network).

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use gtk4 as gtk;
use gtk4::gdk;
use gtk4::glib;
use gtk4::prelude::*;
use gtk4_layer_shell::{Edge as LsEdge, KeyboardMode, Layer, LayerShell};

use crate::geometry::{self, Edge, Rect};
use crate::start::small_label;
use crate::tray::{shift_month, CalendarDate, MonthGrid, TrayHistory, TrayStatus, WEEKDAY_HEADERS};

/// Maximum characters rendered in any plain-text tray flyout label.
pub const MAX_FLYOUT_TEXT_CHARS: usize = 240;
/// Hard ceiling on raw input bytes scanned per tray flyout label.
pub const MAX_FLYOUT_INPUT_BYTES: usize = 4096;

pub(crate) fn sanitize_flyout_text(s: &str) -> String {
    let bounded = if s.len() <= MAX_FLYOUT_INPUT_BYTES {
        s
    } else {
        let mut end = MAX_FLYOUT_INPUT_BYTES;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        &s[..end]
    };
    let scrubbed = crate::text::scrub_user_path(bounded);
    if scrubbed.contains('\0') {
        let stripped: String = scrubbed.chars().filter(|&c| c != '\0').collect();
        return crate::text::clean(&stripped, MAX_FLYOUT_TEXT_CHARS);
    }
    crate::text::clean(&scrubbed, MAX_FLYOUT_TEXT_CHARS)
}

fn plain_label(class: &str, s: &str) -> gtk::Label {
    let l = small_label(class);
    l.set_use_markup(false);
    l.set_ellipsize(gtk::pango::EllipsizeMode::None);
    l.set_wrap(true);
    l.set_wrap_mode(gtk::pango::WrapMode::WordChar);
    let cleaned = sanitize_flyout_text(s);
    l.set_text(&cleaned);
    l
}

pub fn local_today() -> CalendarDate {
    glib::DateTime::now_local()
        .ok()
        .and_then(|dt| {
            let month = u8::try_from(dt.month()).ok()?;
            let day = u8::try_from(dt.day_of_month()).ok()?;
            CalendarDate::new(dt.year(), month, day)
        })
        .unwrap_or(CalendarDate {
            year: 2026,
            month: 1,
            day: 1,
        })
}

pub struct TrayCallbacks {
    pub on_open_security: Box<dyn Fn()>,
    pub on_open_personalization: Box<dyn Fn()>,
    pub on_closed: Box<dyn Fn()>,
}

pub struct TrayFlyout {
    win: gtk::ApplicationWindow,
    edge: Cell<Edge>,
    rtl: bool,
    view_year: Cell<i32>,
    view_month: Cell<u8>,
    time_label: gtk::Label,
    date_label: gtk::Label,
    month_label: gtk::Label,
    cal_grid: gtk::Grid,
    status_box: gtk::Box,
    notif_box: gtk::Box,
    clear_btn: gtk::Button,
    close_btn: gtk::Button,
    history: Rc<RefCell<TrayHistory>>,
    last_status: RefCell<TrayStatus>,
    on_closed: Box<dyn Fn()>,
}

impl TrayFlyout {
    pub fn new(
        app: &gtk::Application,
        edge: Edge,
        rtl: bool,
        history: Rc<RefCell<TrayHistory>>,
        initial_status: TrayStatus,
        callbacks: TrayCallbacks,
    ) -> Rc<Self> {
        let today = local_today();
        let win = gtk::ApplicationWindow::new(app);
        win.add_css_class("wcos-tray");
        win.set_decorated(false);
        win.set_title(Some("Calendar and notifications"));
        win.set_hide_on_close(true);
        win.init_layer_shell();
        win.set_namespace(Some("wcos-tray"));
        win.set_layer(Layer::Top);
        win.set_keyboard_mode(KeyboardMode::Exclusive);

        let root = gtk::Box::new(gtk::Orientation::Vertical, 10);
        root.set_margin_start(14);
        root.set_margin_end(14);
        root.set_margin_top(12);
        root.set_margin_bottom(12);

        // Header: current time + date + Close button.
        let header = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let clock_col = gtk::Box::new(gtk::Orientation::Vertical, 2);
        clock_col.set_hexpand(true);
        let time_label = plain_label("wcos-tray-time", &initial_status.time_text);
        let date_label = plain_label("wcos-app-note", &initial_status.date_text);
        clock_col.append(&time_label);
        clock_col.append(&date_label);
        let close_btn = gtk::Button::with_label("Close");
        close_btn.add_css_class("wcos-tray-btn");
        close_btn.set_valign(gtk::Align::Start);
        close_btn.update_property(&[gtk::accessible::Property::Label(
            "Close calendar and notifications",
        )]);
        header.append(&clock_col);
        header.append(&close_btn);
        root.append(&header);

        // Calendar navigation row.
        let nav = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        let prev_btn = gtk::Button::with_label("<");
        prev_btn.add_css_class("wcos-tray-btn");
        prev_btn.update_property(&[gtk::accessible::Property::Label("Previous month")]);
        let month_label = plain_label("wcos-title", "");
        month_label.set_hexpand(true);
        month_label.set_halign(gtk::Align::Center);
        let next_btn = gtk::Button::with_label(">");
        next_btn.add_css_class("wcos-tray-btn");
        next_btn.update_property(&[gtk::accessible::Property::Label("Next month")]);
        let today_btn = gtk::Button::with_label("Today");
        today_btn.add_css_class("wcos-tray-btn");
        nav.append(&prev_btn);
        nav.append(&month_label);
        nav.append(&next_btn);
        nav.append(&today_btn);
        root.append(&nav);

        // 7-column calendar grid.
        let cal_grid = gtk::Grid::new();
        cal_grid.add_css_class("wcos-cal-grid");
        cal_grid.set_column_homogeneous(true);
        cal_grid.set_row_spacing(3);
        cal_grid.set_column_spacing(3);
        root.append(&cal_grid);

        // Plain-text Status section.
        root.append(&plain_label("wcos-app-name", "Status"));
        let status_box = gtk::Box::new(gtk::Orientation::Vertical, 4);
        root.append(&status_box);

        let actions_row = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        let sec_btn = gtk::Button::with_label("Security Status");
        sec_btn.add_css_class("wcos-tray-btn");
        sec_btn.set_hexpand(true);
        let pers_btn = gtk::Button::with_label("Personalization");
        pers_btn.add_css_class("wcos-tray-btn");
        pers_btn.set_hexpand(true);
        actions_row.append(&sec_btn);
        actions_row.append(&pers_btn);
        root.append(&actions_row);

        // Plain-text Notifications section.
        let notif_head_row = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        let notif_head = plain_label("wcos-app-name", "Notifications");
        notif_head.set_hexpand(true);
        let clear_btn = gtk::Button::with_label("Clear all");
        clear_btn.add_css_class("wcos-tray-btn");
        notif_head_row.append(&notif_head);
        notif_head_row.append(&clear_btn);
        root.append(&notif_head_row);

        let notif_box = gtk::Box::new(gtk::Orientation::Vertical, 6);
        root.append(&notif_box);

        let scroll = gtk::ScrolledWindow::new();
        scroll.set_hscrollbar_policy(gtk::PolicyType::Never);
        scroll.set_vscrollbar_policy(gtk::PolicyType::Automatic);
        scroll.set_vexpand(true);
        scroll.set_child(Some(&root));
        win.set_child(Some(&scroll));

        let flyout = Rc::new(Self {
            win: win.clone(),
            edge: Cell::new(edge),
            rtl,
            view_year: Cell::new(today.year),
            view_month: Cell::new(today.month),
            time_label,
            date_label,
            month_label,
            cal_grid,
            status_box,
            notif_box,
            clear_btn: clear_btn.clone(),
            close_btn: close_btn.clone(),
            history,
            last_status: RefCell::new(initial_status),
            on_closed: callbacks.on_closed,
        });

        {
            let f = Rc::downgrade(&flyout);
            close_btn.connect_clicked(move |_| {
                if let Some(f) = f.upgrade() {
                    f.hide();
                }
            });
        }
        {
            let f = Rc::downgrade(&flyout);
            prev_btn.connect_clicked(move |_| {
                if let Some(f) = f.upgrade() {
                    let (y, m) = shift_month(f.view_year.get(), f.view_month.get(), -1);
                    f.view_year.set(y);
                    f.view_month.set(m);
                    f.render_calendar();
                }
            });
        }
        {
            let f = Rc::downgrade(&flyout);
            next_btn.connect_clicked(move |_| {
                if let Some(f) = f.upgrade() {
                    let (y, m) = shift_month(f.view_year.get(), f.view_month.get(), 1);
                    f.view_year.set(y);
                    f.view_month.set(m);
                    f.render_calendar();
                }
            });
        }
        {
            let f = Rc::downgrade(&flyout);
            today_btn.connect_clicked(move |_| {
                if let Some(f) = f.upgrade() {
                    let t = local_today();
                    f.view_year.set(t.year);
                    f.view_month.set(t.month);
                    f.render_calendar();
                }
            });
        }
        {
            let f = Rc::downgrade(&flyout);
            clear_btn.connect_clicked(move |_| {
                if let Some(f) = f.upgrade() {
                    f.history.borrow_mut().clear();
                    f.render_notifications();
                }
            });
        }
        {
            let f = Rc::downgrade(&flyout);
            let cb = callbacks.on_open_security;
            sec_btn.connect_clicked(move |_| {
                if let Some(f) = f.upgrade() {
                    f.hide();
                }
                cb();
            });
        }
        {
            let f = Rc::downgrade(&flyout);
            let cb = callbacks.on_open_personalization;
            pers_btn.connect_clicked(move |_| {
                if let Some(f) = f.upgrade() {
                    f.hide();
                }
                cb();
            });
        }

        let keys = gtk::EventControllerKey::new();
        {
            let f = Rc::downgrade(&flyout);
            keys.connect_key_pressed(move |_, key, _, _| {
                if key == gdk::Key::Escape {
                    if let Some(f) = f.upgrade() {
                        f.hide();
                    }
                    glib::Propagation::Stop
                } else {
                    glib::Propagation::Proceed
                }
            });
        }
        win.add_controller(keys);

        flyout.render_calendar();
        flyout.render_status();
        flyout.render_notifications();
        flyout
    }

    pub fn window(&self) -> &gtk::ApplicationWindow {
        &self.win
    }

    pub fn is_open(&self) -> bool {
        self.win.is_visible()
    }

    pub fn set_edge(&self, edge: Edge) {
        self.edge.set(edge);
        if self.win.is_visible() {
            self.apply_placement();
        }
    }

    pub fn update_status(&self, status: TrayStatus) {
        self.time_label.set_text(&status.time_text);
        self.date_label.set_text(&status.date_text);
        *self.last_status.borrow_mut() = status;
        self.render_status();
    }

    pub fn refresh_notifications(self: &Rc<Self>) {
        self.render_notifications();
    }

    pub fn show(self: &Rc<Self>) {
        let today = local_today();
        self.view_year.set(today.year);
        self.view_month.set(today.month);
        self.apply_placement();
        self.render_calendar();
        self.render_status();
        self.render_notifications();
        self.win.present();
        self.close_btn.grab_focus();
    }

    pub fn hide(&self) {
        if self.win.is_visible() {
            self.win.set_visible(false);
            (self.on_closed)();
        }
    }

    pub fn apply_placement(&self) {
        let edge = self.edge.get();
        let (mw, mh) = self.monitor_logical_size().unwrap_or((1280, 720));
        let place = geometry::tray_placement(edge, mw, mh);
        self.win.set_default_size(place.width, place.height);
        self.win.set_size_request(place.width, place.height);
        for all in [LsEdge::Bottom, LsEdge::Top, LsEdge::Left, LsEdge::Right] {
            self.win.set_anchor(all, false);
            self.win.set_margin(all, 0);
        }
        let side = crate::ls_edge(edge.notice_side(self.rtl));
        self.win.set_anchor(crate::ls_edge(edge), true);
        self.win.set_anchor(side, true);
        self.win.set_margin(crate::ls_edge(edge), place.gap);
        self.win.set_margin(side, place.side_margin);
    }

    fn monitor_logical_size(&self) -> Option<(i32, i32)> {
        let display = WidgetExt::display(&self.win);
        let mon = self
            .win
            .surface()
            .and_then(|s| display.monitor_at_surface(&s))
            .or_else(|| display.monitors().item(0).and_downcast::<gdk::Monitor>())?;
        let g = mon.geometry();
        Some(safe_monitor_size(g.width(), g.height()))
    }

    pub fn rect(&self, bar: Rect) -> Option<Rect> {
        let surface = self.win.surface()?;
        let display = WidgetExt::display(&self.win);
        let mon = display
            .monitor_at_surface(&surface)
            .or_else(|| display.monitors().item(0).and_downcast::<gdk::Monitor>())?;
        let g = mon.geometry();
        let (mw, mh) = safe_monitor_size(g.width(), g.height());
        let mut place = geometry::tray_placement(self.edge.get(), mw, mh);
        if self.win.width() > 0 && self.win.height() > 0 {
            place.width = self.win.width();
            place.height = self.win.height();
        }
        Some(geometry::tray_rect(
            self.edge.get(),
            self.rtl,
            bar,
            g.x(),
            g.y(),
            g.width(),
            g.height(),
            place,
            surface.scale(),
        ))
    }

    fn render_calendar(&self) {
        while let Some(child) = self.cal_grid.first_child() {
            self.cal_grid.remove(&child);
        }
        let today = local_today();
        let grid = MonthGrid::build(self.view_year.get(), self.view_month.get(), Some(today));
        self.month_label.set_text(&grid.heading);

        for (col, day_name) in WEEKDAY_HEADERS.iter().enumerate() {
            let l = gtk::Label::new(Some(day_name));
            l.set_use_markup(false);
            l.add_css_class("wcos-cal-head");
            l.set_halign(gtk::Align::Center);
            if let Ok(col_i32) = i32::try_from(col) {
                self.cal_grid.attach(&l, col_i32, 0, 1, 1);
            }
        }
        for (idx, cell) in grid.cells.iter().enumerate() {
            let Ok(row) = i32::try_from(idx / 7).map(|r| r + 1) else {
                continue;
            };
            let Ok(col) = i32::try_from(idx % 7) else {
                continue;
            };
            let text = cell.map(|d| d.to_string()).unwrap_or_default();
            let l = gtk::Label::new(Some(&text));
            l.set_use_markup(false);
            l.add_css_class("wcos-cal-day");
            l.set_halign(gtk::Align::Center);
            if *cell == grid.today_day && cell.is_some() {
                l.add_css_class("wcos-cal-today");
            }
            self.cal_grid.attach(&l, col, row, 1, 1);
        }
    }

    fn render_status(&self) {
        while let Some(child) = self.status_box.first_child() {
            self.status_box.remove(&child);
        }
        let st = self.last_status.borrow();
        let card = gtk::Box::new(gtk::Orientation::Vertical, 3);
        card.add_css_class("wcos-tray-card");
        card.append(&plain_label("wcos-app-note", &st.security_line));
        if let Some(detail) = &st.security_detail {
            card.append(&plain_label("wcos-app-note", detail));
        }
        card.append(&plain_label("wcos-app-note", &st.theme_line));
        if let Some(priv_line) = &st.privacy_line {
            card.append(&plain_label("wcos-app-note", priv_line));
        }
        if let Some(priv_detail) = &st.privacy_detail {
            card.append(&plain_label("wcos-app-note", priv_detail));
        }
        self.status_box.append(&card);
    }

    fn render_notifications(self: &Rc<Self>) {
        while let Some(child) = self.notif_box.first_child() {
            self.notif_box.remove(&child);
        }
        let items = self.history.borrow().items();
        self.clear_btn.set_sensitive(!items.is_empty());
        if items.is_empty() {
            self.notif_box
                .append(&plain_label("wcos-app-note", "No notifications"));
            return;
        }
        for item in items {
            let card = gtk::Box::new(gtk::Orientation::Vertical, 4);
            card.add_css_class("wcos-tray-card");
            let top = gtk::Box::new(gtk::Orientation::Horizontal, 6);
            let title = plain_label("wcos-app-name", &item.title);
            title.set_hexpand(true);
            top.append(&title);
            if !item.time_text.is_empty() {
                let ts = plain_label("wcos-app-note", &item.time_text);
                ts.set_halign(gtk::Align::End);
                top.append(&ts);
            }
            card.append(&top);
            if !item.detail.is_empty() {
                card.append(&plain_label("wcos-app-note", &item.detail));
            }
            let dismiss = gtk::Button::with_label("Dismiss");
            dismiss.add_css_class("wcos-tray-btn");
            dismiss.set_halign(gtk::Align::End);
            let weak = Rc::downgrade(self);
            let id = item.id;
            dismiss.connect_clicked(move |_| {
                if let Some(f) = weak.upgrade() {
                    f.history.borrow_mut().dismiss(id);
                    f.render_notifications();
                }
            });
            card.append(&dismiss);
            self.notif_box.append(&card);
        }
    }
}

/// Guard against zero or negative DRM/monitor geometry on bare-metal boots before EDID settles.
pub(crate) fn safe_monitor_size(w: i32, h: i32) -> (i32, i32) {
    if w <= 0 || h <= 0 {
        (1280, 720)
    } else {
        (w, h)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_flyout_text_strips_nul_control_and_bounds_length() {
        assert_eq!(sanitize_flyout_text("Hello\0\nWorld"), "Hello World");
        let huge = "x".repeat(MAX_FLYOUT_TEXT_CHARS + 50);
        assert!(sanitize_flyout_text(&huge).chars().count() <= MAX_FLYOUT_TEXT_CHARS);
        let huge_nul = format!("{}{}", "\0".repeat(MAX_FLYOUT_INPUT_BYTES + 32), "tail");
        assert_eq!(sanitize_flyout_text(&huge_nul), "");
    }

    #[test]
    fn sanitize_flyout_text_preserves_plain_text() {
        assert_eq!(sanitize_flyout_text("Aurora — Dark"), "Aurora — Dark");
    }

    #[test]
    fn tray_flyout_safe_monitor_size_and_narrow_hidpi_clamping() {
        assert_eq!(safe_monitor_size(0, 0), (1280, 720));
        assert_eq!(safe_monitor_size(-10, 720), (1280, 720));
        assert_eq!(safe_monitor_size(640, 480), (640, 480));
        let narrow = geometry::tray_placement(Edge::Bottom, 360, 320);
        assert!(narrow.width > 0 && narrow.width <= 360);
        assert!(narrow.height > 0 && narrow.height <= 320);
    }

    #[test]
    fn sanitize_flyout_text_scrubs_posix_and_windows_user_paths() {
        let posix = sanitize_flyout_text("Saved /home/alice/report.txt\0\x1b[31m");
        assert!(!posix.contains("alice"));
        assert!(posix.contains("/<user-dir>/report.txt"));
        assert!(!posix.contains('\0'));
        let win = sanitize_flyout_text("Opened C:\\Users\\bob\\Downloads\\a.exe");
        assert!(!win.contains("bob"));
        assert!(win.contains("/<user-dir>"));
    }
}
