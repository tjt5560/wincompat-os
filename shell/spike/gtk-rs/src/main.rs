// SPDX-License-Identifier: MPL-2.0
//! ADR-0003 follow-up: the GTK 4 + gtk4-layer-shell spike prototype rewritten in Rust
//! (gtk4-rs 0.10.3 + gtk4-layer-shell 0.7.1), equivalent to ../gtk/spike_gtk.c.
//! Same environment variables and log lines, so the harness results are comparable.
//! Original look: Inter font, flat colours, a plain drawn square as the Start mark.
//! No third-party icons or assets. No network access. No unsafe code in this crate.
#![forbid(unsafe_code)]

use std::cell::{Cell, RefCell};
use std::io::Write;
use std::rc::Rc;

use gtk4 as gtk;
use gtk::gdk;
use gtk::gio;
use gtk::glib::{self, ControlFlow};
use gtk::prelude::*;
use gtk4_layer_shell::{Edge, KeyboardMode, Layer, LayerShell};

const N_ITEMS: usize = 2000;
const WORDS: [&str; 16] = [
    "Aurora", "Basalt", "Cedar", "Delta", "Ember", "Fjord", "Garnet", "Harbor", "Indigo",
    "Juniper", "Kestrel", "Lumen", "Meadow", "Nimbus", "Orchard", "Pebble",
];

const CSS: &str = "window { background-color: rgba(31,42,58,0.95); color: #eef2f7; font-family: Inter; font-size: 14px; }\
button { background: transparent; color: #eef2f7; border: none; border-radius: 6px; padding: 4px 12px; box-shadow: none; }\
button:hover { background-color: rgba(95,179,161,0.25); }\
#start { background-color: #5fb3a1; color: #10202a; font-weight: 600; }\
#mark { background-color: #10202a; border-radius: 2px; min-width: 10px; min-height: 10px; }\
entry { background-color: rgba(238,242,247,0.08); color: #eef2f7; border: 1px solid #5fb3a1; border-radius: 6px; }\
listview { background: transparent; color: #eef2f7; }\
listview > row { padding: 4px 8px; border-radius: 6px; }\
listview > row:hover { background-color: rgba(95,179,161,0.18); }\
scrollbar slider { background-color: rgba(238,242,247,0.35); }";

/// CLOCK_MONOTONIC in nanoseconds, the clock the harness reads (via GLib, microseconds).
fn mono_ns() -> i64 {
    glib::monotonic_time() * 1000
}

fn say(line: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

fn env_set(name: &str) -> bool {
    std::env::var_os(name).is_some()
}

#[derive(Clone, Copy, PartialEq)]
enum BarEdge {
    Bottom,
    Top,
    Left,
    Right,
}

impl BarEdge {
    fn from_env() -> Self {
        match std::env::var("WCOS_SPIKE_EDGE").as_deref() {
            Ok("top") => BarEdge::Top,
            Ok("left") => BarEdge::Left,
            Ok("right") => BarEdge::Right,
            _ => BarEdge::Bottom,
        }
    }
    fn vertical(self) -> bool {
        matches!(self, BarEdge::Left | BarEdge::Right)
    }
    fn edge(self) -> Edge {
        match self {
            BarEdge::Bottom => Edge::Bottom,
            BarEdge::Top => Edge::Top,
            BarEdge::Left => Edge::Left,
            BarEdge::Right => Edge::Right,
        }
    }
    fn thickness(self) -> i32 {
        if self.vertical() { 160 } else { 48 }
    }
}

struct Spike {
    edge: BarEdge,
    rtl: bool,
    scroll_bench: bool,
    model: gtk::StringList,
    popup: RefCell<Option<gtk::ApplicationWindow>>,
    search: RefCell<Option<gtk::SearchEntry>>,
}

impl Spike {
    fn build_popup(&self, app: &gtk::Application) {
        let popup = gtk::ApplicationWindow::new(app);
        popup.set_decorated(false);
        popup.init_layer_shell();
        popup.set_layer(Layer::Top);
        // Next to the bar, at the end where Start is.
        let side = if self.edge.vertical() {
            Edge::Top
        } else if self.rtl {
            Edge::Right
        } else {
            Edge::Left
        };
        popup.set_anchor(self.edge.edge(), true);
        popup.set_anchor(side, true);
        popup.set_margin(self.edge.edge(), 6);
        popup.set_margin(side, 6);
        popup.set_keyboard_mode(KeyboardMode::OnDemand);
        popup.set_namespace(Some("wcos-spike-start"));
        popup.set_default_size(420, 560);

        let vbox = gtk::Box::new(gtk::Orientation::Vertical, 8);
        vbox.set_margin_start(10);
        vbox.set_margin_end(10);
        vbox.set_margin_top(10);
        vbox.set_margin_bottom(10);
        let search = gtk::SearchEntry::new();
        search.set_placeholder_text(Some(if self.rtl { "بحث" } else { "Search apps" }));
        search.update_property(&[gtk::accessible::Property::Label("Search apps")]);

        let query = Rc::new(RefCell::new(String::new()));
        let q_for_filter = query.clone();
        let filter = gtk::CustomFilter::new(move |obj| {
            let q = q_for_filter.borrow();
            if q.is_empty() {
                return true;
            }
            obj.downcast_ref::<gtk::StringObject>()
                .map(|s| s.string().to_lowercase().contains(q.as_str()))
                .unwrap_or(false)
        });
        {
            let filter = filter.clone();
            let query = query.clone();
            search.connect_search_changed(move |e| {
                SEARCH_T0.with(|c| c.set(mono_ns()));
                *query.borrow_mut() = e.text().to_lowercase();
                filter.changed(gtk::FilterChange::Different);
            });
        }
        vbox.append(&search);

        let filtered = gtk::FilterListModel::new(Some(self.model.clone()), Some(filter));
        let factory = gtk::SignalListItemFactory::new();
        let rtl = self.rtl;
        factory.connect_setup(move |_, li| {
            let label = gtk::Label::new(None);
            label.set_xalign(if rtl { 1.0 } else { 0.0 });
            if let Some(li) = li.downcast_ref::<gtk::ListItem>() {
                li.set_child(Some(&label));
            }
        });
        factory.connect_bind(|_, li| {
            let Some(li) = li.downcast_ref::<gtk::ListItem>() else { return };
            let (Some(child), Some(item)) = (li.child(), li.item()) else { return };
            if let (Some(label), Some(s)) =
                (child.downcast_ref::<gtk::Label>(), item.downcast_ref::<gtk::StringObject>())
            {
                label.set_text(&s.string());
            }
        });
        let sel = gtk::SingleSelection::new(Some(filtered));
        let list = gtk::ListView::new(Some(sel), Some(factory));
        list.update_property(&[gtk::accessible::Property::Label("Apps")]);
        let sw = gtk::ScrolledWindow::new();
        sw.set_child(Some(&list));
        sw.set_vexpand(true);
        vbox.append(&sw);
        popup.set_child(Some(&vbox));
        WidgetExt::realize(&popup);
        if let Some(fc) = popup.frame_clock() {
            fc.connect_after_paint(|_| {
                let t0 = SEARCH_T0.with(|c| c.replace(0));
                if t0 != 0 {
                    say(&format!("SPIKE_SEARCH_FRAME_MS {:.3}", (mono_ns() - t0) as f64 / 1e6));
                }
            });
        }
        if self.scroll_bench {
            let pos = Cell::new(0.0f64);
            let last = Cell::new(0i64);
            let frames = Cell::new(0i32);
            sw.add_tick_callback(move |w, fc| {
                let now = fc.frame_time();
                let prev = last.get();
                if prev != 0 {
                    say(&format!("SPIKE_FRAME_INTERVAL_MS {:.3}", (now - prev) as f64 / 1000.0));
                    frames.set(frames.get() + 1);
                }
                last.set(now);
                let adj = w.vadjustment();
                let mut p = pos.get() + 12.0;
                if p > adj.upper() - adj.page_size() {
                    p = 0.0;
                }
                pos.set(p);
                adj.set_value(p);
                if frames.get() >= 300 {
                    say("SPIKE_SCROLL_DONE");
                    return ControlFlow::Break;
                }
                ControlFlow::Continue
            });
        }
        *self.search.borrow_mut() = Some(search);
        *self.popup.borrow_mut() = Some(popup);
    }

    fn toggle_popup(self: &Rc<Self>, app: &gtk::Application) {
        if self.popup.borrow().is_none() {
            self.build_popup(app);
        }
        let popup = self.popup.borrow().clone();
        if let Some(popup) = popup {
            if popup.is_visible() {
                popup.set_visible(false);
            } else {
                popup.set_visible(true);
                if let Some(s) = self.search.borrow().as_ref() {
                    s.grab_focus();
                }
            }
        }
    }

    fn update_clock(label: &gtk::Label) {
        if let Ok(fixed) = std::env::var("WCOS_SPIKE_TIME") {
            if !fixed.is_empty() {
                label.set_text(&fixed);
                return;
            }
        }
        let text = glib::DateTime::now_local()
            .and_then(|d| d.format("%H:%M"))
            .map(|s| s.to_string())
            .unwrap_or_default();
        label.set_text(&text);
    }

    fn activate(self: &Rc<Self>, app: &gtk::Application) {
        let provider = gtk::CssProvider::new();
        provider.load_from_string(CSS);
        if let Some(display) = gdk::Display::default() {
            gtk::style_context_add_provider_for_display(
                &display,
                &provider,
                gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
            );
        }
        if self.rtl {
            gtk::Widget::set_default_direction(gtk::TextDirection::Rtl);
        }

        let win = gtk::ApplicationWindow::new(app);
        win.set_decorated(false);
        win.init_layer_shell();
        win.set_layer(Layer::Top);
        let vertical = self.edge.vertical();
        let thick = self.edge.thickness();
        win.set_anchor(self.edge.edge(), true);
        win.set_anchor(if vertical { Edge::Top } else { Edge::Left }, true);
        win.set_anchor(if vertical { Edge::Bottom } else { Edge::Right }, true);
        win.set_exclusive_zone(thick);
        win.set_keyboard_mode(KeyboardMode::OnDemand);
        win.set_namespace(Some("wcos-spike-taskbar"));
        if vertical {
            win.set_default_size(thick, -1);
        } else {
            win.set_default_size(-1, thick);
        }

        let row = gtk::CenterBox::new();
        let dir = if vertical { gtk::Orientation::Vertical } else { gtk::Orientation::Horizontal };
        row.set_orientation(dir);
        let left = gtk::Box::new(dir, 4);
        left.set_margin_start(6);
        if vertical {
            left.set_margin_end(6);
            left.set_margin_top(6);
        }
        let start = gtk::Button::new();
        start.set_widget_name("start");
        start.set_valign(gtk::Align::Center);
        let sb = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        let mark = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        mark.set_widget_name("mark");
        mark.set_valign(gtk::Align::Center);
        sb.append(&mark);
        sb.append(&gtk::Label::new(Some("Start")));
        start.set_child(Some(&sb));
        start.update_property(&[gtk::accessible::Property::Label("Start")]);
        {
            let me = self.clone();
            let app = app.clone();
            start.connect_clicked(move |_| me.toggle_popup(&app));
        }
        left.append(&start);
        for w in ["Files", "Notes", "Settings"] {
            let b = gtk::Button::with_label(w);
            b.set_valign(gtk::Align::Center);
            left.append(&b);
        }
        row.set_start_widget(Some(&left));
        let clock = gtk::Label::new(None);
        clock.update_property(&[gtk::accessible::Property::Label("Clock")]);
        if vertical {
            clock.set_margin_bottom(14);
        } else {
            clock.set_margin_end(14);
        }
        row.set_end_widget(Some(&clock));
        Self::update_clock(&clock);
        if !env_set("WCOS_SPIKE_TIME") {
            let clock = clock.clone();
            glib::timeout_add_seconds_local(30, move || {
                Self::update_clock(&clock);
                ControlFlow::Continue
            });
        }
        win.set_child(Some(&row));
        WidgetExt::realize(&win);
        if let Some(fc) = win.frame_clock() {
            let done = Cell::new(false);
            fc.connect_after_paint(move |fc| {
                if done.replace(true) {
                    return;
                }
                say(&format!("SPIKE_READY {}", mono_ns()));
                let _ = fc;
            });
        }
        win.present();

        if env_set("WCOS_SPIKE_OPEN") {
            self.toggle_popup(app);
        }
    }
}

thread_local! {
    static SEARCH_T0: Cell<i64> = const { Cell::new(0) };
}

fn main() -> glib::ExitCode {
    let rtl = env_set("WCOS_SPIKE_RTL");
    let scroll_bench = env_set("WCOS_SPIKE_SCROLL");
    let app = gtk::Application::builder()
        .application_id("org.wcos.spike.gtkrs")
        .flags(gio::ApplicationFlags::NON_UNIQUE)
        .build();
    // GTK objects can only be made once the application has initialised GTK.
    app.connect_activate(move |app| {
        let items: Vec<String> = (0..N_ITEMS)
            .map(|i| format!("App {i:04} {}", WORDS[i % 16]))
            .collect();
        let refs: Vec<&str> = items.iter().map(String::as_str).collect();
        let model = gtk::StringList::new(&refs);
        let spike = Rc::new(Spike {
            edge: BarEdge::from_env(),
            rtl,
            scroll_bench,
            model,
            popup: RefCell::new(None),
            search: RefCell::new(None),
        });
        spike.activate(app);
    });
    // Do not pass our own arguments on; GTK would treat unknown ones as files.
    app.run_with_args::<&str>(&[])
}
