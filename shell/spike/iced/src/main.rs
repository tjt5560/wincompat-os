// SPDX-License-Identifier: MPL-2.0
//! ADR-0003 toolkit spike: iced + iced_layershell prototype (see ../RUBRIC.md section 1).
//! Original look: Inter font, flat colours below, a plain square as the Start mark.
//! No network access.

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use iced::widget::{button, column, container, row, scrollable, text, text_input, Space};
use iced::{event, Alignment, Color, Element, Event, Font, Length, Subscription, Task};
use iced_layershell::build_pattern::{daemon, MainSettings};
use iced_layershell::reexport::{Anchor, KeyboardInteractivity, Layer, NewLayerShellSettings};
use iced_layershell::settings::{LayerShellSettings, StartMode};
use iced_layershell::to_layer_message;


/// Frame timing is recorded while a window is drawn, not from redraw-request events:
/// iced_layershell redraws every window whenever the application handles a message, so a
/// subscription that turns each redraw request into a message keeps redrawing forever.
mod timing {
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::SeqCst};
    use std::sync::Mutex;

    pub static READY: AtomicBool = AtomicBool::new(false);
    pub static SEARCH_T0: AtomicU64 = AtomicU64::new(0);
    pub static SCROLL_BENCH: AtomicBool = AtomicBool::new(false);
    pub static BENCH_FRAMES: AtomicU32 = AtomicU32::new(0);
    pub static LAST_POPUP_DRAW: AtomicU64 = AtomicU64::new(0);
    pub static POPUP_DRAWS: AtomicU32 = AtomicU32::new(0);
    static LOCK: Mutex<()> = Mutex::new(());

    // iced_layershell 0.13.7 calls ui.draw() twice per refresh of a window: first only to read
    // the mouse interaction (multi_window.rs, "let new_mouse_interaction = ui.draw("), then
    // again to draw the frame that is presented. Count only the second draw of each pair, which
    // is the one followed by the surface attach/commit. Verified against WAYLAND_DEBUG logs.
    pub static BAR_PASS: AtomicBool = AtomicBool::new(false);
    pub static POPUP_PASS: AtomicBool = AtomicBool::new(false);

    pub fn on_draw(popup: bool, now: u128) {
        let _g = LOCK.lock().unwrap();
        if !popup {
            let second = BAR_PASS.fetch_xor(true, SeqCst);
            if second && !READY.swap(true, SeqCst) {
                println!("SPIKE_READY {}", now);
                use std::io::Write;
                let _ = std::io::stdout().flush();
            }
            return;
        }
        let second = POPUP_PASS.fetch_xor(true, SeqCst);
        if !second {
            return;
        }
        POPUP_DRAWS.fetch_add(1, SeqCst);
        let t0 = SEARCH_T0.swap(0, SeqCst);
        if t0 != 0 && now >= t0 as u128 {
            println!("SPIKE_SEARCH_FRAME_MS {:.3}", (now - t0 as u128) as f64 / 1e6);
        }
        if SCROLL_BENCH.load(SeqCst) {
            let last = LAST_POPUP_DRAW.swap(now as u64, SeqCst) as u128;
            let n = BENCH_FRAMES.load(SeqCst);
            if last != 0 && n < 300 {
                println!("SPIKE_FRAME_INTERVAL_MS {:.3}", (now - last) as f64 / 1e6);
                BENCH_FRAMES.store(n + 1, SeqCst);
                if n + 1 >= 300 {
                    println!("SPIKE_SCROLL_DONE");
                }
            }
        }
        use std::io::Write;
        let _ = std::io::stdout().flush();
    }
}

/// Transparent wrapper that notes each draw of the window content it wraps.
struct DrawProbe<'a> {
    content: std::cell::RefCell<Element<'a, Message>>,
    popup: bool,
}

impl<'a> iced::advanced::Widget<Message, iced::Theme, iced::Renderer> for DrawProbe<'a> {
    fn size(&self) -> iced::Size<Length> {
        self.content.borrow().as_widget().size()
    }
    fn size_hint(&self) -> iced::Size<Length> {
        self.content.borrow().as_widget().size_hint()
    }
    fn layout(
        &self,
        tree: &mut iced::advanced::widget::Tree,
        renderer: &iced::Renderer,
        limits: &iced::advanced::layout::Limits,
    ) -> iced::advanced::layout::Node {
        self.content.borrow().as_widget().layout(tree, renderer, limits)
    }
    fn draw(
        &self,
        tree: &iced::advanced::widget::Tree,
        renderer: &mut iced::Renderer,
        theme: &iced::Theme,
        style: &iced::advanced::renderer::Style,
        layout: iced::advanced::Layout<'_>,
        cursor: iced::advanced::mouse::Cursor,
        viewport: &iced::Rectangle,
    ) {
        timing::on_draw(self.popup, mono_ns());
        self.content.borrow().as_widget().draw(tree, renderer, theme, style, layout, cursor, viewport);
    }
    fn tag(&self) -> iced::advanced::widget::tree::Tag {
        self.content.borrow().as_widget().tag()
    }
    fn state(&self) -> iced::advanced::widget::tree::State {
        self.content.borrow().as_widget().state()
    }
    fn children(&self) -> Vec<iced::advanced::widget::Tree> {
        self.content.borrow().as_widget().children()
    }
    fn diff(&self, tree: &mut iced::advanced::widget::Tree) {
        self.content.borrow_mut().as_widget_mut().diff(tree)
    }
    fn operate(
        &self,
        tree: &mut iced::advanced::widget::Tree,
        layout: iced::advanced::Layout<'_>,
        renderer: &iced::Renderer,
        operation: &mut dyn iced::advanced::widget::Operation,
    ) {
        self.content.borrow().as_widget().operate(tree, layout, renderer, operation)
    }
    fn on_event(
        &mut self,
        tree: &mut iced::advanced::widget::Tree,
        event: Event,
        layout: iced::advanced::Layout<'_>,
        cursor: iced::advanced::mouse::Cursor,
        renderer: &iced::Renderer,
        clipboard: &mut dyn iced::advanced::Clipboard,
        shell: &mut iced::advanced::Shell<'_, Message>,
        viewport: &iced::Rectangle,
    ) -> iced::event::Status {
        self.content.borrow_mut().as_widget_mut().on_event(tree, event, layout, cursor, renderer, clipboard, shell, viewport)
    }
    fn mouse_interaction(
        &self,
        tree: &iced::advanced::widget::Tree,
        layout: iced::advanced::Layout<'_>,
        cursor: iced::advanced::mouse::Cursor,
        viewport: &iced::Rectangle,
        renderer: &iced::Renderer,
    ) -> iced::advanced::mouse::Interaction {
        self.content.borrow().as_widget().mouse_interaction(tree, layout, cursor, viewport, renderer)
    }
    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut iced::advanced::widget::Tree,
        layout: iced::advanced::Layout<'_>,
        renderer: &iced::Renderer,
        translation: iced::Vector,
    ) -> Option<iced::advanced::overlay::Element<'b, Message, iced::Theme, iced::Renderer>> {
        self.content.get_mut().as_widget_mut().overlay(tree, layout, renderer, translation)
    }
}

impl<'a> From<DrawProbe<'a>> for Element<'a, Message> {
    fn from(p: DrawProbe<'a>) -> Self {
        Element::new(p)
    }
}

const WORDS: [&str; 16] = [
    "Aurora", "Basalt", "Cedar", "Delta", "Ember", "Fjord", "Garnet", "Harbor", "Indigo",
    "Juniper", "Kestrel", "Lumen", "Meadow", "Nimbus", "Orchard", "Pebble",
];
const N_ITEMS: usize = 2000;
const INTER: Font = Font::with_name("Inter");

fn rgb(r: u8, g: u8, b: u8) -> Color {
    Color::from_rgb8(r, g, b)
}
fn bg() -> Color {
    Color { a: 0.95, ..rgb(31, 42, 58) }
}
fn fg() -> Color {
    rgb(238, 242, 247)
}
fn accent() -> Color {
    rgb(95, 179, 161)
}

fn mono_ns() -> u128 {
    // CLOCK_MONOTONIC via std is not exposed; use libc through rustix? Use /proc? Simplest:
    // std::time::Instant is monotonic but has no epoch shared with the harness, so read
    // CLOCK_MONOTONIC directly.
    let mut ts = libc_timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { clock_gettime(1, &mut ts) };
    ts.tv_sec as u128 * 1_000_000_000 + ts.tv_nsec as u128
}
#[repr(C)]
struct libc_timespec {
    tv_sec: i64,
    tv_nsec: i64,
}
extern "C" {
    fn clock_gettime(clk: i32, tp: *mut libc_timespec) -> i32;
}

fn env_set(k: &str) -> bool {
    std::env::var_os(k).is_some()
}

/// WCOS_SPIKE_EDGE: which screen edge the taskbar sits on (gate G6).
fn edge() -> Anchor {
    match std::env::var("WCOS_SPIKE_EDGE").as_deref() {
        Ok("top") => Anchor::Top,
        Ok("left") => Anchor::Left,
        Ok("right") => Anchor::Right,
        _ => Anchor::Bottom,
    }
}
fn vertical() -> bool {
    edge() == Anchor::Left || edge() == Anchor::Right
}

fn items() -> Vec<String> {
    (0..N_ITEMS)
        .map(|i| format!("App {:04} {}", i, WORDS[i % 16]))
        .collect()
}

fn clock_text() -> String {
    if let Ok(t) = std::env::var("WCOS_SPIKE_TIME") {
        if !t.is_empty() {
            return t;
        }
    }
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) as libc_time_t;
    // SAFETY: all-zero is a valid libc_tm (tm_zone is a null pointer).
    let mut tm: libc_tm = unsafe { std::mem::zeroed() };
    unsafe { localtime_r(&secs, &mut tm) };
    format!("{:02}:{:02}", tm.tm_hour, tm.tm_min)
}
#[allow(non_camel_case_types)]
type libc_time_t = i64;
#[repr(C)]
struct libc_tm {
    tm_sec: i32,
    tm_min: i32,
    tm_hour: i32,
    tm_mday: i32,
    tm_mon: i32,
    tm_year: i32,
    tm_wday: i32,
    tm_yday: i32,
    tm_isdst: i32,
    tm_gmtoff: i64,
    tm_zone: *const i8,
}
extern "C" {
    fn localtime_r(t: *const libc_time_t, tm: *mut libc_tm) -> *mut libc_tm;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Bar,
    Popup,
}

struct Spike {
    items: Vec<String>,
    query: String,
    shown: Vec<usize>,
    rtl: bool,
    scroll_bench: bool,
    windows: Vec<(iced::window::Id, Kind)>,
    popup_open: bool,
    clock: String,
    ready: bool,
    started: Instant,
    search_t0: Option<u128>,
    last_frame: Option<u128>,
    bench_frames: u32,
    scroll_y: f32,
    pending_scroll: bool,
    last_clock_check: u128,
    popup_focused: bool,
}

#[to_layer_message(multi)]
#[derive(Debug, Clone)]
enum Message {
    ToggleStart,
    SearchChanged(String),
    WindowButton(&'static str),
    Opened(iced::window::Id),
    Tick,
    ScrollTick,
    Event(Event),
}

impl Spike {
    fn new() -> (Self, Task<Message>) {
        let all = items();
        let shown = (0..all.len()).collect();
        let s = Spike {
            items: all,
            query: String::new(),
            shown,
            rtl: env_set("WCOS_SPIKE_RTL"),
            scroll_bench: env_set("WCOS_SPIKE_SCROLL"),
            windows: Vec::new(),
            popup_open: false,
            clock: clock_text(),
            ready: false,
            started: Instant::now(),
            search_t0: None,
            last_frame: None,
            bench_frames: 0,
            scroll_y: 0.0,
            pending_scroll: false,
            last_clock_check: 0,
            popup_focused: false,
        };
        let _ = s.started;
        timing::SCROLL_BENCH.store(s.scroll_bench, std::sync::atomic::Ordering::SeqCst);
        (s, Task::none())
    }

    fn kind(&self, id: iced::window::Id) -> Option<Kind> {
        self.windows.iter().find(|(w, _)| *w == id).map(|(_, k)| *k)
    }

    fn popup_id(&self) -> Option<iced::window::Id> {
        self.windows.iter().find(|(_, k)| *k == Kind::Popup).map(|(w, _)| *w)
    }

    fn namespace(&self) -> String {
        "wcos-spike-iced".to_string()
    }

    fn remove_id(&mut self, id: iced::window::Id) {
        self.windows.retain(|(w, _)| *w != id);
    }

    fn advance_scroll(&mut self) -> Task<Message> {
        self.scroll_y += 12.0;
        let max = (self.shown.len() as f32) * 27.0 - 500.0;
        if self.scroll_y > max {
            self.scroll_y = 0.0;
        }
        scrollable::scroll_to(
            scrollable::Id::new("apps"),
            scrollable::AbsoluteOffset { x: 0.0, y: self.scroll_y },
        )
    }

    fn subscription(&self) -> Subscription<Message> {
        // event::listen_with gives each event together with the id of its window, and leaves
        // out redraw requests (see mod timing). iced::time needs the tokio feature.
        let mut subs = vec![
            event::listen_with(|ev, _status, id| match ev {
                Event::Window(iced::window::Event::Opened { .. }) => Some(Message::Opened(id)),
                other => Some(Message::Event(other)),
            }),
            iced::time::every(std::time::Duration::from_secs(30)).map(|_| Message::Tick),
        ];
        if self.scroll_bench {
            subs.push(iced::time::every(std::time::Duration::from_millis(16)).map(|_| Message::ScrollTick));
        }
        Subscription::batch(subs)
    }

    fn open_popup(&mut self) -> Task<Message> {
        let id = iced::window::Id::unique();
        self.windows.push((id, Kind::Popup));
        self.popup_open = true;
        let side = if vertical() {
            Anchor::Top
        } else if self.rtl { Anchor::Right } else { Anchor::Left };
        Task::done(Message::NewLayerShell {
            settings: NewLayerShellSettings {
                size: Some((420, 560)),
                exclusive_zone: None,
                anchor: edge() | side,
                layer: Layer::Top,
                // Margins only apply on anchored edges.
                margin: Some((6, 6, 6, 6)),
                keyboard_interactivity: KeyboardInteractivity::OnDemand,
                use_last_output: false,
                events_transparent: false,
            },
            id,
        })
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::ToggleStart => {
                if let Some(id) = self.popup_id() {
                    self.popup_open = false;
                    self.popup_focused = false;
                    self.windows.retain(|(w, _)| *w != id);
                    iced::window::close(id)
                } else {
                    self.open_popup()
                }
            }
            Message::SearchChanged(q) => {
                timing::SEARCH_T0.store(mono_ns() as u64, std::sync::atomic::Ordering::SeqCst);
                self.query = q.to_lowercase();
                let query = self.query.clone();
                self.shown = (0..self.items.len())
                    .filter(|&i| query.is_empty() || self.items[i].to_lowercase().contains(&query))
                    .collect();
                Task::none()
            }
            Message::WindowButton(_) => Task::none(),
            Message::Tick => {
                self.clock = clock_text();
                Task::none()
            }
            Message::ScrollTick => {
                if timing::BENCH_FRAMES.load(std::sync::atomic::Ordering::SeqCst) >= 300 {
                    return Task::none();
                }
                self.scroll_y += 12.0;
                let max = (self.shown.len() as f32) * 27.0 - 500.0;
                if self.scroll_y > max {
                    self.scroll_y = 0.0;
                }
                scrollable::scroll_to(
                    scrollable::Id::new("apps"),
                    scrollable::AbsoluteOffset { x: 0.0, y: self.scroll_y },
                )
            }
            Message::Opened(id) => {
                if self.kind(id) == Some(Kind::Popup) {
                    return text_input::focus(text_input::Id::new("search"));
                }
                if self.kind(id).is_none() {
                    // The first window created by the daemon is the taskbar.
                    self.windows.push((id, Kind::Bar));
                    if env_set("WCOS_SPIKE_OPEN") {
                        return self.open_popup();
                    }
                }
                Task::none()
            }
            Message::Event(Event::Keyboard(iced::keyboard::Event::KeyPressed { text, key, .. })) => {
                // Keys reach the application, but the search field does not take them even
                // after text_input::focus (see RESULTS.md). Type into the query directly.
                if !self.popup_open {
                    return Task::none();
                }
                if matches!(key, iced::keyboard::Key::Named(iced::keyboard::key::Named::Backspace)) {
                    let mut q = self.query.clone();
                    q.pop();
                    return self.update(Message::SearchChanged(q));
                }
                if let Some(t) = text {
                    if !t.is_empty() && !t.chars().any(|c| c.is_control()) {
                        let q = format!("{}{}", self.query, t);
                        return self.update(Message::SearchChanged(q));
                    }
                }
                Task::none()
            }
            Message::Event(_) => Task::none(),
            _ => Task::none(),
        }
    }

    fn bar_button<'a>(&self, label: &'static str, msg: Message, start: bool) -> Element<'a, Message> {
        let content: Element<'a, Message> = if start {
            row![
                container(Space::new(10, 10)).style(|_| container::Style {
                    background: Some(rgb(16, 32, 42).into()),
                    border: iced::Border { radius: 2.0.into(), ..Default::default() },
                    ..Default::default()
                }),
                text("Start").font(INTER).size(14).color(rgb(16, 32, 42)),
            ]
            .spacing(6)
            .align_y(Alignment::Center)
            .into()
        } else {
            text(label).font(INTER).size(14).color(fg()).into()
        };
        button(content)
            .on_press(msg)
            .padding([6, 12])
            .style(move |_, status| button::Style {
                background: Some(if start {
                    accent().into()
                } else if matches!(status, button::Status::Hovered) {
                    Color { a: 0.25, ..accent() }.into()
                } else {
                    Color::TRANSPARENT.into()
                }),
                text_color: fg(),
                border: iced::Border { radius: 6.0.into(), ..Default::default() },
                ..Default::default()
            })
            .into()
    }

    fn view(&self, id: iced::window::Id) -> Element<'_, Message> {
        let popup = self.kind(id) == Some(Kind::Popup);
        let content = if popup { self.view_popup() } else { self.view_bar() };
        DrawProbe { content: std::cell::RefCell::new(content), popup }.into()
    }

    fn view_bar(&self) -> Element<'_, Message> {
        if vertical() {
            return container(
                column![
                    self.bar_button("Start", Message::ToggleStart, true),
                    self.bar_button("Files", Message::WindowButton("Files"), false),
                    self.bar_button("Notes", Message::WindowButton("Notes"), false),
                    self.bar_button("Settings", Message::WindowButton("Settings"), false),
                    Space::with_height(Length::Fill),
                    clock_el(&self.clock),
                ]
                .spacing(4)
                .width(Length::Fill)
                .align_x(Alignment::Center)
                .padding([14, 6]),
            )
            .width(Length::Fill)
            .height(Length::Fill)
            .style(|_| container::Style { background: Some(bg().into()), text_color: Some(fg()), ..Default::default() })
            .into();
        }
        let left = row![
            self.bar_button("Start", Message::ToggleStart, true),
            self.bar_button("Files", Message::WindowButton("Files"), false),
            self.bar_button("Notes", Message::WindowButton("Notes"), false),
            self.bar_button("Settings", Message::WindowButton("Settings"), false),
        ]
        .spacing(4)
        .align_y(Alignment::Center);
        let clock = text(self.clock.clone()).font(INTER).size(14).color(fg());
        let content = row![left, Space::with_width(Length::Fill), clock]
            .align_y(Alignment::Center)
            .padding([0, 14]);
        let content = if self.rtl {
            // Mirror by reversing the row order.
            row![clock_el(&self.clock), Space::with_width(Length::Fill),
                self.bar_button("Settings", Message::WindowButton("Settings"), false),
                self.bar_button("Notes", Message::WindowButton("Notes"), false),
                self.bar_button("Files", Message::WindowButton("Files"), false),
                self.bar_button("Start", Message::ToggleStart, true)]
            .spacing(4)
            .align_y(Alignment::Center)
            .padding([0, 14])
            .into()
        } else {
            Element::from(content)
        };
        container(content)
            .width(Length::Fill)
            .height(Length::Fill)
            .align_y(Alignment::Center)
            .style(|_| container::Style { background: Some(bg().into()), text_color: Some(fg()), ..Default::default() })
            .into()
    }

    fn view_popup(&self) -> Element<'_, Message> {
        let input = text_input(if self.rtl { "بحث" } else { "Search apps" }, &self.query)
            .on_input(Message::SearchChanged)
            .id(text_input::Id::new("search"))
            .font(INTER)
            .size(14)
            .padding(8)
            .style(|_, _| text_input::Style {
                background: Color { a: 0.08, ..fg() }.into(),
                border: iced::Border { color: accent(), width: 1.0, radius: 6.0.into() },
                icon: fg(),
                placeholder: Color { a: 0.6, ..fg() },
                value: fg(),
                selection: accent(),
            });
        let mut list = column![].spacing(0);
        for (n, &i) in self.shown.iter().enumerate() {
            let label = text(self.items[i].clone()).font(INTER).size(14).color(fg());
            let aligned = container(label)
                .width(Length::Fill)
                .align_x(if self.rtl { Alignment::End } else { Alignment::Start })
                .padding([4, 8]);
            list = list.push(container(aligned).width(Length::Fill).height(27).style(move |_| container::Style {
                background: if n == 0 { Some(rgb(53, 132, 228).into()) } else { None },
                border: iced::Border { radius: 6.0.into(), ..Default::default() },
                ..Default::default()
            }));
        }
        let scroll = scrollable(list).id(scrollable::Id::new("apps")).height(Length::Fill).width(Length::Fill);
        container(column![input, scroll].spacing(8))
            .padding(10)
            .width(Length::Fill)
            .height(Length::Fill)
            .style(|_| container::Style { background: Some(bg().into()), text_color: Some(fg()), ..Default::default() })
            .into()
    }

    fn style(&self, _theme: &iced::Theme) -> iced_layershell::Appearance {
        iced_layershell::Appearance { background_color: Color::TRANSPARENT, text_color: fg() }
    }
}

fn clock_el<'a>(c: &str) -> Element<'a, Message> {
    text(c.to_string()).font(INTER).size(14).color(fg()).into()
}

fn main() -> Result<(), iced_layershell::Error> {
    // Use the CPU renderer (tiny-skia) unless ICED_BACKEND is set. With the default wgpu
    // backend on llvmpipe the idle taskbar kept presenting a new frame every refresh
    // (about 60 commits a second, roughly 13% of one core); see RESULTS.md.
    if std::env::var_os("ICED_BACKEND").is_none() {
        // SAFETY: called before any thread is started.
        unsafe { std::env::set_var("ICED_BACKEND", "tiny-skia") };
    }
    daemon(Spike::namespace, Spike::update, Spike::view, Spike::remove_id)
        .subscription(Spike::subscription)
        .style(Spike::style)
        .settings(MainSettings {
            layer_settings: LayerShellSettings {
                size: Some(if vertical() { (160, 0) } else { (0, 48) }),
                exclusive_zone: if vertical() { 160 } else { 48 },
                anchor: edge()
                    | if vertical() { Anchor::Top | Anchor::Bottom } else { Anchor::Left | Anchor::Right },
                layer: Layer::Top,
                keyboard_interactivity: KeyboardInteractivity::OnDemand,
                start_mode: StartMode::Active,
                ..Default::default()
            },
            default_font: INTER,
            default_text_size: iced::Pixels(14.0),
            ..Default::default()
        })
        .run_with(Spike::new)
}
