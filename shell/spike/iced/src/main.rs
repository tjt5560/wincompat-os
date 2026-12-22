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
    let mut tm = libc_tm::default();
    unsafe { localtime_r(&secs, &mut tm) };
    format!("{:02}:{:02}", tm.tm_hour, tm.tm_min)
}
type libc_time_t = i64;
#[repr(C)]
#[derive(Default)]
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
}

#[to_layer_message(multi)]
#[derive(Debug, Clone)]
enum Message {
    ToggleStart,
    SearchChanged(String),
    WindowButton(&'static str),
    Frame(iced::window::Id),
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
        };
        let _ = s.started;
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

    fn subscription(&self) -> Subscription<Message> {
        let mut subs = vec![
            event::listen().map(Message::Event),
            iced::window::frames().map(Message::Frame),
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
                    self.windows.retain(|(w, _)| *w != id);
                    iced::window::close(id)
                } else {
                    self.open_popup()
                }
            }
            Message::SearchChanged(q) => {
                self.search_t0 = Some(mono_ns());
                self.query = q.to_lowercase();
                let query = self.query.clone();
                self.shown = (0..self.items.len())
                    .filter(|&i| query.is_empty() || self.items[i].to_lowercase().contains(&query))
                    .collect();
                Task::none()
            }
            Message::WindowButton(_) => Task::none(),
            Message::Frame(id) => {
                let now = mono_ns();
                if !self.ready && self.kind(id) == Some(Kind::Bar) {
                    self.ready = true;
                    println!("SPIKE_READY {}", now);
                }
                if self.kind(id) == Some(Kind::Popup) {
                    if let Some(t0) = self.search_t0.take() {
                        println!("SPIKE_SEARCH_FRAME_MS {:.3}", (now - t0) as f64 / 1e6);
                    }
                    if self.scroll_bench {
                        if let Some(last) = self.last_frame {
                            if self.bench_frames < 300 {
                                println!("SPIKE_FRAME_INTERVAL_MS {:.3}", (now - last) as f64 / 1e6);
                                self.bench_frames += 1;
                                if self.bench_frames >= 300 {
                                    println!("SPIKE_SCROLL_DONE");
                                }
                            }
                        }
                        self.last_frame = Some(now);
                    }
                }
                use std::io::Write;
                let _ = std::io::stdout().flush();
                Task::none()
            }
            Message::Tick => {
                self.clock = clock_text();
                Task::none()
            }
            Message::ScrollTick => {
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
            Message::Event(Event::Window(iced::window::Event::Opened { id, .. })) => {
                if self.kind(id).is_none() {
                    // The first window created by the daemon is the taskbar.
                    self.windows.push((id, Kind::Bar));
                    if env_set("WCOS_SPIKE_OPEN") {
                        return self.open_popup();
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
        match self.kind(id) {
            Some(Kind::Popup) => self.view_popup(),
            _ => self.view_bar(),
        }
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
        let mut left = row![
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
        let _ = &mut left;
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
