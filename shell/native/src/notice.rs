// SPDX-License-Identifier: MPL-2.0
//! Notices in the corner by the taskbar, one at a time. They sit below fullscreen windows and
//! stay until answered.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;

use gtk4 as gtk;
use gtk4::prelude::*;
use gtk4_layer_shell::{Edge as LsEdge, KeyboardMode, Layer, LayerShell};

use crate::events::{Action, Card};
use crate::geometry::{Edge, START_GAP};
use crate::start::small_label;

/// More than this many waiting are dropped, so an app can't fill the screen with them.
pub const MAX_WAITING: usize = 8;
/// Maximum body lines rendered in a single notice card.
pub const MAX_NOTICE_LINES: usize = 16;
/// Maximum action buttons rendered in a single notice card.
pub const MAX_NOTICE_ACTIONS: usize = 8;
/// Maximum byte length of any sanitized notice title or body line.
pub const MAX_NOTICE_TEXT_BYTES: usize = 512;

/// Reject control characters and Unicode BiDi override/isolate spoof characters.
fn is_unsafe_notice_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

/// Strip control / BiDi-override characters and cap byte length for notice labels.
pub fn sanitize_notice_text(s: &str) -> String {
    let mut out = String::new();
    for ch in s.chars() {
        if is_unsafe_notice_char(ch) {
            continue;
        }
        if out.len() + ch.len_utf8() > MAX_NOTICE_TEXT_BYTES {
            break;
        }
        out.push(ch);
    }
    out.trim().to_string()
}

/// Return a bounded, control-char-free copy of a `Card`.
pub fn sanitize_card(card: &Card) -> Card {
    let title = sanitize_notice_text(&card.title);
    let lines = card
        .lines
        .iter()
        .take(MAX_NOTICE_LINES)
        .map(|l| sanitize_notice_text(l))
        .filter(|l| !l.is_empty())
        .collect();
    let actions = card
        .actions
        .iter()
        .take(MAX_NOTICE_ACTIONS)
        .cloned()
        .collect();
    Card {
        title: if title.is_empty() {
            "Notice".into()
        } else {
            title
        },
        lines,
        actions,
    }
}
const WIDTH: i32 = 340;
const MIN_NOTICE_WIDTH: i32 = 120;

/// Redact raw `/home/<user>` or `/Users/<user>` segments so notices never leak local paths.
pub fn scrub_notice_user_path(s: &str) -> String {
    let cleaned = sanitize_notice_text(s);
    let out = crate::text::scrub_user_path(&cleaned).replace("/<user-dir>", "<user-path>");
    crate::text::scrub_root_path(&out, "<user-path>")
}

/// Return a PII-scrubbed, bounded copy of `Card` safe for offline Live USB display.
pub fn sanitize_card_for_offline_display(card: &Card) -> Card {
    let base = sanitize_card(card);
    let title = scrub_notice_user_path(&base.title);
    let lines = base
        .lines
        .iter()
        .map(|l| scrub_notice_user_path(l))
        .filter(|l| !l.is_empty())
        .collect();
    Card {
        title: if title.is_empty() {
            "Notice".into()
        } else {
            title
        },
        lines,
        actions: base.actions,
    }
}

/// Return `true` while the waiting notice queue still has room below `MAX_WAITING`.
pub fn notice_queue_has_room(waiting_len: usize) -> bool {
    waiting_len < MAX_WAITING
}

/// Clamp notice card width so notices never overflow narrow or HiDPI logical screens.
pub fn notice_width_for_screen(screen_w: i32) -> i32 {
    let avail = screen_w.saturating_sub(2 * START_GAP).max(1);
    WIDTH.min(avail).max(MIN_NOTICE_WIDTH.min(avail))
}

pub struct Notice {
    /// Running app this is about, or 0.
    pub key: u64,
    pub card: Card,
    pub chosen: Box<dyn Fn(&Action)>,
}

type RecordCallback = Box<dyn Fn(&Card)>;

pub struct Notices {
    app: gtk::Application,
    edge: Cell<Edge>,
    rtl: bool,
    waiting: RefCell<VecDeque<Notice>>,
    window: RefCell<Option<gtk::ApplicationWindow>>,
    current: Cell<u64>,
    current_card: RefCell<Option<Card>>,
    on_record: RefCell<Option<RecordCallback>>,
}

impl Notices {
    pub fn new(app: &gtk::Application, edge: Edge, rtl: bool) -> Rc<Notices> {
        Rc::new(Notices {
            app: app.clone(),
            edge: Cell::new(edge),
            rtl,
            waiting: RefCell::default(),
            window: RefCell::default(),
            current: Cell::new(0),
            current_card: RefCell::default(),
            on_record: RefCell::default(),
        })
    }

    /// Register a hook invoked whenever a new notice is queued (e.g. to mirror into tray history).
    pub fn set_on_record(&self, cb: impl Fn(&Card) + 'static) {
        *self.on_record.borrow_mut() = Some(Box::new(cb));
    }

    /// Move future and currently displayed notices to follow a taskbar edge change.
    pub fn set_edge(&self, edge: Edge) {
        self.edge.set(edge);
        if let Some(win) = self.window.borrow().as_ref() {
            apply_notice_anchors(win, edge, self.rtl);
        }
    }

    pub fn show(self: &Rc<Self>, notice: Notice) {
        let mut notice = notice;
        notice.card = sanitize_card(&notice.card);
        let same = self.current_card.borrow().as_ref() == Some(&notice.card)
            || self.waiting.borrow().iter().any(|n| n.card == notice.card);
        if same || self.waiting.borrow().len() >= MAX_WAITING {
            return;
        }
        if let Some(cb) = self.on_record.borrow().as_ref() {
            cb(&notice.card);
        }
        self.waiting.borrow_mut().push_back(notice);
        if self.window.borrow().is_none() {
            self.next();
        }
    }

    /// Drop the notices about a running app that has ended.
    pub fn withdraw(self: &Rc<Self>, key: u64) {
        self.waiting.borrow_mut().retain(|n| n.key != key);
        if self.window.borrow().is_some() && self.current.get() == key {
            self.next();
        }
    }

    /// Close the notice on screen and show the next one.
    fn next(self: &Rc<Self>) {
        let old = self.window.borrow_mut().take();
        if let Some(w) = old {
            w.destroy();
        }
        *self.current_card.borrow_mut() = None;
        let notice = self.waiting.borrow_mut().pop_front();
        if let Some(n) = notice {
            self.current.set(n.key);
            *self.current_card.borrow_mut() = Some(n.card.clone());
            let w = self.build(n);
            w.present();
            *self.window.borrow_mut() = Some(w);
        }
    }

    fn build(self: &Rc<Self>, notice: Notice) -> gtk::ApplicationWindow {
        let win = gtk::ApplicationWindow::new(&self.app);
        win.add_css_class("wcos-notice");
        win.set_decorated(false);
        win.set_title(Some(&notice.card.title));
        let width = gtk::gdk::Display::default()
            .and_then(|d| {
                d.monitors()
                    .item(0)
                    .and_then(|o| o.downcast::<gtk::gdk::Monitor>().ok())
            })
            .map(|m| notice_width_for_screen(m.geometry().width()))
            .unwrap_or(WIDTH);
        win.set_default_size(width, -1);
        win.init_layer_shell();
        win.set_namespace(Some("wcos-notice"));
        win.set_layer(Layer::Top);
        // An app that closed on its own must not take the keyboard from other work.
        let asked = notice.card.actions.contains(&Action::NotNow);
        win.set_keyboard_mode(if asked {
            KeyboardMode::OnDemand
        } else {
            KeyboardMode::None
        });
        apply_notice_anchors(&win, self.edge.get(), self.rtl);

        let body = gtk::Box::new(gtk::Orientation::Vertical, 8);
        body.set_margin_start(14);
        body.set_margin_end(14);
        body.set_margin_top(12);
        body.set_margin_bottom(12);
        let text = |class: &str, s: &str| {
            let l = small_label(class);
            l.set_wrap(true);
            l.set_wrap_mode(gtk::pango::WrapMode::WordChar);
            l.set_ellipsize(gtk::pango::EllipsizeMode::None);
            l.set_max_width_chars(40);
            l.set_text(s);
            body.append(&l);
        };
        text("wcos-title", &notice.card.title);
        for line in &notice.card.lines {
            text("wcos-app-note", line);
        }
        let notice = Rc::new(notice);
        // One button per row, so that no text is cut off in a larger font.
        for (i, action) in notice.card.actions.iter().enumerate() {
            let b = gtk::Button::with_label(&action.text());
            b.add_css_class("wcos-action");
            if let Some(l) = b.child().and_downcast::<gtk::Label>() {
                l.set_ellipsize(gtk::pango::EllipsizeMode::End);
            }
            let me = Rc::downgrade(self);
            let n = notice.clone();
            b.connect_clicked(move |_| {
                if let Some(me) = me.upgrade() {
                    me.next();
                }
                if let Some(act) = n.card.actions.get(i) {
                    (n.chosen)(act);
                }
            });
            body.append(&b);
        }
        win.set_child(Some(&body));
        win
    }
}

fn apply_notice_anchors(win: &gtk::ApplicationWindow, edge: Edge, rtl: bool) {
    for all in [LsEdge::Bottom, LsEdge::Top, LsEdge::Left, LsEdge::Right] {
        win.set_anchor(all, false);
        win.set_margin(all, 0);
    }
    let side = crate::ls_edge(edge.notice_side(rtl));
    for e in [crate::ls_edge(edge), side] {
        win.set_anchor(e, true);
        win.set_margin(e, START_GAP);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_card_strips_control_chars_and_bounds_counts() {
        let card = Card {
            title: "App\x00\x1bTitle\n".into(),
            lines: (0..30).map(|i| format!("line-{i}\x07")).collect(),
            actions: vec![Action::Dismiss; 20],
        };
        let clean = sanitize_card(&card);
        assert_eq!(clean.title, "AppTitle");
        assert_eq!(clean.lines.len(), MAX_NOTICE_LINES);
        assert!(!clean.lines[0].contains('\x07'));
        assert_eq!(clean.actions.len(), MAX_NOTICE_ACTIONS);

        let empty = sanitize_card(&Card {
            title: "\x00\r\n".into(),
            lines: vec![],
            actions: vec![],
        });
        assert_eq!(empty.title, "Notice");

        let bidi = sanitize_notice_text("Safe\u{202E}txt.exe\u{2066}");
        assert_eq!(bidi, "Safetxt.exe");
        let huge = "x".repeat(MAX_NOTICE_TEXT_BYTES + 64);
        assert_eq!(sanitize_notice_text(&huge).len(), MAX_NOTICE_TEXT_BYTES);
        let blank = sanitize_card(&Card {
            title: "   \t  ".into(),
            lines: vec!["   ".into()],
            actions: vec![],
        });
        assert_eq!(blank.title, "Notice");
        assert!(blank.lines.is_empty());
    }

    #[test]
    fn notice_width_clamps_on_narrow_and_hidpi_screens() {
        assert_eq!(notice_width_for_screen(1280), WIDTH);
        assert_eq!(notice_width_for_screen(512), WIDTH);
        assert_eq!(notice_width_for_screen(320), 320 - 2 * START_GAP);
        assert_eq!(notice_width_for_screen(100), 100 - 2 * START_GAP);
        assert_eq!(notice_width_for_screen(0), 1);
    }

    #[test]
    fn baremetal_notice_pii_scrub_and_queue_budget_fail_closed() {
        let card = Card {
            title: "Blocked /home/alice/Downloads/app.exe\x07".into(),
            lines: vec![
                "Check /Users/bob/Desktop/report.txt for details".into(),
                "\u{202E}hidden\x00".into(),
            ],
            actions: vec![Action::Dismiss; MAX_NOTICE_ACTIONS + 4],
        };
        let clean = sanitize_card_for_offline_display(&card);
        assert!(!clean.title.contains("/home/alice"));
        assert!(clean.title.contains("<user-path>"));
        assert!(!clean.lines[0].contains("/Users/bob"));
        assert!(clean.lines[0].contains("<user-path>"));
        assert_eq!(clean.actions.len(), MAX_NOTICE_ACTIONS);

        assert!(notice_queue_has_room(0));
        assert!(notice_queue_has_room(MAX_WAITING - 1));
        assert!(!notice_queue_has_room(MAX_WAITING));
        assert!(!notice_queue_has_room(usize::MAX));
        assert_eq!(notice_width_for_screen(-320), 1);
        assert_eq!(notice_width_for_screen(i32::MIN), 1);
    }

    #[test]
    fn scrub_notice_handles_multibyte_utf8_after_windows_drive_without_panic() {
        let card = Card {
            title: "Read C:\\aaaa\u{00e9}\\doc.txt".into(),
            lines: vec!["Also C:\\Users\\alice\\Desktop\\a.txt".into()],
            actions: vec![Action::Dismiss],
        };
        let clean = sanitize_card_for_offline_display(&card);
        assert!(clean.title.contains("C:\\aaaa\u{00e9}\\doc.txt"));
        assert!(!clean.lines[0].contains("alice"));
        assert!(clean.lines[0].contains("<user-path>"));
    }

    #[test]
    fn scrub_notice_redacts_root_and_preserves_rootfs() {
        let scrubbed = scrub_notice_user_path(
            "Blocked /ROOT/app.exe and bare /root. Keep /rootfs/etc/os-release and /root-cert.pem",
        );
        assert!(!scrubbed.contains("/ROOT"));
        assert!(!scrubbed.contains("/root."));
        assert!(!scrubbed.contains("app.exe"));
        assert!(scrubbed.contains("Blocked <user-path>"));
        assert!(scrubbed.contains("bare <user-path>."));
        assert!(scrubbed.contains("/rootfs/etc/os-release"));
        assert!(scrubbed.contains("/root-cert.pem"));
    }

    #[test]
    fn scrub_notice_redacts_unicode_and_entity_separators_and_preserves_rootfs() {
        let out = scrub_notice_user_path(
            "/home%u005calice/x /home&#92;alice/x /home&bsol;alice/x /root%u005csecret.txt /root&#92;secret.txt /rootfs /root-cert.pem /rootfs%u005cetc",
        );
        assert!(!out.to_lowercase().contains("alice"), "leaked alice: {out}");
        assert!(
            !out.to_lowercase().contains("secret.txt"),
            "leaked secret.txt: {out}"
        );
        assert!(out.contains("/rootfs"));
        assert!(out.contains("/root-cert.pem"));
        assert!(out.contains("/rootfs%u005cetc"));
    }

    #[test]
    fn scrub_notice_redacts_literal_backslash_paths_and_preserves_rootfs() {
        let scrubbed = scrub_notice_user_path(
            r"Blocked /home\alice/x /home\alice\Documents\notes.txt \home\alice\x /Users\alice\x \Users\alice\x /root\secret.txt; keep /rootfs /root-cert.pem /rootfs\etc",
        );
        assert!(
            !scrubbed.to_lowercase().contains("alice"),
            "leaked: {scrubbed}"
        );
        assert!(!scrubbed.contains("/root\\"), "leaked /root: {scrubbed}");
        assert!(
            !scrubbed.to_lowercase().contains("secret.txt"),
            "leaked trailing filename: {scrubbed}"
        );
        let file_uri = scrub_notice_user_path(r"file:///root\secret.txt");
        assert!(
            !file_uri.to_lowercase().contains("secret.txt"),
            "leaked file URI filename: {file_uri}"
        );
        assert!(scrubbed.contains("<user-path>"));
        assert!(scrubbed.contains("/rootfs"));
        assert!(scrubbed.contains("/root-cert.pem"));
        assert!(scrubbed.contains(r"/rootfs\etc"));
    }
}
