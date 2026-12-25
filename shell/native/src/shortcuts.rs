// SPDX-License-Identifier: MPL-2.0
//! Contextual offline Keyboard Shortcuts & Help overlay.
//!
//! Zero network calls, no unsafe code, P11/P12 quiet. Lists only real WCOS
//! desktop, window, Files, and Compatibility Center shortcuts.

use std::cell::Cell;
use std::rc::Rc;

use gtk4 as gtk;
use gtk4::gdk;
use gtk4::glib;
use gtk4::prelude::*;

use crate::start::small_label;

pub const TITLE: &str = "Keyboard Shortcuts & Help";
pub const MAX_SHORTCUT_QUERY_BYTES: usize = 128;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ShortcutContext {
    #[default]
    All,
    Desktop,
    Windows,
    Files,
    CompatAndSettings,
}

impl ShortcutContext {
    pub const ALL: [ShortcutContext; 5] = [
        ShortcutContext::All,
        ShortcutContext::Desktop,
        ShortcutContext::Windows,
        ShortcutContext::Files,
        ShortcutContext::CompatAndSettings,
    ];

    pub fn label(self) -> &'static str {
        match self {
            ShortcutContext::All => "All",
            ShortcutContext::Desktop => "Desktop & Start",
            ShortcutContext::Windows => "Windows",
            ShortcutContext::Files => "Files",
            ShortcutContext::CompatAndSettings => "Compatibility & Settings",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShortcutItem {
    pub context: ShortcutContext,
    pub keys: &'static str,
    pub action: &'static str,
}

pub const SHORTCUTS: &[ShortcutItem] = &[
    ShortcutItem {
        context: ShortcutContext::Desktop,
        keys: "Super",
        action: "Open or close the Start menu",
    },
    ShortcutItem {
        context: ShortcutContext::Desktop,
        keys: "Type in Start",
        action: "Search installed apps and Compatibility Center entries",
    },
    ShortcutItem {
        context: ShortcutContext::Desktop,
        keys: "Esc",
        action: "Close Start, the tray flyout, or the active overlay",
    },
    ShortcutItem {
        context: ShortcutContext::Desktop,
        keys: "F1",
        action: "Open this contextual Keyboard Shortcuts & Help overlay",
    },
    ShortcutItem {
        context: ShortcutContext::Windows,
        keys: "Alt + Tab",
        action: "Switch between open desktop windows",
    },
    ShortcutItem {
        context: ShortcutContext::Windows,
        keys: "Super + Left / Right",
        action: "Snap the active window to the left or right half of the screen",
    },
    ShortcutItem {
        context: ShortcutContext::Windows,
        keys: "Super + Up",
        action: "Maximize or restore the active window",
    },
    ShortcutItem {
        context: ShortcutContext::Windows,
        keys: "Alt + F4",
        action: "Close the active window",
    },
    ShortcutItem {
        context: ShortcutContext::Files,
        keys: "Ctrl + L",
        action: "Focus the address bar in Files",
    },
    ShortcutItem {
        context: ShortcutContext::Files,
        keys: "Alt + Left / Right",
        action: "Move back or forward in folder history",
    },
    ShortcutItem {
        context: ShortcutContext::Files,
        keys: "Alt + Up",
        action: "Open the parent folder",
    },
    ShortcutItem {
        context: ShortcutContext::Files,
        keys: "F2",
        action: "Rename the selected file or folder",
    },
    ShortcutItem {
        context: ShortcutContext::Files,
        keys: "F5",
        action: "Refresh the current folder",
    },
    ShortcutItem {
        context: ShortcutContext::CompatAndSettings,
        keys: "Type in Compatibility Center",
        action: "Filter tested Windows apps, notes, and alternatives offline",
    },
    ShortcutItem {
        context: ShortcutContext::CompatAndSettings,
        keys: "Esc",
        action: "Clear the active search box or close the window",
    },
    ShortcutItem {
        context: ShortcutContext::CompatAndSettings,
        keys: "F1",
        action: "Open contextual shortcuts for Compatibility Center and Settings",
    },
];

fn has_bidi_control(s: &str) -> bool {
    s.chars().any(|c| {
        matches!(
            c,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
    })
}

pub fn matches_shortcut(item: &ShortcutItem, ctx: ShortcutContext, query: &str) -> bool {
    if query.len() > MAX_SHORTCUT_QUERY_BYTES
        || query.contains('\0')
        || query.chars().any(|c| c.is_control())
        || has_bidi_control(query)
    {
        return false;
    }
    if ctx != ShortcutContext::All && item.context != ctx {
        return false;
    }
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return true;
    }
    item.keys.to_ascii_lowercase().contains(&q)
        || item.action.to_ascii_lowercase().contains(&q)
        || item.context.label().to_ascii_lowercase().contains(&q)
}

fn wrapped(class: &str, text: &str) -> gtk::Label {
    let l = small_label(class);
    l.set_use_markup(false);
    l.set_ellipsize(gtk::pango::EllipsizeMode::None);
    l.set_wrap(true);
    l.set_wrap_mode(gtk::pango::WrapMode::WordChar);
    l.set_text(text);
    l
}

pub struct ShortcutsOverlay {
    win: gtk::ApplicationWindow,
    search: gtk::SearchEntry,
    list: gtk::ListBox,
    context: Rc<Cell<ShortcutContext>>,
    context_buttons: Vec<(ShortcutContext, gtk::Button)>,
}

impl ShortcutsOverlay {
    pub fn new(app: &gtk::Application) -> Rc<ShortcutsOverlay> {
        let win = gtk::ApplicationWindow::new(app);
        win.add_css_class("wcos-center");
        win.set_title(Some(TITLE));
        win.set_default_size(560, 520);
        win.set_hide_on_close(true);
        win.set_titlebar(Some(&gtk::HeaderBar::new()));

        let search = gtk::SearchEntry::new();
        search.set_placeholder_text(Some("Filter shortcuts by key or action"));

        let context = Rc::new(Cell::new(ShortcutContext::All));
        let tab_bar = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        let mut context_buttons = Vec::new();
        for ctx in ShortcutContext::ALL {
            let b = gtk::Button::with_label(ctx.label());
            if ctx == ShortcutContext::All {
                b.add_css_class("wcos-filter-active");
            }
            tab_bar.append(&b);
            context_buttons.push((ctx, b));
        }

        let list = gtk::ListBox::new();
        list.set_selection_mode(gtk::SelectionMode::None);
        list.set_placeholder(Some(&wrapped("wcos-app-note", "No matching shortcuts")));
        for item in SHORTCUTS {
            let row_box = gtk::Box::new(gtk::Orientation::Horizontal, 12);
            row_box.set_margin_start(8);
            row_box.set_margin_end(8);
            row_box.set_margin_top(6);
            row_box.set_margin_bottom(6);

            let key_badge = gtk::Label::new(Some(item.keys));
            key_badge.set_use_markup(false);
            key_badge.add_css_class("wcos-status-badge");
            key_badge.set_valign(gtk::Align::Center);
            key_badge.set_xalign(0.0);

            let desc = wrapped("wcos-app-name", item.action);
            desc.set_hexpand(true);

            row_box.append(&key_badge);
            row_box.append(&desc);
            let row = gtk::ListBoxRow::new();
            row.set_child(Some(&row_box));
            row.update_property(&[gtk::accessible::Property::Label(&format!(
                "{}: {}",
                item.keys, item.action
            ))]);
            list.append(&row);
        }

        {
            let search_c = search.clone();
            let ctx_c = context.clone();
            list.set_filter_func(move |row| {
                let query = search_c.text();
                SHORTCUTS
                    .get(row.index() as usize)
                    .is_some_and(|item| matches_shortcut(item, ctx_c.get(), &query))
            });
        }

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
            "Offline keyboard reference for the WCOS desktop. Press Esc to close.",
        ));
        body.append(&search);
        body.append(&tab_bar);
        body.append(&scroll);
        body.append(&wrapped(
            "wcos-app-note",
            "Offline help — no internet connection required.",
        ));
        win.set_child(Some(&body));

        {
            let win_stop = win.clone();
            search.connect_stop_search(move |s| {
                if !s.text().is_empty() {
                    s.set_text("");
                } else {
                    win_stop.set_visible(false);
                }
            });
        }
        let keys = gtk::EventControllerKey::new();
        let win_esc = win.clone();
        keys.connect_key_pressed(move |_, key, _, _| {
            if key == gdk::Key::Escape {
                win_esc.set_visible(false);
                glib::Propagation::Stop
            } else {
                glib::Propagation::Proceed
            }
        });
        win.add_controller(keys);

        let overlay = Rc::new(ShortcutsOverlay {
            win,
            search: search.clone(),
            list: list.clone(),
            context,
            context_buttons,
        });

        {
            let weak = Rc::downgrade(&overlay);
            search.connect_search_changed(move |_| {
                if let Some(o) = weak.upgrade() {
                    o.list.invalidate_filter();
                }
            });
        }
        for &(ctx, ref btn) in &overlay.context_buttons {
            let weak = Rc::downgrade(&overlay);
            btn.connect_clicked(move |_| {
                if let Some(o) = weak.upgrade() {
                    o.set_context(ctx);
                }
            });
        }
        overlay
    }

    pub fn set_context(&self, ctx: ShortcutContext) {
        self.context.set(ctx);
        for (c, b) in &self.context_buttons {
            if *c == ctx {
                b.add_css_class("wcos-filter-active");
            } else {
                b.remove_css_class("wcos-filter-active");
            }
        }
        self.list.invalidate_filter();
    }

    pub fn show(&self, ctx: ShortcutContext) {
        self.search.set_text("");
        self.set_context(ctx);
        if let Some(mon) = WidgetExt::display(&self.win)
            .monitors()
            .item(0)
            .and_downcast::<gdk::Monitor>()
        {
            let g = mon.geometry();
            let (w, h) = crate::geometry::window_size_for_screen(560, 520, g.width(), g.height());
            self.win.set_default_size(w, h);
        }
        self.win.present();
        self.search.grab_focus();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shortcuts_cover_every_context_and_filter_cleanly() {
        for ctx in [
            ShortcutContext::Desktop,
            ShortcutContext::Windows,
            ShortcutContext::Files,
            ShortcutContext::CompatAndSettings,
        ] {
            let count = SHORTCUTS
                .iter()
                .filter(|item| matches_shortcut(item, ctx, ""))
                .count();
            assert!(count >= 3, "expected at least 3 shortcuts for {ctx:?}");
        }
        assert!(SHORTCUTS.iter().any(|item| matches_shortcut(
            item,
            ShortcutContext::All,
            "Compatibility"
        )));
        assert!(!SHORTCUTS.iter().any(|item| matches_shortcut(
            item,
            ShortcutContext::Files,
            "Alt + Tab"
        )));
    }

    #[test]
    fn rejects_nul_control_and_oversized_shortcut_queries() {
        let item = &SHORTCUTS[0];
        assert!(!matches_shortcut(item, ShortcutContext::All, "Super\0"));
        assert!(!matches_shortcut(item, ShortcutContext::All, "Super\n"));
        let huge = "a".repeat(MAX_SHORTCUT_QUERY_BYTES + 1);
        assert!(!matches_shortcut(item, ShortcutContext::All, &huge));
        assert!(!matches_shortcut(item, ShortcutContext::All, "Super\u{202E}"));
    }

    #[test]
    fn filters_by_context_and_empty_query() {
        let item = &SHORTCUTS[0];
        assert!(matches_shortcut(item, ShortcutContext::All, ""));
        assert!(matches_shortcut(item, item.context, ""));
        assert!(!matches_shortcut(item, ShortcutContext::Files, ""));
    }
}
