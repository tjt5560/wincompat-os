// SPDX-License-Identifier: MPL-2.0
//! Window list through zwlr_foreign_toplevel_manager_v1 on GTK's own Wayland connection.
//!
//! gdk4-wayland wraps GTK's `wl_display` in a wayland-client connection
//! (`Backend::from_foreign_display`), so no second connection is opened and no unsafe code is
//! needed here. The socket is watched by the GLib main loop (`unix_fd_add_local`); there is no
//! polling timer. Reading the shared socket also reads GTK's own events, which stay queued for
//! GTK's default queue, the same way libwayland clients share a display.
//!
//! If the compositor does not offer the protocol, the taskbar works without a window list.

use std::cell::RefCell;
use std::collections::HashMap;
use std::os::fd::{AsFd, AsRawFd};
use std::rc::Rc;

use gtk4::gdk;
use gtk4::glib::{self, ControlFlow};
use gtk4::prelude::*;

use wayland_client::globals::{registry_queue_init, GlobalListContents};
use wayland_client::protocol::{wl_registry, wl_seat};
use wayland_client::{Connection, Dispatch, Proxy, QueueHandle};
use wayland_protocols_wlr::foreign_toplevel::v1::client::{
    zwlr_foreign_toplevel_handle_v1 as handle, zwlr_foreign_toplevel_manager_v1 as manager,
};

use crate::windows::{ClickAction, Window, WindowList};

/// Hard cap on tracked foreign toplevel handles.
pub const MAX_TOPLEVEL_HANDLES: usize = 64;
/// Hard cap on raw UTF-8 bytes accepted per Wayland title or app_id event.
pub const MAX_TOPLEVEL_TEXT_BYTES: usize = 4096;
/// Hard cap on raw state array bytes accepted per Wayland state event.
pub const MAX_TOPLEVEL_STATE_BYTES: usize = 256;

fn bound_utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Called whenever the visible window list changed.
pub type OnChange = Box<dyn Fn(&[Window])>;

pub struct Toplevels {
    conn: Connection,
    queue: wayland_client::EventQueue<State>,
    state: State,
}

pub struct State {
    list: WindowList,
    ids: HashMap<handle::ZwlrForeignToplevelHandleV1, u64>,
    seat: Option<wl_seat::WlSeat>,
    on_change: OnChange,
    dirty: bool,
}

impl Toplevels {
    /// Start listening. Returns None (and logs why) if there is no Wayland display or no protocol.
    pub fn start(on_change: OnChange) -> Option<Rc<RefCell<Toplevels>>> {
        let display = gdk::Display::default()?;
        let wl_display = display
            .downcast_ref::<gdk4_wayland::WaylandDisplay>()?
            .wl_display()?;
        let backend = wl_display.backend().upgrade()?;
        let conn = Connection::from_backend(backend);
        let (globals, queue) = match registry_queue_init::<State>(&conn) {
            Ok(v) => v,
            Err(e) => {
                eprintln!(
                    "wcos-shell: cannot read the Wayland registry ({}); no window list",
                    crate::text::clean(&crate::text::scrub_user_path(&e.to_string()), 200)
                );
                return None;
            }
        };
        let qh = queue.handle();
        let contents = globals.contents();
        let has_manager = contents
            .clone_list()
            .iter()
            .any(|g| g.interface == manager::ZwlrForeignToplevelManagerV1::interface().name);
        if !has_manager {
            eprintln!(
                "wcos-shell: the compositor has no zwlr_foreign_toplevel_manager_v1; the taskbar runs without a window list"
            );
            return None;
        }
        let seat_name = contents
            .clone_list()
            .iter()
            .find(|g| g.interface == wl_seat::WlSeat::interface().name)
            .map(|g| (g.name, g.version));
        let mut state = State {
            list: WindowList::new(),
            ids: HashMap::new(),
            seat: None,
            on_change,
            dirty: false,
        };
        let _manager: manager::ZwlrForeignToplevelManagerV1 = match globals.bind(&qh, 1..=3, ()) {
            Ok(m) => m,
            Err(e) => {
                eprintln!(
                    "wcos-shell: cannot bind the window list ({})",
                    crate::text::clean(&crate::text::scrub_user_path(&e.to_string()), 200)
                );
                return None;
            }
        };
        if let Some((name, version)) = seat_name {
            let registry = globals.registry().clone();
            state.seat =
                Some(registry.bind::<wl_seat::WlSeat, _, _>(name, version.min(5), &qh, ()));
        }
        let tl = Rc::new(RefCell::new(Toplevels { conn, queue, state }));
        tl.borrow_mut().pump();

        let fd = tl.borrow().conn.as_fd().as_raw_fd();
        let weak = Rc::downgrade(&tl);
        glib::unix_fd_add_local(
            fd,
            glib::IOCondition::IN
                | glib::IOCondition::HUP
                | glib::IOCondition::ERR
                | glib::IOCondition::NVAL,
            move |_, cond| {
                let Some(tl) = weak.upgrade() else {
                    return ControlFlow::Break;
                };
                if cond.intersects(
                    glib::IOCondition::HUP | glib::IOCondition::ERR | glib::IOCondition::NVAL,
                ) {
                    return ControlFlow::Break;
                }
                tl.borrow_mut().read_and_dispatch();
                ControlFlow::Continue
            },
        );
        Some(tl)
    }

    fn read_and_dispatch(&mut self) {
        if let Some(guard) = self.queue.prepare_read() {
            let _ = guard.read();
        }
        self.pump();
    }

    /// Dispatch queued events without reading, then tell the UI once if something changed.
    pub fn pump(&mut self) {
        let _ = self.queue.dispatch_pending(&mut self.state);
        let _ = self.conn.flush();
        if self.state.dirty {
            self.state.dirty = false;
            (self.state.on_change)(&self.state.list.windows());
        }
    }

    fn handle(&self, id: u64) -> Option<handle::ZwlrForeignToplevelHandleV1> {
        let found = self.state.ids.iter().find(|(_, v)| **v == id);
        found.map(|(h, _)| h.clone())
    }

    pub fn window(&self, id: u64) -> Option<Window> {
        self.state.list.get(id)
    }

    /// Ask the window to close. The app decides: it can show "save changes?" or stay open.
    pub fn close(&mut self, id: u64) {
        if let Some(h) = self.handle(id) {
            h.close();
            let _ = self.conn.flush();
        }
    }

    /// Click on a window button: activate it, or minimise it if it is the active one.
    pub fn click(&mut self, id: u64) {
        let Some(action) = self.state.list.click_action(id) else {
            return;
        };
        let Some(h) = self.handle(id) else {
            return;
        };
        match action {
            ClickAction::Minimize => h.set_minimized(),
            ClickAction::Activate => {
                if self
                    .state
                    .list
                    .get(id)
                    .map(|w| w.minimized)
                    .unwrap_or(false)
                {
                    h.unset_minimized();
                }
                if let Some(seat) = &self.state.seat {
                    h.activate(seat);
                }
            }
        }
        let _ = self.conn.flush();
    }
}

impl State {
    fn changed(&mut self, id: u64) {
        if self.list.done(id) {
            self.dirty = true;
        }
    }
}

impl Dispatch<wl_registry::WlRegistry, GlobalListContents> for State {
    fn event(
        _: &mut Self,
        _: &wl_registry::WlRegistry,
        _: wl_registry::Event,
        _: &GlobalListContents,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<wl_seat::WlSeat, ()> for State {
    fn event(
        _: &mut Self,
        _: &wl_seat::WlSeat,
        _: wl_seat::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<manager::ZwlrForeignToplevelManagerV1, ()> for State {
    fn event(
        state: &mut Self,
        _: &manager::ZwlrForeignToplevelManagerV1,
        event: manager::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let manager::Event::Toplevel { toplevel } = event {
            if state.ids.len() >= MAX_TOPLEVEL_HANDLES {
                toplevel.destroy();
                return;
            }
            if let Some(id) = state.list.add() {
                state.ids.insert(toplevel, id);
            } else {
                toplevel.destroy();
            }
        }
    }

    wayland_client::event_created_child!(State, manager::ZwlrForeignToplevelManagerV1, [
        manager::EVT_TOPLEVEL_OPCODE => (handle::ZwlrForeignToplevelHandleV1, ()),
    ]);
}

impl Dispatch<handle::ZwlrForeignToplevelHandleV1, ()> for State {
    fn event(
        state: &mut Self,
        proxy: &handle::ZwlrForeignToplevelHandleV1,
        event: handle::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        let Some(&id) = state.ids.get(proxy) else {
            return;
        };
        match event {
            handle::Event::Title { title } => {
                state
                    .list
                    .set_title(id, bound_utf8_prefix(&title, MAX_TOPLEVEL_TEXT_BYTES));
            }
            handle::Event::AppId { app_id } => {
                state
                    .list
                    .set_app_id(id, bound_utf8_prefix(&app_id, MAX_TOPLEVEL_TEXT_BYTES));
            }
            handle::Event::State { state: bytes } => {
                let bounded = &bytes[..bytes.len().min(MAX_TOPLEVEL_STATE_BYTES)];
                state.list.set_state(id, bounded);
            }
            handle::Event::Done => state.changed(id),
            handle::Event::Closed => {
                state.ids.remove(proxy);
                if state.list.remove(id) {
                    state.dirty = true;
                }
                proxy.destroy();
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toplevel_handle_cap_matches_window_list_budget() {
        const { assert!(MAX_TOPLEVEL_HANDLES > 0) };
        const { assert!(MAX_TOPLEVEL_HANDLES <= 128) };
        const { assert!(MAX_TOPLEVEL_TEXT_BYTES <= 8192) };
        const { assert!(MAX_TOPLEVEL_STATE_BYTES <= 512) };
        assert_eq!(bound_utf8_prefix("ééé", 3), "é");
    }
}
