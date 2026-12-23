// SPDX-License-Identifier: MPL-2.0
//! Smooth 60 fps momentum scrolling, opt-in FrameClock timing, and reduce-motion helper.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Instant;

use gtk4 as gtk;
use gtk4::prelude::*;

use crate::timing::{self, FrameRecorder};

/// Apply `reduce_motion` to GTK's animation setting.
pub fn apply_motion_setting(reduce_motion: bool) {
    if let Some(s) = gtk::Settings::default() {
        s.set_gtk_enable_animations(!reduce_motion);
    }
}

/// Enable GTK4 kinetic/momentum scrolling on `scroll` and, when `WCOS_FRAME_TIMING=1` is set,
/// record monotonic tick-callback wall timestamps on frames where the viewport actually scrolled.
pub fn enable_smooth_scroll(scroll: &gtk::ScrolledWindow, surface: &'static str) {
    scroll.set_kinetic_scrolling(true);
    scroll.set_overlay_scrolling(true);
    if !timing::is_enabled() {
        return;
    }

    let origin = Instant::now();
    let recorder = Rc::new(RefCell::new(FrameRecorder::new()));
    let active = Rc::new(Cell::new(false));
    let moved = Rc::new(Cell::new(false));
    let idle_ticks = Rc::new(Cell::new(0u32));

    let vadj = scroll.vadjustment();
    {
        let (active, moved, idle_ticks) = (active.clone(), moved.clone(), idle_ticks.clone());
        vadj.connect_value_changed(move |_| {
            active.set(true);
            moved.set(true);
            idle_ticks.set(0);
        });
    }

    {
        let (recorder, active, moved, idle_ticks) = (
            recorder.clone(),
            active.clone(),
            moved.clone(),
            idle_ticks.clone(),
        );
        scroll.add_tick_callback(move |_, _| {
            if active.get() {
                if moved.replace(false) {
                    let ts = origin.elapsed().as_micros() as u64;
                    recorder.borrow_mut().record_us(ts);
                    idle_ticks.set(0);
                } else {
                    let n = idle_ticks.get() + 1;
                    if n >= 12 {
                        active.set(false);
                        idle_ticks.set(0);
                        let mut rec = recorder.borrow_mut();
                        if let Some(summary) = rec.summary() {
                            println!("{}", summary.format_line(surface));
                        }
                        rec.reset();
                    } else {
                        idle_ticks.set(n);
                    }
                }
            }
            gtk::glib::ControlFlow::Continue
        });
    }

    scroll.connect_unmap(move |_| {
        let mut rec = recorder.borrow_mut();
        if let Some(summary) = rec.summary() {
            println!("{}", summary.format_line(surface));
        }
        rec.reset();
    });
}
