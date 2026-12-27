// SPDX-License-Identifier: MPL-2.0
//! Smooth 60 fps momentum scrolling, opt-in FrameClock timing, and reduce-motion helper.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::{Duration, Instant};

/// Number of idle ticks after movement stops before flushing a scroll timing summary.
pub const IDLE_FLUSH_TICKS: u32 = 12;
/// Maximum byte length of a sanitized scroll timing surface label.
pub const MAX_SURFACE_LABEL_BYTES: usize = 64;

fn scroll_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.saturating_sub(b'0')),
        b'a'..=b'f' => Some(b.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(b.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}

fn scroll_decode_percent_once_with_spans(raw: &str) -> (String, Vec<usize>, bool) {
    let bytes = raw.as_bytes();
    let mut decoded = String::with_capacity(raw.len());
    let mut orig_starts = Vec::with_capacity(raw.len().saturating_add(1));
    let mut changed = false;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes.get(i) == Some(&b'%') {
            if let Some(u6) = bytes.get(i..i.saturating_add(6)) {
                if u6.eq_ignore_ascii_case(b"%u005c") {
                    decoded.push('\\');
                    orig_starts.push(i);
                    i = i.saturating_add(6);
                    changed = true;
                    continue;
                }
                if u6.eq_ignore_ascii_case(b"%u002f") {
                    decoded.push('/');
                    orig_starts.push(i);
                    i = i.saturating_add(6);
                    changed = true;
                    continue;
                }
            }
            if let (Some(&hi_b), Some(&lo_b)) = (
                bytes.get(i.saturating_add(1)),
                bytes.get(i.saturating_add(2)),
            ) {
                if let (Some(hi), Some(lo)) = (scroll_hex_nibble(hi_b), scroll_hex_nibble(lo_b)) {
                    let val = (hi << 4) | lo;
                    if (0x20..0x7F).contains(&val) {
                        decoded.push(char::from(val));
                        orig_starts.push(i);
                        i = i.saturating_add(3);
                        changed = true;
                        continue;
                    }
                }
            }
        }
        if bytes.get(i) == Some(&b'&') {
            if let Some(e5) = bytes.get(i..i.saturating_add(5)) {
                if e5 == b"&#92;" {
                    decoded.push('\\');
                    orig_starts.push(i);
                    i = i.saturating_add(5);
                    changed = true;
                    continue;
                }
                if e5 == b"&#47;" || e5.eq_ignore_ascii_case(b"&sol;") {
                    decoded.push('/');
                    orig_starts.push(i);
                    i = i.saturating_add(5);
                    changed = true;
                    continue;
                }
            }
            if let Some(e6) = bytes.get(i..i.saturating_add(6)) {
                if e6.eq_ignore_ascii_case(b"&#x5c;") || e6.eq_ignore_ascii_case(b"&bsol;") {
                    decoded.push('\\');
                    orig_starts.push(i);
                    i = i.saturating_add(6);
                    changed = true;
                    continue;
                }
                if e6.eq_ignore_ascii_case(b"&#x2f;") {
                    decoded.push('/');
                    orig_starts.push(i);
                    i = i.saturating_add(6);
                    changed = true;
                    continue;
                }
            }
        }
        let Some(ch) = raw.get(i..).and_then(|s| s.chars().next()) else {
            break;
        };
        decoded.push(ch);
        for off in 0..ch.len_utf8() {
            orig_starts.push(i.saturating_add(off));
        }
        i = i.saturating_add(ch.len_utf8());
    }
    orig_starts.push(raw.len());
    (decoded, orig_starts, changed)
}

fn scroll_decode_percent_with_spans(raw: &str) -> (String, Vec<usize>) {
    let (mut decoded, mut orig_starts, mut changed) = scroll_decode_percent_once_with_spans(raw);
    for _ in 0..3 {
        if !changed || (!decoded.contains('%') && !decoded.contains('&')) {
            break;
        }
        let (next_decoded, step_starts, next_changed) =
            scroll_decode_percent_once_with_spans(&decoded);
        if !next_changed {
            break;
        }
        let mut composed = Vec::with_capacity(step_starts.len());
        for idx in step_starts {
            composed.push(orig_starts.get(idx).copied().unwrap_or(raw.len()));
        }
        decoded = next_decoded;
        orig_starts = composed;
        changed = next_changed;
    }
    (decoded, orig_starts)
}

fn scroll_match_unix_user_prefix(rest: &str) -> Option<usize> {
    if !matches!(rest.as_bytes().first(), Some(b'/') | Some(b'\\')) {
        return None;
    }
    let tail = rest.get(1..)?;
    for mid in ["home", "Users", "run/media", "run\\media", "media", "mnt"] {
        if let Some(after) = tail.strip_prefix(mid) {
            if matches!(after.as_bytes().first(), Some(b'/') | Some(b'\\')) {
                return Some(1usize.saturating_add(mid.len()).saturating_add(1));
            }
        }
    }
    None
}

fn scrub_surface_user_path_percent_aware(raw: &str) -> String {
    let (decoded, orig_starts) = scroll_decode_percent_with_spans(raw);
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let dec_bytes = decoded.as_bytes();
    let mut i = 0usize;
    while i < dec_bytes.len() {
        let Some(rest) = decoded.get(i..) else {
            break;
        };
        if let Some(prefix) = ["C:\\Users\\", "c:\\Users\\"]
            .iter()
            .find(|p| rest.starts_with(*p))
        {
            let after = i.saturating_add(prefix.len());
            let end = decoded
                .get(after..)
                .and_then(|s| s.find(|c: char| c == '\\' || c == '/' || c.is_whitespace()))
                .map(|off| after.saturating_add(off))
                .unwrap_or(decoded.len());
            spans.push((i, end));
            i = end;
            continue;
        }
        if let Some(pfx_len) = scroll_match_unix_user_prefix(rest) {
            let after = i.saturating_add(pfx_len);
            let end = decoded
                .get(after..)
                .and_then(|s| s.find(|c: char| c == '\\' || c == '/' || c.is_whitespace()))
                .map(|off| after.saturating_add(off))
                .unwrap_or(decoded.len());
            spans.push((i, end));
            i = end;
            continue;
        }
        let is_root = matches!(dec_bytes.get(i), Some(b'/') | Some(b'\\'))
            && dec_bytes
                .get(i.saturating_add(1)..i.saturating_add(5))
                .is_some_and(|w| w.eq_ignore_ascii_case(b"root"));
        if is_root {
            let after = i.saturating_add(5);
            let next_ch = decoded.get(after..).and_then(|s| s.chars().next());
            if matches!(next_ch, Some('/') | Some('\\')) {
                let end = decoded
                    .get(after..)
                    .and_then(|tail| {
                        tail.find(|c: char| {
                            c.is_whitespace()
                                || matches!(c, '\'' | '"' | ')' | ']' | '}' | ',' | ';')
                        })
                    })
                    .map(|off| after.saturating_add(off))
                    .unwrap_or(decoded.len());
                spans.push((i, end));
                i = end;
                continue;
            }
            let is_boundary = match next_ch {
                None => true,
                Some(c) => !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-')),
            };
            if is_boundary {
                spans.push((i, after));
                i = after;
                continue;
            }
        }
        let Some(ch) = rest.chars().next() else {
            break;
        };
        i = i.saturating_add(ch.len_utf8());
    }
    if spans.is_empty() {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let mut cursor = 0usize;
    for (d_start, d_end) in spans {
        let o_start = orig_starts.get(d_start).copied().unwrap_or(raw.len());
        let o_end = orig_starts.get(d_end).copied().unwrap_or(raw.len());
        if o_start < cursor || o_end < o_start {
            continue;
        }
        if let Some(chunk) = raw.get(cursor..o_start) {
            out.push_str(chunk);
        }
        out.push_str("user");
        cursor = o_end;
    }
    if let Some(tail) = raw.get(cursor..) {
        out.push_str(tail);
    }
    out
}

/// Strip control, whitespace, and BiDi override characters from a surface label.
fn scrub_surface_user_path(raw: &str) -> String {
    if raw.contains('%') || raw.contains('\\') || raw.contains('&') {
        return scrub_surface_user_path_percent_aware(raw);
    }
    let mut out = raw.to_string();
    for prefix in [
        "/home/",
        "/Users/",
        "/run/media/",
        "/media/",
        "C:\\Users\\",
        "c:\\Users\\",
    ] {
        while let Some(idx) = out.find(prefix) {
            let after = idx + prefix.len();
            let sep = if prefix.contains('\\') { '\\' } else { '/' };
            let end = out[after..]
                .find(|c: char| c == sep || c == '/' || c.is_whitespace())
                .map(|off| after + off)
                .unwrap_or(out.len());
            out.replace_range(idx..end, "user");
        }
    }
    let mut final_out = String::with_capacity(out.len());
    let mut i = 0usize;
    let bytes = out.as_bytes();
    while i < bytes.len() {
        let is_root = bytes
            .get(i..i.saturating_add(5))
            .is_some_and(|w| w.eq_ignore_ascii_case(b"/root"));
        if is_root {
            let after = i.saturating_add(5);
            let next_ch = out.get(after..).and_then(|s| s.chars().next());
            if matches!(next_ch, Some('/') | Some('\\')) {
                let end = out
                    .get(after..)
                    .and_then(|tail| {
                        tail.find(|c: char| {
                            c.is_whitespace()
                                || matches!(c, '\'' | '"' | ')' | ']' | '}' | ',' | ';')
                        })
                    })
                    .map(|off| after.saturating_add(off))
                    .unwrap_or(out.len());
                final_out.push_str("user");
                i = end;
                continue;
            }
            let is_boundary = match next_ch {
                None => true,
                Some(c) => !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-')),
            };
            if is_boundary {
                final_out.push_str("user");
                i = after;
                continue;
            }
        }
        let Some(ch) = out.get(i..).and_then(|s| s.chars().next()) else {
            break;
        };
        final_out.push(ch);
        i = i.saturating_add(ch.len_utf8());
    }
    final_out
}

pub fn sanitize_surface_name(surface: &str) -> String {
    let scrubbed = scrub_surface_user_path(surface);
    let mut out = String::new();
    for ch in scrubbed.chars() {
        if ch.is_control()
            || ch.is_whitespace()
            || ch == '/'
            || ch == '\\'
            || matches!(
                ch,
                '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
            )
        {
            continue;
        }
        if out.len() + ch.len_utf8() > MAX_SURFACE_LABEL_BYTES {
            break;
        }
        out.push(ch);
    }
    if out.is_empty() {
        "unknown".to_string()
    } else {
        out
    }
}

/// Convert an elapsed duration to microseconds, saturating at `u64::MAX`.
pub fn elapsed_us_clamped(d: Duration) -> u64 {
    u64::try_from(d.as_micros()).unwrap_or(u64::MAX)
}

/// Advance the idle tick counter with saturation; returns `(next_ticks, should_flush)`.
pub fn next_idle_ticks(cur: u32) -> (u32, bool) {
    let next = cur.saturating_add(1);
    if next >= IDLE_FLUSH_TICKS {
        (0, true)
    } else {
        (next, false)
    }
}

/// Maximum single-step scroll delta accepted from USB/touchpad input hardware.
pub const MAX_SCROLL_STEP_DELTA: f64 = 4096.0;

/// Reject NaN/Inf and clamp extreme scroll deltas to `[-MAX_SCROLL_STEP_DELTA, MAX_SCROLL_STEP_DELTA]`.
pub fn clamp_scroll_delta(delta: f64) -> f64 {
    if !delta.is_finite() {
        return 0.0;
    }
    delta.clamp(-MAX_SCROLL_STEP_DELTA, MAX_SCROLL_STEP_DELTA)
}

/// Clamp a viewport scroll offset safely when display/page geometry is unsettled or non-finite.
pub fn clamp_viewport_offset(offset: f64, upper: f64, page_size: f64) -> f64 {
    if !offset.is_finite() || !upper.is_finite() || !page_size.is_finite() {
        return 0.0;
    }
    let max_offset = (upper - page_size).max(0.0);
    offset.clamp(0.0, max_offset)
}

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

    let safe_surface = Rc::new(sanitize_surface_name(surface));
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
        let (recorder, active, moved, idle_ticks, safe_surface) = (
            recorder.clone(),
            active.clone(),
            moved.clone(),
            idle_ticks.clone(),
            safe_surface.clone(),
        );
        scroll.add_tick_callback(move |_, _| {
            if active.get() {
                if moved.replace(false) {
                    let ts = elapsed_us_clamped(origin.elapsed());
                    recorder.borrow_mut().record_us(ts);
                    idle_ticks.set(0);
                } else {
                    let (next, flush) = next_idle_ticks(idle_ticks.get());
                    if flush {
                        active.set(false);
                        idle_ticks.set(0);
                        let mut rec = recorder.borrow_mut();
                        if let Some(summary) = rec.summary() {
                            println!("{}", summary.format_line(&safe_surface));
                        }
                        rec.reset();
                    } else {
                        idle_ticks.set(next);
                    }
                }
            }
            gtk::glib::ControlFlow::Continue
        });
    }

    scroll.connect_unmap(move |_| {
        let mut rec = recorder.borrow_mut();
        if let Some(summary) = rec.summary() {
            println!("{}", summary.format_line(&safe_surface));
        }
        rec.reset();
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elapsed_us_and_idle_ticks_saturate_cleanly() {
        assert_eq!(elapsed_us_clamped(Duration::from_micros(16_667)), 16_667);
        assert_eq!(elapsed_us_clamped(Duration::MAX), u64::MAX);
        assert_eq!(next_idle_ticks(0), (1, false));
        assert_eq!(next_idle_ticks(IDLE_FLUSH_TICKS - 1), (0, true));
        assert_eq!(next_idle_ticks(u32::MAX), (0, true));
        assert_eq!(sanitize_surface_name("files\n\u{202E}list"), "fileslist");
        assert_eq!(sanitize_surface_name("   "), "unknown");
        assert_eq!(
            sanitize_surface_name(&"a".repeat(MAX_SURFACE_LABEL_BYTES + 16)).len(),
            MAX_SURFACE_LABEL_BYTES
        );
    }

    #[test]
    fn baremetal_scroll_delta_and_viewport_bounds_fail_closed() {
        assert_eq!(clamp_scroll_delta(f64::NAN), 0.0);
        assert_eq!(clamp_scroll_delta(f64::INFINITY), 0.0);
        assert_eq!(clamp_scroll_delta(f64::NEG_INFINITY), 0.0);
        assert_eq!(clamp_scroll_delta(1.0e9), MAX_SCROLL_STEP_DELTA);
        assert_eq!(clamp_scroll_delta(-1.0e9), -MAX_SCROLL_STEP_DELTA);
        assert_eq!(clamp_scroll_delta(48.5), 48.5);

        assert_eq!(clamp_viewport_offset(f64::NAN, 1000.0, 200.0), 0.0);
        assert_eq!(clamp_viewport_offset(50.0, f64::INFINITY, 200.0), 0.0);
        assert_eq!(clamp_viewport_offset(-20.0, 1000.0, 200.0), 0.0);
        assert_eq!(clamp_viewport_offset(950.0, 1000.0, 200.0), 800.0);
        assert_eq!(clamp_viewport_offset(50.0, 100.0, 400.0), 0.0);
    }

    #[test]
    fn sanitize_surface_name_scrubs_user_paths_and_separators() {
        let cleaned = sanitize_surface_name("/home/alice/docs/scroll");
        assert!(!cleaned.contains("alice"));
        assert!(!cleaned.contains('/'));
        let win_cleaned = sanitize_surface_name("C:\\Users\\bob\\Desktop");
        assert!(!win_cleaned.contains("bob"));
        assert!(!win_cleaned.contains('\\'));
        let root_cleaned = sanitize_surface_name("/ROOT/docs/scroll");
        assert!(!root_cleaned.to_ascii_lowercase().contains("root"));
        assert!(root_cleaned.starts_with("user"));
        let bare_root = sanitize_surface_name("/root");
        assert_eq!(bare_root, "user");
        assert_eq!(sanitize_surface_name("/root!"), "user!");
        assert_eq!(sanitize_surface_name("/ROOT?"), "user?");
        for ch in ['}', '&', '=', '#', '@', '%', '+', '*', '~'] {
            let sample = format!("/root{ch}");
            let expected = format!("user{ch}");
            assert_eq!(sanitize_surface_name(&sample), expected);
        }
        assert!(sanitize_surface_name("/root-cert.pem").contains("root-cert.pem"));
        assert!(!sanitize_surface_name("/home%2Falice/x").contains("alice"));
        assert!(!sanitize_surface_name("/home%2falice/x").contains("alice"));
        assert!(!sanitize_surface_name("%2Fhome%2Falice/x").contains("alice"));
        assert!(!sanitize_surface_name("file:///%72oot/secret.txt")
            .to_ascii_lowercase()
            .contains("root"));
        assert!(sanitize_surface_name("file:///%72ootfs/etc/os-release").contains("%72ootfs"));
        assert!(!sanitize_surface_name("/home%252Falice/x").contains("alice"));
        assert!(!sanitize_surface_name("/home%252falice/x").contains("alice"));
        assert!(!sanitize_surface_name("%252Fhome%252Falice/x").contains("alice"));
        assert!(!sanitize_surface_name("file:///%2572oot/secret.txt")
            .to_lowercase()
            .contains("%2572oot"));
        assert!(sanitize_surface_name("file:///%2572ootfs/etc/os-release").contains("%2572ootfs"));
        assert_eq!(
            scrub_surface_user_path("%252Frootfs/etc/os-release"),
            "%252Frootfs/etc/os-release"
        );
        assert_eq!(
            scrub_surface_user_path("file:///%2572ootfs/etc/os-release"),
            "file:///%2572ootfs/etc/os-release"
        );
        assert_eq!(
            sanitize_surface_name("%252Froot-cert.pem"),
            "%252Froot-cert.pem"
        );
        assert_eq!(scrub_surface_user_path("100%2525 ok"), "100%2525 ok");
        assert!(!scrub_surface_user_path("/home%5Calice/x").contains("alice"));
        assert!(!scrub_surface_user_path("/home%5calice/x").contains("alice"));
        assert!(!scrub_surface_user_path("%5Chome%5Calice%5Cx").contains("alice"));
        assert!(!scrub_surface_user_path("file:///%5Croot%5Csecret.txt")
            .to_lowercase()
            .contains("%5croot"));
        assert!(!scrub_surface_user_path("/home%255Calice/x").contains("alice"));
        assert_eq!(scrub_surface_user_path("/%5Crootfs"), "/%5Crootfs");
        assert_eq!(scrub_surface_user_path("/rootfs%5Cetc"), "/rootfs%5Cetc");
        assert!(sanitize_surface_name("%2Froot-cert.pem").contains("%2Froot-cert.pem"));
        let rootfs_cleaned = sanitize_surface_name("/rootfs/etc/os-release");
        assert!(rootfs_cleaned.contains("rootfs"));
    }

    #[test]
    fn scrub_surface_user_path_redacts_unicode_and_entity_separators_and_preserves_rootfs() {
        for sample in [
            "/home%u005calice/x",
            "/home%u002falice/x",
            "/home&#92;alice/x",
            "/home&bsol;alice/x",
        ] {
            let out = scrub_surface_user_path(sample);
            assert!(
                !out.to_lowercase().contains("alice"),
                "leaked alice in {sample}: {out}"
            );
        }
        for sample in [
            "/root%u005csecret.txt",
            "/root&#92;secret.txt",
            "/root&bsol;secret.txt",
        ] {
            let out = scrub_surface_user_path(sample);
            assert!(
                !out.to_lowercase().contains("secret.txt"),
                "leaked secret.txt in {sample}: {out}"
            );
        }
        for keep in [
            "/rootfs",
            "/root-cert.pem",
            r"/rootfs\etc",
            "/rootfs%u005cetc",
            "/rootfs&#92;etc",
        ] {
            assert_eq!(scrub_surface_user_path(keep), keep);
        }
    }

    #[test]
    fn scrub_surface_user_path_redacts_literal_backslash_paths_and_preserves_rootfs() {
        for sample in [
            r"/home\alice/x",
            r"/home\alice\Documents\notes.txt",
            r"\home\alice\x",
            r"/Users\alice\x",
            r"\Users\alice\x",
        ] {
            let out = scrub_surface_user_path(sample);
            assert!(!out.contains("alice"), "leaked username in {sample}: {out}");
            assert!(out.contains("user"), "missing redaction in {sample}: {out}");
        }
        let root_out = scrub_surface_user_path(r"/root\secret.txt");
        assert!(!root_out.contains("/root"), "leaked /root: {root_out}");
        assert!(
            !root_out.to_lowercase().contains("secret.txt"),
            "leaked trailing filename: {root_out}"
        );
        assert!(root_out.contains("user"), "missing redaction: {root_out}");
        let root_file_out = scrub_surface_user_path(r"file:///root\secret.txt");
        assert!(
            !root_file_out.to_lowercase().contains("secret.txt"),
            "leaked trailing filename in file URI: {root_file_out}"
        );
        assert_eq!(scrub_surface_user_path("/rootfs"), "/rootfs");
        assert_eq!(scrub_surface_user_path("/root-cert.pem"), "/root-cert.pem");
        assert_eq!(scrub_surface_user_path(r"/rootfs\etc"), r"/rootfs\etc");
    }
}
