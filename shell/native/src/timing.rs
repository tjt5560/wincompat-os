// SPDX-License-Identifier: MPL-2.0
//! Bounded frame-timing recorder for Phase 3 Exit 4 (60 fps momentum scrolling).
//! Pure Rust, no GTK, no network, no unsafe code.

/// Target frame budget at 60 fps in microseconds (16.667 ms).
pub const FRAME_BUDGET_US: u64 = 16_667;
/// Gaps longer than this (250 ms) indicate idle time between scroll gestures, not a slow frame.
pub const IDLE_GAP_US: u64 = 250_000;
/// Hard cap on stored frame deltas so a long session cannot grow memory unboundedly.
pub const MAX_SAMPLES: usize = 4096;
/// Maximum length of a sanitized timing surface token.
pub const MAX_SURFACE_LABEL_BYTES: usize = 64;
/// Maximum input bytes scanned by `sanitize_surface_label()`.
pub const MAX_SURFACE_INPUT_BYTES: usize = 256;

/// Sanitize a surface label to a safe single-line ASCII token.
pub fn sanitize_surface_label(raw: &str) -> String {
    let bounded = if raw.len() <= MAX_SURFACE_INPUT_BYTES {
        raw
    } else {
        let mut end = MAX_SURFACE_INPUT_BYTES;
        while end > 0 && !raw.is_char_boundary(end) {
            end -= 1;
        }
        &raw[..end]
    };
    let out: String = bounded
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(MAX_SURFACE_LABEL_BYTES)
        .collect();
    let trimmed = out.trim_start_matches('.');
    if trimmed.is_empty() {
        "unknown".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Opt-in environment flag: silent unless `WCOS_FRAME_TIMING=1`.
pub fn is_enabled() -> bool {
    std::env::var("WCOS_FRAME_TIMING").as_deref() == Ok("1")
}

#[derive(Clone, Debug, PartialEq)]
pub struct FrameSummary {
    pub frames: usize,
    pub dropped: usize,
    pub avg_fps: f64,
    pub p50_us: u64,
    pub p95_us: u64,
    pub p99_us: u64,
    pub max_us: u64,
    pub total_us: u64,
}

impl FrameSummary {
    /// Reference 60 fps threshold: average >= 55 fps and p95 <= 20 ms.
    pub fn meets_60fps_target(&self) -> bool {
        self.avg_fps.is_finite() && self.frames > 0 && self.avg_fps >= 55.0 && self.p95_us <= 20_000
    }

    /// Stable machine-readable summary line for Phase 3 Exit 4 smoke checks.
    pub fn format_line(&self, surface: &str) -> String {
        let safe_surface = sanitize_surface_label(surface);
        let safe_fps = if self.avg_fps.is_finite() && self.avg_fps >= 0.0 {
            self.avg_fps
        } else {
            0.0
        };
        format!(
            "WCOS-FRAME-TIMING surface={} frames={} fps={:.1} p50_ms={:.2} p95_ms={:.2} p99_ms={:.2} max_ms={:.2} dropped={} target={}",
            safe_surface,
            self.frames,
            safe_fps,
            self.p50_us as f64 / 1000.0,
            self.p95_us as f64 / 1000.0,
            self.p99_us as f64 / 1000.0,
            self.max_us as f64 / 1000.0,
            self.dropped,
            if self.meets_60fps_target() { "ok" } else { "slow" },
        )
    }
}

#[derive(Default)]
pub struct FrameRecorder {
    last_ts_us: Option<u64>,
    deltas_us: Vec<u64>,
}

impl FrameRecorder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record one monotonic compositor frame timestamp in microseconds.
    pub fn record_us(&mut self, ts_us: u64) {
        if let Some(prev) = self.last_ts_us {
            if ts_us <= prev {
                return;
            }
            let dt = ts_us - prev;
            if dt <= IDLE_GAP_US {
                if self.deltas_us.len() >= MAX_SAMPLES {
                    self.deltas_us.remove(0);
                }
                self.deltas_us.push(dt);
            }
        }
        self.last_ts_us = Some(ts_us);
    }

    pub fn reset(&mut self) {
        self.last_ts_us = None;
        self.deltas_us.clear();
    }

    pub fn summary(&self) -> Option<FrameSummary> {
        if self.deltas_us.is_empty() {
            return None;
        }
        let mut sorted = self.deltas_us.clone();
        sorted.sort_unstable();
        let n = sorted.len();
        let total_us: u64 = sorted.iter().copied().fold(0u64, u64::saturating_add);
        let avg_fps = if total_us > 0 {
            (n as f64) * 1_000_000.0 / (total_us as f64)
        } else {
            0.0
        };
        let pct = |num: usize, den: usize| -> u64 {
            let idx = (n.saturating_mul(num).saturating_sub(1)) / den;
            sorted
                .get(idx)
                .or_else(|| sorted.last())
                .copied()
                .unwrap_or(0)
        };
        let dropped = sorted
            .iter()
            .filter(|&&dt| dt > FRAME_BUDGET_US + 1_000)
            .count();
        Some(FrameSummary {
            frames: n,
            dropped,
            avg_fps,
            p50_us: pct(50, 100),
            p95_us: pct(95, 100),
            p99_us: pct(99, 100),
            max_us: sorted.last().copied().unwrap_or(0),
            total_us,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_single_timestamp_produce_no_summary() {
        let mut r = FrameRecorder::new();
        assert_eq!(r.summary(), None);
        r.record_us(1_000_000);
        assert_eq!(r.summary(), None);
    }

    #[test]
    fn steady_60fps_meets_target_and_formats_cleanly() {
        let mut r = FrameRecorder::new();
        let mut ts = 1_000_000;
        for _ in 0..=60 {
            r.record_us(ts);
            ts += FRAME_BUDGET_US;
        }
        let s = r.summary().unwrap();
        assert_eq!(s.frames, 60);
        assert_eq!(s.dropped, 0);
        assert!(s.meets_60fps_target());
        assert!((s.avg_fps - 60.0).abs() < 0.2);
        let line = s.format_line("files");
        assert!(line.starts_with("WCOS-FRAME-TIMING surface=files frames=60 fps=60.0 "));
        assert!(line.ends_with(" dropped=0 target=ok"));
    }

    #[test]
    fn jank_idle_gaps_non_monotonic_and_cap_are_handled() {
        let mut r = FrameRecorder::new();
        r.record_us(100_000);
        // Non-monotonic / duplicate timestamps ignored.
        r.record_us(100_000);
        r.record_us(50_000);
        // 19 steady 60fps frames + 1 slow 40ms jank frame.
        let mut ts = 100_000;
        for _ in 0..19 {
            ts += 16_667;
            r.record_us(ts);
        }
        ts += 40_000;
        r.record_us(ts);
        // Idle pause > 250ms is skipped, then one more steady frame.
        ts += 500_000;
        r.record_us(ts);
        ts += 16_667;
        r.record_us(ts);

        let s = r.summary().unwrap();
        assert_eq!(s.frames, 21);
        assert_eq!(s.dropped, 1);
        assert_eq!(s.p50_us, 16_667);
        assert_eq!(s.max_us, 40_000);
        assert!(!s.meets_60fps_target() || s.p95_us <= 20_000);

        // Cap check.
        r.reset();
        let mut t = 0;
        for _ in 0..=(MAX_SAMPLES + 50) {
            r.record_us(t);
            t += 16_000;
        }
        assert_eq!(r.summary().unwrap().frames, MAX_SAMPLES);
    }

    #[test]
    fn non_finite_fps_and_injected_surface_labels_fail_closed() {
        let bad = FrameSummary {
            frames: 10,
            dropped: 0,
            avg_fps: f64::INFINITY,
            p50_us: 16_000,
            p95_us: 16_000,
            p99_us: 16_000,
            max_us: 16_000,
            total_us: 160_000,
        };
        assert!(!bad.meets_60fps_target());
        let line = bad.format_line("files\nWCOS-FAKE=1");
        assert!(!line.contains('\n'));
        assert!(line.contains("fps=0.0"));
        assert!(line.ends_with("target=slow"));
        assert_eq!(sanitize_surface_label("\x00\x07\n"), "unknown");
        assert_eq!(sanitize_surface_label("..."), "unknown");
        let huge = format!("{}{}", "!".repeat(MAX_SURFACE_INPUT_BYTES + 32), "tail");
        assert_eq!(sanitize_surface_label(&huge), "unknown");
    }

    #[test]
    fn format_line_strips_paths_and_control_chars_from_surface_label() {
        let s = FrameSummary {
            frames: 60,
            dropped: 0,
            avg_fps: f64::NAN,
            p50_us: 16_000,
            p95_us: 17_000,
            p99_us: 18_000,
            max_us: 19_000,
            total_us: 1_000_000,
        };
        let line = s.format_line("/home/alice/\x1b[31mbar\n");
        assert!(!line.contains('/'));
        assert!(!line.contains('\x1b'));
        assert!(!line.contains('\n'));
        assert!(line.contains("fps=0.0"));
        assert!(!s.meets_60fps_target());
    }
}
