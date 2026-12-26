// SPDX-License-Identifier: MPL-2.0
//! Pure-Rust calendar grid and bounded plain-text notification/status tray model.
//!
//! No GTK and no network access, so all calendar math and notification history rules are
//! unit-tested without a display.

use std::collections::VecDeque;

use crate::text;

/// Maximum number of retained recent notifications in the tray history.
pub const MAX_TRAY_ITEMS: usize = 16;
/// Maximum raw byte length accepted for any single tray notification field.
pub const MAX_TRAY_INPUT_BYTES: usize = 1024;

/// Short two-letter weekday headers (Sunday through Saturday).
pub const WEEKDAY_HEADERS: [&str; 7] = ["Su", "Mo", "Tu", "We", "Th", "Fr", "Sa"];

/// Calendar date (proleptic Gregorian, year 1..=9999, month 1..=12, day 1..=31).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CalendarDate {
    pub year: i32,
    pub month: u8,
    pub day: u8,
}

impl CalendarDate {
    pub fn new(year: i32, month: u8, day: u8) -> Option<Self> {
        if !(1..=9999).contains(&year) || !(1..=12).contains(&month) {
            return None;
        }
        let max_day = days_in_month(year, month);
        if day == 0 || day > max_day {
            return None;
        }
        Some(Self { year, month, day })
    }
}

pub fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

pub fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

pub fn month_name(month: u8) -> &'static str {
    match month {
        1 => "January",
        2 => "February",
        3 => "March",
        4 => "April",
        5 => "May",
        6 => "June",
        7 => "July",
        8 => "August",
        9 => "September",
        10 => "October",
        11 => "November",
        12 => "December",
        _ => "",
    }
}

/// Day of week for a Gregorian date: 0 = Sunday, 1 = Monday, ..., 6 = Saturday.
/// Uses Sakamoto's algorithm.
pub fn weekday_sunday0(year: i32, month: u8, day: u8) -> u8 {
    const OFFSETS: [i32; 12] = [0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4];
    let m = usize::from(month.clamp(1, 12));
    let y = if month < 3 { year - 1 } else { year };
    let offset = OFFSETS.get(m - 1).copied().unwrap_or(0);
    let w = (y + y / 4 - y / 100 + y / 400 + offset + i32::from(day)).rem_euclid(7);
    u8::try_from(w).unwrap_or(0)
}

/// Shift `(year, month)` by `delta` months (`-1` for previous, `+1` for next), clamped to 1..=9999.
pub fn shift_month(year: i32, month: u8, delta: i32) -> (i32, u8) {
    let total = year
        .saturating_mul(12)
        .saturating_add(i32::from(month.clamp(1, 12)) - 1)
        .saturating_add(delta);
    let min_total = 12; // 0001-01
    let max_total = 9999 * 12 + 11; // 9999-12
    let clamped = total.clamp(min_total, max_total);
    (clamped / 12, u8::try_from(clamped % 12 + 1).unwrap_or(1))
}

/// 6-week (42-cell) calendar grid for a single month.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MonthGrid {
    pub year: i32,
    pub month: u8,
    pub heading: String,
    pub today_day: Option<u8>,
    pub cells: [Option<u8>; 42],
}

impl MonthGrid {
    pub fn build(year: i32, month: u8, today: Option<CalendarDate>) -> Self {
        let m = month.clamp(1, 12);
        let first_w = usize::from(weekday_sunday0(year, m, 1));
        let days = days_in_month(year, m);
        let mut cells = [None; 42];
        for d in 1..=days {
            let idx = first_w + (usize::from(d) - 1);
            if let Some(cell) = cells.get_mut(idx) {
                *cell = Some(d);
            }
        }
        let today_day = today.and_then(|t| {
            if t.year == year && t.month == m {
                Some(t.day)
            } else {
                None
            }
        });
        Self {
            year,
            month: m,
            heading: format!("{} {}", month_name(m), year),
            today_day,
            cells,
        }
    }
}

/// Source category for a plain-text tray notification item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TraySource {
    Notice,
    #[allow(dead_code)]
    System,
}

/// One plain-text notification stored in the tray history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrayItem {
    pub id: u64,
    pub title: String,
    pub detail: String,
    pub time_text: String,
    pub source: TraySource,
}

/// Bounded in-memory notification history for the taskbar tray.
#[derive(Debug, Default)]
pub struct TrayHistory {
    next_id: u64,
    items: VecDeque<TrayItem>,
}

impl TrayHistory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a new plain-text notification. Empty titles are ignored; consecutive duplicates are
    /// collapsed; history is capped at `MAX_TRAY_ITEMS` (newest first).
    pub fn push(
        &mut self,
        title: &str,
        detail: &str,
        time_text: &str,
        source: TraySource,
    ) -> Option<u64> {
        if title.trim().is_empty()
            || title.len() > MAX_TRAY_INPUT_BYTES
            || detail.len() > MAX_TRAY_INPUT_BYTES
            || time_text.len() > MAX_TRAY_INPUT_BYTES
            || title.contains('\0')
            || detail.contains('\0')
            || time_text.contains('\0')
            || time_text.chars().any(|c| c.is_control())
        {
            return None;
        }
        let clean_title = text::clean(title, 80);
        if clean_title.is_empty() {
            return None;
        }
        let clean_detail = text::clean(detail, 180);
        let clean_time = text::clean(time_text, 24);
        if let Some(front) = self.items.front() {
            if front.title == clean_title && front.detail == clean_detail && front.source == source
            {
                return Some(front.id);
            }
        }
        self.next_id = self.next_id.saturating_add(1);
        let id = self.next_id;
        if self.items.len() >= MAX_TRAY_ITEMS {
            self.items.pop_back();
        }
        self.items.push_front(TrayItem {
            id,
            title: clean_title,
            detail: clean_detail,
            time_text: clean_time,
            source,
        });
        Some(id)
    }

    pub fn dismiss(&mut self, id: u64) -> bool {
        let before = self.items.len();
        self.items.retain(|it| it.id != id);
        self.items.len() != before
    }

    pub fn clear(&mut self) {
        self.items.clear();
    }

    pub fn items(&self) -> Vec<TrayItem> {
        self.items.iter().cloned().collect()
    }

    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

/// Plain-text status snapshot rendered inside the tray flyout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrayStatus {
    pub time_text: String,
    pub date_text: String,
    pub security_line: String,
    pub security_detail: Option<String>,
    pub theme_line: String,
    pub privacy_line: Option<String>,
    pub privacy_detail: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leap_years_and_month_lengths() {
        assert!(is_leap_year(2024));
        assert!(!is_leap_year(2026));
        assert!(is_leap_year(2000));
        assert!(!is_leap_year(1900));
        assert_eq!(days_in_month(2024, 2), 29);
        assert_eq!(days_in_month(2026, 2), 28);
        assert_eq!(days_in_month(2026, 12), 31);
        assert_eq!(days_in_month(2026, 4), 30);
    }

    #[test]
    fn known_weekdays_and_month_grid() {
        // 2026-12-23 is Wednesday (3); 2026-12-01 is Tuesday (2).
        assert_eq!(weekday_sunday0(2026, 12, 23), 3);
        assert_eq!(weekday_sunday0(2026, 12, 1), 2);
        // 2024-02-29 is Thursday (4).
        assert_eq!(weekday_sunday0(2024, 2, 29), 4);

        let today = CalendarDate::new(2026, 12, 23).unwrap();
        let grid = MonthGrid::build(2026, 12, Some(today));
        assert_eq!(grid.heading, "December 2026");
        assert_eq!(grid.today_day, Some(23));
        assert_eq!(grid.cells[0], None);
        assert_eq!(grid.cells[1], None);
        assert_eq!(grid.cells[2], Some(1));
        assert_eq!(grid.cells[32], Some(31));
        assert_eq!(grid.cells[33], None);
        let count = grid.cells.iter().filter(|c| c.is_some()).count();
        assert_eq!(count, 31);
    }

    #[test]
    fn shift_month_wraps_years_cleanly() {
        assert_eq!(shift_month(2026, 12, 1), (2027, 1));
        assert_eq!(shift_month(2026, 1, -1), (2025, 12));
        assert_eq!(shift_month(2026, 6, 0), (2026, 6));
    }

    #[test]
    fn tray_history_is_bounded_sanitized_and_dismissable() {
        let mut h = TrayHistory::new();
        assert!(h.is_empty());
        assert_eq!(
            h.push("   \n\t", "ignored", "11:00", TraySource::Notice),
            None
        );

        let id1 = h
            .push(
                "<b>Notice</b>\nLine",
                "Details\twith\x07control",
                "11:24",
                TraySource::Notice,
            )
            .unwrap();
        assert_eq!(
            h.push(
                "<b>Notice</b>\nLine",
                "Details\twith\x07control",
                "11:25",
                TraySource::Notice
            ),
            Some(id1)
        );
        assert_eq!(h.len(), 1);
        let item = &h.items()[0];
        assert!(!item.title.contains('\n'));
        assert!(!item.detail.contains('\x07'));

        for i in 0..(MAX_TRAY_ITEMS + 5) {
            h.push(&format!("Item {i}"), "ok", "11:25", TraySource::System);
        }
        assert_eq!(h.len(), MAX_TRAY_ITEMS);
        assert!(h.dismiss(h.items()[0].id));
        assert_eq!(h.len(), MAX_TRAY_ITEMS - 1);
        h.clear();
        assert!(h.is_empty());
    }

    #[test]
    fn rejects_nul_oversized_tray_inputs_and_saturates_shift_month() {
        let mut h = TrayHistory::new();
        assert_eq!(
            h.push("Bad\0Title", "ok", "12:00", TraySource::Notice),
            None
        );
        let huge = "a".repeat(MAX_TRAY_INPUT_BYTES + 1);
        assert_eq!(h.push(&huge, "ok", "12:00", TraySource::Notice), None);
        assert_eq!(h.push("   ", "ok", "12:00", TraySource::Notice), None);
        assert_eq!(h.push("Title", "ok", "12:00\n", TraySource::Notice), None);
        assert_eq!(shift_month(i32::MAX, 12, 100), (9999, 12));
        assert_eq!(shift_month(i32::MIN, 1, -100), (1, 1));
    }

    #[test]
    fn shift_month_and_weekday_handle_boundaries_without_panicking() {
        assert_eq!(shift_month(2026, 12, 1), (2027, 1));
        assert_eq!(shift_month(2026, 1, -1), (2025, 12));
        assert!(weekday_sunday0(2026, 12, 26) < 7);
        assert!(weekday_sunday0(2026, 0, 1) < 7);
    }
}
