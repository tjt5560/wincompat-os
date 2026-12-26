// SPDX-License-Identifier: MPL-2.0
//! Phase 7 Tier 1: Universal command palette (P7-03) and Windows-words search (P7-06).
//!
//! Pure Rust, zero GTK, zero network, zero unsafe code. Evaluated synchronously on
//! Start search queries to surface instant math answers, offline unit conversions,
//! quick command jumps, and familiar Windows-term-to-WCOS translations before any
//! optional web search row.

/// Maximum accepted query byte length for palette evaluation.
use crate::text;
use crate::theme::Theme;

pub const MAX_PALETTE_QUERY_BYTES: usize = 256;
/// Maximum number of palette results returned for a single query.
pub const MAX_PALETTE_RESULTS: usize = 8;
/// Maximum recursion depth for inline arithmetic parsing.
const MAX_MATH_DEPTH: usize = 32;

fn is_valid_palette_query(raw: &str) -> bool {
    let trimmed = raw.trim();
    !trimmed.is_empty()
        && trimmed.len() <= MAX_PALETTE_QUERY_BYTES
        && !raw.contains('\0')
        && !raw.chars().any(|c| c.is_control())
}

/// Action performed when a user activates a palette result row in Start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PaletteAction {
    /// Copy a computed result (math or unit conversion) to the clipboard.
    CopyText(String),
    /// Jump to a WCOS Settings section by slug.
    OpenSettings(String),
    /// Open WCOS Personalization (themes, wallpapers, reduce motion).
    OpenPersonalization,
    /// Open WCOS Security Center.
    OpenSecurity,
    /// Open WCOS Compatibility Center.
    OpenCenter,
    /// Open WCOS Files (`wcos-explorer`).
    OpenFiles,
    /// Open WCOS Keyboard Shortcuts help.
    OpenShortcuts,
}

/// One instant row rendered at the top of Start search results.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaletteResult {
    pub title: String,
    pub subtitle: String,
    pub action: PaletteAction,
}

/// Clean-room mapping from a familiar Windows term to its WCOS equivalent (P7-06).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowsWordEntry {
    pub windows_term: &'static str,
    pub wcos_label: &'static str,
    pub target_kind: &'static str,
    pub target_slug: &'static str,
    pub keywords: &'static [&'static str],
}

/// Clean-room Windows-words dictionary (P7-06). Zero vendor code or trademarks;
/// maps everyday terms users type when migrating to WCOS.
pub const WINDOWS_WORDS: &[WindowsWordEntry] = &[
    WindowsWordEntry {
        windows_term: "Control Panel",
        wcos_label: "Settings",
        target_kind: "settings",
        target_slug: "general",
        keywords: &["control panel", "cpl", "system settings", "preferences"],
    },
    WindowsWordEntry {
        windows_term: "File Explorer",
        wcos_label: "Files",
        target_kind: "files",
        target_slug: "files",
        keywords: &[
            "file explorer",
            "this pc",
            "my computer",
            "folders",
            "drives",
        ],
    },
    WindowsWordEntry {
        windows_term: "Recycle Bin",
        wcos_label: "Files — Trash",
        target_kind: "files",
        target_slug: "trash",
        keywords: &["recycle bin", "trash", "deleted files"],
    },
    WindowsWordEntry {
        windows_term: "Security & Antivirus",
        wcos_label: "Security Center",
        target_kind: "security",
        target_slug: "security",
        keywords: &[
            "antivirus",
            "virus",
            "threat",
            "firewall",
            "quarantine",
            "scan",
            "malware",
            "security center",
        ],
    },
    WindowsWordEntry {
        windows_term: "Add or Remove Programs",
        wcos_label: "Compatibility Center — Apps",
        target_kind: "center",
        target_slug: "apps",
        keywords: &[
            "add or remove programs",
            "apps and features",
            "uninstall",
            "programs and features",
            "appwiz",
        ],
    },
    WindowsWordEntry {
        windows_term: "Personalize & Wallpaper",
        wcos_label: "Personalization (Aurora, Glass Silk, Dusk Ridges)",
        target_kind: "personalization",
        target_slug: "personalization",
        keywords: &[
            "wallpaper",
            "personalize",
            "theme",
            "dark mode",
            "light mode",
            "accent color",
            "background",
        ],
    },
    WindowsWordEntry {
        windows_term: "Display Settings",
        wcos_label: "Settings — Display & Scaling",
        target_kind: "settings",
        target_slug: "display",
        keywords: &[
            "display",
            "resolution",
            "refresh rate",
            "monitor",
            "scaling",
            "dpi",
            "night light",
        ],
    },
    WindowsWordEntry {
        windows_term: "Sound Settings",
        wcos_label: "Settings — Sound & Audio",
        target_kind: "settings",
        target_slug: "sound",
        keywords: &[
            "sound",
            "audio",
            "volume",
            "microphone",
            "speakers",
            "mixer",
        ],
    },
    WindowsWordEntry {
        windows_term: "Network & Wi-Fi",
        wcos_label: "Settings — Network & Offline Mode",
        target_kind: "settings",
        target_slug: "network",
        keywords: &[
            "wifi",
            "wi-fi",
            "ethernet",
            "network",
            "vpn",
            "airplane mode",
        ],
    },
    WindowsWordEntry {
        windows_term: "Bluetooth & Devices",
        wcos_label: "Settings — Devices & Printers",
        target_kind: "settings",
        target_slug: "devices",
        keywords: &[
            "bluetooth",
            "printer",
            "printers",
            "scanner",
            "usb",
            "device manager",
        ],
    },
    WindowsWordEntry {
        windows_term: "Mouse & Touchpad",
        wcos_label: "Settings — Input Devices",
        target_kind: "settings",
        target_slug: "input",
        keywords: &["mouse", "touchpad", "trackpad", "keyboard", "scroll"],
    },
    WindowsWordEntry {
        windows_term: "Accessibility & Reduce Motion",
        wcos_label: "Personalization — Reduce Motion & Contrast",
        target_kind: "personalization",
        target_slug: "accessibility",
        keywords: &[
            "accessibility",
            "ease of access",
            "reduce motion",
            "high contrast",
        ],
    },
    WindowsWordEntry {
        windows_term: "System Updates",
        wcos_label: "Settings — Updates & Rollback",
        target_kind: "settings",
        target_slug: "updates",
        keywords: &[
            "update",
            "updates",
            "rollback",
            "recovery",
            "system restore",
        ],
    },
    WindowsWordEntry {
        windows_term: "Date, Time & Language",
        wcos_label: "Settings — Region & Time",
        target_kind: "settings",
        target_slug: "region",
        keywords: &["date", "time", "time zone", "clock", "language", "region"],
    },
    WindowsWordEntry {
        windows_term: "Storage & Disk Cleanup",
        wcos_label: "Settings — Storage",
        target_kind: "settings",
        target_slug: "storage",
        keywords: &[
            "storage",
            "disk cleanup",
            "disk space",
            "partitions",
            "drive",
        ],
    },
    WindowsWordEntry {
        windows_term: "Privacy & Search Provider",
        wcos_label: "Settings — Privacy & Search",
        target_kind: "settings",
        target_slug: "privacy",
        keywords: &[
            "privacy",
            "search provider",
            "telemetry",
            "permissions",
            "local account",
        ],
    },
    WindowsWordEntry {
        windows_term: "Keyboard Shortcuts & Snap",
        wcos_label: "Shortcuts Help (Snap, Always on Top, Start)",
        target_kind: "shortcuts",
        target_slug: "shortcuts",
        keywords: &[
            "shortcuts",
            "hotkeys",
            "snap",
            "snap layouts",
            "always on top",
            "pin window",
        ],
    },
    WindowsWordEntry {
        windows_term: "System Info & Diagnostics",
        wcos_label: "Compatibility Center — System & GPU",
        target_kind: "center",
        target_slug: "system-info",
        keywords: &[
            "about this pc",
            "system info",
            "dxdiag",
            "task manager",
            "gpu",
            "graphics",
        ],
    },
];

fn action_for_entry(entry: &WindowsWordEntry) -> PaletteAction {
    match entry.target_kind {
        "files" => PaletteAction::OpenFiles,
        "security" => PaletteAction::OpenSecurity,
        "center" => PaletteAction::OpenCenter,
        "personalization" => PaletteAction::OpenPersonalization,
        "shortcuts" => PaletteAction::OpenShortcuts,
        _ => PaletteAction::OpenSettings(entry.target_slug.to_string()),
    }
}

/// Format a floating-point result without noisy trailing zeros.
pub fn format_number(v: f64) -> String {
    if !v.is_finite() {
        return String::new();
    }
    let clean_v = if v.abs() < 1e-12 { 0.0 } else { v };
    if (clean_v - clean_v.round()).abs() < 1e-9 && clean_v.abs() < 1e15 {
        return format!("{}", clean_v.round() as i64);
    }
    let s = format!("{clean_v:.6}");
    let trimmed = s.trim_end_matches('0').trim_end_matches('.');
    if trimmed == "-0" {
        "0".to_string()
    } else {
        trimmed.to_string()
    }
}

struct MathParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
    saw_op_or_fn: bool,
}

impl<'a> MathParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
            saw_op_or_fn: false,
        }
    }

    fn skip_ws(&mut self) {
        while self
            .bytes
            .get(self.pos)
            .is_some_and(u8::is_ascii_whitespace)
        {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn parse_expr(&mut self) -> Option<f64> {
        self.depth += 1;
        if self.depth > MAX_MATH_DEPTH {
            return None;
        }
        let mut lhs = self.parse_term()?;
        while let Some(op) = self.peek() {
            if op == b'+' || op == b'-' {
                self.pos += 1;
                self.saw_op_or_fn = true;
                let rhs = self.parse_term()?;
                lhs = if op == b'+' { lhs + rhs } else { lhs - rhs };
                if !lhs.is_finite() {
                    return None;
                }
            } else {
                break;
            }
        }
        self.depth -= 1;
        Some(lhs)
    }

    fn parse_term(&mut self) -> Option<f64> {
        let mut lhs = self.parse_power()?;
        while let Some(op) = self.peek() {
            if op == b'*' || op == b'/' || op == b'%' {
                self.pos += 1;
                self.saw_op_or_fn = true;
                let rhs = self.parse_power()?;
                lhs = match op {
                    b'*' => lhs * rhs,
                    b'/' => {
                        if rhs == 0.0 {
                            return None;
                        }
                        lhs / rhs
                    }
                    b'%' => {
                        if rhs == 0.0 {
                            return None;
                        }
                        lhs % rhs
                    }
                    _ => return None,
                };
                if !lhs.is_finite() {
                    return None;
                }
            } else {
                break;
            }
        }
        Some(lhs)
    }

    fn parse_power(&mut self) -> Option<f64> {
        let base = self.parse_unary()?;
        if self.peek() == Some(b'^') {
            self.pos += 1;
            self.saw_op_or_fn = true;
            let exp = self.parse_power()?;
            let res = base.powf(exp);
            if !res.is_finite() {
                return None;
            }
            return Some(res);
        }
        Some(base)
    }

    fn parse_unary(&mut self) -> Option<f64> {
        match self.peek()? {
            b'+' => {
                self.pos += 1;
                self.parse_unary()
            }
            b'-' => {
                self.pos += 1;
                Some(-self.parse_unary()?)
            }
            _ => self.parse_primary(),
        }
    }

    fn parse_primary(&mut self) -> Option<f64> {
        let b = self.peek()?;
        if b == b'(' {
            self.pos += 1;
            let v = self.parse_expr()?;
            if self.peek() != Some(b')') {
                return None;
            }
            self.pos += 1;
            return Some(v);
        }
        if b.is_ascii_digit() || b == b'.' {
            let start = self.pos;
            let mut dot = false;
            while let Some(&c) = self.bytes.get(self.pos) {
                if c.is_ascii_digit() {
                    self.pos += 1;
                } else if c == b'.' && !dot {
                    dot = true;
                    self.pos += 1;
                } else {
                    break;
                }
            }
            let slice = std::str::from_utf8(&self.bytes[start..self.pos]).ok()?;
            return slice.parse::<f64>().ok().filter(|v| v.is_finite());
        }
        if b.is_ascii_alphabetic() {
            let start = self.pos;
            while self
                .bytes
                .get(self.pos)
                .is_some_and(u8::is_ascii_alphabetic)
            {
                self.pos += 1;
            }
            let ident = std::str::from_utf8(&self.bytes[start..self.pos])
                .ok()?
                .to_ascii_lowercase();
            match ident.as_str() {
                "pi" => {
                    self.saw_op_or_fn = true;
                    return Some(std::f64::consts::PI);
                }
                "e" => {
                    self.saw_op_or_fn = true;
                    return Some(std::f64::consts::E);
                }
                "sqrt" | "abs" | "round" | "floor" | "ceil" => {
                    if self.peek() != Some(b')') && self.peek() == Some(b'(') {
                        self.pos += 1;
                        self.saw_op_or_fn = true;
                        let arg = self.parse_expr()?;
                        if self.peek() != Some(b')') {
                            return None;
                        }
                        self.pos += 1;
                        let res = match ident.as_str() {
                            "sqrt" => {
                                if arg < 0.0 {
                                    return None;
                                }
                                arg.sqrt()
                            }
                            "abs" => arg.abs(),
                            "round" => arg.round(),
                            "floor" => arg.floor(),
                            "ceil" => arg.ceil(),
                            _ => return None,
                        };
                        return res.is_finite().then_some(res);
                    }
                }
                _ => {}
            }
        }
        None
    }
}

/// Evaluate a bounded inline arithmetic expression (P7-03).
///
/// Requires at least one operator or math function/constant so plain numbers
/// (like typing `7` to find 7-Zip) do not crowd out app results.
pub fn eval_math(raw: &str) -> Option<f64> {
    if !is_valid_palette_query(raw) {
        return None;
    }
    let trimmed = raw.trim();
    let expr = trimmed.strip_prefix('=').unwrap_or(trimmed).trim();
    if expr.is_empty() {
        return None;
    }
    let mut parser = MathParser::new(expr);
    let value = parser.parse_expr()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() || !parser.saw_op_or_fn {
        return None;
    }
    value.is_finite().then_some(value)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum UnitKind {
    Length,
    Mass,
    Temp,
    Data,
    Speed,
    Volume,
}

fn unit_info(raw: &str) -> Option<(UnitKind, f64, &'static str)> {
    match raw.to_ascii_lowercase().as_str() {
        // Length (base: meter)
        "mm" | "millimeter" | "millimeters" => Some((UnitKind::Length, 0.001, "mm")),
        "cm" | "centimeter" | "centimeters" => Some((UnitKind::Length, 0.01, "cm")),
        "m" | "meter" | "meters" => Some((UnitKind::Length, 1.0, "m")),
        "km" | "kilometer" | "kilometers" => Some((UnitKind::Length, 1000.0, "km")),
        "in" | "inch" | "inches" => Some((UnitKind::Length, 0.0254, "in")),
        "ft" | "foot" | "feet" => Some((UnitKind::Length, 0.3048, "ft")),
        "yd" | "yard" | "yards" => Some((UnitKind::Length, 0.9144, "yd")),
        "mi" | "mile" | "miles" => Some((UnitKind::Length, 1609.344, "mi")),
        // Mass (base: kilogram)
        "mg" => Some((UnitKind::Mass, 1e-6, "mg")),
        "g" | "gram" | "grams" => Some((UnitKind::Mass, 0.001, "g")),
        "kg" | "kilogram" | "kilograms" => Some((UnitKind::Mass, 1.0, "kg")),
        "oz" | "ounce" | "ounces" => Some((UnitKind::Mass, 0.028_349_523_125, "oz")),
        "lb" | "lbs" | "pound" | "pounds" => Some((UnitKind::Mass, 0.453_592_37, "lb")),
        // Temperature (handled specially; factor unused)
        "c" | "celsius" | "degc" => Some((UnitKind::Temp, 0.0, "°C")),
        "f" | "fahrenheit" | "degf" => Some((UnitKind::Temp, 1.0, "°F")),
        "k" | "kelvin" => Some((UnitKind::Temp, 2.0, "K")),
        // Data (base: byte)
        "b" | "byte" | "bytes" => Some((UnitKind::Data, 1.0, "B")),
        "kb" => Some((UnitKind::Data, 1_000.0, "KB")),
        "mb" => Some((UnitKind::Data, 1_000_000.0, "MB")),
        "gb" => Some((UnitKind::Data, 1_000_000_000.0, "GB")),
        "tb" => Some((UnitKind::Data, 1_000_000_000_000.0, "TB")),
        "kib" => Some((UnitKind::Data, 1_024.0, "KiB")),
        "mib" => Some((UnitKind::Data, 1_048_576.0, "MiB")),
        "gib" => Some((UnitKind::Data, 1_073_741_824.0, "GiB")),
        "tib" => Some((UnitKind::Data, 1_099_511_627_776.0, "TiB")),
        // Speed (base: m/s)
        "ms" | "m/s" => Some((UnitKind::Speed, 1.0, "m/s")),
        "kmh" | "km/h" | "kph" => Some((UnitKind::Speed, 1.0 / 3.6, "km/h")),
        "mph" => Some((UnitKind::Speed, 0.44704, "mph")),
        "kn" | "kt" | "knots" => Some((UnitKind::Speed, 1852.0 / 3600.0, "kn")),
        // Volume (base: liter)
        "ml" | "milliliter" | "milliliters" => Some((UnitKind::Volume, 0.001, "mL")),
        "l" | "liter" | "liters" => Some((UnitKind::Volume, 1.0, "L")),
        "cup" | "cups" => Some((UnitKind::Volume, 0.236_588_236_5, "cup")),
        "gal" | "gallon" | "gallons" => Some((UnitKind::Volume, 3.785_411_784, "gal")),
        _ => None,
    }
}

/// Convert offline units for queries like `"100 km to mi"` or `"72 f in c"` (P7-03).
pub fn eval_unit_conversion(raw: &str) -> Option<(String, String)> {
    if !is_valid_palette_query(raw) {
        return None;
    }
    let trimmed = raw.trim();
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.len() != 4 {
        return None;
    }
    let [amount_s, from_s, conn_s, to_s] = parts.as_slice() else {
        return None;
    };
    let connector = conn_s.to_ascii_lowercase();
    if connector != "to" && connector != "in" && connector != "->" {
        return None;
    }
    let amount: f64 = amount_s.parse().ok().filter(|v: &f64| v.is_finite())?;
    let (from_kind, from_factor, from_sym) = unit_info(from_s)?;
    let (to_kind, to_factor, to_sym) = unit_info(to_s)?;
    if from_kind != to_kind {
        return None;
    }
    let out = if from_kind == UnitKind::Temp {
        let celsius = match from_sym {
            "°C" => amount,
            "°F" => (amount - 32.0) * 5.0 / 9.0,
            "K" => amount - 273.15,
            _ => return None,
        };
        match to_sym {
            "°C" => celsius,
            "°F" => celsius * 9.0 / 5.0 + 32.0,
            "K" => celsius + 273.15,
            _ => return None,
        }
    } else {
        amount * from_factor / to_factor
    };
    if !out.is_finite() {
        return None;
    }
    let formatted = format!("{} {}", format_number(out), to_sym);
    let summary = format!("{} {} = {}", format_number(amount), from_sym, formatted);
    Some((formatted, summary))
}

/// Match familiar Windows words to WCOS settings and tools (P7-06).
pub fn match_windows_words(raw: &str) -> Vec<PaletteResult> {
    if !is_valid_palette_query(raw) {
        return Vec::new();
    }
    let q = raw
        .trim()
        .trim_start_matches('>')
        .trim()
        .to_ascii_lowercase();
    if q.len() < 2 {
        return Vec::new();
    }
    let mut out = Vec::new();
    for entry in WINDOWS_WORDS {
        let term_l = entry.windows_term.to_ascii_lowercase();
        let label_l = entry.wcos_label.to_ascii_lowercase();
        let matched = term_l.contains(&q)
            || label_l.contains(&q)
            || entry
                .keywords
                .iter()
                .any(|k| k.contains(&q) || q.contains(k));
        if matched {
            out.push(PaletteResult {
                title: entry.wcos_label.to_string(),
                subtitle: format!("Matches \"{}\" — press Enter to open", entry.windows_term),
                action: action_for_entry(entry),
            });
            if out.len() >= MAX_PALETTE_RESULTS {
                break;
            }
        }
    }
    out
}

/// Evaluate a Start search query across all Phase 7 command palette providers (P7-03 + P7-06).
pub fn evaluate_palette(raw: &str) -> Vec<PaletteResult> {
    if !is_valid_palette_query(raw) {
        return Vec::new();
    }
    let trimmed = raw.trim();
    let mut results = Vec::new();

    if let Some(val) = eval_math(trimmed) {
        let formatted = format_number(val);
        results.push(PaletteResult {
            title: format!("= {formatted}"),
            subtitle: format!("Calculator ({trimmed}) — press Enter to copy"),
            action: PaletteAction::CopyText(formatted),
        });
    }

    if let Some((formatted, summary)) = eval_unit_conversion(trimmed) {
        results.push(PaletteResult {
            title: formatted.clone(),
            subtitle: format!("Unit conversion ({summary}) — press Enter to copy"),
            action: PaletteAction::CopyText(formatted),
        });
    }

    for hit in match_windows_words(trimmed) {
        if results.len() >= MAX_PALETTE_RESULTS {
            break;
        }
        results.push(hit);
    }

    results
}

/// Keyboard-only navigation keys for the Command Palette (`P7-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaletteNavKey {
    Up,
    Down,
    Home,
    End,
    Activate,
    Escape,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaletteNavState {
    pub open: bool,
    pub selected_index: usize,
    pub result_count: usize,
}

impl PaletteNavState {
    pub fn new(result_count: usize) -> Self {
        Self {
            open: true,
            selected_index: 0,
            result_count,
        }
    }

    pub fn set_result_count(&mut self, count: usize) {
        self.result_count = count;
        if count == 0 {
            self.selected_index = 0;
        } else if self.selected_index >= count {
            self.selected_index = count - 1;
        }
    }

    pub fn handle_key(&mut self, key: PaletteNavKey) -> Option<usize> {
        if !self.open {
            return None;
        }
        match key {
            PaletteNavKey::Escape => {
                self.open = false;
                None
            }
            PaletteNavKey::Up => {
                if self.result_count > 0 && self.selected_index > 0 {
                    self.selected_index -= 1;
                }
                None
            }
            PaletteNavKey::Down => {
                if self.selected_index + 1 < self.result_count {
                    self.selected_index += 1;
                }
                None
            }
            PaletteNavKey::Home => {
                self.selected_index = 0;
                None
            }
            PaletteNavKey::End => {
                if self.result_count > 0 {
                    self.selected_index = self.result_count - 1;
                }
                None
            }
            PaletteNavKey::Activate => {
                if self.selected_index < self.result_count {
                    Some(self.selected_index)
                } else {
                    None
                }
            }
        }
    }
}

/// Empty and error banner for the Command Palette.
pub fn palette_empty_state_message(query: &str, result_count: usize) -> String {
    if query.len() > MAX_PALETTE_QUERY_BYTES {
        return format!(
            "Search query is too long (maximum {MAX_PALETTE_QUERY_BYTES} bytes). Shorten your query."
        );
    }
    let clean_q = text::clean(query, 64);
    if clean_q.is_empty() {
        return "Type a command, calculation, unit conversion, or Windows setting name."
            .to_string();
    }
    if result_count == 0 {
        return format!("No commands or settings match '{clean_q}'.");
    }
    format!("{result_count} result(s) ready. Use Arrow keys and Enter.")
}

/// HiDPI and theme-fallback metrics for the Command Palette.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaletteLayoutMetrics {
    pub theme: Theme,
    pub scale_percent: u16,
    pub row_height_px: u32,
    pub focus_outline_px: u32,
}

impl PaletteLayoutMetrics {
    pub fn for_scale(scale_percent: u16, theme: Option<Theme>) -> Self {
        let clamped = if scale_percent == 0 {
            100
        } else {
            scale_percent.clamp(100, 300)
        };
        Self {
            theme: theme.unwrap_or_default(),
            scale_percent: clamped,
            row_height_px: (44u32 * u32::from(clamped) + 50) / 100,
            focus_outline_px: ((2u32 * u32::from(clamped) + 50) / 100).max(2),
        }
    }
}

/// TOCTOU-safe read of a local command-palette recent-queries file
/// (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY` + `fmeta` regular-file and size checks).
/// Returns an empty list on missing, symlinked, oversized, or corrupt files on Live USB boots.
#[allow(dead_code)]
pub fn load_recent_queries_from_file(path: &std::path::Path) -> Vec<String> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Component;

    const MAX_RECENT_BYTES: u64 = 16 * 1024;
    let Some(raw_path) = path.to_str() else {
        return Vec::new();
    };
    let vfs = format!("/{}", raw_path.trim_start_matches('/'));
    if !path.is_absolute()
        || raw_path.len() > 4096
        || raw_path.contains('\0')
        || raw_path.chars().any(|c| c.is_control())
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || raw_path
            .replace('\\', "/")
            .split('/')
            .any(|seg| seg == "..")
        || matches!(vfs.as_str(), "/dev" | "/proc" | "/sys")
        || vfs.starts_with("/dev/")
        || vfs.starts_with("/proc/")
        || vfs.starts_with("/sys/")
    {
        return Vec::new();
    }
    for anc in path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc == std::path::Path::new("/") {
            break;
        }
        if let Ok(m) = std::fs::symlink_metadata(anc) {
            if m.file_type().is_symlink() || !m.is_dir() {
                return Vec::new();
            }
        }
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return Vec::new();
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() > MAX_RECENT_BYTES
    {
        return Vec::new();
    }
    const O_NOFOLLOW: i32 = 0x20000;
    const O_NONBLOCK: i32 = 0x800;
    const O_CLOEXEC: i32 = 0x80000;
    const O_NOCTTY: i32 = 0x100;
    let Ok(file) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)
        .open(path)
    else {
        return Vec::new();
    };
    use std::os::unix::fs::PermissionsExt;
    let Ok(fmeta) = file.metadata() else {
        return Vec::new();
    };
    if !fmeta.is_file()
        || fmeta.len() > MAX_RECENT_BYTES
        || (fmeta.permissions().mode() & 0o444) == 0
    {
        return Vec::new();
    }
    let mut buf = Vec::new();
    if file
        .take(MAX_RECENT_BYTES + 1)
        .read_to_end(&mut buf)
        .is_err()
        || (buf.len() as u64) > MAX_RECENT_BYTES
    {
        return Vec::new();
    }
    let Ok(text) = String::from_utf8(buf) else {
        return Vec::new();
    };
    text.lines()
        .filter(|line| is_valid_palette_query(line))
        .map(|line| line.trim().to_string())
        .take(MAX_PALETTE_RESULTS)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn math_evaluates_arithmetic_and_functions() {
        assert_eq!(eval_math("2 + 2"), Some(4.0));
        assert_eq!(eval_math("(12 + 8) * 3 / 4"), Some(15.0));
        assert_eq!(eval_math("2 ^ 10"), Some(1024.0));
        assert_eq!(eval_math("sqrt(81) + abs(-3)"), Some(12.0));
        assert_eq!(eval_math("= 100 / 4"), Some(25.0));
        assert_eq!(format_number(eval_math("10 / 4").unwrap()), "2.5");
    }

    #[test]
    fn math_ignores_plain_numbers_and_rejects_bad_input() {
        assert_eq!(eval_math("7"), None);
        assert_eq!(eval_math("1 / 0"), None);
        assert_eq!(eval_math("sqrt(-4)"), None);
        assert_eq!(eval_math("hello world"), None);
        assert_eq!(eval_math(&"(".repeat(100)), None);
    }

    #[test]
    fn unit_conversion_handles_length_temp_data_and_rejects_mismatch() {
        let (mi, _) = eval_unit_conversion("100 km to mi").unwrap();
        assert!(mi.starts_with("62.137"));
        let (c, _) = eval_unit_conversion("32 f in c").unwrap();
        assert_eq!(c, "0 °C");
        let (gib, _) = eval_unit_conversion("1024 mib to gib").unwrap();
        assert_eq!(gib, "1 GiB");
        assert!(eval_unit_conversion("10 km to kg").is_none());
    }

    #[test]
    fn windows_words_map_familiar_terms_to_wcos_targets() {
        let cp = match_windows_words("control panel");
        assert!(!cp.is_empty());
        assert_eq!(cp[0].action, PaletteAction::OpenSettings("general".into()));

        let fe = match_windows_words("file explorer");
        assert!(fe.iter().any(|r| r.action == PaletteAction::OpenFiles));

        let fw = match_windows_words("firewall");
        assert!(fw.iter().any(|r| r.action == PaletteAction::OpenSecurity));

        let cmd_jump = evaluate_palette(">dark mode");
        assert!(cmd_jump
            .iter()
            .any(|r| r.action == PaletteAction::OpenPersonalization));
    }

    #[test]
    fn palette_caps_results_and_handles_oversized_queries() {
        let big = "a".repeat(MAX_PALETTE_QUERY_BYTES + 10);
        assert!(evaluate_palette(&big).is_empty());
        assert!(evaluate_palette("a").len() <= MAX_PALETTE_RESULTS);
    }

    #[test]
    fn palette_keyboard_nav_empty_error_and_hidpi_fallback_work() {
        let mut nav = PaletteNavState::new(3);
        nav.handle_key(PaletteNavKey::Down);
        assert_eq!(nav.selected_index, 1);
        nav.handle_key(PaletteNavKey::Up);
        assert_eq!(nav.selected_index, 0);
        nav.handle_key(PaletteNavKey::End);
        assert_eq!(nav.handle_key(PaletteNavKey::Activate), Some(2));
        nav.handle_key(PaletteNavKey::Home);
        assert_eq!(nav.selected_index, 0);
        nav.set_result_count(0);
        assert_eq!(nav.handle_key(PaletteNavKey::Activate), None);
        nav.handle_key(PaletteNavKey::Escape);
        assert!(!nav.open);

        assert!(palette_empty_state_message("", 0).contains("Type a command"));
        assert!(palette_empty_state_message("zzzz", 0).contains("No commands or settings"));
        let long_q = "a".repeat(MAX_PALETTE_QUERY_BYTES + 10);
        assert!(palette_empty_state_message(&long_q, 0).contains("too long"));

        let layout = PaletteLayoutMetrics::for_scale(0, None);
        assert_eq!(layout.theme, Theme::Aurora);
        assert_eq!(layout.scale_percent, 100);
        let hi = PaletteLayoutMetrics::for_scale(200, Some(Theme::GlassSilk));
        assert_eq!(hi.theme, Theme::GlassSilk);
        assert_eq!(hi.row_height_px, 88);
    }

    #[test]
    fn rejects_nul_and_control_char_palette_queries() {
        assert!(evaluate_palette("2+2\0").is_empty());
        assert!(evaluate_palette("2+2\n").is_empty());
        assert!(evaluate_palette("control\x07panel").is_empty());
    }

    #[test]
    fn strict_parity_direct_helpers_reject_control_chars_and_non_finite() {
        assert!(eval_math("2 + 2\x07").is_none());
        assert!(eval_math("2 + 2\x7f").is_none());
        assert!(eval_unit_conversion("10 km to mi\n").is_none());
        assert!(match_windows_words("control panel\x00").is_empty());
        assert_eq!(format_number(f64::NAN), "");
        assert_eq!(format_number(f64::INFINITY), "");
    }

    #[test]
    fn baremetal_palette_readonly_usb_and_oversized_nul_queries_fail_closed() {
        use std::os::unix::fs::PermissionsExt;
        assert!(
            load_recent_queries_from_file(std::path::Path::new("/tmp/bad\0recent.txt")).is_empty()
        );

        let dir = std::env::temp_dir().join(format!("wcos-pal-ro-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("recent.txt");
        let huge = "x".repeat(MAX_PALETTE_QUERY_BYTES + 16);
        std::fs::write(&f, format!("2 + 2\n{huge}\nbad\0line\nControl Panel\n")).unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let loaded = load_recent_queries_from_file(&f);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(loaded, vec!["2 + 2", "Control Panel"]);

        let link = dir.join("link.txt");
        let _ = std::os::unix::fs::symlink(&f, &link);
        assert!(load_recent_queries_from_file(&link).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
