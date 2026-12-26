// SPDX-License-Identifier: MPL-2.0
//! Phase 7 Tier 1 (`P7-04`): Clipboard history with pins, plain-text paste, bounded
//! retention, and automatic password-manager / secret skipping.
//!
//! Pure Rust, zero GTK, zero `unsafe`, zero network access. History stays in memory
//! (or user-only local state when persisted) and is never synced off-device.

use crate::text;
use crate::theme::Theme;

/// Maximum total entries kept in clipboard history (pinned + unpinned).
pub const MAX_CLIPBOARD_ENTRIES: usize = 40;
/// Maximum number of pinned clipboard entries.
pub const MAX_PINS: usize = 12;
/// Maximum payload bytes accepted for a single text clipboard entry.
pub const MAX_ENTRY_BYTES: usize = 64 * 1024;
/// Maximum image byte_len accepted in clipboard metadata (64 MiB).
pub const MAX_IMAGE_META_BYTES: usize = 64 * 1024 * 1024;
/// Maximum preview characters shown in the clipboard popup list.
pub const MAX_PREVIEW_CHARS: usize = 120;
/// Maximum byte length accepted by `RetentionPolicy::from_setting_value`.
pub const MAX_RETENTION_SETTING_BYTES: usize = 32;
/// Maximum byte length accepted by `ClipboardHistory::search`.
pub const MAX_SEARCH_QUERY_BYTES: usize = 256;
/// Maximum advertised MIME hint entries inspected before failing closed as secret.
pub const MAX_MIME_HINTS: usize = 64;
/// Maximum pixel width or height accepted in clipboard image metadata.
pub const MAX_IMAGE_DIM: u32 = 32_768;

/// Retention window for unpinned clipboard items.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetentionPolicy {
    /// Kept only for the current login session (cleared on logout).
    Session,
    /// Unpinned items expire after 1 hour.
    OneHour,
    /// Unpinned items expire after 1 day.
    OneDay,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self::Session
    }
}

impl RetentionPolicy {
    pub fn ttl_secs(self) -> Option<u64> {
        match self {
            Self::Session => None,
            Self::OneHour => Some(3600),
            Self::OneDay => Some(86_400),
        }
    }

    pub fn to_setting_value(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::OneHour => "1h",
            Self::OneDay => "1d",
        }
    }

    pub fn from_setting_value(raw: &str) -> Option<Self> {
        if raw.len() > MAX_RETENTION_SETTING_BYTES
            || raw
                .chars()
                .any(|c| c.is_control() && !c.is_ascii_whitespace())
        {
            return None;
        }
        match raw.trim().to_ascii_lowercase().as_str() {
            "session" => Some(Self::Session),
            "1h" | "1hour" | "hour" => Some(Self::OneHour),
            "1d" | "1day" | "day" | "24h" => Some(Self::OneDay),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Session => "This session only",
            Self::OneHour => "1 hour",
            Self::OneDay => "1 day",
        }
    }
}

/// Kind of clipboard payload recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClipboardPayload {
    PlainText(String),
    RichText {
        raw_markup: String,
        plain: String,
    },
    ImageMeta {
        mime: String,
        width: u32,
        height: u32,
        byte_len: usize,
    },
}

/// A single bounded entry in clipboard history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClipboardEntry {
    pub id: u64,
    pub payload: ClipboardPayload,
    pub preview: String,
    pub source_app: String,
    pub pinned: bool,
    pub created_at_secs: u64,
}

/// Result of attempting to record a clipboard copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordOutcome {
    Recorded(u64),
    Deduplicated(u64),
    SkippedSecret,
    SkippedEmptyOrOversized,
}

/// Strip HTML/XML-like markup tags and control characters for safe plain-text paste.
pub fn strip_markup_to_plain_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len().min(MAX_ENTRY_BYTES));
    let mut in_tag = false;
    let mut prev_cr = false;

    for ch in input.chars() {
        if out.len() + ch.len_utf8() > MAX_ENTRY_BYTES {
            break;
        }
        match ch {
            '<' => {
                in_tag = true;
                prev_cr = false;
            }
            '>' if in_tag => {
                in_tag = false;
                prev_cr = false;
            }
            _ if in_tag => {}
            '\r' => {
                out.push('\n');
                prev_cr = true;
            }
            '\n' => {
                if !prev_cr {
                    out.push('\n');
                }
                prev_cr = false;
            }
            '\t' => {
                out.push('\t');
                prev_cr = false;
            }
            c if c.is_control() => {
                prev_cr = false;
            }
            c => {
                out.push(c);
                prev_cr = false;
            }
        }
    }

    // Decode the most common HTML entities cleanly without external crates.
    out.replace("&nbsp;", " ")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
}

/// Returns `true` when any advertised MIME type marks the selection as a secret
/// (standard password-manager hints across Wayland/X11 desktops).
pub fn has_secret_mime_hint(mime_types: &[&str]) -> bool {
    if mime_types.len() > MAX_MIME_HINTS {
        return true;
    }
    mime_types.iter().any(|m| {
        if m.contains('\0')
            || m.chars()
                .any(|c| c.is_control() && !c.is_ascii_whitespace())
        {
            return true;
        }
        let lower = m.trim().to_ascii_lowercase();
        lower.contains("passwordmanagerhint")
            || lower.contains("x-kde-password")
            || lower.contains("x-keepass")
            || lower.contains("x-bitwarden")
            || lower.contains("x-1password")
            || lower == "text/x-password"
            || lower == "application/x-secret"
            || lower.ends_with("/x-sensitive")
    })
}

/// Conservative content heuristic to skip obvious private keys even if an app
/// forgot to attach a secret MIME hint.
pub fn looks_like_private_key_block(content: &str) -> bool {
    let upper = content.to_ascii_uppercase();
    upper.contains("-----BEGIN ")
        && (upper.contains("PRIVATE KEY-----") || upper.contains("PRIVATE KEY BLOCK-----"))
}

/// In-memory bounded clipboard history with pins, retention, search, and secret-skipping.
#[derive(Clone, Debug)]
pub struct ClipboardHistory {
    entries: Vec<ClipboardEntry>,
    next_id: u64,
    retention: RetentionPolicy,
    skipped_secret_count: u64,
}

impl Default for ClipboardHistory {
    fn default() -> Self {
        Self::new(RetentionPolicy::Session)
    }
}

impl ClipboardHistory {
    pub fn new(retention: RetentionPolicy) -> Self {
        Self {
            entries: Vec::new(),
            next_id: 1,
            retention,
            skipped_secret_count: 0,
        }
    }

    pub fn retention(&self) -> RetentionPolicy {
        self.retention
    }

    pub fn set_retention(&mut self, retention: RetentionPolicy) {
        self.retention = retention;
    }

    pub fn skipped_secret_count(&self) -> u64 {
        self.skipped_secret_count
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Record a text or rich-text copy. Skips secret MIME hints, explicit secret flags,
    /// PEM private key blocks, empty strings, and payloads larger than `MAX_ENTRY_BYTES`.
    pub fn record_text(
        &mut self,
        raw: &str,
        is_rich_markup: bool,
        mime_types: &[&str],
        explicit_secret: bool,
        source_app: &str,
        now_secs: u64,
    ) -> RecordOutcome {
        if explicit_secret || has_secret_mime_hint(mime_types) || looks_like_private_key_block(raw)
        {
            self.skipped_secret_count = self.skipped_secret_count.saturating_add(1);
            return RecordOutcome::SkippedSecret;
        }
        if raw.is_empty() || raw.len() > MAX_ENTRY_BYTES || raw.contains('\0') {
            return RecordOutcome::SkippedEmptyOrOversized;
        }

        let _ = is_rich_markup;
        let plain = strip_markup_to_plain_text(raw);
        if plain.trim().is_empty() {
            return RecordOutcome::SkippedEmptyOrOversized;
        }

        let payload = if is_rich_markup {
            ClipboardPayload::RichText {
                raw_markup: raw.to_string(),
                plain: plain.clone(),
            }
        } else {
            ClipboardPayload::PlainText(plain.clone())
        };

        let preview = text::clean(&plain, MAX_PREVIEW_CHARS);
        let clean_app = text::clean(source_app, text::MAX_APP_ID_CHARS);
        self.insert_payload(payload, preview, clean_app, now_secs)
    }

    /// Record metadata for a copied image (pixels live in the Wayland clipboard buffer
    /// or user-only memory, never synced).
    #[allow(clippy::too_many_arguments)]
    pub fn record_image_meta(
        &mut self,
        mime: &str,
        width: u32,
        height: u32,
        byte_len: usize,
        mime_types: &[&str],
        explicit_secret: bool,
        source_app: &str,
        now_secs: u64,
    ) -> RecordOutcome {
        if explicit_secret || has_secret_mime_hint(mime_types) {
            self.skipped_secret_count = self.skipped_secret_count.saturating_add(1);
            return RecordOutcome::SkippedSecret;
        }
        if width == 0
            || height == 0
            || width > MAX_IMAGE_DIM
            || height > MAX_IMAGE_DIM
            || byte_len == 0
            || byte_len > MAX_IMAGE_META_BYTES
            || mime.contains('\0')
            || mime.chars().any(|c| c.is_control())
        {
            return RecordOutcome::SkippedEmptyOrOversized;
        }
        let clean_mime = text::clean(mime, 48);
        if !clean_mime.starts_with("image/")
            || clean_mime.len() <= "image/".len()
            || clean_mime.chars().any(|c| c.is_whitespace())
        {
            return RecordOutcome::SkippedEmptyOrOversized;
        }
        let preview = format!("Image ({width}x{height}, {clean_mime})");
        let clean_app = text::clean(source_app, text::MAX_APP_ID_CHARS);
        self.insert_payload(
            ClipboardPayload::ImageMeta {
                mime: clean_mime,
                width,
                height,
                byte_len,
            },
            preview,
            clean_app,
            now_secs,
        )
    }

    fn insert_payload(
        &mut self,
        payload: ClipboardPayload,
        preview: String,
        source_app: String,
        now_secs: u64,
    ) -> RecordOutcome {
        self.prune_expired(now_secs);

        // Deduplicate identical payload by bumping it to the front while preserving pin state.
        if let Some(pos) = self.entries.iter().position(|e| e.payload == payload) {
            let mut existing = self.entries.remove(pos);
            existing.created_at_secs = now_secs;
            if !source_app.is_empty() {
                existing.source_app = source_app;
            }
            let id = existing.id;
            self.entries.insert(0, existing);
            return RecordOutcome::Deduplicated(id);
        }

        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.entries.insert(
            0,
            ClipboardEntry {
                id,
                payload,
                preview,
                source_app,
                pinned: false,
                created_at_secs: now_secs,
            },
        );
        self.enforce_capacity();
        RecordOutcome::Recorded(id)
    }

    fn enforce_capacity(&mut self) {
        while self.entries.len() > MAX_CLIPBOARD_ENTRIES {
            // Evict the oldest unpinned entry first.
            if let Some(pos) = self.entries.iter().rposition(|e| !e.pinned) {
                self.entries.remove(pos);
            } else {
                self.entries.pop();
            }
        }
    }

    /// Toggle pin on an entry. Returns `Some(new_pinned_state)` or `None` if not found
    /// or if pinning would exceed `MAX_PINS`.
    pub fn toggle_pin(&mut self, id: u64) -> Option<bool> {
        if id == 0 {
            return None;
        }
        let pinned_count = self.entries.iter().filter(|e| e.pinned).count();
        let entry = self.entries.iter_mut().find(|e| e.id == id)?;
        if !entry.pinned && pinned_count >= MAX_PINS {
            return None;
        }
        entry.pinned = !entry.pinned;
        Some(entry.pinned)
    }

    /// Retrieve plain-text content for pasting without formatting.
    pub fn plain_text_for_paste(&self, id: u64) -> Option<&str> {
        let entry = self.entries.iter().find(|e| e.id == id)?;
        match &entry.payload {
            ClipboardPayload::PlainText(s) => Some(s.as_str()),
            ClipboardPayload::RichText { plain, .. } => Some(plain.as_str()),
            ClipboardPayload::ImageMeta { .. } => None,
        }
    }

    /// Return entries ordered pinned-first, then newest-first, filtered by optional query.
    pub fn search(&self, query: &str) -> Vec<&ClipboardEntry> {
        if query.len() > MAX_SEARCH_QUERY_BYTES
            || query.contains('\0')
            || query.chars().any(|c| c.is_control())
        {
            return Vec::new();
        }
        let needle = query.trim().to_ascii_lowercase();
        let mut pinned = Vec::new();
        let mut recent = Vec::new();

        for entry in &self.entries {
            let matches = if needle.is_empty() {
                true
            } else {
                entry.preview.to_ascii_lowercase().contains(&needle)
                    || entry.source_app.to_ascii_lowercase().contains(&needle)
                    || match &entry.payload {
                        ClipboardPayload::PlainText(s) => s.to_ascii_lowercase().contains(&needle),
                        ClipboardPayload::RichText { plain, .. } => {
                            plain.to_ascii_lowercase().contains(&needle)
                        }
                        ClipboardPayload::ImageMeta { mime, .. } => {
                            mime.to_ascii_lowercase().contains(&needle)
                        }
                    }
            };
            if matches {
                if entry.pinned {
                    pinned.push(entry);
                } else {
                    recent.push(entry);
                }
            }
        }
        pinned.extend(recent);
        pinned
    }

    /// Remove unpinned entries older than the active retention policy's TTL.
    pub fn prune_expired(&mut self, now_secs: u64) -> usize {
        let Some(ttl) = self.retention.ttl_secs() else {
            return 0;
        };
        let before = self.entries.len();
        self.entries
            .retain(|e| e.pinned || now_secs.saturating_sub(e.created_at_secs) < ttl);
        before.saturating_sub(self.entries.len())
    }

    /// Remove all unpinned entries while keeping pinned items.
    pub fn clear_unpinned(&mut self) {
        self.entries.retain(|e| e.pinned);
    }

    /// Clear every entry, including pinned items.
    pub fn clear_all(&mut self) {
        self.entries.clear();
    }
}

/// Keyboard-only navigation keys for the Clipboard History popup (`P7-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClipboardNavKey {
    Up,
    Down,
    Home,
    End,
    PasteSelected,
    PastePlainText,
    TogglePin,
    DeleteSelected,
    Escape,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClipboardNavState {
    pub open: bool,
    pub selected_index: usize,
    pub entry_count: usize,
}

impl ClipboardNavState {
    pub fn new(entry_count: usize) -> Self {
        Self {
            open: true,
            selected_index: 0,
            entry_count,
        }
    }

    pub fn set_entry_count(&mut self, count: usize) {
        self.entry_count = count;
        if count == 0 {
            self.selected_index = 0;
        } else if self.selected_index >= count {
            self.selected_index = count - 1;
        }
    }

    pub fn handle_key(&mut self, key: ClipboardNavKey) -> Option<usize> {
        if !self.open {
            return None;
        }
        match key {
            ClipboardNavKey::Escape => {
                self.open = false;
                None
            }
            ClipboardNavKey::Up => {
                if self.entry_count > 0 {
                    if self.selected_index >= self.entry_count {
                        self.selected_index = self.entry_count - 1;
                    } else if self.selected_index > 0 {
                        self.selected_index -= 1;
                    }
                }
                None
            }
            ClipboardNavKey::Down => {
                if self.selected_index.saturating_add(1) < self.entry_count {
                    self.selected_index = self.selected_index.saturating_add(1);
                }
                None
            }
            ClipboardNavKey::Home => {
                self.selected_index = 0;
                None
            }
            ClipboardNavKey::End => {
                if self.entry_count > 0 {
                    self.selected_index = self.entry_count - 1;
                }
                None
            }
            ClipboardNavKey::PasteSelected
            | ClipboardNavKey::PastePlainText
            | ClipboardNavKey::TogglePin
            | ClipboardNavKey::DeleteSelected => {
                if self.selected_index < self.entry_count {
                    Some(self.selected_index)
                } else {
                    None
                }
            }
        }
    }
}

/// Empty and error/skip status banner for Clipboard History.
pub fn clipboard_status_banner(entry_count: usize, last_outcome: Option<RecordOutcome>) -> String {
    match last_outcome {
        Some(RecordOutcome::SkippedSecret) => {
            "Sensitive clipboard item was not saved to history.".to_string()
        }
        Some(RecordOutcome::SkippedEmptyOrOversized) => {
            "Clipboard item skipped (empty or over the 64 KiB limit).".to_string()
        }
        _ if entry_count == 0 => {
            "Clipboard history is empty. Copy text to see it here.".to_string()
        }
        _ => format!("{entry_count} item(s) in local clipboard history."),
    }
}

/// HiDPI and theme-fallback metrics for the Clipboard History popup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClipboardLayoutMetrics {
    pub theme: Theme,
    pub scale_percent: u16,
    pub row_height_px: u32,
    pub focus_outline_px: u32,
}

impl ClipboardLayoutMetrics {
    pub fn for_scale(scale_percent: u16, theme: Option<Theme>) -> Self {
        let clamped = if scale_percent == 0 {
            100
        } else {
            scale_percent.clamp(100, 300)
        };
        Self {
            theme: theme.unwrap_or_default(),
            scale_percent: clamped,
            row_height_px: (48u32 * u32::from(clamped) + 50) / 100,
            focus_outline_px: ((2u32 * u32::from(clamped) + 50) / 100).max(2),
        }
    }
}

/// TOCTOU-safe read of a local clipboard retention policy file
/// (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY` + `fmeta` regular-file and size checks).
/// Falls back to `RetentionPolicy::Session` on missing, unreadable, symlinked, or corrupt files.
#[allow(dead_code)]
pub fn load_retention_policy_from_file(path: &std::path::Path) -> RetentionPolicy {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Component;

    let Some(raw_path) = path.to_str() else {
        return RetentionPolicy::Session;
    };
    let replaced = raw_path.replace('\\', "/");
    let vfs = format!("/{}", replaced.trim_start_matches('/'));
    if !path.is_absolute()
        || raw_path.len() > 4096
        || raw_path.contains('\0')
        || raw_path.chars().any(|c| c.is_control())
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || replaced.split('/').any(|seg| seg == "..")
        || matches!(vfs.as_str(), "/dev" | "/proc" | "/sys")
        || vfs.starts_with("/dev/")
        || vfs.starts_with("/proc/")
        || vfs.starts_with("/sys/")
    {
        return RetentionPolicy::Session;
    }
    for anc in path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc == std::path::Path::new("/") {
            break;
        }
        if let Ok(m) = std::fs::symlink_metadata(anc) {
            if m.file_type().is_symlink() || !m.is_dir() {
                return RetentionPolicy::Session;
            }
        }
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return RetentionPolicy::Session;
    };
    if meta.file_type().is_symlink()
        || !meta.file_type().is_file()
        || meta.len() as usize > MAX_RETENTION_SETTING_BYTES
    {
        return RetentionPolicy::Session;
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
        return RetentionPolicy::Session;
    };
    use std::os::unix::fs::PermissionsExt;
    let Ok(fmeta) = file.metadata() else {
        return RetentionPolicy::Session;
    };
    if !fmeta.is_file() || fmeta.len() as usize > MAX_RETENTION_SETTING_BYTES {
        return RetentionPolicy::Session;
    }
    if (fmeta.permissions().mode() & 0o444) == 0 {
        return RetentionPolicy::Session;
    }
    let mut buf = Vec::new();
    if file
        .take((MAX_RETENTION_SETTING_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() > MAX_RETENTION_SETTING_BYTES
    {
        return RetentionPolicy::Session;
    }
    let Ok(text) = String::from_utf8(buf) else {
        return RetentionPolicy::Session;
    };
    RetentionPolicy::from_setting_value(&text).unwrap_or(RetentionPolicy::Session)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_mime_hints_and_private_keys_are_skipped() {
        let mut hist = ClipboardHistory::default();
        assert_eq!(
            hist.record_text(
                "hunter2-pass",
                false,
                &["text/plain", "x-kde-passwordManagerHint"],
                false,
                "KeePassXC",
                100
            ),
            RecordOutcome::SkippedSecret
        );
        assert_eq!(
            hist.record_text("explicit", false, &["text/plain"], true, "Vault", 101),
            RecordOutcome::SkippedSecret
        );
        let pem = format!(
            "-----BEGIN {}-----\nMIIE\n-----END {}-----",
            "RSA PRIVATE KEY", "RSA PRIVATE KEY"
        );
        assert_eq!(
            hist.record_text(&pem, false, &["text/plain"], false, "Notes", 102),
            RecordOutcome::SkippedSecret
        );
        assert!(hist.is_empty());
        assert_eq!(hist.skipped_secret_count(), 3);
    }

    #[test]
    fn plain_text_paste_strips_html_markup_and_decodes_entities() {
        let mut hist = ClipboardHistory::default();
        let outcome = hist.record_text(
            "<p>Hello <b>WCOS</b> &amp; &lt;friends&gt;</p>\r\n<div>Line 2</div>",
            true,
            &["text/html", "text/plain"],
            false,
            "Browser",
            200,
        );
        let RecordOutcome::Recorded(id) = outcome else {
            panic!("expected Recorded");
        };
        assert_eq!(
            hist.plain_text_for_paste(id),
            Some("Hello WCOS & <friends>\nLine 2")
        );
    }

    #[test]
    fn pins_survive_capacity_eviction_and_sort_first_in_search() {
        let mut hist = ClipboardHistory::default();
        let RecordOutcome::Recorded(first_id) =
            hist.record_text("pinned alpha", false, &[], false, "Notes", 1)
        else {
            panic!("expected Recorded");
        };
        assert_eq!(hist.toggle_pin(first_id), Some(true));

        for i in 0..(MAX_CLIPBOARD_ENTRIES + 5) {
            hist.record_text(
                &format!("item-{i}"),
                false,
                &[],
                false,
                "Editor",
                10 + i as u64,
            );
        }
        assert_eq!(hist.len(), MAX_CLIPBOARD_ENTRIES);
        let results = hist.search("");
        assert_eq!(results[0].id, first_id);
        assert!(results[0].pinned);
    }

    #[test]
    fn retention_expires_unpinned_but_keeps_pins_until_clear_all() {
        let mut hist = ClipboardHistory::new(RetentionPolicy::OneHour);
        let RecordOutcome::Recorded(pin_id) =
            hist.record_text("keep me", false, &[], false, "Notes", 100)
        else {
            panic!("expected Recorded");
        };
        assert_eq!(hist.toggle_pin(pin_id), Some(true));
        hist.record_text("ephemeral", false, &[], false, "Notes", 100);

        assert_eq!(hist.prune_expired(100 + 3600), 1);
        assert_eq!(hist.len(), 1);
        assert_eq!(hist.search("")[0].id, pin_id);

        hist.clear_all();
        assert!(hist.is_empty());
    }

    #[test]
    fn retention_setting_values_round_trip() {
        for p in [
            RetentionPolicy::Session,
            RetentionPolicy::OneHour,
            RetentionPolicy::OneDay,
        ] {
            assert_eq!(
                RetentionPolicy::from_setting_value(p.to_setting_value()),
                Some(p)
            );
        }
        assert_eq!(RetentionPolicy::from_setting_value("forever"), None);
    }

    #[test]
    fn clipboard_keyboard_nav_empty_error_and_hidpi_fallback_work() {
        let mut nav = ClipboardNavState::new(2);
        nav.handle_key(ClipboardNavKey::Down);
        assert_eq!(nav.handle_key(ClipboardNavKey::PastePlainText), Some(1));
        nav.set_entry_count(0);
        assert_eq!(nav.handle_key(ClipboardNavKey::PasteSelected), None);
        nav.handle_key(ClipboardNavKey::Escape);
        assert!(!nav.open);

        assert!(clipboard_status_banner(0, None).contains("empty"));
        assert!(
            clipboard_status_banner(0, Some(RecordOutcome::SkippedSecret)).contains("Sensitive")
        );
        assert!(
            clipboard_status_banner(0, Some(RecordOutcome::SkippedEmptyOrOversized))
                .contains("64 KiB")
        );

        let layout = ClipboardLayoutMetrics::for_scale(200, None);
        assert_eq!(layout.theme, Theme::Aurora);
        assert_eq!(layout.row_height_px, 96);
    }

    #[test]
    fn rejects_pgp_private_key_and_oversized_image_meta() {
        let mut hist = ClipboardHistory::default();
        assert_eq!(
            hist.record_text(
                "-----BEGIN PGP PRIVATE KEY BLOCK-----\nabc",
                false,
                &[],
                false,
                "term",
                10,
            ),
            RecordOutcome::SkippedSecret
        );
        assert_eq!(
            hist.record_image_meta(
                "image/png",
                100,
                100,
                MAX_IMAGE_META_BYTES + 1,
                &[],
                false,
                "viewer",
                11,
            ),
            RecordOutcome::SkippedEmptyOrOversized
        );
    }

    #[test]
    fn rejects_control_char_mime_oversized_queries_and_saturates_nav() {
        assert_eq!(RetentionPolicy::from_setting_value(&"1h".repeat(30)), None);
        assert_eq!(RetentionPolicy::from_setting_value("1h\0"), None);
        let mut h = ClipboardHistory::default();
        assert_eq!(
            h.record_image_meta("image/png\x07", 10, 10, 100, &[], false, "app", 1),
            RecordOutcome::SkippedEmptyOrOversized
        );
        h.record_text("hello world", false, &[], false, "app", 1);
        assert!(h.search("hello\0").is_empty());
        assert!(h.search(&"a".repeat(MAX_SEARCH_QUERY_BYTES + 1)).is_empty());
        let mut nav = ClipboardNavState {
            open: true,
            selected_index: usize::MAX,
            entry_count: 5,
        };
        nav.handle_key(ClipboardNavKey::Down);
        assert_eq!(nav.selected_index, usize::MAX);
        nav.handle_key(ClipboardNavKey::Up);
        assert_eq!(nav.selected_index, 4);
        assert_eq!(
            h.record_text("bad\0text", false, &[], false, "app", 2),
            RecordOutcome::SkippedEmptyOrOversized
        );
        assert_eq!(
            h.record_image_meta("text/plain", 10, 10, 100, &[], false, "app", 3),
            RecordOutcome::SkippedEmptyOrOversized
        );
        assert_eq!(
            h.record_image_meta(
                "image/png",
                MAX_IMAGE_DIM + 1,
                10,
                100,
                &[],
                false,
                "app",
                4
            ),
            RecordOutcome::SkippedEmptyOrOversized
        );
        assert!(has_secret_mime_hint(&["text/plain\x07"]));
        assert_eq!(h.toggle_pin(0), None);
    }

    #[test]
    fn baremetal_load_retention_policy_toctou_readonly_and_fallback() {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            load_retention_policy_from_file(std::path::Path::new("/tmp/bad\0clip.conf")),
            RetentionPolicy::Session
        );
        let dir = std::env::temp_dir().join(format!("wcos-clip-ro-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("retention.conf");
        std::fs::write(&f, "1h").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let loaded = load_retention_policy_from_file(&f);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(loaded, RetentionPolicy::OneHour);

        let link = dir.join("link.conf");
        let _ = std::os::unix::fs::symlink(&f, &link);
        assert_eq!(
            load_retention_policy_from_file(&link),
            RetentionPolicy::Session
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
