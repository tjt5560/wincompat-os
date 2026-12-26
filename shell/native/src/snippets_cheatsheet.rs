// SPDX-License-Identifier: MPL-2.0
//! Phase 7 Tier 3 (`P7-33`): Text snippets and searchable per-app shortcuts cheatsheet.
//!
//! Pure-Rust, offline-first, safe Rust only:
//! - Bounded local snippet store (`MAX_SNIPPETS = 256`) with explicit trigger expansion
//!   and case-insensitive search.
//! - Built-in searchable WCOS keyboard shortcuts cheatsheet grouped by scope.

use crate::text;
use crate::theme::Theme;

pub const MAX_SNIPPETS: usize = 256;
pub const MAX_SNIPPET_BODY_BYTES: usize = 16 * 1024;
pub const MAX_SEARCH_QUERY_BYTES: usize = 256;
pub const MAX_SNIPPET_FILE_BYTES: u64 = 256 * 1024;
pub const MAX_SNIPPET_PATH_BYTES: usize = 4096;

fn is_safe_snippet_path(path: &std::path::Path) -> bool {
    if path.as_os_str().is_empty() || path.as_os_str().len() > MAX_SNIPPET_PATH_BYTES {
        return false;
    }
    let s = path.to_string_lossy();
    if s.trim().is_empty() || s.contains('\0') || s.chars().any(|c| c.is_control()) {
        return false;
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
        || s.replace('\\', "/").split('/').any(|seg| seg == "..")
    {
        return false;
    }
    let vfs = format!("/{}", s.trim_start_matches('/'));
    for sys_prefix in ["/dev/", "/proc/", "/sys/"] {
        if vfs.starts_with(sys_prefix) || vfs == sys_prefix[..sys_prefix.len() - 1] {
            return false;
        }
    }
    for anc in path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc == std::path::Path::new("/") {
            break;
        }
        if let Ok(meta) = std::fs::symlink_metadata(anc) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return false;
            }
        }
    }
    true
}

/// TOCTOU-safe bounded snippet loader (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY`).
/// Parses `id\ttrigger\ttitle\tcategory\tbody` lines; returns clean offline copy with no raw paths.
pub fn load_snippets_from_file(path: &std::path::Path) -> Result<SnippetStore, &'static str> {
    if !is_safe_snippet_path(path) {
        return Err("Snippet file path is not allowed.");
    }
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        const O_NOFOLLOW: i32 = 0x20000;
        const O_NONBLOCK: i32 = 0x800;
        const O_CLOEXEC: i32 = 0x80000;
        const O_NOCTTY: i32 = 0x100;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)
            .open(path)
            .map_err(|_| "Snippet file could not be opened safely.")?
    };
    #[cfg(not(unix))]
    let file = std::fs::File::open(path).map_err(|_| "Snippet file could not be opened safely.")?;

    let fmeta = file
        .metadata()
        .map_err(|_| "Snippet file metadata could not be verified.")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (fmeta.permissions().mode() & 0o444) == 0 {
            return Err("Snippet file is not a bounded regular file.");
        }
    }
    if !fmeta.is_file() || fmeta.len() > MAX_SNIPPET_FILE_BYTES {
        return Err("Snippet file is not a bounded regular file.");
    }
    let mut buf = Vec::new();
    use std::io::Read;
    file.take(MAX_SNIPPET_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|_| "Snippet file could not be read.")?;
    if buf.len() as u64 > MAX_SNIPPET_FILE_BYTES || buf.contains(&0) {
        return Err("Snippet file exceeds size limit or contains binary data.");
    }
    let content = std::str::from_utf8(&buf).map_err(|_| "Snippet file is not valid UTF-8.")?;
    let mut store = SnippetStore::new();
    for line in content.lines().take(MAX_SNIPPETS) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(5, '\t');
        if let (Some(id), Some(trig), Some(title), Some(cat), Some(body)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) {
            let _ = store.upsert(id, trig, title, body, cat);
        }
    }
    Ok(store)
}

/// Probe whether a snippet storage directory is writable without leaving `.tmp` residue on
/// read-only (`0o555`/`EROFS`) Live USB media.
pub fn check_snippets_dir_writable(dir: &std::path::Path) -> Result<(), &'static str> {
    if !is_safe_snippet_path(dir) {
        return Err("Snippet directory path is not allowed.");
    }
    let meta = std::fs::symlink_metadata(dir).map_err(|_| {
        "Snippet directory is unavailable; snippets stay in memory for this session."
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("Snippet directory is not a regular folder.");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (meta.permissions().mode() & 0o222) == 0 {
            return Err("Live USB session is read-only; snippets stay in memory for this session.");
        }
    }
    let probe = dir.join(format!(".wcos-snippets-probe-{}.tmp", std::process::id()));
    #[cfg(unix)]
    let opened = {
        use std::os::unix::fs::OpenOptionsExt;
        const O_NOFOLLOW: i32 = 0x20000;
        const O_CLOEXEC: i32 = 0x80000;
        const O_NOCTTY: i32 = 0x100;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(O_NOFOLLOW | O_CLOEXEC | O_NOCTTY)
            .open(&probe)
    };
    #[cfg(not(unix))]
    let opened = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe);

    match opened {
        Ok(f) => {
            drop(f);
            let _ = std::fs::remove_file(&probe);
            Ok(())
        }
        Err(_) => {
            Err("Live USB storage is read-only; snippets are available for this session only.")
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextSnippet {
    pub id: String,
    pub trigger: String,
    pub title: String,
    pub body: String,
    pub category: String,
}

#[derive(Debug, Clone, Default)]
pub struct SnippetStore {
    items: Vec<TextSnippet>,
}

impl SnippetStore {
    pub fn new() -> Self {
        Self { items: Vec::new() }
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn items(&self) -> &[TextSnippet] {
        &self.items
    }

    pub fn upsert(
        &mut self,
        id: &str,
        trigger: &str,
        title: &str,
        body: &str,
        category: &str,
    ) -> Result<(), String> {
        let clean_id = text::clean(id, 64).trim().to_string();
        let clean_trigger = text::clean(trigger, 32).trim().to_string();
        let clean_title = text::clean(title, 64).trim().to_string();
        let clean_cat = text::clean(category, 32).trim().to_string();
        if clean_id.is_empty() {
            return Err("snippet id must not be empty".to_string());
        }
        if clean_trigger.len() < 2 || clean_trigger.chars().any(char::is_whitespace) {
            return Err("snippet trigger must be at least 2 non-whitespace characters".to_string());
        }
        if body.trim().is_empty()
            || body.contains('\0')
            || body.len() > MAX_SNIPPET_BODY_BYTES
            || body.chars().any(|c| {
                (c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
                    || matches!(
                        c,
                        '\u{061C}'
                            | '\u{200E}'
                            | '\u{200F}'
                            | '\u{202A}'..='\u{202E}'
                            | '\u{2066}'..='\u{2069}'
                    )
            })
        {
            return Err(
                "snippet body must be non-empty, NUL-free, and within size limit".to_string(),
            );
        }
        let rec = TextSnippet {
            id: clean_id.clone(),
            trigger: clean_trigger,
            title: if clean_title.is_empty() {
                clean_id.clone()
            } else {
                clean_title
            },
            body: body.to_string(),
            category: if clean_cat.is_empty() {
                "General".to_string()
            } else {
                clean_cat
            },
        };
        if let Some(slot) = self.items.iter_mut().find(|s| s.id == clean_id) {
            *slot = rec;
            return Ok(());
        }
        if self.items.len() >= MAX_SNIPPETS {
            return Err(format!("snippet limit ({MAX_SNIPPETS}) reached"));
        }
        self.items.push(rec);
        Ok(())
    }

    pub fn remove(&mut self, id: &str) -> bool {
        let before = self.items.len();
        self.items.retain(|s| s.id != id);
        self.items.len() != before
    }

    /// Expand an exact trigger token (case-sensitive) into its snippet body.
    pub fn expand_trigger(&self, token: &str) -> Option<&str> {
        if token.len() > 64 || token.contains('\0') || token.chars().any(|c| c.is_control()) {
            return None;
        }
        let trimmed = token.trim();
        self.items
            .iter()
            .find(|s| s.trigger == trimmed)
            .map(|s| s.body.as_str())
    }

    /// Search snippets across trigger, title, category, and body (case-insensitive).
    pub fn search(&self, query: &str) -> Vec<&TextSnippet> {
        let q = text::clean(query, MAX_SEARCH_QUERY_BYTES)
            .trim()
            .to_ascii_lowercase();
        if q.is_empty() {
            return self.items.iter().collect();
        }
        self.items
            .iter()
            .filter(|s| {
                s.trigger.to_ascii_lowercase().contains(&q)
                    || s.title.to_ascii_lowercase().contains(&q)
                    || s.category.to_ascii_lowercase().contains(&q)
                    || s.body.to_ascii_lowercase().contains(&q)
            })
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShortcutEntry {
    pub keys: String,
    pub action: String,
    pub scope: String,
}

/// Built-in WCOS keyboard shortcuts cheatsheet (clean-room, offline).
pub fn default_shortcuts_cheatsheet() -> Vec<ShortcutEntry> {
    vec![
        ShortcutEntry {
            keys: "Super+K".to_string(),
            action: "Open Command Palette".to_string(),
            scope: "Global".to_string(),
        },
        ShortcutEntry {
            keys: "Super+V".to_string(),
            action: "Open Clipboard History".to_string(),
            scope: "Global".to_string(),
        },
        ShortcutEntry {
            keys: "Super+Shift+S".to_string(),
            action: "Region Screenshot & Recording".to_string(),
            scope: "Global".to_string(),
        },
        ShortcutEntry {
            keys: "Super+Shift+C".to_string(),
            action: "Screen Color Picker".to_string(),
            scope: "Global".to_string(),
        },
        ShortcutEntry {
            keys: "Super+/".to_string(),
            action: "Keyboard Shortcuts Cheatsheet".to_string(),
            scope: "Global".to_string(),
        },
        ShortcutEntry {
            keys: "Super+Shift+G".to_string(),
            action: "Controller Full-Screen Launcher".to_string(),
            scope: "Global".to_string(),
        },
        ShortcutEntry {
            keys: "Super+Tab".to_string(),
            action: "Live Window Overview".to_string(),
            scope: "Window Management".to_string(),
        },
        ShortcutEntry {
            keys: "Super+Shift+T".to_string(),
            action: "Toggle Always on Top".to_string(),
            scope: "Window Management".to_string(),
        },
        ShortcutEntry {
            keys: "Super+Shift+Z".to_string(),
            action: "Custom Snap Zone Editor".to_string(),
            scope: "Window Management".to_string(),
        },
        ShortcutEntry {
            keys: "Super+Y".to_string(),
            action: "Toggle One-Click Auto-Tiling".to_string(),
            scope: "Window Management".to_string(),
        },
        ShortcutEntry {
            keys: "Super+Ctrl+D".to_string(),
            action: "New Virtual Desktop".to_string(),
            scope: "Window Management".to_string(),
        },
        ShortcutEntry {
            keys: "Super+Ctrl+Left / Right".to_string(),
            action: "Switch Virtual Desktop".to_string(),
            scope: "Window Management".to_string(),
        },
        ShortcutEntry {
            keys: "Space".to_string(),
            action: "Quick Look Preview".to_string(),
            scope: "Files".to_string(),
        },
        ShortcutEntry {
            keys: "Ctrl+T".to_string(),
            action: "New Folder Tab".to_string(),
            scope: "Files".to_string(),
        },
        ShortcutEntry {
            keys: "F3".to_string(),
            action: "Toggle Split View".to_string(),
            scope: "Files".to_string(),
        },
        ShortcutEntry {
            keys: "F2".to_string(),
            action: "Rename or Batch Rename".to_string(),
            scope: "Files".to_string(),
        },
    ]
}

pub fn search_shortcuts<'a>(
    entries: &'a [ShortcutEntry],
    query: &str,
    scope_filter: Option<&str>,
) -> Vec<&'a ShortcutEntry> {
    let q = text::clean(query, MAX_SEARCH_QUERY_BYTES)
        .trim()
        .to_ascii_lowercase();
    let scope_q = scope_filter
        .map(|s| text::clean(s, 64).trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    entries
        .iter()
        .filter(|e| {
            if let Some(ref sc) = scope_q {
                if e.scope.to_ascii_lowercase() != *sc {
                    return false;
                }
            }
            if q.is_empty() {
                return true;
            }
            e.keys.to_ascii_lowercase().contains(&q)
                || e.action.to_ascii_lowercase().contains(&q)
                || e.scope.to_ascii_lowercase().contains(&q)
        })
        .collect()
}

/// Keyboard-only navigation keys for the Snippets & Shortcuts Cheatsheet overlay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheatsheetNavKey {
    Up,
    Down,
    Home,
    End,
    Activate,
    Escape,
}

/// Keyboard focus and empty-state controller for `P7-33`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheatsheetNavState {
    pub open: bool,
    pub selected_index: usize,
    pub item_count: usize,
}

impl CheatsheetNavState {
    pub fn new(item_count: usize) -> Self {
        Self {
            open: true,
            selected_index: 0,
            item_count,
        }
    }

    pub fn set_item_count(&mut self, count: usize) {
        self.item_count = count;
        if count == 0 {
            self.selected_index = 0;
        } else if self.selected_index >= count {
            self.selected_index = count - 1;
        }
    }

    /// Returns `Some(index)` when `Activate` is pressed on a valid item.
    pub fn handle_key(&mut self, key: CheatsheetNavKey) -> Option<usize> {
        if !self.open {
            return None;
        }
        match key {
            CheatsheetNavKey::Escape => {
                self.open = false;
                None
            }
            CheatsheetNavKey::Up => {
                if self.item_count > 0 && self.selected_index > 0 {
                    self.selected_index -= 1;
                }
                None
            }
            CheatsheetNavKey::Down => {
                if self.selected_index.saturating_add(1) < self.item_count {
                    self.selected_index = self.selected_index.saturating_add(1);
                }
                None
            }
            CheatsheetNavKey::Home => {
                self.selected_index = 0;
                None
            }
            CheatsheetNavKey::End => {
                if self.item_count > 0 {
                    self.selected_index = self.item_count - 1;
                }
                None
            }
            CheatsheetNavKey::Activate => {
                if self.selected_index < self.item_count {
                    Some(self.selected_index)
                } else {
                    None
                }
            }
        }
    }
}

/// User-facing empty/error banner for snippet and shortcut searches.
pub fn empty_state_message(query: &str, store_is_empty: bool, last_error: Option<&str>) -> String {
    if let Some(err) = last_error
        .map(|e| text::clean(e, 120))
        .filter(|e| !e.is_empty())
    {
        return format!("Snippet error: {err}");
    }
    let clean_q = text::clean(query, 64);
    if !clean_q.is_empty() {
        return format!("No snippets or shortcuts match '{clean_q}'.");
    }
    if store_is_empty {
        return "No saved snippets yet. Press Enter on Add Snippet to create one.".to_string();
    }
    "Type to filter snippets or shortcuts, or press Esc to close.".to_string()
}

/// HiDPI and theme-fallback layout metrics for the Snippets & Cheatsheet overlay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheatsheetLayoutMetrics {
    pub theme: Theme,
    pub scale_percent: u16,
    pub row_height_px: u32,
    pub focus_outline_px: u32,
}

impl CheatsheetLayoutMetrics {
    pub fn for_scale(scale_percent: u16, theme: Option<Theme>) -> Self {
        let clamped = if scale_percent == 0 {
            100
        } else {
            scale_percent.clamp(100, 300)
        };
        let row_height_px = (40u32 * u32::from(clamped) + 50) / 100;
        let focus_outline_px = ((2u32 * u32::from(clamped) + 50) / 100).max(2);
        Self {
            theme: theme.unwrap_or_default(),
            scale_percent: clamped,
            row_height_px,
            focus_outline_px,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snippet_store_upserts_expands_and_searches() {
        let mut store = SnippetStore::new();
        assert!(store
            .upsert("sig", ";sig", "Email Sign-Off", "Best,\nAlex", "Work")
            .is_ok());
        assert_eq!(store.expand_trigger(";sig"), Some("Best,\nAlex"));
        assert_eq!(store.expand_trigger(";other"), None);
        assert_eq!(store.search("sign-off").len(), 1);
        assert!(store.remove("sig"));
        assert!(store.is_empty());
    }

    #[test]
    fn snippet_store_rejects_bad_triggers() {
        let mut store = SnippetStore::new();
        assert!(store
            .upsert("a", "x", "Too short", "hello", "General")
            .is_err());
        assert!(store
            .upsert("a", ";a b", "Whitespace", "hello", "General")
            .is_err());
        assert!(store
            .upsert("a", ";ok", "Empty body", "", "General")
            .is_err());
    }

    #[test]
    fn cheatsheet_filters_by_scope_and_query() {
        let sheet = default_shortcuts_cheatsheet();
        assert!(sheet.len() >= 12);
        let files = search_shortcuts(&sheet, "", Some("Files"));
        assert!(files.iter().any(|e| e.action.contains("Quick Look")));
        assert!(files.iter().all(|e| e.scope == "Files"));
        let palette = search_shortcuts(&sheet, "palette", None);
        assert_eq!(palette.len(), 1);
        assert_eq!(palette[0].keys, "Super+K");
    }

    #[test]
    fn keyboard_nav_empty_states_and_hidpi_theme_fallback_work() {
        let mut nav = CheatsheetNavState::new(3);
        assert_eq!(nav.handle_key(CheatsheetNavKey::Down), None);
        assert_eq!(nav.selected_index, 1);
        assert_eq!(nav.handle_key(CheatsheetNavKey::End), None);
        assert_eq!(nav.selected_index, 2);
        assert_eq!(nav.handle_key(CheatsheetNavKey::Activate), Some(2));
        assert_eq!(nav.handle_key(CheatsheetNavKey::Home), None);
        assert_eq!(nav.selected_index, 0);
        nav.set_item_count(0);
        assert_eq!(nav.handle_key(CheatsheetNavKey::Activate), None);
        assert_eq!(nav.handle_key(CheatsheetNavKey::Escape), None);
        assert!(!nav.open);

        assert!(empty_state_message("", true, None).contains("No saved snippets"));
        assert!(empty_state_message("xyz", false, None).contains("xyz"));
        assert!(empty_state_message("", false, Some("bad trigger")).contains("bad trigger"));

        let fallback = CheatsheetLayoutMetrics::for_scale(0, None);
        assert_eq!(fallback.theme, Theme::Aurora);
        assert_eq!(fallback.scale_percent, 100);
        assert_eq!(fallback.row_height_px, 40);
        let hidpi = CheatsheetLayoutMetrics::for_scale(250, Some(Theme::GlassSilk));
        assert_eq!(hidpi.theme, Theme::GlassSilk);
        assert_eq!(hidpi.row_height_px, 100);
        assert!(hidpi.focus_outline_px >= 4);
    }

    #[test]
    fn rejects_nul_and_oversized_snippet_body() {
        let mut store = SnippetStore::new();
        assert!(store.upsert("s1", ";hi", "Hi", "a\0b", "General").is_err());
        let huge = "x".repeat(MAX_SNIPPET_BODY_BYTES + 1);
        assert!(store.upsert("s2", ";big", "Big", &huge, "General").is_err());
    }

    #[test]
    fn rejects_control_char_snippet_body_and_sanitizes_queries() {
        let mut store = SnippetStore::new();
        assert!(store
            .upsert("bad", ";bad", "Bad", "hi\x07there", "General")
            .is_err());
        assert!(store
            .upsert("ok", ";ok", "Ok", "line1\nline2\tindent", "General")
            .is_ok());
        assert_eq!(store.search("\x07ok").len(), 1);
        assert!(store.upsert("ws", ";ws", "Ws", "   ", "General").is_err());
        assert!(store
            .upsert("bidi", ";bidi", "Bidi", "hi\u{202E}there", "General")
            .is_err());
        assert!(store.expand_trigger(";ok\n").is_none());
        assert!(store.expand_trigger(&";".repeat(65)).is_none());
    }

    #[test]
    fn baremetal_snippets_toctou_load_and_readonly_dir_fail_closed() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let root = std::env::temp_dir().join(format!("wcos-snippets-bm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let good = root.join("snippets.tsv");
        std::fs::write(&good, "s1\t;sig\tSignature\tGeneral\tBest regards\n").unwrap();
        let loaded = load_snippets_from_file(&good).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded.expand_trigger(";sig"), Some("Best regards"));

        let link = root.join("link.tsv");
        symlink(&good, &link).unwrap();
        assert!(load_snippets_from_file(&link).is_err());

        let big = root.join("big.tsv");
        std::fs::write(&big, vec![b'a'; (MAX_SNIPPET_FILE_BYTES + 16) as usize]).unwrap();
        assert!(load_snippets_from_file(&big).is_err());

        let nul_file = root.join("nul.tsv");
        std::fs::write(&nul_file, b"s1\t;hi\tHi\tGeneral\ta\0b\n").unwrap();
        assert!(load_snippets_from_file(&nul_file).is_err());

        assert!(load_snippets_from_file(&root).is_err());
        assert!(load_snippets_from_file(std::path::Path::new("/proc/self/cmdline")).is_err());

        let ro_dir = root.join("ro");
        std::fs::create_dir_all(&ro_dir).unwrap();
        std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let ro_err = check_snippets_dir_writable(&ro_dir).unwrap_err();
        assert!(ro_err.contains("read-only"));
        assert!(!ro_err.contains(&ro_dir.to_string_lossy().to_string()));
        assert_eq!(std::fs::read_dir(&ro_dir).unwrap().count(), 0);

        let _ = std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o755));
        let _ = std::fs::remove_dir_all(&root);
    }
}
