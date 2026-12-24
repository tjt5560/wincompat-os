// SPDX-License-Identifier: MPL-2.0
//! Phase 7 Tier 3 (`P7-33`): Text snippets and searchable per-app shortcuts cheatsheet.
//!
//! Pure-Rust, offline-first, safe Rust only:
//! - Bounded local snippet store (`MAX_SNIPPETS = 256`) with explicit trigger expansion
//!   and case-insensitive search.
//! - Built-in searchable WCOS keyboard shortcuts cheatsheet grouped by scope.

use crate::text;

pub const MAX_SNIPPETS: usize = 256;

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
        if body.is_empty() {
            return Err("snippet body must not be empty".to_string());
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
        let trimmed = token.trim();
        self.items
            .iter()
            .find(|s| s.trigger == trimmed)
            .map(|s| s.body.as_str())
    }

    /// Search snippets across trigger, title, category, and body (case-insensitive).
    pub fn search(&self, query: &str) -> Vec<&TextSnippet> {
        let q = query.trim().to_ascii_lowercase();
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
    let q = query.trim().to_ascii_lowercase();
    let scope_q = scope_filter
        .map(|s| s.trim().to_ascii_lowercase())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snippet_store_upserts_expands_and_searches() {
        let mut store = SnippetStore::new();
        assert!(store.upsert("sig", ";sig", "Email Sign-Off", "Best,\nAlex", "Work").is_ok());
        assert_eq!(store.expand_trigger(";sig"), Some("Best,\nAlex"));
        assert_eq!(store.expand_trigger(";other"), None);
        assert_eq!(store.search("sign-off").len(), 1);
        assert!(store.remove("sig"));
        assert!(store.is_empty());
    }

    #[test]
    fn snippet_store_rejects_bad_triggers() {
        let mut store = SnippetStore::new();
        assert!(store.upsert("a", "x", "Too short", "hello", "General").is_err());
        assert!(store.upsert("a", ";a b", "Whitespace", "hello", "General").is_err());
        assert!(store.upsert("a", ";ok", "Empty body", "", "General").is_err());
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
}
