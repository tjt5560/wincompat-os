// SPDX-License-Identifier: MPL-2.0
//! Pinned taskbar apps (starting with Files / `wcos-explorer`).
//!
//! Pure data and validation helpers so settings parsing, resolution against installed desktop
//! entries, and built-in fallbacks are tested on the host without a compositor. No network access.

use crate::text::clean;

/// Default pinned desktop entry IDs when `pinned` is not set in `settings.conf`.
pub const DEFAULT_PINNED: &[&str] = &["wcos-explorer.desktop"];
pub const FILES_DESKTOP_ID: &str = "wcos-explorer.desktop";
pub const FILES_FALLBACK_EXEC: &str = "/usr/bin/wcos-explorer";
pub const MAX_PINNED_APPS: usize = 12;
pub const MAX_PINNED_ID_LEN: usize = 128;
pub const MAX_PINNED_INPUT_BYTES: usize = 8 * 1024;
const MAX_LABEL_CHARS: usize = 32;

/// One button rendered in the pinned section of the taskbar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinnedApp {
    pub id: String,
    pub label: String,
    /// Fallback executable path used only when the desktop entry isn't installed in XDG data dirs.
    pub fallback_exec: Option<String>,
}

/// Strict check for an XDG desktop entry ID (`name.desktop`). Rejects paths, whitespace,
/// control characters, bidi overrides, and non-ASCII characters.
pub fn is_valid_desktop_id(id: &str) -> bool {
    if id.is_empty() || id.len() > MAX_PINNED_ID_LEN || !id.ends_with(".desktop") {
        return false;
    }
    let stem = &id[..id.len() - ".desktop".len()];
    if stem.is_empty() || stem.starts_with('.') || id.contains("..") {
        return false;
    }
    id.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Default pinned ID list.
pub fn default_pinned_ids() -> Vec<String> {
    DEFAULT_PINNED.iter().map(|&s| s.to_string()).collect()
}

/// Parse a comma-separated `pinned = ...` settings value.
///
/// - An empty value (`pinned =`) explicitly clears pinned apps (`Some(vec![])`).
/// - Valid IDs are deduplicated in order and capped at `MAX_PINNED_APPS`.
/// - If any non-empty token is present and *every* token is invalid, returns `None` so the caller
///   keeps its previous/default value.
pub fn parse_pinned_ids(value: &str) -> Option<Vec<String>> {
    if value.len() > MAX_PINNED_INPUT_BYTES
        || value.contains('\0')
        || value.chars().any(|c| c.is_control())
    {
        return None;
    }
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    let mut saw_token = false;
    for raw in trimmed.split(',') {
        let token = raw.trim();
        if token.is_empty() {
            continue;
        }
        saw_token = true;
        if !is_valid_desktop_id(token) {
            continue;
        }
        if !out.iter().any(|existing| existing == token) {
            out.push(token.to_string());
            if out.len() >= MAX_PINNED_APPS {
                break;
            }
        }
    }
    if saw_token && out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Resolve pinned desktop IDs against installed `(id, display_name)` pairs.
///
/// Installed entries use their cleaned display name and launch through `.desktop` (`fallback_exec:
/// None`). `wcos-explorer.desktop` falls back to `"Files"` + `/usr/bin/wcos-explorer` if the
/// `.desktop` file has not been installed yet. Unknown uninstalled IDs are skipped.
pub fn resolve_pinned<S: AsRef<str>>(ids: &[String], installed: &[(S, S)]) -> Vec<PinnedApp> {
    let mut out = Vec::new();
    for id in ids {
        if out.len() >= MAX_PINNED_APPS {
            break;
        }
        if !is_valid_desktop_id(id) || out.iter().any(|p: &PinnedApp| p.id == *id) {
            continue;
        }
        if let Some((_, name)) = installed.iter().find(|(app_id, _)| app_id.as_ref() == id) {
            let label = clean(name.as_ref(), MAX_LABEL_CHARS);
            if !label.is_empty() {
                out.push(PinnedApp {
                    id: id.clone(),
                    label,
                    fallback_exec: None,
                });
                continue;
            }
        }
        if id == FILES_DESKTOP_ID {
            out.push(PinnedApp {
                id: id.clone(),
                label: "Files".into(),
                fallback_exec: Some(FILES_FALLBACK_EXEC.into()),
            });
        }
    }
    out
}

/// Label text for a pinned taskbar button (compact on vertical bars).
pub fn button_label(label: &str, vertical: bool) -> String {
    let cleaned = clean(label, MAX_LABEL_CHARS);
    if !vertical {
        return if cleaned.is_empty() {
            "App".into()
        } else {
            cleaned
        };
    }
    let short: String = cleaned.chars().take(5).collect();
    if short.is_empty() {
        "App".into()
    } else {
        short
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_desktop_ids_strictly() {
        for ok in [
            "wcos-explorer.desktop",
            "org.wcos.Files.desktop",
            "app_1-beta.desktop",
        ] {
            assert!(is_valid_desktop_id(ok), "expected valid: {ok:?}");
        }
        for bad in [
            "",
            ".desktop",
            "../evil.desktop",
            "foo/bar.desktop",
            "foo\\bar.desktop",
            "wcos-explorer",
            "wcos-explorer.desktop; rm -rf /",
            "files .desktop",
            "\u{202e}wcos-explorer.desktop",
            "wcos-explorer.desktop\n",
        ] {
            assert!(!is_valid_desktop_id(bad), "expected invalid: {bad:?}");
        }
    }

    #[test]
    fn parses_dedupes_and_caps_pinned_ids() {
        assert_eq!(parse_pinned_ids(""), Some(vec![]));
        assert_eq!(
            parse_pinned_ids(
                "wcos-explorer.desktop, org.example.Notes.desktop, wcos-explorer.desktop"
            ),
            Some(vec![
                "wcos-explorer.desktop".into(),
                "org.example.Notes.desktop".into(),
            ])
        );
        assert_eq!(parse_pinned_ids("../bad.desktop, nope"), None);
        let many = (0..20)
            .map(|i| format!("app{i}.desktop"))
            .collect::<Vec<_>>()
            .join(", ");
        let parsed = parse_pinned_ids(&many).unwrap();
        assert_eq!(parsed.len(), MAX_PINNED_APPS);
    }

    #[test]
    fn resolves_files_installed_and_fallback_and_skips_missing() {
        let ids = vec![
            "wcos-explorer.desktop".into(),
            "missing.desktop".into(),
            "notes.desktop".into(),
        ];
        let installed = vec![
            ("wcos-explorer.desktop", "Files"),
            ("notes.desktop", "My Notes"),
        ];
        let resolved = resolve_pinned(&ids, &installed);
        assert_eq!(
            resolved,
            vec![
                PinnedApp {
                    id: "wcos-explorer.desktop".into(),
                    label: "Files".into(),
                    fallback_exec: None,
                },
                PinnedApp {
                    id: "notes.desktop".into(),
                    label: "My Notes".into(),
                    fallback_exec: None,
                },
            ]
        );

        let fallback = resolve_pinned(&default_pinned_ids(), &Vec::<(&str, &str)>::new());
        assert_eq!(
            fallback,
            vec![PinnedApp {
                id: FILES_DESKTOP_ID.into(),
                label: "Files".into(),
                fallback_exec: Some(FILES_FALLBACK_EXEC.into()),
            }]
        );
    }

    #[test]
    fn button_label_compacts_for_vertical_bar() {
        assert_eq!(button_label("Files", false), "Files");
        assert_eq!(button_label("Calculator", true), "Calcu");
    }

    #[test]
    fn rejects_oversized_or_nul_pinned_input_and_cleans_button_label() {
        assert_eq!(parse_pinned_ids("wcos-explorer.desktop\0"), None);
        let huge = "a".repeat(MAX_PINNED_INPUT_BYTES + 1);
        assert_eq!(parse_pinned_ids(&huge), None);
        assert_eq!(button_label("\u{202e}Files\n", false), "Files");
        assert_eq!(parse_pinned_ids("wcos-explorer.desktop\n"), None);
        let ids: Vec<String> = (0..(MAX_PINNED_APPS + 5))
            .map(|i| format!("app{i}.desktop"))
            .collect();
        let inst: Vec<(String, String)> = ids.iter().map(|id| (id.clone(), "App".into())).collect();
        assert_eq!(resolve_pinned(&ids, &inst).len(), MAX_PINNED_APPS);
    }
}
