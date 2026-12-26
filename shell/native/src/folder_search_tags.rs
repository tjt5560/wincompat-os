// SPDX-License-Identifier: MPL-2.0
//! Phase 7 Tier 3 (`P7-34`): In-folder search and local file tags.
//!
//! Pure-Rust, offline-first, safe Rust only:
//! - Local color-coded file tags (`TagStore`, `MAX_TAGS_PER_FILE = 8`) using WCOS
//!   original theme accent colors.
//! - Bounded in-folder search (`MAX_SEARCH_RESULTS = 500`) that skips symlinks via
//!   `symlink_metadata` so recursive walks never loop or escape the target directory.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::text;
use crate::theme::Theme;

pub const MAX_TAGS_PER_FILE: usize = 8;
pub const MAX_SEARCH_RESULTS: usize = 500;
pub const MAX_SEARCH_DEPTH: usize = 8;
pub const MAX_TAGGED_FILES: usize = 4096;
pub const MAX_QUERY_LEN: usize = 256;
pub const MAX_FOLDER_PATH_BYTES: usize = 4096;
pub const MAX_TAG_NAME_BYTES: usize = 32;

pub fn is_safe_folder_path(path: &Path) -> bool {
    let Some(s) = path.to_str() else {
        return false;
    };
    if s.is_empty()
        || s.trim().is_empty()
        || s.len() > MAX_FOLDER_PATH_BYTES
        || s.contains('\0')
        || s.chars().any(|c| c.is_control())
        || path.components().any(|c| matches!(c, Component::ParentDir))
    {
        return false;
    }
    let replaced = s.replace('\\', "/");
    if replaced.split('/').any(|seg| seg == "..") {
        return false;
    }
    let vfs = format!("/{}", replaced.trim_start_matches('/'));
    if matches!(vfs.as_str(), "/dev" | "/proc" | "/sys")
        || vfs.starts_with("/dev/")
        || vfs.starts_with("/proc/")
        || vfs.starts_with("/sys/")
    {
        return false;
    }
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return false;
            }
        }
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if !meta.file_type().is_file() && !meta.file_type().is_dir() {
            return false;
        }
    }
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FileTagColor {
    Teal,
    Amber,
    Coral,
    Lilac,
    Cyan,
    Slate,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileTag {
    pub name: String,
    pub color: FileTagColor,
}

#[derive(Debug, Clone, Default)]
pub struct TagStore {
    by_path: BTreeMap<PathBuf, Vec<FileTag>>,
}

impl TagStore {
    pub fn new() -> Self {
        Self {
            by_path: BTreeMap::new(),
        }
    }

    pub fn add_tag(
        &mut self,
        path: impl Into<PathBuf>,
        name: &str,
        color: FileTagColor,
    ) -> Result<(), String> {
        if name.contains('\0') || name.chars().any(|c| c.is_control()) {
            return Err("tag name must not contain control characters".to_string());
        }
        let clean = text::clean(name, MAX_TAG_NAME_BYTES).trim().to_string();
        if clean.is_empty() || clean.len() > MAX_TAG_NAME_BYTES {
            return Err("tag name must be 1..=32 characters".to_string());
        }
        let key = path.into();
        if !is_safe_folder_path(&key) {
            return Err("disallowed path for file tag".to_string());
        }
        if !self.by_path.contains_key(&key) && self.by_path.len() >= MAX_TAGGED_FILES {
            return Err(format!("max {MAX_TAGGED_FILES} tagged files"));
        }
        let list = self.by_path.entry(key).or_default();
        if let Some(existing) = list
            .iter_mut()
            .find(|t| t.name.eq_ignore_ascii_case(&clean))
        {
            existing.color = color;
            return Ok(());
        }
        if list.len() >= MAX_TAGS_PER_FILE {
            return Err(format!("max {MAX_TAGS_PER_FILE} tags per file"));
        }
        list.push(FileTag { name: clean, color });
        Ok(())
    }

    pub fn remove_tag(&mut self, path: &Path, name: &str) -> bool {
        if let Some(list) = self.by_path.get_mut(path) {
            let before = list.len();
            list.retain(|t| !t.name.eq_ignore_ascii_case(name.trim()));
            let removed = list.len() != before;
            if list.is_empty() {
                self.by_path.remove(path);
            }
            return removed;
        }
        false
    }

    pub fn tags_for(&self, path: &Path) -> &[FileTag] {
        self.by_path.get(path).map(|v| v.as_slice()).unwrap_or(&[])
    }

    pub fn has_tag(&self, path: &Path, name: &str) -> bool {
        self.tags_for(path)
            .iter()
            .any(|t| t.name.eq_ignore_ascii_case(name.trim()))
    }

    pub fn paths_with_tag(&self, name: &str) -> Vec<PathBuf> {
        let needle = name.trim();
        self.by_path
            .iter()
            .filter(|(_, tags)| tags.iter().any(|t| t.name.eq_ignore_ascii_case(needle)))
            .map(|(p, _)| p.clone())
            .collect()
    }
}

#[derive(Debug, Clone, Default)]
pub struct FolderSearchQuery {
    pub text: String,
    pub extension: Option<String>,
    pub tag: Option<String>,
    pub recursive: bool,
    pub max_depth: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderSearchHit {
    pub path: PathBuf,
    pub file_name: String,
    pub size_bytes: u64,
    pub is_dir: bool,
    pub tags: Vec<FileTag>,
}

/// Search `root` locally without following symlinks, bounded by `MAX_SEARCH_RESULTS`.
pub fn search_folder(
    root: &Path,
    query: &FolderSearchQuery,
    tags: &TagStore,
) -> Result<Vec<FolderSearchHit>, String> {
    if !is_safe_folder_path(root) {
        return Err("disallowed search root path".to_string());
    }
    if query.text.len() > MAX_QUERY_LEN
        || query.text.contains('\0')
        || query.text.chars().any(|c| c.is_control())
    {
        return Err("invalid search query text".to_string());
    }
    if let Some(ref ext) = query.extension {
        if ext.len() > 64 || ext.contains('\0') || ext.chars().any(|c| c.is_control()) {
            return Err("invalid search extension filter".to_string());
        }
    }
    if let Some(ref tag) = query.tag {
        if tag.len() > MAX_TAG_NAME_BYTES
            || tag.contains('\0')
            || tag.chars().any(|c| c.is_control())
        {
            return Err("invalid search tag filter".to_string());
        }
    }
    let root_meta = fs::symlink_metadata(root).map_err(|e| {
        format!(
            "cannot inspect search root: {}",
            text::scrub_user_path(&e.to_string())
        )
    })?;
    {
        use std::os::unix::fs::PermissionsExt;
        if root_meta.file_type().is_symlink()
            || !root_meta.is_dir()
            || (root_meta.permissions().mode() & 0o444) == 0
        {
            return Err("search root must be a real non-symlink directory".to_string());
        }
    }
    let depth_limit = if query.recursive {
        query.max_depth.clamp(1, MAX_SEARCH_DEPTH)
    } else {
        1
    };
    let text_q = query.text.trim().to_ascii_lowercase();
    let ext_q = query
        .extension
        .as_deref()
        .map(|s| s.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let tag_q = query
        .tag
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut hits = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if hits.len() >= MAX_SEARCH_RESULTS {
            break;
        }
        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(_) => continue,
        };
        let mut children: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|x| x.path())).collect();
        children.sort();
        for path in children {
            if hits.len() >= MAX_SEARCH_RESULTS {
                break;
            }
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.file_type().is_symlink() || (!meta.is_dir() && !meta.is_file()) {
                continue;
            }
            let is_dir = meta.is_dir();
            if is_dir && depth + 1 < depth_limit {
                stack.push((path.clone(), depth + 1));
            }
            let file_name = path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            if !text_q.is_empty() && !file_name.to_ascii_lowercase().contains(&text_q) {
                continue;
            }
            if let Some(ref ext) = ext_q {
                let actual = path
                    .extension()
                    .map(|e| e.to_string_lossy().to_ascii_lowercase())
                    .unwrap_or_default();
                if &actual != ext {
                    continue;
                }
            }
            if let Some(tag_name) = tag_q {
                if !tags.has_tag(&path, tag_name) {
                    continue;
                }
            }
            hits.push(FolderSearchHit {
                tags: tags.tags_for(&path).to_vec(),
                path,
                file_name,
                size_bytes: if is_dir { 0 } else { meta.len() },
                is_dir,
            });
        }
    }
    hits.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(hits)
}

impl FileTagColor {
    /// Theme-aware WCAG-friendly accent hex for tag chips, falling back to `Theme::Aurora`.
    pub fn hex_for_theme(self, theme: Option<Theme>) -> &'static str {
        let dark = theme.unwrap_or_default().is_dark();
        if dark {
            match self {
                Self::Teal => "#2dd4bf",
                Self::Amber => "#fbbf24",
                Self::Coral => "#fb7185",
                Self::Lilac => "#c084fc",
                Self::Cyan => "#38bdf8",
                Self::Slate => "#94a3b8",
            }
        } else {
            match self {
                Self::Teal => "#0f766e",
                Self::Amber => "#b45309",
                Self::Coral => "#be123c",
                Self::Lilac => "#7e22ce",
                Self::Cyan => "#0369a1",
                Self::Slate => "#475569",
            }
        }
    }
}

/// HiDPI and theme-fallback metrics for file tag chips and search rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TagChipMetrics {
    pub theme: Theme,
    pub scale_percent: u16,
    pub chip_height_px: u32,
    pub focus_outline_px: u32,
}

impl TagChipMetrics {
    pub fn for_scale(scale_percent: u16, theme: Option<Theme>) -> Self {
        let clamped = if scale_percent == 0 {
            100
        } else {
            scale_percent.clamp(100, 300)
        };
        Self {
            theme: theme.unwrap_or_default(),
            scale_percent: clamped,
            chip_height_px: (24u32 * u32::from(clamped) + 50) / 100,
            focus_outline_px: ((2u32 * u32::from(clamped) + 50) / 100).max(2),
        }
    }
}

/// Keyboard-only navigation keys for in-folder search results.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderSearchNavKey {
    Up,
    Down,
    Home,
    End,
    OpenSelected,
    ClearSearch,
    Escape,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderSearchNavState {
    pub active: bool,
    pub selected_index: usize,
    pub result_count: usize,
}

impl FolderSearchNavState {
    pub fn new(result_count: usize) -> Self {
        Self {
            active: true,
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

    pub fn handle_key(&mut self, key: FolderSearchNavKey) -> Option<usize> {
        if !self.active {
            return None;
        }
        match key {
            FolderSearchNavKey::Escape | FolderSearchNavKey::ClearSearch => {
                self.active = false;
                self.selected_index = 0;
                None
            }
            FolderSearchNavKey::Up => {
                if self.result_count > 0 && self.selected_index > 0 {
                    self.selected_index -= 1;
                }
                None
            }
            FolderSearchNavKey::Down => {
                if self.selected_index + 1 < self.result_count {
                    self.selected_index += 1;
                }
                None
            }
            FolderSearchNavKey::Home => {
                self.selected_index = 0;
                None
            }
            FolderSearchNavKey::End => {
                if self.result_count > 0 {
                    self.selected_index = self.result_count - 1;
                }
                None
            }
            FolderSearchNavKey::OpenSelected => {
                if self.selected_index < self.result_count {
                    Some(self.selected_index)
                } else {
                    None
                }
            }
        }
    }
}

/// Empty, truncated, and error status banner for in-folder search.
pub fn folder_search_status_banner(
    query: &FolderSearchQuery,
    result: &Result<Vec<FolderSearchHit>, String>,
) -> String {
    match result {
        Err(err) => format!(
            "Search unavailable: {}",
            text::clean(&text::scrub_user_path(err), 120)
        ),
        Ok(hits) if hits.is_empty() => {
            if !query.text.trim().is_empty()
                || query
                    .extension
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
                || query.tag.as_deref().is_some_and(|s| !s.trim().is_empty())
            {
                "No files match the current search and tag filters.".to_string()
            } else {
                "This folder is empty.".to_string()
            }
        }
        Ok(hits) if hits.len() >= MAX_SEARCH_RESULTS => {
            format!(
                "Showing first {MAX_SEARCH_RESULTS} results. Refine your search to narrow down."
            )
        }
        Ok(hits) => format!("{} item(s) found.", hits.len()),
    }
}

/// TOCTOU-safe read of a local `path\ttag` store file
/// (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY` + `fmeta` regular-file and size checks).
/// Falls back cleanly to an empty `TagStore` on missing, symlinked, oversized, or corrupt files.
#[allow(dead_code)]
pub fn load_tag_store_from_file(path: &Path) -> TagStore {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    const MAX_TAG_STORE_BYTES: u64 = 64 * 1024;
    if !is_safe_folder_path(path) {
        return TagStore::new();
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return TagStore::new();
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_TAG_STORE_BYTES {
        return TagStore::new();
    }
    const O_NOFOLLOW: i32 = 0x20000;
    const O_NONBLOCK: i32 = 0x800;
    const O_CLOEXEC: i32 = 0x80000;
    const O_NOCTTY: i32 = 0x100;
    let Ok(file) = fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)
        .open(path)
    else {
        return TagStore::new();
    };
    use std::os::unix::fs::PermissionsExt;
    let Ok(fmeta) = file.metadata() else {
        return TagStore::new();
    };
    if !fmeta.is_file()
        || fmeta.len() > MAX_TAG_STORE_BYTES
        || (fmeta.permissions().mode() & 0o444) == 0
    {
        return TagStore::new();
    }
    let mut buf = Vec::new();
    if file
        .take(MAX_TAG_STORE_BYTES + 1)
        .read_to_end(&mut buf)
        .is_err()
        || (buf.len() as u64) > MAX_TAG_STORE_BYTES
    {
        return TagStore::new();
    }
    let Ok(text) = String::from_utf8(buf) else {
        return TagStore::new();
    };
    let mut store = TagStore::new();
    for line in text.lines() {
        if let Some((raw_p, raw_tag)) = line.split_once('\t') {
            let _ = store.add_tag(Path::new(raw_p.trim()), raw_tag.trim(), FileTagColor::Teal);
        }
    }
    store
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tag_store_adds_updates_and_queries_tags() {
        let mut store = TagStore::new();
        let p = PathBuf::from("/tmp/report.pdf");
        assert!(store.add_tag(&p, "Taxes", FileTagColor::Teal).is_ok());
        assert!(store.add_tag(&p, "taxes", FileTagColor::Amber).is_ok());
        assert_eq!(store.tags_for(&p).len(), 1);
        assert_eq!(store.tags_for(&p)[0].color, FileTagColor::Amber);
        assert_eq!(store.paths_with_tag("TAXES"), vec![p.clone()]);
        assert!(store.remove_tag(&p, "taxes"));
        assert!(store.tags_for(&p).is_empty());
    }

    #[test]
    fn search_folder_filters_by_name_extension_tag_and_skips_symlinks() {
        let base = std::env::temp_dir().join(format!("wcos-folder-search-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let sub = base.join("nested");
        fs::create_dir_all(&sub).expect("mkdir");
        let f1 = base.join("invoice_2026.pdf");
        let f2 = sub.join("notes_2026.txt");
        fs::write(&f1, b"pdf").expect("write f1");
        fs::write(&f2, b"txt").expect("write f2");
        #[cfg(unix)]
        let _ = std::os::unix::fs::symlink(&f1, base.join("link_2026.pdf"));

        let mut tags = TagStore::new();
        tags.add_tag(&f1, "Finance", FileTagColor::Coral).unwrap();

        let q = FolderSearchQuery {
            text: "2026".to_string(),
            extension: Some("pdf".to_string()),
            tag: Some("finance".to_string()),
            recursive: true,
            max_depth: 4,
        };
        let hits = search_folder(&base, &q, &tags).expect("search");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].file_name, "invoice_2026.pdf");

        let q_all = FolderSearchQuery {
            text: "2026".to_string(),
            recursive: true,
            max_depth: 4,
            ..Default::default()
        };
        let all_hits = search_folder(&base, &q_all, &tags).expect("search all");
        assert_eq!(all_hits.len(), 2);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn tag_theme_fallback_hidpi_keyboard_nav_and_empty_error_banners_work() {
        assert_eq!(FileTagColor::Teal.hex_for_theme(None), "#2dd4bf");
        assert_eq!(
            FileTagColor::Teal.hex_for_theme(Some(Theme::GlassSilk)),
            "#0f766e"
        );
        let metrics = TagChipMetrics::for_scale(200, None);
        assert_eq!(metrics.theme, Theme::Aurora);
        assert_eq!(metrics.chip_height_px, 48);

        let mut nav = FolderSearchNavState::new(2);
        nav.handle_key(FolderSearchNavKey::Down);
        assert_eq!(nav.handle_key(FolderSearchNavKey::OpenSelected), Some(1));
        nav.set_result_count(0);
        assert_eq!(nav.handle_key(FolderSearchNavKey::OpenSelected), None);
        nav.handle_key(FolderSearchNavKey::Escape);
        assert!(!nav.active);

        let q = FolderSearchQuery {
            text: "missing".to_string(),
            ..Default::default()
        };
        assert!(folder_search_status_banner(&q, &Ok(vec![])).contains("No files match"));
        assert!(
            folder_search_status_banner(&FolderSearchQuery::default(), &Ok(vec![]))
                .contains("empty")
        );
        assert!(
            folder_search_status_banner(&q, &Err("symlink root".to_string()))
                .contains("symlink root")
        );
    }

    #[test]
    fn rejects_traversal_system_paths_and_control_queries() {
        assert!(!is_safe_folder_path(Path::new("")));
        assert!(!is_safe_folder_path(Path::new("/tmp/../etc")));
        assert!(!is_safe_folder_path(Path::new("/proc/self")));
        assert!(!is_safe_folder_path(Path::new("/tmp/bad\x07dir")));
        let mut store = TagStore::new();
        assert!(store
            .add_tag("/proc/self/cmdline", "bad", FileTagColor::Slate)
            .is_err());
        let bad_q = FolderSearchQuery {
            text: "bad\0query".to_string(),
            ..Default::default()
        };
        assert!(search_folder(&std::env::temp_dir(), &bad_q, &store).is_err());
        assert!(!is_safe_folder_path(Path::new("   ")));
        assert!(!is_safe_folder_path(Path::new(&format!(
            "/{}",
            "a".repeat(MAX_FOLDER_PATH_BYTES + 1)
        ))));
        assert!(store
            .add_tag("/tmp/ok.txt", "bad\x07tag", FileTagColor::Teal)
            .is_err());
    }

    #[test]
    fn baremetal_search_readonly_usb_and_tag_store_toctou_fallback() {
        use std::os::unix::fs::PermissionsExt;
        assert!(!load_tag_store_from_file(Path::new("/tmp/bad\0tags.tsv"))
            .has_tag(Path::new("/tmp/x"), "Work"));

        let dir = std::env::temp_dir().join(format!("wcos-fst-ro-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let note = dir.join("usb-notes.txt");
        fs::write(&note, b"ok").unwrap();
        let tsv = dir.join("tags.tsv");
        fs::write(&tsv, format!("{}\tWork\n", note.display())).unwrap();
        fs::set_permissions(&note, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&tsv, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();

        let store = load_tag_store_from_file(&tsv);
        let hits = search_folder(
            &dir,
            &FolderSearchQuery {
                text: "usb-notes".into(),
                ..FolderSearchQuery::default()
            },
            &store,
        )
        .expect("readonly USB folder search should succeed");

        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(hits.len(), 1);
        assert!(store.has_tag(&note, "Work"));

        let link = dir.join("link.tsv");
        let _ = std::os::unix::fs::symlink(&tsv, &link);
        assert!(!load_tag_store_from_file(&link).has_tag(&note, "Work"));
        let _ = fs::remove_dir_all(&dir);
    }
}
