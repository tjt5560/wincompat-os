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
use std::path::{Path, PathBuf};

use crate::text;

pub const MAX_TAGS_PER_FILE: usize = 8;
pub const MAX_SEARCH_RESULTS: usize = 500;
pub const MAX_SEARCH_DEPTH: usize = 8;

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
        let clean = text::clean(name, 32).trim().to_string();
        if clean.is_empty() || clean.len() > 32 {
            return Err("tag name must be 1..=32 characters".to_string());
        }
        let key = path.into();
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
    let root_meta = fs::symlink_metadata(root)
        .map_err(|e| format!("cannot inspect search root: {e}"))?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err("search root must be a real non-symlink directory".to_string());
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
            if meta.file_type().is_symlink() {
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
        let base = std::env::temp_dir().join(format!(
            "wcos-folder-search-{}",
            std::process::id()
        ));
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
}
