// SPDX-License-Identifier: MPL-2.0
//! Bounded, symlink-safe local user-file indexing for Start search (M1_SPEC P8 & P5).
//!
//! Scans only `$HOME/Documents`, `$HOME/Desktop`, and `$HOME/Downloads` up to depth 2,
//! refuses all symlinks fail-closed, respects `hide_recent_files`, and makes zero
//! network requests. Plain Rust, no GTK.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::apps::App;
use crate::text;

pub const FILE_ID_PREFIX: &str = "/file:";
pub const MAX_FILES_TOTAL: usize = 256;
pub const MAX_DEPTH: usize = 2;
pub const MAX_FILE_ID_BYTES: usize = 4096;
pub const MAX_USER_PATH_BYTES: usize = 4096;
pub const MAX_DIR_ENTRIES_SCAN: usize = 2048;
pub const MAX_LOCAL_FILE_PREVIEW_BYTES: u64 = 16 * 1024 * 1024;
const USER_DIRS: [&str; 3] = ["Documents", "Desktop", "Downloads"];

/// Index bounded, symlink-safe regular files under `$HOME/{Documents,Desktop,Downloads}`
/// for local Start search (P8). Returns an empty list when `hide_recent_files` is enabled (P5).
fn has_symlink_ancestor(p: &Path) -> bool {
    let mut cur = PathBuf::new();
    for comp in p.components() {
        cur.push(comp);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return true;
            }
        }
    }
    false
}

fn is_safe_user_path(p: &Path) -> bool {
    let s = p.to_string_lossy();
    if s.is_empty()
        || s.trim().is_empty()
        || s.len() > MAX_USER_PATH_BYTES
        || s.contains('\0')
        || s.chars().any(|c| c.is_control())
    {
        return false;
    }
    if p.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
        || s.replace('\\', "/").split('/').any(|seg| seg == "..")
    {
        return false;
    }
    let vfs = format!("/{}", s.trim_start_matches('/'));
    for sys in ["/dev/", "/proc/", "/sys/"] {
        if vfs.starts_with(sys) || vfs == sys[..sys.len() - 1] {
            return false;
        }
    }
    true
}

pub fn index_user_files(home: &Path, hide_recent_files: bool) -> Vec<App> {
    if !is_safe_user_path(home) || has_symlink_ancestor(home) {
        return Vec::new();
    }
    if hide_recent_files {
        return Vec::new();
    }
    let mut out = Vec::new();
    for dir_name in USER_DIRS {
        if out.len() >= MAX_FILES_TOTAL {
            break;
        }
        let root = home.join(dir_name);
        let Ok(meta) = fs::symlink_metadata(&root) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            continue;
        }
        scan_dir(&root, dir_name, 0, &mut out);
    }
    out
}

fn scan_dir(dir: &Path, category: &str, depth: usize, out: &mut Vec<App>) {
    if depth > MAX_DEPTH || out.len() >= MAX_FILES_TOTAL {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = rd
        .flatten()
        .take(MAX_DIR_ENTRIES_SCAN)
        .map(|e| e.path())
        .collect();
    entries.sort();

    for path in entries {
        if out.len() >= MAX_FILES_TOTAL {
            break;
        }
        let Some(name_os) = path.file_name() else {
            continue;
        };
        let name_str = name_os.to_string_lossy();
        if name_str.starts_with('.') {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.file_type().is_dir() {
            if depth < MAX_DEPTH {
                scan_dir(&path, category, depth + 1, out);
            }
            continue;
        }
        if !meta.file_type().is_file() {
            continue;
        }
        let clean_name = text::clean(&name_str, 80);
        if clean_name.is_empty() {
            continue;
        }
        let mut words = vec!["file".to_string(), category.to_ascii_lowercase()];
        if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
            let s = text::clean(stem, 64);
            if !s.is_empty() {
                words.push(s);
            }
        }
        if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
            let e = text::clean(ext, 16).to_ascii_lowercase();
            if !e.is_empty() {
                words.push(e);
            }
        }
        out.push(App {
            id: format!("{FILE_ID_PREFIX}{}", path.to_string_lossy()),
            name: clean_name,
            words,
            ..App::default()
        });
    }
}

/// Extract an absolute local path from a `/file:...` Start entry ID.
#[allow(dead_code)]
pub fn file_path_from_id(id: &str) -> Option<PathBuf> {
    if id.len() > MAX_FILE_ID_BYTES {
        return None;
    }
    let raw = id.strip_prefix(FILE_ID_PREFIX)?;
    if raw.is_empty()
        || raw.trim().is_empty()
        || raw.contains('\0')
        || raw.chars().any(|c| c.is_control())
    {
        return None;
    }
    let p = PathBuf::from(raw);
    if !p.is_absolute() || !is_safe_user_path(&p) {
        return None;
    }
    Some(p)
}

/// Open a local user file's containing folder in `wcos-explorer`, refusing symlinks.
#[allow(dead_code)]
pub fn open_local_file(path: &Path) -> bool {
    if !path.is_absolute() || !is_safe_user_path(path) || has_symlink_ancestor(path) {
        return false;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || (!meta.file_type().is_file() && !meta.file_type().is_dir())
    {
        return false;
    }
    let target = if meta.file_type().is_dir() {
        path
    } else {
        match path.parent() {
            Some(p) => p,
            None => return false,
        }
    };
    if !fs::symlink_metadata(target)
        .map(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
        .unwrap_or(false)
    {
        return false;
    }
    Command::new("wcos-explorer")
        .env_remove("DISPLAY")
        .arg(target)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .is_ok()
}

/// TOCTOU-safe regular-file verification before previewing or handing off a local user file.
/// Uses `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY` + `fmeta.is_file()` + size cap,
/// returning clean offline copy with no raw user paths.
#[allow(dead_code)]
pub fn verify_local_file_toctou(path: &Path) -> Result<(), &'static str> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    if !path.is_absolute() || !is_safe_user_path(path) || has_symlink_ancestor(path) {
        return Err("File path is not allowed.");
    }
    const O_NOFOLLOW: i32 = 0x20000;
    const O_NONBLOCK: i32 = 0x800;
    const O_CLOEXEC: i32 = 0x80000;
    const O_NOCTTY: i32 = 0x100;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)
        .open(path)
        .map_err(|_| "File could not be opened safely.")?;
    let fmeta = file
        .metadata()
        .map_err(|_| "File metadata could not be read.")?;
    if !fmeta.is_file()
        || (fmeta.permissions().mode() & 0o444) == 0
        || fmeta.len() > MAX_LOCAL_FILE_PREVIEW_BYTES
    {
        return Err("Only regular files within the preview size limit are supported.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apps;
    use std::os::unix::fs::PermissionsExt;
    use std::time::Instant;

    #[test]
    fn missing_directories_and_hide_recent_files_return_empty() {
        let base = std::env::temp_dir().join(format!("wcos-p8-empty-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        assert!(index_user_files(&base, false).is_empty());

        fs::create_dir_all(base.join("Documents")).unwrap();
        fs::write(base.join("Documents/notes.txt"), "hello").unwrap();
        assert_eq!(index_user_files(&base, false).len(), 1);
        assert!(
            index_user_files(&base, true).is_empty(),
            "hide_recent_files=true must suppress local user files"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn skips_symlinks_hidden_files_and_unreadable_dirs_fail_closed() {
        let base = std::env::temp_dir().join(format!("wcos-p8-sec-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("Documents/sub")).unwrap();
        fs::create_dir_all(base.join("Downloads")).unwrap();
        let outside = base.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), "no").unwrap();

        // Symlinked root dir Desktop -> outside must be ignored.
        std::os::unix::fs::symlink(&outside, base.join("Desktop")).unwrap();
        // Symlinked subdir and symlinked file inside Documents must be ignored.
        std::os::unix::fs::symlink(&outside, base.join("Documents/linked_dir")).unwrap();
        std::os::unix::fs::symlink(
            outside.join("secret.txt"),
            base.join("Documents/linked.txt"),
        )
        .unwrap();
        // Hidden file must be ignored.
        fs::write(base.join("Documents/.hidden.txt"), "hidden").unwrap();
        // Valid regular files must be indexed.
        fs::write(base.join("Documents/budget.csv"), "1,2,3").unwrap();
        fs::write(base.join("Documents/sub/report.pdf"), "%PDF").unwrap();
        fs::write(base.join("Downloads/installer-guide.txt"), "guide").unwrap();

        // Unreadable subdirectory (if non-root) must be skipped gracefully without panicking.
        let locked = base.join("Documents/locked");
        fs::create_dir_all(&locked).unwrap();
        fs::write(locked.join("cant_read.txt"), "x").unwrap();
        let _ = fs::set_permissions(&locked, fs::Permissions::from_mode(0o000));

        let files = index_user_files(&base, false);
        let names: Vec<&str> = files.iter().map(|a| a.name.as_str()).collect();
        assert!(names.contains(&"budget.csv"));
        assert!(names.contains(&"report.pdf"));
        assert!(names.contains(&"installer-guide.txt"));
        assert!(!names.contains(&"secret.txt"));
        assert!(!names.contains(&"linked.txt"));
        assert!(!names.contains(&".hidden.txt"));

        // Verify file_path_from_id rejects relative and NUL paths.
        assert!(file_path_from_id("/file:relative/path").is_none());
        assert!(file_path_from_id("/file:/tmp/bad\0name").is_none());
        assert!(file_path_from_id(&files[0].id).is_some());

        let _ = fs::set_permissions(&locked, fs::Permissions::from_mode(0o755));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn p8_combined_apps_settings_and_files_search_under_100ms() {
        let mut items: Vec<App> = Vec::with_capacity(2100);
        // Settings & built-in actions
        items.push(App {
            id: "/personalization".into(),
            name: "Personalization".into(),
            words: ["settings", "theme", "taskbar", "aurora"]
                .map(String::from)
                .into(),
            ..App::default()
        });
        items.push(App {
            id: "/security-status".into(),
            name: "Security Status".into(),
            words: ["security", "center", "scanner"].map(String::from).into(),
            ..App::default()
        });
        items.push(App {
            id: "/compatibility-center".into(),
            name: "Compatibility Center".into(),
            words: ["windows", "problems", "compatibility"]
                .map(String::from)
                .into(),
            ..App::default()
        });
        items.push(App {
            id: "wcos-explorer.desktop".into(),
            name: "Files".into(),
            words: ["files", "folders", "explorer"].map(String::from).into(),
            ..App::default()
        });
        // 1,800 apps + 256 local user files
        for i in 0..1800 {
            items.push(App {
                id: format!("app-{i}.desktop"),
                name: format!("Local Tool {i}"),
                words: vec!["utility".into(), format!("tool{i}")],
                ..App::default()
            });
        }
        for i in 0..MAX_FILES_TOTAL {
            items.push(App {
                id: format!("{FILE_ID_PREFIX}/home/user/Documents/file-{i}.txt"),
                name: format!("quarterly-note-{i}.txt"),
                words: vec!["file".into(), "documents".into(), "txt".into()],
                ..App::default()
            });
        }

        let idx = apps::index(items);
        let start = Instant::now();
        for q in [
            "personalization",
            "security center",
            "files",
            "quarterly-note-42",
        ] {
            let hits = apps::search(&idx, q);
            assert!(!hits.is_empty(), "expected hit for {q:?}");
        }
        let elapsed = start.elapsed();
        assert!(
            elapsed.as_millis() < 100,
            "P8 search budget exceeded: {elapsed:?}"
        );
    }

    #[test]
    fn rejects_traversal_and_system_paths() {
        assert!(file_path_from_id("file:///tmp/../etc/passwd").is_none());
        assert!(file_path_from_id("file:///proc/self/environ").is_none());
        assert!(file_path_from_id("file:///dev/null").is_none());
        assert!(index_user_files(Path::new("/proc"), false).is_empty());
        assert!(!open_local_file(Path::new("/tmp/../etc/passwd")));
    }

    #[test]
    fn rejects_control_chars_and_oversized_file_ids() {
        assert!(file_path_from_id("/file:/tmp/bad\x1bname").is_none());
        let huge = format!("{FILE_ID_PREFIX}/tmp/{}", "a".repeat(MAX_FILE_ID_BYTES));
        assert!(file_path_from_id(&huge).is_none());
    }
    #[test]
    fn baremetal_local_files_toctou_and_bounded_scan_fail_closed() {
        let base = std::env::temp_dir().join(format!("wcos-local-bm-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let ok_file = base.join("note.txt");
        fs::write(&ok_file, b"hello").unwrap();
        assert!(verify_local_file_toctou(&ok_file).is_ok());

        let link = base.join("link.txt");
        std::os::unix::fs::symlink(&ok_file, &link).unwrap();
        assert!(verify_local_file_toctou(&link).is_err());

        assert!(verify_local_file_toctou(&base).is_err());
        assert!(verify_local_file_toctou(Path::new("/proc/self/cmdline")).is_err());
        assert!(verify_local_file_toctou(Path::new("/tmp/bad\0file.txt")).is_err());
        assert!(verify_local_file_toctou(Path::new("relative.txt")).is_err());

        let err = verify_local_file_toctou(&link).unwrap_err();
        assert!(!err.contains(&base.to_string_lossy().to_string()));

        let _ = fs::remove_dir_all(&base);
    }
}
