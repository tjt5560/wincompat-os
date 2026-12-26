// SPDX-License-Identifier: MPL-2.0
//! Phase 7 Tier 1 (`P7-08`): Files thumbnails, column sorting, and system clipboard
//! cut/copy (`x-special/gnome-copied-files` + `text/uri-list`).
//!
//! Pure Rust, zero GTK, zero `unsafe`, zero network access.

use std::cmp::Ordering;
use std::path::{Component, Path, PathBuf};

/// Maximum accepted clipboard URI payload size (256 KiB).
pub const MAX_CLIPBOARD_URI_BYTES: usize = 256 * 1024;
/// Maximum number of URIs decoded from a single clipboard payload.
pub const MAX_CLIPBOARD_URIS: usize = 1000;
/// Maximum byte length accepted for thumbnailer paths and file URIs.
pub const MAX_THUMB_PATH_BYTES: usize = 4096;

fn has_symlink_ancestor(path: &Path) -> bool {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp);
        if let Ok(meta) = std::fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return true;
            }
        }
    }
    false
}

/// Standard thumbnail dimensions (freedesktop spec).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThumbnailSize {
    Normal = 128,
    Large = 256,
}

impl ThumbnailSize {
    pub const fn pixels(self) -> u16 {
        match self {
            Self::Normal => 128,
            Self::Large => 256,
        }
    }
}

/// Returns `true` for safe local media/document types eligible for sandboxed thumbnailing.
pub fn is_thumbnailable(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "png" | "jpg" | "jpeg" | "webp" | "gif" | "bmp" | "svg" | "pdf" | "mp4" | "mkv" | "webm"
    )
}

/// Build a network-isolated `bwrap` argv for generating a thumbnail from `src` into `dst`.
pub fn sandboxed_thumbnailer_argv(
    src: &Path,
    dst: &Path,
    size: ThumbnailSize,
) -> Option<Vec<String>> {
    if !is_thumbnailable(src) || !src.is_absolute() || !dst.is_absolute() {
        return None;
    }
    let src_s = src.to_str()?;
    let dst_s = dst.to_str()?;
    if src_s.trim().is_empty()
        || dst_s.trim().is_empty()
        || src_s.len() > MAX_THUMB_PATH_BYTES
        || dst_s.len() > MAX_THUMB_PATH_BYTES
        || src_s.contains('\0')
        || dst_s.contains('\0')
        || src_s.chars().any(|c| c.is_control())
        || dst_s.chars().any(|c| c.is_control())
        || src_s.starts_with('-')
        || dst_s.starts_with('-')
    {
        return None;
    }
    for (p, s) in [(src, src_s), (dst, dst_s)] {
        if p.components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return None;
        }
        let replaced = s.replace('\\', "/");
        if replaced.split('/').any(|seg| seg == "..") {
            return None;
        }
        let vfs = format!("/{}", replaced.trim_start_matches('/'));
        for sys_prefix in ["/dev/", "/proc/", "/sys/"] {
            if vfs.starts_with(sys_prefix) || vfs == sys_prefix[..sys_prefix.len() - 1] {
                return None;
            }
        }
        if let Ok(meta) = std::fs::symlink_metadata(p) {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return None;
            }
        }
        if has_symlink_ancestor(p) {
            return None;
        }
    }
    Some(vec![
        "bwrap".to_string(),
        "--die-with-parent".to_string(),
        "--new-session".to_string(),
        "--unshare-all".to_string(),
        "--unshare-net".to_string(),
        "--clearenv".to_string(),
        "--cap-drop".to_string(),
        "ALL".to_string(),
        "--ro-bind".to_string(),
        "/usr".to_string(),
        "/usr".to_string(),
        "--ro-bind".to_string(),
        src_s.to_string(),
        "/thumb/in".to_string(),
        "--bind".to_string(),
        dst_s.to_string(),
        "/thumb/out".to_string(),
        "--tmpfs".to_string(),
        "/tmp".to_string(),
        "--".to_string(),
        "/usr/libexec/wcos/wcos-thumbnailer".to_string(),
        "--size".to_string(),
        size.pixels().to_string(),
        "/thumb/in".to_string(),
        "/thumb/out".to_string(),
    ])
}

/// Column used for sorting in Files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortColumn {
    Name,
    Size,
    Modified,
    Kind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortDirection {
    Ascending,
    Descending,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileRowMeta {
    pub name: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub modified_secs: u64,
    pub kind_label: String,
}

/// Sort file rows by column & direction with optional folders-first grouping.
pub fn sort_file_rows(
    rows: &mut [FileRowMeta],
    column: SortColumn,
    direction: SortDirection,
    folders_first: bool,
) {
    rows.sort_by(|a, b| {
        if folders_first && a.is_dir != b.is_dir {
            return if a.is_dir {
                Ordering::Less
            } else {
                Ordering::Greater
            };
        }
        let primary = match column {
            SortColumn::Name => a
                .name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase()),
            SortColumn::Size => a.size_bytes.cmp(&b.size_bytes),
            SortColumn::Modified => a.modified_secs.cmp(&b.modified_secs),
            SortColumn::Kind => a
                .kind_label
                .to_ascii_lowercase()
                .cmp(&b.kind_label.to_ascii_lowercase()),
        };
        let ordered = match direction {
            SortDirection::Ascending => primary,
            SortDirection::Descending => primary.reverse(),
        };
        ordered.then_with(|| {
            a.name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
        })
    });
}

/// System clipboard file transfer operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileClipboardOp {
    Copy,
    Cut,
}

fn percent_encode_path(path: &Path) -> Option<String> {
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return None;
    }
    let s = path.to_str()?;
    let vfs = format!("/{}", s.trim_start_matches('/'));
    if s.trim().is_empty()
        || s.len() > MAX_THUMB_PATH_BYTES
        || s.contains('\0')
        || s.chars().any(|c| c.is_control())
        || s.replace('\\', "/").split('/').any(|seg| seg == "..")
        || matches!(vfs.as_str(), "/dev" | "/proc" | "/sys")
        || vfs.starts_with("/dev/")
        || vfs.starts_with("/proc/")
        || vfs.starts_with("/sys/")
    {
        return None;
    }
    let mut out = String::from("file://");
    for b in s.as_bytes() {
        match *b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(*b as char);
            }
            other => {
                out.push_str(&format!("%{other:02X}"));
            }
        }
    }
    Some(out)
}

fn percent_decode_file_uri(uri: &str) -> Option<PathBuf> {
    if uri.len() > MAX_THUMB_PATH_BYTES {
        return None;
    }
    let rest = uri.trim().strip_prefix("file://")?;
    // Reject non-local hosts in file://host/path (only empty host or localhost allowed).
    let path_part = if rest.starts_with('/') {
        rest
    } else if let Some(after) = rest.strip_prefix("localhost/") {
        return percent_decode_file_uri(&format!("file:///{after}"));
    } else {
        return None;
    };
    let bytes = path_part.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            let (Some(&b1), Some(&b2)) = (bytes.get(i + 1), bytes.get(i + 2)) else {
                return None;
            };
            let hi = char::from(b1).to_digit(16)?;
            let lo = char::from(b2).to_digit(16)?;
            let val = u8::try_from((hi << 4) | lo).ok()?;
            if val == 0 {
                return None;
            }
            decoded.push(val);
            i += 3;
        } else {
            if b == 0 {
                return None;
            }
            decoded.push(b);
            i += 1;
        }
    }
    let s = String::from_utf8(decoded).ok()?;
    if s.chars().any(|c| c.is_control()) {
        return None;
    }
    let pb = PathBuf::from(&s);
    let vfs = format!("/{}", s.trim_start_matches('/'));
    if !pb.is_absolute()
        || pb.components().any(|c| matches!(c, Component::ParentDir))
        || s.replace('\\', "/").split('/').any(|seg| seg == "..")
        || matches!(vfs.as_str(), "/dev" | "/proc" | "/sys")
        || vfs.starts_with("/dev/")
        || vfs.starts_with("/proc/")
        || vfs.starts_with("/sys/")
    {
        return None;
    }
    Some(pb)
}

/// Encode paths for `x-special/gnome-copied-files` (`copy\nfile://...` or `cut\nfile://...`).
pub fn encode_gnome_copied_files(op: FileClipboardOp, paths: &[PathBuf]) -> Option<String> {
    if paths.is_empty() || paths.len() > MAX_CLIPBOARD_URIS {
        return None;
    }
    let mut lines = Vec::with_capacity(paths.len() + 1);
    lines.push(match op {
        FileClipboardOp::Copy => "copy".to_string(),
        FileClipboardOp::Cut => "cut".to_string(),
    });
    for p in paths {
        lines.push(percent_encode_path(p)?);
    }
    Some(lines.join("\n"))
}

/// Decode `x-special/gnome-copied-files` payload back into `(FileClipboardOp, Vec<PathBuf>)`.
pub fn decode_gnome_copied_files(payload: &str) -> Option<(FileClipboardOp, Vec<PathBuf>)> {
    if payload.len() > MAX_CLIPBOARD_URI_BYTES || payload.contains('\0') {
        return None;
    }
    let mut lines = payload.lines().filter(|l| !l.trim().is_empty());
    let op = match lines.next()?.trim() {
        "copy" => FileClipboardOp::Copy,
        "cut" => FileClipboardOp::Cut,
        _ => return None,
    };
    let mut paths = Vec::new();
    for line in lines {
        if paths.len() >= MAX_CLIPBOARD_URIS {
            return None;
        }
        paths.push(percent_decode_file_uri(line)?);
    }
    if paths.is_empty() {
        return None;
    }
    Some((op, paths))
}

/// Encode paths for standard `text/uri-list` (`\r\n` separated).
pub fn encode_uri_list(paths: &[PathBuf]) -> Option<String> {
    if paths.is_empty() || paths.len() > MAX_CLIPBOARD_URIS {
        return None;
    }
    let mut out = String::new();
    for p in paths {
        out.push_str(&percent_encode_path(p)?);
        out.push_str("\r\n");
    }
    Some(out)
}

/// Decode `text/uri-list`, ignoring `#` comments and rejecting non-`file://` schemes.
pub fn decode_uri_list(payload: &str) -> Vec<PathBuf> {
    if payload.len() > MAX_CLIPBOARD_URI_BYTES || payload.contains('\0') {
        return Vec::new();
    }
    payload
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(percent_decode_file_uri)
        .take(MAX_CLIPBOARD_URIS)
        .collect()
}

/// Probe whether a Files thumbnail cache directory is writable on bare-metal Live USB boots,
/// leaving zero partial files and returning clean offline copy with no raw user paths.
#[allow(dead_code)]
pub fn check_thumbnail_cache_dir_writable(dir: &Path) -> Result<(), &'static str> {
    use std::os::unix::fs::OpenOptionsExt;

    let Some(raw) = dir.to_str() else {
        return Err("Thumbnail cache folder is invalid. Using file icons instead.");
    };
    let replaced_dir = raw.replace('\\', "/");
    let vfs_dir = format!("/{}", replaced_dir.trim_start_matches('/'));
    if !dir.is_absolute()
        || raw.len() > MAX_THUMB_PATH_BYTES
        || raw.contains('\0')
        || raw.chars().any(|c| c.is_control())
        || dir.components().any(|c| matches!(c, Component::ParentDir))
        || replaced_dir.split('/').any(|seg| seg == "..")
        || matches!(vfs_dir.as_str(), "/dev" | "/proc" | "/sys")
        || vfs_dir.starts_with("/dev/")
        || vfs_dir.starts_with("/proc/")
        || vfs_dir.starts_with("/sys/")
        || has_symlink_ancestor(dir)
    {
        return Err(
            "Thumbnail cache folder is not a safe local directory. Using file icons instead.",
        );
    }
    let Ok(meta) = std::fs::symlink_metadata(dir) else {
        return Err("Thumbnail cache folder is unavailable. Using file icons instead.");
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(
            "Thumbnail cache folder is not a safe local directory. Using file icons instead.",
        );
    }
    {
        use std::os::unix::fs::PermissionsExt;
        if (meta.permissions().mode() & 0o222) == 0 {
            return Err("Thumbnail cache folder is read-only. Using file icons instead.");
        }
    }
    const O_NOFOLLOW: i32 = 0x20000;
    const O_CLOEXEC: i32 = 0x80000;
    const O_NOCTTY: i32 = 0x100;
    let probe = dir.join(format!(".wcos-thumbcache-probe.{}", std::process::id()));
    let _ = std::fs::remove_file(&probe);
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(O_NOFOLLOW | O_CLOEXEC | O_NOCTTY)
        .open(&probe)
    {
        Ok(f) => {
            drop(f);
            let _ = std::fs::remove_file(&probe);
            Ok(())
        }
        Err(_) => Err("Thumbnail cache is read-only. Using file icons instead."),
    }
}

/// TOCTOU-safe open of a local thumbnailable source file
/// (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY` + `fmeta.is_file()` + 64 MiB cap).
#[allow(dead_code)]
pub fn open_thumbnailable_source(path: &Path) -> Result<std::fs::File, &'static str> {
    use std::os::unix::fs::OpenOptionsExt;

    const MAX_THUMB_SOURCE_BYTES: u64 = 64 * 1024 * 1024;
    let Some(raw) = path.to_str() else {
        return Err("Source file path is invalid.");
    };
    if !is_thumbnailable(path)
        || !path.is_absolute()
        || raw.len() > MAX_THUMB_PATH_BYTES
        || raw.contains('\0')
        || raw.chars().any(|c| c.is_control())
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || has_symlink_ancestor(path)
    {
        return Err("Source file is not eligible for thumbnailing.");
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return Err("Source file is unavailable.");
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_THUMB_SOURCE_BYTES {
        return Err("Source file is not a regular local file within size limits.");
    }
    const O_NOFOLLOW: i32 = 0x20000;
    const O_NONBLOCK: i32 = 0x800;
    const O_CLOEXEC: i32 = 0x80000;
    const O_NOCTTY: i32 = 0x100;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)
        .open(path)
        .map_err(|_| "Source file could not be opened.")?;
    use std::os::unix::fs::PermissionsExt;
    let fmeta = file
        .metadata()
        .map_err(|_| "Source file could not be inspected.")?;
    if !fmeta.is_file()
        || fmeta.len() > MAX_THUMB_SOURCE_BYTES
        || (fmeta.permissions().mode() & 0o444) == 0
    {
        return Err("Source file is not a regular local file within size limits.");
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sandboxed_thumbnailer_allows_media_and_blocks_executables() {
        assert!(is_thumbnailable(Path::new("/home/u/pic.png")));
        assert!(is_thumbnailable(Path::new("/home/u/doc.pdf")));
        assert!(!is_thumbnailable(Path::new("/home/u/app.exe")));

        let argv = sandboxed_thumbnailer_argv(
            Path::new("/home/u/pic.png"),
            Path::new("/tmp/thumb.png"),
            ThumbnailSize::Large,
        )
        .unwrap();
        assert_eq!(argv[0], "bwrap");
        assert!(argv.contains(&"--unshare-net".to_string()));
        assert!(argv.contains(&"256".to_string()));
        assert!(sandboxed_thumbnailer_argv(
            Path::new("/home/u/app.exe"),
            Path::new("/tmp/t.png"),
            ThumbnailSize::Normal
        )
        .is_none());
    }

    #[test]
    fn column_sorting_respects_folders_first_and_direction() {
        let mut rows = vec![
            FileRowMeta {
                name: "zeta.txt".into(),
                is_dir: false,
                size_bytes: 50,
                modified_secs: 10,
                kind_label: "Text".into(),
            },
            FileRowMeta {
                name: "Docs".into(),
                is_dir: true,
                size_bytes: 0,
                modified_secs: 5,
                kind_label: "Folder".into(),
            },
            FileRowMeta {
                name: "alpha.txt".into(),
                is_dir: false,
                size_bytes: 500,
                modified_secs: 20,
                kind_label: "Text".into(),
            },
        ];
        sort_file_rows(&mut rows, SortColumn::Size, SortDirection::Descending, true);
        assert_eq!(rows[0].name, "Docs");
        assert_eq!(rows[1].name, "alpha.txt");
        assert_eq!(rows[2].name, "zeta.txt");
    }

    #[test]
    fn gnome_copied_files_and_uri_list_round_trip_with_spaces() {
        let paths = vec![
            PathBuf::from("/home/u/My Report.pdf"),
            PathBuf::from("/home/u/photo 1.png"),
        ];
        let encoded = encode_gnome_copied_files(FileClipboardOp::Cut, &paths).unwrap();
        assert!(encoded.starts_with("cut\nfile:///home/u/My%20Report.pdf\n"));
        let (op, decoded) = decode_gnome_copied_files(&encoded).unwrap();
        assert_eq!(op, FileClipboardOp::Cut);
        assert_eq!(decoded, paths);

        let uri_list = encode_uri_list(&paths).unwrap();
        assert_eq!(decode_uri_list(&uri_list), paths);
        // Non-local URIs and relative paths are rejected fail-closed.
        assert!(decode_gnome_copied_files("copy\nftp://example/file\n").is_none());
    }

    #[test]
    fn rejects_traversal_system_uris_and_control_chars() {
        assert!(decode_gnome_copied_files("copy\nfile:///tmp/../etc/passwd\n").is_none());
        assert!(decode_gnome_copied_files("copy\nfile:///proc/self/environ\n").is_none());
        assert!(decode_gnome_copied_files("copy\nfile:///tmp/bad%07name\n").is_none());
        assert!(sandboxed_thumbnailer_argv(
            Path::new("/tmp/bad\x1b.png"),
            Path::new("/tmp/out.png"),
            ThumbnailSize::Normal
        )
        .is_none());
        assert!(sandboxed_thumbnailer_argv(
            Path::new("/tmp/pic.png"),
            Path::new("/tmp"),
            ThumbnailSize::Normal
        )
        .is_none());
        assert!(encode_uri_list(&[PathBuf::from("/proc/self/environ")]).is_none());
        assert!(encode_gnome_copied_files(
            FileClipboardOp::Copy,
            &[PathBuf::from("/tmp/../etc/passwd")]
        )
        .is_none());
    }

    #[test]
    fn baremetal_files_polish_toctou_source_and_readonly_cache_fail_closed() {
        use std::os::unix::fs::PermissionsExt;
        assert!(open_thumbnailable_source(Path::new("/tmp/bad\0img.png")).is_err());

        let dir = std::env::temp_dir().join(format!("wcos-fp-ro-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let img = dir.join("sample.png");
        std::fs::write(&img, b"\x89PNG\r\n\x1a\n").unwrap();
        std::fs::set_permissions(&img, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();

        assert!(open_thumbnailable_source(&img).is_ok());
        let err = check_thumbnail_cache_dir_writable(&dir).unwrap_err();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(err.contains("file icons instead"));
        assert!(!err.contains("wcos-fp-ro"));

        let link = dir.join("link.png");
        let _ = std::os::unix::fs::symlink(&img, &link);
        assert!(open_thumbnailable_source(&link).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn percent_decode_file_uri_rejects_truncated_and_nul_percent_escapes() {
        assert_eq!(percent_decode_file_uri("file:///tmp/bad%2"), None);
        assert_eq!(percent_decode_file_uri("file:///tmp/bad%00name"), None);
        assert_eq!(
            percent_decode_file_uri("file:///tmp/ok%20name.txt"),
            Some(PathBuf::from("/tmp/ok name.txt"))
        );
    }

    #[test]
    fn thumbnail_size_pixels_matches_freedesktop_dimensions() {
        assert_eq!(ThumbnailSize::Normal.pixels(), 128);
        assert_eq!(ThumbnailSize::Large.pixels(), 256);
    }
}
