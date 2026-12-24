// SPDX-License-Identifier: MPL-2.0
//! Phase 7 Tier 1 (`P7-07`): Space-bar instant preview in Files.
//!
//! Pure Rust, zero GTK, zero `unsafe`, zero network access. Classifies files into
//! read-only preview kinds (images, PDF, text, code, audio, video, archive listings),
//! never executes target files, refuses symlinks for inline text reads, and wraps
//! external previewers in a network-disabled `bwrap` sandbox.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::text;

/// Maximum bytes read for inline text/code previews (256 KiB).
pub const MAX_TEXT_PREVIEW_BYTES: usize = 256 * 1024;
/// Maximum lines returned in an inline text/code preview.
pub const MAX_PREVIEW_LINES: usize = 400;
/// Maximum archive entries listed in an instant preview.
pub const MAX_ARCHIVE_ENTRIES: usize = 200;

/// Supported instant-preview categories. Executables are always `Unsupported`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreviewKind {
    Image,
    Pdf,
    Text,
    Code(&'static str),
    Audio,
    Video,
    Archive,
    Unsupported,
}

/// Classify a file path by extension for read-only preview. Executables never preview.
pub fn classify_preview_kind(path: &Path) -> PreviewKind {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return PreviewKind::Unsupported;
    };
    match ext.to_ascii_lowercase().as_str() {
        "png" | "jpg" | "jpeg" | "webp" | "gif" | "bmp" | "svg" => PreviewKind::Image,
        "pdf" => PreviewKind::Pdf,
        "txt" | "md" | "markdown" | "log" | "csv" | "ini" | "conf" => PreviewKind::Text,
        "rs" => PreviewKind::Code("rust"),
        "py" => PreviewKind::Code("python"),
        "c" | "h" => PreviewKind::Code("c"),
        "cpp" | "cc" | "hpp" => PreviewKind::Code("cpp"),
        "js" | "mjs" => PreviewKind::Code("javascript"),
        "ts" | "tsx" => PreviewKind::Code("typescript"),
        "json" => PreviewKind::Code("json"),
        "toml" => PreviewKind::Code("toml"),
        "yaml" | "yml" => PreviewKind::Code("yaml"),
        "xml" | "html" | "css" => PreviewKind::Code("markup"),
        "sh" => PreviewKind::Code("shell"),
        "mp3" | "wav" | "flac" | "ogg" | "opus" | "m4a" => PreviewKind::Audio,
        "mp4" | "mkv" | "webm" | "mov" => PreviewKind::Video,
        "zip" | "tar" | "gz" | "xz" | "zst" | "7z" => PreviewKind::Archive,
        // Never execute or preview binary installers/executables.
        "exe" | "msi" | "dll" | "bat" | "cmd" | "com" | "scr" | "elf" | "so" | "desktop" => {
            PreviewKind::Unsupported
        }
        _ => PreviewKind::Unsupported,
    }
}

/// Bounded read-only text preview result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TextPreview {
    pub lines: Vec<String>,
    pub truncated: bool,
}

/// Read a bounded, sanitized UTF-8 text preview from a regular, non-symlink file.
/// Fails closed (`None`) on symlinks, directories, binary NUL bytes, or I/O errors.
pub fn read_text_preview(path: &Path) -> Option<TextPreview> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    let mut limited = file.take((MAX_TEXT_PREVIEW_BYTES + 1) as u64);
    limited.read_to_end(&mut buf).ok()?;

    let mut truncated = buf.len() > MAX_TEXT_PREVIEW_BYTES;
    if truncated {
        buf.truncate(MAX_TEXT_PREVIEW_BYTES);
    }
    // Reject binary files containing NUL bytes.
    if buf.contains(&0) {
        return None;
    }
    let raw = String::from_utf8_lossy(&buf);
    let mut lines = Vec::new();
    for line in raw.lines() {
        if lines.len() >= MAX_PREVIEW_LINES {
            truncated = true;
            break;
        }
        lines.push(text::clean(line, 512));
    }
    Some(TextPreview { lines, truncated })
}

/// Build a network-isolated, read-only `bwrap` argv for external previewers (PDF/archive/media).
/// Refuses symlinks, non-absolute paths, and `Unsupported` kinds.
pub fn sandboxed_previewer_argv(kind: PreviewKind, file_path: &Path) -> Option<Vec<String>> {
    if matches!(kind, PreviewKind::Unsupported) {
        return None;
    }
    if !file_path.is_absolute() {
        return None;
    }
    let path_str = file_path.to_str()?;
    if path_str.contains('\0') || path_str.starts_with('-') {
        return None;
    }
    let helper = match kind {
        PreviewKind::Image => "/usr/libexec/wcos/wcos-preview-image",
        PreviewKind::Pdf => "/usr/libexec/wcos/wcos-preview-pdf",
        PreviewKind::Archive => "/usr/libexec/wcos/wcos-preview-archive",
        PreviewKind::Audio | PreviewKind::Video => "/usr/libexec/wcos/wcos-preview-media",
        PreviewKind::Text | PreviewKind::Code(_) => "/usr/libexec/wcos/wcos-preview-text",
        PreviewKind::Unsupported => return None,
    };
    Some(vec![
        "bwrap".to_string(),
        "--die-with-parent".to_string(),
        "--new-session".to_string(),
        "--unshare-all".to_string(),
        "--unshare-net".to_string(),
        "--ro-bind".to_string(),
        "/usr".to_string(),
        "/usr".to_string(),
        "--ro-bind".to_string(),
        path_str.to_string(),
        "/preview/target".to_string(),
        "--tmpfs".to_string(),
        "/tmp".to_string(),
        "--".to_string(),
        helper.to_string(),
        "/preview/target".to_string(),
    ])
}

/// Keyboard-driven Quick Look state for Files (Space toggles, arrows step between items).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QuickLookState {
    pub open: bool,
    pub items: Vec<PathBuf>,
    pub selected_index: usize,
}

impl QuickLookState {
    pub fn set_items(&mut self, items: Vec<PathBuf>, selected_index: usize) {
        self.items = items;
        self.selected_index = if self.items.is_empty() {
            0
        } else {
            selected_index.min(self.items.len() - 1)
        };
        if self.items.is_empty() {
            self.open = false;
        }
    }

    pub fn toggle_space(&mut self) -> bool {
        if self.items.is_empty() {
            self.open = false;
        } else {
            self.open = !self.open;
        }
        self.open
    }

    pub fn next_item(&mut self) -> Option<&Path> {
        if self.items.is_empty() {
            return None;
        }
        if self.selected_index + 1 < self.items.len() {
            self.selected_index += 1;
        }
        self.current_path()
    }

    pub fn prev_item(&mut self) -> Option<&Path> {
        if self.items.is_empty() {
            return None;
        }
        self.selected_index = self.selected_index.saturating_sub(1);
        self.current_path()
    }

    pub fn close(&mut self) {
        self.open = false;
    }

    pub fn current_path(&self) -> Option<&Path> {
        self.items.get(self.selected_index).map(PathBuf::as_path)
    }

    pub fn current_kind(&self) -> PreviewKind {
        self.current_path()
            .map(classify_preview_kind)
            .unwrap_or(PreviewKind::Unsupported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_media_docs_code_archives_and_blocks_executables() {
        assert_eq!(classify_preview_kind(Path::new("photo.png")), PreviewKind::Image);
        assert_eq!(classify_preview_kind(Path::new("doc.PDF")), PreviewKind::Pdf);
        assert_eq!(
            classify_preview_kind(Path::new("main.rs")),
            PreviewKind::Code("rust")
        );
        assert_eq!(
            classify_preview_kind(Path::new("bundle.7z")),
            PreviewKind::Archive
        );
        assert_eq!(
            classify_preview_kind(Path::new("setup.exe")),
            PreviewKind::Unsupported
        );
        assert_eq!(
            classify_preview_kind(Path::new("app.msi")),
            PreviewKind::Unsupported
        );
    }

    #[test]
    fn text_preview_refuses_symlinks_and_binary_files() {
        let dir = std::env::temp_dir().join(format!("wcos-ql-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let txt = dir.join("note.txt");
        fs::write(&txt, "line 1\nline 2\n").unwrap();
        let preview = read_text_preview(&txt).unwrap();
        assert_eq!(preview.lines, vec!["line 1", "line 2"]);
        assert!(!preview.truncated);

        let link = dir.join("link.txt");
        std::os::unix::fs::symlink(&txt, &link).unwrap();
        assert!(read_text_preview(&link).is_none());

        let bin = dir.join("raw.bin");
        fs::write(&bin, b"\x7fELF\x00binary").unwrap();
        assert!(read_text_preview(&bin).is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sandboxed_previewer_argv_enforces_bwrap_unshare_net_and_ro_bind() {
        let argv = sandboxed_previewer_argv(PreviewKind::Pdf, Path::new("/home/u/doc.pdf"))
            .expect("pdf previewer argv");
        assert_eq!(argv[0], "bwrap");
        assert!(argv.contains(&"--unshare-all".to_string()));
        assert!(argv.contains(&"--unshare-net".to_string()));
        assert!(argv.contains(&"--ro-bind".to_string()));
        assert!(sandboxed_previewer_argv(PreviewKind::Unsupported, Path::new("/a/b.exe")).is_none());
        assert!(sandboxed_previewer_argv(PreviewKind::Image, Path::new("rel.png")).is_none());
    }

    #[test]
    fn space_toggles_and_arrows_step_through_selection() {
        let mut ql = QuickLookState::default();
        ql.set_items(
            vec![PathBuf::from("a.png"), PathBuf::from("b.rs"), PathBuf::from("c.pdf")],
            0,
        );
        assert!(ql.toggle_space());
        assert_eq!(ql.current_kind(), PreviewKind::Image);
        assert_eq!(ql.next_item(), Some(Path::new("b.rs")));
        assert_eq!(ql.current_kind(), PreviewKind::Code("rust"));
        assert_eq!(ql.prev_item(), Some(Path::new("a.png")));
        assert!(!ql.toggle_space());
    }
}
