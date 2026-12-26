// SPDX-License-Identifier: MPL-2.0
//! Phase 7 Tier 1 (`P7-07`): Space-bar instant preview in Files.
//!
//! Pure Rust, zero GTK, zero `unsafe`, zero network access. Classifies files into
//! read-only preview kinds (images, PDF, text, code, audio, video, archive listings),
//! never executes target files, refuses symlinks for inline text reads, and wraps
//! external previewers in a network-disabled `bwrap` sandbox.

use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use crate::text;
use crate::theme::Theme;

/// Maximum bytes read for inline text/code previews (256 KiB).
pub const MAX_TEXT_PREVIEW_BYTES: usize = 256 * 1024;
/// Maximum lines returned in an inline text/code preview.
pub const MAX_PREVIEW_LINES: usize = 400;
/// Maximum archive entries listed in an instant preview.
pub const MAX_ARCHIVE_ENTRIES: usize = 200;
/// Maximum items tracked in a Quick Look selection list.
pub const MAX_QUICK_LOOK_ITEMS: usize = 4096;
pub const MAX_PREVIEW_PATH_BYTES: usize = 4096;
const O_NOFOLLOW: i32 = 0o400000;
const O_NONBLOCK: i32 = 0o004000;
const O_CLOEXEC: i32 = 0o2000000;
const O_NOCTTY: i32 = 0o000400;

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
fn has_symlink_ancestor(path: &Path) -> bool {
    for anc in path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc == Path::new("/") {
            break;
        }
        if let Ok(meta) = fs::symlink_metadata(anc) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return true;
            }
        }
    }
    false
}

fn is_safe_preview_path(path: &Path) -> bool {
    let Some(s) = path.to_str() else {
        return false;
    };
    if s.trim().is_empty()
        || s.len() > MAX_PREVIEW_PATH_BYTES
        || s.contains('\0')
        || s.chars().any(|c| c.is_control())
        || s.starts_with('-')
    {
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
    !has_symlink_ancestor(path)
}

pub fn read_text_preview(path: &Path) -> Option<TextPreview> {
    if !is_safe_preview_path(path) {
        return None;
    }
    use std::os::unix::fs::PermissionsExt;
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || (meta.permissions().mode() & 0o444) == 0
    {
        return None;
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)
        .open(path)
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let fmeta = file.metadata().ok()?;
    if (fmeta.permissions().mode() & 0o444) == 0 {
        return None;
    }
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
    if path_str.trim().is_empty()
        || path_str.len() > MAX_PREVIEW_PATH_BYTES
        || path_str.contains('\0')
        || path_str.chars().any(|c| c.is_control())
        || path_str.starts_with('-')
    {
        return None;
    }
    if file_path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
        || path_str
            .replace('\\', "/")
            .split('/')
            .any(|seg| seg == "..")
    {
        return None;
    }
    let vfs = format!("/{}", path_str.trim_start_matches('/'));
    for sys_prefix in ["/dev/", "/proc/", "/sys/"] {
        if vfs.starts_with(sys_prefix) || vfs == sys_prefix[..sys_prefix.len() - 1] {
            return None;
        }
    }
    if has_symlink_ancestor(file_path) {
        return None;
    }
    if let Ok(meta) = fs::symlink_metadata(file_path) {
        use std::os::unix::fs::PermissionsExt;
        if meta.file_type().is_symlink()
            || !meta.is_file()
            || (meta.permissions().mode() & 0o444) == 0
        {
            return None;
        }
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
        "--clearenv".to_string(),
        "--cap-drop".to_string(),
        "ALL".to_string(),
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
    pub fn set_items(&mut self, mut items: Vec<PathBuf>, selected_index: usize) {
        items.truncate(MAX_QUICK_LOOK_ITEMS);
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

/// Keyboard-only navigation keys for Quick Look (`P7-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuickLookNavKey {
    Space,
    Prev,
    Next,
    Home,
    End,
    Escape,
}

impl QuickLookState {
    pub fn handle_key(&mut self, key: QuickLookNavKey) -> Option<&Path> {
        match key {
            QuickLookNavKey::Space => {
                self.toggle_space();
                if self.open {
                    self.current_path()
                } else {
                    None
                }
            }
            QuickLookNavKey::Escape => {
                self.close();
                None
            }
            QuickLookNavKey::Prev => self.prev_item(),
            QuickLookNavKey::Next => self.next_item(),
            QuickLookNavKey::Home => {
                self.selected_index = 0;
                self.current_path()
            }
            QuickLookNavKey::End => {
                if !self.items.is_empty() {
                    self.selected_index = self.items.len() - 1;
                }
                self.current_path()
            }
        }
    }

    /// Empty, unsupported/executable refusal, and error status banner for Quick Look.
    pub fn status_banner(&self, preview_error: Option<&str>) -> String {
        if let Some(err) = preview_error
            .map(|e| text::clean(e, 120))
            .filter(|e| !e.is_empty())
        {
            return format!("Preview unavailable: {err}");
        }
        let Some(path) = self.current_path() else {
            return "Select a file and press Space to preview.".to_string();
        };
        if matches!(self.current_kind(), PreviewKind::Unsupported) {
            return "Preview not supported for this file type (executables are never run)."
                .to_string();
        }
        let name = path
            .file_name()
            .map(|s| text::clean(&s.to_string_lossy(), 64))
            .unwrap_or_else(|| "File".to_string());
        format!("Previewing {name} (Arrow keys to step, Esc or Space to close).")
    }
}

/// HiDPI and theme-fallback overlay metrics for Quick Look (`P7-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuickLookLayoutMetrics {
    pub theme: Theme,
    pub scale_percent: u16,
    pub overlay_width_px: u32,
    pub overlay_height_px: u32,
    pub focus_outline_px: u32,
}

impl QuickLookLayoutMetrics {
    pub fn for_viewport(
        width_px: u32,
        height_px: u32,
        scale_percent: u16,
        theme: Option<Theme>,
    ) -> Self {
        let clamped = if scale_percent == 0 {
            100
        } else {
            scale_percent.clamp(100, 300)
        };
        let min_w = (480u32 * u32::from(clamped) + 50) / 100;
        let min_h = (360u32 * u32::from(clamped) + 50) / 100;
        let overlay_width_px = ((width_px * 70) / 100).max(min_w).min(width_px.max(min_w));
        let overlay_height_px = ((height_px * 75) / 100)
            .max(min_h)
            .min(height_px.max(min_h));
        Self {
            theme: theme.unwrap_or_default(),
            scale_percent: clamped,
            overlay_width_px,
            overlay_height_px,
            focus_outline_px: ((2u32 * u32::from(clamped) + 50) / 100).max(2),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_media_docs_code_archives_and_blocks_executables() {
        assert_eq!(
            classify_preview_kind(Path::new("photo.png")),
            PreviewKind::Image
        );
        assert_eq!(
            classify_preview_kind(Path::new("doc.PDF")),
            PreviewKind::Pdf
        );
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
        assert!(argv.contains(&"--clearenv".to_string()));
        assert!(argv.contains(&"--cap-drop".to_string()));
        assert!(
            sandboxed_previewer_argv(PreviewKind::Unsupported, Path::new("/a/b.exe")).is_none()
        );
        assert!(sandboxed_previewer_argv(PreviewKind::Image, Path::new("rel.png")).is_none());
        assert!(
            sandboxed_previewer_argv(PreviewKind::Pdf, Path::new("/home/u/../etc/shadow.pdf"))
                .is_none()
        );
        assert!(
            sandboxed_previewer_argv(PreviewKind::Text, Path::new("/proc/self/environ")).is_none()
        );
        let dir = std::env::temp_dir().join(format!("wcos_ql_sbx_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("doc.pdf");
        let link = dir.join("link.pdf");
        fs::write(&target, b"%PDF-1.4").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(sandboxed_previewer_argv(PreviewKind::Pdf, &link).is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn space_toggles_and_arrows_step_through_selection() {
        let mut ql = QuickLookState::default();
        ql.set_items(
            vec![
                PathBuf::from("a.png"),
                PathBuf::from("b.rs"),
                PathBuf::from("c.pdf"),
            ],
            0,
        );
        assert!(ql.toggle_space());
        assert_eq!(ql.current_kind(), PreviewKind::Image);
        assert_eq!(ql.next_item(), Some(Path::new("b.rs")));
        assert_eq!(ql.current_kind(), PreviewKind::Code("rust"));
        assert_eq!(ql.prev_item(), Some(Path::new("a.png")));
        assert!(!ql.toggle_space());
    }

    #[test]
    fn quick_look_keyboard_home_end_escape_banners_and_hidpi_fallback_work() {
        let mut ql = QuickLookState::default();
        assert!(ql.status_banner(None).contains("Select a file"));
        assert!(ql
            .status_banner(Some("symlink refused"))
            .contains("symlink refused"));

        ql.set_items(vec![PathBuf::from("a.png"), PathBuf::from("setup.exe")], 0);
        assert_eq!(
            ql.handle_key(QuickLookNavKey::Space),
            Some(Path::new("a.png"))
        );
        assert_eq!(
            ql.handle_key(QuickLookNavKey::End),
            Some(Path::new("setup.exe"))
        );
        assert!(ql.status_banner(None).contains("executables are never run"));
        assert_eq!(
            ql.handle_key(QuickLookNavKey::Home),
            Some(Path::new("a.png"))
        );
        assert_eq!(ql.handle_key(QuickLookNavKey::Escape), None);
        assert!(!ql.open);

        let layout = QuickLookLayoutMetrics::for_viewport(3840, 2160, 200, None);
        assert_eq!(layout.theme, Theme::Aurora);
        assert!(layout.overlay_width_px >= 960);
        assert!(layout.focus_outline_px >= 4);
    }

    #[test]
    fn read_text_preview_refuses_traversal_and_system_paths() {
        assert!(read_text_preview(Path::new("/tmp/../etc/hostname")).is_none());
        assert!(read_text_preview(Path::new("/proc/self/cmdline")).is_none());
        assert!(read_text_preview(Path::new("/dev/null")).is_none());
        assert!(sandboxed_previewer_argv(PreviewKind::Pdf, Path::new("/tmp/../doc.pdf")).is_none());
    }

    #[test]
    fn rejects_control_char_paths_and_caps_items() {
        assert!(read_text_preview(Path::new("/tmp/bad\x07.txt")).is_none());
        assert!(
            sandboxed_previewer_argv(PreviewKind::Pdf, Path::new("/tmp/bad\x1b.pdf")).is_none()
        );
        let mut st = QuickLookState::default();
        let many: Vec<PathBuf> = (0..(MAX_QUICK_LOOK_ITEMS + 10))
            .map(|i| PathBuf::from(format!("/tmp/f-{i}.txt")))
            .collect();
        st.set_items(many, 0);
        assert_eq!(st.items.len(), MAX_QUICK_LOOK_ITEMS);
        assert!(read_text_preview(Path::new("   ")).is_none());
        let huge = format!("/tmp/{}", "a".repeat(MAX_PREVIEW_PATH_BYTES + 1));
        assert!(read_text_preview(Path::new(&huge)).is_none());
        assert!(sandboxed_previewer_argv(PreviewKind::Pdf, Path::new(&huge)).is_none());
    }

    #[test]
    fn baremetal_quick_look_readonly_usb_oversized_nul_and_non_utf8_paths() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;

        let huge = format!("/tmp/{}.txt", "a".repeat(MAX_PREVIEW_PATH_BYTES + 32));
        assert!(read_text_preview(Path::new(&huge)).is_none());
        assert!(read_text_preview(Path::new("/tmp/bad\0note.txt")).is_none());
        let non_utf8 = Path::new(OsStr::from_bytes(b"/tmp/usb-\xff.txt"));
        assert!(read_text_preview(non_utf8).is_none());

        let dir = std::env::temp_dir().join(format!("wcos-ql-ro-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let f = dir.join("readme.txt");
        fs::write(&f, "WCOS Live USB readme\n").unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();
        let preview = read_text_preview(&f);
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(preview.is_some());
        assert_eq!(preview.unwrap().lines, vec!["WCOS Live USB readme"]);
        let _ = fs::remove_dir_all(&dir);
    }
}
