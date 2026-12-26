// SPDX-License-Identifier: MPL-2.0
//! Phase 7 Tier 1 (`P7-05`): Screenshot, annotation, local screen recording, and
//! offline OCR text copy.
//!
//! Pure Rust, zero GTK, zero `unsafe`, zero network access (no cloud OCR, no upload).

use std::path::{Path, PathBuf};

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

/// Maximum annotations attached to a single screenshot edit session.
pub const MAX_ANNOTATIONS: usize = 64;
/// Maximum recognized OCR text copied to clipboard (64 KiB).
pub const MAX_OCR_BYTES: usize = 64 * 1024;
/// Maximum local screen recording duration in seconds (5 minutes).
pub const MAX_RECORDING_SECS: u16 = 300;
/// Allowed recording frame rates.
pub const MIN_RECORDING_FPS: u8 = 15;
pub const MAX_RECORDING_FPS: u8 = 60;
/// Maximum accepted byte length for a capture/OCR local path.
pub const MAX_CAPTURE_PATH_BYTES: usize = 4096;
/// Maximum accepted pixel width/height for screen capture regions and annotations.
pub const MAX_CAPTURE_DIM: u32 = 32_768;
/// Maximum accepted absolute coordinate for screen capture regions.
pub const MAX_CAPTURE_COORD: i32 = 32_768;

/// Screen capture region mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaptureMode {
    Region {
        x: i32,
        y: i32,
        width: u32,
        height: u32,
    },
    Window {
        title: String,
    },
    FullScreen {
        width: u32,
        height: u32,
    },
}

/// Non-destructive annotation primitive on a captured image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Annotation {
    Crop {
        x: u32,
        y: u32,
        width: u32,
        height: u32,
    },
    Arrow {
        x1: u32,
        y1: u32,
        x2: u32,
        y2: u32,
    },
    Highlight {
        x: u32,
        y: u32,
        width: u32,
        height: u32,
    },
    BlurRedact {
        x: u32,
        y: u32,
        width: u32,
        height: u32,
    },
}

/// Bounded local screen-recording configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordingConfig {
    pub fps: u8,
    pub max_duration_secs: u16,
    pub include_audio: bool,
}

impl Default for RecordingConfig {
    fn default() -> Self {
        Self {
            fps: 30,
            max_duration_secs: 60,
            include_audio: false,
        }
    }
}

impl RecordingConfig {
    pub fn clamped(self) -> Self {
        Self {
            fps: self.fps.clamp(MIN_RECORDING_FPS, MAX_RECORDING_FPS),
            max_duration_secs: self.max_duration_secs.clamp(1, MAX_RECORDING_SECS),
            include_audio: self.include_audio,
        }
    }
}

/// Annotation stack bounded by `MAX_ANNOTATIONS` with undo support.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AnnotationStack {
    items: Vec<Annotation>,
}

impl AnnotationStack {
    pub fn push(&mut self, ann: Annotation) -> bool {
        if self.items.len() >= MAX_ANNOTATIONS || !is_valid_annotation(ann) {
            return false;
        }
        self.items.push(ann);
        true
    }

    pub fn undo(&mut self) -> Option<Annotation> {
        self.items.pop()
    }

    pub fn clear(&mut self) {
        self.items.clear();
    }

    pub fn items(&self) -> &[Annotation] {
        &self.items
    }
}

fn is_valid_annotation(ann: Annotation) -> bool {
    match ann {
        Annotation::Crop {
            x,
            y,
            width,
            height,
        }
        | Annotation::Highlight {
            x,
            y,
            width,
            height,
        }
        | Annotation::BlurRedact {
            x,
            y,
            width,
            height,
        } => {
            width > 0
                && height > 0
                && x <= MAX_CAPTURE_DIM
                && y <= MAX_CAPTURE_DIM
                && width <= MAX_CAPTURE_DIM
                && height <= MAX_CAPTURE_DIM
        }
        Annotation::Arrow { x1, y1, x2, y2 } => {
            x1 <= MAX_CAPTURE_DIM
                && y1 <= MAX_CAPTURE_DIM
                && x2 <= MAX_CAPTURE_DIM
                && y2 <= MAX_CAPTURE_DIM
        }
    }
}

fn is_valid_capture_mode(mode: &CaptureMode) -> bool {
    match mode {
        CaptureMode::Region {
            x,
            y,
            width,
            height,
        } => {
            *width > 0
                && *height > 0
                && *width <= MAX_CAPTURE_DIM
                && *height <= MAX_CAPTURE_DIM
                && x.saturating_abs() <= MAX_CAPTURE_COORD
                && y.saturating_abs() <= MAX_CAPTURE_COORD
        }
        CaptureMode::FullScreen { width, height } => {
            *width > 0 && *height > 0 && *width <= MAX_CAPTURE_DIM && *height <= MAX_CAPTURE_DIM
        }
        CaptureMode::Window { title } => {
            title.len() <= 512 && !title.contains('\0') && !title.chars().any(|c| c.is_control())
        }
    }
}

fn is_safe_local_path(p: &Path) -> Option<String> {
    let s = p.to_str()?;
    if s.is_empty()
        || s.trim().is_empty()
        || s.len() > MAX_CAPTURE_PATH_BYTES
        || s.contains('\0')
        || s.chars().any(|c| c.is_control())
        || s.starts_with('-')
    {
        return None;
    }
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
    for sys in ["/dev/", "/proc/", "/sys/"] {
        if vfs.starts_with(sys) || vfs == sys[..sys.len() - 1] {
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
    Some(s.to_string())
}

/// Sanitize a captured window title for plain-text display.
pub fn clean_window_title(raw: &str) -> String {
    crate::text::clean(raw, 96)
}

/// Build a shell-free `grim` argv for screenshot capture.
pub fn grim_screenshot_argv(mode: &CaptureMode, out_path: &Path) -> Option<Vec<String>> {
    if !is_valid_capture_mode(mode) {
        return None;
    }
    let out = is_safe_local_path(out_path)?;
    let mut argv = vec!["grim".to_string()];
    match mode {
        CaptureMode::Region {
            x,
            y,
            width,
            height,
        } => {
            if *width == 0 || *height == 0 {
                return None;
            }
            argv.push("-g".to_string());
            argv.push(format!("{x},{y} {width}x{height}"));
        }
        CaptureMode::Window { .. } | CaptureMode::FullScreen { .. } => {}
    }
    argv.push(out);
    Some(argv)
}

/// Build a shell-free `wf-recorder` argv for short local screen recordings.
pub fn wf_recorder_argv(
    mode: &CaptureMode,
    cfg: RecordingConfig,
    out_path: &Path,
) -> Option<Vec<String>> {
    if !is_valid_capture_mode(mode) {
        return None;
    }
    let out = is_safe_local_path(out_path)?;
    let c = cfg.clamped();
    let mut argv = vec![
        "wf-recorder".to_string(),
        "-r".to_string(),
        c.fps.to_string(),
    ];
    if let CaptureMode::Region {
        x,
        y,
        width,
        height,
    } = mode
    {
        if *width == 0 || *height == 0 {
            return None;
        }
        argv.push("-g".to_string());
        argv.push(format!("{x},{y} {width}x{height}"));
    }
    if c.include_audio {
        argv.push("--audio".to_string());
    }
    argv.push("-f".to_string());
    argv.push(out);
    Some(argv)
}

/// Validate an offline Tesseract language token (e.g. `eng`, `eng+fra`).
pub fn is_valid_ocr_lang(lang: &str) -> bool {
    !lang.is_empty()
        && lang.len() <= 32
        && !lang.contains("++")
        && lang.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && lang.as_bytes().last().is_some_and(u8::is_ascii_lowercase)
        && lang
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b == b'+' || b == b'_')
}

/// Build a shell-free offline `tesseract` argv (`tesseract <image> stdout -l <lang>`).
pub fn tesseract_ocr_argv(image_path: &Path, lang: &str) -> Option<Vec<String>> {
    if !is_valid_ocr_lang(lang) {
        return None;
    }
    let img = is_safe_local_path(image_path)?;
    Some(vec![
        "tesseract".to_string(),
        img,
        "stdout".to_string(),
        "-l".to_string(),
        lang.to_string(),
    ])
}

/// Preflight a screenshot or recording destination for read-only USB / unwritable folders.
/// Returns plain-English offline copy with zero raw paths or PII on failure.
pub fn check_capture_output_writable(out_path: &Path) -> Result<(), &'static str> {
    if is_safe_local_path(out_path).is_none() {
        return Err("Choose a valid local folder to save your capture.");
    }
    let Some(parent) = out_path.parent() else {
        return Err("Choose a valid local folder to save your capture.");
    };
    let mut anc = parent;
    while std::fs::symlink_metadata(anc).is_err() {
        let Some(p) = anc.parent() else {
            return Err("That folder is not accessible. Choose a writable folder such as Desktop or Pictures.");
        };
        anc = p;
    }
    let Ok(meta) = std::fs::symlink_metadata(anc) else {
        return Err(
            "That folder is not accessible. Choose a writable folder such as Desktop or Pictures.",
        );
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err("Choose a real local folder to save your capture.");
    }
    {
        use std::os::unix::fs::PermissionsExt;
        if (meta.permissions().mode() & 0o222) == 0 {
            return Err(
                "That folder is read-only. Choose a writable folder such as Desktop or Pictures.",
            );
        }
    }
    use std::os::unix::fs::OpenOptionsExt;
    #[cfg(target_arch = "aarch64")]
    const O_NOFOLLOW_LOCAL: i32 = 0o100000;
    #[cfg(not(target_arch = "aarch64"))]
    const O_NOFOLLOW_LOCAL: i32 = 0o400000;
    let probe = anc.join(format!(".wcos-capture-probe.{}", std::process::id()));
    let _ = std::fs::remove_file(&probe);
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW_LOCAL | 0o2000000)
        .open(&probe)
    {
        Ok(f) => {
            drop(f);
            let _ = std::fs::remove_file(&probe);
            Ok(())
        }
        Err(e) if e.raw_os_error() == Some(30) => {
            Err("That drive is read-only. Choose a writable folder such as Desktop or Pictures to save your capture.")
        }
        Err(_) => {
            Err("That folder is not writable. Choose a writable folder such as Desktop or Pictures to save your capture.")
        }
    }
}

/// Normalize offline OCR output for clipboard copy (strips control chars, caps at 64 KiB).
pub fn clean_ocr_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_OCR_BYTES));
    let mut prev_cr = false;
    for ch in raw.chars() {
        if out.len() + ch.len_utf8() > MAX_OCR_BYTES {
            break;
        }
        match ch {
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
    out.trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grim_and_wf_recorder_argv_validate_regions_and_paths() {
        let region = CaptureMode::Region {
            x: 10,
            y: 20,
            width: 640,
            height: 480,
        };
        assert_eq!(
            grim_screenshot_argv(&region, Path::new("/tmp/shot.png")).unwrap(),
            vec!["grim", "-g", "10,20 640x480", "/tmp/shot.png"]
        );
        assert!(grim_screenshot_argv(&region, Path::new("-bad.png")).is_none());

        let zero_region = CaptureMode::Region {
            x: 0,
            y: 0,
            width: 0,
            height: 100,
        };
        assert!(grim_screenshot_argv(&zero_region, Path::new("/tmp/s.png")).is_none());

        let rec = wf_recorder_argv(
            &region,
            RecordingConfig {
                fps: 120,
                max_duration_secs: 999,
                include_audio: true,
            },
            Path::new("/tmp/clip.mp4"),
        )
        .unwrap();
        assert_eq!(
            rec,
            vec![
                "wf-recorder",
                "-r",
                "60",
                "-g",
                "10,20 640x480",
                "--audio",
                "-f",
                "/tmp/clip.mp4"
            ]
        );
    }

    #[test]
    fn tesseract_offline_ocr_argv_rejects_bad_lang_and_paths() {
        assert_eq!(
            tesseract_ocr_argv(Path::new("/tmp/shot.png"), "eng+fra").unwrap(),
            vec!["tesseract", "/tmp/shot.png", "stdout", "-l", "eng+fra"]
        );
        assert!(tesseract_ocr_argv(Path::new("/tmp/shot.png"), "eng;rm").is_none());
        assert!(tesseract_ocr_argv(Path::new("-flag"), "eng").is_none());
    }

    #[test]
    fn annotation_stack_caps_at_max_and_supports_undo() {
        let mut stack = AnnotationStack::default();
        for i in 0..MAX_ANNOTATIONS {
            assert!(stack.push(Annotation::BlurRedact {
                x: i as u32,
                y: 0,
                width: 10,
                height: 10,
            }));
        }
        assert!(!stack.push(Annotation::Arrow {
            x1: 0,
            y1: 0,
            x2: 10,
            y2: 10,
        }));
        assert!(stack.undo().is_some());
        assert_eq!(stack.items().len(), MAX_ANNOTATIONS - 1);
    }

    #[test]
    fn clean_ocr_text_strips_controls_and_bounds_size() {
        assert_eq!(clean_ocr_text("  Hello\x07\r\nWorld \x1b "), "Hello\nWorld");
        let huge = "a".repeat(MAX_OCR_BYTES + 100);
        assert_eq!(clean_ocr_text(&huge).len(), MAX_OCR_BYTES);
    }

    #[test]
    fn refuses_traversal_system_and_symlink_paths() {
        let fs_mode = CaptureMode::FullScreen {
            width: 1280,
            height: 800,
        };
        assert!(wf_recorder_argv(
            &fs_mode,
            RecordingConfig::default(),
            Path::new("/tmp/../clip.mp4")
        )
        .is_none());
        assert!(
            wf_recorder_argv(&fs_mode, RecordingConfig::default(), Path::new("/dev/null"))
                .is_none()
        );
        assert!(wf_recorder_argv(
            &fs_mode,
            RecordingConfig::default(),
            Path::new("/proc/self/mem")
        )
        .is_none());
        assert!(tesseract_ocr_argv(Path::new("/sys/kernel/notes"), "eng").is_none());
        assert_eq!(clean_window_title("Docs\x07\nTitle"), "Docs Title");
    }

    #[test]
    fn rejects_control_char_paths_and_malformed_ocr_lang() {
        let region = CaptureMode::FullScreen {
            width: 1280,
            height: 720,
        };
        assert!(grim_screenshot_argv(&region, Path::new("/tmp/bad\x07.png")).is_none());
        assert!(tesseract_ocr_argv(Path::new("/tmp/shot.png"), "+eng").is_none());
        assert!(tesseract_ocr_argv(Path::new("/tmp/shot.png"), "eng++fra").is_none());
        assert!(tesseract_ocr_argv(Path::new("/tmp/shot.png"), "eng+").is_none());
        assert!(grim_screenshot_argv(&region, Path::new("   ")).is_none());
        assert!(grim_screenshot_argv(&region, Path::new("/tmp")).is_none());
        assert!(grim_screenshot_argv(
            &CaptureMode::FullScreen {
                width: 0,
                height: 720
            },
            Path::new("/tmp/s.png")
        )
        .is_none());
        let mut stack = AnnotationStack::default();
        assert!(!stack.push(Annotation::Crop {
            x: 0,
            y: 0,
            width: 0,
            height: 10
        }));
    }

    #[test]
    fn capture_writable_check_and_oversized_window_title_clamping() {
        let long_title = format!("Display {}", "X".repeat(400));
        let cleaned = clean_window_title(&long_title);
        assert!(cleaned.chars().count() <= 96);
        assert!(!cleaned.contains(' '));

        let tmp = std::env::temp_dir().join(format!("wcos-cap-ro-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        assert!(check_capture_output_writable(&tmp.join("shot.png")).is_ok());

        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o555)).unwrap();
        let err = check_capture_output_writable(&tmp.join("shot.png")).unwrap_err();
        assert!(err.contains("writable folder"));
        assert!(!err.contains("wcos-cap-ro"));
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o700)).unwrap();
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
