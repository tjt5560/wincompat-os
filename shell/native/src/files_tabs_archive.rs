// SPDX-License-Identifier: MPL-2.0
//! Phase 7 Tier 2 (P7-18): Files tabs, side-by-side split view, and read-only archive
//! browsing wired to Security's `archive_scan_hook.py` (`wcos-archive-hook-v1`)
//! fail-closed pre-extract scan gate.
//!
//! Pure Rust, no GTK, no network, safe Rust only.

use std::path::{Component, Path, PathBuf};

use crate::json::{self, Value};
use crate::text::clean_title;

#[path = "archive_extract.rs"]
pub mod archive_extract;

/// Maximum open tabs per file-manager pane.
pub const MAX_TABS_PER_PANE: usize = 16;
/// Maximum archive entries accepted from `wcos-archive-hook-v1`.
pub const MAX_ARCHIVE_ENTRIES: usize = 4096;
/// Maximum byte length of a single archive member path.
pub const MAX_ARCHIVE_MEMBER_BYTES: usize = 1024;
/// Maximum JSON payload size accepted from `archive_scan_hook.py` (4 MiB).
pub const MAX_ARCHIVE_HOOK_JSON_BYTES: usize = 4 * 1024 * 1024;
/// Canonical schema ID produced by `security/scanner-proto/archive_scan_hook.py`.
pub const ARCHIVE_HOOK_SCHEMA: &str = "wcos-archive-hook-v1";
/// Default installed path of the Security archive inspection/scan hook.
pub const ARCHIVE_HOOK_SCRIPT: &str = "/usr/libexec/wcos/archive_scan_hook.py";
/// Maximum accepted byte length for archive and hook paths.
pub const MAX_ARCHIVE_PATH_BYTES: usize = 4096;

fn validate_safe_absolute_file_path(p: &Path) -> Result<String, String> {
    if !p.is_absolute() {
        return Err("path must be absolute".into());
    }
    let s = p
        .to_str()
        .ok_or_else(|| "path must be valid UTF-8".to_string())?;
    if s.trim().is_empty()
        || s.len() > MAX_ARCHIVE_PATH_BYTES
        || s.contains('\0')
        || s.chars().any(|c| c.is_control())
        || s.starts_with('-')
        || p.components().any(|c| matches!(c, Component::ParentDir))
        || s.replace('\\', "/").split('/').any(|seg| seg == "..")
    {
        return Err("path traversal, control char, oversized, or NUL rejected".into());
    }
    let vfs = format!("/{}", s.trim_start_matches('/'));
    for sys_prefix in ["/dev/", "/proc/", "/sys/"] {
        if vfs.starts_with(sys_prefix) || vfs == sys_prefix[..sys_prefix.len() - 1] {
            return Err("system path rejected".into());
        }
    }
    if let Ok(meta) = std::fs::symlink_metadata(p) {
        use std::os::unix::fs::PermissionsExt;
        if meta.file_type().is_symlink()
            || !meta.file_type().is_file()
            || (meta.permissions().mode() & 0o444) == 0
        {
            return Err("symlink, unreadable, or non-regular path rejected".into());
        }
    }
    let mut cur = PathBuf::new();
    for comp in p.components() {
        cur.push(comp);
        if let Ok(meta) = std::fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return Err("symlink path rejected".into());
            }
        }
    }
    Ok(s.to_string())
}

/// One open tab in Files (either a regular folder or an archive opened as a folder).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilesTab {
    pub id: u64,
    pub title: String,
    pub location: PathBuf,
    pub archive_path: Option<PathBuf>,
    pub archive_inner_dir: String,
}

impl FilesTab {
    pub fn folder(id: u64, location: PathBuf) -> Self {
        let title = location
            .file_name()
            .map(|n| clean_title(&n.to_string_lossy()))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "/".into());
        Self {
            id,
            title,
            location,
            archive_path: None,
            archive_inner_dir: String::new(),
        }
    }

    pub fn is_browsing_archive(&self) -> bool {
        self.archive_path.is_some()
    }

    pub fn enter_archive(&mut self, archive: PathBuf) -> Result<(), String> {
        let _ = validate_safe_absolute_file_path(&archive)?;
        if !is_supported_archive(&archive) {
            return Err("unsupported archive extension".into());
        }
        let title = archive
            .file_name()
            .and_then(|n| n.to_str())
            .map(clean_title)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Archive".into());
        self.title = title;
        self.archive_path = Some(archive);
        self.archive_inner_dir.clear();
        Ok(())
    }

    pub fn exit_archive(&mut self) {
        self.archive_path = None;
        self.archive_inner_dir.clear();
        self.title = self
            .location
            .file_name()
            .and_then(|n| n.to_str())
            .map(clean_title)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "/".into());
    }
}

/// Which pane is focused in side-by-side split view.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PaneId {
    #[default]
    Left,
    Right,
}

/// Tab strip state for one Files pane.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaneState {
    pub tabs: Vec<FilesTab>,
    pub active_tab: usize,
    next_tab_id: u64,
}

impl PaneState {
    pub fn new(initial_dir: PathBuf) -> Self {
        Self {
            tabs: vec![FilesTab::folder(1, initial_dir)],
            active_tab: 0,
            next_tab_id: 2,
        }
    }

    pub fn active(&self) -> Option<&FilesTab> {
        let last = self.tabs.len().checked_sub(1)?;
        self.tabs.get(self.active_tab.min(last))
    }

    pub fn active_mut(&mut self) -> Option<&mut FilesTab> {
        let last = self.tabs.len().checked_sub(1)?;
        self.tabs.get_mut(self.active_tab.min(last))
    }

    pub fn open_tab(&mut self, dir: PathBuf) -> Option<u64> {
        if self.tabs.len() >= MAX_TABS_PER_PANE {
            return None;
        }
        let id = self.next_tab_id;
        self.next_tab_id = self.next_tab_id.saturating_add(1);
        self.tabs.push(FilesTab::folder(id, dir));
        self.active_tab = self.tabs.len() - 1;
        Some(id)
    }

    /// Close tab at `index`. Refuses to close the last remaining tab in the pane.
    pub fn close_tab(&mut self, index: usize) -> bool {
        if self.tabs.len() <= 1 || index >= self.tabs.len() {
            return false;
        }
        self.tabs.remove(index);
        if self.active_tab >= self.tabs.len() {
            self.active_tab = self.tabs.len() - 1;
        }
        true
    }

    pub fn select_tab(&mut self, index: usize) -> bool {
        if index < self.tabs.len() {
            self.active_tab = index;
            true
        } else {
            false
        }
    }
}

/// Side-by-side split view controller for Files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitViewState {
    pub split_enabled: bool,
    pub active_pane: PaneId,
    pub left: PaneState,
    pub right: Option<PaneState>,
}

impl SplitViewState {
    pub fn new(initial_dir: PathBuf) -> Self {
        Self {
            split_enabled: false,
            active_pane: PaneId::Left,
            left: PaneState::new(initial_dir),
            right: None,
        }
    }

    /// Toggle side-by-side split view. Opening the right pane mirrors the left pane's location.
    pub fn toggle_split(&mut self) -> bool {
        if self.split_enabled {
            self.split_enabled = false;
            self.right = None;
            self.active_pane = PaneId::Left;
        } else {
            let dir = self
                .left
                .active()
                .map(|t| t.location.clone())
                .unwrap_or_else(|| PathBuf::from("/"));
            self.right = Some(PaneState::new(dir));
            self.split_enabled = true;
            self.active_pane = PaneId::Right;
        }
        self.split_enabled
    }

    pub fn focus_pane(&mut self, pane: PaneId) -> bool {
        match pane {
            PaneId::Left => {
                self.active_pane = PaneId::Left;
                true
            }
            PaneId::Right if self.split_enabled && self.right.is_some() => {
                self.active_pane = PaneId::Right;
                true
            }
            PaneId::Right => false,
        }
    }

    pub fn active_pane_mut(&mut self) -> &mut PaneState {
        if self.split_enabled && self.active_pane == PaneId::Right {
            if let Some(ref mut right) = self.right {
                return right;
            }
        }
        &mut self.left
    }

    /// Destination folder of the opposite pane for quick side-by-side copy/move/drag-out.
    pub fn opposite_pane_dir(&self) -> Option<&Path> {
        if !self.split_enabled {
            return None;
        }
        match self.active_pane {
            PaneId::Left => self
                .right
                .as_ref()
                .and_then(|p| p.active().map(|t| t.location.as_path())),
            PaneId::Right => self.left.active().map(|t| t.location.as_path()),
        }
    }
}

/// Supported archive extensions that Files can browse like folders.
pub fn is_supported_archive(path: &Path) -> bool {
    let lower = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    for ext in [
        ".zip", ".tar", ".tar.gz", ".tgz", ".tar.xz", ".tar.bz2", ".tbz2", ".7z", ".cab",
    ] {
        if lower.ends_with(ext) && lower.len() > ext.len() {
            return true;
        }
    }
    false
}

/// Validate an archive member path, rejecting traversal, leading slashes, NUL, and drive prefixes.
pub fn validate_archive_member(name: &str) -> Result<String, String> {
    if name.is_empty()
        || name.len() > MAX_ARCHIVE_MEMBER_BYTES
        || name.contains('\0')
        || name.chars().any(|c| c.is_control())
    {
        return Err(
            "archive member name is empty, oversized, or contains control characters".into(),
        );
    }
    let norm = name.replace('\\', "/");
    if norm.starts_with('/') {
        return Err("archive member must not be absolute".into());
    }
    if norm.len() >= 2 && norm.as_bytes()[1] == b':' {
        return Err("archive member must not contain drive prefix".into());
    }
    let mut parts = Vec::new();
    for seg in norm.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err("archive member path traversal rejected".into());
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err("archive member resolves to empty path".into());
    }
    Ok(parts.join("/"))
}

/// Build the shell-free argv invoking Security's `archive_scan_hook.py inspect <archive>`.
pub fn archive_inspect_argv(
    hook_script: &Path,
    archive_path: &Path,
) -> Result<Vec<String>, String> {
    let hook_s = validate_safe_absolute_file_path(hook_script)?;
    let arc_s = validate_safe_absolute_file_path(archive_path)?;
    if !is_supported_archive(archive_path) {
        return Err("unsupported archive format".into());
    }
    Ok(vec!["python3".into(), hook_s, "inspect".into(), arc_s])
}

/// One validated member row from `wcos-archive-hook-v1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveEntry {
    pub name: String,
    pub size: u64,
    pub compressed_size: u64,
}

/// Parsed read-only archive listing returned by `archive_scan_hook.py inspect`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveListing {
    pub format: String,
    pub entry_count: usize,
    pub total_uncompressed_bytes: u64,
    pub entries: Vec<ArchiveEntry>,
}

fn obj_get<'a>(pairs: &'a [(String, Value)], key: &str) -> Option<&'a Value> {
    pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

/// Parse `wcos-archive-hook-v1` JSON strictly via `crate::json` (fail-closed).
pub fn parse_archive_hook_json(raw: &str) -> Result<ArchiveListing, String> {
    if raw.len() > MAX_ARCHIVE_HOOK_JSON_BYTES || raw.contains('\0') {
        return Err("archive hook JSON oversized or contains NUL".into());
    }
    let val = json::parse(raw).map_err(|e| format!("invalid archive hook JSON: {e}"))?;
    let Value::Obj(ref root) = val else {
        return Err("archive hook output must be a JSON object".into());
    };
    match obj_get(root, "schema") {
        Some(Value::Str(s)) if s == ARCHIVE_HOOK_SCHEMA => {}
        _ => return Err("unexpected archive hook schema".into()),
    }
    match obj_get(root, "telemetry_enabled") {
        Some(Value::Bool(false)) => {}
        _ => return Err("archive hook telemetry_enabled must be false".into()),
    }
    let format = match obj_get(root, "format") {
        Some(Value::Str(s)) if matches!(s.as_str(), "zip" | "tar" | "7z" | "cab") => s.clone(),
        _ => return Err("unsupported or missing archive format".into()),
    };
    let total_uncompressed_bytes = match obj_get(root, "total_uncompressed_bytes") {
        Some(Value::Int(Some(n))) if *n >= 0 => *n as u64,
        _ => return Err("invalid total_uncompressed_bytes".into()),
    };
    let Some(Value::Arr(raw_entries)) = obj_get(root, "entries") else {
        return Err("missing entries array".into());
    };
    if raw_entries.len() > MAX_ARCHIVE_ENTRIES {
        return Err("archive entry count exceeds cap".into());
    }
    let mut entries = Vec::with_capacity(raw_entries.len());
    for item in raw_entries {
        let Value::Obj(ref pairs) = item else {
            return Err("archive entry must be an object".into());
        };
        let name = match obj_get(pairs, "name") {
            Some(Value::Str(s)) => validate_archive_member(s)?,
            _ => return Err("archive entry missing name".into()),
        };
        let size = match obj_get(pairs, "size") {
            Some(Value::Int(Some(n))) if *n >= 0 => *n as u64,
            _ => return Err("archive entry invalid size".into()),
        };
        let compressed_size = match obj_get(pairs, "compressed_size") {
            Some(Value::Int(Some(n))) if *n >= 0 => *n as u64,
            _ => return Err("archive entry invalid compressed_size".into()),
        };
        entries.push(ArchiveEntry {
            name,
            size,
            compressed_size,
        });
    }
    Ok(ArchiveListing {
        format,
        entry_count: entries.len(),
        total_uncompressed_bytes,
        entries,
    })
}

/// Fail-closed pre-extract scan decision for opening or dragging out an archive member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArchiveExtractGate {
    Allowed {
        extracted_path: PathBuf,
        sha256: String,
    },
    Blocked {
        reason: String,
    },
}

/// Enforce fail-closed scan-before-open: only `"clean"` verdict with valid SHA-256 is allowed.
pub fn evaluate_pre_extract_verdict(
    verdict: &str,
    extracted_path: &Path,
    sha256: &str,
) -> ArchiveExtractGate {
    if verdict != "clean" {
        let safe_verdict = clean_title(verdict);
        return ArchiveExtractGate::Blocked {
            reason: format!("blocked by scanner verdict: {safe_verdict}"),
        };
    }
    if let Err(reason) = validate_safe_absolute_file_path(extracted_path) {
        return ArchiveExtractGate::Blocked { reason };
    }
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return ArchiveExtractGate::Blocked {
            reason: "invalid extracted member SHA-256".into(),
        };
    }
    ArchiveExtractGate::Allowed {
        extracted_path: extracted_path.to_path_buf(),
        sha256: sha256.to_ascii_lowercase(),
    }
}

/// Read-only plan for extracting one selected member through Security's archive hook.
/// Neither building this plan nor evaluating a result runs a command or writes files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveExtractPlan {
    argv: Vec<String>,
    member: String,
    size: u64,
    staging_root: PathBuf,
    previous_entries: Vec<PathBuf>,
}

fn require_regular_file(p: &Path) -> Result<std::fs::Metadata, String> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::symlink_metadata(p)
        .map_err(|_| "required file is missing or inaccessible".to_string())?;
    if !meta.file_type().is_file() || (meta.permissions().mode() & 0o444) == 0 {
        return Err("required file is not a readable regular file".into());
    }
    Ok(meta)
}

fn staging_entries(p: &Path) -> Result<Vec<PathBuf>, String> {
    let s = p
        .to_str()
        .ok_or_else(|| "staging path must be valid UTF-8".to_string())?;
    if !p.is_absolute()
        || s.len() > MAX_ARCHIVE_PATH_BYTES
        || s.contains('\0')
        || s.chars().any(|c| c.is_control())
        || s.replace('\\', "/").split('/').any(|seg| seg == "..")
    {
        return Err("invalid staging path or path traversal rejected".into());
    }
    let vfs = format!("/{}", s.trim_start_matches('/'));
    for prefix in ["/dev", "/proc", "/sys"] {
        if vfs == prefix || vfs.starts_with(&format!("{prefix}/")) {
            return Err("system path rejected".into());
        }
    }
    let mut cur = PathBuf::new();
    let mut found = false;
    for comp in p.components() {
        match comp {
            Component::RootDir => {
                cur.push(comp);
                continue;
            }
            Component::Normal(_) => cur.push(comp),
            _ => return Err("invalid staging path component".into()),
        }
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err("staging path is a symlink or not a directory".into());
                }
                found = true;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => found = false,
            Err(_) => return Err("staging path is inaccessible".into()),
        }
    }
    if cur == Path::new("/") {
        return Err("staging path must not be the filesystem root".into());
    }
    if !found {
        return Ok(Vec::new());
    }
    let mut entries = Vec::new();
    let dir = std::fs::read_dir(p).map_err(|_| "staging directory is unreadable".to_string())?;
    for entry in dir {
        let entry = entry.map_err(|_| "staging directory is unreadable".to_string())?;
        entries.push(entry.path());
    }
    Ok(entries)
}

fn normalized_staging_root(p: &Path) -> PathBuf {
    p.components().collect()
}

impl ArchiveExtractPlan {
    /// Plan extraction of exactly one member from a previously parsed archive listing.
    pub fn new(
        hook_script: &Path,
        archive_path: &Path,
        listing: &ArchiveListing,
        selected_member: &str,
        staging_root: &Path,
    ) -> Result<Self, String> {
        Self::build(
            hook_script,
            archive_path,
            listing,
            selected_member,
            staging_root,
            false,
        )
    }

    fn build(
        hook_script: &Path,
        archive_path: &Path,
        listing: &ArchiveListing,
        selected_member: &str,
        staging_root: &Path,
        allow_missing_hook: bool,
    ) -> Result<Self, String> {
        let hook_s = validate_safe_absolute_file_path(hook_script)?;
        let arc_s = validate_safe_absolute_file_path(archive_path)?;
        let missing_hook = allow_missing_hook
            && matches!(std::fs::symlink_metadata(hook_script),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound);
        if !missing_hook {
            require_regular_file(hook_script)?;
        }
        require_regular_file(archive_path)?;
        let is_7z = archive_extract::is_7z_archive(archive_path);
        let supported_format = if is_7z {
            listing.format == "7z"
        } else if archive_extract::is_cab_archive(archive_path) {
            listing.format == "cab"
        } else {
            matches!(listing.format.as_str(), "zip" | "tar")
                && !arc_s.to_ascii_lowercase().ends_with(".7z")
        };
        if !is_supported_archive(archive_path) || !supported_format {
            return Err("unsupported archive format for extraction".into());
        }
        if listing.entries.len() > MAX_ARCHIVE_ENTRIES {
            return Err("archive entry count exceeds cap".into());
        }
        let member = validate_archive_member(selected_member)?;
        let mut matches = listing.entries.iter().filter(|e| e.name == member);
        let entry = matches
            .next()
            .ok_or_else(|| "selected member is not in the archive listing".to_string())?;
        if matches.next().is_some() {
            return Err("selected member is ambiguous".into());
        }
        if entry.size > 128 * 1024 * 1024 {
            return Err("selected member exceeds size cap".into());
        }
        let staging = normalized_staging_root(staging_root);
        let previous_entries = staging_entries(staging_root)?;
        let staging_s = staging
            .to_str()
            .ok_or_else(|| "staging path must be valid UTF-8".to_string())?
            .to_string();
        Ok(Self {
            argv: vec![
                "python3".into(),
                "-B".into(),
                hook_s,
                "extract".into(),
                "--staging-root".into(),
                staging_s,
                "--".into(),
                arc_s,
                member.clone(),
            ],
            member,
            size: entry.size,
            staging_root: staging,
            previous_entries,
        })
    }

    /// Argument list to pass directly to a process launcher, without a shell.
    pub fn argv(&self) -> &[String] {
        &self.argv
    }

    /// Evaluate the completed command. A missing exit code means the process was terminated.
    pub fn evaluate(&self, exit_code: Option<i32>, stdout: &[u8]) -> ArchiveExtractGate {
        match self.check_result(exit_code, stdout) {
            Ok(gate) => gate,
            Err(reason) => ArchiveExtractGate::Blocked { reason },
        }
    }

    fn check_result(
        &self,
        exit_code: Option<i32>,
        stdout: &[u8],
    ) -> Result<ArchiveExtractGate, String> {
        match exit_code {
            Some(0) => {}
            Some(1) => return Err("blocked by scanner verdict: malicious".into()),
            Some(3) => return Err("archive member could not be fully scanned".into()),
            Some(code) => return Err(format!("archive extraction failed with exit status {code}")),
            None => return Err("archive extraction did not complete".into()),
        }
        if stdout.len() > MAX_ARCHIVE_HOOK_JSON_BYTES || stdout.contains(&0) {
            return Err("archive extraction result oversized or contains NUL".into());
        }
        let raw = std::str::from_utf8(stdout)
            .map_err(|_| "archive extraction result is not valid UTF-8".to_string())?;
        let val =
            json::parse(raw).map_err(|e| format!("invalid archive extraction result: {e}"))?;
        let Value::Obj(ref root) = val else {
            return Err("archive extraction result must be a JSON object".into());
        };
        let fields = [
            "byte_size",
            "extracted_path",
            "member",
            "schema",
            "sha256",
            "telemetry_enabled",
            "verdict",
        ];
        if root.len() != fields.len() || fields.iter().any(|key| obj_get(root, key).is_none()) {
            return Err("archive extraction result has missing or unexpected fields".into());
        }
        let string = |key: &str| -> Result<&str, String> {
            match obj_get(root, key) {
                Some(Value::Str(s)) => Ok(s.as_str()),
                _ => Err(format!("archive extraction result has invalid {key}")),
            }
        };
        if string("schema")? != ARCHIVE_HOOK_SCHEMA {
            return Err("unexpected archive hook schema".into());
        }
        if !matches!(obj_get(root, "telemetry_enabled"), Some(Value::Bool(false))) {
            return Err("archive hook telemetry_enabled must be false".into());
        }
        let verdict = string("verdict")?;
        if verdict != "clean" {
            let safe_verdict = clean_title(verdict);
            return Err(format!("blocked by scanner verdict: {safe_verdict}"));
        }
        if string("member")? != self.member {
            return Err("archive extraction result is for a different member".into());
        }
        let size = match obj_get(root, "byte_size") {
            Some(Value::Int(Some(n))) => {
                u64::try_from(*n).map_err(|_| "invalid extracted member size".to_string())?
            }
            _ => return Err("invalid extracted member size".into()),
        };
        if size != self.size {
            return Err("extracted member size does not match the archive listing".into());
        }
        let extracted = string("extracted_path")?;
        if extracted.is_empty() {
            return Err("staged file is missing".into());
        }
        let path = Path::new(extracted);
        let _ = validate_safe_absolute_file_path(path)?;
        let sha256 = string("sha256")?;
        let gate = evaluate_pre_extract_verdict(verdict, path, sha256);
        if matches!(gate, ArchiveExtractGate::Blocked { .. }) {
            return Ok(gate);
        }

        let _ = staging_entries(&self.staging_root)?;
        let parent = path
            .parent()
            .ok_or_else(|| "staged file has no parent directory".to_string())?;
        let private_name = parent.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let suffix = private_name.strip_prefix("wcos-arc-").unwrap_or("");
        let expected_name = self.member.rsplit('/').next().unwrap_or("");
        if parent.parent() != Some(self.staging_root.as_path())
            || suffix.is_empty()
            || path.file_name().and_then(|n| n.to_str()) != Some(expected_name)
        {
            return Err("staged file is outside the expected staging location".into());
        }
        let rebuilt = self.staging_root.join(private_name).join(expected_name);
        if rebuilt.to_str() != Some(extracted) {
            return Err("staged file path is not canonical".into());
        }
        if self.previous_entries.iter().any(|p| p == parent) {
            return Err("staged file is not in a new staging directory".into());
        }
        let meta = require_regular_file(path)?;
        if meta.len() != size {
            return Err("staged file size does not match the extraction result".into());
        }
        Ok(gate)
    }
}

impl FilesTab {
    /// Plan extraction of one member from the archive currently open in this tab.
    pub fn plan_archive_extract(
        &self,
        hook_script: &Path,
        listing: &ArchiveListing,
        selected_member: &str,
        staging_root: &Path,
    ) -> Result<ArchiveExtractPlan, String> {
        let archive = self
            .archive_path
            .as_deref()
            .ok_or_else(|| "this tab is not browsing an archive".to_string())?;
        ArchiveExtractPlan::new(hook_script, archive, listing, selected_member, staging_root)
    }
}

/// Optional local fixture supplying recorded results to the archive extraction preview.
pub const ARCHIVE_PREVIEW_ENV: &str = "WCOS_ARCHIVE_PREVIEW_FILE";

/// Read-only archive view backed by a previously recorded listing and scan results.
#[derive(Clone, Debug)]
pub struct ArchiveExtractPreview {
    tab: FilesTab,
    hook: PathBuf,
    staging_root: PathBuf,
    listing: ArchiveListing,
    results: Vec<RecordedArchiveResult>,
    direct: bool,
}

#[derive(Clone, Debug)]
struct RecordedArchiveResult {
    member: String,
    exit_code: Option<i32>,
    output: Vec<u8>,
    previous_staging_entries: Option<Vec<PathBuf>>,
}

/// Plain-text preview for one selected archive member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveExtractPreviewItem {
    pub command: Option<String>,
    pub clean: bool,
    pub status: String,
}

fn preview_fields<'a>(
    v: &'a Value,
    required: &[&str],
    optional: &[&str],
) -> Result<&'a [(String, Value)], String> {
    let Value::Obj(fields) = v else {
        return Err("archive preview data must be an object".into());
    };
    if required.iter().any(|k| obj_get(fields, k).is_none())
        || fields
            .iter()
            .any(|(k, _)| !required.contains(&k.as_str()) && !optional.contains(&k.as_str()))
    {
        return Err("archive preview data has missing or unexpected fields".into());
    }
    Ok(fields)
}

fn preview_string<'a>(fields: &'a [(String, Value)], key: &str) -> Result<&'a str, String> {
    match obj_get(fields, key) {
        Some(Value::Str(s)) => Ok(s.as_str()),
        _ => Err(format!("archive preview data has invalid {key}")),
    }
}

fn preview_json(v: &Value, out: &mut String) -> Result<(), String> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Int(Some(n)) => out.push_str(&n.to_string()),
        Value::Int(None) => return Err("archive preview data contains an invalid number".into()),
        Value::Str(s) => {
            out.push('"');
            for c in s.chars() {
                match c {
                    '"' => out.push_str("\\\""),
                    '\\' => out.push_str("\\\\"),
                    c if c.is_control() => out.push_str(&format!("\\u{:04x}", u32::from(c))),
                    c => out.push(c),
                }
            }
            out.push('"');
        }
        Value::Arr(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                preview_json(item, out)?;
            }
            out.push(']');
        }
        Value::Obj(fields) => {
            out.push('{');
            for (i, (key, value)) in fields.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                preview_json(&Value::Str(key.clone()), out)?;
                out.push(':');
                preview_json(value, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn preview_recorded(v: &Value) -> Result<String, String> {
    match v {
        // A string preserves malformed recorded output so the preview can show it as blocked.
        Value::Str(s) => Ok(s.clone()),
        Value::Obj(_) => {
            let mut out = String::new();
            preview_json(v, &mut out)?;
            Ok(out)
        }
        _ => Err("archive preview recorded output must be an object or a string".into()),
    }
}

fn preview_display(s: &str) -> String {
    crate::text::clean(&crate::text::scrub_user_path(s), 4096)
}

fn preview_quote(arg: &str) -> String {
    let shown = preview_display(arg);
    if !shown.is_empty()
        && shown
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | ':' | '='))
    {
        shown
    } else {
        format!("'{}'", shown.replace('\'', "'\\''"))
    }
}

fn open_preview_file(path: &Path) -> Result<std::fs::File, String> {
    use std::os::unix::fs::OpenOptionsExt;
    let _ = validate_safe_absolute_file_path(path)?;
    let _ = require_regular_file(path)?;
    const O_NOFOLLOW: i32 = 0x20000;
    const O_NONBLOCK: i32 = 0x800;
    const O_CLOEXEC: i32 = 0x80000;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        .open(path)
        .map_err(|_| "archive preview file could not be opened".to_string())?;
    if !file
        .metadata()
        .map_err(|_| "archive preview file could not be read".to_string())?
        .is_file()
    {
        return Err("archive preview file is not a regular file".into());
    }
    Ok(file)
}

fn read_preview_file(path: &Path) -> Result<String, String> {
    use std::io::Read;
    let _ = validate_safe_absolute_file_path(path)?;
    let meta = require_regular_file(path)?;
    let limit = u64::try_from(MAX_ARCHIVE_HOOK_JSON_BYTES)
        .map_err(|_| "archive preview limit is invalid".to_string())?;
    if meta.len() > limit {
        return Err("archive preview file is too large".into());
    }
    let file = open_preview_file(path)?;
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| "archive preview file could not be read".to_string())?;
    if bytes.len() > MAX_ARCHIVE_HOOK_JSON_BYTES || bytes.contains(&0) {
        return Err("archive preview file is too large or contains NUL".into());
    }
    String::from_utf8(bytes).map_err(|_| "archive preview file is not valid UTF-8".into())
}

impl ArchiveExtractPreview {
    pub fn load(path: &Path, selected_archive: &Path) -> Result<Self, String> {
        let raw = read_preview_file(path)?;
        Self::parse(&raw, selected_archive)
    }

    pub fn parse(raw: &str, selected_archive: &Path) -> Result<Self, String> {
        if raw.len() > MAX_ARCHIVE_HOOK_JSON_BYTES || raw.contains('\0') {
            return Err("archive preview data is too large or contains NUL".into());
        }
        let root = json::parse(raw).map_err(|e| format!("invalid archive preview data: {e}"))?;
        let fields = preview_fields(
            &root,
            &["schema", "archive", "staging_root", "listing", "results"],
            &["hook"],
        )?;
        if preview_string(fields, "schema")? != "wcos-archive-extract-preview-v1" {
            return Err("unexpected archive preview schema".into());
        }
        let archive = PathBuf::from(preview_string(fields, "archive")?);
        if archive.as_os_str() != selected_archive.as_os_str() {
            return Err("the preview data is for a different archive".into());
        }
        let hook = if obj_get(fields, "hook").is_some() {
            PathBuf::from(preview_string(fields, "hook")?)
        } else {
            PathBuf::from(ARCHIVE_HOOK_SCRIPT)
        };
        let staging_root = PathBuf::from(preview_string(fields, "staging_root")?);
        let _ = staging_entries(&staging_root)?;
        let listing = parse_archive_hook_json(&preview_recorded(
            obj_get(fields, "listing").ok_or("archive preview listing is missing")?,
        )?)?;
        let mut tab = FilesTab::folder(
            1,
            archive
                .parent()
                .unwrap_or_else(|| Path::new("/"))
                .to_path_buf(),
        );
        tab.enter_archive(archive)?;

        let Some(Value::Arr(items)) = obj_get(fields, "results") else {
            return Err("archive preview results must be a list".into());
        };
        if items.len() > MAX_ARCHIVE_ENTRIES {
            return Err("archive preview has too many results".into());
        }
        let mut results: Vec<RecordedArchiveResult> = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for item in items {
            let f = preview_fields(
                item,
                &["member", "exit_code", "output"],
                &["previous_staging_entries"],
            )?;
            let member = preview_string(f, "member")?;
            if validate_archive_member(member)? != member
                || !listing.entries.iter().any(|e| e.name == member)
            {
                return Err("archive preview result is for an unlisted member".into());
            }
            if !seen.insert(member.to_string()) {
                return Err("archive preview has duplicate results for a member".into());
            }
            let exit_code = match obj_get(f, "exit_code") {
                Some(Value::Null) => None,
                Some(Value::Int(Some(n))) => Some(
                    i32::try_from(*n)
                        .map_err(|_| "archive preview exit code is invalid".to_string())?,
                ),
                _ => return Err("archive preview exit code is invalid".into()),
            };
            let output =
                preview_recorded(obj_get(f, "output").ok_or("archive preview output is missing")?)?
                    .into_bytes();
            let previous_staging_entries = match obj_get(f, "previous_staging_entries") {
                None => None,
                Some(Value::Arr(names)) => {
                    let mut paths = Vec::new();
                    for name in names {
                        let Value::Str(name) = name else {
                            return Err("archive preview staging entry is invalid".into());
                        };
                        if name.is_empty()
                            || name == "."
                            || name == ".."
                            || name.contains('/')
                            || name.contains('\\')
                            || name.chars().any(char::is_control)
                        {
                            return Err("archive preview staging entry is invalid".into());
                        }
                        paths.push(normalized_staging_root(&staging_root).join(name));
                    }
                    Some(paths)
                }
                Some(_) => return Err("archive preview staging entries must be a list".into()),
            };
            results.push(RecordedArchiveResult {
                member: member.to_string(),
                exit_code,
                output,
                previous_staging_entries,
            });
        }
        Ok(Self {
            tab,
            hook,
            staging_root,
            listing,
            results,
            direct: false,
        })
    }

    /// Use recorded preview data only when explicitly supplied; otherwise read the archive.
    pub fn for_selection(
        selected_archive: &Path,
        home: &Path,
        recorded: Option<&Path>,
    ) -> Result<Self, String> {
        match recorded {
            Some(path) => Self::load(path, selected_archive),
            None => Self::from_archive(selected_archive, home),
        }
    }

    /// Read the selected archive's metadata without running a scan or extracting files.
    pub fn from_archive(selected_archive: &Path, home: &Path) -> Result<Self, String> {
        Self::from_archive_with_hook(selected_archive, home, Path::new(ARCHIVE_HOOK_SCRIPT))
    }

    /// Read the selected archive and plan a command for the specified scan hook.
    pub fn from_archive_with_hook(
        selected_archive: &Path,
        home: &Path,
        hook: &Path,
    ) -> Result<Self, String> {
        let mut tab = FilesTab::folder(
            1,
            selected_archive
                .parent()
                .unwrap_or_else(|| Path::new("/"))
                .to_path_buf(),
        );
        tab.enter_archive(selected_archive.to_path_buf())?;
        let listing = direct_archive_listing(selected_archive)?;
        let staging_root = home.join(".cache").join("wcos").join("archive-staging");
        let _ = staging_entries(&staging_root)?;
        Ok(Self {
            tab,
            hook: hook.to_path_buf(),
            staging_root,
            listing,
            results: Vec::new(),
            direct: true,
        })
    }

    pub fn title(&self) -> &str {
        &self.tab.title
    }

    pub fn entries(&self) -> &[ArchiveEntry] {
        &self.listing.entries
    }

    pub fn select(&self, index: usize) -> ArchiveExtractPreviewItem {
        let blocked = |command: Option<String>, reason: &str| ArchiveExtractPreviewItem {
            command,
            clean: false,
            status: format!(
                "Blocked: {}",
                preview_display(reason.strip_prefix("blocked by ").unwrap_or(reason))
            ),
        };
        let Some(entry) = self.listing.entries.get(index) else {
            return blocked(None, "no archive member is selected");
        };
        let planned = if self.direct {
            match self.tab.archive_path.as_deref() {
                Some(archive) => ArchiveExtractPlan::build(
                    &self.hook,
                    archive,
                    &self.listing,
                    &entry.name,
                    &self.staging_root,
                    true,
                ),
                None => Err("this tab is not browsing an archive".into()),
            }
        } else {
            self.tab.plan_archive_extract(
                &self.hook,
                &self.listing,
                &entry.name,
                &self.staging_root,
            )
        };
        let mut plan = match planned {
            Ok(plan) => plan,
            Err(reason) => return blocked(None, &reason),
        };
        let command = plan
            .argv()
            .iter()
            .map(|arg| preview_quote(arg))
            .collect::<Vec<_>>()
            .join(" ");
        if self.direct {
            let reason = if require_regular_file(&self.hook).is_err() {
                "this member has not been scanned, and the archive scan hook is not installed"
            } else {
                "this member has not been scanned"
            };
            return blocked(Some(command), reason);
        }
        let Some(result) = self.results.iter().find(|r| r.member == entry.name) else {
            return blocked(Some(command), "no recorded scan result for this member");
        };
        if let Some(previous) = &result.previous_staging_entries {
            plan.previous_entries.clone_from(previous);
        }
        match plan.evaluate(result.exit_code, &result.output) {
            ArchiveExtractGate::Allowed { .. } => ArchiveExtractPreviewItem {
                command: Some(command),
                clean: true,
                status: "Clean: the recorded result passed the extraction checks.".into(),
            },
            ArchiveExtractGate::Blocked { reason } => blocked(Some(command), &reason),
        }
    }
}

// Default preview: read archive metadata directly, without running the scan hook.
struct DirectArchive {
    file: std::fs::File,
    len: u64,
}

fn direct_bad() -> String {
    "archive metadata is invalid or truncated".into()
}

fn direct_slice(bytes: &[u8], start: usize, len: usize) -> Result<&[u8], String> {
    let end = start.checked_add(len).ok_or_else(direct_bad)?;
    bytes.get(start..end).ok_or_else(direct_bad)
}

fn direct_num(bytes: &[u8], start: usize, len: usize) -> Result<u64, String> {
    let mut value = 0u64;
    for (i, byte) in direct_slice(bytes, start, len)?.iter().enumerate() {
        let shift = u32::try_from(i)
            .ok()
            .and_then(|n| n.checked_mul(8))
            .filter(|n| *n < 64)
            .ok_or_else(direct_bad)?;
        value |= u64::from(*byte) << shift;
    }
    Ok(value)
}

fn direct_usize(n: u64) -> Result<usize, String> {
    usize::try_from(n).map_err(|_| direct_bad())
}

impl DirectArchive {
    fn read_at(&mut self, offset: u64, len: u64) -> Result<Vec<u8>, String> {
        use std::io::{Read, Seek, SeekFrom};
        let end = offset.checked_add(len).ok_or_else(direct_bad)?;
        if end > self.len || len > 8 * 1024 * 1024 {
            return Err(direct_bad());
        }
        self.file
            .seek(SeekFrom::Start(offset))
            .map_err(|_| "archive could not be read".to_string())?;
        let mut bytes = vec![0; direct_usize(len)?];
        self.file
            .read_exact(&mut bytes)
            .map_err(|_| "archive could not be read".to_string())?;
        Ok(bytes)
    }
}

#[derive(Default)]
struct DirectListing {
    entries: Vec<ArchiveEntry>,
    total: u64,
}

impl DirectListing {
    fn add(&mut self, name: &str, size: u64, compressed_size: u64) -> Result<(), String> {
        let name = validate_archive_member(name)?;
        if size > 128 * 1024 * 1024 {
            return Err("archive member exceeds size cap".into());
        }
        self.total = self.total.checked_add(size).ok_or_else(direct_bad)?;
        if self.total > 512 * 1024 * 1024 {
            return Err("archive total uncompressed size exceeds cap".into());
        }
        self.entries.push(ArchiveEntry {
            name,
            size,
            compressed_size,
        });
        Ok(())
    }

    fn finish(self, format: &str) -> ArchiveListing {
        ArchiveListing {
            format: format.into(),
            entry_count: self.entries.len(),
            total_uncompressed_bytes: self.total,
            entries: self.entries,
        }
    }
}

fn direct_directory(name: &str) -> Result<(), String> {
    if matches!(name, "." | "./") {
        return Ok(());
    }
    validate_archive_member(name).map(|_| ())
}

fn direct_zip(archive: &mut DirectArchive) -> Result<ArchiveListing, String> {
    let tail_len = archive.len.min(22 + 65535);
    let tail_start = archive.len.checked_sub(tail_len).ok_or_else(direct_bad)?;
    let tail = archive.read_at(tail_start, tail_len)?;
    let mut end = None;
    for i in (0..tail.len()).rev() {
        if direct_slice(&tail, i, 4).ok() == Some(b"PK\x05\x06".as_slice()) {
            let comment = direct_num(&tail, i.saturating_add(20), 2)?;
            let record_end = u64::try_from(i)
                .map_err(|_| direct_bad())?
                .saturating_add(22)
                .saturating_add(comment);
            if record_end == tail_len {
                end = Some(i);
                break;
            }
        }
    }
    let i = end.ok_or_else(|| {
        "preview supports ZIP and uncompressed TAR archives only, or the archive is damaged"
            .to_string()
    })?;
    let eocd = direct_slice(&tail, i, 22)?;
    let eocd_offset = tail_start
        .checked_add(u64::try_from(i).map_err(|_| direct_bad())?)
        .ok_or_else(direct_bad)?;
    let disk = direct_num(eocd, 4, 2)?;
    let cd_disk = direct_num(eocd, 6, 2)?;
    let on_disk = direct_num(eocd, 8, 2)?;
    let count = direct_num(eocd, 10, 2)?;
    let cd_size = direct_num(eocd, 12, 4)?;
    let cd_offset = direct_num(eocd, 16, 4)?;
    if disk != 0 || cd_disk != 0 || on_disk != count {
        return Err("split ZIP archives are not supported".into());
    }
    if count == 0xffff || cd_size == 0xffff_ffff || cd_offset == 0xffff_ffff {
        return Err("ZIP64 archives are not supported by this preview".into());
    }
    if count > 4096 {
        return Err("archive entry count exceeds cap".into());
    }
    if cd_offset.checked_add(cd_size) != Some(eocd_offset) {
        return Err(direct_bad());
    }
    let central = archive.read_at(cd_offset, cd_size)?;
    let mut pos = 0usize;
    let mut listing = DirectListing::default();
    for _ in 0..count {
        let h = direct_slice(&central, pos, 46)?;
        if direct_slice(h, 0, 4)? != b"PK\x01\x02" {
            return Err(direct_bad());
        }
        let flags = direct_num(h, 8, 2)?;
        let compressed = direct_num(h, 20, 4)?;
        let size = direct_num(h, 24, 4)?;
        let name_len = direct_usize(direct_num(h, 28, 2)?)?;
        let extra_len = direct_usize(direct_num(h, 30, 2)?)?;
        let comment_len = direct_usize(direct_num(h, 32, 2)?)?;
        let entry_disk = direct_num(h, 34, 2)?;
        let external = direct_num(h, 38, 4)?;
        let local_offset = direct_num(h, 42, 4)?;
        if compressed == 0xffff_ffff
            || size == 0xffff_ffff
            || local_offset == 0xffff_ffff
            || entry_disk != 0
        {
            return Err("ZIP64 or split ZIP archives are not supported by this preview".into());
        }
        let name_start = pos.checked_add(46).ok_or_else(direct_bad)?;
        let name_bytes = direct_slice(&central, name_start, name_len)?;
        let extra_start = name_start.checked_add(name_len).ok_or_else(direct_bad)?;
        let extra = direct_slice(&central, extra_start, extra_len)?;
        pos = extra_start
            .checked_add(extra_len)
            .and_then(|n| n.checked_add(comment_len))
            .ok_or_else(direct_bad)?;
        if pos > central.len() {
            return Err(direct_bad());
        }
        if flags & 0x800 == 0 && !name_bytes.is_ascii() {
            return Err("archive member name uses an unsupported encoding".into());
        }
        let name = std::str::from_utf8(name_bytes)
            .map_err(|_| "archive member name is not valid UTF-8".to_string())?;

        let mut ep = 0usize;
        while ep < extra.len() {
            let kind = direct_num(extra, ep, 2)?;
            let len = direct_usize(direct_num(extra, ep.saturating_add(2), 2)?)?;
            let data_start = ep.checked_add(4).ok_or_else(direct_bad)?;
            let data = direct_slice(extra, data_start, len)?;
            if kind == 0x7075 {
                let alternate = data.get(5..).ok_or_else(direct_bad)?;
                if alternate != name_bytes {
                    return Err("archive member has conflicting names".into());
                }
            }
            ep = data_start.checked_add(len).ok_or_else(direct_bad)?;
        }

        let local = archive.read_at(local_offset, 30)?;
        if direct_slice(&local, 0, 4)? != b"PK\x03\x04" {
            return Err(direct_bad());
        }
        let local_name_len = direct_num(&local, 26, 2)?;
        let local_extra_len = direct_num(&local, 28, 2)?;
        let local_name_start = local_offset.checked_add(30).ok_or_else(direct_bad)?;
        if archive.read_at(local_name_start, local_name_len)? != name_bytes {
            return Err("archive member has conflicting names".into());
        }
        let data_end = local_name_start
            .checked_add(local_name_len)
            .and_then(|n| n.checked_add(local_extra_len))
            .and_then(|n| n.checked_add(compressed))
            .ok_or_else(direct_bad)?;
        if data_end > cd_offset {
            return Err(direct_bad());
        }
        let mode = (external >> 16) & 0o170000;
        if mode == 0o120000 {
            return Err("symlink member rejected".into());
        }
        if name.ends_with('/') {
            direct_directory(name)?;
            continue;
        }
        if flags & 1 != 0 {
            return Err("encrypted archive members are not supported".into());
        }
        if compressed > 0 && size > compressed.saturating_mul(100) {
            return Err("archive compression ratio exceeds cap".into());
        }
        listing.add(name, size, compressed)?;
    }
    if pos != central.len() {
        return Err(direct_bad());
    }
    Ok(listing.finish("zip"))
}

fn direct_tar_octal(bytes: &[u8]) -> Result<u64, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| direct_bad())?;
    let text = text.trim_matches(|c| c == '\0' || c == ' ');
    if text.is_empty() {
        return Ok(0);
    }
    if !text.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return Err(direct_bad());
    }
    u64::from_str_radix(text, 8).map_err(|_| direct_bad())
}

fn direct_tar_checksum(header: &[u8]) -> bool {
    let Ok(expected) = direct_slice(header, 148, 8).and_then(direct_tar_octal) else {
        return false;
    };
    let mut unsigned = 0i64;
    let mut signed = 0i64;
    for (i, byte) in header.iter().enumerate() {
        let b = if (148..156).contains(&i) { b' ' } else { *byte };
        unsigned += i64::from(b);
        signed += if b < 128 {
            i64::from(b)
        } else {
            i64::from(b) - 256
        };
    }
    let expected = i64::try_from(expected).unwrap_or(-1);
    expected == unsigned || expected == signed
}

fn direct_tar_text(bytes: &[u8]) -> Result<String, String> {
    let value: Vec<u8> = bytes.iter().copied().take_while(|b| *b != 0).collect();
    String::from_utf8(value).map_err(|_| "archive member name is not valid UTF-8".into())
}

#[derive(Clone, Default)]
struct DirectTarMeta {
    path: Option<String>,
    size: Option<u64>,
}

fn direct_pax(data: &[u8], meta: &mut DirectTarMeta) -> Result<(), String> {
    let mut rest = data;
    while !rest.is_empty() {
        let space = rest
            .iter()
            .position(|b| *b == b' ')
            .ok_or_else(direct_bad)?;
        let digits =
            std::str::from_utf8(direct_slice(rest, 0, space)?).map_err(|_| direct_bad())?;
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(direct_bad());
        }
        let len: usize = digits.parse().map_err(|_| direct_bad())?;
        if len <= space.saturating_add(1) {
            return Err(direct_bad());
        }
        let record = direct_slice(rest, 0, len)?;
        if record.last() != Some(&b'\n') {
            return Err(direct_bad());
        }
        let body = record
            .get(space.saturating_add(1)..len.saturating_sub(1))
            .ok_or_else(direct_bad)?;
        let body = std::str::from_utf8(body)
            .map_err(|_| "archive extended metadata is not valid UTF-8".to_string())?;
        let (key, value) = body.split_once('=').ok_or_else(direct_bad)?;
        match key {
            "path" => {
                if value.is_empty() {
                    return Err(direct_bad());
                }
                meta.path = Some(value.to_string());
            }
            "size" => {
                if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(direct_bad());
                }
                meta.size = Some(value.parse().map_err(|_| direct_bad())?);
            }
            k if k.starts_with("GNU.sparse") => {
                return Err("sparse TAR members are not supported by this preview".into());
            }
            _ => {}
        }
        rest = rest.get(len..).ok_or_else(direct_bad)?;
    }
    Ok(())
}

fn direct_tar(archive: &mut DirectArchive) -> Result<ArchiveListing, String> {
    let mut offset = 0u64;
    let mut count = 0usize;
    let mut headers = 0usize;
    let mut global = DirectTarMeta::default();
    let mut local = DirectTarMeta::default();
    let mut pending = false;
    let mut listing = DirectListing::default();

    while offset < archive.len {
        let header = archive.read_at(offset, 512)?;
        offset = offset.checked_add(512).ok_or_else(direct_bad)?;
        if header.iter().all(|b| *b == 0) {
            return if pending {
                Err(direct_bad())
            } else {
                Ok(listing.finish("tar"))
            };
        }
        headers = headers.saturating_add(1);
        if headers > MAX_ARCHIVE_ENTRIES * 3 {
            return Err("archive entry count exceeds cap".into());
        }
        if !direct_tar_checksum(&header) {
            return Err("TAR header checksum is invalid".into());
        }
        let kind = *header.get(156).ok_or_else(direct_bad)?;
        let header_size = direct_tar_octal(direct_slice(&header, 124, 12)?)?;
        let extension = matches!(kind, b'x' | b'X' | b'g' | b'L' | b'K');
        let size = if extension {
            header_size
        } else {
            local.size.or(global.size).unwrap_or(header_size)
        };
        let remainder = size % 512;
        let padding = if remainder == 0 { 0 } else { 512 - remainder };
        let data_end = offset.checked_add(size).ok_or_else(direct_bad)?;
        let next = data_end.checked_add(padding).ok_or_else(direct_bad)?;
        if data_end > archive.len {
            return Err(direct_bad());
        }
        if extension {
            if size > 65536 {
                return Err("TAR extended metadata is too large".into());
            }
            let data = archive.read_at(offset, size)?;
            match kind {
                b'g' => direct_pax(&data, &mut global)?,
                b'x' | b'X' => {
                    direct_pax(&data, &mut local)?;
                    pending = true;
                }
                b'L' => {
                    local.path = Some(direct_tar_text(&data)?);
                    pending = true;
                }
                b'K' => pending = true,
                _ => return Err(direct_bad()),
            }
        } else {
            count = count.saturating_add(1);
            if count > MAX_ARCHIVE_ENTRIES {
                return Err("archive entry count exceeds cap".into());
            }
            let mut name = direct_tar_text(direct_slice(&header, 0, 100)?)?;
            if direct_slice(&header, 257, 6)? == b"ustar\0" {
                let prefix = direct_tar_text(direct_slice(&header, 345, 155)?)?;
                if !prefix.is_empty() {
                    name = format!("{prefix}/{name}");
                }
            }
            if let Some(path) = local.path.take().or_else(|| global.path.clone()) {
                name = path;
            }
            match kind {
                b'5' => direct_directory(&name)?,
                0 | b'0' | b'7' if name.ends_with('/') => direct_directory(&name)?,
                0 | b'0' | b'7' => listing.add(&name, size, size)?,
                _ => return Err("special or symlink archive member rejected".into()),
            }
            local = DirectTarMeta::default();
            pending = false;
        }
        offset = next.min(archive.len);
    }
    if pending {
        Err(direct_bad())
    } else {
        Ok(listing.finish("tar"))
    }
}

fn direct_archive_listing(path: &Path) -> Result<ArchiveListing, String> {
    let _ = validate_safe_absolute_file_path(path)?;
    let _ = require_regular_file(path)?;
    let lower = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !is_supported_archive(path) || lower.ends_with(".7z") || lower.ends_with(".cab") {
        return Err("preview supports ZIP and uncompressed TAR archives only".into());
    }
    let file = open_preview_file(path)?;
    let len = file
        .metadata()
        .map_err(|_| "archive could not be read".to_string())?
        .len();
    if len > 512 * 1024 * 1024 {
        return Err("archive file exceeds size cap".into());
    }
    let mut archive = DirectArchive { file, len };
    if len >= 512 {
        let first = archive.read_at(0, 512)?;
        if first.iter().all(|b| *b == 0) {
            if lower.ends_with(".tar") {
                return direct_tar(&mut archive);
            }
        } else if direct_tar_checksum(&first) {
            return direct_tar(&mut archive);
        }
    }
    direct_zip(&mut archive)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tabs_and_split_view_lifecycle_respects_last_tab_guard() {
        let mut sv = SplitViewState::new(PathBuf::from("/home/user/Documents"));
        assert!(!sv.split_enabled);
        assert!(sv.opposite_pane_dir().is_none());
        assert!(!sv.left.close_tab(0));

        sv.left
            .open_tab(PathBuf::from("/home/user/Downloads"))
            .unwrap();
        assert_eq!(sv.left.tabs.len(), 2);
        assert_eq!(sv.left.active().unwrap().title, "Downloads");

        assert!(sv.toggle_split());
        assert_eq!(sv.active_pane, PaneId::Right);
        assert_eq!(
            sv.opposite_pane_dir(),
            Some(Path::new("/home/user/Downloads"))
        );

        sv.active_pane_mut()
            .active_mut()
            .unwrap()
            .enter_archive(PathBuf::from("/home/user/Downloads/photos.zip"))
            .unwrap();
        assert!(sv.active_pane_mut().active().unwrap().is_browsing_archive());
        sv.active_pane_mut().active_mut().unwrap().exit_archive();
        assert!(!sv.active_pane_mut().active().unwrap().is_browsing_archive());
    }

    #[test]
    fn archive_hook_json_parsing_and_traversal_refusal() {
        assert!(validate_archive_member("../evil.exe").is_err());
        assert!(validate_archive_member("/etc/passwd").is_err());
        assert!(validate_archive_member("C:\\Windows\\win.ini").is_err());
        assert_eq!(
            validate_archive_member("docs/readme.txt").unwrap(),
            "docs/readme.txt"
        );

        let good_json = r#"{
            "schema": "wcos-archive-hook-v1",
            "schema_version": 1,
            "telemetry_enabled": false,
            "format": "zip",
            "entry_count": 1,
            "total_uncompressed_bytes": 128,
            "entries": [{"name": "docs/readme.txt", "size": 128, "compressed_size": 64}]
        }"#;
        let listing = parse_archive_hook_json(good_json).unwrap();
        assert_eq!(listing.format, "zip");
        assert_eq!(listing.entry_count, 1);
        assert_eq!(listing.entries[0].name, "docs/readme.txt");

        let evil_json = good_json.replace("docs/readme.txt", "../escape.txt");
        assert!(parse_archive_hook_json(&evil_json).is_err());
    }

    #[test]
    fn pre_extract_scan_gate_fails_closed() {
        let valid_hash = "a".repeat(64);
        assert!(matches!(
            evaluate_pre_extract_verdict("clean", Path::new("/tmp/wcos-arc/a.txt"), &valid_hash),
            ArchiveExtractGate::Allowed { .. }
        ));
        assert!(matches!(
            evaluate_pre_extract_verdict(
                "malicious",
                Path::new("/tmp/wcos-arc/a.txt"),
                &valid_hash
            ),
            ArchiveExtractGate::Blocked { .. }
        ));
        assert!(matches!(
            evaluate_pre_extract_verdict("error", Path::new("/tmp/wcos-arc/a.txt"), &valid_hash),
            ArchiveExtractGate::Blocked { .. }
        ));
    }

    #[test]
    fn rejects_control_chars_and_oversized_archive_inputs() {
        assert!(validate_archive_member("docs/bad\x07file.txt").is_err());
        assert!(validate_archive_member(&"a".repeat(MAX_ARCHIVE_MEMBER_BYTES + 1)).is_err());
        assert!(archive_inspect_argv(
            Path::new("/usr/libexec/wcos/archive_scan_hook.py"),
            Path::new("/tmp/bad\x1b.zip"),
        )
        .is_err());
        assert!(parse_archive_hook_json("{\"schema\":\"wcos-archive-hook-v1\"}\0").is_err());
        let valid_hash = "b".repeat(64);
        assert!(matches!(
            evaluate_pre_extract_verdict("clean", Path::new("/tmp/../etc/passwd"), &valid_hash),
            ArchiveExtractGate::Blocked { .. }
        ));
        assert!(matches!(
            evaluate_pre_extract_verdict("clean", Path::new("/proc/self/mem"), &valid_hash),
            ArchiveExtractGate::Blocked { .. }
        ));
        assert!(matches!(
            evaluate_pre_extract_verdict("clean", Path::new("/tmp"), &valid_hash),
            ArchiveExtractGate::Blocked { .. }
        ));
    }

    #[test]
    fn non_utf8_usb_folder_tab_renders_safely_and_archive_rejects_non_utf8_and_symlinks() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let odd_dir = PathBuf::from(OsStr::from_bytes(b"/run/media/live/USB-\xff-Drive"));
        let tab = FilesTab::folder(1, odd_dir.clone());
        assert!(tab.title.starts_with("USB-"));
        assert!(!tab.is_browsing_archive());

        let mut tab2 = FilesTab::folder(2, PathBuf::from("/tmp"));
        let odd_zip = PathBuf::from(OsStr::from_bytes(b"/tmp/bad-\xff.zip"));
        assert!(tab2.enter_archive(odd_zip).is_err());
    }
}
