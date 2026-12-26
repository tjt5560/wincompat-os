// SPDX-License-Identifier: MPL-2.0
//! Phase 7 Tier 2 (P7-19): Files batch rename with before/after preview, conflict
//! detection, two-phase cycle-safe filesystem apply, and safe undo.
//!
//! Pure Rust, no GTK, no network, safe Rust only.

use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Hard cap on items renamed in a single batch operation.
pub const MAX_BATCH_RENAME_ITEMS: usize = 1000;
/// Maximum single filename length in bytes (POSIX NAME_MAX).
pub const MAX_FILENAME_BYTES: usize = 255;
/// Maximum byte length accepted for a batch rename directory path.
pub const MAX_BATCH_DIR_BYTES: usize = 4096;
/// Maximum byte length accepted for a date-stamp input.
pub const MAX_DATE_STAMP_BYTES: usize = 32;
/// Hidden temporary prefix used during two-phase rename so cycles never clobber files.
const BATCH_TMP_PREFIX: &str = ".wcos-batch-rename-tmp-";

/// Optional case transformation applied to the filename stem.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CaseTransform {
    #[default]
    Keep,
    Lower,
    Upper,
}

/// Where sequential numbering is placed relative to the filename stem.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NumberPosition {
    Prefix,
    #[default]
    Suffix,
}

/// Sequential numbering specification (`start`, `step`, zero-padding `pad_width`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NumberingSpec {
    pub start: u32,
    pub step: u32,
    pub pad_width: u8,
    pub position: NumberPosition,
}

impl Default for NumberingSpec {
    fn default() -> Self {
        Self {
            start: 1,
            step: 1,
            pad_width: 3,
            position: NumberPosition::Suffix,
        }
    }
}

/// User-configured batch rename rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchRenameRule {
    pub find: String,
    pub replace: String,
    pub case_sensitive: bool,
    pub prefix: String,
    pub suffix: String,
    pub numbering: Option<NumberingSpec>,
    /// Optional local date stamp (`YYYY-MM-DD` or `YYYYMMDD`) inserted before the stem.
    pub date_stamp: Option<String>,
    pub case_transform: CaseTransform,
    /// When true (default), transformations operate on the filename stem and preserve `.ext`.
    pub preserve_extension: bool,
}

impl Default for BatchRenameRule {
    fn default() -> Self {
        Self {
            find: String::new(),
            replace: String::new(),
            case_sensitive: true,
            prefix: String::new(),
            suffix: String::new(),
            numbering: None,
            date_stamp: None,
            case_transform: CaseTransform::Keep,
            preserve_extension: true,
        }
    }
}

/// One row in the before/after batch rename preview list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenamePreviewRow {
    pub index: usize,
    pub old_name: String,
    pub new_name: String,
    pub changed: bool,
    pub conflict: Option<String>,
}

/// Complete before/after preview plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchRenamePlan {
    pub rows: Vec<RenamePreviewRow>,
}

impl BatchRenamePlan {
    pub fn has_conflicts(&self) -> bool {
        self.rows.iter().any(|r| r.conflict.is_some())
    }

    pub fn changed_count(&self) -> usize {
        self.rows.iter().filter(|r| r.changed).count()
    }
}

/// Recorded undo entry for a completed batch rename.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchRenameUndoRecord {
    pub dir: PathBuf,
    /// `(old_name, new_name)` pairs that were actually renamed.
    pub pairs: Vec<(String, String)>,
}

fn split_stem_ext(name: &str) -> (&str, &str) {
    if let Some(dot) = name.rfind('.') {
        if dot > 0 && dot + 1 < name.len() {
            return (&name[..dot], &name[dot..]);
        }
    }
    (name, "")
}

fn replace_all(haystack: &str, needle: &str, replacement: &str, case_sensitive: bool) -> String {
    if needle.is_empty() {
        return haystack.to_string();
    }
    // Cap expanded output slightly above MAX_FILENAME_BYTES so pathological
    // find/replace rules cannot allocate unbounded memory before validation.
    let cap = MAX_FILENAME_BYTES + 16;
    if case_sensitive {
        let mut out = String::with_capacity(haystack.len().min(cap));
        let mut pos = 0usize;
        while let Some(rel) = haystack[pos..].find(needle) {
            let abs = pos + rel;
            out.push_str(&haystack[pos..abs]);
            out.push_str(replacement);
            pos = abs + needle.len();
            if out.len() >= cap {
                return out;
            }
        }
        out.push_str(&haystack[pos..]);
        return out;
    }
    // ASCII case-insensitive replacement without regex dependencies.
    let hay_lower = haystack.to_ascii_lowercase();
    let needle_lower = needle.to_ascii_lowercase();
    let mut out = String::with_capacity(haystack.len().min(cap));
    let mut pos = 0usize;
    while let Some(rel) = hay_lower[pos..].find(&needle_lower) {
        let abs = pos + rel;
        out.push_str(&haystack[pos..abs]);
        out.push_str(replacement);
        pos = abs + needle_lower.len();
        if out.len() >= cap {
            return out;
        }
    }
    out.push_str(&haystack[pos..]);
    out
}

fn validate_filename(name: &str) -> Option<String> {
    if name.is_empty() || name == "." || name == ".." || name.trim().is_empty() {
        return Some("resulting name is empty or reserved".into());
    }
    if name.len() > MAX_FILENAME_BYTES {
        return Some("resulting name exceeds maximum filename length".into());
    }
    if name.starts_with(BATCH_TMP_PREFIX) {
        return Some("resulting name uses reserved temporary rename prefix".into());
    }
    if name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
        || name.chars().any(|c| c.is_control())
    {
        return Some("resulting name contains invalid path separator or control character".into());
    }
    None
}

pub fn is_safe_batch_dir(dir: &Path) -> bool {
    let Some(s) = dir.to_str() else {
        return false;
    };
    if s.is_empty()
        || s.trim().is_empty()
        || s.len() > MAX_BATCH_DIR_BYTES
        || s.starts_with('-')
        || s.contains('\0')
        || s.chars().any(|c| c.is_control())
        || dir.components().any(|c| matches!(c, Component::ParentDir))
        || s.replace('\\', "/").split('/').any(|seg| seg == "..")
    {
        return false;
    }
    let vfs = format!("/{}", s.trim_start_matches('/'));
    if matches!(vfs.as_str(), "/dev" | "/proc" | "/sys")
        || vfs.starts_with("/dev/")
        || vfs.starts_with("/proc/")
        || vfs.starts_with("/sys/")
    {
        return false;
    }
    let mut cur = PathBuf::new();
    for comp in dir.components() {
        cur.push(comp);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return false;
            }
        }
    }
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if !meta.file_type().is_dir() {
            return false;
        }
    }
    true
}

fn validate_date_stamp(raw: &str) -> Option<String> {
    if raw.len() > MAX_DATE_STAMP_BYTES || raw.contains('\0') || raw.chars().any(|c| c.is_control())
    {
        return None;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let valid_dash = trimmed.len() == 10
        && trimmed.as_bytes()[4] == b'-'
        && trimmed.as_bytes()[7] == b'-'
        && trimmed
            .bytes()
            .enumerate()
            .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit());
    let valid_compact = trimmed.len() == 8 && trimmed.bytes().all(|b| b.is_ascii_digit());
    if valid_dash || valid_compact {
        Some(trimmed.to_string())
    } else {
        None
    }
}

/// Compute a before/after batch rename preview, flagging invalid names and duplicate collisions.
pub fn build_rename_preview(names: &[String], rule: &BatchRenameRule) -> BatchRenamePlan {
    let date_token = rule.date_stamp.as_deref().and_then(validate_date_stamp);

    let mut rows = Vec::with_capacity(names.len().min(MAX_BATCH_RENAME_ITEMS));
    for (idx, old_name) in names.iter().take(MAX_BATCH_RENAME_ITEMS).enumerate() {
        let (raw_stem, ext) = if rule.preserve_extension {
            split_stem_ext(old_name)
        } else {
            (old_name.as_str(), "")
        };

        let mut stem = replace_all(raw_stem, &rule.find, &rule.replace, rule.case_sensitive);
        stem = match rule.case_transform {
            CaseTransform::Keep => stem,
            CaseTransform::Lower => stem.to_ascii_lowercase(),
            CaseTransform::Upper => stem.to_ascii_uppercase(),
        };

        let mut built = String::new();
        if let Some(ref dt) = date_token {
            built.push_str(dt);
            built.push('_');
        }
        built.push_str(&rule.prefix);
        if let Some(num) = rule.numbering {
            let n = num.start.saturating_add(
                u32::try_from(idx)
                    .unwrap_or(u32::MAX)
                    .saturating_mul(num.step.max(1)),
            );
            let width = usize::from(num.pad_width.clamp(1, 8));
            let formatted = format!("{n:0width$}");
            match num.position {
                NumberPosition::Prefix => {
                    built.push_str(&formatted);
                    built.push('_');
                    built.push_str(&stem);
                }
                NumberPosition::Suffix => {
                    built.push_str(&stem);
                    built.push('_');
                    built.push_str(&formatted);
                }
            }
        } else {
            built.push_str(&stem);
        }
        built.push_str(&rule.suffix);
        built.push_str(ext);

        let conflict = validate_filename(&built);
        let changed = built != *old_name;
        rows.push(RenamePreviewRow {
            index: idx,
            old_name: old_name.clone(),
            new_name: built,
            changed,
            conflict,
        });
    }

    // Detect duplicate target names (case-insensitive to stay safe across FAT/NTFS/ext4).
    let mut seen: HashSet<String> = HashSet::new();
    let mut dupes: HashSet<String> = HashSet::new();
    for r in &rows {
        let key = r.new_name.to_ascii_lowercase();
        if !seen.insert(key.clone()) {
            dupes.insert(key);
        }
    }
    for r in &mut rows {
        if r.conflict.is_none() && dupes.contains(&r.new_name.to_ascii_lowercase()) {
            r.conflict = Some("duplicate target filename in batch".into());
        }
    }

    BatchRenamePlan { rows }
}

/// Apply a conflict-free `BatchRenamePlan` inside `dir` using a two-phase temp rename
/// (safe against overlapping/cyclic renames and symlinks). Returns an undo record.
pub fn apply_batch_rename(
    dir: &Path,
    plan: &BatchRenamePlan,
) -> Result<BatchRenameUndoRecord, String> {
    if !is_safe_batch_dir(dir) {
        return Err("refusing batch rename in disallowed directory".into());
    }
    if plan.rows.len() > MAX_BATCH_RENAME_ITEMS {
        return Err("batch rename plan exceeds maximum item cap".into());
    }
    if plan.has_conflicts() {
        return Err("cannot apply batch rename plan with conflicts".into());
    }
    let changes: Vec<(String, String)> = plan
        .rows
        .iter()
        .filter(|r| r.changed)
        .map(|r| (r.old_name.clone(), r.new_name.clone()))
        .collect();
    if changes.is_empty() {
        return Ok(BatchRenameUndoRecord {
            dir: dir.to_path_buf(),
            pairs: Vec::new(),
        });
    }

    use std::os::unix::fs::PermissionsExt;
    let dir_meta = fs::symlink_metadata(dir).map_err(|e| {
        format!(
            "batch rename directory unavailable: {}",
            crate::text::scrub_user_path(&e.to_string())
        )
    })?;
    if !dir_meta.file_type().is_dir() {
        return Err("refusing batch rename on non-directory target".into());
    }
    if (dir_meta.permissions().mode() & 0o222) == 0 {
        return Err("refusing batch rename in read-only directory".into());
    }

    let source_set: HashSet<&str> = changes.iter().map(|(o, _)| o.as_str()).collect();
    let mut seen_sources: HashSet<String> = HashSet::with_capacity(changes.len());
    let mut seen_targets: HashSet<String> = HashSet::with_capacity(changes.len());
    for (old_name, new_name) in &changes {
        if let Some(reason) = validate_filename(old_name) {
            return Err(format!("invalid source name ({old_name}): {reason}"));
        }
        if let Some(reason) = validate_filename(new_name) {
            return Err(format!("invalid target name ({new_name}): {reason}"));
        }
        if !seen_sources.insert(old_name.to_ascii_lowercase()) {
            return Err(format!("duplicate source filename in plan: {old_name}"));
        }
        if !seen_targets.insert(new_name.to_ascii_lowercase()) {
            return Err(format!("duplicate target filename in plan: {new_name}"));
        }
        let src = dir.join(old_name);
        let meta =
            fs::symlink_metadata(&src).map_err(|e| format!("source missing ({old_name}): {e}"))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err(format!("refusing to batch-rename symlink: {old_name}"));
        }
        if !ft.is_file() && !ft.is_dir() {
            return Err(format!("refusing to batch-rename special file: {old_name}"));
        }
        if !source_set.contains(new_name.as_str()) {
            let dst = dir.join(new_name);
            if fs::symlink_metadata(&dst).is_ok() {
                return Err(format!("destination already exists: {new_name}"));
            }
        }
    }

    if let Err(e) = two_phase_rename(dir, &changes) {
        if e.contains("Read-only file system") || e.contains("Permission denied") {
            return Err("That folder is read-only. Batch rename needs a writable folder.".into());
        }
        return Err(e);
    }
    Ok(BatchRenameUndoRecord {
        dir: dir.to_path_buf(),
        pairs: changes,
    })
}

/// Safely undo a completed batch rename. Refuses if any renamed file disappeared or if an
/// unexpected file now occupies an original name.
pub fn undo_batch_rename(record: &BatchRenameUndoRecord) -> Result<usize, String> {
    if !is_safe_batch_dir(&record.dir) {
        return Err("undo refused: disallowed directory".into());
    }
    if record.pairs.len() > MAX_BATCH_RENAME_ITEMS {
        return Err("undo refused: record exceeds maximum item cap".into());
    }
    if record.pairs.is_empty() {
        return Ok(0);
    }
    let reverse: Vec<(String, String)> = record
        .pairs
        .iter()
        .map(|(old_name, new_name)| (new_name.clone(), old_name.clone()))
        .collect();
    let current_set: HashSet<&str> = reverse.iter().map(|(cur, _)| cur.as_str()).collect();

    for (cur_name, orig_name) in &reverse {
        if validate_filename(cur_name).is_some() || validate_filename(orig_name).is_some() {
            return Err("undo refused: invalid filename in undo record".into());
        }
        let cur = record.dir.join(cur_name);
        match fs::symlink_metadata(&cur) {
            Ok(meta)
                if !meta.file_type().is_symlink()
                    && (meta.file_type().is_file() || meta.file_type().is_dir()) => {}
            _ => {
                return Err(format!("undo refused: renamed file changed, symlinked, special, or missing ({cur_name})"));
            }
        }
        if !current_set.contains(orig_name.as_str()) {
            let orig = record.dir.join(orig_name);
            if fs::symlink_metadata(&orig).is_ok() {
                return Err(format!(
                    "undo refused: original name now occupied ({orig_name})"
                ));
            }
        }
    }

    {
        use std::os::unix::fs::PermissionsExt;
        let dir_meta = fs::symlink_metadata(&record.dir)
            .map_err(|_| "undo refused: directory unavailable".to_string())?;
        if !dir_meta.file_type().is_dir() || (dir_meta.permissions().mode() & 0o222) == 0 {
            return Err("undo refused: directory is read-only or unavailable".into());
        }
    }
    two_phase_rename(&record.dir, &reverse)?;
    Ok(reverse.len())
}

fn two_phase_rename(dir: &Path, pairs: &[(String, String)]) -> Result<(), String> {
    let pid = std::process::id();
    let mut temps: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(pairs.len());
    for (idx, (src_name, dst_name)) in pairs.iter().enumerate() {
        let tmp_name = format!("{BATCH_TMP_PREFIX}{pid}-{idx}");
        let src = dir.join(src_name);
        let tmp = dir.join(&tmp_name);
        if fs::symlink_metadata(&tmp).is_ok() {
            return Err(format!("stage target already exists ({tmp_name})"));
        }
        let dst = dir.join(dst_name);
        fs::rename(&src, &tmp).map_err(|e| {
            format!(
                "stage rename failed ({src_name}): {}",
                crate::text::scrub_user_path(&e.to_string())
            )
        })?;
        temps.push((tmp, dst));
    }
    for (tmp, dst) in temps {
        fs::rename(&tmp, &dst).map_err(|e| {
            format!(
                "commit rename failed ({}): {}",
                crate::text::scrub_user_path(&dst.display().to_string()),
                crate::text::scrub_user_path(&e.to_string())
            )
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("wcos-batch-rename-{tag}-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn preview_supports_find_replace_numbering_date_and_detects_collisions() {
        let names = vec!["IMG_001.jpg".into(), "IMG_002.jpg".into()];
        let rule = BatchRenameRule {
            find: "IMG_".into(),
            replace: "trip_".into(),
            date_stamp: Some("2026-12-24".into()),
            numbering: Some(NumberingSpec {
                start: 1,
                step: 1,
                pad_width: 2,
                position: NumberPosition::Suffix,
            }),
            ..BatchRenameRule::default()
        };
        let plan = build_rename_preview(&names, &rule);
        assert!(!plan.has_conflicts());
        assert_eq!(plan.changed_count(), 2);
        assert_eq!(plan.rows[0].new_name, "2026-12-24_trip_001_01.jpg");
        assert_eq!(plan.rows[1].new_name, "2026-12-24_trip_002_02.jpg");

        // Replacing distinct stems with the same literal triggers a collision conflict.
        let collide = BatchRenameRule {
            find: "001".into(),
            replace: "002".into(),
            ..BatchRenameRule::default()
        };
        let bad = build_rename_preview(&names, &collide);
        assert!(bad.has_conflicts());
    }

    #[test]
    fn two_phase_apply_handles_overlapping_names_and_safe_undo_restores() {
        let dir = make_temp_dir("cycle");
        fs::write(dir.join("photo_1.jpg"), b"one").unwrap();
        fs::write(dir.join("photo_2.jpg"), b"two").unwrap();

        // Shift photo_1 -> photo_2 and photo_2 -> photo_3 (overlapping target!).
        let names = vec!["photo_1.jpg".into(), "photo_2.jpg".into()];
        let rule = BatchRenameRule {
            find: "photo_1".into(),
            replace: "photo".into(),
            ..BatchRenameRule::default()
        };
        let mut plan = build_rename_preview(&names, &rule);
        // Explicitly test overlapping shift: photo_1.jpg -> photo_2.jpg, photo_2.jpg -> photo_3.jpg.
        plan.rows[0].new_name = "photo_2.jpg".into();
        plan.rows[0].changed = true;
        plan.rows[0].conflict = None;
        plan.rows[1].new_name = "photo_3.jpg".into();
        plan.rows[1].changed = true;
        plan.rows[1].conflict = None;

        let undo = apply_batch_rename(&dir, &plan).unwrap();
        assert_eq!(fs::read(dir.join("photo_2.jpg")).unwrap(), b"one");
        assert_eq!(fs::read(dir.join("photo_3.jpg")).unwrap(), b"two");
        assert!(!dir.join("photo_1.jpg").exists());

        assert_eq!(undo_batch_rename(&undo).unwrap(), 2);
        assert_eq!(fs::read(dir.join("photo_1.jpg")).unwrap(), b"one");
        assert_eq!(fs::read(dir.join("photo_2.jpg")).unwrap(), b"two");
        assert!(!dir.join("photo_3.jpg").exists());

        // Safe undo refuses if a renamed file is missing.
        assert!(undo_batch_rename(&undo).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_control_chars_traversal_and_system_dirs() {
        assert!(!is_safe_batch_dir(Path::new("")));
        assert!(!is_safe_batch_dir(Path::new("/tmp/../etc")));
        assert!(!is_safe_batch_dir(Path::new("/proc/self")));
        assert!(!is_safe_batch_dir(Path::new("/tmp/bad\x07dir")));
        let plan = build_rename_preview(
            &["ok.txt".into()],
            &BatchRenameRule {
                prefix: "bad\x1b_".into(),
                ..BatchRenameRule::default()
            },
        );
        assert!(plan.has_conflicts());
        assert!(apply_batch_rename(Path::new("/proc"), &BatchRenamePlan { rows: vec![] }).is_err());
        assert!(!is_safe_batch_dir(Path::new("   ")));
        assert!(!is_safe_batch_dir(Path::new("-leading-dash")));
        assert!(validate_filename("   ").is_some());
        assert!(validate_filename(".wcos-batch-rename-tmp-0").is_some());
        assert!(validate_date_stamp("2026-12-25\0").is_none());
    }

    #[test]
    fn batch_rename_readonly_usb_dir_fails_closed_without_partial_changes() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("wcos-br-ro-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("photo_1.jpg"), b"a").unwrap();
        fs::write(dir.join("photo_2.jpg"), b"b").unwrap();

        let names = vec!["photo_1.jpg".to_string(), "photo_2.jpg".to_string()];
        let rule = BatchRenameRule {
            find: "photo_".into(),
            replace: "trip_".into(),
            ..BatchRenameRule::default()
        };
        let plan = build_rename_preview(&names, &rule);
        assert!(!plan.has_conflicts());

        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();
        let err = apply_batch_rename(&dir, &plan).unwrap_err();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

        assert!(err.contains("read-only"));
        assert!(dir.join("photo_1.jpg").exists());
        assert!(dir.join("photo_2.jpg").exists());
        assert!(!dir.join("trip_1.jpg").exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
