// SPDX-License-Identifier: MPL-2.0
//! Phase 7 Tier 3 (`P7-38`): Setup export & restore Settings UI wiring.
//!
//! Consumes Compat's locked `wcos-compat-setup-manifest-v1` schema
//! (`compat/apps/compat_cli.py manifest export|validate|restore`).
//! Strictly offline, zero telemetry, zero binary payloads (`contains_binaries: false`),
//! and refuses symlinks or `/dev`/`/proc`/`/sys` paths.

use std::path::Path;

use crate::json::{self, Value};
use crate::text;
use crate::theme::Theme;

fn obj_get<'a>(val: &'a Value, key: &str) -> Option<&'a Value> {
    if let Value::Obj(entries) = val {
        entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    } else {
        None
    }
}

fn val_str(val: &Value) -> Option<&str> {
    if let Value::Str(s) = val {
        Some(s.as_str())
    } else {
        None
    }
}

fn val_bool(val: &Value) -> Option<bool> {
    if let Value::Bool(b) = val {
        Some(*b)
    } else {
        None
    }
}

fn val_arr(val: &Value) -> Option<&[Value]> {
    if let Value::Arr(a) = val {
        Some(a.as_slice())
    } else {
        None
    }
}

#[allow(dead_code)]
fn val_i64(val: &Value) -> Option<i64> {
    if let Value::Int(n) = val {
        *n
    } else {
        None
    }
}

pub const SETUP_MANIFEST_SCHEMA: &str = "wcos-compat-setup-manifest-v1";
pub const MAX_SETUP_MANIFEST_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_SETUP_MANIFEST_APPS: usize = 512;
pub const MAX_SETUP_PATH_BYTES: usize = 4096;
const FORBIDDEN_BINARY_KEYS: &[&str] = &[
    "binary",
    "exe_bytes",
    "payload_b64",
    "prefix_archive",
    "raw_pe",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestAppSummary {
    pub app_id: String,
    pub display_name: String,
    pub arch: String,
    pub source_filename: String,
    pub source_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupManifestSummary {
    pub integrity_sha256: String,
    pub app_count: usize,
    pub standalone_profile_count: usize,
    pub apps: Vec<ManifestAppSummary>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupMigrationStep {
    Idle,
    ExportPreview,
    RestoreDryRun,
    RestoreConfirm,
    Completed,
}

fn scrub_user_path(raw: &str) -> String {
    let out = crate::text::scrub_user_path(raw);
    crate::text::scrub_root_path(&out, "/<user-dir>")
}

fn has_symlink_ancestor(path: &Path) -> bool {
    for anc in path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc == Path::new("/") {
            break;
        }
        if let Ok(meta) = std::fs::symlink_metadata(anc) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return true;
            }
        }
    }
    false
}

fn validate_safe_user_path(path: &Path) -> Result<String, String> {
    let s = path.to_string_lossy();
    if !path.is_absolute()
        || s.trim().is_empty()
        || path.as_os_str().len() > MAX_SETUP_PATH_BYTES
        || s.contains('\0')
        || s.chars().any(|c| c.is_control())
    {
        return Err("path must be absolute without NUL bytes".to_string());
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
        || s.replace('\\', "/").split('/').any(|seg| seg == "..")
    {
        return Err(format!(
            "refusing parent-dir traversal path: {}",
            scrub_user_path(&s)
        ));
    }
    let vfs = format!("/{}", s.trim_start_matches('/'));
    for sys_prefix in ["/dev/", "/proc/", "/sys/"] {
        if vfs.starts_with(sys_prefix) || vfs == sys_prefix[..sys_prefix.len() - 1] {
            return Err(format!("refusing system path: {}", scrub_user_path(&s)));
        }
    }
    if has_symlink_ancestor(path) {
        return Err(format!(
            "refusing symlinked ancestor path: {}",
            scrub_user_path(&s)
        ));
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        use std::os::unix::fs::PermissionsExt;
        if meta.file_type().is_symlink() {
            return Err(format!("refusing symlink path: {}", scrub_user_path(&s)));
        }
        if !meta.is_file() {
            return Err(format!(
                "refusing non-regular path: {}",
                scrub_user_path(&s)
            ));
        }
        if (meta.permissions().mode() & 0o444) == 0 {
            return Err(format!(
                "refusing unreadable file path: {}",
                scrub_user_path(&s)
            ));
        }
    }
    Ok(s.into_owned())
}

fn is_hex_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_source_filename(name: &str) -> Result<String, String> {
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.contains('\0')
        || name.chars().any(|c| c.is_control())
    {
        return Err(format!("invalid source_filename: {name}"));
    }
    Ok(text::clean(name, 96))
}

fn validate_safe_cli_path(cli_path: &str) -> Result<String, String> {
    if !cli_path.starts_with('/')
        || cli_path.contains('\0')
        || cli_path.chars().any(|c| c.is_control())
    {
        return Err("compat_cli.py path must be absolute without control characters".to_string());
    }
    validate_safe_user_path(Path::new(cli_path))
}

/// Preflight an export destination for read-only USB / unwritable folders without partial writes.
pub fn check_export_output_writable(output_path: &Path) -> Result<(), &'static str> {
    if validate_safe_user_path(output_path).is_err() {
        return Err("Choose a valid local folder to export your setup manifest.");
    }
    let Some(parent) = output_path.parent() else {
        return Err("Choose a valid local folder to export your setup manifest.");
    };
    let mut anc = parent;
    while std::fs::symlink_metadata(anc).is_err() {
        let Some(p) = anc.parent() else {
            return Err("That folder is not accessible. Choose a writable folder to export your setup manifest.");
        };
        anc = p;
    }
    let Ok(meta) = std::fs::symlink_metadata(anc) else {
        return Err("That folder is not accessible. Choose a writable folder to export your setup manifest.");
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("Choose a real local folder to export your setup manifest.");
    }
    {
        use std::os::unix::fs::PermissionsExt;
        if (meta.permissions().mode() & 0o222) == 0 {
            return Err(
                "That folder is not writable. Choose a writable folder to export your setup manifest.",
            );
        }
    }
    use std::os::unix::fs::OpenOptionsExt;
    #[cfg(target_arch = "aarch64")]
    const O_NOFOLLOW_LOCAL: i32 = 0o100000;
    #[cfg(not(target_arch = "aarch64"))]
    const O_NOFOLLOW_LOCAL: i32 = 0o400000;
    let probe = anc.join(format!(".wcos-setup-probe.{}", std::process::id()));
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
            Err("That drive is read-only. Choose a writable folder to export your setup manifest.")
        }
        Err(_) => Err(
            "That folder is not writable. Choose a writable folder to export your setup manifest.",
        ),
    }
}

/// Shell-free argv to export a `wcos-compat-setup-manifest-v1` file.
pub fn manifest_export_argv(cli_path: &str, output_path: &Path) -> Result<Vec<String>, String> {
    let cli = validate_safe_cli_path(cli_path)?;
    let out = validate_safe_user_path(output_path)?;
    Ok(vec![
        "python3".to_string(),
        cli,
        "manifest".to_string(),
        "export".to_string(),
        "--output".to_string(),
        out,
    ])
}

/// Shell-free argv to validate a manifest file.
pub fn manifest_validate_argv(cli_path: &str, manifest_path: &Path) -> Result<Vec<String>, String> {
    let cli = validate_safe_cli_path(cli_path)?;
    let src = validate_safe_user_path(manifest_path)?;
    Ok(vec![
        "python3".to_string(),
        cli,
        "manifest".to_string(),
        "validate".to_string(),
        src,
    ])
}

/// Shell-free argv to restore a manifest (defaults to `--dry-run` when requested).
pub fn manifest_restore_argv(
    cli_path: &str,
    manifest_path: &Path,
    dry_run: bool,
    overwrite: bool,
) -> Result<Vec<String>, String> {
    let cli = validate_safe_cli_path(cli_path)?;
    let src = validate_safe_user_path(manifest_path)?;
    let mut argv = vec![
        "python3".to_string(),
        cli,
        "manifest".to_string(),
        "restore".to_string(),
        src,
    ];
    if dry_run {
        argv.push("--dry-run".to_string());
    }
    if overwrite {
        argv.push("--overwrite".to_string());
    }
    Ok(argv)
}

/// Strictly parse Compat's `wcos-compat-setup-manifest-v1` JSON (fail-closed).
pub fn parse_setup_manifest_json(raw: &str) -> Result<SetupManifestSummary, String> {
    if raw.trim().is_empty() || raw.len() > MAX_SETUP_MANIFEST_BYTES || raw.contains('\0') {
        return Err("setup manifest exceeds maximum size".to_string());
    }
    let val = json::parse(raw).map_err(|_| "invalid setup manifest JSON".to_string())?;
    if obj_get(&val, "schema").and_then(val_str) != Some(SETUP_MANIFEST_SCHEMA) {
        return Err("unexpected setup manifest schema".to_string());
    }
    if obj_get(&val, "offline_only").and_then(val_bool) != Some(true) {
        return Err("offline_only must be true".to_string());
    }
    if obj_get(&val, "telemetry_enabled").and_then(val_bool) != Some(false) {
        return Err("telemetry_enabled must be false".to_string());
    }
    if obj_get(&val, "contains_binaries").and_then(val_bool) != Some(false) {
        return Err("contains_binaries must be false".to_string());
    }
    for key in FORBIDDEN_BINARY_KEYS {
        if obj_get(&val, key).is_some() {
            return Err(format!("forbidden binary payload key: {key}"));
        }
    }
    let integrity = obj_get(&val, "integrity_sha256")
        .and_then(val_str)
        .ok_or_else(|| "missing integrity_sha256".to_string())?;
    if !is_hex_sha256(integrity) {
        return Err("integrity_sha256 must be 64 lowercase hex chars".to_string());
    }

    let raw_apps = obj_get(&val, "apps")
        .and_then(val_arr)
        .ok_or_else(|| "missing apps array".to_string())?;
    if raw_apps.len() > MAX_SETUP_MANIFEST_APPS {
        return Err(format!(
            "too many apps in setup manifest (max {MAX_SETUP_MANIFEST_APPS})"
        ));
    }
    let mut apps = Vec::with_capacity(raw_apps.len());
    for app in raw_apps {
        for key in FORBIDDEN_BINARY_KEYS {
            if obj_get(app, key).is_some() {
                return Err(format!("forbidden binary payload key in app: {key}"));
            }
        }
        let source_filename = validate_source_filename(
            obj_get(app, "source_filename")
                .and_then(val_str)
                .ok_or_else(|| "app missing source_filename".to_string())?,
        )?;
        let sha = obj_get(app, "source_sha256")
            .and_then(val_str)
            .ok_or_else(|| "app missing source_sha256".to_string())?;
        if !is_hex_sha256(sha) {
            return Err("app source_sha256 must be 64 lowercase hex chars".to_string());
        }
        apps.push(ManifestAppSummary {
            app_id: text::clean(obj_get(app, "app_id").and_then(val_str).unwrap_or(""), 64),
            display_name: text::clean(
                obj_get(app, "display_name")
                    .and_then(val_str)
                    .unwrap_or("App"),
                96,
            ),
            arch: text::clean(
                obj_get(app, "arch").and_then(val_str).unwrap_or("x86_64"),
                16,
            ),
            source_filename,
            source_sha256: sha.to_string(),
        });
    }

    let standalone_profile_count = obj_get(&val, "standalone_profiles")
        .and_then(val_arr)
        .map(|a| a.len())
        .unwrap_or(0);

    Ok(SetupManifestSummary {
        integrity_sha256: integrity.to_string(),
        app_count: apps.len(),
        standalone_profile_count,
        apps,
    })
}

/// Keyboard-only navigation keys for the Setup Export & Restore wizard (`P7-38`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupMigrationKey {
    Next,
    Back,
    Up,
    Down,
    Escape,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupMigrationUiState {
    pub step: SetupMigrationStep,
    pub selected_app_index: usize,
    pub manifest: Option<SetupManifestSummary>,
    pub last_error: Option<String>,
}

impl Default for SetupMigrationUiState {
    fn default() -> Self {
        Self {
            step: SetupMigrationStep::Idle,
            selected_app_index: 0,
            manifest: None,
            last_error: None,
        }
    }
}

impl SetupMigrationUiState {
    pub fn load_manifest(&mut self, parsed: Result<SetupManifestSummary, String>) {
        match parsed {
            Ok(summary) => {
                self.manifest = Some(summary);
                self.selected_app_index = 0;
                self.last_error = None;
                self.step = SetupMigrationStep::RestoreDryRun;
            }
            Err(err) => {
                self.manifest = None;
                self.selected_app_index = 0;
                self.last_error = Some(text::clean(&err, 120));
                self.step = SetupMigrationStep::Idle;
            }
        }
    }

    pub fn handle_key(&mut self, key: SetupMigrationKey) {
        let count = self.manifest.as_ref().map(|m| m.apps.len()).unwrap_or(0);
        match key {
            SetupMigrationKey::Escape => {
                self.step = SetupMigrationStep::Idle;
                self.selected_app_index = 0;
            }
            SetupMigrationKey::Up => {
                if count > 0 && self.selected_app_index > 0 {
                    self.selected_app_index -= 1;
                }
            }
            SetupMigrationKey::Down => {
                if self.selected_app_index.saturating_add(1) < count {
                    self.selected_app_index = self.selected_app_index.saturating_add(1);
                }
            }
            SetupMigrationKey::Back => {
                self.step = match self.step {
                    SetupMigrationStep::Idle | SetupMigrationStep::Completed => {
                        SetupMigrationStep::Idle
                    }
                    SetupMigrationStep::ExportPreview | SetupMigrationStep::RestoreDryRun => {
                        SetupMigrationStep::Idle
                    }
                    SetupMigrationStep::RestoreConfirm => SetupMigrationStep::RestoreDryRun,
                };
            }
            SetupMigrationKey::Next => {
                if self.last_error.is_some() {
                    return;
                }
                self.step = match self.step {
                    SetupMigrationStep::Idle => SetupMigrationStep::ExportPreview,
                    SetupMigrationStep::ExportPreview => SetupMigrationStep::Completed,
                    SetupMigrationStep::RestoreDryRun => {
                        if self.manifest.is_some() {
                            SetupMigrationStep::RestoreConfirm
                        } else {
                            SetupMigrationStep::Idle
                        }
                    }
                    SetupMigrationStep::RestoreConfirm => SetupMigrationStep::Completed,
                    SetupMigrationStep::Completed => SetupMigrationStep::Idle,
                };
            }
        }
    }

    pub fn status_message(&self) -> String {
        if let Some(ref err) = self.last_error {
            return format!("Setup manifest rejected: {err}");
        }
        match (&self.step, &self.manifest) {
            (SetupMigrationStep::Idle, _) => {
                "Choose Export Setup or Load Manifest to begin (offline, no binaries).".to_string()
            }
            (SetupMigrationStep::RestoreDryRun, Some(m)) if m.apps.is_empty() => {
                "Manifest contains 0 apps — only standalone profiles will be checked.".to_string()
            }
            (SetupMigrationStep::RestoreDryRun, Some(m)) => {
                format!(
                    "Dry-run ready for {} app(s). Press Enter to confirm restore.",
                    m.app_count
                )
            }
            (SetupMigrationStep::RestoreConfirm, Some(m)) => {
                format!(
                    "Ready to restore {} app(s) without overwriting existing files.",
                    m.app_count
                )
            }
            (SetupMigrationStep::ExportPreview, _) => {
                "Ready to export offline setup manifest (metadata and hashes only).".to_string()
            }
            (SetupMigrationStep::Completed, _) => "Setup migration step finished.".to_string(),
            _ => "No setup manifest loaded.".to_string(),
        }
    }
}

/// HiDPI and theme-fallback metrics for the Setup Migration Settings panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetupMigrationLayout {
    pub theme: Theme,
    pub scale_percent: u16,
    pub row_height_px: u32,
    pub focus_outline_px: u32,
}

impl SetupMigrationLayout {
    pub fn for_scale(scale_percent: u16, theme: Option<Theme>) -> Self {
        let clamped = if scale_percent == 0 {
            100
        } else {
            scale_percent.clamp(100, 300)
        };
        Self {
            theme: theme.unwrap_or_default(),
            scale_percent: clamped,
            row_height_px: (44u32 * u32::from(clamped) + 50) / 100,
            focus_outline_px: ((2u32 * u32::from(clamped) + 50) / 100).max(2),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = r#"{
        "schema": "wcos-compat-setup-manifest-v1",
        "offline_only": true,
        "telemetry_enabled": false,
        "contains_binaries": false,
        "integrity_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "apps": [
            {
                "app_id": "7zip-7za-x64-26.06",
                "display_name": "7-Zip",
                "arch": "x86_64",
                "source_filename": "7za.exe",
                "source_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            }
        ],
        "standalone_profiles": []
    }"#;

    #[test]
    fn parses_valid_manifest_and_builds_argvs() {
        let m = parse_setup_manifest_json(VALID).expect("valid manifest");
        assert_eq!(m.app_count, 1);
        assert_eq!(m.apps[0].source_filename, "7za.exe");

        let argv = manifest_restore_argv(
            "/usr/libexec/wcos/compat_cli.py",
            Path::new("/tmp/wcos-setup.json"),
            true,
            false,
        )
        .expect("argv");
        assert!(argv.contains(&"--dry-run".to_string()));
        assert!(!argv.contains(&"--overwrite".to_string()));
    }

    #[test]
    fn rejects_binaries_traversal_and_system_paths() {
        let with_bin = VALID.replace(
            "\"contains_binaries\": false",
            "\"contains_binaries\": true",
        );
        assert!(parse_setup_manifest_json(&with_bin).is_err());

        let with_trav = VALID.replace("7za.exe", "../7za.exe");
        assert!(parse_setup_manifest_json(&with_trav).is_err());

        assert!(
            manifest_export_argv("/usr/libexec/wcos/compat_cli.py", Path::new("/dev/null"))
                .is_err()
        );
    }

    #[test]
    fn keyboard_wizard_error_blocking_empty_manifest_and_hidpi_fallback_work() {
        let mut ui = SetupMigrationUiState::default();
        assert!(ui.status_message().contains("offline"));

        ui.load_manifest(Err("contains_binaries must be false".to_string()));
        assert_eq!(ui.step, SetupMigrationStep::Idle);
        assert!(ui.status_message().contains("contains_binaries"));
        ui.handle_key(SetupMigrationKey::Next);
        assert_eq!(ui.step, SetupMigrationStep::Idle);

        let parsed = parse_setup_manifest_json(VALID);
        ui.load_manifest(parsed);
        assert_eq!(ui.step, SetupMigrationStep::RestoreDryRun);
        ui.handle_key(SetupMigrationKey::Next);
        assert_eq!(ui.step, SetupMigrationStep::RestoreConfirm);
        ui.handle_key(SetupMigrationKey::Back);
        assert_eq!(ui.step, SetupMigrationStep::RestoreDryRun);
        ui.handle_key(SetupMigrationKey::Escape);
        assert_eq!(ui.step, SetupMigrationStep::Idle);

        let layout = SetupMigrationLayout::for_scale(150, None);
        assert_eq!(layout.theme, Theme::Aurora);
        assert_eq!(layout.row_height_px, 66);
    }

    #[test]
    fn refuses_traversal_symlink_ancestor_and_oversized_json() {
        assert!(
            manifest_export_argv("/usr/bin/compat_cli.py", Path::new("/tmp/../out.json")).is_err()
        );
        assert!(
            manifest_export_argv("/usr/bin/compat_cli.py", Path::new("/proc/self/mem")).is_err()
        );
        let big = " ".repeat(MAX_SETUP_MANIFEST_BYTES + 1);
        assert!(parse_setup_manifest_json(&big).is_err());
    }

    #[test]
    fn rejects_control_char_paths_and_nul_manifest() {
        assert!(manifest_export_argv("/usr/bin/compat\x07.py", Path::new("/tmp/m.json")).is_err());
        assert!(
            manifest_export_argv("/usr/bin/../bin/compat.py", Path::new("/tmp/m.json")).is_err()
        );
        assert!(manifest_validate_argv("/usr/bin/compat.py", Path::new("/tmp/m\n.json")).is_err());
        assert!(
            parse_setup_manifest_json("{\"schema\":\"wcos-compat-setup-manifest-v1\"}\0").is_err()
        );
        assert!(parse_setup_manifest_json("   ").is_err());
        let huge = format!("/tmp/{}", "a".repeat(MAX_SETUP_PATH_BYTES + 1));
        assert!(manifest_export_argv("/usr/bin/compat.py", Path::new(&huge)).is_err());
    }

    #[test]
    fn setup_migration_readonly_export_and_empty_manifest_fail_closed() {
        assert!(parse_setup_manifest_json("").is_err());
        assert!(parse_setup_manifest_json(r#"{"schema":"#).is_err());

        let tmp = std::env::temp_dir().join(format!("wcos-mig-ro-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        assert!(check_export_output_writable(&tmp.join("setup.json")).is_ok());

        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o555)).unwrap();
        let err = check_export_output_writable(&tmp.join("setup.json")).unwrap_err();
        assert!(err.contains("writable folder"));
        assert!(!err.contains("wcos-mig-ro"));
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o700)).unwrap();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn baremetal_refuses_0o555_export_0o000_file_backslash_traversal_and_scrubs_pii() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("wcos-setup-bm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("manifest.json");
        std::fs::write(&f, "{}").unwrap();

        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o000)).unwrap();
        let err = validate_safe_user_path(&f).unwrap_err();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(err.contains("unreadable"));

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let exp_err = check_export_output_writable(&dir.join("nested/out.json")).unwrap_err();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(exp_err.contains("not writable"));
        let entries: Vec<_> = std::fs::read_dir(&dir).unwrap().flatten().collect();
        assert_eq!(entries.len(), 1, "no probe residue on 0o555 export dir");

        let trav_err = validate_safe_user_path(Path::new("/home/alice/a\\..\\b.json")).unwrap_err();
        assert!(!trav_err.contains("alice"));
        assert!(trav_err.contains("/<user-dir>"));
        assert_eq!(
            scrub_user_path("C:\\Users\\bob\\Desktop\\m.json"),
            "/<user-dir>\\Desktop\\m.json"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scrub_user_path_handles_multibyte_utf8_after_windows_drive_without_panic() {
        let non_user = scrub_user_path("C:\\aaaa\u{00e9}\\manifest.json");
        assert_eq!(non_user, "C:\\aaaa\u{00e9}\\manifest.json");
        let user = scrub_user_path("C:\\Users\\alice\\Desktop\\m.json");
        assert!(!user.contains("alice"));
        assert!(user.contains("/<user-dir>"));
    }

    #[test]
    fn scrub_user_path_redacts_root_and_preserves_rootfs() {
        assert_eq!(scrub_user_path("/ROOT/export/m.json"), "/<user-dir>");
        assert_eq!(scrub_user_path("at /root."), "at /<user-dir>.");
        assert_eq!(
            scrub_user_path("/rootfs/etc/os-release /root-cert.pem"),
            "/rootfs/etc/os-release /root-cert.pem"
        );
    }

    #[test]
    fn scrub_user_path_redacts_unicode_and_entity_separators_and_preserves_rootfs() {
        let out = scrub_user_path(
            "/home%u005calice/x /home&#92;alice/x /home&bsol;alice/x /root%u005csecret.txt /root&#92;secret.txt /rootfs /root-cert.pem /rootfs%u005cetc",
        );
        assert!(!out.to_lowercase().contains("alice"), "leaked alice: {out}");
        assert!(
            !out.to_lowercase().contains("secret.txt"),
            "leaked secret.txt: {out}"
        );
        assert!(out.contains("/rootfs"));
        assert!(out.contains("/root-cert.pem"));
        assert!(out.contains("/rootfs%u005cetc"));
    }

    #[test]
    fn scrub_user_path_redacts_literal_backslash_paths_and_preserves_rootfs() {
        assert_eq!(scrub_user_path(r"/home\alice/x"), "/<user-dir>/x");
        assert_eq!(
            scrub_user_path(r"/home\alice\Documents\notes.txt"),
            r"/<user-dir>\Documents\notes.txt"
        );
        assert_eq!(scrub_user_path(r"\home\alice\x"), r"/<user-dir>\x");
        assert_eq!(scrub_user_path(r"/Users\alice\x"), r"/<user-dir>\x");
        assert_eq!(scrub_user_path(r"\Users\alice\x"), r"/<user-dir>\x");
        let root_bsl = scrub_user_path(r"/root\secret.txt");
        assert_eq!(root_bsl, "/<user-dir>");
        assert!(!root_bsl.to_lowercase().contains("secret.txt"));
        let root_file = scrub_user_path(r"file:///root\secret.txt");
        assert_eq!(root_file, "file:///<user-dir>");
        assert!(!root_file.to_lowercase().contains("secret.txt"));
        assert_eq!(
            scrub_user_path(r"/rootfs /root-cert.pem /rootfs\etc"),
            r"/rootfs /root-cert.pem /rootfs\etc"
        );
    }
}
