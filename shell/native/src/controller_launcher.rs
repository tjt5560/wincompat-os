// SPDX-License-Identifier: MPL-2.0
//! Phase 7 Tier 3 (`P7-36`): Controller-friendly full-screen launcher UI wiring.
//!
//! Consumes Compat's locked `wcos-controller-launch-v1` catalog JSON
//! (`compat/apps/compat_cli.py controller catalog`) and enforces the security
//! boundary: every launchable app tile must route through `/usr/bin/wcos-open`
//! with `scanner_enforced: true`, `offline_only: true`, and `telemetry_enabled: false`.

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

pub const CONTROLLER_LAUNCH_SCHEMA: &str = "wcos-controller-launch-v1";
pub const REQUIRED_LAUNCH_VIA: &str = "/usr/bin/wcos-open";
pub const MAX_CATALOG_JSON_BYTES: usize = 512 * 1024;
pub const MAX_CATALOG_ITEMS: usize = 256;
pub const MAX_DETECTED_CONTROLLERS: usize = 32;
pub const MAX_LAUNCH_ARGV: usize = 32;
pub const MAX_LAUNCH_ARG_BYTES: usize = 1024;
pub const MAX_CLI_PATH_BYTES: usize = 4096;
pub const MAX_LAUNCHER_COLUMNS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControllerAppTile {
    pub app_id: String,
    pub display_name: String,
    pub sort_category: String,
    pub show_in_big_screen: bool,
    pub fullscreen_mode: String,
    pub controller_profile: String,
    pub effective_hud: String,
    pub d3d_backend: String,
    pub launch_via: String,
    pub scanner_enforced: bool,
    pub launch_argv: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControllerCatalog {
    pub gpu_tier: String,
    pub detected_controllers: Vec<String>,
    pub items: Vec<ControllerAppTile>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControllerNavInput {
    Up,
    Down,
    Left,
    Right,
    Confirm,
    Back,
    Home,
    End,
    ExitFullscreen,
}

#[derive(Debug, Clone)]
pub struct FullScreenLauncherState {
    pub active: bool,
    pub columns: usize,
    pub selected_index: usize,
    pub catalog: ControllerCatalog,
}

impl FullScreenLauncherState {
    pub fn new(catalog: ControllerCatalog, columns: usize) -> Self {
        Self {
            active: false,
            columns: columns.clamp(1, MAX_LAUNCHER_COLUMNS),
            selected_index: 0,
            catalog,
        }
    }

    pub fn enter_fullscreen(&mut self) {
        self.active = true;
        if self.selected_index >= self.catalog.items.len() {
            self.selected_index = 0;
        }
    }

    pub fn exit_fullscreen(&mut self) {
        self.active = false;
    }

    pub fn handle_input(&mut self, input: ControllerNavInput) -> Option<Vec<String>> {
        if !self.active {
            return None;
        }
        let n = self.catalog.items.len();
        match input {
            ControllerNavInput::ExitFullscreen | ControllerNavInput::Back => {
                self.active = false;
                None
            }
            ControllerNavInput::Left => {
                if n > 0 {
                    if self.selected_index >= n {
                        self.selected_index = n - 1;
                    } else if self.selected_index > 0 {
                        self.selected_index -= 1;
                    }
                }
                None
            }
            ControllerNavInput::Right => {
                if self.selected_index.saturating_add(1) < n {
                    self.selected_index = self.selected_index.saturating_add(1);
                }
                None
            }
            ControllerNavInput::Up => {
                if n > 0 {
                    let cur = self.selected_index.min(n - 1);
                    self.selected_index = cur.saturating_sub(self.columns);
                }
                None
            }
            ControllerNavInput::Down => {
                if n > 0 {
                    self.selected_index =
                        self.selected_index.saturating_add(self.columns).min(n - 1);
                }
                None
            }
            ControllerNavInput::Home => {
                self.selected_index = 0;
                None
            }
            ControllerNavInput::End => {
                if n > 0 {
                    self.selected_index = n - 1;
                }
                None
            }
            ControllerNavInput::Confirm => self
                .catalog
                .items
                .get(self.selected_index)
                .map(|tile| tile.launch_argv.clone()),
        }
    }
}

/// Shell-free argv to fetch the `wcos-controller-launch-v1` catalog from `compat_cli.py`.
pub fn controller_catalog_argv(cli_path: &str, only_visible: bool) -> Result<Vec<String>, String> {
    let p = std::path::Path::new(cli_path);
    if !p.is_absolute()
        || cli_path.trim().is_empty()
        || cli_path.len() > MAX_CLI_PATH_BYTES
        || cli_path.contains('\0')
        || cli_path.chars().any(|c| c.is_control())
        || cli_path.starts_with('-')
    {
        return Err("compat_cli.py path must be absolute".to_string());
    }
    use std::os::unix::fs::PermissionsExt;
    if p.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
        || cli_path
            .replace('\\', "/")
            .split('/')
            .any(|seg| seg == "..")
    {
        return Err("compat_cli.py path must not contain '..' traversal".to_string());
    }
    let vfs = format!("/{}", cli_path.trim_start_matches('/'));
    for sys in ["/dev/", "/proc/", "/sys/"] {
        if vfs.starts_with(sys) || vfs == sys[..sys.len() - 1] {
            return Err("refusing system pseudo-filesystem compat_cli.py path".to_string());
        }
    }
    if let Ok(meta) = std::fs::symlink_metadata(p) {
        if meta.file_type().is_symlink()
            || !meta.file_type().is_file()
            || (meta.permissions().mode() & 0o444) == 0
        {
            return Err("refusing symlink or non-regular compat_cli.py path".to_string());
        }
    }
    let mut cur = std::path::PathBuf::new();
    for comp in p.components() {
        cur.push(comp);
        if let Ok(meta) = std::fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return Err("refusing symlink ancestor in compat_cli.py path".to_string());
            }
        }
    }
    let mut argv = vec![
        "python3".to_string(),
        cli_path.to_string(),
        "controller".to_string(),
        "catalog".to_string(),
    ];
    if only_visible {
        argv.push("--only-visible".to_string());
    }
    Ok(argv)
}

/// Strictly parse Compat's `wcos-controller-launch-v1` catalog JSON (fail-closed).
pub fn parse_controller_catalog_json(raw: &str) -> Result<ControllerCatalog, String> {
    if raw.len() > MAX_CATALOG_JSON_BYTES || raw.contains('\0') {
        return Err("controller catalog JSON exceeds size limit".to_string());
    }
    let val = json::parse(raw).map_err(|_| "invalid controller catalog JSON".to_string())?;
    let schema = obj_get(&val, "schema")
        .and_then(val_str)
        .ok_or_else(|| "missing schema".to_string())?;
    if schema != CONTROLLER_LAUNCH_SCHEMA {
        return Err(format!("unexpected schema: {schema}"));
    }
    if obj_get(&val, "offline_only").and_then(val_bool) != Some(true) {
        return Err("offline_only must be true".to_string());
    }
    if obj_get(&val, "telemetry_enabled").and_then(val_bool) != Some(false) {
        return Err("telemetry_enabled must be false".to_string());
    }
    let gpu_tier = obj_get(&val, "gpu_tier")
        .and_then(val_str)
        .map(|x| text::clean(x, 64))
        .unwrap_or_else(|| "Unsupported".to_string());
    let detected_controllers = obj_get(&val, "detected_controllers")
        .and_then(val_arr)
        .map(|arr| {
            arr.iter()
                .take(MAX_DETECTED_CONTROLLERS)
                .filter_map(|entry| {
                    if let Some(name) = obj_get(entry, "device_name").and_then(val_str) {
                        let clean_name = text::clean(name, 96);
                        if clean_name.is_empty() {
                            None
                        } else if let Some(hint) = obj_get(entry, "driver_hint").and_then(val_str) {
                            let clean_hint = text::clean(hint, 32);
                            if clean_hint.is_empty() {
                                Some(clean_name)
                            } else {
                                Some(format!("{clean_name} ({clean_hint})"))
                            }
                        } else {
                            Some(clean_name)
                        }
                    } else {
                        val_str(entry)
                            .map(|x| text::clean(x, 96))
                            .filter(|x| !x.is_empty())
                    }
                })
                .collect()
        })
        .unwrap_or_default();

    let raw_items = obj_get(&val, "items")
        .and_then(val_arr)
        .ok_or_else(|| "missing items array".to_string())?;
    if raw_items.len() > MAX_CATALOG_ITEMS {
        return Err(format!(
            "controller catalog exceeds max items ({MAX_CATALOG_ITEMS})"
        ));
    }
    let mut items = Vec::with_capacity(raw_items.len());
    for item in raw_items {
        let launch_via = obj_get(item, "launch_via")
            .and_then(val_str)
            .ok_or_else(|| "item missing launch_via".to_string())?;
        if launch_via != REQUIRED_LAUNCH_VIA {
            return Err(format!("refusing non-wcos-open launch_via: {launch_via}"));
        }
        if obj_get(item, "scanner_enforced").and_then(val_bool) != Some(true) {
            return Err("refusing item without scanner_enforced=true".to_string());
        }
        let argv_vals = obj_get(item, "launch_argv")
            .and_then(val_arr)
            .ok_or_else(|| "item missing launch_argv".to_string())?;
        if argv_vals.len() > MAX_LAUNCH_ARGV {
            return Err("launch_argv exceeds max argument count".to_string());
        }
        let launch_argv: Vec<String> = argv_vals
            .iter()
            .filter_map(val_str)
            .map(ToString::to_string)
            .collect();
        if launch_argv.len() != argv_vals.len() {
            return Err("launch_argv must contain only string arguments".to_string());
        }
        if launch_argv.first().map(String::as_str) != Some(REQUIRED_LAUNCH_VIA) {
            return Err("launch_argv must start with /usr/bin/wcos-open".to_string());
        }
        if launch_argv.iter().any(|a| {
            a.is_empty()
                || a.trim().is_empty()
                || a.len() > MAX_LAUNCH_ARG_BYTES
                || a.contains('\0')
                || a.chars().any(|c| c.is_control())
                || matches!(a.as_str(), "sh" | "bash" | "dash" | "zsh" | "env" | "-c")
        }) {
            return Err(
                "launch_argv contains forbidden shell, oversized, or control argument".to_string(),
            );
        }
        items.push(ControllerAppTile {
            app_id: text::clean(obj_get(item, "app_id").and_then(val_str).unwrap_or(""), 64),
            display_name: text::clean(
                obj_get(item, "display_name")
                    .and_then(val_str)
                    .unwrap_or("App"),
                96,
            ),
            sort_category: text::clean(
                obj_get(item, "sort_category")
                    .and_then(val_str)
                    .unwrap_or("app"),
                32,
            ),
            show_in_big_screen: obj_get(item, "show_in_big_screen")
                .and_then(val_bool)
                .unwrap_or(true),
            fullscreen_mode: text::clean(
                obj_get(item, "fullscreen_mode")
                    .and_then(val_str)
                    .unwrap_or("borderless"),
                32,
            ),
            controller_profile: text::clean(
                obj_get(item, "controller_profile")
                    .and_then(val_str)
                    .unwrap_or("auto"),
                32,
            ),
            effective_hud: text::clean(
                obj_get(item, "effective_hud")
                    .and_then(val_str)
                    .unwrap_or("none"),
                32,
            ),
            d3d_backend: text::clean(
                obj_get(item, "d3d_backend")
                    .and_then(val_str)
                    .unwrap_or("wined3d"),
                32,
            ),
            launch_via: launch_via.to_string(),
            scanner_enforced: true,
            launch_argv,
        });
    }

    Ok(ControllerCatalog {
        gpu_tier,
        detected_controllers,
        items,
    })
}

/// HiDPI and theme-fallback 10-foot grid layout for Controller Mode (`P7-36`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControllerGridLayout {
    pub theme: Theme,
    pub scale_percent: u16,
    pub columns: usize,
    pub tile_width_px: u32,
    pub tile_height_px: u32,
    pub focus_ring_px: u32,
}

impl ControllerGridLayout {
    pub fn for_viewport(width_px: u32, scale_percent: u16, theme: Option<Theme>) -> Self {
        let clamped_scale = if scale_percent == 0 {
            100
        } else {
            scale_percent.clamp(100, 300)
        };
        let logical_width =
            u32::try_from((width_px.max(640) as u64) * 100 / u64::from(clamped_scale))
                .unwrap_or(u32::MAX);
        let columns = if logical_width >= 1600 {
            4
        } else if logical_width >= 1000 {
            3
        } else {
            2
        };
        let tile_width_px = (280u32 * u32::from(clamped_scale) + 50) / 100;
        let tile_height_px = (180u32 * u32::from(clamped_scale) + 50) / 100;
        let focus_ring_px = ((3u32 * u32::from(clamped_scale) + 50) / 100).max(3);
        Self {
            theme: theme.unwrap_or_default(),
            scale_percent: clamped_scale,
            columns,
            tile_width_px,
            tile_height_px,
            focus_ring_px,
        }
    }
}

impl FullScreenLauncherState {
    /// User-facing status banner for empty catalog, keyboard-only fallback, or catalog errors.
    pub fn status_banner(&self, last_error: Option<&str>) -> String {
        if let Some(err) = last_error
            .map(|e| text::clean(&text::scrub_user_path(e), 120))
            .filter(|e| !e.is_empty())
        {
            return format!("Controller catalog error: {err}");
        }
        if self.catalog.items.is_empty() {
            return "No apps pinned for Controller Mode yet. Press Esc to return to Desktop."
                .to_string();
        }
        if self.catalog.detected_controllers.is_empty() {
            return "Keyboard navigation active (Arrow keys, Enter, Esc) — no controller detected."
                .to_string();
        }
        format!(
            "{} controller(s) ready, {} app(s) available.",
            self.catalog.detected_controllers.len(),
            self.catalog.items.len()
        )
    }
}

/// Compute bounded controller launcher grid columns for an active DRM/Wayland monitor.
/// Returns safe fallback `3` when monitor geometry is unsettled (`<= 0` or `> 32_768`).
#[allow(dead_code)]
pub fn launcher_columns_for_monitor(monitor_w: i32, monitor_h: i32) -> usize {
    if monitor_w <= 0 || monitor_h <= 0 || monitor_w > 32_768 || monitor_h > 32_768 {
        return 3;
    }
    usize::try_from((monitor_w / 320).max(1))
        .unwrap_or(MAX_LAUNCHER_COLUMNS)
        .min(MAX_LAUNCHER_COLUMNS)
}

/// TOCTOU-safe read of a local `wcos-controller-launch-v1` catalog JSON file
/// (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY` + `fmeta` regular-file and size checks).
/// Returns clean offline copy without raw user paths on any failure.
#[allow(dead_code)]
pub fn load_catalog_from_file(path: &std::path::Path) -> Result<ControllerCatalog, &'static str> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Component;

    let Some(raw) = path.to_str() else {
        return Err("Controller catalog path is invalid.");
    };
    let vfs = format!("/{}", raw.trim_start_matches('/'));
    if !path.is_absolute()
        || raw.len() > MAX_CLI_PATH_BYTES
        || raw.contains('\0')
        || raw.chars().any(|c| c.is_control())
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || raw.replace('\\', "/").split('/').any(|seg| seg == "..")
        || matches!(vfs.as_str(), "/dev" | "/proc" | "/sys")
        || vfs.starts_with("/dev/")
        || vfs.starts_with("/proc/")
        || vfs.starts_with("/sys/")
    {
        return Err("Controller catalog path is invalid.");
    }
    for anc in path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc == std::path::Path::new("/") {
            break;
        }
        if let Ok(m) = std::fs::symlink_metadata(anc) {
            if m.file_type().is_symlink() || !m.is_dir() {
                return Err("Controller catalog folder is not a safe local directory.");
            }
        }
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return Err("Controller catalog is unavailable.");
    };
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.len() > MAX_CATALOG_JSON_BYTES as u64
    {
        return Err("Controller catalog is not a valid local file.");
    }
    const O_NOFOLLOW: i32 = 0x20000;
    const O_NONBLOCK: i32 = 0x800;
    const O_CLOEXEC: i32 = 0x80000;
    const O_NOCTTY: i32 = 0x100;
    let Ok(file) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)
        .open(path)
    else {
        return Err("Controller catalog could not be opened.");
    };
    use std::os::unix::fs::PermissionsExt;
    let Ok(fmeta) = file.metadata() else {
        return Err("Controller catalog could not be inspected.");
    };
    if !fmeta.is_file()
        || fmeta.len() > MAX_CATALOG_JSON_BYTES as u64
        || (fmeta.permissions().mode() & 0o444) == 0
    {
        return Err("Controller catalog is not a valid local file.");
    }
    let mut buf = Vec::new();
    if file
        .take((MAX_CATALOG_JSON_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() > MAX_CATALOG_JSON_BYTES
    {
        return Err("Controller catalog exceeds size limit.");
    }
    let Ok(text) = String::from_utf8(buf) else {
        return Err("Controller catalog is not valid UTF-8.");
    };
    parse_controller_catalog_json(&text).map_err(|_| "Controller catalog is invalid.")
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{
        "schema": "wcos-controller-launch-v1",
        "offline_only": true,
        "telemetry_enabled": false,
        "gpu_tier": "Full",
        "detected_controllers": [{"device_name": "usb-Sony_DualSense_Wireless-event-joystick", "driver_hint": "hid-playstation"}],
        "items": [
            {
                "app_id": "demo-game",
                "display_name": "Demo Game",
                "sort_category": "game",
                "show_in_big_screen": true,
                "fullscreen_mode": "borderless",
                "controller_profile": "gamepad",
                "effective_hud": "fps",
                "d3d_backend": "dxvk",
                "launch_via": "/usr/bin/wcos-open",
                "scanner_enforced": true,
                "launch_argv": ["/usr/bin/wcos-open", "start", "demo-game"]
            }
        ]
    }"#;

    #[test]
    fn parses_valid_catalog_and_navigates_launcher() {
        let cat = parse_controller_catalog_json(SAMPLE).expect("valid catalog");
        assert_eq!(cat.gpu_tier, "Full");
        assert_eq!(
            cat.detected_controllers,
            vec!["usb-Sony_DualSense_Wireless-event-joystick (hid-playstation)".to_string()]
        );
        assert_eq!(cat.items.len(), 1);
        let mut st = FullScreenLauncherState::new(cat, 3);
        st.enter_fullscreen();
        let launch = st.handle_input(ControllerNavInput::Confirm).expect("argv");
        assert_eq!(launch[0], "/usr/bin/wcos-open");
        assert!(st
            .handle_input(ControllerNavInput::ExitFullscreen)
            .is_none());
        assert!(!st.active);
    }

    #[test]
    fn fails_closed_on_bypassed_scanner_or_direct_wine() {
        let bad_scanner =
            SAMPLE.replace("\"scanner_enforced\": true", "\"scanner_enforced\": false");
        assert!(parse_controller_catalog_json(&bad_scanner).is_err());

        let direct_wine = SAMPLE.replace("/usr/bin/wcos-open", "/usr/bin/wine");
        assert!(parse_controller_catalog_json(&direct_wine).is_err());
    }

    #[test]
    fn empty_catalog_keyboard_home_end_and_hidpi_layout_work() {
        let empty = ControllerCatalog {
            gpu_tier: "Unsupported".to_string(),
            detected_controllers: vec![],
            items: vec![],
        };
        let mut st = FullScreenLauncherState::new(empty, 0);
        assert_eq!(st.columns, 1);
        st.enter_fullscreen();
        assert!(st.handle_input(ControllerNavInput::Down).is_none());
        assert!(st.handle_input(ControllerNavInput::End).is_none());
        assert!(st.handle_input(ControllerNavInput::Confirm).is_none());
        assert!(st.status_banner(None).contains("No apps pinned"));
        assert!(st
            .status_banner(Some("invalid catalog"))
            .contains("invalid catalog"));

        let layout = ControllerGridLayout::for_viewport(3840, 200, None);
        assert_eq!(layout.theme, Theme::Aurora);
        assert_eq!(layout.columns, 4);
        assert_eq!(layout.tile_width_px, 560);
        assert!(layout.focus_ring_px >= 6);
    }

    #[test]
    fn rejects_control_char_cli_path_and_non_string_or_control_argv() {
        assert!(controller_catalog_argv("/opt/compat_cli.py\x07", true).is_err());
        assert!(
            parse_controller_catalog_json("{\"schema\":\"wcos-controller-launch-v1\"}\0").is_err()
        );
        let bad_ctrl = r#"{"schema":"wcos-controller-launch-v1","offline_only":true,"telemetry_enabled":false,"items":[{"launch_via":"/usr/bin/wcos-open","scanner_enforced":true,"launch_argv":["/usr/bin/wcos-open","app.exe"]}]}"#;
        assert!(parse_controller_catalog_json(bad_ctrl).is_err());
        assert!(controller_catalog_argv("/tmp", true).is_err());
        assert!(
            controller_catalog_argv(&format!("/{}", "a".repeat(MAX_CLI_PATH_BYTES + 1)), true)
                .is_err()
        );
        let bad_empty_arg = r#"{"schema":"wcos-controller-launch-v1","offline_only":true,"telemetry_enabled":false,"items":[{"launch_via":"/usr/bin/wcos-open","scanner_enforced":true,"launch_argv":["/usr/bin/wcos-open","   "]}]}"#;
        assert!(parse_controller_catalog_json(bad_empty_arg).is_err());
    }

    #[test]
    fn baremetal_controller_launcher_unsettled_geometry_and_toctou_catalog_fail_closed() {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(launcher_columns_for_monitor(0, 1080), 3);
        assert_eq!(launcher_columns_for_monitor(1920, -1), 3);
        assert_eq!(launcher_columns_for_monitor(99_999, 1080), 3);
        assert_eq!(launcher_columns_for_monitor(1920, 1080), 6);

        let err_nul =
            load_catalog_from_file(std::path::Path::new("/tmp/bad\0cat.json")).unwrap_err();
        assert!(!err_nul.contains("/tmp/bad"));

        let dir = std::env::temp_dir().join(format!("wcos-cl-ro-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("cat.json");
        std::fs::write(&f, "{bad json").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let err = load_catalog_from_file(&f).unwrap_err();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(!err.contains("wcos-cl-ro"));

        let link = dir.join("link.json");
        let _ = std::os::unix::fs::symlink(&f, &link);
        assert!(load_catalog_from_file(&link).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
