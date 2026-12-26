// SPDX-License-Identifier: MPL-2.0
//! Phase 7 Tier 3 (`P7-41`): Optional LAN-only Phone Link Settings UI wiring.
//!
//! Consumes Security's `security/scanner-proto/phone_link.py` (`wcos-phone-link-v1`):
//! - Off by default (`enabled: false`), zero cloud relay (`cloud_relay_enabled: false`),
//!   zero telemetry (`telemetry_enabled: false`), mandatory `TLSv1.3`.
//! - Enforces LAN-only bind addresses (RFC1918 IPv4, IPv4 link-local, IPv6 ULA/link-local)
//!   before constructing shell-free CLI invocations.
//! - Exposes deny-by-default per-device capability toggles (`notifications`,
//!   `file_transfer`, `clipboard_sync`, `media_controls`) and instant one-click unpair.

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

#[allow(dead_code)]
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

pub const PHONE_LINK_SCHEMA: &str = "wcos-phone-link-v1";
pub const REQUIRED_TLS_MIN_VERSION: &str = "TLSv1.3";
pub const MAX_PHONE_LINK_JSON_BYTES: usize = 1024 * 1024;
pub const MAX_PAIRED_DEVICES: usize = 32;
pub const MAX_BIND_ADDR_BYTES: usize = 64;
pub const MAX_PHONE_LINK_PATH_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhoneLinkCapability {
    Notifications,
    FileTransfer,
    ClipboardSync,
    MediaControls,
}

impl PhoneLinkCapability {
    pub fn as_cli_name(self) -> &'static str {
        match self {
            Self::Notifications => "notifications",
            Self::FileTransfer => "file_transfer",
            Self::ClipboardSync => "clipboard_sync",
            Self::MediaControls => "media_controls",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingPairingView {
    pub session_id: String,
    pub sas_pin: String,
    pub qr_payload: String,
    pub expires_unix: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairedPhoneView {
    pub device_id: String,
    pub device_name: String,
    pub peer_pubkey_sha256: String,
    pub notifications: bool,
    pub file_transfer: bool,
    pub clipboard_sync: bool,
    pub media_controls: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhoneLinkUiState {
    pub enabled: bool,
    pub bind_address: Option<String>,
    pub port: Option<u16>,
    pub pending_pairing: Option<PendingPairingView>,
    pub paired_devices: Vec<PairedPhoneView>,
}

#[allow(clippy::derivable_impls)]
impl Default for PhoneLinkUiState {
    fn default() -> Self {
        Self {
            enabled: false,
            bind_address: None,
            port: None,
            pending_pairing: None,
            paired_devices: Vec::new(),
        }
    }
}

/// Accept only non-wildcard, non-loopback, non-multicast local LAN addresses:
/// RFC1918 IPv4 (`10/8`, `172.16/12`, `192.168/16`), IPv4 link-local (`169.254/16`),
/// IPv6 ULA (`fc00::/7`), or IPv6 link-local (`fe80::/10`).
pub fn is_lan_only_bind_address(addr: &str) -> bool {
    if addr.len() > MAX_BIND_ADDR_BYTES
        || addr.contains('\0')
        || addr.chars().any(|c| c.is_control())
    {
        return false;
    }
    let s = addr.trim();
    if s.is_empty() || s.contains('%') || s.contains('/') {
        return false;
    }
    if s.contains('.') && !s.contains(':') {
        let parts: Vec<&str> = s.split('.').collect();
        if parts.len() != 4 {
            return false;
        }
        let mut o = [0u8; 4];
        for (i, p) in parts.iter().enumerate() {
            if p.is_empty() || (p.len() > 1 && p.starts_with('0')) {
                return false;
            }
            let Ok(v) = p.parse::<u8>() else {
                return false;
            };
            if let Some(slot) = o.get_mut(i) {
                *slot = v;
            }
        }
        let [o0, o1, _, _] = o;
        if o == [0, 0, 0, 0] || o == [255, 255, 255, 255] || o0 == 127 || (224..=239).contains(&o0)
        {
            return false;
        }
        let rfc1918 =
            o0 == 10 || (o0 == 172 && (16..=31).contains(&o1)) || (o0 == 192 && o1 == 168);
        let link_local = o0 == 169 && o1 == 254;
        return rfc1918 || link_local;
    }
    if s.contains(':') {
        if s == "::" || s == "::1" || s.starts_with(':') {
            return false;
        }
        let Some(first) = s.split(':').next() else {
            return false;
        };
        if first.is_empty() || first.len() > 4 {
            return false;
        }
        let Ok(seg0) = u16::from_str_radix(first, 16) else {
            return false;
        };
        let double_colons = s.matches("::").count();
        if double_colons > 1 || s.contains(":::") {
            return false;
        }
        let groups: Vec<&str> = s.split(':').collect();
        if (double_colons == 0 && groups.len() != 8) || groups.len() > 8 {
            return false;
        }
        if !groups
            .iter()
            .all(|grp| grp.len() <= 4 && grp.chars().all(|c| c.is_ascii_hexdigit()))
        {
            return false;
        }
        let is_ula = (seg0 & 0xfe00) == 0xfc00;
        let is_link_local = (seg0 & 0xffc0) == 0xfe80;
        return is_ula || is_link_local;
    }
    false
}

fn is_safe_abs_local_path(p: &Path) -> bool {
    if p.as_os_str().is_empty() || p.as_os_str().len() > MAX_PHONE_LINK_PATH_BYTES {
        return false;
    }
    let s = p.to_string_lossy();
    if s.trim().is_empty()
        || !p.is_absolute()
        || s.contains('\0')
        || s.chars().any(|c| c.is_control())
        || s.starts_with('-')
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
    for sys_prefix in ["/dev/", "/proc/", "/sys/"] {
        if vfs.starts_with(sys_prefix) || vfs == sys_prefix[..sys_prefix.len() - 1] {
            return false;
        }
    }
    for anc in p.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc == Path::new("/") {
            break;
        }
        if let Ok(meta) = std::fs::symlink_metadata(anc) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return false;
            }
        }
    }
    if let Ok(meta) = std::fs::symlink_metadata(p) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return false;
        }
    }
    true
}

fn validate_script_and_state(script_path: &str, state_path: &Path) -> Result<String, String> {
    if !is_safe_abs_local_path(Path::new(script_path)) {
        return Err("phone_link.py path must be a safe absolute path".to_string());
    }
    if let Ok(meta) = std::fs::symlink_metadata(state_path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err("refusing symlinked phone link state file".to_string());
        }
    }
    if !is_safe_abs_local_path(state_path) {
        return Err("state path must be a safe absolute non-symlink path".to_string());
    }
    Ok(state_path.to_string_lossy().into_owned())
}

fn validate_device_id(device_id: &str) -> Result<String, String> {
    let id = device_id.trim();
    if id.is_empty()
        || id.len() > 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("invalid device_id".to_string());
    }
    Ok(id.to_string())
}

pub fn phone_link_status_argv(script_path: &str, state_path: &Path) -> Result<Vec<String>, String> {
    let st = validate_script_and_state(script_path, state_path)?;
    Ok(vec![
        "python3".to_string(),
        script_path.to_string(),
        "--state".to_string(),
        st,
        "status".to_string(),
    ])
}

pub fn phone_link_enable_argv(
    script_path: &str,
    state_path: &Path,
    bind_address: &str,
) -> Result<Vec<String>, String> {
    if !is_lan_only_bind_address(bind_address) {
        return Err(format!("refusing non-LAN bind address: {bind_address}"));
    }
    let st = validate_script_and_state(script_path, state_path)?;
    Ok(vec![
        "python3".to_string(),
        script_path.to_string(),
        "--state".to_string(),
        st,
        "enable".to_string(),
        "--bind".to_string(),
        bind_address.trim().to_string(),
    ])
}

pub fn phone_link_disable_argv(
    script_path: &str,
    state_path: &Path,
) -> Result<Vec<String>, String> {
    let st = validate_script_and_state(script_path, state_path)?;
    Ok(vec![
        "python3".to_string(),
        script_path.to_string(),
        "--state".to_string(),
        st,
        "disable".to_string(),
    ])
}

pub fn phone_link_pair_start_argv(
    script_path: &str,
    state_path: &Path,
) -> Result<Vec<String>, String> {
    let st = validate_script_and_state(script_path, state_path)?;
    Ok(vec![
        "python3".to_string(),
        script_path.to_string(),
        "--state".to_string(),
        st,
        "pair-start".to_string(),
    ])
}

pub fn phone_link_set_cap_argv(
    script_path: &str,
    state_path: &Path,
    device_id: &str,
    cap: PhoneLinkCapability,
    allow: bool,
) -> Result<Vec<String>, String> {
    let st = validate_script_and_state(script_path, state_path)?;
    let dev = validate_device_id(device_id)?;
    Ok(vec![
        "python3".to_string(),
        script_path.to_string(),
        "--state".to_string(),
        st,
        "set-cap".to_string(),
        "--device".to_string(),
        dev,
        "--cap".to_string(),
        cap.as_cli_name().to_string(),
        "--allow".to_string(),
        if allow { "true" } else { "false" }.to_string(),
    ])
}

pub fn phone_link_unpair_argv(
    script_path: &str,
    state_path: &Path,
    device_id: &str,
) -> Result<Vec<String>, String> {
    let st = validate_script_and_state(script_path, state_path)?;
    let dev = validate_device_id(device_id)?;
    Ok(vec![
        "python3".to_string(),
        script_path.to_string(),
        "--state".to_string(),
        st,
        "unpair".to_string(),
        "--device".to_string(),
        dev,
    ])
}

/// Strictly parse Security's `wcos-phone-link-v1` state JSON (fail-closed).
pub fn parse_phone_link_state_json(raw: &str) -> Result<PhoneLinkUiState, String> {
    if raw.trim().is_empty() || raw.len() > MAX_PHONE_LINK_JSON_BYTES || raw.contains('\0') {
        return Err("phone link JSON is empty or exceeds maximum size".to_string());
    }
    let val = json::parse(raw).map_err(|_| "invalid phone link JSON".to_string())?;
    if obj_get(&val, "schema").and_then(val_str) != Some(PHONE_LINK_SCHEMA) {
        return Err("unexpected phone link schema".to_string());
    }
    if obj_get(&val, "telemetry_enabled").and_then(val_bool) != Some(false) {
        return Err("telemetry_enabled must be false".to_string());
    }
    if obj_get(&val, "cloud_relay_enabled").and_then(val_bool) != Some(false) {
        return Err("cloud_relay_enabled must be false".to_string());
    }
    if obj_get(&val, "tls_min_version").and_then(val_str) != Some(REQUIRED_TLS_MIN_VERSION) {
        return Err("tls_min_version must be TLSv1.3".to_string());
    }

    let enabled = obj_get(&val, "enabled")
        .and_then(val_bool)
        .ok_or_else(|| "missing enabled flag".to_string())?;
    let bind_address = obj_get(&val, "bind_address")
        .and_then(val_str)
        .map(ToString::to_string);
    if let Some(ref addr) = bind_address {
        if !is_lan_only_bind_address(addr) {
            return Err(format!("non-LAN bind_address in state: {addr}"));
        }
    }
    let port = obj_get(&val, "port")
        .and_then(val_i64)
        .and_then(|p| u16::try_from(p).ok())
        .filter(|&p| p > 0);

    let pending_pairing = obj_get(&val, "pending_pairing").and_then(|pp| {
        if matches!(pp, Value::Null) {
            return None;
        }
        Some(PendingPairingView {
            session_id: text::clean(
                obj_get(pp, "session_id").and_then(val_str).unwrap_or(""),
                64,
            ),
            sas_pin: text::clean(obj_get(pp, "sas_pin").and_then(val_str).unwrap_or(""), 16),
            qr_payload: text::clean(
                obj_get(pp, "qr_payload").and_then(val_str).unwrap_or(""),
                256,
            ),
            expires_unix: obj_get(pp, "expires_unix").and_then(val_i64).unwrap_or(0),
        })
    });

    let mut paired_devices = Vec::new();
    if let Some(Value::Obj(entries)) = obj_get(&val, "paired_devices") {
        for (k, dev) in entries.iter().take(MAX_PAIRED_DEVICES) {
            let caps = obj_get(dev, "capabilities");
            paired_devices.push(PairedPhoneView {
                device_id: text::clean(
                    obj_get(dev, "device_id")
                        .and_then(val_str)
                        .unwrap_or(k.as_str()),
                    64,
                ),
                device_name: text::clean(
                    obj_get(dev, "device_name")
                        .and_then(val_str)
                        .unwrap_or("Paired Phone"),
                    64,
                ),
                peer_pubkey_sha256: text::clean(
                    obj_get(dev, "peer_pubkey_sha256")
                        .and_then(val_str)
                        .unwrap_or(""),
                    64,
                ),
                notifications: caps
                    .and_then(|c| obj_get(c, "notifications"))
                    .and_then(val_bool)
                    .unwrap_or(false),
                file_transfer: caps
                    .and_then(|c| obj_get(c, "file_transfer"))
                    .and_then(val_bool)
                    .unwrap_or(false),
                clipboard_sync: caps
                    .and_then(|c| obj_get(c, "clipboard_sync"))
                    .and_then(val_bool)
                    .unwrap_or(false),
                media_controls: caps
                    .and_then(|c| obj_get(c, "media_controls"))
                    .and_then(val_bool)
                    .unwrap_or(false),
            });
        }
    }

    Ok(PhoneLinkUiState {
        enabled,
        bind_address,
        port,
        pending_pairing,
        paired_devices,
    })
}

pub const ALL_CAPABILITIES: [PhoneLinkCapability; 4] = [
    PhoneLinkCapability::Notifications,
    PhoneLinkCapability::FileTransfer,
    PhoneLinkCapability::ClipboardSync,
    PhoneLinkCapability::MediaControls,
];

/// Keyboard-only focus controller for paired phones and capability toggles (`P7-41`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhoneLinkNavKey {
    Up,
    Down,
    NextCapability,
    PrevCapability,
    Escape,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PhoneLinkFocusState {
    pub selected_device: usize,
    pub selected_capability: usize,
    pub pairing_modal_open: bool,
}

impl PhoneLinkFocusState {
    pub fn clamp_to(&mut self, state: &PhoneLinkUiState) {
        let count = state.paired_devices.len();
        if count == 0 {
            self.selected_device = 0;
        } else if self.selected_device >= count {
            self.selected_device = count - 1;
        }
        self.selected_capability %= ALL_CAPABILITIES.len();
    }

    pub fn focused_capability(&self) -> PhoneLinkCapability {
        ALL_CAPABILITIES
            .get(self.selected_capability % ALL_CAPABILITIES.len())
            .copied()
            .unwrap_or(PhoneLinkCapability::Notifications)
    }

    pub fn handle_key(&mut self, key: PhoneLinkNavKey, state: &PhoneLinkUiState) {
        self.clamp_to(state);
        let count = state.paired_devices.len();
        match key {
            PhoneLinkNavKey::Escape => {
                self.pairing_modal_open = false;
            }
            PhoneLinkNavKey::Up => {
                if count > 0 && self.selected_device > 0 {
                    self.selected_device -= 1;
                }
            }
            PhoneLinkNavKey::Down => {
                if self.selected_device + 1 < count {
                    self.selected_device += 1;
                }
            }
            PhoneLinkNavKey::NextCapability => {
                self.selected_capability = (self.selected_capability + 1) % ALL_CAPABILITIES.len();
            }
            PhoneLinkNavKey::PrevCapability => {
                self.selected_capability = (self.selected_capability + ALL_CAPABILITIES.len() - 1)
                    % ALL_CAPABILITIES.len();
            }
        }
    }
}

impl PhoneLinkUiState {
    /// User-facing status banner for disabled, empty, pending-pairing, or error states.
    pub fn status_banner(&self, last_error: Option<&str>) -> String {
        if let Some(err) = last_error
            .map(|e| text::clean(e, 120))
            .filter(|e| !e.is_empty())
        {
            return format!("Phone Link error: {err}");
        }
        if !self.enabled {
            return "Phone Link is off. Enable on a local LAN address to pair a device."
                .to_string();
        }
        if let Some(ref pending) = self.pending_pairing {
            return format!(
                "Pairing pending — verify 6-digit PIN {} on your phone.",
                text::clean(&pending.sas_pin, 16)
            );
        }
        if self.paired_devices.is_empty() {
            return "Phone Link is enabled on LAN. No phones paired yet.".to_string();
        }
        format!(
            "{} paired phone(s) on local LAN.",
            self.paired_devices.len()
        )
    }
}

/// HiDPI and theme-fallback layout metrics for the Phone Link Settings view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhoneLinkLayout {
    pub theme: Theme,
    pub scale_percent: u16,
    pub qr_box_px: u32,
    pub row_height_px: u32,
    pub focus_outline_px: u32,
}

impl PhoneLinkLayout {
    pub fn for_scale(scale_percent: u16, theme: Option<Theme>) -> Self {
        let clamped = if scale_percent == 0 {
            100
        } else {
            scale_percent.clamp(100, 300)
        };
        Self {
            theme: theme.unwrap_or_default(),
            scale_percent: clamped,
            qr_box_px: (192u32 * u32::from(clamped) + 50) / 100,
            row_height_px: (44u32 * u32::from(clamped) + 50) / 100,
            focus_outline_px: ((2u32 * u32::from(clamped) + 50) / 100).max(2),
        }
    }
}

pub const MAX_PHONE_LINK_MONITOR_DIM: i32 = 32_768;

fn has_symlink_ancestor_phone_link(path: &Path) -> bool {
    let mut cur = std::path::PathBuf::new();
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

fn is_safe_phone_link_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty()
        || raw.len() > MAX_PHONE_LINK_PATH_BYTES
        || !path.is_absolute()
        || raw.contains('\0')
        || raw.chars().any(|c| c.is_control())
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        || raw.replace('\\', "/").split('/').any(|seg| seg == "..")
    {
        return false;
    }
    let vfs = format!("/{}", raw.trim_start_matches('/'));
    for sys in ["/dev/", "/proc/", "/sys/"] {
        if vfs.starts_with(sys) || vfs == sys[..sys.len() - 1] {
            return false;
        }
    }
    !has_symlink_ancestor_phone_link(path)
}

/// Clamp Phone Link pairing QR size against unsettled, zero, negative, or oversized
/// bare-metal monitor geometry and extreme scale values without overflow or underflow.
#[allow(dead_code)]
pub fn clamp_phone_link_qr_px(screen_w: i32, screen_h: i32, scale_percent: u16) -> u32 {
    let base = PhoneLinkLayout::for_scale(scale_percent, None).qr_box_px;
    if screen_w <= 0
        || screen_h <= 0
        || screen_w > MAX_PHONE_LINK_MONITOR_DIM
        || screen_h > MAX_PHONE_LINK_MONITOR_DIM
    {
        return base.clamp(128, 384);
    }
    let min_dim = u32::try_from(screen_w.min(screen_h)).unwrap_or(0) / 3;
    base.min(min_dim.max(128)).clamp(128, 384)
}

/// TOCTOU-safe Phone Link state loader (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY`
/// + `fmeta.is_file()` + `MAX_PHONE_LINK_JSON_BYTES` cap). Returns clean offline copy with no raw user paths.
#[allow(dead_code)]
pub fn load_phone_link_state_from_file(path: &Path) -> Result<PhoneLinkUiState, &'static str> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    if !is_safe_phone_link_path(path) {
        return Err("Phone Link state path is not allowed.");
    }
    const O_NOFOLLOW: i32 = 0x20000;
    const O_NONBLOCK: i32 = 0x800;
    const O_CLOEXEC: i32 = 0x80000;
    const O_NOCTTY: i32 = 0x100;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)
        .open(path)
        .map_err(|_| "Phone Link state file is unavailable.")?;
    let fmeta = file
        .metadata()
        .map_err(|_| "Phone Link state metadata is unavailable.")?;
    use std::os::unix::fs::PermissionsExt;
    if !fmeta.is_file()
        || (fmeta.permissions().mode() & 0o444) == 0
        || fmeta.len() > MAX_PHONE_LINK_JSON_BYTES as u64
    {
        return Err("Phone Link state file is invalid or too large.");
    }
    let mut buf = Vec::new();
    file.take((MAX_PHONE_LINK_JSON_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|_| "Phone Link state file could not be read.")?;
    if buf.len() > MAX_PHONE_LINK_JSON_BYTES {
        return Err("Phone Link state file exceeds size limit.");
    }
    let text = String::from_utf8(buf).map_err(|_| "Phone Link state file is not valid UTF-8.")?;
    parse_phone_link_state_json(&text).map_err(|_| "Phone Link state file is invalid.")
}

/// Probe whether the Phone Link state directory is writable on a bare-metal Live USB
/// without leaving `.tmp` residue. Returns clean offline copy with no raw user paths on `0o555`/`EROFS`.
#[allow(dead_code)]
pub fn check_phone_link_state_dir_writable(state_path: &Path) -> Result<(), &'static str> {
    use std::os::unix::fs::OpenOptionsExt;

    if !is_safe_phone_link_path(state_path) {
        return Err("Phone Link state path is not allowed.");
    }
    let Some(dir) = state_path.parent() else {
        return Err("Phone Link state folder is unavailable.");
    };
    let Ok(meta) = std::fs::symlink_metadata(dir) else {
        return Err("Phone Link state folder is unavailable.");
    };
    use std::os::unix::fs::PermissionsExt;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("Phone Link state folder must be a regular directory.");
    }
    if (meta.permissions().mode() & 0o222) == 0 {
        return Err("Live USB session is read-only; Phone Link pairing cannot be saved.");
    }
    const O_NOFOLLOW: i32 = 0x20000;
    const O_CLOEXEC: i32 = 0x80000;
    const O_NOCTTY: i32 = 0x100;
    let probe = dir.join(format!(".wcos-phone-probe-{}.tmp", std::process::id()));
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
        Err(_) => Err("Live USB session is read-only; Phone Link pairing cannot be saved."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEFAULT_STATE: &str = r#"{
        "schema": "wcos-phone-link-v1",
        "schema_version": 1,
        "telemetry_enabled": false,
        "cloud_relay_enabled": false,
        "enabled": false,
        "bind_address": null,
        "port": null,
        "tls_min_version": "TLSv1.3",
        "pending_pairing": null,
        "paired_devices": {}
    }"#;

    #[test]
    fn default_state_is_off_and_lan_guard_works() {
        let st = parse_phone_link_state_json(DEFAULT_STATE).expect("valid default");
        assert!(!st.enabled);
        assert!(st.paired_devices.is_empty());

        assert!(is_lan_only_bind_address("192.168.1.50"));
        assert!(is_lan_only_bind_address("10.0.0.12"));
        assert!(is_lan_only_bind_address("fd12:3456:789a::1"));
        assert!(!is_lan_only_bind_address("0.0.0.0"));
        assert!(!is_lan_only_bind_address("127.0.0.1"));
        assert!(!is_lan_only_bind_address("8.8.8.8"));
        assert!(!is_lan_only_bind_address("::"));
    }

    #[test]
    fn fails_closed_on_cloud_relay_or_non_tls13_and_builds_argvs() {
        let cloud = DEFAULT_STATE.replace(
            "\"cloud_relay_enabled\": false",
            "\"cloud_relay_enabled\": true",
        );
        assert!(parse_phone_link_state_json(&cloud).is_err());

        let old_tls = DEFAULT_STATE.replace("TLSv1.3", "TLSv1.2");
        assert!(parse_phone_link_state_json(&old_tls).is_err());

        assert!(phone_link_enable_argv(
            "/usr/libexec/wcos/phone_link.py",
            Path::new("/tmp/pl.json"),
            "0.0.0.0"
        )
        .is_err());
        let ok = phone_link_enable_argv(
            "/usr/libexec/wcos/phone_link.py",
            Path::new("/tmp/pl.json"),
            "192.168.1.25",
        )
        .expect("lan bind");
        assert!(ok.contains(&"enable".to_string()));

        let unpair = phone_link_unpair_argv(
            "/usr/libexec/wcos/phone_link.py",
            Path::new("/tmp/pl.json"),
            "phone-abcdef123456",
        )
        .expect("unpair");
        assert!(unpair.contains(&"unpair".to_string()));
    }

    #[test]
    fn keyboard_focus_empty_error_banners_and_hidpi_qr_fallback_work() {
        let st = parse_phone_link_state_json(DEFAULT_STATE).expect("valid default");
        assert!(st.status_banner(None).contains("Phone Link is off"));
        assert!(st
            .status_banner(Some("non-LAN bind address"))
            .contains("non-LAN bind address"));

        let mut enabled_empty = st.clone();
        enabled_empty.enabled = true;
        assert!(enabled_empty
            .status_banner(None)
            .contains("No phones paired"));

        let mut focus = PhoneLinkFocusState {
            pairing_modal_open: true,
            ..Default::default()
        };
        focus.handle_key(PhoneLinkNavKey::NextCapability, &enabled_empty);
        assert_eq!(
            focus.focused_capability(),
            PhoneLinkCapability::FileTransfer
        );
        focus.handle_key(PhoneLinkNavKey::PrevCapability, &enabled_empty);
        assert_eq!(
            focus.focused_capability(),
            PhoneLinkCapability::Notifications
        );
        focus.handle_key(PhoneLinkNavKey::Escape, &enabled_empty);
        assert!(!focus.pairing_modal_open);

        let layout = PhoneLinkLayout::for_scale(200, None);
        assert_eq!(layout.theme, Theme::Aurora);
        assert_eq!(layout.qr_box_px, 384);
        assert!(layout.focus_outline_px >= 4);
    }

    #[test]
    fn refuses_traversal_system_paths_and_oversized_state_json() {
        assert!(
            phone_link_status_argv("/usr/bin/../phone_link.py", Path::new("/tmp/s.json")).is_err()
        );
        assert!(
            phone_link_status_argv("/usr/bin/phone_link.py", Path::new("/tmp/../s.json")).is_err()
        );
        assert!(
            phone_link_status_argv("/usr/bin/phone_link.py", Path::new("/proc/self/mem")).is_err()
        );
        let big = " ".repeat(MAX_PHONE_LINK_JSON_BYTES + 1);
        assert!(parse_phone_link_state_json(&big).is_err());
    }

    #[test]
    fn rejects_control_char_paths_nul_json_and_oversized_bind_addr() {
        assert!(!is_lan_only_bind_address(
            &"1".repeat(MAX_BIND_ADDR_BYTES + 1)
        ));
        assert!(!is_lan_only_bind_address("192.168.1.10\x07"));
        assert!(
            phone_link_status_argv("/usr/bin/phone_link.py\x07", Path::new("/tmp/s.json")).is_err()
        );
        assert!(parse_phone_link_state_json("{\"schema\":\"wcos-phone-link-v1\"}\0").is_err());
        assert!(parse_phone_link_state_json("   ").is_err());
        assert!(!is_lan_only_bind_address("192.168.1.10\n"));
        assert!(!is_lan_only_bind_address("fc00::1::2"));
        assert!(!is_lan_only_bind_address("fc00:1:2:3:4:5:6:7:8"));
        let huge = format!("/tmp/{}", "a".repeat(MAX_PHONE_LINK_PATH_BYTES + 1));
        assert!(phone_link_status_argv(&huge, Path::new("/tmp/s.json")).is_err());
        assert!(phone_link_status_argv("   ", Path::new("/tmp/s.json")).is_err());
    }
    #[test]
    fn baremetal_phone_link_toctou_load_readonly_dir_and_geometry_fail_closed() {
        use std::os::unix::fs::PermissionsExt;

        let qr_zero = clamp_phone_link_qr_px(0, 0, 100);
        assert!((128..=384).contains(&qr_zero));
        let qr_neg = clamp_phone_link_qr_px(-640, 480, 200);
        assert!((128..=384).contains(&qr_neg));
        let qr_small = clamp_phone_link_qr_px(320, 240, 200);
        assert_eq!(qr_small, 128);

        let base = std::env::temp_dir().join(format!("wcos-phone-bm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let state_file = base.join("phone_link.json");
        std::fs::write(
            &state_file,
            r#"{"schema":"wcos-phone-link-v1","enabled":false,"cloud_relay_enabled":false,"telemetry_enabled":false,"tls_min_version":"TLSv1.3","paired_devices":{}}"#,
        )
        .unwrap();
        let loaded = load_phone_link_state_from_file(&state_file).unwrap();
        assert!(!loaded.enabled);

        let link = base.join("link.json");
        std::os::unix::fs::symlink(&state_file, &link).unwrap();
        assert!(load_phone_link_state_from_file(&link).is_err());
        assert!(load_phone_link_state_from_file(Path::new("/proc/self/cmdline")).is_err());
        assert!(load_phone_link_state_from_file(Path::new("/tmp/bad\0.json")).is_err());

        let ro = base.join("ro");
        std::fs::create_dir_all(&ro).unwrap();
        let ro_state = ro.join("phone_link.json");
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o555)).unwrap();
        let res = check_phone_link_state_dir_writable(&ro_state);
        let leftovers: Vec<_> = std::fs::read_dir(&ro).unwrap().flatten().collect();
        let _ = std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o755));
        assert!(res.is_err());
        let err = res.unwrap_err();
        assert!(err.contains("read-only") && !err.contains(&base.to_string_lossy().to_string()));
        assert!(
            leftovers.is_empty(),
            "read-only probe must leave zero .tmp residue"
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
