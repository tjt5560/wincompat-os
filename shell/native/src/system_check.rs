// SPDX-License-Identifier: MPL-2.0
//! One-click "WCOS System Check" UI model, pre-run Privacy & Trust confirmation
//! popup, shell-free launcher argv builder, and plain-English Pass/Warn/Fail
//! summary renderer.
//!
//! Pure Rust, zero GTK, zero `unsafe`, zero network access. Shows a fail-closed
//! Privacy & Trust confirmation popup before running `/usr/bin/wcos-system-check`,
//! parses its PII-scrubbed JSON report fail-closed, and clearly displays whether
//! the saved bundle landed on a writable USB partition (persisting across reboots)
//! or fell back to Desktop / `/tmp`.

use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use crate::json::{self, Value};
use crate::text;
use crate::theme::Theme;

pub const SYSTEM_CHECK_BIN: &str = "/usr/bin/wcos-system-check";
pub const SYSTEM_CHECK_DESKTOP_ID: &str = "org.wcos.SystemCheck.desktop";
pub const MAX_REPORT_JSON_BYTES: usize = 512 * 1024;
pub const MAX_CHECK_ITEMS: usize = 128;
pub const MAX_SYSTEM_CHECK_PATH_BYTES: usize = 4096;

pub const PRIVACY_POPUP_TITLE: &str = "WCOS System Check — Privacy & Trust";
pub const PRIVACY_CONFIRM_LABEL: &str = "Run System Check";
pub const PRIVACY_CANCEL_LABEL: &str = "Cancel";
pub const PRIVACY_BULLETS: [&str; 3] = [
    "All private details (IPs, MAC addresses, serial numbers, hostnames, and usernames) are automatically scrubbed.",
    "Nothing is sent over the network automatically — this check runs 100% offline.",
    "The report is stored locally (USB partition or Desktop) for you to review and send manually at your own discretion.",
];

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

fn validate_safe_local_path(path: &Path, label: &str) -> Result<String, String> {
    if !path.is_absolute() {
        return Err(format!("{label} must be an absolute path"));
    }
    let s = path
        .to_str()
        .ok_or_else(|| format!("{label} must be valid UTF-8"))?;
    if s.trim().is_empty()
        || s.len() > MAX_SYSTEM_CHECK_PATH_BYTES
        || s.contains('\0')
        || s.starts_with('-')
        || s.chars().any(|c| c.is_control())
    {
        return Err(format!("{label} contains invalid characters"));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir))
        || s.replace('\\', "/").split('/').any(|seg| seg == "..")
    {
        return Err(format!("{label} must not contain '..' traversal"));
    }
    let vfs = format!("/{}", s.trim_start_matches('/'));
    for sys_prefix in ["/dev/", "/proc/", "/sys/"] {
        if vfs.starts_with(sys_prefix) || vfs == sys_prefix[..sys_prefix.len() - 1] {
            return Err(format!("refusing system path for {label}"));
        }
    }
    if has_symlink_ancestor(path) {
        return Err(format!("refusing symlinked ancestor for {label}"));
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!("refusing symlink for {label}"));
        }
    }
    Ok(s.to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckVerdict {
    Pass,
    Warn,
    Fail,
}

impl CheckVerdict {
    pub fn parse_strict(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pass" | "ok" => Some(Self::Pass),
            "warn" | "warning" => Some(Self::Warn),
            "fail" | "error" => Some(Self::Fail),
            _ => None,
        }
    }

    pub fn as_badge_label(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportDestination {
    UsbPartition,
    Desktop,
    TempFallback,
    Custom,
}

impl ReportDestination {
    pub fn plain_english_label(self) -> &'static str {
        match self {
            Self::UsbPartition => "Saved to USB partition (survives reboot)",
            Self::Desktop => "Saved to Desktop (copy to USB before rebooting Live ISO)",
            Self::TempFallback => "Saved to /tmp (temporary; copy off before reboot)",
            Self::Custom => "Saved to local folder",
        }
    }
}

/// Classify where the diagnostic bundle was saved so the UI clearly distinguishes
/// persistent USB storage from Live-session Desktop or `/tmp` fallbacks.
pub fn classify_report_destination(path: &Path) -> ReportDestination {
    let s = path.to_string_lossy();
    if s.starts_with("/run/wcos/usb-reports")
        || s.starts_with("/mnt/wcos-persist")
        || s.starts_with("/run/media/")
        || s.starts_with("/media/")
    {
        ReportDestination::UsbPartition
    } else if s.contains("/Desktop/") || s.ends_with("/Desktop") {
        ReportDestination::Desktop
    } else if s.starts_with("/tmp/") || s == "/tmp" {
        ReportDestination::TempFallback
    } else {
        ReportDestination::Custom
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemCheckItem {
    pub id: String,
    pub category: String,
    pub title: String,
    pub verdict: CheckVerdict,
    pub detail: String,
}

const UNREADABLE_BOOT_MESSAGE: &str =
    "Boot information is unknown because the current user does not have permission to read the boot partition.";

/// One boot-information entry in the desktop checklist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootInformationView {
    pub badge: &'static str,
    pub detail: String,
}

impl SystemCheckItem {
    pub fn is_unknown_boot_information(&self) -> bool {
        self.id == "boot_information"
            && self.verdict == CheckVerdict::Warn
            && self.category == "System"
            && self.title == "Boot information"
            && (self.detail == UNREADABLE_BOOT_MESSAGE || self.detail.starts_with("Unknown: "))
    }
}

impl SystemCheckSummary {
    pub fn boot_information(&self) -> Option<BootInformationView> {
        let item = self
            .items
            .iter()
            .find(|item| item.id == "boot_information")?;
        let badge = if item.is_unknown_boot_information() {
            "UNKNOWN"
        } else {
            item.verdict.as_badge_label()
        };
        Some(BootInformationView {
            badge,
            detail: safe_text(&item.detail, 180),
        })
    }
}

/// Read-only display of `details.ab_driver_readiness`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverReadinessView {
    pub lines: Vec<String>,
    pub error: bool,
    pub needs_attention: bool,
}

pub mod driver_readiness {
    use super::{obj_get, safe_text, DriverReadinessView};
    use crate::json::Value;

    const FIELDS: [&str; 12] = [
        "status",
        "readiness",
        "mode",
        "active_slot",
        "inactive_slot",
        "active_driver",
        "inactive_driver",
        "kernel_release",
        "extension",
        "verified",
        "summary",
        "remediation",
    ];

    fn field<'a>(val: &'a Value, key: &str) -> Result<&'a Value, ()> {
        obj_get(val, key).ok_or(())
    }

    fn optional(val: &Value, key: &str, max: usize) -> Result<Option<String>, ()> {
        match field(val, key)? {
            Value::Null => Ok(None),
            Value::Str(s) => {
                if s.trim().is_empty() || s.chars().count() > max {
                    return Err(());
                }
                let cleaned = safe_text(s, max);
                if cleaned.trim().is_empty() {
                    Err(())
                } else {
                    Ok(Some(cleaned))
                }
            }
            _ => Err(()),
        }
    }

    fn required(val: &Value, key: &str) -> Result<String, ()> {
        match field(val, key)? {
            Value::Str(s) => Ok(s.clone()),
            _ => Err(()),
        }
    }

    fn slot_line(title: &str, slot: Option<&str>, driver: Option<&str>) -> String {
        let driver = driver.unwrap_or("Not reported");
        match slot {
            Some(slot) => format!("{title} (slot {}): {driver}", slot.to_ascii_uppercase()),
            None => format!("{title}: {driver}"),
        }
    }

    fn parse(val: &Value) -> Result<DriverReadinessView, ()> {
        if !matches!(val, Value::Obj(_)) {
            return Err(());
        }
        for key in FIELDS {
            field(val, key)?;
        }
        let status = required(val, "status")?;
        let readiness = required(val, "readiness")?;
        let mode = required(val, "mode")?;
        if !matches!(mode.as_str(), "staged" | "candidate") {
            return Err(());
        }
        let active_slot = optional(val, "active_slot", 8)?;
        let inactive_slot = optional(val, "inactive_slot", 8)?;
        match (active_slot.as_deref(), inactive_slot.as_deref()) {
            (Some("a"), Some("b")) | (Some("b"), Some("a")) | (None, None) => {}
            _ => return Err(()),
        }
        let active_driver = optional(val, "active_driver", 64)?;
        let inactive_driver = optional(val, "inactive_driver", 64)?;
        for driver in [&active_driver, &inactive_driver].into_iter().flatten() {
            if !matches!(
                driver.as_str(),
                "nouveau" | "nvidia-open" | "nvidia-580" | "nvidia-unknown"
            ) {
                return Err(());
            }
        }
        let kernel = optional(val, "kernel_release", 256)?;
        let extension = optional(val, "extension", 512)?;
        let verified = match field(val, "verified")? {
            Value::Bool(b) => *b,
            _ => return Err(()),
        };
        let summary = optional(val, "summary", 2048)?.ok_or(())?;
        let remediation = optional(val, "remediation", 2048)?;

        let status_text = match (status.as_str(), readiness.as_str()) {
            ("pass", "verified") => {
                if !verified
                    || active_slot.is_none()
                    || active_driver.is_none()
                    || !matches!(
                        inactive_driver.as_deref(),
                        Some("nvidia-open" | "nvidia-580")
                    )
                    || kernel.is_none()
                    || extension.is_none()
                {
                    return Err(());
                }
                "PASS — Verified"
            }
            ("pass", "not_required") => {
                if active_slot.is_none()
                    || active_driver.as_deref() != Some("nouveau")
                    || inactive_driver.as_deref() != Some("nouveau")
                {
                    return Err(());
                }
                "PASS — NVIDIA driver extension not required"
            }
            ("warn", "blocked") => "WARN — Blocked",
            ("warn", "unknown")
                if super::obj_get(val, "reason").and_then(super::val_str)
                    == Some("permission_denied")
                    || summary == super::UNREADABLE_BOOT_MESSAGE =>
            {
                "UNKNOWN — Boot information unreadable"
            }
            ("warn", "unknown") => "WARN — Unknown",
            ("warn", "unavailable") => "WARN — Unavailable",
            ("skip", "unavailable") => "SKIPPED — Not checked",
            _ => return Err(()),
        };
        if readiness != "verified" && verified {
            return Err(());
        }
        if status == "pass" && remediation.is_some() {
            return Err(());
        }
        if active_slot.is_none() && (active_driver.is_some() || inactive_driver.is_some()) {
            return Err(());
        }

        let mut lines = vec![
            format!("Status: {status_text}"),
            slot_line(
                "Active slot",
                active_slot.as_deref(),
                active_driver.as_deref(),
            ),
            slot_line(
                if mode == "candidate" {
                    "Inactive slot, proposed update"
                } else {
                    "Inactive slot"
                },
                inactive_slot.as_deref(),
                inactive_driver.as_deref(),
            ),
            format!("Summary: {summary}"),
        ];
        if let Some(remediation) = remediation {
            lines.push(format!("Remediation: {remediation}"));
        }
        Ok(DriverReadinessView {
            lines,
            error: false,
            needs_attention: status == "warn",
        })
    }

    pub fn from_report(report: &Value) -> Option<DriverReadinessView> {
        let details = obj_get(report, "details")?;
        let val = obj_get(details, "ab_driver_readiness")?;
        Some(parse(val).unwrap_or_else(|()| DriverReadinessView {
            lines: vec![
                "Error: The driver readiness data in this report is invalid. Driver readiness could not be determined. Run System Check again."
                    .to_string(),
            ],
            error: true,
            needs_attention: true,
        }))
    }
}

/// Informational USB interface binding. Device strings and serial numbers are not read.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct UsbInterfaceDriver {
    pub vendor: String,
    pub product: String,
    pub interface: String,
    pub interface_class: String,
    pub driver: Option<String>,
}

fn driver_modules(val: &Value) -> Option<&Value> {
    let parent_status = match obj_get(val, "checks").or_else(|| obj_get(val, "items"))? {
        Value::Obj(_) => obj_get(nested(val, &["checks", "modules_and_firmware"])?, "status")
            .and_then(val_str)?,
        Value::Arr(items) => {
            let mut parents = items.iter().filter(|item| {
                obj_get(item, "id").and_then(val_str) == Some("modules_and_firmware")
            });
            let parent = parents.next()?;
            if parents.next().is_some() {
                return None;
            }
            obj_get(parent, "status")
                .or_else(|| obj_get(parent, "verdict"))
                .and_then(val_str)?
        }
        _ => return None,
    };
    CheckVerdict::parse_strict(parent_status)?;
    let modules = nested(val, &["details", "modules_and_firmware"])?;
    if let Some(status) = obj_get(modules, "status") {
        if matches!(val_str(status), Some("skip" | "not_installed" | "unknown")) {
            return None;
        }
    }
    Some(modules)
}

fn parse_usb_interface_drivers(val: &Value) -> Option<Vec<UsbInterfaceDriver>> {
    let modules = driver_modules(val)?;
    let data = obj_get(modules, "usb_interface_drivers")?;
    if obj_get(data, "available").and_then(val_bool) != Some(true)
        || obj_get(data, "informational").and_then(val_bool) != Some(true)
    {
        return None;
    }
    let interfaces = obj_get(data, "interfaces").and_then(val_arr)?;
    if interfaces.len() > 512 {
        return None;
    }
    let mut result = Vec::new();
    for item in interfaces {
        let field = |name: &str| obj_get(item, name).and_then(val_str);
        let vendor = field("vendor")?;
        let product = field("product")?;
        let interface = field("interface")?;
        let interface_class = field("interface_class")?;
        let hex = |s: &str, min: usize, max: usize| {
            s.len() >= min && s.len() <= max && s.bytes().all(|b| b.is_ascii_hexdigit())
        };
        if vendor != "unknown" && !hex(vendor, 4, 4) {
            return None;
        }
        if product != "unknown" && !hex(product, 4, 4) {
            return None;
        }
        if interface_class != "unknown" && !hex(interface_class, 1, 2) {
            return None;
        }
        if interface != "unknown" {
            let (configuration, number) = interface.split_once('.')?;
            let digits =
                |s: &str| !s.is_empty() && s.len() <= 10 && s.bytes().all(|b| b.is_ascii_digit());
            if !digits(configuration) || !digits(number) {
                return None;
            }
        }
        let driver = match obj_get(item, "driver")? {
            Value::Null => None,
            Value::Str(driver) => {
                if driver.is_empty()
                    || driver.chars().count() > 128
                    || driver
                        .chars()
                        .any(|c| c.is_control() || c == '/' || c == '\\' || c == '%' || c == '&')
                    || text::clean(driver, 128) != *driver
                {
                    return None;
                }
                Some(driver.clone())
            }
            _ => return None,
        };
        if obj_get(item, "bound").and_then(val_bool) != Some(driver.is_some()) {
            return None;
        }
        result.push(UsbInterfaceDriver {
            vendor: vendor.to_ascii_lowercase(),
            product: product.to_ascii_lowercase(),
            interface: interface.to_string(),
            interface_class: interface_class.to_ascii_lowercase(),
            driver,
        });
    }
    Some(result)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PciDeviceDriver {
    pub subsystem: String,
    pub vendor: String,
    pub device: String,
    pub driver: Option<String>,
}

fn parse_pci_device_drivers(val: &Value) -> Option<Vec<PciDeviceDriver>> {
    let devices = obj_get(driver_modules(val)?, "pci_devices").and_then(val_arr)?;
    if devices.len() > 512 {
        return None;
    }
    let mut result = Vec::new();
    for item in devices {
        let field = |name: &str| obj_get(item, name).and_then(val_str);
        let subsystem = field("subsystem")?;
        if subsystem.is_empty()
            || subsystem.len() > 32
            || !subsystem
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return None;
        }
        let identifier = |name: &str| -> Option<String> {
            let value = field(name)?;
            if value.is_empty() || value == "unknown" {
                return Some("unknown".to_string());
            }
            let digits = value
                .strip_prefix("0x")
                .or_else(|| value.strip_prefix("0X"))
                .unwrap_or(value);
            if digits.len() == 4 && digits.bytes().all(|b| b.is_ascii_hexdigit()) {
                Some(format!("0x{}", digits.to_ascii_lowercase()))
            } else {
                None
            }
        };
        let vendor = identifier("vendor")?;
        let device = identifier("device")?;
        let driver = match obj_get(item, "driver")? {
            Value::Null => None,
            Value::Str(driver) => {
                if driver.is_empty()
                    || driver.chars().count() > 128
                    || driver
                        .chars()
                        .any(|c| c.is_control() || c == '/' || c == '\\' || c == '%' || c == '&')
                    || text::clean(driver, 128) != *driver
                {
                    return None;
                }
                Some(driver.clone())
            }
            _ => return None,
        };
        if obj_get(item, "bound").and_then(val_bool) != Some(driver.is_some()) {
            return None;
        }
        result.push(PciDeviceDriver {
            subsystem: subsystem.to_string(),
            vendor,
            device,
            driver,
        });
    }
    Some(result)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioCardDriver {
    pub card: String,
    pub driver: Option<String>,
}

fn parse_audio_card_drivers(val: &Value) -> Option<Vec<AudioCardDriver>> {
    let peripherals = nested(val, &["details", "peripherals"])?;
    let audio = obj_get(peripherals, "audio")?;
    for section in [peripherals, audio] {
        if let Some(status) = obj_get(section, "status") {
            if matches!(
                val_str(status),
                Some("skip" | "skipped" | "not_installed" | "unknown")
            ) {
                return None;
            }
        }
        if obj_get(section, "available").is_some_and(|v| val_bool(v) != Some(true)) {
            return None;
        }
    }
    if let Some(parent) = nested(val, &["checks", "peripherals"]) {
        let status = obj_get(parent, "status").and_then(val_str)?;
        CheckVerdict::parse_strict(status)?;
    }
    if let Some(items) = obj_get(val, "checks")
        .or_else(|| obj_get(val, "items"))
        .and_then(val_arr)
    {
        for item in items {
            if obj_get(item, "id").and_then(val_str) == Some("peripherals") {
                let status = obj_get(item, "status")
                    .or_else(|| obj_get(item, "verdict"))
                    .and_then(val_str)?;
                CheckVerdict::parse_strict(status)?;
            }
        }
    }
    let cards = obj_get(audio, "cards").and_then(val_arr)?;
    if cards.len() > 512 {
        return None;
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut result = Vec::new();
    for item in cards {
        let card = obj_get(item, "card").and_then(val_str)?;
        let number = card.strip_prefix("card")?;
        if number.is_empty() || number.len() > 10 || !number.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if !seen.insert(card) {
            return None;
        }
        let driver = match obj_get(item, "driver")? {
            Value::Null => None,
            Value::Str(driver) => {
                if driver.is_empty()
                    || driver.chars().count() > 128
                    || driver
                        .chars()
                        .any(|c| c.is_control() || c == '/' || c == '\\' || c == '%' || c == '&')
                    || text::clean(driver, 128) != *driver
                {
                    return None;
                }
                Some(driver.clone())
            }
            _ => return None,
        };
        result.push(AudioCardDriver {
            card: card.to_string(),
            driver,
        });
    }
    Some(result)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeripheralDriver {
    pub video: String,
    pub driver: Option<String>,
}

fn parse_webcam_drivers(val: &Value) -> Option<Vec<PeripheralDriver>> {
    parse_class_drivers(val, "webcams", "video")
}

fn parse_input_device_drivers(val: &Value) -> Option<Vec<PeripheralDriver>> {
    parse_class_drivers(val, "input_devices", "input")
}

fn peripheral_devices<'a>(val: &'a Value, section: &str) -> Option<&'a [Value]> {
    let peripherals = nested(val, &["details", "peripherals"])?;
    let data = obj_get(peripherals, section)?;
    if let Some(status) = obj_get(peripherals, "status") {
        if matches!(
            val_str(status),
            Some("skip" | "skipped" | "not_installed" | "unknown" | "unavailable" | "unreadable")
        ) {
            return None;
        }
    }
    if obj_get(peripherals, "available").is_some_and(|v| val_bool(v) != Some(true)) {
        return None;
    }
    let status = obj_get(data, "status").and_then(val_str)?;
    if !matches!(status, "detected" | "none_detected")
        || obj_get(data, "informational").and_then(val_bool) != Some(true)
    {
        return None;
    }
    if let Some(parent) = nested(val, &["checks", "peripherals"]) {
        let status = obj_get(parent, "status").and_then(val_str)?;
        CheckVerdict::parse_strict(status)?;
    }
    if let Some(items) = obj_get(val, "checks")
        .or_else(|| obj_get(val, "items"))
        .and_then(val_arr)
    {
        for item in items {
            if obj_get(item, "id").and_then(val_str) == Some("peripherals") {
                let status = obj_get(item, "status")
                    .or_else(|| obj_get(item, "verdict"))
                    .and_then(val_str)?;
                CheckVerdict::parse_strict(status)?;
            }
        }
    }
    let cards = obj_get(data, "devices").and_then(val_arr)?;
    if (status == "detected") == cards.is_empty() {
        return None;
    }
    if cards.len() > 512 {
        return None;
    }
    Some(cards)
}

fn parse_class_drivers(val: &Value, section: &str, prefix: &str) -> Option<Vec<PeripheralDriver>> {
    let cards = peripheral_devices(val, section)?;
    let mut seen = std::collections::BTreeSet::new();
    let mut result = Vec::new();
    for item in cards {
        let card = obj_get(item, prefix).and_then(val_str)?;
        let number = card.strip_prefix(prefix)?;
        if number.is_empty() || number.len() > 10 || !number.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if !seen.insert(card) {
            return None;
        }
        let driver = match obj_get(item, "driver")? {
            Value::Null => None,
            Value::Str(driver) => {
                if driver.is_empty()
                    || driver.chars().count() > 128
                    || driver
                        .chars()
                        .any(|c| c.is_control() || c == '/' || c == '\\' || c == '%' || c == '&')
                    || text::clean(driver, 128) != *driver
                {
                    return None;
                }
                Some(driver.clone())
            }
            _ => return None,
        };
        if let Some(bound) = obj_get(item, "bound") {
            if val_bool(bound) != Some(driver.is_some()) {
                return None;
            }
        }
        result.push(PeripheralDriver {
            video: card.to_string(),
            driver,
        });
    }
    Some(result)
}

fn parse_network_interface_drivers(val: &Value) -> Option<Vec<PeripheralDriver>> {
    let devices = peripheral_devices(val, "network_interfaces")?;
    let mut seen = std::collections::BTreeSet::new();
    let mut result = Vec::new();
    for item in devices {
        let name = obj_get(item, "interface").and_then(val_str)?;
        if name.is_empty()
            || name.len() > 15
            || matches!(name, "." | "..")
            || name
                .chars()
                .any(|c| c == '/' || c == ':' || c.is_whitespace() || c.is_control())
            || text::clean(name, 15) != name
            || !seen.insert(name)
        {
            return None;
        }
        let driver = match obj_get(item, "driver")? {
            Value::Null => None,
            Value::Str(driver) => {
                if driver.is_empty()
                    || driver.chars().count() > 128
                    || driver
                        .chars()
                        .any(|c| c.is_control() || c == '/' || c == '\\' || c == '%' || c == '&')
                    || text::clean(driver, 128) != *driver
                {
                    return None;
                }
                Some(driver.clone())
            }
            _ => return None,
        };
        if let Some(bound) = obj_get(item, "bound") {
            if val_bool(bound) != Some(driver.is_some()) {
                return None;
            }
        }
        result.push(PeripheralDriver {
            video: name.to_string(),
            driver,
        });
    }
    Some(result)
}

fn parse_storage_device_drivers(val: &Value) -> Option<Vec<PeripheralDriver>> {
    let devices = peripheral_devices(val, "storage_devices")?;
    let mut seen = std::collections::BTreeSet::new();
    let mut result = Vec::new();
    for item in devices {
        let name = obj_get(item, "disk").and_then(val_str)?;
        if name.is_empty()
            || name.len() > 64
            || matches!(name, "." | "..")
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'!' | b'+' | b'-'))
            || !seen.insert(name)
        {
            return None;
        }
        let driver = match obj_get(item, "driver")? {
            Value::Null => None,
            Value::Str(driver) => {
                if driver.is_empty()
                    || driver.chars().count() > 128
                    || driver
                        .chars()
                        .any(|c| c.is_control() || c == '/' || c == '\\' || c == '%' || c == '&')
                    || text::clean(driver, 128) != *driver
                {
                    return None;
                }
                Some(driver.clone())
            }
            _ => return None,
        };
        if let Some(bound) = obj_get(item, "bound") {
            if val_bool(bound) != Some(driver.is_some()) {
                return None;
            }
        }
        result.push(PeripheralDriver {
            video: name.to_string(),
            driver,
        });
    }
    Some(result)
}

/// Collect private storage identifiers only to keep them out of comparison rows.
fn storage_private_values(val: &Value) -> Vec<String> {
    fn collect(value: &Value, private: bool, out: &mut Vec<String>, depth: usize) {
        if depth > 16 {
            return;
        }
        match value {
            Value::Str(s) if private && !s.is_empty() && s != "<redacted>" => {
                out.push(s.to_lowercase());
            }
            Value::Int(Some(n)) if private => out.push(n.to_string()),
            Value::Arr(items) => {
                for item in items {
                    collect(item, private, out, depth.saturating_add(1));
                }
            }
            Value::Obj(entries) => {
                for (key, item) in entries {
                    let key = key.to_lowercase();
                    let sensitive = private
                        || ["serial", "label", "uuid", "wwid", "eui64", "nguid", "guid"]
                            .iter()
                            .any(|token| key.contains(token));
                    collect(item, sensitive, out, depth.saturating_add(1));
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    if let Some(data) = nested(val, &["details", "peripherals", "storage_devices"]) {
        collect(data, false, &mut out, 0);
    }
    out
}

pub fn storage_text_is_private(value: &str, private: &[&str]) -> bool {
    let lower = value.to_lowercase();
    if private
        .iter()
        .any(|secret| lower == *secret || (secret.chars().count() >= 3 && lower.contains(*secret)))
    {
        return true;
    }
    if ["serial", "label", "uuid", "wwid"]
        .iter()
        .any(|marker| lower.contains(marker))
    {
        return true;
    }
    let bytes = lower.as_bytes();
    let uuid = bytes.windows(36).any(|w| {
        w.iter().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                matches!(*b, b'-' | b'_')
            } else {
                b.is_ascii_hexdigit()
            }
        })
    });
    if uuid {
        return true;
    }
    let mut hex_run = 0usize;
    for b in bytes {
        if b.is_ascii_hexdigit() {
            hex_run = hex_run.saturating_add(1);
            if hex_run >= 12 {
                return true;
            }
        } else {
            hex_run = 0;
        }
    }
    // FAT and exFAT volume identifiers, such as two groups of four hexadecimal digits.
    lower
        .split(|c: char| !(c.is_ascii_hexdigit() || c == '-'))
        .any(|token| {
            let mut parts = token.split('-');
            match (parts.next(), parts.next(), parts.next()) {
                (Some(a), Some(b), None) => {
                    a.len() == 4
                        && b.len() == 4
                        && a.bytes().chain(b.bytes()).all(|c| c.is_ascii_hexdigit())
                }
                _ => false,
            }
        })
}

/// Collect private network values only to prevent them from appearing in comparison rows.
fn network_private_values(val: &Value) -> Vec<String> {
    fn collect(value: &Value, private: bool, out: &mut Vec<String>, depth: usize) {
        if depth > 16 {
            return;
        }
        match value {
            Value::Str(s) if private && !s.is_empty() && s != "<redacted>" => {
                out.push(s.to_lowercase());
            }
            Value::Arr(items) => {
                for item in items {
                    collect(item, private, out, depth.saturating_add(1));
                }
            }
            Value::Obj(entries) => {
                for (key, item) in entries {
                    let key = key.to_lowercase();
                    let sensitive = private
                        || matches!(key.as_str(), "address" | "addresses" | "ip" | "mac")
                        || [
                            "ssid",
                            "mac_address",
                            "hwaddr",
                            "ip_address",
                            "ipv4",
                            "ipv6",
                            "wifi_network",
                            "wi_fi_network",
                            "wireless_network",
                        ]
                        .iter()
                        .any(|token| key.contains(token));
                    collect(item, sensitive, out, depth.saturating_add(1));
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    if let Some(data) = nested(val, &["details", "peripherals", "network_interfaces"]) {
        collect(data, false, &mut out, 0);
    }
    out
}

pub fn network_text_is_private(value: &str, private: &[&str]) -> bool {
    let lower = value.to_lowercase();
    if private
        .iter()
        .any(|secret| lower == *secret || (secret.chars().count() >= 3 && lower.contains(*secret)))
    {
        return true;
    }
    if ["ssid=", "ssid:", "ssid ="]
        .iter()
        .any(|m| lower.contains(m))
    {
        return true;
    }
    let bytes = lower.as_bytes();

    // systemd can name interfaces after a MAC address, for example enx followed by 12 hex digits.
    let mut hex_run = 0usize;
    for b in bytes {
        if b.is_ascii_hexdigit() {
            hex_run = hex_run.saturating_add(1);
            if hex_run >= 12 {
                return true;
            }
        } else {
            hex_run = 0;
        }
    }
    for window in bytes.windows(17) {
        for separator in [b':', b'-', b'_', b'.'] {
            if window.iter().enumerate().all(|(i, b)| {
                if i % 3 == 2 {
                    *b == separator
                } else {
                    b.is_ascii_hexdigit()
                }
            }) {
                return true;
            }
        }
    }
    // Cisco-style dotted MAC addresses.
    for window in bytes.windows(14) {
        if window.iter().enumerate().all(|(i, b)| {
            if i == 4 || i == 9 {
                *b == b'.'
            } else {
                b.is_ascii_hexdigit()
            }
        }) {
            return true;
        }
    }
    for token in lower.split(|c: char| !(c.is_ascii_digit() || c == '.')) {
        let parts: Vec<&str> = token.split('.').collect();
        if parts.windows(4).any(|w| {
            w.iter().all(|part| {
                !part.is_empty()
                    && part.len() <= 3
                    && part.bytes().all(|b| b.is_ascii_digit())
                    && part.parse::<u16>().is_ok_and(|n| n <= 255)
            })
        }) {
            return true;
        }
    }
    lower
        .split(|c: char| !(c.is_ascii_hexdigit() || c == ':' || c == '.'))
        .any(|token| {
            let colons = token.chars().filter(|c| *c == ':').count();
            colons >= 2
                && token
                    .split(':')
                    .all(|part| part.len() <= 4 || part.contains('.'))
        })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplayConnector {
    pub connector: String,
    pub status: Option<String>,
    pub enabled: Option<bool>,
}

fn valid_display_connector(name: &str) -> bool {
    if name.len() > 128 {
        return false;
    }
    let parts: Vec<&str> = name.split('-').collect();
    if parts.len() < 3 {
        return false;
    }
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let (Some(first), Some(last)) = (parts.first(), parts.last()) else {
        return false;
    };
    let Some(card) = first.strip_prefix("card") else {
        return false;
    };
    digits(card)
        && digits(last)
        && parts
            .iter()
            .skip(1)
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric()))
}

fn parse_display_connectors(val: &Value) -> Option<Vec<DisplayConnector>> {
    let devices = peripheral_devices(val, "display_connectors")?;
    let mut seen = std::collections::BTreeSet::new();
    let mut result = Vec::new();
    for item in devices {
        let connector = obj_get(item, "connector").and_then(val_str)?;
        if !valid_display_connector(connector) || !seen.insert(connector) {
            return None;
        }
        let status = match obj_get(item, "status") {
            None | Some(Value::Null) => None,
            Some(Value::Str(s)) if s == "connected" || s == "disconnected" => Some(s.clone()),
            Some(Value::Str(s)) if s == "unknown" => None,
            _ => return None,
        };
        let enabled = match obj_get(item, "enabled") {
            None | Some(Value::Null) => None,
            Some(Value::Bool(b)) => Some(*b),
            _ => return None,
        };
        result.push(DisplayConnector {
            connector: connector.to_string(),
            status,
            enabled,
        });
    }
    Some(result)
}

/// Counts only; no device names, drivers, or other identifiers are retained.
fn parse_peripheral_summary(val: &Value) -> Vec<String> {
    let drivers = |devices: Option<Vec<PeripheralDriver>>| {
        devices.map(|devices| {
            if devices.is_empty() {
                "None detected".to_string()
            } else {
                let unbound = devices.iter().filter(|d| d.driver.is_none()).count();
                format!(
                    "{} detected, {} without a bound driver",
                    devices.len(),
                    unbound
                )
            }
        })
    };
    let displays = parse_display_connectors(val).map(|devices| {
        if devices.is_empty() {
            "None detected".to_string()
        } else {
            let connected = devices
                .iter()
                .filter(|d| d.status.as_deref() == Some("connected"))
                .count();
            let disconnected = devices
                .iter()
                .filter(|d| d.status.as_deref() == Some("disconnected"))
                .count();
            let unknown = devices.iter().filter(|d| d.status.is_none()).count();
            format!("{connected} connected, {disconnected} disconnected, {unknown} unknown")
        }
    });
    let categories = [
        ("webcams", "Webcams", drivers(parse_webcam_drivers(val))),
        (
            "input_devices",
            "Input devices",
            drivers(parse_input_device_drivers(val)),
        ),
        (
            "bluetooth",
            "Bluetooth adapters",
            drivers(parse_class_drivers(val, "bluetooth", "hci")),
        ),
        (
            "network_interfaces",
            "Network interfaces",
            drivers(parse_network_interface_drivers(val)),
        ),
        (
            "storage_devices",
            "Storage devices",
            drivers(parse_storage_device_drivers(val)),
        ),
        ("display_connectors", "Display connectors", displays),
        (
            "hid_devices",
            "HID devices",
            drivers(parse_class_drivers(val, "hid_devices", "hidraw")),
        ),
    ];
    categories
        .into_iter()
        .map(|(key, name, counts)| {
            let description =
                counts.unwrap_or_else(|| peripheral_summary_problem(val, key).to_string());
            format!("{name}: {description}")
        })
        .collect()
}

fn peripheral_summary_problem(val: &Value, key: &str) -> &'static str {
    let status_text = |status: Option<&str>| match status {
        Some("unavailable" | "not_installed") => Some("Unavailable"),
        Some("unreadable") => Some("Unreadable"),
        Some("skip" | "skipped") => Some("Skipped"),
        _ => None,
    };
    let Some(details) = obj_get(val, "details") else {
        return "Missing";
    };
    if matches!(details, Value::Null) {
        return "Missing";
    }
    if !matches!(details, Value::Obj(_)) {
        return "Unreadable";
    }
    let Some(peripherals) = obj_get(details, "peripherals") else {
        return "Missing";
    };
    if matches!(peripherals, Value::Null) {
        return "Missing";
    }
    if !matches!(peripherals, Value::Obj(_)) {
        return "Unreadable";
    }
    if let Some(problem) = status_text(obj_get(peripherals, "status").and_then(val_str)) {
        return problem;
    }
    let data = obj_get(peripherals, key);
    if let Some(problem) = data.and_then(|d| status_text(obj_get(d, "status").and_then(val_str))) {
        return problem;
    }
    if let Some(parent) = nested(val, &["checks", "peripherals"]) {
        if let Some(problem) = status_text(obj_get(parent, "status").and_then(val_str)) {
            return problem;
        }
    }
    if let Some(items) = obj_get(val, "checks")
        .or_else(|| obj_get(val, "items"))
        .and_then(val_arr)
    {
        for item in items {
            if obj_get(item, "id").and_then(val_str) == Some("peripherals") {
                let status = obj_get(item, "status").or_else(|| obj_get(item, "verdict"));
                if let Some(problem) = status_text(status.and_then(val_str)) {
                    return problem;
                }
            }
        }
    }
    match data {
        None | Some(Value::Null) => "Missing",
        Some(_) => {
            if obj_get(peripherals, "available").is_some_and(|v| val_bool(v) != Some(true)) {
                "Unavailable"
            } else {
                "Unreadable"
            }
        }
    }
}

/// Retain only counts, never the kernel log lines themselves.
fn parse_kernel_log_counts(val: &Value) -> Vec<(HardwareSubsystem, String)> {
    let Some(groups) = nested(val, &["details", "dmesg_errors", "by_subsystem"]) else {
        return Vec::new();
    };
    let mut result = Vec::new();
    for (key, name, subsystem) in [
        ("storage", "Storage", HardwareSubsystem::Storage),
        ("bluetooth", "Bluetooth", HardwareSubsystem::Network),
        ("usb", "USB", HardwareSubsystem::Input),
        ("firmware", "Firmware", HardwareSubsystem::Acpi),
    ] {
        let Some(data) = obj_get(groups, key) else {
            continue;
        };
        match val_arr(data) {
            Some(lines) if lines.iter().all(|line| val_str(line).is_some()) => {
                if !lines.is_empty() {
                    result.push((
                        subsystem,
                        format!("{name} kernel log errors: {}", lines.len()),
                    ));
                }
            }
            _ => result.push((subsystem, format!("{name} kernel log errors: Unreadable"))),
        }
    }
    result
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelLogCollection {
    pub lines: Vec<String>,
    pub partial: bool,
}

fn kernel_log_truncation(data: &Value) -> Option<Vec<String>> {
    let truncated = obj_get(data, "truncated").and_then(val_bool)?;
    let line_limit = obj_get(data, "line_limit_exceeded").and_then(val_bool)?;
    let category_limit = obj_get(data, "category_limit_exceeded").and_then(val_bool)?;
    let omitted_lines = int_value(data, "omitted_line_count")?;
    if omitted_lines < 0 {
        return None;
    }
    let Value::Obj(categories) = obj_get(data, "omitted_by_category")? else {
        return None;
    };
    let mut category_lines = Vec::new();
    let mut other = 0i64;
    let mut any_category = false;
    for (key, value) in categories {
        let Value::Int(Some(count)) = value else {
            return None;
        };
        if *count < 0 {
            return None;
        }
        if *count == 0 {
            continue;
        }
        any_category = true;
        let name = match key.as_str() {
            "gpu" => "GPU",
            "network" => "Network",
            "bluetooth" => "Bluetooth",
            "audio" => "Audio",
            "usb" => "USB",
            "power_thermal" => "Power and thermal",
            "storage" => "Storage",
            "firmware" => "Firmware",
            _ => {
                other = other.saturating_add(*count);
                continue;
            }
        };
        category_lines.push(format!("{name} {count}"));
    }
    if other > 0 {
        category_lines.push(format!("Other {other}"));
    }
    let mut lines = Vec::new();
    if truncated || line_limit || category_limit || omitted_lines > 0 || any_category {
        lines.push(
            "Some kernel log entries were omitted. Displayed kernel log counts are partial."
                .to_string(),
        );
        if omitted_lines > 0 {
            lines.push(format!(
                "Lines omitted beyond the kernel log limit: {omitted_lines}"
            ));
        } else if line_limit {
            lines.push("The kernel log line limit was exceeded.".to_string());
        }
        if !category_lines.is_empty() {
            lines.push(format!(
                "Entries omitted by category limits: {}",
                category_lines.join(", ")
            ));
        } else if category_limit {
            lines.push("A kernel log category limit was exceeded.".to_string());
        }
    }
    Some(lines)
}

fn parse_kernel_log_collection(val: &Value) -> KernelLogCollection {
    let unknown = || KernelLogCollection {
        lines: vec!["Kernel log: Collection state was not recorded in this report.".to_string()],
        partial: false,
    };
    let unreadable = || {
        KernelLogCollection {
        lines: vec![
            "Kernel log: Collection information is unreadable. Displayed kernel log counts are partial."
                .to_string(),
        ],
        partial: true,
    }
    };
    let Some(data) = nested(val, &["details", "dmesg_errors"]) else {
        return unknown();
    };
    if !matches!(data, Value::Obj(_)) {
        return unreadable();
    }
    let collection = match obj_get(data, "collection") {
        Some(value) => match val_str(value) {
            Some(value @ ("collected" | "unavailable" | "disabled")) => value,
            _ => return unreadable(),
        },
        None => match obj_get(data, "source").and_then(val_str) {
            Some("unavailable") => "unavailable",
            Some("none") => "disabled",
            Some("file" | "dmesg") => "collected",
            _ => return unknown(),
        },
    };
    match collection {
        "unavailable" => KernelLogCollection {
            lines: vec![
                "Kernel log: Unavailable or unreadable. Kernel log errors could not be checked."
                    .to_string(),
            ],
            partial: true,
        },
        "disabled" => KernelLogCollection {
            lines: vec![
                "Kernel log: Disabled. Live kernel log collection was turned off, so kernel log errors were not checked."
                    .to_string(),
            ],
            partial: true,
        },
        _ => match obj_get(data, "truncation") {
            None => KernelLogCollection {
                lines: vec![
                    "Kernel log: Collected. This report does not record whether any entries were omitted."
                        .to_string(),
                ],
                partial: false,
            },
            Some(truncation) => match kernel_log_truncation(truncation) {
                Some(lines) if lines.is_empty() => KernelLogCollection {
                    lines: vec!["Kernel log: Collected. No entries were omitted.".to_string()],
                    partial: false,
                },
                Some(mut lines) => {
                    if let Some(first) = lines.first_mut() {
                        *first = format!("Kernel log: Collected. {first}");
                    }
                    KernelLogCollection {
                        lines,
                        partial: true,
                    }
                }
                None => unreadable(),
            },
        },
    }
}

fn thermal_power_unavailable(val: &Value) -> bool {
    let status = obj_get(val, "status")
        .or_else(|| obj_get(val, "verdict"))
        .and_then(val_str);
    matches!(
        status,
        Some(
            "skip"
                | "skipped"
                | "not_installed"
                | "unknown"
                | "unavailable"
                | "unreadable"
                | "disabled"
        )
    ) || obj_get(val, "available").is_some_and(|v| val_bool(v) != Some(true))
}

struct ThermalMeasurements {
    prefix: String,
    values: Vec<String>,
}

impl ThermalMeasurements {
    fn temperature(&self, value: Option<&Value>) -> String {
        let unknown = || "Unknown".to_string();
        match value {
            Some(Value::Int(Some(n))) if *n >= -273 => format!("{n} °C"),
            Some(Value::Str(s)) if !self.prefix.is_empty() => {
                let Some(token) = s
                    .strip_prefix(&self.prefix)
                    .and_then(|i| i.parse::<usize>().ok())
                    .and_then(|i| self.values.get(i))
                else {
                    return unknown();
                };
                match token.parse::<f64>() {
                    Ok(n) if n.is_finite() && n >= -273.15 => {
                        let shown = if n == 0.0 {
                            "0".to_string()
                        } else {
                            format!("{n}")
                        };
                        if shown.len() > 32 {
                            unknown()
                        } else {
                            format!("{shown} °C")
                        }
                    }
                    _ => unknown(),
                }
            }
            _ => unknown(),
        }
    }
}

fn thermal_power_section<'a>(
    val: &'a Value,
    key: &str,
    list: &str,
    count: Option<&str>,
) -> Result<(&'a Value, &'a [Value]), &'static str> {
    let missing = "Unknown. Not recorded in this report.";
    let invalid = "Unknown. The data in this report is unreadable.";
    let unavailable = "Unknown. This information was not collected or is unavailable.";
    let details = match obj_get(val, "details") {
        None | Some(Value::Null) => return Err(missing),
        Some(d @ Value::Obj(_)) => d,
        Some(_) => return Err(invalid),
    };
    let peripherals = match obj_get(details, "peripherals") {
        None | Some(Value::Null) => return Err(missing),
        Some(p @ Value::Obj(_)) => p,
        Some(_) => return Err(invalid),
    };
    if thermal_power_unavailable(peripherals) {
        return Err(unavailable);
    }
    match obj_get(val, "checks").or_else(|| obj_get(val, "items")) {
        Some(checks @ Value::Obj(_)) => {
            if obj_get(checks, "peripherals").is_some_and(thermal_power_unavailable) {
                return Err(unavailable);
            }
        }
        Some(Value::Arr(items)) => {
            if items.iter().any(|item| {
                obj_get(item, "id").and_then(val_str) == Some("peripherals")
                    && thermal_power_unavailable(item)
            }) {
                return Err(unavailable);
            }
        }
        _ => {}
    }
    let data = match obj_get(peripherals, key) {
        None | Some(Value::Null) => return Err(missing),
        Some(d @ Value::Obj(_)) => d,
        Some(_) => return Err(invalid),
    };
    if thermal_power_unavailable(data) {
        return Err(unavailable);
    }
    let items = obj_get(data, list).and_then(val_arr).ok_or(invalid)?;
    if items.len() > 32 {
        return Err(invalid);
    }
    let present = obj_get(data, "present").and_then(val_bool).ok_or(invalid)?;
    if present == items.is_empty() {
        return Err(invalid);
    }
    if let Some(count) = count {
        if int_value(data, count) != i64::try_from(items.len()).ok() {
            return Err(invalid);
        }
    }
    Ok((data, items))
}

fn thermal_lines(val: &Value, measurements: &ThermalMeasurements) -> Vec<String> {
    let (_, zones) = match thermal_power_section(val, "thermal", "zones", Some("zone_count")) {
        Ok(data) => data,
        Err(problem) => return vec![format!("Temperatures: {problem}")],
    };
    if zones.is_empty() {
        return vec!["Temperatures: Unknown. No temperature sensors were reported.".to_string()];
    }
    let mut lines = Vec::new();
    for (index, zone) in zones.iter().enumerate() {
        let number = index.saturating_add(1);
        if !matches!(zone, Value::Obj(_)) {
            lines.push(format!("Temperature sensor {number}: Unknown"));
            continue;
        }
        let name = obj_get(zone, "zone")
            .and_then(val_str)
            .filter(|name| {
                name.strip_prefix("thermal_zone").is_some_and(|suffix| {
                    !suffix.is_empty()
                        && suffix.len() <= 10
                        && suffix.bytes().all(|b| b.is_ascii_digit())
                })
            })
            .map(str::to_string)
            .unwrap_or_else(|| format!("Sensor {number}"));
        let kind = obj_get(zone, "type")
            .and_then(val_str)
            .map(|s| safe_text(s, 64))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".to_string());
        let temperature = measurements.temperature(obj_get(zone, "temp_c"));
        lines.push(format!("Temperature, {name} ({kind}): {temperature}"));
    }
    lines
}

fn power_online(value: Option<&Value>) -> &'static str {
    match value.and_then(val_bool) {
        Some(true) => "Connected",
        Some(false) => "Not connected",
        None => "Unknown",
    }
}

fn power_supply_lines(val: &Value) -> Vec<String> {
    let invalid =
        || vec!["Power supplies: Unknown. The data in this report is unreadable.".to_string()];
    let (data, supplies) = match thermal_power_section(val, "power_supply", "supplies", None) {
        Ok(data) => data,
        Err(problem) => return vec![format!("Power supplies: {problem}")],
    };
    let kind = |s: &Value| {
        obj_get(s, "type")
            .and_then(val_str)
            .unwrap_or("unknown")
            .to_string()
    };
    let batteries = supplies.iter().filter(|s| kind(s) == "battery").count();
    if int_value(data, "battery_count") != i64::try_from(batteries).ok()
        || obj_get(data, "has_battery").and_then(val_bool) != Some(batteries > 0)
    {
        return invalid();
    }
    let uncertain = supplies.iter().any(|s| {
        !matches!(s, Value::Obj(_))
            || matches!(
                obj_get(s, "type").and_then(val_str),
                None | Some("" | "unknown")
            )
    });
    let mut lines = Vec::new();
    lines.push(match batteries {
        0 if uncertain => {
            "Batteries: Unknown. Some power supply types could not be read.".to_string()
        }
        0 => "Batteries: No battery detected.".to_string(),
        1 => "Batteries: 1 detected.".to_string(),
        n => format!("Batteries: {n} detected."),
    });
    lines.push(format!(
        "External power: {}",
        power_online(obj_get(data, "ac_online"))
    ));
    if supplies.is_empty() {
        lines.push("Power supplies: None reported.".to_string());
    }
    for (index, supply) in supplies.iter().enumerate() {
        let number = index.saturating_add(1);
        let supply_type = kind(supply);
        let label = match supply_type.as_str() {
            "battery" => "Battery",
            "mains" => "AC adapter",
            "usb" | "usb_c" | "usb_pd" | "usb_dcp" | "usb_cdp" | "usb_aca" => "USB power",
            "ups" => "Uninterruptible power supply",
            "wireless" => "Wireless power",
            _ => "Unknown type",
        };
        let status = match obj_get(supply, "status").and_then(val_str) {
            Some("charging") => "Charging",
            Some("discharging") => "Discharging",
            Some("not charging") => "Not charging",
            Some("full") => "Full",
            _ => "Unknown",
        };
        let online = obj_get(supply, "online");
        let description = match supply_type.as_str() {
            "battery" | "ups" => {
                if online.and_then(val_bool).is_some() {
                    format!("Status: {status}. Connection: {}", power_online(online))
                } else {
                    format!("Status: {status}")
                }
            }
            "mains" | "usb" | "usb_c" | "usb_pd" | "usb_dcp" | "usb_cdp" | "usb_aca" => {
                let connection = format!("Connection: {}", power_online(online));
                if obj_get(supply, "status").is_some_and(|s| !matches!(s, Value::Null)) {
                    format!("{connection}. Status: {status}")
                } else {
                    connection
                }
            }
            _ => format!("Connection: {}. Status: {status}", power_online(online)),
        };
        // Use numbered entries because device names can contain hardware identifiers.
        lines.push(format!("Power supply {number} ({label}): {description}"));
    }
    lines
}

fn parse_thermal_power(raw: &str, val: &Value) -> Vec<String> {
    let mut measurements = ThermalMeasurements {
        prefix: String::new(),
        values: Vec::new(),
    };
    let preserved;
    let source = match json::parse(raw) {
        Ok(_) => val,
        Err(_) => {
            let mut prefix = String::from("#wcos-fractional-measurement:");
            loop {
                let mut collision = false;
                let mut stack = vec![val];
                while let Some(item) = stack.pop() {
                    match item {
                        Value::Str(s) if s.starts_with(&prefix) => {
                            collision = true;
                            break;
                        }
                        Value::Arr(items) => stack.extend(items.iter()),
                        Value::Obj(entries) => stack.extend(entries.iter().map(|(_, v)| v)),
                        _ => {}
                    }
                }
                if !collision {
                    break;
                }
                prefix.push('_');
            }
            let encoded = normalize_launcher_numbers_with(raw, |token| {
                let index = measurements.values.len();
                measurements.values.push(token.to_string());
                format!("\"{prefix}{index}\"")
            });
            preserved = encoded.and_then(|text| json::parse(&text).ok());
            measurements.prefix = prefix;
            match preserved.as_ref() {
                Some(v) => v,
                None => {
                    return vec![
                        "Temperatures: Unknown. The data in this report is unreadable.".to_string(),
                        "Power supplies: Unknown. The data in this report is unreadable."
                            .to_string(),
                    ]
                }
            }
        }
    };
    let mut lines = thermal_lines(source, &measurements);
    lines.extend(power_supply_lines(source));
    lines
}

fn parse_firmware_pci_inventory(val: &Value) -> Vec<String> {
    let both = |firmware: &str, pci: &str| {
        vec![
            format!("Firmware inventory: {firmware}"),
            format!("Additional PCI devices: {pci}"),
        ]
    };
    let details = match obj_get(val, "details") {
        None | Some(Value::Null) => {
            return both(
                "Not recorded in this report.",
                "Not recorded in this report.",
            )
        }
        Some(d @ Value::Obj(_)) => d,
        Some(_) => {
            return both(
                "Unreadable. The report details are invalid.",
                "Unreadable. The report details are invalid.",
            )
        }
    };
    let modules = match obj_get(details, "modules_and_firmware") {
        None | Some(Value::Null) => {
            return both(
                "Not recorded in this report.",
                "Not recorded in this report.",
            )
        }
        Some(m @ Value::Obj(_)) => m,
        Some(_) => {
            return both(
                "Unreadable. The driver and firmware details are invalid.",
                "Unreadable. The driver and firmware details are invalid.",
            )
        }
    };

    let mut parents: Vec<&Value> = vec![modules];
    match obj_get(val, "checks").or_else(|| obj_get(val, "items")) {
        Some(checks @ Value::Obj(_)) => {
            if let Some(parent) = obj_get(checks, "modules_and_firmware") {
                parents.push(parent);
            }
        }
        Some(Value::Arr(items)) => {
            for item in items {
                if obj_get(item, "id").and_then(val_str) == Some("modules_and_firmware") {
                    parents.push(item);
                }
            }
        }
        _ => {}
    }
    for parent in parents {
        let status = obj_get(parent, "status")
            .or_else(|| obj_get(parent, "verdict"))
            .and_then(val_str);
        match status {
            Some("skip" | "skipped") => {
                return both(
                    "Skipped. The driver and firmware check was not run.",
                    "Skipped. The driver and firmware check was not run.",
                )
            }
            Some("not_installed") => {
                return both(
                    "Skipped. The driver and firmware check is not installed.",
                    "Skipped. The driver and firmware check is not installed.",
                )
            }
            Some("unknown" | "unavailable" | "unreadable") => {
                return both(
                    "Unknown. The driver and firmware check has no usable result.",
                    "Unknown. The driver and firmware check has no usable result.",
                )
            }
            _ => {}
        }
    }

    let mut lines = firmware_inventory_lines(modules);
    lines.extend(other_pci_inventory_lines(modules));
    lines
}

fn firmware_inventory_lines(modules: &Value) -> Vec<String> {
    let invalid = || {
        vec![
            "Firmware inventory: Unreadable. The inventory data in this report is invalid."
                .to_string(),
        ]
    };
    let data = match obj_get(modules, "firmware_inventory") {
        None | Some(Value::Null) => {
            return vec!["Firmware inventory: Not recorded in this report.".to_string()]
        }
        Some(d @ Value::Obj(_)) => d,
        Some(_) => return invalid(),
    };
    if obj_get(data, "informational").is_some_and(|v| val_bool(v) != Some(true)) {
        return invalid();
    }
    let Some(status) = obj_get(data, "status").and_then(val_str) else {
        return invalid();
    };
    let Some(errors) = int_value(data, "unreadable_directory_count").filter(|n| *n >= 0) else {
        return invalid();
    };
    let Some(capped) = obj_get(data, "capped").and_then(val_bool) else {
        return invalid();
    };
    let count = match obj_get(modules, "firmware_file_count") {
        None | Some(Value::Null) => None,
        Some(Value::Int(Some(n))) if *n >= 0 => Some(*n),
        Some(_) => return invalid(),
    };
    let files = |n: i64| {
        if n == 1 {
            "1 file".to_string()
        } else {
            format!("{n} files")
        }
    };
    let mut lines = Vec::new();
    match status {
        "complete" if errors == 0 && !capped => lines.push(match count {
            Some(n) => format!("Firmware inventory: Complete. {} counted.", files(n)),
            None => "Firmware inventory: Complete. The file count was not recorded.".to_string(),
        }),
        "missing" if errors == 0 && !capped => {
            lines.push("Firmware inventory: Missing. No firmware directory was found.".to_string())
        }
        "skipped" if errors == 0 && !capped => lines.push(
            "Firmware inventory: Skipped. The firmware path is a symbolic link or not a directory."
                .to_string(),
        ),
        "unreadable" => {
            let mut line = "Firmware inventory: Unreadable.".to_string();
            if errors > 0 {
                line.push_str(&format!(
                    " Directories that could not be read: {errors}."
                ));
            }
            match count {
                Some(n)
                    if !matches!(obj_get(modules, "firmware_root"), Some(Value::Null)) =>
                {
                    line.push_str(&format!(" Partial count: {}.", files(n)));
                }
                _ => line.push_str(" The number of firmware files is unknown."),
            }
            lines.push(line);
            if capped {
                lines.push(
                    "Firmware counting was also capped at the 50000-file limit.".to_string(),
                );
            }
        }
        "capped" if capped && errors == 0 => lines.push(match count {
            Some(n) => format!(
                "Firmware inventory: Capped. Counting stopped at the 50000-file limit after {}. The count is partial.",
                files(n)
            ),
            None => "Firmware inventory: Capped. Counting stopped at the 50000-file limit. The count is partial.".to_string(),
        }),
        "complete" | "missing" | "skipped" | "capped" => return invalid(),
        _ => {
            return vec![
                "Firmware inventory: Unknown. This report uses an unrecognized inventory state."
                    .to_string(),
            ]
        }
    }
    lines
}

fn other_pci_inventory_lines(modules: &Value) -> Vec<String> {
    let invalid = || {
        vec![
            "Additional PCI devices: Unreadable. The device data in this report is invalid."
                .to_string(),
        ]
    };
    let data = match obj_get(modules, "other_pci_devices") {
        None | Some(Value::Null) => {
            return vec!["Additional PCI devices: Not recorded in this report.".to_string()]
        }
        Some(d @ Value::Obj(_)) => d,
        Some(_) => return invalid(),
    };
    if obj_get(data, "informational").is_some_and(|v| val_bool(v) != Some(true)) {
        return invalid();
    }
    let status = obj_get(data, "status").and_then(val_str).unwrap_or("");
    match status {
        "unavailable" => {
            return vec![
                "Additional PCI devices: Unavailable. The PCI device directory was not found."
                    .to_string(),
            ]
        }
        "skip" | "skipped" | "not_installed" => {
            return vec!["Additional PCI devices: Skipped.".to_string()]
        }
        "detected" | "none_detected" | "unreadable" => {}
        _ => {
            return vec![
                "Additional PCI devices: Unknown. This report uses an unrecognized device state."
                    .to_string(),
            ]
        }
    }
    let Some(devices) = obj_get(data, "devices").and_then(val_arr) else {
        return invalid();
    };
    if (status == "detected" && devices.is_empty())
        || (status == "none_detected" && !devices.is_empty())
    {
        return invalid();
    }
    if status == "none_detected" {
        return vec!["Additional PCI devices: None detected.".to_string()];
    }
    if status == "unreadable" && devices.is_empty() {
        return vec![
            "Additional PCI devices: Unreadable. The PCI devices could not be read.".to_string(),
        ];
    }

    let mut groups: Vec<((String, String, String, String), usize)> = Vec::new();
    let mut indexes: std::collections::BTreeMap<(String, String, String, String), usize> =
        std::collections::BTreeMap::new();
    let mut invalid_entries = 0usize;
    let mut incomplete = false;
    for item in devices {
        let identifier = |name: &str, lengths: &[usize]| -> Option<String> {
            let value = obj_get(item, name).and_then(val_str)?;
            if value == "unknown" {
                return Some("unknown".to_string());
            }
            let lower = value.to_ascii_lowercase();
            let digits = lower.strip_prefix("0x")?;
            if lengths.contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_hexdigit()) {
                Some(lower)
            } else {
                None
            }
        };
        let parsed = (|| {
            let class = identifier("class", &[2, 4, 6])?;
            let vendor = identifier("vendor", &[4])?;
            let device = identifier("device", &[4])?;
            let driver = match (obj_get(item, "driver")?, obj_get(item, "bound")?) {
                (Value::Null, Value::Bool(false)) => "No bound driver".to_string(),
                (Value::Null, Value::Null) if status == "unreadable" => {
                    "Driver unknown".to_string()
                }
                (Value::Str(driver), Value::Bool(true)) => {
                    if driver.is_empty()
                        || driver.chars().count() > 128
                        || driver.chars().any(|c| {
                            c.is_control() || c == '/' || c == '\\' || c == '%' || c == '&'
                        })
                        || text::clean(driver, 128) != *driver
                    {
                        return None;
                    }
                    if network_text_is_private(driver, &[])
                        || storage_text_is_private(driver, &[])
                        || driver.contains('@')
                    {
                        "Driver name hidden for privacy".to_string()
                    } else {
                        format!("Driver {driver}")
                    }
                }
                _ => return None,
            };
            Some((class, vendor, device, driver))
        })();
        let Some(key) = parsed else {
            invalid_entries = invalid_entries.saturating_add(1);
            continue;
        };
        if key.0 == "unknown" || key.1 == "unknown" || key.2 == "unknown" {
            incomplete = true;
        }
        if let Some(index) = indexes.get(&key) {
            if let Some(group) = groups.get_mut(*index) {
                group.1 = group.1.saturating_add(1);
            }
        } else {
            indexes.insert(key.clone(), groups.len());
            groups.push((key, 1));
        }
    }

    let mut lines = Vec::new();
    if status == "unreadable" {
        lines.push(format!(
            "Additional PCI devices: Unreadable. Some device information could not be read. Recorded devices: {}. This list is partial.",
            devices.len()
        ));
    } else if invalid_entries > 0 || incomplete {
        lines.push(format!(
            "Additional PCI devices: Unreadable. Some device information in this report is missing or invalid. Recorded devices: {}. This list is partial.",
            devices.len()
        ));
    } else {
        lines.push(format!(
            "Additional PCI devices: {} detected.",
            devices.len()
        ));
    }
    const DISPLAY_LIMIT: usize = 64;
    let mut shown = 0usize;
    for ((class, vendor, device, driver), count) in groups.iter().take(DISPLAY_LIMIT) {
        let quantity = if *count == 1 {
            "1 device".to_string()
        } else {
            format!("{count} devices")
        };
        lines.push(format!(
            "PCI class {class}, vendor {vendor}, device {device}: {quantity}. {driver}."
        ));
        shown = shown.saturating_add(*count);
    }
    let hidden = devices
        .len()
        .saturating_sub(invalid_entries)
        .saturating_sub(shown);
    if hidden > 0 {
        lines.push(format!(
            "Additional PCI devices not displayed: {hidden}. The full list is in the saved report."
        ));
    }
    if invalid_entries > 0 {
        lines.push(format!(
            "Additional PCI device entries that could not be read: {invalid_entries}."
        ));
    }
    lines
}

// BEGIN hardware security diagnostics
const HW_CPU_NAMES: &[&str] = &[
    "gather_data_sampling",
    "ghostwrite",
    "indirect_target_selection",
    "itlb_multihit",
    "l1tf",
    "mds",
    "meltdown",
    "mmio_stale_data",
    "old_microcode",
    "reg_file_data_sampling",
    "retbleed",
    "spec_rstack_overflow",
    "spec_store_bypass",
    "spectre_v1",
    "spectre_v2",
    "spectre_v2_user",
    "srbds",
    "tsa",
    "tsx_async_abort",
    "vmscape",
];

fn hw_str<'a>(val: &'a Value, key: &str) -> Option<&'a str> {
    obj_get(val, key).and_then(val_str)
}

fn hw_reason(val: &Value) -> &'static str {
    match hw_str(val, "reason") {
        Some("missing") => "not reported",
        Some("unreadable") => "could not be read",
        Some("incomplete") => "incomplete data",
        Some("too_many_entries") => "too many entries",
        Some("unavailable") => "diagnostic unavailable",
        _ => "invalid data",
    }
}

fn hw_value(id: &str, value: &str) -> Option<(&'static str, &'static str)> {
    match (id, value) {
        ("address_space_randomization", "disabled") => Some(("warn", "Disabled")),
        ("address_space_randomization", "partial") => Some(("warn", "Partial")),
        ("address_space_randomization", "full") => Some(("pass", "Full")),
        ("kernel_pointer_restriction", "unrestricted") => Some(("warn", "Unrestricted")),
        ("kernel_pointer_restriction", "restricted") => Some(("pass", "Restricted")),
        ("kernel_pointer_restriction", "hidden") => Some(("pass", "Hidden")),
        ("ptrace_restriction", "classic") => Some(("warn", "Classic permissions only")),
        ("ptrace_restriction", "restricted") => Some(("pass", "Restricted")),
        ("ptrace_restriction", "admin_only") => Some(("pass", "Administrators only")),
        ("ptrace_restriction", "no_attach") => Some(("pass", "Attaching disabled")),
        ("kernel_lockdown", "none") => Some(("warn", "None")),
        ("kernel_lockdown", "integrity") => Some(("pass", "Integrity")),
        ("kernel_lockdown", "confidentiality") => Some(("pass", "Confidentiality")),
        ("cpu_vulnerabilities", "vulnerable") => Some(("warn", "Vulnerable")),
        ("cpu_vulnerabilities", "mitigated") => Some(("pass", "Mitigated")),
        ("cpu_vulnerabilities", "not_affected") => Some(("pass", "Not affected")),
        _ => None,
    }
}

fn hw_cpu_details(item: &Value) -> (Vec<(String, &'static str)>, i64, bool) {
    let mut details: Vec<(String, &'static str)> = Vec::new();
    let mut invalid = false;
    let entries = match obj_get(item, "vulnerabilities") {
        Some(Value::Arr(entries)) => entries.as_slice(),
        Some(_) => {
            invalid = true;
            &[]
        }
        None => &[],
    };
    if entries.len() > HW_CPU_NAMES.len() {
        invalid = true;
    }
    for entry in entries.iter().take(HW_CPU_NAMES.len()) {
        let Some(name) = hw_str(entry, "name").filter(|n| HW_CPU_NAMES.contains(n)) else {
            invalid = true;
            continue;
        };
        if details.iter().any(|(n, _)| n == name) {
            invalid = true;
            continue;
        }
        let state = match hw_str(entry, "state") {
            Some("not_affected") => "not_affected",
            Some("mitigated") => "mitigated",
            Some("vulnerable") => "vulnerable",
            Some("unknown") => "unknown",
            _ => {
                invalid = true;
                "unknown"
            }
        };
        details.push((name.to_string(), state));
    }
    let unrecognized = match obj_get(item, "unrecognized_count") {
        Some(Value::Int(Some(n))) if (0..=128).contains(n) => *n,
        Some(_) => {
            invalid = true;
            0
        }
        None => 0,
    };
    details.sort_by(|a, b| a.0.cmp(&b.0));
    (details, unrecognized, invalid)
}

/// Display only fixed categories from the optional hardware security diagnostic.
fn parse_hardware_diagnostics(raw: &str, val: &Value) -> Vec<String> {
    if obj_get(val, "hardware_diagnostics").is_none() {
        return Vec::new();
    }
    let strict;
    let data = if json::parse(raw).is_ok() {
        obj_get(val, "hardware_diagnostics")
    } else {
        strict = normalize_launcher_numbers(raw, "[]").and_then(|s| json::parse(&s).ok());
        // The returned lines own their text, so render while the parsed value lives.
        return match strict
            .as_ref()
            .and_then(|v| obj_get(v, "hardware_diagnostics"))
        {
            Some(data) => hardware_diagnostic_lines(data),
            None => hardware_diagnostic_lines(&Value::Null),
        };
    };
    hardware_diagnostic_lines(data.unwrap_or(&Value::Null))
}

fn hardware_diagnostic_lines(data: &Value) -> Vec<String> {
    let supported = hw_str(data, "schema") == Some("wcos.security_hardware_diagnostics.v1");
    let checks = if supported {
        obj_get(data, "checks").and_then(val_arr)
    } else {
        None
    };
    let mut rows = Vec::new();
    let mut cpu_rows = Vec::new();
    let mut counts = [0usize; 3];
    for (id, title) in [
        ("address_space_randomization", "Address-space randomization"),
        ("kernel_pointer_restriction", "Kernel pointer restriction"),
        ("ptrace_restriction", "Process tracing (ptrace) restriction"),
        ("kernel_lockdown", "Kernel lockdown"),
        ("cpu_vulnerabilities", "CPU mitigations"),
    ] {
        let matches: Vec<&Value> = checks
            .unwrap_or(&[])
            .iter()
            .filter(|c| hw_str(c, "id") == Some(id))
            .collect();
        let mut status = "unknown";
        let mut description = String::from("Unknown (not reported).");
        if checks.is_none() {
            description = "Unknown (invalid data).".to_string();
        } else if matches.len() > 1 {
            description = "Unknown (duplicate entries).".to_string();
        } else if let Some(item) = matches.first().copied() {
            let value = hw_str(item, "value").unwrap_or("");
            let reported = hw_str(item, "status").unwrap_or("");
            description = "Unknown (invalid data).".to_string();
            if value == "unknown" && reported == "unknown" {
                description = format!("Unknown ({}).", hw_reason(item));
            } else if let Some((expected, text)) = hw_value(id, value) {
                if reported == expected {
                    status = expected;
                    description = format!(
                        "{text} ({}).",
                        if expected == "pass" {
                            "Pass"
                        } else {
                            "Warning"
                        }
                    );
                }
            }
            if id == "cpu_vulnerabilities" {
                let (details, unrecognized, invalid) = hw_cpu_details(item);
                let has = |s: &str| details.iter().any(|(_, state)| *state == s);
                let inconsistent = invalid
                    || (status == "pass"
                        && (details.is_empty()
                            || unrecognized > 0
                            || has("unknown")
                            || has("vulnerable")
                            || (value == "not_affected" && has("mitigated"))))
                    || (status == "warn" && !has("vulnerable"));
                if status != "unknown" && inconsistent {
                    status = "unknown";
                    description = "Unknown (invalid or inconsistent data).".to_string();
                }
                for (state, text) in [
                    ("vulnerable", "Vulnerable"),
                    ("mitigated", "Mitigated"),
                    ("not_affected", "Not affected"),
                    ("unknown", "Unknown"),
                ] {
                    let names: Vec<String> = details
                        .iter()
                        .filter(|(_, s)| *s == state)
                        .map(|(n, _)| n.replace('_', " "))
                        .collect();
                    if !names.is_empty() {
                        cpu_rows.push(format!("CPU, {text}: {}", names.join(", ")));
                    }
                }
                if unrecognized > 0 {
                    cpu_rows.push(format!(
                        "CPU, unrecognized entries: {unrecognized} (Unknown)."
                    ));
                }
                if invalid {
                    cpu_rows.push("CPU details: Some entries are invalid (Unknown).".to_string());
                }
            }
        }
        let slot = match status {
            "pass" => 0,
            "warn" => 1,
            _ => 2,
        };
        if let Some(count) = counts.get_mut(slot) {
            *count = count.saturating_add(1);
        }
        rows.push(format!("{title}: {description}"));
    }
    let [pass, warn, unknown] = counts;
    let overall = if warn > 0 {
        "Warning"
    } else if unknown > 0 {
        "Unknown"
    } else {
        "Pass"
    };
    let warning_word = if warn == 1 { "warning" } else { "warnings" };
    let mut lines = vec![format!(
        "Diagnostic status: {overall}. {pass} passed, {warn} {warning_word}, {unknown} unknown."
    )];
    lines.extend(rows);
    lines.extend(cpu_rows);
    lines
}
/// Requested diagnostics that an older checker did not return are unknown.
pub fn missing_hardware_diagnostics() -> Vec<String> {
    hardware_diagnostic_lines(&Value::Obj(vec![
        (
            "schema".to_string(),
            Value::Str("wcos.security_hardware_diagnostics.v1".to_string()),
        ),
        ("checks".to_string(), Value::Arr(Vec::new())),
    ]))
}
// END hardware security diagnostics

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemCheckSummary {
    pub hardware_diagnostics: Vec<String>,
    pub firmware_pci_inventory: Vec<String>,
    pub thermal_power_inventory: Vec<String>,
    pub kernel_log_collection: KernelLogCollection,
    pub kernel_log_counts: Vec<(HardwareSubsystem, String)>,
    pub peripheral_summary: Vec<String>,
    pub display_connectors: Option<Vec<DisplayConnector>>,
    pub bluetooth_drivers: Option<Vec<PeripheralDriver>>,
    pub network_interface_drivers: Option<Vec<PeripheralDriver>>,
    pub network_private_values: Vec<String>,
    pub storage_device_drivers: Option<Vec<PeripheralDriver>>,
    pub storage_private_values: Vec<String>,
    pub webcam_drivers: Option<Vec<PeripheralDriver>>,
    pub input_device_drivers: Option<Vec<PeripheralDriver>>,
    pub audio_card_drivers: Option<Vec<AudioCardDriver>>,
    pub usb_interface_drivers: Option<Vec<UsbInterfaceDriver>>,
    pub pci_device_drivers: Option<Vec<PciDeviceDriver>>,
    pub driver_readiness: Option<DriverReadinessView>,
    pub overall: CheckVerdict,
    pub pii_scrubbed: bool,
    pub report_path: String,
    pub destination: ReportDestination,
    pub pass_count: usize,
    pub warn_count: usize,
    pub fail_count: usize,
    pub items: Vec<SystemCheckItem>,
    /// Indices of checks that were skipped or not installed.
    pub skipped_items: Vec<usize>,
    pub remediation_hints: Vec<RemediationHint>,
}

/// Build a shell-free argv to invoke `/usr/bin/wcos-system-check --json`.
/// Refuses symlinks, `..` traversal, NUL bytes, and `/dev|/proc|/sys` paths.
pub fn system_check_run_argv(
    bin_path: &str,
    out_dir: Option<&Path>,
) -> Result<Vec<String>, String> {
    let bin = validate_safe_local_path(Path::new(bin_path), "system-check binary")?;
    let mut argv = vec![bin, "--json".to_string()];
    if let Some(dir) = out_dir {
        let safe_dir = validate_safe_local_path(dir, "out-dir")?;
        argv.push("--out-dir".to_string());
        argv.push(safe_dir);
    }
    Ok(argv)
}

/// Fail-closed pre-run gate: refuses to build execution argv unless the user
/// has explicitly confirmed the Privacy & Trust popup.
pub fn authorized_system_check_argv(
    consent: SystemCheckConsentStage,
    bin_path: &str,
    out_dir: Option<&Path>,
) -> Result<Vec<String>, String> {
    if consent != SystemCheckConsentStage::Confirmed {
        return Err(
            "user must confirm Privacy & Trust popup before running system check".to_string(),
        );
    }
    system_check_run_argv(bin_path, out_dir)
}

/// Add the optional hardware security diagnostic only after pre-run consent.
pub fn authorized_hardware_diagnostics_argv(
    consent: SystemCheckConsentStage,
    bin_path: &str,
    out_dir: Option<&Path>,
    include_hardware: bool,
) -> Result<Vec<String>, String> {
    let mut argv = authorized_system_check_argv(consent, bin_path, out_dir)?;
    if include_hardware {
        argv.push("--hardware-diagnostics".to_string());
    }
    Ok(argv)
}

/// A plain-language suggestion produced by the System Check launcher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemediationHint {
    pub subsystem: String,
    pub severity: String,
    pub hint: String,
}

impl RemediationHint {
    pub fn display_text(&self) -> String {
        let severity = match self.severity.as_str() {
            "fail" => "FAIL",
            "warn" => "WARN",
            _ => "INFO",
        };
        format!("[{}] {}: {}", severity, self.subsystem, self.hint)
    }
}

fn safe_text(raw: &str, max: usize) -> String {
    text::clean(&text::scrub_user_path(raw), max)
}

fn nested<'a>(val: &'a Value, keys: &[&str]) -> Option<&'a Value> {
    let mut current = val;
    for key in keys {
        current = obj_get(current, key)?;
    }
    Some(current)
}

fn worst_verdict(a: CheckVerdict, b: CheckVerdict) -> CheckVerdict {
    match (a, b) {
        (CheckVerdict::Fail, _) | (_, CheckVerdict::Fail) => CheckVerdict::Fail,
        (CheckVerdict::Warn, _) | (_, CheckVerdict::Warn) => CheckVerdict::Warn,
        _ => CheckVerdict::Pass,
    }
}

fn valid_measurement(token: &str) -> bool {
    let mut chars = token.chars().peekable();
    if chars.peek() == Some(&'-') {
        chars.next();
    }
    match chars.next() {
        Some('0') => {}
        Some('1'..='9') => {
            while matches!(chars.peek(), Some('0'..='9')) {
                chars.next();
            }
        }
        _ => return false,
    }
    let mut fractional = false;
    if chars.peek() == Some(&'.') {
        chars.next();
        fractional = true;
        if !matches!(chars.peek(), Some('0'..='9')) {
            return false;
        }
        while matches!(chars.peek(), Some('0'..='9')) {
            chars.next();
        }
    }
    if matches!(chars.peek(), Some('e' | 'E')) {
        chars.next();
        fractional = true;
        if matches!(chars.peek(), Some('+' | '-')) {
            chars.next();
        }
        if !matches!(chars.peek(), Some('0'..='9')) {
            return false;
        }
        while matches!(chars.peek(), Some('0'..='9')) {
            chars.next();
        }
    }
    if !fractional || chars.peek().is_some() {
        return false;
    }
    token.parse::<f64>().map(f64::is_finite).unwrap_or(false)
}

/// The launcher writes fractional disk and temperature measurements, which the
/// shared integer-only reader refuses. Replace only valid fractional numbers
/// outside strings; the shared reader still checks the rest of the document,
/// including duplicate keys. Measurements are not used to determine verdicts.
fn normalize_launcher_measurements(raw: &str) -> Option<String> {
    normalize_launcher_numbers(raw, "0")
}

fn normalize_launcher_numbers(raw: &str, replacement: &str) -> Option<String> {
    normalize_launcher_numbers_with(raw, |_| replacement.to_string())
}

fn normalize_launcher_numbers_with(
    raw: &str,
    mut replacement: impl FnMut(&str) -> String,
) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    let mut in_string = false;
    let mut escaped = false;
    let mut changed = false;
    while let Some(c) = chars.next() {
        if in_string {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
        } else if c == '"' {
            in_string = true;
            out.push(c);
        } else if c == '-' || c.is_ascii_digit() {
            let mut token = String::new();
            token.push(c);
            while let Some(&next) = chars.peek() {
                if next.is_ascii_alphanumeric() || matches!(next, '.' | '+' | '-' | '_') {
                    token.push(next);
                    chars.next();
                } else {
                    break;
                }
            }
            if token.contains(['.', 'e', 'E']) {
                if !valid_measurement(&token) {
                    return None;
                }
                out.push_str(&replacement(&token));
                changed = true;
            } else {
                out.push_str(&token);
            }
        } else {
            out.push(c);
        }
    }
    if changed {
        Some(out)
    } else {
        None
    }
}

fn parse_remediation_hints(val: &Value) -> Result<Vec<RemediationHint>, String> {
    let Some(raw) = obj_get(val, "remediation_hints") else {
        return Ok(Vec::new());
    };
    let rows = val_arr(raw).ok_or_else(|| "remediation_hints must be an array".to_string())?;
    if rows.len() > MAX_CHECK_ITEMS {
        return Err(format!(
            "too many remediation hints (max {MAX_CHECK_ITEMS})"
        ));
    }
    let mut hints = Vec::with_capacity(rows.len());
    for row in rows {
        let subsystem = obj_get(row, "subsystem")
            .and_then(val_str)
            .ok_or_else(|| "remediation hint missing subsystem".to_string())?;
        let severity = obj_get(row, "severity")
            .and_then(val_str)
            .ok_or_else(|| "remediation hint missing severity".to_string())?;
        let hint = obj_get(row, "hint")
            .and_then(val_str)
            .ok_or_else(|| "remediation hint missing text".to_string())?;
        let severity = match severity {
            "info" => "info",
            "warn" | "warning" => "warn",
            "fail" | "error" => "fail",
            _ => return Err("remediation hint has unknown severity".to_string()),
        };
        let subsystem = safe_text(subsystem, 48);
        let hint = safe_text(hint, 600);
        if subsystem.is_empty() || hint.is_empty() {
            return Err("remediation hint is empty".to_string());
        }
        hints.push(RemediationHint {
            subsystem,
            severity: severity.to_string(),
            hint,
        });
    }
    Ok(hints)
}

fn check_launcher_privacy(val: &Value) -> Result<(), String> {
    match val {
        Value::Obj(entries) => {
            for (key, value) in entries {
                let refused = match key.as_str() {
                    "pii_scrubbed" | "offline_only" => val_bool(value) != Some(true),
                    "telemetry_enabled" => val_bool(value) != Some(false),
                    _ => false,
                };
                if refused {
                    return Err(format!("refusing report with invalid {key} flag"));
                }
                check_launcher_privacy(value)?;
            }
        }
        Value::Arr(items) => {
            for item in items {
                check_launcher_privacy(item)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn launcher_verdict(raw: &str) -> Option<CheckVerdict> {
    match raw {
        "skip" | "not_installed" => Some(CheckVerdict::Warn),
        _ => CheckVerdict::parse_strict(raw),
    }
}

fn detail_item(
    items: &mut Vec<SystemCheckItem>,
    subsystem: &str,
    title: &str,
    verdict: CheckVerdict,
    detail: String,
) {
    items.push(SystemCheckItem {
        id: format!("{subsystem}-details"),
        category: "Hardware".to_string(),
        title: title.to_string(),
        verdict,
        detail: safe_text(&detail, 180),
    });
}

fn optional_object<'a>(val: &'a Value, key: &str) -> Result<Option<&'a Value>, String> {
    match obj_get(val, key) {
        None => Ok(None),
        Some(v @ Value::Obj(_)) => Ok(Some(v)),
        Some(_) => Err(format!("{key} must be an object")),
    }
}

fn int_value(val: &Value, key: &str) -> Option<i64> {
    match obj_get(val, key) {
        Some(Value::Int(Some(n))) => Some(*n),
        _ => None,
    }
}

fn add_launcher_details(val: &Value, items: &mut Vec<SystemCheckItem>) -> Result<(), String> {
    let Some(details) = optional_object(val, "details")? else {
        return Ok(());
    };
    let hw = nested(details, &["hw_report", "sections", "hwcheck"])
        .or_else(|| nested(details, &["hw_report", "hwcheck"]));
    if let Some(hw) = hw {
        for (key, subsystem, title) in [
            ("gpus", "gpu", "Graphics hardware"),
            ("disk", "storage", "Storage space"),
            ("evdev", "input", "Input devices"),
            ("firmware", "acpi", "System firmware"),
        ] {
            if let Some(section) = optional_object(hw, key)? {
                let status = obj_get(section, "status")
                    .and_then(val_str)
                    .ok_or_else(|| format!("{key} details missing status"))?;
                let verdict = launcher_verdict(status)
                    .ok_or_else(|| format!("{key} details have unknown status"))?;
                let detail = match key {
                    "gpus" => format!(
                        "Graphics devices detected: {}",
                        int_value(section, "count").unwrap_or(0)
                    ),
                    "evdev" => format!(
                        "Input devices detected: {}",
                        int_value(section, "event_nodes").unwrap_or(0)
                    ),
                    "disk" => match verdict {
                        CheckVerdict::Pass => "Enough storage space is available.".to_string(),
                        _ => "Storage space needs attention.".to_string(),
                    },
                    _ => format!(
                        "Firmware mode: {}",
                        obj_get(section, "mode")
                            .and_then(val_str)
                            .unwrap_or("unknown")
                    ),
                };
                detail_item(items, subsystem, title, verdict, detail);
            }
        }
    }

    if let Some(peripherals) = optional_object(details, "peripherals")? {
        if let Some(audio) = optional_object(peripherals, "audio")? {
            let present = obj_get(audio, "present")
                .and_then(val_bool)
                .ok_or_else(|| "audio details missing presence flag".to_string())?;
            let count = int_value(audio, "card_count").unwrap_or(0);
            detail_item(
                items,
                "audio",
                "Audio devices",
                if present {
                    CheckVerdict::Pass
                } else {
                    CheckVerdict::Warn
                },
                if present {
                    format!("Audio devices detected: {count}")
                } else {
                    "No audio device was detected.".to_string()
                },
            );
        }
        if let Some(rfkill) = optional_object(peripherals, "rfkill")? {
            let hard = int_value(rfkill, "hard_blocked_count").unwrap_or(0);
            let soft = int_value(rfkill, "soft_blocked_count").unwrap_or(0);
            if hard > 0 || soft > 0 {
                detail_item(
                    items,
                    "network",
                    "Wireless radios",
                    CheckVerdict::Warn,
                    "One or more wireless radios are blocked.".to_string(),
                );
            }
        }
    }

    if let Some(modules) = optional_object(details, "modules_and_firmware")? {
        if let Some(devices) = obj_get(modules, "pci_devices") {
            let devices =
                val_arr(devices).ok_or_else(|| "pci_devices must be an array".to_string())?;
            for (subsystem, title) in [
                ("gpu", "Graphics drivers"),
                ("network", "Network drivers"),
                ("audio", "Audio drivers"),
                ("storage", "Storage drivers"),
            ] {
                let mut total = 0usize;
                let mut unbound = 0usize;
                for device in devices {
                    if !matches!(device, Value::Obj(_)) {
                        return Err("PCI device must be an object".to_string());
                    }
                    if obj_get(device, "subsystem").and_then(val_str) == Some(subsystem) {
                        total = total.saturating_add(1);
                        let bound = obj_get(device, "bound")
                            .and_then(val_bool)
                            .ok_or_else(|| "PCI device missing driver status".to_string())?;
                        if !bound {
                            unbound = unbound.saturating_add(1);
                        }
                    }
                }
                if total > 0 {
                    detail_item(
                        items,
                        subsystem,
                        title,
                        if unbound > 0 {
                            CheckVerdict::Warn
                        } else {
                            CheckVerdict::Pass
                        },
                        if unbound > 0 {
                            format!("{unbound} of {total} devices have no driver.")
                        } else {
                            format!("Devices with a driver: {total}.")
                        },
                    );
                }
            }
        }
    }

    if let Some(groups) = nested(details, &["dmesg_errors", "by_subsystem"]) {
        let Value::Obj(groups) = groups else {
            return Err("kernel log subsystem details must be an object".to_string());
        };
        for (key, lines) in groups {
            let lines =
                val_arr(lines).ok_or_else(|| "kernel log errors must be an array".to_string())?;
            let subsystem = match key.as_str() {
                "gpu" => "gpu",
                "network" => "network",
                "audio" => "audio",
                "power_thermal" => "acpi",
                _ => continue,
            };
            if !lines.is_empty() {
                detail_item(
                    items,
                    subsystem,
                    "Kernel log",
                    CheckVerdict::Warn,
                    format!(
                        "Kernel log errors reported: {}{}",
                        lines.len(),
                        if parse_kernel_log_collection(val).partial {
                            " (partial)"
                        } else {
                            ""
                        }
                    ),
                );
            }
        }
    }
    Ok(())
}

/// Adapt the object-shaped `checks` written by `/usr/bin/wcos-system-check`.
fn adapt_launcher_report(
    val: &Value,
    checks: &[(String, Value)],
) -> Result<SystemCheckSummary, String> {
    if obj_get(val, "schema").and_then(val_str) != Some("wcos-system-check-v1") {
        return Err("unsupported system check report schema".to_string());
    }
    if obj_get(val, "offline_only").and_then(val_bool) != Some(true) {
        return Err("offline_only must be true".to_string());
    }
    if obj_get(val, "telemetry_enabled").and_then(val_bool) != Some(false) {
        return Err("telemetry_enabled must be false".to_string());
    }
    if obj_get(val, "pii_scrubbed").and_then(val_bool) != Some(true) {
        return Err("refusing report that is not PII-scrubbed".to_string());
    }
    check_launcher_privacy(val)?;
    if obj_get(val, "items").is_some() {
        return Err("ambiguous system check report".to_string());
    }
    if checks.is_empty() {
        return Err("system check report contains no checks".to_string());
    }
    if checks.len() > MAX_CHECK_ITEMS {
        return Err(format!("too many check items (max {MAX_CHECK_ITEMS})"));
    }
    let path = obj_get(val, "report_path")
        .or_else(|| obj_get(val, "bundle_dir"))
        .and_then(val_str)
        .ok_or_else(|| "missing report_path".to_string())?;
    let safe_path = validate_safe_local_path(Path::new(path), "report_path")?;
    let destination = match obj_get(val, "persistence") {
        None => classify_report_destination(Path::new(&safe_path)),
        Some(p) => match val_str(p) {
            Some("usb") => ReportDestination::UsbPartition,
            Some("desktop") => ReportDestination::Desktop,
            Some("tmp") => ReportDestination::TempFallback,
            Some("explicit") => classify_report_destination(Path::new(&safe_path)),
            _ => return Err("unknown report persistence".to_string()),
        },
    };

    let mut items = Vec::new();
    let mut skipped_items = Vec::new();
    for (key, row) in checks {
        if key.trim().is_empty() || !matches!(row, Value::Obj(_)) {
            return Err("launcher check must be a named object".to_string());
        }
        let status = obj_get(row, "status")
            .and_then(val_str)
            .ok_or_else(|| "launcher check missing status".to_string())?;
        let verdict = if key == "boot_information" && status == "unknown" {
            Some(CheckVerdict::Warn)
        } else {
            launcher_verdict(status)
        }
        .ok_or_else(|| "launcher check has unknown status".to_string())?;
        let (category, title) = match key.as_str() {
            "hw_report" => ("Hardware", "Hardware report"),
            "hw_preflight" => ("Hardware", "Hardware readiness"),
            "display_caps" => ("Hardware", "Display capabilities"),
            "sleep_check" => ("ACPI", "Sleep and power"),
            "modules_and_firmware" => ("Hardware", "Drivers and firmware"),
            "dmesg_errors" => ("System", "Kernel log"),
            "compat_check" => ("Compatibility", "Windows app compatibility"),
            "security_check" => ("Security", "Security"),
            "boot_information" => ("System", "Boot information"),
            _ => ("System", key.as_str()),
        };
        let mut detail = match obj_get(row, "summary")
            .or_else(|| obj_get(row, "detail"))
            .or_else(|| obj_get(row, "error"))
        {
            None => String::new(),
            Some(Value::Str(s)) => safe_text(s, 180),
            Some(_) => return Err("launcher check summary must be text".to_string()),
        };
        if key == "boot_information" && matches!(status, "warn" | "unknown") {
            let text = |paths: &[&str]| nested(val, paths).and_then(val_str);
            let hw_denied = [
                &["details", "hw_report", "sections", "ab_rollback"][..],
                &["details", "hw_report", "ab_rollback"][..],
            ]
            .iter()
            .any(|path| {
                nested(val, path).is_some_and(|section| {
                    obj_get(section, "status").and_then(val_str) == Some("unknown")
                        && obj_get(section, "reason").and_then(val_str) == Some("permission_denied")
                })
            });
            let driver_denied = text(&["details", "ab_driver_readiness", "status"]) == Some("warn")
                && text(&["details", "ab_driver_readiness", "readiness"]) == Some("unknown")
                && text(&["details", "ab_driver_readiness", "reason"]) == Some("permission_denied");
            if status == "unknown" {
                if detail != UNREADABLE_BOOT_MESSAGE {
                    detail = if detail.trim().is_empty() {
                        "Unknown: Boot information could not be read.".to_string()
                    } else {
                        safe_text(&format!("Unknown: {detail}"), 180)
                    };
                }
            } else if detail != UNREADABLE_BOOT_MESSAGE && (hw_denied || driver_denied) {
                detail = UNREADABLE_BOOT_MESSAGE.to_string();
            }
        }
        if matches!(status, "skip" | "not_installed") {
            skipped_items.push(items.len());
            detail = safe_text(&format!("This check did not run. {detail}"), 180);
        }
        let id = safe_text(key, 64);
        items.push(SystemCheckItem {
            id,
            category: category.to_string(),
            title: safe_text(title, 96),
            verdict,
            detail,
        });
    }
    add_launcher_details(val, &mut items)?;
    // Hardware detail sections can also report that a check did not run.
    if let Some(hw) = nested(val, &["details", "hw_report", "sections", "hwcheck"])
        .or_else(|| nested(val, &["details", "hw_report", "hwcheck"]))
    {
        let mut index = checks.len();
        for key in ["gpus", "disk", "evdev", "firmware"] {
            if let Some(section) = optional_object(hw, key)? {
                if matches!(
                    obj_get(section, "status").and_then(val_str),
                    Some("skip" | "not_installed")
                ) {
                    skipped_items.push(index);
                }
                index = index.saturating_add(1);
            }
        }
    }
    if items.len() > MAX_CHECK_ITEMS {
        return Err(format!("too many check items (max {MAX_CHECK_ITEMS})"));
    }

    let mut overall = match obj_get(val, "overall_status") {
        None => CheckVerdict::Pass,
        Some(v) => val_str(v)
            .and_then(CheckVerdict::parse_strict)
            .ok_or_else(|| "unknown overall status".to_string())?,
    };
    let mut pass_count = 0usize;
    let mut warn_count = 0usize;
    let mut fail_count = 0usize;
    for item in &items {
        overall = worst_verdict(overall, item.verdict);
        match item.verdict {
            CheckVerdict::Pass => pass_count = pass_count.saturating_add(1),
            CheckVerdict::Warn if item.is_unknown_boot_information() => {}
            CheckVerdict::Warn => warn_count = warn_count.saturating_add(1),
            CheckVerdict::Fail => fail_count = fail_count.saturating_add(1),
        }
    }
    let driver_readiness = driver_readiness::from_report(val);
    if driver_readiness.as_ref().is_some_and(|d| d.needs_attention) {
        overall = worst_verdict(overall, CheckVerdict::Warn);
    }
    Ok(SystemCheckSummary {
        usb_interface_drivers: parse_usb_interface_drivers(val),
        pci_device_drivers: parse_pci_device_drivers(val),
        audio_card_drivers: parse_audio_card_drivers(val),
        webcam_drivers: parse_webcam_drivers(val),
        input_device_drivers: parse_input_device_drivers(val),
        display_connectors: parse_display_connectors(val),
        bluetooth_drivers: parse_class_drivers(val, "bluetooth", "hci"),
        network_interface_drivers: parse_network_interface_drivers(val),
        network_private_values: network_private_values(val),
        storage_device_drivers: parse_storage_device_drivers(val),
        storage_private_values: storage_private_values(val),
        kernel_log_collection: parse_kernel_log_collection(val),
        kernel_log_counts: parse_kernel_log_counts(val),
        peripheral_summary: parse_peripheral_summary(val),
        firmware_pci_inventory: parse_firmware_pci_inventory(val),
        thermal_power_inventory: Vec::new(),
        hardware_diagnostics: Vec::new(),
        driver_readiness,
        overall,
        pii_scrubbed: true,
        report_path: safe_text(&safe_path, 240),
        destination,
        pass_count,
        warn_count,
        fail_count,
        items,
        skipped_items,
        remediation_hints: parse_remediation_hints(val)?,
    })
}

/// Strictly parse a `wcos-system-check` JSON report (fail-closed).
pub fn parse_system_check_report_json(raw: &str) -> Result<SystemCheckSummary, String> {
    if raw.trim().is_empty() || raw.len() > MAX_REPORT_JSON_BYTES || raw.contains('\0') {
        return Err("system check report exceeds size limit".to_string());
    }
    let val = match json::parse(raw) {
        Ok(val) => val,
        Err(_) => {
            let normalized = normalize_launcher_measurements(raw)
                .ok_or_else(|| "invalid system check report JSON".to_string())?;
            let val = json::parse(&normalized)
                .map_err(|_| "invalid system check report JSON".to_string())?;
            if !matches!(obj_get(&val, "checks"), Some(Value::Obj(_))) {
                return Err("invalid system check report JSON".to_string());
            }
            val
        }
    };
    if obj_get(&val, "telemetry_enabled").and_then(val_bool) == Some(true) {
        return Err("telemetry_enabled must be false".to_string());
    }
    let pii_scrubbed = obj_get(&val, "pii_scrubbed")
        .and_then(val_bool)
        .ok_or_else(|| "missing pii_scrubbed flag".to_string())?;
    if !pii_scrubbed {
        return Err("refusing report that is not PII-scrubbed".to_string());
    }
    if let Some(Value::Obj(checks)) = obj_get(&val, "checks") {
        let mut summary = adapt_launcher_report(&val, checks)?;
        summary.hardware_diagnostics = parse_hardware_diagnostics(raw, &val);
        summary.thermal_power_inventory = parse_thermal_power(raw, &val);
        // Fractional measurements are normalized to zero for the rest of the report.
        // No inventory field accepts an array, so use one to mark invalid fractions.
        if json::parse(raw).is_err() {
            summary.firmware_pci_inventory = match normalize_launcher_numbers(raw, "[]")
                .and_then(|text| json::parse(&text).ok())
            {
                Some(strict) => parse_firmware_pci_inventory(&strict),
                None => vec![
                    "Firmware inventory: Unreadable. The inventory data in this report is invalid."
                        .to_string(),
                    "Additional PCI devices: Unreadable. The device data in this report is invalid."
                        .to_string(),
                ],
            };
        }
        return Ok(summary);
    }
    let report_path_raw = obj_get(&val, "report_path")
        .or_else(|| obj_get(&val, "bundle_dir"))
        .and_then(val_str)
        .ok_or_else(|| "missing report_path".to_string())?;
    let safe_report_path = validate_safe_local_path(Path::new(report_path_raw), "report_path")?;
    let destination = classify_report_destination(Path::new(&safe_report_path));

    let raw_items = obj_get(&val, "checks")
        .or_else(|| obj_get(&val, "items"))
        .and_then(val_arr)
        .ok_or_else(|| "missing checks array".to_string())?;
    if raw_items.len() > MAX_CHECK_ITEMS {
        return Err(format!("too many check items (max {MAX_CHECK_ITEMS})"));
    }

    let mut items = Vec::with_capacity(raw_items.len());
    let mut pass_count = 0usize;
    let mut warn_count = 0usize;
    let mut fail_count = 0usize;

    for (idx, row) in raw_items.iter().enumerate() {
        let verdict_str = obj_get(row, "status")
            .or_else(|| obj_get(row, "verdict"))
            .and_then(val_str)
            .ok_or_else(|| format!("check {idx} missing status"))?;
        let verdict = CheckVerdict::parse_strict(verdict_str)
            .ok_or_else(|| format!("check {idx} has unknown status: {verdict_str}"))?;
        match verdict {
            CheckVerdict::Pass => pass_count = pass_count.saturating_add(1),
            CheckVerdict::Warn => warn_count = warn_count.saturating_add(1),
            CheckVerdict::Fail => fail_count = fail_count.saturating_add(1),
        }
        items.push(SystemCheckItem {
            id: text::clean(obj_get(row, "id").and_then(val_str).unwrap_or("check"), 64),
            category: text::clean(
                obj_get(row, "category")
                    .and_then(val_str)
                    .unwrap_or("System"),
                48,
            ),
            title: text::clean(
                obj_get(row, "title")
                    .or_else(|| obj_get(row, "name"))
                    .and_then(val_str)
                    .unwrap_or("Check"),
                96,
            ),
            verdict,
            detail: text::clean(
                obj_get(row, "detail")
                    .or_else(|| obj_get(row, "summary"))
                    .and_then(val_str)
                    .unwrap_or(""),
                180,
            ),
        });
    }

    let overall = if fail_count > 0 {
        CheckVerdict::Fail
    } else if warn_count > 0 {
        CheckVerdict::Warn
    } else {
        CheckVerdict::Pass
    };

    let driver_readiness = driver_readiness::from_report(&val);
    let overall = if driver_readiness.as_ref().is_some_and(|d| d.needs_attention) {
        worst_verdict(overall, CheckVerdict::Warn)
    } else {
        overall
    };
    Ok(SystemCheckSummary {
        usb_interface_drivers: parse_usb_interface_drivers(&val),
        pci_device_drivers: parse_pci_device_drivers(&val),
        audio_card_drivers: parse_audio_card_drivers(&val),
        webcam_drivers: parse_webcam_drivers(&val),
        input_device_drivers: parse_input_device_drivers(&val),
        display_connectors: parse_display_connectors(&val),
        bluetooth_drivers: parse_class_drivers(&val, "bluetooth", "hci"),
        network_interface_drivers: parse_network_interface_drivers(&val),
        network_private_values: network_private_values(&val),
        storage_device_drivers: parse_storage_device_drivers(&val),
        storage_private_values: storage_private_values(&val),
        kernel_log_collection: parse_kernel_log_collection(&val),
        kernel_log_counts: parse_kernel_log_counts(&val),
        peripheral_summary: parse_peripheral_summary(&val),
        firmware_pci_inventory: parse_firmware_pci_inventory(&val),
        thermal_power_inventory: parse_thermal_power(raw, &val),
        hardware_diagnostics: parse_hardware_diagnostics(raw, &val),
        driver_readiness,
        overall,
        pii_scrubbed,
        report_path: text::clean(&safe_report_path, 240),
        destination,
        pass_count,
        warn_count,
        fail_count,
        items,
        skipped_items: Vec::new(),
        remediation_hints: parse_remediation_hints(&val)?,
    })
}

/// Location metadata from the report just printed by the local checker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreshReportLocation {
    pub bundle_dir: PathBuf,
    pub persistence: String,
    pub bundle_name: String,
}

pub fn fresh_report_location(raw: &str) -> Result<FreshReportLocation, String> {
    parse_system_check_report_json(raw)?;
    let val = match json::parse(raw) {
        Ok(v) => v,
        Err(_) => {
            let normalized = normalize_launcher_measurements(raw)
                .ok_or_else(|| "invalid system check report JSON".to_string())?;
            json::parse(&normalized).map_err(|_| "invalid system check report JSON".to_string())?
        }
    };
    if obj_get(&val, "schema").and_then(val_str) != Some("wcos-system-check-v1")
        || !matches!(obj_get(&val, "checks"), Some(Value::Obj(_)))
    {
        return Err("The local checker didn't return a new System Check report.".to_string());
    }
    let field = |key: &str| {
        obj_get(&val, key)
            .and_then(val_str)
            .ok_or_else(|| format!("The new System Check report is missing {key}."))
    };
    let timestamp = field("timestamp_utc")?;
    if timestamp.len() != 16
        || !timestamp.ends_with('Z')
        || !timestamp
            .chars()
            .all(|c| c.is_ascii_digit() || c == 'T' || c == 'Z')
    {
        return Err("The new System Check report has an invalid timestamp.".to_string());
    }
    Ok(FreshReportLocation {
        bundle_dir: PathBuf::from(field("bundle_dir")?),
        persistence: field("persistence")?.to_string(),
        bundle_name: format!("wcos-system-check-{timestamp}"),
    })
}

/// Read the saved report produced by this run. Only a file identical to the
/// checker's output is accepted, so an older or modified report is never shown.
pub fn read_fresh_report(
    raw: &str,
    candidates: &[PathBuf],
) -> Result<(PathBuf, SystemCheckSummary), String> {
    let expected = fresh_report_location(raw)?;
    let mut paths = vec![expected.bundle_dir.join("report.json")];
    for base in candidates {
        let path = base.join(&expected.bundle_name).join("report.json");
        if !paths.contains(&path) {
            paths.push(path);
        }
    }
    for path in paths {
        if validate_safe_local_path(&path, "report file").is_err() {
            continue;
        }
        let Ok(file) = OpenOptions::new()
            .read(true)
            .custom_flags(0x20000 | 0x800 | 0x80000)
            .open(&path)
        else {
            continue;
        };
        let Ok(meta) = file.metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let mut saved = String::new();
        let limit = u64::try_from(MAX_REPORT_JSON_BYTES)
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        if file.take(limit).read_to_string(&mut saved).is_err()
            || saved.len() > MAX_REPORT_JSON_BYTES
        {
            continue;
        }
        if saved.trim_end_matches('\n') == raw.trim_end_matches('\n') {
            let summary = parse_system_check_report_json(&saved)?;
            return Ok((path, summary));
        }
    }
    Err(
        "The new System Check report couldn't be read from local storage. Run System Check again."
            .to_string(),
    )
}

/// Safely read and parse a local `report.json` file (refuses symlinks, non-regular files,
/// traversal, `/dev|/proc|/sys`, and oversized files).
/// Check whether a USB/local System Check report directory is writable without leaving partial files.
pub fn check_report_dir_writable(dir: &Path) -> Result<(), &'static str> {
    if validate_safe_local_path(dir, "report directory").is_err() {
        return Err(
            "Report directory is not a safe local folder. Falling back to Desktop or /tmp.",
        );
    }
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return Err("Report directory is not available. Falling back to Desktop or /tmp.");
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(
            "Report directory is not a safe local folder. Falling back to Desktop or /tmp.",
        );
    }
    if (meta.permissions().mode() & 0o222) == 0 {
        return Err(
            "That folder is not writable. Saving your System Check report to Desktop or /tmp instead.",
        );
    }
    const O_NOFOLLOW_LOCAL: i32 = 0x20000;
    const O_CLOEXEC_LOCAL: i32 = 0x80000;
    const O_NOCTTY_LOCAL: i32 = 0x100;
    let probe = dir.join(format!(".wcos-syscheck-probe.{}", std::process::id()));
    let _ = fs::remove_file(&probe);
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(O_NOFOLLOW_LOCAL | O_CLOEXEC_LOCAL | O_NOCTTY_LOCAL)
        .open(&probe)
    {
        Ok(f) => {
            drop(f);
            let _ = fs::remove_file(&probe);
            Ok(())
        }
        Err(e) if e.raw_os_error() == Some(30) => {
            Err("That USB drive is read-only. Saving your System Check report to Desktop or /tmp instead.")
        }
        Err(_) => {
            Err("That folder is not writable. Saving your System Check report to Desktop or /tmp instead.")
        }
    }
}

pub fn load_report_from_path(path: &Path) -> Result<SystemCheckSummary, String> {
    let _ = validate_safe_local_path(path, "report file")?;
    let meta = fs::symlink_metadata(path).map_err(|_| "report file unreadable".to_string())?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("report file must be a regular non-symlink file".to_string());
    }
    if (meta.permissions().mode() & 0o444) == 0 {
        return Err("report file is unreadable".to_string());
    }
    if meta.len() > MAX_REPORT_JSON_BYTES as u64 {
        return Err("report file exceeds size limit".to_string());
    }
    const O_NOFOLLOW: i32 = 0x20000;
    const O_NONBLOCK: i32 = 0x800;
    const O_CLOEXEC: i32 = 0x80000;
    const O_NOCTTY: i32 = 0x100;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)
        .open(path)
        .map_err(|_| "unable to open report file".to_string())?;
    let fmeta = file
        .metadata()
        .map_err(|_| "report file unreadable".to_string())?;
    if !fmeta.is_file()
        || (fmeta.permissions().mode() & 0o444) == 0
        || fmeta.len() > MAX_REPORT_JSON_BYTES as u64
    {
        return Err("report file must be a bounded regular non-symlink file".to_string());
    }
    let mut raw = String::new();
    file.take((MAX_REPORT_JSON_BYTES + 1) as u64)
        .read_to_string(&mut raw)
        .map_err(|_| "report file is not valid UTF-8".to_string())?;
    parse_system_check_report_json(&raw)
}

/// Pre-run Privacy & Trust confirmation stage (fail-closed: defaults to awaiting
/// explicit user confirmation so clicking the icon never runs checks unconfirmed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SystemCheckConsentStage {
    #[default]
    AwaitingConfirmation,
    Confirmed,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivacyConfirmationPrompt {
    pub title: String,
    pub bullets: Vec<String>,
    pub confirm_label: String,
    pub cancel_label: String,
}

/// Build the plain-English pre-run Privacy & Trust confirmation popup content.
pub fn privacy_confirmation_prompt() -> PrivacyConfirmationPrompt {
    PrivacyConfirmationPrompt {
        title: text::clean(PRIVACY_POPUP_TITLE, 96),
        bullets: PRIVACY_BULLETS
            .iter()
            .map(|b| text::clean(b, 200))
            .collect(),
        confirm_label: text::clean(PRIVACY_CONFIRM_LABEL, 48),
        cancel_label: text::clean(PRIVACY_CANCEL_LABEL, 32),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemCheckNavKey {
    Up,
    Down,
    Home,
    End,
    Confirm,
    Rerun,
    Cancel,
    Escape,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SystemCheckUiState {
    pub consent: SystemCheckConsentStage,
    pub should_close: bool,
    pub running: bool,
    pub selected_index: usize,
    pub summary: Option<SystemCheckSummary>,
    pub last_error: Option<String>,
}

impl SystemCheckUiState {
    pub fn apply_result(&mut self, res: Result<SystemCheckSummary, String>) {
        self.running = false;
        self.selected_index = 0;
        match res {
            Ok(summary) => {
                self.summary = Some(summary);
                self.last_error = None;
            }
            Err(err) => {
                self.summary = None;
                self.last_error = Some(text::clean(&err, 140));
            }
        }
    }

    /// Handle keyboard-only navigation and pre-run Privacy & Trust confirmation.
    /// Returns `true` ONLY when the user explicitly confirms running the check.
    pub fn handle_key(&mut self, key: SystemCheckNavKey) -> bool {
        if self.consent != SystemCheckConsentStage::Confirmed {
            match key {
                SystemCheckNavKey::Confirm => {
                    self.consent = SystemCheckConsentStage::Confirmed;
                    self.should_close = false;
                    self.running = true;
                    return true;
                }
                SystemCheckNavKey::Cancel | SystemCheckNavKey::Escape => {
                    self.consent = SystemCheckConsentStage::Cancelled;
                    self.should_close = true;
                    self.running = false;
                    return false;
                }
                _ => return false,
            }
        }

        let len = self.summary.as_ref().map(|s| s.items.len()).unwrap_or(0);
        match key {
            SystemCheckNavKey::Escape | SystemCheckNavKey::Cancel => {
                self.selected_index = 0;
                self.last_error = None;
                false
            }
            SystemCheckNavKey::Home => {
                self.selected_index = 0;
                false
            }
            SystemCheckNavKey::End => {
                self.selected_index = len.saturating_sub(1);
                false
            }
            SystemCheckNavKey::Up => {
                self.selected_index = self.selected_index.saturating_sub(1);
                false
            }
            SystemCheckNavKey::Down => {
                if self.selected_index + 1 < len {
                    self.selected_index += 1;
                }
                false
            }
            SystemCheckNavKey::Confirm | SystemCheckNavKey::Rerun => {
                if !self.running {
                    self.running = true;
                    return true;
                }
                false
            }
        }
    }

    pub fn status_banner(&self) -> String {
        match self.consent {
            SystemCheckConsentStage::AwaitingConfirmation => {
                "Review Privacy & Trust notice, then choose Run System Check (or press Escape to cancel)."
                    .to_string()
            }
            SystemCheckConsentStage::Cancelled => {
                "WCOS System Check cancelled — nothing was run or saved.".to_string()
            }
            SystemCheckConsentStage::Confirmed => {
                if self.running {
                    return "Running WCOS System Check offline…".to_string();
                }
                if let Some(ref err) = self.last_error {
                    return format!("System Check could not read report: {err}");
                }
                match &self.summary {
                    None => "Press Enter to run WCOS System Check and save a privacy-scrubbed report."
                        .to_string(),
                    Some(s) => format!(
                        "{}: {} passed, {} warnings, {} failed. {}",
                        s.overall.as_badge_label(),
                        s.pass_count,
                        s.warn_count,
                        s.fail_count,
                        s.destination.plain_english_label()
                    ),
                }
            }
        }
    }

    pub fn report_location_banner(&self) -> String {
        match &self.summary {
            Some(s) => format!(
                "{} — {}",
                s.destination.plain_english_label(),
                s.report_path
            ),
            None => "No diagnostic report saved yet.".to_string(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemCheckLayoutMetrics {
    pub theme: Theme,
    pub scale_percent: u16,
    pub row_height_px: u32,
    pub min_touch_px: u32,
    pub focus_outline_px: u32,
}

impl SystemCheckLayoutMetrics {
    pub fn for_scale(scale_percent: u16, theme: Option<Theme>) -> Self {
        let clamped = if scale_percent == 0 {
            100
        } else {
            scale_percent.clamp(100, 300)
        };
        Self {
            theme: theme.unwrap_or_default(),
            scale_percent: clamped,
            row_height_px: (48 * u32::from(clamped)) / 100,
            min_touch_px: (44 * u32::from(clamped)) / 100,
            focus_outline_px: ((2 * u32::from(clamped)) / 100).max(2),
        }
    }

    /// Clamp the WCOS System Check Privacy & Results dialog (preferred 560x520)
    /// to the active monitor's logical work area across bare-metal screens and HiDPI scales.
    #[allow(dead_code)]
    pub fn dialog_size_for_screen(screen_w: i32, screen_h: i32) -> (i32, i32) {
        crate::geometry::window_size_for_screen(560, 520, screen_w, screen_h)
    }
}

pub const PRE_EXPORT_TRUST_NOTICE_TITLE: &str = "Before You Export This Report";
pub const PRE_EXPORT_TRUST_POINTS: [&str; 3] = [
    "Private data (IPs, MAC addresses, serial numbers, hostnames, and usernames) is scrubbed locally on this PC.",
    "The report is stored locally on your USB partition or Desktop — nothing is uploaded or sent over the network.",
    "Sharing is manual only: review the preview below and send the saved file yourself if you choose to.",
];

/// Fixed bare-metal hardware subsystems shown in the pre-export System Check preview.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardwareSubsystem {
    Gpu,
    Network,
    Audio,
    Storage,
    Input,
    Acpi,
}

impl HardwareSubsystem {
    pub const ALL: [Self; 6] = [
        Self::Gpu,
        Self::Network,
        Self::Audio,
        Self::Storage,
        Self::Input,
        Self::Acpi,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Gpu => "GPU",
            Self::Network => "Wi-Fi/Ethernet",
            Self::Audio => "Audio",
            Self::Storage => "Storage",
            Self::Input => "Input",
            Self::Acpi => "ACPI",
        }
    }

    fn classify_field(lower: &str) -> Option<Self> {
        if lower.is_empty() {
            return None;
        }
        const GPU_KEYS: &[&str] = &[
            "gpu", "graphics", "drm", "vulkan", "wayland", "display", "mesa", "radeon", "amdgpu",
            "nvidia", "i915", "xe",
        ];
        const NET_KEYS: &[&str] = &[
            "wifi", "wi-fi", "wlan", "ethernet", "network", "nic", "eth0", "enp", "wlp",
        ];
        const AUDIO_KEYS: &[&str] = &[
            "audio",
            "sound",
            "pipewire",
            "alsa",
            "hda",
            "sof",
            "speaker",
            "microphone",
        ];
        const STORAGE_KEYS: &[&str] = &[
            "storage",
            "nvme",
            "sata",
            "disk",
            "block",
            "persist",
            "usb-reports",
            "filesystem",
        ];
        const INPUT_KEYS: &[&str] = &[
            "input", "keyboard", "mouse", "touchpad", "hid", "evdev", "libinput",
        ];
        const ACPI_KEYS: &[&str] = &[
            "acpi", "power", "battery", "suspend", "thermal", "uefi", "efi", "bios",
        ];

        if GPU_KEYS.iter().any(|k| lower.contains(k)) {
            Some(Self::Gpu)
        } else if NET_KEYS.iter().any(|k| lower.contains(k)) {
            Some(Self::Network)
        } else if AUDIO_KEYS.iter().any(|k| lower.contains(k)) {
            Some(Self::Audio)
        } else if STORAGE_KEYS.iter().any(|k| lower.contains(k)) {
            Some(Self::Storage)
        } else if INPUT_KEYS.iter().any(|k| lower.contains(k)) {
            Some(Self::Input)
        } else if ACPI_KEYS.iter().any(|k| lower.contains(k)) {
            Some(Self::Acpi)
        } else {
            None
        }
    }

    /// Deterministically map a System Check item to one of the six hardware subsystems.
    pub fn classify_item(item: &SystemCheckItem) -> Option<Self> {
        let id = item.id.to_ascii_lowercase();
        if let Some(sub) = Self::classify_field(&id) {
            return Some(sub);
        }
        let cat = item.category.to_ascii_lowercase();
        if let Some(sub) = Self::classify_field(&cat) {
            return Some(sub);
        }
        let title = item.title.to_ascii_lowercase();
        Self::classify_field(&title)
    }
}

/// Aggregated pass/warn/fail badge for a single hardware subsystem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubsystemBadge {
    pub subsystem: HardwareSubsystem,
    pub label: &'static str,
    pub verdict: CheckVerdict,
    pub badge_label: &'static str,
    pub item_count: usize,
    pub pass_count: usize,
    pub warn_count: usize,
    pub fail_count: usize,
    pub summary_note: String,
}

/// Explicit pre-export trust-notice acknowledgement state (fail-closed by default).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExportTrustAckState {
    #[default]
    Unacknowledged,
    Acknowledged,
    Declined,
}

/// Structured pre-export preview model for the one-click "WCOS System Check" flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreExportPreview {
    pub boot_information: Option<BootInformationView>,
    pub hardware_diagnostics: Vec<String>,
    pub driver_readiness: Option<DriverReadinessView>,
    pub overall: CheckVerdict,
    pub pii_scrubbed: bool,
    pub destination: ReportDestination,
    pub report_path: String,
    pub subsystem_badges: Vec<SubsystemBadge>,
    pub trust_notice_title: String,
    pub trust_notice_points: Vec<String>,
    pub trust_ack: ExportTrustAckState,
    pub total_items: usize,
    pub pass_count: usize,
    pub warn_count: usize,
    pub fail_count: usize,
    pub remediation_hints: Vec<RemediationHint>,
}

impl PreExportPreview {
    /// Build a fail-closed pre-export preview from a parsed System Check summary.
    /// Refuses reports that are not marked PII-scrubbed, and starts with the
    /// trust-notice acknowledgement set to `Unacknowledged`.
    pub fn from_summary(summary: &SystemCheckSummary) -> Result<Self, String> {
        if !summary.pii_scrubbed {
            return Err("refusing pre-export preview for unscrubbed report".to_string());
        }
        let scrubbed_path = text::clean(&text::scrub_user_path(&summary.report_path), 240);
        let mut subsystem_badges = Vec::with_capacity(HardwareSubsystem::ALL.len());

        for subsystem in HardwareSubsystem::ALL {
            let mut item_count = 0usize;
            let mut pass_count = 0usize;
            let mut warn_count = 0usize;
            let mut fail_count = 0usize;
            let mut first_fail_note: Option<String> = None;
            let mut first_warn_note: Option<String> = None;
            let mut first_pass_note: Option<String> = None;

            for item in &summary.items {
                if HardwareSubsystem::classify_item(item) != Some(subsystem) {
                    continue;
                }
                item_count = item_count.saturating_add(1);
                let note_src = if item.detail.trim().is_empty() {
                    item.title.as_str()
                } else {
                    item.detail.as_str()
                };
                let cleaned_note = text::clean(&text::scrub_user_path(note_src), 120);
                match item.verdict {
                    CheckVerdict::Pass => {
                        pass_count = pass_count.saturating_add(1);
                        if first_pass_note.is_none() && !cleaned_note.is_empty() {
                            first_pass_note = Some(cleaned_note);
                        }
                    }
                    CheckVerdict::Warn => {
                        warn_count = warn_count.saturating_add(1);
                        if first_warn_note.is_none() && !cleaned_note.is_empty() {
                            first_warn_note = Some(cleaned_note);
                        }
                    }
                    CheckVerdict::Fail => {
                        fail_count = fail_count.saturating_add(1);
                        if first_fail_note.is_none() && !cleaned_note.is_empty() {
                            first_fail_note = Some(cleaned_note);
                        }
                    }
                }
            }

            let (verdict, summary_note) = if item_count == 0 {
                (
                    CheckVerdict::Warn,
                    "No checks reported for this subsystem.".to_string(),
                )
            } else if fail_count > 0 {
                (
                    CheckVerdict::Fail,
                    first_fail_note.unwrap_or_else(|| "Subsystem check failed.".to_string()),
                )
            } else if warn_count > 0 {
                (
                    CheckVerdict::Warn,
                    first_warn_note
                        .unwrap_or_else(|| "Subsystem check reported a warning.".to_string()),
                )
            } else if item_count == 1 {
                (
                    CheckVerdict::Pass,
                    first_pass_note.unwrap_or_else(|| "1 check passed.".to_string()),
                )
            } else {
                (
                    CheckVerdict::Pass,
                    format!("All {item_count} checks passed."),
                )
            };

            subsystem_badges.push(SubsystemBadge {
                subsystem,
                label: subsystem.label(),
                verdict,
                badge_label: verdict.as_badge_label(),
                item_count,
                pass_count,
                warn_count,
                fail_count,
                summary_note,
            });
        }

        Ok(Self {
            boot_information: summary.boot_information(),
            hardware_diagnostics: summary.hardware_diagnostics.clone(),
            driver_readiness: summary.driver_readiness.clone(),
            overall: summary.overall,
            pii_scrubbed: summary.pii_scrubbed,
            destination: summary.destination,
            report_path: scrubbed_path,
            subsystem_badges,
            trust_notice_title: text::clean(PRE_EXPORT_TRUST_NOTICE_TITLE, 96),
            trust_notice_points: PRE_EXPORT_TRUST_POINTS
                .iter()
                .map(|p| text::clean(p, 200))
                .collect(),
            trust_ack: ExportTrustAckState::Unacknowledged,
            total_items: summary.items.len(),
            pass_count: summary.pass_count,
            warn_count: summary.warn_count,
            fail_count: summary.fail_count,
            remediation_hints: summary
                .remediation_hints
                .iter()
                .map(|h| RemediationHint {
                    subsystem: safe_text(&h.subsystem, 48),
                    severity: safe_text(&h.severity, 16),
                    hint: safe_text(&h.hint, 600),
                })
                .collect(),
        })
    }

    pub fn acknowledge_trust_notice(&mut self) {
        self.trust_ack = ExportTrustAckState::Acknowledged;
    }

    pub fn decline_trust_notice(&mut self) {
        self.trust_ack = ExportTrustAckState::Declined;
    }

    pub fn reset_trust_notice(&mut self) {
        self.trust_ack = ExportTrustAckState::Unacknowledged;
    }

    pub fn can_export(&self) -> bool {
        self.pii_scrubbed && self.trust_ack == ExportTrustAckState::Acknowledged
    }

    pub fn badge_for(&self, subsystem: HardwareSubsystem) -> Option<&SubsystemBadge> {
        self.subsystem_badges
            .iter()
            .find(|badge| badge.subsystem == subsystem)
    }

    /// Render a deterministic plain-language export summary.
    /// Fail-closed: refuses to render until the user explicitly acknowledges
    /// the local privacy and manual-share trust notice.
    pub fn render_plain_language_export_summary(&self) -> Result<String, String> {
        if !self.pii_scrubbed {
            return Err("refusing export summary for unscrubbed report".to_string());
        }
        if self.trust_ack != ExportTrustAckState::Acknowledged {
            return Err(
                "acknowledge the local privacy and manual-share notice before exporting"
                    .to_string(),
            );
        }

        let mut lines = Vec::with_capacity(5 + self.subsystem_badges.len());
        lines.push("WCOS System Check — Pre-Export Summary".to_string());
        let unknown_boot = self
            .boot_information
            .as_ref()
            .is_some_and(|boot| boot.badge == "UNKNOWN");
        if unknown_boot {
            let overall = if self.overall == CheckVerdict::Warn && self.warn_count == 0 {
                "UNKNOWN"
            } else {
                self.overall.as_badge_label()
            };
            lines.push(format!(
                "Overall: {} ({} passed, {} warnings, {} failed, 1 unknown)",
                overall, self.pass_count, self.warn_count, self.fail_count
            ));
        } else {
            lines.push(format!(
                "Overall: {} ({} passed, {} warnings, {} failed)",
                self.overall.as_badge_label(),
                self.pass_count,
                self.warn_count,
                self.fail_count
            ));
        }
        lines.push(format!(
            "Storage: {} ({})",
            self.destination.plain_english_label(),
            self.report_path
        ));
        lines.push(
            "Privacy: Private data scrubbed locally; stored locally; manual share only (100% offline)."
                .to_string(),
        );
        lines.push("Subsystem Status:".to_string());
        for badge in &self.subsystem_badges {
            lines.push(format!(
                "- {}: [{}] {}",
                badge.label, badge.badge_label, badge.summary_note
            ));
        }
        if let Some(boot) = &self.boot_information {
            lines.push(format!(
                "- Boot information: [{}] {}",
                boot.badge, boot.detail
            ));
        }
        if !self.hardware_diagnostics.is_empty() {
            lines.push("Hardware security diagnostics:".to_string());
            for line in &self.hardware_diagnostics {
                lines.push(format!("- {line}"));
            }
        }
        if !self.remediation_hints.is_empty() {
            lines.push("How to fix these issues:".to_string());
            for hint in &self.remediation_hints {
                lines.push(format!("- {}", hint.display_text()));
            }
        }
        Ok(lines.join("\n"))
    }
}

impl SystemCheckUiState {
    /// Build a pre-export preview from the confirmed UI state (fail-closed if
    /// pre-run consent was not confirmed or no report has been loaded yet).
    pub fn build_pre_export_preview(&self) -> Result<PreExportPreview, String> {
        if self.consent != SystemCheckConsentStage::Confirmed {
            return Err("confirm Privacy & Trust and run System Check first".to_string());
        }
        let Some(ref summary) = self.summary else {
            return Err("no System Check report available to preview".to_string());
        };
        PreExportPreview::from_summary(summary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_USB_REPORT: &str = r#"{
        "schema": "wcos-system-check-v1",
        "pii_scrubbed": true,
        "telemetry_enabled": false,
        "report_path": "/run/wcos/usb-reports/wcos-system-check-20261224T213500Z",
        "checks": [
            {"id": "gpu", "category": "Hardware", "title": "Graphics driver", "status": "pass", "detail": "Vulkan + Wayland active"},
            {"id": "wifi", "category": "Hardware", "title": "Wi-Fi firmware", "status": "warn", "detail": "Optional firmware pending"},
            {"id": "sec", "category": "Security", "title": "YARA rules", "status": "pass", "detail": "Offline rules loaded"}
        ]
    }"#;

    #[test]
    fn privacy_popup_is_fail_closed_by_default_and_supports_cancel_or_confirm() {
        let prompt = privacy_confirmation_prompt();
        assert_eq!(prompt.confirm_label, "Run System Check");
        assert_eq!(prompt.cancel_label, "Cancel");
        assert_eq!(prompt.bullets.len(), 3);
        assert!(prompt.bullets[0]
            .contains("IPs, MAC addresses, serial numbers, hostnames, and usernames"));
        assert!(prompt.bullets[1].contains("100% offline"));
        assert!(prompt.bullets[2].contains("USB partition or Desktop"));

        let mut ui = SystemCheckUiState::default();
        assert_eq!(ui.consent, SystemCheckConsentStage::AwaitingConfirmation);
        assert!(!ui.running);
        assert!(authorized_system_check_argv(ui.consent, SYSTEM_CHECK_BIN, None).is_err());
        // Rerun/Down cannot bypass confirmation popup
        assert!(!ui.handle_key(SystemCheckNavKey::Rerun));
        assert!(!ui.running);

        // Escape cancels cleanly without running
        assert!(!ui.handle_key(SystemCheckNavKey::Escape));
        assert_eq!(ui.consent, SystemCheckConsentStage::Cancelled);
        assert!(ui.should_close);
        assert!(!ui.running);
        assert!(authorized_system_check_argv(ui.consent, SYSTEM_CHECK_BIN, None).is_err());

        // Explicit Confirm allows execution
        let mut ui2 = SystemCheckUiState::default();
        assert!(ui2.handle_key(SystemCheckNavKey::Confirm));
        assert_eq!(ui2.consent, SystemCheckConsentStage::Confirmed);
        assert!(ui2.running);
        assert!(authorized_system_check_argv(ui2.consent, SYSTEM_CHECK_BIN, None).is_ok());
    }

    #[test]
    fn argv_builder_refuses_symlinks_traversal_and_system_paths() {
        let ok = system_check_run_argv(SYSTEM_CHECK_BIN, Some(Path::new("/run/wcos/usb-reports")))
            .expect("valid argv");
        assert_eq!(
            ok,
            vec![
                "/usr/bin/wcos-system-check",
                "--json",
                "--out-dir",
                "/run/wcos/usb-reports"
            ]
        );
        assert!(system_check_run_argv("relative/bin", None).is_err());
        assert!(system_check_run_argv(SYSTEM_CHECK_BIN, Some(Path::new("/tmp/../etc"))).is_err());
        assert!(system_check_run_argv(SYSTEM_CHECK_BIN, Some(Path::new("/proc/self"))).is_err());

        let dir = std::env::temp_dir().join(format!("wcos_syscheck_argv_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let real_out = dir.join("real");
        let link_out = dir.join("link");
        fs::create_dir_all(&real_out).unwrap();
        std::os::unix::fs::symlink(&real_out, &link_out).unwrap();
        assert!(system_check_run_argv(SYSTEM_CHECK_BIN, Some(&link_out)).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_report_classifies_usb_vs_desktop_and_fails_closed() {
        let usb = parse_system_check_report_json(SAMPLE_USB_REPORT).expect("valid report");
        assert_eq!(usb.overall, CheckVerdict::Warn);
        assert_eq!(usb.destination, ReportDestination::UsbPartition);
        assert_eq!(usb.pass_count, 2);
        assert_eq!(usb.warn_count, 1);
        assert_eq!(usb.fail_count, 0);

        let desktop_json = SAMPLE_USB_REPORT.replace(
            "/run/wcos/usb-reports/wcos-system-check-20261224T213500Z",
            "/home/wcos/Desktop/wcos-system-check-20261224T213500Z",
        );
        let desk = parse_system_check_report_json(&desktop_json).expect("desktop report");
        assert_eq!(desk.destination, ReportDestination::Desktop);

        let unscrubbed =
            SAMPLE_USB_REPORT.replace("\"pii_scrubbed\": true", "\"pii_scrubbed\": false");
        assert!(parse_system_check_report_json(&unscrubbed).is_err());
        let bad_status = SAMPLE_USB_REPORT.replace("\"warn\"", "\"mystery\"");
        assert!(parse_system_check_report_json(&bad_status).is_err());
        let bad_path = SAMPLE_USB_REPORT.replace(
            "/run/wcos/usb-reports/wcos-system-check-20261224T213500Z",
            "/dev/null",
        );
        assert!(parse_system_check_report_json(&bad_path).is_err());
    }

    #[test]
    fn load_report_from_path_refuses_symlinks() {
        let dir = std::env::temp_dir().join(format!("wcos_syscheck_file_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let real = dir.join("report.json");
        let link = dir.join("report-link.json");
        fs::write(&real, SAMPLE_USB_REPORT).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(load_report_from_path(&real).is_ok());
        assert!(load_report_from_path(&link).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn keyboard_navigation_and_plain_english_banners_work() {
        let mut ui = SystemCheckUiState::default();
        assert!(ui.status_banner().contains("Privacy & Trust"));
        assert!(ui.handle_key(SystemCheckNavKey::Confirm));
        assert!(ui.status_banner().contains("Running"));
        ui.apply_result(parse_system_check_report_json(SAMPLE_USB_REPORT));
        assert!(ui
            .status_banner()
            .contains("WARN: 2 passed, 1 warnings, 0 failed."));
        assert!(ui.report_location_banner().contains("USB partition"));
        ui.handle_key(SystemCheckNavKey::Down);
        assert_eq!(ui.selected_index, 1);
        ui.handle_key(SystemCheckNavKey::End);
        assert_eq!(ui.selected_index, 2);
        ui.handle_key(SystemCheckNavKey::Escape);
        assert_eq!(ui.selected_index, 0);
    }

    #[test]
    fn layout_clamps_hidpi_and_falls_back_to_aurora() {
        let low = SystemCheckLayoutMetrics::for_scale(0, None);
        assert_eq!(low.scale_percent, 100);
        assert_eq!(low.theme, Theme::Aurora);
        let high = SystemCheckLayoutMetrics::for_scale(450, Some(Theme::DuskRidges));
        assert_eq!(high.scale_percent, 300);
        assert_eq!(high.theme, Theme::DuskRidges);
    }

    #[test]
    fn rejects_control_char_paths_symlink_ancestors_and_nul_report() {
        assert!(system_check_run_argv("/usr/bin/wcos-system-check\x07", None).is_err());
        assert!(parse_system_check_report_json("{\"pii_scrubbed\":true}\0").is_err());
        let dir = std::env::temp_dir().join(format!("wcos-syscheck-sym-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("real")).unwrap();
        let sym_dir = dir.join("link");
        std::os::unix::fs::symlink(dir.join("real"), &sym_dir).unwrap();
        assert!(load_report_from_path(&sym_dir.join("report.json")).is_err());
        assert!(parse_system_check_report_json("   ").is_err());
        let huge = format!("/tmp/{}", "a".repeat(MAX_SYSTEM_CHECK_PATH_BYTES + 1));
        assert!(load_report_from_path(Path::new(&huge)).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn system_check_dialog_clamps_to_baremetal_screens_and_hidpi() {
        for &(lw, lh) in &[
            (1024, 600),
            (512, 300),
            (1280, 720),
            (640, 360),
            (1366, 768),
            (910, 512),
        ] {
            let (w, h) = SystemCheckLayoutMetrics::dialog_size_for_screen(lw, lh);
            let wa = crate::geometry::work_area(lw, lh, crate::geometry::Edge::Bottom);
            assert!(w >= 1 && w <= lw, "width {w} exceeded {lw}");
            assert!(
                h >= 1 && h <= wa.height,
                "height {h} exceeded work area {}",
                wa.height
            );
        }
    }

    #[test]
    fn baremetal_readonly_usb_report_dir_and_oversized_nul_paths_fail_closed() {
        use std::os::unix::fs::PermissionsExt;
        let huge = format!("/tmp/{}", "a".repeat(MAX_SYSTEM_CHECK_PATH_BYTES + 32));
        assert!(load_report_from_path(Path::new(&huge)).is_err());
        assert!(load_report_from_path(Path::new("/tmp/bad\0report.json")).is_err());

        let dir = std::env::temp_dir().join(format!("wcos-syscheck-ro-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert!(check_report_dir_writable(&dir).is_ok());
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();
        let msg = check_report_dir_writable(&dir).unwrap_err();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(msg.contains("Desktop or /tmp"));
        assert!(!msg.contains("wcos-syscheck-ro"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn baremetal_refuses_0o555_dir_0o000_report_and_backslash_traversal() {
        let dir = std::env::temp_dir().join(format!("wcos-syscheck-bm-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let report = dir.join("report.json");
        fs::write(&report, r#"{"schema":"wcos-system-check-v1","items":[]}"#).unwrap();

        fs::set_permissions(&report, fs::Permissions::from_mode(0o000)).unwrap();
        let err = load_report_from_path(&report).unwrap_err();
        fs::set_permissions(&report, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(err.contains("unreadable"));

        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();
        let dir_err = check_report_dir_writable(&dir).unwrap_err();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(dir_err.contains("not writable"));
        let entries: Vec<_> = fs::read_dir(&dir).unwrap().flatten().collect();
        assert_eq!(entries.len(), 1, "no probe file residue on 0o555 dir");

        let trav = Path::new("/tmp/foo\\..\\bar/report.json");
        assert!(load_report_from_path(trav).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    const SAMPLE_SIX_SUBSYSTEM_REPORT: &str = r#"{
        "schema": "wcos-system-check-v1",
        "pii_scrubbed": true,
        "telemetry_enabled": false,
        "report_path": "/home/tester/Desktop/wcos-system-check-20261227T032000Z",
        "checks": [
            {"id": "gpu-drm", "category": "Hardware", "title": "AMD Radeon Vulkan", "status": "pass", "detail": "Vulkan + Wayland active"},
            {"id": "wifi-fw", "category": "Network", "title": "Wi-Fi adapter", "status": "warn", "detail": "Optional firmware pending"},
            {"id": "eth-link", "category": "Network", "title": "Ethernet link", "status": "pass", "detail": "1 Gbps carrier up"},
            {"id": "audio-pipewire", "category": "Audio", "title": "PipeWire HDA", "status": "pass", "detail": "Playback sink ready"},
            {"id": "storage-nvme", "category": "Storage", "title": "NVMe controller", "status": "pass", "detail": "SMART healthy"},
            {"id": "input-hid", "category": "Input", "title": "Keyboard and touchpad", "status": "pass", "detail": "libinput devices active"},
            {"id": "acpi-suspend", "category": "ACPI", "title": "ACPI sleep state", "status": "fail", "detail": "S3 resume timeout on /home/tester/acpi.log"}
        ]
    }"#;

    #[test]
    fn pre_export_preview_aggregates_six_subsystem_badges_and_scrubs_paths() {
        let summary = parse_system_check_report_json(SAMPLE_SIX_SUBSYSTEM_REPORT)
            .expect("valid six-subsystem report");
        let preview = PreExportPreview::from_summary(&summary).expect("preview builds");

        assert_eq!(preview.subsystem_badges.len(), 6);
        let labels: Vec<&str> = preview.subsystem_badges.iter().map(|b| b.label).collect();
        assert_eq!(
            labels,
            vec!["GPU", "Wi-Fi/Ethernet", "Audio", "Storage", "Input", "ACPI"]
        );

        assert_eq!(
            preview.badge_for(HardwareSubsystem::Gpu).map(|b| b.verdict),
            Some(CheckVerdict::Pass)
        );
        assert_eq!(
            preview.badge_for(HardwareSubsystem::Network).map(|b| (
                b.verdict,
                b.item_count,
                b.pass_count,
                b.warn_count
            )),
            Some((CheckVerdict::Warn, 2, 1, 1))
        );
        assert_eq!(
            preview
                .badge_for(HardwareSubsystem::Audio)
                .map(|b| b.verdict),
            Some(CheckVerdict::Pass)
        );
        assert_eq!(
            preview
                .badge_for(HardwareSubsystem::Storage)
                .map(|b| b.verdict),
            Some(CheckVerdict::Pass)
        );
        assert_eq!(
            preview
                .badge_for(HardwareSubsystem::Input)
                .map(|b| b.verdict),
            Some(CheckVerdict::Pass)
        );
        let acpi = preview
            .badge_for(HardwareSubsystem::Acpi)
            .expect("ACPI badge present");
        assert_eq!(acpi.verdict, CheckVerdict::Fail);
        assert_eq!(acpi.badge_label, "FAIL");
        assert!(!acpi.summary_note.contains("tester"));
        assert!(!preview.report_path.contains("tester"));
    }

    #[test]
    fn pre_export_trust_notice_is_fail_closed_and_renders_deterministic_summary() {
        let summary = parse_system_check_report_json(SAMPLE_SIX_SUBSYSTEM_REPORT)
            .expect("valid six-subsystem report");
        let mut preview = PreExportPreview::from_summary(&summary).expect("preview builds");

        assert_eq!(preview.trust_ack, ExportTrustAckState::Unacknowledged);
        assert!(!preview.can_export());
        assert_eq!(preview.trust_notice_points.len(), 3);
        assert!(preview.trust_notice_points[0].contains("scrubbed locally"));
        assert!(preview.trust_notice_points[1].contains("stored locally"));
        assert!(preview.trust_notice_points[2].contains("manual only"));
        assert!(preview.render_plain_language_export_summary().is_err());

        preview.decline_trust_notice();
        assert_eq!(preview.trust_ack, ExportTrustAckState::Declined);
        assert!(!preview.can_export());
        assert!(preview.render_plain_language_export_summary().is_err());

        preview.acknowledge_trust_notice();
        assert_eq!(preview.trust_ack, ExportTrustAckState::Acknowledged);
        assert!(preview.can_export());

        let first = preview
            .render_plain_language_export_summary()
            .expect("summary renders once acknowledged");
        let second = preview
            .render_plain_language_export_summary()
            .expect("summary is deterministic");
        assert_eq!(first, second);
        assert!(first.contains("WCOS System Check — Pre-Export Summary"));
        assert!(first.contains("Overall: FAIL (5 passed, 1 warnings, 1 failed)"));
        assert!(first.contains("Private data scrubbed locally; stored locally; manual share only"));
        assert!(first.contains("- GPU: [PASS] Vulkan + Wayland active"));
        assert!(first.contains("- Wi-Fi/Ethernet: [WARN] Optional firmware pending"));
        assert!(first.contains("- Audio: [PASS] Playback sink ready"));
        assert!(first.contains("- Storage: [PASS] SMART healthy"));
        assert!(first.contains("- Input: [PASS] libinput devices active"));
        assert!(first.contains("- ACPI: [FAIL]"));
        assert!(!first.contains("tester"));

        preview.reset_trust_notice();
        assert_eq!(preview.trust_ack, ExportTrustAckState::Unacknowledged);
        assert!(preview.render_plain_language_export_summary().is_err());
    }

    #[test]
    fn pre_export_preview_warns_fail_closed_for_missing_subsystems_and_blocks_unconfirmed_ui() {
        let mut ui = SystemCheckUiState::default();
        assert!(ui.build_pre_export_preview().is_err());

        assert!(ui.handle_key(SystemCheckNavKey::Confirm));
        assert!(ui.build_pre_export_preview().is_err());

        ui.apply_result(parse_system_check_report_json(SAMPLE_USB_REPORT));
        let preview = ui
            .build_pre_export_preview()
            .expect("confirmed UI with report builds preview");
        assert_eq!(
            preview.badge_for(HardwareSubsystem::Gpu).map(|b| b.verdict),
            Some(CheckVerdict::Pass)
        );
        assert_eq!(
            preview
                .badge_for(HardwareSubsystem::Network)
                .map(|b| b.verdict),
            Some(CheckVerdict::Warn)
        );
        for missing in [
            HardwareSubsystem::Audio,
            HardwareSubsystem::Storage,
            HardwareSubsystem::Input,
            HardwareSubsystem::Acpi,
        ] {
            let badge = preview.badge_for(missing).expect("missing subsystem badge");
            assert_eq!(badge.item_count, 0);
            assert_eq!(badge.verdict, CheckVerdict::Warn);
            assert_eq!(badge.badge_label, "WARN");
            assert!(badge.summary_note.contains("No checks reported"));
        }

        let mut unscrubbed = parse_system_check_report_json(SAMPLE_USB_REPORT).unwrap();
        unscrubbed.pii_scrubbed = false;
        assert!(PreExportPreview::from_summary(&unscrubbed).is_err());
    }
}
