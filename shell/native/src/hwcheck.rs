// SPDX-License-Identifier: MPL-2.0
//! Fail-closed reader for `/run/wcos-hwcheck.json` (`docs/compat/GPU_TIER_COMPATIBILITY.md` §3).
//! Plain Rust, no GTK, no network, no unsafe code.
//!
//! Opens with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, verifies `S_ISREG` on the
//! opened descriptor, and enforces a 1 MiB cap so symlinks, FIFOs, directories, oversized,
//! or corrupt files fail closed without hanging or crashing Compatibility Center.

use std::fs::OpenOptions;
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};

use crate::compat::{field, string};
use crate::json::{self, Value};

pub const DEFAULT_HWCHECK_PATH: &str = "/run/wcos-hwcheck.json";
pub const ENV_HWCHECK_PATH: &str = "WCOS_HWCHECK_PATH";
pub const MAX_HWCHECK_BYTES: u64 = 1024 * 1024;
pub const MAX_HWCHECK_PATH_BYTES: usize = 4096;

// Linux open(2) flags (safe Rust via OpenOptionsExt::custom_flags).
const O_NONBLOCK: i32 = 0o4000;
const O_CLOEXEC: i32 = 0o2000000;
const O_NOCTTY: i32 = 0o400;
#[cfg(target_arch = "aarch64")]
const O_NOFOLLOW: i32 = 0o100000;
#[cfg(not(target_arch = "aarch64"))]
const O_NOFOLLOW: i32 = 0o400000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpuTier {
    Full,
    VirtualKms,
    DesktopOnly,
    VirtualBasic,
    Unsupported,
}

impl GpuTier {
    fn parse(s: &str) -> GpuTier {
        match s {
            "Full" => GpuTier::Full,
            "virtual-kms" => GpuTier::VirtualKms,
            "Desktop-only" => GpuTier::DesktopOnly,
            "virtual-basic" => GpuTier::VirtualBasic,
            "Unsupported" => GpuTier::Unsupported,
            _ => GpuTier::Unsupported,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            GpuTier::Full => "Full",
            GpuTier::VirtualKms => "virtual-kms",
            GpuTier::DesktopOnly => "Desktop-only",
            GpuTier::VirtualBasic => "virtual-basic",
            GpuTier::Unsupported => "Unsupported",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum D3dBackend {
    Dxvk,
    WineD3d,
    Software,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HwcheckReport {
    pub tier: GpuTier,
    pub effective_backend: D3dBackend,
    pub fallback_active: bool,
    pub active_driver: Option<String>,
    pub optional_package: Option<String>,
}

impl HwcheckReport {
    pub fn unsupported() -> Self {
        Self {
            tier: GpuTier::Unsupported,
            effective_backend: D3dBackend::Software,
            fallback_active: true,
            active_driver: None,
            optional_package: None,
        }
    }

    pub fn banner_title(&self) -> String {
        match (self.tier, self.effective_backend) {
            (GpuTier::Full, D3dBackend::Dxvk) => {
                "Detected graphics: Full (DXVK / Vulkan)".to_string()
            }
            (GpuTier::Full, D3dBackend::WineD3d) => {
                "Detected graphics: Full GPU on nouveau (WineD3D / OpenGL fallback)".to_string()
            }
            (GpuTier::VirtualKms, _) => {
                "Detected graphics: Virtual display (WineD3D / OpenGL)".to_string()
            }
            (GpuTier::DesktopOnly, _) => {
                "Detected graphics: Desktop-only (WineD3D / OpenGL)".to_string()
            }
            (GpuTier::VirtualBasic, _) => {
                "Detected graphics: Basic virtual display (Software)".to_string()
            }
            (GpuTier::Unsupported, _) | (GpuTier::Full, D3dBackend::Software) => {
                "Detected graphics: Unsupported GPU (Software)".to_string()
            }
        }
    }

    pub fn banner_note(&self) -> String {
        match (self.tier, self.effective_backend) {
            (GpuTier::Full, D3dBackend::Dxvk) => {
                "Hardware Vulkan and DXVK (Direct3D 9-11) are available on this GPU. Standard 2D Windows apps also run normally.".to_string()
            }
            (GpuTier::Full, D3dBackend::WineD3d) => match self.optional_package.as_deref() {
                Some(pkg) => format!(
                    "NVIDIA GPU is currently using the built-in nouveau driver, so 3D DirectX apps fall back to WineD3D / OpenGL. Enable the optional {pkg} driver package for hardware Vulkan and DXVK."
                ),
                None => "NVIDIA GPU is currently using the built-in nouveau driver, so 3D DirectX apps fall back to WineD3D / OpenGL until an optional NVIDIA driver package is enabled.".to_string(),
            },
            (GpuTier::VirtualKms, _) => {
                "Virtual machine display (virtio-gpu). Desktop and 2D Windows apps run via WineD3D / OpenGL; hardware Vulkan/DXVK 3D acceleration is not available.".to_string()
            }
            (GpuTier::DesktopOnly, _) => {
                "Everyday desktop and 2D Windows apps run via OpenGL and WineD3D. 3D DirectX apps fall back to WineD3D with reduced performance or graphical limitations.".to_string()
            }
            (GpuTier::VirtualBasic, _) => {
                "Basic virtual VGA fallback (bochs-drm). Only console and simple 2D apps are expected to run; switch the VM to virtio-gpu for the Wayland desktop.".to_string()
            }
            (GpuTier::Unsupported, _) | (GpuTier::Full, D3dBackend::Software) => {
                "Unrecognized display adapter or unreadable hardware report. Running on basic software graphics; hardware 3D acceleration and DXVK are unavailable.".to_string()
            }
        }
    }
}

pub fn parse_report(text: &str) -> Result<HwcheckReport, &'static str> {
    if text.len() as u64 > MAX_HWCHECK_BYTES
        || text.contains('\0')
        || text
            .bytes()
            .any(|b| (b < 0x20 && !matches!(b, b'\t' | b'\r' | b'\n')) || b == 0x7f)
    {
        return Err("hwcheck report oversized or contains control characters");
    }
    let doc = json::parse(text)?;
    let Some(gpus @ Value::Obj(_)) = field(&doc, "gpus") else {
        return Err("missing required gpus object");
    };
    let tier = match field(gpus, "best_tier") {
        Some(Value::Str(s)) => GpuTier::parse(s),
        _ => GpuTier::Unsupported,
    };

    let mut active_driver: Option<String> = None;
    let mut optional_package: Option<String> = None;
    if let Some(Value::Arr(devices)) = field(gpus, "devices") {
        for dev in devices {
            if let Some(Value::Str(t)) = field(dev, "tier") {
                if t == tier.as_str() {
                    let drv = string(dev, "driver_active", 64)
                        .or_else(|| string(dev, "driver_default", 64));
                    let pkg = string(dev, "optional_package", 64);
                    let is_nouveau = drv
                        .as_deref()
                        .is_some_and(|d| d.eq_ignore_ascii_case("nouveau"));
                    if active_driver.is_none() || (tier == GpuTier::Full && !is_nouveau) {
                        active_driver = drv;
                        optional_package = pkg;
                        if tier != GpuTier::Full || !is_nouveau {
                            break;
                        }
                    }
                }
            }
        }
    }

    let nvidia_nouveau_fallback = tier == GpuTier::Full
        && active_driver
            .as_deref()
            .is_some_and(|d| d.eq_ignore_ascii_case("nouveau"));

    let (effective_backend, fallback_active) = match tier {
        GpuTier::Full if nvidia_nouveau_fallback => (D3dBackend::WineD3d, true),
        GpuTier::Full => (D3dBackend::Dxvk, false),
        GpuTier::VirtualKms | GpuTier::DesktopOnly => (D3dBackend::WineD3d, false),
        GpuTier::VirtualBasic | GpuTier::Unsupported => (D3dBackend::Software, true),
    };

    Ok(HwcheckReport {
        tier,
        effective_backend,
        fallback_active,
        active_driver,
        optional_package,
    })
}

pub fn is_safe_hwcheck_path(path: &Path) -> bool {
    let Some(s) = path.to_str() else {
        return false;
    };
    if s.is_empty()
        || s.trim().is_empty()
        || s.len() > MAX_HWCHECK_PATH_BYTES
        || s.contains('\0')
        || s.chars().any(|c| c.is_control())
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || s.replace('\\', "/").split('/').any(|seg| seg == "..")
    {
        return false;
    }
    let vfs = format!("/{}", s.trim_start_matches('/'));
    !(matches!(vfs.as_str(), "/dev" | "/proc" | "/sys")
        || vfs.starts_with("/dev/")
        || vfs.starts_with("/proc/")
        || vfs.starts_with("/sys/"))
}

pub fn read_report_from_path(path: &Path) -> Result<HwcheckReport, io::Error> {
    if !is_safe_hwcheck_path(path) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "disallowed hwcheck path",
        ));
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)
        .open(path)?;
    let meta = file.metadata()?;
    use std::os::unix::fs::PermissionsExt;
    if !meta.file_type().is_file() || (meta.permissions().mode() & 0o444) == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    if meta.len() > MAX_HWCHECK_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "exceeds 1 MiB cap",
        ));
    }
    let mut buf = Vec::new();
    file.take(MAX_HWCHECK_BYTES + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_HWCHECK_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "exceeds 1 MiB cap",
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    parse_report(&text).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Read the active `/run/wcos-hwcheck.json` (or `WCOS_HWCHECK_PATH` override).
/// Returns `None` when the file is absent (so Compatibility Center omits the banner cleanly
/// without guessing). Any present-but-unreadable, symlinked, FIFO, oversized, or corrupt report
/// fails closed to `Unsupported`.
#[allow(dead_code)]
pub fn read_current_report() -> Option<HwcheckReport> {
    let path = match std::env::var(ENV_HWCHECK_PATH) {
        Ok(val) if !val.trim().is_empty() => PathBuf::from(val),
        _ => PathBuf::from(DEFAULT_HWCHECK_PATH),
    };
    match read_report_from_path(&path) {
        Ok(report) => Some(report),
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => {
            eprintln!(
                "wcos-shell: hwcheck report unreadable, failing closed to Unsupported ({}): {}",
                crate::text::scrub_user_path(&path.display().to_string()),
                crate::text::scrub_user_path(&err.to_string())
            );
            Some(HwcheckReport::unsupported())
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppGpuFit {
    pub badge: String,
    pub hint: String,
}

/// Evaluate one app's `compat_center.json` GPU requirement against the detected hardware report.
/// Returns `None` fail-closed when no hardware report is present, when the app needs no GPU
/// (`"none"` / absent), or when `min_gpu_tier` is unrecognized.
pub fn evaluate_app_gpu(
    report: Option<&HwcheckReport>,
    min_gpu_tier: Option<&str>,
    d3d_backend: Option<&str>,
    fallback_note: Option<&str>,
) -> Option<AppGpuFit> {
    let report = report?;
    let tier_req = min_gpu_tier.filter(|t| {
        !t.is_empty()
            && *t != "none"
            && t.len() <= 64
            && !t.contains('\0')
            && !t.chars().any(|c| c.is_control())
    });
    let backend_req = d3d_backend.filter(|b| {
        !b.is_empty()
            && *b != "none"
            && b.len() <= 64
            && !b.contains('\0')
            && !b.chars().any(|c| c.is_control())
    });
    if tier_req.is_none() && backend_req.is_none() {
        return None;
    }
    let wants_dxvk = match tier_req {
        Some("Full") => true,
        Some("Desktop-only" | "virtual-kms" | "virtual-basic" | "Unsupported") => false,
        None => backend_req == Some("dxvk"),
        Some(_) => return None,
    };
    let wants_dxvk = wants_dxvk || backend_req == Some("dxvk");
    let extra = fallback_note
        .map(|s| crate::text::clean(s, 240))
        .filter(|s| !s.is_empty());

    let (badge, mut hint) = match (wants_dxvk, report.tier, report.effective_backend) {
        (true, GpuTier::Full, D3dBackend::Dxvk) => (
            "GPU: DXVK ready".to_string(),
            "Meets this app's Full GPU requirement (DXVK / Vulkan available).".to_string(),
        ),
        (true, GpuTier::Full, D3dBackend::WineD3d) => {
            let msg = match report.optional_package.as_deref() {
                Some(pkg) => format!(
                    "Prefers DXVK / Vulkan, but this NVIDIA GPU is running on nouveau (WineD3D / OpenGL fallback). Enable {pkg} for hardware DXVK."
                ),
                None => "Prefers DXVK / Vulkan, but this NVIDIA GPU is running on nouveau (WineD3D / OpenGL fallback).".to_string(),
            };
            ("GPU: WineD3D fallback".to_string(), msg)
        }
        (true, GpuTier::VirtualKms | GpuTier::DesktopOnly, _) => (
            "GPU: WineD3D fallback".to_string(),
            "Requires Full GPU (DXVK / Vulkan). This system uses WineD3D / OpenGL, so 3D rendering may run slowly or hit graphical limits.".to_string(),
        ),
        (true, GpuTier::VirtualBasic | GpuTier::Unsupported, _)
        | (true, GpuTier::Full, D3dBackend::Software) => (
            "GPU: Unsupported".to_string(),
            "Requires Full GPU (DXVK / Vulkan), but this system is on software graphics. Hardware 3D acceleration is unavailable.".to_string(),
        ),
        (false, GpuTier::Full, D3dBackend::Dxvk) => (
            "GPU: Supported".to_string(),
            "Meets this app's graphics requirement on this GPU.".to_string(),
        ),
        (false, GpuTier::Full | GpuTier::VirtualKms | GpuTier::DesktopOnly, D3dBackend::Dxvk | D3dBackend::WineD3d) => (
            "GPU: Supported".to_string(),
            "Meets this app's graphics requirement (WineD3D / OpenGL).".to_string(),
        ),
        (false, GpuTier::VirtualBasic | GpuTier::Unsupported, _)
        | (false, _, D3dBackend::Software) => (
            "GPU: Limited (Software)".to_string(),
            "Expects OpenGL / WineD3D graphics, but this system is on basic software graphics. Windows may render slowly or fail.".to_string(),
        ),
    };

    if wants_dxvk && report.effective_backend != D3dBackend::Dxvk {
        if let Some(ref note) = extra {
            if !hint.contains(note.as_str()) {
                hint.push(' ');
                hint.push_str(note);
            }
        }
    }

    Some(AppGpuFit { badge, hint })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::process::Command;

    #[test]
    fn is_safe_hwcheck_path_rejects_backslash_traversal_and_repeated_slash_vfs() {
        assert!(!is_safe_hwcheck_path(Path::new("/run\\..\\etc\\shadow")));
        assert!(!is_safe_hwcheck_path(Path::new("///proc/self/environ")));
        assert!(!is_safe_hwcheck_path(Path::new("//dev/null")));
        assert!(!is_safe_hwcheck_path(Path::new("///sys/class/drm")));
        assert!(is_safe_hwcheck_path(Path::new("/run/wcos-hwcheck.json")));
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wcos-hwcheck-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn parses_all_five_tiers_and_unknown_tier_fails_closed_to_unsupported() {
        let cases = [
            (
                "Full",
                "amdgpu",
                GpuTier::Full,
                D3dBackend::Dxvk,
                false,
                "Full (DXVK / Vulkan)",
            ),
            (
                "virtual-kms",
                "virtio-pci",
                GpuTier::VirtualKms,
                D3dBackend::WineD3d,
                false,
                "Virtual display (WineD3D / OpenGL)",
            ),
            (
                "Desktop-only",
                "radeon",
                GpuTier::DesktopOnly,
                D3dBackend::WineD3d,
                false,
                "Desktop-only (WineD3D / OpenGL)",
            ),
            (
                "virtual-basic",
                "bochs-drm",
                GpuTier::VirtualBasic,
                D3dBackend::Software,
                true,
                "Basic virtual display (Software)",
            ),
            (
                "Unsupported",
                "simpledrm",
                GpuTier::Unsupported,
                D3dBackend::Software,
                true,
                "Unsupported GPU (Software)",
            ),
            (
                "BogusTier",
                "unknown",
                GpuTier::Unsupported,
                D3dBackend::Software,
                true,
                "Unsupported GPU (Software)",
            ),
        ];

        for (raw_tier, driver, want_tier, want_backend, want_fb, want_substr) in cases {
            let doc = format!(
                r#"{{"gpus": {{"best_tier": "{raw_tier}", "devices": [{{"tier": "{raw_tier}", "driver_active": "{driver}"}}]}}}}"#
            );
            let r = parse_report(&doc).expect("valid json");
            assert_eq!(r.tier, want_tier, "tier for {raw_tier}");
            assert_eq!(r.effective_backend, want_backend, "backend for {raw_tier}");
            assert_eq!(r.fallback_active, want_fb, "fallback for {raw_tier}");
            assert!(
                r.banner_title().contains(want_substr),
                "banner_title={:?} missing {:?}",
                r.banner_title(),
                want_substr
            );
            assert!(!r.banner_note().is_empty());
        }
    }

    #[test]
    fn nvidia_full_on_nouveau_falls_back_to_wined3d_and_names_optional_package() {
        let doc = r#"{
            "gpus": {
                "best_tier": "Full",
                "devices": [
                    {
                        "tier": "Full",
                        "driver_active": "nouveau",
                        "optional_package": "nvidia-open-wcos"
                    }
                ]
            }
        }"#;
        let r = parse_report(doc).expect("nvidia nouveau report");
        assert_eq!(r.tier, GpuTier::Full);
        assert_eq!(r.effective_backend, D3dBackend::WineD3d);
        assert!(r.fallback_active);
        assert_eq!(r.active_driver.as_deref(), Some("nouveau"));
        assert_eq!(r.optional_package.as_deref(), Some("nvidia-open-wcos"));
        assert!(r.banner_title().contains("WineD3D / OpenGL fallback"));
        assert!(r.banner_note().contains("nvidia-open-wcos"));

        // Opted-in nvidia driver uses DXVK.
        let opted_in = doc.replace("nouveau", "nvidia");
        let r2 = parse_report(&opted_in).expect("nvidia opted-in report");
        assert_eq!(r2.effective_backend, D3dBackend::Dxvk);
        assert!(!r2.fallback_active);
    }

    #[test]
    fn fails_closed_on_missing_symlink_fifo_directory_oversized_and_corrupt_files() {
        let dir = temp_dir("failclosed");

        // 1. Missing file -> NotFound.
        let missing = dir.join("does-not-exist.json");
        let err = read_report_from_path(&missing).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);

        // 2. Valid regular file works.
        let valid = dir.join("valid.json");
        fs::write(
            &valid,
            r#"{"gpus": {"best_tier": "virtual-kms", "devices": []}}"#,
        )
        .unwrap();
        assert_eq!(
            read_report_from_path(&valid).unwrap().tier,
            GpuTier::VirtualKms
        );

        // 3. Symlink -> rejected via O_NOFOLLOW.
        let link = dir.join("link.json");
        symlink(&valid, &link).unwrap();
        assert!(read_report_from_path(&link).is_err());

        // 4. Directory -> rejected via S_ISREG.
        assert!(read_report_from_path(&dir).is_err());

        // 5. Oversized (> 1 MiB) -> rejected via size cap.
        let big = dir.join("big.json");
        let pad = " ".repeat((MAX_HWCHECK_BYTES as usize) + 16);
        fs::write(
            &big,
            format!("{{\"gpus\":{{\"best_tier\":\"Full\"}}{pad}}}"),
        )
        .unwrap();
        assert!(read_report_from_path(&big).is_err());

        // 6. Corrupt JSON & missing gpus object -> rejected.
        let corrupt = dir.join("corrupt.json");
        fs::write(&corrupt, "{not valid json").unwrap();
        assert!(read_report_from_path(&corrupt).is_err());

        let no_gpus = dir.join("no_gpus.json");
        fs::write(&no_gpus, r#"{"cpu": "x86_64"}"#).unwrap();
        assert!(read_report_from_path(&no_gpus).is_err());

        // 7. FIFO -> does not hang (O_NONBLOCK) and rejected via S_ISREG.
        let fifo = dir.join("pipe.json");
        let status = Command::new("mkfifo").arg(&fifo).status().unwrap();
        assert!(status.success());
        assert!(read_report_from_path(&fifo).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn evaluates_per_app_gpu_fit_across_all_tiers_nouveau_and_fail_closed() {
        let full_dxvk = parse_report(
            r#"{"gpus":{"best_tier":"Full","devices":[{"tier":"Full","driver_active":"amdgpu"}]}}"#,
        )
        .unwrap();
        let full_nouveau = parse_report(
            r#"{"gpus":{"best_tier":"Full","devices":[{"tier":"Full","driver_active":"nouveau","optional_package":"nvidia-open-wcos"}]}}"#,
        )
        .unwrap();
        let vkms = parse_report(r#"{"gpus":{"best_tier":"virtual-kms","devices":[]}}"#).unwrap();
        let desktop_only =
            parse_report(r#"{"gpus":{"best_tier":"Desktop-only","devices":[]}}"#).unwrap();
        let vbasic =
            parse_report(r#"{"gpus":{"best_tier":"virtual-basic","devices":[]}}"#).unwrap();
        let unsupported =
            parse_report(r#"{"gpus":{"best_tier":"Unsupported","devices":[]}}"#).unwrap();

        // Fail-closed: absent report, console ("none") app, or unknown tier -> None.
        assert_eq!(
            evaluate_app_gpu(None, Some("Full"), Some("dxvk"), None),
            None
        );
        assert_eq!(
            evaluate_app_gpu(Some(&full_dxvk), Some("none"), Some("none"), None),
            None
        );
        assert_eq!(
            evaluate_app_gpu(Some(&full_dxvk), Some("Ultra"), None, None),
            None
        );

        // Full / DXVK app across tiers:
        let fit = evaluate_app_gpu(Some(&full_dxvk), Some("Full"), Some("dxvk"), None).unwrap();
        assert_eq!(fit.badge, "GPU: DXVK ready");

        let fit = evaluate_app_gpu(
            Some(&full_nouveau),
            Some("Full"),
            Some("dxvk"),
            Some("Falls back to WineD3D."),
        )
        .unwrap();
        assert_eq!(fit.badge, "GPU: WineD3D fallback");
        assert!(fit.hint.contains("nvidia-open-wcos"));
        assert!(fit.hint.contains("Falls back to WineD3D."));

        for r in [&vkms, &desktop_only] {
            let fit = evaluate_app_gpu(Some(r), Some("Full"), Some("dxvk"), None).unwrap();
            assert_eq!(fit.badge, "GPU: WineD3D fallback");
            assert!(fit.hint.contains("WineD3D / OpenGL"));
        }

        for r in [&vbasic, &unsupported] {
            let fit = evaluate_app_gpu(Some(r), Some("Full"), Some("dxvk"), None).unwrap();
            assert_eq!(fit.badge, "GPU: Unsupported");
            assert!(fit.hint.contains("software graphics"));
        }

        // Desktop-only / WineD3D app across tiers:
        for r in [&full_dxvk, &full_nouveau, &vkms, &desktop_only] {
            let fit =
                evaluate_app_gpu(Some(r), Some("Desktop-only"), Some("wined3d"), None).unwrap();
            assert_eq!(fit.badge, "GPU: Supported");
        }
        for r in [&vbasic, &unsupported] {
            let fit =
                evaluate_app_gpu(Some(r), Some("Desktop-only"), Some("wined3d"), None).unwrap();
            assert_eq!(fit.badge, "GPU: Limited (Software)");
        }
    }

    #[test]
    fn rejects_traversal_system_paths_and_nul_reports() {
        assert!(!is_safe_hwcheck_path(Path::new("")));
        assert!(!is_safe_hwcheck_path(Path::new(
            "/tmp/../run/wcos-hwcheck.json"
        )));
        assert!(!is_safe_hwcheck_path(Path::new("/proc/self/cmdline")));
        assert!(!is_safe_hwcheck_path(Path::new("/dev/null")));
        assert!(read_report_from_path(Path::new("/dev/null")).is_err());
        assert!(parse_report("{\"gpus\":{\"best_tier\":\"Full\"}}\0").is_err());
        assert!(!is_safe_hwcheck_path(Path::new("   ")));
        assert!(!is_safe_hwcheck_path(Path::new("/tmp/bad\x07.json")));
        assert!(!is_safe_hwcheck_path(Path::new(&format!(
            "/{}",
            "a".repeat(MAX_HWCHECK_PATH_BYTES + 1)
        ))));
        assert!(parse_report("{\"gpus\":{\"best_tier\":\"Full\"}}\x07").is_err());
    }

    #[test]
    fn baremetal_hybrid_gpu_empty_json_and_oversized_driver_strings() {
        assert!(parse_report("").is_err());
        assert!(parse_report(
            "   
	  "
        )
        .is_err());

        // Hybrid laptop where nouveau dGPU precedes amdgpu iGPU: Full DXVK must win.
        let hybrid = r#"{
            "gpus": {
                "best_tier": "Full",
                "devices": [
                    {"tier": "Full", "driver_active": "nouveau", "optional_package": "nvidia-open"},
                    {"tier": "Full", "driver_active": "amdgpu"}
                ]
            }
        }"#;
        let rep = parse_report(hybrid).expect("hybrid report");
        assert_eq!(rep.tier, GpuTier::Full);
        assert_eq!(rep.effective_backend, D3dBackend::Dxvk);
        assert_eq!(rep.active_driver.as_deref(), Some("amdgpu"));

        // Oversized driver/package strings are clamped cleanly (<= 64 chars) without panicking.
        let huge = "a".repeat(512);
        let over = format!(
            r#"{{"gpus":{{"best_tier":"Full","devices":[{{"tier":"Full","driver_active":"nouveau","optional_package":"{huge}"}}]}}}}"#
        );
        let orep = parse_report(&over).expect("oversized optional_package");
        assert!(orep.optional_package.as_deref().unwrap_or("").len() <= 64);
    }
}
