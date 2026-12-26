// SPDX-License-Identifier: MPL-2.0
//! Phase 7 Tier 2 (P7-13): Custom snap zones — simple grid zone editor, drag-with-modifier
//! drop targeting, and optional per-app "reopen in last zone" memory.
//!
//! Pure Rust, no GTK, no network, safe Rust only. Builds on `geometry::WorkArea`.

use crate::geometry::WorkArea;
use crate::text::{clean_app_id, clean_title};

/// Maximum saved custom templates.
pub const MAX_CUSTOM_TEMPLATES: usize = 16;
/// Maximum zones in a single custom template.
pub const MAX_ZONES_PER_TEMPLATE: usize = 16;
/// Maximum apps remembered for "reopen in last zone".
pub const MAX_REMEMBERED_APP_ZONES: usize = 256;
/// Basis-point denominator (10_000 = 100.00%).
pub const BP_FULL: u16 = 10_000;
/// Minimum zone width/height in basis points (5.00%).
pub const MIN_ZONE_BP: u16 = 500;
/// Maximum gap between zones in logical pixels.
pub const MAX_ZONE_GAP_PX: u16 = 48;
/// Maximum accepted byte length for a modifier name.
pub const MAX_MODIFIER_LEN: usize = 32;
/// Maximum accepted byte length for a template ID.
pub const MAX_TEMPLATE_ID_BYTES: usize = 64;
/// Maximum accepted byte length for a template display name.
pub const MAX_TEMPLATE_NAME_BYTES: usize = 128;

/// Modifier key held while dragging a window to activate custom snap zones.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ZoneModifier {
    #[default]
    Shift,
    Ctrl,
    Alt,
    Super,
}

impl ZoneModifier {
    pub fn parse(s: &str) -> Option<Self> {
        if s.len() > MAX_MODIFIER_LEN || s.contains('\0') || s.chars().any(|c| c.is_control()) {
            return None;
        }
        match s.trim().to_ascii_lowercase().as_str() {
            "shift" => Some(Self::Shift),
            "ctrl" | "control" => Some(Self::Ctrl),
            "alt" => Some(Self::Alt),
            "super" | "meta" | "win" => Some(Self::Super),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Shift => "shift",
            Self::Ctrl => "ctrl",
            Self::Alt => "alt",
            Self::Super => "super",
        }
    }
}

/// One zone in a custom template, expressed in basis points (0..=10_000) of the work area.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZoneCell {
    pub x_bp: u16,
    pub y_bp: u16,
    pub w_bp: u16,
    pub h_bp: u16,
    pub label: String,
}

impl ZoneCell {
    pub fn is_valid(&self) -> bool {
        self.w_bp >= MIN_ZONE_BP
            && self.h_bp >= MIN_ZONE_BP
            && u32::from(self.x_bp) + u32::from(self.w_bp) <= u32::from(BP_FULL)
            && u32::from(self.y_bp) + u32::from(self.h_bp) <= u32::from(BP_FULL)
    }

    /// Resolve this zone cell to logical pixel coordinates inside `area`, respecting `gap_px`.
    pub fn to_work_area(&self, area: WorkArea, gap_px: u16) -> WorkArea {
        if area.width <= 0
            || area.height <= 0
            || area.x.checked_add(area.width).is_none()
            || area.y.checked_add(area.height).is_none()
        {
            return WorkArea {
                x: area.x,
                y: area.y,
                width: 0,
                height: 0,
            };
        }
        let gap = i32::from(gap_px.min(MAX_ZONE_GAP_PX));
        let half_gap = gap / 2;
        let scale_px = |dim: i32, bp: u16| -> i32 {
            i32::try_from((i64::from(dim) * i64::from(bp)) / i64::from(BP_FULL)).unwrap_or(0)
        };
        let x0 = area.x.saturating_add(scale_px(area.width, self.x_bp));
        let y0 = area.y.saturating_add(scale_px(area.height, self.y_bp));
        let x1 = area
            .x
            .saturating_add(scale_px(area.width, self.x_bp.saturating_add(self.w_bp)));
        let y1 = area
            .y
            .saturating_add(scale_px(area.height, self.y_bp.saturating_add(self.h_bp)));

        let left_inset = if self.x_bp == 0 { gap } else { half_gap };
        let right_inset = if self.x_bp.saturating_add(self.w_bp) >= BP_FULL {
            gap
        } else {
            half_gap
        };
        let top_inset = if self.y_bp == 0 { gap } else { half_gap };
        let bottom_inset = if self.y_bp.saturating_add(self.h_bp) >= BP_FULL {
            gap
        } else {
            half_gap
        };

        let rx = x0
            .saturating_add(left_inset)
            .clamp(area.x, area.x + area.width - 1);
        let ry = y0
            .saturating_add(top_inset)
            .clamp(area.y, area.y + area.height - 1);
        let max_w = (area.x + area.width - rx).max(1);
        let max_h = (area.y + area.height - ry).max(1);
        let rw = x1
            .saturating_sub(right_inset)
            .saturating_sub(rx)
            .clamp(1, max_w);
        let rh = y1
            .saturating_sub(bottom_inset)
            .saturating_sub(ry)
            .clamp(1, max_h);

        WorkArea {
            x: rx,
            y: ry,
            width: rw,
            height: rh,
        }
    }
}

/// A named custom snap-zone grid template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomZoneTemplate {
    pub id: String,
    pub name: String,
    pub gap_px: u16,
    pub zones: Vec<ZoneCell>,
}

impl CustomZoneTemplate {
    /// Build an exact `cols x rows` grid template (`1..=4` each, `cols * rows <= 16`).
    pub fn grid(id: &str, name: &str, cols: u8, rows: u8, gap_px: u16) -> Result<Self, String> {
        if id.len() > MAX_TEMPLATE_ID_BYTES
            || name.len() > MAX_TEMPLATE_NAME_BYTES
            || id.contains('\0')
            || name.contains('\0')
            || id.chars().any(|c| c.is_control())
            || name.chars().any(|c| c.is_control())
        {
            return Err("template id or name contains control char, NUL, or exceeds limit".into());
        }
        let clean_id = clean_app_id(id);
        if clean_id.is_empty() {
            return Err("template id must not be empty".into());
        }
        if cols == 0 || rows == 0 {
            return Err("grid must have at least 1 column and 1 row".into());
        }
        let total = usize::from(cols) * usize::from(rows);
        if total > MAX_ZONES_PER_TEMPLATE {
            return Err(format!("grid exceeds max {MAX_ZONES_PER_TEMPLATE} zones"));
        }
        let mut zones = Vec::with_capacity(total);
        let grid_bp = |step: u8, total: u8| -> u16 {
            u16::try_from((u32::from(BP_FULL) * u32::from(step)) / u32::from(total))
                .unwrap_or(BP_FULL)
        };
        for r in 0..rows {
            let y0 = grid_bp(r, rows);
            let y1 = grid_bp(r + 1, rows);
            for c in 0..cols {
                let x0 = grid_bp(c, cols);
                let x1 = grid_bp(c + 1, cols);
                let idx = zones.len() + 1;
                zones.push(ZoneCell {
                    x_bp: x0,
                    y_bp: y0,
                    w_bp: x1 - x0,
                    h_bp: y1 - y0,
                    label: format!("Zone {idx}"),
                });
            }
        }
        Ok(Self {
            id: clean_id,
            name: clean_title(name),
            gap_px: gap_px.min(MAX_ZONE_GAP_PX),
            zones,
        })
    }

    /// Ultrawide 25% / 50% / 25% three-column preset.
    pub fn ultrawide_three_column(id: &str, name: &str, gap_px: u16) -> Self {
        Self {
            id: clean_app_id(id),
            name: clean_title(name),
            gap_px: gap_px.min(MAX_ZONE_GAP_PX),
            zones: vec![
                ZoneCell {
                    x_bp: 0,
                    y_bp: 0,
                    w_bp: 2500,
                    h_bp: BP_FULL,
                    label: "Left".into(),
                },
                ZoneCell {
                    x_bp: 2500,
                    y_bp: 0,
                    w_bp: 5000,
                    h_bp: BP_FULL,
                    label: "Center".into(),
                },
                ZoneCell {
                    x_bp: 7500,
                    y_bp: 0,
                    w_bp: 2500,
                    h_bp: BP_FULL,
                    label: "Right".into(),
                },
            ],
        }
    }

    /// Zone editor action: split `zone_index` into two equal halves (vertical = left/right).
    pub fn split_zone(&mut self, zone_index: usize, vertical: bool) -> Result<(), String> {
        if self.zones.len() >= MAX_ZONES_PER_TEMPLATE {
            return Err("template reached maximum zone count".into());
        }
        let cell = self
            .zones
            .get(zone_index)
            .cloned()
            .ok_or_else(|| "zone index out of range".to_string())?;
        let (first, second) = if vertical {
            let half = cell.w_bp / 2;
            let rem = cell.w_bp - half;
            if half < MIN_ZONE_BP || rem < MIN_ZONE_BP {
                return Err("zone too narrow to split".into());
            }
            (
                ZoneCell {
                    x_bp: cell.x_bp,
                    y_bp: cell.y_bp,
                    w_bp: half,
                    h_bp: cell.h_bp,
                    label: format!("{} A", cell.label),
                },
                ZoneCell {
                    x_bp: cell.x_bp + half,
                    y_bp: cell.y_bp,
                    w_bp: rem,
                    h_bp: cell.h_bp,
                    label: format!("{} B", cell.label),
                },
            )
        } else {
            let half = cell.h_bp / 2;
            let rem = cell.h_bp - half;
            if half < MIN_ZONE_BP || rem < MIN_ZONE_BP {
                return Err("zone too short to split".into());
            }
            (
                ZoneCell {
                    x_bp: cell.x_bp,
                    y_bp: cell.y_bp,
                    w_bp: cell.w_bp,
                    h_bp: half,
                    label: format!("{} Top", cell.label),
                },
                ZoneCell {
                    x_bp: cell.x_bp,
                    y_bp: cell.y_bp + half,
                    w_bp: cell.w_bp,
                    h_bp: rem,
                    label: format!("{} Bottom", cell.label),
                },
            )
        };
        if let Some(slot) = self.zones.get_mut(zone_index) {
            *slot = first;
        }
        self.zones.insert(zone_index + 1, second);
        Ok(())
    }

    /// Zone editor action: merge two adjacent, aligned zones into one rectangle.
    pub fn merge_zones(&mut self, a: usize, b: usize) -> Result<(), String> {
        if a == b || a >= self.zones.len() || b >= self.zones.len() {
            return Err("invalid zone indices for merge".into());
        }
        let (lo, hi) = if a < b { (a, b) } else { (b, a) };
        let (Some(za), Some(zb)) = (self.zones.get(lo), self.zones.get(hi)) else {
            return Err("zone index out of range".to_string());
        };

        let horiz_adjacent = za.y_bp == zb.y_bp
            && za.h_bp == zb.h_bp
            && (za.x_bp + za.w_bp == zb.x_bp || zb.x_bp + zb.w_bp == za.x_bp);
        let vert_adjacent = za.x_bp == zb.x_bp
            && za.w_bp == zb.w_bp
            && (za.y_bp + za.h_bp == zb.y_bp || zb.y_bp + zb.h_bp == za.y_bp);

        if !horiz_adjacent && !vert_adjacent {
            return Err("zones must share a full edge to merge".into());
        }

        let x0 = za.x_bp.min(zb.x_bp);
        let y0 = za.y_bp.min(zb.y_bp);
        let x1 = (za.x_bp + za.w_bp).max(zb.x_bp + zb.w_bp);
        let y1 = (za.y_bp + za.h_bp).max(zb.y_bp + zb.h_bp);
        let merged = ZoneCell {
            x_bp: x0,
            y_bp: y0,
            w_bp: x1 - x0,
            h_bp: y1 - y0,
            label: za.label.clone(),
        };
        self.zones.remove(hi);
        if let Some(slot) = self.zones.get_mut(lo) {
            *slot = merged;
        }
        Ok(())
    }

    pub fn resolve_zones(&self, area: WorkArea) -> Vec<WorkArea> {
        if area.width <= 0 || area.height <= 0 {
            return Vec::new();
        }
        self.zones
            .iter()
            .filter(|z| z.is_valid())
            .map(|z| z.to_work_area(area, self.gap_px))
            .collect()
    }

    /// Return the index of the zone containing `(px, py)` inside `area`.
    pub fn hit_test(&self, area: WorkArea, px: i32, py: i32) -> Option<usize> {
        let resolved = self.resolve_zones(area);
        resolved.iter().position(|r| {
            px >= r.x
                && px < r.x.saturating_add(r.width)
                && py >= r.y
                && py < r.y.saturating_add(r.height)
        })
    }
}

/// Interactive state for the simple grid zone editor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZoneEditorState {
    pub template: CustomZoneTemplate,
    pub selected_zone: Option<usize>,
    pub dirty: bool,
}

impl ZoneEditorState {
    pub fn new(template: CustomZoneTemplate) -> Self {
        let selected_zone = if template.zones.is_empty() {
            None
        } else {
            Some(0)
        };
        Self {
            template,
            selected_zone,
            dirty: false,
        }
    }

    pub fn split_selected(&mut self, vertical: bool) -> Result<(), String> {
        let idx = self
            .selected_zone
            .ok_or_else(|| "no zone selected".to_string())?;
        self.template.split_zone(idx, vertical)?;
        self.dirty = true;
        Ok(())
    }

    pub fn merge_selected_with(&mut self, other: usize) -> Result<(), String> {
        let idx = self
            .selected_zone
            .ok_or_else(|| "no zone selected".to_string())?;
        self.template.merge_zones(idx, other)?;
        self.selected_zone = Some(idx.min(other));
        self.dirty = true;
        Ok(())
    }

    pub fn set_gap(&mut self, gap_px: u16) {
        self.template.gap_px = gap_px.min(MAX_ZONE_GAP_PX);
        self.dirty = true;
    }
}

/// Remembered last zone assignment for one application (`reopen_in_last_zone`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RememberedAppZone {
    pub app_id: String,
    pub template_id: String,
    pub zone_index: usize,
}

/// Manages custom snap-zone templates, modifier-drag drops, and optional reopen-in-last-zone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomZoneManager {
    pub templates: Vec<CustomZoneTemplate>,
    pub active_template_id: String,
    pub drag_modifier: ZoneModifier,
    pub reopen_in_last_zone: bool,
    pub remembered: Vec<RememberedAppZone>,
}

impl Default for CustomZoneManager {
    fn default() -> Self {
        let ultrawide =
            CustomZoneTemplate::ultrawide_three_column("ultrawide-3col", "Ultrawide 3-Column", 8);
        let active_id = ultrawide.id.clone();
        Self {
            templates: vec![ultrawide],
            active_template_id: active_id,
            drag_modifier: ZoneModifier::Shift,
            reopen_in_last_zone: false,
            remembered: Vec::new(),
        }
    }
}

impl CustomZoneManager {
    pub fn add_template(&mut self, template: CustomZoneTemplate) -> Result<(), String> {
        if template.id.is_empty()
            || template.id.len() > MAX_TEMPLATE_ID_BYTES
            || template.id.contains('\0')
            || template.id.chars().any(|c| c.is_control())
            || template.zones.is_empty()
            || template.zones.len() > MAX_ZONES_PER_TEMPLATE
            || !template.zones.iter().all(ZoneCell::is_valid)
        {
            return Err("template must have a valid id and bounded valid zones".into());
        }
        if let Some(existing) = self.templates.iter_mut().find(|t| t.id == template.id) {
            *existing = template;
            return Ok(());
        }
        if self.templates.len() >= MAX_CUSTOM_TEMPLATES {
            return Err(format!(
                "maximum {MAX_CUSTOM_TEMPLATES} custom templates reached"
            ));
        }
        self.templates.push(template);
        Ok(())
    }

    pub fn active_template(&self) -> Option<&CustomZoneTemplate> {
        self.templates
            .iter()
            .find(|t| t.id == self.active_template_id)
            .or_else(|| self.templates.first())
    }

    /// Handle a window drag drop at `(px, py)`. Only activates when `modifier_held` is true.
    pub fn drop_window(
        &mut self,
        app_id: &str,
        area: WorkArea,
        px: i32,
        py: i32,
        modifier_held: bool,
    ) -> Option<(usize, WorkArea)> {
        if !modifier_held
            || app_id.len() > 256
            || app_id.contains('\0')
            || app_id.chars().any(|c| c.is_control())
        {
            return None;
        }
        let tpl = self.active_template()?.clone();
        let zone_idx = tpl.hit_test(area, px, py)?;
        let rect = tpl.resolve_zones(area).into_iter().nth(zone_idx)?;
        let clean_id = clean_app_id(app_id);
        if !clean_id.is_empty() {
            self.remember_app_zone(&clean_id, &tpl.id, zone_idx);
        }
        Some((zone_idx, rect))
    }

    fn remember_app_zone(&mut self, app_id: &str, template_id: &str, zone_index: usize) {
        if let Some(entry) = self.remembered.iter_mut().find(|r| r.app_id == app_id) {
            entry.template_id = template_id.to_string();
            entry.zone_index = zone_index;
            return;
        }
        if self.remembered.len() >= MAX_REMEMBERED_APP_ZONES {
            self.remembered.remove(0);
        }
        self.remembered.push(RememberedAppZone {
            app_id: app_id.to_string(),
            template_id: template_id.to_string(),
            zone_index,
        });
    }

    /// If `reopen_in_last_zone` is enabled, return the resolved rect for `app_id`'s saved zone.
    pub fn reopen_rect_for_app(&self, app_id: &str, area: WorkArea) -> Option<WorkArea> {
        if !self.reopen_in_last_zone
            || app_id.len() > 256
            || app_id.contains('\0')
            || app_id.chars().any(|c| c.is_control())
        {
            return None;
        }
        let clean_id = clean_app_id(app_id);
        let entry = self.remembered.iter().find(|r| r.app_id == clean_id)?;
        let tpl = self.templates.iter().find(|t| t.id == entry.template_id)?;
        tpl.resolve_zones(area).into_iter().nth(entry.zone_index)
    }
}

/// TOCTOU-safe read of a persisted custom-zone drag modifier
/// (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY` + `fmeta` regular-file and size checks).
/// Falls back cleanly to `ZoneModifier::Shift` on missing, symlinked, or corrupt files.
#[allow(dead_code)]
pub fn load_zone_modifier_from_file(path: &std::path::Path) -> ZoneModifier {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Component;

    let Some(raw) = path.to_str() else {
        return ZoneModifier::Shift;
    };
    let vfs = format!("/{}", raw.trim_start_matches('/'));
    if !path.is_absolute()
        || raw.len() > 4096
        || raw.contains('\0')
        || raw.chars().any(|c| c.is_control())
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || raw.replace('\\', "/").split('/').any(|seg| seg == "..")
        || matches!(vfs.as_str(), "/dev" | "/proc" | "/sys")
        || vfs.starts_with("/dev/")
        || vfs.starts_with("/proc/")
        || vfs.starts_with("/sys/")
    {
        return ZoneModifier::Shift;
    }
    for anc in path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc == std::path::Path::new("/") {
            break;
        }
        if let Ok(m) = std::fs::symlink_metadata(anc) {
            if m.file_type().is_symlink() || !m.is_dir() {
                return ZoneModifier::Shift;
            }
        }
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return ZoneModifier::Shift;
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_MODIFIER_LEN as u64 {
        return ZoneModifier::Shift;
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
        return ZoneModifier::Shift;
    };
    use std::os::unix::fs::PermissionsExt;
    let Ok(fmeta) = file.metadata() else {
        return ZoneModifier::Shift;
    };
    if !fmeta.is_file()
        || fmeta.len() > MAX_MODIFIER_LEN as u64
        || (fmeta.permissions().mode() & 0o444) == 0
    {
        return ZoneModifier::Shift;
    }
    let mut buf = Vec::new();
    if file
        .take((MAX_MODIFIER_LEN + 1) as u64)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() > MAX_MODIFIER_LEN
    {
        return ZoneModifier::Shift;
    }
    let Ok(text) = String::from_utf8(buf) else {
        return ZoneModifier::Shift;
    };
    ZoneModifier::parse(&text).unwrap_or(ZoneModifier::Shift)
}

/// TOCTOU-safe atomic save of the custom-zone drag modifier; fails closed on read-only Live USB
/// dirs with zero partial `.tmp` files and clean offline copy (no raw user paths).
#[allow(dead_code)]
pub fn save_zone_modifier_atomic(
    path: &std::path::Path,
    modifier: ZoneModifier,
) -> Result<(), &'static str> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Component;

    let Some(raw) = path.to_str() else {
        return Err("Custom zones settings path is invalid.");
    };
    use std::os::unix::fs::PermissionsExt;
    let vfs = format!("/{}", raw.trim_start_matches('/'));
    if !path.is_absolute()
        || raw.len() > 4096
        || raw.contains('\0')
        || raw.chars().any(|c| c.is_control())
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || raw.replace('\\', "/").split('/').any(|seg| seg == "..")
        || matches!(vfs.as_str(), "/dev" | "/proc" | "/sys")
        || vfs.starts_with("/dev/")
        || vfs.starts_with("/proc/")
        || vfs.starts_with("/sys/")
    {
        return Err("Custom zones settings path is invalid.");
    }
    let Some(parent) = path.parent() else {
        return Err("Custom zones settings folder is unavailable.");
    };
    for anc in path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc == std::path::Path::new("/") {
            break;
        }
        if let Ok(m) = std::fs::symlink_metadata(anc) {
            if m.file_type().is_symlink() || !m.is_dir() {
                return Err("Custom zones settings folder is not a safe local directory.");
            }
        }
    }
    if let Ok(pm) = std::fs::symlink_metadata(parent) {
        if (pm.permissions().mode() & 0o222) == 0 {
            return Err(
                "Storage is read-only. Custom zone settings stay active for this session only.",
            );
        }
    }
    if let Ok(m) = std::fs::symlink_metadata(path) {
        if m.file_type().is_symlink() || !m.is_file() {
            return Err("Custom zones settings file is not a regular local file.");
        }
    }
    const O_NOFOLLOW: i32 = 0x20000;
    const O_CLOEXEC: i32 = 0x80000;
    const O_NOCTTY: i32 = 0x100;
    let tmp = parent.join(format!(".wcos-zones.tmp.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut f = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW | O_CLOEXEC | O_NOCTTY)
        .open(&tmp)
    {
        Ok(f) => f,
        Err(e) if e.raw_os_error() == Some(30) => {
            return Err(
                "Storage is read-only. Custom zone settings stay active for this session only.",
            );
        }
        Err(_) => {
            return Err(
                "Could not save custom zone settings. Changes stay active for this session only.",
            );
        }
    };
    if f.write_all(modifier.name().as_bytes()).is_err() || f.sync_all().is_err() {
        drop(f);
        let _ = std::fs::remove_file(&tmp);
        return Err(
            "Could not save custom zone settings. Changes stay active for this session only.",
        );
    }
    drop(f);
    if std::fs::rename(&tmp, path).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err(
            "Could not save custom zone settings. Changes stay active for this session only.",
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::geometry::{work_area, Edge};

    #[test]
    fn grid_and_editor_split_merge_stay_inside_work_area() {
        let area = work_area(3440, 1440, Edge::Bottom);
        let tpl = CustomZoneTemplate::grid("grid-2x2", "2x2 Grid", 2, 2, 10).unwrap();
        assert_eq!(tpl.zones.len(), 4);

        let mut editor = ZoneEditorState::new(tpl);
        editor.split_selected(true).unwrap();
        assert!(editor.dirty);
        assert_eq!(editor.template.zones.len(), 5);

        // Merge the two newly split halves back together.
        editor.merge_selected_with(1).unwrap();
        assert_eq!(editor.template.zones.len(), 4);

        for rect in editor.template.resolve_zones(area) {
            assert!(rect.width > 0 && rect.height > 0);
            assert!(rect.x >= area.x && rect.y >= area.y);
            assert!(rect.x + rect.width <= area.x + area.width);
            assert!(rect.y + rect.height <= area.y + area.height);
        }
    }

    #[test]
    fn modifier_drag_drop_and_reopen_in_last_zone_work_cleanly() {
        let area = work_area(3440, 1440, Edge::Bottom);
        let mut mgr = CustomZoneManager::default();
        assert_eq!(mgr.drag_modifier, ZoneModifier::Shift);
        assert!(!mgr.reopen_in_last_zone);

        // Without modifier held, drop is ignored.
        assert!(mgr
            .drop_window("org.wcos.Explorer", area, 1720, 500, false)
            .is_none());

        // With modifier held over center 50% column, snaps into zone 1.
        let (idx, rect) = mgr
            .drop_window("org.wcos.Explorer", area, 1720, 500, true)
            .unwrap();
        assert_eq!(idx, 1);
        assert!(rect.width > 1600);

        // Reopen is off by default, then returns the saved rect once enabled.
        assert!(mgr.reopen_rect_for_app("org.wcos.Explorer", area).is_none());
        mgr.reopen_in_last_zone = true;
        assert_eq!(
            mgr.reopen_rect_for_app("org.wcos.Explorer", area),
            Some(rect)
        );
    }

    #[test]
    fn zone_modifier_parses_and_non_adjacent_merge_fails_closed() {
        assert_eq!(ZoneModifier::parse("shift"), Some(ZoneModifier::Shift));
        assert_eq!(ZoneModifier::parse("Ctrl"), Some(ZoneModifier::Ctrl));
        assert_eq!(ZoneModifier::parse("invalid"), None);

        let mut tpl = CustomZoneTemplate::grid("g", "G", 2, 2, 0).unwrap();
        // Zone 0 (top-left) and Zone 3 (bottom-right) are diagonal, not adjacent.
        assert!(tpl.merge_zones(0, 3).is_err());
    }

    #[test]
    fn rejects_nul_modifier_grid_and_zero_work_area() {
        assert_eq!(ZoneModifier::parse("shift\0"), None);
        assert_eq!(ZoneModifier::parse("shift\n"), None);
        let huge = "a".repeat(MAX_MODIFIER_LEN + 1);
        assert_eq!(ZoneModifier::parse(&huge), None);
        assert!(CustomZoneTemplate::grid("id\0", "Name", 2, 2, 8).is_err());

        let cell = ZoneCell {
            x_bp: 0,
            y_bp: 0,
            w_bp: BP_FULL,
            h_bp: BP_FULL,
            label: "All".into(),
        };
        let zero = WorkArea {
            x: 10,
            y: 20,
            width: 0,
            height: 0,
        };
        assert_eq!(cell.to_work_area(zero, 8), zero);
        assert!(CustomZoneTemplate::grid("bad\x07id", "Name", 2, 2, 8).is_err());
        assert!(CustomZoneTemplate::grid("   ", "Name", 2, 2, 8).is_err());
        let mut mgr = CustomZoneManager::default();
        assert!(mgr
            .drop_window(
                "app\x07id",
                WorkArea {
                    x: 0,
                    y: 0,
                    width: 1000,
                    height: 800
                },
                500,
                400,
                true
            )
            .is_none());
    }

    #[test]
    fn baremetal_custom_zones_unsettled_geometry_and_readonly_state_fail_closed() {
        use std::os::unix::fs::PermissionsExt;
        let tmpl = CustomZoneTemplate::grid("g", "Grid", 2, 2, 8).unwrap();
        assert!(tmpl
            .resolve_zones(WorkArea {
                x: 0,
                y: 0,
                width: 0,
                height: 720
            })
            .is_empty());
        assert!(tmpl
            .resolve_zones(WorkArea {
                x: 0,
                y: 0,
                width: -10,
                height: 720
            })
            .is_empty());

        let dir = std::env::temp_dir().join(format!("wcos-cz-ro-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("modifier.conf");
        save_zone_modifier_atomic(&f, ZoneModifier::Alt).unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        assert_eq!(load_zone_modifier_from_file(&f), ZoneModifier::Alt);
        let err = save_zone_modifier_atomic(&dir.join("out.conf"), ZoneModifier::Ctrl).unwrap_err();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(err.contains("this session only"));
        assert!(!err.contains("wcos-cz-ro"));

        let link = dir.join("link.conf");
        let _ = std::os::unix::fs::symlink(&f, &link);
        assert_eq!(load_zone_modifier_from_file(&link), ZoneModifier::Shift);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
