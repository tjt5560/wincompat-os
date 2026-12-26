// SPDX-License-Identifier: MPL-2.0
//! Unified Settings > Personalization window (M1_SPEC P1, P4, P5, P6/P7, P10; Phase 3 Exit 3).
//!
//! One page with all shell personalization controls in plain text:
//! - Live theme switching (Aurora, Glass Silk, Dusk Ridges) with no restart
//! - Per-theme default wallpapers and safe custom local wallpaper selector
//! - Taskbar screen edge (Bottom, Top, Left, Right) applied immediately
//! - Taskbar combine-buttons toggle (preserving pinned apps and order)
//! - Start menu Recommended section toggle and recent-files privacy switch + clear
//! - Web search provider selector (P9: off by default, neutral alphabetical list, Custom URL)
//! - Reduce motion toggle
//! - Reset to defaults button
//!
//! Strictly offline: zero network access, zero markup parsing, symlink-safe atomic writes.

use std::cell::{Cell, RefCell};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;

use gtk4 as gtk;
use gtk4::gdk;
use gtk4::glib;
use gtk4::prelude::*;

use crate::geometry::Edge;
use crate::json::{self, Value as JsonValue};
use crate::oobe::{self, PrivacyChoices, PrivacyItemSpec, DATA_SHARING_ITEMS, UPDATES_ITEM};
use crate::search_provider::{self, SearchProvider, BUILTIN_PROVIDERS};
use crate::settings::{self, Settings};
use crate::start::small_label;
use crate::text::clean;
use crate::theme::Theme;
use crate::wallpaper::{self, WallpaperChoice};

pub const TITLE: &str = "Personalization";

pub fn theme_display_name(t: Theme) -> &'static str {
    match t {
        Theme::Aurora => "Aurora (Dark)",
        Theme::GlassSilk => "Glass Silk (Light)",
        Theme::DuskRidges => "Dusk Ridges (Dark)",
    }
}

pub fn edge_display_name(e: Edge) -> &'static str {
    match e {
        Edge::Bottom => "Bottom",
        Edge::Top => "Top",
        Edge::Left => "Left",
        Edge::Right => "Right",
    }
}

pub fn provider_dropdown_labels() -> Vec<&'static str> {
    let mut labels = Vec::with_capacity(BUILTIN_PROVIDERS.len() + 2);
    labels.push("None (off)");
    for p in BUILTIN_PROVIDERS {
        labels.push(p.name);
    }
    labels.push("Custom URL");
    labels
}

pub fn custom_dropdown_index() -> u32 {
    u32::try_from(BUILTIN_PROVIDERS.len() + 1).unwrap_or(u32::MAX)
}

pub fn provider_to_dropdown_index(provider: &SearchProvider) -> u32 {
    match provider {
        SearchProvider::None => 0,
        SearchProvider::Builtin(id) => BUILTIN_PROVIDERS
            .iter()
            .position(|p| p.id == *id)
            .and_then(|i| u32::try_from(i + 1).ok())
            .unwrap_or(0),
        SearchProvider::Custom(_) => custom_dropdown_index(),
    }
}

pub fn dropdown_index_to_builtin(idx: u32) -> Option<SearchProvider> {
    if idx == 0 {
        return Some(SearchProvider::None);
    }
    let bi = usize::try_from(idx).ok()?.checked_sub(1)?;
    BUILTIN_PROVIDERS
        .get(bi)
        .map(|p| SearchProvider::Builtin(p.id))
}

pub fn should_close_on_key(key: gdk::Key) -> bool {
    key == gdk::Key::Escape
}

fn plain_label(class: &str, text: &str) -> gtk::Label {
    let l = small_label(class);
    l.set_use_markup(false);
    l.set_ellipsize(gtk::pango::EllipsizeMode::None);
    l.set_wrap(true);
    l.set_wrap_mode(gtk::pango::WrapMode::WordChar);
    l.set_text(text);
    l
}

fn section_heading(text: &str) -> gtk::Label {
    plain_label("wcos-center-section", text)
}

fn switch_row(title: &str, subtitle: &str) -> (gtk::Box, gtk::Switch) {
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    let col = gtk::Box::new(gtk::Orientation::Vertical, 2);
    col.set_hexpand(true);
    col.append(&plain_label("wcos-center-name", title));
    col.append(&plain_label("wcos-center-note", subtitle));
    let sw = gtk::Switch::new();
    sw.set_valign(gtk::Align::Center);
    sw.update_property(&[gtk::accessible::Property::Label(title)]);
    row.append(&col);
    row.append(&sw);
    (row, sw)
}

pub const BOOT_ENTRIES_ENV_VAR: &str = "WCOS_BOOT_ENTRIES_PATH";
pub const SYSTEM_BOOT_ENTRIES_PATH: &str = "/etc/wcos/boot_entries.json";
pub const MAX_BOOT_ENTRIES_BYTES: usize = 32 * 1024;
pub const MAX_BOOT_ENTRIES_PATH_BYTES: usize = 4096;

/// Strictly offline, read-only system & session info for Settings > About / Live Session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AboutInfo {
    pub version: String,
    pub session_mode: &'static str,
    pub slot_code: &'static str,
    pub active_slot_label: String,
    pub theme_label: &'static str,
}

fn json_obj_get<'a>(obj: &'a [(String, JsonValue)], key: &str) -> Option<&'a JsonValue> {
    obj.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

/// Resolve `boot_entries.json` path:
/// 1) `WCOS_BOOT_ENTRIES_PATH` override if set and non-empty,
/// 2) `<config_dir>/boot_entries.json` beside `shell.conf` if present,
/// 3) `/etc/wcos/boot_entries.json` if present.
pub fn resolve_boot_entries_path(shell_conf_path: &Path) -> Option<PathBuf> {
    if let Ok(env_path) = std::env::var(BOOT_ENTRIES_ENV_VAR) {
        let trimmed = env_path.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    let user_path = shell_conf_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("boot_entries.json");
    if fs::symlink_metadata(&user_path).is_ok() {
        return Some(user_path);
    }
    let sys_path = PathBuf::from(SYSTEM_BOOT_ENTRIES_PATH);
    if fs::symlink_metadata(&sys_path).is_ok() {
        return Some(sys_path);
    }
    None
}

/// Read `boot_entries.json` read-only and fail closed to a graceful "Live session" fallback
/// on missing, symlinked, non-regular, oversized, or malformed files.
fn is_safe_boot_entries_path(path: &Path) -> bool {
    if path.as_os_str().is_empty() || path.as_os_str().len() > MAX_BOOT_ENTRIES_PATH_BYTES {
        return false;
    }
    let s = path.to_string_lossy();
    if s.trim().is_empty() || s.contains('\0') || s.chars().any(|c| c.is_control()) {
        return false;
    }
    if path.components().any(|c| matches!(c, Component::ParentDir))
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
    for anc in path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc == Path::new("/") {
            break;
        }
        if let Ok(meta) = fs::symlink_metadata(anc) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return false;
            }
        }
    }
    true
}

pub fn read_about_info_from_path(path: Option<&Path>, theme: Theme) -> AboutInfo {
    let default_ver = format!("WCOS {}", env!("CARGO_PKG_VERSION"));
    let live_fallback = AboutInfo {
        version: default_ver.clone(),
        session_mode: "Live session",
        slot_code: "live",
        active_slot_label: "Live session (no installed A/B slot)".to_string(),
        theme_label: theme_display_name(theme),
    };
    let Some(p) = path else {
        return live_fallback;
    };
    if !is_safe_boot_entries_path(p) {
        return live_fallback;
    }
    let Ok(meta) = fs::symlink_metadata(p) else {
        return live_fallback;
    };
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.len() > MAX_BOOT_ENTRIES_BYTES as u64
    {
        return live_fallback;
    }
    const O_NOFOLLOW: i32 = 0x20000;
    const O_NONBLOCK: i32 = 0x800;
    const O_CLOEXEC: i32 = 0x80000;
    const O_NOCTTY: i32 = 0x100;
    let Ok(file) = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)
        .open(p)
    else {
        return live_fallback;
    };
    let Ok(fmeta) = file.metadata() else {
        return live_fallback;
    };
    use std::os::unix::fs::PermissionsExt;
    if !fmeta.is_file() || fmeta.len() > MAX_BOOT_ENTRIES_BYTES as u64 {
        return live_fallback;
    }
    if (fmeta.permissions().mode() & 0o444) == 0 {
        return live_fallback;
    }
    let mut buf = Vec::new();
    if file
        .take((MAX_BOOT_ENTRIES_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() > MAX_BOOT_ENTRIES_BYTES
    {
        return live_fallback;
    }
    let Ok(raw) = String::from_utf8(buf) else {
        return live_fallback;
    };
    let Ok(JsonValue::Obj(root)) = json::parse(&raw) else {
        return live_fallback;
    };
    let schema = match json_obj_get(&root, "schema_version") {
        Some(JsonValue::Int(Some(n))) => *n,
        _ => return live_fallback,
    };
    if schema != 1 {
        return live_fallback;
    }
    let (slot_code, slot_name) = match json_obj_get(&root, "active_slot") {
        Some(JsonValue::Str(s)) => match s.trim().to_ascii_lowercase().as_str() {
            "a" => ("a", "Slot A"),
            "b" => ("b", "Slot B"),
            _ => return live_fallback,
        },
        _ => return live_fallback,
    };
    let version = match json_obj_get(&root, "image_version") {
        Some(JsonValue::Str(s)) => {
            let cleaned = clean(s, 48);
            let trimmed = cleaned.trim();
            if trimmed.is_empty() {
                default_ver
            } else if trimmed.starts_with("WCOS") {
                trimmed.to_string()
            } else {
                format!("WCOS {trimmed}")
            }
        }
        _ => default_ver,
    };
    let active_slot_label = match json_obj_get(&root, "security_epoch") {
        Some(JsonValue::Int(Some(ep))) if *ep > 0 => format!("{slot_name} (epoch {ep})"),
        _ => slot_name.to_string(),
    };
    AboutInfo {
        version,
        session_mode: "Installed system",
        slot_code,
        active_slot_label,
        theme_label: theme_display_name(theme),
    }
}

/// Plain-language offline recovery guidance shown in Settings > About / Live session.
pub fn recovery_guidance_text(slot_code: &str) -> &'static str {
    if slot_code == "live" {
        "Running from Live USB. Your PC's installed drive stays untouched; rebooting discards temporary session changes. Use Reset to defaults below to restore shell settings."
    } else {
        "If an update ever fails to start, pick the previous system slot from the boot menu — your personal files stay untouched. Use Reset to defaults below to restore shell settings without deleting files."
    }
}

pub fn read_about_info(shell_conf_path: &Path, theme: Theme) -> AboutInfo {
    let path = resolve_boot_entries_path(shell_conf_path);
    read_about_info_from_path(path.as_deref(), theme)
}

fn privacy_disclosure_row(spec: &PrivacyItemSpec) -> (gtk::Box, gtk::Switch) {
    let block = gtk::Box::new(gtk::Orientation::Vertical, 4);
    let (row, sw) = switch_row(spec.title, spec.summary);
    block.append(&row);
    let details = gtk::Expander::new(Some("What is sent"));
    let body = plain_label("wcos-center-note", spec.what_is_sent);
    body.set_margin_start(12);
    body.set_margin_top(4);
    details.set_child(Some(&body));
    block.append(&details);
    (block, sw)
}

pub struct PersonalizationPanel {
    win: gtk::ApplicationWindow,
    state: RefCell<Settings>,
    syncing: Cell<bool>,
    theme_buttons: Vec<(Theme, gtk::ToggleButton)>,
    wallpaper_summary: gtk::Label,
    wallpaper_preview_stack: gtk::Stack,
    wallpaper_preview_pic: gtk::Picture,
    wallpaper_entry: gtk::Entry,
    edge_buttons: Vec<(Edge, gtk::ToggleButton)>,
    combine_switch: gtk::Switch,
    recommended_switch: gtk::Switch,
    hide_recent_switch: gtk::Switch,
    reduce_motion_switch: gtk::Switch,
    search_dropdown: gtk::DropDown,
    custom_search_row: gtk::Box,
    custom_search_entry: gtk::Entry,
    privacy_state: RefCell<PrivacyChoices>,
    local_account_label: gtk::Label,
    diag_switch: gtk::Switch,
    cloud_switch: gtk::Switch,
    location_switch: gtk::Switch,
    updates_switch: gtk::Switch,
    about_version_label: gtk::Label,
    about_session_label: gtk::Label,
    about_slot_label: gtk::Label,
    about_theme_label: gtk::Label,
    about_recovery_label: gtk::Label,
    install_live_btn: gtk::Button,
    recovery_banner: gtk::Box,
    recovery_banner_note: gtk::Label,
    status_label: gtk::Label,
    settings_path: PathBuf,
    data_dir: PathBuf,
    on_apply: Box<dyn Fn(Settings)>,
}

impl PersonalizationPanel {
    pub fn new(
        app: &gtk::Application,
        initial: Settings,
        initial_recovery_notice: Option<&str>,
        settings_path: PathBuf,
        data_dir: PathBuf,
        on_apply: impl Fn(Settings) + 'static,
    ) -> Rc<Self> {
        let win = gtk::ApplicationWindow::new(app);
        win.add_css_class("wcos-center");
        win.set_title(Some(TITLE));
        win.set_default_size(540, 560);
        win.set_hide_on_close(true);
        win.set_titlebar(Some(&gtk::HeaderBar::new()));

        let body = gtk::Box::new(gtk::Orientation::Vertical, 12);
        body.set_margin_start(16);
        body.set_margin_end(16);
        body.set_margin_top(14);
        body.set_margin_bottom(16);

        let recovery_banner = gtk::Box::new(gtk::Orientation::Vertical, 2);
        recovery_banner.add_css_class("wcos-tray-card");
        recovery_banner.append(&plain_label(
            "wcos-app-name",
            "Settings recovered to defaults",
        ));
        let recovery_banner_note =
            plain_label("wcos-app-note", initial_recovery_notice.unwrap_or(""));
        recovery_banner.append(&recovery_banner_note);
        recovery_banner.set_visible(initial_recovery_notice.is_some());
        body.append(&recovery_banner);

        body.append(&plain_label(
            "wcos-center-note",
            "Changes apply immediately without restarting the desktop and are saved locally.",
        ));

        // 1. Live theme selector (Aurora, Glass Silk, Dusk Ridges)
        body.append(&section_heading("Theme"));
        let theme_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let mut theme_buttons = Vec::new();
        let mut first_theme: Option<gtk::ToggleButton> = None;
        for t in [Theme::Aurora, Theme::GlassSilk, Theme::DuskRidges] {
            let b = gtk::ToggleButton::with_label(theme_display_name(t));
            b.set_hexpand(true);
            b.update_property(&[gtk::accessible::Property::Label(theme_display_name(t))]);
            if let Some(ref group) = first_theme {
                b.set_group(Some(group));
            } else {
                first_theme = Some(b.clone());
            }
            theme_row.append(&b);
            theme_buttons.push((t, b));
        }
        body.append(&theme_row);

        // 1b. Wallpaper (per-theme clean-room default or validated local custom image)
        body.append(&section_heading("Wallpaper"));
        let wallpaper_summary = plain_label("wcos-center-note", "");
        body.append(&wallpaper_summary);

        let wallpaper_preview_stack = gtk::Stack::new();
        wallpaper_preview_stack.set_size_request(220, 72);
        wallpaper_preview_stack.set_halign(gtk::Align::Start);
        wallpaper_preview_stack.add_css_class("wcos-wallpaper-preview");
        wallpaper_preview_stack.set_overflow(gtk::Overflow::Hidden);

        let preview_theme_box = gtk::Box::new(gtk::Orientation::Vertical, 0);
        preview_theme_box.add_css_class("wcos-wallpaper-surface");
        preview_theme_box.set_hexpand(true);
        preview_theme_box.set_vexpand(true);
        wallpaper_preview_stack.add_named(&preview_theme_box, Some("theme"));

        let wallpaper_preview_pic = gtk::Picture::new();
        wallpaper_preview_pic.set_content_fit(gtk::ContentFit::Cover);
        wallpaper_preview_pic.set_can_shrink(true);
        wallpaper_preview_pic.set_hexpand(true);
        wallpaper_preview_pic.set_vexpand(true);
        wallpaper_preview_stack.add_named(&wallpaper_preview_pic, Some("custom"));
        body.append(&wallpaper_preview_stack);

        let wp_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let wallpaper_entry = gtk::Entry::new();
        wallpaper_entry.set_hexpand(true);
        wallpaper_entry.set_width_chars(12);
        wallpaper_entry
            .set_placeholder_text(Some("/path/to/wallpaper.png (PNG, JPEG, WebP, max 16 MB)"));
        wallpaper_entry
            .update_property(&[gtk::accessible::Property::Label("Custom wallpaper path")]);
        let wp_apply_btn = gtk::Button::with_label("Apply");
        wp_apply_btn.update_property(&[gtk::accessible::Property::Label("Apply custom wallpaper")]);
        let wp_default_btn = gtk::Button::with_label("Use theme default");
        wp_default_btn.update_property(&[gtk::accessible::Property::Label(
            "Use theme default wallpaper",
        )]);
        wp_row.append(&wallpaper_entry);
        wp_row.append(&wp_apply_btn);
        wp_row.append(&wp_default_btn);
        body.append(&wp_row);

        // 2. Taskbar edge (P1)
        body.append(&section_heading("Taskbar position"));
        let edge_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let mut edge_buttons = Vec::new();
        let mut first_edge: Option<gtk::ToggleButton> = None;
        for e in [Edge::Bottom, Edge::Top, Edge::Left, Edge::Right] {
            let b = gtk::ToggleButton::with_label(edge_display_name(e));
            b.set_hexpand(true);
            b.update_property(&[gtk::accessible::Property::Label(edge_display_name(e))]);
            if let Some(ref group) = first_edge {
                b.set_group(Some(group));
            } else {
                first_edge = Some(b.clone());
            }
            edge_row.append(&b);
            edge_buttons.push((e, b));
        }
        body.append(&edge_row);

        // 3. Taskbar combine mode (P6/P7)
        body.append(&section_heading("Taskbar buttons"));
        let (combine_row, combine_switch) = switch_row(
            "Combine taskbar buttons",
            "Group multiple windows of the same app with a count badge; turn off to show every window with its title.",
        );
        body.append(&combine_row);

        // 4. Start menu & privacy (P4/P5)
        body.append(&section_heading("Start menu and privacy"));
        let (rec_row, recommended_switch) = switch_row(
            "Show Recommended in Start",
            "Off by default. Turning this off removes the Recommended section completely.",
        );
        body.append(&rec_row);

        let (priv_row, hide_recent_switch) = switch_row(
            "Never show recent files anywhere",
            "Hides recent files across Start and Files.",
        );
        body.append(&priv_row);

        let clear_btn = gtk::Button::with_label("Clear recent files history");
        clear_btn.set_halign(gtk::Align::Start);
        clear_btn.update_property(&[gtk::accessible::Property::Label(
            "Clear recent files history",
        )]);
        body.append(&clear_btn);

        // 5. Web search provider (P9: off by default, neutral alphabetical list + Custom URL)
        body.append(&section_heading("Web search"));
        body.append(&plain_label(
            "wcos-center-note",
            "Start always searches apps, settings, and files on this computer first. Web search is off until you choose a provider.",
        ));
        let provider_labels = provider_dropdown_labels();
        let search_dropdown = gtk::DropDown::from_strings(&provider_labels);
        search_dropdown.set_halign(gtk::Align::Start);
        search_dropdown.update_property(&[gtk::accessible::Property::Label("Web search provider")]);
        body.append(&search_dropdown);

        let custom_search_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let custom_search_entry = gtk::Entry::new();
        custom_search_entry.set_hexpand(true);
        custom_search_entry.set_width_chars(12);
        custom_search_entry.set_placeholder_text(Some("example.org/search?q=%s (HTTPS only)"));
        custom_search_entry.update_property(&[gtk::accessible::Property::Label(
            "Custom search URL template",
        )]);
        let custom_apply_btn = gtk::Button::with_label("Apply");
        custom_apply_btn.update_property(&[gtk::accessible::Property::Label(
            "Apply custom search provider",
        )]);
        custom_search_row.append(&custom_search_entry);
        custom_search_row.append(&custom_apply_btn);
        custom_search_row.set_visible(false);
        body.append(&custom_search_row);

        // 6. Accessibility / motion
        body.append(&section_heading("Motion"));
        let (motion_row, reduce_motion_switch) = switch_row(
            "Reduce motion",
            "Disables scroll and panel animations immediately.",
        );
        body.append(&motion_row);

        // 7. Privacy & Updates (ADR-0005 / Phase 5 post-OOBE controls)
        body.append(&gtk::Separator::new(gtk::Orientation::Horizontal));
        body.append(&section_heading("Privacy & updates"));
        let local_account_label = plain_label(
            "wcos-center-note",
            "Local account: user (local only — no online account or email required)",
        );
        body.append(&local_account_label);
        let (diag_block, diag_switch) = privacy_disclosure_row(&DATA_SHARING_ITEMS[0]);
        let (cloud_block, cloud_switch) = privacy_disclosure_row(&DATA_SHARING_ITEMS[1]);
        let (loc_block, location_switch) = privacy_disclosure_row(&DATA_SHARING_ITEMS[2]);
        let (upd_block, updates_switch) = privacy_disclosure_row(&UPDATES_ITEM);
        body.append(&diag_block);
        body.append(&cloud_block);
        body.append(&loc_block);
        body.append(&upd_block);

        // 8. About / Live Session (read-only from boot_entries.json, strictly offline)
        body.append(&gtk::Separator::new(gtk::Orientation::Horizontal));
        body.append(&section_heading("About / Live session"));
        let about_version_label = plain_label("wcos-center-name", "System: WCOS");
        let about_session_label = plain_label("wcos-center-note", "Session: Live session");
        let about_slot_label = plain_label("wcos-center-note", "Active slot: Live session");
        let about_theme_label = plain_label("wcos-center-note", "Theme: Aurora (Dark)");
        body.append(&about_version_label);
        body.append(&about_session_label);
        body.append(&about_slot_label);
        body.append(&about_theme_label);
        let install_live_btn = gtk::Button::with_label("Install WCOS…");
        install_live_btn.set_halign(gtk::Align::Start);
        install_live_btn.add_css_class("wcos-primary");
        {
            let app_clone = app.clone();
            install_live_btn.connect_clicked(move |_| {
                app_clone.activate_action("show-install", None);
            });
        }
        body.append(&install_live_btn);

        let about_recovery_label = plain_label("wcos-center-note", recovery_guidance_text("live"));
        body.append(&about_recovery_label);

        let help_links_row = gtk::FlowBox::new();
        help_links_row.set_selection_mode(gtk::SelectionMode::None);
        help_links_row.set_column_spacing(8);
        help_links_row.set_row_spacing(6);
        help_links_row.set_homogeneous(false);
        let shortcuts_link_btn = gtk::Button::with_label("Keyboard shortcuts (F1)");
        shortcuts_link_btn.update_property(&[gtk::accessible::Property::Label(
            "Open Keyboard Shortcuts and Help",
        )]);
        {
            let app_clone = app.clone();
            shortcuts_link_btn.connect_clicked(move |_| {
                app_clone.activate_action("show-shortcuts", None);
            });
        }
        let compat_link_btn = gtk::Button::with_label("Compatibility Center");
        compat_link_btn.update_property(&[gtk::accessible::Property::Label(
            "Open Compatibility Center",
        )]);
        {
            let app_clone = app.clone();
            compat_link_btn.connect_clicked(move |_| {
                app_clone.activate_action("show-center", None);
            });
        }
        let security_link_btn = gtk::Button::with_label("Security & Firewall");
        security_link_btn.update_property(&[gtk::accessible::Property::Label(
            "Open Security and Firewall",
        )]);
        {
            let app_clone = app.clone();
            security_link_btn.connect_clicked(move |_| {
                app_clone.activate_action("show-security", None);
            });
        }
        help_links_row.insert(&shortcuts_link_btn, -1);
        help_links_row.insert(&compat_link_btn, -1);
        help_links_row.insert(&security_link_btn, -1);
        body.append(&help_links_row);

        // 9. Reset to defaults (P10)
        body.append(&gtk::Separator::new(gtk::Orientation::Horizontal));
        body.append(&section_heading("Defaults"));
        let reset_btn = gtk::Button::with_label("Reset to defaults");
        reset_btn.set_halign(gtk::Align::Start);
        reset_btn.update_property(&[gtk::accessible::Property::Label("Reset to defaults")]);
        body.append(&reset_btn);

        let status_label = plain_label("wcos-center-note", "");
        body.append(&status_label);

        let scroll = gtk::ScrolledWindow::new();
        scroll.set_hscrollbar_policy(gtk::PolicyType::Never);
        scroll.set_vexpand(true);
        scroll.set_child(Some(&body));
        win.set_child(Some(&scroll));

        let keys = gtk::EventControllerKey::new();
        let win_esc = win.clone();
        let app_f1 = app.clone();
        keys.connect_key_pressed(move |_, key, _, _| {
            if should_close_on_key(key) {
                win_esc.set_visible(false);
                glib::Propagation::Stop
            } else if key == gdk::Key::F1 {
                app_f1.activate_action("show-shortcuts", None);
                glib::Propagation::Stop
            } else {
                glib::Propagation::Proceed
            }
        });
        win.add_controller(keys);

        let panel = Rc::new(Self {
            win,
            state: RefCell::new(initial.clone()),
            syncing: Cell::new(false),
            theme_buttons,
            wallpaper_summary,
            wallpaper_preview_stack,
            wallpaper_preview_pic,
            wallpaper_entry,
            edge_buttons,
            combine_switch,
            recommended_switch,
            hide_recent_switch,
            reduce_motion_switch,
            search_dropdown,
            custom_search_row,
            custom_search_entry,
            privacy_state: RefCell::new(oobe::load_privacy(&settings_path)),
            local_account_label,
            diag_switch,
            cloud_switch,
            location_switch,
            updates_switch,
            about_version_label,
            about_session_label,
            about_slot_label,
            about_theme_label,
            about_recovery_label,
            install_live_btn,
            recovery_banner,
            recovery_banner_note,
            status_label,
            settings_path,
            data_dir,
            on_apply: Box::new(on_apply),
        });
        panel.sync_widgets(&initial);
        panel.sync_privacy_and_about(&initial);

        // Wire theme toggle buttons
        for (t, btn) in &panel.theme_buttons {
            let t = *t;
            let weak = Rc::downgrade(&panel);
            btn.connect_toggled(move |b| {
                if !b.is_active() {
                    return;
                }
                if let Some(p) = weak.upgrade() {
                    p.update_setting(move |s| s.theme = t);
                    let cur = p.state.borrow().clone();
                    p.sync_wallpaper_preview(&cur);
                }
            });
        }

        // Wire custom wallpaper Apply & Use theme default
        {
            let weak = Rc::downgrade(&panel);
            let apply_wp = Rc::new(move || {
                let Some(p) = weak.upgrade() else {
                    return;
                };
                let raw = p.wallpaper_entry.text();
                match wallpaper::validate_custom_path(&raw) {
                    Ok((path, _)) => {
                        if gdk::Texture::from_file(&gtk::gio::File::for_path(&path)).is_ok() {
                            p.wallpaper_entry.set_text(&path.to_string_lossy());
                            p.update_setting(move |s| {
                                s.wallpaper = WallpaperChoice::Custom(path);
                            });
                            let cur = p.state.borrow().clone();
                            p.sync_wallpaper_preview(&cur);
                        } else {
                            p.status_label.set_text(
                                "Image could not be decoded; keeping the current wallpaper.",
                            );
                        }
                    }
                    Err(e) => {
                        p.status_label.set_text(&e.to_string());
                    }
                }
            });
            let cb1 = apply_wp.clone();
            wp_apply_btn.connect_clicked(move |_| cb1());
            panel.wallpaper_entry.connect_activate(move |_| apply_wp());
        }
        {
            let weak = Rc::downgrade(&panel);
            wp_default_btn.connect_clicked(move |_| {
                if let Some(p) = weak.upgrade() {
                    p.wallpaper_entry.set_text("");
                    p.update_setting(|s| s.wallpaper = WallpaperChoice::ThemeDefault);
                    let cur = p.state.borrow().clone();
                    p.sync_wallpaper_preview(&cur);
                }
            });
        }

        // Wire taskbar edge buttons
        for (e, btn) in &panel.edge_buttons {
            let e = *e;
            let weak = Rc::downgrade(&panel);
            btn.connect_toggled(move |b| {
                if !b.is_active() {
                    return;
                }
                if let Some(p) = weak.upgrade() {
                    p.update_setting(move |s| s.taskbar = e);
                }
            });
        }

        // Wire switches
        {
            let weak = Rc::downgrade(&panel);
            panel.combine_switch.connect_state_set(move |_, active| {
                if let Some(p) = weak.upgrade() {
                    p.update_setting(move |s| s.combine_buttons = active);
                }
                glib::Propagation::Proceed
            });
        }
        {
            let weak = Rc::downgrade(&panel);
            panel
                .recommended_switch
                .connect_state_set(move |_, active| {
                    if let Some(p) = weak.upgrade() {
                        p.update_setting(move |s| s.show_recommended = active);
                    }
                    glib::Propagation::Proceed
                });
        }
        {
            let weak = Rc::downgrade(&panel);
            panel
                .hide_recent_switch
                .connect_state_set(move |_, active| {
                    if let Some(p) = weak.upgrade() {
                        p.update_setting(move |s| s.hide_recent_files = active);
                    }
                    glib::Propagation::Proceed
                });
        }
        {
            let weak = Rc::downgrade(&panel);
            panel
                .reduce_motion_switch
                .connect_state_set(move |_, active| {
                    if let Some(p) = weak.upgrade() {
                        p.update_setting(move |s| s.reduce_motion = active);
                    }
                    glib::Propagation::Proceed
                });
        }

        // Wire Web search provider dropdown & Custom URL (P9)
        {
            let weak = Rc::downgrade(&panel);
            panel.search_dropdown.connect_selected_notify(move |dd| {
                let Some(p) = weak.upgrade() else {
                    return;
                };
                if p.syncing.get() {
                    return;
                }
                let idx = dd.selected();
                if idx == custom_dropdown_index() {
                    p.custom_search_row.set_visible(true);
                    p.status_label
                        .set_text("Enter an HTTPS host and path containing %s, then click Apply.");
                    p.custom_search_entry.grab_focus();
                } else if let Some(prov) = dropdown_index_to_builtin(idx) {
                    p.custom_search_row.set_visible(false);
                    p.update_setting(move |s| s.search_provider = prov);
                }
            });
        }
        {
            let weak = Rc::downgrade(&panel);
            let apply_custom = Rc::new(move || {
                let Some(p) = weak.upgrade() else {
                    return;
                };
                let raw = p.custom_search_entry.text();
                match search_provider::parse_custom_template(&raw) {
                    Some(tpl) => {
                        p.custom_search_entry.set_text(&tpl);
                        p.update_setting(move |s| s.search_provider = SearchProvider::Custom(tpl));
                    }
                    None => {
                        p.status_label.set_text(
                            "Enter a valid HTTPS host and path containing %s for the query.",
                        );
                    }
                }
            });
            let cb1 = apply_custom.clone();
            custom_apply_btn.connect_clicked(move |_| cb1());
            panel
                .custom_search_entry
                .connect_activate(move |_| apply_custom());
        }

        // Wire Clear recent files history (P5)
        {
            let weak = Rc::downgrade(&panel);
            clear_btn.connect_clicked(move |_| {
                if let Some(p) = weak.upgrade() {
                    match settings::clear_recent_history(&p.data_dir) {
                        Ok(true) => p.status_label.set_text("Cleared recent files history."),
                        Ok(false) => p
                            .status_label
                            .set_text("Recent files history is already empty."),
                        Err(e) => p
                            .status_label
                            .set_text(&format!("Could not clear recent files history: {e}")),
                    }
                }
            });
        }

        // Wire Privacy & Updates switches (atomic 0600 symlink-safe persistence)
        {
            let weak = Rc::downgrade(&panel);
            panel.diag_switch.connect_state_set(move |_, active| {
                if let Some(p) = weak.upgrade() {
                    p.update_privacy(move |c| c.diagnostic_reports = active);
                }
                glib::Propagation::Proceed
            });
        }
        {
            let weak = Rc::downgrade(&panel);
            panel.cloud_switch.connect_state_set(move |_, active| {
                if let Some(p) = weak.upgrade() {
                    p.update_privacy(move |c| c.security_cloud_lookups = active);
                }
                glib::Propagation::Proceed
            });
        }
        {
            let weak = Rc::downgrade(&panel);
            panel.location_switch.connect_state_set(move |_, active| {
                if let Some(p) = weak.upgrade() {
                    p.update_privacy(move |c| c.location_services = active);
                }
                glib::Propagation::Proceed
            });
        }
        {
            let weak = Rc::downgrade(&panel);
            panel.updates_switch.connect_state_set(move |_, active| {
                if let Some(p) = weak.upgrade() {
                    p.update_privacy(move |c| c.anonymous_update_checks = active);
                }
                glib::Propagation::Proceed
            });
        }

        // Wire Reset to defaults (P10 + ADR-0005 privacy defaults)
        {
            let weak = Rc::downgrade(&panel);
            reset_btn.connect_clicked(move |_| {
                if let Some(p) = weak.upgrade() {
                    let def = Settings::default();
                    let cur_priv = p.privacy_state.borrow().clone();
                    let def_priv = PrivacyChoices {
                        oobe_completed: cur_priv.oobe_completed,
                        local_username: cur_priv.local_username,
                        ..Default::default()
                    };
                    p.commit_privacy(def_priv);
                    p.sync_widgets(&def);
                    p.sync_about(&def);
                    p.commit(
                        def,
                        "Restored default personalization and privacy settings.",
                    );
                }
            });
        }

        panel
    }

    pub fn show(&self, current: &Settings) {
        self.sync_widgets(current);
        let info = self.sync_privacy_and_about(current);
        println!(
            "WCOS-SHELL-SETTINGS-OPEN slot={} mode={}",
            info.slot_code,
            if info.slot_code == "live" {
                "live"
            } else {
                "installed"
            }
        );
        let _ = io::stdout().flush();
        if let Some(mon) = WidgetExt::display(&self.win)
            .monitors()
            .item(0)
            .and_downcast::<gdk::Monitor>()
        {
            let g = mon.geometry();
            let (w, h) = if g.width() > 0
                && g.height() > 0
                && g.width() <= MAX_PERSONALIZE_MONITOR_DIM
                && g.height() <= MAX_PERSONALIZE_MONITOR_DIM
            {
                crate::geometry::window_size_for_screen(540, 560, g.width(), g.height())
            } else {
                clamp_personalize_window_size(g.width(), g.height())
            };
            self.win.set_default_size(w, h);
        }
        self.win.present();
        if let Some((_, btn)) = self
            .theme_buttons
            .iter()
            .find(|(_, b)| b.is_active())
            .or_else(|| self.theme_buttons.first())
        {
            btn.grab_focus();
        }
    }

    pub fn sync_external(&self, current: &Settings) {
        self.sync_widgets(current);
        self.sync_privacy_and_about(current);
    }

    fn sync_privacy_and_about(&self, s: &Settings) -> AboutInfo {
        let priv_cfg = oobe::load_privacy(&self.settings_path);
        self.syncing.set(true);
        *self.privacy_state.borrow_mut() = priv_cfg.clone();
        self.local_account_label.set_text(&format!(
            "Local account: {} (local only — no online account or email required)",
            priv_cfg.local_username
        ));
        self.diag_switch.set_active(priv_cfg.diagnostic_reports);
        self.cloud_switch
            .set_active(priv_cfg.security_cloud_lookups);
        self.location_switch.set_active(priv_cfg.location_services);
        self.updates_switch
            .set_active(priv_cfg.anonymous_update_checks);
        self.syncing.set(false);
        self.sync_about(s)
    }

    fn sync_about(&self, s: &Settings) -> AboutInfo {
        let info = read_about_info(&self.settings_path, s.theme);
        self.about_version_label
            .set_text(&format!("System: {}", info.version));
        self.about_session_label
            .set_text(&format!("Session: {}", info.session_mode));
        self.about_slot_label
            .set_text(&format!("Active slot: {}", info.active_slot_label));
        self.about_theme_label
            .set_text(&format!("Theme: {}", info.theme_label));
        self.about_recovery_label
            .set_text(recovery_guidance_text(info.slot_code));
        self.install_live_btn.set_visible(info.slot_code == "live");
        info
    }

    fn update_privacy(&self, mutate: impl FnOnce(&mut PrivacyChoices)) {
        if self.syncing.get() {
            return;
        }
        let mut next = self.privacy_state.borrow().clone();
        mutate(&mut next);
        self.commit_privacy(next);
    }

    fn commit_privacy(&self, next: PrivacyChoices) {
        *self.privacy_state.borrow_mut() = next.clone();
        let priv_path = oobe::privacy_path_for(&self.settings_path);
        match oobe::save_privacy_atomic(&priv_path, &next) {
            Ok(()) => {
                self.status_label.set_text("Saved privacy setting.");
                println!(
                    "WCOS-SHELL-PRIVACY-SAVED diag={} cloud={} loc={} updates={}",
                    next.diagnostic_reports,
                    next.security_cloud_lookups,
                    next.location_services,
                    next.anonymous_update_checks
                );
                let _ = io::stdout().flush();
            }
            Err(e) => {
                self.status_label
                    .set_text(&format!("Could not save privacy setting: {e}"));
            }
        }
    }

    fn sync_widgets(&self, s: &Settings) {
        self.syncing.set(true);
        *self.state.borrow_mut() = s.clone();
        for (t, btn) in &self.theme_buttons {
            btn.set_active(*t == s.theme);
        }
        self.sync_wallpaper_preview(s);
        self.sync_about(s);
        for (e, btn) in &self.edge_buttons {
            btn.set_active(*e == s.taskbar);
        }
        self.combine_switch.set_active(s.combine_buttons);
        self.recommended_switch.set_active(s.show_recommended);
        self.hide_recent_switch.set_active(s.hide_recent_files);
        self.reduce_motion_switch.set_active(s.reduce_motion);
        self.search_dropdown
            .set_selected(provider_to_dropdown_index(&s.search_provider));
        match &s.search_provider {
            SearchProvider::Custom(tpl) => {
                self.custom_search_entry.set_text(tpl);
                self.custom_search_row.set_visible(true);
            }
            _ => {
                self.custom_search_row.set_visible(false);
            }
        }
        self.syncing.set(false);
    }

    fn sync_wallpaper_preview(&self, s: &Settings) {
        self.wallpaper_summary
            .set_text(&s.wallpaper.summary(s.theme));
        match &s.wallpaper {
            WallpaperChoice::ThemeDefault => {
                self.wallpaper_entry.set_text("");
                self.wallpaper_preview_pic
                    .set_paintable(Option::<&gdk::Texture>::None);
                self.wallpaper_preview_stack.set_visible_child_name("theme");
            }
            WallpaperChoice::Custom(path) => {
                self.wallpaper_entry.set_text(&path.to_string_lossy());
                let ok = wallpaper::validate_custom_path(&path.to_string_lossy())
                    .ok()
                    .and_then(|(valid, _)| {
                        gdk::Texture::from_file(&gtk::gio::File::for_path(&valid)).ok()
                    });
                if let Some(tex) = ok {
                    self.wallpaper_preview_pic.set_paintable(Some(&tex));
                    self.wallpaper_preview_stack
                        .set_visible_child_name("custom");
                } else {
                    self.wallpaper_summary.set_text(&format!(
                        "{} (custom file unavailable)",
                        wallpaper::theme_wallpaper_label(s.theme)
                    ));
                    self.wallpaper_preview_pic
                        .set_paintable(Option::<&gdk::Texture>::None);
                    self.wallpaper_preview_stack.set_visible_child_name("theme");
                }
            }
        }
    }

    fn update_setting(&self, mutate: impl FnOnce(&mut Settings)) {
        if self.syncing.get() {
            return;
        }
        let mut next = self.state.borrow().clone();
        mutate(&mut next);
        self.commit(next, "Saved.");
    }

    fn commit(&self, next: Settings, ok_msg: &str) {
        *self.state.borrow_mut() = next.clone();
        match settings::save_atomic(&self.settings_path, &next) {
            Ok(()) => {
                self.recovery_banner.set_visible(false);
                self.recovery_banner_note.set_text("");
                self.status_label.set_text(ok_msg);
            }
            Err(e) => self
                .status_label
                .set_text(&format!("Applied live, but could not save settings: {e}")),
        }
        (self.on_apply)(next);
    }
}

pub const MAX_PERSONALIZE_MONITOR_DIM: i32 = 32_768;

/// Clamp Personalization window dimensions against unsettled, zero, negative, or oversized
/// bare-metal DRM/Wayland monitor geometry without underflow or panic.
pub fn clamp_personalize_window_size(screen_w: i32, screen_h: i32) -> (i32, i32) {
    if screen_w <= 0
        || screen_h <= 0
        || screen_w > MAX_PERSONALIZE_MONITOR_DIM
        || screen_h > MAX_PERSONALIZE_MONITOR_DIM
    {
        return (540, 560);
    }
    crate::geometry::window_size_for_screen(540, 560, screen_w, screen_h)
}

/// Probe whether the parent directory of `settings_path` is writable on a bare-metal Live USB
/// without leaving `.tmp` residue. Returns clean offline copy with no raw user paths on `0o555`/`EROFS`.
#[allow(dead_code)]
pub fn check_settings_dir_writable(settings_path: &Path) -> Result<(), &'static str> {
    if !is_safe_boot_entries_path(settings_path) {
        return Err("Settings path is not allowed.");
    }
    let Some(dir) = settings_path.parent() else {
        return Err("Settings folder is unavailable.");
    };
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return Err("Settings folder is unavailable.");
    };
    use std::os::unix::fs::PermissionsExt;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("Settings folder must be a regular directory.");
    }
    if (meta.permissions().mode() & 0o222) == 0 {
        return Err(
            "Live USB session is read-only; personalization changes apply to this session only.",
        );
    }
    const O_NOFOLLOW: i32 = 0x20000;
    const O_CLOEXEC: i32 = 0x80000;
    const O_NOCTTY: i32 = 0x100;
    let probe = dir.join(format!(".wcos-pers-probe-{}.tmp", std::process::id()));
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(O_NOFOLLOW | O_CLOEXEC | O_NOCTTY)
        .open(&probe)
    {
        Ok(f) => {
            drop(f);
            let _ = fs::remove_file(&probe);
            Ok(())
        }
        Err(_) => Err(
            "Live USB session is read-only; personalization changes apply to this session only.",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_names_cover_all_themes_and_edges() {
        assert_eq!(theme_display_name(Theme::Aurora), "Aurora (Dark)");
        assert_eq!(theme_display_name(Theme::GlassSilk), "Glass Silk (Light)");
        assert_eq!(theme_display_name(Theme::DuskRidges), "Dusk Ridges (Dark)");
        assert_eq!(edge_display_name(Edge::Bottom), "Bottom");
        assert_eq!(edge_display_name(Edge::Top), "Top");
        assert_eq!(edge_display_name(Edge::Left), "Left");
        assert_eq!(edge_display_name(Edge::Right), "Right");
    }

    #[test]
    fn escape_closes_personalization_window() {
        assert!(should_close_on_key(gdk::Key::Escape));
        assert!(!should_close_on_key(gdk::Key::Return));
        assert!(!should_close_on_key(gdk::Key::Tab));
    }

    #[test]
    fn search_provider_dropdown_is_neutral_and_maps_all_states() {
        let labels = provider_dropdown_labels();
        assert_eq!(labels.first().copied(), Some("None (off)"));
        assert_eq!(labels.last().copied(), Some("Custom URL"));
        assert_eq!(labels.len(), BUILTIN_PROVIDERS.len() + 2);
        assert_eq!(provider_to_dropdown_index(&SearchProvider::None), 0);
        assert_eq!(dropdown_index_to_builtin(0), Some(SearchProvider::None));
        for (i, p) in BUILTIN_PROVIDERS.iter().enumerate() {
            let idx = (i + 1) as u32;
            assert_eq!(
                provider_to_dropdown_index(&SearchProvider::Builtin(p.id)),
                idx
            );
            assert_eq!(
                dropdown_index_to_builtin(idx),
                Some(SearchProvider::Builtin(p.id))
            );
        }
        assert_eq!(
            provider_to_dropdown_index(&SearchProvider::Custom("example.org/?q=%s".into())),
            custom_dropdown_index()
        );
        assert!(dropdown_index_to_builtin(custom_dropdown_index()).is_none());
    }

    #[test]
    fn about_info_falls_back_gracefully_to_live_session_when_boot_entries_absent() {
        let info = read_about_info_from_path(None, Theme::Aurora);
        assert_eq!(info.session_mode, "Live session");
        assert_eq!(info.slot_code, "live");
        assert!(info.active_slot_label.contains("Live session"));
        assert_eq!(info.theme_label, "Aurora (Dark)");
    }

    #[test]
    fn about_info_reads_installed_ab_slot_and_epoch_from_boot_entries_json() {
        let dir = std::env::temp_dir().join(format!("wcos-about-ok-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("boot_entries.json");
        fs::write(
            &p,
            r#"{
  "schema_version": 1,
  "active_slot": "b",
  "image_version": "0.1.0-phase5",
  "security_epoch": 2
}"#,
        )
        .unwrap();

        let info = read_about_info_from_path(Some(&p), Theme::GlassSilk);
        assert_eq!(info.session_mode, "Installed system");
        assert_eq!(info.slot_code, "b");
        assert_eq!(info.active_slot_label, "Slot B (epoch 2)");
        assert_eq!(info.version, "WCOS 0.1.0-phase5");
        assert_eq!(info.theme_label, "Glass Silk (Light)");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn about_info_fails_closed_on_symlink_corrupt_or_invalid_slot() {
        let dir = std::env::temp_dir().join(format!("wcos-about-bad-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let real = dir.join("real.json");
        fs::write(&real, r#"{"schema_version": 1, "active_slot": "a"}"#).unwrap();
        let link = dir.join("link.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert_eq!(
            read_about_info_from_path(Some(&link), Theme::DuskRidges).slot_code,
            "live"
        );

        let bad_slot = dir.join("bad_slot.json");
        fs::write(&bad_slot, r#"{"schema_version": 1, "active_slot": "c"}"#).unwrap();
        assert_eq!(
            read_about_info_from_path(Some(&bad_slot), Theme::Aurora).slot_code,
            "live"
        );

        let corrupt = dir.join("corrupt.json");
        fs::write(&corrupt, "{not valid json").unwrap();
        assert_eq!(
            read_about_info_from_path(Some(&corrupt), Theme::Aurora).slot_code,
            "live"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recovery_guidance_distinguishes_live_and_installed_offline() {
        let live = recovery_guidance_text("live");
        let slot_a = recovery_guidance_text("a");
        assert!(live.contains("Live USB") && live.contains("Reset to defaults"));
        assert!(slot_a.contains("previous system slot") && slot_a.contains("personal files"));
        assert!(!live.contains("http") && !slot_a.contains("http"));
    }

    #[test]
    fn about_info_refuses_traversal_and_system_paths() {
        let huge = format!("/tmp/{}", "a".repeat(MAX_BOOT_ENTRIES_PATH_BYTES + 1));
        for bad in [
            "",
            "   ",
            "/tmp/bad\x07.json",
            "/tmp/../etc/passwd",
            "/proc/self/cmdline",
            "/dev/null",
            huge.as_str(),
        ] {
            let info = read_about_info_from_path(Some(Path::new(bad)), Theme::Aurora);
            assert_eq!(info.slot_code, "live");
        }
    }
    #[test]
    fn baremetal_personalize_unsettled_geometry_and_readonly_dir_fail_closed() {
        use std::os::unix::fs::PermissionsExt;

        assert_eq!(clamp_personalize_window_size(0, 0), (540, 560));
        assert_eq!(clamp_personalize_window_size(-120, 720), (540, 560));
        assert_eq!(clamp_personalize_window_size(99_999, 1080), (540, 560));
        let (w, h) = clamp_personalize_window_size(1920, 1080);
        assert!(w > 0 && h > 0 && w <= 1920 && h <= 1080);

        let base = std::env::temp_dir().join(format!("wcos-pers-bm-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let conf = base.join("shell.conf");
        assert!(check_settings_dir_writable(&conf).is_ok());

        let ro = base.join("ro");
        fs::create_dir_all(&ro).unwrap();
        let ro_conf = ro.join("shell.conf");
        fs::set_permissions(&ro, fs::Permissions::from_mode(0o555)).unwrap();
        let res = check_settings_dir_writable(&ro_conf);
        let leftovers: Vec<_> = fs::read_dir(&ro).unwrap().flatten().collect();
        let _ = fs::set_permissions(&ro, fs::Permissions::from_mode(0o755));
        assert!(res.is_err());
        let err = res.unwrap_err();
        assert!(err.contains("read-only") && !err.contains(&base.to_string_lossy().to_string()));
        assert!(
            leftovers.is_empty(),
            "read-only probe must leave zero .tmp residue"
        );

        assert!(check_settings_dir_writable(Path::new("/tmp/bad\0/shell.conf")).is_err());
        let _ = fs::remove_dir_all(&base);
    }
}
