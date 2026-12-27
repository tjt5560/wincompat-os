// SPDX-License-Identifier: MPL-2.0
//! Start's app list and search box. Reads desktop entries and Compat's file; no network.
//!
//! The list is virtual (GtkListView), so a long app list costs only the rows on screen.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;

use gtk4 as gtk;
use gtk4::prelude::*;
use gtk4::{gdk, gio, glib};

use crate::apps::{self, App, Indexed};
use crate::center;
use crate::compat::{self, Records};
use crate::events::StatusReport;
use crate::launch::Launcher;
use crate::local_files;
use crate::palette::{self, PaletteAction, PaletteResult};
use crate::personalize;
use crate::search_provider::{self, SearchProvider};
use crate::security_panel;
use crate::text::clean;
use wcos_shell::registry::{self, RegisteredApp};

/// Not a possible desktop entry ID.
const CENTER_ID: &str = "/compatibility-center";
const SECURITY_ID: &str = "/security-status";
const PERSONALIZATION_ID: &str = "/personalization";
const FILES_FALLBACK_ID: &str = "/files-builtin";
const SHORTCUTS_ID: &str = "/shortcuts-help";
const SETTINGS_SECTION_PREFIX: &str = "/settings-section/";
const CENTER_ENTRY_PREFIX: &str = "/compat-entry/";
/// Sentinel index for Start's optional P9 web search row (only present when a provider is chosen).
const WEB_ROW_SENTINEL: usize = usize::MAX;
/// Sentinel base for Phase 7 command palette & Windows-words rows (P7-03, P7-06).
const PALETTE_ROW_BASE: usize = usize::MAX - 64;
const MAX_NAME_CHARS: usize = 80;

pub struct StartList {
    pub search: gtk::SearchEntry,
    pub root: gtk::Box,
    list: gtk::ListView,
    model: gio::ListStore,
    chosen: gtk::SingleSelection,
    /// "No apps match", or why an app didn't open.
    message: gtk::Label,
    apps: Rc<RefCell<Vec<Indexed>>>,
    records: Rc<RefCell<Option<Records>>>,
    statuses: Rc<RefCell<HashMap<String, StatusReport>>>,
    /// An app was added or removed since the list was read.
    stale: Cell<bool>,
    hide_recent_files: Cell<bool>,
    search_provider: Rc<RefCell<SearchProvider>>,
    palette_hits: Rc<RefCell<Vec<PaletteResult>>>,
    launcher: Rc<Launcher>,
    open_security: Box<dyn Fn()>,
    open_personalization: Box<dyn Fn()>,
    open_shortcuts: Box<dyn Fn()>,
    _monitor: gio::AppInfoMonitor,
}

/// The desktop entry file behind an ID. In an ID, "-" can stand for a folder.
fn is_safe_desktop_entry_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 256
        && !id.contains('/')
        && !id.contains('\\')
        && !id.contains("..")
        && !id.contains('\0')
        && !id.chars().any(|c| c.is_control())
}

fn entry_file(id: &str) -> Option<PathBuf> {
    if !is_safe_desktop_entry_id(id) {
        return None;
    }
    let mut dirs = vec![glib::user_data_dir()];
    dirs.extend(glib::system_data_dirs());
    for dir in dirs {
        let mut rel = id.to_string();
        loop {
            let path = dir.join("applications").join(&rel);
            if let Ok(meta) = std::fs::symlink_metadata(&path) {
                if !meta.file_type().is_symlink() && meta.file_type().is_file() {
                    return Some(path);
                }
            }
            let Some(dash) = rel.find('-') else { break };
            rel.replace_range(dash..dash + 1, "/");
        }
    }
    None
}

/// Convert a validated registered Windows `.desktop` entry from `$XDG_DATA_HOME/applications/`
/// into a Start `App`.
pub fn app_from_registered(reg: &RegisteredApp) -> App {
    App {
        id: reg.id.clone(),
        name: reg.name.clone(),
        words: reg.words.clone(),
        windows: true,
        compat_id: Some(reg.compat_id.clone()),
        command: Some((reg.exe.clone(), reg.args.clone())),
        startup_wm_class: reg.startup_wm_class.clone(),
    }
}

/// Every app that Start can show, in no order.
/// Merges `gio::AppInfo::all()` with `$XDG_DATA_HOME/applications/wcos-*.desktop` entries so
/// Windows apps registered by `wcos-open register` appear immediately and always launch via
/// `wcos-open start`.
pub fn installed() -> Vec<App> {
    let mut out: Vec<App> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for reg in registry::discover_user_apps() {
        if seen.insert(reg.id.clone()) {
            out.push(app_from_registered(&reg));
        }
    }
    for app in gio::AppInfo::all().iter().filter_map(read_app) {
        if seen.insert(app.id.clone()) {
            out.push(app);
        }
    }
    out
}

/// The Compatibility Center, which is part of the shell and has no desktop entry.
fn center_app() -> App {
    App {
        id: CENTER_ID.into(),
        name: center::TITLE.into(),
        words: [
            "windows",
            "apps",
            "programs",
            "wine",
            "exe",
            "msi",
            "compatibility",
            "problems",
            "labels",
            "gpu",
            "graphics",
            "alternatives",
            "report",
            "broken",
            "crash",
        ]
        .map(String::from)
        .into(),
        ..App::default()
    }
}

/// Built-in WCOS System Check fallback so diagnostics stay searchable in Start.
fn system_check_app() -> App {
    App {
        id: "org.wcos.SystemCheck.desktop".into(),
        name: "WCOS System Check".into(),
        words: [
            "system",
            "check",
            "diagnostics",
            "hardware",
            "report",
            "usb",
            "compatibility",
            "security",
            "log",
            "bundle",
        ]
        .map(String::from)
        .into(),
        ..App::default()
    }
}

/// Built-in Files entry fallback so Files is always searchable in Start (P8).
fn files_app() -> App {
    App {
        id: FILES_FALLBACK_ID.into(),
        name: "Files".into(),
        words: [
            "files",
            "folders",
            "file",
            "manager",
            "explorer",
            "documents",
            "downloads",
            "pictures",
            "home",
            "directory",
            "drives",
            "usb",
            "storage",
            "browse",
            "trash",
            "recycle",
        ]
        .map(String::from)
        .into(),
        ..App::default()
    }
}

/// The unified Settings > Personalization window, part of the shell (M1_SPEC P1/P4/P5/P7/P10).
fn personalization_app() -> App {
    App {
        id: PERSONALIZATION_ID.into(),
        name: personalize::TITLE.into(),
        words: [
            "settings",
            "personalization",
            "preferences",
            "options",
            "control",
            "theme",
            "wallpaper",
            "background",
            "taskbar",
            "aurora",
            "glass",
            "dusk",
            "appearance",
            "privacy",
            "wifi",
            "network",
            "updates",
            "motion",
            "search",
            "web",
            "account",
        ]
        .map(String::from)
        .into(),
        ..App::default()
    }
}

/// The read-only Security Status panel, which is part of the shell and has no desktop entry.
fn security_app() -> App {
    App {
        id: SECURITY_ID.into(),
        name: security_panel::TITLE.into(),
        words: [
            "security",
            "center",
            "scanner",
            "scan",
            "status",
            "firewall",
            "virus",
            "antivirus",
            "quarantine",
            "protection",
            "threat",
            "blocked",
            "shield",
            "safety",
            "detections",
            "definitions",
            "malware",
        ]
        .map(String::from)
        .into(),
        ..App::default()
    }
}

/// Offline Keyboard Shortcuts & Help overlay entry in Start.
fn shortcuts_app() -> App {
    App {
        id: SHORTCUTS_ID.into(),
        name: "Keyboard Shortcuts & Help".into(),
        words: [
            "shortcuts",
            "keyboard",
            "hotkeys",
            "keys",
            "help",
            "f1",
            "reference",
            "guide",
            "accessibility",
            "navigation",
            "a11y",
            "support",
        ]
        .map(String::from)
        .into(),
        ..App::default()
    }
}

/// Direct Settings section jumps surfaced during unified Start search.
/// Every section opens the single unified Settings home (FUTURE_STRUCTURE Area 1 & Area 3).
fn settings_section_apps() -> Vec<App> {
    let defs: &[(&str, &str, &[&str])] = &[
        (
            "theme-wallpaper",
            "Settings: Theme & Wallpaper",
            &[
                "settings",
                "personalize",
                "theme",
                "aurora",
                "glass",
                "silk",
                "dusk",
                "ridges",
                "wallpaper",
                "background",
                "picture",
                "photo",
                "appearance",
                "colors",
                "accent",
                "dark",
                "light",
                "mode",
                "display",
                "scale",
                "dpi",
                "motion",
                "animation",
                "reduce",
                "accessibility",
            ],
        ),
        (
            "taskbar",
            "Settings: Taskbar",
            &[
                "settings", "taskbar", "panel", "dock", "tray", "clock", "start", "edge",
                "position", "bottom", "top", "left", "right", "combine", "group", "ungroup",
                "pinned", "bar",
            ],
        ),
        (
            "privacy-updates",
            "Settings: Privacy & Updates",
            &[
                "settings",
                "privacy",
                "updates",
                "wifi",
                "wi-fi",
                "network",
                "internet",
                "telemetry",
                "diagnostics",
                "cloud",
                "location",
                "account",
                "local",
                "recent",
                "history",
                "clear",
                "permissions",
                "files",
                "data",
                "offline",
                "anonymous",
            ],
        ),
        (
            "search-provider",
            "Settings: Search Provider",
            &[
                "settings", "search", "engine", "default", "web", "provider", "browser", "offline",
                "local",
            ],
        ),
        (
            "about-live",
            "Settings: About & Live Session",
            &[
                "settings", "about", "version", "system", "live", "session", "install", "recovery",
                "rollback", "restore", "slot", "backup", "usb", "disk", "hardware", "info",
            ],
        ),
    ];
    defs.iter()
        .map(|(slug, name, words)| App {
            id: format!("{SETTINGS_SECTION_PREFIX}{slug}"),
            name: (*name).into(),
            words: words.iter().map(|w| (*w).to_string()).collect(),
            ..App::default()
        })
        .collect()
}

/// Compatibility Center catalog entries surfaced during unified Start search for quick jump.
fn compat_entry_apps(records: &Records, installed: &[App]) -> Vec<App> {
    let installed_compat: std::collections::HashSet<&str> = installed
        .iter()
        .filter_map(|a| a.compat_id.as_deref())
        .collect();
    let mut out = Vec::new();
    let mut recs: Vec<(&String, &compat::Record)> = records.iter().collect();
    recs.sort_by(|a, b| a.0.cmp(b.0));
    for (rec_id, rec) in recs {
        if installed_compat.contains(rec_id.as_str()) {
            continue;
        }
        let mut words = vec![
            rec_id.clone(),
            "compatibility".to_string(),
            "center".to_string(),
            "windows".to_string(),
        ];
        if let Some(alt) = rec.alternative.as_ref() {
            words.push(alt.name.clone());
        }
        out.push(App {
            id: format!("{CENTER_ENTRY_PREFIX}{rec_id}"),
            name: format!("{} — Compatibility Center", rec.name),
            words,
            compat_id: Some(rec_id.clone()),
            ..App::default()
        });
    }
    out
}

/// Assemble the single deduplicated Start search index combining installed apps,
/// built-in shell homes, Settings section jumps, local user files, and Compatibility Center entries.
fn assemble_unified_entries(
    mut found: Vec<App>,
    home: &std::path::Path,
    hide_recent_files: bool,
    records: Option<&Records>,
) -> Vec<App> {
    found.push(center_app());
    found.push(security_app());
    found.push(personalization_app());
    found.push(shortcuts_app());
    found.extend(settings_section_apps());
    if !found.iter().any(|a| a.id == "wcos-explorer.desktop") {
        found.push(files_app());
    }
    if !found.iter().any(|a| a.id == "org.wcos.SystemCheck.desktop") {
        found.push(system_check_app());
    }
    found.extend(local_files::index_user_files(home, hide_recent_files));
    if let Some(recs) = records {
        apps::enrich_from_records(&mut found, recs);
        found.extend(compat_entry_apps(recs, &found));
    }
    let mut seen = std::collections::HashSet::with_capacity(found.len());
    found.retain(|a| seen.insert(a.id.clone()));
    found
}

/// Secondary jump entries stay hidden on an empty Start query so default Start stays uncluttered.
fn is_search_only_jump(id: &str) -> bool {
    id.starts_with(SETTINGS_SECTION_PREFIX) || id.starts_with(CENTER_ENTRY_PREFIX)
}

fn read_app(info: &gio::AppInfo) -> Option<App> {
    if !info.should_show() {
        return None;
    }
    let id = info.id()?.to_string();
    let name = clean(&info.display_name(), MAX_NAME_CHARS);
    if name.is_empty() {
        return None;
    }
    let argv: Vec<String> = info
        .commandline()
        .and_then(|c| glib::shell_parse_argv(c).ok())
        .unwrap_or_default()
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let mut app = App {
        id,
        name,
        ..App::default()
    };
    app.windows = matches!(apps::program(&argv), Some("wcos-run" | "wcos-open"));
    app.command = apps::windows_command(&argv);
    // For a Windows app the program is the .exe; both Windows and Linux separators can appear.
    let exe = argv.iter().find(|a| a.to_lowercase().ends_with(".exe"));
    let program = match exe {
        Some(e) if app.windows => e.rsplit(['/', '\\']).next(),
        _ => apps::program(&argv),
    };
    app.words.extend(program.map(String::from));

    let keys = glib::KeyFile::new();
    if let Some(path) = entry_file(&app.id) {
        if keys.load_from_file(path, glib::KeyFileFlags::NONE).is_ok() {
            let group = "Desktop Entry";
            // There is no terminal for console programs yet, so opening one would do nothing.
            if keys.boolean(group, "Terminal").unwrap_or(false) {
                return None;
            }
            if let Ok(id) = keys.string(group, "X-WCOS-App") {
                app.windows = true;
                app.compat_id = Some(id.to_string());
            }
            if let Ok(wm) = keys.string(group, "StartupWMClass") {
                let wm = clean(wm.as_str(), MAX_NAME_CHARS).trim().to_lowercase();
                if !wm.is_empty() && !wm.contains('/') && !wm.contains('\\') {
                    app.words.push(wm.clone());
                    app.startup_wm_class = Some(wm);
                }
            }
            for key in ["GenericName", "Keywords"] {
                if let Ok(text) = keys.locale_string(group, key, None) {
                    app.words
                        .extend(text.split([';', ' ']).map(|w| clean(w, MAX_NAME_CHARS)));
                }
            }
        }
    }
    app.words.retain(|w| !w.is_empty());
    Some(app)
}

/// Result of loading `compat_center.json` with a plain-language fallback reason.
pub enum CatalogLoadState {
    Loaded(compat::Catalog),
    Fallback { reason: &'static str },
}

pub const MAX_CATALOG_PATH_BYTES: usize = 4096;
pub const MAX_DESKTOP_ENTRY_BYTES: u64 = 64 * 1024;
pub const MAX_START_LIST_ROWS: usize = 512;

/// TOCTOU-safe bounded desktop-entry reader (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY`).
/// Returns clean static offline copy with no raw user paths.
pub fn open_desktop_entry_checked(path: &Path) -> Result<String, &'static str> {
    if !is_safe_catalog_path(path) {
        return Err("Desktop entry path is not allowed.");
    }
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        const O_NOFOLLOW: i32 = 0x20000;
        const O_NONBLOCK: i32 = 0x800;
        const O_CLOEXEC: i32 = 0x80000;
        const O_NOCTTY: i32 = 0x100;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)
            .open(path)
            .map_err(|_| "Desktop entry could not be opened safely.")?
    };
    #[cfg(not(unix))]
    let file =
        std::fs::File::open(path).map_err(|_| "Desktop entry could not be opened safely.")?;

    let fmeta = file
        .metadata()
        .map_err(|_| "Desktop entry metadata could not be verified.")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (fmeta.permissions().mode() & 0o444) == 0 {
            return Err("Desktop entry is not a bounded regular file.");
        }
    }
    if !fmeta.is_file() || fmeta.len() > MAX_DESKTOP_ENTRY_BYTES {
        return Err("Desktop entry is not a bounded regular file.");
    }
    let mut buf = Vec::new();
    file.take(MAX_DESKTOP_ENTRY_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|_| "Desktop entry could not be read.")?;
    if buf.len() as u64 > MAX_DESKTOP_ENTRY_BYTES || buf.contains(&0) {
        return Err("Desktop entry exceeds size limit or contains binary data.");
    }
    String::from_utf8(buf).map_err(|_| "Desktop entry is not valid UTF-8.")
}

/// Cap Start search result lists so oversized app/file trees cannot stall the virtual list.
pub fn bound_start_search_results<T>(mut items: Vec<T>) -> Vec<T> {
    if items.len() > MAX_START_LIST_ROWS {
        items.truncate(MAX_START_LIST_ROWS);
    }
    items
}

/// Redact raw `/home/<user>` or `/Users/<user>` segments and control chars from Start status copy.
pub fn scrub_start_error_for_ui(msg: &str) -> String {
    let cleaned = clean(msg, 256);
    let out = crate::text::scrub_user_path(&cleaned).replace("/<user-dir>", "<user-path>");
    crate::text::scrub_root_path(&out, "<user-path>")
}

fn is_safe_catalog_path(path: &Path) -> bool {
    if path.as_os_str().is_empty() || path.as_os_str().len() > MAX_CATALOG_PATH_BYTES {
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
        if let Ok(meta) = std::fs::symlink_metadata(anc) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return false;
            }
        }
    }
    true
}

pub fn read_catalog_checked() -> CatalogLoadState {
    let path = std::env::var("WCOS_COMPAT_DATA").unwrap_or_else(|_| compat::DATA_FILE.to_string());
    if !is_safe_catalog_path(Path::new(&path)) {
        return CatalogLoadState::Fallback {
            reason: "The local compatibility catalog is not a regular file and was skipped for safety. Installed apps still launch normally.",
        };
    }
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return CatalogLoadState::Fallback {
                reason: "The local compatibility catalog file is missing. Installed apps still launch normally.",
            };
        }
        Err(_) => {
            return CatalogLoadState::Fallback {
                reason: "The local compatibility catalog could not be opened. Installed apps still launch normally.",
            };
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return CatalogLoadState::Fallback {
            reason: "The local compatibility catalog is not a regular file and was skipped for safety. Installed apps still launch normally.",
        };
    }
    if meta.len() == 0 {
        return CatalogLoadState::Fallback {
            reason: "The local compatibility catalog file is empty. Installed apps still launch normally.",
        };
    }
    if meta.len() > compat::MAX_DATA_BYTES {
        return CatalogLoadState::Fallback {
            reason: "The local compatibility catalog exceeds the safe size limit and was skipped. Installed apps still launch normally.",
        };
    }
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    if (meta.permissions().mode() & 0o444) == 0 {
        return CatalogLoadState::Fallback {
            reason: "The local compatibility catalog could not be read as text. Installed apps still launch normally.",
        };
    }
    const O_NOFOLLOW: i32 = 0x20000;
    const O_NONBLOCK: i32 = 0x800;
    const O_CLOEXEC: i32 = 0x80000;
    const O_NOCTTY: i32 = 0x100;
    let Ok(file) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)
        .open(&path)
    else {
        return CatalogLoadState::Fallback {
            reason: "The local compatibility catalog could not be read as text. Installed apps still launch normally.",
        };
    };
    let Ok(fmeta) = file.metadata() else {
        return CatalogLoadState::Fallback {
            reason: "The local compatibility catalog could not be read as text. Installed apps still launch normally.",
        };
    };
    if !fmeta.is_file() || fmeta.len() > compat::MAX_DATA_BYTES {
        return CatalogLoadState::Fallback {
            reason: "The local compatibility catalog is not a regular file and was skipped for safety. Installed apps still launch normally.",
        };
    }
    if (fmeta.permissions().mode() & 0o444) == 0 {
        return CatalogLoadState::Fallback {
            reason: "The local compatibility catalog could not be read as text. Installed apps still launch normally.",
        };
    }
    let mut buf = Vec::new();
    if file
        .take(compat::MAX_DATA_BYTES + 1)
        .read_to_end(&mut buf)
        .is_err()
    {
        return CatalogLoadState::Fallback {
            reason: "The local compatibility catalog could not be read as text. Installed apps still launch normally.",
        };
    }
    if (buf.len() as u64) > compat::MAX_DATA_BYTES {
        return CatalogLoadState::Fallback {
            reason: "The local compatibility catalog exceeds the safe size limit and was skipped. Installed apps still launch normally.",
        };
    }
    let Ok(text) = String::from_utf8(buf) else {
        return CatalogLoadState::Fallback {
            reason: "The local compatibility catalog could not be read as text. Installed apps still launch normally.",
        };
    };
    if text.contains('\0') {
        return CatalogLoadState::Fallback {
            reason: "The local compatibility catalog is malformed and was ignored so no wrong labels are shown. Installed apps still launch normally.",
        };
    }
    if text.trim().is_empty() {
        return CatalogLoadState::Fallback {
            reason: "The local compatibility catalog file is empty. Installed apps still launch normally.",
        };
    }
    match compat::parse_catalog(&text) {
        Ok(c) => CatalogLoadState::Loaded(c),
        Err(_) => CatalogLoadState::Fallback {
            reason: "The local compatibility catalog is malformed and was ignored so no wrong labels are shown. Installed apps still launch normally.",
        },
    }
}

pub fn read_catalog() -> Option<compat::Catalog> {
    match read_catalog_checked() {
        CatalogLoadState::Loaded(c) => Some(c),
        CatalogLoadState::Fallback { .. } => None,
    }
}

pub fn read_records() -> Option<Records> {
    read_catalog().map(|c| c.records)
}

pub fn small_label(class: &str) -> gtk::Label {
    let l = gtk::Label::new(None);
    l.add_css_class(class);
    l.set_xalign(0.0);
    l.set_halign(gtk::Align::Fill);
    l.set_wrap(true);
    l.set_wrap_mode(gtk::pango::WrapMode::WordChar);
    l
}

impl StartList {
    /// `opened` runs after an app was started.
    pub fn new(
        launcher: Rc<Launcher>,
        open_security: impl Fn() + 'static,
        open_personalization: impl Fn() + 'static,
        open_shortcuts: impl Fn() + 'static,
        hide_recent_files: bool,
        initial_search_provider: SearchProvider,
        opened: impl Fn() + 'static,
    ) -> Rc<StartList> {
        let search = gtk::SearchEntry::new();
        search.set_placeholder_text(Some("Search apps, settings, shortcuts"));
        search.set_search_delay(0);
        search.update_property(&[gtk::accessible::Property::Label(
            "Search apps, settings, shortcuts",
        )]);

        let apps: Rc<RefCell<Vec<Indexed>>> = Rc::default();
        let records: Rc<RefCell<Option<Records>>> = Rc::default();
        let statuses: Rc<RefCell<HashMap<String, StatusReport>>> = Rc::default();
        let search_provider: Rc<RefCell<SearchProvider>> =
            Rc::new(RefCell::new(initial_search_provider));
        let palette_hits: Rc<RefCell<Vec<PaletteResult>>> = Rc::new(RefCell::new(Vec::new()));
        let model = gio::ListStore::new::<glib::BoxedAnyObject>();
        let chosen = gtk::SingleSelection::new(Some(model.clone()));
        let factory = gtk::SignalListItemFactory::new();
        factory.connect_setup(|_, item| {
            let Some(item) = item.downcast_ref::<gtk::ListItem>() else {
                return;
            };
            let row = gtk::Box::new(gtk::Orientation::Vertical, 1);
            row.append(&small_label("wcos-app-name"));
            for _ in 0..5 {
                row.append(&small_label("wcos-app-note"));
            }
            item.set_child(Some(&row));
        });
        {
            let (apps, records, statuses, search_provider, palette_for_bind, search_for_bind) = (
                apps.clone(),
                records.clone(),
                statuses.clone(),
                search_provider.clone(),
                palette_hits.clone(),
                search.clone(),
            );
            factory.connect_bind(move |_, item| {
                let Some(item) = item.downcast_ref::<gtk::ListItem>() else {
                    return;
                };
                let (Some(obj), Some(row)) = (
                    item.item().and_downcast::<glib::BoxedAnyObject>(),
                    item.child(),
                ) else {
                    return;
                };
                let idx = *obj.borrow::<usize>();
                if (PALETTE_ROW_BASE..WEB_ROW_SENTINEL).contains(&idx) {
                    let hits = palette_for_bind.borrow();
                    let Some(hit) = hits.get(idx - PALETTE_ROW_BASE) else {
                        return;
                    };
                    let lines = [
                        Some(hit.title.clone()),
                        Some(hit.subtitle.clone()),
                        None,
                        None,
                        None,
                        None,
                    ];
                    let mut child = row.first_child();
                    for line in &lines {
                        let Some(l) = child.and_downcast::<gtk::Label>() else {
                            return;
                        };
                        l.set_visible(line.is_some());
                        l.set_text(line.as_deref().unwrap_or(""));
                        child = l.next_sibling();
                    }
                    let all: Vec<&str> = lines.iter().flatten().map(String::as_str).collect();
                    item.set_accessible_label(&all.join(", "));
                    return;
                }
                if idx == WEB_ROW_SENTINEL {
                    let q = search_for_bind.text();
                    let label = search_provider
                        .borrow()
                        .web_row_label(&q)
                        .unwrap_or_default();
                    let lines = [
                        Some(label),
                        Some("Opens in your default web browser when you press Enter.".to_string()),
                        None,
                        None,
                        None,
                        None,
                    ];
                    let mut child = row.first_child();
                    for line in &lines {
                        let Some(l) = child.and_downcast::<gtk::Label>() else {
                            return;
                        };
                        l.set_visible(line.is_some());
                        l.set_text(line.as_deref().unwrap_or(""));
                        child = l.next_sibling();
                    }
                    let all: Vec<&str> = lines.iter().flatten().map(String::as_str).collect();
                    item.set_accessible_label(&all.join(", "));
                    return;
                }
                let apps = apps.borrow();
                let Some(entry) = apps.get(idx) else {
                    return;
                };
                let statuses = statuses.borrow();
                let status = entry
                    .app
                    .command
                    .as_ref()
                    .and_then(|(exe, _)| statuses.get(exe));
                let notes = apps::notes_with_status(&entry.app, records.borrow().as_ref(), status);
                let (label, desktop_note, summary, alternative, quiet_note) = match notes {
                    Some(n) => (
                        Some(n.label),
                        n.desktop_note,
                        n.summary,
                        n.alternative,
                        n.quiet_note,
                    ),
                    None => (None, None, None, None, None),
                };
                let lines = [
                    Some(entry.app.name.clone()),
                    label,
                    desktop_note,
                    summary,
                    alternative,
                    quiet_note,
                ];
                let mut child = row.first_child();
                for line in &lines {
                    let Some(l) = child.and_downcast::<gtk::Label>() else {
                        return;
                    };
                    l.set_visible(line.is_some());
                    l.set_text(line.as_deref().unwrap_or(""));
                    child = l.next_sibling();
                }
                // A screen reader reads the row as one item.
                let all: Vec<&str> = lines.iter().flatten().map(String::as_str).collect();
                item.set_accessible_label(&all.join(", "));
            });
        }
        let list = gtk::ListView::new(Some(chosen.clone()), Some(factory));
        list.set_single_click_activate(true);
        list.add_css_class("wcos-app-list");
        list.update_property(&[gtk::accessible::Property::Label("Apps")]);
        let scroll = gtk::ScrolledWindow::new();
        scroll.set_policy(gtk::PolicyType::Never, gtk::PolicyType::Automatic);
        crate::scroll::enable_smooth_scroll(&scroll, "start");
        scroll.set_child(Some(&list));
        scroll.set_vexpand(true);

        let message = small_label("wcos-placeholder");
        message.set_visible(false);
        let root = gtk::Box::new(gtk::Orientation::Vertical, 8);
        root.append(&search);
        root.append(&message);
        root.append(&scroll);

        let monitor = gio::AppInfoMonitor::get();
        let me = Rc::new(StartList {
            search: search.clone(),
            root,
            list: list.clone(),
            model,
            chosen,
            message,
            apps,
            records,
            statuses,
            stale: Cell::new(true),
            hide_recent_files: Cell::new(hide_recent_files),
            search_provider,
            palette_hits,
            launcher,
            open_security: Box::new(open_security),
            open_personalization: Box::new(open_personalization),
            open_shortcuts: Box::new(open_shortcuts),
            _monitor: monitor.clone(),
        });
        let weak = Rc::downgrade(&me);
        monitor.connect_changed(move |_| {
            if let Some(me) = weak.upgrade() {
                me.stale.set(true);
            }
        });
        let weak = Rc::downgrade(&me);
        search.connect_search_changed(move |_| {
            if let Some(me) = weak.upgrade() {
                me.show_matches();
            }
        });
        let opened = Rc::new(opened);
        let weak = Rc::downgrade(&me);
        let done = opened.clone();
        list.connect_activate(move |_, pos| {
            if weak.upgrade().is_some_and(|me| me.open(pos)) {
                done();
            }
        });
        // Enter in the search box opens the highlighted app.
        let weak = Rc::downgrade(&me);
        search.connect_activate(move |_| {
            if weak
                .upgrade()
                .is_some_and(|me| me.open(me.chosen.selected()))
            {
                opened();
            }
        });
        // Down moves from the search box into the list, past the app already highlighted.
        let keys = gtk::EventControllerKey::new();
        let weak = Rc::downgrade(&me);
        keys.connect_key_pressed(move |_, key, _, _| {
            let Some(me) = weak.upgrade() else {
                return glib::Propagation::Proceed;
            };
            if key != gdk::Key::Down || me.model.n_items() == 0 {
                return glib::Propagation::Proceed;
            }
            let next = (me.chosen.selected() + 1).min(me.model.n_items() - 1);
            me.list.scroll_to(
                next,
                gtk::ListScrollFlags::FOCUS | gtk::ListScrollFlags::SELECT,
                None,
            );
            glib::Propagation::Stop
        });
        search.add_controller(keys);
        me
    }

    /// Update P5 privacy setting and mark the Start index for refresh.
    pub fn set_hide_recent_files(&self, hide: bool) {
        if self.hide_recent_files.replace(hide) != hide {
            self.stale.set(true);
        }
    }

    /// Update P9 web search provider immediately (no restart, applies live to open Start).
    pub fn set_search_provider(&self, provider: SearchProvider) {
        if *self.search_provider.borrow() != provider {
            *self.search_provider.borrow_mut() = provider;
            self.show_matches();
        }
    }

    /// Get ready to be shown: an empty search and the apps as they are now.
    pub fn refresh(&self) {
        if self.stale.replace(false) {
            // Rows point into the app list, so empty the model before replacing it.
            self.model.remove_all();
            let records = read_records();
            let found = assemble_unified_entries(
                installed(),
                &glib::home_dir(),
                self.hide_recent_files.get(),
                records.as_ref(),
            );
            *self.records.borrow_mut() = records;
            *self.apps.borrow_mut() = apps::index(found);
        }
        self.search.set_text("");
        self.show_matches();
        self.refresh_statuses();
    }

    fn refresh_statuses(&self) {
        let exes: Vec<String> = self
            .apps
            .borrow()
            .iter()
            .filter_map(|e| e.app.command.as_ref().map(|(exe, _)| exe.clone()))
            .collect();
        for exe in exes {
            let statuses = self.statuses.clone();
            let model = self.model.clone();
            let key = exe.clone();
            self.launcher.query_status(&exe, move |report| {
                let changed = statuses.borrow().get(&key) != Some(&report);
                if changed {
                    statuses.borrow_mut().insert(key.clone(), report);
                    // Re-bind visible rows without resetting the user's query or selection.
                    let n = model.n_items();
                    if n > 0 {
                        model.items_changed(0, n, n);
                    }
                }
            });
        }
    }

    fn show_matches(&self) {
        let query = self.search.text();
        let apps_ref = self.apps.borrow();
        let hits = apps::search(&apps_ref, &query);
        let empty_query = query.trim().is_empty();
        let pal = if empty_query {
            Vec::new()
        } else {
            palette::evaluate_palette(&query)
        };
        let pal_count = pal.len();
        *self.palette_hits.borrow_mut() = pal;
        let mut rows: Vec<glib::BoxedAnyObject> = (0..pal_count)
            .map(|i| glib::BoxedAnyObject::new(PALETTE_ROW_BASE + i))
            .collect();
        rows.extend(
            hits.into_iter()
                .filter(|&i| !empty_query || !is_search_only_jump(&apps_ref[i].app.id))
                .map(glib::BoxedAnyObject::new),
        );
        // P8/P9: local results always come first; the web row exists only when the user chose a provider.
        if self
            .search_provider
            .borrow()
            .web_row_label(&query)
            .is_some()
        {
            rows.push(glib::BoxedAnyObject::new(WEB_ROW_SENTINEL));
        }
        self.model.splice(0, self.model.n_items(), &rows);
        if rows.is_empty() {
            self.say(if self.apps.borrow().is_empty() {
                "No apps are installed."
            } else {
                "No apps match your search."
            });
        } else {
            self.message.set_visible(false);
            self.chosen.set_selected(0);
            self.list.scroll_to(0, gtk::ListScrollFlags::NONE, None);
        }
    }

    fn say(&self, text: &str) {
        self.message.set_text(text);
        self.message.set_visible(true);
    }

    /// Start the app in this row. False if it couldn't be started; Start then stays open and says so.
    fn open(&self, pos: u32) -> bool {
        let Some(obj) = self.model.item(pos).and_downcast::<glib::BoxedAnyObject>() else {
            return false;
        };
        let idx = *obj.borrow::<usize>();
        if (PALETTE_ROW_BASE..WEB_ROW_SENTINEL).contains(&idx) {
            let action = self
                .palette_hits
                .borrow()
                .get(idx - PALETTE_ROW_BASE)
                .map(|h| h.action.clone());
            let Some(action) = action else {
                return false;
            };
            match action {
                PaletteAction::CopyText(val) => {
                    self.root.clipboard().set_text(&val);
                    self.say(&format!("Copied {val} to clipboard."));
                    return false;
                }
                PaletteAction::OpenSettings(_) | PaletteAction::OpenPersonalization => {
                    (self.open_personalization)();
                    return true;
                }
                PaletteAction::OpenSecurity => {
                    (self.open_security)();
                    return true;
                }
                PaletteAction::OpenCenter => {
                    self.launcher.show_center(None);
                    return true;
                }
                PaletteAction::OpenShortcuts => {
                    (self.open_shortcuts)();
                    return true;
                }
                PaletteAction::OpenFiles => {
                    let ok = std::process::Command::new("wcos-explorer")
                        .stdin(std::process::Stdio::null())
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .spawn()
                        .is_ok();
                    if !ok {
                        self.say("Files could not be started.");
                    }
                    return ok;
                }
            }
        }
        if idx == WEB_ROW_SENTINEL {
            let query = self.search.text();
            let Some(url) = self.search_provider.borrow().build_url(&query) else {
                return false;
            };
            if !search_provider::open_web_url(&url) {
                self.say("No web browser is available to open that search.");
                return false;
            }
            return true;
        }
        let apps = self.apps.borrow();
        let Some(entry) = apps.get(idx) else {
            return false;
        };
        if entry.app.id == CENTER_ID {
            self.launcher.show_center(None);
            return true;
        }
        if entry.app.id == SECURITY_ID {
            (self.open_security)();
            return true;
        }
        if entry.app.id == "org.wcos.SystemCheck.desktop" {
            let ok = crate::system_check_window::open_from_start();
            if !ok {
                self.say("WCOS System Check couldn't be opened.");
            }
            return ok;
        }
        if entry.app.id == PERSONALIZATION_ID || entry.app.id.starts_with(SETTINGS_SECTION_PREFIX) {
            (self.open_personalization)();
            return true;
        }
        if entry.app.id == SHORTCUTS_ID {
            (self.open_shortcuts)();
            return true;
        }
        if let Some(compat_id) = entry.app.id.strip_prefix(CENTER_ENTRY_PREFIX) {
            self.launcher.show_center(Some(compat_id));
            return true;
        }
        if entry.app.id == FILES_FALLBACK_ID {
            let ok = std::process::Command::new("wcos-explorer")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .is_ok();
            if !ok {
                self.say("Files couldn't be opened.");
            }
            return ok;
        }
        if let Some(path) = local_files::file_path_from_id(&entry.app.id) {
            if !local_files::open_local_file(&path) {
                self.say(&format!("{} couldn't be opened.", entry.app.name));
                return false;
            }
            return true;
        }
        if !self.launcher.open(&entry.app) {
            self.say(&format!("{} couldn't be opened.", entry.app.name));
            return false;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn personalization_panel_is_searchable_by_keywords() {
        let idx = apps::index(vec![center_app(), security_app(), personalization_app()]);
        for q in ["personalization", "theme", "taskbar", "aurora", "settings"] {
            let hits = apps::search(&idx, q);
            assert!(
                hits.iter().any(|&i| idx[i].app.id == PERSONALIZATION_ID),
                "query {q:?} did not find Personalization"
            );
        }
    }

    #[test]
    fn security_status_is_searchable_in_start() {
        let idx = apps::index(vec![center_app(), security_app()]);
        for q in ["security", "scanner", "detections", "Security Status"] {
            let hits = apps::search(&idx, q);
            assert!(
                hits.iter().any(|&i| idx[i].app.id == SECURITY_ID),
                "query {q:?} did not match Security Status"
            );
        }
    }

    #[test]
    fn files_desktop_entry_parses_and_searches_in_start() {
        let desktop = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../session/applications/wcos-explorer.desktop");
        let keys = glib::KeyFile::new();
        keys.load_from_file(&desktop, glib::KeyFileFlags::NONE)
            .expect("wcos-explorer.desktop must load as a valid KeyFile");
        let group = "Desktop Entry";
        assert_eq!(keys.string(group, "Type").unwrap().as_str(), "Application");
        assert_eq!(keys.string(group, "Name").unwrap().as_str(), "Files");
        assert!(!keys.boolean(group, "Terminal").unwrap_or(true));
        let exec = keys.string(group, "Exec").unwrap();
        let argv: Vec<String> = glib::shell_parse_argv(exec.as_str())
            .expect("Exec line must parse")
            .into_iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(apps::program(&argv), Some("wcos-explorer"));
        assert!(!matches!(
            apps::program(&argv),
            Some("wcos-run" | "wcos-open")
        ));

        let mut words = vec!["wcos-explorer".to_string()];
        for key in ["GenericName", "Keywords"] {
            if let Ok(text) = keys.locale_string(group, key, None) {
                words.extend(text.split([';', ' ']).map(|w| clean(w, MAX_NAME_CHARS)));
            }
        }
        words.retain(|w| !w.is_empty());
        let app = App {
            id: "wcos-explorer.desktop".into(),
            name: clean(keys.string(group, "Name").unwrap().as_str(), MAX_NAME_CHARS),
            words,
            ..App::default()
        };
        let idx = apps::index(vec![center_app(), security_app(), app]);
        for q in ["Files", "explorer", "folders", "file manager"] {
            let hits = apps::search(&idx, q);
            assert!(
                hits.iter()
                    .any(|&i| idx[i].app.id == "wcos-explorer.desktop"),
                "query {q:?} did not match Files"
            );
        }
    }

    #[test]
    fn registered_windows_desktop_entry_searches_and_launches_via_wcos_open() {
        let entry = "\
[Desktop Entry]
Type=Application
Version=1.5
Name=Notepad++
Exec=/usr/bin/wcos-open start \"/opt/wcos/apps/notepadpp-x64-8.9.9.1/notepad++.exe\" %f
Terminal=false
StartupWMClass=notepad++.exe
X-WCOS-App=notepadpp-x64-8.9.9.1
MimeType=text/plain;application/json;
";
        let reg = registry::parse_registered_desktop(
            "wcos-notepadpp-x64-8.9.9.1.desktop",
            PathBuf::from("/tmp/wcos-notepadpp-x64-8.9.9.1.desktop"),
            entry,
        )
        .expect("Compat registered entry must parse");
        let app = app_from_registered(&reg);
        assert!(app.windows);
        assert_eq!(app.compat_id.as_deref(), Some("notepadpp-x64-8.9.9.1"));
        assert_eq!(
            app.command,
            Some((
                "/opt/wcos/apps/notepadpp-x64-8.9.9.1/notepad++.exe".into(),
                vec![]
            ))
        );
        let records = compat::parse(include_str!("../../../compat/apps/compat_center.json"))
            .expect("compat_center.json");
        let mut all = vec![center_app(), security_app(), app];
        apps::enrich_from_records(&mut all, &records);

        // Start search finds registered Notepad++ by name, StartupWMClass, and MIME type.
        let idx = apps::index(all.clone());
        for q in ["notepad", "notepad++.exe", "text/plain", "json"] {
            let hits = apps::search(&idx, q);
            assert!(
                hits.iter()
                    .any(|&i| idx[i].app.id == "wcos-notepadpp-x64-8.9.9.1.desktop"),
                "query {q:?} did not match registered Notepad++"
            );
        }

        // Start notes and Compatibility Center rows reflect desktop-integration status.
        let npp_app = &all[2];
        let notes = apps::notes_with_status(npp_app, Some(&records), None).unwrap();
        assert_eq!(notes.label, "Works");
        assert_eq!(
            notes.desktop_note.as_deref(),
            Some("Desktop app · Opens associated files")
        );
        let rows = apps::center_rows(Some(&records), &all);
        let npp_row = rows
            .iter()
            .find(|r| r.compat_id.as_deref() == Some("notepadpp-x64-8.9.9.1"))
            .expect("Notepad++ row in Compatibility Center");
        assert!(npp_row.wayland_ready);
        assert!(!npp_row.terminal);
        assert_eq!(
            npp_row.desktop_note.as_deref(),
            Some("Desktop app · Opens associated files")
        );
        assert!(apps::matches_center_row(
            npp_row,
            apps::CenterFilter::Installed,
            "text/plain"
        ));

        // Window matching resolves unique installed Windows apps and refuses ambiguous co-installs.
        assert_eq!(
            apps::match_installed_window(&all, Some(&records), "notepad++.exe", None)
                .map(|a| a.id.as_str()),
            Some("wcos-notepadpp-x64-8.9.9.1.desktop")
        );
        let mut coinstalled = all;
        coinstalled.push(App {
            id: "wcos-notepadpp-x86-8.9.9.1.desktop".into(),
            name: "Notepad++ (32-bit)".into(),
            windows: true,
            compat_id: Some("notepadpp-x86-8.9.9.1".into()),
            startup_wm_class: Some("notepad++.exe".into()),
            ..App::default()
        });
        assert_eq!(
            apps::match_installed_window(&coinstalled, Some(&records), "notepad++.exe", None),
            None
        );
        assert_eq!(
            apps::match_installed_window(
                &coinstalled,
                Some(&records),
                "notepad++.exe",
                Some("notepadpp-x64-8.9.9.1")
            )
            .map(|a| a.id.as_str()),
            Some("wcos-notepadpp-x64-8.9.9.1.desktop")
        );
    }

    #[test]
    fn unified_start_search_finds_settings_sections_shortcuts_and_compat_entries() {
        let records = compat::parse(include_str!("../../../compat/apps/compat_center.json"))
            .expect("compat_center.json");
        let mut all = vec![
            center_app(),
            security_app(),
            personalization_app(),
            shortcuts_app(),
        ];
        all.extend(settings_section_apps());
        all.extend(compat_entry_apps(&records, &all));
        let idx = apps::index(all);

        // Shortcuts overlay is found by "shortcuts" and "f1".
        for q in ["shortcuts", "f1", "keyboard"] {
            let hits = apps::search(&idx, q);
            assert!(
                hits.iter().any(|&i| idx[i].app.id == SHORTCUTS_ID),
                "query {q:?} did not find Keyboard Shortcuts & Help"
            );
        }

        // Settings section jumps are found by specific keywords.
        for (q, expected_id) in [
            ("privacy", "/settings-section/privacy-updates"),
            ("wallpaper", "/settings-section/theme-wallpaper"),
            ("taskbar", "/settings-section/taskbar"),
        ] {
            let hits = apps::search(&idx, q);
            assert!(
                hits.iter().any(|&i| idx[i].app.id == expected_id),
                "query {q:?} did not find {expected_id}"
            );
        }

        // Compatibility Center entries are searchable by app name and alternative name.
        let sqlite_hits = apps::search(&idx, "DB Browser");
        assert!(
            sqlite_hits
                .iter()
                .any(|&i| idx[i].app.id.starts_with(CENTER_ENTRY_PREFIX)
                    && idx[i].app.name.contains("DB Browser for SQLite")),
            "DB Browser for SQLite Compatibility Center jump missing"
        );

        // Empty query hides secondary jump rows so default Start stays clean.
        let empty_hits = apps::search(&idx, "");
        let visible_empty: Vec<&str> = empty_hits
            .into_iter()
            .filter(|&i| !is_search_only_jump(&idx[i].app.id))
            .map(|i| idx[i].app.id.as_str())
            .collect();
        assert!(visible_empty.contains(&SHORTCUTS_ID));
        assert!(!visible_empty.iter().any(|id| is_search_only_jump(id)));
    }

    #[test]
    fn universal_search_synonyms_rank_single_home_targets_in_top_3() {
        let mut all = vec![
            files_app(),
            center_app(),
            personalization_app(),
            security_app(),
            shortcuts_app(),
        ];
        all.extend(settings_section_apps());
        let indexed = apps::index(all);

        let cases: &[(&str, &[&str])] = &[
            // Area 1 explicit example: wallpaper <-> background/theme
            (
                "wallpaper",
                &[PERSONALIZATION_ID, "/settings-section/theme-wallpaper"],
            ),
            (
                "background",
                &[PERSONALIZATION_ID, "/settings-section/theme-wallpaper"],
            ),
            ("dark mode", &["/settings-section/theme-wallpaper"]),
            ("reduce motion", &["/settings-section/theme-wallpaper"]),
            // Security Status synonyms
            ("firewall", &[SECURITY_ID]),
            ("virus", &[SECURITY_ID]),
            ("scan", &[SECURITY_ID]),
            ("quarantine", &[SECURITY_ID]),
            // Compatibility Center synonyms
            ("windows apps", &[CENTER_ID]),
            ("wine", &[CENTER_ID]),
            ("exe", &[CENTER_ID]),
            ("gpu", &[CENTER_ID]),
            // Files synonyms
            ("files", &[FILES_FALLBACK_ID]),
            ("folders", &[FILES_FALLBACK_ID]),
            ("file manager", &[FILES_FALLBACK_ID]),
            ("downloads", &[FILES_FALLBACK_ID]),
            ("trash", &[FILES_FALLBACK_ID]),
            // Settings synonyms (wifi/network/privacy/rollback/search/taskbar)
            (
                "wifi",
                &[PERSONALIZATION_ID, "/settings-section/privacy-updates"],
            ),
            (
                "network",
                &[PERSONALIZATION_ID, "/settings-section/privacy-updates"],
            ),
            (
                "privacy",
                &[PERSONALIZATION_ID, "/settings-section/privacy-updates"],
            ),
            ("rollback", &["/settings-section/about-live"]),
            ("restore", &["/settings-section/about-live"]),
            ("taskbar position", &["/settings-section/taskbar"]),
            ("search engine", &["/settings-section/search-provider"]),
            // Shortcuts & Help synonyms
            ("hotkeys", &[SHORTCUTS_ID]),
            (
                "accessibility",
                &[SHORTCUTS_ID, "/settings-section/theme-wallpaper"],
            ),
        ];

        for &(query, acceptable_ids) in cases {
            let hits = apps::search(&indexed, query);
            let top3: Vec<&str> = hits
                .iter()
                .take(3)
                .map(|&i| indexed[i].app.id.as_str())
                .collect();
            assert!(
                top3.iter().any(|id| acceptable_ids.contains(id)),
                "query {query:?} missed top 3: got {top3:?}, expected one of {acceptable_ids:?}"
            );
        }

        // Single-home check: every search-only settings jump uses the single Settings prefix
        // and stays hidden when the Start search query is empty.
        for sec in settings_section_apps() {
            assert!(sec.id.starts_with(SETTINGS_SECTION_PREFIX));
            assert!(is_search_only_jump(&sec.id));
        }
        for primary in [
            FILES_FALLBACK_ID,
            CENTER_ID,
            PERSONALIZATION_ID,
            SECURITY_ID,
            SHORTCUTS_ID,
        ] {
            assert!(!is_search_only_jump(primary));
        }
    }

    #[test]
    fn unified_start_search_deduplicates_apps_settings_and_files_with_plain_names() {
        let home = std::env::temp_dir().join(format!("wcos-start-unified-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let docs = home.join("Documents");
        std::fs::create_dir_all(&docs).unwrap();
        std::fs::write(docs.join("Budget-2026.txt"), "hello").unwrap();

        let records = compat::parse(include_str!("../../../compat/apps/compat_center.json"))
            .expect("compat_center.json");
        let (first_id, first_rec) = records.iter().next().expect("at least one compat record");
        let first_id = first_id.clone();
        let first_name = first_rec.name.clone();

        let installed = vec![
            App {
                id: "wcos-explorer.desktop".into(),
                name: "Files".into(),
                words: vec!["files".into(), "folders".into(), "explorer".into()],
                ..App::default()
            },
            App {
                id: format!("wcos-{first_id}.desktop"),
                name: first_name.clone(),
                windows: true,
                compat_id: Some(first_id.clone()),
                ..App::default()
            },
        ];

        let unified = assemble_unified_entries(installed.clone(), &home, false, Some(&records));

        // 1. Strict deduplication: every ID appears once, wcos-explorer.desktop suppresses
        //    FILES_FALLBACK_ID, and the installed compat app suppresses its /compat-entry/ duplicate.
        let mut unique_ids = std::collections::HashSet::new();
        for a in &unified {
            assert!(
                unique_ids.insert(a.id.as_str()),
                "duplicate Start ID: {}",
                a.id
            );
        }
        assert!(!unique_ids.contains(FILES_FALLBACK_ID));
        let suppressed_compat = format!("{CENTER_ENTRY_PREFIX}{first_id}");
        assert!(!unique_ids.contains(suppressed_compat.as_str()));

        // 2. No internal binary or plumbing names exposed in plain-language display names.
        const FORBIDDEN_INTERNAL: &[&str] = &[
            "wcos-shell",
            "wcos-explorer",
            "wcos-open",
            "wcos-run",
            "labwc",
            "gtk4",
            ".desktop",
            "systemd",
            "dbus",
            "binfmt",
        ];
        for a in &unified {
            let lower = a.name.to_lowercase();
            for bad in FORBIDDEN_INTERNAL {
                assert!(
                    !lower.contains(bad),
                    "Start entry {:?} exposes internal token {:?}",
                    a.name,
                    bad
                );
            }
        }

        // 3. Single unified search matches apps, settings, and local files by plain-language query.
        let indexed = apps::index(unified);
        let top_ids = |q: &str| -> Vec<&str> {
            apps::search(&indexed, q)
                .into_iter()
                .take(3)
                .map(|i| indexed[i].app.id.as_str())
                .collect()
        };
        let installed_desktop_id = format!("wcos-{first_id}.desktop");
        assert!(top_ids(&first_name).contains(&installed_desktop_id.as_str()));
        assert!(top_ids("wallpaper").contains(&"/settings-section/theme-wallpaper"));
        assert!(
            top_ids("budget")
                .iter()
                .any(|id| local_files::file_path_from_id(id).is_some()),
            "expected local file match for 'budget', got {:?}",
            top_ids("budget")
        );

        // 4. Privacy toggle: hide_recent_files=true omits local files from the unified index.
        let hidden = assemble_unified_entries(installed, &home, true, Some(&records));
        assert!(
            !hidden
                .iter()
                .any(|a| local_files::file_path_from_id(&a.id).is_some()),
            "local files must be omitted when hide_recent_files is true"
        );

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn rejects_traversal_and_system_catalog_and_desktop_ids() {
        assert!(!is_safe_catalog_path(Path::new("/tmp/../etc/passwd")));
        assert!(!is_safe_catalog_path(Path::new("/proc/self/cmdline")));
        assert!(!is_safe_catalog_path(Path::new("/dev/null")));
        assert!(!is_safe_desktop_entry_id("../evil.desktop"));
        assert!(!is_safe_desktop_entry_id("foo/bar.desktop"));
        assert!(!is_safe_desktop_entry_id("a\0b.desktop"));
        assert!(!is_safe_catalog_path(Path::new("   ")));
        assert!(!is_safe_catalog_path(Path::new("/tmp/bad\x07.json")));
        let huge = format!("/tmp/{}", "a".repeat(MAX_CATALOG_PATH_BYTES + 1));
        assert!(!is_safe_catalog_path(Path::new(&huge)));
    }

    #[test]
    fn baremetal_start_desktop_entry_toctou_and_list_bounds_fail_closed() {
        use std::os::unix::fs::symlink;
        let root = std::env::temp_dir().join(format!("wcos-start-bm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let good = root.join("ok.desktop");
        std::fs::write(&good, "[Desktop Entry]\nName=Files\nType=Application\n").unwrap();
        let text = open_desktop_entry_checked(&good).unwrap();
        assert!(text.contains("Name=Files"));

        let link = root.join("link.desktop");
        symlink(&good, &link).unwrap();
        assert!(open_desktop_entry_checked(&link).is_err());

        let big = root.join("big.desktop");
        std::fs::write(&big, vec![b'a'; (MAX_DESKTOP_ENTRY_BYTES + 16) as usize]).unwrap();
        assert!(open_desktop_entry_checked(&big).is_err());

        let nul_file = root.join("nul.desktop");
        std::fs::write(&nul_file, b"[Desktop Entry]\0\n").unwrap();
        assert!(open_desktop_entry_checked(&nul_file).is_err());

        assert!(open_desktop_entry_checked(&root).is_err());
        assert!(open_desktop_entry_checked(Path::new("/dev/null")).is_err());

        let bounded = bound_start_search_results((0..(MAX_START_LIST_ROWS + 50)).collect());
        assert_eq!(bounded.len(), MAX_START_LIST_ROWS);

        let scrubbed = scrub_start_error_for_ui("Failed to open /home/alice/app.desktop\x07");
        assert!(!scrubbed.contains("/home/alice"));
        assert!(scrubbed.contains("<user-path>"));

        let root_scrubbed = scrub_start_error_for_ui(
            "Failed /ROOT/app.desktop and (/root); keep /rootfs/etc/os-release",
        );
        assert!(!root_scrubbed.contains("/ROOT"));
        assert!(!root_scrubbed.contains("(/root)"));
        assert!(!root_scrubbed.contains("app.desktop"));
        assert!(root_scrubbed.contains("Failed <user-path>"));
        assert!(root_scrubbed.contains("(<user-path>)"));
        assert!(root_scrubbed.contains("/rootfs/etc/os-release"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn scrub_start_error_redacts_unicode_and_entity_separators_and_preserves_rootfs() {
        let out = scrub_start_error_for_ui(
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
    fn scrub_start_error_redacts_literal_backslash_paths_and_preserves_rootfs() {
        let scrubbed = scrub_start_error_for_ui(
            r"Failed /home\alice/x /home\alice\Documents\notes.txt \home\alice\x /Users\alice\x \Users\alice\x /root\secret.txt; keep /rootfs /root-cert.pem /rootfs\etc",
        );
        assert!(
            !scrubbed.to_lowercase().contains("alice"),
            "leaked: {scrubbed}"
        );
        assert!(!scrubbed.contains("/root\\"), "leaked /root: {scrubbed}");
        assert!(
            !scrubbed.to_lowercase().contains("secret.txt"),
            "leaked trailing filename: {scrubbed}"
        );
        let file_uri = scrub_start_error_for_ui(r"file:///root\secret.txt");
        assert!(
            !file_uri.to_lowercase().contains("secret.txt"),
            "leaked file URI filename: {file_uri}"
        );
        assert!(scrubbed.contains("<user-path>"));
        assert!(scrubbed.contains("/rootfs"));
        assert!(scrubbed.contains("/root-cert.pem"));
        assert!(scrubbed.contains(r"/rootfs\etc"));
    }
}
