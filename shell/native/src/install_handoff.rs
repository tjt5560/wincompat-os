// SPDX-License-Identifier: MPL-2.0
//! Offline Live-Session "Install WCOS" handoff wizard (Phase 5 / Installer M1).
//!
//! Stays within the Installer M1 <= 5 screens / <= 6 clicks budget (4 screens,
//! 4-click default path), enforces ADR-0005 defaults (local account, all
//! data-sharing off, anonymous update checks on with opt-out, neutral search
//! choice with nothing preselected, zero ads/bloat, offline mode), and writes
//! an atomic `0600` symlink-safe JSON file matching `installer/answer_file.py`.
//! Performs zero network requests and never touches block devices.

use std::cell::{Cell, RefCell};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use gtk::glib;
use gtk::prelude::*;
use gtk4 as gtk;

use crate::oobe::{self, DATA_SHARING_ITEMS, UPDATES_ITEM};
use crate::search_provider::SearchProvider;
use crate::settings::Settings;
use crate::theme::Theme;

pub const INSTALL_ANSWER_ENV_VAR: &str = "WCOS_INSTALL_ANSWER_PATH";
pub const INSTALL_TOTAL_SCREENS: u8 = 4;
pub const INSTALL_DEFAULT_CLICKS: u8 = 4;
pub const MAX_ANSWER_FIELD_BYTES: usize = 128;
pub const MAX_SEARCH_CUSTOM_URL_BYTES: usize = 512;
pub const MAX_ANSWER_PATH_BYTES: usize = 4096;

#[cfg(target_arch = "aarch64")]
const O_NOFOLLOW: i32 = 0o100000;
#[cfg(not(target_arch = "aarch64"))]
const O_NOFOLLOW: i32 = 0o400000;
const O_CLOEXEC: i32 = 0o2000000;
const O_NOCTTY: i32 = 0o400;

/// Neutral, strictly alphabetical search choices accepted by `installer/answer_file.py`.
pub const ANSWER_SEARCH_CHOICES: &[(&str, &str)] = &[
    ("brave", "Brave Search"),
    ("duckduckgo", "DuckDuckGo"),
    ("kagi", "Kagi"),
    ("qwant", "Qwant"),
    ("startpage", "Startpage"),
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallAnswer {
    pub mode: &'static str,
    pub install_type: &'static str,
    pub confirm_erase_disk: bool,
    pub offline_mode: bool,
    pub locale: String,
    pub keyboard: String,
    pub timezone: String,
    pub theme: Theme,
    pub encryption: bool,
    pub username: String,
    pub diagnostic_reports: bool,
    pub security_cloud_lookups: bool,
    pub security_sample_upload: bool,
    pub location_services: bool,
    pub anonymous_update_checks: bool,
    pub search_choice: String,
    pub search_custom_url: String,
}

impl Default for InstallAnswer {
    fn default() -> Self {
        Self {
            mode: "interactive",
            install_type: "alongside",
            confirm_erase_disk: false,
            offline_mode: true,
            locale: "en_US.UTF-8".to_string(),
            keyboard: "us".to_string(),
            timezone: "UTC".to_string(),
            theme: Theme::Aurora,
            encryption: true,
            username: "user".to_string(),
            diagnostic_reports: false,
            security_cloud_lookups: false,
            security_sample_upload: false,
            location_services: false,
            anonymous_update_checks: true,
            search_choice: "decide_later".to_string(),
            search_custom_url: String::new(),
        }
    }
}

pub fn answer_path_for(settings_path: &Path) -> PathBuf {
    if let Ok(env_path) = std::env::var(INSTALL_ANSWER_ENV_VAR) {
        let trimmed = env_path.trim();
        let candidate = Path::new(trimmed);
        if !trimmed.is_empty()
            && trimmed.len() <= MAX_ANSWER_PATH_BYTES
            && !trimmed.contains('\0')
            && !trimmed.chars().any(|c| c.is_control())
            && !candidate
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            && !is_forbidden_system_path(candidate)
        {
            return candidate.to_path_buf();
        }
    }
    settings_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("install_answer.json")
}

pub fn theme_slug(theme: Theme) -> &'static str {
    match theme {
        Theme::Aurora => "aurora",
        Theme::GlassSilk => "glass-silk",
        Theme::DuskRidges => "dusk-ridges",
    }
}

pub fn map_search_provider(provider: &SearchProvider) -> Option<(String, String)> {
    match provider {
        SearchProvider::None => None,
        SearchProvider::Builtin(id) => match *id {
            "brave" => Some(("brave".to_string(), String::new())),
            "ddg" => Some(("duckduckgo".to_string(), String::new())),
            "qwant" => Some(("qwant".to_string(), String::new())),
            "startpage" => Some(("startpage".to_string(), String::new())),
            _ => None,
        },
        SearchProvider::Custom(url) => Some(("custom".to_string(), url.clone())),
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

impl InstallAnswer {
    pub fn validate(&self) -> Result<(), &'static str> {
        if !self.offline_mode {
            return Err("offline_mode must stay true");
        }
        if !matches!(self.install_type, "alongside" | "replace_disk" | "custom") {
            return Err("invalid install_type");
        }
        if self.install_type == "replace_disk" && !self.confirm_erase_disk {
            return Err("replace_disk requires explicit erase confirmation");
        }
        oobe::validate_local_username(&self.username)?;
        for field in [
            self.locale.as_str(),
            self.keyboard.as_str(),
            self.timezone.as_str(),
        ] {
            if field.is_empty()
                || field.len() > MAX_ANSWER_FIELD_BYTES
                || field.chars().any(|c| c.is_control())
            {
                return Err("invalid locale, keyboard, or timezone field");
            }
        }
        if self.search_custom_url.len() > MAX_SEARCH_CUSTOM_URL_BYTES
            || self.search_custom_url.chars().any(|c| c.is_control())
        {
            return Err("invalid custom search URL");
        }
        let valid_search = matches!(
            self.search_choice.as_str(),
            "none"
                | "decide_later"
                | "custom"
                | "brave"
                | "duckduckgo"
                | "kagi"
                | "qwant"
                | "startpage"
        );
        if !valid_search {
            return Err("invalid search choice");
        }
        if self.search_choice == "custom" && self.search_custom_url.is_empty() {
            return Err("custom search requires a template");
        }
        if self.search_choice != "custom" && !self.search_custom_url.is_empty() {
            return Err("custom_url must be empty unless search choice is custom");
        }
        Ok(())
    }

    /// Serialize to the exact 5-section JSON schema validated by `installer/answer_file.py`.
    pub fn to_json(&self) -> Result<String, &'static str> {
        self.validate()?;
        Ok(format!(
            "{{\n\
  \"meta\": {{\n\
    \"schema_version\": 1,\n\
    \"mode\": {}\n\
  }},\n\
  \"install\": {{\n\
    \"install_type\": {},\n\
    \"confirm_erase_disk\": {},\n\
    \"offline_mode\": true,\n\
    \"locale\": {},\n\
    \"keyboard\": {},\n\
    \"timezone\": {},\n\
    \"theme\": {},\n\
    \"encryption\": {}\n\
  }},\n\
  \"account\": {{\n\
    \"account_type\": \"local\",\n\
    \"username\": {},\n\
    \"full_name\": \"\",\n\
    \"password_mode\": \"password\",\n\
    \"password_hash\": \"\",\n\
    \"acknowledge_no_password_warning\": false\n\
  }},\n\
  \"privacy\": {{\n\
    \"diagnostic_reports\": {},\n\
    \"security_cloud_lookups\": {},\n\
    \"security_sample_upload\": {},\n\
    \"location_services\": {},\n\
    \"ads_and_promotions\": false,\n\
    \"bundled_third_party_apps\": false,\n\
    \"anonymous_update_checks\": {}\n\
  }},\n\
  \"search\": {{\n\
    \"choice\": {},\n\
    \"custom_url\": {}\n\
  }}\n\
}}\n",
            json_escape(self.mode),
            json_escape(self.install_type),
            self.confirm_erase_disk,
            json_escape(&self.locale),
            json_escape(&self.keyboard),
            json_escape(&self.timezone),
            json_escape(theme_slug(self.theme)),
            self.encryption,
            json_escape(&self.username),
            self.diagnostic_reports,
            self.security_cloud_lookups,
            self.security_sample_upload,
            self.location_services,
            self.anonymous_update_checks,
            json_escape(&self.search_choice),
            json_escape(&self.search_custom_url),
        ))
    }
}

fn is_forbidden_system_path(path: &Path) -> bool {
    let s = path.to_string_lossy();
    let replaced = s.replace('\\', "/");
    if replaced.split('/').any(|seg| seg == "..") {
        return true;
    }
    let norm = format!("/{}", replaced.trim_start_matches('/'));
    norm == "/dev"
        || norm.starts_with("/dev/")
        || norm == "/proc"
        || norm.starts_with("/proc/")
        || norm == "/sys"
        || norm.starts_with("/sys/")
}

fn friendly_io_error(e: &io::Error) -> String {
    if e.raw_os_error() == Some(30) {
        "Destination drive is read-only; choose a writable folder to save your install settings."
            .to_string()
    } else if e.kind() == io::ErrorKind::PermissionDenied {
        "Permission denied while saving install settings; choose a writable folder.".to_string()
    } else {
        "Could not save install settings to that folder.".to_string()
    }
}

/// Atomically write `install_answer.json` with mode `0600`, refusing symlinks and
/// `/dev`, `/proc`, `/sys` destinations.
pub fn save_answer_atomic(path: &Path, answer: &InstallAnswer) -> Result<(), String> {
    let raw_s = path.to_string_lossy();
    if path.as_os_str().is_empty()
        || raw_s.trim().is_empty()
        || raw_s.len() > MAX_ANSWER_PATH_BYTES
        || raw_s.contains('\0')
        || raw_s.chars().any(|c| c.is_control())
    {
        return Err("refusing empty, oversized, or control-character answer file path".to_string());
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
        || raw_s.replace('\\', "/").split('/').any(|seg| seg == "..")
    {
        return Err("refusing '..' traversal in answer file path".to_string());
    }
    if is_forbidden_system_path(path) {
        return Err("refusing to write answer file to system pseudo-filesystem".to_string());
    }
    for anc in path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() {
            break;
        }
        if let Ok(meta) = fs::symlink_metadata(anc) {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(
                    "refusing symlinked or non-directory ancestor for answer file".to_string(),
                );
            }
        }
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err("refusing to overwrite symlink or non-regular file".to_string());
        }
    }
    let body = answer.to_json().map_err(|e| e.to_string())?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let mut anc = parent;
    while fs::symlink_metadata(anc).is_err() {
        let Some(p) = anc.parent() else {
            break;
        };
        if p.as_os_str().is_empty() {
            break;
        }
        anc = p;
    }
    if let Ok(meta) = fs::symlink_metadata(anc) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err("refusing symlinked or non-directory ancestor for answer file".to_string());
        }
        if (meta.permissions().mode() & 0o222) == 0 {
            return Err(
                "Cannot save installer choices: the target folder is read-only.".to_string(),
            );
        }
    }
    fs::create_dir_all(parent).map_err(|e| friendly_io_error(&e))?;
    let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    let tmp = parent.join(format!(".install_answer.json.tmp.{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(O_NOFOLLOW | O_CLOEXEC | O_NOCTTY)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| friendly_io_error(&e))?;
    if let Err(e) = f.write_all(body.as_bytes()).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(friendly_io_error(&e));
    }
    drop(f);
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        friendly_io_error(&e)
    })?;
    Ok(())
}

pub struct InstallHandoffWindow {
    window: gtk::Window,
    settings_path: PathBuf,
    stack: gtk::Stack,
    step_label: gtk::Label,
    page: Cell<u8>,
    back_btn: gtk::Button,
    next_btn: gtk::Button,
    alongside_btn: gtk::CheckButton,
    replace_btn: gtk::CheckButton,
    erase_confirm_chk: gtk::CheckButton,
    encryption_sw: gtk::Switch,
    username_entry: gtk::Entry,
    username_err: gtk::Label,
    updates_sw: gtk::Switch,
    diag_sw: gtk::Switch,
    cloud_sw: gtk::Switch,
    sample_sw: gtk::Switch,
    loc_sw: gtk::Switch,
    search_choice: RefCell<Option<String>>,
    search_buttons: Vec<(&'static str, gtk::ToggleButton)>,
    summary_label: gtk::Label,
    status_label: gtk::Label,
    current_theme: Cell<Theme>,
}

fn plain_label(css: &str, text: &str) -> gtk::Label {
    let lbl = gtk::Label::new(Some(text));
    lbl.add_css_class(css);
    lbl.set_xalign(0.0);
    lbl.set_wrap(true);
    lbl
}

fn switch_row(title: &str, summary: &str, what_is_sent: &str) -> (gtk::Box, gtk::Switch) {
    let block = gtk::Box::new(gtk::Orientation::Vertical, 4);
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    let col = gtk::Box::new(gtk::Orientation::Vertical, 2);
    col.set_hexpand(true);
    col.append(&plain_label("wcos-center-name", title));
    col.append(&plain_label("wcos-center-note", summary));
    let sw = gtk::Switch::new();
    sw.set_valign(gtk::Align::Center);
    sw.update_property(&[gtk::accessible::Property::Label(title)]);
    row.append(&col);
    row.append(&sw);
    block.append(&row);

    let details = gtk::Expander::new(Some("What is sent"));
    let body = plain_label("wcos-center-note", what_is_sent);
    body.set_margin_start(12);
    body.set_margin_top(4);
    details.set_child(Some(&body));
    block.append(&details);
    (block, sw)
}

impl InstallHandoffWindow {
    pub fn new(app: &gtk::Application, settings_path: PathBuf) -> Rc<Self> {
        let window = gtk::Window::builder()
            .application(app)
            .title("Install WCOS")
            .default_width(580)
            .default_height(560)
            .resizable(true)
            .hide_on_close(true)
            .build();
        window.add_css_class("wcos-center-win");

        let outer = gtk::Box::new(gtk::Orientation::Vertical, 12);
        outer.set_margin_top(18);
        outer.set_margin_bottom(18);
        outer.set_margin_start(20);
        outer.set_margin_end(20);

        let header = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let title_lbl = plain_label("wcos-center-title", "Install WCOS (Offline)");
        title_lbl.set_hexpand(true);
        let step_label = plain_label("wcos-center-note", "Step 1 of 4");
        header.append(&title_lbl);
        header.append(&step_label);
        outer.append(&header);

        let stack = gtk::Stack::new();
        stack.set_vexpand(true);

        // Screen 1: Install mode & disk protection
        let s1 = gtk::Box::new(gtk::Orientation::Vertical, 10);
        s1.append(&plain_label(
            "wcos-center-name",
            "Choose how to install WCOS",
        ));
        s1.append(&plain_label(
            "wcos-center-note",
            "Installation runs completely offline and never modifies your existing Windows files when installed alongside.",
        ));
        let alongside_btn = gtk::CheckButton::with_label(
            "Install alongside existing OS (recommended — keeps Windows bootable)",
        );
        alongside_btn.set_active(true);
        let replace_btn = gtk::CheckButton::with_label("Replace entire disk");
        replace_btn.set_group(Some(&alongside_btn));
        let erase_confirm_chk = gtk::CheckButton::with_label("I confirm erasing the target disk");
        erase_confirm_chk.set_sensitive(false);
        s1.append(&alongside_btn);
        s1.append(&replace_btn);
        s1.append(&erase_confirm_chk);

        let (enc_row, encryption_sw) = switch_row(
            "Encrypt disk (LUKS2)",
            "On by default. Protects your files offline with a recovery key.",
            "Nothing is sent. Disk encryption keys stay on this computer.",
        );
        encryption_sw.set_active(true);
        s1.append(&enc_row);
        stack.add_named(&s1, Some("step1"));

        // Screen 2: Local account & update checks
        let s2 = gtk::Box::new(gtk::Orientation::Vertical, 10);
        s2.append(&plain_label(
            "wcos-center-name",
            "Local account & update checks",
        ));
        s2.append(&plain_label(
            "wcos-center-note",
            "No online account, email address, or internet connection is required.",
        ));
        let username_entry = gtk::Entry::new();
        username_entry.set_placeholder_text(Some("Local username (e.g. user)"));
        username_entry.set_text("user");
        let username_err = plain_label("wcos-center-note", "");
        s2.append(&username_entry);
        s2.append(&username_err);

        let (upd_row, updates_sw) = switch_row(
            UPDATES_ITEM.title,
            UPDATES_ITEM.summary,
            UPDATES_ITEM.what_is_sent,
        );
        updates_sw.set_active(true);
        s2.append(&upd_row);
        stack.add_named(&s2, Some("step2"));

        // Screen 3: Privacy defaults & neutral search choice
        let s3_scroll = gtk::ScrolledWindow::new();
        s3_scroll.set_hscrollbar_policy(gtk::PolicyType::Never);
        s3_scroll.set_vexpand(true);
        let s3 = gtk::Box::new(gtk::Orientation::Vertical, 8);
        s3.append(&plain_label("wcos-center-name", "Privacy & search choice"));
        s3.append(&plain_label(
            "wcos-center-note",
            "All data-sharing switches start off. No search engine is preselected.",
        ));
        let (diag_row, diag_sw) = switch_row(
            DATA_SHARING_ITEMS[0].title,
            DATA_SHARING_ITEMS[0].summary,
            DATA_SHARING_ITEMS[0].what_is_sent,
        );
        let (cloud_row, cloud_sw) = switch_row(
            DATA_SHARING_ITEMS[1].title,
            DATA_SHARING_ITEMS[1].summary,
            DATA_SHARING_ITEMS[1].what_is_sent,
        );
        let (sample_row, sample_sw) = switch_row(
            "Security sample upload",
            "Off by default. Unknown files are never uploaded automatically.",
            "When off, nothing is sent. When on, only files you explicitly submit are uploaded.",
        );
        let (loc_row, loc_sw) = switch_row(
            DATA_SHARING_ITEMS[2].title,
            DATA_SHARING_ITEMS[2].summary,
            DATA_SHARING_ITEMS[2].what_is_sent,
        );
        s3.append(&diag_row);
        s3.append(&cloud_row);
        s3.append(&sample_row);
        s3.append(&loc_row);

        s3.append(&plain_label(
            "wcos-center-name",
            "Search provider (optional, alphabetical, nothing preselected)",
        ));
        let search_box = gtk::FlowBox::new();
        search_box.set_selection_mode(gtk::SelectionMode::None);
        search_box.set_column_spacing(6);
        search_box.set_row_spacing(6);
        let mut search_buttons: Vec<(&'static str, gtk::ToggleButton)> = Vec::new();
        for &(id, label) in ANSWER_SEARCH_CHOICES {
            let btn = gtk::ToggleButton::with_label(label);
            search_box.insert(&btn, -1);
            search_buttons.push((id, btn));
        }
        let none_btn = gtk::ToggleButton::with_label("None (off)");
        search_box.insert(&none_btn, -1);
        search_buttons.push(("none", none_btn));
        let later_btn = gtk::ToggleButton::with_label("Decide later");
        search_box.insert(&later_btn, -1);
        search_buttons.push(("decide_later", later_btn));
        s3.append(&search_box);
        s3_scroll.set_child(Some(&s3));
        stack.add_named(&s3_scroll, Some("step3"));

        // Screen 4: Summary & handoff
        let s4 = gtk::Box::new(gtk::Orientation::Vertical, 10);
        s4.append(&plain_label(
            "wcos-center-name",
            "Ready to hand off to WCOS Installer",
        ));
        s4.append(&plain_label(
            "wcos-center-note",
            "Review your offline installation choices below. Saving writes a local 0600 handoff file without modifying any disk.",
        ));
        let summary_label = plain_label("wcos-center-note", "");
        s4.append(&summary_label);
        stack.add_named(&s4, Some("step4"));

        outer.append(&stack);

        let status_label = plain_label("wcos-center-note", "");
        outer.append(&status_label);

        let footer = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let back_btn = gtk::Button::with_label("Back");
        back_btn.set_sensitive(false);
        let spacer = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        spacer.set_hexpand(true);
        let next_btn = gtk::Button::with_label("Continue");
        next_btn.add_css_class("wcos-primary");
        footer.append(&back_btn);
        footer.append(&spacer);
        footer.append(&next_btn);
        outer.append(&footer);

        window.set_child(Some(&outer));

        let this = Rc::new(Self {
            window: window.clone(),
            settings_path,
            stack,
            step_label,
            page: Cell::new(0),
            back_btn: back_btn.clone(),
            next_btn: next_btn.clone(),
            alongside_btn: alongside_btn.clone(),
            replace_btn: replace_btn.clone(),
            erase_confirm_chk: erase_confirm_chk.clone(),
            encryption_sw,
            username_entry,
            username_err,
            updates_sw,
            diag_sw,
            cloud_sw,
            sample_sw,
            loc_sw,
            search_choice: RefCell::new(None),
            search_buttons,
            summary_label,
            status_label,
            current_theme: Cell::new(Theme::Aurora),
        });

        // Toggle erase confirmation sensitivity based on replace_disk selection
        {
            let weak = Rc::downgrade(&this);
            replace_btn.connect_toggled(move |btn| {
                if let Some(w) = weak.upgrade() {
                    let replacing = btn.is_active();
                    w.erase_confirm_chk.set_sensitive(replacing);
                    if !replacing {
                        w.erase_confirm_chk.set_active(false);
                    }
                }
            });
        }

        // Mutually exclusive neutral search choice buttons
        for (id, btn) in &this.search_buttons {
            let weak = Rc::downgrade(&this);
            let chosen_id = *id;
            btn.connect_toggled(move |b| {
                if !b.is_active() {
                    return;
                }
                if let Some(w) = weak.upgrade() {
                    *w.search_choice.borrow_mut() = Some(chosen_id.to_string());
                    for (other_id, other_btn) in &w.search_buttons {
                        if *other_id != chosen_id && other_btn.is_active() {
                            other_btn.set_active(false);
                        }
                    }
                }
            });
        }

        // Back button
        {
            let weak = Rc::downgrade(&this);
            back_btn.connect_clicked(move |_| {
                if let Some(w) = weak.upgrade() {
                    let cur = w.page.get();
                    if cur > 0 {
                        w.go_to(cur - 1);
                    }
                }
            });
        }

        // Continue / Save handoff button
        {
            let weak = Rc::downgrade(&this);
            next_btn.connect_clicked(move |_| {
                if let Some(w) = weak.upgrade() {
                    w.advance();
                }
            });
        }

        // Escape closes cleanly
        let key_ctl = gtk::EventControllerKey::new();
        {
            let win = window.clone();
            key_ctl.connect_key_pressed(move |_, key, _, _| {
                if key == gtk::gdk::Key::Escape {
                    win.set_visible(false);
                    return glib::Propagation::Stop;
                }
                glib::Propagation::Proceed
            });
        }
        window.add_controller(key_ctl);

        this
    }

    pub fn show(&self, current: &Settings) {
        self.current_theme.set(current.theme);
        let priv_cfg = oobe::load_privacy(&self.settings_path);
        self.username_entry.set_text(&priv_cfg.local_username);
        self.username_err.set_text("");
        self.updates_sw.set_active(priv_cfg.anonymous_update_checks);
        self.diag_sw.set_active(priv_cfg.diagnostic_reports);
        self.cloud_sw.set_active(priv_cfg.security_cloud_lookups);
        self.sample_sw.set_active(false);
        self.loc_sw.set_active(priv_cfg.location_services);
        self.alongside_btn.set_active(true);
        self.erase_confirm_chk.set_active(false);
        self.erase_confirm_chk.set_sensitive(false);
        self.encryption_sw.set_active(true);

        // Neutral search starts unselected unless user already picked a mapped provider
        let mapped = map_search_provider(&current.search_provider).map(|(c, _)| c);
        *self.search_choice.borrow_mut() = mapped.clone();
        for (id, btn) in &self.search_buttons {
            btn.set_active(mapped.as_deref() == Some(*id));
        }

        self.status_label.set_text("");
        self.go_to(0);
        self.window.present();
        self.next_btn.grab_focus();
        println!(
            "WCOS-SHELL-INSTALL-OPEN screens={} default_clicks={}",
            INSTALL_TOTAL_SCREENS, INSTALL_DEFAULT_CLICKS
        );
        let _ = io::stdout().flush();
    }

    fn build_answer(&self) -> InstallAnswer {
        let install_type = if self.replace_btn.is_active() {
            "replace_disk"
        } else {
            "alongside"
        };
        let search_choice = self
            .search_choice
            .borrow()
            .clone()
            .unwrap_or_else(|| "decide_later".to_string());
        InstallAnswer {
            mode: "interactive",
            install_type,
            confirm_erase_disk: self.erase_confirm_chk.is_active(),
            offline_mode: true,
            locale: "en_US.UTF-8".to_string(),
            keyboard: "us".to_string(),
            timezone: "UTC".to_string(),
            theme: self.current_theme.get(),
            encryption: self.encryption_sw.is_active(),
            username: self.username_entry.text().trim().to_string(),
            diagnostic_reports: self.diag_sw.is_active(),
            security_cloud_lookups: self.cloud_sw.is_active(),
            security_sample_upload: self.sample_sw.is_active(),
            location_services: self.loc_sw.is_active(),
            anonymous_update_checks: self.updates_sw.is_active(),
            search_choice,
            search_custom_url: String::new(),
        }
    }

    fn go_to(&self, step: u8) {
        self.page.set(step);
        self.step_label
            .set_text(&format!("Step {} of {}", step + 1, INSTALL_TOTAL_SCREENS));
        let name = match step {
            0 => "step1",
            1 => "step2",
            2 => "step3",
            _ => "step4",
        };
        self.stack.set_visible_child_name(name);
        self.back_btn.set_sensitive(step > 0);
        if step + 1 >= INSTALL_TOTAL_SCREENS {
            let ans = self.build_answer();
            let path = answer_path_for(&self.settings_path);
            self.summary_label.set_text(&format!(
                "Install mode: {}\n\
Disk encryption (LUKS2): {}\n\
Offline mode: yes (zero network)\n\
Theme: {}\n\
Local account: {} (local only, no online account)\n\
Data sharing: all {}\n\
Anonymous update checks: {}\n\
Search choice: {}\n\
Handoff file: {}",
                ans.install_type,
                if ans.encryption { "on" } else { "off" },
                theme_slug(ans.theme),
                ans.username,
                if ans.diagnostic_reports
                    || ans.security_cloud_lookups
                    || ans.security_sample_upload
                    || ans.location_services
                {
                    "custom"
                } else {
                    "off"
                },
                if ans.anonymous_update_checks {
                    "on"
                } else {
                    "off"
                },
                ans.search_choice,
                path.display()
            ));
            self.next_btn.set_label("Save handoff & finish");
        } else {
            self.next_btn.set_label("Continue");
        }
        self.next_btn.grab_focus();
    }

    fn advance(&self) {
        let cur = self.page.get();
        if cur == 0 && self.replace_btn.is_active() && !self.erase_confirm_chk.is_active() {
            self.status_label
                .set_text("Confirm erasing the target disk before continuing.");
            return;
        }
        if cur == 1 {
            let raw = self.username_entry.text();
            if let Err(msg) = oobe::validate_local_username(raw.trim()) {
                self.username_err.set_text(msg);
                return;
            }
            self.username_err.set_text("");
        }
        self.status_label.set_text("");
        if cur + 1 < INSTALL_TOTAL_SCREENS {
            self.go_to(cur + 1);
            return;
        }
        let ans = self.build_answer();
        let path = answer_path_for(&self.settings_path);
        match save_answer_atomic(&path, &ans) {
            Ok(()) => {
                println!(
                    "WCOS-SHELL-INSTALL-HANDOFF-SAVED path={} install_type={} encryption={} search={}",
                    path.display(),
                    ans.install_type,
                    ans.encryption,
                    ans.search_choice
                );
                let _ = io::stdout().flush();
                self.window.set_visible(false);
            }
            Err(e) => {
                self.status_label.set_text(&format!(
                    "Could not save install handoff: {}",
                    crate::text::scrub_user_path(&e)
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json;

    #[test]
    fn install_budget_stays_within_m1_limits() {
        const _: () = assert!(INSTALL_TOTAL_SCREENS <= 5);
        const _: () = assert!(INSTALL_DEFAULT_CLICKS <= 6);
        assert_eq!(INSTALL_TOTAL_SCREENS, 4);
        assert_eq!(INSTALL_DEFAULT_CLICKS, 4);
    }

    #[test]
    fn default_install_answer_matches_adr0005_and_parses_as_valid_json() {
        let ans = InstallAnswer::default();
        assert!(ans.offline_mode);
        assert_eq!(ans.install_type, "alongside");
        assert!(ans.encryption);
        assert!(!ans.diagnostic_reports);
        assert!(!ans.security_cloud_lookups);
        assert!(!ans.security_sample_upload);
        assert!(!ans.location_services);
        assert!(ans.anonymous_update_checks);
        assert_eq!(ans.search_choice, "decide_later");

        let raw = ans.to_json().expect("default answer must serialize");
        let parsed = json::parse(&raw).expect("answer JSON must parse cleanly");
        match parsed {
            json::Value::Obj(fields) => {
                let keys: Vec<&str> = fields.iter().map(|(k, _)| k.as_str()).collect();
                assert_eq!(
                    keys,
                    vec!["meta", "install", "account", "privacy", "search"]
                );
            }
            _ => panic!("expected top-level JSON object"),
        }
    }

    #[test]
    fn replace_disk_without_confirmation_fails_closed() {
        let ans = InstallAnswer {
            install_type: "replace_disk",
            confirm_erase_disk: false,
            ..Default::default()
        };
        assert!(ans.validate().is_err());
    }

    #[test]
    fn save_answer_atomic_enforces_0600_and_rejects_symlinks_and_dev() {
        let dir = std::env::temp_dir().join(format!("wcos-install-ans-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let out = dir.join("install_answer.json");
        save_answer_atomic(&out, &InstallAnswer::default()).unwrap();
        let mode = fs::symlink_metadata(&out).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let link = dir.join("link.json");
        std::os::unix::fs::symlink(&out, &link).unwrap();
        assert!(save_answer_atomic(&link, &InstallAnswer::default()).is_err());
        assert!(save_answer_atomic(Path::new("/dev/null"), &InstallAnswer::default()).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_control_char_paths_and_oversized_fields() {
        assert!(save_answer_atomic(Path::new(""), &InstallAnswer::default()).is_err());
        assert!(
            save_answer_atomic(Path::new("/tmp/bad\x07.json"), &InstallAnswer::default()).is_err()
        );
        let bad_loc = InstallAnswer {
            locale: "en_US\x07".to_string(),
            ..Default::default()
        };
        assert!(bad_loc.validate().is_err());
        let long_tz = InstallAnswer {
            timezone: "A".repeat(MAX_ANSWER_FIELD_BYTES + 1),
            ..Default::default()
        };
        assert!(long_tz.validate().is_err());
    }

    #[test]
    fn friendly_io_error_hides_raw_paths_and_handles_readonly_usb() {
        let ro = friendly_io_error(&io::Error::from_raw_os_error(30));
        assert!(ro.contains("read-only"));
        assert!(!ro.contains("os error"));
        let pd = friendly_io_error(&io::Error::from(io::ErrorKind::PermissionDenied));
        assert!(pd.contains("Permission denied"));
        assert!(!pd.contains("/"));
    }

    #[test]
    fn baremetal_refuses_0o555_ancestor_with_zero_residue_and_backslash_traversal() {
        let dir = std::env::temp_dir().join(format!("wcos-ih-bm-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let ans = InstallAnswer::default();

        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();
        let nested = dir.join("sub").join("install_answer.json");
        let err = save_answer_atomic(&nested, &ans).unwrap_err();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(err.contains("read-only"));
        let entries: Vec<_> = fs::read_dir(&dir).unwrap().flatten().collect();
        assert!(
            entries.is_empty(),
            "no subdirs or .tmp files on 0o555 ancestor"
        );

        let trav = Path::new("/tmp/foo\\..\\bar/install_answer.json");
        assert!(save_answer_atomic(trav, &ans).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
