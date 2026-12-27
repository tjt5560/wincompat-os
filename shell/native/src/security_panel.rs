// SPDX-License-Identifier: MPL-2.0
//! Read-only Security status window (DN-0001, DN-0004).
//!
//! Displays plain-text status from `SecurityClient` (no markup, no polling, no actions).
//! A local 60-second timer re-evaluates definition expiry against the system clock so
//! "Out of date" appears without a new D-Bus call (F11).

use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path};
use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use gtk4 as gtk;
use gtk4::gdk;
use gtk4::glib::{self, ControlFlow};
use gtk4::prelude::*;

use crate::security_status::{ClientState, DisplayModel, SecurityClient};
use crate::start::small_label;

pub const TITLE: &str = "Security Status";

pub(crate) fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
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

pub struct SecurityPanel {
    win: gtk::ApplicationWindow,
    scroll: gtk::ScrolledWindow,
    body: gtk::Box,
    client: Rc<SecurityClient>,
}

impl SecurityPanel {
    pub fn new(app: &gtk::Application, client: Rc<SecurityClient>) -> Rc<Self> {
        let win = gtk::ApplicationWindow::new(app);
        win.add_css_class("wcos-center");
        win.set_title(Some(TITLE));
        win.set_default_size(520, 480);
        win.set_hide_on_close(true);
        win.set_titlebar(Some(&gtk::HeaderBar::new()));

        let body = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(10)
            .accessible_role(gtk::AccessibleRole::Region)
            .build();
        body.update_property(&[gtk::accessible::Property::Label("Security status details")]);
        body.set_margin_start(14);
        body.set_margin_end(14);
        body.set_margin_top(14);
        body.set_margin_bottom(14);

        let scroll = gtk::ScrolledWindow::new();
        scroll.set_hscrollbar_policy(gtk::PolicyType::Never);
        scroll.set_vexpand(true);
        scroll.set_focusable(true);
        scroll.update_property(&[gtk::accessible::Property::Label("Security status details")]);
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
            scroll,
            body,
            client: client.clone(),
        });

        let weak = Rc::downgrade(&panel);
        client.add_on_change(move |state| {
            if let Some(p) = weak.upgrade() {
                p.render(state);
            }
        });

        // Local clock refresh only (no D-Bus call) so F11 "Out of date" updates while open.
        let weak_tick = Rc::downgrade(&panel);
        glib::timeout_add_local(Duration::from_secs(60), move || {
            let Some(p) = weak_tick.upgrade() else {
                return ControlFlow::Break;
            };
            if p.win.is_visible() {
                let state = p.client.state();
                p.render(&state);
            }
            ControlFlow::Continue
        });

        panel.render(&panel.client.state());
        panel
    }

    pub fn show(&self) {
        self.render(&self.client.state());
        if let Some(mon) = WidgetExt::display(&self.win)
            .monitors()
            .item(0)
            .and_downcast::<gdk::Monitor>()
        {
            let g = mon.geometry();
            let (w, h) = crate::geometry::window_size_for_screen(520, 480, g.width(), g.height());
            self.win.set_default_size(w, h);
        }
        self.win.present();
        self.scroll.grab_focus();
    }

    fn clear_body(&self) {
        while let Some(child) = self.body.first_child() {
            self.body.remove(&child);
        }
    }

    fn render(&self, state: &ClientState) {
        self.clear_body();
        let dm = DisplayModel::from_state(state, now_unix());
        self.body
            .append(&plain_label("wcos-title", &dm.engine_line));
        if let Some(notice) = local_snapshot_recovery_notice(state) {
            let banner = gtk::Box::builder()
                .orientation(gtk::Orientation::Vertical)
                .spacing(2)
                .accessible_role(gtk::AccessibleRole::Region)
                .build();
            banner.add_css_class("wcos-tray-card");
            banner.update_property(&[gtk::accessible::Property::Label(
                "Security status recovery notice",
            )]);
            banner.append(&plain_label("wcos-app-name", "Safe fallback active"));
            banner.append(&plain_label("wcos-app-note", notice));
            self.body.append(&banner);
        }
        if let Some(defs) = &dm.defs_line {
            self.body.append(&plain_label("wcos-app-note", defs));
        }

        if let Some(det_status) = &dm.detections_status {
            self.body.append(&plain_label("wcos-app-note", det_status));
        }
        for d in &dm.detections {
            let card = gtk::Box::new(gtk::Orientation::Vertical, 2);
            card.append(&plain_label("wcos-app-name", &d.app_line));
            card.append(&plain_label("wcos-app-note", &d.time_text));
            card.append(&plain_label("wcos-app-note", &d.names_line));
            self.body.append(&card);
        }
        if let Some(total) = &dm.detections_total_note {
            self.body.append(&plain_label("wcos-app-note", total));
        }
        if let Some(dropped) = &dm.detections_dropped_note {
            self.body.append(&plain_label("wcos-app-note", dropped));
        }

        if let Some(section) = &dm.not_inspected {
            self.body
                .append(&plain_label("wcos-app-name", &section.heading));
            for entry in &section.entries {
                let card = gtk::Box::new(gtk::Orientation::Vertical, 2);
                card.append(&plain_label("wcos-app-name", &entry.app_line));
                card.append(&plain_label("wcos-app-note", &entry.time_text));
                card.append(&plain_label("wcos-app-note", &entry.note));
                self.body.append(&card);
            }
            if let Some(dropped) = &section.dropped_note {
                self.body.append(&plain_label("wcos-app-note", dropped));
            }
        }
        if let Some(section) = app_permissions::from_env() {
            self.body
                .append(&gtk::Separator::new(gtk::Orientation::Horizontal));
            self.body
                .append(&plain_label("wcos-app-name", "App permissions (read-only)"));
            match section {
                app_permissions::Section::Error(message) => {
                    self.body.append(&plain_label("wcos-app-note", message));
                }
                app_permissions::Section::Apps(apps) => {
                    if apps.is_empty() {
                        self.body.append(&plain_label(
                            "wcos-app-note",
                            "No apps have recorded permissions. Unlisted apps are denied access.",
                        ));
                    }
                    for app in apps {
                        let card = gtk::Box::new(gtk::Orientation::Vertical, 2);
                        card.add_css_class("wcos-tray-card");
                        card.append(&plain_label("wcos-app-name", &app.title));
                        card.append(&plain_label("wcos-app-note", &app.allowed));
                        card.append(&plain_label("wcos-app-note", &app.denied));
                        if let Some(ask) = &app.ask {
                            card.append(&plain_label("wcos-app-note", ask));
                        }
                        self.body.append(&card);
                    }
                }
            }
        }
    }
}

const MAX_SNAPSHOT_BYTES: u64 = 64 * 1024;
pub const MAX_SNAPSHOT_PATH_BYTES: usize = 4096;

/// Inspect an optional local security status snapshot file (`WCOS_SECURITY_STATUS_FILE`)
/// without following symlinks, returning a plain-language fallback notice if missing, empty,
/// oversized, symlinked, or malformed.
fn is_safe_snapshot_path(path: &Path) -> bool {
    if path.as_os_str().is_empty() || path.as_os_str().len() > MAX_SNAPSHOT_PATH_BYTES {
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

pub(crate) fn inspect_snapshot_file(path: &Path) -> Option<&'static str> {
    if !is_safe_snapshot_path(path) {
        return Some(
            "Local security status snapshot is not a safe regular file and was ignored. Fail-closed protection defaults remain in place.",
        );
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Some(
                "Local security status snapshot is missing. Fail-closed protection defaults remain in place and your desktop stays usable.",
            );
        }
        Err(_) => {
            return Some(
                "Local security status snapshot could not be opened. Fail-closed protection defaults remain in place and your desktop stays usable.",
            );
        }
    };
    if meta.file_type().is_symlink()
        || !meta.file_type().is_file()
        || meta.len() > MAX_SNAPSHOT_BYTES
    {
        return Some(
            "Local security status snapshot is not a safe regular file and was ignored. Fail-closed protection defaults remain in place.",
        );
    }
    if meta.len() == 0 {
        return Some(
            "Local security status snapshot is empty. Fail-closed protection defaults remain in place and your desktop stays usable.",
        );
    }
    const O_NOFOLLOW: i32 = 0x20000;
    const O_NONBLOCK: i32 = 0x800;
    const O_CLOEXEC: i32 = 0x80000;
    const O_NOCTTY: i32 = 0x100;
    let Ok(file) = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)
        .open(path)
    else {
        return Some(
            "Local security status snapshot could not be read as text. Fail-closed protection defaults remain in place.",
        );
    };
    let Ok(fmeta) = file.metadata() else {
        return Some(
            "Local security status snapshot could not be read as text. Fail-closed protection defaults remain in place.",
        );
    };
    use std::os::unix::fs::PermissionsExt;
    if !fmeta.is_file()
        || (fmeta.permissions().mode() & 0o444) == 0
        || fmeta.len() > MAX_SNAPSHOT_BYTES
    {
        return Some(
            "Local security status snapshot is not a safe regular file and was ignored. Fail-closed protection defaults remain in place.",
        );
    }
    let mut buf = Vec::new();
    if file
        .take(MAX_SNAPSHOT_BYTES + 1)
        .read_to_end(&mut buf)
        .is_err()
        || (buf.len() as u64) > MAX_SNAPSHOT_BYTES
    {
        return Some(
            "Local security status snapshot is not a safe regular file and was ignored. Fail-closed protection defaults remain in place.",
        );
    }
    let Ok(text) = String::from_utf8(buf) else {
        return Some(
            "Local security status snapshot could not be read as text. Fail-closed protection defaults remain in place.",
        );
    };
    if text.contains('\0') {
        return Some(
            "Local security status snapshot is malformed and was ignored. Fail-closed protection defaults remain in place.",
        );
    }
    if text.trim().is_empty() {
        return Some(
            "Local security status snapshot is empty. Fail-closed protection defaults remain in place and your desktop stays usable.",
        );
    }
    match crate::json::parse(&text) {
        Ok(crate::json::Value::Obj(_)) => None,
        _ => Some(
            "Local security status snapshot is malformed and was ignored. Fail-closed protection defaults remain in place.",
        ),
    }
}

fn local_snapshot_recovery_notice(state: &ClientState) -> Option<&'static str> {
    if let Ok(path) = std::env::var("WCOS_SECURITY_STATUS_FILE") {
        if !path.trim().is_empty() {
            if let Some(msg) = inspect_snapshot_file(Path::new(&path)) {
                return Some(msg);
            }
        }
    }
    if matches!(state, ClientState::Unavailable) {
        return Some(
            "The security status service is not reachable right now. Fail-closed protection defaults remain in place and your desktop stays usable.",
        );
    }
    None
}

fn should_close_on_key(key: gdk::Key) -> bool {
    key == gdk::Key::Escape
}

// BEGIN app permissions reader
mod app_permissions {
    use std::collections::BTreeSet;
    use std::fs::{self, OpenOptions};
    use std::io::Read;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::path::{Component, Path};

    use crate::json::Value;

    pub const MAX_BYTES: u64 = 64 * 1024;
    const MAX_APPS: usize = 1024;
    pub const DEGRADED: &str =
        "Error: App permissions are unavailable because the permissions data is degraded. No permissions are shown.";
    pub const MALFORMED: &str =
        "Error: App permissions could not be read because the security status report is missing or invalid. No permissions are shown.";

    const CAPABILITIES: [(&str, &str); 10] = [
        ("microphone", "Microphone"),
        ("camera", "Camera"),
        ("screen_capture", "Screen capture"),
        ("network", "Network"),
        ("documents", "Documents"),
        ("downloads", "Downloads"),
        ("pictures", "Pictures"),
        ("removable_drives", "Removable drives"),
        ("usb_hid", "USB input devices"),
        ("autostart", "Start automatically"),
    ];

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct App {
        pub title: String,
        pub allowed: String,
        pub denied: String,
        pub ask: Option<String>,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum Section {
        Apps(Vec<App>),
        Error(&'static str),
    }

    fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
        match v {
            Value::Obj(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn req<'a>(v: &'a Value, key: &str) -> Result<&'a Value, ()> {
        get(v, key).ok_or(())
    }

    fn string<'a>(v: &'a Value, key: &str) -> Result<&'a str, ()> {
        match req(v, key)? {
            Value::Str(s) => Ok(s.as_str()),
            _ => Err(()),
        }
    }

    fn array<'a>(v: &'a Value, key: &str) -> Result<&'a [Value], ()> {
        match req(v, key)? {
            Value::Arr(a) => Ok(a.as_slice()),
            _ => Err(()),
        }
    }

    fn ensure(condition: bool) -> Result<(), ()> {
        if condition {
            Ok(())
        } else {
            Err(())
        }
    }

    fn expect_value(v: &Value, key: &str, expected: Value) -> Result<(), ()> {
        ensure(req(v, key)? == &expected)
    }

    fn text_is(v: &Value, key: &str, expected: &str) -> Result<(), ()> {
        ensure(string(v, key)? == expected)
    }

    fn valid_id(id: &str) -> bool {
        let mut bytes = id.bytes();
        let Some(first) = bytes.next() else {
            return false;
        };
        id.len() <= 96
            && (first.is_ascii_lowercase() || first.is_ascii_digit())
            && bytes.all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
            })
    }

    fn joined(prefix: &str, items: &[&str]) -> String {
        if items.is_empty() {
            format!("{prefix}: None")
        } else {
            format!("{prefix}: {}", items.join(", "))
        }
    }

    fn parse_apps(root: &Value, p: &Value) -> Result<Vec<App>, ()> {
        text_is(root, "schema", "wcos.security_center.status.v1")?;
        expect_value(root, "schema_version", Value::Int(Some(1)))?;
        expect_value(root, "telemetry_enabled", Value::Bool(false))?;
        expect_value(root, "network_io", Value::Bool(false))?;
        ensure(matches!(
            string(root, "overall")?,
            "protected" | "attention" | "degraded"
        ))?;
        text_is(p, "status", "ok")?;
        expect_value(p, "read_only", Value::Bool(true))?;
        expect_value(p, "fail_closed", Value::Bool(false))?;
        text_is(p, "reason", "")?;

        let summary = req(p, "summary")?;
        text_is(summary, "schema", "wcos-app-permissions-v1")?;
        expect_value(summary, "schema_version", Value::Int(Some(1)))?;
        expect_value(summary, "telemetry_enabled", Value::Bool(false))?;
        text_is(summary, "default_policy", "deny")?;
        let caps = array(summary, "capabilities")?;
        ensure(caps.len() == CAPABILITIES.len())?;
        for (actual, (key, _)) in caps.iter().zip(CAPABILITIES.iter()) {
            ensure(matches!(actual, Value::Str(s) if s == key))?;
        }

        let apps = array(summary, "apps")?;
        ensure(apps.len() <= MAX_APPS)?;
        let mut ids = BTreeSet::new();
        let mut grants = BTreeSet::new();
        let mut out = Vec::with_capacity(apps.len());
        for app in apps {
            let id = string(app, "app_id")?;
            ensure(valid_id(id) && ids.insert(id))?;
            let name = string(app, "display_name")?;
            ensure(
                !name.trim().is_empty()
                    && name.chars().count() <= 128
                    && !name.chars().any(char::is_control),
            )?;
            let name = crate::text::clean(name, 128);
            ensure(!name.is_empty())?;
            ensure(matches!(
                string(app, "origin")?,
                "linux" | "wine" | "system"
            ))?;
            ensure(matches!(req(app, "updated_unix")?, Value::Int(Some(n)) if *n >= 0))?;
            let states = req(app, "capabilities")?;
            match states {
                Value::Obj(fields) => ensure(fields.len() == CAPABILITIES.len())?,
                _ => return Err(()),
            }
            let mut allowed = Vec::new();
            let mut denied = Vec::new();
            let mut ask = Vec::new();
            for (key, label) in CAPABILITIES {
                match string(states, key)? {
                    "allow" => {
                        allowed.push(label);
                        grants.insert((id, key));
                    }
                    "deny" => denied.push(label),
                    "ask" => ask.push(label),
                    _ => return Err(()),
                }
            }
            out.push(App {
                title: format!("{name} ({id})"),
                allowed: joined("Allowed", &allowed),
                denied: joined("Denied", &denied),
                ask: if ask.is_empty() {
                    None
                } else {
                    Some(joined("Ask first", &ask))
                },
            });
        }

        let listed = array(p, "granted_permissions")?;
        let mut reported = BTreeSet::new();
        for grant in listed {
            let id = string(grant, "app_id")?;
            let cap = string(grant, "capability")?;
            ensure(reported.insert((id, cap)))?;
        }
        ensure(reported == grants)?;
        let count = i64::try_from(grants.len()).map_err(|_| ())?;
        expect_value(p, "granted_count", Value::Int(Some(count)))?;
        Ok(out)
    }

    /// Older reports without `app_permissions` keep their existing display.
    pub fn parse_report(text: &str) -> Option<Section> {
        let Ok(root @ Value::Obj(_)) = crate::json::parse(text) else {
            return Some(Section::Error(MALFORMED));
        };
        let mut permission_problem = false;
        let mut bad_reasons = false;
        if let Some(reasons) = get(&root, "reasons") {
            match reasons {
                Value::Arr(items) => {
                    for item in items {
                        match item {
                            Value::Str(s) => {
                                if s.starts_with("app_permissions") {
                                    permission_problem = true;
                                }
                            }
                            _ => bad_reasons = true,
                        }
                    }
                }
                _ => bad_reasons = true,
            }
        }
        let Some(p) = get(&root, "app_permissions") else {
            return if permission_problem {
                Some(Section::Error(DEGRADED))
            } else {
                None
            };
        };
        if permission_problem || string(p, "status") == Ok("degraded") {
            return Some(Section::Error(DEGRADED));
        }
        if bad_reasons || get(&root, "reasons").is_none() {
            return Some(Section::Error(MALFORMED));
        }
        Some(match parse_apps(&root, p) {
            Ok(apps) => Section::Apps(apps),
            Err(()) => Section::Error(MALFORMED),
        })
    }

    fn read_report(path: &Path) -> Option<String> {
        let s = path.to_str()?;
        if s.trim().is_empty() || s.len() > 4096 || s.chars().any(char::is_control) {
            return None;
        }
        if path.components().any(|c| matches!(c, Component::ParentDir))
            || s.replace('\\', "/").split('/').any(|seg| seg == "..")
        {
            return None;
        }
        let vfs = format!("/{}", s.trim_start_matches('/'));
        for prefix in ["/dev", "/proc", "/sys"] {
            if vfs == prefix
                || vfs
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
            {
                return None;
            }
        }
        for anc in path.ancestors().skip(1) {
            if anc.as_os_str().is_empty() || anc == Path::new("/") {
                break;
            }
            let meta = fs::symlink_metadata(anc).ok()?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return None;
            }
        }
        let meta = fs::symlink_metadata(path).ok()?;
        if !meta.file_type().is_file() || meta.len() > MAX_BYTES {
            return None;
        }
        const O_NOFOLLOW: i32 = 0x20000;
        const O_NONBLOCK: i32 = 0x800;
        const O_CLOEXEC: i32 = 0x80000;
        const O_NOCTTY: i32 = 0x100;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)
            .open(path)
            .ok()?;
        let meta = file.metadata().ok()?;
        if !meta.is_file() || (meta.permissions().mode() & 0o444) == 0 || meta.len() > MAX_BYTES {
            return None;
        }
        let mut buf = Vec::new();
        file.take(MAX_BYTES + 1).read_to_end(&mut buf).ok()?;
        if u64::try_from(buf.len()).ok()? > MAX_BYTES {
            return None;
        }
        let text = String::from_utf8(buf).ok()?;
        if text.contains('\0') {
            return None;
        }
        Some(text)
    }

    pub fn load(path: &Path) -> Option<Section> {
        match read_report(path) {
            Some(text) => parse_report(&text),
            None => Some(Section::Error(MALFORMED)),
        }
    }

    pub fn from_env() -> Option<Section> {
        let value = std::env::var_os("WCOS_SECURITY_STATUS_FILE")?;
        match value.to_str() {
            Some(s) if s.trim().is_empty() => None,
            Some(s) => load(Path::new(s)),
            None => Some(Section::Error(MALFORMED)),
        }
    }
}
// END app permissions reader

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_closes_security_panel_and_other_keys_proceed() {
        assert!(should_close_on_key(gdk::Key::Escape));
        assert!(!should_close_on_key(gdk::Key::Return));
        assert!(!should_close_on_key(gdk::Key::Tab));
        assert!(!should_close_on_key(gdk::Key::q));
    }

    #[test]
    fn snapshot_file_inspection_fails_closed_with_plain_language_notice() {
        let dir = std::env::temp_dir().join(format!("wcos-sec-snap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        assert!(inspect_snapshot_file(&dir.join("absent.json"))
            .unwrap()
            .contains("missing"));

        let empty_p = dir.join("empty.json");
        fs::write(&empty_p, "").unwrap();
        assert!(inspect_snapshot_file(&empty_p).unwrap().contains("empty"));

        let bad_p = dir.join("bad.json");
        fs::write(&bad_p, "{not valid json").unwrap();
        assert!(inspect_snapshot_file(&bad_p).unwrap().contains("malformed"));

        let ok_p = dir.join("ok.json");
        fs::write(&ok_p, r#"{"engine": "ready"}"#).unwrap();
        assert_eq!(inspect_snapshot_file(&ok_p), None);

        // Symlink and oversized snapshots must also fail closed with plain-language notices.
        let sym_p = dir.join("sym.json");
        std::os::unix::fs::symlink(&ok_p, &sym_p).unwrap();
        let sym_notice = inspect_snapshot_file(&sym_p).unwrap();
        assert!(sym_notice.contains("regular file"));

        let big_p = dir.join("big.json");
        fs::write(&big_p, vec![b' '; (MAX_SNAPSHOT_BYTES + 1) as usize]).unwrap();
        let big_notice = inspect_snapshot_file(&big_p).unwrap();
        assert!(big_notice.contains("regular file"));

        let unavail_notice = local_snapshot_recovery_notice(&ClientState::Unavailable).unwrap();
        assert!(unavail_notice.contains("not reachable"));

        for msg in [
            inspect_snapshot_file(&dir.join("absent.json")).unwrap(),
            inspect_snapshot_file(&empty_p).unwrap(),
            inspect_snapshot_file(&bad_p).unwrap(),
            sym_notice,
            big_notice,
            unavail_notice,
        ] {
            for jargon in [
                "os error",
                "errno",
                "EACCES",
                "ENOENT",
                "org.freedesktop.DBus",
                "GDBus",
                "zbus",
            ] {
                assert!(
                    !msg.contains(jargon),
                    "recovery notice leaked jargon {jargon}: {msg}"
                );
            }
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_traversal_and_system_snapshot_paths() {
        assert!(inspect_snapshot_file(Path::new("/tmp/../etc/passwd"))
            .unwrap()
            .contains("not a safe regular file"));
        assert!(inspect_snapshot_file(Path::new("/proc/self/cmdline"))
            .unwrap()
            .contains("not a safe regular file"));
        assert!(inspect_snapshot_file(Path::new("/dev/null"))
            .unwrap()
            .contains("not a safe regular file"));
    }

    #[test]
    fn rejects_control_char_path_and_nul_snapshot_body() {
        assert!(inspect_snapshot_file(Path::new("/tmp/snap\x07.json"))
            .unwrap()
            .contains("not a safe regular file"));
        let dir = std::env::temp_dir().join(format!("wcos-sec-nul-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let nul_p = dir.join("nul.json");
        fs::write(&nul_p, "{\"engine\":\"ready\"}\0").unwrap();
        assert!(inspect_snapshot_file(&nul_p).unwrap().contains("malformed"));
        assert!(inspect_snapshot_file(Path::new("   "))
            .unwrap()
            .contains("not a safe regular file"));
        let huge = format!("/tmp/{}", "a".repeat(MAX_SNAPSHOT_PATH_BYTES + 1));
        assert!(inspect_snapshot_file(Path::new(&huge))
            .unwrap()
            .contains("not a safe regular file"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn baremetal_snapshot_truncated_non_utf8_and_missing_fail_closed() {
        let dir = std::env::temp_dir().join(format!("wcos-secpanel-bm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let trunc = dir.join("trunc.json");
        std::fs::write(&trunc, r#"{"engine":"ready""#).unwrap();
        let msg = inspect_snapshot_file(&trunc).expect("truncated JSON must return notice");
        assert!(msg.contains("Fail-closed protection defaults"));

        let bin = dir.join("raw.json");
        std::fs::write(&bin, [0xffu8, 0xfe, 0x00, 0x41]).unwrap();
        let msg2 = inspect_snapshot_file(&bin).expect("non-UTF-8 must return notice");
        assert!(msg2.contains("Fail-closed protection defaults"));

        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn app_permissions_legacy_and_invalid_reports() {
        assert_eq!(app_permissions::parse_report(r#"{"engine":"ready"}"#), None);
        assert_eq!(
            app_permissions::parse_report("{broken"),
            Some(app_permissions::Section::Error(app_permissions::MALFORMED))
        );
        assert_eq!(
            app_permissions::parse_report(r#"{"app_permissions":null}"#),
            Some(app_permissions::Section::Error(app_permissions::MALFORMED))
        );
        assert_eq!(
            app_permissions::parse_report(r#"{"app_permissions":{"status":"degraded"}}"#),
            Some(app_permissions::Section::Error(app_permissions::DEGRADED))
        );
    }
}
