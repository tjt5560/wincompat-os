// SPDX-License-Identifier: MPL-2.0
//! Starts apps. Windows apps go through Compat's `wcos-open`, which starts them with `wcos-run`
//! and its scan; the shell never runs an .exe itself. Its reports become notices.

use std::cell::{Cell, RefCell};
use std::ffi::OsStr;
use std::rc::Rc;

use gtk4 as gtk;
use gtk4::prelude::*;
use gtk4::{gdk, gio, glib};

use crate::apps::App;
use crate::center::Center;
use crate::events::{self, Action, Card, Event, StatusReport};
use crate::geometry::Edge;
use crate::notice::{Notice, Notices};
use crate::pinned::PinnedApp;
use crate::start;

const WCOS_OPEN: &str = "/usr/bin/wcos-open";
const MAX_LAUNCH_ARGS: usize = 64;
const MAX_LAUNCH_ARG_BYTES: usize = 4096;
const MAX_LAUNCH_PATH_BYTES: usize = 4096;
const ALLOWED_REMEMBER_COMMANDS: &[&str] = &["later", "mute", "unmute"];

fn has_symlink_ancestor(path: &std::path::Path) -> bool {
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

fn validate_launch_args(args: &[String]) -> Result<(), String> {
    if args.len() > MAX_LAUNCH_ARGS {
        return Err("too many launch arguments".to_string());
    }
    for arg in args {
        if arg.len() > MAX_LAUNCH_ARG_BYTES
            || arg.contains('\0')
            || arg.chars().any(|c| c.is_control())
        {
            return Err("invalid control or oversized launch argument".to_string());
        }
    }
    Ok(())
}

/// A `wcos-open start` that hasn't ended.
struct Running {
    key: u64,
    exe: String,
    process: gio::Subprocess,
    /// Window title and "is it still open?", while a check is being answered.
    asked: Option<(String, Box<dyn Fn() -> bool>)>,
}

pub struct Launcher {
    app: gtk::Application,
    notices: Rc<Notices>,
    center: RefCell<Option<Rc<Center>>>,
    running: RefCell<Vec<Running>>,
    next_key: Cell<u64>,
}

fn validate_launch_binary(path: &str, label: &str) -> Result<String, String> {
    let p = std::path::Path::new(path);
    if path.trim().is_empty()
        || path.len() > MAX_LAUNCH_PATH_BYTES
        || !p.is_absolute()
        || path.contains('\0')
        || path.chars().any(|c| c.is_control())
        || path.starts_with('-')
    {
        return Err(format!("{label} must be a safe absolute path"));
    }
    if p.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
        || path.replace('\\', "/").split('/').any(|seg| seg == "..")
    {
        return Err(format!("{label} must not contain '..' traversal"));
    }
    let vfs = format!("/{}", path.trim_start_matches('/'));
    for sys in ["/dev/", "/proc/", "/sys/"] {
        if vfs.starts_with(sys) || vfs == sys[..sys.len() - 1] {
            return Err(format!("refusing system path for {label}"));
        }
    }
    if let Ok(meta) = std::fs::symlink_metadata(p) {
        use std::os::unix::fs::PermissionsExt;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(format!("refusing symlink or non-regular file for {label}"));
        }
        if (meta.permissions().mode() & 0o444) == 0 {
            return Err(format!("refusing unreadable file for {label}"));
        }
    }
    if has_symlink_ancestor(p) {
        return Err(format!("refusing symlinked ancestor for {label}"));
    }
    Ok(path.to_string())
}

fn validate_windows_exe(exe: &str) -> Result<(), String> {
    if exe.is_empty()
        || exe.trim().is_empty()
        || exe.len() > MAX_LAUNCH_PATH_BYTES
        || exe.contains('\0')
        || exe.chars().any(|c| c.is_control())
        || exe.starts_with('-')
    {
        return Err("invalid Windows executable path".to_string());
    }
    let p = std::path::Path::new(exe);
    if p.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
        || exe.replace('\\', "/").split('/').any(|seg| seg == "..")
    {
        return Err("executable path must not contain '..' traversal".to_string());
    }
    let vfs = format!("/{}", exe.trim_start_matches('/'));
    for sys in ["/dev/", "/proc/", "/sys/"] {
        if vfs.starts_with(sys) || vfs == sys[..sys.len() - 1] {
            return Err("refusing system pseudo-filesystem executable".to_string());
        }
    }
    if let Ok(meta) = std::fs::symlink_metadata(p) {
        use std::os::unix::fs::PermissionsExt;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err("refusing symlink or non-regular executable".to_string());
        }
        if (meta.permissions().mode() & 0o444) == 0 {
            return Err("refusing unreadable executable".to_string());
        }
    }
    if has_symlink_ancestor(p) {
        return Err("refusing symlinked ancestor for executable".to_string());
    }
    Ok(())
}

fn wcos_open() -> Result<String, String> {
    let raw = std::env::var("WCOS_OPEN").unwrap_or_else(|_| WCOS_OPEN.into());
    validate_launch_binary(&raw, "WCOS_OPEN")
}

/// Start an app as its desktop entry says.
fn open_entry(app: &App) -> Result<(), String> {
    let info = gio::AppInfo::all()
        .into_iter()
        .find(|i| i.id().as_deref() == Some(app.id.as_str()))
        .ok_or("its desktop entry is gone")?;
    let context = gdk::Display::default().map(|d| d.app_launch_context());
    info.launch(&[], context.as_ref())
        .map_err(|e| e.to_string())
}

impl Launcher {
    pub fn new(app: &gtk::Application, edge: Edge, rtl: bool) -> Rc<Launcher> {
        Rc::new(Launcher {
            app: app.clone(),
            notices: Notices::new(app, edge, rtl),
            center: RefCell::new(None),
            running: RefCell::new(Vec::new()),
            next_key: Cell::new(1),
        })
    }

    /// Update notice placement when the taskbar moves to another screen edge.
    pub fn set_edge(&self, edge: Edge) {
        self.notices.set_edge(edge);
    }

    /// Forward queued notices to a plain-text tray history observer.
    pub fn set_on_notice_record(&self, cb: impl Fn(&crate::events::Card) + 'static) {
        self.notices.set_on_record(cb);
    }

    /// False if it couldn't be started. The user has been told by then.
    pub fn open(self: &Rc<Self>, app: &App) -> bool {
        let result = if app.command.is_some() {
            self.open_windows(app, false)
        } else {
            open_entry(app)
        };
        if let Err(e) = &result {
            eprintln!(
                "wcos-shell: can't open {:?}: {}",
                app.id,
                scrub_launch_error_for_log(&e.to_string())
            );
            self.show(0, events::could_not_open(&app.name), None);
        }
        result.is_ok()
    }

    /// Launch a pinned taskbar app through its desktop entry when installed, or its clean-room
    /// local fallback binary (dropping `DISPLAY` so it stays native Wayland).
    pub fn open_pinned(self: &Rc<Self>, pinned: &PinnedApp) -> bool {
        if let Some(app) = start::installed().into_iter().find(|a| a.id == pinned.id) {
            return self.open(&app);
        }
        let result = match pinned.fallback_exec.as_deref() {
            Some(exec) => validate_launch_binary(exec, "fallback_exec").and_then(|safe_exec| {
                let launcher = gio::SubprocessLauncher::new(gio::SubprocessFlags::NONE);
                launcher.unsetenv("DISPLAY");
                launcher
                    .spawn(&[OsStr::new(&safe_exec)])
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            }),
            None => Err("its desktop entry is gone".into()),
        };
        if let Err(e) = &result {
            eprintln!(
                "wcos-shell: can't open pinned {:?}: {}",
                pinned.id,
                scrub_launch_error_for_log(&e.to_string())
            );
            self.show(0, events::could_not_open(&pinned.label), None);
        }
        result.is_ok()
    }

    fn open_windows(self: &Rc<Self>, app: &App, anyway: bool) -> Result<(), String> {
        let (exe, args) = app.command.clone().ok_or("not a Windows app")?;
        validate_windows_exe(&exe)?;
        validate_launch_args(&args)?;
        let program = wcos_open()?;
        let mut argv = vec![program.as_str(), "start"];
        if anyway {
            argv.push("--anyway");
        }
        argv.push(&exe);
        argv.extend(args.iter().map(String::as_str));
        let argv: Vec<&OsStr> = argv.into_iter().map(OsStr::new).collect();
        // Its standard input is /dev/null, and its messages go to the shell's log.
        let process = gio::Subprocess::newv(&argv, gio::SubprocessFlags::STDOUT_PIPE)
            .map_err(|e| e.to_string())?;
        let key = self.next_key.replace(self.next_key.get().saturating_add(1));
        self.running.borrow_mut().push(Running {
            key,
            exe,
            process: process.clone(),
            asked: None,
        });
        let me = self.clone();
        let app = app.clone();
        glib::spawn_future_local(async move { me.follow(key, process, app).await });
        Ok(())
    }

    /// Read reports until `wcos-open` ends, which is usually when the app closes.
    async fn follow(self: Rc<Self>, key: u64, process: gio::Subprocess, app: App) {
        let mut reported = false;
        if let Some(out) = process.stdout_pipe() {
            let mut lines = events::Lines::default();
            while let Ok(bytes) = out.read_bytes_future(4096, glib::Priority::DEFAULT).await {
                if bytes.is_empty() {
                    break;
                }
                for line in lines.push(&bytes) {
                    if let Some(event) = events::parse(&line) {
                        reported = true;
                        self.report(key, event, &app);
                    }
                }
            }
        }
        let _ = process.wait_future().await;
        self.running.borrow_mut().retain(|r| r.key != key);
        // "Isn't responding" no longer applies.
        self.notices.withdraw(key);
        // For example, the .exe is gone.
        if !reported && process.has_exited() && process.exit_status() != 0 {
            self.show(0, events::could_not_open(&app.name), None);
        }
    }

    fn report(self: &Rc<Self>, key: u64, event: Event, app: &App) {
        if let Event::Responding(answer) = event {
            let asked = self
                .running
                .borrow_mut()
                .iter_mut()
                .find(|r| r.key == key)
                .and_then(|r| r.asked.take());
            // Nothing to say if the app answers, or if the window has closed by now.
            if let Some((title, open)) = asked {
                if answer != Some(true) && open() {
                    self.show(
                        key,
                        events::still_open(&title, answer == Some(false)),
                        Some(app),
                    );
                }
            }
        } else if let Some(card) = events::card(event) {
            self.show(0, card, Some(app));
        }
    }

    /// Ask whether the app behind a window that didn't close still answers.
    pub fn check(&self, app_id: &str, title: &str, open: impl Fn() -> bool + 'static) {
        let mut running = self.running.borrow_mut();
        let hit = events::match_window(app_id, running.iter().map(|r| r.exe.as_str()));
        if let Some(r) = hit.and_then(|i| running.get_mut(i)) {
            if r.asked.is_none() {
                r.asked = Some((title.to_string(), Box::new(open)));
                r.process.send_signal(events::CHECK_SIGNAL);
            }
        }
    }

    /// `key` is the running app the notice is about, or 0 if it may stay after the app ends.
    fn show(self: &Rc<Self>, key: u64, mut card: Card, app: Option<&App>) {
        let installed = start::installed();
        let find = |id: &str| {
            let hit = |a: &&App| a.compat_id.as_deref() == Some(id);
            installed.iter().find(hit).cloned()
        };
        // Nothing to open if the alternative isn't on this computer.
        card.actions.retain(|a| match a {
            Action::OpenAlternative(alt) => find(&alt.id).is_some(),
            _ => true,
        });
        let me = self.clone();
        let app = app.cloned();
        self.notices.show(Notice {
            key,
            card,
            chosen: Box::new(move |action| me.chosen(key, action, app.as_ref())),
        });
    }

    fn chosen(self: &Rc<Self>, key: u64, action: &Action, app: Option<&App>) {
        match (action, app) {
            (Action::TryAnyway, Some(app)) => {
                if let Err(e) = self.open_windows(app, true) {
                    eprintln!(
                        "wcos-shell: can't open {:?}: {}",
                        app.id,
                        scrub_launch_error_for_log(&e.to_string())
                    );
                    self.show(0, events::could_not_open(&app.name), None);
                }
            }
            (Action::NotNow, Some(app)) => self.remember("later", app),
            (Action::Mute, Some(app)) => self.remember("mute", app),
            (Action::OpenAlternative(alt), _) => {
                let hit = |a: &App| a.compat_id.as_ref() == Some(&alt.id);
                if let Some(a) = start::installed().into_iter().find(hit) {
                    self.open(&a);
                }
            }
            (Action::Details(id), _) => self.show_center(id.as_deref()),
            (Action::EndApp, _) => {
                if let Some(r) = self.running.borrow().iter().find(|r| r.key == key) {
                    r.process.send_signal(events::END_SIGNAL);
                }
            }
            _ => {}
        }
    }

    /// Query Compat's read-only `wcos-open status EXE` contract asynchronously (never starts the
    /// app or touches state files) and invoke `on_ready` on the GTK main loop if a valid status
    /// line is returned.
    pub fn query_status(&self, exe: &str, on_ready: impl Fn(StatusReport) + 'static) {
        if validate_windows_exe(exe).is_err() {
            return;
        }
        let Ok(program) = wcos_open() else {
            return;
        };
        let argv = [OsStr::new(&program), OsStr::new("status"), OsStr::new(exe)];
        let Ok(process) = gio::Subprocess::newv(&argv, gio::SubprocessFlags::STDOUT_PIPE) else {
            return;
        };
        glib::spawn_future_local(async move {
            let mut found = None;
            if let Some(out) = process.stdout_pipe() {
                let mut lines = events::Lines::default();
                while let Ok(bytes) = out.read_bytes_future(4096, glib::Priority::DEFAULT).await {
                    if bytes.is_empty() {
                        break;
                    }
                    for line in lines.push(&bytes) {
                        if let Some(report) = events::parse_status(&line) {
                            found = Some(report);
                            break;
                        }
                    }
                    if found.is_some() {
                        break;
                    }
                }
            }
            let _ = process.wait_future().await;
            if let Some(report) = found {
                on_ready(report);
            }
        });
    }

    /// Turn compatibility and crash notices back on for an app.
    pub fn unmute(&self, app: &App) {
        self.remember("unmute", app);
    }

    /// Store an answer. If that fails, the question only comes back.
    fn remember(&self, command: &str, app: &App) {
        if !ALLOWED_REMEMBER_COMMANDS.contains(&command) {
            return;
        }
        let Some((exe, _)) = &app.command else { return };
        if validate_windows_exe(exe).is_err() {
            return;
        }
        let Ok(program) = wcos_open() else {
            return;
        };
        let argv = [program, command.into(), exe.clone()];
        let argv: Vec<&OsStr> = argv.iter().map(OsStr::new).collect();
        if let Err(e) = gio::Subprocess::newv(&argv, gio::SubprocessFlags::STDOUT_SILENCE) {
            eprintln!(
                "wcos-shell: can't save the answer: {}",
                scrub_launch_error_for_log(&e.to_string())
            );
        }
    }

    /// Open the Compatibility Center, at one app if its Compat ID is given.
    pub fn show_center(self: &Rc<Self>, id: Option<&str>) {
        let center = self
            .center
            .borrow_mut()
            .get_or_insert_with(|| Center::new(&self.app, self))
            .clone();
        center.show(id);
    }
}

pub const MAX_LAUNCH_BINARY_BYTES: u64 = 512 * 1024 * 1024;

/// TOCTOU-safe regular-file verification for a launch target on bare-metal Live USB.
/// Uses `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY` + `fmeta.is_file()` + size cap,
/// returning clean offline copy with no raw user paths.
#[allow(dead_code)]
pub fn verify_launch_target_toctou(path: &std::path::Path) -> Result<(), &'static str> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let raw = path.to_string_lossy();
    if raw.trim().is_empty()
        || raw.len() > MAX_LAUNCH_PATH_BYTES
        || !path.is_absolute()
        || raw.contains('\0')
        || raw.chars().any(|c| c.is_control())
        || raw.starts_with('-')
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        || raw.replace('\\', "/").split('/').any(|seg| seg == "..")
    {
        return Err("Launch target path is not allowed.");
    }
    let vfs = format!("/{}", raw.trim_start_matches('/'));
    for sys in ["/dev/", "/proc/", "/sys/"] {
        if vfs.starts_with(sys) || vfs == sys[..sys.len() - 1] {
            return Err("System paths cannot be launched.");
        }
    }
    if has_symlink_ancestor(path) {
        return Err("Symlinked launch targets are not allowed.");
    }
    const O_NOFOLLOW: i32 = 0x20000;
    const O_NONBLOCK: i32 = 0x800;
    const O_CLOEXEC: i32 = 0x80000;
    const O_NOCTTY: i32 = 0x100;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)
        .open(path)
        .map_err(|_| "Launch target could not be opened safely.")?;
    let fmeta = file
        .metadata()
        .map_err(|_| "Launch target metadata could not be read.")?;
    if !fmeta.is_file()
        || (fmeta.permissions().mode() & 0o444) == 0
        || fmeta.len() == 0
        || fmeta.len() > MAX_LAUNCH_BINARY_BYTES
    {
        return Err("Launch target must be a regular, non-empty file within size limits.");
    }
    Ok(())
}

/// Scrub raw user-home paths from launch diagnostic strings before logging.
#[allow(dead_code)]
pub fn scrub_launch_error_for_log(msg: &str) -> String {
    let scrubbed = crate::text::scrub_user_path(msg).replace("/<user-dir>", "<user-path>");
    crate::text::clean(&scrubbed, 256)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_validators_refuse_control_chars_traversal_system_paths_and_excess_args() {
        assert!(validate_launch_binary("/usr/bin/wcos-open\x07", "WCOS_OPEN").is_err());
        assert!(validate_launch_binary("/usr/bin/../bin/sh", "WCOS_OPEN").is_err());
        assert!(validate_launch_binary("/proc/self/exe", "WCOS_OPEN").is_err());
        assert!(validate_windows_exe("").is_err());
        assert!(validate_windows_exe("app\x07.exe").is_err());
        assert!(validate_windows_exe("/dev/null").is_err());
        assert!(validate_launch_args(&["ok".to_string()]).is_ok());
        assert!(validate_launch_args(&["bad\x07".to_string()]).is_err());
        let too_many: Vec<String> = (0..=MAX_LAUNCH_ARGS).map(|i| i.to_string()).collect();
        assert!(validate_launch_args(&too_many).is_err());
        assert!(validate_launch_binary("   ", "WCOS_OPEN").is_err());
        assert!(validate_launch_binary(
            &format!("/{}", "a".repeat(MAX_LAUNCH_PATH_BYTES + 1)),
            "WCOS_OPEN"
        )
        .is_err());
        assert!(validate_windows_exe("   ").is_err());
        assert!(validate_windows_exe(&"a".repeat(MAX_LAUNCH_PATH_BYTES + 1)).is_err());
    }
    #[test]
    fn baremetal_launch_toctou_and_pii_scrub_fail_closed() {
        let base = std::env::temp_dir().join(format!("wcos-launch-bm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let bin = base.join("app.bin");
        std::fs::write(&bin, b"ELF").unwrap();
        assert!(verify_launch_target_toctou(&bin).is_ok());

        let empty = base.join("empty.bin");
        std::fs::write(&empty, b"").unwrap();
        assert!(verify_launch_target_toctou(&empty).is_err());

        let link = base.join("link.bin");
        std::os::unix::fs::symlink(&bin, &link).unwrap();
        assert!(verify_launch_target_toctou(&link).is_err());

        assert!(verify_launch_target_toctou(std::path::Path::new("/proc/self/exe")).is_err());
        assert!(verify_launch_target_toctou(std::path::Path::new("/tmp/bad\0bin")).is_err());
        assert!(verify_launch_target_toctou(&base).is_err());

        let scrubbed = scrub_launch_error_for_log("failed to open /home/alice/bin/app.exe");
        assert!(!scrubbed.contains("alice") && scrubbed.contains("<user-path>"));

        let _ = std::fs::remove_dir_all(&base);
    }
}
