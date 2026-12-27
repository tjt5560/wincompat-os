// SPDX-License-Identifier: MPL-2.0
//! GTK window for WCOS System Check. Nothing is read or run until the user
//! confirms the Privacy & Trust notice. No network access.

use std::cell::RefCell;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::rc::Rc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use gtk4 as gtk;
use gtk4::prelude::*;
use gtk4::{gio, glib};

use crate::system_check::{
    authorized_system_check_argv, privacy_confirmation_prompt, ExportTrustAckState,
    SystemCheckConsentStage, MAX_REPORT_JSON_BYTES, SYSTEM_CHECK_BIN,
};
use crate::system_check_view::{SystemCheckViewEvent, SystemCheckViewModel};

pub const SHOW_SYSTEM_CHECK_FLAG: &str = "--show-system-check";
const LAUNCHER_TIMEOUT: Duration = Duration::from_secs(120);

fn run_launcher(consent: SystemCheckConsentStage) -> Result<String, String> {
    let argv = authorized_system_check_argv(consent, SYSTEM_CHECK_BIN, None)?;
    let (program, args) = argv
        .split_first()
        .ok_or_else(|| "System Check launcher is unavailable.".to_string())?;
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| {
            "System Check couldn't start. You can open a saved report instead.".to_string()
        })?;
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err("System Check didn't return a report.".to_string());
    };
    let (tx, rx) = mpsc::channel();
    let reader = std::thread::Builder::new().spawn(move || {
        let mut buf = Vec::new();
        let limit = u64::try_from(MAX_REPORT_JSON_BYTES)
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        let result = stdout.take(limit).read_to_end(&mut buf).map(|_| buf);
        let _ = tx.send(result);
    });
    if reader.is_err() {
        let _ = child.kill();
        let _ = child.wait();
        return Err("System Check couldn't start.".to_string());
    }

    let started = Instant::now();
    let mut output: Option<Vec<u8>> = None;
    loop {
        if output.is_none() {
            match rx.try_recv() {
                Ok(Ok(buf)) => {
                    if buf.len() > MAX_REPORT_JSON_BYTES {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err("The System Check report is too large to show.".to_string());
                    }
                    output = Some(buf);
                }
                Ok(Err(_)) | Err(mpsc::TryRecvError::Disconnected) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("System Check didn't return a readable report.".to_string());
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return Err(
                        "System Check couldn't finish. Try again or open a saved report."
                            .to_string(),
                    );
                }
                if let Some(buf) = output.take() {
                    return String::from_utf8(buf)
                        .map_err(|_| "The System Check report is not valid text.".to_string());
                }
            }
            Ok(None) => {}
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("System Check couldn't finish.".to_string());
            }
        }
        if started.elapsed() >= LAUNCHER_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            return Err("System Check took too long and was stopped.".to_string());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[derive(Default)]
struct State {
    consent: SystemCheckConsentStage,
    view: SystemCheckViewModel,
    running: bool,
    message: String,
}

struct Widgets {
    window: gtk::ApplicationWindow,
    consent: gtk::Box,
    results: gtk::Box,
    message: gtk::Label,
    headline: gtk::Label,
    location: gtk::Label,
    badges: gtk::Grid,
    hints: gtk::Box,
    trust: gtk::Box,
    trust_status: gtk::Label,
    acknowledge: gtk::Button,
    decline: gtk::Button,
    export: gtk::Button,
    export_reason: gtk::Label,
    exported: gtk::Label,
    export_tools: gtk::Box,
    path: gtk::Entry,
    run: gtk::Button,
    open: gtk::Button,
    state: RefCell<State>,
}

fn label(text: &str) -> gtk::Label {
    let l = gtk::Label::new(Some(text));
    l.set_xalign(0.0);
    l.set_wrap(true);
    l.set_wrap_mode(gtk::pango::WrapMode::WordChar);
    l
}

fn heading(text: &str) -> gtk::Label {
    let l = label(text);
    l.add_css_class("wcos-title");
    l
}

fn vertical(spacing: i32) -> gtk::Box {
    gtk::Box::new(gtk::Orientation::Vertical, spacing)
}

fn button(text: &str) -> gtk::Button {
    let b = gtk::Button::with_label(text);
    b.add_css_class("wcos-action");
    b
}

fn clear(container: &gtk::Box) {
    while let Some(child) = container.first_child() {
        container.remove(&child);
    }
}

fn export_directory() -> PathBuf {
    if let Some(home) = std::env::var_os("HOME") {
        let desktop = PathBuf::from(home).join("Desktop");
        if desktop.is_absolute()
            && fs::symlink_metadata(&desktop)
                .map(|m| m.is_dir() && !m.file_type().is_symlink())
                .unwrap_or(false)
        {
            return desktop;
        }
    }
    PathBuf::from("/tmp")
}

fn save_export(dir: &Path, summary: &str) -> Result<PathBuf, String> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    for index in 0..100u32 {
        let path = dir.join(format!(
            "wcos-system-check-summary-{stamp}-{}-{index}.txt",
            std::process::id()
        ));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(0x20000 | 0x80000)
            .open(&path)
        {
            Ok(mut file) => {
                if file
                    .write_all(summary.as_bytes())
                    .and_then(|()| file.write_all(b"\n"))
                    .and_then(|()| file.sync_all())
                    .is_err()
                {
                    let _ = fs::remove_file(&path);
                    return Err("The summary couldn't be saved.".to_string());
                }
                return Ok(path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err("The summary couldn't be saved in this folder.".to_string()),
        }
    }
    Err("The summary couldn't be saved because too many summaries exist.".to_string())
}

impl Widgets {
    fn render(&self) {
        let state = self.state.borrow();
        let confirmed = state.consent == SystemCheckConsentStage::Confirmed;
        self.consent.set_visible(!confirmed);
        self.results.set_visible(confirmed);
        self.message.set_text(&state.message);
        self.message.set_visible(!state.message.is_empty());
        self.run.set_sensitive(confirmed && !state.running);
        self.open.set_sensitive(confirmed && !state.running);
        self.path.set_sensitive(confirmed && !state.running);

        let snap = state.view.snapshot();
        self.headline.set_text(&snap.headline);
        self.location.set_text(&snap.location);
        self.location.set_visible(!snap.location.is_empty());

        while let Some(child) = self.badges.first_child() {
            self.badges.remove(&child);
        }
        for (index, row) in snap.subsystems.iter().enumerate() {
            let card = vertical(4);
            card.add_css_class("wcos-tray-card");
            card.set_hexpand(true);
            let top = gtk::Box::new(gtk::Orientation::Horizontal, 8);
            let name = heading(row.label);
            name.set_hexpand(true);
            let badge = gtk::Label::new(Some(row.badge));
            badge.add_css_class("wcos-status-badge");
            top.append(&name);
            top.append(&badge);
            card.append(&top);
            card.append(&label(&row.detail));
            card.update_property(&[gtk::accessible::Property::Label(&row.accessible_name)]);
            let column = i32::try_from(index % 2).unwrap_or(0);
            let line = i32::try_from(index / 2).unwrap_or(0);
            self.badges.attach(&card, column, line, 1, 1);
        }
        self.badges.set_visible(!snap.subsystems.is_empty());

        clear(&self.hints);
        if !snap.remediation_hints.is_empty() {
            self.hints.append(&heading("How to fix these issues"));
            for hint in &snap.remediation_hints {
                self.hints.append(&label(&hint.display_text()));
            }
        }
        self.hints.set_visible(!snap.remediation_hints.is_empty());

        let has_report = snap.overall.is_some();
        self.trust.set_visible(has_report);
        self.trust_status.set_text(snap.trust_notice.status);
        self.acknowledge
            .set_sensitive(snap.trust_notice.controls_enabled && !state.running);
        self.decline
            .set_sensitive(snap.trust_notice.controls_enabled && !state.running);
        if snap.trust_notice.state == ExportTrustAckState::Acknowledged {
            self.acknowledge.add_css_class("wcos-filter-active");
        } else {
            self.acknowledge.remove_css_class("wcos-filter-active");
        }
        self.export
            .set_sensitive(snap.export_action.enabled && !state.running);
        let reason = snap.export_action.disabled_reason.unwrap_or("");
        self.export_reason.set_text(reason);
        self.export_reason.set_visible(!reason.is_empty());
        match &snap.exported_summary {
            Some(summary) => {
                self.exported.set_text(summary);
                self.exported.set_visible(true);
                self.export_tools.set_visible(true);
            }
            None => {
                self.exported.set_text("");
                self.exported.set_visible(false);
                self.export_tools.set_visible(false);
            }
        }
    }

    fn dispatch(&self, event: SystemCheckViewEvent) {
        {
            let mut state = self.state.borrow_mut();
            if state.running {
                return;
            }
            state.message = match state.view.dispatch(event) {
                Ok(_) => String::new(),
                Err(e) => e,
            };
        }
        self.render();
    }

    fn start_check(self: &Rc<Self>) {
        let consent = {
            let mut state = self.state.borrow_mut();
            if state.consent != SystemCheckConsentStage::Confirmed || state.running {
                return;
            }
            // Clear the previous report and its export acknowledgement immediately.
            let _ = state
                .view
                .load_json(SystemCheckConsentStage::AwaitingConfirmation, "");
            state.running = true;
            state.message = "Running WCOS System Check offline…".to_string();
            state.consent
        };
        self.render();
        let (tx, rx) = mpsc::channel();
        if std::thread::Builder::new()
            .spawn(move || {
                let _ = tx.send(run_launcher(consent));
            })
            .is_err()
        {
            let mut state = self.state.borrow_mut();
            state.running = false;
            state.message = "System Check couldn't start.".to_string();
            drop(state);
            self.render();
            return;
        }
        let weak = Rc::downgrade(self);
        glib::timeout_add_local(Duration::from_millis(80), move || {
            let Some(me) = weak.upgrade() else {
                return glib::ControlFlow::Break;
            };
            let result = match rx.try_recv() {
                Ok(result) => result,
                Err(mpsc::TryRecvError::Empty) => return glib::ControlFlow::Continue,
                Err(mpsc::TryRecvError::Disconnected) => {
                    Err("System Check stopped unexpectedly.".to_string())
                }
            };
            {
                let mut state = me.state.borrow_mut();
                state.running = false;
                let consent = state.consent;
                let loaded = result.and_then(|raw| state.view.load_json(consent, &raw));
                state.message = loaded.err().unwrap_or_default();
            }
            me.render();
            glib::ControlFlow::Break
        });
    }

    fn open_saved(&self) {
        {
            let mut state = self.state.borrow_mut();
            if state.consent != SystemCheckConsentStage::Confirmed || state.running {
                return;
            }
            let consent = state.consent;
            let path = self.path.text().to_string();
            let result = state.view.load_file(consent, Path::new(path.trim()));
            state.message = result.err().unwrap_or_default();
        }
        self.render();
    }
}

fn build_window(app: &gtk::Application) {
    let theme = crate::load_settings().theme;
    let provider = gtk::CssProvider::new();
    provider.load_from_string(&format!(
        "{}\nwindow.wcos-system-check {{ background-color: @wcos_base; color: @wcos_text; font-family: Inter, \"Noto Sans\", \"DejaVu Sans\", sans-serif; font-size: 14px; }}\nwindow.wcos-system-check button:disabled {{ opacity: 0.45; }}\n",
        theme.css()
    ));
    if let Some(display) = gtk::gdk::Display::default() {
        gtk::style_context_add_provider_for_display(
            &display,
            &provider,
            gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
        );
    }
    if let Some(settings) = gtk::Settings::default() {
        settings.set_gtk_application_prefer_dark_theme(theme.is_dark());
    }

    let window = gtk::ApplicationWindow::builder()
        .application(app)
        .title("WCOS System Check")
        .default_width(720)
        .default_height(760)
        .build();
    window.add_css_class("wcos-system-check");

    let root = vertical(14);
    root.set_margin_top(20);
    root.set_margin_bottom(20);
    root.set_margin_start(20);
    root.set_margin_end(20);

    let prompt = privacy_confirmation_prompt();
    let consent = vertical(12);
    consent.append(&heading(&prompt.title));
    for point in &prompt.bullets {
        consent.append(&label(point));
    }
    let consent_actions = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let confirm_run = button(&prompt.confirm_label);
    let confirm_saved = button("View a saved report");
    let cancel = button(&prompt.cancel_label);
    consent_actions.append(&confirm_run);
    consent_actions.append(&confirm_saved);
    consent_actions.append(&cancel);
    consent.append(&consent_actions);
    root.append(&consent);

    let message = label("");
    root.append(&message);

    let results = vertical(12);
    let headline = heading("");
    let location = label("");
    results.append(&headline);
    results.append(&location);
    let badges = gtk::Grid::new();
    badges.set_column_homogeneous(true);
    badges.set_column_spacing(10);
    badges.set_row_spacing(10);
    results.append(&badges);
    let hints = vertical(6);
    results.append(&hints);

    let initial = SystemCheckViewModel::default().snapshot();
    let trust = vertical(8);
    trust.append(&heading(&initial.trust_notice.title));
    for point in &initial.trust_notice.points {
        trust.append(&label(point));
    }
    let trust_status = label("");
    trust.append(&trust_status);
    let trust_actions = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let acknowledge = button(initial.trust_notice.acknowledge_label);
    let decline = button(initial.trust_notice.decline_label);
    let export = button(initial.export_action.label);
    trust_actions.append(&acknowledge);
    trust_actions.append(&decline);
    trust_actions.append(&export);
    trust.append(&trust_actions);
    let export_reason = label("");
    trust.append(&export_reason);
    let exported = label("");
    exported.set_selectable(true);
    trust.append(&exported);
    let export_tools = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let save = button("Save summary locally");
    let copy = button("Copy summary");
    export_tools.append(&save);
    export_tools.append(&copy);
    trust.append(&export_tools);
    results.append(&trust);

    let saved_label = label("Open a saved report.json file");
    results.append(&saved_label);
    let saved_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let path = gtk::Entry::new();
    path.set_hexpand(true);
    path.set_placeholder_text(Some("Full path to report.json"));
    path.update_property(&[gtk::accessible::Property::Label("Full path to report.json")]);
    saved_label.set_mnemonic_widget(Some(&path));
    let open = button("Open report");
    let run = button("Run System Check");
    saved_row.append(&path);
    saved_row.append(&open);
    saved_row.append(&run);
    results.append(&saved_row);
    root.append(&results);

    let scroll = gtk::ScrolledWindow::new();
    scroll.set_policy(gtk::PolicyType::Never, gtk::PolicyType::Automatic);
    scroll.set_child(Some(&root));
    window.set_child(Some(&scroll));

    let mut view = SystemCheckViewModel::default();
    view.set_layout(100, Some(theme));
    let ui = Rc::new(Widgets {
        window: window.clone(),
        consent,
        results,
        message,
        headline,
        location,
        badges,
        hints,
        trust,
        trust_status,
        acknowledge: acknowledge.clone(),
        decline: decline.clone(),
        export: export.clone(),
        export_reason,
        exported,
        export_tools,
        path: path.clone(),
        run: run.clone(),
        open: open.clone(),
        state: RefCell::new(State {
            view,
            ..State::default()
        }),
    });

    {
        let me = ui.clone();
        confirm_run.connect_clicked(move |_| {
            me.state.borrow_mut().consent = SystemCheckConsentStage::Confirmed;
            me.start_check();
        });
    }
    {
        let me = ui.clone();
        confirm_saved.connect_clicked(move |_| {
            me.state.borrow_mut().consent = SystemCheckConsentStage::Confirmed;
            me.render();
            me.path.grab_focus();
        });
    }
    {
        let me = ui.clone();
        cancel.connect_clicked(move |_| {
            me.state.borrow_mut().consent = SystemCheckConsentStage::Cancelled;
            me.window.close();
        });
    }
    {
        let me = ui.clone();
        run.connect_clicked(move |_| me.start_check());
    }
    {
        let me = ui.clone();
        open.connect_clicked(move |_| me.open_saved());
    }
    {
        let me = ui.clone();
        path.connect_activate(move |_| me.open_saved());
    }
    for (control, event) in [
        (acknowledge, SystemCheckViewEvent::AcknowledgeTrustNotice),
        (decline, SystemCheckViewEvent::DeclineTrustNotice),
        (export, SystemCheckViewEvent::Export),
    ] {
        let me = ui.clone();
        control.connect_clicked(move |_| me.dispatch(event));
    }
    for (control, copy_only) in [(save, false), (copy, true)] {
        let me = ui.clone();
        control.connect_clicked(move |_| {
            {
                let mut state = me.state.borrow_mut();
                if state.running {
                    return;
                }
                // Re-check the export gate at the moment of saving or copying.
                let summary = match state.view.dispatch(SystemCheckViewEvent::Export) {
                    Ok(Some(summary)) => summary,
                    Ok(None) => return,
                    Err(e) => {
                        state.message = e;
                        drop(state);
                        me.render();
                        return;
                    }
                };
                if copy_only {
                    me.window.clipboard().set_text(&summary);
                    state.message = "Summary copied.".to_string();
                } else {
                    state.message = match save_export(&export_directory(), &summary) {
                        Ok(path) => format!(
                            "Summary saved to {}",
                            crate::text::scrub_user_path(&path.to_string_lossy())
                        ),
                        Err(e) => e,
                    };
                }
            }
            me.render();
        });
    }
    {
        let me = ui.clone();
        window.connect_close_request(move |_| {
            let _ = me
                .state
                .borrow_mut()
                .view
                .dispatch(SystemCheckViewEvent::Close);
            glib::Propagation::Proceed
        });
    }
    {
        let weak = window.downgrade();
        let keys = gtk::EventControllerKey::new();
        keys.connect_key_pressed(move |_, key, _, _| {
            if key == gtk::gdk::Key::Escape {
                if let Some(window) = weak.upgrade() {
                    window.close();
                }
                return glib::Propagation::Stop;
            }
            glib::Propagation::Proceed
        });
        window.add_controller(keys);
    }

    ui.render();
    cancel.grab_focus();
    window.present();
}

/// Open System Check from the Start menu as a separate window process.
pub fn open_from_start() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    match Command::new(exe)
        .arg(SHOW_SYSTEM_CHECK_FLAG)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(mut child) => {
            let _ = std::thread::Builder::new().spawn(move || {
                let _ = child.wait();
            });
            true
        }
        Err(_) => false,
    }
}

pub fn run() -> glib::ExitCode {
    let app = gtk::Application::builder()
        .application_id("org.wcos.SystemCheck")
        .flags(gio::ApplicationFlags::NON_UNIQUE)
        .build();
    app.connect_activate(build_window);
    app.run_with_args::<&str>(&["wcos-shell"])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launcher_refuses_to_run_without_confirmation() {
        for consent in [
            SystemCheckConsentStage::AwaitingConfirmation,
            SystemCheckConsentStage::Cancelled,
        ] {
            let err = run_launcher(consent).unwrap_err();
            assert!(err.contains("must confirm"));
        }
    }

    #[test]
    fn saved_exports_are_private_and_never_overwrite() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("wcos-sc-export-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let first = save_export(&dir, "first").unwrap();
        let second = save_export(&dir, "second").unwrap();
        assert_ne!(first, second);
        assert_eq!(fs::read_to_string(&first).unwrap(), "first\n");
        assert_eq!(fs::read_to_string(&second).unwrap(), "second\n");
        assert_eq!(
            fs::metadata(&first).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::remove_dir_all(&dir).unwrap();
    }
}
