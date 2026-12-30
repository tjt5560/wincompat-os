// SPDX-License-Identifier: MPL-2.0
//! GTK window for WCOS System Check. Nothing is read or run until the user
//! confirms the Privacy & Trust notice. No network access.

use std::cell::{Cell, RefCell};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::rc::{Rc, Weak};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use gtk4 as gtk;
use gtk4::prelude::*;
use gtk4::{gio, glib};

use crate::system_check::{
    privacy_confirmation_prompt, ExportTrustAckState, SystemCheckConsentStage,
    MAX_REPORT_JSON_BYTES, SYSTEM_CHECK_BIN,
};
use crate::system_check_view::{ComparisonFilter, SystemCheckViewEvent, SystemCheckViewModel};

pub const SHOW_SYSTEM_CHECK_FLAG: &str = "--show-system-check";
pub const RUN_SYSTEM_CHECK_FLAG: &str = "--run-system-check";
const LAUNCHER_TIMEOUT: Duration = Duration::from_secs(120);

fn run_launcher_with_hardware(
    consent: SystemCheckConsentStage,
    include_hardware: bool,
) -> Result<crate::system_check::SystemCheckSummary, String> {
    let argv = crate::system_check::authorized_hardware_diagnostics_argv(
        consent,
        SYSTEM_CHECK_BIN,
        None,
        include_hardware,
    )?;
    let raw = execute_launcher(&argv)?;
    let location = crate::system_check::fresh_report_location(&raw)?;
    let candidates = report_directories(&location.persistence);
    crate::system_check::read_fresh_report(&raw, &candidates).map(|(_, mut summary)| {
        if include_hardware && summary.hardware_diagnostics.is_empty() {
            summary.hardware_diagnostics = crate::system_check::missing_hardware_diagnostics();
        }
        summary
    })
}

/// The checker scrubs private paths in its output, so look in the same local
/// directories it writes to. The saved content must match this run exactly.
fn report_directories(persistence: &str) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    match persistence {
        "usb" => {
            dirs.push(PathBuf::from("/run/wcos/usb-reports"));
            dirs.push(PathBuf::from("/mnt/wcos-persist"));
            for root in ["/run/media", "/media"] {
                for first in subdirectories(Path::new(root)) {
                    dirs.extend(subdirectories(&first));
                    dirs.push(first);
                }
            }
        }
        "desktop" => {
            if let Some(home) = std::env::var_os("HOME") {
                dirs.push(PathBuf::from(home).join("Desktop"));
            }
        }
        "tmp" => dirs.push(PathBuf::from("/tmp")),
        _ => {}
    }
    dirs
}

fn subdirectories(root: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(root) else {
        return Vec::new();
    };
    let mut dirs: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .map(|e| e.path())
        .take(256)
        .collect();
    dirs.sort();
    dirs
}

fn execute_launcher(argv: &[String]) -> Result<String, String> {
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
    source_directory: Option<PathBuf>,
}

struct Widgets {
    window: gtk::ApplicationWindow,
    consent: gtk::Box,
    results: gtk::Box,
    message: gtk::Label,
    headline: gtk::Label,
    location: gtk::Label,
    kernel_log_collection: gtk::Box,
    badges: gtk::Grid,
    driver_readiness: gtk::Box,
    firmware_pci_inventory: gtk::Box,
    thermal_power_inventory: gtk::Box,
    hardware_diagnostics: gtk::Box,
    run_hardware: gtk::Button,
    peripheral_summary: gtk::Box,
    hints: gtk::Box,
    trust: gtk::Box,
    trust_status: gtk::Label,
    acknowledge: gtk::Button,
    decline: gtk::Button,
    export: gtk::Button,
    export_reason: gtk::Label,
    exported: gtk::Label,
    export_tools: gtk::Box,
    export_status: gtk::Label,
    scroll: gtk::ScrolledWindow,
    content: gtk::Box,
    path: gtk::Entry,
    run: gtk::Button,
    open: gtk::Button,
    compare: gtk::Button,
    comparison: gtk::Box,
    hide_comparison: gtk::Button,
    comparison_filter_bar: gtk::Box,
    comparison_filters: Vec<(ComparisonFilter, gtk::ToggleButton)>,
    comparison_search_bar: gtk::Box,
    comparison_search: gtk::Entry,
    clear_comparison_search: gtk::Button,
    chooser: RefCell<Option<Rc<CompareChooser>>>,
    state: RefCell<State>,
}

fn label(text: &str) -> gtk::Label {
    let l = gtk::Label::new(Some(text));
    l.set_xalign(0.0);
    l.set_wrap(true);
    l.set_wrap_mode(gtk::pango::WrapMode::WordChar);
    l
}

fn usb_comparison_widgets(comparison: &gtk::Box) -> Vec<gtk::Widget> {
    let mut rows = Vec::new();
    let mut child = comparison.first_child();
    while let Some(widget) = child {
        if widget.is::<gtk::Grid>() {
            let mut cell = widget.first_child();
            while let Some(item) = cell {
                if item.widget_name() == "wcos-usb-comparison-row" {
                    rows.push(item.clone());
                }
                cell = item.next_sibling();
            }
        }
        child = widget.next_sibling();
    }
    rows
}

fn peripheral_summary_widgets(section: &gtk::Box) -> Vec<gtk::Widget> {
    let mut rows = Vec::new();
    let mut child = section.first_child();
    while let Some(widget) = child {
        if widget.widget_name() == "wcos-peripheral-summary-row" {
            rows.push(widget.clone());
        }
        child = widget.next_sibling();
    }
    rows
}

fn firmware_pci_inventory_widgets(section: &gtk::Box) -> Vec<gtk::Widget> {
    let mut rows = Vec::new();
    let mut child = section.first_child();
    while let Some(widget) = child {
        if widget.widget_name() == "wcos-firmware-pci-row" {
            rows.push(widget.clone());
        }
        child = widget.next_sibling();
    }
    rows
}

fn thermal_power_inventory_widgets(section: &gtk::Box) -> Vec<gtk::Widget> {
    let mut rows = Vec::new();
    let mut child = section.first_child();
    while let Some(widget) = child {
        if widget.widget_name() == "wcos-thermal-power-row" {
            rows.push(widget.clone());
        }
        child = widget.next_sibling();
    }
    rows
}

fn hardware_diagnostics_widgets(section: &gtk::Box) -> Vec<gtk::Widget> {
    let mut rows = Vec::new();
    let mut child = section.first_child();
    while let Some(widget) = child {
        if widget.widget_name() == "wcos-hardware-diagnostics-row" {
            rows.push(widget.clone());
        }
        child = widget.next_sibling();
    }
    rows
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

/// Scroll `widget` fully into view inside the results scroller. Called from an
/// idle callback so GTK has allocated widgets that were just made visible.
fn reveal(scroll: &gtk::ScrolledWindow, content: &gtk::Box, widget: &gtk::Widget) {
    let Some(bounds) = widget.compute_bounds(content) else {
        return;
    };
    // Mid-relayout GTK can report a zero-sized box at the top of the content;
    // trusting it would jump the window back to the top, so ignore it. Only
    // ever scroll down: the export controls always sit below the results.
    if bounds.height() <= 0.0 || bounds.y() <= 0.0 {
        return;
    }
    let vadj = scroll.vadjustment();
    let top = f64::from(bounds.y());
    let bottom = top + f64::from(bounds.height()) + 36.0;
    let value = vadj.value();
    let page = vadj.page_size();
    if bottom > value + page {
        vadj.set_value((bottom - page).max(vadj.lower()));
    }
}

/// Reveal `widget` once GTK has laid it out. A widget shown in this frame has
/// no final allocation yet (and wrapped labels settle a frame later), so try
/// again after the next frames instead of trusting the first measurement.
fn reveal_after_layout(scroll: &gtk::ScrolledWindow, content: &gtk::Box, widget: &gtk::Widget) {
    for delay_ms in [60_u64, 200, 450, 900, 1500] {
        let (scroll, content, widget) = (scroll.clone(), content.clone(), widget.clone());
        glib::timeout_add_local_once(Duration::from_millis(delay_ms), move || {
            reveal(&scroll, &content, &widget);
        });
    }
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
        self.run_hardware.set_sensitive(confirmed && !state.running);
        self.open.set_sensitive(confirmed && !state.running);
        self.path.set_sensitive(confirmed && !state.running);

        let snap = state.view.snapshot();
        self.headline.set_text(&snap.headline);
        self.location.set_text(&snap.location);
        self.location.set_visible(!snap.location.is_empty());

        clear(&self.kernel_log_collection);
        if confirmed {
            for line in &snap.kernel_log_collection {
                let text = label(line);
                text.set_selectable(true);
                self.kernel_log_collection.append(&text);
            }
        }
        self.kernel_log_collection
            .set_visible(confirmed && !snap.kernel_log_collection.is_empty());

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
            if !row.detail.is_empty() {
                card.append(&label(&row.detail));
            }
            for line in &row.kernel_log_counts {
                card.append(&label(line));
            }
            card.update_property(&[gtk::accessible::Property::Label(&row.accessible_name)]);
            let column = i32::try_from(index % 2).unwrap_or(0);
            let line = i32::try_from(index / 2).unwrap_or(0);
            self.badges.attach(&card, column, line, 1, 1);
        }
        if confirmed {
            if let Some(boot) = state.view.boot_information() {
                let card = vertical(4);
                card.add_css_class("wcos-tray-card");
                card.set_hexpand(true);
                card.set_widget_name("wcos-boot-information");
                let top = gtk::Box::new(gtk::Orientation::Horizontal, 8);
                let name = heading("Boot information");
                name.set_hexpand(true);
                let badge = gtk::Label::new(Some(boot.badge));
                badge.add_css_class("wcos-status-badge");
                top.append(&name);
                top.append(&badge);
                card.append(&top);
                if !boot.detail.is_empty() {
                    let detail = label(&boot.detail);
                    detail.set_selectable(true);
                    card.append(&detail);
                }
                let word = match boot.badge {
                    "UNKNOWN" => "Unknown",
                    "PASS" => "Passed",
                    "WARN" => "Warning",
                    _ => "Failed",
                };
                card.update_property(&[gtk::accessible::Property::Label(&format!(
                    "Boot information: {word}. {}",
                    boot.detail
                ))]);
                let line = i32::try_from(snap.subsystems.len().div_ceil(2)).unwrap_or(0);
                self.badges.attach(&card, 0, line, 2, 1);
            }
        }
        self.badges.set_visible(!snap.subsystems.is_empty());

        clear(&self.driver_readiness);
        match &snap.driver_readiness {
            Some(driver) if confirmed => {
                self.driver_readiness
                    .append(&heading("Driver readiness (read-only)"));
                for line in &driver.lines {
                    let text = label(line);
                    text.set_selectable(true);
                    self.driver_readiness.append(&text);
                }
                self.driver_readiness.set_visible(true);
            }
            _ => self.driver_readiness.set_visible(false),
        }

        let firmware_pci_lines: &[String] = if confirmed {
            &snap.firmware_pci_inventory
        } else {
            &[]
        };
        let mut previous_firmware_pci_lines = Vec::new();
        let mut child = self.firmware_pci_inventory.first_child();
        let mut focused_firmware_pci = None;
        let mut firmware_pci_index = 0usize;
        while let Some(widget) = child {
            if widget.widget_name() == "wcos-firmware-pci-row" {
                if let Some(text) = widget.downcast_ref::<gtk::Label>() {
                    previous_firmware_pci_lines.push(text.text().to_string());
                }
                if widget.has_focus() {
                    focused_firmware_pci = Some(firmware_pci_index);
                }
                firmware_pci_index = firmware_pci_index.saturating_add(1);
            }
            child = widget.next_sibling();
        }
        if previous_firmware_pci_lines != firmware_pci_lines {
            clear(&self.firmware_pci_inventory);
            if !firmware_pci_lines.is_empty() {
                self.firmware_pci_inventory.append(&heading(
                    "Firmware and additional PCI devices (informational, read-only)",
                ));
                self.firmware_pci_inventory.append(&label(
                    "This information does not affect the overall status.",
                ));
                for line in firmware_pci_lines {
                    let text = label(line);
                    text.set_widget_name("wcos-firmware-pci-row");
                    text.set_selectable(true);
                    text.add_css_class("wcos-firmware-pci-row");
                    text.set_focusable(true);
                    text.set_can_focus(true);
                    text.update_property(&[
                        gtk::accessible::Property::Label(line),
                        gtk::accessible::Property::Description(
                            "Informational firmware and additional PCI device inventory. Use Tab or the Up and Down arrow keys to move between rows.",
                        ),
                    ]);
                    self.firmware_pci_inventory.append(&text);
                }
            }
            if let Some(index) = focused_firmware_pci {
                let rows = firmware_pci_inventory_widgets(&self.firmware_pci_inventory);
                if let Some(target) = rows.get(index).or_else(|| rows.first()) {
                    target.grab_focus();
                }
            }
        }
        self.firmware_pci_inventory
            .set_visible(!firmware_pci_lines.is_empty());

        let thermal_power_lines: &[String] = if confirmed {
            &snap.thermal_power_inventory
        } else {
            &[]
        };
        let mut previous_thermal_power_lines = Vec::new();
        let mut child = self.thermal_power_inventory.first_child();
        let mut focused_thermal_power = None;
        let mut thermal_power_index = 0usize;
        while let Some(widget) = child {
            if widget.widget_name() == "wcos-thermal-power-row" {
                if let Some(text) = widget.downcast_ref::<gtk::Label>() {
                    previous_thermal_power_lines.push(text.text().to_string());
                }
                if widget.has_focus() {
                    focused_thermal_power = Some(thermal_power_index);
                }
                thermal_power_index = thermal_power_index.saturating_add(1);
            }
            child = widget.next_sibling();
        }
        if previous_thermal_power_lines != thermal_power_lines {
            clear(&self.thermal_power_inventory);
            if !thermal_power_lines.is_empty() {
                self.thermal_power_inventory.append(&heading(
                    "Temperature and power supplies (informational, read-only)",
                ));
                self.thermal_power_inventory.append(&label(
                    "This information does not affect the overall status.",
                ));
                for line in thermal_power_lines {
                    let text = label(line);
                    text.set_widget_name("wcos-thermal-power-row");
                    text.set_selectable(true);
                    text.add_css_class("wcos-firmware-pci-row");
                    text.set_focusable(true);
                    text.set_can_focus(true);
                    text.update_property(&[
                        gtk::accessible::Property::Label(line),
                        gtk::accessible::Property::Description(
                            "Informational temperature and power supply readings. Use Tab or the Up and Down arrow keys to move between rows.",
                        ),
                    ]);
                    self.thermal_power_inventory.append(&text);
                }
            }
            if let Some(index) = focused_thermal_power {
                let rows = thermal_power_inventory_widgets(&self.thermal_power_inventory);
                if let Some(target) = rows.get(index).or_else(|| rows.first()) {
                    target.grab_focus();
                }
            }
        }
        self.thermal_power_inventory
            .set_visible(!thermal_power_lines.is_empty());

        let hardware_diagnostics_lines: &[String] = if confirmed {
            &snap.hardware_diagnostics
        } else {
            &[]
        };
        let mut previous_hardware_diagnostics_lines = Vec::new();
        let mut child = self.hardware_diagnostics.first_child();
        let mut focused_hardware_diagnostics = None;
        let mut hardware_diagnostics_index = 0usize;
        while let Some(widget) = child {
            if widget.widget_name() == "wcos-hardware-diagnostics-row" {
                if let Some(text) = widget.downcast_ref::<gtk::Label>() {
                    previous_hardware_diagnostics_lines.push(text.text().to_string());
                }
                if widget.has_focus() {
                    focused_hardware_diagnostics = Some(hardware_diagnostics_index);
                }
                hardware_diagnostics_index = hardware_diagnostics_index.saturating_add(1);
            }
            child = widget.next_sibling();
        }
        if previous_hardware_diagnostics_lines != hardware_diagnostics_lines {
            clear(&self.hardware_diagnostics);
            if !hardware_diagnostics_lines.is_empty() {
                self.hardware_diagnostics.append(&heading(
                    "Hardware security diagnostics (informational, read-only)",
                ));
                self.hardware_diagnostics.append(&label(
                    "This information does not affect the overall status.",
                ));
                for line in hardware_diagnostics_lines {
                    let text = label(line);
                    text.set_widget_name("wcos-hardware-diagnostics-row");
                    text.set_selectable(true);
                    text.add_css_class("wcos-firmware-pci-row");
                    text.set_focusable(true);
                    text.set_can_focus(true);
                    text.update_property(&[
                        gtk::accessible::Property::Label(line),
                        gtk::accessible::Property::Description(
                            "Informational hardware security diagnostics. Use Tab or the Up and Down arrow keys to move between rows.",
                        ),
                    ]);
                    self.hardware_diagnostics.append(&text);
                }
            }
            if let Some(index) = focused_hardware_diagnostics {
                let rows = hardware_diagnostics_widgets(&self.hardware_diagnostics);
                if let Some(target) = rows.get(index).or_else(|| rows.first()) {
                    target.grab_focus();
                }
            }
        }
        self.hardware_diagnostics
            .set_visible(!hardware_diagnostics_lines.is_empty());

        let peripheral_lines: &[String] = if confirmed {
            &snap.peripheral_summary
        } else {
            &[]
        };
        let mut previous_peripheral_lines = Vec::new();
        let mut child = self.peripheral_summary.first_child();
        let mut focused_peripheral = None;
        let mut peripheral_index = 0usize;
        while let Some(widget) = child {
            if widget.widget_name() == "wcos-peripheral-summary-row" {
                if let Some(text) = widget.downcast_ref::<gtk::Label>() {
                    previous_peripheral_lines.push(text.text().to_string());
                }
                if widget.has_focus() {
                    focused_peripheral = Some(peripheral_index);
                }
                peripheral_index = peripheral_index.saturating_add(1);
            }
            child = widget.next_sibling();
        }
        if previous_peripheral_lines != peripheral_lines {
            clear(&self.peripheral_summary);
            if !peripheral_lines.is_empty() {
                self.peripheral_summary
                    .append(&heading("Peripherals (informational, read-only)"));
                self.peripheral_summary
                    .append(&label("These counts do not affect the overall status."));
                for line in peripheral_lines {
                    let text = label(line);
                    text.set_widget_name("wcos-peripheral-summary-row");
                    text.set_selectable(true);
                    text.add_css_class("wcos-usb-comparison-row");
                    text.set_focusable(true);
                    text.set_can_focus(true);
                    text.update_property(&[
                        gtk::accessible::Property::Label(line),
                        gtk::accessible::Property::Description(
                            "Informational peripheral count. Use Tab or the Up and Down arrow keys to move between categories.",
                        ),
                    ]);
                    self.peripheral_summary.append(&text);
                }
            }
            if let Some(index) = focused_peripheral {
                let rows = peripheral_summary_widgets(&self.peripheral_summary);
                if let Some(target) = rows.get(index).or_else(|| rows.first()) {
                    target.grab_focus();
                }
            }
        }
        self.peripheral_summary
            .set_visible(!peripheral_lines.is_empty());

        clear(&self.hints);
        if !snap.remediation_hints.is_empty() {
            self.hints.append(&heading("How to fix these issues"));
            for hint in &snap.remediation_hints {
                self.hints.append(&label(&hint.display_text()));
            }
        }
        self.hints.set_visible(!snap.remediation_hints.is_empty());

        self.compare
            .set_sensitive(state.view.can_compare(state.consent) && !state.running);
        let focused_filter = self
            .comparison_filters
            .iter()
            .find(|(_, b)| b.has_focus())
            .map(|(_, b)| b.clone());
        let focused_search = GtkWindowExt::focus(&self.window).is_some_and(|focus| {
            focus == *self.comparison_search.upcast_ref::<gtk::Widget>()
                || focus.is_ancestor(&self.comparison_search)
        });
        let search_cursor = self.comparison_search.position();
        let search_bounds = self.comparison_search.selection_bounds();
        let query = state.view.comparison_search();
        if self.comparison_search.text().as_str() != query {
            self.comparison_search.set_text(query);
        }
        clear(&self.comparison);
        self.comparison.set_visible(false);
        if confirmed && state.view.can_compare(state.consent) {
            if let Some(comparison) = state.view.comparison() {
                self.comparison
                    .append(&heading("Comparison with saved report (read-only)"));
                let selected_filter = state.view.comparison_filter();
                for (filter, control) in &self.comparison_filters {
                    let active = *filter == selected_filter;
                    if active {
                        control.set_active(true);
                        control.add_css_class("wcos-filter-active");
                    } else {
                        control.remove_css_class("wcos-filter-active");
                    }
                    control.set_sensitive(!state.running);
                }
                self.comparison.append(&self.comparison_filter_bar);
                self.comparison_search.set_sensitive(!state.running);
                self.clear_comparison_search
                    .set_sensitive(!state.running && !query.is_empty());
                self.comparison.append(&self.comparison_search_bar);
                let grid = gtk::Grid::new();
                grid.set_column_spacing(16);
                grid.set_row_spacing(6);
                for (column, title) in ["Check", "Saved report", "Current report", "Result"]
                    .iter()
                    .enumerate()
                {
                    let cell = label(title);
                    cell.add_css_class("heading");
                    if column == 0 {
                        cell.set_hexpand(true);
                    }
                    grid.attach(&cell, i32::try_from(column).unwrap_or(0), 0, 1, 1);
                }
                let visible_checks = state.view.visible_comparison_checks();
                for (index, row) in std::iter::once(&comparison.overall)
                    .chain(visible_checks.iter().copied())
                    .enumerate()
                {
                    let line = i32::try_from(index.saturating_add(1)).unwrap_or(i32::MAX);
                    for (column, value) in [
                        row.label.as_str(),
                        row.saved.as_ref(),
                        row.current.as_ref(),
                        row.change,
                    ]
                    .iter()
                    .enumerate()
                    {
                        let cell = label(value);
                        cell.set_selectable(true);
                        if row.usb_interface && column == 0 {
                            cell.set_widget_name("wcos-usb-comparison-row");
                            cell.add_css_class("wcos-usb-comparison-row");
                            cell.set_focusable(true);
                            cell.set_can_focus(true);
                            cell.update_property(&[
                                gtk::accessible::Property::Label(&row.display_text()),
                                gtk::accessible::Property::Description(
                                    "Device driver comparison. Use Tab or the Up and Down arrow keys to move between devices.",
                                ),
                            ]);
                        }
                        if row.usb_interface && (column == 1 || column == 2) {
                            let width = i32::try_from(value.chars().count().min(20)).unwrap_or(20);
                            cell.set_width_chars(width);
                        }
                        grid.attach(&cell, i32::try_from(column).unwrap_or(0), line, 1, 1);
                    }
                }
                self.comparison.append(&grid);
                if visible_checks.is_empty() {
                    self.comparison
                        .append(&label(state.view.comparison_empty_message()));
                }
                self.comparison.append(&label(
                    "Unknown means a check is missing, was skipped, or could not be compared.",
                ));
                self.comparison.append(&self.hide_comparison);
                self.comparison.set_visible(true);
                if let Some(control) = focused_filter {
                    control.grab_focus();
                }
                if focused_search {
                    self.comparison_search.grab_focus_without_selecting();
                    if let Some((start, end)) = search_bounds {
                        self.comparison_search.select_region(start, end);
                    } else {
                        self.comparison_search.set_position(search_cursor);
                    }
                }
            } else if !state.view.comparison_message().is_empty() {
                self.comparison
                    .append(&label(state.view.comparison_message()));
                self.comparison.set_visible(true);
            }
        }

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
                // Repeat the save/copy result next to the buttons: at 1366x768
                // the message line at the top is scrolled out of view here.
                self.export_status.set_text(&state.message);
                self.export_status.set_visible(!state.message.is_empty());
            }
            None => {
                self.exported.set_text("");
                self.exported.set_visible(false);
                self.export_tools.set_visible(false);
                self.export_status.set_text("");
                self.export_status.set_visible(false);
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
        self.start_check_with_hardware(false);
    }

    fn start_check_with_hardware(self: &Rc<Self>, include_hardware: bool) {
        let consent = {
            let mut state = self.state.borrow_mut();
            if state.consent != SystemCheckConsentStage::Confirmed || state.running {
                return;
            }
            // Clear the previous report and its export acknowledgement immediately.
            state.source_directory = None;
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
                let _ = tx.send(run_launcher_with_hardware(consent, include_hardware));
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
                let loaded = match result {
                    Ok(summary) => state.view.load_summary(consent, &summary),
                    Err(e) => {
                        // Keep the view cleared and export disabled after a failed run.
                        let _ = state
                            .view
                            .load_json(SystemCheckConsentStage::AwaitingConfirmation, "");
                        Err(e)
                    }
                };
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
            state.source_directory = if result.is_ok() {
                Path::new(path.trim()).parent().map(Path::to_path_buf)
            } else {
                None
            };
            state.message = result.err().unwrap_or_default();
        }
        self.render();
    }
}

// BEGIN System Check comparison chooser
fn local_directory_entries(dir: &Path) -> Result<Vec<(PathBuf, bool)>, String> {
    if !dir.is_absolute()
        || dir
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        || ["/dev", "/proc", "/sys"]
            .iter()
            .any(|root| dir.starts_with(root))
    {
        return Err("Enter the full path of a local folder.".to_string());
    }
    for ancestor in dir.ancestors() {
        let meta = fs::symlink_metadata(ancestor)
            .map_err(|_| "This folder could not be opened.".to_string())?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err("Choose a local folder that is not a symbolic link.".to_string());
        }
    }
    let entries = fs::read_dir(dir).map_err(|_| "This folder could not be opened.".to_string())?;
    let mut out = Vec::new();
    for entry in entries.flatten().take(2048) {
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_symlink() {
            continue;
        }
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        let json = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json"));
        if kind.is_dir() || (kind.is_file() && json) {
            out.push((path, kind.is_dir()));
        }
        if out.len() >= 256 {
            break;
        }
    }
    out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    Ok(out)
}

struct CompareChooser {
    ui: Weak<Widgets>,
    dialog: gtk::Window,
    folder: gtk::Entry,
    file: gtk::Entry,
    list: gtk::ListBox,
    status: gtk::Label,
    entries: RefCell<Vec<(PathBuf, bool)>>,
    directory: RefCell<PathBuf>,
    revision: u64,
    done: Cell<bool>,
}

impl CompareChooser {
    fn entry(&self, row: &gtk::ListBoxRow) -> Option<(PathBuf, bool)> {
        let index = usize::try_from(row.index()).ok()?;
        self.entries.borrow().get(index).cloned()
    }

    fn browse(&self, dir: &Path) {
        {
            let Some(ui) = self.ui.upgrade() else {
                return;
            };
            let state = ui.state.borrow();
            if state.running
                || !state.view.can_compare(state.consent)
                || state.view.report_revision() != self.revision
            {
                return;
            }
        }
        self.list.remove_all();
        self.entries.borrow_mut().clear();
        self.file.set_text("");
        match local_directory_entries(dir) {
            Ok(entries) => {
                *self.directory.borrow_mut() = dir.to_path_buf();
                self.folder.set_text(&dir.to_string_lossy());
                for (path, is_dir) in &entries {
                    let name = path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let text = if *is_dir { format!("{name}/") } else { name };
                    let row = gtk::ListBoxRow::new();
                    row.set_child(Some(&label(&text)));
                    self.list.append(&row);
                }
                self.status.set_text(if entries.is_empty() {
                    "No folders or JSON reports here. Choose another folder or enter a report path."
                } else {
                    "Select a report, or open a folder with Enter."
                });
                *self.entries.borrow_mut() = entries;
            }
            Err(message) => self.status.set_text(&message),
        }
    }

    fn finish(&self, chosen: Option<PathBuf>) {
        if self.done.replace(true) {
            return;
        }
        self.dialog.destroy();
        let Some(ui) = self.ui.upgrade() else {
            return;
        };
        ui.chooser.borrow_mut().take();
        {
            let mut state = ui.state.borrow_mut();
            let consent = state.consent;
            if state.running || state.view.report_revision() != self.revision {
                return;
            }
            if let Some(path) = chosen {
                let _ = state.view.compare_saved(consent, Some(&path));
            } else {
                let _ = state.view.compare_saved(consent, None);
            }
        }
        ui.render();
        ui.window.present();
        let compared = ui.state.borrow().view.comparison().is_some();
        if compared && ui.hide_comparison.parent().is_some() {
            ui.hide_comparison.grab_focus();
        } else {
            ui.compare.grab_focus();
        }
    }

    fn submit(&self) {
        let path = self.file.text().to_string();
        if path.trim().is_empty() {
            self.status
                .set_text("Choose a saved report or enter its full path.");
            self.file.grab_focus();
            return;
        }
        self.finish(Some(PathBuf::from(path.trim())));
    }
}

impl Widgets {
    fn choose_comparison(self: &Rc<Self>) {
        let (revision, initial) = {
            let state = self.state.borrow();
            if state.running || !state.view.can_compare(state.consent) {
                return;
            }
            let mut initial = state.source_directory.clone();
            // Reports are usually stored as wcos-system-check-<time>/report.json.
            if let Some(dir) = initial.as_ref() {
                if dir
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("wcos-system-check-"))
                {
                    initial = dir.parent().map(Path::to_path_buf);
                }
            }
            let initial = initial
                .or_else(|| {
                    std::env::var_os("HOME").map(PathBuf::from).map(|home| {
                        let desktop = home.join("Desktop");
                        if desktop.is_dir() {
                            desktop
                        } else {
                            home
                        }
                    })
                })
                .unwrap_or_else(|| PathBuf::from("/"));
            (state.view.report_revision(), initial)
        };
        if let Some(existing) = self.chooser.borrow().as_ref() {
            existing.dialog.present();
            return;
        }

        let dialog = gtk::Window::builder()
            .transient_for(&self.window)
            .modal(true)
            .destroy_with_parent(true)
            .title("Compare with saved report")
            .default_width(640)
            .default_height(520)
            .build();
        dialog.add_css_class("wcos-system-check");
        let root = vertical(10);
        root.set_margin_top(16);
        root.set_margin_bottom(16);
        root.set_margin_start(16);
        root.set_margin_end(16);
        root.append(&label(
            "Choose an earlier saved report on this PC. Both reports remain unchanged.",
        ));

        let folder_label = label("Folder");
        let folder = gtk::Entry::new();
        folder.set_hexpand(true);
        folder_label.set_mnemonic_widget(Some(&folder));
        folder.update_property(&[gtk::accessible::Property::Label("Folder")]);
        let browse = button("Open folder");
        let parent = button("Parent folder");
        let folder_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        folder_row.append(&folder);
        folder_row.append(&browse);
        folder_row.append(&parent);
        root.append(&folder_label);
        root.append(&folder_row);

        let list = gtk::ListBox::new();
        list.set_selection_mode(gtk::SelectionMode::Single);
        list.add_css_class("wcos-compare-list");
        list.set_activate_on_single_click(false);
        list.update_property(&[gtk::accessible::Property::Label(
            "Local folders and saved reports",
        )]);
        let scroll = gtk::ScrolledWindow::new();
        scroll.set_policy(gtk::PolicyType::Never, gtk::PolicyType::Automatic);
        scroll.set_vexpand(true);
        scroll.set_child(Some(&list));
        root.append(&scroll);

        let status = label("");
        root.append(&status);
        let file_label = label("Earlier saved report");
        let file = gtk::Entry::new();
        file.set_placeholder_text(Some("Full path to report.json"));
        file_label.set_mnemonic_widget(Some(&file));
        file.update_property(&[gtk::accessible::Property::Label(
            "Full path to earlier saved report",
        )]);
        root.append(&file_label);
        root.append(&file);

        let actions = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        actions.set_halign(gtk::Align::End);
        let cancel = button("Cancel");
        let accept = button("Compare");
        actions.append(&cancel);
        actions.append(&accept);
        root.append(&actions);
        dialog.set_child(Some(&root));

        let chooser = Rc::new(CompareChooser {
            ui: Rc::downgrade(self),
            dialog: dialog.clone(),
            folder: folder.clone(),
            file: file.clone(),
            list: list.clone(),
            status,
            entries: RefCell::new(Vec::new()),
            directory: RefCell::new(initial.clone()),
            revision,
            done: Cell::new(false),
        });

        {
            let weak = Rc::downgrade(&chooser);
            browse.connect_clicked(move |_| {
                let Some(c) = weak.upgrade() else {
                    return;
                };
                let path = PathBuf::from(c.folder.text().trim());
                c.browse(&path);
            });
        }
        {
            let weak = Rc::downgrade(&chooser);
            folder.connect_activate(move |entry| {
                let Some(c) = weak.upgrade() else {
                    return;
                };
                c.browse(Path::new(entry.text().trim()));
            });
        }
        {
            let weak = Rc::downgrade(&chooser);
            parent.connect_clicked(move |_| {
                let Some(c) = weak.upgrade() else {
                    return;
                };
                let path = c.directory.borrow().parent().map(Path::to_path_buf);
                if let Some(path) = path {
                    c.browse(&path);
                }
            });
        }
        {
            let weak = Rc::downgrade(&chooser);
            list.connect_row_selected(move |_, row| {
                let Some(c) = weak.upgrade() else {
                    return;
                };
                if let Some((path, is_dir)) = row.and_then(|row| c.entry(row)) {
                    if is_dir {
                        c.file.set_text("");
                    } else {
                        c.file.set_text(&path.to_string_lossy());
                    }
                }
            });
        }
        {
            let weak = Rc::downgrade(&chooser);
            list.connect_row_activated(move |_, row| {
                let Some(c) = weak.upgrade() else {
                    return;
                };
                if let Some((path, is_dir)) = c.entry(row) {
                    if is_dir {
                        c.browse(&path);
                        if let Some(first) = c.list.row_at_index(0) {
                            first.grab_focus();
                        }
                    } else {
                        c.finish(Some(path));
                    }
                }
            });
        }
        {
            let weak = Rc::downgrade(&chooser);
            file.connect_activate(move |_| {
                if let Some(c) = weak.upgrade() {
                    c.submit();
                }
            });
        }
        {
            let weak = Rc::downgrade(&chooser);
            accept.connect_clicked(move |_| {
                if let Some(c) = weak.upgrade() {
                    c.submit();
                }
            });
        }
        {
            let weak = Rc::downgrade(&chooser);
            cancel.connect_clicked(move |_| {
                if let Some(c) = weak.upgrade() {
                    c.finish(None);
                }
            });
        }
        {
            let weak = Rc::downgrade(&chooser);
            dialog.connect_close_request(move |_| {
                let Some(c) = weak.upgrade() else {
                    return glib::Propagation::Proceed;
                };
                c.finish(None);
                glib::Propagation::Stop
            });
        }
        {
            let weak = Rc::downgrade(&chooser);
            let keys = gtk::EventControllerKey::new();
            keys.set_propagation_phase(gtk::PropagationPhase::Capture);
            keys.connect_key_pressed(move |_, key, _, modifiers| {
                let Some(c) = weak.upgrade() else {
                    return glib::Propagation::Proceed;
                };
                if key == gtk::gdk::Key::Escape {
                    c.finish(None);
                    return glib::Propagation::Stop;
                }
                if key == gtk::gdk::Key::Down && modifiers.is_empty() && c.folder_or_file_focused()
                {
                    if let Some(first) = c.list.row_at_index(0) {
                        first.grab_focus();
                        return glib::Propagation::Stop;
                    }
                }
                glib::Propagation::Proceed
            });
            dialog.add_controller(keys);
        }

        *self.chooser.borrow_mut() = Some(chooser.clone());
        chooser.browse(&initial);
        dialog.present();
        if let Some(first) = list.row_at_index(0) {
            first.grab_focus();
        } else {
            file.grab_focus();
        }
    }
}

impl CompareChooser {
    fn folder_or_file_focused(&self) -> bool {
        let Some(focus) = gtk::prelude::GtkWindowExt::focus(&self.dialog) else {
            return false;
        };
        focus == *self.folder.upcast_ref::<gtk::Widget>()
            || focus.is_ancestor(&self.folder)
            || focus == *self.file.upcast_ref::<gtk::Widget>()
            || focus.is_ancestor(&self.file)
    }
}
// END System Check comparison chooser

fn build_window(app: &gtk::Application, requested_run: bool) {
    let theme = crate::load_settings().theme;
    let provider = gtk::CssProvider::new();
    provider.load_from_string(&format!(
        "{}\nwindow.wcos-system-check {{ background-color: @wcos_base; color: @wcos_text; font-family: Inter, \"Noto Sans\", \"DejaVu Sans\", sans-serif; font-size: 14px; }}\nwindow.wcos-system-check button:disabled {{ opacity: 0.45; }}\nwindow.wcos-system-check box.wcos-consent-actions button:focus {{ outline: 2px solid @wcos_accent; outline-offset: 1px; }}\nwindow.wcos-system-check list.wcos-compare-list {{ background-color: @wcos_raised; color: @wcos_text; border: 1px solid @wcos_line; }}\nwindow.wcos-system-check list.wcos-compare-list row {{ padding: 6px 10px; color: @wcos_text; }}\nwindow.wcos-system-check list.wcos-compare-list row:selected {{ background-color: alpha(@wcos_accent, 0.22); }}\nwindow.wcos-system-check list.wcos-compare-list row:focus-visible {{ outline: 2px solid @wcos_accent; outline-offset: -2px; }}\n",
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
    if requested_run {
        consent.append(&label(
            "Choose Run System Check to start a new offline check, or Cancel to close this window.",
        ));
    }
    let consent_actions = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    // Always mark the focused consent button, even before the first Tab, so a
    // keyboard tester sees that Return activates the fail-closed Cancel.
    consent_actions.add_css_class("wcos-consent-actions");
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
    let run = button("Run System Check");
    run.set_halign(gtk::Align::Start);
    let compare = button("Compare with saved report");
    compare.set_halign(gtk::Align::Start);
    compare.set_focusable(true);
    compare.set_can_focus(true);
    let run_hardware = button("Run with hardware security diagnostics");
    run_hardware.set_halign(gtk::Align::Start);
    run_hardware.update_property(&[gtk::accessible::Property::Description(
        "Run an offline System Check and include read-only information about memory, kernel, and CPU protections.",
    )]);
    results.append(&run);
    results.append(&run_hardware);
    results.append(&compare);
    results.append(&headline);
    results.append(&location);
    let hide_comparison = button("Hide comparison");
    hide_comparison.set_halign(gtk::Align::Start);
    let comparison_filter_bar = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let filter_label = gtk::Label::new(Some("Show checks:"));
    comparison_filter_bar.append(&filter_label);
    let mut comparison_filters: Vec<(ComparisonFilter, gtk::ToggleButton)> = Vec::new();
    for filter in ComparisonFilter::ALL {
        let control = gtk::ToggleButton::with_label(filter.label());
        control.set_use_underline(false);
        control.add_css_class("wcos-action");
        control.set_focusable(true);
        control.set_can_focus(true);
        control.update_property(&[gtk::accessible::Property::Description(
            "Filter the individual checks in this comparison",
        )]);
        if let Some((_, first)) = comparison_filters.first() {
            control.set_group(Some(first));
        }
        comparison_filter_bar.append(&control);
        comparison_filters.push((filter, control));
    }
    let comparison_search_bar = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let comparison_search_label = gtk::Label::new(Some("Search checks (Ctrl+F):"));
    let comparison_search = gtk::Entry::new();
    comparison_search.set_placeholder_text(Some("Check name or identifier"));
    comparison_search.set_tooltip_text(Some(
        "Search comparison checks. Press Escape to clear the search.",
    ));
    comparison_search.set_focusable(true);
    comparison_search.set_can_focus(true);
    comparison_search.set_hexpand(true);
    comparison_search.set_max_length(256);
    comparison_search.update_property(&[
        gtk::accessible::Property::Label("Search comparison checks"),
        gtk::accessible::Property::Description(
            "Search by check name or identifier within the selected filter. Press Escape to clear.",
        ),
    ]);
    comparison_search_label.set_mnemonic_widget(Some(&comparison_search));
    let clear_comparison_search = button("Clear search");
    clear_comparison_search.set_focusable(true);
    clear_comparison_search.set_can_focus(true);
    comparison_search_bar.append(&comparison_search_label);
    comparison_search_bar.append(&comparison_search);
    comparison_search_bar.append(&clear_comparison_search);
    let comparison = vertical(8);
    comparison.add_css_class("wcos-tray-card");
    comparison.set_visible(false);
    results.append(&comparison);
    let kernel_log_collection = vertical(4);
    kernel_log_collection.add_css_class("wcos-tray-card");
    kernel_log_collection.set_visible(false);
    results.append(&kernel_log_collection);
    let hardware_diagnostics = vertical(6);
    hardware_diagnostics.add_css_class("wcos-tray-card");
    hardware_diagnostics.set_visible(false);
    hardware_diagnostics.update_property(&[gtk::accessible::Property::Label(
        "Hardware security diagnostics (informational, read-only)",
    )]);
    results.append(&hardware_diagnostics);
    let badges = gtk::Grid::new();
    badges.set_column_homogeneous(true);
    badges.set_column_spacing(10);
    badges.set_row_spacing(10);
    results.append(&badges);
    let driver_readiness = vertical(6);
    driver_readiness.add_css_class("wcos-tray-card");
    driver_readiness.set_visible(false);
    results.append(&driver_readiness);
    let firmware_pci_inventory = vertical(6);
    firmware_pci_inventory.add_css_class("wcos-tray-card");
    firmware_pci_inventory.set_visible(false);
    firmware_pci_inventory.update_property(&[gtk::accessible::Property::Label(
        "Firmware and additional PCI devices (informational, read-only)",
    )]);
    results.append(&firmware_pci_inventory);
    let thermal_power_inventory = vertical(6);
    thermal_power_inventory.add_css_class("wcos-tray-card");
    thermal_power_inventory.set_visible(false);
    thermal_power_inventory.update_property(&[gtk::accessible::Property::Label(
        "Temperature and power supplies (informational, read-only)",
    )]);
    results.append(&thermal_power_inventory);
    let peripheral_summary = vertical(6);
    peripheral_summary.add_css_class("wcos-tray-card");
    peripheral_summary.set_visible(false);
    peripheral_summary.update_property(&[gtk::accessible::Property::Label(
        "Peripherals (informational, read-only)",
    )]);
    results.append(&peripheral_summary);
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
    let export_status = label("");
    export_status.set_selectable(true);
    export_status.set_visible(false);
    trust.append(&export_status);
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
    saved_row.append(&path);
    saved_row.append(&open);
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
        kernel_log_collection,
        badges,
        driver_readiness,
        firmware_pci_inventory,
        thermal_power_inventory,
        hardware_diagnostics,
        run_hardware: run_hardware.clone(),
        peripheral_summary,
        hints,
        trust,
        trust_status,
        acknowledge: acknowledge.clone(),
        decline: decline.clone(),
        export: export.clone(),
        export_reason,
        exported,
        export_tools,
        export_status,
        scroll: scroll.clone(),
        content: root.clone(),
        path: path.clone(),
        run: run.clone(),
        open: open.clone(),
        compare: compare.clone(),
        comparison,
        hide_comparison: hide_comparison.clone(),
        comparison_filter_bar,
        comparison_filters: comparison_filters.clone(),
        comparison_search_bar,
        comparison_search: comparison_search.clone(),
        clear_comparison_search: clear_comparison_search.clone(),
        chooser: RefCell::new(None),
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
        run_hardware.connect_clicked(move |_| me.start_check_with_hardware(true));
    }
    {
        let me = ui.clone();
        open.connect_clicked(move |_| me.open_saved());
    }
    {
        let weak = Rc::downgrade(&ui);
        compare.connect_clicked(move |_| {
            if let Some(me) = weak.upgrade() {
                me.choose_comparison();
            }
        });
    }
    for (filter, control) in &comparison_filters {
        let filter = *filter;
        let weak = Rc::downgrade(&ui);
        control.connect_toggled(move |control| {
            if !control.is_active() {
                return;
            }
            let Some(me) = weak.upgrade() else {
                return;
            };
            {
                // Rendering synchronizes the buttons while holding the state.
                let Ok(mut state) = me.state.try_borrow_mut() else {
                    return;
                };
                if state.running || state.view.comparison_filter() == filter {
                    return;
                }
                let consent = state.consent;
                if state.view.set_comparison_filter(consent, filter).is_err() {
                    return;
                }
            }
            control.grab_focus();
            me.render();
        });

        let weak = Rc::downgrade(&ui);
        let keys = gtk::EventControllerKey::new();
        keys.connect_key_pressed(move |_, key, _, modifiers| {
            if !modifiers.is_empty() {
                return glib::Propagation::Proceed;
            }
            let Some(me) = weak.upgrade() else {
                return glib::Propagation::Proceed;
            };
            let Some(index) = me
                .comparison_filters
                .iter()
                .position(|(candidate, _)| *candidate == filter)
            else {
                return glib::Propagation::Proceed;
            };
            let next = match key {
                gtk::gdk::Key::Left => index.checked_sub(1),
                gtk::gdk::Key::Right => index.checked_add(1),
                gtk::gdk::Key::Home => Some(0),
                gtk::gdk::Key::End => me.comparison_filters.len().checked_sub(1),
                gtk::gdk::Key::Return | gtk::gdk::Key::KP_Enter => Some(index),
                _ => return glib::Propagation::Proceed,
            };
            if let Some((_, target)) = next.and_then(|i| me.comparison_filters.get(i)) {
                if target.is_sensitive() {
                    target.grab_focus();
                    target.set_active(true);
                }
            }
            glib::Propagation::Stop
        });
        control.add_controller(keys);
    }
    {
        let weak = Rc::downgrade(&ui);
        comparison_search.connect_changed(move |entry| {
            let Some(me) = weak.upgrade() else {
                return;
            };
            {
                // Rendering synchronizes the search while holding the state.
                let Ok(mut state) = me.state.try_borrow_mut() else {
                    return;
                };
                let query = entry.text();
                if state.running || state.view.comparison_search() == query.as_str() {
                    return;
                }
                let consent = state.consent;
                if state
                    .view
                    .set_comparison_search(consent, query.as_str())
                    .is_err()
                {
                    return;
                }
            }
            me.render();
        });
    }
    {
        let weak = Rc::downgrade(&ui);
        clear_comparison_search.connect_clicked(move |_| {
            if let Some(me) = weak.upgrade() {
                me.comparison_search.grab_focus_without_selecting();
                me.comparison_search.set_text("");
            }
        });
    }
    {
        let weak = Rc::downgrade(&ui);
        let keys = gtk::EventControllerKey::new();
        keys.set_propagation_phase(gtk::PropagationPhase::Capture);
        keys.connect_key_pressed(move |_, key, _, modifiers| {
            let Some(me) = weak.upgrade() else {
                return glib::Propagation::Proceed;
            };
            let modifiers = modifiers
                & (gtk::gdk::ModifierType::CONTROL_MASK
                    | gtk::gdk::ModifierType::ALT_MASK
                    | gtk::gdk::ModifierType::SHIFT_MASK
                    | gtk::gdk::ModifierType::SUPER_MASK);
            if modifiers == gtk::gdk::ModifierType::CONTROL_MASK
                && (key == gtk::gdk::Key::f || key == gtk::gdk::Key::F)
                && me.comparison.is_visible()
                && me.comparison_search_bar.parent().is_some()
                && me.comparison_search.is_sensitive()
            {
                me.comparison_search.grab_focus();
                me.comparison_search.select_region(0, -1);
                return glib::Propagation::Stop;
            }
            if key == gtk::gdk::Key::Escape
                && modifiers.is_empty()
                && me.comparison.is_visible()
                && me.comparison_search_bar.parent().is_some()
                && me.comparison_search.is_sensitive()
                && !me.comparison_search.text().is_empty()
            {
                let in_search = GtkWindowExt::focus(&me.window).is_some_and(|focus| {
                    focus == *me.comparison_search.upcast_ref::<gtk::Widget>()
                        || focus.is_ancestor(&me.comparison_search)
                });
                if in_search {
                    me.comparison_search.set_text("");
                    return glib::Propagation::Stop;
                }
            }
            if (key == gtk::gdk::Key::Tab || key == gtk::gdk::Key::ISO_Left_Tab)
                && me.comparison.is_visible()
                && me.comparison_search_bar.parent().is_some()
            {
                let focus = GtkWindowExt::focus(&me.window);
                let in_search = focus.as_ref().is_some_and(|focus| {
                    focus == me.comparison_search.upcast_ref::<gtk::Widget>()
                        || focus.is_ancestor(&me.comparison_search)
                });
                if in_search && modifiers.is_empty() && key == gtk::gdk::Key::Tab {
                    if me.clear_comparison_search.is_sensitive() {
                        me.clear_comparison_search.grab_focus();
                    } else if let Some(first) = usb_comparison_widgets(&me.comparison).first() {
                        first.grab_focus();
                    } else {
                        me.hide_comparison.grab_focus();
                    }
                    return glib::Propagation::Stop;
                }
                if in_search && modifiers == gtk::gdk::ModifierType::SHIFT_MASK {
                    if let Some((_, control)) = me
                        .comparison_filters
                        .iter()
                        .find(|(_, control)| control.is_active())
                    {
                        control.grab_focus();
                        return glib::Propagation::Stop;
                    }
                }
                if focus.as_ref().is_some_and(|focus| {
                    focus == me.clear_comparison_search.upcast_ref::<gtk::Widget>()
                }) && modifiers == gtk::gdk::ModifierType::SHIFT_MASK
                {
                    me.comparison_search.grab_focus_without_selecting();
                    return glib::Propagation::Stop;
                }
                let usb_rows = usb_comparison_widgets(&me.comparison);
                if !usb_rows.is_empty() {
                    if focus.as_ref()
                        == Some(me.clear_comparison_search.upcast_ref::<gtk::Widget>())
                        && modifiers.is_empty()
                    {
                        if let Some(first) = usb_rows.first() {
                            first.grab_focus();
                            return glib::Propagation::Stop;
                        }
                    }
                    if focus.as_ref() == Some(me.hide_comparison.upcast_ref::<gtk::Widget>())
                        && modifiers == gtk::gdk::ModifierType::SHIFT_MASK
                    {
                        if let Some(last) = usb_rows.last() {
                            last.grab_focus();
                            return glib::Propagation::Stop;
                        }
                    }
                }
            }
            if me.comparison.is_visible()
                && (modifiers.is_empty()
                    || (modifiers == gtk::gdk::ModifierType::SHIFT_MASK
                        && (key == gtk::gdk::Key::Tab || key == gtk::gdk::Key::ISO_Left_Tab)))
            {
                let usb_rows = usb_comparison_widgets(&me.comparison);
                let focus = GtkWindowExt::focus(&me.window);
                if let Some(index) = usb_rows.iter().position(|row| Some(row) == focus.as_ref()) {
                    let backward = key == gtk::gdk::Key::Up
                        || key == gtk::gdk::Key::ISO_Left_Tab
                        || (key == gtk::gdk::Key::Tab
                            && modifiers == gtk::gdk::ModifierType::SHIFT_MASK);
                    if backward {
                        if let Some(previous) = index.checked_sub(1).and_then(|i| usb_rows.get(i)) {
                            previous.grab_focus();
                        } else if me.clear_comparison_search.is_sensitive() {
                            me.clear_comparison_search.grab_focus();
                        } else {
                            me.comparison_search.grab_focus_without_selecting();
                        }
                        return glib::Propagation::Stop;
                    }
                    let target = match key {
                        gtk::gdk::Key::Tab | gtk::gdk::Key::Down => {
                            Some(usb_rows.get(index.saturating_add(1)))
                        }
                        gtk::gdk::Key::Home => Some(usb_rows.first()),
                        gtk::gdk::Key::End => Some(usb_rows.last()),
                        _ => None,
                    };
                    if let Some(target) = target {
                        if let Some(target) = target {
                            target.grab_focus();
                        } else {
                            me.hide_comparison.grab_focus();
                        }
                        return glib::Propagation::Stop;
                    }
                }
            }
            if me.peripheral_summary.is_visible() {
                let rows = peripheral_summary_widgets(&me.peripheral_summary);
                let focus = GtkWindowExt::focus(&me.window);
                if let Some(index) = rows.iter().position(|row| Some(row) == focus.as_ref()) {
                    let backward = key == gtk::gdk::Key::ISO_Left_Tab
                        || (key == gtk::gdk::Key::Tab
                            && modifiers == gtk::gdk::ModifierType::SHIFT_MASK);
                    if modifiers.is_empty() || backward {
                        let target = if backward || key == gtk::gdk::Key::Up {
                            index.checked_sub(1).and_then(|i| rows.get(i))
                        } else {
                            match key {
                                gtk::gdk::Key::Tab | gtk::gdk::Key::Down => {
                                    rows.get(index.saturating_add(1))
                                }
                                gtk::gdk::Key::Home => rows.first(),
                                gtk::gdk::Key::End => rows.last(),
                                _ => None,
                            }
                        };
                        if let Some(target) = target {
                            target.grab_focus();
                            return glib::Propagation::Stop;
                        }
                        if key == gtk::gdk::Key::Up || key == gtk::gdk::Key::Down {
                            return glib::Propagation::Stop;
                        }
                    }
                }
            }
            if me.firmware_pci_inventory.is_visible() {
                let rows = firmware_pci_inventory_widgets(&me.firmware_pci_inventory);
                let focus = GtkWindowExt::focus(&me.window);
                if let Some(index) = rows.iter().position(|row| Some(row) == focus.as_ref()) {
                    let backward = key == gtk::gdk::Key::ISO_Left_Tab
                        || (key == gtk::gdk::Key::Tab
                            && modifiers == gtk::gdk::ModifierType::SHIFT_MASK);
                    if modifiers.is_empty() || backward {
                        let target = if backward || key == gtk::gdk::Key::Up {
                            index.checked_sub(1).and_then(|i| rows.get(i))
                        } else {
                            match key {
                                gtk::gdk::Key::Tab | gtk::gdk::Key::Down => {
                                    rows.get(index.saturating_add(1))
                                }
                                gtk::gdk::Key::Home => rows.first(),
                                gtk::gdk::Key::End => rows.last(),
                                _ => None,
                            }
                        };
                        if let Some(target) = target {
                            target.grab_focus();
                            return glib::Propagation::Stop;
                        }
                        if key == gtk::gdk::Key::Up || key == gtk::gdk::Key::Down {
                            return glib::Propagation::Stop;
                        }
                    }
                }
            }
            if me.thermal_power_inventory.is_visible() {
                let rows = thermal_power_inventory_widgets(&me.thermal_power_inventory);
                let focus = GtkWindowExt::focus(&me.window);
                if let Some(index) = rows.iter().position(|row| Some(row) == focus.as_ref()) {
                    let backward = key == gtk::gdk::Key::ISO_Left_Tab
                        || (key == gtk::gdk::Key::Tab
                            && modifiers == gtk::gdk::ModifierType::SHIFT_MASK);
                    if modifiers.is_empty() || backward {
                        let target = if backward || key == gtk::gdk::Key::Up {
                            index.checked_sub(1).and_then(|i| rows.get(i))
                        } else {
                            match key {
                                gtk::gdk::Key::Tab | gtk::gdk::Key::Down => {
                                    rows.get(index.saturating_add(1))
                                }
                                gtk::gdk::Key::Home => rows.first(),
                                gtk::gdk::Key::End => rows.last(),
                                _ => None,
                            }
                        };
                        if let Some(target) = target {
                            target.grab_focus();
                            return glib::Propagation::Stop;
                        }
                        if key == gtk::gdk::Key::Up || key == gtk::gdk::Key::Down {
                            return glib::Propagation::Stop;
                        }
                    }
                }
            }
            if me.hardware_diagnostics.is_visible() {
                let rows = hardware_diagnostics_widgets(&me.hardware_diagnostics);
                let focus = GtkWindowExt::focus(&me.window);
                if let Some(index) = rows.iter().position(|row| Some(row) == focus.as_ref()) {
                    let backward = key == gtk::gdk::Key::ISO_Left_Tab
                        || (key == gtk::gdk::Key::Tab
                            && modifiers == gtk::gdk::ModifierType::SHIFT_MASK);
                    if modifiers.is_empty() || backward {
                        let target = if backward || key == gtk::gdk::Key::Up {
                            index.checked_sub(1).and_then(|i| rows.get(i))
                        } else {
                            match key {
                                gtk::gdk::Key::Tab | gtk::gdk::Key::Down => {
                                    rows.get(index.saturating_add(1))
                                }
                                gtk::gdk::Key::Home => rows.first(),
                                gtk::gdk::Key::End => rows.last(),
                                _ => None,
                            }
                        };
                        if let Some(target) = target {
                            target.grab_focus();
                            return glib::Propagation::Stop;
                        }
                        if key == gtk::gdk::Key::Up || key == gtk::gdk::Key::Down {
                            return glib::Propagation::Stop;
                        }
                    }
                }
            }
            glib::Propagation::Proceed
        });
        window.add_controller(keys);
    }
    {
        let weak = Rc::downgrade(&ui);
        hide_comparison.connect_clicked(move |_| {
            if let Some(me) = weak.upgrade() {
                me.state.borrow_mut().view.hide_comparison();
                me.render();
                me.compare.grab_focus();
            }
        });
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
        control.connect_clicked(move |_| {
            me.dispatch(event);
            // The summary preview opens below the fold at 1366x768; move focus
            // to "Save summary locally" so the window scrolls to the result.
            if matches!(event, SystemCheckViewEvent::Export) && me.export_tools.is_visible() {
                if let Some(first) = me.export_tools.first_child() {
                    first.grab_focus();
                }
                reveal_after_layout(&me.scroll, &me.content, me.export_tools.upcast_ref());
            }
        });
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
            // Bring the save/copy result next to the buttons into view.
            if me.export_status.is_visible() {
                reveal_after_layout(&me.scroll, &me.content, me.export_status.upcast_ref());
            }
        });
    }
    {
        let me = ui.clone();
        window.connect_close_request(move |_| {
            let chooser = me.chooser.borrow_mut().take();
            if let Some(chooser) = chooser {
                chooser.done.set(true);
                chooser.dialog.destroy();
            }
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
    // Keyboard testers must see where Return goes before they press it: the
    // fail-closed default (Cancel) is re-asserted once the window is mapped
    // (GTK otherwise moves initial focus to the first button, Run) and its
    // focus ring is shown from the start instead of only after the first Tab.
    {
        let cancel = cancel.clone();
        let weak = window.downgrade();
        glib::idle_add_local_once(move || {
            cancel.grab_focus();
            if let Some(window) = weak.upgrade() {
                window.set_focus_visible(true);
            }
        });
    }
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

/// Which System Check window a command line requests. Neither option runs the
/// checker until the user confirms the Privacy & Trust notice.
pub fn launch_mode(args: &[String]) -> Option<bool> {
    match args {
        [flag] if flag == SHOW_SYSTEM_CHECK_FLAG => Some(false),
        [flag] if flag == RUN_SYSTEM_CHECK_FLAG => Some(true),
        _ => None,
    }
}

pub fn run(requested_run: bool) -> glib::ExitCode {
    let app = gtk::Application::builder()
        .application_id("org.wcos.SystemCheck")
        .flags(gio::ApplicationFlags::NON_UNIQUE)
        .build();
    app.connect_activate(move |app| build_window(app, requested_run));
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
            for include_hardware in [false, true] {
                let err = run_launcher_with_hardware(consent, include_hardware).unwrap_err();
                assert!(err.contains("must confirm"));
            }
        }
    }

    #[test]
    fn desktop_launch_modes_are_exact() {
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(launch_mode(&args(&["--show-system-check"])), Some(false));
        assert_eq!(launch_mode(&args(&["--run-system-check"])), Some(true));
        assert_eq!(launch_mode(&args(&[])), None);
        assert_eq!(
            launch_mode(&args(&["--run-system-check", "--confirmed"])),
            None
        );
        assert_eq!(launch_mode(&args(&["--toggle-start"])), None);
    }

    #[test]
    fn local_checker_process_returns_output_and_reports_failure() {
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            execute_launcher(&args(&["/bin/sh", "-c", "printf fresh"])).unwrap(),
            "fresh"
        );
        assert!(execute_launcher(&args(&["/bin/sh", "-c", "exit 2"]))
            .unwrap_err()
            .contains("couldn't finish"));
        assert!(execute_launcher(&args(&["/nonexistent/wcos-system-check"]))
            .unwrap_err()
            .contains("couldn't start"));
        assert!(execute_launcher(&[]).is_err());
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
