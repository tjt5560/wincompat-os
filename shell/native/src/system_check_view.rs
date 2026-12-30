// SPDX-License-Identifier: MPL-2.0
//! Host-testable view model for the WCOS System Check results window.
//! Pure Rust, no GTK, no network access. Exporting returns an in-memory summary
//! only after the user acknowledges the trust notice; nothing is written or sent.

use std::path::Path;

use crate::system_check::{
    load_report_from_path, parse_system_check_report_json, CheckVerdict, ExportTrustAckState,
    HardwareSubsystem, PreExportPreview, RemediationHint, SystemCheckConsentStage,
    SystemCheckLayoutMetrics, SystemCheckSummary, SystemCheckUiState,
    PRE_EXPORT_TRUST_NOTICE_TITLE, PRE_EXPORT_TRUST_POINTS,
};
use crate::theme::Theme;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemCheckViewEvent {
    AcknowledgeTrustNotice,
    DeclineTrustNotice,
    ResetTrustNotice,
    SelectSubsystem(HardwareSubsystem),
    NextSubsystem,
    PreviousSubsystem,
    Export,
    Close,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubsystemViewRow {
    pub subsystem: HardwareSubsystem,
    pub label: &'static str,
    pub verdict: CheckVerdict,
    pub badge: &'static str,
    pub detail: String,
    pub kernel_log_counts: Vec<String>,
    pub accessible_name: String,
    pub selected: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustNoticeView {
    pub title: String,
    pub points: Vec<String>,
    pub state: ExportTrustAckState,
    pub status: &'static str,
    pub acknowledge_label: &'static str,
    pub decline_label: &'static str,
    pub controls_enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportActionView {
    pub label: &'static str,
    pub enabled: bool,
    pub disabled_reason: Option<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemCheckViewSnapshot {
    pub kernel_log_collection: Vec<String>,
    pub firmware_pci_inventory: Vec<String>,
    pub thermal_power_inventory: Vec<String>,
    pub hardware_diagnostics: Vec<String>,
    pub peripheral_summary: Vec<String>,
    pub driver_readiness: Option<crate::system_check::DriverReadinessView>,
    pub title: &'static str,
    pub headline: String,
    pub overall: Option<CheckVerdict>,
    pub location: String,
    pub subsystems: Vec<SubsystemViewRow>,
    pub trust_notice: TrustNoticeView,
    pub export_action: ExportActionView,
    pub exported_summary: Option<String>,
    pub remediation_hints: Vec<RemediationHint>,
    pub error: Option<String>,
    pub closed: bool,
    pub layout: SystemCheckLayoutMetrics,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemCheckViewModel {
    preview: Option<PreExportPreview>,
    comparison_source: Option<SystemCheckSummary>,
    comparison: Option<SystemCheckComparison>,
    comparison_message: String,
    comparison_filter: ComparisonFilter,
    comparison_search: String,
    report_revision: u64,
    selected: HardwareSubsystem,
    exported_summary: Option<String>,
    error: Option<String>,
    closed: bool,
    layout: SystemCheckLayoutMetrics,
}

impl Default for SystemCheckViewModel {
    fn default() -> Self {
        Self {
            preview: None,
            comparison_source: None,
            comparison: None,
            comparison_message: String::new(),
            comparison_filter: ComparisonFilter::All,
            comparison_search: String::new(),
            report_revision: 0,
            selected: HardwareSubsystem::Gpu,
            exported_summary: None,
            error: None,
            closed: false,
            layout: SystemCheckLayoutMetrics::for_scale(100, None),
        }
    }
}

fn verdict_word(verdict: CheckVerdict) -> &'static str {
    match verdict {
        CheckVerdict::Pass => "Passed",
        CheckVerdict::Warn => "Warning",
        CheckVerdict::Fail => "Failed",
    }
}

/// Headline for a failed report whose six area cards show no FAIL badge (for
/// example a CPU or memory preflight failure), so a tester is not told that
/// checks failed while every visible badge reads PASS or WARN.
fn failed_outside_cards_headline(hints: &[RemediationHint]) -> String {
    let mut names: Vec<&str> = Vec::new();
    for hint in hints {
        let name = hint.subsystem.trim();
        if hint.severity.eq_ignore_ascii_case("fail")
            && !name.is_empty()
            && name.chars().count() <= 32
            && !names.contains(&name)
        {
            names.push(name);
        }
    }
    if names.is_empty() {
        "Some checks failed outside the six areas below. Open the saved report for details."
            .to_string()
    } else {
        format!(
            "Some checks failed outside the six areas below ({}). See \u{201c}How to fix these issues\u{201d} further down.",
            names.join(", ")
        )
    }
}

fn worst(a: CheckVerdict, b: CheckVerdict) -> CheckVerdict {
    match (a, b) {
        (CheckVerdict::Fail, _) | (_, CheckVerdict::Fail) => CheckVerdict::Fail,
        (CheckVerdict::Warn, _) | (_, CheckVerdict::Warn) => CheckVerdict::Warn,
        (CheckVerdict::Pass, CheckVerdict::Pass) => CheckVerdict::Pass,
    }
}

fn require_consent(consent: SystemCheckConsentStage) -> Result<(), String> {
    if consent == SystemCheckConsentStage::Confirmed {
        Ok(())
    } else {
        Err("Confirm the Privacy & Trust notice before viewing a System Check report.".to_string())
    }
}

impl SystemCheckViewModel {
    pub fn boot_information(&self) -> Option<crate::system_check::BootInformationView> {
        if self.closed {
            return None;
        }
        self.preview.as_ref()?.boot_information.clone()
    }

    fn clear_report(&mut self) {
        self.preview = None;
        self.comparison_source = None;
        self.comparison = None;
        self.comparison_message.clear();
        self.comparison_filter = ComparisonFilter::All;
        self.comparison_search.clear();
        self.report_revision = self.report_revision.wrapping_add(1);
        self.selected = HardwareSubsystem::Gpu;
        self.exported_summary = None;
        self.error = None;
    }

    /// Every load replaces the previous report and starts without acknowledgement.
    /// A failed load also clears the previous report so it cannot be exported later.
    fn replace_report(
        &mut self,
        result: Result<(PreExportPreview, SystemCheckSummary), String>,
    ) -> Result<(), String> {
        self.clear_report();
        if self.closed {
            return Err("The System Check window is closed.".to_string());
        }
        match result {
            Ok((preview, summary)) => {
                self.preview = Some(preview);
                self.comparison_source = Some(summary);
                Ok(())
            }
            Err(_) => {
                let message = "The System Check report could not be shown. Run System Check again."
                    .to_string();
                self.error = Some(message.clone());
                Err(message)
            }
        }
    }

    pub fn load_summary(
        &mut self,
        consent: SystemCheckConsentStage,
        summary: &SystemCheckSummary,
    ) -> Result<(), String> {
        let result = require_consent(consent)
            .and_then(|()| PreExportPreview::from_summary(summary))
            .map(|preview| (preview, summary.clone()));
        self.replace_report(result)
    }

    pub fn load_json(&mut self, consent: SystemCheckConsentStage, raw: &str) -> Result<(), String> {
        let result = require_consent(consent)
            .and_then(|()| parse_system_check_report_json(raw))
            .and_then(preview_with_summary);
        self.replace_report(result)
    }

    pub fn load_file(
        &mut self,
        consent: SystemCheckConsentStage,
        path: &Path,
    ) -> Result<(), String> {
        let result = require_consent(consent)
            .and_then(|()| load_report_from_path(path))
            .and_then(preview_with_summary);
        self.replace_report(result)
    }

    pub fn load_from_ui(&mut self, ui: &SystemCheckUiState) -> Result<(), String> {
        let result = if ui.running {
            Err("System Check is still running.".to_string())
        } else {
            ui.build_pre_export_preview().and_then(|preview| {
                ui.summary
                    .clone()
                    .map(|summary| (preview, summary))
                    .ok_or_else(|| "no System Check report available to preview".to_string())
            })
        };
        self.replace_report(result)
    }

    pub fn set_layout(&mut self, scale_percent: u16, theme: Option<Theme>) {
        self.layout = SystemCheckLayoutMetrics::for_scale(scale_percent, theme);
    }

    fn export_disabled_reason(&self) -> Option<&'static str> {
        if self.closed {
            return Some("The System Check window is closed.");
        }
        match &self.preview {
            None => Some("No System Check report is available to export."),
            Some(preview) if !preview.pii_scrubbed => {
                Some("This report has not had its private data removed.")
            }
            Some(preview) => match preview.trust_ack {
                ExportTrustAckState::Unacknowledged => {
                    Some("Acknowledge the privacy notice to enable Export.")
                }
                ExportTrustAckState::Declined => {
                    Some("Export is disabled because you declined the privacy notice.")
                }
                ExportTrustAckState::Acknowledged => {
                    if preview.can_export() {
                        None
                    } else {
                        Some("This report cannot be exported.")
                    }
                }
            },
        }
    }

    fn move_selection(&mut self, forward: bool) {
        let all = HardwareSubsystem::ALL;
        let index = all
            .iter()
            .position(|subsystem| *subsystem == self.selected)
            .unwrap_or(0);
        let next = if forward {
            index.saturating_add(1)
        } else {
            index.saturating_sub(1)
        };
        if let Some(subsystem) = all.get(next) {
            self.selected = *subsystem;
        }
    }

    /// Apply a pointer or keyboard action. Only an allowed Export action returns
    /// summary text, and the caller receives it locally for manual review.
    pub fn dispatch(&mut self, event: SystemCheckViewEvent) -> Result<Option<String>, String> {
        if self.closed {
            return Err("The System Check window is closed.".to_string());
        }
        match event {
            SystemCheckViewEvent::Close => {
                self.clear_report();
                self.closed = true;
                Ok(None)
            }
            SystemCheckViewEvent::Export => {
                if let Some(reason) = self.export_disabled_reason() {
                    return Err(reason.to_string());
                }
                let Some(preview) = &self.preview else {
                    return Err("No System Check report is available to export.".to_string());
                };
                let summary = preview.render_plain_language_export_summary()?;
                self.exported_summary = Some(summary.clone());
                Ok(Some(summary))
            }
            SystemCheckViewEvent::AcknowledgeTrustNotice
            | SystemCheckViewEvent::DeclineTrustNotice
            | SystemCheckViewEvent::ResetTrustNotice => {
                let Some(preview) = self.preview.as_mut() else {
                    return Err("No System Check report is available to review.".to_string());
                };
                match event {
                    SystemCheckViewEvent::AcknowledgeTrustNotice => {
                        preview.acknowledge_trust_notice()
                    }
                    SystemCheckViewEvent::DeclineTrustNotice => {
                        preview.decline_trust_notice();
                        self.exported_summary = None;
                    }
                    _ => {
                        preview.reset_trust_notice();
                        self.exported_summary = None;
                    }
                }
                Ok(None)
            }
            SystemCheckViewEvent::SelectSubsystem(subsystem) => {
                if self.preview.is_some() {
                    self.selected = subsystem;
                }
                Ok(None)
            }
            SystemCheckViewEvent::NextSubsystem => {
                if self.preview.is_some() {
                    self.move_selection(true);
                }
                Ok(None)
            }
            SystemCheckViewEvent::PreviousSubsystem => {
                if self.preview.is_some() {
                    self.move_selection(false);
                }
                Ok(None)
            }
        }
    }

    pub fn snapshot(&self) -> SystemCheckViewSnapshot {
        let reason = self.export_disabled_reason();
        let export_action = ExportActionView {
            label: "Export Summary",
            enabled: reason.is_none(),
            disabled_reason: reason,
        };

        let mut subsystems = Vec::new();
        let mut overall = None;
        let mut location = String::new();
        let mut headline = if self.closed {
            "System Check is closed.".to_string()
        } else {
            "No System Check report is available yet.".to_string()
        };
        let mut trust_state = ExportTrustAckState::Unacknowledged;

        if let Some(preview) = &self.preview {
            let mut combined = preview.overall;
            for subsystem in HardwareSubsystem::ALL {
                let (verdict, detail) = match preview.badge_for(subsystem) {
                    Some(badge) => (badge.verdict, badge.summary_note.clone()),
                    None => (
                        CheckVerdict::Warn,
                        "No checks reported for this subsystem.".to_string(),
                    ),
                };
                let kernel_log_counts: Vec<String> = if self.closed {
                    Vec::new()
                } else {
                    self.comparison_source
                        .as_ref()
                        .map(|summary| {
                            summary
                                .kernel_log_counts
                                .iter()
                                .filter(|(target, _)| *target == subsystem)
                                .map(|(_, line)| line.clone())
                                .collect()
                        })
                        .unwrap_or_default()
                };
                let verdict = if kernel_log_counts.is_empty() {
                    verdict
                } else {
                    worst(verdict, CheckVerdict::Warn)
                };
                let partial = !self.closed
                    && self
                        .comparison_source
                        .as_ref()
                        .is_some_and(|summary| summary.kernel_log_collection.partial);
                let mark_partial = |line: String| {
                    let is_count = (line.starts_with("Kernel log errors reported: ")
                        || line
                            .split_once(" kernel log errors: ")
                            .is_some_and(|(name, _)| {
                                matches!(name, "Storage" | "Bluetooth" | "USB" | "Firmware")
                            }))
                        && line.rsplit_once(": ").is_some_and(|(_, count)| {
                            !count.is_empty() && count.bytes().all(|b| b.is_ascii_digit())
                        });
                    if partial && is_count {
                        format!("{line} (partial)")
                    } else {
                        line
                    }
                };
                let kernel_log_counts: Vec<String> =
                    kernel_log_counts.into_iter().map(&mark_partial).collect();
                let detail = mark_partial(detail);
                let detail = if !kernel_log_counts.is_empty()
                    && detail == "No checks reported for this subsystem."
                {
                    String::new()
                } else {
                    detail
                };
                let mut accessible_name = format!(
                    "{}: {}. {}",
                    subsystem.label(),
                    verdict_word(verdict),
                    detail
                );
                for line in &kernel_log_counts {
                    accessible_name.push(' ');
                    accessible_name.push_str(line);
                    accessible_name.push('.');
                }
                combined = worst(combined, verdict);
                subsystems.push(SubsystemViewRow {
                    subsystem,
                    label: subsystem.label(),
                    verdict,
                    badge: verdict.as_badge_label(),
                    accessible_name,
                    detail,
                    kernel_log_counts,
                    selected: self.selected == subsystem,
                });
            }
            overall = Some(combined);
            headline = match combined {
                CheckVerdict::Pass => "All checks passed.".to_string(),
                CheckVerdict::Warn => {
                    "Some checks need attention or have not been reported.".to_string()
                }
                CheckVerdict::Fail => {
                    if subsystems
                        .iter()
                        .any(|row| row.verdict == CheckVerdict::Fail)
                    {
                        "Some checks failed. Review the results below.".to_string()
                    } else {
                        failed_outside_cards_headline(&preview.remediation_hints)
                    }
                }
            };
            if combined == CheckVerdict::Warn
                && preview.warn_count == 0
                && subsystems
                    .iter()
                    .all(|row| row.verdict == CheckVerdict::Pass)
                && preview
                    .boot_information
                    .as_ref()
                    .is_some_and(|boot| boot.badge == "UNKNOWN")
            {
                headline = "Some system information is unknown.".to_string();
            }
            location = format!(
                "{} — {}",
                preview.destination.plain_english_label(),
                preview.report_path
            );
            trust_state = preview.trust_ack;
        }

        let status = match trust_state {
            ExportTrustAckState::Unacknowledged => "Privacy notice not acknowledged.",
            ExportTrustAckState::Acknowledged => "Privacy notice acknowledged.",
            ExportTrustAckState::Declined => "Privacy notice declined.",
        };

        SystemCheckViewSnapshot {
            kernel_log_collection: if self.closed || self.preview.is_none() {
                Vec::new()
            } else {
                self.comparison_source
                    .as_ref()
                    .map(|summary| summary.kernel_log_collection.lines.clone())
                    .unwrap_or_default()
            },
            firmware_pci_inventory: if self.closed || self.preview.is_none() {
                Vec::new()
            } else {
                self.comparison_source
                    .as_ref()
                    .map(|summary| summary.firmware_pci_inventory.clone())
                    .unwrap_or_default()
            },
            thermal_power_inventory: if self.closed || self.preview.is_none() {
                Vec::new()
            } else {
                self.comparison_source
                    .as_ref()
                    .map(|summary| summary.thermal_power_inventory.clone())
                    .unwrap_or_default()
            },
            hardware_diagnostics: if self.closed || self.preview.is_none() {
                Vec::new()
            } else {
                self.comparison_source
                    .as_ref()
                    .map(|summary| summary.hardware_diagnostics.clone())
                    .unwrap_or_default()
            },
            peripheral_summary: if self.closed {
                Vec::new()
            } else {
                self.comparison_source
                    .as_ref()
                    .map(|summary| summary.peripheral_summary.clone())
                    .unwrap_or_default()
            },
            driver_readiness: self
                .preview
                .as_ref()
                .map(|preview| preview.driver_readiness.clone())
                .unwrap_or(None),
            title: "WCOS System Check",
            headline,
            overall,
            location,
            subsystems,
            trust_notice: TrustNoticeView {
                title: PRE_EXPORT_TRUST_NOTICE_TITLE.to_string(),
                points: PRE_EXPORT_TRUST_POINTS
                    .iter()
                    .map(|point| (*point).to_string())
                    .collect(),
                state: trust_state,
                status,
                acknowledge_label: "I understand",
                decline_label: "Don't export",
                controls_enabled: self.preview.is_some() && !self.closed,
            },
            export_action,
            exported_summary: self.exported_summary.clone(),
            remediation_hints: self
                .preview
                .as_ref()
                .map(|preview| preview.remediation_hints.clone())
                .unwrap_or_default(),
            error: self.error.clone(),
            closed: self.closed,
            layout: self.layout,
        }
    }
}

fn preview_with_summary(
    summary: SystemCheckSummary,
) -> Result<(PreExportPreview, SystemCheckSummary), String> {
    PreExportPreview::from_summary(&summary).map(|preview| (preview, summary))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComparisonRow {
    pub label: String,
    pub saved: std::borrow::Cow<'static, str>,
    pub current: std::borrow::Cow<'static, str>,
    pub change: &'static str,
    pub usb_interface: bool,
}

impl ComparisonRow {
    pub fn display_text(&self) -> String {
        format!(
            "{}: saved {}, current {} — {}",
            self.label, self.saved, self.current, self.change
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemCheckComparison {
    pub overall: ComparisonRow,
    pub checks: Vec<ComparisonRow>,
}

fn comparison_row(
    label: String,
    saved: Option<CheckVerdict>,
    current: Option<CheckVerdict>,
) -> ComparisonRow {
    let word = |v: Option<CheckVerdict>| v.map(verdict_word).unwrap_or("Unknown");
    let change = match (saved, current) {
        (Some(a), Some(b)) if a == b => "Unchanged",
        (Some(_), Some(_)) => "Changed",
        _ => "Unknown",
    };
    ComparisonRow {
        label,
        saved: std::borrow::Cow::Borrowed(word(saved)),
        current: std::borrow::Cow::Borrowed(word(current)),
        change,
        usb_interface: false,
    }
}

type UsbKey = (String, String, String, String);
type UsbGroups = std::collections::BTreeMap<UsbKey, Vec<Option<String>>>;

fn usb_groups(devices: &[crate::system_check::UsbInterfaceDriver]) -> UsbGroups {
    let mut groups = UsbGroups::new();
    for device in devices {
        groups
            .entry((
                device.vendor.clone(),
                device.product.clone(),
                device.interface.clone(),
                device.interface_class.clone(),
            ))
            .or_default()
            .push(device.driver.clone());
    }
    for drivers in groups.values_mut() {
        drivers.sort();
    }
    groups
}

fn usb_driver_text(driver: &Option<String>) -> std::borrow::Cow<'static, str> {
    match driver {
        Some(driver) => std::borrow::Cow::Owned(driver.clone()),
        None => std::borrow::Cow::Borrowed("No driver"),
    }
}

fn usb_comparison_rows(
    saved: &SystemCheckSummary,
    current: &SystemCheckSummary,
) -> Vec<ComparisonRow> {
    device_comparison_rows(
        saved.usb_interface_drivers.as_deref(),
        current.usb_interface_drivers.as_deref(),
        DeviceKind::Usb,
    )
}

fn pci_comparison_rows(
    saved: &SystemCheckSummary,
    current: &SystemCheckSummary,
) -> Vec<ComparisonRow> {
    let convert = |summary: &SystemCheckSummary| {
        summary.pci_device_drivers.as_ref().map(|devices| {
            devices
                .iter()
                .map(|device| crate::system_check::UsbInterfaceDriver {
                    vendor: device.vendor.clone(),
                    product: device.device.clone(),
                    interface: device.subsystem.clone(),
                    interface_class: String::new(),
                    driver: device.driver.clone(),
                })
                .collect::<Vec<_>>()
        })
    };
    device_comparison_rows(
        convert(saved).as_deref(),
        convert(current).as_deref(),
        DeviceKind::Pci,
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DeviceKind {
    Usb,
    Pci,
    Audio,
    Webcam,
    Input,
    Bluetooth,
}

fn audio_comparison_rows(
    saved: &SystemCheckSummary,
    current: &SystemCheckSummary,
) -> Vec<ComparisonRow> {
    let convert = |summary: &SystemCheckSummary| {
        summary.audio_card_drivers.as_ref().map(|cards| {
            cards
                .iter()
                .map(|card| {
                    let number = card.card.strip_prefix("card").unwrap_or(&card.card);
                    crate::system_check::UsbInterfaceDriver {
                        vendor: format!("{:02}{}", number.len(), number),
                        product: number.to_string(),
                        interface: String::new(),
                        interface_class: String::new(),
                        driver: card.driver.clone(),
                    }
                })
                .collect::<Vec<_>>()
        })
    };
    device_comparison_rows(
        convert(saved).as_deref(),
        convert(current).as_deref(),
        DeviceKind::Audio,
    )
}

fn webcam_comparison_rows(
    saved: &SystemCheckSummary,
    current: &SystemCheckSummary,
) -> Vec<ComparisonRow> {
    let convert = |summary: &SystemCheckSummary| {
        summary.webcam_drivers.as_ref().map(|devices| {
            devices
                .iter()
                .map(|device| crate::system_check::UsbInterfaceDriver {
                    vendor: format!("{:02}{}", device.video.len(), device.video),
                    product: device.video.clone(),
                    interface: String::new(),
                    interface_class: String::new(),
                    driver: device.driver.clone(),
                })
                .collect::<Vec<_>>()
        })
    };
    device_comparison_rows(
        convert(saved).as_deref(),
        convert(current).as_deref(),
        DeviceKind::Webcam,
    )
}

fn input_device_comparison_rows(
    saved: &SystemCheckSummary,
    current: &SystemCheckSummary,
) -> Vec<ComparisonRow> {
    let convert = |summary: &SystemCheckSummary| {
        summary.input_device_drivers.as_ref().map(|devices| {
            devices
                .iter()
                .map(|device| crate::system_check::UsbInterfaceDriver {
                    vendor: format!("{:02}{}", device.video.len(), device.video),
                    product: device.video.clone(),
                    interface: String::new(),
                    interface_class: String::new(),
                    driver: device.driver.clone(),
                })
                .collect::<Vec<_>>()
        })
    };
    device_comparison_rows(
        convert(saved).as_deref(),
        convert(current).as_deref(),
        DeviceKind::Input,
    )
}

fn display_connector_text(
    connector: &crate::system_check::DisplayConnector,
) -> std::borrow::Cow<'static, str> {
    use std::borrow::Cow;
    let status = match connector.status.as_deref() {
        Some("connected") => "Connected",
        Some("disconnected") => "Disconnected",
        _ => "Unknown",
    };
    match (connector.status.is_some(), connector.enabled) {
        (false, None) => Cow::Borrowed("Unknown"),
        (_, Some(true)) => Cow::Owned(format!("{status}, enabled")),
        (_, Some(false)) => Cow::Owned(format!("{status}, disabled")),
        (true, None) => Cow::Owned(format!("{status}, enabled state unknown")),
    }
}

fn display_sort_key(name: &str) -> Vec<(bool, usize, String)> {
    let mut result = Vec::new();
    let mut chunk = String::new();
    let mut numeric = false;
    let mut flush = |chunk: &mut String, numeric: bool| {
        if chunk.is_empty() {
            return;
        }
        if numeric {
            let trimmed = chunk.trim_start_matches('0').to_string();
            result.push((false, trimmed.len(), trimmed));
        } else {
            result.push((true, 0, chunk.clone()));
        }
        chunk.clear();
    };
    for c in name.chars() {
        let digit = c.is_ascii_digit();
        if digit != numeric {
            flush(&mut chunk, numeric);
            numeric = digit;
        }
        chunk.push(c);
    }
    flush(&mut chunk, numeric);
    result
}

fn display_comparison_rows(
    saved: &SystemCheckSummary,
    current: &SystemCheckSummary,
) -> Vec<ComparisonRow> {
    use std::borrow::Cow;
    use std::collections::{BTreeMap, BTreeSet};
    let collect = |summary: &'_ SystemCheckSummary| -> BTreeMap<String, crate::system_check::DisplayConnector> {
        summary
            .display_connectors
            .iter()
            .flatten()
            .map(|c| (c.connector.clone(), c.clone()))
            .collect()
    };
    let left = collect(saved);
    let right = collect(current);
    let saved_known = saved.display_connectors.is_some();
    let current_known = current.display_connectors.is_some();
    let mut names: Vec<&String> = left
        .keys()
        .chain(right.keys())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    names.sort_by(|a, b| {
        display_sort_key(a)
            .cmp(&display_sort_key(b))
            .then_with(|| a.cmp(b))
    });
    if names.is_empty() {
        let value = |known| {
            Cow::Borrowed(if known {
                "No display connectors detected"
            } else {
                "Unknown"
            })
        };
        return vec![ComparisonRow {
            label: "Display connectors".to_string(),
            saved: value(saved_known),
            current: value(current_known),
            change: if saved_known && current_known {
                "Unchanged"
            } else {
                "Unknown"
            },
            usb_interface: true,
        }];
    }
    let side = |known: bool, connector: Option<&crate::system_check::DisplayConnector>| {
        if !known {
            Cow::Borrowed("Unknown")
        } else {
            connector
                .map(display_connector_text)
                .unwrap_or(Cow::Borrowed("Not present"))
        }
    };
    names
        .into_iter()
        .map(|name| {
            let a = left.get(name);
            let b = right.get(name);
            let change = if !saved_known || !current_known {
                "Unknown"
            } else {
                match (a, b) {
                    (Some(x), Some(y)) => {
                        let status_changed = matches!(
                            (&x.status, &y.status),
                            (Some(before), Some(after)) if before != after
                        );
                        let enabled_changed = matches!(
                            (x.enabled, y.enabled),
                            (Some(before), Some(after)) if before != after
                        );
                        if status_changed || enabled_changed {
                            "Changed"
                        } else if [x, y]
                            .iter()
                            .any(|c| c.status.is_none() || c.enabled.is_none())
                        {
                            "Unknown"
                        } else {
                            "Unchanged"
                        }
                    }
                    _ => "Changed",
                }
            };
            ComparisonRow {
                label: format!("Display {name}"),
                saved: side(saved_known, a),
                current: side(current_known, b),
                change,
                usb_interface: true,
            }
        })
        .collect()
}

fn bluetooth_comparison_rows(
    saved: &SystemCheckSummary,
    current: &SystemCheckSummary,
) -> Vec<ComparisonRow> {
    let convert = |summary: &SystemCheckSummary| {
        summary.bluetooth_drivers.as_ref().map(|devices| {
            devices
                .iter()
                .map(|device| crate::system_check::UsbInterfaceDriver {
                    vendor: format!("{:02}{}", device.video.len(), device.video),
                    product: device.video.clone(),
                    interface: String::new(),
                    interface_class: String::new(),
                    driver: device.driver.clone(),
                })
                .collect::<Vec<_>>()
        })
    };
    device_comparison_rows(
        convert(saved).as_deref(),
        convert(current).as_deref(),
        DeviceKind::Bluetooth,
    )
}

fn network_comparison_rows(
    saved: &SystemCheckSummary,
    current: &SystemCheckSummary,
) -> Vec<ComparisonRow> {
    private_device_comparison_rows(saved, current, false)
}

fn storage_comparison_rows(
    saved: &SystemCheckSummary,
    current: &SystemCheckSummary,
) -> Vec<ComparisonRow> {
    private_device_comparison_rows(saved, current, true)
}

fn private_device_comparison_rows(
    saved: &SystemCheckSummary,
    current: &SystemCheckSummary,
    storage: bool,
) -> Vec<ComparisonRow> {
    let devices =
        |summary: &'_ SystemCheckSummary| -> Option<Vec<crate::system_check::PeripheralDriver>> {
            if storage {
                summary.storage_device_drivers.clone()
            } else {
                summary.network_interface_drivers.clone()
            }
        };
    let saved_devices = devices(saved);
    let current_devices = devices(current);
    use std::borrow::Cow;
    use std::collections::{BTreeMap, BTreeSet};
    let collect = |devices: &Option<Vec<crate::system_check::PeripheralDriver>>| -> BTreeMap<String, Option<String>> {
        devices
            .iter()
            .flatten()
            .map(|d| (d.video.clone(), d.driver.clone()))
            .collect()
    };
    let left = collect(&saved_devices);
    let right = collect(&current_devices);
    let saved_known = saved_devices.is_some();
    let current_known = current_devices.is_some();
    let mut names: Vec<&String> = left
        .keys()
        .chain(right.keys())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    names.sort_by(|a, b| {
        display_sort_key(a)
            .cmp(&display_sort_key(b))
            .then_with(|| a.cmp(b))
    });
    if names.is_empty() {
        let value = |known| {
            Cow::Borrowed(if known {
                if storage {
                    "No storage devices detected"
                } else {
                    "No network interfaces detected"
                }
            } else {
                "Unknown"
            })
        };
        return vec![ComparisonRow {
            label: if storage {
                "Storage device drivers"
            } else {
                "Network interface drivers"
            }
            .to_string(),
            saved: value(saved_known),
            current: value(current_known),
            change: if saved_known && current_known {
                "Unchanged"
            } else {
                "Unknown"
            },
            usb_interface: true,
        }];
    }
    let private: Vec<&str> = if storage {
        saved
            .storage_private_values
            .iter()
            .chain(current.storage_private_values.iter())
            .map(String::as_str)
            .collect()
    } else {
        saved
            .network_private_values
            .iter()
            .chain(current.network_private_values.iter())
            .map(String::as_str)
            .collect()
    };
    let hidden = |value: &str| {
        if storage {
            crate::system_check::storage_text_is_private(value, &private)
        } else {
            crate::system_check::network_text_is_private(value, &private)
        }
    };
    let side = |known: bool, driver: Option<&Option<String>>| -> Cow<'static, str> {
        if !known {
            Cow::Borrowed("Unknown")
        } else {
            match driver {
                None => Cow::Borrowed("Not present"),
                Some(None) => Cow::Borrowed("No driver"),
                Some(Some(driver)) if hidden(driver) => Cow::Borrowed("Redacted"),
                Some(Some(driver)) => Cow::Owned(driver.clone()),
            }
        }
    };
    let mut redacted = 0usize;
    names
        .into_iter()
        .map(|name| {
            let a = left.get(name);
            let b = right.get(name);
            let kind = if storage {
                "Storage device"
            } else {
                "Network interface"
            };
            let label = if hidden(name) {
                redacted = redacted.saturating_add(1);
                format!("{kind} (redacted {redacted})")
            } else {
                format!("{kind} {name}")
            };
            ComparisonRow {
                label,
                saved: side(saved_known, a),
                current: side(current_known, b),
                change: if !saved_known || !current_known {
                    "Unknown"
                } else if a == b {
                    "Unchanged"
                } else {
                    "Changed"
                },
                usb_interface: true,
            }
        })
        .collect()
}

fn device_comparison_rows(
    saved: Option<&[crate::system_check::UsbInterfaceDriver]>,
    current: Option<&[crate::system_check::UsbInterfaceDriver]>,
    kind: DeviceKind,
) -> Vec<ComparisonRow> {
    use std::borrow::Cow;
    let left = usb_groups(saved.unwrap_or(&[]));
    let right = usb_groups(current.unwrap_or(&[]));
    let keys: std::collections::BTreeSet<&UsbKey> = left.keys().chain(right.keys()).collect();
    let saved_known = saved.is_some();
    let current_known = current.is_some();
    let mut rows = Vec::new();
    let mut push = |label: String, before: Cow<'static, str>, after: Cow<'static, str>, change| {
        rows.push(ComparisonRow {
            label,
            saved: before,
            current: after,
            change,
            usb_interface: true,
        });
    };
    if keys.is_empty() {
        let (title, empty) = match kind {
            DeviceKind::Usb => ("USB interface drivers", "No USB interfaces"),
            DeviceKind::Pci => ("PCI device drivers", "No PCI devices"),
            DeviceKind::Audio => ("Audio card drivers", "No audio cards"),
            DeviceKind::Webcam => ("Webcam drivers", "No webcams detected"),
            DeviceKind::Input => ("Input device drivers", "No input devices detected"),
            DeviceKind::Bluetooth => (
                "Bluetooth adapter drivers",
                "No Bluetooth adapters detected",
            ),
        };
        let value = |known| Cow::Borrowed(if known { empty } else { "Unknown" });
        push(
            title.to_string(),
            value(saved_known),
            value(current_known),
            if saved_known && current_known {
                "Unchanged"
            } else {
                "Unknown"
            },
        );
        return rows;
    }
    for key in &keys {
        let (vendor, product, interface, class) = *key;
        let mut label = match kind {
            DeviceKind::Usb => {
                format!("USB vendor {vendor}, product {product}, interface {interface}")
            }
            DeviceKind::Pci => format!("PCI {interface}, vendor {vendor}, device {product}"),
            DeviceKind::Audio => format!("Audio card {product}"),
            DeviceKind::Webcam => format!("Webcam {product}"),
            DeviceKind::Input => format!("Input device {product}"),
            DeviceKind::Bluetooth => format!("Bluetooth {product}"),
        };
        let ambiguous = keys.iter().any(|other| {
            *other != *key && other.0 == *vendor && other.1 == *product && other.2 == *interface
        });
        if ambiguous {
            label.push_str(&format!(", class {class}"));
        }
        let mut before = left.get(*key).cloned().unwrap_or_default();
        let mut after = right.get(*key).cloned().unwrap_or_default();
        if !saved_known || !current_known {
            let known = if saved_known { &before } else { &after };
            for driver in known {
                let shown = usb_driver_text(driver);
                push(
                    label.clone(),
                    if saved_known {
                        shown.clone()
                    } else {
                        Cow::Borrowed("Unknown")
                    },
                    if current_known {
                        shown
                    } else {
                        Cow::Borrowed("Unknown")
                    },
                    "Unknown",
                );
            }
            continue;
        }
        let mut unmatched = Vec::new();
        for driver in before.drain(..) {
            if let Some(index) = after.iter().position(|other| *other == driver) {
                after.remove(index);
                push(
                    label.clone(),
                    usb_driver_text(&driver),
                    usb_driver_text(&driver),
                    "Unchanged",
                );
            } else {
                unmatched.push(driver);
            }
        }
        for index in 0..unmatched.len().max(after.len()) {
            let shown = |drivers: &[Option<String>]| {
                drivers
                    .get(index)
                    .map(usb_driver_text)
                    .unwrap_or(Cow::Borrowed("Not present"))
            };
            push(label.clone(), shown(&unmatched), shown(&after), "Changed");
        }
    }
    rows
}

fn comparison_key(item: &crate::system_check::SystemCheckItem) -> (String, String) {
    // Several hardware details can share an identifier, so distinguish them by title.
    if item.id.ends_with("-details") {
        (item.id.clone(), item.title.clone())
    } else {
        (item.id.clone(), String::new())
    }
}

fn comparison_verdict(
    summary: &SystemCheckSummary,
    key: &(String, String),
) -> Option<CheckVerdict> {
    let mut matches = summary
        .items
        .iter()
        .enumerate()
        .filter(|(_, item)| comparison_key(item) == *key);
    let (index, item) = matches.next()?;
    if matches.next().is_some()
        || summary.skipped_items.contains(&index)
        || item.is_unknown_boot_information()
    {
        return None;
    }
    Some(item.verdict)
}

fn comparison_overall(summary: &SystemCheckSummary) -> Option<CheckVerdict> {
    if summary.overall == CheckVerdict::Fail {
        return Some(CheckVerdict::Fail);
    }
    if summary.items.is_empty() || !summary.skipped_items.is_empty() {
        return None;
    }
    if summary.warn_count == 0
        && summary
            .items
            .iter()
            .any(|item| item.is_unknown_boot_information())
    {
        return None;
    }
    Some(summary.overall)
}

fn compare_summaries(
    saved: &SystemCheckSummary,
    current: &SystemCheckSummary,
) -> SystemCheckComparison {
    let mut keys = Vec::new();
    let mut checks = Vec::new();
    for item in current.items.iter().chain(saved.items.iter()) {
        let key = comparison_key(item);
        if keys.contains(&key) {
            continue;
        }
        let title = crate::text::clean(&crate::text::scrub_user_path(&item.title), 96);
        let id = crate::text::clean(&crate::text::scrub_user_path(&item.id), 64);
        let label = if title == id || title.trim().is_empty() {
            id
        } else {
            format!("{title} ({id})")
        };
        checks.push(comparison_row(
            label,
            comparison_verdict(saved, &key),
            comparison_verdict(current, &key),
        ));
        keys.push(key);
    }
    // Device driver bindings are informational and do not affect the overall status.
    checks.extend(usb_comparison_rows(saved, current));
    checks.extend(pci_comparison_rows(saved, current));
    checks.extend(audio_comparison_rows(saved, current));
    checks.extend(webcam_comparison_rows(saved, current));
    checks.extend(input_device_comparison_rows(saved, current));
    checks.extend(display_comparison_rows(saved, current));
    checks.extend(bluetooth_comparison_rows(saved, current));
    checks.extend(network_comparison_rows(saved, current));
    checks.extend(storage_comparison_rows(saved, current));
    SystemCheckComparison {
        overall: comparison_row(
            "Overall status".to_string(),
            comparison_overall(saved),
            comparison_overall(current),
        ),
        checks,
    }
}

impl SystemCheckViewModel {
    pub fn can_compare(&self, consent: SystemCheckConsentStage) -> bool {
        consent == SystemCheckConsentStage::Confirmed
            && !self.closed
            && self.preview.is_some()
            && self.comparison_source.is_some()
    }

    pub fn report_revision(&self) -> u64 {
        self.report_revision
    }

    pub fn comparison(&self) -> Option<&SystemCheckComparison> {
        self.comparison.as_ref()
    }

    pub fn comparison_message(&self) -> &str {
        &self.comparison_message
    }

    /// Compare a local saved report without replacing the current report or
    /// changing its export consent. `None` means the user cancelled.
    pub fn compare_saved(
        &mut self,
        consent: SystemCheckConsentStage,
        path: Option<&Path>,
    ) -> Result<(), String> {
        require_consent(consent)?;
        if !self.can_compare(consent) {
            return Err("No System Check report is available to compare.".to_string());
        }
        let Some(path) = path else {
            return Ok(());
        };
        let loaded = load_report_from_path(path).and_then(|saved| {
            PreExportPreview::from_summary(&saved)?;
            Ok(saved)
        });
        match loaded {
            Ok(saved) => {
                let Some(current) = self.comparison_source.as_ref() else {
                    return Err("No System Check report is available to compare.".to_string());
                };
                self.comparison = Some(compare_summaries(&saved, current));
                self.comparison_filter = ComparisonFilter::All;
                self.comparison_search.clear();
                self.comparison_message.clear();
                Ok(())
            }
            Err(_) => {
                self.comparison = None;
                self.comparison_filter = ComparisonFilter::All;
                self.comparison_search.clear();
                let message = "The chosen file could not be read as a System Check report. The current report is unchanged.".to_string();
                self.comparison_message = message.clone();
                Err(message)
            }
        }
    }

    pub fn hide_comparison(&mut self) {
        self.comparison = None;
        self.comparison_message.clear();
        self.comparison_filter = ComparisonFilter::All;
        self.comparison_search.clear();
    }

    pub fn comparison_filter(&self) -> ComparisonFilter {
        self.comparison_filter
    }

    /// Change only which comparison rows are displayed.
    pub fn set_comparison_filter(
        &mut self,
        consent: SystemCheckConsentStage,
        filter: ComparisonFilter,
    ) -> Result<(), String> {
        require_consent(consent)?;
        if !self.can_compare(consent) || self.comparison.is_none() {
            return Err("No System Check comparison is available to filter.".to_string());
        }
        self.comparison_filter = filter;
        Ok(())
    }

    pub fn visible_comparison_checks(&self) -> Vec<&ComparisonRow> {
        let query = self.comparison_search.to_lowercase();
        let terms: Vec<&str> = query.split_whitespace().collect();
        self.comparison
            .as_ref()
            .map(|comparison| {
                comparison
                    .checks
                    .iter()
                    .filter(|row| {
                        if !self.comparison_filter.matches(row) {
                            return false;
                        }
                        let label = if row.usb_interface {
                            format!("{} {} {}", row.label, row.saved, row.current).to_lowercase()
                        } else {
                            row.label.to_lowercase()
                        };
                        terms.iter().all(|term| label.contains(term))
                    })
                    .collect()
            })
            .unwrap_or_default()
    }
}

impl SystemCheckViewModel {
    pub fn comparison_search(&self) -> &str {
        &self.comparison_search
    }

    /// Search displayed check names and identifiers, plus USB driver names.
    pub fn set_comparison_search(
        &mut self,
        consent: SystemCheckConsentStage,
        query: &str,
    ) -> Result<(), String> {
        require_consent(consent)?;
        if !self.can_compare(consent) || self.comparison.is_none() {
            return Err("No System Check comparison is available to search.".to_string());
        }
        self.comparison_search = query.chars().take(256).collect();
        Ok(())
    }

    pub fn comparison_empty_message(&self) -> &'static str {
        if self.comparison_search.trim().is_empty() {
            self.comparison_filter.empty_message()
        } else {
            match self.comparison_filter {
                ComparisonFilter::All => "No checks match this search.",
                ComparisonFilter::Changed => "No changed checks match this search.",
                ComparisonFilter::Unknown => "No unknown checks match this search.",
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ComparisonFilter {
    #[default]
    All,
    Changed,
    Unknown,
}

impl ComparisonFilter {
    pub const ALL: [Self; 3] = [Self::All, Self::Changed, Self::Unknown];

    pub fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Changed => "Changed",
            Self::Unknown => "Unknown",
        }
    }

    fn matches(self, row: &ComparisonRow) -> bool {
        match self {
            Self::All => true,
            Self::Changed => row.change == "Changed",
            Self::Unknown => row.change == "Unknown",
        }
    }

    pub fn empty_message(self) -> &'static str {
        match self {
            Self::All => "There are no individual checks to compare.",
            Self::Changed => "No changed checks match this filter.",
            Self::Unknown => "No unknown checks match this filter.",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPORT: &str = r#"{
        "schema": "wcos-system-check-v1",
        "pii_scrubbed": true,
        "telemetry_enabled": false,
        "report_path": "/home/tester/Desktop/wcos-system-check-test",
        "checks": [
            {"id": "gpu", "category": "Hardware", "title": "Graphics", "status": "pass", "detail": "Graphics ready"},
            {"id": "wifi", "category": "Hardware", "title": "Wi-Fi", "status": "warn", "detail": "Firmware missing"},
            {"id": "audio", "category": "Hardware", "title": "Audio", "status": "fail", "detail": "No audio device"},
            {"id": "storage", "category": "Hardware", "title": "Storage", "status": "pass", "detail": "Disk ready"},
            {"id": "input", "category": "Hardware", "title": "Input", "status": "pass", "detail": "Keyboard ready"},
            {"id": "acpi", "category": "Hardware", "title": "ACPI", "status": "pass", "detail": "Sleep ready"}
        ]
    }"#;

    fn loaded() -> SystemCheckViewModel {
        let mut view = SystemCheckViewModel::default();
        view.load_json(SystemCheckConsentStage::Confirmed, REPORT)
            .unwrap();
        view
    }

    #[test]
    fn view_shows_six_badges_trust_notice_and_scrubbed_location() {
        let view = loaded();
        let snap = view.snapshot();
        let rows: Vec<_> = snap
            .subsystems
            .iter()
            .map(|row| (row.label, row.badge))
            .collect();
        assert_eq!(
            rows,
            vec![
                ("GPU", "PASS"),
                ("Wi-Fi/Ethernet", "WARN"),
                ("Audio", "FAIL"),
                ("Storage", "PASS"),
                ("Input", "PASS"),
                ("ACPI", "PASS"),
            ]
        );
        assert_eq!(snap.overall, Some(CheckVerdict::Fail));
        assert!(snap.subsystems[2]
            .accessible_name
            .contains("Audio: Failed."));
        assert_eq!(snap.trust_notice.points.len(), 3);
        assert!(snap.trust_notice.points[0].contains("scrubbed locally"));
        assert!(snap.trust_notice.points[1].contains("stored locally"));
        assert!(snap.trust_notice.points[2].contains("manual only"));
        assert_eq!(snap.trust_notice.state, ExportTrustAckState::Unacknowledged);
        assert!(!snap.export_action.enabled);
        assert!(!snap.location.contains("tester"));
        assert!(snap.exported_summary.is_none());
    }

    #[test]
    fn export_requires_acknowledgement_and_revocation_disables_it() {
        let mut view = loaded();
        assert!(view.dispatch(SystemCheckViewEvent::Export).is_err());

        view.dispatch(SystemCheckViewEvent::DeclineTrustNotice)
            .unwrap();
        let declined = view.snapshot();
        assert!(!declined.export_action.enabled);
        assert!(declined
            .export_action
            .disabled_reason
            .unwrap()
            .contains("declined"));
        assert!(view.dispatch(SystemCheckViewEvent::Export).is_err());

        view.dispatch(SystemCheckViewEvent::AcknowledgeTrustNotice)
            .unwrap();
        assert!(view.snapshot().export_action.enabled);
        assert!(view.snapshot().exported_summary.is_none());
        let first = view
            .dispatch(SystemCheckViewEvent::Export)
            .unwrap()
            .unwrap();
        let second = view
            .dispatch(SystemCheckViewEvent::Export)
            .unwrap()
            .unwrap();
        assert_eq!(first, second);
        assert!(first.contains("- Audio: [FAIL] No audio device"));
        assert!(!first.contains("tester"));
        assert_eq!(view.snapshot().exported_summary, Some(first));

        view.dispatch(SystemCheckViewEvent::ResetTrustNotice)
            .unwrap();
        assert!(!view.snapshot().export_action.enabled);
        assert!(view.snapshot().exported_summary.is_none());
        assert!(view.dispatch(SystemCheckViewEvent::Export).is_err());

        view.dispatch(SystemCheckViewEvent::AcknowledgeTrustNotice)
            .unwrap();
        view.dispatch(SystemCheckViewEvent::Export).unwrap();
        view.dispatch(SystemCheckViewEvent::DeclineTrustNotice)
            .unwrap();
        assert!(!view.snapshot().export_action.enabled);
        assert!(view.snapshot().exported_summary.is_none());
    }

    #[test]
    fn reloading_and_failed_loads_clear_previous_acknowledgement() {
        let mut view = loaded();
        view.dispatch(SystemCheckViewEvent::AcknowledgeTrustNotice)
            .unwrap();
        view.dispatch(SystemCheckViewEvent::Export).unwrap();
        view.load_json(SystemCheckConsentStage::Confirmed, REPORT)
            .unwrap();
        assert!(!view.snapshot().export_action.enabled);
        assert!(view.snapshot().exported_summary.is_none());

        for bad in [
            "not json".to_string(),
            REPORT.replace("\"pii_scrubbed\": true", "\"pii_scrubbed\": false"),
            REPORT.replace(
                "\"telemetry_enabled\": false",
                "\"telemetry_enabled\": true",
            ),
        ] {
            view.load_json(SystemCheckConsentStage::Confirmed, REPORT)
                .unwrap();
            view.dispatch(SystemCheckViewEvent::AcknowledgeTrustNotice)
                .unwrap();
            assert!(view
                .load_json(SystemCheckConsentStage::Confirmed, &bad)
                .is_err());
            let snap = view.snapshot();
            assert!(snap.subsystems.is_empty());
            assert!(snap.error.is_some());
            assert!(!snap.export_action.enabled);
            assert!(!snap.trust_notice.controls_enabled);
        }
    }

    #[test]
    fn consent_is_required_and_closing_clears_the_view() {
        let mut view = SystemCheckViewModel::default();
        assert!(!view.snapshot().export_action.enabled);
        assert!(view
            .dispatch(SystemCheckViewEvent::AcknowledgeTrustNotice)
            .is_err());
        let summary = parse_system_check_report_json(REPORT).unwrap();
        for consent in [
            SystemCheckConsentStage::AwaitingConfirmation,
            SystemCheckConsentStage::Cancelled,
        ] {
            assert!(view.load_json(consent, REPORT).is_err());
            assert!(view.load_summary(consent, &summary).is_err());
            assert!(view
                .load_file(consent, Path::new("/tmp/wcos-nonexistent-report.json"))
                .is_err());
            assert!(view.snapshot().subsystems.is_empty());
        }

        let mut ui = SystemCheckUiState::default();
        assert!(view.load_from_ui(&ui).is_err());
        ui.consent = SystemCheckConsentStage::Confirmed;
        ui.apply_result(Ok(summary));
        view.load_from_ui(&ui).unwrap();
        assert_eq!(view.snapshot().subsystems.len(), 6);
        ui.running = true;
        assert!(view.load_from_ui(&ui).is_err());
        assert!(view.snapshot().subsystems.is_empty());

        let mut view = loaded();
        view.dispatch(SystemCheckViewEvent::AcknowledgeTrustNotice)
            .unwrap();
        view.dispatch(SystemCheckViewEvent::Export).unwrap();
        view.dispatch(SystemCheckViewEvent::Close).unwrap();
        let snap = view.snapshot();
        assert!(snap.closed);
        assert!(snap.subsystems.is_empty());
        assert!(snap.exported_summary.is_none());
        assert!(!snap.export_action.enabled);
        assert!(view
            .dispatch(SystemCheckViewEvent::AcknowledgeTrustNotice)
            .is_err());
        assert!(view
            .load_json(SystemCheckConsentStage::Confirmed, REPORT)
            .is_err());
    }

    #[test]
    fn missing_subsystems_warn_and_keyboard_selection_is_bounded() {
        let partial = r#"{"pii_scrubbed":true,"report_path":"/tmp/report","checks":[
            {"id":"gpu","status":"pass","detail":"Graphics ready"}]}"#;
        let mut view = SystemCheckViewModel::default();
        view.load_json(SystemCheckConsentStage::Confirmed, partial)
            .unwrap();
        let snap = view.snapshot();
        assert_eq!(snap.overall, Some(CheckVerdict::Warn));
        assert_eq!(snap.subsystems.len(), 6);
        assert!(snap
            .subsystems
            .iter()
            .skip(1)
            .all(|row| row.badge == "WARN"));

        view.dispatch(SystemCheckViewEvent::PreviousSubsystem)
            .unwrap();
        assert!(view.snapshot().subsystems[0].selected);
        for _ in 0..10 {
            view.dispatch(SystemCheckViewEvent::NextSubsystem).unwrap();
        }
        assert!(view.snapshot().subsystems[5].selected);
        view.dispatch(SystemCheckViewEvent::SelectSubsystem(
            HardwareSubsystem::Audio,
        ))
        .unwrap();
        assert_eq!(
            view.snapshot()
                .subsystems
                .iter()
                .filter(|row| row.selected)
                .count(),
            1
        );
        assert!(view.snapshot().subsystems[2].selected);
        assert!(!view.snapshot().export_action.enabled);

        view.set_layout(200, Some(Theme::GlassSilk));
        assert_eq!(view.snapshot().layout.theme, Theme::GlassSilk);
        assert_eq!(view.snapshot().layout.min_touch_px, 88);
    }

    #[test]
    fn local_file_loads_only_after_confirmation() {
        let dir = std::env::temp_dir().join(format!("wcos-syscheck-view-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("report.json");
        std::fs::write(&path, REPORT).unwrap();
        let mut view = SystemCheckViewModel::default();
        assert!(view
            .load_file(SystemCheckConsentStage::AwaitingConfirmation, &path)
            .is_err());
        view.load_file(SystemCheckConsentStage::Confirmed, &path)
            .unwrap();
        assert_eq!(view.snapshot().subsystems.len(), 6);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_report_without_failed_card_points_at_how_to_fix() {
        let hint = |subsystem: &str, severity: &str| RemediationHint {
            subsystem: subsystem.to_string(),
            severity: severity.to_string(),
            hint: "x".to_string(),
        };
        let text = failed_outside_cards_headline(&[
            hint("cpu", "fail"),
            hint("memory", "FAIL"),
            hint("cpu", "fail"),
            hint("audio", "warn"),
            hint("   ", "fail"),
        ]);
        assert_eq!(
            text,
            "Some checks failed outside the six areas below (cpu, memory). See \u{201c}How to fix these issues\u{201d} further down."
        );
        assert!(failed_outside_cards_headline(&[hint("audio", "warn")])
            .contains("Open the saved report for details"));
        // A report with a FAIL card keeps the plain headline.
        let snap = loaded().snapshot();
        assert_eq!(
            snap.headline,
            "Some checks failed. Review the results below."
        );
    }
}
