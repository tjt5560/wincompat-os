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
                combined = worst(combined, verdict);
                subsystems.push(SubsystemViewRow {
                    subsystem,
                    label: subsystem.label(),
                    verdict,
                    badge: verdict.as_badge_label(),
                    accessible_name: format!(
                        "{}: {}. {}",
                        subsystem.label(),
                        verdict_word(verdict),
                        detail
                    ),
                    detail,
                    selected: self.selected == subsystem,
                });
            }
            overall = Some(combined);
            headline = match combined {
                CheckVerdict::Pass => "All checks passed.".to_string(),
                CheckVerdict::Warn => {
                    "Some checks need attention or have not been reported.".to_string()
                }
                CheckVerdict::Fail => "Some checks failed. Review the results below.".to_string(),
            };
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
    pub saved: &'static str,
    pub current: &'static str,
    pub change: &'static str,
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
        saved: word(saved),
        current: word(current),
        change,
    }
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
    if matches.next().is_some() || summary.skipped_items.contains(&index) {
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
                        let label = row.label.to_lowercase();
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

    /// Search only the displayed check names and identifiers.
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
}
