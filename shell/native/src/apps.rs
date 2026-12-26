// SPDX-License-Identifier: MPL-2.0
//! The apps in Start and how search orders them. Plain Rust, no GTK.

use crate::compat::{Alternative, Record, Records, Status, NOT_TESTED, UNAVAILABLE};
use crate::events::StatusReport;
use crate::hwcheck::{evaluate_app_gpu, HwcheckReport};

pub const MAX_SEARCH_QUERY_BYTES: usize = 512;
pub const MAX_APP_ID_LEN: usize = 256;
pub const MAX_CENTER_QUERY_BYTES: usize = 512;
pub const MAX_ENRICH_WORDS_PER_APP: usize = 64;
pub const MAX_WINDOWS_ARGV: usize = 256;

/// One app from an XDG desktop entry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct App {
    /// Desktop entry ID, to start it.
    pub id: String,
    pub name: String,
    /// Other words that find it: generic name, keywords and program file name.
    pub words: Vec<String>,
    /// A Windows app, started through `wcos-run` or marked with `X-WCOS-App`.
    pub windows: bool,
    /// Compat's ID for exactly this app and version (`X-WCOS-App`), if the entry has one.
    pub compat_id: Option<String>,
    /// The `.exe` and its arguments, if the entry starts one in a way `wcos-open` can take over.
    pub command: Option<(String, Vec<String>)>,
    /// Normalized lowercase `StartupWMClass` for matching running compositor windows.
    pub startup_wm_class: Option<String>,
}

/// What Start shows under a Windows app's name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notes {
    pub label: String,
    /// Desktop-integration note from `compat_center.json` (e.g. desktop app / associated files).
    pub desktop_note: Option<String>,
    /// Only for an app with known problems.
    pub summary: Option<String>,
    pub alternative: Option<String>,
    /// Calm muted / repeated-crash line from `wcos-open status EXE`, when noteworthy.
    pub quiet_note: Option<String>,
}

#[cfg(test)]
/// `records` is None when Compat's file can't be used.
pub fn notes(app: &App, records: Option<&Records>) -> Option<Notes> {
    notes_with_status(app, records, None)
}

/// Start notes enriched with an optional live `wcos-open status EXE` report.
pub fn notes_with_status(
    app: &App,
    records: Option<&Records>,
    status: Option<&StatusReport>,
) -> Option<Notes> {
    if !app.windows {
        return None;
    }
    let plain = |label: &str| Notes {
        label: label.to_string(),
        desktop_note: None,
        summary: None,
        alternative: None,
        quiet_note: None,
    };
    let mut base = match records {
        None => plain(UNAVAILABLE),
        Some(records) => {
            let found: Option<&Record> = app.compat_id.as_ref().and_then(|id| records.get(id));
            match found {
                None => plain(NOT_TESTED),
                Some(r) => Notes {
                    label: r.label.clone(),
                    desktop_note: r.desktop_status_line(),
                    summary: Some(r.summary.clone()).filter(|_| r.status.has_problems()),
                    alternative: r.alternative.as_ref().map(Alternative::line),
                    quiet_note: None,
                },
            }
        }
    };
    if let Some(report) = status {
        base.label = report.app.label.clone();
        if base.summary.is_none() && report.prompt.will_ask {
            base.summary = Some(report.app.summary.clone());
        }
        if base.alternative.is_none() {
            base.alternative = report.app.alternative.as_ref().map(Alternative::line);
        }
        base.quiet_note = report.prompt.quiet_summary();
    }
    Some(base)
}

/// An app with its text ready for searching, so a keystroke doesn't fold every name again.
#[derive(Clone, Debug)]
pub struct Indexed {
    pub app: App,
    name: String,
    words: Vec<String>,
}

/// Enrich installed Windows apps with `startup_wm_class` and `mime_types` from `compat_center.json`
/// so Start search finds them by window class or file type and window matching has exact classes.
pub fn enrich_from_records(apps: &mut [App], records: &Records) {
    for app in apps.iter_mut() {
        if !app.windows {
            continue;
        }
        let Some(rec) = app.compat_id.as_deref().and_then(|id| records.get(id)) else {
            continue;
        };
        if app.startup_wm_class.is_none() {
            app.startup_wm_class = rec.startup_wm_class.clone();
        }
        if let Some(wm) = &rec.startup_wm_class {
            if !app.words.iter().any(|w| w.eq_ignore_ascii_case(wm)) {
                app.words.push(wm.clone());
            }
        }
        for mime in &rec.mime_types {
            if app.words.len() >= MAX_ENRICH_WORDS_PER_APP {
                break;
            }
            if !app.words.iter().any(|w| w.eq_ignore_ascii_case(mime)) {
                app.words.push(mime.clone());
            }
            if let Some((_, sub)) = mime.split_once('/') {
                let short = sub
                    .strip_prefix("vnd.")
                    .or_else(|| sub.strip_prefix("x-"))
                    .unwrap_or(sub);
                if !short.is_empty()
                    && app.words.len() < MAX_ENRICH_WORDS_PER_APP
                    && !app.words.iter().any(|w| w.eq_ignore_ascii_case(short))
                {
                    app.words.push(short.to_string());
                }
            }
        }
    }
}

/// Match a compositor window `app_id` against installed Windows apps using `startup_wm_class`
/// (or `compat_center.json` fallback when an app has `compat_id`). Refuses ambiguous matches
/// unless `compat_id_hint` disambiguates them.
#[allow(dead_code)]
pub fn match_installed_window<'a>(
    installed: &'a [App],
    records: Option<&Records>,
    app_id: &str,
    compat_id_hint: Option<&str>,
) -> Option<&'a App> {
    let wanted = app_id.trim().to_lowercase();
    if wanted.is_empty()
        || wanted.len() > MAX_APP_ID_LEN
        || wanted.contains('/')
        || wanted.contains('\\')
        || wanted.contains('\0')
        || wanted.chars().any(|c| c.is_control())
    {
        return None;
    }
    let wm_of = |app: &App| -> Option<String> {
        if let Some(wm) = app.startup_wm_class.as_deref() {
            return Some(wm.trim().to_lowercase());
        }
        let rec = records.and_then(|r| app.compat_id.as_deref().and_then(|id| r.get(id)))?;
        rec.startup_wm_class.clone()
    };
    if let Some(hint) = compat_id_hint {
        return installed.iter().find(|app| {
            app.windows
                && app.compat_id.as_deref() == Some(hint)
                && wm_of(app).as_deref() == Some(wanted.as_str())
        });
    }
    let mut hits = installed
        .iter()
        .filter(|app| app.windows && wm_of(app).as_deref() == Some(wanted.as_str()));
    let first = hits.next()?;
    if hits.next().is_some() {
        return None;
    }
    Some(first)
}

/// Fold and sort by name. Apps with the same name stay in a fixed order.
pub fn index(apps: Vec<App>) -> Vec<Indexed> {
    let mut out: Vec<Indexed> = apps
        .into_iter()
        .map(|app| Indexed {
            name: app.name.to_lowercase(),
            words: app.words.iter().map(|w| w.to_lowercase()).collect(),
            app,
        })
        .collect();
    out.sort_by(|a, b| (&a.name, &a.app.id).cmp(&(&b.name, &b.app.id)));
    out
}

/// How well one search word fits: lower is better, None is no match.
fn rank(a: &Indexed, word: &str) -> Option<u8> {
    if a.name.starts_with(word) {
        return Some(0);
    }
    let mut parts = a.name.split(|c: char| !c.is_alphanumeric());
    if parts.any(|p| p.starts_with(word)) {
        Some(1)
    } else if a.name.contains(word) {
        Some(2)
    } else if a.words.iter().any(|w| w.starts_with(word)) {
        Some(3)
    } else {
        None
    }
}

/// Positions of the matching apps, best first. Every word must match. An empty search gives all.
pub fn search(apps: &[Indexed], query: &str) -> Vec<usize> {
    if query.len() > MAX_SEARCH_QUERY_BYTES
        || query.contains('\0')
        || query.chars().any(|c| c.is_control() && !c.is_whitespace())
    {
        return Vec::new();
    }
    let query = query.to_lowercase();
    let words: Vec<&str> = query.split_whitespace().collect();
    let mut hits: Vec<(u8, usize)> = apps
        .iter()
        .enumerate()
        .filter_map(|(i, a)| {
            let mut worst = 0;
            for w in &words {
                worst = worst.max(rank(a, w)?);
            }
            Some((worst, i))
        })
        .collect();
    hits.sort();
    hits.into_iter().map(|(_, i)| i).collect()
}

/// The program name in a desktop entry's Exec line, without its folder. `env NAME=value` in
/// front is skipped.
pub fn program(argv: &[String]) -> Option<&str> {
    let base = |s: &str| s.rsplit('/').next().map(str::len).unwrap_or(0);
    let mut it = argv.iter().map(String::as_str).peekable();
    if it.peek().is_some_and(|s| &s[s.len() - base(s)..] == "env") {
        it.next();
        while it.peek().is_some_and(|s| s.contains('=')) {
            it.next();
        }
    }
    it.next().map(|s| &s[s.len() - base(s)..])
}

/// The `.exe` and arguments in an Exec line that runs `wcos-run EXE` or `wcos-open start EXE`.
/// None for anything else, including options we don't know, which then starts as written.
pub fn windows_command(argv: &[String]) -> Option<(String, Vec<String>)> {
    if argv.len() > MAX_WINDOWS_ARGV {
        return None;
    }
    let rest = match argv.first()?.rsplit('/').next()? {
        "wcos-run" => match argv.get(1)?.as_str() {
            "--" => &argv[2..],
            _ => &argv[1..],
        },
        "wcos-open" if argv.get(1)? == "start" => &argv[2..],
        _ => return None,
    };
    // Field codes such as %f stand for files to open; Start has none to pass.
    let field_code = |a: &&String| a.len() == 2 && a.starts_with('%') && *a != "%%";
    let mut rest = rest.iter().filter(|a| !field_code(a)).cloned();
    let exe = rest.next().filter(|e| {
        !e.starts_with('-') && !e.contains('\0') && !e.chars().any(|c| c.is_control())
    })?;
    let args: Vec<String> = rest.collect();
    if args
        .iter()
        .any(|a| a.contains('\0') || a.chars().any(|c| c.is_control()))
    {
        return None;
    }
    Some((exe, args))
}

/// One app in the Compatibility Center.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CenterRow {
    pub compat_id: Option<String>,
    pub name: String,
    /// The version and kind that was tested, or None for an app we haven't tested.
    pub tested: Option<String>,
    pub status: Status,
    pub label: String,
    /// Plain-language desktop-integration summary (desktop app, associated files, command-line).
    pub desktop_note: Option<String>,
    /// Plain-language GPU tier and DXVK/WineD3D backend summary when declared.
    pub gpu_note: Option<String>,
    /// Plain-language GPU fallback note from `compat_center.json` when declared.
    pub gpu_fallback_note: Option<String>,
    /// Live per-app GPU compatibility badge compared against `/run/wcos-hwcheck.json`.
    pub gpu_fit_badge: Option<String>,
    /// Live per-app plain-language GPU compatibility / fallback hint.
    pub gpu_fit_hint: Option<String>,
    /// Normalized lowercase window class from `compat_center.json`.
    pub startup_wm_class: Option<String>,
    /// Declared MIME types from `compat_center.json`.
    pub mime_types: Vec<String>,
    pub terminal: bool,
    pub wayland_ready: bool,
    pub summary: String,
    pub alternative: Option<Alternative>,
    /// The suggested alternative in Start, if it is installed.
    pub alternative_installed: Option<App>,
    /// The app in Start, if it is installed.
    pub installed: Option<App>,
}

/// Filter tabs shown in the Compatibility Center.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CenterFilter {
    #[default]
    All,
    Installed,
    Works,
    WithProblems,
    NotTested,
}

impl CenterFilter {
    pub const ALL: [CenterFilter; 5] = [
        CenterFilter::All,
        CenterFilter::Installed,
        CenterFilter::Works,
        CenterFilter::WithProblems,
        CenterFilter::NotTested,
    ];

    pub fn label(self) -> &'static str {
        match self {
            CenterFilter::All => "All",
            CenterFilter::Installed => "Installed",
            CenterFilter::Works => "Works",
            CenterFilter::WithProblems => "Issues",
            CenterFilter::NotTested => "Not tested",
        }
    }
}

/// Whether one Compatibility Center row matches the active filter tab and search query.
pub fn matches_center_row(row: &CenterRow, filter: CenterFilter, query: &str) -> bool {
    let tab_ok = match filter {
        CenterFilter::All => true,
        CenterFilter::Installed => row.installed.is_some(),
        CenterFilter::Works => row.status == Status::Works,
        CenterFilter::WithProblems => row.status.has_problems(),
        CenterFilter::NotTested => row.status == Status::Unknown,
    };
    if !tab_ok {
        return false;
    }
    if query.len() > MAX_CENTER_QUERY_BYTES
        || query.contains('\0')
        || query.chars().any(|c| c.is_control() && !c.is_whitespace())
    {
        return false;
    }
    let query = query.trim().to_lowercase();
    if query.is_empty() {
        return true;
    }
    let alt = row
        .alternative
        .as_ref()
        .map(|a| format!("{} {}", a.name, a.reason))
        .unwrap_or_default();
    let extra = format!(
        "{} {} {} {} {} {} {}",
        row.desktop_note.as_deref().unwrap_or(""),
        row.gpu_note.as_deref().unwrap_or(""),
        row.gpu_fallback_note.as_deref().unwrap_or(""),
        row.gpu_fit_badge.as_deref().unwrap_or(""),
        row.gpu_fit_hint.as_deref().unwrap_or(""),
        row.startup_wm_class.as_deref().unwrap_or(""),
        row.mime_types.join(" ")
    );
    let haystack = format!(
        "{} {} {} {} {}",
        row.name, row.label, row.summary, alt, extra
    )
    .to_lowercase();
    query.split_whitespace().all(|w| haystack.contains(w))
}

/// Plain-language count line shown under the Compatibility Center filters.
pub fn center_summary_line(rows: &[CenterRow], shown: usize) -> String {
    let total = rows.len();
    let installed = rows.iter().filter(|r| r.installed.is_some()).count();
    if shown == total {
        format!("{total} apps ({installed} installed)")
    } else {
        format!("Showing {shown} of {total} apps ({installed} installed)")
    }
}

/// Every tested app, plus the Windows apps on this computer that weren't tested, by name.
#[allow(dead_code)]
pub fn center_rows(records: Option<&Records>, installed: &[App]) -> Vec<CenterRow> {
    center_rows_with_hwcheck(records, installed, None)
}

/// Every tested app, plus installed untested Windows apps, enriched with live GPU-tier fit when
/// `/run/wcos-hwcheck.json` is available.
pub fn center_rows_with_hwcheck(
    records: Option<&Records>,
    installed: &[App],
    hwcheck: Option<&HwcheckReport>,
) -> Vec<CenterRow> {
    let find_installed = |id: &str| {
        installed
            .iter()
            .find(|a| a.compat_id.as_deref() == Some(id))
            .cloned()
    };
    let mut rows: Vec<CenterRow> = records
        .iter()
        .flat_map(|r| r.iter())
        .map(|(id, r)| {
            let fit = evaluate_app_gpu(
                hwcheck,
                r.min_gpu_tier.as_deref(),
                r.d3d_backend.as_deref(),
                r.gpu_fallback_note.as_deref(),
            );
            CenterRow {
                compat_id: Some(id.clone()),
                name: r.name.clone(),
                tested: Some(match r.arch.as_str() {
                    "x86" => format!("Version {}, 32-bit", r.version),
                    "x64" => format!("Version {}, 64-bit", r.version),
                    _ => format!("Version {}", r.version),
                }),
                status: r.status,
                label: r.label.clone(),
                desktop_note: r.desktop_status_line(),
                gpu_note: r.gpu_status_line(),
                gpu_fallback_note: r.gpu_fallback_note.clone(),
                gpu_fit_badge: fit.as_ref().map(|f| f.badge.clone()),
                gpu_fit_hint: fit.map(|f| f.hint),
                startup_wm_class: r.startup_wm_class.clone(),
                mime_types: r.mime_types.clone(),
                terminal: r.terminal,
                wayland_ready: r.wayland_ready,
                summary: r.summary.clone(),
                alternative_installed: r.alternative.as_ref().and_then(|a| find_installed(&a.id)),
                alternative: r.alternative.clone(),
                installed: find_installed(id),
            }
        })
        .collect();
    for a in installed.iter().filter(|a| a.windows) {
        let known = |r: &Records| a.compat_id.as_ref().is_some_and(|id| r.contains_key(id));
        if records.is_some_and(known) {
            continue;
        }
        let (label, summary) = match records {
            Some(_) => (NOT_TESTED, "WCOS hasn't tested this app yet."),
            None => (UNAVAILABLE, "The file with our test results can't be read."),
        };
        rows.push(CenterRow {
            compat_id: None,
            name: a.name.clone(),
            tested: None,
            status: Status::Unknown,
            label: label.into(),
            desktop_note: None,
            gpu_note: None,
            gpu_fallback_note: None,
            gpu_fit_badge: None,
            gpu_fit_hint: None,
            startup_wm_class: a.startup_wm_class.clone(),
            mime_types: Vec::new(),
            terminal: false,
            wayland_ready: false,
            summary: summary.into(),
            alternative: None,
            alternative_installed: None,
            installed: Some(a.clone()),
        });
    }
    rows.sort_by_cached_key(|r| (r.name.to_lowercase(), r.tested.clone()));
    rows
}

/// TOCTOU-safe loader for Start's compatibility database on bare-metal Live USB boots.
/// Returns `None` on missing, symlinked, oversized, or corrupt files so Start shows `UNAVAILABLE`.
#[allow(dead_code)]
pub fn load_compat_records_for_start(path: &std::path::Path) -> Option<Records> {
    crate::compat::load_records_from_file(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compat;

    fn app(name: &str, words: &[&str]) -> App {
        App {
            id: format!("{name}.desktop"),
            name: name.into(),
            words: words.iter().map(|s| s.to_string()).collect(),
            ..App::default()
        }
    }

    fn names(apps: &[Indexed], q: &str) -> Vec<String> {
        let hits = search(apps, q);
        hits.iter().map(|&i| apps[i].app.name.clone()).collect()
    }

    #[test]
    fn windows_commands() {
        let cmd = |s: &str| {
            let argv: Vec<String> = s.split(' ').map(String::from).collect();
            windows_command(&argv).map(|(e, a)| format!("{e}|{}", a.join(" ")))
        };
        for (line, want) in [
            ("/usr/bin/wcos-run /opt/a.exe", Some("/opt/a.exe|")),
            ("wcos-run -- /opt/a.exe -x %f", Some("/opt/a.exe|-x")),
            ("wcos-open start /opt/a.exe 100%", Some("/opt/a.exe|100%")),
            ("wcos-open start --anyway /opt/a.exe", None),
            ("wcos-run --dry-run /opt/a.exe", None),
            ("wcos-open mute /opt/a.exe", None),
            ("env A=1 wcos-run /opt/a.exe", None),
            ("wcos-run", None),
            ("wcos-run --", None),
            ("/opt/a.exe", None),
        ] {
            assert_eq!(cmd(line).as_deref(), want, "{line}");
        }
    }

    #[test]
    fn center_lists_tested_and_installed_apps() {
        let text = include_str!("../../../compat/apps/compat_center.json");
        let records = compat::parse(text).unwrap();
        let win = |name: &str, id: Option<&str>| App {
            windows: true,
            compat_id: id.map(String::from),
            ..app(name, &[])
        };
        let (known, _) = records.iter().next().unwrap();
        let mine = [
            win("AAA", None),
            win("Mine", Some(known)),
            app("Linux", &[]),
        ];
        let rows = center_rows(Some(&records), &mine);
        assert_eq!(rows.len(), records.len() + 1);
        let own = rows.iter().find(|r| r.name == "AAA").unwrap();
        assert_eq!((own.label.as_str(), &own.tested), (NOT_TESTED, &None));
        assert!(!rows.iter().any(|r| r.name == "Linux"));
        let with_app: Vec<_> = rows.iter().filter(|r| r.installed.is_some()).collect();
        assert_eq!(with_app.len(), 2);
        let rows = center_rows(None, &mine);
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|r| r.label == UNAVAILABLE));
    }

    #[test]
    fn search_order() {
        let apps = index(vec![
            app("WordPad", &[]),
            app("Notepad++", &["editor", "notepad++.exe"]),
            app("My Notes", &[]),
            app("Files", &["notebook"]),
            app("Banknote", &[]),
        ]);
        assert_eq!(
            names(&apps, ""),
            ["Banknote", "Files", "My Notes", "Notepad++", "WordPad"]
        );
        assert_eq!(
            names(&apps, "NOTE"),
            ["Notepad++", "My Notes", "Banknote", "Files"]
        );
        assert_eq!(names(&apps, "  edit note "), ["Notepad++"]);
        assert_eq!(names(&apps, "notepad++.e"), ["Notepad++"]);
        assert!(names(&apps, "zzz").is_empty());
    }

    #[test]
    fn search_other_scripts_and_hostile_text() {
        let apps = index(vec![
            app("Éditeur", &[]),
            app("محرر", &[]),
            app("%s\\", &[]),
        ]);
        assert_eq!(names(&apps, "éd"), ["Éditeur"]);
        assert_eq!(names(&apps, "مح"), ["محرر"]);
        assert_eq!(names(&apps, "\\"), ["%s\\"]);
        assert!(names(&apps, &"x".repeat(100_000)).is_empty());
    }

    #[test]
    fn search_is_quick_enough() {
        let apps = index(
            (0..2000)
                .map(|i| app(&format!("App number {i}"), &["tool"]))
                .collect(),
        );
        let t = std::time::Instant::now();
        assert_eq!(names(&apps, "number 1999"), ["App number 1999"]);
        // P8 allows 100 ms for the whole keystroke; an unoptimised build is far below that.
        assert!(t.elapsed().as_millis() < 100, "{:?}", t.elapsed());
    }

    #[test]
    fn notes_match_the_exact_id_only() {
        let recs = compat::parse(include_str!("../../../compat/apps/compat_center.json")).unwrap();
        let mut a = app("Notepad++", &["notepad++.exe"]);
        assert_eq!(notes(&a, Some(&recs)), None, "not a Windows app");
        a.windows = true;
        assert_eq!(notes(&a, Some(&recs)).unwrap().label, compat::NOT_TESTED);
        a.compat_id = Some("notepadpp-x64-8.9.9".into());
        assert_eq!(notes(&a, Some(&recs)).unwrap().label, compat::NOT_TESTED);
        a.compat_id = Some("notepadpp-x64-8.9.9.1".into());
        let n = notes(&a, Some(&recs)).unwrap();
        assert_eq!((n.label.as_str(), n.summary), ("Works", None));
        assert_eq!(notes(&a, None).unwrap().label, compat::UNAVAILABLE);
    }

    #[test]
    fn notes_explain_problems() {
        let recs = compat::parse(
            r#"{"format": 1, "apps": [{"id": "a", "name": "A", "arch": "x64", "status": "unstable", "label": "Unstable",
            "version": "1", "summary": "It stops.",
            "alternative": {"id": "b", "name": "B", "reason": "Same files."}}]}"#,
        )
        .unwrap();
        let a = App {
            windows: true,
            compat_id: Some("a".into()),
            ..app("A", &[])
        };
        let n = notes(&a, Some(&recs)).unwrap();
        assert_eq!(n.summary.as_deref(), Some("It stops."));
        assert_eq!(
            n.alternative.as_deref(),
            Some("Alternative: B. Same files.")
        );
    }

    #[test]
    fn program_names() {
        let p = |s: &str| {
            let argv: Vec<String> = s.split(' ').map(String::from).collect();
            program(&argv).map(String::from)
        };
        assert_eq!(
            p("/usr/bin/wcos-run /opt/x.exe").as_deref(),
            Some("wcos-run")
        );
        assert_eq!(p("env A=b /usr/bin/thunar %F").as_deref(), Some("thunar"));
        assert_eq!(program(&[]), None);
    }

    #[test]
    fn center_filters_and_search_match_summary_and_alternative() {
        let rows = vec![
            CenterRow {
                compat_id: Some("npp".into()),
                name: "Notepad++".into(),
                tested: Some("Version 8.9, 64-bit".into()),
                status: Status::Works,
                label: "Works".into(),
                desktop_note: Some("Desktop app · Opens associated files".into()),
                gpu_note: Some("Graphics: Desktop-only tier (WineD3D / OpenGL)".into()),
                gpu_fallback_note: Some("Runs on WineD3D without requiring DXVK.".into()),
                gpu_fit_badge: None,
                gpu_fit_hint: None,
                startup_wm_class: Some("notepad++.exe".into()),
                mime_types: vec!["text/plain".into()],
                terminal: false,
                wayland_ready: true,
                summary: "Passed our checks.".into(),
                alternative: None,
                alternative_installed: None,
                installed: Some(app("Notepad++", &[])),
            },
            CenterRow {
                compat_id: Some("bad".into()),
                name: "Old Editor".into(),
                tested: Some("Version 1.0, 64-bit".into()),
                status: Status::Unstable,
                label: "Unstable".into(),
                desktop_note: Some("Opens associated files".into()),
                gpu_note: Some("Graphics: Full GPU tier (DXVK / Vulkan)".into()),
                gpu_fallback_note: None,
                gpu_fit_badge: None,
                gpu_fit_hint: None,
                startup_wm_class: Some("oldeditor.exe".into()),
                mime_types: vec!["application/pdf".into()],
                terminal: false,
                wayland_ready: false,
                summary: "Crashes when exporting PDF.".into(),
                alternative: Some(Alternative {
                    id: "npp".into(),
                    name: "Notepad++".into(),
                    reason: "Reliable text editor.".into(),
                }),
                alternative_installed: Some(app("Notepad++", &[])),
                installed: None,
            },
            CenterRow {
                compat_id: None,
                name: "Custom Tool".into(),
                tested: None,
                status: Status::Unknown,
                label: NOT_TESTED.into(),
                desktop_note: None,
                gpu_note: None,
                gpu_fallback_note: None,
                gpu_fit_badge: None,
                gpu_fit_hint: None,
                startup_wm_class: None,
                mime_types: Vec::new(),
                terminal: false,
                wayland_ready: false,
                summary: "WCOS hasn't tested this app yet.".into(),
                alternative: None,
                alternative_installed: None,
                installed: Some(app("Custom Tool", &[])),
            },
        ];

        let count =
            |f: CenterFilter, q: &str| rows.iter().filter(|r| matches_center_row(r, f, q)).count();
        assert_eq!(count(CenterFilter::All, ""), 3);
        assert_eq!(count(CenterFilter::Installed, ""), 2);
        assert_eq!(count(CenterFilter::Works, ""), 1);
        assert_eq!(count(CenterFilter::WithProblems, ""), 1);
        assert_eq!(count(CenterFilter::NotTested, ""), 1);
        // Search matches summary and alternative text as well as name/label.
        assert_eq!(count(CenterFilter::All, "exporting pdf"), 1);
        assert_eq!(count(CenterFilter::WithProblems, "reliable"), 1);
        assert_eq!(count(CenterFilter::Works, "reliable"), 0);
        // Search matches GPU tier and DXVK/WineD3D notes as well.
        assert_eq!(count(CenterFilter::All, "wined3d"), 1);
        assert_eq!(count(CenterFilter::All, "dxvk"), 2);
        assert_eq!(count(CenterFilter::All, "desktop-only"), 1);
        assert_eq!(count(CenterFilter::All, "vulkan"), 1);
        assert_eq!(center_summary_line(&rows, 3), "3 apps (2 installed)");
        assert_eq!(
            center_summary_line(&rows, 1),
            "Showing 1 of 3 apps (2 installed)"
        );
    }

    #[test]
    fn notes_with_status_enriches_badge_and_quiet_prompt_note() {
        use crate::events::{AppFacts, PromptStatus, StatusReport};

        let mut app = App {
            id: "tool.desktop".into(),
            name: "Tool".into(),
            windows: true,
            ..App::default()
        };
        let report = StatusReport {
            app: AppFacts {
                compat_id: Some("tool-1".into()),
                name: "Tool".into(),
                label: "Unstable".into(),
                summary: "Crashes on open.".into(),
                alternative: None,
            },
            prompt: PromptStatus {
                will_ask: true,
                muted: false,
                asked_status: None,
                noticed_status: Some("unstable".into()),
                recent_crashes: 2,
                crash_window_sec: 600,
                crash_limit: 2,
            },
        };
        let n = notes_with_status(&app, Some(&Records::new()), Some(&report)).unwrap();
        assert_eq!(n.label, "Unstable");
        assert_eq!(n.summary.as_deref(), Some("Crashes on open."));
        assert_eq!(
            n.quiet_note.as_deref(),
            Some("Closed unexpectedly recently (2 times).")
        );

        app.windows = false;
        assert_eq!(
            notes_with_status(&app, Some(&Records::new()), Some(&report)),
            None
        );
    }

    #[test]
    fn center_resilience_with_missing_or_empty_compat_data_and_filter_labels() {
        // Missing or empty compat_center.json produces empty rows and safe summary line.
        assert!(center_rows(None, &[]).is_empty());
        assert!(center_rows(Some(&Records::new()), &[]).is_empty());
        assert_eq!(center_summary_line(&[], 0), "0 apps (0 installed)");

        // Every Compatibility Center filter tab has a non-empty plain-text accessible label.
        for tab in CenterFilter::ALL {
            assert!(!tab.label().trim().is_empty());
            assert!(!tab.label().contains('<'));
        }

        // An installed Windows app still appears cleanly when compat_center.json is unavailable.
        let win_app = App {
            id: "wcos-untested.desktop".into(),
            name: "Untested Tool".into(),
            windows: true,
            compat_id: Some("untested-1".into()),
            ..App::default()
        };
        let rows = center_rows(None, &[win_app]);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, "Untested Tool");
        assert!(rows[0].installed.is_some());
        assert!(!rows[0].label.trim().is_empty());
        assert_eq!(center_summary_line(&rows, 1), "1 apps (1 installed)");
    }

    #[test]
    fn start_search_and_notes_tolerate_empty_index_and_missing_records() {
        let empty_idx = index(vec![]);
        assert!(search(&empty_idx, "").is_empty());
        assert!(search(&empty_idx, "   ").is_empty());
        assert!(search(&empty_idx, "notepad").is_empty());

        let win_app = App {
            id: "tool.desktop".into(),
            name: "Tool".into(),
            windows: true,
            ..App::default()
        };
        let n = notes_with_status(&win_app, None, None).expect("unavailable note for Windows app");
        assert_eq!(n.label, "Compatibility information unavailable");
        assert!(n.desktop_note.is_none() && n.summary.is_none() && n.alternative.is_none());
    }

    #[test]
    fn p8_local_search_across_2000_items_finishes_within_100ms() {
        use std::time::Instant;

        let mut items = Vec::with_capacity(2000);
        for i in 0..1999 {
            items.push(App {
                id: format!("org.wcos.app{i:04}.desktop"),
                name: format!("Utility App {i:04}"),
                words: vec![format!("utility app {i:04}"), "local".into(), "tool".into()],
                ..App::default()
            });
        }
        items.push(App {
            id: "wcos-notepadpp-x64-8.9.9.1.desktop".into(),
            name: "Notepad++".into(),
            words: vec![
                "notepad++".into(),
                "text/plain".into(),
                "notepad++.exe".into(),
                "editor".into(),
            ],
            windows: true,
            ..App::default()
        });
        let idx = index(items);
        assert_eq!(idx.len(), 2000);

        for query in ["n", "note", "notepad++", "text/plain", "1998"] {
            let t0 = Instant::now();
            let hits = search(&idx, query);
            let elapsed = t0.elapsed();
            assert!(!hits.is_empty(), "expected hits for {query:?}");
            assert!(
                elapsed.as_millis() <= 100,
                "P8 search for {query:?} took {} ms (> 100 ms)",
                elapsed.as_millis()
            );
        }
    }

    #[test]
    fn center_rows_with_hwcheck_attaches_per_app_gpu_badges_and_hints() {
        let recs = compat::parse(
            r#"{
                "format": 1,
                "apps": [
                    {
                        "id": "dxvk-3d-app",
                        "name": "3D Studio Demo",
                        "arch": "x64",
                        "status": "works",
                        "label": "Works",
                        "version": "1.0",
                        "summary": "Needs DXVK.",
                        "alternative": null,
                        "min_gpu_tier": "Full",
                        "d3d_backend": "dxvk",
                        "gpu_fallback_note": "Runs slowly without Vulkan."
                    },
                    {
                        "id": "cli-tool",
                        "name": "Console Tool",
                        "arch": "x64",
                        "status": "works",
                        "label": "Works",
                        "version": "1.0",
                        "summary": "CLI only.",
                        "alternative": null,
                        "min_gpu_tier": "none",
                        "d3d_backend": "none"
                    }
                ]
            }"#,
        )
        .unwrap();

        let full = crate::hwcheck::parse_report(
            r#"{"gpus":{"best_tier":"Full","devices":[{"tier":"Full","driver_active":"amdgpu"}]}}"#,
        )
        .unwrap();
        let vkms =
            crate::hwcheck::parse_report(r#"{"gpus":{"best_tier":"virtual-kms","devices":[]}}"#)
                .unwrap();
        let unsup =
            crate::hwcheck::parse_report(r#"{"gpus":{"best_tier":"Unsupported","devices":[]}}"#)
                .unwrap();

        for (rep, want_badge) in [
            (Some(&full), Some("GPU: DXVK ready")),
            (Some(&vkms), Some("GPU: WineD3D fallback")),
            (Some(&unsup), Some("GPU: Unsupported")),
            (None, None),
        ] {
            let rows = center_rows_with_hwcheck(Some(&recs), &[], rep);
            let app3d = rows.iter().find(|r| r.name == "3D Studio Demo").unwrap();
            let cli = rows.iter().find(|r| r.name == "Console Tool").unwrap();
            assert_eq!(app3d.gpu_fit_badge.as_deref(), want_badge);
            assert_eq!(cli.gpu_fit_badge, None);
            assert_eq!(cli.gpu_fit_hint, None);
            if let Some(b) = want_badge {
                assert!(matches_center_row(app3d, CenterFilter::All, b));
            }
        }
    }

    #[test]
    fn rejects_nul_and_oversized_queries_and_ids() {
        let indexed = index(vec![App {
            id: "a.desktop".into(),
            name: "Alpha".into(),
            windows: true,
            startup_wm_class: Some("alpha.exe".into()),
            ..Default::default()
        }]);
        assert!(search(&indexed, "alpha\0").is_empty());
        let huge = "a".repeat(MAX_SEARCH_QUERY_BYTES + 1);
        assert!(search(&indexed, &huge).is_empty());
        let apps = vec![indexed[0].app.clone()];
        assert!(match_installed_window(&apps, None, "alpha.exe\0", None).is_none());
        let argv = vec!["wcos-run".to_string(), "bad\0.exe".to_string()];
        assert!(windows_command(&argv).is_none());
    }

    #[test]
    fn strict_parity_rejects_control_chars_in_search_center_and_windows_command() {
        let idx = index(vec![App {
            id: "a.desktop".into(),
            name: "Alpha".into(),
            ..Default::default()
        }]);
        assert!(search(&idx, "alpha\x07").is_empty());
        assert!(
            windows_command(&["wcos-run".into(), "app.exe".into(), "bad\x1barg".into(),]).is_none()
        );
        let row = CenterRow {
            compat_id: Some("a".into()),
            name: "Alpha".into(),
            tested: None,
            status: Status::Works,
            label: "Works".into(),
            desktop_note: None,
            gpu_note: None,
            gpu_fallback_note: None,
            gpu_fit_badge: None,
            gpu_fit_hint: None,
            startup_wm_class: None,
            mime_types: vec![],
            terminal: false,
            wayland_ready: true,
            summary: String::new(),
            alternative: None,
            alternative_installed: None,
            installed: None,
        };
        assert!(!matches_center_row(&row, CenterFilter::All, "alpha\x07"));
        assert!(!matches_center_row(
            &row,
            CenterFilter::All,
            &"a".repeat(MAX_CENTER_QUERY_BYTES + 1)
        ));
    }

    #[test]
    fn baremetal_start_notes_readonly_usb_and_missing_compat_fallback() {
        let missing = load_compat_records_for_start(std::path::Path::new("/tmp/bad\0compat.json"));
        assert!(missing.is_none());
        let win_app = App {
            id: "demo.desktop".into(),
            name: "Demo".into(),
            windows: true,
            compat_id: Some("demo".into()),
            ..App::default()
        };
        let n = notes_with_status(&win_app, missing.as_ref(), None).expect("notes for windows app");
        assert_eq!(n.label, UNAVAILABLE);
    }

    #[test]
    fn load_compat_records_for_start_refuses_vfs_traversal_and_unreadable() {
        use std::os::unix::fs::PermissionsExt;
        assert!(
            load_compat_records_for_start(std::path::Path::new("///proc/self/environ")).is_none()
        );
        assert!(
            load_compat_records_for_start(std::path::Path::new("/tmp/foo\\..\\bar.json")).is_none()
        );
        let p = std::env::temp_dir().join(format!("wcos-apps-000-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&p);
        std::fs::write(&p, "{}").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000)).unwrap();
        let res = load_compat_records_for_start(&p);
        let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
        let _ = std::fs::remove_file(&p);
        assert!(res.is_none());
    }
}
