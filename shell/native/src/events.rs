// SPDX-License-Identifier: MPL-2.0
//! What `wcos-open` reports (docs/compat/COMPATIBILITY_CENTER.md section 7.3) and the notice the
//! desktop shows for it. Plain Rust, no GTK.
//!
//! None of this decides whether a file is safe or lets a blocked file start. An app can imitate a
//! block report, so the texts say no more than that the file wasn't opened.

use crate::compat::{self, Alternative};
use crate::json::{self, Value};

/// Longest report read. Anything longer is dropped.
pub const MAX_LINE_BYTES: usize = 64 * 1024;
/// Maximum number of lines emitted from a single `Lines::push` chunk.
pub const MAX_LINES_PER_PUSH: usize = 256;
/// Maximum byte length of a sanitized card title.
pub const MAX_CARD_TITLE_BYTES: usize = 200;
/// Maximum byte length of an `app_id` passed to `match_window`.
pub const MAX_APP_ID_BYTES: usize = 256;
/// Maximum candidate executables scanned by `match_window`.
pub const MAX_EVENT_EXES: usize = 4096;

fn sanitize_card_text(s: &str, max_bytes: usize, fallback: &str) -> String {
    let mut out = String::new();
    for ch in s.chars() {
        if ch.is_control() {
            continue;
        }
        if out.len() + ch.len_utf8() > max_bytes {
            break;
        }
        out.push(ch);
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppFacts {
    pub compat_id: Option<String>,
    pub name: String,
    pub label: String,
    pub summary: String,
    pub alternative: Option<Alternative>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// Known problems: nothing was started.
    Ask(AppFacts),
    /// The app closed, with Compat's crash text if it has crashed too often.
    Ended(AppFacts, Option<String>),
    Blocked {
        file: String,
        no_display: bool,
    },
    NotStarted {
        file: String,
    },
    /// Answer to CHECK_SIGNAL; None if it can't tell.
    Responding(Option<bool>),
    /// Read-only status badge & quiet repeated-crash prompt state from `wcos-open status EXE`.
    Status(StatusReport),
}

/// Quiet-prompt and recent-crash state reported by `wcos-open status EXE`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromptStatus {
    pub will_ask: bool,
    pub muted: bool,
    pub asked_status: Option<String>,
    pub noticed_status: Option<String>,
    pub recent_crashes: u32,
    pub crash_window_sec: u32,
    pub crash_limit: u32,
}

impl PromptStatus {
    /// Calm single-line note for Compatibility Center / Start rows, or None when nothing needs
    /// mentioning.
    pub fn quiet_summary(&self) -> Option<String> {
        if self.muted {
            Some("Notices muted for this app.".into())
        } else if self.crash_limit > 0 && self.recent_crashes >= self.crash_limit {
            Some(format!(
                "Closed unexpectedly recently ({} times).",
                self.recent_crashes
            ))
        } else if self.recent_crashes == 1 {
            Some("Closed unexpectedly once recently.".into())
        } else if self.recent_crashes > 1 {
            Some(format!(
                "Closed unexpectedly recently ({} times).",
                self.recent_crashes
            ))
        } else {
            None
        }
    }
}

/// Structured status badge + quiet-prompt contract emitted by `wcos-open status EXE`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusReport {
    pub app: AppFacts,
    pub prompt: PromptStatus,
}

/// Asks a running `wcos-open` whether its app still answers (SIGUSR1).
pub const CHECK_SIGNAL: i32 = 10;
/// Tells it that the user chose "End app" (SIGUSR2). It checks again and does the ending.
pub const END_SIGNAL: i32 = 12;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    TryAnyway,
    /// Remembered, so the question doesn't come back for this app.
    NotNow,
    /// No more questions or crash notices for this app.
    Mute,
    /// Opens the alternative. Only shown if it is installed.
    OpenAlternative(Alternative),
    Details(Option<String>),
    EndApp,
    Wait,
    Dismiss,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Card {
    pub title: String,
    pub lines: Vec<String>,
    pub actions: Vec<Action>,
}

impl Action {
    pub fn text(&self) -> String {
        match self {
            Action::TryAnyway => "Try anyway".into(),
            Action::NotNow => "Not now".into(),
            Action::Mute => "Mute for this app".into(),
            Action::OpenAlternative(a) => format!("Open {}", a.name),
            Action::Details(_) => "Details".into(),
            Action::EndApp => "End app".into(),
            Action::Wait => "Keep waiting".into(),
            Action::Dismiss => "Dismiss".into(),
        }
    }
}

/// Splits what `wcos-open` prints into lines. Too long a line is dropped whole.
#[derive(Default)]
pub struct Lines {
    line: Vec<u8>,
    skip: bool,
}

impl Lines {
    pub fn push(&mut self, bytes: &[u8]) -> Vec<String> {
        let mut out = Vec::new();
        for &b in bytes {
            if b == b'\n' {
                let line = std::mem::take(&mut self.line);
                if !std::mem::take(&mut self.skip) && out.len() < MAX_LINES_PER_PUSH {
                    out.extend(String::from_utf8(line));
                }
            } else if b == 0 || self.line.len() >= MAX_LINE_BYTES {
                self.skip = true;
            } else {
                self.line.push(b);
            }
        }
        out
    }
}

fn opt_str(obj: &Value, key: &str, max: usize) -> Option<Option<String>> {
    match compat::field(obj, key)? {
        Value::Null => Some(None),
        Value::Str(_) => Some(compat::string(obj, key, max)),
        _ => None,
    }
}

fn nonneg_u32(obj: &Value, key: &str) -> Option<u32> {
    match compat::field(obj, key)? {
        Value::Int(Some(n)) if *n >= 0 => u32::try_from(*n).ok(),
        _ => None,
    }
}

fn prompt_status(event: &Value) -> Option<PromptStatus> {
    let p = compat::field(event, "prompt")?;
    let will_ask = match compat::field(p, "will_ask")? {
        Value::Bool(b) => *b,
        _ => return None,
    };
    let muted = match compat::field(p, "muted")? {
        Value::Bool(b) => *b,
        _ => return None,
    };
    Some(PromptStatus {
        will_ask,
        muted,
        asked_status: opt_str(p, "asked_status", 40)?,
        noticed_status: opt_str(p, "noticed_status", 40)?,
        recent_crashes: nonneg_u32(p, "recent_crashes")?,
        crash_window_sec: nonneg_u32(p, "crash_window_sec")?,
        crash_limit: nonneg_u32(p, "crash_limit")?,
    })
}

/// Parse one read-only `wcos-open status EXE` JSON line.
pub fn parse_status(line: &str) -> Option<StatusReport> {
    match parse(line) {
        Some(Event::Status(report)) => Some(report),
        _ => None,
    }
}

fn facts(event: &Value) -> Option<AppFacts> {
    let app = compat::field(event, "app")?;
    Some(AppFacts {
        compat_id: compat::string(app, "id", 100),
        name: compat::string(app, "name", 100)?,
        label: compat::string(app, "label", 40)?,
        summary: compat::string(app, "summary", 240)?,
        alternative: compat::alternative(app)?,
    })
}

/// None for a report we don't know or can't read; the desktop then says nothing about it.
pub fn parse(line: &str) -> Option<Event> {
    if line.len() > MAX_LINE_BYTES
        || line.contains('\0')
        || line
            .bytes()
            .any(|b| (b < 0x20 && !matches!(b, b'\t' | b'\r' | b'\n')) || b == 0x7f)
    {
        return None;
    }
    let v = json::parse(line).ok()?;
    let file = || {
        sanitize_card_text(
            &compat::string(&v, "file", 100).unwrap_or_else(|| "This app".into()),
            MAX_CARD_TITLE_BYTES,
            "This app",
        )
    };
    match compat::field(&v, "event")? {
        Value::Str(e) => match e.as_str() {
            "ask" => Some(Event::Ask(facts(&v)?)),
            "ended" => {
                let notice = match compat::field(&v, "notice") {
                    Some(n @ Value::Obj(_)) => compat::string(n, "text", 240),
                    _ => None,
                };
                Some(Event::Ended(facts(&v)?, notice))
            }
            "blocked" => Some(Event::Blocked {
                file: file(),
                no_display: compat::string(&v, "reason", 100).as_deref()
                    == Some("desktop unavailable"),
            }),
            "responding" => Some(Event::Responding(match compat::field(&v, "responding") {
                Some(Value::Bool(b)) => Some(*b),
                _ => None,
            })),
            "not-started" => Some(Event::NotStarted { file: file() }),
            "status" => Some(Event::Status(StatusReport {
                app: facts(&v)?,
                prompt: prompt_status(&v)?,
            })),
            _ => None,
        },
        _ => None,
    }
}

/// The notice for a report, or None if there is nothing to tell.
pub fn card(event: Event) -> Option<Card> {
    let about = |app: AppFacts,
                 title: String,
                 first: Vec<String>,
                 before: Vec<Action>,
                 after: Vec<Action>| {
        let mut lines = first;
        let mut actions = before;
        lines.extend(app.alternative.as_ref().map(Alternative::line));
        actions.extend(app.alternative.map(Action::OpenAlternative));
        actions.push(Action::Details(app.compat_id));
        actions.extend(after);
        Card {
            title,
            lines,
            actions,
        }
    };
    Some(match event {
        Event::Ask(app) => {
            let title = sanitize_card_text(
                &format!("{}: {}", app.name, app.label),
                MAX_CARD_TITLE_BYTES,
                "This app",
            );
            let first = vec![app.summary.clone()];
            about(app, title, first, vec![Action::TryAnyway], vec![Action::Mute, Action::NotNow])
        }
        Event::Ended(app, Some(text)) => {
            let title = sanitize_card_text(&app.name, MAX_CARD_TITLE_BYTES, "This app");
            about(app, title, vec![text], vec![Action::TryAnyway], vec![Action::Mute, Action::Dismiss])
        }
        // The window's own title is needed for "isn't responding"; see `still_open`.
        Event::Ended(_, None) | Event::Responding(_) | Event::Status(_) => return None,
        Event::Blocked { file, no_display } => Card {
            lines: vec![if no_display {
                "This app can't open because its connection to the desktop isn't ready. Try again, or sign out and back in."
            } else {
                "This file was blocked, so it wasn't opened."
            }
            .into()],
            title: file,
            actions: vec![Action::Dismiss],
        },
        Event::NotStarted { file } => could_not_open(&file),
    })
}

/// For a window still open after "Close window". `stuck` is false if Wine couldn't tell; the app
/// may then only be asking to save, so the text doesn't call it stuck.
pub fn still_open(title: &str, stuck: bool) -> Card {
    Card {
        title: sanitize_card_text(title, MAX_CARD_TITLE_BYTES, "This app"),
        lines: vec![
            if stuck {
                "This app isn't responding. You can keep waiting, or end it and lose unsaved work."
            } else {
                "This app is still open. It may be waiting for your answer. If you end it, unsaved work is lost."
            }
            .into(),
        ],
        actions: vec![Action::Wait, Action::EndApp],
    }
}

/// The one app a window belongs to: Wine names a window after its program file. None if no app
/// or more than one fits, because ending the wrong app would lose someone's work.
pub fn match_window<'a>(app_id: &str, exes: impl Iterator<Item = &'a str>) -> Option<usize> {
    if app_id.is_empty()
        || app_id.trim().is_empty()
        || app_id.len() > MAX_APP_ID_BYTES
        || app_id.contains('\0')
        || app_id.contains('/')
        || app_id.contains('\\')
        || app_id.contains("..")
        || app_id.chars().any(|c| c.is_control())
    {
        return None;
    }
    let wanted = app_id.to_lowercase();
    let mut hits = exes
        .take(MAX_EVENT_EXES)
        .enumerate()
        .filter(|(_, e)| e.rsplit(['/', '\\']).next().unwrap_or(e).to_lowercase() == wanted);
    let first = hits.next()?.0;
    (!wanted.is_empty() && hits.next().is_none()).then_some(first)
}

pub fn could_not_open(name: &str) -> Card {
    Card {
        title: sanitize_card_text(name, MAX_CARD_TITLE_BYTES, "This app"),
        lines: vec!["This app couldn't be opened.".into()],
        actions: vec![Action::Dismiss],
    }
}

pub const MAX_EVENT_FILE_BYTES: u64 = 256 * 1024;
pub const MAX_EVENT_PATH_BYTES: usize = 4096;

fn has_symlink_ancestor_events(path: &std::path::Path) -> bool {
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

/// TOCTOU-safe bounded event-log loader (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY`
/// + `fmeta.is_file()` + `MAX_EVENT_FILE_BYTES` cap). Returns clean offline copy with no raw user paths.
#[allow(dead_code)]
pub fn load_event_lines_from_file(path: &std::path::Path) -> Result<Vec<Event>, &'static str> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    let raw = path.to_string_lossy();
    if raw.trim().is_empty()
        || raw.len() > MAX_EVENT_PATH_BYTES
        || !path.is_absolute()
        || raw.contains('\0')
        || raw.chars().any(|c| c.is_control())
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        || raw.replace('\\', "/").split('/').any(|seg| seg == "..")
    {
        return Err("Event log path is not allowed.");
    }
    let vfs = format!("/{}", raw.trim_start_matches('/'));
    for sys in ["/dev/", "/proc/", "/sys/"] {
        if vfs.starts_with(sys) || vfs == sys[..sys.len() - 1] {
            return Err("System paths cannot be read as event logs.");
        }
    }
    if has_symlink_ancestor_events(path) {
        return Err("Symlinked event log paths are not allowed.");
    }
    const O_NOFOLLOW: i32 = 0x20000;
    const O_NONBLOCK: i32 = 0x800;
    const O_CLOEXEC: i32 = 0x80000;
    const O_NOCTTY: i32 = 0x100;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)
        .open(path)
        .map_err(|_| "Event log could not be opened safely.")?;
    let fmeta = file
        .metadata()
        .map_err(|_| "Event log metadata could not be read.")?;
    use std::os::unix::fs::PermissionsExt;
    if !fmeta.is_file()
        || (fmeta.permissions().mode() & 0o444) == 0
        || fmeta.len() > MAX_EVENT_FILE_BYTES
    {
        return Err("Event log must be a regular file within size limits.");
    }
    let mut buf = Vec::new();
    file.take(MAX_EVENT_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|_| "Event log could not be read.")?;
    if (buf.len() as u64) > MAX_EVENT_FILE_BYTES {
        return Err("Event log exceeds size limit.");
    }
    let mut splitter = Lines::default();
    let mut out = Vec::new();
    for line in splitter.push(&buf) {
        if let Some(ev) = parse(&line) {
            out.push(ev);
        }
    }
    Ok(out)
}

/// Scrub raw user-home paths from event diagnostic strings.
#[allow(dead_code)]
pub fn scrub_event_user_path(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(256));
    for word in raw.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        let scrubbed = crate::text::scrub_user_path(word);
        if scrubbed.contains("/<user-dir>") {
            out.push_str("<user-path>");
        } else {
            out.push_str(&scrubbed);
        }
        if out.len() >= 256 {
            while out.len() > 256 || !out.is_char_boundary(out.len()) {
                out.pop();
            }
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const APP: &str = r#""app":{"id":"db-1","name":"DB <b>Tool</b>","version":"1","status":"unstable","label":"Unstable","summary":"It crashed in our tests.","alternative":{"id":"alt-1","name":"Other","reason":"Does the same job."}}"#;

    fn show(line: &str) -> Option<Card> {
        parse(line).and_then(card)
    }

    #[test]
    fn question_before_a_start() {
        let c = show(&format!(r#"{{"event":"ask",{APP}}}"#)).unwrap();
        assert_eq!(c.title, "DB <b>Tool</b>: Unstable");
        assert_eq!(
            c.lines,
            [
                "It crashed in our tests.",
                "Alternative: Other. Does the same job."
            ]
        );
        let texts: Vec<String> = c.actions.iter().map(Action::text).collect();
        assert_eq!(
            texts,
            [
                "Try anyway",
                "Open Other",
                "Details",
                "Mute for this app",
                "Not now"
            ]
        );
    }

    #[test]
    fn crash_notice_only_when_compat_says_so() {
        let quiet = format!(r#"{{"event":"ended","code":0,"crashed":false,{APP},"notice":null}}"#);
        assert!(parse(&quiet).is_some());
        assert_eq!(show(&quiet), None);
        let c = show(&format!(
            r#"{{"event":"ended","code":139,"crashed":true,{APP},"notice":{{"crashes":2,"text":"DB stopped 2 times in the last few minutes."}}}}"#
        ))
        .unwrap();
        assert_eq!(c.lines[0], "DB stopped 2 times in the last few minutes.");
        assert!(c.actions.contains(&Action::TryAnyway));
        assert!(c.actions.contains(&Action::Mute));
        assert!(c.actions.contains(&Action::Dismiss));
    }

    #[test]
    fn a_blocked_file_can_only_be_dismissed() {
        for reason in ["malicious", "desktop unavailable", "", "try anyway"] {
            let c = show(&format!(
                r#"{{"event":"blocked","file":"a.exe","reason":"{reason}"}}"#
            ))
            .unwrap();
            assert_eq!(
                (c.title.as_str(), &c.actions[..]),
                ("a.exe", &[Action::Dismiss][..])
            );
            assert_eq!(c.lines.len(), 1);
            assert_eq!(
                c.lines[0].contains("sign out"),
                reason == "desktop unavailable"
            );
        }
    }

    #[test]
    fn lines_across_reads() {
        let mut l = Lines::default();
        assert!(l.push(b"{\"a\"").is_empty());
        assert_eq!(l.push(b":1}\ntwo\nthr"), ["{\"a\":1}", "two"]);
        assert!(l.push(&vec![b'x'; MAX_LINE_BYTES + 5]).is_empty());
        assert_eq!(l.push(b"\n\xff\nok\n"), ["ok"]);
    }

    #[test]
    fn responding_and_window_match() {
        for (v, want) in [
            ("true", Some(true)),
            ("false", Some(false)),
            ("null", None),
            ("\"no\"", None),
        ] {
            let e = parse(&format!(r#"{{"event":"responding","responding":{v}}}"#));
            assert_eq!(e, Some(Event::Responding(want)));
        }
        assert!(still_open("A", true).lines[0].contains("isn't responding"));
        assert!(!still_open("A", false).lines[0].contains("responding"));
        let exes = ["/opt/a/App.exe", "/opt/b.exe", "/opt/c/b.EXE", "/opt/d.exe"];
        let hit = |id: &str| match_window(id, exes.into_iter());
        assert_eq!((hit("app.exe"), hit("d.exe")), (Some(0), Some(3)));
        assert_eq!((hit("b.exe"), hit("app"), hit("")), (None, None, None));
    }

    #[test]
    fn unknown_or_broken_reports_show_nothing() {
        for bad in [
            "",
            "null",
            "[]",
            "{}",
            r#"{"event":1}"#,
            r#"{"event":"new"}"#,
            r#"{"event":"ask"}"#,
            r#"{"event":"ask","app":{}}"#,
        ] {
            assert_eq!(show(bad), None, "{bad}");
        }
        assert!(show(r#"{"event":"not-started","file":"a.exe","code":2}"#).is_some());
    }

    #[test]
    fn status_contract_parses_quiet_prompt_and_never_pops_a_card() {
        let line = format!(
            r#"{{"event":"status",{APP},"prompt":{{"will_ask":true,"muted":false,"asked_status":null,"noticed_status":"unstable","recent_crashes":2,"crash_window_sec":600,"crash_limit":2}}}}"#
        );
        let report = parse_status(&line).expect("valid status line");
        assert_eq!(report.app.compat_id.as_deref(), Some("db-1"));
        assert_eq!(report.app.label, "Unstable");
        assert!(report.prompt.will_ask);
        assert!(!report.prompt.muted);
        assert_eq!(report.prompt.asked_status, None);
        assert_eq!(report.prompt.noticed_status.as_deref(), Some("unstable"));
        assert_eq!(report.prompt.recent_crashes, 2);
        assert_eq!(
            report.prompt.quiet_summary().as_deref(),
            Some("Closed unexpectedly recently (2 times).")
        );
        // Read-only status queries never spawn a popup card.
        assert_eq!(show(&line), None);

        let muted = PromptStatus {
            muted: true,
            ..report.prompt.clone()
        };
        assert_eq!(
            muted.quiet_summary().as_deref(),
            Some("Notices muted for this app.")
        );
        let clean = PromptStatus {
            muted: false,
            recent_crashes: 0,
            ..report.prompt
        };
        assert_eq!(clean.quiet_summary(), None);

        for bad in [
            format!(r#"{{"event":"status",{APP}}}"#),
            format!(
                r#"{{"event":"status",{APP},"prompt":{{"will_ask":"yes","muted":false,"asked_status":null,"noticed_status":null,"recent_crashes":0,"crash_window_sec":600,"crash_limit":2}}}}"#
            ),
            format!(
                r#"{{"event":"status",{APP},"prompt":{{"will_ask":false,"muted":false,"asked_status":null,"noticed_status":null,"recent_crashes":-1,"crash_window_sec":600,"crash_limit":2}}}}"#
            ),
        ] {
            assert_eq!(parse_status(&bad), None, "{bad}");
        }
    }

    #[test]
    fn rejects_oversized_nul_and_control_char_inputs() {
        assert_eq!(parse(&" ".repeat(MAX_LINE_BYTES + 1)), None);
        assert_eq!(parse("{\"event\":\"not-started\"}\0"), None);
        let c = still_open("Bad\x07\nTitle", true);
        assert_eq!(c.title, "BadTitle");
        assert_eq!(could_not_open("\x00\x1b").title, "This app");
        let exes = ["/opt/app.exe"];
        assert_eq!(match_window("app.exe\0", exes.into_iter()), None);
        assert_eq!(
            match_window(&"a".repeat(MAX_APP_ID_BYTES + 1), exes.into_iter()),
            None
        );
        assert_eq!(parse("{\"event\":\"not-started\"}\x07"), None);
        assert_eq!(match_window("../app.exe", exes.into_iter()), None);
        assert_eq!(match_window("   ", exes.into_iter()), None);
    }
    #[test]
    fn baremetal_events_toctou_file_load_and_pii_scrub_fail_closed() {
        let base = std::env::temp_dir().join(format!("wcos-events-bm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let log = base.join("events.jsonl");
        std::fs::write(&log, "{\"event\":\"not-started\",\"file\":\"demo.exe\"}\n").unwrap();
        let evs = load_event_lines_from_file(&log).unwrap();
        assert_eq!(evs.len(), 1);

        let link = base.join("link.jsonl");
        std::os::unix::fs::symlink(&log, &link).unwrap();
        let err = load_event_lines_from_file(&link).unwrap_err();
        assert!(!err.contains(&base.to_string_lossy().to_string()));
        assert!(load_event_lines_from_file(std::path::Path::new("/proc/self/cmdline")).is_err());
        assert!(load_event_lines_from_file(std::path::Path::new("/tmp/bad\0.jsonl")).is_err());
        assert!(load_event_lines_from_file(&base).is_err());

        let scrubbed = scrub_event_user_path("blocked /home/alice/Downloads/app.exe");
        assert!(!scrubbed.contains("alice") && scrubbed.contains("<user-path>"));

        let _ = std::fs::remove_dir_all(&base);
    }
}
