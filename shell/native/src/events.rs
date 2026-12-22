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
                if !std::mem::take(&mut self.skip) {
                    out.extend(String::from_utf8(line));
                }
            } else if self.line.len() >= MAX_LINE_BYTES {
                self.skip = true;
            } else {
                self.line.push(b);
            }
        }
        out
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
    let v = json::parse(line).ok()?;
    let file = || compat::string(&v, "file", 100).unwrap_or_else(|| "This app".into());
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
            let title = format!("{}: {}", app.name, app.label);
            let first = vec![app.summary.clone()];
            about(app, title, first, vec![Action::TryAnyway], vec![Action::Mute, Action::NotNow])
        }
        Event::Ended(app, Some(text)) => {
            let title = app.name.clone();
            about(app, title, vec![text], vec![Action::TryAnyway], vec![Action::Mute, Action::Dismiss])
        }
        // The window's own title is needed for "isn't responding"; see `still_open`.
        Event::Ended(_, None) | Event::Responding(_) => return None,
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
        title: title.into(),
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
    let wanted = app_id.to_lowercase();
    let mut hits = exes
        .enumerate()
        .filter(|(_, e)| e.rsplit(['/', '\\']).next().unwrap_or(e).to_lowercase() == wanted);
    let first = hits.next()?.0;
    (!wanted.is_empty() && hits.next().is_none()).then_some(first)
}

pub fn could_not_open(name: &str) -> Card {
    Card {
        title: name.into(),
        lines: vec!["This app couldn't be opened.".into()],
        actions: vec![Action::Dismiss],
    }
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
}
