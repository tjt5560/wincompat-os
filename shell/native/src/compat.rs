// SPDX-License-Identifier: MPL-2.0
//! Compatibility labels for Windows apps, from Compat's `compat_center.json` (format 1,
//! docs/compat/COMPATIBILITY_CENTER.md section 7.2). Plain Rust, no GTK.
//!
//! A file that can't be read, or has a format this code doesn't know, gives no labels at all.

use std::collections::HashMap;

use crate::json::{self, Value};
use crate::text::clean;

pub const DATA_FILE: &str = "/usr/share/wcos/compat_center.json";
pub const MAX_DATA_BYTES: u64 = 4 * 1024 * 1024;
const FORMAT: i64 = 1;

/// Shown for a Windows app with no entry in the file. Never guessed from a similar name.
pub const NOT_TESTED: &str = "Not tested yet";
/// Shown for every Windows app when the file can't be used.
pub const UNAVAILABLE: &str = "Compatibility information unavailable";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Works,
    WorksWithIssues,
    Unstable,
    NotWorking,
    Unknown,
}

impl Status {
    fn parse(s: &str) -> Option<Status> {
        match s {
            "works" => Some(Status::Works),
            "works_with_issues" => Some(Status::WorksWithIssues),
            "unstable" => Some(Status::Unstable),
            "not_working" => Some(Status::NotWorking),
            "unknown" => Some(Status::Unknown),
            _ => None,
        }
    }

    /// The app has known problems, so Start explains them and names the alternative.
    pub fn has_problems(self) -> bool {
        matches!(
            self,
            Status::WorksWithIssues | Status::Unstable | Status::NotWorking
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Alternative {
    /// Compat's id, to find it among the installed apps.
    pub id: String,
    pub name: String,
    pub reason: String,
}
impl Alternative {
    pub fn line(&self) -> String {
        format!("Alternative: {}. {}", self.name, self.reason)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub name: String,
    /// `x86` or `x64`.
    pub arch: String,
    pub status: Status,
    /// The label to show, in Compat's words.
    pub label: String,
    /// The version that was tested. The label isn't about any other version.
    pub version: String,
    pub summary: String,
    pub alternative: Option<Alternative>,
}

pub type Records = HashMap<String, Record>;

pub fn field<'a>(obj: &'a Value, key: &str) -> Option<&'a Value> {
    match obj {
        Value::Obj(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
        _ => None,
    }
}

pub fn string(obj: &Value, key: &str, max: usize) -> Option<String> {
    match field(obj, key) {
        Some(Value::Str(s)) => Some(clean(s, max)).filter(|s| !s.is_empty()),
        _ => None,
    }
}

/// None if the field is missing or malformed, Some(None) if there is no alternative.
pub fn alternative(app: &Value) -> Option<Option<Alternative>> {
    Some(match field(app, "alternative")? {
        Value::Null => None,
        a => Some(Alternative {
            id: string(a, "id", 100)?,
            name: string(a, "name", 80)?,
            reason: string(a, "reason", 240)?,
        }),
    })
}

fn record(app: &Value) -> Option<(String, Record)> {
    let id = match field(app, "id") {
        Some(Value::Str(s)) if !s.is_empty() => s.clone(),
        _ => return None,
    };
    let status = match field(app, "status") {
        Some(Value::Str(s)) => Status::parse(s)?,
        _ => return None,
    };
    let alternative = alternative(app)?;
    Some((
        id,
        Record {
            name: string(app, "name", 80)?,
            arch: string(app, "arch", 20)?,
            status,
            label: string(app, "label", 40)?,
            version: string(app, "version", 40)?,
            summary: string(app, "summary", 240)?,
            // Only for an app with known problems, whatever the file says.
            alternative: alternative.filter(|_| status.has_problems()),
        },
    ))
}

/// Read the whole file. One bad entry refuses the file: a wrong label is worse than none.
pub fn parse(text: &str) -> Result<Records, &'static str> {
    let doc = json::parse(text)?;
    if field(&doc, "format") != Some(&Value::Int(Some(FORMAT))) {
        return Err("unknown format");
    }
    let Some(Value::Arr(apps)) = field(&doc, "apps") else {
        return Err("no app list");
    };
    let mut out = Records::new();
    for app in apps {
        let (id, rec) = record(app).ok_or("an entry is incomplete")?;
        if out.insert(id, rec).is_some() {
            return Err("an app is listed twice");
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const REAL: &str = include_str!("../../../compat/apps/compat_center.json");

    fn one(status: &str, alternative: &str) -> String {
        format!(
            r#"{{"format": 1, "apps": [{{"id": "a", "name": "A", "arch": "x64", "status": "{status}", "label": "L",
               "version": "1", "summary": "S", "alternative": {alternative}}}]}}"#
        )
    }

    #[test]
    fn reads_the_file_compat_generates() {
        let recs = parse(REAL).expect("compat_center.json");
        let npp = &recs["notepadpp-x64-8.9.9.1"];
        assert_eq!((npp.status, npp.label.as_str()), (Status::Works, "Works"));
        assert_eq!(npp.version, "8.9.9.1");
        for r in recs.values() {
            assert!(r.alternative.is_none() || r.status.has_problems());
        }
    }

    #[test]
    fn refuses_what_it_does_not_know() {
        assert!(parse(&one("works", "null")).is_ok());
        assert!(parse(&one("works", "null").replace("\"format\": 1", "\"format\": 2")).is_err());
        assert!(parse(&one("works", "null").replace("\"format\": 1,", "")).is_err());
        assert!(parse(&one("splendid", "null")).is_err());
        assert!(parse(&one("works", "\"text\"")).is_err());
        assert!(parse(r#"{"format": 1}"#).is_err());
        assert!(parse("").is_err());
    }

    #[test]
    fn alternative_only_with_problems() {
        let alt = r#"{"id": "b", "name": "B", "reason": "R"}"#;
        let get = |s| parse(&one(s, alt)).unwrap()["a"].alternative.clone();
        assert_eq!(get("works"), None);
        assert_eq!(get("unknown"), None);
        assert_eq!(get("unstable").unwrap().name, "B");
    }

    #[test]
    fn text_is_cleaned() {
        let t = one("works", "null").replace("\"L\"", "\"Wo\\u202erks\\n\"");
        assert_eq!(parse(&t).unwrap()["a"].label, "Works");
    }
}
