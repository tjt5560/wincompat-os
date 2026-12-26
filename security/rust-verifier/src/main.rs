// SPDX-License-Identifier: MPL-2.0
//! `wcos-verify` CLI, for the broker to call as a subprocess.
//!
//!   wcos-verify defs --source DIR [--keys DIR] [--highest-sequence N] [--last-time T] [--now T]
//!   wcos-verify --version
//!
//! Exit 0: verified, stdout `wcos-verify: ok sequence=<n> version=<v> key_id=<id> files=<n>`.
//! Exit 1: rejected, empty stdout, stderr `wcos-verify: <code>: <message>`.
//! Exit 2: usage or operational error, stderr `wcos-verify: usage: ...` or `wcos-verify: io: ...`.
//! Giving any of --highest-sequence, --last-time or --now turns on the apply-time policy;
//! the missing ones default to 0, 0 and the system clock. T is Unix seconds or YYYY-MM-DDTHH:MM:SSZ.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

use std::ffi::OsString;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use wcos_verify::{
    parse_ts, validate_safe_dir_path, verify_bundle, Policy, TrustKeys, DEFAULT_KEYS_DIR,
    MAX_SEQUENCE,
};

const MAX_ARGS: usize = 32;
const USAGE: &str = "wcos-verify defs --source DIR [--keys DIR] [--highest-sequence N] [--last-time T] [--now T] | wcos-verify --version";

enum Outcome {
    Out(String),
    Rejected(String),
    Error(String),
}

#[derive(Default)]
struct Args {
    source: Option<PathBuf>,
    keys: Option<PathBuf>,
    highest: Option<u64>,
    last_time: Option<i64>,
    now: Option<i64>,
}

fn sanitize_stderr(msg: &str) -> String {
    wcos_verify::scrub_user_path(msg)
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn usage(msg: &str) -> Outcome {
    Outcome::Error(format!("usage: {}; {USAGE}", sanitize_stderr(msg)))
}

fn parse_time(s: &str) -> Option<i64> {
    let digits = s.strip_prefix('-').unwrap_or(s);
    if !digits.is_empty() && digits.len() <= 18 && digits.bytes().all(|c| c.is_ascii_digit()) {
        return s.parse().ok();
    }
    parse_ts(s)
}

fn parse_seq(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 16 || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>()
        .ok()
        .filter(|n| *n <= MAX_SEQUENCE.unsigned_abs())
}

fn run(argv: &[OsString]) -> Outcome {
    if argv.len() > MAX_ARGS {
        return usage("too many arguments");
    }
    let mut it = argv.iter();
    match it.next().and_then(|a| a.to_str()) {
        Some("--version") if argv.len() == 1 => {
            return Outcome::Out(format!("wcos-verify {}", env!("CARGO_PKG_VERSION")));
        }
        Some("--help" | "-h") if argv.len() == 1 => return Outcome::Out(format!("usage: {USAGE}")),
        Some("defs") => {}
        _ => return usage("expected 'defs' or '--version'"),
    }
    let mut a = Args::default();
    while let Some(flag) = it.next() {
        let Some(flag) = flag.to_str() else {
            return usage("unknown argument");
        };
        let Some(value) = it.next() else {
            return usage(&format!("{flag} needs a value"));
        };
        let text = value.to_str().unwrap_or("");
        let dup = match flag {
            "--source" => a.source.replace(PathBuf::from(value)).is_some(),
            "--keys" => a.keys.replace(PathBuf::from(value)).is_some(),
            "--highest-sequence" => match parse_seq(text) {
                Some(n) => a.highest.replace(n).is_some(),
                None => return usage("--highest-sequence must be an integer in 0..2^53"),
            },
            "--last-time" => match parse_time(text) {
                Some(t) => a.last_time.replace(t).is_some(),
                None => return usage("--last-time must be Unix seconds or YYYY-MM-DDTHH:MM:SSZ"),
            },
            "--now" => match parse_time(text) {
                Some(t) => a.now.replace(t).is_some(),
                None => return usage("--now must be Unix seconds or YYYY-MM-DDTHH:MM:SSZ"),
            },
            _ => return usage("unknown argument"),
        };
        if dup {
            return usage(&format!("{flag} given twice"));
        }
    }
    let Some(source) = a.source else {
        return usage("--source is required");
    };
    if let Err(reason) = validate_safe_dir_path(&source) {
        return usage(&format!("invalid --source: {reason}"));
    }
    let keys_dir = a.keys.unwrap_or_else(|| PathBuf::from(DEFAULT_KEYS_DIR));
    if let Err(reason) = validate_safe_dir_path(&keys_dir) {
        return usage(&format!("invalid --keys: {reason}"));
    }
    let policy = if a.highest.is_some() || a.last_time.is_some() || a.now.is_some() {
        let now = match a.now {
            Some(t) => t,
            None => match SystemTime::now().duration_since(UNIX_EPOCH) {
                Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
                Err(_) => return Outcome::Error("io: system clock is before 1970".into()),
            },
        };
        Some(Policy {
            highest_sequence: a.highest.unwrap_or(0),
            last_time: a.last_time.unwrap_or(0),
            now,
        })
    } else {
        None
    };
    let result =
        TrustKeys::load(&keys_dir).and_then(|keys| verify_bundle(&source, &keys, policy.as_ref()));
    match result {
        Ok(m) => Outcome::Out(format!(
            "wcos-verify: ok sequence={} version={} key_id={} files={}",
            m.sequence,
            m.version,
            m.key_id,
            m.files.len()
        )),
        Err(e) if e.code().is_operational() => Outcome::Error(e.to_string()),
        Err(e) => Outcome::Rejected(e.to_string()),
    }
}

fn main() -> ExitCode {
    let argv: Vec<OsString> = std::env::args_os().skip(1).collect();
    match run(&argv) {
        Outcome::Out(line) => {
            let mut out = std::io::stdout().lock();
            if writeln!(out, "{line}").and_then(|()| out.flush()).is_err() {
                return ExitCode::from(2);
            }
            ExitCode::SUCCESS
        }
        Outcome::Rejected(msg) => {
            let clean = sanitize_stderr(&msg);
            let _ = writeln!(std::io::stderr().lock(), "wcos-verify: {clean}");
            ExitCode::from(1)
        }
        Outcome::Error(msg) => {
            let clean = sanitize_stderr(&msg);
            let _ = writeln!(std::io::stderr().lock(), "wcos-verify: {clean}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unsafe_source_and_keys_paths_as_operational_error() {
        for bad in [
            "",
            "   ",
            "/tmp/baddir",
            "/tmp/../etc",
            "/tmp\\..\\etc",
            "/proc/self",
            "//proc/self",
        ] {
            let argv = vec![
                OsString::from("defs"),
                OsString::from("--source"),
                OsString::from(bad),
            ];
            assert!(
                matches!(run(&argv), Outcome::Error(_)),
                "expected Error for --source {bad:?}"
            );
            let argv_keys = vec![
                OsString::from("defs"),
                OsString::from("--source"),
                OsString::from("/tmp"),
                OsString::from("--keys"),
                OsString::from(bad),
            ];
            assert!(
                matches!(run(&argv_keys), Outcome::Error(_)),
                "expected Error for --keys {bad:?}"
            );
        }
        let too_many: Vec<OsString> = (0..=MAX_ARGS).map(|_| OsString::from("x")).collect();
        assert!(matches!(run(&too_many), Outcome::Error(_)));
    }
}
