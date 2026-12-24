// SPDX-License-Identifier: MPL-2.0
//! CLI contract (DESIGN.md section 5): exit codes and exact stdout/stderr lines.

mod common;

use std::fs;
use std::process::{Command, Output};

use common::*;

fn run(args: &[&std::ffi::OsStr]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_wcos-verify"))
        .args(args)
        .output()
        .unwrap()
}

fn defs(src: &std::path::Path, keys: &std::path::Path, extra: &[&str]) -> Output {
    let mut a: Vec<&std::ffi::OsStr> = vec![
        "defs".as_ref(),
        "--source".as_ref(),
        src.as_os_str(),
        "--keys".as_ref(),
        keys.as_os_str(),
    ];
    a.extend(extra.iter().map(std::ffi::OsStr::new));
    run(&a)
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[test]
fn ok_line_and_exit_0() {
    let mut env = Env::new();
    let s = env.set(&[]);
    s.write(&env.key);
    let o = defs(&s.dir, &env.keys_dir, &[]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    assert_eq!(
        text(&o.stdout),
        format!(
            "wcos-verify: ok sequence=1 version=2026.12.1 key_id={} files=2\n",
            env.key.key_id
        )
    );
    assert!(o.stderr.is_empty());
}

#[test]
fn rejection_is_exit_1_with_code_on_stderr_only() {
    let mut env = Env::new();
    let s = env.set(&[]);
    let mb = s.write(&env.key);
    let mut bad = mb.clone();
    bad[3] ^= 1;
    fs::write(s.dir.join("manifest.json"), &bad).unwrap();
    let o = defs(&s.dir, &env.keys_dir, &[]);
    assert_eq!(o.status.code(), Some(1));
    assert!(o.stdout.is_empty());
    assert_eq!(
        text(&o.stderr),
        "wcos-verify: bad_signature: signature does not match the manifest\n"
    );
}

#[test]
fn policy_flags() {
    let mut env = Env::new();
    let s = env.set(&[]);
    s.write(&env.key);
    let t0 = T0.to_string();
    let o = defs(
        &s.dir,
        &env.keys_dir,
        &["--highest-sequence", "1", "--now", &t0],
    );
    assert_eq!(o.status.code(), Some(1));
    assert!(
        text(&o.stderr).starts_with("wcos-verify: rollback: sequence 1 is not newer than 1"),
        "{}",
        text(&o.stderr)
    );
    let o = defs(&s.dir, &env.keys_dir, &["--now", "2027-06-01T00:00:00Z"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(text(&o.stderr).starts_with("wcos-verify: expired: "));
    let o = defs(
        &s.dir,
        &env.keys_dir,
        &["--now", &t0, "--last-time", &(T0 + 2 * DAY).to_string()],
    );
    assert_eq!(o.status.code(), Some(1));
    assert!(text(&o.stderr).starts_with("wcos-verify: clock: "));
    let o = defs(
        &s.dir,
        &env.keys_dir,
        &["--now", &(T0 - 3 * DAY).to_string()],
    );
    assert!(text(&o.stderr).starts_with("wcos-verify: not_yet_valid: "));
    let o = defs(
        &s.dir,
        &env.keys_dir,
        &["--highest-sequence", "0", "--last-time", "0", "--now", &t0],
    );
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
}

#[test]
fn io_and_usage_are_exit_2() {
    let mut env = Env::new();
    let s = env.set(&[]);
    s.write(&env.key);
    let missing = env.tmp.path().join("no-keys");
    let o = defs(&s.dir, &missing, &[]);
    assert_eq!(o.status.code(), Some(2));
    assert!(o.stdout.is_empty());
    assert!(text(&o.stderr).starts_with("wcos-verify: io: cannot read key directory "));
    let o = defs(&env.tmp.path().join("no-src"), &env.keys_dir, &[]);
    assert_eq!(o.status.code(), Some(2));
    assert!(text(&o.stderr).starts_with("wcos-verify: io: cannot open manifest.json"));
    let src = s.dir.as_os_str();
    let usages: Vec<Vec<&std::ffi::OsStr>> = vec![
        vec![],
        vec!["verify".as_ref()],
        vec!["defs".as_ref()],
        vec!["defs".as_ref(), "--source".as_ref()],
        vec![
            "defs".as_ref(),
            "--source".as_ref(),
            src,
            "--bogus".as_ref(),
            "1".as_ref(),
        ],
        vec![
            "defs".as_ref(),
            "--source".as_ref(),
            src,
            "--source".as_ref(),
            src,
        ],
        vec![
            "defs".as_ref(),
            "--source".as_ref(),
            src,
            "--now".as_ref(),
            "yesterday".as_ref(),
        ],
        vec![
            "defs".as_ref(),
            "--source".as_ref(),
            src,
            "--highest-sequence".as_ref(),
            "-1".as_ref(),
        ],
        vec![
            "defs".as_ref(),
            "--source".as_ref(),
            src,
            "--highest-sequence".as_ref(),
            "9007199254740993".as_ref(),
        ],
        vec!["--version".as_ref(), "x".as_ref()],
    ];
    for a in usages {
        let o = run(&a);
        assert_eq!(o.status.code(), Some(2), "{a:?}");
        assert!(o.stdout.is_empty(), "{a:?}");
        assert!(
            text(&o.stderr).starts_with("wcos-verify: usage: "),
            "{a:?}: {}",
            text(&o.stderr)
        );
    }
}

#[test]
fn version_and_default_key_dir() {
    let o = run(&["--version".as_ref()]);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(
        text(&o.stdout),
        format!("wcos-verify {}\n", env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(wcos_verify::DEFAULT_KEYS_DIR, "/usr/lib/wcos/security/keys");
    // without --keys the read-only /usr location is used
    let tmp = TempDir::new("dk");
    let o = run(&["defs".as_ref(), "--source".as_ref(), tmp.path().as_os_str()]);
    if !std::path::Path::new(wcos_verify::DEFAULT_KEYS_DIR).exists() {
        assert_eq!(o.status.code(), Some(2));
        assert!(
            text(&o.stderr).contains("/usr/lib/wcos/security/keys"),
            "{}",
            text(&o.stderr)
        );
    }
}

#[test]
fn rejected_output_never_echoes_manifest_text() {
    let mut env = Env::new();
    let mut s = env.set(&[]);
    s.doc.file_set(0, "path", "\"rules/\\u001b[31mevil.yar\"");
    s.write(&env.key);
    let o = defs(&s.dir, &env.keys_dir, &[]);
    assert_eq!(o.status.code(), Some(1));
    assert!(!o.stderr.contains(&0x1b), "{}", text(&o.stderr));
    assert!(text(&o.stderr).starts_with("wcos-verify: bad_manifest: "));
}
