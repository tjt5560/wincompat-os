// SPDX-License-Identifier: MPL-2.0
//! Library-level tests: every rule of DESIGN.md section 2 and the Python test suite's cases,
//! including each TightenedFormat case. Keys are throwaway, generated per run.

mod common;

use std::fs;
use std::os::unix::fs::symlink;

use common::*;
use wcos_verify::{
    base64, parse_key_file, parse_manifest, parse_sig_file, verify_and_parse, verify_bundle, Code,
    Policy, TrustKeys, DOMAIN, MAX_FILES, MAX_MANIFEST, SIG_MAGIC,
};

fn code<T: std::fmt::Debug>(r: Result<T, wcos_verify::VerifyError>) -> Code {
    r.unwrap_err().code()
}

fn base_doc() -> (Env, Set) {
    let mut env = Env::new();
    let s = env.set(&[]);
    (env, s)
}

#[test]
fn valid_set_verifies() {
    let (env, s) = base_doc();
    s.write(&env.key);
    let m = verify_bundle(&s.dir, &env.keys(), None).unwrap();
    assert_eq!(
        (m.sequence, m.files.len(), m.key_id.as_str()),
        (1, 2, env.key.key_id.as_str())
    );
    assert_eq!(m.created_ts, T0 - DAY);
    assert_eq!(m.files[0].path, "rules/wcos-test.yar");
}

#[test]
fn strict_rejections() {
    let (env, s) = base_doc();
    type Mut = fn(&mut Doc);
    let cases: Vec<(&str, Mut)> = vec![
        ("unknown top key", |d| d.set("extra", "1")),
        ("missing key", |d| d.remove("expires")),
        ("unknown file key", |d| d.file_set(0, "mode", "1")),
        ("format 2", |d| d.set("format", "2")),
        ("format 0", |d| d.set("format", "0")),
        ("type", |d| d.set("type", "\"other\"")),
        ("sequence 0", |d| d.set("sequence", "0")),
        ("sequence bool", |d| d.set("sequence", "true")),
        ("sequence str", |d| d.set("sequence", "\"1\"")),
        ("sequence huge", |d| {
            d.set("sequence", "1152921504606846976")
        }),
        ("sequence 2^53+1", |d| d.set("sequence", "9007199254740993")),
        ("sequence null", |d| d.set("sequence", "null")),
        ("version odd", |d| d.set("version", "\"../x\"")),
        ("bad time", |d| d.set("created", "\"2026-12-14 12:00:00\"")),
        ("expires before created", |d| {
            let c = d.get("created");
            d.set("expires", &c)
        }),
        ("validity too long", |d| {
            d.set("expires", "\"2030-01-01T00:00:00Z\"")
        }),
        ("key id", |d| d.set("key_id", "\"XYZ\"")),
        ("no files", |d| d.files_raw = Some("[]".into())),
        ("files not list", |d| d.files_raw = Some("{}".into())),
        ("path traversal", |d| {
            d.file_set(0, "path", "\"rules/../../etc/x.yar\"")
        }),
        ("absolute path", |d| d.file_set(0, "path", "\"/etc/x.yar\"")),
        ("wrong dir", |d| d.file_set(0, "path", "\"bin/x.yar\"")),
        ("wrong ext", |d| d.file_set(0, "path", "\"rules/x.sh\"")),
        ("nested dir", |d| d.file_set(0, "path", "\"rules/a/b.yar\"")),
        ("dotfile", |d| d.file_set(0, "path", "\"rules/.x.yar\"")),
        ("nul", |d| d.file_set(0, "path", "\"rules/a\\u0000.yar\"")),
        ("dup path", |d| {
            let f = d.files[0].clone();
            d.files.push(f)
        }),
        ("size negative", |d| d.file_set(0, "size", "-1")),
        ("size float", |d| d.file_set(0, "size", "1.5")),
        ("size huge", |d| d.file_set(0, "size", "1099511627776")),
        ("sha short", |d| d.file_set(0, "sha256", "\"ab\"")),
        ("sha upper", |d| {
            d.file_set(0, "sha256", &js(&"A".repeat(64)))
        }),
        ("license odd", |d| d.file_set(0, "license", "\"GPL 2; rm\"")),
        ("source control char", |d| {
            d.file_set(0, "source", "\"x\\ny\"")
        }),
        ("no hashes.json", |d| {
            d.files.pop();
        }),
        ("files not objects", |d| d.files_raw = Some("[1, 2]".into())),
        ("min_engine 0", |d| d.set("min_engine", "0")),
        ("min_engine 1001", |d| d.set("min_engine", "1001")),
    ];
    let good = s.doc.render();
    assert!(parse_manifest(good.as_bytes()).is_ok());
    for (label, f) in cases {
        let mut d = s.doc.clone();
        f(&mut d);
        let text = d.render();
        assert_ne!(text, good, "{label}");
        assert_eq!(
            code(parse_manifest(text.as_bytes())),
            Code::BadManifest,
            "{label}"
        );
        // signed, so the parse is really reached
        s.write_signed(&env.key, text.as_bytes());
        assert_eq!(
            code(verify_bundle(&s.dir, &env.keys(), None)),
            Code::BadManifest,
            "{label}"
        );
    }
}

#[test]
fn raw_json_attacks() {
    let (_env, s) = base_doc();
    let text = s.doc.render();
    let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
    let raws: Vec<(&str, Vec<u8>)> = vec![
        (
            "duplicate key",
            format!("{}, \"sequence\": 99}}", &text[..text.len() - 1]).into_bytes(),
        ),
        (
            "NaN",
            text.replacen("\"sequence\": 1", "\"sequence\": NaN", 1)
                .into_bytes(),
        ),
        (
            "float",
            text.replacen("\"sequence\": 1", "\"sequence\": 1.0", 1)
                .into_bytes(),
        ),
        ("array", b"[1]".to_vec()),
        ("string", b"\"x\"".to_vec()),
        ("empty", b"".to_vec()),
        ("bad utf8", b"\xff".to_vec()),
        ("deep", deep.into_bytes()),
        ("big", vec![b' '; MAX_MANIFEST + 1]),
        ("trailing junk", format!("{text}x").into_bytes()),
        ("null", b"null".to_vec()),
        ("bom", format!("\u{feff}{text}").into_bytes()),
    ];
    for (label, raw) in raws {
        assert_eq!(code(parse_manifest(&raw)), Code::BadManifest, "{label}");
    }
    // trailing whitespace stays accepted
    assert!(parse_manifest(format!("{text} \n\t\r").as_bytes()).is_ok());
}

#[test]
fn too_many_files() {
    let (_env, s) = base_doc();
    let mut d = s.doc.clone();
    let mut items: Vec<String> = (0..=MAX_FILES)
        .map(|i| format!("{{\"path\": \"rules/r{i}.yar\", \"size\": 1, \"sha256\": \"{}\", \"license\": \"MIT\", \"source\": \"s\"}}", "0".repeat(64)))
        .collect();
    d.files_raw = Some(format!("[{}]", items.join(", ")));
    assert_eq!(
        code(parse_manifest(d.render().as_bytes())),
        Code::BadManifest
    );
    // exactly MAX_FILES (with hashes.json) is fine for the parser
    items.truncate(MAX_FILES - 1);
    items.push(format!("{{\"path\": \"hashes.json\", \"size\": 1, \"sha256\": \"{}\", \"license\": \"MIT\", \"source\": \"s\"}}", "0".repeat(64)));
    d.files_raw = Some(format!("[{}]", items.join(", ")));
    assert!(parse_manifest(d.render().as_bytes()).is_ok());
}

#[test]
fn tampering_and_signatures() {
    let (env, s) = base_doc();
    let mb = s.write(&env.key);
    let sb = fs::read(s.dir.join("manifest.sig")).unwrap();
    let keys = env.keys();
    assert_eq!(verify_and_parse(&mb, &sb, &keys).unwrap().sequence, 1);
    for i in [0, mb.len() / 2, mb.len() - 1] {
        let mut bad = mb.clone();
        bad[i] ^= 1;
        assert_eq!(code(verify_and_parse(&bad, &sb, &keys)), Code::BadSignature);
    }
    let (kid, mut sig) = parse_sig_file(&sb).unwrap();
    sig[5] ^= 1;
    let sbad = format!("{SIG_MAGIC} {kid} {}\n", base64::encode(&sig));
    assert_eq!(
        code(verify_and_parse(&mb, sbad.as_bytes(), &keys)),
        Code::BadSignature
    );
    // unknown key, forged by another key under our id, revoked key
    let other = TestKey::new();
    assert_eq!(
        code(verify_and_parse(
            &mb,
            &sb,
            &TrustKeys::from_public_keys([other.public])
        )),
        Code::UnknownKey
    );
    let mut msg = DOMAIN.to_vec();
    msg.extend_from_slice(&mb);
    let forged = format!(
        "{SIG_MAGIC} {} {}\n",
        env.key.key_id,
        base64::encode(&other.sign(&msg))
    );
    assert_eq!(
        code(verify_and_parse(&mb, forged.as_bytes(), &keys)),
        Code::BadSignature
    );
    // domain separation: signed without the prefix
    let raw = format!(
        "{SIG_MAGIC} {} {}\n",
        env.key.key_id,
        base64::encode(&env.key.sign(&mb))
    );
    assert_eq!(
        code(verify_and_parse(&mb, raw.as_bytes(), &keys)),
        Code::BadSignature
    );
    // the signature is checked before parsing: unsigned garbage is bad_signature, not bad_manifest
    assert_eq!(
        code(verify_and_parse(b"not json", &sb, &keys)),
        Code::BadSignature
    );
    fs::write(
        env.keys_dir.join(format!("{}.revoked", env.key.key_id)),
        b"",
    )
    .unwrap();
    assert_eq!(code(TrustKeys::load(&env.keys_dir)), Code::UnknownKey);
}

#[test]
fn manifest_key_id_must_match_signer() {
    let (env, mut s) = base_doc();
    let other = TestKey::new();
    s.doc.set("key_id", &js(&other.key_id));
    s.write(&env.key);
    assert_eq!(
        code(verify_bundle(&s.dir, &env.keys(), None)),
        Code::BadManifest
    );
}

#[test]
fn min_engine() {
    let (env, mut s) = base_doc();
    s.doc.set("min_engine", "99");
    s.write(&env.key);
    assert_eq!(
        code(verify_bundle(&s.dir, &env.keys(), None)),
        Code::UnsupportedEngine
    );
}

#[test]
fn key_store_consistency() {
    let env = Env::new();
    fs::write(
        env.keys_dir.join("0123456789abcdef.pub"),
        format!("ed25519 {}\n", base64::encode(&[0u8; 32])),
    )
    .unwrap();
    assert_eq!(code(TrustKeys::load(&env.keys_dir)), Code::Corrupt);
    assert_eq!(code(parse_key_file(b"rsa AAAA")), Code::Corrupt);
    assert_eq!(
        code(TrustKeys::load(&env.tmp.path().join("missing"))),
        Code::Io
    );
    // bad names, symlinked key file
    let env2 = Env::new();
    fs::write(env2.keys_dir.join("XYZ.pub"), env2.key.pub_file()).unwrap();
    assert_eq!(code(TrustKeys::load(&env2.keys_dir)), Code::Corrupt);
    let env3 = Env::new();
    let real = env3.keys_dir.join(format!("{}.pub", env3.key.key_id));
    let moved = env3.tmp.path().join("elsewhere.pub");
    fs::rename(&real, &moved).unwrap();
    symlink(&moved, &real).unwrap();
    assert_eq!(code(TrustKeys::load(&env3.keys_dir)), Code::Corrupt);
    // other files are ignored; an empty directory has no usable key
    let env4 = Env::new();
    fs::write(env4.keys_dir.join("README"), b"x").unwrap();
    assert_eq!(env4.keys().len(), 1);
    let empty = env4.tmp.path().join("empty");
    fs::create_dir(&empty).unwrap();
    assert_eq!(code(TrustKeys::load(&empty)), Code::UnknownKey);
}

#[test]
fn policy_rollback_expiry_clock() {
    let (env, s) = base_doc();
    s.write(&env.key);
    let keys = env.keys();
    let p = |highest: u64, last_time: i64, now: i64| Policy {
        highest_sequence: highest,
        last_time,
        now,
    };
    assert!(verify_bundle(&s.dir, &keys, Some(&p(0, 0, T0))).is_ok());
    assert_eq!(
        code(verify_bundle(&s.dir, &keys, Some(&p(1, 0, T0)))),
        Code::Rollback
    );
    assert_eq!(
        code(verify_bundle(&s.dir, &keys, Some(&p(5, 0, T0)))),
        Code::Rollback
    );
    assert_eq!(
        code(verify_bundle(&s.dir, &keys, Some(&p(0, 0, T0 + 30 * DAY)))),
        Code::Expired
    );
    assert!(verify_bundle(&s.dir, &keys, Some(&p(0, 0, T0 + 30 * DAY - 1))).is_ok());
    assert_eq!(
        code(verify_bundle(
            &s.dir,
            &keys,
            Some(&p(0, 0, T0 - 2 * DAY - 1))
        )),
        Code::NotYetValid
    );
    assert!(verify_bundle(&s.dir, &keys, Some(&p(0, 0, T0 - 2 * DAY))).is_ok());
    assert_eq!(
        code(verify_bundle(&s.dir, &keys, Some(&p(0, T0 + DAY + 1, T0)))),
        Code::Clock
    );
    assert!(verify_bundle(&s.dir, &keys, Some(&p(0, T0 + DAY, T0))).is_ok());
    // extreme inputs never overflow
    assert_eq!(
        code(verify_bundle(
            &s.dir,
            &keys,
            Some(&p(u64::MAX, i64::MIN, i64::MAX))
        )),
        Code::Expired
    );
    assert_eq!(
        code(verify_bundle(
            &s.dir,
            &keys,
            Some(&p(0, i64::MAX, i64::MIN))
        )),
        Code::Clock
    );
}

#[test]
fn file_attacks_in_source() {
    let env = Env::new();
    type Tamper = fn(&std::path::Path);
    let cases: Vec<(&str, Tamper)> = vec![
        ("appended", |d| {
            fs::write(
                d.join("rules/wcos-test.yar"),
                b"rule x { condition: true }\n// longer than before\n",
            )
            .unwrap()
        }),
        ("same size, other content", |d| {
            let p = d.join("rules/wcos-test.yar");
            let mut b = fs::read(&p).unwrap();
            b[0] ^= 1;
            fs::write(p, b).unwrap()
        }),
        ("truncated", |d| {
            fs::write(d.join("hashes.json"), b"{").unwrap()
        }),
        ("missing", |d| {
            fs::remove_file(d.join("hashes.json")).unwrap()
        }),
        ("symlinked file", |d| {
            let p = d.join("hashes.json");
            let out = d.with_extension("outside");
            fs::rename(&p, &out).unwrap();
            symlink(&out, &p).unwrap()
        }),
        ("symlinked dir", |d| {
            let out = d.with_extension("rules-outside");
            fs::rename(d.join("rules"), &out).unwrap();
            symlink(&out, d.join("rules")).unwrap()
        }),
        ("fifo (must not hang)", |d| {
            fs::remove_file(d.join("hashes.json")).unwrap();
            assert!(std::process::Command::new("mkfifo")
                .arg(d.join("hashes.json"))
                .status()
                .unwrap()
                .success())
        }),
        ("rules is a file", |d| {
            fs::remove_dir_all(d.join("rules")).unwrap();
            fs::write(d.join("rules"), b"x").unwrap()
        }),
    ];
    for (i, (label, f)) in cases.into_iter().enumerate() {
        let dir = env.tmp.path().join(format!("fa{i}"));
        let s = new_set(&dir, &env.key, 1, &[]);
        s.write(&env.key);
        assert!(verify_bundle(&dir, &env.keys(), None).is_ok(), "{label}");
        f(&dir);
        assert_eq!(
            code(verify_bundle(&dir, &env.keys(), None)),
            Code::FileMismatch,
            "{label}"
        );
    }
}

#[test]
fn manifest_and_signature_file_errors() {
    let env = Env::new();
    let dir = env.tmp.path().join("m");
    let s = new_set(&dir, &env.key, 1, &[]);
    let mb = s.write(&env.key);
    // missing manifest or source directory: io
    assert_eq!(
        code(verify_bundle(
            &env.tmp.path().join("nope"),
            &env.keys(),
            None
        )),
        Code::Io
    );
    fs::remove_file(dir.join("manifest.sig")).unwrap();
    assert_eq!(code(verify_bundle(&dir, &env.keys(), None)), Code::Io);
    // oversized signature file: io (bounded read), malformed one: bad_signature_file
    fs::write(dir.join("manifest.sig"), vec![b'x'; 513]).unwrap();
    assert_eq!(code(verify_bundle(&dir, &env.keys(), None)), Code::Io);
    fs::write(dir.join("manifest.sig"), b"wcos-sig-v1 x y\n").unwrap();
    assert_eq!(
        code(verify_bundle(&dir, &env.keys(), None)),
        Code::BadSignatureFile
    );
    s.write_signed(&env.key, &mb);
    // symlinked manifest: io (O_NOFOLLOW); manifest that is a directory: io (as Python's OSError)
    let out = env.tmp.path().join("manifest-outside.json");
    fs::rename(dir.join("manifest.json"), &out).unwrap();
    symlink(&out, dir.join("manifest.json")).unwrap();
    assert_eq!(code(verify_bundle(&dir, &env.keys(), None)), Code::Io);
    fs::remove_file(dir.join("manifest.json")).unwrap();
    fs::create_dir(dir.join("manifest.json")).unwrap();
    assert_eq!(code(verify_bundle(&dir, &env.keys(), None)), Code::Io);
    // a listed file that is a directory: io too
    fs::remove_dir(dir.join("manifest.json")).unwrap();
    s.write_signed(&env.key, &mb);
    fs::remove_file(dir.join("hashes.json")).unwrap();
    fs::create_dir(dir.join("hashes.json")).unwrap();
    assert_eq!(code(verify_bundle(&dir, &env.keys(), None)), Code::Io);
    fs::remove_file(dir.join("manifest.json")).unwrap();
    fs::create_dir(dir.join("manifest.json")).unwrap();
    // oversized manifest: io before any parsing
    fs::remove_dir(dir.join("manifest.json")).unwrap();
    fs::write(dir.join("manifest.json"), vec![b' '; MAX_MANIFEST + 1]).unwrap();
    assert_eq!(code(verify_bundle(&dir, &env.keys(), None)), Code::Io);
}

// ---------------------------------------------------------------- TightenedFormat (Dec 15, 2026)

#[test]
fn trailing_newline_rejected_in_every_regex_field() {
    let (env, s) = base_doc();
    let add_nl = |raw: String| format!("{}\\n\"", &raw[..raw.len() - 1]);
    for field in ["version", "key_id", "created", "expires"] {
        let mut d = s.doc.clone();
        d.set(field, &add_nl(d.get(field)));
        assert_eq!(
            code(parse_manifest(d.render().as_bytes())),
            Code::BadManifest,
            "{field}"
        );
    }
    for field in ["path", "sha256", "license", "source"] {
        let mut d = s.doc.clone();
        d.file_set(0, field, &add_nl(d.file_get(0, field)));
        assert_eq!(
            code(parse_manifest(d.render().as_bytes())),
            Code::BadManifest,
            "{field}"
        );
    }
    let good = base64::encode(&[0u8; 64]);
    let sig = format!("{SIG_MAGIC} {}\n {good}\n", env.key.key_id);
    assert_eq!(code(parse_sig_file(sig.as_bytes())), Code::BadSignatureFile);
    // key-file names: a name with a trailing newline is not a key id
    let e = Env::new();
    fs::write(
        e.keys_dir.join(format!("{}\n.pub", e.key.key_id)),
        e.key.pub_file(),
    )
    .unwrap();
    assert_eq!(code(TrustKeys::load(&e.keys_dir)), Code::Corrupt);
}

#[test]
fn timestamps_and_digit_fields_are_ascii_only() {
    let (_env, s) = base_doc();
    for digits in [
        "\u{ff12}\u{ff10}\u{ff12}\u{ff16}",
        "\u{0662}\u{0660}\u{0662}\u{0666}",
    ] {
        for field in ["created", "expires"] {
            let mut d = s.doc.clone();
            let cur = d.get(field);
            let v = format!("{digits}{}", &cur[5..cur.len() - 1]);
            d.set(field, &js(&v));
            assert_eq!(
                code(parse_manifest(d.render().as_bytes())),
                Code::BadManifest,
                "{field}"
            );
            // the same digits written raw (not escaped)
            d.set(field, &format!("\"{v}\""));
            assert_eq!(
                code(parse_manifest(d.render().as_bytes())),
                Code::BadManifest,
                "{field} raw"
            );
        }
    }
    let raw = s
        .doc
        .render()
        .replacen("\"sequence\": 1", "\"sequence\": \u{ff11}", 1);
    assert!(raw.contains("\u{ff11}"));
    assert_eq!(code(parse_manifest(raw.as_bytes())), Code::BadManifest);
    assert_eq!(wcos_verify::parse_ts("2026-12-14T12:00:00Z"), Some(T0));
}

fn noncanonical(b64: &str) -> String {
    const ALPHA: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let i = b64.trim_end_matches('=').len() - 1;
    let want = base64::decode_canonical(b64.as_bytes()).unwrap();
    for ch in ALPHA.chars() {
        let t = format!("{}{}{}", &b64[..i], ch, &b64[i + 1..]);
        if t != b64 {
            // same decoded bytes when trailing bits are ignored: same 6-bit prefix
            let orig = ALPHA.find(&b64[i..=i]).unwrap();
            let new = ALPHA.find(ch).unwrap();
            let pad = b64.len() - b64.trim_end_matches('=').len();
            let keep = if pad == 2 { 0b110000 } else { 0b111100 };
            if orig & keep == new & keep {
                assert!(base64::decode_canonical(t.as_bytes()).is_none());
                let _ = &want;
                return t;
            }
        }
    }
    panic!("no non-canonical variant");
}

#[test]
fn non_canonical_base64_rejected() {
    let (env, s) = base_doc();
    let mb = s.write(&env.key);
    let (kid, sig) = parse_sig_file(&fs::read(s.dir.join("manifest.sig")).unwrap()).unwrap();
    let canon = base64::encode(&sig);
    let ok = format!("{SIG_MAGIC} {kid} {canon}\n");
    assert_eq!(
        verify_and_parse(&mb, ok.as_bytes(), &env.keys())
            .unwrap()
            .sequence,
        1
    );
    let bad = format!("{SIG_MAGIC} {kid} {}\n", noncanonical(&canon));
    assert_eq!(code(parse_sig_file(bad.as_bytes())), Code::BadSignatureFile);
    assert_eq!(
        code(verify_and_parse(&mb, bad.as_bytes(), &env.keys())),
        Code::BadSignatureFile
    );
    let pubk = base64::encode(&env.key.public);
    assert_eq!(
        parse_key_file(format!("ed25519 {pubk}\n").as_bytes()).unwrap(),
        env.key.public
    );
    assert_eq!(
        code(parse_key_file(
            format!("ed25519 {}\n", noncanonical(&pubk)).as_bytes()
        )),
        Code::Corrupt
    );
}

#[test]
fn lone_surrogates_and_non_utf8_rejected() {
    let (env, s) = base_doc();
    let text = s.doc.render();
    let src = s.doc.file_get(0, "source");
    let ver = format!("\"version\": {}", s.doc.get("version"));
    let cases = [
        ("surrogate in source", text.replacen(&src, "\"\\ud800\"", 1)),
        (
            "surrogate in version",
            text.replacen(&ver, "\"version\": \"\\udfff\"", 1),
        ),
        (
            "surrogate key",
            format!("{}, \"\\ud800\": 1}}", &text[..text.len() - 1]),
        ),
        (
            "surrogate pair half",
            text.replacen(&src, "\"x\\ud83d\"", 1),
        ),
    ];
    for (label, raw) in &cases {
        assert_ne!(raw, &text, "{label}");
        assert_eq!(
            code(parse_manifest(raw.as_bytes())),
            Code::BadManifest,
            "{label}"
        );
    }
    // a valid pair decodes, then the field rule (printable ASCII) rejects it
    let pair = text.replacen(&src, "\"\\ud83d\\ude00\"", 1);
    assert_eq!(code(parse_manifest(pair.as_bytes())), Code::BadManifest);
    let mut latin1 = text.clone().into_bytes();
    latin1.push(0xff);
    let mut utf16 = vec![0xff, 0xfe];
    for u in text.encode_utf16() {
        utf16.extend_from_slice(&u.to_le_bytes());
    }
    for (label, raw) in [
        ("latin-1", latin1),
        ("utf-16", utf16),
        ("overlong", b"{\"format\": \xc0\xaf}".to_vec()),
    ] {
        assert_eq!(code(parse_manifest(&raw)), Code::BadManifest, "{label}");
    }
    // signed: still bad_manifest (the parse runs after the signature check)
    let bad = text.replacen(&src, "\"\\ud800\"", 1);
    s.write_signed(&env.key, bad.as_bytes());
    assert_eq!(
        code(verify_bundle(&s.dir, &env.keys(), None)),
        Code::BadManifest
    );
}

#[test]
fn rule_file_name_limit_is_100_characters() {
    let mut env = Env::new();
    for (n, ok) in [(99, true), (100, true), (101, false)] {
        for ext in [".yar", ".yara"] {
            let name = format!("{}{ext}", "r".repeat(n));
            let s = env.set(&[(&name, "rule r { condition: false }\n")]);
            s.write(&env.key);
            let r = verify_bundle(&s.dir, &env.keys(), None);
            if ok {
                assert!(r.is_ok(), "{n}{ext}");
            } else {
                assert_eq!(code(r), Code::BadManifest, "{n}{ext}");
            }
        }
    }
}
