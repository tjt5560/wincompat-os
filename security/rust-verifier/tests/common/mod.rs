// SPDX-License-Identifier: MPL-2.0
//! Test-time publisher for definition sets. Keys are generated per run from OS-seeded
//! randomness and live only in memory; nothing here is a real or committed signing key.
#![allow(dead_code)]

use std::collections::hash_map::RandomState;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use wcos_verify::{base64, key_id_of, DOMAIN, SIG_MAGIC};

/// 2026-12-14T12:00:00Z, the Python fixtures' T0.
pub const T0: i64 = 1_797_249_600;
pub const DAY: i64 = 86_400;

fn random_bytes() -> [u8; 32] {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut h = Sha256::new();
    for i in 0..8u64 {
        let mut s = RandomState::new().build_hasher();
        s.write_u64(i);
        s.write_u128(nanos);
        s.write_u32(std::process::id());
        h.update(s.finish().to_le_bytes());
    }
    h.update(nanos.to_le_bytes());
    h.finalize().into()
}

/// Throwaway Ed25519 key. TEST ONLY.
pub struct TestKey {
    sk: SigningKey,
    pub public: [u8; 32],
    pub key_id: String,
}

impl TestKey {
    pub fn new() -> Self {
        let sk = SigningKey::from_bytes(&random_bytes());
        let public = sk.verifying_key().to_bytes();
        let key_id = key_id_of(&public);
        TestKey { sk, public, key_id }
    }

    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.sk.sign(msg).to_bytes()
    }

    pub fn sig_file(&self, manifest: &[u8]) -> Vec<u8> {
        let mut msg = DOMAIN.to_vec();
        msg.extend_from_slice(manifest);
        format!(
            "{SIG_MAGIC} {} {}\n",
            self.key_id,
            base64::encode(&self.sign(&msg))
        )
        .into_bytes()
    }

    pub fn pub_file(&self) -> String {
        format!("ed25519 {}\n", base64::encode(&self.public))
    }

    pub fn write_pub(&self, dir: &Path) {
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join(format!("{}.pub", self.key_id)), self.pub_file()).unwrap();
    }
}

/// Removed on drop.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> Self {
        let r = random_bytes();
        let name = format!(
            "wcos-verify-{tag}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            r[0], r[1], r[2], r[3], r[4], r[5]
        );
        let p = std::env::temp_dir().join(name);
        fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// JSON string encoding like Python's json.dumps (ensure_ascii).
pub fn js(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            '\u{8}' => o.push_str("\\b"),
            '\u{c}' => o.push_str("\\f"),
            c if (c as u32) < 0x20 || (c as u32) > 0x7e && c != '\u{7f}' => {
                let mut buf = [0u16; 2];
                for u in c.encode_utf16(&mut buf) {
                    o.push_str(&format!("\\u{:04x}", u));
                }
            }
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

pub fn fmt_ts(t: i64) -> String {
    let days = t.div_euclid(DAY);
    let secs = t.rem_euclid(DAY);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

pub fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .concat()
}

/// A manifest as raw JSON member texts, so tests can put any value anywhere.
#[derive(Clone, Debug)]
pub struct Doc {
    pub top: Vec<(String, String)>,
    pub files: Vec<Vec<(String, String)>>,
    pub files_raw: Option<String>,
}

fn set_in(v: &mut Vec<(String, String)>, k: &str, raw: &str) {
    match v.iter_mut().find(|(kk, _)| kk == k) {
        Some(e) => e.1 = raw.to_string(),
        None => v.push((k.to_string(), raw.to_string())),
    }
}

impl Doc {
    pub fn set(&mut self, k: &str, raw: &str) {
        set_in(&mut self.top, k, raw);
    }
    pub fn remove(&mut self, k: &str) {
        self.top.retain(|(kk, _)| kk != k);
    }
    pub fn get(&self, k: &str) -> String {
        self.top
            .iter()
            .find(|(kk, _)| kk == k)
            .map(|e| e.1.clone())
            .unwrap()
    }
    pub fn file_set(&mut self, i: usize, k: &str, raw: &str) {
        set_in(&mut self.files[i], k, raw);
    }
    pub fn file_get(&self, i: usize, k: &str) -> String {
        self.files[i]
            .iter()
            .find(|(kk, _)| kk == k)
            .map(|e| e.1.clone())
            .unwrap()
    }
    pub fn render(&self) -> String {
        let obj = |m: &Vec<(String, String)>, ind: &str| -> String {
            let items: Vec<String> = m
                .iter()
                .map(|(k, v)| format!("{ind} {}: {v}", js(k)))
                .collect();
            format!("{{\n{}\n{ind}}}", items.join(",\n"))
        };
        let files = match &self.files_raw {
            Some(r) => r.clone(),
            None => {
                let fs: Vec<String> = self
                    .files
                    .iter()
                    .map(|f| format!("  {}", obj(f, "  ")))
                    .collect();
                format!("[\n{}\n ]", fs.join(",\n"))
            }
        };
        let mut top = self.top.clone();
        if !top.iter().any(|(k, _)| k == "files") {
            top.push(("files".into(), files));
        }
        obj(&top, "")
    }
}

/// A definition set on disk plus its parts.
pub struct Set {
    pub dir: PathBuf,
    pub doc: Doc,
    pub files: Vec<(String, Vec<u8>)>,
}

/// Write the listed files and return the default manifest for them (not yet written).
pub fn new_set(dir: &Path, key: &TestKey, sequence: u64, extra_rules: &[(&str, &str)]) -> Set {
    fs::create_dir_all(dir.join("rules")).unwrap();
    let mut files = vec![
        (
            "rules/wcos-test.yar".to_string(),
            format!("rule wcos_test {{ condition: false }}\n// set {sequence}\n").into_bytes(),
        ),
        ("hashes.json".to_string(), b"{\"sha256\": []}\n".to_vec()),
    ];
    for (n, text) in extra_rules {
        files.push((format!("rules/{n}"), text.as_bytes().to_vec()));
    }
    let mut entries = Vec::new();
    for (p, data) in &files {
        fs::write(dir.join(p), data).unwrap();
        entries.push(vec![
            ("path".to_string(), js(p)),
            ("size".to_string(), data.len().to_string()),
            ("sha256".to_string(), js(&sha256_hex(data))),
            ("license".to_string(), js("CC0-1.0")),
            (
                "source".to_string(),
                js("WCOS project, original test rules"),
            ),
        ]);
    }
    let top = vec![
        ("format".to_string(), "1".to_string()),
        ("type".to_string(), js("wcos-definitions")),
        ("sequence".to_string(), sequence.to_string()),
        ("version".to_string(), js(&format!("2026.12.{sequence}"))),
        ("created".to_string(), js(&fmt_ts(T0 - DAY))),
        ("expires".to_string(), js(&fmt_ts(T0 + 30 * DAY))),
        ("key_id".to_string(), js(&key.key_id)),
        ("min_engine".to_string(), "1".to_string()),
    ];
    Set {
        dir: dir.to_path_buf(),
        doc: Doc {
            top,
            files: entries,
            files_raw: None,
        },
        files,
    }
}

impl Set {
    /// Write manifest bytes and sign them with key.
    pub fn write_signed(&self, key: &TestKey, manifest: &[u8]) {
        fs::write(self.dir.join("manifest.json"), manifest).unwrap();
        fs::write(self.dir.join("manifest.sig"), key.sig_file(manifest)).unwrap();
    }

    pub fn write(&self, key: &TestKey) -> Vec<u8> {
        let mb = self.doc.render().into_bytes();
        self.write_signed(key, &mb);
        mb
    }
}

/// A test environment: one trusted key in keys/, sets under src*/.
pub struct Env {
    pub tmp: TempDir,
    pub key: TestKey,
    pub keys_dir: PathBuf,
    n: u64,
}

impl Env {
    pub fn new() -> Self {
        let tmp = TempDir::new("t");
        let key = TestKey::new();
        let keys_dir = tmp.path().join("keys");
        key.write_pub(&keys_dir);
        Env {
            tmp,
            key,
            keys_dir,
            n: 0,
        }
    }

    /// A fresh, unsigned set with the next sequence number.
    pub fn set(&mut self, extra_rules: &[(&str, &str)]) -> Set {
        self.n += 1;
        let dir = self.tmp.path().join(format!("src{}", self.n));
        new_set(&dir, &self.key, self.n, extra_rules)
    }

    pub fn keys(&self) -> wcos_verify::TrustKeys {
        wcos_verify::TrustKeys::load(&self.keys_dir).unwrap()
    }
}
