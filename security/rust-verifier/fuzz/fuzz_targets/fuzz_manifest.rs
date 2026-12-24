// SPDX-License-Identifier: MPL-2.0
//! fuzz_manifest: manifest, signature-file and key-file parsers (plain libfuzzer-sys, stable Rust).
//!
//! Layers, all fed the same bytes (mirrors security/scanner-proto/tests/fuzz_manifest.py):
//!   1. parse_manifest / parse_sig_file / parse_key_file / json::parse / canonical base64:
//!      a value or a typed error, never a panic; accepted manifests satisfy every schema rule.
//!   2. verify_and_parse(input, signature of the fixed manifest) never succeeds unless the input
//!      is exactly that manifest.
//!   3. verify_and_parse(input, fresh valid signature): accepted manifests satisfy every rule.
//!      The placeholder key id "deadbeefdeadbeef" in the seeds is swapped for the run's key id.
//!
//! The signing key is generated per process from OS-seeded randomness; nothing is committed.
#![no_main]

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::OnceLock;

use ed25519_dalek::{Signer, SigningKey};
use libfuzzer_sys::fuzz_target;
use wcos_verify::{
    base64, is_allowed_path, json, key_id_of, parse_key_file, parse_manifest, parse_sig_file,
    parse_ts, verify_and_parse, Manifest, TrustKeys, DOMAIN, FORMAT, MAX_FILES, MAX_FILE_SIZE,
    MAX_MANIFEST, MAX_SEQUENCE, MAX_TOTAL, MAX_VALIDITY, SIG_MAGIC,
};

const PLACEHOLDER: &[u8] = b"deadbeefdeadbeef";

struct Fixture {
    sk: SigningKey,
    kid: String,
    keys: TrustKeys,
    manifest: Vec<u8>,
    sig: Vec<u8>,
}

fn sig_file(sk: &SigningKey, kid: &str, manifest: &[u8]) -> Vec<u8> {
    let mut msg = DOMAIN.to_vec();
    msg.extend_from_slice(manifest);
    format!(
        "{SIG_MAGIC} {kid} {}\n",
        base64::encode(&sk.sign(&msg).to_bytes())
    )
    .into_bytes()
}

fn fixture() -> &'static Fixture {
    static FX: OnceLock<Fixture> = OnceLock::new();
    FX.get_or_init(|| {
        let mut seed = [0u8; 32];
        for (i, chunk) in seed.chunks_mut(8).enumerate() {
            let mut h = RandomState::new().build_hasher();
            h.write_usize(i);
            h.write_u32(std::process::id());
            chunk.copy_from_slice(&h.finish().to_le_bytes());
        }
        let sk = SigningKey::from_bytes(&seed);
        let public = sk.verifying_key().to_bytes();
        let kid = key_id_of(&public);
        let manifest = format!(
            "{{\"format\": 1, \"type\": \"wcos-definitions\", \"sequence\": 7, \"version\": \"2026.12.7\", \
             \"created\": \"2026-12-13T12:00:00Z\", \"expires\": \"2027-01-13T12:00:00Z\", \"key_id\": \"{kid}\", \
             \"min_engine\": 1, \"files\": [{{\"path\": \"rules/wcos-test.yar\", \"size\": 10, \"sha256\": \"{z}\", \
             \"license\": \"CC0-1.0\", \"source\": \"WCOS project\"}}, {{\"path\": \"hashes.json\", \"size\": 2, \
             \"sha256\": \"{z}\", \"license\": \"CC0-1.0\", \"source\": \"WCOS project\"}}]}}",
            z = "0".repeat(64)
        )
        .into_bytes();
        let sig = sig_file(&sk, &kid, &manifest);
        Fixture { keys: TrustKeys::from_public_keys([public]), sk, kid, manifest, sig }
    })
}

fn replace_all(data: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        if data[i..].starts_with(from) {
            out.extend_from_slice(to);
            i += from.len();
        } else {
            out.push(data[i]);
            i += 1;
        }
    }
    out
}

fn check(m: &Manifest, signer: Option<&str>) {
    assert_eq!(m.format, FORMAT);
    assert!(m.sequence >= 1 && m.sequence <= MAX_SEQUENCE as u64);
    assert!(
        m.key_id.len() == 16
            && m.key_id
                .bytes()
                .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    );
    if let Some(k) = signer {
        assert_eq!(m.key_id, k);
    }
    assert_eq!(parse_ts(&m.created), Some(m.created_ts));
    assert_eq!(parse_ts(&m.expires), Some(m.expires_ts));
    assert!(m.created_ts < m.expires_ts && m.expires_ts - m.created_ts <= MAX_VALIDITY);
    assert!((1..=1000).contains(&m.min_engine));
    assert!(!m.files.is_empty() && m.files.len() <= MAX_FILES);
    let mut paths: Vec<&str> = m.files.iter().map(|f| f.path.as_str()).collect();
    assert!(paths.contains(&"hashes.json") && paths.iter().any(|p| p.starts_with("rules/")));
    paths.sort_unstable();
    paths.dedup();
    assert_eq!(paths.len(), m.files.len());
    let mut total = 0u64;
    for f in &m.files {
        assert!(is_allowed_path(&f.path) && !f.path.contains("..") && !f.path.starts_with('/'));
        assert!(!f.path.contains('\0') && !f.path.contains('\n'));
        assert!(f.size <= MAX_FILE_SIZE);
        total += f.size;
        assert!(
            f.sha256.len() == 64
                && f.sha256
                    .bytes()
                    .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
        );
        assert!(f.source.bytes().all(|c| (0x20..=0x7e).contains(&c)));
    }
    assert!(total <= MAX_TOTAL);
    assert!(m.version.bytes().all(|c| c.is_ascii_graphic()));
}

fuzz_target!(|data: &[u8]| {
    let fx = fixture();
    // layer 1
    if let Ok(m) = parse_manifest(data) {
        check(&m, None);
    }
    if let Ok((kid, _)) = parse_sig_file(data) {
        assert!(kid.len() == 16);
    }
    let _ = parse_key_file(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = json::parse(text);
    }
    if let Some(raw) = base64::decode_canonical(data) {
        assert_eq!(base64::encode(&raw).as_bytes(), data);
    }
    if data.len() > MAX_MANIFEST {
        return;
    }
    // layer 2
    if verify_and_parse(data, &fx.sig, &fx.keys).is_ok() {
        assert_eq!(
            data,
            fx.manifest.as_slice(),
            "a changed manifest verified under the original signature"
        );
    }
    // layer 3
    let m2 = replace_all(data, PLACEHOLDER, fx.kid.as_bytes());
    let s = sig_file(&fx.sk, &fx.kid, &m2);
    if let Ok(m) = verify_and_parse(&m2, &s, &fx.keys) {
        check(&m, Some(&fx.kid));
    }
});
