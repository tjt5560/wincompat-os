// SPDX-License-Identifier: MPL-2.0
//! Window titles and app IDs come from other applications and are untrusted.
//! They are shown as plain text only (GTK labels never interpret them as markup), with
//! control characters, line breaks and bidi override/isolate characters removed, whitespace
//! collapsed, and the length bounded.

/// Longest title kept, in characters.
pub const MAX_TITLE_CHARS: usize = 120;
/// Longest app ID kept, in characters.
pub const MAX_APP_ID_CHARS: usize = 64;
/// Maximum input bytes scanned by `clean()` to prevent pathological CPU burn.
pub const MAX_INPUT_SCAN_BYTES: usize = 64 * 1024;
/// Hard ceiling on output characters from `clean()`.
pub const MAX_CLEAN_CHARS: usize = 4096;

fn is_removed(c: char) -> bool {
    if c.is_control() {
        return true;
    }
    matches!(
        c,
        '\u{061c}' // Arabic letter mark
            | '\u{180e}' // Mongolian vowel separator
            | '\u{200b}'..='\u{200f}' // zero-width chars, LRM, RLM
            | '\u{2028}'..='\u{2029}' // Unicode line/paragraph separators
            | '\u{202a}'..='\u{202e}' // bidi embeddings and overrides
            | '\u{2060}'..='\u{2064}' // word joiner, invisible operators
            | '\u{2066}'..='\u{2069}' // bidi isolates
            | '\u{feff}' // BOM / zero-width no-break space
    )
}

/// Clean untrusted text for display. Returns an empty string if nothing visible remains.
pub fn clean(input: &str, max_chars: usize) -> String {
    let max_chars = max_chars.min(MAX_CLEAN_CHARS);
    if max_chars == 0 {
        return String::new();
    }
    let slice = if input.len() <= MAX_INPUT_SCAN_BYTES {
        input
    } else {
        let mut end = MAX_INPUT_SCAN_BYTES;
        while end > 0 && !input.is_char_boundary(end) {
            end -= 1;
        }
        &input[..end]
    };
    let mut out = String::new();
    let mut pending_space = false;
    let mut count = 0usize;
    for c in slice.chars() {
        if is_removed(c) {
            if !c.is_whitespace() && c != '\t' && c != '\n' && c != '\r' {
                continue;
            }
            // tabs and line breaks act as spaces
            pending_space = !out.is_empty();
            continue;
        }
        if c.is_whitespace() {
            pending_space = !out.is_empty();
            continue;
        }
        if pending_space {
            if count.saturating_add(1) >= max_chars {
                break;
            }
            out.push(' ');
            count = count.saturating_add(1);
            pending_space = false;
        }
        if count >= max_chars {
            break;
        }
        out.push(c);
        count = count.saturating_add(1);
    }
    out
}

pub fn clean_title(input: &str) -> String {
    clean(input, MAX_TITLE_CHARS)
}

pub fn clean_app_id(input: &str) -> String {
    clean(input, MAX_APP_ID_CHARS)
}

/// Label for a window button: the title, or the app ID if the title is empty, or a neutral word.
pub fn window_label(title: &str, app_id: &str) -> String {
    let t = clean_title(title);
    if !t.is_empty() {
        return t;
    }
    let a = clean_app_id(app_id);
    if !a.is_empty() {
        return a;
    }
    "Window".to_string()
}

fn is_root_path_boundary(next: Option<char>) -> bool {
    match next {
        None => true,
        Some(c) => !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-')),
    }
}

/// Redact case-insensitive bare `/root` and `/root/<subpath>` prefixes while
/// preserving sibling names such as `/rootfs` and `/root-cert.pem`.
pub fn scrub_root_path(raw: &str, replacement: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    let bytes = raw.as_bytes();
    while i < bytes.len() {
        let is_root = bytes
            .get(i..i.saturating_add(5))
            .is_some_and(|w| w.eq_ignore_ascii_case(b"/root") || w.eq_ignore_ascii_case(b"\\root"));
        if is_root {
            let after = i.saturating_add(5);
            let next_ch = raw.get(after..).and_then(|s| s.chars().next());
            if matches!(next_ch, Some('/') | Some('\\')) {
                let end = raw
                    .get(after..)
                    .and_then(|tail| {
                        tail.find(|c: char| {
                            c.is_whitespace()
                                || matches!(c, '\'' | '"' | ')' | ']' | '}' | ',' | ';')
                        })
                    })
                    .map(|off| after.saturating_add(off))
                    .unwrap_or(raw.len());
                out.push_str(replacement);
                i = end;
                continue;
            }
            if is_root_path_boundary(next_ch) {
                out.push_str(replacement);
                i = after;
                continue;
            }
        }
        let Some(ch) = raw.get(i..).and_then(|s| s.chars().next()) else {
            break;
        };
        out.push(ch);
        i = i.saturating_add(ch.len_utf8());
    }
    out
}

/// Scrub local POSIX and Windows user-directory path segments so error messages
/// and logs never expose usernames or personal paths.
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.saturating_sub(b'0')),
        b'a'..=b'f' => Some(b.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(b.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}

fn decode_percent_once_with_spans(raw: &str) -> (String, Vec<usize>, bool) {
    let bytes = raw.as_bytes();
    let mut decoded = String::with_capacity(raw.len());
    let mut orig_starts = Vec::with_capacity(raw.len().saturating_add(1));
    let mut changed = false;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes.get(i) == Some(&b'%') {
            if let Some(u6) = bytes.get(i..i.saturating_add(6)) {
                if u6.eq_ignore_ascii_case(b"%u005c") {
                    decoded.push('\\');
                    orig_starts.push(i);
                    i = i.saturating_add(6);
                    changed = true;
                    continue;
                }
                if u6.eq_ignore_ascii_case(b"%u002f") {
                    decoded.push('/');
                    orig_starts.push(i);
                    i = i.saturating_add(6);
                    changed = true;
                    continue;
                }
            }
            if let (Some(&hi_b), Some(&lo_b)) = (
                bytes.get(i.saturating_add(1)),
                bytes.get(i.saturating_add(2)),
            ) {
                if let (Some(hi), Some(lo)) = (hex_nibble(hi_b), hex_nibble(lo_b)) {
                    let val = (hi << 4) | lo;
                    if (0x20..0x7F).contains(&val) {
                        decoded.push(char::from(val));
                        orig_starts.push(i);
                        i = i.saturating_add(3);
                        changed = true;
                        continue;
                    }
                }
            }
        }
        if bytes.get(i) == Some(&b'&') {
            if let Some(e5) = bytes.get(i..i.saturating_add(5)) {
                if e5 == b"&#92;" {
                    decoded.push('\\');
                    orig_starts.push(i);
                    i = i.saturating_add(5);
                    changed = true;
                    continue;
                }
                if e5 == b"&#47;" || e5.eq_ignore_ascii_case(b"&sol;") {
                    decoded.push('/');
                    orig_starts.push(i);
                    i = i.saturating_add(5);
                    changed = true;
                    continue;
                }
            }
            if let Some(e6) = bytes.get(i..i.saturating_add(6)) {
                if e6.eq_ignore_ascii_case(b"&#x5c;") || e6.eq_ignore_ascii_case(b"&bsol;") {
                    decoded.push('\\');
                    orig_starts.push(i);
                    i = i.saturating_add(6);
                    changed = true;
                    continue;
                }
                if e6.eq_ignore_ascii_case(b"&#x2f;") {
                    decoded.push('/');
                    orig_starts.push(i);
                    i = i.saturating_add(6);
                    changed = true;
                    continue;
                }
            }
        }
        let Some(ch) = raw.get(i..).and_then(|s| s.chars().next()) else {
            break;
        };
        decoded.push(ch);
        for off in 0..ch.len_utf8() {
            orig_starts.push(i.saturating_add(off));
        }
        i = i.saturating_add(ch.len_utf8());
    }
    orig_starts.push(raw.len());
    (decoded, orig_starts, changed)
}

fn decode_percent_with_spans(raw: &str) -> (String, Vec<usize>) {
    let (mut decoded, mut orig_starts, mut changed) = decode_percent_once_with_spans(raw);
    for _ in 0..3 {
        if !changed || (!decoded.contains('%') && !decoded.contains('&')) {
            break;
        }
        let (next_decoded, step_starts, next_changed) = decode_percent_once_with_spans(&decoded);
        if !next_changed {
            break;
        }
        let mut composed = Vec::with_capacity(step_starts.len());
        for idx in step_starts {
            composed.push(orig_starts.get(idx).copied().unwrap_or(raw.len()));
        }
        decoded = next_decoded;
        orig_starts = composed;
        changed = next_changed;
    }
    (decoded, orig_starts)
}

fn match_unix_user_prefix(rest: &str) -> Option<usize> {
    if !matches!(rest.as_bytes().first(), Some(b'/') | Some(b'\\')) {
        return None;
    }
    let tail = rest.get(1..)?;
    for mid in ["home", "Users", "run/media", "run\\media", "media", "mnt"] {
        if let Some(after) = tail.strip_prefix(mid) {
            if matches!(after.as_bytes().first(), Some(b'/') | Some(b'\\')) {
                return Some(1usize.saturating_add(mid.len()).saturating_add(1));
            }
        }
    }
    None
}

fn scrub_user_path_percent_aware(raw: &str, replacement: &str) -> String {
    let (decoded, orig_starts) = decode_percent_with_spans(raw);
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let dec_bytes = decoded.as_bytes();
    let mut i = 0usize;
    while i < dec_bytes.len() {
        let Some(rest) = decoded.get(i..) else {
            break;
        };
        let is_win_users = dec_bytes.get(i).is_some_and(|b| b.is_ascii_alphabetic())
            && dec_bytes.get(i.saturating_add(1)) == Some(&b':')
            && matches!(dec_bytes.get(i.saturating_add(2)), Some(b'\\') | Some(b'/'))
            && dec_bytes
                .get(i.saturating_add(3)..i.saturating_add(8))
                .is_some_and(|w| w.eq_ignore_ascii_case(b"users"))
            && matches!(dec_bytes.get(i.saturating_add(8)), Some(b'\\') | Some(b'/'));
        if is_win_users {
            let after = i.saturating_add(9);
            let end = decoded
                .get(after..)
                .and_then(|s| {
                    s.find(|c: char| {
                        c == '\\' || c == '/' || c.is_whitespace() || c == '\'' || c == '\x22'
                    })
                })
                .map(|off| after.saturating_add(off))
                .unwrap_or(decoded.len());
            spans.push((i, end));
            i = end;
            continue;
        }
        if let Some(pfx_len) = match_unix_user_prefix(rest) {
            let after = i.saturating_add(pfx_len);
            let end = decoded
                .get(after..)
                .and_then(|s| {
                    s.find(|c: char| {
                        c == '/' || c == '\\' || c.is_whitespace() || c == '\'' || c == '\x22'
                    })
                })
                .map(|off| after.saturating_add(off))
                .unwrap_or(decoded.len());
            spans.push((i, end));
            i = end;
            continue;
        }
        let is_root = matches!(dec_bytes.get(i), Some(b'/') | Some(b'\\'))
            && dec_bytes
                .get(i.saturating_add(1)..i.saturating_add(5))
                .is_some_and(|w| w.eq_ignore_ascii_case(b"root"));
        if is_root {
            let after = i.saturating_add(5);
            let next_ch = decoded.get(after..).and_then(|s| s.chars().next());
            if matches!(next_ch, Some('/') | Some('\\')) {
                let end = decoded
                    .get(after..)
                    .and_then(|tail| {
                        tail.find(|c: char| {
                            c.is_whitespace()
                                || matches!(c, '\'' | '"' | ')' | ']' | '}' | ',' | ';')
                        })
                    })
                    .map(|off| after.saturating_add(off))
                    .unwrap_or(decoded.len());
                spans.push((i, end));
                i = end;
                continue;
            }
            if is_root_path_boundary(next_ch) {
                spans.push((i, after));
                i = after;
                continue;
            }
        }
        let Some(ch) = rest.chars().next() else {
            break;
        };
        i = i.saturating_add(ch.len_utf8());
    }
    if spans.is_empty() {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let mut cursor = 0usize;
    for (d_start, d_end) in spans {
        let o_start = orig_starts.get(d_start).copied().unwrap_or(raw.len());
        let o_end = orig_starts.get(d_end).copied().unwrap_or(raw.len());
        if o_start < cursor || o_end < o_start {
            continue;
        }
        if let Some(chunk) = raw.get(cursor..o_start) {
            out.push_str(chunk);
        }
        out.push_str(replacement);
        cursor = o_end;
    }
    if let Some(tail) = raw.get(cursor..) {
        out.push_str(tail);
    }
    out
}

pub fn scrub_user_path(raw: &str) -> String {
    if raw.contains('%') || raw.contains('\\') || raw.contains('&') {
        return scrub_user_path_percent_aware(raw, "/<user-dir>");
    }
    let mut out = raw.to_string();
    for prefix in ["/home/", "/Users/", "/run/media/", "/media/", "/mnt/"] {
        while let Some(idx) = out.find(prefix) {
            let after = idx + prefix.len();
            let end = out[after..]
                .find(|c: char| c == '/' || c.is_whitespace() || c == '\'' || c == '\x22')
                .map(|off| after + off)
                .unwrap_or(out.len());
            out.replace_range(idx..end, "/<user-dir>");
        }
    }
    for prefix in ["C:\\Users\\", "c:\\Users\\"] {
        while let Some(idx) = out.find(prefix) {
            let after = idx + prefix.len();
            let end = out[after..]
                .find(|c: char| {
                    c == '\\' || c == '/' || c.is_whitespace() || c == '\'' || c == '\x22'
                })
                .map(|off| after + off)
                .unwrap_or(out.len());
            out.replace_range(idx..end, "/<user-dir>");
        }
    }
    scrub_root_path(&out, "/<user-dir>")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_plain_text_and_markup_characters() {
        assert_eq!(clean_title("Files — Home"), "Files — Home");
        // markup is kept as literal characters; labels never parse markup
        assert_eq!(clean_title("<b>bold</b> & co"), "<b>bold</b> & co");
        assert_eq!(clean_title("بحث"), "بحث");
    }

    #[test]
    fn removes_controls_and_bidi_overrides() {
        assert_eq!(clean_title("a\u{202e}b\u{202c}c"), "abc");
        assert_eq!(clean_title("x\u{2066}y\u{2069}"), "xy");
        assert_eq!(clean_title("line1\nline2\tend\u{7}"), "line1 line2 end");
        assert_eq!(clean_title("  lots   of\u{200b} space  "), "lots of space");
        assert_eq!(clean_title("\u{202e}\u{200f}"), "");
    }

    #[test]
    fn bounds_length_on_char_boundaries() {
        let long = "é".repeat(500);
        let c = clean_title(&long);
        assert_eq!(c.chars().count(), MAX_TITLE_CHARS);
        assert_eq!(
            clean_app_id(&"a".repeat(100)).chars().count(),
            MAX_APP_ID_CHARS
        );
    }

    #[test]
    fn label_falls_back() {
        assert_eq!(window_label("", "xfce4-terminal"), "xfce4-terminal");
        assert_eq!(window_label("\n", ""), "Window");
        assert_eq!(window_label("Title", "app"), "Title");
    }

    #[test]
    fn p13_wide_glyph_and_long_labels_stay_bounded() {
        // Wide CJK, emoji-width, and repeated uppercase W glyphs must stay strictly bounded
        // so taskbar and Start labels never overflow under wider fallback fonts.
        let wide = "W".repeat(300);
        assert!(clean(&wide, 64).chars().count() <= 64);
        let cjk = "日本語タイトル".repeat(40);
        assert!(window_label(&cjk, "app").chars().count() <= 128);
        let clock = clean("23:59", 32);
        assert_eq!(clock, "23:59");
    }

    #[test]
    fn zero_cap_and_oversized_control_input_stay_bounded() {
        assert_eq!(clean("hello", 0), "");
        let huge = format!("{}{}", "\x00".repeat(MAX_INPUT_SCAN_BYTES + 1024), "tail");
        assert_eq!(clean(&huge, 32), "");
        assert_eq!(clean("a\u{2028}b\u{2029}c", 32), "a b c");
        let many = "x".repeat(MAX_CLEAN_CHARS + 100);
        assert_eq!(clean(&many, usize::MAX).chars().count(), MAX_CLEAN_CHARS);
    }

    #[test]
    fn scrub_user_path_redacts_posix_media_and_windows_user_dirs() {
        assert_eq!(
            scrub_user_path("open /home/alice/.config/wcos/shell.conf failed"),
            "open /<user-dir>/.config/wcos/shell.conf failed"
        );
        assert_eq!(
            scrub_user_path("cannot read /run/media/bob/USB/report.json"),
            "cannot read /<user-dir>/USB/report.json"
        );
        assert_eq!(
            scrub_user_path("bad path C:\\Users\\carol\\Desktop\\x.png"),
            "bad path /<user-dir>\\Desktop\\x.png"
        );
        assert_eq!(
            scrub_user_path("c:\\Users\\dave\\file"),
            "/<user-dir>\\file"
        );
    }

    #[test]
    fn scrub_user_path_redacts_mnt_paths() {
        let out = scrub_user_path("read failed on /mnt/usb-alice/config.conf");
        assert!(!out.contains("usb-alice"));
        assert!(out.contains("/<user-dir>/config.conf"));
    }

    #[test]
    fn scrub_user_path_redacts_root_case_insensitively_and_preserves_rootfs() {
        assert_eq!(scrub_user_path("/root"), "/<user-dir>");
        assert_eq!(scrub_user_path("/ROOT"), "/<user-dir>");
        assert_eq!(
            scrub_user_path("open /root/.config/wcos/shell.conf failed"),
            "open /<user-dir> failed"
        );
        assert_eq!(
            scrub_user_path("open /Root/secret.txt failed"),
            "open /<user-dir> failed"
        );
        assert_eq!(
            scrub_user_path("paths: /root, (/ROOT), [/root], /root., /root!, /ROOT?"),
            "paths: /<user-dir>, (/<user-dir>), [/<user-dir>], /<user-dir>., /<user-dir>!, /<user-dir>?"
        );
        assert_eq!(
            scrub_user_path("punct: /root} /root& /root= /root# /root@ /root% /root+ /root* /root~"),
            "punct: /<user-dir>} /<user-dir>& /<user-dir>= /<user-dir># /<user-dir>@ /<user-dir>% /<user-dir>+ /<user-dir>* /<user-dir>~"
        );
        assert_eq!(
            scrub_user_path("mounted /rootfs and /rootfs/etc/os-release and /root-cert.pem and /root_dir and /root1"),
            "mounted /rootfs and /rootfs/etc/os-release and /root-cert.pem and /root_dir and /root1"
        );
        assert_eq!(
            scrub_user_path("non-ascii /root\u{00e9} and /root/\u{00e9}"),
            "non-ascii /<user-dir>\u{00e9} and /<user-dir>"
        );
        assert_eq!(
            scrub_user_path("file://localhost/root/secret.txt"),
            "file://localhost/<user-dir>"
        );
        assert_eq!(
            scrub_user_path("file://localhost/home/alice/secret.txt"),
            "file://localhost/<user-dir>/secret.txt"
        );
        assert_eq!(
            scrub_user_path("file://localhost/rootfs/etc/os-release"),
            "file://localhost/rootfs/etc/os-release"
        );
        assert_eq!(
            scrub_user_path("file://localhost/root-cert.pem"),
            "file://localhost/root-cert.pem"
        );
        assert_eq!(scrub_user_path("/home%2Falice/x"), "/<user-dir>/x");
        assert_eq!(scrub_user_path("/home%2falice/x"), "/<user-dir>/x");
        assert_eq!(scrub_user_path("%2Fhome%2Falice/x"), "/<user-dir>/x");
        assert_eq!(
            scrub_user_path("file:///%72oot/secret.txt"),
            "file:///<user-dir>"
        );
        assert_eq!(
            scrub_user_path("file:///%72ootfs/etc/os-release"),
            "file:///%72ootfs/etc/os-release"
        );
        assert_eq!(scrub_user_path("/home%252Falice/x"), "/<user-dir>/x");
        assert_eq!(scrub_user_path("/home%252falice/x"), "/<user-dir>/x");
        assert_eq!(scrub_user_path("%252Fhome%252Falice/x"), "/<user-dir>/x");
        assert_eq!(
            scrub_user_path("file:///%2572oot/secret.txt"),
            "file:///<user-dir>"
        );
        assert_eq!(
            scrub_user_path("file:///%2572ootfs/etc/os-release"),
            "file:///%2572ootfs/etc/os-release"
        );
        assert_eq!(
            scrub_user_path("%252Frootfs/etc/os-release"),
            "%252Frootfs/etc/os-release"
        );
        assert_eq!(scrub_user_path("%252Froot-cert.pem"), "%252Froot-cert.pem");
        assert_eq!(scrub_user_path("100%2525 ok"), "100%2525 ok");
        assert_eq!(scrub_user_path("/home%5Calice/x"), "/<user-dir>/x");
        assert_eq!(scrub_user_path("/home%5calice/x"), "/<user-dir>/x");
        assert_eq!(scrub_user_path("%5Chome%5Calice%5Cx"), "/<user-dir>%5Cx");
        assert_eq!(
            scrub_user_path("file:///%5Croot%5Csecret.txt"),
            "file:////<user-dir>"
        );
        assert_eq!(scrub_user_path("/home%255Calice/x"), "/<user-dir>/x");
        assert_eq!(scrub_user_path("C:%5CUsers%5Calice%5Cx"), "/<user-dir>%5Cx");
        assert_eq!(scrub_user_path("/%5Crootfs"), "/%5Crootfs");
        assert_eq!(scrub_user_path("/rootfs%5Cetc"), "/rootfs%5Cetc");
        assert_eq!(
            scrub_user_path("%2Frootfs/etc/os-release"),
            "%2Frootfs/etc/os-release"
        );
        assert_eq!(scrub_user_path("%2Froot-cert.pem"), "%2Froot-cert.pem");
    }

    #[test]
    fn scrub_user_path_redacts_unicode_and_entity_separators_and_preserves_rootfs() {
        for sample in [
            "/home%u005calice/x",
            "/home%u002falice/x",
            "/home&#92;alice/x",
            "/home&bsol;alice/x",
            "/home&#x5c;alice/x",
            "/home&sol;alice/x",
        ] {
            let out = scrub_user_path(sample);
            assert!(out.contains("/<user-dir>"), "missed {sample}: {out}");
            assert!(
                !out.to_lowercase().contains("alice"),
                "leaked alice in {sample}: {out}"
            );
        }
        for sample in [
            "/root%u005csecret.txt",
            "/root%u002fsecret.txt",
            "/root&#92;secret.txt",
            "/root&bsol;secret.txt",
            "file:///root%u005csecret.txt",
            "file:///root&#92;secret.txt",
        ] {
            let out = scrub_user_path(sample);
            assert!(out.contains("/<user-dir>"), "missed {sample}: {out}");
            assert!(
                !out.to_lowercase().contains("secret.txt"),
                "leaked secret.txt in {sample}: {out}"
            );
        }
        for keep in [
            "/rootfs",
            "/root-cert.pem",
            r"/rootfs\etc",
            "/rootfs%u005cetc",
            "/rootfs&#92;etc",
            "/rootfs&bsol;etc",
        ] {
            assert_eq!(scrub_user_path(keep), keep);
        }
    }

    #[test]
    fn scrub_user_path_redacts_literal_backslash_paths_and_preserves_rootfs() {
        assert_eq!(scrub_user_path(r"/home\alice/x"), "/<user-dir>/x");
        assert_eq!(
            scrub_user_path(r"/home\alice\Documents\notes.txt"),
            r"/<user-dir>\Documents\notes.txt"
        );
        assert_eq!(scrub_user_path(r"\home\alice\x"), r"/<user-dir>\x");
        assert_eq!(scrub_user_path(r"/Users\alice\x"), r"/<user-dir>\x");
        assert_eq!(scrub_user_path(r"\Users\alice\x"), r"/<user-dir>\x");
        let root_bsl = scrub_user_path(r"/root\secret.txt");
        assert_eq!(root_bsl, "/<user-dir>");
        assert!(!root_bsl.to_lowercase().contains("secret.txt"));
        let root_file = scrub_user_path(r"file:///root\secret.txt");
        assert_eq!(root_file, "file:///<user-dir>");
        assert!(!root_file.to_lowercase().contains("secret.txt"));
        let root_lead = scrub_user_path(r"\root\secret.txt");
        assert_eq!(root_lead, "/<user-dir>");
        assert!(!root_lead.to_lowercase().contains("secret.txt"));
        assert_eq!(scrub_user_path("/rootfs"), "/rootfs");
        assert_eq!(scrub_user_path("/root-cert.pem"), "/root-cert.pem");
        assert_eq!(scrub_user_path(r"/rootfs\etc"), r"/rootfs\etc");
        assert_eq!(scrub_user_path(r"\rootfs"), r"\rootfs");
    }
}
