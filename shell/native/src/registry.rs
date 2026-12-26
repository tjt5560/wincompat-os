// SPDX-License-Identifier: MPL-2.0
//! Clean-room discovery of registered Windows `.desktop` entries and `mimeapps.list`
//! associations under `$XDG_DATA_HOME/applications/` (matching Compat's `wcos-open register`
//! contract). Pure Rust, no GTK, no network, no unsafe code.

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};

use crate::text::clean;

const MAX_DESKTOP_BYTES: u64 = 32 * 1024;
const MAX_MIMEAPPS_BYTES: u64 = 128 * 1024;
const MAX_NAME_CHARS: usize = 80;
pub const MAX_REGISTERED_APPS: usize = 256;
pub const MAX_MIMEAPPS_ENTRIES: usize = 512;
pub const MAX_REGISTRY_PATH_BYTES: usize = 4096;
pub const MAX_REGISTRY_DIR_ENTRIES: usize = 2048;
const O_NOFOLLOW: i32 = 0x20000;
const O_NONBLOCK: i32 = 0x800;
const O_CLOEXEC: i32 = 0x80000;
const O_NOCTTY: i32 = 0x100;

/// One validated Windows app registered in `$XDG_DATA_HOME/applications/wcos-*.desktop`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisteredApp {
    /// Desktop entry filename, e.g. `wcos-notepadpp-x64-8.9.9.1.desktop`.
    pub id: String,
    pub desktop_path: PathBuf,
    pub name: String,
    pub compat_id: String,
    pub startup_wm_class: Option<String>,
    /// Executable path passed to `wcos-open start <exe>`.
    pub exe: String,
    /// Fixed arguments after `<exe>`, excluding desktop entry `%f` field codes.
    pub args: Vec<String>,
    /// Whether `Exec=` included a file field code (`%f`, `%F`, `%u`, `%U`).
    pub accepts_file: bool,
    pub mime_types: Vec<String>,
    /// Extra search words: `.exe` basename, `StartupWMClass`, `GenericName`, `Keywords`.
    pub words: Vec<String>,
}

impl RegisteredApp {
    /// Arguments after `<exe>` when launching this app with a document file via `wcos-open start`.
    pub fn file_launch_args(&self, file_path: &Path) -> Vec<OsString> {
        let mut out: Vec<OsString> = self.args.iter().map(OsString::from).collect();
        out.push(file_path.as_os_str().to_os_string());
        out
    }
}

/// Parsed `[Default Applications]` and `[Added Associations]` from `mimeapps.list`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MimeAssociations {
    pub defaults: HashMap<String, Vec<String>>,
    pub added: HashMap<String, Vec<String>>,
}

/// Resolve `$XDG_DATA_HOME/applications` (defaulting to `$HOME/.local/share/applications`),
/// failing closed on relative paths, `..` components, or symlinks.
pub fn user_applications_dir() -> Option<PathBuf> {
    let data_home = match std::env::var_os("XDG_DATA_HOME") {
        Some(raw) if !raw.is_empty() => {
            let p = PathBuf::from(raw);
            if !p.is_absolute() || p.components().any(|c| matches!(c, Component::ParentDir)) {
                return None;
            }
            p
        }
        _ => {
            let home = std::env::var_os("HOME")?;
            let p = PathBuf::from(home);
            if !p.is_absolute() {
                return None;
            }
            p.join(".local").join("share")
        }
    };
    if is_symlink(&data_home) {
        return None;
    }
    let apps_dir = data_home.join("applications");
    if is_symlink(&apps_dir) {
        return None;
    }
    Some(apps_dir)
}

/// Discover registered `wcos-*.desktop` apps in the user's `$XDG_DATA_HOME/applications/`.
pub fn discover_user_apps() -> Vec<RegisteredApp> {
    let Some(dir) = user_applications_dir() else {
        return Vec::new();
    };
    discover_in_dir(&dir)
}

/// Find a registered user app by its `X-WCOS-App` ID.
#[allow(dead_code)]
pub fn find_user_app_by_compat_id(compat_id: &str) -> Option<RegisteredApp> {
    discover_user_apps()
        .into_iter()
        .find(|a| a.compat_id == compat_id)
}

/// Discover registered Windows `.desktop` apps in `apps_dir`, sorted deterministically by ID.
pub fn is_safe_registry_path(path: &Path) -> bool {
    let Some(s) = path.to_str() else {
        return false;
    };
    if s.trim().is_empty()
        || s.len() > MAX_REGISTRY_PATH_BYTES
        || s.contains('\0')
        || s.chars().any(|c| c.is_control())
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || s.replace('\\', "/").split('/').any(|seg| seg == "..")
    {
        return false;
    }
    let vfs = format!("/{}", s.trim_start_matches('/'));
    if matches!(vfs.as_str(), "/dev" | "/proc" | "/sys")
        || vfs.starts_with("/dev/")
        || vfs.starts_with("/proc/")
        || vfs.starts_with("/sys/")
    {
        return false;
    }
    for anc in path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc == Path::new("/") {
            break;
        }
        if let Ok(meta) = fs::symlink_metadata(anc) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return false;
            }
        }
    }
    true
}

fn read_regular_text_bounded(path: &Path, max_bytes: u64) -> Option<String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)
        .open(path)
        .ok()?;
    let fmeta = file.metadata().ok()?;
    use std::os::unix::fs::PermissionsExt;
    if (fmeta.permissions().mode() & 0o444) == 0 {
        return None;
    }
    if !fmeta.is_file() || fmeta.len() > max_bytes {
        return None;
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if (buf.len() as u64) > max_bytes {
        return None;
    }
    String::from_utf8(buf).ok()
}

pub fn discover_in_dir(apps_dir: &Path) -> Vec<RegisteredApp> {
    if !is_safe_registry_path(apps_dir) || is_symlink(apps_dir) {
        return Vec::new();
    }
    let Ok(rd) = fs::read_dir(apps_dir) else {
        return Vec::new();
    };
    let mut entries: Vec<(String, PathBuf)> = rd
        .flatten()
        .take(MAX_REGISTRY_DIR_ENTRIES)
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            if !name.starts_with("wcos-") || !name.ends_with(".desktop") {
                return None;
            }
            Some((name, e.path()))
        })
        .collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut out = Vec::new();
    for (id, path) in entries {
        if out.len() >= MAX_REGISTERED_APPS {
            break;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_DESKTOP_BYTES {
            continue;
        }
        let Some(text) = read_regular_text_bounded(&path, MAX_DESKTOP_BYTES) else {
            continue;
        };
        if let Some(app) = parse_registered_desktop(&id, path, &text) {
            out.push(app);
        }
    }
    out
}

/// Parse `$XDG_DATA_HOME/applications/mimeapps.list` (fail-closed on symlinks / oversized files).
pub fn parse_mimeapps(path: &Path) -> MimeAssociations {
    if !is_safe_registry_path(path) {
        return MimeAssociations::default();
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return MimeAssociations::default();
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_MIMEAPPS_BYTES {
        return MimeAssociations::default();
    }
    let Some(text) = read_regular_text_bounded(path, MAX_MIMEAPPS_BYTES) else {
        return MimeAssociations::default();
    };
    parse_mimeapps_str(&text)
}

pub fn parse_mimeapps_str(text: &str) -> MimeAssociations {
    let mut out = MimeAssociations::default();
    if text.len() as u64 > MAX_MIMEAPPS_BYTES || text.contains('\0') {
        return out;
    }
    let mut section = "";
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = &line[1..line.len() - 1];
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let mime = k.trim().to_ascii_lowercase();
        if !is_valid_mime(&mime) {
            continue;
        }
        let ids: Vec<String> = v
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        if ids.is_empty() {
            continue;
        }
        match section {
            "Default Applications" => {
                if out.defaults.len() < MAX_MIMEAPPS_ENTRIES {
                    out.defaults.insert(mime, ids);
                }
            }
            "Added Associations" => {
                if out.added.len() < MAX_MIMEAPPS_ENTRIES {
                    out.added.insert(mime, ids);
                }
            }
            _ => {}
        }
    }
    out
}

/// Resolve registered Windows apps for `mime` in `apps_dir`.
/// Returns `(explicit_default, ordered_candidates)` where:
/// - `explicit_default` is `Some(app)` if `[Default Applications]` explicitly picks a registered
///   `wcos-*.desktop` app for `mime`.
/// - `ordered_candidates` lists all file-accepting registered Windows apps matching `mime` in
///   priority order: `[Default Applications]` -> `[Added Associations]` -> `.desktop` `MimeType=`.
pub fn apps_for_mime_in_dir(
    apps_dir: &Path,
    mime: &str,
) -> (Option<RegisteredApp>, Vec<RegisteredApp>) {
    let mime_lc = mime.trim().to_ascii_lowercase();
    if !is_valid_mime(&mime_lc) {
        return (None, Vec::new());
    }
    let all = discover_in_dir(apps_dir);
    let by_id: HashMap<&str, &RegisteredApp> = all.iter().map(|a| (a.id.as_str(), a)).collect();
    let assoc = parse_mimeapps(&apps_dir.join("mimeapps.list"));

    let mut seen: HashSet<String> = HashSet::new();
    let mut ordered: Vec<RegisteredApp> = Vec::new();
    let mut push_id = |id: &str| -> Option<RegisteredApp> {
        let app = *by_id.get(id)?;
        if !app.accepts_file {
            return None;
        }
        if seen.insert(app.id.clone()) {
            ordered.push(app.clone());
        }
        Some(app.clone())
    };

    let mut explicit_default = None;
    if let Some(ids) = assoc.defaults.get(&mime_lc) {
        for id in ids {
            if let Some(app) = push_id(id) {
                if explicit_default.is_none() {
                    explicit_default = Some(app);
                }
            }
        }
    }
    if let Some(ids) = assoc.added.get(&mime_lc) {
        for id in ids {
            let _ = push_id(id);
        }
    }
    for app in &all {
        if app.accepts_file
            && app.mime_types.iter().any(|m| m == &mime_lc)
            && seen.insert(app.id.clone())
        {
            ordered.push(app.clone());
        }
    }
    (explicit_default, ordered)
}

/// Convenience wrapper for `$XDG_DATA_HOME/applications`.
#[allow(dead_code)]
pub fn user_apps_for_mime(mime: &str) -> (Option<RegisteredApp>, Vec<RegisteredApp>) {
    let Some(dir) = user_applications_dir() else {
        return (None, Vec::new());
    };
    apps_for_mime_in_dir(&dir, mime)
}

/// Parse and fail-closed-validate one `wcos-*.desktop` entry.
pub fn parse_registered_desktop(id: &str, path: PathBuf, text: &str) -> Option<RegisteredApp> {
    if text.contains('\r') || text.contains('\0') {
        return None;
    }
    let mut in_desktop = false;
    let mut saw_desktop = false;
    let mut fields: HashMap<&str, &str> = HashMap::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_desktop = line == "[Desktop Entry]";
            if in_desktop {
                saw_desktop = true;
            }
            continue;
        }
        if !in_desktop {
            continue;
        }
        let (k, v) = line.split_once('=')?;
        let k = k.trim();
        if fields.insert(k, v.trim()).is_some() {
            // Reject duplicate keys in [Desktop Entry].
            return None;
        }
    }
    if !saw_desktop || fields.get("Type").copied() != Some("Application") {
        return None;
    }
    if fields.get("NoDisplay").copied() == Some("true")
        || fields.get("Hidden").copied() == Some("true")
        || fields.get("Terminal").copied() == Some("true")
    {
        return None;
    }

    let name = clean(fields.get("Name").copied()?, MAX_NAME_CHARS);
    if name.is_empty() {
        return None;
    }

    let compat_id = fields.get("X-WCOS-App").copied()?.trim();
    if !is_safe_compat_id(compat_id) {
        return None;
    }

    let exec_raw = fields.get("Exec").copied()?;
    let argv = parse_exec_argv(exec_raw)?;
    let (exe, args, accepts_file) = extract_wcos_command(&argv)?;

    let startup_wm_class = fields
        .get("StartupWMClass")
        .map(|s| clean(s, MAX_NAME_CHARS))
        .filter(|s| !s.is_empty());

    let mut mime_types = Vec::new();
    if let Some(raw_mimes) = fields.get("MimeType").copied() {
        for tok in raw_mimes
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let lc = tok.to_ascii_lowercase();
            if is_valid_mime(&lc) && !mime_types.contains(&lc) {
                mime_types.push(lc);
            }
        }
    }

    let mut words = Vec::new();
    if let Some(base) = exe.rsplit(['/', '\\']).next() {
        let cleaned = clean(base, MAX_NAME_CHARS);
        if !cleaned.is_empty() {
            words.push(cleaned);
        }
    }
    if let Some(wm) = &startup_wm_class {
        if !words.iter().any(|w| w.eq_ignore_ascii_case(wm)) {
            words.push(wm.clone());
        }
    }
    for key in ["GenericName", "Keywords"] {
        if let Some(val) = fields.get(key).copied() {
            for w in val.split([';', ' ']).map(|s| clean(s, MAX_NAME_CHARS)) {
                if !w.is_empty() {
                    words.push(w);
                }
            }
        }
    }

    Some(RegisteredApp {
        id: id.to_string(),
        desktop_path: path,
        name,
        compat_id: compat_id.to_string(),
        startup_wm_class,
        exe,
        args,
        accepts_file,
        mime_types,
        words,
    })
}

/// Parse a freedesktop Desktop Entry `Exec=` value with double-quote escaping.
pub fn parse_exec_argv(exec: &str) -> Option<Vec<String>> {
    if exec.contains('\0') || exec.contains('\n') || exec.contains('\r') {
        return None;
    }
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut in_quotes = false;
    let mut chars = exec.chars();
    while let Some(c) = chars.next() {
        if in_quotes {
            match c {
                '"' => in_quotes = false,
                '\\' => {
                    let next = chars.next()?;
                    cur.push(next);
                }
                _ => cur.push(c),
            }
        } else {
            match c {
                '"' => {
                    in_quotes = true;
                    in_token = true;
                }
                c if c.is_ascii_whitespace() => {
                    if in_token {
                        args.push(std::mem::take(&mut cur));
                        in_token = false;
                    }
                }
                _ => {
                    cur.push(c);
                    in_token = true;
                }
            }
        }
    }
    if in_quotes {
        return None;
    }
    if in_token {
        args.push(cur);
    }
    (!args.is_empty()).then_some(args)
}

fn extract_wcos_command(argv: &[String]) -> Option<(String, Vec<String>, bool)> {
    let prog = argv.first()?.rsplit('/').next()?;
    if prog == "env"
        || argv.iter().any(|a| {
            a.starts_with("DISPLAY=")
                || a.starts_with("XAUTHORITY=")
                || a.starts_with("WAYLAND_SOCKET=")
        })
    {
        return None;
    }
    let rest = match prog {
        "wcos-open" if argv.get(1).map(String::as_str) == Some("start") => &argv[2..],
        "wcos-run" => match argv.get(1).map(String::as_str) {
            Some("--") => &argv[2..],
            Some(_) => &argv[1..],
            None => return None,
        },
        _ => return None,
    };
    if rest.iter().any(|a| a == "--anyway") {
        return None;
    }

    let mut accepts_file = false;
    let mut kept = Vec::new();
    for a in rest {
        if a.len() == 2 && a.starts_with('%') && a != "%%" {
            if matches!(a.as_str(), "%f" | "%F" | "%u" | "%U") {
                accepts_file = true;
            }
            continue;
        }
        kept.push(a.clone());
    }
    let mut it = kept.into_iter();
    let exe = it.next().filter(|e| !e.is_empty() && !e.starts_with('-'))?;
    Some((exe, it.collect(), accepts_file))
}

fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

fn is_safe_compat_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 100
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_valid_mime(mime: &str) -> bool {
    let Some((top, sub)) = mime.split_once('/') else {
        return false;
    };
    let ok = |s: &str| {
        !s.is_empty()
            && s.as_bytes()[0].is_ascii_alphanumeric()
            && s.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'+' | b'-')
            })
    };
    ok(top) && ok(sub)
}

/// Probe whether the registered-apps directory is writable on a bare-metal Live USB
/// without leaving `.tmp` residue. Returns clean offline copy with no raw user paths on `0o555`/`EROFS`.
#[allow(dead_code)]
pub fn check_registry_dir_writable(apps_dir: &Path) -> Result<(), &'static str> {
    if !is_safe_registry_path(apps_dir) || is_symlink(apps_dir) {
        return Err("Applications folder path is not allowed.");
    }
    let Ok(meta) = fs::symlink_metadata(apps_dir) else {
        return Err("Applications folder is unavailable.");
    };
    use std::os::unix::fs::PermissionsExt;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("Applications folder must be a regular directory.");
    }
    if (meta.permissions().mode() & 0o222) == 0 {
        return Err("Live USB session is read-only; app associations are read-only.");
    }
    let probe = apps_dir.join(format!(".wcos-reg-probe-{}.tmp", std::process::id()));
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(O_NOFOLLOW | O_CLOEXEC | O_NOCTTY)
        .open(&probe)
    {
        Ok(f) => {
            drop(f);
            let _ = fs::remove_file(&probe);
            Ok(())
        }
        Err(_) => Err("Live USB session is read-only; app associations are read-only."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn temp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "wcos-registry-test-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&p).unwrap();
        p
    }

    const NPP_DESKTOP: &str = "\
[Desktop Entry]
Type=Application
Version=1.5
Name=Notepad++
Exec=/usr/bin/wcos-open start \"/opt/wcos/apps/notepadpp-x64-8.9.9.1/notepad++.exe\" %f
Terminal=false
StartupWMClass=notepad++.exe
X-WCOS-App=notepadpp-x64-8.9.9.1
MimeType=text/plain;text/x-csrc;application/json;
";

    #[test]
    fn parses_compat_registered_desktop_entry_with_quoted_path_and_mime_types() {
        let app = parse_registered_desktop(
            "wcos-notepadpp-x64-8.9.9.1.desktop",
            PathBuf::from("/tmp/wcos-notepadpp-x64-8.9.9.1.desktop"),
            NPP_DESKTOP,
        )
        .expect("valid Compat .desktop entry must parse");
        assert_eq!(app.name, "Notepad++");
        assert_eq!(app.compat_id, "notepadpp-x64-8.9.9.1");
        assert_eq!(
            app.exe,
            "/opt/wcos/apps/notepadpp-x64-8.9.9.1/notepad++.exe"
        );
        assert!(app.args.is_empty());
        assert!(app.accepts_file);
        assert_eq!(app.startup_wm_class.as_deref(), Some("notepad++.exe"));
        assert_eq!(
            app.mime_types,
            vec!["text/plain", "text/x-csrc", "application/json"]
        );
        assert!(app.words.iter().any(|w| w == "notepad++.exe"));
        assert_eq!(
            app.file_launch_args(Path::new("/home/user/notes.txt")),
            vec![OsString::from("/home/user/notes.txt")]
        );
    }

    #[test]
    fn rejects_installers_console_anyway_display_env_and_direct_wine() {
        // Installer (NoDisplay=true)
        let installer = format!("{NPP_DESKTOP}NoDisplay=true\n");
        assert!(
            parse_registered_desktop("wcos-inst.desktop", PathBuf::new(), &installer).is_none()
        );

        // Console (Terminal=true)
        let console = NPP_DESKTOP.replace("Terminal=false", "Terminal=true");
        assert!(parse_registered_desktop("wcos-7z.desktop", PathBuf::new(), &console).is_none());

        // Prompt bypass (--anyway)
        let anyway = NPP_DESKTOP.replace("start ", "start --anyway ");
        assert!(parse_registered_desktop("wcos-npp.desktop", PathBuf::new(), &anyway).is_none());

        // DISPLAY= injection
        let x11 = NPP_DESKTOP.replace(
            "Exec=/usr/bin/wcos-open",
            "Exec=/usr/bin/env DISPLAY=:0 /usr/bin/wcos-open",
        );
        assert!(parse_registered_desktop("wcos-npp.desktop", PathBuf::new(), &x11).is_none());

        // Direct wine invocation (must go through wcos-open or wcos-run)
        let wine = NPP_DESKTOP.replace("/usr/bin/wcos-open start", "/usr/bin/wine");
        assert!(parse_registered_desktop("wcos-npp.desktop", PathBuf::new(), &wine).is_none());

        // Path traversal in X-WCOS-App
        let bad_id = NPP_DESKTOP.replace("notepadpp-x64-8.9.9.1", "../escape");
        assert!(parse_registered_desktop("wcos-npp.desktop", PathBuf::new(), &bad_id).is_none());
    }

    #[test]
    fn resolves_mimeapps_priority_and_refuses_symlinks() {
        let dir = temp_dir("mime");
        let npp_x64 = dir.join("wcos-notepadpp-x64-8.9.9.1.desktop");
        let npp_x86 = dir.join("wcos-notepadpp-x86-8.9.9.1.desktop");
        fs::write(&npp_x64, NPP_DESKTOP).unwrap();
        fs::write(
            &npp_x86,
            NPP_DESKTOP
                .replace("notepadpp-x64-8.9.9.1", "notepadpp-x86-8.9.9.1")
                .replace("Name=Notepad++", "Name=Notepad++ (32-bit)"),
        )
        .unwrap();

        // Symlinked .desktop entry must be skipped fail-closed.
        let evil_target = dir.join("target.desktop");
        fs::write(&evil_target, NPP_DESKTOP).unwrap();
        symlink(&evil_target, dir.join("wcos-symlinked.desktop")).unwrap();

        fs::write(
            dir.join("mimeapps.list"),
            "\
[Default Applications]
text/plain=wcos-notepadpp-x86-8.9.9.1.desktop;

[Added Associations]
text/plain=wcos-notepadpp-x64-8.9.9.1.desktop;wcos-symlinked.desktop;
application/json=wcos-notepadpp-x64-8.9.9.1.desktop;
",
        )
        .unwrap();

        let all = discover_in_dir(&dir);
        assert_eq!(all.len(), 2);
        assert!(all.iter().all(|a| a.id != "wcos-symlinked.desktop"));

        // Default Applications wins for text/plain.
        let (def, list) = apps_for_mime_in_dir(&dir, "text/plain");
        assert_eq!(
            def.as_ref().map(|a| a.compat_id.as_str()),
            Some("notepadpp-x86-8.9.9.1")
        );
        let ids: Vec<&str> = list.iter().map(|a| a.compat_id.as_str()).collect();
        assert_eq!(ids, vec!["notepadpp-x86-8.9.9.1", "notepadpp-x64-8.9.9.1"]);

        // Added Associations works when no explicit Default Applications entry exists.
        let (def_json, list_json) = apps_for_mime_in_dir(&dir, "application/json");
        assert!(def_json.is_none());
        assert_eq!(list_json[0].compat_id, "notepadpp-x64-8.9.9.1");

        // Symlinked mimeapps.list is ignored safely (still falls back to .desktop MimeType=).
        let mimeapps_real = dir.join("real-mimeapps.list");
        fs::rename(dir.join("mimeapps.list"), &mimeapps_real).unwrap();
        symlink(&mimeapps_real, dir.join("mimeapps.list")).unwrap();
        let (def_after, list_after) = apps_for_mime_in_dir(&dir, "text/plain");
        assert!(def_after.is_none());
        assert_eq!(list_after.len(), 2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_traversal_system_paths_and_caps_mimeapps() {
        assert!(!is_safe_registry_path(Path::new("/tmp/../applications")));
        assert!(!is_safe_registry_path(Path::new("/proc/self/fd")));
        assert!(discover_in_dir(Path::new("/dev")).is_empty());
        let huge = "a".repeat((MAX_MIMEAPPS_BYTES as usize) + 1);
        assert!(parse_mimeapps_str(&huge).defaults.is_empty());
        assert!(!is_safe_registry_path(Path::new("   ")));
        assert!(!is_safe_registry_path(Path::new("/tmp/bad\x07/apps")));
        let huge_path = format!("/tmp/{}", "a".repeat(MAX_REGISTRY_PATH_BYTES + 1));
        assert!(!is_safe_registry_path(Path::new(&huge_path)));
    }
    #[test]
    fn baremetal_registry_bounded_scan_and_readonly_dir_fail_closed() {
        use std::os::unix::fs::PermissionsExt;

        let base = std::env::temp_dir().join(format!("wcos-reg-bm-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        assert!(check_registry_dir_writable(&base).is_ok());

        let ro = base.join("ro");
        fs::create_dir_all(&ro).unwrap();
        fs::set_permissions(&ro, fs::Permissions::from_mode(0o555)).unwrap();
        let res = check_registry_dir_writable(&ro);
        let leftovers: Vec<_> = fs::read_dir(&ro).unwrap().flatten().collect();
        let _ = fs::set_permissions(&ro, fs::Permissions::from_mode(0o755));
        assert!(res.is_err());
        let err = res.unwrap_err();
        assert!(err.contains("read-only") && !err.contains(&base.to_string_lossy().to_string()));
        assert!(
            leftovers.is_empty(),
            "read-only probe must leave zero .tmp residue"
        );

        assert!(check_registry_dir_writable(Path::new("/proc/self")).is_err());
        assert!(check_registry_dir_writable(Path::new("/tmp/bad\0/apps")).is_err());
        let _ = fs::remove_dir_all(&base);
    }
}
