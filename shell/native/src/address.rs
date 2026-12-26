// SPDX-License-Identifier: MPL-2.0
//! Address bar: turn what the user typed into a folder path.
//!
//! Accepts POSIX paths (`/home/me/Documents`, `~/Documents`, or relative to the folder shown),
//! and Windows paths (`C:\Users\me`, `c:/users/me`). A Windows drive maps through the Wine
//! prefix: `<prefix>/dosdevices/<letter>:` if that exists, otherwise `<prefix>/drive_c` for C:.
//! The prefix is `$WINEPREFIX` if set, otherwise `<home>/.wcos/prefix`, which is the one prefix
//! per account that Compat's launcher uses (docs/compat/LAUNCHER.md).
//!
//! Windows paths ignore letter case when there is no exact match. `..` is resolved before the
//! path is used, and for a drive letter it can't go above the drive's root.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use crate::text::clean;

pub const MAX_ADDRESS_INPUT_BYTES: usize = 4096;
pub const MAX_ADDRESS_DEPTH: usize = 128;
pub const MAX_DIR_SCAN_ENTRIES: usize = 8192;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AddressError {
    Empty,
    NotFound(String),
    NotAFolder(String),
    /// `..` went above the root of a drive.
    AboveDriveRoot,
    NoSuchDrive(char),
    NoHome,
    NetworkPath,
}

impl AddressError {
    pub fn message(&self) -> String {
        match self {
            AddressError::Empty => "Type a folder location.".into(),
            AddressError::NotFound(p) => {
                format!("\"{p}\" can't be found. Check the spelling and try again.")
            }
            AddressError::NotAFolder(p) => format!("\"{p}\" is a file, not a folder."),
            AddressError::AboveDriveRoot => {
                "That location goes above the top of the drive. Check it and try again.".into()
            }
            AddressError::NoSuchDrive(c) => {
                format!("There is no drive {c}: on this computer.")
            }
            AddressError::NoHome => "Your home folder can't be found.".into(),
            AddressError::NetworkPath => "Network locations can't be opened here.".into(),
        }
    }
}

/// Where to look for the Wine prefix and the home folder.
#[derive(Clone, Debug, Default)]
pub struct Locations {
    pub home: Option<PathBuf>,
    pub prefix: Option<PathBuf>,
}

impl Locations {
    fn is_safe_env_dir(path: &Path) -> bool {
        if !path.is_absolute() {
            return false;
        }
        let s = path.to_string_lossy();
        if s.is_empty()
            || s.len() > MAX_ADDRESS_INPUT_BYTES
            || s.bytes().any(|b| b < 0x20 || b == 0x7F)
        {
            return false;
        }
        if path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return false;
        }
        if s.replace('\\', "/").split('/').any(|seg| seg == "..") {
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
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink()
                || !meta.is_dir()
                || (meta.permissions().mode() & 0o444) == 0
            {
                return false;
            }
        }
        let mut cur = path;
        loop {
            if let Ok(meta) = fs::symlink_metadata(cur) {
                if meta.file_type().is_symlink() {
                    return false;
                }
            }
            match cur.parent() {
                Some(parent) if parent != cur => cur = parent,
                _ => break,
            }
        }
        true
    }

    pub fn from_env() -> Locations {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|p| Self::is_safe_env_dir(p));
        let prefix = std::env::var_os("WINEPREFIX")
            .map(PathBuf::from)
            .filter(|p| Self::is_safe_env_dir(p))
            .or_else(|| home.as_ref().map(|h| h.join(".wcos/prefix")));
        Locations { home, prefix }
    }

    /// The folder for a drive letter, if it is set up.
    pub fn drive(&self, letter: char) -> Option<PathBuf> {
        let prefix = self.prefix.as_ref()?;
        let letter = letter.to_ascii_lowercase();
        let link = prefix.join("dosdevices").join(format!("{letter}:"));
        if link.is_dir() {
            return Some(link);
        }
        if letter == 'c' {
            let c = prefix.join("drive_c");
            if c.is_dir() {
                return Some(c);
            }
        }
        None
    }

    /// Drive letters that are set up, in order.
    pub fn drives(&self) -> Vec<(char, PathBuf)> {
        ('a'..='z')
            .filter_map(|c| self.drive(c).map(|p| (c, p)))
            .collect()
    }
}

/// Windows drive path? Returns (letter, rest).
fn windows_drive(input: &str) -> Option<(char, &str)> {
    if let [drive, b':', ..] = input.as_bytes() {
        if drive.is_ascii_alphabetic() {
            let rest = &input[2..];
            if rest.is_empty() || rest.starts_with(['\\', '/']) {
                return Some((*drive as char, rest));
            }
        }
    }
    None
}

/// Split on both separators, dropping empty parts and ".". Returns Err if `..` goes above the
/// start, when `rooted`.
fn split_parts(rest: &str, rooted: bool) -> Result<Vec<&str>, AddressError> {
    let mut out: Vec<&str> = Vec::new();
    for part in rest.split(['\\', '/']) {
        match part {
            "" | "." => {}
            ".." => {
                if out.last().is_some_and(|p| *p != "..") {
                    out.pop();
                } else if rooted {
                    return Err(AddressError::AboveDriveRoot);
                } else {
                    out.push("..");
                }
            }
            p => {
                out.push(p);
                if out.len() > MAX_ADDRESS_DEPTH {
                    return Err(AddressError::NotFound(clean(rest, 120)));
                }
            }
        }
    }
    Ok(out)
}

/// Find `name` in `dir`: exact first, then the only case-insensitive match (ASCII and Unicode
/// lower case). Non-UTF-8 names are compared as lossy text.
fn find_child(dir: &Path, name: &str, ignore_case: bool) -> Option<OsString> {
    if fs::symlink_metadata(dir.join(name)).is_ok() {
        return Some(OsString::from(name));
    }
    if !ignore_case {
        return None;
    }
    let want = name.to_lowercase();
    let mut found = None;
    for e in fs::read_dir(dir).ok()?.take(MAX_DIR_SCAN_ENTRIES) {
        let Ok(e) = e else { continue };
        let n = e.file_name();
        if n.to_string_lossy().to_lowercase() == want {
            if found.is_some() {
                return None;
            }
            found = Some(n);
        }
    }
    found
}

fn walk(
    mut at: PathBuf,
    parts: &[&str],
    ignore_case: bool,
    typed: &str,
) -> Result<PathBuf, AddressError> {
    for part in parts {
        if *part == ".." {
            at.pop();
            continue;
        }
        match find_child(&at, part, ignore_case) {
            Some(n) => at.push(n),
            None => return Err(AddressError::NotFound(typed.to_string())),
        }
    }
    Ok(at)
}

fn finish(path: PathBuf, typed: &str) -> Result<PathBuf, AddressError> {
    match fs::metadata(&path) {
        Ok(m) if m.is_dir() => Ok(path),
        // A file: open its folder? No: say plainly that it is a file.
        Ok(_) => Err(AddressError::NotAFolder(typed.to_string())),
        Err(_) => Err(AddressError::NotFound(typed.to_string())),
    }
}

/// Resolve what was typed in the address bar. `current` is the folder shown now.
pub fn resolve(input: &str, current: &Path, loc: &Locations) -> Result<PathBuf, AddressError> {
    if input.len() > MAX_ADDRESS_INPUT_BYTES
        || input.contains('\0')
        || input.chars().any(|c| c.is_control())
    {
        return Err(AddressError::NotFound(clean(input, 120)));
    }
    let cur_s = current.to_string_lossy();
    if cur_s.contains('\0') || cur_s.chars().any(|c| c.is_control()) {
        return Err(AddressError::NotFound(clean(input, 120)));
    }
    let typed = input.trim();
    // Users sometimes paste a quoted path.
    let typed_unquoted = typed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(typed)
        .trim();
    if typed_unquoted.is_empty() {
        return Err(AddressError::Empty);
    }
    let shown = typed_unquoted;

    if shown.starts_with("\\\\") || shown.starts_with("//") {
        return Err(AddressError::NetworkPath);
    }

    if let Some((letter, rest)) = windows_drive(shown) {
        let root = loc
            .drive(letter)
            .ok_or(AddressError::NoSuchDrive(letter.to_ascii_uppercase()))?;
        let parts = split_parts(rest, true)?;
        let path = walk(root, &parts, true, shown)?;
        return finish(path, shown);
    }

    if shown == "~" || shown.starts_with("~/") {
        let home = loc.home.clone().ok_or(AddressError::NoHome)?;
        let parts = split_parts(&shown[1..], false)?;
        let path = walk(home, &parts, false, shown)?;
        return finish(path, shown);
    }

    if let Some(rest) = shown.strip_prefix('/') {
        // POSIX: ".." above "/" stays at "/".
        let mut parts = split_parts(rest, false)?;
        parts.retain(|p| *p != "..");
        let path = walk(PathBuf::from("/"), &parts, false, shown)?;
        return finish(path, shown);
    }

    let parts = split_parts(shown, false)?;
    let path = walk(current.to_path_buf(), &parts, false, shown)?;
    finish(path, shown)
}
/// Text shown in the address bar for a folder.
pub fn display_path(path: &Path) -> String {
    clean(&path.to_string_lossy(), MAX_ADDRESS_INPUT_BYTES)
}

/// Strict TOCTOU-safe variant of `resolve()` for bare-metal Live USB folders:
/// refuses any symlinked ancestor or target and verifies the opened directory fd
/// (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY` + `fmeta.is_dir()`).
#[allow(dead_code)]
pub fn resolve_strict_no_symlink(
    input: &str,
    current: &Path,
    loc: &Locations,
) -> Result<PathBuf, AddressError> {
    use std::os::unix::fs::OpenOptionsExt;

    let path = resolve(input, current, loc)?;
    for anc in path.ancestors() {
        if anc.as_os_str().is_empty() || anc == Path::new("/") {
            break;
        }
        let meta =
            fs::symlink_metadata(anc).map_err(|_| AddressError::NotFound(clean(input, 120)))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(AddressError::NotAFolder(clean(input, 120)));
        }
    }
    const O_NOFOLLOW: i32 = 0x20000;
    const O_NONBLOCK: i32 = 0x800;
    const O_CLOEXEC: i32 = 0x80000;
    const O_NOCTTY: i32 = 0x100;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)
        .open(&path)
        .map_err(|_| AddressError::NotFound(clean(input, 120)))?;
    use std::os::unix::fs::PermissionsExt;
    let fmeta = file
        .metadata()
        .map_err(|_| AddressError::NotFound(clean(input, 120)))?;
    if !fmeta.is_dir() || (fmeta.permissions().mode() & 0o444) == 0 {
        return Err(AddressError::NotAFolder(clean(input, 120)));
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    struct Fixture {
        root: PathBuf,
        loc: Locations,
    }

    impl Fixture {
        fn new() -> Fixture {
            let root = std::env::temp_dir().join(format!(
                "wcos-address-test-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = fs::remove_dir_all(&root);
            let prefix = root.join("prefix");
            for d in [
                "home/Documents",
                "prefix/drive_c/Users/me/Documents",
                "prefix/dosdevices",
                "prefix/drive_d/Stuff",
                "cur/sub",
            ] {
                fs::create_dir_all(root.join(d)).expect("dirs");
            }
            symlink("../drive_c", prefix.join("dosdevices/c:")).expect("link");
            symlink("../drive_d", prefix.join("dosdevices/d:")).expect("link");
            fs::write(root.join("cur/file.txt"), "x").expect("file");
            Fixture {
                loc: Locations {
                    home: Some(root.join("home")),
                    prefix: Some(prefix),
                },
                root,
            }
        }
        fn cur(&self) -> PathBuf {
            self.root.join("cur")
        }
        fn go(&self, s: &str) -> Result<PathBuf, AddressError> {
            resolve(s, &self.cur(), &self.loc)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn posix_paths() {
        let f = Fixture::new();
        assert_eq!(
            f.go(f.cur().join("sub").to_str().expect("utf8"))
                .expect("abs"),
            f.cur().join("sub")
        );
        assert_eq!(f.go("sub").expect("rel"), f.cur().join("sub"));
        assert_eq!(f.go("sub/..").expect("rel"), f.cur());
        assert_eq!(f.go("/../..").expect("root"), PathBuf::from("/"));
        assert_eq!(f.go("~").expect("home"), f.root.join("home"));
        assert_eq!(
            f.go("~/Documents").expect("home"),
            f.root.join("home/Documents")
        );
        assert_eq!(f.go("  sub  ").expect("trim"), f.cur().join("sub"));
        assert_eq!(f.go("\"sub\"").expect("quoted"), f.cur().join("sub"));
        assert_eq!(f.go(""), Err(AddressError::Empty));
        assert_eq!(f.go("nope"), Err(AddressError::NotFound("nope".into())));
        assert_eq!(
            f.go("file.txt"),
            Err(AddressError::NotAFolder("file.txt".into()))
        );
        assert_eq!(
            f.go("SUB"),
            Err(AddressError::NotFound("SUB".into())),
            "POSIX is case-sensitive"
        );
        assert_eq!(f.go("//server/share"), Err(AddressError::NetworkPath));
    }

    #[test]
    fn windows_paths() {
        let f = Fixture::new();
        let docs = f.root.join("prefix/dosdevices/c:/Users/me/Documents");
        assert_eq!(f.go("C:\\Users\\me\\Documents").expect("c"), docs);
        assert_eq!(f.go("c:/users/ME/documents").expect("case"), docs);
        assert_eq!(
            f.go("C:\\").expect("root"),
            f.root.join("prefix/dosdevices/c:")
        );
        assert_eq!(
            f.go("C:").expect("root"),
            f.root.join("prefix/dosdevices/c:")
        );
        assert_eq!(f.go("C:/Users/me/../me/Documents/").expect("dots"), docs);
        assert_eq!(
            f.go("D:\\stuff").expect("d"),
            f.root.join("prefix/dosdevices/d:/Stuff")
        );
        assert_eq!(f.go("E:\\"), Err(AddressError::NoSuchDrive('E')));
        assert_eq!(
            f.go("C:\\Users\\nobody"),
            Err(AddressError::NotFound("C:\\Users\\nobody".into()))
        );
    }

    #[test]
    fn windows_paths_cannot_escape_the_drive() {
        let f = Fixture::new();
        for bad in [
            "C:\\..",
            "C:\\Users\\..\\..",
            "C:/../../etc",
            "c:\\Users\\..\\..\\prefix",
        ] {
            assert_eq!(f.go(bad), Err(AddressError::AboveDriveRoot), "{bad}");
        }
        // Going up to the root is fine.
        assert!(f.go("C:\\Users\\..").is_ok());
    }

    #[test]
    fn exact_match_wins_over_case_match() {
        let f = Fixture::new();
        fs::create_dir(f.root.join("prefix/drive_c/Case")).expect("dir");
        fs::create_dir(f.root.join("prefix/drive_c/case")).expect("dir");
        let got = f.go("C:\\case").expect("exact");
        assert_eq!(got.file_name(), Some(std::ffi::OsStr::new("case")));
    }

    #[test]
    fn missing_prefix_means_no_c_drive() {
        let f = Fixture::new();
        let loc = Locations {
            home: f.loc.home.clone(),
            prefix: Some(f.root.join("no-prefix")),
        };
        assert_eq!(
            resolve("C:\\", &f.cur(), &loc),
            Err(AddressError::NoSuchDrive('C'))
        );
        assert!(loc.drives().is_empty());
        assert_eq!(f.loc.drives().len(), 2);
    }

    #[test]
    fn rejects_nul_control_oversized_and_deep_addresses() {
        let f = Fixture::new();
        assert!(matches!(f.go("sub\0evil"), Err(AddressError::NotFound(_))));
        assert!(matches!(f.go("sub\nnext"), Err(AddressError::NotFound(_))));
        let huge = "a".repeat(MAX_ADDRESS_INPUT_BYTES + 1);
        assert!(matches!(f.go(&huge), Err(AddressError::NotFound(_))));
        let deep = vec!["a"; MAX_ADDRESS_DEPTH + 2].join("/");
        assert!(matches!(f.go(&deep), Err(AddressError::NotFound(_))));
    }

    #[test]
    fn strict_parity_rejects_unsafe_env_dirs_and_scrubs_display_path() {
        assert!(!Locations::is_safe_env_dir(Path::new("/proc/self")));
        assert!(!Locations::is_safe_env_dir(Path::new("/dev/shm")));
        assert!(!Locations::is_safe_env_dir(Path::new("/sys/kernel")));
        assert!(!Locations::is_safe_env_dir(Path::new("/tmp/../etc")));
        assert!(!Locations::is_safe_env_dir(Path::new("relative/dir")));
        assert!(!Locations::is_safe_env_dir(Path::new("/tmp/bad\x07dir")));
        let f = Fixture::new();
        let sym = f.root.join("symhome");
        let home = f.loc.home.as_ref().unwrap();
        symlink(home, &sym).unwrap();
        assert!(!Locations::is_safe_env_dir(&sym));
        assert!(Locations::is_safe_env_dir(home));
        assert!(!display_path(Path::new("/tmp/a\x07b")).contains('\x07'));
        assert!(matches!(
            resolve("docs", Path::new("/tmp/bad\x07cur"), &f.loc),
            Err(AddressError::NotFound(_))
        ));
    }

    #[test]
    fn baremetal_resolve_strict_no_symlink_readonly_usb_and_oversized_nul() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("wcos-addr-ro-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let sub = dir.join("usb_docs");
        fs::create_dir_all(&sub).unwrap();
        let loc = Locations {
            home: Some(dir.clone()),
            prefix: Some(dir.join("prefix")),
        };

        let huge = format!("/{}", "a".repeat(MAX_ADDRESS_INPUT_BYTES + 32));
        assert!(resolve_strict_no_symlink(&huge, &dir, &loc).is_err());
        assert!(resolve_strict_no_symlink("/tmp/bad\0dir", &dir, &loc).is_err());

        fs::set_permissions(&sub, fs::Permissions::from_mode(0o555)).unwrap();
        let ok = resolve_strict_no_symlink(sub.to_str().unwrap(), &dir, &loc);
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(ok.unwrap(), sub);

        let link = dir.join("sym_docs");
        let _ = symlink(&sub, &link);
        assert!(resolve_strict_no_symlink(link.to_str().unwrap(), &dir, &loc).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
