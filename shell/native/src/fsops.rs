// SPDX-License-Identifier: MPL-2.0
//! File operations for the file manager: list, copy, move, rename, new folder, Recycle Bin
//! (the freedesktop.org Trash spec, home trash), permanent delete and undo.
//!
//! Plain Rust, no GTK, so it can run on a worker thread and be tested without a display.
//!
//! Safety rules kept here:
//! - Trees are walked with symlink_metadata, so a symbolic link is copied, moved or deleted as a
//!   link and never followed. Files are opened with O_NOFOLLOW, and sources for deletion are
//!   checked against the device and inode seen while copying.
//! - A folder is never copied or moved into itself or one of its own subfolders.
//! - Nothing existing is replaced unless the caller chose Replace.
//! - Copies are written under a hidden temporary name and renamed into place at the end, so a
//!   failed or cancelled copy leaves nothing under the final name. Replace first renames the old
//!   item aside and puts it back if the new one can't be placed.
//! - A move that can't be a rename (EXDEV, also between bind mounts) copies, checks the copy,
//!   and only then deletes the source.
//! - Undo refuses if anything it would touch has changed since.
//! - If moving to the Recycle Bin fails, nothing is deleted permanently on its own.

use std::cell::Cell;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{symlink, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// open(2) flag: fail if the last path component is a symbolic link.
const O_NOFOLLOW: i32 = 0o400000;
const O_NONBLOCK: i32 = 0o4000;
const O_CLOEXEC: i32 = 0o2000000;
const O_NOCTTY: i32 = 0o400;
/// Maximum accepted path byte length for system-path boundary checks.
pub const MAX_FSOPS_PATH_BYTES: usize = 4096;

/// Start of hidden temporary names.
pub const TEMP_PREFIX: &str = ".wcos-files-tmp-";

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

// ---------------------------------------------------------------------------------------------
// Errors

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Cancelled,
    /// ENOSPC.
    DiskFull,
    /// Moving to the Recycle Bin failed because there wasn't enough space. The item is still
    /// where it was. Deleting it permanently is a separate, explicit choice.
    TrashDiskFull,
    /// Item sits on a different filesystem from the home Recycle Bin and wasn't deleted.
    TrashCrossDevice(PathBuf),
    /// Home Recycle Bin isn't available; item wasn't deleted.
    TrashUnavailable,
    NotFound(PathBuf),
    PermissionDenied(PathBuf),
    /// EROFS (read-only ISO9660/FAT32 media or write-protected drive).
    ReadOnlyMedia(PathBuf),
    /// EIO / ENXIO / ENODEV / ESTALE (removable USB drive unplugged or unresponsive).
    DriveDisconnected(PathBuf),
    /// The destination folder is the source folder or inside it.
    IntoItself(PathBuf),
    InvalidName(String),
    /// Something is already at the destination and no choice allows replacing it.
    AlreadyExists(PathBuf),
    /// Undo or restore found that things changed since.
    Changed(String),
    /// Sockets, devices and pipes aren't copied.
    Unsupported(PathBuf),
    Other(String),
}

impl Error {
    fn io(path: &Path, e: &io::Error) -> Error {
        match e.kind() {
            io::ErrorKind::NotFound => Error::NotFound(path.to_path_buf()),
            io::ErrorKind::PermissionDenied => Error::PermissionDenied(path.to_path_buf()),
            _ if e.raw_os_error() == Some(28) => Error::DiskFull,
            _ if e.raw_os_error() == Some(30) => Error::ReadOnlyMedia(path.to_path_buf()),
            _ if matches!(e.raw_os_error(), Some(5 | 6 | 19 | 116)) => {
                Error::DriveDisconnected(path.to_path_buf())
            }
            _ => Error::Other(format!(
                "{} ({})",
                crate::text::scrub_user_path(&e.to_string()),
                display_name(path)
            )),
        }
    }

    /// Plain-language message for the user.
    pub fn message(&self) -> String {
        match self {
            Error::Cancelled => "Stopped.".into(),
            Error::DiskFull => {
                "There isn't enough space on the disk. Free some space, for example by emptying the Recycle Bin, and try again."
                    .into()
            }
            Error::TrashDiskFull => {
                "There isn't enough space to move this to the Recycle Bin, so it is still where it was."
                    .into()
            }
            Error::TrashCrossDevice(p) => format!(
                "\"{}\" is on another drive and can't be moved to the Recycle Bin, so it is still where it was.",
                display_name(p)
            ),
            Error::TrashUnavailable => {
                "The Recycle Bin isn't available, so the item is still where it was.".into()
            }
            Error::NotFound(p) => format!(
                "\"{}\" can't be found. It may have been moved or deleted.",
                display_name(p)
            ),
            Error::PermissionDenied(p) => {
                format!("You don't have permission to change \"{}\".", display_name(p))
            }
            Error::ReadOnlyMedia(p) => format!(
                "\"{}\" is on a read-only drive and can't be changed.",
                display_name(p)
            ),
            Error::DriveDisconnected(p) => format!(
                "\"{}\" can't be reached because the drive was disconnected or isn't responding.",
                display_name(p)
            ),
            Error::IntoItself(p) => format!(
                "\"{}\" can't be copied or moved into itself or into one of its own folders.",
                display_name(p)
            ),
            Error::InvalidName(why) => why.clone(),
            Error::AlreadyExists(p) => format!("\"{}\" already exists.", display_name(p)),
            Error::Changed(what) => format!("Can't undo: {what}"),
            Error::Unsupported(p) => {
                format!("\"{}\" is a special file that can't be copied.", display_name(p))
            }
            Error::Other(s) => format!("Something went wrong. {s}"),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message())
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// A path's last part for messages, lossy for non-UTF-8 names.
pub fn display_name(p: &Path) -> String {
    match p.file_name() {
        Some(n) => crate::text::clean(&n.to_string_lossy(), 255),
        None => crate::text::clean(&p.to_string_lossy(), 255),
    }
}

// ---------------------------------------------------------------------------------------------
// Progress, cancel, conflict choices

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Progress {
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub items_done: u64,
    pub items_total: u64,
    /// Name of the item being worked on, for display.
    pub current: String,
}

pub type ProgressFn<'a> = &'a mut dyn FnMut(&Progress);

/// Shared with the UI thread so it can cancel a running operation.
#[derive(Clone, Default)]
pub struct Cancel(Arc<AtomicBool>);

impl Cancel {
    pub fn new() -> Cancel {
        Cancel::default()
    }
    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// What to do when the destination already has something with the same name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Conflict {
    /// Ask the caller for each conflict through the ask callback.
    Ask,
    Skip,
    KeepBoth,
    Replace,
}

/// Answer for one conflict (or all remaining conflicts in the same operation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Skip,
    KeepBoth,
    Replace,
    /// Skip this conflict and every remaining conflict in this operation.
    SkipAll,
    /// Keep both for this conflict and every remaining conflict in this operation.
    KeepBothAll,
    /// Replace this item and every remaining conflict in this operation.
    ReplaceAll,
    /// Stop the whole operation.
    Cancel,
}

#[derive(Clone, Debug)]
pub struct ConflictInfo {
    pub source: PathBuf,
    pub destination: PathBuf,
    pub source_is_dir: bool,
    pub destination_is_dir: bool,
}

pub type Ask<'a> = &'a mut dyn FnMut(&ConflictInfo) -> Answer;

/// Never asks; with `Conflict::Ask` every conflict is skipped.
pub fn no_ask(_: &ConflictInfo) -> Answer {
    Answer::Skip
}

/// Everything an operation needs from its caller.
pub struct Control<'a> {
    pub cancel: Cancel,
    pub progress: ProgressFn<'a>,
    pub conflict: Conflict,
    pub ask: Ask<'a>,
}

impl Control<'_> {
    fn check(&self) -> Result<()> {
        if self.cancel.is_cancelled() {
            Err(Error::Cancelled)
        } else {
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Identity of files on disk

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Id {
    dev: u64,
    ino: u64,
}

impl Id {
    fn of(m: &Metadata) -> Id {
        Id {
            dev: m.dev(),
            ino: m.ino(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    File,
    Dir,
    Symlink,
    Other,
}

fn kind_of(m: &Metadata) -> Kind {
    let t = m.file_type();
    if t.is_symlink() {
        Kind::Symlink
    } else if t.is_dir() {
        Kind::Dir
    } else if t.is_file() {
        Kind::File
    } else {
        Kind::Other
    }
}

fn lstat(p: &Path) -> Result<Metadata> {
    fs::symlink_metadata(p).map_err(|e| Error::io(p, &e))
}

/// Ok(None) if nothing is there (a dangling symbolic link counts as something).
fn lstat_opt(p: &Path) -> Result<Option<Metadata>> {
    match fs::symlink_metadata(p) {
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::io(p, &e)),
    }
}

fn exists(p: &Path) -> bool {
    fs::symlink_metadata(p).is_ok()
}

/// What undo compares to see whether an item is still as the operation left it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Stamp {
    id: Id,
    kind: Kind,
    size: u64,
    mtime: (i64, i64),
    /// For folders: direct children with their own stamps.
    children: Option<Vec<(OsString, Box<Stamp>)>>,
}

fn stamp(p: &Path) -> Result<Option<Stamp>> {
    let Some(m) = lstat_opt(p)? else {
        return Ok(None);
    };
    let kind = kind_of(&m);
    let children = if kind == Kind::Dir {
        let mut v = Vec::new();
        for e in fs::read_dir(p).map_err(|e| Error::io(p, &e))? {
            let e = e.map_err(|e| Error::io(p, &e))?;
            if let Some(s) = stamp(&e.path())? {
                v.push((e.file_name(), Box::new(s)));
            }
        }
        v.sort_by(|a, b| a.0.cmp(&b.0));
        Some(v)
    } else {
        None
    };
    Ok(Some(Stamp {
        id: Id::of(&m),
        kind,
        size: m.len(),
        mtime: (m.mtime(), m.mtime_nsec()),
        children,
    }))
}

/// True if `dir`, or a folder above it, is the same folder as `ancestor` (same device and
/// inode), so bind mounts and symbolic links in the path are seen through.
fn is_within(dir: &Path, ancestor: &Path) -> Result<bool> {
    let anc = fs::metadata(ancestor).map_err(|e| Error::io(ancestor, &e))?;
    let anc = Id::of(&anc);
    let mut cur = fs::canonicalize(dir).map_err(|e| Error::io(dir, &e))?;
    loop {
        let m = fs::metadata(&cur).map_err(|e| Error::io(&cur, &e))?;
        if Id::of(&m) == anc {
            return Ok(true);
        }
        if !cur.pop() {
            return Ok(false);
        }
    }
}

fn free_temp_in(dir: &Path) -> PathBuf {
    loop {
        let n = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
        let t = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let p = dir.join(format!("{TEMP_PREFIX}{}-{t}-{n}", std::process::id()));
        if !exists(&p) {
            return p;
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Listing

#[derive(Clone, Debug)]
pub struct Entry {
    pub name: OsString,
    pub path: PathBuf,
    /// Folder. A symbolic link to a folder counts as a folder for opening.
    pub is_dir: bool,
    pub is_symlink: bool,
    pub size: u64,
    /// Modification time, seconds since 1970.
    pub modified: i64,
}

impl Entry {
    /// Name shown to the user: lossy for non-UTF-8, cleaned like window titles.
    pub fn display(&self) -> String {
        let d = crate::text::clean(&self.name.to_string_lossy(), 255);
        if d.is_empty() {
            "(unnamed)".into()
        } else {
            d
        }
    }

    pub fn is_hidden(&self) -> bool {
        self.name.as_bytes().starts_with(b".")
    }

    /// A Windows program, which is only ever started through wcos-open.
    pub fn is_windows_program(&self) -> bool {
        let b = self.name.as_bytes().to_ascii_lowercase();
        [
            b".exe".as_slice(),
            b".msi",
            b".bat",
            b".cmd",
            b".com",
            b".lnk",
        ]
        .iter()
        .any(|ext| b.len() > ext.len() && b.ends_with(ext))
    }
}

/// Folder contents: folders first, then by name without regard to case. Hidden temporary files
/// from unfinished operations are left out.
pub fn list_dir(dir: &Path) -> Result<Vec<Entry>> {
    let rd = fs::read_dir(dir).map_err(|e| Error::io(dir, &e))?;
    let mut out = Vec::new();
    for e in rd {
        let e = e.map_err(|e| Error::io(dir, &e))?;
        let name = e.file_name();
        if name.as_bytes().starts_with(TEMP_PREFIX.as_bytes()) {
            continue;
        }
        let path = e.path();
        // An entry that vanished while listing is skipped.
        let Ok(m) = fs::symlink_metadata(&path) else {
            continue;
        };
        let is_symlink = m.file_type().is_symlink();
        let is_dir = if is_symlink {
            fs::metadata(&path).map(|t| t.is_dir()).unwrap_or(false)
        } else {
            m.is_dir()
        };
        out.push(Entry {
            name,
            path,
            is_dir,
            is_symlink,
            size: m.len(),
            modified: m.mtime(),
        });
    }
    sort_entries(&mut out);
    Ok(out)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortBy {
    Name,
    Size,
    Modified,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SortOrder {
    pub by: SortBy,
    pub ascending: bool,
}

impl Default for SortOrder {
    fn default() -> Self {
        SortOrder {
            by: SortBy::Name,
            ascending: true,
        }
    }
}

/// Compare two entries for display: folders stay before files, then by the chosen column.
pub fn compare_entry(a: &Entry, b: &Entry, order: SortOrder) -> std::cmp::Ordering {
    let by_name = || {
        let ka = a.name.to_string_lossy().to_lowercase();
        let kb = b.name.to_string_lossy().to_lowercase();
        ka.cmp(&kb).then_with(|| a.name.cmp(&b.name))
    };
    b.is_dir.cmp(&a.is_dir).then_with(|| {
        let primary = match order.by {
            SortBy::Name => by_name(),
            SortBy::Size => a.size.cmp(&b.size),
            SortBy::Modified => a.modified.cmp(&b.modified),
        };
        let ordered = if order.ascending {
            primary
        } else {
            primary.reverse()
        };
        ordered.then_with(by_name)
    })
}

pub fn sort_entries_by(entries: &mut [Entry], order: SortOrder) {
    entries.sort_by(|a, b| compare_entry(a, b, order));
}

pub fn sort_entries(entries: &mut [Entry]) {
    sort_entries_by(entries, SortOrder::default());
}

// ---------------------------------------------------------------------------------------------
// Names

/// Check a name typed for rename or a new folder.
pub fn check_name(name: &OsStr) -> Result<()> {
    let b = name.as_bytes();
    if b.is_empty() || b.iter().all(|c| c.is_ascii_whitespace()) {
        return Err(Error::InvalidName("Type a name first.".into()));
    }
    if b.contains(&b'/') {
        return Err(Error::InvalidName("A name can't contain \"/\".".into()));
    }
    if b.contains(&0) || b.iter().any(|&c| c < 0x20 || c == 0x7f) {
        return Err(Error::InvalidName(
            "A name can't contain that character.".into(),
        ));
    }
    if b == b"." || b == b".." {
        return Err(Error::InvalidName(
            "That name is reserved. Choose another name.".into(),
        ));
    }
    if b.len() > 255 {
        return Err(Error::InvalidName(
            "That name is too long. Use a shorter name.".into(),
        ));
    }
    Ok(())
}

/// "report.txt" -> "report (2).txt"; folders and names starting with a dot keep the whole name.
fn numbered_name(name: &OsStr, n: u32, is_dir: bool) -> OsString {
    let b = name.as_bytes();
    let dot = if is_dir {
        None
    } else {
        b.iter().rposition(|c| *c == b'.').filter(|i| *i > 0)
    };
    let (stem, ext) = match dot {
        Some(i) => (&b[..i], &b[i..]),
        None => (b, &b[..0]),
    };
    let mut out = stem.to_vec();
    out.extend_from_slice(format!(" ({n})").as_bytes());
    out.extend_from_slice(ext);
    OsString::from_vec(out)
}

fn keep_both_name(dir: &Path, name: &OsStr, is_dir: bool) -> PathBuf {
    let mut n = 2u32;
    loop {
        let p = dir.join(numbered_name(name, n, is_dir));
        if !exists(&p) {
            return p;
        }
        n += 1;
    }
}

// ---------------------------------------------------------------------------------------------
// Copying

struct Copier<'a, 'b> {
    ctl: &'a mut Control<'b>,
    prog: Progress,
    last_report: Cell<u64>,
}

impl Copier<'_, '_> {
    fn tick(&mut self, bytes: u64, force: bool) {
        self.prog.bytes_done += bytes;
        let now = self.prog.bytes_done;
        if force || now.saturating_sub(self.last_report.get()) >= 256 * 1024 {
            self.last_report.set(now);
            (self.ctl.progress)(&self.prog);
        }
    }

    /// Copy one item (file, folder or link) to exactly `dst`, which must not exist.
    fn copy_item(&mut self, src: &Path, dst: &Path) -> Result<()> {
        self.ctl.check()?;
        let m = lstat(src)?;
        match kind_of(&m) {
            Kind::Symlink => {
                let target = fs::read_link(src).map_err(|e| Error::io(src, &e))?;
                symlink(&target, dst).map_err(|e| Error::io(dst, &e))?;
                self.prog.items_done += 1;
                self.tick(0, true);
                Ok(())
            }
            Kind::File => self.copy_file(src, dst, &m),
            Kind::Dir => {
                fs::create_dir(dst).map_err(|e| Error::io(dst, &e))?;
                self.copy_children(src, dst)?;
                // Keep the folder's permissions.
                let _ = fs::set_permissions(dst, fs::Permissions::from_mode(m.mode() & 0o777));
                self.prog.items_done += 1;
                Ok(())
            }
            Kind::Other => Err(Error::Unsupported(src.to_path_buf())),
        }
    }

    fn copy_children(&mut self, src: &Path, dst: &Path) -> Result<()> {
        let rd = fs::read_dir(src).map_err(|e| Error::io(src, &e))?;
        for e in rd {
            let e = e.map_err(|e| Error::io(src, &e))?;
            self.copy_item(&e.path(), &dst.join(e.file_name()))?;
        }
        Ok(())
    }

    fn copy_file(&mut self, src: &Path, dst: &Path, m: &Metadata) -> Result<()> {
        let mut input = OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)
            .open(src)
            .map_err(|e| Error::io(src, &e))?;
        let opened = input.metadata().map_err(|e| Error::io(src, &e))?;
        if !opened.is_file() || Id::of(&opened) != Id::of(m) {
            return Err(Error::Other(format!(
                "\"{}\" changed while it was being copied.",
                display_name(src)
            )));
        }
        if (opened.mode() & 0o444) == 0 {
            return Err(Error::io(
                src,
                &io::Error::new(io::ErrorKind::PermissionDenied, "source file is unreadable"),
            ));
        }
        if let Some(dst_parent) = dst.parent() {
            if let Ok(pm) = fs::symlink_metadata(dst_parent) {
                if pm.is_dir() && (pm.mode() & 0o222) == 0 {
                    return Err(Error::io(
                        dst_parent,
                        &io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "destination folder is read-only",
                        ),
                    ));
                }
            }
        }
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(O_NOFOLLOW | O_CLOEXEC | O_NOCTTY)
            .mode(0o600)
            .open(dst)
            .map_err(|e| Error::io(dst, &e))?;
        let mut buf = vec![0u8; 128 * 1024];
        let result = (|| -> Result<()> {
            loop {
                self.ctl.check()?;
                let n = input.read(&mut buf).map_err(|e| Error::io(src, &e))?;
                if n == 0 {
                    break;
                }
                output
                    .write_all(&buf[..n])
                    .map_err(|e| Error::io(dst, &e))?;
                self.tick(n as u64, false);
            }
            output.flush().map_err(|e| Error::io(dst, &e))?;
            output.sync_all().map_err(|e| Error::io(dst, &e))?;
            Ok(())
        })();
        drop(output);
        result?;
        let _ = fs::set_permissions(dst, fs::Permissions::from_mode(m.mode() & 0o777));
        self.prog.items_done += 1;
        self.tick(0, true);
        Ok(())
    }
}

/// Total bytes and items below `src`, without following links.
fn measure(src: &Path, cancel: &Cancel, total: &mut (u64, u64)) -> Result<()> {
    if cancel.is_cancelled() {
        return Err(Error::Cancelled);
    }
    let m = lstat(src)?;
    total.1 += 1;
    match kind_of(&m) {
        Kind::File => total.0 += m.len(),
        Kind::Dir => {
            for e in fs::read_dir(src).map_err(|e| Error::io(src, &e))? {
                let e = e.map_err(|e| Error::io(src, &e))?;
                measure(&e.path(), cancel, total)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Remove a file, link or folder tree. Links are removed, never followed.
pub fn remove_tree(p: &Path) -> Result<()> {
    // The standard library works from open folder handles, so a program that swaps a folder for a link
    // halfway through can't send the delete somewhere else.
    let r = if kind_of(&lstat(p)?) == Kind::Dir {
        fs::remove_dir_all(p)
    } else {
        fs::remove_file(p)
    };
    r.map_err(|e| Error::io(p, &e))
}

// ---------------------------------------------------------------------------------------------
// Properties

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ItemProperties {
    pub name: String,
    pub kind: String,
    pub location: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified: i64,
    pub permissions: String,
    pub link_target: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FolderSummary {
    pub files: u64,
    pub folders: u64,
    pub bytes: u64,
}

/// Format Unix permission bits like `rw-r--r-- (644)`.
pub fn format_permissions(mode: u32) -> String {
    let bits = mode & 0o777;
    let mut s = String::with_capacity(16);
    for shift in [6, 3, 0] {
        let triad = (bits >> shift) & 7;
        s.push(if triad & 4 != 0 { 'r' } else { '-' });
        s.push(if triad & 2 != 0 { 'w' } else { '-' });
        s.push(if triad & 1 != 0 { 'x' } else { '-' });
    }
    format!("{s} ({bits:03o})")
}

/// Inspect one file, folder or symbolic link without following links for its own metadata.
pub fn properties(path: &Path) -> Result<ItemProperties> {
    let m = lstat(path)?;
    let kind_raw = kind_of(&m);
    let is_windows = path
        .file_name()
        .map(|n| {
            let b = n.as_bytes().to_ascii_lowercase();
            [
                b".exe".as_slice(),
                b".msi",
                b".bat",
                b".cmd",
                b".com",
                b".lnk",
            ]
            .iter()
            .any(|ext| b.len() > ext.len() && b.ends_with(ext))
        })
        .unwrap_or(false);
    let (kind, is_dir, link_target) = match kind_raw {
        Kind::Dir => ("Folder".to_string(), true, None),
        Kind::File => (
            if is_windows {
                "Windows program".to_string()
            } else {
                "File".to_string()
            },
            false,
            None,
        ),
        Kind::Symlink => {
            let target = fs::read_link(path)
                .ok()
                .map(|t| crate::text::clean(&t.to_string_lossy(), 240));
            let desc = match fs::metadata(path) {
                Ok(tm) if tm.is_dir() => "Link to folder",
                Ok(_) => "Link to file",
                Err(_) => "Broken link",
            };
            (desc.to_string(), false, target)
        }
        Kind::Other => ("Special file".to_string(), false, None),
    };
    let location = path
        .parent()
        .map(crate::address::display_path)
        .unwrap_or_else(|| "/".to_string());
    Ok(ItemProperties {
        name: display_name(path),
        kind,
        location,
        is_dir,
        size: m.len(),
        modified: m.mtime(),
        permissions: format_permissions(m.mode()),
        link_target,
    })
}

/// Count items and bytes inside a folder without following symbolic links.
pub fn summarize_folder(dir: &Path, cancel: &Cancel) -> Result<FolderSummary> {
    let mut summary = FolderSummary::default();
    summarize_walk(dir, cancel, &mut summary)?;
    Ok(summary)
}

fn summarize_walk(dir: &Path, cancel: &Cancel, out: &mut FolderSummary) -> Result<()> {
    if cancel.is_cancelled() {
        return Err(Error::Cancelled);
    }
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return Ok(()),
        Err(e) => return Err(Error::io(dir, &e)),
    };
    for e in rd {
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        let Ok(e) = e else { continue };
        let path = e.path();
        let Ok(m) = fs::symlink_metadata(&path) else {
            continue;
        };
        match kind_of(&m) {
            Kind::Dir => {
                out.folders += 1;
                summarize_walk(&path, cancel, out)?;
            }
            Kind::File => {
                out.files += 1;
                out.bytes = out.bytes.saturating_add(m.len());
            }
            Kind::Symlink | Kind::Other => {
                out.files += 1;
            }
        }
    }
    Ok(())
}

fn read_full(f: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match f.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

/// Compare two trees by type, link target, size and content, without following links.
fn same_tree(a: &Path, b: &Path) -> Result<bool> {
    let ma = lstat(a)?;
    let mb = lstat(b)?;
    let (ka, kb) = (kind_of(&ma), kind_of(&mb));
    if ka != kb {
        return Ok(false);
    }
    match ka {
        Kind::Symlink => {
            let la = fs::read_link(a).map_err(|e| Error::io(a, &e))?;
            let lb = fs::read_link(b).map_err(|e| Error::io(b, &e))?;
            Ok(la == lb)
        }
        Kind::File => {
            if ma.len() != mb.len() {
                return Ok(false);
            }
            let mut fa = OpenOptions::new()
                .read(true)
                .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)
                .open(a)
                .map_err(|e| Error::io(a, &e))?;
            let mut fb = OpenOptions::new()
                .read(true)
                .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)
                .open(b)
                .map_err(|e| Error::io(b, &e))?;
            if !fa.metadata().map_err(|e| Error::io(a, &e))?.is_file()
                || !fb.metadata().map_err(|e| Error::io(b, &e))?.is_file()
            {
                return Ok(false);
            }
            let (mut ba, mut bb) = (vec![0u8; 64 * 1024], vec![0u8; 64 * 1024]);
            loop {
                let na = read_full(&mut fa, &mut ba).map_err(|e| Error::io(a, &e))?;
                let nb = read_full(&mut fb, &mut bb).map_err(|e| Error::io(b, &e))?;
                if na != nb || ba[..na] != bb[..nb] {
                    return Ok(false);
                }
                if na == 0 {
                    return Ok(true);
                }
            }
        }
        Kind::Dir => {
            let names = |p: &Path| -> Result<Vec<OsString>> {
                let mut v = Vec::new();
                for e in fs::read_dir(p).map_err(|e| Error::io(p, &e))? {
                    v.push(e.map_err(|e| Error::io(p, &e))?.file_name());
                }
                v.sort();
                Ok(v)
            };
            let (na, nb) = (names(a)?, names(b)?);
            if na != nb {
                return Ok(false);
            }
            for n in na {
                if !same_tree(&a.join(&n), &b.join(&n))? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        Kind::Other => Ok(true),
    }
}

/// Put the finished temporary copy `tmp` at `dst`.
///
/// With `replace`, an item at `dst` is renamed aside first and deleted only after the new one
/// is in place; if placing fails, it is put back.
fn place(tmp: &Path, dst: &Path, replace: bool) -> Result<()> {
    let parent = dst.parent().unwrap_or(Path::new("."));
    let backup = if replace && exists(dst) {
        let b = free_temp_in(parent);
        fs::rename(dst, &b).map_err(|e| Error::io(dst, &e))?;
        Some(b)
    } else {
        None
    };
    // Never replace silently: if something appeared at `dst`, stop.
    let placed = if exists(dst) {
        Err(Error::AlreadyExists(dst.to_path_buf()))
    } else {
        fs::rename(tmp, dst).map_err(|e| Error::io(dst, &e))
    };
    match placed {
        Ok(()) => {
            if let Some(b) = backup {
                let _ = remove_tree(&b);
            }
            Ok(())
        }
        Err(e) => {
            if let Some(b) = backup {
                let _ = fs::rename(&b, dst);
            }
            Err(e)
        }
    }
}

/// Copy `src` so it ends at `dst`. Written under a temporary name in `dst`'s folder first.
fn copy_to(cp: &mut Copier, src: &Path, dst: &Path, replace: bool) -> Result<()> {
    let parent = dst.parent().unwrap_or(Path::new("/")).to_path_buf();
    let tmp = free_temp_in(&parent);
    let r = cp
        .copy_item(src, &tmp)
        .and_then(|()| cp.ctl.check())
        .and_then(|()| place(&tmp, dst, replace));
    if r.is_err() && exists(&tmp) {
        let _ = remove_tree(&tmp);
    }
    r
}

thread_local! {
    static LAST_UNDO: std::cell::RefCell<Option<Undo>> = const { std::cell::RefCell::new(None) };
}

/// Take the undo record of work finished before the last error, if any.
pub fn take_partial_undo() -> Option<Undo> {
    LAST_UNDO.with(|u| u.borrow_mut().take())
}

fn fail(e: Error, undo: Option<Undo>) -> Error {
    LAST_UNDO.with(|u| *u.borrow_mut() = undo);
    e
}

// ---------------------------------------------------------------------------------------------
// Records for undo

#[derive(Clone, Debug)]
struct Done {
    src: PathBuf,
    dst: PathBuf,
    after: Option<Stamp>,
    /// Something that was at `dst` was replaced, and can't be brought back.
    replaced: bool,
}

/// What an operation did, for undo and for the report.
#[derive(Clone, Debug, Default)]
pub struct Outcome {
    pub undo: Option<Undo>,
    /// Items copied, moved or deleted.
    pub done: usize,
    /// Items skipped because of a name conflict.
    pub skipped: usize,
}

#[derive(Clone, Debug)]
enum UndoKind {
    /// Delete the copies, if unchanged.
    Copy(Vec<Done>),
    /// Move back.
    Move(Vec<Done>),
    Rename {
        from: PathBuf,
        to: PathBuf,
        after: Option<Stamp>,
    },
    /// Restore from the Recycle Bin.
    Recycle(Vec<Trashed>),
    /// Remove the new folder, if still empty.
    NewFolder { path: PathBuf, after: Option<Stamp> },
}

#[derive(Clone, Debug)]
pub struct Undo {
    kind: UndoKind,
    label: String,
}

impl Undo {
    /// Short description, e.g. "Copy 3 items".
    pub fn label(&self) -> &str {
        &self.label
    }
}

fn items_word(n: usize) -> String {
    if n == 1 {
        "1 item".into()
    } else {
        format!("{n} items")
    }
}

// ---------------------------------------------------------------------------------------------
// Conflict resolution shared by copy and move

enum Target {
    Skip,
    At(PathBuf, bool),
}

fn resolve_target(
    ctl: &mut Control,
    policy: &mut Conflict,
    src: &Path,
    dest_dir: &Path,
    name: &OsStr,
) -> Result<Target> {
    let dst = dest_dir.join(name);
    let Some(dm) = lstat_opt(&dst)? else {
        return Ok(Target::At(dst, false));
    };
    let sm = lstat(src)?;
    let is_dir = kind_of(&sm) == Kind::Dir;
    // The same file or folder under the same name: never replace it with itself.
    if Id::of(&sm) == Id::of(&dm) {
        if *policy == Conflict::KeepBoth {
            return Ok(Target::At(keep_both_name(dest_dir, name, is_dir), false));
        }
        if *policy == Conflict::Skip {
            return Ok(Target::Skip);
        }
        return Err(Error::Other(format!(
            "\"{}\" is already in this folder.",
            name.to_string_lossy()
        )));
    }
    let choice = match *policy {
        Conflict::Ask => {
            let info = ConflictInfo {
                source: src.to_path_buf(),
                destination: dst.clone(),
                source_is_dir: is_dir,
                destination_is_dir: kind_of(&dm) == Kind::Dir,
            };
            match (ctl.ask)(&info) {
                Answer::Skip => Conflict::Skip,
                Answer::KeepBoth => Conflict::KeepBoth,
                Answer::Replace => Conflict::Replace,
                Answer::SkipAll => {
                    *policy = Conflict::Skip;
                    Conflict::Skip
                }
                Answer::KeepBothAll => {
                    *policy = Conflict::KeepBoth;
                    Conflict::KeepBoth
                }
                Answer::ReplaceAll => {
                    *policy = Conflict::Replace;
                    Conflict::Replace
                }
                Answer::Cancel => return Err(Error::Cancelled),
            }
        }
        other => other,
    };
    match choice {
        Conflict::Skip | Conflict::Ask => Ok(Target::Skip),
        Conflict::KeepBoth => Ok(Target::At(keep_both_name(dest_dir, name, is_dir), false)),
        Conflict::Replace => {
            // Replacing a folder with a folder merges nothing: the old folder goes away whole.
            // Replacing across types is allowed the same way.
            Ok(Target::At(dst, true))
        }
    }
}

fn check_dest_dir(dest_dir: &Path) -> Result<()> {
    let m = fs::metadata(dest_dir).map_err(|e| Error::io(dest_dir, &e))?;
    if !m.is_dir() {
        return Err(Error::Other(format!(
            "\"{}\" isn't a folder.",
            display_name(dest_dir)
        )));
    }
    Ok(())
}

fn check_not_into_itself(src: &Path, dest_dir: &Path) -> Result<()> {
    let m = lstat(src)?;
    if kind_of(&m) == Kind::Dir && is_within(dest_dir, src)? {
        return Err(Error::IntoItself(src.to_path_buf()));
    }
    Ok(())
}

fn source_name(src: &Path, verb: &str) -> Result<OsString> {
    src.file_name()
        .map(|n| n.to_os_string())
        .ok_or_else(|| Error::InvalidName(format!("That item can't be {verb}.")))
}

/// Copy `sources` into `dest_dir`.
/// True when `p` targets a Linux kernel/device pseudo-filesystem (`/dev`, `/proc`, `/sys`),
/// allowing POSIX shared-memory tmpfs under `/dev/shm`.
pub fn is_forbidden_system_path(p: &Path) -> bool {
    let s = p.to_string_lossy();
    if s.is_empty()
        || s.trim().is_empty()
        || s.len() > MAX_FSOPS_PATH_BYTES
        || s.contains('\0')
        || s.chars().any(|c| c.is_control())
        || p.components().any(|c| matches!(c, Component::ParentDir))
        || s.replace('\\', "/").split('/').any(|seg| seg == "..")
    {
        return true;
    }
    let vfs = format!("/{}", s.trim_start_matches('/'));
    if vfs == "/dev/shm" || vfs.starts_with("/dev/shm/") {
        return false;
    }
    vfs == "/dev"
        || vfs.starts_with("/dev/")
        || vfs == "/proc"
        || vfs.starts_with("/proc/")
        || vfs == "/sys"
        || vfs.starts_with("/sys/")
}

fn reject_system_path(p: &Path) -> Result<()> {
    if is_forbidden_system_path(p) {
        return Err(Error::io(
            p,
            &io::Error::new(
                io::ErrorKind::PermissionDenied,
                "system paths cannot be modified",
            ),
        ));
    }
    Ok(())
}

pub fn copy(sources: &[PathBuf], dest_dir: &Path, ctl: &mut Control) -> Result<Outcome> {
    reject_system_path(dest_dir)?;
    let _ = take_partial_undo();
    check_dest_dir(dest_dir)?;
    let mut policy = ctl.conflict;
    let mut total = (0, 0);
    for s in sources {
        reject_system_path(s)?;
        measure(s, &ctl.cancel, &mut total)?;
    }
    let mut prog = Progress {
        bytes_total: total.0,
        items_total: total.1,
        ..Progress::default()
    };
    let mut done = Vec::new();
    let mut skipped = 0;
    let mut result = Ok(());
    for src in sources {
        let step = (|| -> Result<bool> {
            ctl.check()?;
            let name = source_name(src, "copied")?;
            check_not_into_itself(src, dest_dir)?;
            let (dst, replace) = match resolve_target(ctl, &mut policy, src, dest_dir, &name)? {
                Target::Skip => return Ok(false),
                Target::At(d, r) => (d, r),
            };
            prog.current = display_name(src);
            let mut cp = Copier {
                ctl,
                prog: prog.clone(),
                last_report: Cell::new(0),
            };
            let r = copy_to(&mut cp, src, &dst, replace);
            prog = cp.prog.clone();
            r?;
            done.push(Done {
                src: src.clone(),
                dst: dst.clone(),
                after: stamp(&dst)?,
                replaced: replace,
            });
            Ok(true)
        })();
        match step {
            Ok(true) => {}
            Ok(false) => skipped += 1,
            Err(e) => {
                result = Err(e);
                break;
            }
        }
    }
    let n = done.len();
    let undo = (n > 0).then(|| Undo {
        kind: UndoKind::Copy(done),
        label: format!("Copy {}", items_word(n)),
    });
    match result {
        Ok(()) => Ok(Outcome {
            undo,
            done: n,
            skipped,
        }),
        Err(e) => Err(fail(e, undo)),
    }
}

// ---------------------------------------------------------------------------------------------
// Moving

fn is_exdev(e: &io::Error) -> bool {
    e.raw_os_error() == Some(18)
}

/// Move one item to `dst`. `dst` may exist only if `replace`, and then it is kept aside until
/// the new item is in place.
fn move_one(cp: &mut Copier, src: &Path, dst: &Path, replace: bool) -> Result<()> {
    cp.ctl.check()?;
    let before = lstat(src)?;
    if !replace && exists(dst) {
        return Err(Error::AlreadyExists(dst.to_path_buf()));
    }
    if !replace || !exists(dst) {
        match fs::rename(src, dst) {
            Ok(()) => {
                cp.prog.items_done += 1;
                cp.tick(0, true);
                return Ok(());
            }
            Err(e) if is_exdev(&e) => {}
            Err(e) => return Err(Error::io(src, &e)),
        }
    } else {
        // Replacing on the same file system, same type: rename replaces a file atomically. A
        // folder can only be replaced by rename if empty, so folders take the safe path.
        let old = lstat(dst)?;
        if Id::of(&old).dev == before.dev()
            && kind_of(&old) != Kind::Dir
            && kind_of(&before) != Kind::Dir
        {
            fs::rename(src, dst).map_err(|e| Error::io(src, &e))?;
            cp.prog.items_done += 1;
            return Ok(());
        }
        if Id::of(&old).dev == before.dev()
            && kind_of(&old) == Kind::Dir
            && kind_of(&before) == Kind::Dir
        {
            // Swap: old folder aside, source into place, then delete the old folder.
            let backup = free_temp_in(dst.parent().unwrap_or(Path::new(".")));
            fs::rename(dst, &backup).map_err(|e| Error::io(dst, &e))?;
            match fs::rename(src, dst) {
                Ok(()) => {
                    let _ = remove_tree(&backup);
                    cp.prog.items_done += 1;
                    return Ok(());
                }
                Err(e) if is_exdev(&e) => {
                    let _ = fs::rename(&backup, dst);
                }
                Err(e) => {
                    let _ = fs::rename(&backup, dst);
                    return Err(Error::io(src, &e));
                }
            }
        }
    }
    move_by_copy(cp, src, dst, replace, &before)
}

/// Copy to a temporary name, check the copy, place it, then delete the source.
fn move_by_copy(
    cp: &mut Copier,
    src: &Path,
    dst: &Path,
    replace: bool,
    before: &Metadata,
) -> Result<()> {
    let parent = dst.parent().unwrap_or(Path::new("/")).to_path_buf();
    let tmp = free_temp_in(&parent);
    let copied = cp.copy_item(src, &tmp).and_then(|()| {
        if same_tree(src, &tmp)? {
            Ok(())
        } else {
            Err(Error::Other(format!(
                "The copy of \"{}\" didn't match the original, so the original was kept.",
                display_name(src)
            )))
        }
    });
    let copied = copied.and_then(|()| cp.ctl.check()).and_then(|()| {
        // The source must still be the same item we copied.
        let now = lstat(src)?;
        if Id::of(&now) != Id::of(before) {
            return Err(Error::Other(format!(
                "\"{}\" changed while it was being moved, so it was kept.",
                display_name(src)
            )));
        }
        Ok(())
    });
    if let Err(e) = copied {
        if exists(&tmp) {
            let _ = remove_tree(&tmp);
        }
        return Err(e);
    }
    if let Err(e) = place(&tmp, dst, replace) {
        if exists(&tmp) {
            let _ = remove_tree(&tmp);
        }
        return Err(e);
    }
    // Only now remove the source. If that fails, both copies exist and nothing is lost.
    let now = lstat(src)?;
    if Id::of(&now) != Id::of(before) {
        return Err(Error::Other(format!(
            "\"{}\" was copied, but the original changed and was kept.",
            display_name(src)
        )));
    }
    remove_tree(src).map_err(|e| {
        Error::Other(format!(
            "\"{}\" was copied, but the original couldn't be removed: {}",
            display_name(src),
            e.message()
        ))
    })
}

fn same_dir(a: &Path, b: &Path) -> bool {
    match (fs::metadata(a), fs::metadata(b)) {
        (Ok(x), Ok(y)) => Id::of(&x) == Id::of(&y),
        _ => false,
    }
}

/// Move `sources` into `dest_dir`.
pub fn move_into(sources: &[PathBuf], dest_dir: &Path, ctl: &mut Control) -> Result<Outcome> {
    reject_system_path(dest_dir)?;
    let _ = take_partial_undo();
    check_dest_dir(dest_dir)?;
    let mut policy = ctl.conflict;
    let mut prog = Progress {
        items_total: sources.len() as u64,
        ..Progress::default()
    };
    let mut done = Vec::new();
    let mut skipped = 0;
    let mut result = Ok(());
    for src in sources {
        let step = (|| -> Result<bool> {
            ctl.check()?;
            let name = source_name(src, "moved")?;
            lstat(src)?;
            check_not_into_itself(src, dest_dir)?;
            let in_same_folder = src.parent().map(|p| same_dir(p, dest_dir)).unwrap_or(false);
            if in_same_folder && policy != Conflict::KeepBoth {
                return Ok(false);
            }
            let (dst, replace) = match resolve_target(ctl, &mut policy, src, dest_dir, &name)? {
                Target::Skip => return Ok(false),
                Target::At(d, r) => (d, r),
            };
            prog.current = display_name(src);
            let mut cp = Copier {
                ctl,
                prog: prog.clone(),
                last_report: Cell::new(0),
            };
            let r = move_one(&mut cp, src, &dst, replace);
            prog = cp.prog.clone();
            r?;
            done.push(Done {
                src: src.clone(),
                dst: dst.clone(),
                after: stamp(&dst)?,
                replaced: replace,
            });
            Ok(true)
        })();
        match step {
            Ok(true) => {}
            Ok(false) => skipped += 1,
            Err(e) => {
                result = Err(e);
                break;
            }
        }
    }
    let n = done.len();
    let undo = (n > 0).then(|| Undo {
        kind: UndoKind::Move(done),
        label: format!("Move {}", items_word(n)),
    });
    match result {
        Ok(()) => Ok(Outcome {
            undo,
            done: n,
            skipped,
        }),
        Err(e) => Err(fail(e, undo)),
    }
}

/// Rename `path` to `new_name` in the same folder. Never replaces an existing item unless
/// `replace` is true.
pub fn rename(path: &Path, new_name: &OsStr, replace: bool, ctl: &mut Control) -> Result<Outcome> {
    reject_system_path(path)?;
    let _ = take_partial_undo();
    check_name(new_name)?;
    ctl.check()?;
    let parent = path
        .parent()
        .ok_or_else(|| Error::InvalidName("That item can't be renamed.".into()))?;
    lstat(path)?;
    let dst = parent.join(new_name);
    if dst == path {
        return Ok(Outcome::default());
    }
    let existing = lstat_opt(&dst)?;
    // A change of letter case only can find the same file.
    let same = match (&existing, lstat_opt(path)?) {
        (Some(a), Some(b)) => Id::of(a) == Id::of(&b),
        _ => false,
    };
    if existing.is_some() && !same && !replace {
        return Err(Error::AlreadyExists(dst));
    }
    if existing.is_some() && !same {
        let mut cp = Copier {
            ctl,
            prog: Progress::default(),
            last_report: Cell::new(0),
        };
        move_one(&mut cp, path, &dst, true)?;
    } else {
        fs::rename(path, &dst).map_err(|e| Error::io(path, &e))?;
    }
    let undo = Undo {
        kind: UndoKind::Rename {
            from: path.to_path_buf(),
            to: dst.clone(),
            after: stamp(&dst)?,
        },
        label: format!("Rename \"{}\"", display_name(path)),
    };
    Ok(Outcome {
        undo: Some(undo),
        done: 1,
        skipped: 0,
    })
}

/// Create a new folder in `parent`. With `keep_both`, a taken name gets " (2)" and so on.
pub fn new_folder(parent: &Path, name: &OsStr, keep_both: bool) -> Result<(PathBuf, Outcome)> {
    reject_system_path(parent)?;
    check_name(name)?;
    let mut path = parent.join(name);
    if exists(&path) {
        if keep_both {
            path = keep_both_name(parent, name, true);
        } else {
            return Err(Error::AlreadyExists(path));
        }
    }
    fs::create_dir(&path).map_err(|e| Error::io(&path, &e))?;
    let undo = Undo {
        kind: UndoKind::NewFolder {
            after: stamp(&path)?,
            path: path.clone(),
        },
        label: format!("New folder \"{}\"", display_name(&path)),
    };
    Ok((
        path,
        Outcome {
            undo: Some(undo),
            done: 1,
            skipped: 0,
        },
    ))
}

/// Delete permanently, never following symbolic links.
pub fn delete_permanently(paths: &[PathBuf], ctl: &mut Control) -> Result<Outcome> {
    for p in paths {
        reject_system_path(p)?;
    }
    let mut done = 0;
    for p in paths {
        ctl.check()?;
        remove_tree(p)?;
        done += 1;
    }
    Ok(Outcome {
        undo: None,
        done,
        skipped: 0,
    })
}

// ---------------------------------------------------------------------------------------------
// Recycle Bin (freedesktop.org Trash specification, home trash)

#[derive(Clone, Debug)]
pub struct Trash {
    root: PathBuf,
}

#[derive(Clone, Debug)]
pub struct Trashed {
    /// Name inside the trash's files and info folders.
    pub name: OsString,
    pub original: PathBuf,
    after: Option<Stamp>,
    trash_root: PathBuf,
}

#[derive(Clone, Debug)]
pub struct TrashEntry {
    pub name: OsString,
    pub original: PathBuf,
    pub deleted: String,
    pub is_dir: bool,
    pub size: u64,
}

impl TrashEntry {
    pub fn display(&self) -> String {
        let d = display_name(&self.original);
        if d.is_empty() {
            "(unnamed)".into()
        } else {
            d
        }
    }
}

fn trash_err(p: &Path, e: &io::Error) -> Error {
    if e.raw_os_error() == Some(28) {
        Error::DiskFull
    } else {
        Error::io(p, e)
    }
}

impl Trash {
    pub fn at(root: impl Into<PathBuf>) -> Trash {
        Trash { root: root.into() }
    }

    /// Resolve Trash from explicit XDG_DATA_HOME / HOME values, requiring absolute paths.
    pub fn home_from_env(xdg_data_home: Option<&OsStr>, home: Option<&OsStr>) -> Option<Trash> {
        if let Some(x) = xdg_data_home {
            let p = PathBuf::from(x);
            if p.is_absolute() {
                return Some(Trash::at(p.join("Trash")));
            }
        }
        let h = PathBuf::from(home?);
        if !h.is_absolute() {
            return None;
        }
        Some(Trash::at(h.join(".local/share/Trash")))
    }

    /// $XDG_DATA_HOME/Trash, or ~/.local/share/Trash.
    pub fn home() -> Option<Trash> {
        Self::home_from_env(
            std::env::var_os("XDG_DATA_HOME").as_deref(),
            std::env::var_os("HOME").as_deref(),
        )
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn files(&self) -> PathBuf {
        self.root.join("files")
    }

    fn info(&self) -> PathBuf {
        self.root.join("info")
    }

    fn ensure(&self) -> Result<()> {
        let mut anc = self.root.as_path();
        while fs::symlink_metadata(anc).is_err() {
            let Some(p) = anc.parent() else {
                break;
            };
            if p.as_os_str().is_empty() {
                break;
            }
            anc = p;
        }
        if let Ok(am) = fs::symlink_metadata(anc) {
            if am.file_type().is_symlink() || !am.is_dir() || (am.mode() & 0o222) == 0 {
                return Err(trash_err(
                    anc,
                    &io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "Recycle Bin folder is read-only",
                    ),
                ));
            }
        }
        if let Some(parent) = self.root.parent() {
            let _ = fs::create_dir_all(parent);
        }
        for d in [self.root.clone(), self.files(), self.info()] {
            match fs::create_dir(&d) {
                Ok(()) => {
                    let _ = fs::set_permissions(&d, fs::Permissions::from_mode(0o700));
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    // Must be a real folder, not a symbolic link.
                    let m = lstat(&d)?;
                    if !m.is_dir() {
                        return Err(Error::Other(
                            "The Recycle Bin folder isn't a folder.".into(),
                        ));
                    }
                }
                Err(e) => return Err(trash_err(&d, &e)),
            }
        }
        Ok(())
    }

    /// Reserve a unique name by creating its info file first, as the spec requires.
    fn reserve(&self, original: &Path) -> Result<OsString> {
        let base = original
            .file_name()
            .ok_or_else(|| {
                Error::InvalidName("That item can't be moved to the Recycle Bin.".into())
            })?
            .to_os_string();
        let body = info_body(original, SystemTime::now());
        for n in 0..10_000u32 {
            let mut name = base.clone();
            if n > 0 {
                name.push(format!(".{n}"));
            }
            let info = self.info().join(info_name(&name));
            if exists(&self.files().join(&name)) {
                continue;
            }
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .custom_flags(O_NOFOLLOW | O_CLOEXEC | O_NOCTTY)
                .mode(0o600)
                .open(&info)
            {
                Ok(mut f) => {
                    if let Err(e) = f.write_all(&body).and_then(|()| f.sync_all()) {
                        drop(f);
                        let _ = fs::remove_file(&info);
                        return Err(trash_err(&info, &e));
                    }
                    return Ok(name);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(trash_err(&info, &e)),
            }
        }
        Err(Error::Other(
            "The Recycle Bin has too many items with that name.".into(),
        ))
    }

    /// Move items to the Recycle Bin (copying across filesystems if needed). On failure, the
    /// items not yet moved stay where they are, and nothing is deleted permanently.
    pub fn recycle(&self, paths: &[PathBuf], ctl: &mut Control) -> Result<Outcome> {
        self.recycle_checked(paths, true, ctl)
    }

    /// True if `path` resides on the same filesystem device as this Recycle Bin.
    pub fn is_same_device(&self, path: &Path) -> Result<bool> {
        self.ensure()?;
        let root_dev = fs::metadata(&self.root)
            .map_err(|e| Error::io(&self.root, &e))?
            .dev();
        let item_dev = lstat(path)?.dev();
        Ok(root_dev == item_dev)
    }

    /// Move items to the Recycle Bin. When `allow_cross_device` is false, any item on another
    /// filesystem fails before moving with `Error::TrashCrossDevice` so the caller can offer an
    /// explicit permanent-delete confirmation instead of silently deleting or copying off-volume.
    pub fn recycle_checked(
        &self,
        paths: &[PathBuf],
        allow_cross_device: bool,
        ctl: &mut Control,
    ) -> Result<Outcome> {
        let _ = take_partial_undo();
        let mut done: Vec<Trashed> = Vec::new();
        let result = (|| -> Result<()> {
            self.ensure()?;
            if !allow_cross_device {
                let root_dev = fs::metadata(&self.root)
                    .map_err(|e| Error::io(&self.root, &e))?
                    .dev();
                for p in paths {
                    let item_dev = lstat(p)?.dev();
                    if item_dev != root_dev {
                        return Err(Error::TrashCrossDevice(p.clone()));
                    }
                }
            }
            for p in paths {
                done.push(self.recycle_one(p, ctl)?);
            }
            Ok(())
        })();
        let n = done.len();
        let undo = self.undo_for(done);
        match result {
            Ok(()) => Ok(Outcome {
                undo,
                done: n,
                skipped: 0,
            }),
            Err(Error::DiskFull) => Err(fail(Error::TrashDiskFull, undo)),
            Err(e) => Err(fail(e, undo)),
        }
    }

    fn undo_for(&self, done: Vec<Trashed>) -> Option<Undo> {
        let n = done.len();
        (n > 0).then(|| Undo {
            kind: UndoKind::Recycle(done),
            label: format!("Move {} to the Recycle Bin", items_word(n)),
        })
    }

    fn recycle_one(&self, p: &Path, ctl: &mut Control) -> Result<Trashed> {
        ctl.check()?;
        let m = lstat(p)?;
        let absolute = absolute_clean(p)?;
        if absolute.starts_with(absolute_clean(&self.root)?) {
            return Err(Error::Other(
                "That item is already in the Recycle Bin.".into(),
            ));
        }
        if kind_of(&m) == Kind::Dir && is_within(&self.root, p).unwrap_or(false) {
            return Err(Error::Other(
                "The Recycle Bin can't be moved into itself.".into(),
            ));
        }
        let name = self.reserve(&absolute)?;
        let dst = self.files().join(&name);
        let moved = (|| -> Result<()> {
            match fs::rename(p, &dst) {
                Ok(()) => return Ok(()),
                Err(e) if is_exdev(&e) => {}
                Err(e) => return Err(Error::io(p, &e)),
            }
            // Other file system: copy into the trash, check, then delete the original.
            let mut cp = Copier {
                ctl,
                prog: Progress::default(),
                last_report: Cell::new(0),
            };
            move_by_copy(&mut cp, p, &dst, false, &m)
        })();
        if let Err(e) = moved {
            let _ = fs::remove_file(self.info().join(info_name(&name)));
            return Err(e);
        }
        Ok(Trashed {
            after: stamp(&dst)?,
            name,
            original: absolute,
            trash_root: self.root.clone(),
        })
    }

    /// Items in the Recycle Bin, by original path.
    pub fn list(&self) -> Result<Vec<TrashEntry>> {
        let rd = match fs::read_dir(self.info()) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(Error::io(&self.info(), &e)),
        };
        let mut out = Vec::new();
        for e in rd.flatten() {
            let fname = e.file_name();
            let Some(name) = fname.as_bytes().strip_suffix(b".trashinfo") else {
                continue;
            };
            let name = OsString::from_vec(name.to_vec());
            let Some((original, deleted)) = read_info(&e.path()) else {
                continue;
            };
            let stored = self.files().join(&name);
            let Ok(m) = fs::symlink_metadata(&stored) else {
                continue;
            };
            let is_dir = if m.file_type().is_symlink() {
                false
            } else {
                m.is_dir()
            };
            out.push(TrashEntry {
                name,
                original,
                deleted,
                is_dir,
                size: m.len(),
            });
        }
        out.sort_by(|a, b| a.original.cmp(&b.original).then(a.name.cmp(&b.name)));
        Ok(out)
    }

    /// Put a trashed item back where it was. Refuses if something is there now.
    pub fn restore(&self, name: &OsStr, ctl: &mut Control) -> Result<PathBuf> {
        ctl.check()?;
        let info = self.info().join(info_name(name));
        let (original, _) = read_info(&info).ok_or_else(|| Error::NotFound(info.clone()))?;
        let stored = self.files().join(name);
        lstat(&stored)?;
        if exists(&original) {
            return Err(Error::AlreadyExists(original));
        }
        let parent = original.parent().unwrap_or(Path::new("/"));
        if !parent.is_dir() {
            return Err(Error::Other(format!(
                "The folder \"{}\" no longer exists, so the item can't go back there.",
                parent.to_string_lossy()
            )));
        }
        let mut cp = Copier {
            ctl,
            prog: Progress::default(),
            last_report: Cell::new(0),
        };
        move_one(&mut cp, &stored, &original, false)?;
        let _ = fs::remove_file(&info);
        Ok(original)
    }

    /// Delete trashed items permanently.
    pub fn delete(&self, names: &[OsString], ctl: &mut Control) -> Result<usize> {
        let mut n = 0;
        for name in names {
            ctl.check()?;
            if name.as_bytes().contains(&b'/') || name.is_empty() {
                continue;
            }
            let stored = self.files().join(name);
            if exists(&stored) {
                remove_tree(&stored)?;
            }
            let _ = fs::remove_file(self.info().join(info_name(name)));
            n += 1;
        }
        Ok(n)
    }

    pub fn empty(&self, ctl: &mut Control) -> Result<usize> {
        let names: Vec<OsString> = self.list()?.into_iter().map(|t| t.name).collect();
        self.delete(&names, ctl)
    }
}

fn info_name(name: &OsStr) -> OsString {
    let mut s = name.to_os_string();
    s.push(".trashinfo");
    s
}

/// Absolute path without resolving symbolic links; "." and ".." removed.
pub fn absolute_clean(p: &Path) -> Result<PathBuf> {
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| Error::io(Path::new("."), &e))?
            .join(p)
    };
    let mut out = PathBuf::from("/");
    for c in abs.components() {
        match c {
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(n) => out.push(n),
        }
    }
    Ok(out)
}

fn percent_encode(bytes: &[u8]) -> String {
    let mut s = String::new();
    for &b in bytes {
        let keep = b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~');
        if keep {
            s.push(b as char);
        } else {
            s.push_str(&format!("%{b:02X}"));
        }
    }
    s
}

fn percent_decode(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(&cur) = s.get(i) {
        if cur == b'%' {
            if let Some(hex_bytes) = s.get(i + 1..i + 3) {
                let h = std::str::from_utf8(hex_bytes)
                    .ok()
                    .and_then(|h| u8::from_str_radix(h, 16).ok());
                if let Some(v) = h {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(cur);
        i += 1;
    }
    out
}

fn info_body(original: &Path, when: SystemTime) -> Vec<u8> {
    let mut b = b"[Trash Info]\nPath=".to_vec();
    b.extend_from_slice(percent_encode(original.as_os_str().as_bytes()).as_bytes());
    b.extend_from_slice(b"\nDeletionDate=");
    b.extend_from_slice(local_time(when).as_bytes());
    b.push(b'\n');
    b
}

fn read_info(path: &Path) -> Option<(PathBuf, String)> {
    let data = fs::read(path).ok()?;
    let mut lines = data.split(|c| *c == b'\n');
    if lines.next().map(|l| l.trim_ascii_end()) != Some(&b"[Trash Info]"[..]) {
        return None;
    }
    let mut original = None;
    let mut deleted = String::new();
    for line in lines {
        if original.is_none() {
            if let Some(v) = line.strip_prefix(b"Path=") {
                original = Some(PathBuf::from(OsString::from_vec(percent_decode(v))));
            }
        }
        if deleted.is_empty() {
            if let Some(v) = line.strip_prefix(b"DeletionDate=") {
                deleted = String::from_utf8_lossy(v).trim().to_string();
            }
        }
    }
    let original = original?;
    if !original.is_absolute() {
        return None;
    }
    Some((original, deleted))
}

/// Local time as YYYY-MM-DDTHH:MM:SS. Uses the TZif file /etc/localtime for the offset at
/// `when`; UTC if that can't be read.
pub fn local_time(when: SystemTime) -> String {
    let secs = match when.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    };
    let local = secs + local_offset(secs);
    let (date, hm) = split_time(local);
    format!("{}T{}:{:02}", date, hm, local.rem_euclid(60))
}

pub fn local_offset(secs: i64) -> i64 {
    fs::read("/etc/localtime")
        .ok()
        .and_then(|d| tzif_offset(&d, secs))
        .unwrap_or(0)
}

/// Modification time for the list, in local time: "YYYY-MM-DD HH:MM".
pub fn format_time(secs: i64) -> String {
    let (date, hm) = split_time(secs + local_offset(secs));
    format!("{date} {hm}")
}

fn split_time(secs: i64) -> (String, String) {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Civil date from days since 1970 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (
        format!("{y:04}-{m:02}-{d:02}"),
        format!("{:02}:{:02}", rem / 3600, (rem % 3600) / 60),
    )
}

/// Offset in seconds east of UTC at `secs`, from a TZif v1/v2/v3 file.
fn tzif_offset(d: &[u8], secs: i64) -> Option<i64> {
    fn be32(d: &[u8], at: usize) -> Option<i64> {
        Some(i32::from_be_bytes(d.get(at..at + 4)?.try_into().ok()?) as i64)
    }
    fn header(d: &[u8], at: usize) -> Option<[usize; 6]> {
        let mut h = [0; 6];
        for (i, v) in h.iter_mut().enumerate() {
            *v = usize::try_from(be32(d, at + 20 + i * 4)?.max(0)).unwrap_or(0);
        }
        Some(h)
    }
    if d.get(..4)? != b"TZif" {
        return None;
    }
    let mut base = 0;
    let mut wide = false;
    if matches!(d.get(4), Some(b'2' | b'3' | b'4')) {
        let [isut, isstd, leap, timecnt, typecnt, charcnt] = header(d, 0)?;
        base = 44 + timecnt * 5 + typecnt * 6 + charcnt + leap * 8 + isstd + isut;
        wide = true;
    }
    let [_isut, _isstd, _leap, timecnt, typecnt, _charcnt] = header(d, base)?;
    let tsize = if wide { 8 } else { 4 };
    let times_at = base + 44;
    let idx_at = times_at + timecnt * tsize;
    let types_at = idx_at + timecnt;
    let read_time = |i: usize| -> Option<i64> {
        let at = times_at + i * tsize;
        if wide {
            Some(i64::from_be_bytes(d.get(at..at + 8)?.try_into().ok()?))
        } else {
            be32(d, at)
        }
    };
    let tt_offset = |t: usize| -> Option<i64> {
        if t >= typecnt {
            return None;
        }
        be32(d, types_at + t * 6)
    };
    let mut chosen = None;
    for i in 0..timecnt {
        if read_time(i)? <= secs {
            chosen = Some(usize::from(*d.get(idx_at + i)?));
        } else {
            break;
        }
    }
    match chosen {
        Some(t) => tt_offset(t),
        None => {
            // Before the first transition: the first non-DST type.
            for t in 0..typecnt {
                if d.get(types_at + t * 6 + 4) == Some(&0) {
                    return tt_offset(t);
                }
            }
            tt_offset(0)
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Undo

/// Undo history for one window.
#[derive(Default)]
pub struct UndoStack {
    items: Vec<Undo>,
}

impl UndoStack {
    pub fn push(&mut self, undo: Option<Undo>) {
        if let Some(u) = undo {
            self.items.push(u);
            if self.items.len() > 50 {
                self.items.remove(0);
            }
        }
    }

    pub fn next_label(&self) -> Option<&str> {
        self.items.last().map(|u| u.label())
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Undo the last operation. If it is refused because things changed, the entry is dropped:
    /// it can't be undone later either.
    pub fn undo(&mut self, trash: Option<&Trash>, ctl: &mut Control) -> Result<String> {
        let Some(u) = self.items.pop() else {
            return Err(Error::Other("There is nothing to undo.".into()));
        };
        undo_one(&u, trash, ctl)?;
        Ok(u.label)
    }
}

fn refuse_replaced(done: &[Done]) -> Result<()> {
    if done.iter().any(|d| d.replaced) {
        return Err(Error::Changed(
            "it replaced something, and what was replaced can't be brought back.".into(),
        ));
    }
    Ok(())
}

fn unchanged(p: &Path, after: &Option<Stamp>, what: &str) -> Result<()> {
    let now = stamp(p)?;
    if now.is_none() {
        return Err(Error::Changed(format!(
            "\"{}\" is no longer there.",
            display_name(p)
        )));
    }
    if &now != after {
        return Err(Error::Changed(format!("\"{what}\" has changed since.")));
    }
    Ok(())
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (lstat_opt(a), lstat_opt(b)) {
        (Ok(Some(x)), Ok(Some(y))) => Id::of(&x) == Id::of(&y),
        _ => false,
    }
}

fn undo_one(u: &Undo, trash: Option<&Trash>, ctl: &mut Control) -> Result<()> {
    match &u.kind {
        UndoKind::Copy(done) => {
            refuse_replaced(done)?;
            for d in done {
                unchanged(&d.dst, &d.after, &display_name(&d.dst))?;
            }
            for d in done {
                remove_tree(&d.dst)?;
            }
            Ok(())
        }
        UndoKind::Move(done) => {
            refuse_replaced(done)?;
            for d in done {
                unchanged(&d.dst, &d.after, &display_name(&d.dst))?;
                if exists(&d.src) {
                    return Err(Error::Changed(format!(
                        "something else is now at \"{}\".",
                        d.src.to_string_lossy()
                    )));
                }
                if !d.src.parent().map(|p| p.is_dir()).unwrap_or(false) {
                    return Err(Error::Changed("the folder it came from is gone.".into()));
                }
            }
            for d in done.iter().rev() {
                let mut cp = Copier {
                    ctl,
                    prog: Progress::default(),
                    last_report: Cell::new(0),
                };
                move_one(&mut cp, &d.dst, &d.src, false)?;
            }
            Ok(())
        }
        UndoKind::Rename { from, to, after } => {
            unchanged(to, after, &display_name(to))?;
            if exists(from) && !same_file(from, to) {
                return Err(Error::Changed(format!(
                    "something else is now named \"{}\".",
                    display_name(from)
                )));
            }
            fs::rename(to, from).map_err(|e| Error::io(to, &e))
        }
        UndoKind::Recycle(items) => {
            let Some(trash) = trash else {
                return Err(Error::Other("The Recycle Bin isn't available.".into()));
            };
            for t in items {
                if t.trash_root != trash.root {
                    return Err(Error::Other("The Recycle Bin isn't available.".into()));
                }
                unchanged(
                    &trash.files().join(&t.name),
                    &t.after,
                    &display_name(&t.original),
                )?;
                if exists(&t.original) {
                    return Err(Error::Changed(format!(
                        "something else is now at \"{}\".",
                        t.original.to_string_lossy()
                    )));
                }
            }
            for t in items.iter().rev() {
                trash.restore(&t.name, ctl).map_err(|e| match e {
                    Error::AlreadyExists(p) => Error::Changed(format!(
                        "something else is now at \"{}\".",
                        p.to_string_lossy()
                    )),
                    other => other,
                })?;
            }
            Ok(())
        }
        UndoKind::NewFolder { path, after } => {
            unchanged(path, after, &display_name(path))?;
            fs::remove_dir(path).map_err(|e| {
                if e.kind() == io::ErrorKind::DirectoryNotEmpty {
                    Error::Changed(format!("\"{}\" isn't empty any more.", display_name(path)))
                } else {
                    Error::io(path, &e)
                }
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::AtomicU32;

    static N: AtomicU32 = AtomicU32::new(0);

    /// A fresh temporary folder, removed on drop. Never a real user folder.
    struct Temp(PathBuf);

    impl Temp {
        fn new() -> Temp {
            Temp::in_dir(&std::env::temp_dir())
        }
        fn in_dir(base: &Path) -> Temp {
            let n = N.fetch_add(1, Ordering::SeqCst);
            let p = base.join(format!("wcos-fsops-test-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).expect("temp dir");
            Temp(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
        fn join(&self, s: &str) -> PathBuf {
            self.0.join(s)
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
            let _ = remove_tree(&self.0);
        }
    }

    fn write(p: &Path, data: &str) {
        fs::create_dir_all(p.parent().expect("parent")).expect("dirs");
        fs::write(p, data).expect("write");
    }

    fn read(p: &Path) -> String {
        fs::read_to_string(p).unwrap_or_else(|e| format!("<{e}>"))
    }

    struct Cx {
        cancel: Cancel,
        log: Vec<Progress>,
    }

    fn run<T>(conflict: Conflict, f: impl FnOnce(&mut Control) -> T) -> T {
        let mut cx = Cx {
            cancel: Cancel::new(),
            log: Vec::new(),
        };
        let cancel = cx.cancel.clone();
        let mut progress = |p: &Progress| cx.log.push(p.clone());
        let mut ask = no_ask;
        let mut ctl = Control {
            cancel,
            progress: &mut progress,
            conflict,
            ask: &mut ask,
        };
        f(&mut ctl)
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(dir)
            .expect("read_dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn lists_folders_first_and_non_utf8_names() {
        let t = Temp::new();
        write(&t.join("b.txt"), "b");
        write(&t.join("A.txt"), "a");
        fs::create_dir(t.join("zeta")).expect("dir");
        let odd = OsString::from_vec(b"odd\xffname".to_vec());
        fs::write(t.path().join(&odd), "x").expect("write");
        fs::write(t.path().join(format!("{TEMP_PREFIX}leftover")), "x").expect("write");
        let list = list_dir(t.path()).expect("list");
        let shown: Vec<String> = list.iter().map(|e| e.display()).collect();
        assert_eq!(shown[0], "zeta");
        assert!(shown.contains(&"A.txt".to_string()));
        assert_eq!(list.len(), 4, "{shown:?}");
        let odd_entry = list.iter().find(|e| e.name == odd).expect("odd name kept");
        assert_eq!(odd_entry.path.file_name(), Some(odd.as_os_str()));
    }

    #[test]
    fn copy_file_and_tree_and_undo() {
        let t = Temp::new();
        write(&t.join("src/one.txt"), "one");
        write(&t.join("src/sub/two.txt"), "two");
        symlink("one.txt", t.join("src/link")).expect("link");
        fs::create_dir(t.join("dst")).expect("dir");
        let out = run(Conflict::Ask, |c| copy(&[t.join("src")], &t.join("dst"), c)).expect("copy");
        assert_eq!(out.done, 1);
        assert_eq!(read(&t.join("dst/src/sub/two.txt")), "two");
        assert_eq!(
            fs::read_link(t.join("dst/src/link")).expect("link copied as link"),
            PathBuf::from("one.txt")
        );
        assert!(!names(&t.join("dst"))
            .iter()
            .any(|n| n.starts_with(TEMP_PREFIX)));
        let mut stack = UndoStack::default();
        stack.push(out.undo);
        run(Conflict::Ask, |c| stack.undo(None, c)).expect("undo");
        assert!(names(&t.join("dst")).is_empty());
        assert_eq!(read(&t.join("src/one.txt")), "one");
    }

    #[test]
    fn copy_does_not_follow_symlinked_folders() {
        let t = Temp::new();
        write(&t.join("outside/secret.txt"), "secret");
        fs::create_dir(t.join("src")).expect("dir");
        symlink(t.join("outside"), t.join("src/linkdir")).expect("link");
        fs::create_dir(t.join("dst")).expect("dir");
        run(Conflict::Ask, |c| copy(&[t.join("src")], &t.join("dst"), c)).expect("copy");
        let m = fs::symlink_metadata(t.join("dst/src/linkdir")).expect("copied");
        assert!(m.file_type().is_symlink());
    }

    #[test]
    fn conflicts_need_an_explicit_choice() {
        let t = Temp::new();
        write(&t.join("a/f.txt"), "new");
        write(&t.join("b/f.txt"), "old");
        // Ask, answered by the default (skip): nothing changes.
        let out = run(Conflict::Ask, |c| {
            copy(&[t.join("a/f.txt")], &t.join("b"), c)
        })
        .expect("copy");
        assert_eq!((out.done, out.skipped), (0, 1));
        assert_eq!(read(&t.join("b/f.txt")), "old");
        // Keep both.
        run(Conflict::KeepBoth, |c| {
            copy(&[t.join("a/f.txt")], &t.join("b"), c)
        })
        .expect("copy");
        assert_eq!(read(&t.join("b/f (2).txt")), "new");
        assert_eq!(read(&t.join("b/f.txt")), "old");
        // Ask answered with Replace.
        let cancel = Cancel::new();
        let mut progress = |_: &Progress| {};
        let mut asked = 0;
        let mut ask = |_: &ConflictInfo| {
            asked += 1;
            Answer::Replace
        };
        let mut ctl = Control {
            cancel,
            progress: &mut progress,
            conflict: Conflict::Ask,
            ask: &mut ask,
        };
        write(&t.join("a/f.txt"), "newest");
        let out = copy(&[t.join("a/f.txt")], &t.join("b"), &mut ctl).expect("copy");
        assert_eq!(asked, 1);
        assert_eq!(read(&t.join("b/f.txt")), "newest");
        // Undo refuses after a replace.
        let mut stack = UndoStack::default();
        stack.push(out.undo);
        let e = run(Conflict::Ask, |c| stack.undo(None, c)).expect_err("refused");
        assert!(matches!(e, Error::Changed(_)), "{e:?}");
        assert_eq!(read(&t.join("b/f.txt")), "newest");
        assert_eq!(names(&t.join("b")), vec!["f (2).txt", "f.txt"]);
    }

    #[test]
    fn folder_into_itself_is_refused() {
        let t = Temp::new();
        write(&t.join("d/sub/x.txt"), "x");
        let e = run(Conflict::KeepBoth, |c| {
            copy(&[t.join("d")], &t.join("d/sub"), c)
        })
        .expect_err("refused");
        assert!(matches!(e, Error::IntoItself(_)), "{e:?}");
        let e = run(Conflict::KeepBoth, |c| {
            copy(&[t.join("d")], &t.join("d"), c)
        })
        .expect_err("refused");
        assert!(matches!(e, Error::IntoItself(_)), "{e:?}");
        let e = run(Conflict::KeepBoth, |c| {
            move_into(&[t.join("d")], &t.join("d/sub"), c)
        })
        .expect_err("refused");
        assert!(matches!(e, Error::IntoItself(_)), "{e:?}");
        // Through a symbolic link to the folder.
        symlink(t.join("d/sub"), t.join("alias")).expect("link");
        let e = run(Conflict::KeepBoth, |c| {
            copy(&[t.join("d")], &t.join("alias"), c)
        })
        .expect_err("refused");
        assert!(matches!(e, Error::IntoItself(_)), "{e:?}");
        assert_eq!(names(&t.join("d/sub")), vec!["x.txt"]);
    }

    #[test]
    fn cancelled_copy_leaves_nothing_behind() {
        let t = Temp::new();
        fs::write(t.join("big.bin"), vec![7u8; 3 * 1024 * 1024]).expect("write");
        fs::create_dir(t.join("dst")).expect("dir");
        let cancel = Cancel::new();
        let c2 = cancel.clone();
        let mut progress = move |p: &Progress| {
            if p.bytes_done > 0 {
                c2.cancel();
            }
        };
        let mut ask = no_ask;
        let mut ctl = Control {
            cancel,
            progress: &mut progress,
            conflict: Conflict::Ask,
            ask: &mut ask,
        };
        let e = copy(&[t.join("big.bin")], &t.join("dst"), &mut ctl).expect_err("cancelled");
        assert_eq!(e, Error::Cancelled);
        assert!(
            names(&t.join("dst")).is_empty(),
            "{:?}",
            names(&t.join("dst"))
        );
        assert!(t.join("big.bin").exists());
    }

    #[test]
    fn move_rename_new_folder_and_undo() {
        let t = Temp::new();
        write(&t.join("a/x.txt"), "x");
        fs::create_dir(t.join("b")).expect("dir");
        let out = run(Conflict::Ask, |c| {
            move_into(&[t.join("a/x.txt")], &t.join("b"), c)
        })
        .expect("move");
        assert!(!t.join("a/x.txt").exists());
        assert_eq!(read(&t.join("b/x.txt")), "x");
        let mut stack = UndoStack::default();
        stack.push(out.undo);

        let out = run(Conflict::Ask, |c| {
            rename(&t.join("b/x.txt"), OsStr::new("y.txt"), false, c)
        })
        .expect("rename");
        assert_eq!(read(&t.join("b/y.txt")), "x");
        stack.push(out.undo);
        write(&t.join("b/z.txt"), "z");
        assert!(matches!(
            run(Conflict::Ask, |c| rename(
                &t.join("b/y.txt"),
                OsStr::new("z.txt"),
                false,
                c
            )),
            Err(Error::AlreadyExists(_))
        ));
        for bad in ["", "..", ".", "a/b"] {
            assert!(matches!(
                run(Conflict::Ask, |c| rename(
                    &t.join("b/y.txt"),
                    OsStr::new(bad),
                    false,
                    c
                )),
                Err(Error::InvalidName(_))
            ));
        }

        let (folder, out) = new_folder(&t.join("b"), OsStr::new("New folder"), false).expect("new");
        assert!(folder.is_dir());
        assert!(new_folder(&t.join("b"), OsStr::new("New folder"), false).is_err());
        let (second, _) = new_folder(&t.join("b"), OsStr::new("New folder"), true).expect("both");
        assert_eq!(second.file_name(), Some(OsStr::new("New folder (2)")));
        stack.push(out.undo);

        // Undo new folder, rename, move.
        run(Conflict::Ask, |c| stack.undo(None, c)).expect("undo folder");
        assert!(!folder.exists());
        run(Conflict::Ask, |c| stack.undo(None, c)).expect("undo rename");
        assert!(t.join("b/x.txt").exists());
        run(Conflict::Ask, |c| stack.undo(None, c)).expect("undo move");

        // A change to what is inside a moved folder is noticed.
        write(&t.join("a/d/in.txt"), "1");
        let out = run(Conflict::Ask, |c| {
            move_into(&[t.join("a/d")], &t.join("b"), c)
        })
        .expect("move");
        write(&t.join("b/d/in.txt"), "changed");
        stack.push(out.undo);
        assert!(matches!(
            run(Conflict::Ask, |c| stack.undo(None, c)),
            Err(Error::Changed(_))
        ));
        assert!(t.join("b/d/in.txt").exists());
        assert_eq!(read(&t.join("a/x.txt")), "x");
        assert!(stack.is_empty());
    }

    #[test]
    fn undo_refuses_if_changed() {
        let t = Temp::new();
        write(&t.join("x.txt"), "x");
        fs::create_dir(t.join("b")).expect("dir");
        let out = run(Conflict::Ask, |c| copy(&[t.join("x.txt")], &t.join("b"), c)).expect("copy");
        write(&t.join("b/x.txt"), "changed content");
        let mut stack = UndoStack::default();
        stack.push(out.undo);
        let e = run(Conflict::Ask, |c| stack.undo(None, c)).expect_err("refused");
        assert!(matches!(e, Error::Changed(_)), "{e:?}");
        assert_eq!(read(&t.join("b/x.txt")), "changed content");

        let (_, out) = new_folder(t.path(), OsStr::new("n"), false).expect("new");
        write(&t.join("n/inside.txt"), "i");
        stack.push(out.undo);
        assert!(run(Conflict::Ask, |c| stack.undo(None, c)).is_err());
        assert!(t.join("n/inside.txt").exists());
    }

    #[test]
    fn recycle_restore_and_undo_with_trash_format() {
        let t = Temp::new();
        let trash = Trash::at(t.join("data/Trash"));
        write(&t.join("docs/my file.txt"), "hello");
        write(&t.join("docs/dir/inside.txt"), "inside");
        let out = run(Conflict::Ask, |c| {
            trash.recycle(&[t.join("docs/my file.txt"), t.join("docs/dir")], c)
        })
        .expect("recycle");
        assert_eq!(out.done, 2);
        assert!(!t.join("docs/my file.txt").exists());
        assert!(!t.join("docs/dir").exists());
        let info = read(&t.join("data/Trash/info/my file.txt.trashinfo"));
        assert!(info.starts_with("[Trash Info]\nPath="), "{info}");
        assert!(info.contains("my%20file.txt\n"), "{info}");
        assert!(info.contains("\nDeletionDate=20"), "{info}");
        assert_eq!(read(&t.join("data/Trash/files/dir/inside.txt")), "inside");
        let list = trash.list().expect("list");
        assert_eq!(list.len(), 2);

        // Same name again gets a new trash name.
        write(&t.join("docs/other/my file.txt"), "same name");
        run(Conflict::Ask, |c| {
            trash.recycle(&[t.join("docs/other/my file.txt")], c)
        })
        .expect("recycle");
        assert!(
            t.join("data/Trash/info/my file.txt.1.trashinfo").exists(),
            "unique trash name"
        );
        assert_eq!(trash.list().expect("list").len(), 3);
        write(&t.join("docs/my file.txt"), "again");

        // Undo the first recycle: the original name is taken by "again", so it refuses.
        let mut stack = UndoStack::default();
        stack.push(out.undo);
        let e = run(Conflict::Ask, |c| stack.undo(Some(&trash), c)).expect_err("refused");
        assert!(matches!(e, Error::Changed(_)), "{e:?}");
        assert_eq!(read(&t.join("docs/my file.txt")), "again");

        // Restore the folder by name.
        run(Conflict::Ask, |c| trash.restore(OsStr::new("dir"), c)).expect("restore");
        assert_eq!(read(&t.join("docs/dir/inside.txt")), "inside");
        assert!(!t.join("data/Trash/info/dir.trashinfo").exists());

        // Undo works when nothing changed.
        let out = run(Conflict::Ask, |c| trash.recycle(&[t.join("docs/dir")], c)).expect("recycle");
        stack.push(out.undo);
        run(Conflict::Ask, |c| stack.undo(Some(&trash), c)).expect("undo");
        assert_eq!(read(&t.join("docs/dir/inside.txt")), "inside");

        // Permanent delete inside the trash.
        let left: Vec<OsString> = trash
            .list()
            .expect("list")
            .into_iter()
            .map(|e| e.name)
            .collect();
        run(Conflict::Ask, |c| trash.empty(c)).expect("empty");
        assert_eq!(left.len(), 2);
        assert!(trash.list().expect("list").is_empty());
        assert!(names(&t.join("data/Trash/files")).is_empty());
    }

    #[test]
    fn delete_removes_links_not_their_targets() {
        let t = Temp::new();
        write(&t.join("keep/a.txt"), "a");
        fs::create_dir(t.join("gone")).expect("dir");
        symlink(t.join("keep"), t.join("gone/link")).expect("link");
        symlink(t.join("missing"), t.join("gone/dangling")).expect("link");
        run(Conflict::Ask, |c| delete_permanently(&[t.join("gone")], c)).expect("delete");
        assert!(!t.join("gone").exists());
        assert_eq!(read(&t.join("keep/a.txt")), "a");
        // Deleting a link itself.
        symlink(t.join("keep"), t.join("l")).expect("link");
        run(Conflict::Ask, |c| delete_permanently(&[t.join("l")], c)).expect("delete");
        assert_eq!(read(&t.join("keep/a.txt")), "a");
    }

    #[test]
    fn non_utf8_names_can_be_copied_and_recycled() {
        let t = Temp::new();
        let odd = OsString::from_vec(b"caf\xe9.txt".to_vec());
        fs::write(t.path().join(&odd), "x").expect("write");
        fs::create_dir(t.join("dst")).expect("dir");
        run(Conflict::Ask, |c| {
            copy(&[t.path().join(&odd)], &t.join("dst"), c)
        })
        .expect("copy");
        assert!(t.join("dst").join(&odd).exists());
        let trash = Trash::at(t.join("Trash"));
        run(Conflict::Ask, |c| trash.recycle(&[t.path().join(&odd)], c)).expect("recycle");
        let list = trash.list().expect("list");
        assert_eq!(list[0].original.file_name(), Some(odd.as_os_str()));
        run(Conflict::Ask, |c| trash.restore(&list[0].name, c)).expect("restore");
        assert!(t.path().join(&odd).exists());
    }

    fn other_fs() -> Option<Temp> {
        let shm = Path::new("/dev/shm");
        let a = fs::metadata(shm).ok()?;
        let b = fs::metadata(std::env::temp_dir()).ok()?;
        if a.dev() == b.dev() || fs::write(shm.join(".wcos-probe"), "").is_err() {
            return None;
        }
        let _ = fs::remove_file(shm.join(".wcos-probe"));
        Some(Temp::in_dir(shm))
    }

    #[test]
    fn cross_filesystem_move_and_recycle() {
        let Some(other) = other_fs() else {
            eprintln!("skipped: no second file system");
            return;
        };
        let t = Temp::new();
        write(&other.join("tree/a.txt"), "aaa");
        symlink("a.txt", other.join("tree/l")).expect("link");
        let out = run(Conflict::Ask, |c| {
            move_into(&[other.join("tree")], t.path(), c)
        })
        .expect("move");
        assert!(
            !other.join("tree").exists(),
            "source removed after the copy"
        );
        assert_eq!(read(&t.join("tree/a.txt")), "aaa");
        assert!(fs::symlink_metadata(t.join("tree/l"))
            .expect("l")
            .file_type()
            .is_symlink());
        // Undo moves it back across the file systems.
        let mut stack = UndoStack::default();
        stack.push(out.undo);
        run(Conflict::Ask, |c| stack.undo(None, c)).expect("undo");
        assert_eq!(read(&other.join("tree/a.txt")), "aaa");

        let trash = Trash::at(t.join("Trash"));
        run(Conflict::Ask, |c| trash.recycle(&[other.join("tree")], c)).expect("recycle");
        assert!(!other.join("tree").exists());
        assert_eq!(read(&t.join("Trash/files/tree/a.txt")), "aaa");
        run(Conflict::Ask, |c| trash.restore(OsStr::new("tree"), c)).expect("restore");
        assert_eq!(read(&other.join("tree/a.txt")), "aaa");

        // Replace across file systems.
        write(&t.join("a.txt"), "old");
        write(&other.join("a.txt"), "new");
        run(Conflict::Replace, |c| {
            move_into(&[other.join("a.txt")], t.path(), c)
        })
        .expect("move");
        assert_eq!(read(&t.join("a.txt")), "new");
        assert!(!other.join("a.txt").exists());
    }

    fn sudo(args: &[&str]) -> bool {
        std::process::Command::new("sudo")
            .arg("-n")
            .args(args)
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    #[test]
    fn move_between_bind_mounts_copies_then_deletes() {
        let t = Temp::new();
        let (a, b) = (t.join("a"), t.join("b"));
        fs::create_dir(&a).expect("dir");
        fs::create_dir(&b).expect("dir");
        let (sa, sb) = (
            a.to_string_lossy().into_owned(),
            b.to_string_lossy().into_owned(),
        );
        if !sudo(&["mount", "--bind", &sa, &sb]) {
            eprintln!("skipped: can't bind mount");
            return;
        }
        write(&a.join("f.txt"), "data");
        // Across to the original is EXDEV, so the move below has to copy.
        let exdev = fs::rename(b.join("f.txt"), t.join("h.txt"))
            .err()
            .map(|e| e.raw_os_error());
        let result = run(Conflict::Ask, |c| {
            move_into(&[b.join("f.txt")], t.path(), c)
        });
        let after = (t.join("f.txt").exists(), a.join("f.txt").exists());
        let _ = sudo(&["umount", &sb]);
        assert_eq!(exdev, Some(Some(18)), "bind mount gives EXDEV");
        result.expect("move");
        assert_eq!(after, (true, false));
        assert_eq!(read(&t.join("f.txt")), "data");
    }

    struct SmallFs {
        dir: PathBuf,
        mounted: bool,
    }

    impl SmallFs {
        fn new(size: &str) -> Option<SmallFs> {
            let t = Temp::new();
            let dir = t.path().to_path_buf();
            std::mem::forget(t); // unmounted and removed in drop below
            let d = dir.to_string_lossy().into_owned();
            if !sudo(&[
                "mount",
                "-t",
                "tmpfs",
                "-o",
                &format!("size={size}"),
                "tmpfs",
                &d,
            ]) {
                let _ = fs::remove_dir(&dir);
                return None;
            }
            // Make it writable by this user.
            let uid = fs::metadata(&dir).ok()?.uid().to_string();
            let _ = uid;
            sudo(&["chmod", "0777", &d]);
            Some(SmallFs { dir, mounted: true })
        }
    }

    impl Drop for SmallFs {
        fn drop(&mut self) {
            let d = self.dir.to_string_lossy().into_owned();
            if self.mounted {
                sudo(&["umount", &d]);
            }
            let _ = fs::remove_dir(&self.dir);
        }
    }

    #[test]
    fn full_disk_gives_a_clear_error_and_keeps_the_old_file() {
        let Some(small) = SmallFs::new("1M") else {
            eprintln!("skipped: can't mount tmpfs");
            return;
        };
        let t = Temp::new();
        fs::write(t.join("big.bin"), vec![1u8; 2 * 1024 * 1024]).expect("write");
        write(&small.dir.join("big.bin"), "old small file");
        let e = run(Conflict::Replace, |c| {
            copy(&[t.join("big.bin")], &small.dir, c)
        })
        .expect_err("full");
        assert_eq!(e, Error::DiskFull);
        assert!(e.message().contains("isn't enough space"));
        assert_eq!(
            read(&small.dir.join("big.bin")),
            "old small file",
            "replace keeps old file"
        );
        assert_eq!(names(&small.dir), vec!["big.bin"], "no temp file left");

        // Moving to the Recycle Bin on a full disk: TrashDiskFull, source kept.
        let trash = Trash::at(small.dir.join("Trash"));
        fs::create_dir_all(small.dir.join("Trash/files")).expect("dirs");
        fs::create_dir_all(small.dir.join("Trash/info")).expect("dirs");
        // Fill the disk.
        let _ = fs::write(small.dir.join("fill"), vec![0u8; 2 * 1024 * 1024]);
        let e = run(Conflict::Ask, |c| trash.recycle(&[t.join("big.bin")], c)).expect_err("full");
        assert_eq!(e, Error::TrashDiskFull);
        assert!(t.join("big.bin").exists());
    }

    #[test]
    fn sort_entries_by_name_size_and_modified() {
        let mk = |name: &str, is_dir: bool, size: u64, modified: i64| Entry {
            name: OsString::from(name),
            path: PathBuf::from(name),
            is_dir,
            is_symlink: false,
            size,
            modified,
        };
        let mut items = vec![
            mk("beta.txt", false, 300, 100),
            mk("Alpha.txt", false, 100, 300),
            mk("gamma.txt", false, 200, 200),
            mk("zeta", true, 0, 50),
            mk("Docs", true, 0, 400),
        ];
        let order_names = |v: &[Entry]| -> Vec<String> {
            v.iter()
                .map(|e| e.name.to_string_lossy().into_owned())
                .collect()
        };

        sort_entries_by(
            &mut items,
            SortOrder {
                by: SortBy::Name,
                ascending: true,
            },
        );
        assert_eq!(
            order_names(&items),
            ["Docs", "zeta", "Alpha.txt", "beta.txt", "gamma.txt"]
        );

        sort_entries_by(
            &mut items,
            SortOrder {
                by: SortBy::Name,
                ascending: false,
            },
        );
        assert_eq!(
            order_names(&items),
            ["zeta", "Docs", "gamma.txt", "beta.txt", "Alpha.txt"]
        );

        sort_entries_by(
            &mut items,
            SortOrder {
                by: SortBy::Size,
                ascending: false,
            },
        );
        assert_eq!(
            order_names(&items),
            ["Docs", "zeta", "beta.txt", "gamma.txt", "Alpha.txt"]
        );

        sort_entries_by(
            &mut items,
            SortOrder {
                by: SortBy::Modified,
                ascending: true,
            },
        );
        assert_eq!(
            order_names(&items),
            ["zeta", "Docs", "beta.txt", "gamma.txt", "Alpha.txt"]
        );
    }

    #[test]
    fn properties_for_file_folder_and_links() {
        let t = Temp::new();
        let file = t.join("setup.exe");
        write(&file, "12345");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).expect("chmod");
        let p = properties(&file).expect("props");
        assert_eq!(p.name, "setup.exe");
        assert_eq!(p.kind, "Windows program");
        assert!(!p.is_dir);
        assert_eq!(p.size, 5);
        assert_eq!(p.permissions, "rw-r----- (640)");
        assert_eq!(p.link_target, None);

        let dir = t.join("sub");
        fs::create_dir(&dir).expect("dir");
        let dp = properties(&dir).expect("dir props");
        assert_eq!(dp.kind, "Folder");
        assert!(dp.is_dir);

        let good = t.join("to_dir");
        symlink(&dir, &good).expect("link");
        let gp = properties(&good).expect("link props");
        assert_eq!(gp.kind, "Link to folder");
        assert!(!gp.is_dir);
        assert!(gp.link_target.as_deref().unwrap_or("").ends_with("/sub"));

        let broken = t.join("dangling");
        symlink(t.join("nope"), &broken).expect("broken");
        let bp = properties(&broken).expect("broken props");
        assert_eq!(bp.kind, "Broken link");
        assert!(bp.link_target.is_some());
    }

    #[test]
    fn summarize_folder_counts_without_following_links() {
        let t = Temp::new();
        write(&t.join("outside/secret.bin"), "0123456789");
        write(&t.join("box/a.txt"), "abc");
        write(&t.join("box/inner/b.txt"), "defgh");
        symlink(t.join("outside"), t.join("box/link_out")).expect("link");

        let s = summarize_folder(&t.join("box"), &Cancel::new()).expect("summary");
        assert_eq!(s.folders, 1);
        assert_eq!(s.files, 3); // a.txt, b.txt, link_out
        assert_eq!(s.bytes, 8); // 3 + 5, outside/secret.bin not counted
    }

    #[test]
    fn remove_tree_resists_folder_swap_race() {
        use std::sync::{Arc, Barrier};

        let t = Temp::new();
        let victim = t.join("victim");
        write(&victim.join("keep.txt"), "do not delete");

        for round in 0..4 {
            let target = t.join(&format!("target_{round}"));
            let moved = t.join(&format!("moved_{round}"));
            fs::create_dir(&target).expect("target");
            for i in 0..16 {
                let sub = target.join(format!("sub_{i:02}"));
                fs::create_dir(&sub).expect("sub");
                for j in 0..25 {
                    write(&sub.join(format!("f_{j:02}.txt")), "x");
                }
            }

            let barrier = Arc::new(Barrier::new(2));
            let b2 = barrier.clone();
            let target2 = target.clone();
            let moved2 = moved.clone();
            let victim2 = victim.clone();
            let swapper = std::thread::spawn(move || {
                b2.wait();
                // Try swapping subfolders for symlinks to victim while remove_tree runs.
                for i in 0..16 {
                    let sub = target2.join(format!("sub_{i:02}"));
                    let aside = moved2.with_extension(format!("s{i}"));
                    if fs::rename(&sub, &aside).is_ok() {
                        let _ = symlink(&victim2, &sub);
                    }
                }
                // Also try swapping the root itself for a symlink to victim.
                if fs::rename(&target2, &moved2).is_ok() {
                    let _ = symlink(&victim2, &target2);
                }
            });

            barrier.wait();
            // remove_tree may succeed or fail with NotFound/NotADirectory if the swapper moved
            // an entry out from under it, but it must never follow a swapped link into `victim`.
            let _ = remove_tree(&target);
            swapper.join().expect("swapper");

            assert_eq!(
                read(&victim.join("keep.txt")),
                "do not delete",
                "victim was touched in round {round}"
            );
            // Clean up any entries moved aside by the swapper.
            let _ = fs::remove_dir_all(&moved);
            for i in 0..16 {
                let _ = fs::remove_dir_all(moved.with_extension(format!("s{i}")));
            }
            let _ = fs::remove_file(&target);
        }
    }

    #[test]
    fn time_formats() {
        assert_eq!(
            split_time(0),
            ("1970-01-01".to_string(), "00:00".to_string())
        );
        assert_eq!(split_time(1_798_000_000).0.len(), 10);
        let s = local_time(UNIX_EPOCH + std::time::Duration::from_secs(1_798_000_000));
        assert_eq!(s.len(), 19, "{s}");
        assert_eq!(&s[10..11], "T");
    }

    #[test]
    fn apply_to_all_conflicts_asks_once_for_skip_keep_both_and_replace() {
        for (answer, expect_a, expect_b, expect_skipped, expect_copy2) in [
            (Answer::SkipAll, "old-a", "old-b", 2, false),
            (Answer::ReplaceAll, "new-a", "new-b", 0, false),
            (Answer::KeepBothAll, "old-a", "old-b", 0, true),
        ] {
            let t = Temp::new();
            let src = t.join("src");
            let dst = t.join("dst");
            fs::create_dir_all(&src).unwrap();
            fs::create_dir_all(&dst).unwrap();
            write(&src.join("a.txt"), "new-a");
            write(&src.join("b.txt"), "new-b");
            write(&dst.join("a.txt"), "old-a");
            write(&dst.join("b.txt"), "old-b");

            let mut asks = 0usize;
            let mut ask = |_: &ConflictInfo| -> Answer {
                asks += 1;
                answer
            };
            let mut ctl = Control {
                cancel: Cancel::new(),
                progress: &mut |_| {},
                conflict: Conflict::Ask,
                ask: &mut ask,
            };
            let out =
                copy(&[src.join("a.txt"), src.join("b.txt")], &dst, &mut ctl).expect("copy_into");
            assert_eq!(asks, 1, "apply-to-all must only ask once for {answer:?}");
            assert_eq!(out.skipped, expect_skipped);
            assert_eq!(read(&dst.join("a.txt")), expect_a);
            assert_eq!(read(&dst.join("b.txt")), expect_b);
            if expect_copy2 {
                assert_eq!(read(&dst.join("a (2).txt")), "new-a");
                assert_eq!(read(&dst.join("b (2).txt")), "new-b");
            }
        }
    }

    #[test]
    fn recycle_checked_refuses_cross_device_without_deleting() {
        let Some(other) = other_fs() else {
            eprintln!("skipped: no second file system");
            return;
        };
        let t = Temp::new();
        let file = other.join("off-volume.txt");
        write(&file, "keep me");
        let trash = Trash::at(t.join("Trash"));
        assert!(!trash.is_same_device(&file).unwrap());
        let err = run(Conflict::Ask, |c| {
            trash.recycle_checked(&[file.clone()], false, c)
        })
        .unwrap_err();
        assert_eq!(err, Error::TrashCrossDevice(file.clone()));
        assert_eq!(
            read(&file),
            "keep me",
            "item must never be deleted silently"
        );
    }

    #[test]
    fn rejects_system_pseudo_fs_paths() {
        assert!(is_forbidden_system_path(Path::new("/proc/self/mem")));
        assert!(is_forbidden_system_path(Path::new("/sys/class")));
        assert!(is_forbidden_system_path(Path::new("/dev/null")));
        assert!(!is_forbidden_system_path(Path::new("/dev/shm/wcos-test")));
        assert!(new_folder(Path::new("/proc"), OsStr::new("x"), false).is_err());
    }

    #[test]
    fn dev_shm_traversal_and_control_chars_are_forbidden() {
        assert!(is_forbidden_system_path(Path::new(
            "/dev/shm/../../proc/self/mem"
        )));
        assert!(is_forbidden_system_path(Path::new("/tmp/bad\x07path")));
        assert!(is_forbidden_system_path(Path::new("")));
    }

    #[test]
    fn live_usb_readonly_disconnected_and_spaced_non_ascii_paths() {
        let usb = Path::new("/run/media/wcos/WCOS USB Drive/Résumé 2026 (final).txt");
        let ro = Error::io(usb, &io::Error::from_raw_os_error(30));
        assert_eq!(ro, Error::ReadOnlyMedia(usb.to_path_buf()));
        assert!(ro.message().contains("read-only drive"));
        assert!(ro.message().contains("Résumé 2026 (final).txt"));

        for errno in [5, 6, 19, 116] {
            let dc = Error::io(usb, &io::Error::from_raw_os_error(errno));
            assert_eq!(dc, Error::DriveDisconnected(usb.to_path_buf()));
            assert!(dc.message().contains("disconnected"));
            assert!(!dc.message().contains("os error"));
        }

        let t = Temp::new();
        let src_dir = t.join("WCOS USB Drive");
        let dst_dir = t.join("Local Dest — Café");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&dst_dir).unwrap();
        let spaced = src_dir.join("Résumé 2026 (final).txt");
        write(&spaced, "offline live usb data");
        assert_eq!(display_name(&spaced), "Résumé 2026 (final).txt");
        run(Conflict::Ask, |c| {
            rename(&spaced, OsStr::new("Résumé 2026 (v2).txt"), false, c)
        })
        .expect("rename spaced non-ASCII");
        let spaced = src_dir.join("Résumé 2026 (v2).txt");
        assert_eq!(display_name(&spaced), "Résumé 2026 (v2).txt");
        run(Conflict::Ask, |c| copy(&[spaced.clone()], &dst_dir, c))
            .expect("copy spaced non-ASCII");
        assert_eq!(
            read(&dst_dir.join("Résumé 2026 (v2).txt")),
            "offline live usb data"
        );
    }

    #[test]
    fn trash_home_from_env_rejects_missing_empty_or_relative_home() {
        assert!(Trash::home_from_env(None, None).is_none());
        assert!(Trash::home_from_env(Some(OsStr::new("")), Some(OsStr::new(""))).is_none());
        assert!(
            Trash::home_from_env(Some(OsStr::new("rel/data")), Some(OsStr::new("rel/home")))
                .is_none()
        );
        let ok = Trash::home_from_env(None, Some(OsStr::new("/home/live"))).unwrap();
        assert_eq!(ok.root(), Path::new("/home/live/.local/share/Trash"));
        let xdg = Trash::home_from_env(
            Some(OsStr::new("/tmp/xdg-data")),
            Some(OsStr::new("/home/live")),
        )
        .unwrap();
        assert_eq!(xdg.root(), Path::new("/tmp/xdg-data/Trash"));
    }
}
