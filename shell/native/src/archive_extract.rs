// SPDX-License-Identifier: MPL-2.0
//! Explicit, user-requested scan and extraction of one archive member.
//! The hook runs directly on a worker thread. Extracted files are never launched.

use std::fs::{self, DirBuilder};
use std::io::Read;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::{
    preview_display, preview_quote, require_regular_file, staging_entries, ArchiveExtractGate,
    ArchiveExtractPlan, ArchiveExtractPreview, ArchiveListing, ARCHIVE_HOOK_SCRIPT,
};

const OUTPUT_LIMIT: usize = 64 * 1024;
const JOB_TIMEOUT: Duration = Duration::from_secs(150);
const TERM_GRACE: Duration = Duration::from_secs(2);
static SEQUENCE: AtomicU64 = AtomicU64::new(0);
static ACTIVE: Mutex<Vec<Weak<Shared>>> = Mutex::new(Vec::new());

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArchiveScanState {
    Running,
    Cancelling,
    Clean { path: PathBuf, size: u64 },
    Blocked(String),
    Cancelled,
}

struct State {
    cancelled: bool,
    worker_done: bool,
    directory: Option<PathBuf>,
    result: ArchiveScanState,
    command: Option<String>,
    scanned_sha256: Option<String>,
    staging_base: PathBuf,
    saving: bool,
    saved_copy: Option<SavedCopy>,
}

struct Shared {
    state: Mutex<State>,
    changed: Condvar,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        match self.state.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        }
    }

    fn cancelled(&self) -> bool {
        self.lock().cancelled
    }

    fn cancel(&self) {
        let mut s = self.lock();
        s.cancelled = true;
        if s.worker_done {
            s.result = match cleanup(&mut s) {
                Ok(()) => ArchiveScanState::Cancelled,
                Err(e) => ArchiveScanState::Blocked(e),
            };
        } else {
            s.result = ArchiveScanState::Cancelling;
        }
    }

    fn wait(&self) {
        let mut s = self.lock();
        while !s.worker_done {
            s = match self.changed.wait(s) {
                Ok(g) => g,
                Err(e) => e.into_inner(),
            };
        }
    }
}

/// One extraction. Dropping it cancels the worker and removes its staged files.
pub struct ArchiveScanJob {
    shared: Arc<Shared>,
}

impl ArchiveScanJob {
    pub fn state(&self) -> ArchiveScanState {
        let mut s = self.shared.lock();
        if let ArchiveScanState::Clean { path, size } = &s.result {
            let valid = require_regular_file(path)
                .map(|m| m.len() == *size)
                .unwrap_or(false);
            if !valid {
                s.result = match cleanup(&mut s) {
                    Ok(()) => ArchiveScanState::Blocked(
                        "the staged file is missing or has changed".into(),
                    ),
                    Err(e) => ArchiveScanState::Blocked(e),
                };
            }
        }
        s.result.clone()
    }

    /// Return a clean staged file, its containing folder, and this job's private directory.
    /// This only checks the staged result; it does not open or launch the file.
    pub fn reveal_target(&self) -> Result<ArchiveReveal, String> {
        let state = self.state();
        let mut s = self.shared.lock();
        let ArchiveScanState::Clean { path, size } = state else {
            return Err("only a clean staged file can be shown in its folder".into());
        };
        if s.cancelled
            || s.result
                != (ArchiveScanState::Clean {
                    path: path.clone(),
                    size,
                })
        {
            return Err("only a clean staged file can be shown in its folder".into());
        }
        let checked = (|| -> Result<ArchiveReveal, String> {
            let root = s
                .directory
                .clone()
                .ok_or_else(|| "the staged file is missing".to_string())?;
            let folder = path
                .parent()
                .ok_or_else(|| "the staged file has no folder".to_string())?
                .to_path_buf();
            let name = folder.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if folder.parent() != Some(root.as_path())
                || name
                    .strip_prefix("wcos-arc-")
                    .is_none_or(|suffix| suffix.is_empty())
            {
                return Err("the staged file is outside its private staging directory".into());
            }
            let _ = super::validate_safe_absolute_file_path(&path)?;
            let _ = staging_entries(&folder)?;
            let meta = require_regular_file(&path)?;
            if meta.len() != size {
                return Err("the staged file is missing or has changed".into());
            }
            Ok(ArchiveReveal {
                path: path.clone(),
                folder,
                root,
            })
        })();
        if let Err(reason) = &checked {
            let reason = match cleanup(&mut s) {
                Ok(()) => reason.clone(),
                Err(e) => e,
            };
            s.result = ArchiveScanState::Blocked(reason.clone());
            return Err(reason);
        }
        checked
    }

    pub fn command(&self) -> Option<String> {
        self.shared.lock().command.clone()
    }

    pub fn cancel(&self) {
        self.shared.cancel();
    }

    pub fn wait(&self) -> ArchiveScanState {
        self.shared.wait();
        self.state()
    }

    pub fn has_staged_files(&self) -> bool {
        self.shared.lock().directory.is_some()
    }
}

/// Locations of a clean staged file that Files may reveal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveReveal {
    pub path: PathBuf,
    pub folder: PathBuf,
    pub root: PathBuf,
}

impl Drop for ArchiveScanJob {
    fn drop(&mut self) {
        self.shared.cancel();
    }
}

/// Cancel every extraction and wait for cleanup before the file manager exits.
pub fn finish_all() {
    many::finish_all();
    finish_compressed();
    let jobs: Vec<Arc<Shared>> = {
        let mut active = match ACTIVE.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        let jobs = active.iter().filter_map(Weak::upgrade).collect();
        active.clear();
        jobs
    };
    for job in &jobs {
        job.cancel();
    }
    for job in &jobs {
        job.wait();
    }
}

fn cleanup(s: &mut State) -> Result<(), String> {
    let Some(dir) = s.directory.clone() else {
        return Ok(());
    };
    let failure = || "could not remove the staged archive files".to_string();
    let parent = dir.parent().ok_or_else(failure)?;
    // Refuse to follow a replaced parent directory.
    let mut cur = PathBuf::new();
    for c in parent.components() {
        cur.push(c);
        match fs::symlink_metadata(&cur) {
            Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                s.directory = None;
                return Ok(());
            }
            _ => return Err(failure()),
        }
    }
    match fs::symlink_metadata(&dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {
            fs::remove_dir_all(&dir).map_err(|_| failure())?;
        }
        Ok(_) => {
            fs::remove_file(&dir).map_err(|_| failure())?;
        }
        Err(_) => return Err(failure()),
    }
    s.directory = None;
    Ok(())
}

struct Request {
    archive: PathBuf,
    listing: ArchiveListing,
    member: String,
    base: PathBuf,
    hook: PathBuf,
}

impl ArchiveExtractPreview {
    /// Start scanning and extracting one member with the installed security hook.
    pub fn start_scan_extract(&self, index: usize) -> Result<ArchiveScanJob, String> {
        self.start_scan_extract_with_hook(index, Path::new(ARCHIVE_HOOK_SCRIPT))
    }

    /// Start an extraction with an explicitly supplied hook, used by host-only tests.
    pub fn start_scan_extract_with_hook(
        &self,
        index: usize,
        hook: &Path,
    ) -> Result<ArchiveScanJob, String> {
        let entry = self
            .listing
            .entries
            .get(index)
            .ok_or_else(|| "no archive member is selected".to_string())?;
        let archive = self
            .tab
            .archive_path
            .clone()
            .ok_or_else(|| "this tab is not browsing an archive".to_string())?;
        let request = Request {
            archive,
            listing: self.listing.clone(),
            member: entry.name.clone(),
            base: self.staging_root.clone(),
            hook: hook.to_path_buf(),
        };
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                cancelled: false,
                worker_done: false,
                directory: None,
                result: ArchiveScanState::Running,
                command: None,
                scanned_sha256: None,
                staging_base: request.base.clone(),
                saving: false,
                saved_copy: None,
            }),
            changed: Condvar::new(),
        });
        {
            let mut active = match ACTIVE.lock() {
                Ok(g) => g,
                Err(e) => e.into_inner(),
            };
            active.retain(|w| w.strong_count() > 0);
            active.push(Arc::downgrade(&shared));
        }
        let worker = shared.clone();
        std::thread::Builder::new()
            .name("wcos-archive-extract".into())
            .spawn(move || {
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    execute(&request, &worker)
                }))
                .unwrap_or_else(|_| Err("archive extraction stopped unexpectedly".into()));
                let mut s = worker.lock();
                let result = if s.cancelled {
                    ArchiveScanState::Cancelled
                } else {
                    match outcome {
                        Ok(clean) => clean,
                        Err(e) => ArchiveScanState::Blocked(e),
                    }
                };
                s.result = if matches!(result, ArchiveScanState::Clean { .. }) {
                    result
                } else {
                    match cleanup(&mut s) {
                        Ok(()) => result,
                        Err(e) => ArchiveScanState::Blocked(e),
                    }
                };
                s.worker_done = true;
                worker.changed.notify_all();
            })
            .map_err(|_| "archive extraction worker could not start".to_string())?;
        Ok(ArchiveScanJob { shared })
    }
}

fn create_private_directory(base: &Path) -> Result<PathBuf, String> {
    let _ = staging_entries(base)?;
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(base)
        .map_err(|_| "could not create the archive staging directory".to_string())?;
    let _ = staging_entries(base)?;
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    for _ in 0..32 {
        let seq = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("wcos-extract-{}-{stamp}-{seq}", std::process::id()));
        match DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {
                if fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).is_err() {
                    let _ = fs::remove_dir(&dir);
                    return Err("could not protect the archive staging directory".into());
                }
                return Ok(dir);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err("could not create a private archive staging directory".into()),
        }
    }
    Err("could not create a private archive staging directory".into())
}

struct Captured {
    bytes: Vec<u8>,
    overflow: bool,
}

fn capture<R: Read + Send + 'static>(mut input: R) -> Result<Receiver<Captured>, String> {
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .spawn(move || {
            let mut bytes = Vec::new();
            let mut overflow = false;
            let mut buf = [0u8; 4096];
            loop {
                match input.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if let Some(chunk) = buf.get(..n) {
                            let remaining = OUTPUT_LIMIT.saturating_sub(bytes.len());
                            if chunk.len() > remaining {
                                overflow = true;
                                if let Some(part) = chunk.get(..remaining) {
                                    bytes.extend_from_slice(part);
                                }
                            } else {
                                bytes.extend_from_slice(chunk);
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        overflow = true;
                        break;
                    }
                }
            }
            let _ = tx.send(Captured { bytes, overflow });
        })
        .map_err(|_| "could not read the archive scan result".to_string())?;
    Ok(rx)
}

fn signal(sig: &str, target: &str) -> bool {
    for program in ["/usr/bin/kill", "/bin/kill"] {
        if Path::new(program).is_file() {
            return Command::new(program)
                .args([sig, "--", target])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
        }
    }
    false
}

/// Ask the hook to stop and clean up, then force it to stop if it does not exit.
fn stop(child: &mut Child) {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return;
    }
    let pid = child.id().to_string();
    if signal("-TERM", &pid) {
        let started = Instant::now();
        while started.elapsed() < TERM_GRACE {
            if matches!(child.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }
    // The child has not been reaped, so its process group identifier is still reserved.
    let _ = signal("-KILL", &format!("-{pid}"));
    let _ = child.kill();
    let _ = child.wait();
}

fn execute(request: &Request, shared: &Shared) -> Result<ArchiveScanState, String> {
    if shared.cancelled() {
        return Err("archive extraction was cancelled".into());
    }
    if require_regular_file(&request.hook).is_err() {
        return Err("the archive scan hook is missing or inaccessible".into());
    }
    // Validate everything before creating any directory.
    let _ = ArchiveExtractPlan::new(
        &request.hook,
        &request.archive,
        &request.listing,
        &request.member,
        &request.base,
    )?;
    let directory = {
        let mut s = shared.lock();
        if s.cancelled {
            return Err("archive extraction was cancelled".into());
        }
        let dir = create_private_directory(&request.base)?;
        s.directory = Some(dir.clone());
        dir
    };
    let plan = ArchiveExtractPlan::new(
        &request.hook,
        &request.archive,
        &request.listing,
        &request.member,
        &directory,
    )?;
    shared.lock().command = Some(
        plan.argv()
            .iter()
            .map(|a| preview_quote(a))
            .collect::<Vec<_>>()
            .join(" "),
    );
    let (program, args) = plan
        .argv()
        .split_first()
        .ok_or_else(|| "no archive extraction command".to_string())?;
    if shared.cancelled() {
        return Err("archive extraction was cancelled".into());
    }
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .map_err(|_| "the archive scan hook could not start".to_string())?;

    let readers = (|| {
        let out = child
            .stdout
            .take()
            .ok_or_else(|| "the archive scan hook returned no output".to_string())?;
        let err = child
            .stderr
            .take()
            .ok_or_else(|| "the archive scan hook returned no error stream".to_string())?;
        Ok::<_, String>((capture(out)?, capture(err)?))
    })();
    let (out_rx, err_rx) = match readers {
        Ok(r) => r,
        Err(e) => {
            stop(&mut child);
            return Err(e);
        }
    };

    let started = Instant::now();
    let mut out = None;
    let mut err = None;
    let status = loop {
        if out.is_none() {
            out = out_rx.try_recv().ok();
        }
        if err.is_none() {
            err = err_rx.try_recv().ok();
        }
        if shared.cancelled() {
            stop(&mut child);
            return Err("archive extraction was cancelled".into());
        }
        if started.elapsed() >= JOB_TIMEOUT {
            stop(&mut child);
            return Err("archive extraction took too long and was stopped".into());
        }
        if out.as_ref().is_some_and(|c: &Captured| c.overflow)
            || err.as_ref().is_some_and(|c: &Captured| c.overflow)
        {
            stop(&mut child);
            return Err("the archive scan hook returned too much or unreadable output".into());
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(_) => {
                stop(&mut child);
                return Err("could not check the archive scan hook".into());
            }
        }
        std::thread::sleep(Duration::from_millis(25));
    };

    let deadline = Instant::now() + Duration::from_secs(2);
    let collect = |value: Option<Captured>, rx: &Receiver<Captured>| -> Result<Captured, String> {
        if let Some(v) = value {
            return Ok(v);
        }
        loop {
            if shared.cancelled() {
                return Err("archive extraction was cancelled".into());
            }
            match rx.recv_timeout(Duration::from_millis(25)) {
                Ok(v) => return Ok(v),
                Err(mpsc::RecvTimeoutError::Timeout) if Instant::now() < deadline => continue,
                Err(_) => {
                    return Err("the archive scan hook did not finish returning its result".into())
                }
            }
        }
    };
    let out = collect(out, &out_rx)?;
    let err = collect(err, &err_rx)?;
    if out.overflow || err.overflow {
        return Err("the archive scan hook returned too much or unreadable output".into());
    }
    if shared.cancelled() {
        return Err("archive extraction was cancelled".into());
    }
    if status.code() == Some(1) {
        return Err("the scanner detected a threat. This member remains blocked.".into());
    }
    match plan.evaluate(status.code(), &out.bytes) {
        ArchiveExtractGate::Allowed {
            extracted_path,
            sha256,
        } => {
            let entries = staging_entries(&directory)?;
            let parent = extracted_path.parent();
            let single = entries.len() == 1 && entries.first().map(PathBuf::as_path) == parent;
            let private = parent
                .and_then(|p| fs::symlink_metadata(p).ok())
                .is_some_and(|m| {
                    m.is_dir()
                        && !m.file_type().is_symlink()
                        && (m.permissions().mode() & 0o077) == 0
                });
            if !single || !private {
                return Err("the archive scan hook left unexpected staging files".into());
            }
            shared.lock().scanned_sha256 = Some(sha256);
            Ok(ArchiveScanState::Clean {
                path: extracted_path,
                size: plan.size,
            })
        }
        ArchiveExtractGate::Blocked { reason } => {
            let detail = String::from_utf8_lossy(&err.bytes);
            let detail = detail.trim();
            if status.code() != Some(0) && !detail.is_empty() {
                if is_7z_archive(&request.archive) {
                    if let Some(message) = seven_zip_error(detail) {
                        return Err(message);
                    }
                }
                if is_cab_archive(&request.archive) {
                    if let Some(message) = cab_error(detail) {
                        return Err(message);
                    }
                }
                Err(format!(
                    "{reason}: {}",
                    crate::text::clean(&preview_display(detail), 300)
                ))
            } else {
                Err(reason)
            }
        }
    }
}

/// Display a staged path without exposing the user's home directory.
pub fn display_path(path: &Path) -> String {
    preview_display(&path.to_string_lossy())
}

#[cfg(target_arch = "aarch64")]
const SAVE_NOFOLLOW: i32 = 0o100000;
#[cfg(not(target_arch = "aarch64"))]
const SAVE_NOFOLLOW: i32 = 0o400000;
#[cfg(target_arch = "aarch64")]
const SAVE_DIRECTORY: i32 = 0o40000;
#[cfg(not(target_arch = "aarch64"))]
const SAVE_DIRECTORY: i32 = 0o200000;
const SAVE_NONBLOCK: i32 = 0o4000;

/// Build a destination from a folder and a single file name chosen by the user.
pub fn save_destination(folder: &Path, name: &str) -> Result<PathBuf, String> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.chars().any(char::is_control)
    {
        return Err("enter a file name without folders or control characters".into());
    }
    let destination = folder.join(name);
    let _ = validate_save_destination(&destination)?;
    Ok(destination)
}

fn validate_save_destination(path: &Path) -> Result<(&Path, &std::ffi::OsStr), String> {
    use std::path::Component;
    let text = path
        .to_str()
        .ok_or_else(|| "the destination must be a valid UTF-8 path".to_string())?;
    if !path.is_absolute()
        || text.len() > 4096
        || text.chars().any(char::is_control)
        || text.ends_with('/')
        || text.split('/').any(|part| part == "." || part == "..")
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err("choose an absolute destination without path traversal".into());
    }
    for prefix in ["/dev", "/proc", "/sys"] {
        if path.starts_with(prefix) {
            return Err("choose a destination outside system folders".into());
        }
    }
    let parent = path
        .parent()
        .ok_or_else(|| "the destination has no folder".to_string())?;
    let name = path
        .file_name()
        .ok_or_else(|| "the destination has no file name".to_string())?;
    Ok((parent, name))
}

fn anchored(dir: &fs::File, name: &std::ffi::OsStr) -> PathBuf {
    use std::os::fd::AsRawFd;
    PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd())).join(name)
}

fn identity(meta: &fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino())
}

/// Open every directory component without following symbolic links.
fn open_save_directory(path: &Path, forbidden: &[(u64, u64)]) -> Result<fs::File, String> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Component;
    let open = |p: &Path| {
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(SAVE_NOFOLLOW | SAVE_DIRECTORY)
            .open(p)
            .map_err(|_| {
                "the destination folder is missing, inaccessible, or a symbolic link".to_string()
            })
    };
    if !path.is_absolute() {
        return Err("the destination folder must be absolute".into());
    }
    let mut dir = open(Path::new("/"))?;
    for component in path.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(name) => {
                let next = anchored(&dir, name);
                let meta = fs::symlink_metadata(&next)
                    .map_err(|_| "the destination folder is missing or inaccessible".to_string())?;
                if !meta.is_dir() || meta.file_type().is_symlink() {
                    return Err("the destination folder is a symbolic link or not a folder".into());
                }
                let opened = open(&next)?;
                let actual = opened
                    .metadata()
                    .map_err(|_| "could not check the destination folder".to_string())?;
                if identity(&meta) != identity(&actual) {
                    return Err("the destination folder changed".into());
                }
                dir = opened;
            }
            _ => return Err("path traversal in the destination was rejected".into()),
        }
        let meta = dir
            .metadata()
            .map_err(|_| "could not check the destination folder".to_string())?;
        if forbidden.contains(&identity(&meta)) {
            return Err("choose a destination outside the temporary staging folder".into());
        }
    }
    Ok(dir)
}

fn open_save_read(path: &Path) -> Result<fs::File, String> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(SAVE_NOFOLLOW | SAVE_NONBLOCK)
        .open(path)
        .map_err(|_| "could not read the file without following a symbolic link".to_string())?;
    let meta = file
        .metadata()
        .map_err(|_| "could not check the file".to_string())?;
    if !meta.is_file() {
        return Err("the file is not a regular file".into());
    }
    Ok(file)
}

struct Sha256 {
    h: [u32; 8],
    block: Vec<u8>,
    bytes: u64,
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

impl Sha256 {
    fn new() -> Self {
        Self {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            block: Vec::with_capacity(64),
            bytes: 0,
        }
    }

    fn compress(&mut self) {
        let mut w: Vec<u32> = Vec::with_capacity(64);
        for chunk in self.block.chunks_exact(4) {
            let mut word = [0u8; 4];
            word.copy_from_slice(chunk);
            w.push(u32::from_be_bytes(word));
        }
        for i in 16..64usize {
            let get = |n: usize| w.get(n).copied().unwrap_or(0);
            let x = get(i.saturating_sub(15));
            let y = get(i.saturating_sub(2));
            let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
            let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
            let next = get(i.saturating_sub(16))
                .wrapping_add(s0)
                .wrapping_add(get(i.saturating_sub(7)))
                .wrapping_add(s1);
            w.push(next);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.h;
        for (k, word) in SHA256_K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(*k)
                .wrapping_add(*word);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (state, value) in self.h.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *state = state.wrapping_add(value);
        }
        self.block.clear();
    }

    fn update(&mut self, data: &[u8]) {
        self.bytes = self.bytes.wrapping_add(data.len() as u64);
        for byte in data {
            self.block.push(*byte);
            if self.block.len() == 64 {
                self.compress();
            }
        }
    }

    fn finish(mut self) -> String {
        let bits = self.bytes.wrapping_mul(8);
        self.block.push(0x80);
        if self.block.len() > 56 {
            while self.block.len() < 64 {
                self.block.push(0);
            }
            self.compress();
        }
        while self.block.len() < 56 {
            self.block.push(0);
        }
        self.block.extend_from_slice(&bits.to_be_bytes());
        self.compress();
        let mut out = String::with_capacity(64);
        for value in self.h {
            out.push_str(&format!("{value:08x}"));
        }
        out
    }
}

struct PendingCopy {
    path: PathBuf,
    id: (u64, u64),
    active: bool,
}

impl PendingCopy {
    fn rollback(&mut self) -> Result<(), String> {
        if !self.active {
            return Ok(());
        }
        match fs::symlink_metadata(&self.path) {
            Ok(meta) if identity(&meta) == self.id => {
                fs::remove_file(&self.path)
                    .map_err(|_| "could not remove the incomplete saved copy".to_string())?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) => {
                return Err(
                    "the destination changed and the incomplete copy could not be removed safely"
                        .into(),
                )
            }
            Err(_) => return Err("could not remove the incomplete saved copy".into()),
        }
        self.active = false;
        Ok(())
    }
}

impl Drop for PendingCopy {
    fn drop(&mut self) {
        let _ = self.rollback();
    }
}

fn hash_saved_file(file: &mut fs::File, shared: &Shared, size: u64) -> Result<String, String> {
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        if shared.cancelled() {
            return Err("saving the copy was cancelled".into());
        }
        let n = file
            .read(&mut buf)
            .map_err(|_| "could not read the file to verify its SHA-256".to_string())?;
        if n == 0 {
            break;
        }
        let chunk = buf
            .get(..n)
            .ok_or_else(|| "could not read the file".to_string())?;
        total = total.saturating_add(n as u64);
        if total > size {
            return Err("the file size does not match the scanned file".into());
        }
        hash.update(chunk);
    }
    if total != size {
        return Err("the file size does not match the scanned file".into());
    }
    Ok(hash.finish())
}

struct SaveRequest {
    source: PathBuf,
    root: PathBuf,
    base: PathBuf,
    destination: PathBuf,
    size: u64,
    sha256: String,
}

/// Background save. The result is the verified destination path.
pub struct ArchiveSaveCopy {
    receiver: Receiver<Result<PathBuf, String>>,
}

impl ArchiveSaveCopy {
    pub fn poll(&self) -> Option<Result<PathBuf, String>> {
        match self.receiver.try_recv() {
            Ok(result) => Some(result),
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => {
                Some(Err("saving the copy stopped unexpectedly".into()))
            }
        }
    }

    pub fn wait(self) -> Result<PathBuf, String> {
        self.receiver
            .recv()
            .unwrap_or_else(|_| Err("saving the copy stopped unexpectedly".into()))
    }
}

impl ArchiveScanJob {
    /// Save a clean staged file to a new destination. Never replaces an existing file.
    pub fn save_copy(&self, destination: &Path) -> Result<PathBuf, String> {
        self.start_save_copy(destination)?.wait()
    }

    pub fn start_save_copy(&self, destination: &Path) -> Result<ArchiveSaveCopy, String> {
        let _ = self.reveal_target()?;
        let request = {
            let mut s = self.shared.lock();
            if s.cancelled {
                return Err("only a clean staged file can be saved".into());
            }
            if s.saving {
                return Err("a copy is already being saved".into());
            }
            let (source, size) = match &s.result {
                ArchiveScanState::Clean { path, size } => (path.clone(), *size),
                _ => return Err("only a clean staged file can be saved".into()),
            };
            let request = SaveRequest {
                source,
                root: s
                    .directory
                    .clone()
                    .ok_or_else(|| "the staged file is missing".to_string())?,
                base: s.staging_base.clone(),
                destination: destination.to_path_buf(),
                size,
                sha256: s
                    .scanned_sha256
                    .clone()
                    .ok_or_else(|| "the scanned file has no SHA-256".to_string())?,
            };
            s.saving = true;
            s.worker_done = false;
            request
        };
        let (sender, receiver) = mpsc::channel();
        let shared = self.shared.clone();
        let spawned = std::thread::Builder::new()
            .name("wcos-archive-save".into())
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    save_worker(&request, &shared)
                }))
                .unwrap_or_else(|_| Err("saving the copy stopped unexpectedly".into()));
                // save_worker completes the shared state itself. If it panicked, finish here.
                {
                    let mut s = shared.lock();
                    if s.saving {
                        finish_save(&mut s);
                        shared.changed.notify_all();
                    }
                }
                let _ = sender.send(result);
            });
        if spawned.is_err() {
            let mut s = self.shared.lock();
            finish_save(&mut s);
            self.shared.changed.notify_all();
            return Err("the save worker could not start".into());
        }
        Ok(ArchiveSaveCopy { receiver })
    }
}

fn finish_save(s: &mut State) {
    s.saving = false;
    s.worker_done = true;
    if s.cancelled {
        s.result = match cleanup(s) {
            Ok(()) => ArchiveScanState::Cancelled,
            Err(e) => ArchiveScanState::Blocked(e),
        };
    }
}

fn save_worker(request: &SaveRequest, shared: &Shared) -> Result<PathBuf, String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    // Directory handles are declared first so they remain open while the pending copy is removed.
    let mut destination_dir: Option<fs::File> = None;
    let mut pending: Option<PendingCopy> = None;
    let outcome = (|| -> Result<(), String> {
        let (parent, name) = validate_save_destination(&request.destination)?;
        let mut forbidden = Vec::new();
        for p in [&request.base, &request.root] {
            let meta =
                fs::symlink_metadata(p).map_err(|_| "the staging folder is missing".to_string())?;
            forbidden.push(identity(&meta));
        }
        if request.destination.starts_with(&request.base)
            || request.destination.starts_with(&request.root)
        {
            return Err("choose a destination outside the temporary staging folder".into());
        }
        let dir = open_save_directory(parent, &forbidden)?;
        let dir_id = identity(
            &dir.metadata()
                .map_err(|_| "could not check the destination folder".to_string())?,
        );
        let target = anchored(&dir, name);
        destination_dir = Some(dir);

        let source_parent = request
            .source
            .parent()
            .ok_or_else(|| "the staged file has no folder".to_string())?;
        let source_name = request
            .source
            .file_name()
            .ok_or_else(|| "the staged file has no name".to_string())?;
        let source_dir = open_save_directory(source_parent, &[])?;
        let source = anchored(&source_dir, source_name);
        let mut input = open_save_read(&source)?;
        let input_meta = input
            .metadata()
            .map_err(|_| "could not check the staged file".to_string())?;
        if input_meta.len() != request.size {
            return Err("the staged file is missing or has changed".into());
        }
        if shared.cancelled() {
            return Err("saving the copy was cancelled".into());
        }
        let mut output = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(SAVE_NOFOLLOW)
            .open(&target)
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    "the destination already exists. Choose another name.".to_string()
                } else {
                    "could not create the destination file".to_string()
                }
            })?;
        let created = match output.metadata() {
            Ok(meta) => meta,
            Err(_) => {
                let _ = fs::remove_file(&target);
                return Err("could not check the destination file".into());
            }
        };
        pending = Some(PendingCopy {
            path: target.clone(),
            id: identity(&created),
            active: true,
        });
        let mut buf = vec![0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            if shared.cancelled() {
                return Err("saving the copy was cancelled".into());
            }
            let n = input
                .read(&mut buf)
                .map_err(|_| "could not read the staged file".to_string())?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            if total > request.size {
                return Err("the staged file changed after it was scanned".into());
            }
            let chunk = buf
                .get(..n)
                .ok_or_else(|| "could not read the staged file".to_string())?;
            output
                .write_all(chunk)
                .map_err(|_| "could not write the copy to the destination".to_string())?;
        }
        output
            .sync_all()
            .map_err(|_| "could not write the copy to the destination".to_string())?;
        drop(output);

        let mut saved = open_save_read(&target)?;
        let saved_meta = saved
            .metadata()
            .map_err(|_| "could not check the saved copy".to_string())?;
        if identity(&saved_meta) != identity(&created) {
            return Err("the destination changed while saving".into());
        }
        let saved_hash = hash_saved_file(&mut saved, shared, request.size)?;
        if saved_hash != request.sha256 {
            return Err("the saved copy does not match the scanned file's SHA-256".into());
        }
        let mut original = open_save_read(&source)?;
        let original_meta = original
            .metadata()
            .map_err(|_| "could not check the staged file".to_string())?;
        if identity(&original_meta) != identity(&input_meta)
            || hash_saved_file(&mut original, shared, request.size)? != request.sha256
        {
            return Err("the staged file changed after it was scanned".into());
        }
        let current_source = fs::symlink_metadata(&request.source)
            .map_err(|_| "the staged file is missing or has changed".to_string())?;
        if !current_source.is_file() || identity(&current_source) != identity(&input_meta) {
            return Err("the staged file changed after it was scanned".into());
        }
        let checked_source_dir = open_save_directory(source_parent, &[])?;
        let checked_source_meta = checked_source_dir
            .metadata()
            .map_err(|_| "could not check the staging folder".to_string())?;
        let source_dir_meta = source_dir
            .metadata()
            .map_err(|_| "could not check the staging folder".to_string())?;
        if identity(&checked_source_meta) != identity(&source_dir_meta) {
            return Err("the staging folder changed while saving".into());
        }
        let current_dir = open_save_directory(parent, &forbidden)?;
        let current_meta = current_dir
            .metadata()
            .map_err(|_| "could not check the destination folder".to_string())?;
        let final_meta = fs::symlink_metadata(&target)
            .map_err(|_| "the destination changed while saving".to_string())?;
        if identity(&current_meta) != dir_id
            || !final_meta.is_file()
            || identity(&final_meta) != identity(&created)
        {
            return Err("the destination changed while saving".into());
        }
        Ok(())
    })();

    let mut s = shared.lock();
    let mut result = outcome;
    if s.cancelled {
        result = Err("saving the copy was cancelled".into());
    }
    match result {
        Ok(()) => {
            if let Some(copy) = pending.as_mut() {
                copy.active = false;
                let dir_id = destination_dir
                    .as_ref()
                    .and_then(|dir| dir.metadata().ok())
                    .map(|meta| identity(&meta));
                s.saved_copy = Some(SavedCopy {
                    path: request.destination.clone(),
                    id: copy.id,
                    dir_id,
                });
            }
            finish_save(&mut s);
            shared.changed.notify_all();
            Ok(request.destination.clone())
        }
        Err(mut reason) => {
            if let Some(copy) = pending.as_mut() {
                if let Err(e) = copy.rollback() {
                    reason = format!("{reason}; {e}");
                }
            }
            drop(pending);
            drop(destination_dir);
            finish_save(&mut s);
            shared.changed.notify_all();
            Err(reason)
        }
    }
}

impl ArchiveExtractPreview {
    pub fn original_archive_folder(&self) -> Option<PathBuf> {
        self.tab
            .archive_path
            .as_ref()
            .and_then(|p| p.parent())
            .map(Path::to_path_buf)
    }
}

struct SavedCopy {
    path: PathBuf,
    id: (u64, u64),
    dir_id: Option<(u64, u64)>,
}

// BEGIN compressed archive browsing
/// Compressed tar archives that Files lists through the archive hook.
pub fn is_compressed_tar(path: &Path) -> bool {
    let lower = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    [".tar.gz", ".tgz", ".tar.xz", ".tar.bz2", ".tbz2"]
        .iter()
        .any(|ext| lower.len() > ext.len() && lower.ends_with(ext))
}

/// 7z archives are listed through the same archive hook.
pub fn is_7z_archive(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(str::to_ascii_lowercase)
        .is_some_and(|name| name.len() > 3 && name.ends_with(".7z"))
}

fn seven_zip_error(detail: &str) -> Option<String> {
    let message = detail.trim().strip_prefix("archive-scan-hook: 7z: ")?;
    if message.starts_with("encrypted:") {
        return Some(
            "this 7z archive is encrypted. Files cannot open encrypted 7z archives. Use an unencrypted copy of the archive".into(),
        );
    }
    if message.starts_with("unsupported:") {
        let reason = message
            .strip_prefix("unsupported:")
            .unwrap_or(message)
            .trim();
        let reason = reason.strip_prefix("7z:").unwrap_or(reason).trim();
        return Some(format!(
            "this 7z archive uses an unsupported feature ({})",
            crate::text::clean(&preview_display(reason), 200)
        ));
    }
    if message.starts_with("corrupt:")
        || message.starts_with("missing or truncated")
        || message.starts_with("invalid archive")
    {
        return Some(
            "this 7z archive is damaged or incomplete. Get another copy of the archive and try again".into(),
        );
    }
    if message.starts_with("limit_") || message == "archive exceeds memory limit" {
        return Some("this 7z archive exceeds the limits for opening archives in Files".into());
    }
    if message.starts_with("archive reader is unavailable") {
        return Some("the 7z archive reader is not installed or cannot be read".into());
    }
    Some(format!(
        "this 7z archive could not be read safely: {}",
        crate::text::clean(&preview_display(message), 300)
    ))
}

/// Cabinet archives are listed through the same archive hook.
pub fn is_cab_archive(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(str::to_ascii_lowercase)
        .is_some_and(|name| name.len() > 4 && name.ends_with(".cab"))
}

fn cab_error(detail: &str) -> Option<String> {
    let detail = detail.trim();
    let multi = "this CAB archive is part of a multi-cabinet set. Files can open only single-cabinet archives";
    let damaged =
        "this CAB archive is damaged or incomplete. Get another copy of the archive and try again";
    // A 7z file renamed to .cab is reported by the hook as a 7z mismatch.
    if detail == "archive-scan-hook: 7z: file extension does not match archive contents" {
        return Some("this file is not a CAB archive, although its name ends in .cab".into());
    }
    let message = detail.strip_prefix("archive-scan-hook: cab: ")?;
    if message == "multi-cabinet set rejected"
        || message == "unsupported: cab: block continues in another cabinet"
    {
        return Some(multi.into());
    }
    if message == "multi-cabinet continuation or empty data block rejected" {
        return Some(
            "this CAB archive contains a multi-cabinet continuation or an empty data block, which Files cannot open".into(),
        );
    }
    if message.starts_with("unsupported")
        || message == "directory, link, or unsupported file attributes rejected"
    {
        let reason = message
            .strip_prefix("unsupported:")
            .unwrap_or(message)
            .trim();
        let reason = reason.strip_prefix("cab:").unwrap_or(reason).trim();
        return Some(format!(
            "this CAB archive uses an unsupported feature ({})",
            crate::text::clean(&preview_display(reason), 200)
        ));
    }
    if message.starts_with("limit_")
        || message == "archive exceeds memory limit"
        || message == "too many files or folders"
        || message == "member exceeds size cap"
        || message == "archive total uncompressed size exceeds cap"
        || message == "header exceeds size limit"
        || message == "member name exceeds length limit"
    {
        return Some("this CAB archive exceeds the limits for opening archives in Files".into());
    }
    if message.starts_with("archive reader is unavailable") {
        return Some("the CAB archive reader is not installed or cannot be read".into());
    }
    let damaged_messages = [
        "missing or truncated archive header",
        "damaged header",
        "damaged or truncated archive: size does not match header",
        "truncated reserved header",
        "truncated folder table",
        "truncated header",
        "file table out of range or truncated",
        "file table out of range",
        "unterminated or oversized member name",
        "invalid folder index",
        "invalid member name encoding",
        "overlapping or unlisted file data",
        "truncated data block",
        "damaged data block",
        "stored block size mismatch",
        "data block checksum mismatch",
        "file sizes do not match folder data",
        "overlapping archive structures",
        "unexpected data outside archive structures",
        "unexpected trailing data",
        "unexpected decoded member",
        "decoded member does not match file table",
        "member data missing",
    ];
    if message.starts_with("corrupt:")
        || message.starts_with("invalid archive (")
        || damaged_messages.contains(&message)
    {
        return Some(damaged.into());
    }
    Some(format!(
        "this CAB archive could not be read safely: {}",
        crate::text::clean(&preview_display(message), 300)
    ))
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ArchiveStamp {
    id: (u64, u64),
    len: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

fn archive_stamp(path: &Path) -> Result<ArchiveStamp, String> {
    use std::os::unix::fs::MetadataExt;
    let m = require_regular_file(path)?;
    Ok(ArchiveStamp {
        id: identity(&m),
        len: m.len(),
        modified: (m.mtime(), m.mtime_nsec()),
        changed: (m.ctime(), m.ctime_nsec()),
    })
}

#[derive(Default)]
struct CompressedControl {
    cancelled: std::sync::atomic::AtomicBool,
    done: Mutex<bool>,
    finished: Condvar,
    extraction: Mutex<Option<Arc<Shared>>>,
}

impl CompressedControl {
    fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        let extraction = match self.extraction.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        if let Some(job) = extraction.as_ref() {
            job.cancel();
        }
    }

    fn finish(&self) {
        let mut done = match self.done.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        *done = true;
        self.finished.notify_all();
    }

    fn wait(&self) {
        let mut done = match self.done.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        while !*done {
            done = match self.finished.wait(done) {
                Ok(g) => g,
                Err(e) => e.into_inner(),
            };
        }
    }
}

static COMPRESSED_ACTIVE: Mutex<Vec<Weak<CompressedControl>>> = Mutex::new(Vec::new());

fn finish_compressed() {
    let jobs: Vec<Arc<CompressedControl>> = {
        let mut active = match COMPRESSED_ACTIVE.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        let jobs = active.iter().filter_map(Weak::upgrade).collect();
        active.clear();
        jobs
    };
    for job in &jobs {
        job.cancel();
    }
    for job in &jobs {
        job.wait();
    }
}

/// A background operation. Dropping it cancels the operation.
pub struct CompressedJob<T> {
    control: Arc<CompressedControl>,
    receiver: Receiver<Result<T, String>>,
}

impl<T: Send + 'static> CompressedJob<T> {
    fn spawn<F>(work: F) -> Result<Self, String>
    where
        F: FnOnce(&CompressedControl) -> Result<T, String> + Send + 'static,
    {
        let control = Arc::new(CompressedControl::default());
        {
            let mut active = match COMPRESSED_ACTIVE.lock() {
                Ok(g) => g,
                Err(e) => e.into_inner(),
            };
            active.retain(|w| {
                w.upgrade().is_some_and(|c| {
                    let done = match c.done.lock() {
                        Ok(g) => g,
                        Err(e) => e.into_inner(),
                    };
                    !*done
                })
            });
            active.push(Arc::downgrade(&control));
        }
        let (sender, receiver) = mpsc::channel();
        let worker = control.clone();
        std::thread::Builder::new()
            .name("wcos-compressed-archive".into())
            .spawn(move || {
                let result =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work(&worker)))
                        .unwrap_or_else(|_| {
                            Err("the archive operation stopped unexpectedly".into())
                        });
                let result = if worker.cancelled() {
                    Err("the archive operation was cancelled".into())
                } else {
                    result
                };
                let _ = sender.send(result);
                worker.finish();
            })
            .map_err(|_| "the archive worker could not start".to_string())?;
        Ok(Self { control, receiver })
    }

    /// Return the result once it is available, without blocking.
    pub fn poll(&self) -> Option<Result<T, String>> {
        match self.receiver.try_recv() {
            Ok(_) if self.control.cancelled() => {
                Some(Err("the archive operation was cancelled".into()))
            }
            Ok(result) => Some(result),
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => {
                Some(Err("the archive worker stopped unexpectedly".into()))
            }
        }
    }

    pub fn cancel(&self) {
        self.control.cancel();
    }

    pub fn is_cancelled(&self) -> bool {
        self.control.cancelled()
    }
}

impl<T> Drop for CompressedJob<T> {
    fn drop(&mut self) {
        self.control.cancel();
    }
}

/// A compressed archive whose listing came from the archive hook.
#[derive(Clone, Debug)]
pub struct CompressedArchive {
    preview: Arc<ArchiveExtractPreview>,
    archive: PathBuf,
    hook: PathBuf,
    stamp: ArchiveStamp,
}

/// Verified contents of a clean archive member, for the read-only viewer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompressedContent {
    pub member: String,
    pub text: String,
    pub binary: bool,
    pub truncated: bool,
    pub size: u64,
}

fn compressed_capture<R: Read + Send + 'static>(
    mut input: R,
    limit: usize,
    overflow: Arc<std::sync::atomic::AtomicBool>,
) -> Result<Receiver<Vec<u8>>, String> {
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .spawn(move || {
            let mut bytes = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match input.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if let Some(chunk) = buf.get(..n) {
                            let remaining = limit.saturating_sub(bytes.len());
                            if chunk.len() > remaining {
                                overflow.store(true, Ordering::SeqCst);
                                if let Some(part) = chunk.get(..remaining) {
                                    bytes.extend_from_slice(part);
                                }
                            } else {
                                bytes.extend_from_slice(chunk);
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        overflow.store(true, Ordering::SeqCst);
                        break;
                    }
                }
            }
            let _ = tx.send(bytes);
        })
        .map_err(|_| "could not read the archive listing".to_string())?;
    Ok(rx)
}

fn run_compressed_inspect(
    archive: &Path,
    hook: &Path,
    control: &CompressedControl,
) -> Result<String, String> {
    use super::{archive_inspect_argv, MAX_ARCHIVE_HOOK_JSON_BYTES};
    if require_regular_file(hook).is_err() {
        return Err("the archive scan hook is not installed or cannot be read".into());
    }
    let mut argv = archive_inspect_argv(hook, archive)?;
    // python3 -B <hook> inspect -- <archive>
    let target = argv
        .pop()
        .ok_or_else(|| "no archive was specified".to_string())?;
    argv.push("--".into());
    argv.push(target);
    argv.insert(1, "-B".into());
    let (program, args) = argv
        .split_first()
        .ok_or_else(|| "no archive listing command".to_string())?;
    if control.cancelled() {
        return Err("the archive operation was cancelled".into());
    }
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .map_err(|_| "the archive scan hook could not start".to_string())?;
    let overflow = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let readers = (|| {
        let out = child
            .stdout
            .take()
            .ok_or_else(|| "the archive scan hook returned no output".to_string())?;
        let err = child
            .stderr
            .take()
            .ok_or_else(|| "the archive scan hook returned no error stream".to_string())?;
        Ok::<_, String>((
            compressed_capture(out, MAX_ARCHIVE_HOOK_JSON_BYTES, overflow.clone())?,
            compressed_capture(err, OUTPUT_LIMIT, overflow.clone())?,
        ))
    })();
    let (out_rx, err_rx) = match readers {
        Ok(r) => r,
        Err(e) => {
            stop(&mut child);
            return Err(e);
        }
    };
    let started = Instant::now();
    let mut status = None;
    let mut out = None;
    let mut err = None;
    loop {
        let failure = if control.cancelled() {
            Some("the archive operation was cancelled")
        } else if overflow.load(Ordering::SeqCst) {
            Some("the archive scan hook returned too much or unreadable output")
        } else if started.elapsed() >= Duration::from_secs(65) {
            Some("listing the archive took too long and was stopped")
        } else {
            None
        };
        if let Some(failure) = failure {
            stop(&mut child);
            return Err(failure.into());
        }
        if out.is_none() {
            out = out_rx.try_recv().ok();
        }
        if err.is_none() {
            err = err_rx.try_recv().ok();
        }
        if status.is_none() {
            match child.try_wait() {
                Ok(s) => status = s,
                Err(_) => {
                    stop(&mut child);
                    return Err("could not check the archive scan hook".into());
                }
            }
        }
        if status.is_some() && out.is_some() && err.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let status = status.ok_or_else(|| "the archive listing did not complete".to_string())?;
    let out = out.unwrap_or_default();
    let err = err.unwrap_or_default();
    if overflow.load(Ordering::SeqCst) {
        return Err("the archive scan hook returned too much or unreadable output".into());
    }
    if status.code() != Some(0) {
        let detail = String::from_utf8_lossy(&err);
        if is_7z_archive(archive) {
            if let Some(message) = seven_zip_error(&detail) {
                return Err(message);
            }
        }
        if is_cab_archive(archive) {
            if let Some(message) = cab_error(&detail) {
                return Err(message);
            }
        }
        let detail = crate::text::clean(&preview_display(detail.trim()), 300);
        return Err(if detail.is_empty() {
            match status.code() {
                Some(code) => format!("the archive scan hook failed with exit status {code}"),
                None => "the archive scan hook was stopped".into(),
            }
        } else {
            detail
        });
    }
    String::from_utf8(out).map_err(|_| "the archive listing is not valid UTF-8".into())
}

fn parse_compressed_listing(raw: &str, archive: &Path) -> Result<ArchiveListing, String> {
    use crate::json::{self, Value};
    let listing = super::parse_archive_hook_json(raw)?;
    let expected = if is_7z_archive(archive) {
        "7z"
    } else if is_cab_archive(archive) {
        "cab"
    } else {
        "tar"
    };
    if listing.format != expected {
        return Err(format!(
            "the archive scan hook did not return a {expected} listing"
        ));
    }
    let value = json::parse(raw).map_err(|e| format!("invalid archive hook JSON: {e}"))?;
    let Value::Obj(root) = value else {
        return Err("archive hook output must be a JSON object".into());
    };
    let count = i64::try_from(listing.entries.len())
        .map_err(|_| "archive entry count is invalid".to_string())?;
    if !matches!(super::obj_get(&root, "entry_count"), Some(Value::Int(Some(n))) if *n == count) {
        return Err("the archive listing has an inconsistent entry count".into());
    }
    let mut total = 0u64;
    let mut names = std::collections::BTreeSet::new();
    for entry in &listing.entries {
        total = total
            .checked_add(entry.size)
            .ok_or_else(|| "the archive listing has an invalid total size".to_string())?;
        if entry.size > 128 * 1024 * 1024 {
            return Err("an archive member exceeds the size limit".into());
        }
        if !names.insert(entry.name.clone()) {
            return Err("the archive listing contains duplicate member names".into());
        }
    }
    if total != listing.total_uncompressed_bytes {
        return Err("the archive listing has an inconsistent total size".into());
    }
    if let Some(Value::Arr(entries)) = super::obj_get(&root, "entries") {
        for (raw_entry, entry) in entries.iter().zip(&listing.entries) {
            let Value::Obj(fields) = raw_entry else {
                return Err("archive entry must be an object".into());
            };
            match super::obj_get(fields, "name") {
                Some(Value::Str(name)) if name == &entry.name => {}
                _ => return Err("the archive listing contains an invalid member name".into()),
            }
        }
    }
    Ok(listing)
}

impl CompressedArchive {
    /// List a compressed tar archive in the background using the installed hook.
    pub fn start_listing(
        archive: &Path,
        home: &Path,
    ) -> Result<CompressedJob<CompressedArchive>, String> {
        Self::start_listing_with_hook(archive, home, Path::new(ARCHIVE_HOOK_SCRIPT))
    }

    /// List with an explicitly supplied hook, used by host-only tests.
    pub fn start_listing_with_hook(
        archive: &Path,
        home: &Path,
        hook: &Path,
    ) -> Result<CompressedJob<CompressedArchive>, String> {
        let archive = archive.to_path_buf();
        let home = home.to_path_buf();
        let hook = hook.to_path_buf();
        CompressedJob::spawn(move |control| {
            if !is_compressed_tar(&archive) && !is_7z_archive(&archive) && !is_cab_archive(&archive)
            {
                return Err(
                    "this is not a .tar.gz, .tgz, .tar.xz, .tar.bz2, .tbz2, .7z, or .cab archive"
                        .into(),
                );
            }
            let mut tab = super::FilesTab::folder(
                1,
                archive
                    .parent()
                    .unwrap_or_else(|| Path::new("/"))
                    .to_path_buf(),
            );
            tab.enter_archive(archive.clone())?;
            let stamp = archive_stamp(&archive)?;
            let staging_root = home.join(".cache").join("wcos").join("archive-staging");
            let _ = staging_entries(&staging_root)?;
            let raw = run_compressed_inspect(&archive, &hook, control)?;
            let listing = parse_compressed_listing(&raw, &archive)?;
            if archive_stamp(&archive)? != stamp {
                return Err("the archive changed while it was being listed".into());
            }
            Ok(Self {
                preview: Arc::new(ArchiveExtractPreview {
                    tab,
                    hook: hook.clone(),
                    staging_root,
                    listing,
                    results: Vec::new(),
                    direct: true,
                }),
                archive,
                hook,
                stamp,
            })
        })
    }

    pub fn entries(&self) -> &[super::ArchiveEntry] {
        self.preview.entries()
    }

    /// Extract and scan one member, then read it only if the scan was clean.
    pub fn start_open(&self, index: usize) -> Result<CompressedJob<CompressedContent>, String> {
        let member = self
            .entries()
            .get(index)
            .map(|e| e.name.clone())
            .ok_or_else(|| "no archive member is selected".to_string())?;
        let this = self.clone();
        CompressedJob::spawn(move |control| {
            if control.cancelled() {
                return Err("the archive operation was cancelled".into());
            }
            if archive_stamp(&this.archive)? != this.stamp {
                return Err(
                    "the archive changed after it was listed. Open the archive again.".into(),
                );
            }
            let job = this
                .preview
                .start_scan_extract_with_hook(index, &this.hook)?;
            {
                let mut extraction = match control.extraction.lock() {
                    Ok(g) => g,
                    Err(e) => e.into_inner(),
                };
                *extraction = Some(job.shared.clone());
                if control.cancelled() {
                    job.cancel();
                }
            }
            let state = job.wait();
            let result = (|| {
                if control.cancelled() {
                    return Err("the archive operation was cancelled".into());
                }
                match state {
                    ArchiveScanState::Clean { .. } => {}
                    ArchiveScanState::Blocked(reason) => return Err(reason),
                    ArchiveScanState::Cancelled => {
                        return Err("the archive operation was cancelled".into())
                    }
                    ArchiveScanState::Running | ArchiveScanState::Cancelling => {
                        return Err("the archive scan did not complete".into())
                    }
                }
                if archive_stamp(&this.archive)? != this.stamp {
                    return Err(
                        "the archive changed while the file was being scanned. Open the archive again."
                            .into(),
                    );
                }
                read_compressed_content(&job, member, control)
            })();
            // The viewer keeps only the verified in-memory contents.
            drop(job);
            let mut extraction = match control.extraction.lock() {
                Ok(g) => g,
                Err(e) => e.into_inner(),
            };
            if let Some(shared) = extraction.take() {
                let s = shared.lock();
                if s.directory.is_some() {
                    return Err("could not remove the staged archive files".into());
                }
            }
            result
        })
    }
}

const COMPRESSED_TEXT_LIMIT: usize = 256 * 1024;
const COMPRESSED_BINARY_LIMIT: usize = 4096;

fn read_compressed_content(
    job: &ArchiveScanJob,
    member: String,
    control: &CompressedControl,
) -> Result<CompressedContent, String> {
    let target = job.reveal_target()?;
    let (size, expected) = {
        let s = job.shared.lock();
        match (&s.result, &s.scanned_sha256) {
            (ArchiveScanState::Clean { path, size }, Some(hash))
                if !s.cancelled && path == &target.path =>
            {
                (*size, hash.clone())
            }
            _ => return Err("only a clean scanned file can be opened".into()),
        }
    };
    if size > 128 * 1024 * 1024 {
        return Err("the selected file exceeds the size limit".into());
    }
    use std::os::unix::fs::OpenOptionsExt;
    let dir = open_save_directory(&target.folder, &[])?;
    let name = target
        .path
        .file_name()
        .ok_or_else(|| "the staged file has no name".to_string())?;
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(SAVE_NOFOLLOW | SAVE_NONBLOCK)
        .open(anchored(&dir, name))
        .map_err(|_| "could not read the scanned file".to_string())?;
    let meta = file
        .metadata()
        .map_err(|_| "could not check the scanned file".to_string())?;
    if !meta.is_file() || meta.len() != size {
        return Err("the staged file is missing or has changed".into());
    }
    let mut hash = Sha256::new();
    let mut prefix = Vec::new();
    let mut total = 0u64;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        if control.cancelled() {
            return Err("the archive operation was cancelled".into());
        }
        let n = match file.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err("could not read the scanned file".into()),
        };
        if n == 0 {
            break;
        }
        let chunk = buf
            .get(..n)
            .ok_or_else(|| "could not read the scanned file".to_string())?;
        total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if total > size {
            return Err("the staged file changed after it was scanned".into());
        }
        hash.update(chunk);
        let remaining = COMPRESSED_TEXT_LIMIT.saturating_sub(prefix.len());
        prefix.extend(chunk.iter().take(remaining).copied());
    }
    if total != size || hash.finish() != expected {
        return Err("the staged file changed after it was scanned".into());
    }
    if control.cancelled() || job.shared.cancelled() {
        return Err("the archive operation was cancelled".into());
    }
    let truncated_file = total > u64::try_from(prefix.len()).unwrap_or(u64::MAX);
    let decoded = match std::str::from_utf8(&prefix) {
        Ok(text) => Some(text),
        Err(e) if truncated_file && e.error_len().is_none() => prefix
            .get(..e.valid_up_to())
            .and_then(|p| std::str::from_utf8(p).ok()),
        Err(_) => None,
    };
    let decoded = decoded.filter(|text| {
        !text
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    });
    if let Some(text) = decoded {
        let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
        let text = normalized
            .chars()
            .filter(|c| {
                !matches!(
                    c,
                    '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                )
            })
            .collect();
        return Ok(CompressedContent {
            member,
            text,
            binary: false,
            truncated: truncated_file,
            size,
        });
    }
    let mut text = String::new();
    let shown = prefix.get(..COMPRESSED_BINARY_LIMIT).unwrap_or(&prefix);
    for (i, chunk) in shown.chunks(16).enumerate() {
        text.push_str(&format!("{:08x}  ", i.saturating_mul(16)));
        for byte in chunk {
            text.push_str(&format!("{byte:02x} "));
        }
        text.push('\n');
    }
    Ok(CompressedContent {
        member,
        text,
        binary: true,
        truncated: total > u64::try_from(shown.len()).unwrap_or(u64::MAX),
        size,
    })
}
/// A verified copy saved from a compressed archive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompressedSavedCopy {
    pub path: PathBuf,
    pub warning: Option<String>,
}

type CompressedSaveOutcome = Arc<Mutex<Option<Result<CompressedSavedCopy, String>>>>;

/// Background save from a compressed archive. Dropping it requests cancellation.
/// The final result preserves a copy that was already committed before cancellation.
pub struct CompressedSaveJob {
    job: CompressedJob<()>,
    outcome: CompressedSaveOutcome,
}

impl CompressedSaveJob {
    pub fn poll(&self) -> Option<Result<CompressedSavedCopy, String>> {
        let finished = self.job.poll()?;
        let outcome = match self.outcome.lock() {
            Ok(mut g) => g.take(),
            Err(e) => e.into_inner().take(),
        };
        Some(match outcome {
            Some(result) => result,
            None => Err(finished
                .err()
                .unwrap_or_else(|| "saving the copy stopped unexpectedly".into())),
        })
    }

    pub fn cancel(&self) {
        self.job.cancel();
    }

    pub fn is_cancelled(&self) -> bool {
        self.job.is_cancelled()
    }
}

impl CompressedArchive {
    pub fn original_folder(&self) -> Option<PathBuf> {
        self.preview.original_archive_folder()
    }

    /// Scan and extract one member, then save it only to a new destination.
    pub fn start_save_copy(
        &self,
        index: usize,
        destination: &Path,
    ) -> Result<CompressedSaveJob, String> {
        if self.entries().get(index).is_none() {
            return Err("no archive member is selected".into());
        }
        let _ = validate_save_destination(destination)?;
        match fs::symlink_metadata(destination) {
            Ok(_) => return Err("the destination already exists. Choose another name.".into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("could not check the destination file".into()),
        }
        let this = self.clone();
        let destination = destination.to_path_buf();
        let outcome: CompressedSaveOutcome = Arc::new(Mutex::new(None));
        let worker_outcome = outcome.clone();
        let job = CompressedJob::spawn(move |control| {
            let result = save_compressed_member(&this, index, &destination, control);
            match worker_outcome.lock() {
                Ok(mut g) => *g = Some(result),
                Err(e) => *e.into_inner() = Some(result),
            }
            Ok(())
        })?;
        Ok(CompressedSaveJob { job, outcome })
    }
}

fn save_compressed_member(
    archive: &CompressedArchive,
    index: usize,
    destination: &Path,
    control: &CompressedControl,
) -> Result<CompressedSavedCopy, String> {
    let cancelled = || "saving the copy was cancelled".to_string();
    if control.cancelled() {
        return Err(cancelled());
    }
    if archive_stamp(&archive.archive)? != archive.stamp {
        return Err("the archive changed after it was listed. Open the archive again.".into());
    }
    let job = archive
        .preview
        .start_scan_extract_with_hook(index, &archive.hook)?;
    {
        let mut extraction = match control.extraction.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        *extraction = Some(job.shared.clone());
        if control.cancelled() {
            job.cancel();
        }
    }
    let state = job.wait();
    let result = (|| {
        if control.cancelled() {
            return Err(cancelled());
        }
        match state {
            ArchiveScanState::Clean { .. } => {}
            ArchiveScanState::Blocked(reason) => return Err(reason),
            ArchiveScanState::Cancelled => return Err(cancelled()),
            ArchiveScanState::Running | ArchiveScanState::Cancelling => {
                return Err("the archive scan did not complete".into())
            }
        }
        if archive_stamp(&archive.archive)? != archive.stamp {
            return Err(
                "the archive changed while the file was being scanned. Open the archive again."
                    .into(),
            );
        }
        job.save_copy(destination)
    })();
    drop(job);
    let mut extraction = match control.extraction.lock() {
        Ok(g) => g,
        Err(e) => e.into_inner(),
    };
    let leftover = extraction
        .take()
        .is_some_and(|shared| shared.lock().directory.is_some());
    match result {
        Ok(path) => Ok(CompressedSavedCopy {
            path,
            warning: leftover.then(|| "could not remove the staged archive files".to_string()),
        }),
        Err(reason) if leftover => Err(format!(
            "{reason}; could not remove the staged archive files"
        )),
        Err(reason) => Err(reason),
    }
}

// END compressed archive browsing

impl ArchiveScanJob {
    /// Whether this extraction has saved a verified copy.
    pub fn has_saved_copy(&self) -> bool {
        self.shared.lock().saved_copy.is_some()
    }

    /// Check that the most recently saved copy is still where it was saved.
    /// Only metadata is read; the file is never opened or launched.
    pub fn saved_copy_target(&self) -> Result<(PathBuf, PathBuf), String> {
        let s = self.shared.lock();
        let saved = s
            .saved_copy
            .as_ref()
            .ok_or_else(|| "no saved copy is available".to_string())?;
        let unavailable =
            || "The saved copy is unavailable. It may have been moved or removed.".to_string();
        let (parent, name) = validate_save_destination(&saved.path).map_err(|_| unavailable())?;
        let dir = open_save_directory(parent, &[]).map_err(|_| unavailable())?;
        let dir_meta = dir.metadata().map_err(|_| unavailable())?;
        if saved.dir_id != Some(identity(&dir_meta)) {
            return Err(unavailable());
        }
        let meta = fs::symlink_metadata(anchored(&dir, name)).map_err(|_| unavailable())?;
        if !meta.is_file() || meta.file_type().is_symlink() || identity(&meta) != saved.id {
            return Err(unavailable());
        }
        Ok((saved.path.clone(), parent.to_path_buf()))
    }
}

// BEGIN saving several archive members
pub mod many {
    use super::*;
    use crate::json::{self, Value};
    use std::collections::BTreeSet;
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::atomic::AtomicBool;

    const CANCELLED: &str = "saving the selected files was cancelled";

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct SavedSelection {
        pub folder: PathBuf,
        pub count: usize,
        pub warning: Option<String>,
    }

    #[derive(Default)]
    struct ControlState {
        cancelled: bool,
        committed: bool,
        done: bool,
    }

    #[derive(Default)]
    struct Control {
        state: Mutex<ControlState>,
        changed: Condvar,
    }

    impl Control {
        fn lock(&self) -> MutexGuard<'_, ControlState> {
            match self.state.lock() {
                Ok(g) => g,
                Err(e) => e.into_inner(),
            }
        }

        fn check(&self) -> Result<(), String> {
            if self.lock().cancelled {
                Err(CANCELLED.into())
            } else {
                Ok(())
            }
        }

        fn cancel(&self) {
            let mut s = self.lock();
            if !s.committed {
                s.cancelled = true;
            }
        }

        fn wait(&self) {
            let mut s = self.lock();
            while !s.done {
                s = match self.changed.wait(s) {
                    Ok(g) => g,
                    Err(e) => e.into_inner(),
                };
            }
        }
    }

    static JOBS: Mutex<Vec<Weak<Control>>> = Mutex::new(Vec::new());

    pub(super) fn finish_all() {
        let jobs: Vec<Arc<Control>> = {
            let mut active = match JOBS.lock() {
                Ok(g) => g,
                Err(e) => e.into_inner(),
            };
            let jobs = active.iter().filter_map(Weak::upgrade).collect();
            active.clear();
            jobs
        };
        for job in &jobs {
            job.cancel();
        }
        for job in &jobs {
            job.wait();
        }
    }

    /// Background operation that saves a selection. Dropping it requests cancellation.
    pub struct SaveManyJob {
        control: Arc<Control>,
        receiver: Receiver<Result<SavedSelection, String>>,
    }

    impl SaveManyJob {
        pub fn poll(&self) -> Option<Result<SavedSelection, String>> {
            match self.receiver.try_recv() {
                Ok(result) => Some(result),
                Err(mpsc::TryRecvError::Empty) => None,
                Err(mpsc::TryRecvError::Disconnected) => {
                    Some(Err("saving the selected files stopped unexpectedly".into()))
                }
            }
        }

        pub fn wait(&self) -> Result<SavedSelection, String> {
            self.receiver
                .recv()
                .unwrap_or_else(|_| Err("saving the selected files stopped unexpectedly".into()))
        }

        pub fn cancel(&self) {
            self.control.cancel();
        }
    }

    impl Drop for SaveManyJob {
        fn drop(&mut self) {
            self.control.cancel();
        }
    }

    struct BatchRequest {
        archive: PathBuf,
        listing: ArchiveListing,
        members: Vec<super::super::ArchiveEntry>,
        base: PathBuf,
        hook: PathBuf,
        destination: PathBuf,
        stamp: ArchiveStamp,
    }

    struct Scanned {
        member: String,
        path: PathBuf,
        size: u64,
        sha256: String,
    }

    fn parts(member: &str) -> Vec<String> {
        member.split('/').map(str::to_string).collect()
    }

    fn shown(text: &str) -> String {
        crate::text::clean(&preview_display(text), 300)
    }

    fn start(
        preview: &ArchiveExtractPreview,
        indices: &[usize],
        destination: &Path,
        hook: &Path,
        stamp: Option<ArchiveStamp>,
    ) -> Result<SaveManyJob, String> {
        if indices.is_empty() {
            return Err("select at least one archive member".into());
        }
        if indices.len() > super::super::MAX_ARCHIVE_ENTRIES {
            return Err("too many archive members are selected".into());
        }
        let archive = preview
            .tab
            .archive_path
            .clone()
            .ok_or_else(|| "this tab is not browsing an archive".to_string())?;
        let mut members = Vec::new();
        let mut names = BTreeSet::new();
        let mut total = 0u64;
        for index in indices {
            let entry = preview
                .listing
                .entries
                .get(*index)
                .ok_or_else(|| "no archive member is selected".to_string())?;
            let name = super::super::validate_archive_member(&entry.name)?;
            if name != entry.name {
                return Err(format!(
                    "archive member has an ambiguous path: {}",
                    shown(&entry.name)
                ));
            }
            if !names.insert(name.clone()) {
                return Err(format!(
                    "archive member is selected more than once: {}",
                    shown(&name)
                ));
            }
            if preview
                .listing
                .entries
                .iter()
                .filter(|e| e.name == entry.name)
                .count()
                != 1
            {
                return Err(format!("selected member is ambiguous: {}", shown(&name)));
            }
            if entry.size > 128 * 1024 * 1024 {
                return Err("selected member exceeds size cap".into());
            }
            total = total
                .checked_add(entry.size)
                .ok_or_else(|| "selected members exceed the size limit".to_string())?;
            if total > 512 * 1024 * 1024 {
                return Err("selected members exceed the size limit".into());
            }
            let _ = validate_save_destination(&destination.join(&name))?;
            members.push(entry.clone());
        }
        for name in &names {
            let mut prefix = String::new();
            let segments: Vec<&str> = name.split('/').collect();
            for (i, segment) in segments.iter().enumerate() {
                if i.saturating_add(1) == segments.len() {
                    break;
                }
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(segment);
                if names.contains(&prefix) {
                    return Err(format!(
                        "selected archive members have conflicting paths: {}",
                        shown(name)
                    ));
                }
            }
        }
        if destination == Path::new("/") {
            return Err("choose a destination folder other than the filesystem root".into());
        }
        if destination.starts_with(&preview.staging_root) {
            return Err("choose a destination outside the temporary staging folder".into());
        }
        let stamp = match stamp {
            Some(stamp) => stamp,
            None => archive_stamp(&archive)?,
        };
        let request = BatchRequest {
            archive,
            listing: preview.listing.clone(),
            members,
            base: preview.staging_root.clone(),
            hook: hook.to_path_buf(),
            destination: destination.to_path_buf(),
            stamp,
        };
        let control = Arc::new(Control::default());
        {
            let mut active = match JOBS.lock() {
                Ok(g) => g,
                Err(e) => e.into_inner(),
            };
            active.retain(|w| w.upgrade().is_some_and(|c| !c.lock().done));
            active.push(Arc::downgrade(&control));
        }
        let worker = control.clone();
        let (sender, receiver) = mpsc::channel();
        std::thread::Builder::new()
            .name("wcos-archive-save-many".into())
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    run(&request, &worker)
                }))
                .unwrap_or_else(|_| Err("saving the selected files stopped unexpectedly".into()));
                worker.lock().done = true;
                worker.changed.notify_all();
                let _ = sender.send(result);
            })
            .map_err(|_| "the archive worker could not start".to_string())?;
        Ok(SaveManyJob { control, receiver })
    }

    pub(in super::super) fn start_preview(
        preview: &ArchiveExtractPreview,
        indices: &[usize],
        destination: &Path,
        hook: &Path,
    ) -> Result<SaveManyJob, String> {
        start(preview, indices, destination, hook, None)
    }

    pub(super) fn start_compressed(
        archive: &CompressedArchive,
        indices: &[usize],
        destination: &Path,
    ) -> Result<SaveManyJob, String> {
        start(
            &archive.preview,
            indices,
            destination,
            &archive.hook,
            Some(archive.stamp.clone()),
        )
    }

    struct Staging {
        state: State,
    }

    impl Staging {
        fn clear(&mut self) -> Result<(), String> {
            cleanup(&mut self.state)
        }
    }

    impl Drop for Staging {
        fn drop(&mut self) {
            let _ = self.clear();
        }
    }

    fn run(request: &BatchRequest, control: &Control) -> Result<SavedSelection, String> {
        let mut staging = Staging {
            state: State {
                cancelled: false,
                worker_done: false,
                directory: None,
                result: ArchiveScanState::Running,
                command: None,
                scanned_sha256: None,
                staging_base: request.base.clone(),
                saving: false,
                saved_copy: None,
            },
        };
        let result = run_inner(request, control, &mut staging);
        let cleaned = staging.clear();
        match (result, cleaned) {
            (Ok(mut saved), Err(e)) => {
                saved.warning = Some(e);
                Ok(saved)
            }
            (Err(reason), Err(e)) => Err(format!("{reason}; {e}")),
            (result, Ok(())) => result,
        }
    }

    fn check_archive(request: &BatchRequest) -> Result<(), String> {
        if archive_stamp(&request.archive)? != request.stamp {
            return Err("the archive changed. Open the archive again.".into());
        }
        Ok(())
    }

    fn open_child(dir: &fs::File, name: &str) -> Result<fs::File, String> {
        let path = anchored(dir, std::ffi::OsStr::new(name));
        let meta = fs::symlink_metadata(&path)
            .map_err(|_| "could not check a folder for the selected files".to_string())?;
        if !meta.is_dir() || meta.file_type().is_symlink() {
            return Err("a destination or staged folder is a symbolic link or not a folder".into());
        }
        let opened = fs::OpenOptions::new()
            .read(true)
            .custom_flags(SAVE_NOFOLLOW | SAVE_DIRECTORY)
            .open(&path)
            .map_err(|_| "could not open a folder without following a symbolic link".to_string())?;
        let actual = opened
            .metadata()
            .map_err(|_| "could not check a folder for the selected files".to_string())?;
        if identity(&meta) != identity(&actual) {
            return Err("a folder changed while saving the selected files".into());
        }
        Ok(opened)
    }

    fn walk(root: &fs::File, folders: &[String]) -> Result<Option<fs::File>, String> {
        let mut dir = root
            .try_clone()
            .map_err(|_| "could not open the destination folder".to_string())?;
        for folder in folders {
            let path = anchored(&dir, std::ffi::OsStr::new(folder));
            match fs::symlink_metadata(&path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(_) => return Err("could not check the destination folder".into()),
                Ok(_) => dir = open_child(&dir, folder)?,
            }
        }
        Ok(Some(dir))
    }

    fn split_member(member: &str) -> Result<(Vec<String>, String), String> {
        let mut segments = parts(member);
        let name = segments
            .pop()
            .filter(|n| !n.is_empty())
            .ok_or_else(|| "invalid archive member path".to_string())?;
        Ok((segments, name))
    }

    fn preflight(root: &fs::File, request: &BatchRequest, control: &Control) -> Result<(), String> {
        for member in &request.members {
            control.check()?;
            let (folders, name) = split_member(&member.name)?;
            let dir = walk(root, &folders).map_err(|e| format!("{}: {e}", shown(&member.name)))?;
            if let Some(dir) = dir {
                match fs::symlink_metadata(anchored(&dir, std::ffi::OsStr::new(&name))) {
                    Ok(_) => {
                        return Err(format!(
                            "{} already exists in the destination. Choose another folder.",
                            shown(&member.name)
                        ))
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => return Err("could not check the destination file".into()),
                }
            }
        }
        Ok(())
    }

    fn forbidden(
        request: &BatchRequest,
        directory: Option<&Path>,
    ) -> Result<Vec<(u64, u64)>, String> {
        let mut ids = Vec::new();
        match fs::symlink_metadata(&request.base) {
            Ok(m) => ids.push(identity(&m)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("the staging folder is inaccessible".into()),
        }
        if let Some(directory) = directory {
            let m = fs::symlink_metadata(directory)
                .map_err(|_| "the staging folder is missing".to_string())?;
            ids.push(identity(&m));
        }
        Ok(ids)
    }

    fn run_inner(
        request: &BatchRequest,
        control: &Control,
        staging: &mut Staging,
    ) -> Result<SavedSelection, String> {
        control.check()?;
        check_archive(request)?;
        let first = request
            .members
            .first()
            .ok_or_else(|| "select at least one archive member".to_string())?;
        let _ = ArchiveExtractPlan::new(
            &request.hook,
            &request.archive,
            &request.listing,
            &first.name,
            &request.base,
        )?;
        {
            let root = open_save_directory(&request.destination, &forbidden(request, None)?)?;
            preflight(&root, request, control)?;
        }
        let directory = create_private_directory(&request.base)?;
        staging.state.directory = Some(directory.clone());
        let plan = ArchiveExtractPlan::new(
            &request.hook,
            &request.archive,
            &request.listing,
            &first.name,
            &directory,
        )?;
        // python3 -B hook extract --staging-root dir -- archive member
        let mut argv: Vec<String> = plan.argv().to_vec();
        let _ = argv.pop();
        let command = argv
            .get_mut(3)
            .ok_or_else(|| "no archive extraction command".to_string())?;
        *command = "extract-many".into();
        argv.extend(request.members.iter().map(|m| m.name.clone()));

        let output = run_hook(request, &argv, control)?;
        control.check()?;
        check_archive(request)?;
        let scanned = parse_result(request, &directory, &output)?;
        for item in &scanned {
            control.check()?;
            let mut file = open_staged(&directory, item)?;
            if digest(&mut file, item.size, control)? != item.sha256 {
                return Err("a staged file changed after it was scanned".into());
            }
        }
        publish(request, &directory, &scanned, control)
    }

    fn run_hook(
        request: &BatchRequest,
        argv: &[String],
        control: &Control,
    ) -> Result<Vec<u8>, String> {
        let (program, args) = argv
            .split_first()
            .ok_or_else(|| "no archive extraction command".to_string())?;
        control.check()?;
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()
            .map_err(|_| "the archive scan hook could not start".to_string())?;
        let overflow = Arc::new(AtomicBool::new(false));
        let readers = (|| {
            let out = child
                .stdout
                .take()
                .ok_or_else(|| "the archive scan hook returned no output".to_string())?;
            let err = child
                .stderr
                .take()
                .ok_or_else(|| "the archive scan hook returned no error stream".to_string())?;
            Ok::<_, String>((
                compressed_capture(out, 16 * 1024 * 1024, overflow.clone())?,
                compressed_capture(err, OUTPUT_LIMIT, overflow.clone())?,
            ))
        })();
        let (out_rx, err_rx) = match readers {
            Ok(r) => r,
            Err(e) => {
                stop(&mut child);
                return Err(e);
            }
        };
        let started = Instant::now();
        let mut status = None;
        let mut out = None;
        let mut err = None;
        loop {
            let failure = if control.check().is_err() {
                Some(CANCELLED)
            } else if overflow.load(Ordering::SeqCst) {
                Some("the archive scan hook returned too much or unreadable output")
            } else if started.elapsed() >= JOB_TIMEOUT {
                Some("archive extraction took too long and was stopped")
            } else {
                None
            };
            if let Some(failure) = failure {
                stop(&mut child);
                return Err(failure.into());
            }
            if out.is_none() {
                out = out_rx.try_recv().ok();
            }
            if err.is_none() {
                err = err_rx.try_recv().ok();
            }
            if status.is_none() {
                match child.try_wait() {
                    Ok(s) => status = s,
                    Err(_) => {
                        stop(&mut child);
                        return Err("could not check the archive scan hook".into());
                    }
                }
            }
            if status.is_some() && out.is_some() && err.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        if overflow.load(Ordering::SeqCst) {
            return Err("the archive scan hook returned too much or unreadable output".into());
        }
        let status = status.ok_or_else(|| "archive extraction did not complete".to_string())?;
        let err = err.unwrap_or_default();
        let detail = String::from_utf8_lossy(&err);
        match status.code() {
            Some(0) => Ok(out.unwrap_or_default()),
            Some(1) => Err(
                "the scanner detected a threat in the selected files. The selection is blocked."
                    .into(),
            ),
            Some(3) => Err(
                "at least one selected file could not be fully scanned. The selection is blocked."
                    .into(),
            ),
            code => {
                if is_7z_archive(&request.archive) {
                    if let Some(message) = seven_zip_error(&detail) {
                        return Err(message);
                    }
                }
                if is_cab_archive(&request.archive) {
                    if let Some(message) = cab_error(&detail) {
                        return Err(message);
                    }
                }
                if !detail.trim().is_empty() {
                    Err(shown(detail.trim()))
                } else {
                    Err(match code {
                        Some(code) => {
                            format!("archive extraction failed with exit status {code}")
                        }
                        None => "archive extraction did not complete".into(),
                    })
                }
            }
        }
    }

    type Fields = [(String, Value)];

    fn object<'a>(value: &'a Value, expected: &[&str]) -> Result<&'a Fields, String> {
        let Value::Obj(fields) = value else {
            return Err("archive extraction result must be a JSON object".into());
        };
        if fields.len() != expected.len()
            || expected
                .iter()
                .any(|key| super::super::obj_get(fields, key).is_none())
        {
            return Err("archive extraction result has missing or unexpected fields".into());
        }
        Ok(fields)
    }

    fn string<'a>(fields: &'a Fields, key: &str) -> Result<&'a str, String> {
        match super::super::obj_get(fields, key) {
            Some(Value::Str(s)) => Ok(s.as_str()),
            _ => Err(format!("archive extraction result has invalid {key}")),
        }
    }

    fn number(fields: &Fields, key: &str) -> Result<u64, String> {
        match super::super::obj_get(fields, key) {
            Some(Value::Int(Some(n))) => u64::try_from(*n)
                .map_err(|_| format!("archive extraction result has invalid {key}")),
            _ => Err(format!("archive extraction result has invalid {key}")),
        }
    }

    fn parse_result(
        request: &BatchRequest,
        directory: &Path,
        output: &[u8],
    ) -> Result<Vec<Scanned>, String> {
        if output.contains(&0) {
            return Err("archive extraction result contains NUL".into());
        }
        let raw = std::str::from_utf8(output)
            .map_err(|_| "archive extraction result is not valid UTF-8".to_string())?;
        let value =
            json::parse(raw).map_err(|e| format!("invalid archive extraction result: {e}"))?;
        let root = object(
            &value,
            &[
                "schema",
                "verdict",
                "extracted_dir",
                "members",
                "total_bytes",
                "telemetry_enabled",
            ],
        )?;
        if string(root, "schema")? != super::super::ARCHIVE_HOOK_SCHEMA {
            return Err("unexpected archive hook schema".into());
        }
        if !matches!(
            super::super::obj_get(root, "telemetry_enabled"),
            Some(Value::Bool(false))
        ) {
            return Err("archive hook telemetry_enabled must be false".into());
        }
        if string(root, "verdict")? != "clean" {
            return Err("not every selected file was reported clean".into());
        }
        let extracted = PathBuf::from(string(root, "extracted_dir")?);
        let name = extracted.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if extracted.parent() != Some(directory)
            || name
                .strip_prefix("wcos-arc-")
                .is_none_or(|suffix| suffix.is_empty())
            || directory.join(name).to_str() != Some(string(root, "extracted_dir")?)
        {
            return Err("staged files are outside the expected staging location".into());
        }
        let entries = staging_entries(directory)?;
        if entries.len() != 1 || entries.first() != Some(&extracted) {
            return Err("the archive scan hook left unexpected staging files".into());
        }
        let meta = fs::symlink_metadata(&extracted)
            .map_err(|_| "the staged files are missing".to_string())?;
        if !meta.is_dir()
            || meta.file_type().is_symlink()
            || (meta.permissions().mode() & 0o077) != 0
        {
            return Err("the staged files are not in a private folder".into());
        }
        let Some(Value::Arr(items)) = super::super::obj_get(root, "members") else {
            return Err("archive extraction result has invalid members".into());
        };
        if items.len() != request.members.len() {
            return Err("archive extraction result does not match the selection".into());
        }
        let mut scanned = Vec::new();
        let mut total = 0u64;
        for (item, expected) in items.iter().zip(&request.members) {
            let fields = object(
                item,
                &[
                    "byte_size",
                    "extracted_path",
                    "member",
                    "schema",
                    "sha256",
                    "verdict",
                ],
            )?;
            if string(fields, "schema")? != super::super::ARCHIVE_HOOK_SCHEMA {
                return Err("unexpected archive hook schema".into());
            }
            if string(fields, "verdict")? != "clean" {
                return Err("not every selected file was reported clean".into());
            }
            if string(fields, "member")? != expected.name {
                return Err("archive extraction result does not match the selection".into());
            }
            let size = number(fields, "byte_size")?;
            if size != expected.size {
                return Err("extracted member size does not match the archive listing".into());
            }
            total = total
                .checked_add(size)
                .ok_or_else(|| "invalid extracted member size".to_string())?;
            let path = extracted.join(&expected.name);
            if path.to_str() != Some(string(fields, "extracted_path")?) {
                return Err("a staged file is outside the expected staging location".into());
            }
            let sha256 = string(fields, "sha256")?;
            if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("invalid extracted member SHA-256".into());
            }
            scanned.push(Scanned {
                member: expected.name.clone(),
                path,
                size,
                sha256: sha256.to_ascii_lowercase(),
            });
        }
        if number(root, "total_bytes")? != total {
            return Err("archive extraction result has an inconsistent total size".into());
        }
        Ok(scanned)
    }

    fn open_staged(directory: &Path, item: &Scanned) -> Result<fs::File, String> {
        let parent = item
            .path
            .parent()
            .ok_or_else(|| "the staged file has no folder".to_string())?;
        let name = item
            .path
            .file_name()
            .ok_or_else(|| "the staged file has no name".to_string())?;
        if !item.path.starts_with(directory) {
            return Err("a staged file is outside the expected staging location".into());
        }
        let dir = open_save_directory(parent, &[])?;
        let file = open_save_read(&anchored(&dir, name))?;
        let meta = file
            .metadata()
            .map_err(|_| "could not check the staged file".to_string())?;
        if meta.len() != item.size {
            return Err("a staged file is missing or has changed".into());
        }
        Ok(file)
    }

    fn digest(file: &mut fs::File, size: u64, control: &Control) -> Result<String, String> {
        let mut hash = Sha256::new();
        let mut buf = vec![0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            control.check()?;
            let n = file
                .read(&mut buf)
                .map_err(|_| "could not read a file to verify its SHA-256".to_string())?;
            if n == 0 {
                break;
            }
            let chunk = buf
                .get(..n)
                .ok_or_else(|| "could not read the file".to_string())?;
            total = total
                .checked_add(u64::try_from(n).map_err(|_| "could not read the file".to_string())?)
                .ok_or_else(|| "could not read the file".to_string())?;
            if total > size {
                return Err("the file size does not match the scanned file".into());
            }
            hash.update(chunk);
        }
        if total != size {
            return Err("the file size does not match the scanned file".into());
        }
        Ok(hash.finish())
    }

    struct Created {
        folders: Vec<String>,
        name: String,
        id: (u64, u64),
        directory: bool,
    }

    struct Transaction {
        root: fs::File,
        created: Vec<Created>,
        active: bool,
    }

    impl Transaction {
        fn rollback(&mut self) -> Result<(), String> {
            if !self.active {
                return Ok(());
            }
            self.active = false;
            let mut failed = false;
            for item in self.created.iter().rev() {
                let parent = match walk(&self.root, &item.folders) {
                    Ok(Some(dir)) => dir,
                    _ => {
                        failed = true;
                        continue;
                    }
                };
                let path = anchored(&parent, std::ffi::OsStr::new(&item.name));
                match fs::symlink_metadata(&path) {
                    Ok(meta) if identity(&meta) == item.id => {
                        let removed = if item.directory {
                            fs::remove_dir(&path)
                        } else {
                            fs::remove_file(&path)
                        };
                        if removed.is_err() {
                            failed = true;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    _ => failed = true,
                }
            }
            if failed {
                Err("some incomplete saved files could not be removed safely".into())
            } else {
                Ok(())
            }
        }
    }

    impl Drop for Transaction {
        fn drop(&mut self) {
            let _ = self.rollback();
        }
    }

    fn publish(
        request: &BatchRequest,
        directory: &Path,
        scanned: &[Scanned],
        control: &Control,
    ) -> Result<SavedSelection, String> {
        let blocked = forbidden(request, Some(directory))?;
        let root = open_save_directory(&request.destination, &blocked)?;
        preflight(&root, request, control)?;
        let root_id = identity(
            &root
                .metadata()
                .map_err(|_| "could not check the destination folder".to_string())?,
        );
        let mut tx = Transaction {
            root,
            created: Vec::new(),
            active: true,
        };
        let outcome = (|| -> Result<(), String> {
            for item in scanned {
                control.check()?;
                let (folders, name) = split_member(&item.member)?;
                let mut dir = tx
                    .root
                    .try_clone()
                    .map_err(|_| "could not open the destination folder".to_string())?;
                for (index, folder) in folders.iter().enumerate() {
                    let path = anchored(&dir, std::ffi::OsStr::new(folder));
                    match DirBuilder::new().mode(0o700).create(&path) {
                        Ok(()) => {
                            let meta = match fs::symlink_metadata(&path) {
                                Ok(meta) => meta,
                                Err(_) => {
                                    let _ = fs::remove_dir(&path);
                                    return Err("could not check a new destination folder".into());
                                }
                            };
                            tx.created.push(Created {
                                folders: folders.get(..index).unwrap_or(&[]).to_vec(),
                                name: folder.clone(),
                                id: identity(&meta),
                                directory: true,
                            });
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                        Err(_) => return Err("could not create a destination folder".into()),
                    }
                    dir = open_child(&dir, folder)?;
                    let meta = dir
                        .metadata()
                        .map_err(|_| "could not check the destination folder".to_string())?;
                    if blocked.contains(&identity(&meta)) {
                        return Err(
                            "choose a destination outside the temporary staging folder".into()
                        );
                    }
                }
                let target = anchored(&dir, std::ffi::OsStr::new(&name));
                let mut input = open_staged(directory, item)?;
                let mut output = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(SAVE_NOFOLLOW)
                    .open(&target)
                    .map_err(|e| {
                        if e.kind() == std::io::ErrorKind::AlreadyExists {
                            format!(
                                "{} already exists in the destination. Choose another folder.",
                                shown(&item.member)
                            )
                        } else {
                            "could not create the destination file".to_string()
                        }
                    })?;
                let created = match output.metadata() {
                    Ok(meta) => meta,
                    Err(_) => {
                        let _ = fs::remove_file(&target);
                        return Err("could not check the destination file".into());
                    }
                };
                tx.created.push(Created {
                    folders: folders.clone(),
                    name: name.clone(),
                    id: identity(&created),
                    directory: false,
                });
                let mut hash = Sha256::new();
                let mut buf = vec![0u8; 64 * 1024];
                let mut total = 0u64;
                loop {
                    control.check()?;
                    let n = input
                        .read(&mut buf)
                        .map_err(|_| "could not read the staged file".to_string())?;
                    if n == 0 {
                        break;
                    }
                    total = total.saturating_add(
                        u64::try_from(n)
                            .map_err(|_| "could not read the staged file".to_string())?,
                    );
                    if total > item.size {
                        return Err("a staged file changed after it was scanned".into());
                    }
                    let chunk = buf
                        .get(..n)
                        .ok_or_else(|| "could not read the staged file".to_string())?;
                    hash.update(chunk);
                    output.write_all(chunk).map_err(|_| {
                        "could not write the selected files to the destination".to_string()
                    })?;
                }
                if total != item.size || hash.finish() != item.sha256 {
                    return Err("a staged file changed after it was scanned".into());
                }
                output.sync_all().map_err(|_| {
                    "could not write the selected files to the destination".to_string()
                })?;
                drop(output);
                let mut saved = open_save_read(&target)?;
                let saved_meta = saved
                    .metadata()
                    .map_err(|_| "could not check the saved files".to_string())?;
                if identity(&saved_meta) != identity(&created)
                    || digest(&mut saved, item.size, control)? != item.sha256
                {
                    return Err("a saved file does not match the scanned file's SHA-256".into());
                }
            }
            check_archive(request)?;
            let current = open_save_directory(&request.destination, &blocked)?;
            let current_meta = current
                .metadata()
                .map_err(|_| "could not check the destination folder".to_string())?;
            if identity(&current_meta) != root_id {
                return Err("the destination folder changed while saving".into());
            }
            for created in &tx.created {
                let parent = walk(&tx.root, &created.folders)?
                    .ok_or_else(|| "the destination folder changed while saving".to_string())?;
                let meta =
                    fs::symlink_metadata(anchored(&parent, std::ffi::OsStr::new(&created.name)))
                        .map_err(|_| "the destination changed while saving".to_string())?;
                let kind = if created.directory {
                    meta.is_dir()
                } else {
                    meta.is_file()
                };
                if !kind || identity(&meta) != created.id {
                    return Err("the destination changed while saving".into());
                }
            }
            let mut state = control.lock();
            if state.cancelled {
                return Err(CANCELLED.into());
            }
            state.committed = true;
            tx.active = false;
            Ok(())
        })();
        match outcome {
            Ok(()) => Ok(SavedSelection {
                folder: request.destination.clone(),
                count: scanned.len(),
                warning: None,
            }),
            Err(mut reason) => {
                if let Err(e) = tx.rollback() {
                    reason = format!("{reason}; {e}");
                }
                Err(reason)
            }
        }
    }
}

impl ArchiveExtractPreview {
    /// Scan several members together and save all of them only if every member is clean.
    pub fn start_save_many(
        &self,
        indices: &[usize],
        destination: &Path,
    ) -> Result<many::SaveManyJob, String> {
        self.start_save_many_with_hook(indices, destination, Path::new(ARCHIVE_HOOK_SCRIPT))
    }

    /// Save several members using an explicitly supplied hook, for host-only tests.
    pub fn start_save_many_with_hook(
        &self,
        indices: &[usize],
        destination: &Path,
        hook: &Path,
    ) -> Result<many::SaveManyJob, String> {
        many::start_preview(self, indices, destination, hook)
    }
}

impl CompressedArchive {
    /// Scan several members together and save all of them only if every member is clean.
    pub fn start_save_many(
        &self,
        indices: &[usize],
        destination: &Path,
    ) -> Result<many::SaveManyJob, String> {
        many::start_compressed(self, indices, destination)
    }
}
// END saving several archive members
