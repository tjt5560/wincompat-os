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
        ArchiveExtractGate::Allowed { extracted_path, .. } => {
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
            Ok(ArchiveScanState::Clean {
                path: extracted_path,
                size: plan.size,
            })
        }
        ArchiveExtractGate::Blocked { reason } => {
            let detail = String::from_utf8_lossy(&err.bytes);
            let detail = detail.trim();
            if status.code() != Some(0) && !detail.is_empty() {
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
