// SPDX-License-Identifier: MPL-2.0
//! The Files window: address bar, back/forward/up, places, and a virtual column view of the
//! folder. File operations run on a worker thread, so the window stays responsive.
//!
//! File names are untrusted: they are shown with plain labels, cleaned like window titles.
//! Windows programs are only started through /usr/bin/wcos-open. No network access.

use std::cell::{Cell, RefCell};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Duration;

use gtk4 as gtk;
use gtk4::prelude::*;
use gtk4::{gdk, gio, glib};

use wcos_shell::address::{self, Locations};
use wcos_shell::events::{self, Action, Card};
use wcos_shell::fsops::{
    self, Answer, Cancel, Conflict, ConflictInfo, Control, Entry, Error, Outcome, Progress, SortBy,
    Trash, UndoStack,
};
use wcos_shell::settings;
use wcos_shell::text::clean;

const WCOS_OPEN: &str = "/usr/bin/wcos-open";
const APP_ID: &str = "org.wcos.Explorer";

/// Where the window is looking.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Place {
    Folder(PathBuf),
    Trash,
}

/// One row of the list.
#[derive(Clone, Debug)]
struct Row {
    name: String,
    size: String,
    size_bytes: u64,
    modified: String,
    modified_ts: i64,
    is_dir: bool,
    path: PathBuf,
    /// Name in the Recycle Bin, when showing it.
    trash_name: Option<OsString>,
    original: Option<PathBuf>,
}

/// Items remembered by Copy or Cut.
#[derive(Clone, Debug)]
struct Clipboard {
    paths: Vec<PathBuf>,
    cut: bool,
}

enum Job {
    Copy(Vec<PathBuf>, PathBuf),
    Move(Vec<PathBuf>, PathBuf),
    Rename(PathBuf, OsString, bool),
    NewFolder(PathBuf, OsString),
    Recycle(Vec<PathBuf>),
    DeleteForever(Vec<PathBuf>),
    Restore(Vec<OsString>),
    DeleteTrashForever(Vec<OsString>),
    EmptyTrash,
    Undo,
}

struct DoneMsg {
    kind: JobKind,
    result: Result<Outcome, Error>,
    partial: Option<fsops::Undo>,
    undo: UndoStack,
    /// Items a failed Recycle Bin move was for.
    paths: Vec<PathBuf>,
    /// The rename that was asked for, so a name conflict can offer Replace.
    rename: Option<(PathBuf, OsString)>,
}

enum Msg {
    Progress(Progress),
    Conflict(ConflictInfo, Sender<Answer>),
    Done(Box<DoneMsg>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum JobKind {
    Normal,
    Recycle,
    Undo,
}

pub struct Explorer {
    win: gtk::ApplicationWindow,
    address: gtk::Entry,
    search: gtk::SearchEntry,
    back: gtk::Button,
    forward: gtk::Button,
    up: gtk::Button,
    store: gio::ListStore,
    selection: gtk::MultiSelection,
    view: gtk::ColumnView,
    content_stack: gtk::Stack,
    empty_title: gtk::Label,
    empty_detail: gtk::Label,
    empty_action: gtk::Button,
    places: gtk::ListBox,
    status: gtk::Label,
    progress: gtk::ProgressBar,
    cancel_button: gtk::Button,
    progress_box: gtk::Box,

    place: RefCell<Place>,
    rows: RefCell<Vec<Row>>,
    history: RefCell<Vec<Place>>,
    future: RefCell<Vec<Place>>,
    clipboard: RefCell<Option<Clipboard>>,
    undo: RefCell<UndoStack>,
    trash: Option<Trash>,
    locations: Locations,
    home: PathBuf,

    busy: Cell<bool>,
    cancel: RefCell<Cancel>,
    rx: RefCell<Option<Receiver<Msg>>>,
    /// Answer channel while a conflict question is open.
    asking: RefCell<Option<Sender<Answer>>>,
    /// Paths whose move to the Recycle Bin failed because the disk is full.
    trash_full: RefCell<Vec<PathBuf>>,
    show_hidden: Cell<bool>,
    revealed_archive_file: RefCell<Option<PathBuf>>,
    menu_point: Cell<Option<(i32, i32)>>,
    name_items: RefCell<Vec<glib::object::WeakRef<gtk::ListItem>>>,
}

fn load_shell_settings() -> settings::Settings {
    let path = glib::user_config_dir().join("wcos").join("shell.conf");
    settings::load_from_path(&path).settings
}

fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["bytes", "KB", "MB", "GB", "TB"];
    if bytes < 1024 {
        return format!("{bytes} bytes");
    }
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    format!("{v:.1} {}", UNITS.get(i).copied().unwrap_or("TB"))
}

const MAX_MOUNTINFO_BYTES: u64 = 256 * 1024;
const MAX_MOUNTED_DRIVES: usize = 64;

/// Mounted file systems worth showing: real storage, not kernel bookkeeping.
fn mounted_drives() -> Vec<(String, PathBuf)> {
    use std::io::Read;
    let Ok(file) = fs::File::open("/proc/self/mountinfo") else {
        return Vec::new();
    };
    let mut buf = Vec::new();
    if file
        .take(MAX_MOUNTINFO_BYTES)
        .read_to_end(&mut buf)
        .is_err()
    {
        return Vec::new();
    }
    let Ok(text) = String::from_utf8(buf) else {
        return Vec::new();
    };
    parse_mountinfo(&text)
}

fn parse_mountinfo(text: &str) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    for line in text.lines() {
        if out.len() >= MAX_MOUNTED_DRIVES {
            break;
        }
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let fields: Vec<&str> = left.split(' ').collect();
        let Some(mount) = fields.get(4) else { continue };
        let fstype = right.split(' ').next().unwrap_or("");
        let mount = mount
            .replace("\\040", " ")
            .replace("\\011", "\t")
            .replace("\\134", "\\");
        let pseudo = matches!(
            fstype,
            "proc"
                | "sysfs"
                | "devtmpfs"
                | "devpts"
                | "tmpfs"
                | "cgroup"
                | "cgroup2"
                | "pstore"
                | "bpf"
                | "tracefs"
                | "debugfs"
                | "securityfs"
                | "configfs"
                | "fusectl"
                | "mqueue"
                | "hugetlbfs"
                | "autofs"
                | "binfmt_misc"
                | "efivarfs"
                | "ramfs"
                | "nsfs"
                | "overlay"
        ) && mount != "/";
        let vfs = format!("/{}", mount.trim_start_matches('/'));
        if pseudo
            || mount.is_empty()
            || mount.contains('\0')
            || mount.chars().any(|c| c.is_control())
            || Path::new(&mount)
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            || mount.replace('\\', "/").split('/').any(|seg| seg == "..")
            || vfs.starts_with("/proc")
            || vfs.starts_with("/sys")
            || vfs.starts_with("/dev")
        {
            continue;
        }
        if mount == "/" {
            out.push(("This computer (/)".to_string(), PathBuf::from("/")));
        } else if mount.starts_with("/media/")
            || mount.starts_with("/mnt/")
            || mount.starts_with("/run/media/")
        {
            let name = Path::new(&mount)
                .file_name()
                .map(|n| clean(&n.to_string_lossy(), 60))
                .unwrap_or_default();
            out.push((format!("Drive {name}"), PathBuf::from(&mount)));
        }
    }
    out
}

fn button(label: &str, tip: &str) -> gtk::Button {
    let b = gtk::Button::with_label(label);
    b.set_tooltip_text(Some(tip));
    b
}

struct ArchiveScanUi {
    preview: Rc<wcos_shell::files_tabs_archive::ArchiveExtractPreview>,
    list: gtk::ListBox,
    member_rows: Vec<(gtk::ListBoxRow, usize)>,
    member_search: gtk::Entry,
    member_search_status: gtk::Label,
    clearing_search_selection: Cell<bool>,
    command: gtk::Label,
    status: gtk::Label,
    staged: gtk::Label,
    scan: gtk::Button,
    cancel: gtk::Button,
    job: RefCell<Option<wcos_shell::files_tabs_archive::archive_extract::ArchiveScanJob>>,
    closed: Cell<bool>,
    explorer: std::rc::Weak<Explorer>,
    reveal: gtk::Button,
    revealed: RefCell<Option<RevealedArchive>>,
    dialog: glib::object::WeakRef<gtk::Window>,
    save: gtk::Button,
    save_status: gtk::Label,
    show_saved: gtk::Button,
    save_dialog: RefCell<Option<gtk::Window>>,
    saving: RefCell<Option<wcos_shell::files_tabs_archive::archive_extract::ArchiveSaveCopy>>,
    rendered: RefCell<Option<wcos_shell::files_tabs_archive::archive_extract::ArchiveScanState>>,
}

struct RevealedArchive {
    root: PathBuf,
    previous: Place,
}

struct ArchiveSaveBrowser {
    folder: gtk::Entry,
    folders: gtk::Box,
    message: gtk::Label,
}

impl ArchiveSaveBrowser {
    fn load(self: &Rc<Self>, path: &Path) {
        self.folder.set_text(&path.to_string_lossy());
        while let Some(child) = self.folders.first_child() {
            self.folders.remove(&child);
        }
        self.message.set_text("");
        let entries = match fs::read_dir(path) {
            Ok(entries) if path.is_absolute() => entries,
            _ => {
                self.message.set_text(
                    "This folder cannot be shown. Enter an existing absolute folder path.",
                );
                return;
            }
        };
        let mut dirs = Vec::new();
        for entry in entries.flatten() {
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if !kind.is_dir() || kind.is_symlink() {
                continue;
            }
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if name.starts_with('.') {
                continue;
            }
            dirs.push((name.to_string(), entry.path()));
        }
        dirs.sort_by(|a, b| a.0.to_lowercase().cmp(&b.0.to_lowercase()));
        for (name, dir) in dirs.into_iter().take(500) {
            let button = gtk::Button::with_label(&clean(&name, 255));
            button.set_has_frame(false);
            if let Some(label) = button.child().and_downcast::<gtk::Label>() {
                label.set_xalign(0.0);
            }
            let weak = Rc::downgrade(self);
            button.connect_clicked(move |_| {
                if let Some(browser) = weak.upgrade() {
                    browser.load(&dir);
                }
            });
            self.folders.append(&button);
        }
    }
}

fn archive_saved_display(path: &Path) -> String {
    let shown = wcos_shell::files_tabs_archive::archive_extract::display_path(path);
    if path.starts_with("/home") || path.starts_with("/root") {
        if let Some(rest) = shown.strip_prefix("/<user-dir>") {
            if rest.is_empty() || rest.starts_with('/') {
                return format!("~{rest}");
            }
        }
    }
    shown
}

fn archive_save_label(text: &str) -> gtk::Label {
    let label = gtk::Label::new(Some(text));
    label.set_use_markup(false);
    label.set_xalign(0.0);
    label.set_wrap(true);
    label.set_wrap_mode(gtk::pango::WrapMode::WordChar);
    label
}

impl ArchiveScanUi {
    fn dismiss_save_dialog(&self) {
        let dialog = self.save_dialog.borrow_mut().take();
        if let Some(dialog) = dialog {
            dialog.destroy();
        }
    }

    fn set_save_status(&self, text: &str) {
        self.save_status.set_text(text);
        self.save_status.set_visible(!text.is_empty());
    }

    fn poll_save(&self) {
        let result = {
            let saving = self.saving.borrow();
            match saving.as_ref() {
                Some(save) => save.poll(),
                None => return,
            }
        };
        let Some(result) = result else {
            return;
        };
        *self.saving.borrow_mut() = None;
        match result {
            Ok(path) => {
                self.set_save_status(&format!(
                    "Saved a verified copy to {}. It has not been opened.",
                    archive_saved_display(&path)
                ));
                if let Some(explorer) = self.explorer.upgrade() {
                    let current = explorer.current_folder();
                    if current.as_deref().is_some() && current.as_deref() == path.parent() {
                        let selected: Vec<PathBuf> =
                            explorer.selected().into_iter().map(|r| r.path).collect();
                        explorer.reload();
                        for pos in 0..explorer.selection.n_items() {
                            if explorer
                                .row_at(pos)
                                .is_some_and(|r| selected.contains(&r.path))
                            {
                                explorer.selection.select_item(pos, false);
                            }
                        }
                    }
                }
            }
            Err(reason) => {
                self.set_save_status(&format!(
                    "Copy not saved: {}",
                    clean(&wcos_shell::text::scrub_user_path(&reason), 500)
                ));
            }
        }
    }

    fn choose_save_destination(self: &Rc<Self>) {
        use wcos_shell::files_tabs_archive::archive_extract::{save_destination, ArchiveScanState};
        if self.closed.get() || self.saving.borrow().is_some() {
            return;
        }
        if let Some(existing) = self.save_dialog.borrow().as_ref() {
            existing.present();
            return;
        }
        let target = {
            let job = self.job.borrow();
            match job.as_ref() {
                Some(job) => job.reveal_target(),
                None => Err("only a clean staged file can be saved".into()),
            }
        };
        let target = match target {
            Ok(t) => t,
            Err(reason) => {
                self.refresh();
                self.set_save_status(&format!(
                    "Copy not saved: {}",
                    clean(&wcos_shell::text::scrub_user_path(&reason), 500)
                ));
                return;
            }
        };
        let Some(parent) = self.dialog.upgrade() else {
            return;
        };
        let chooser = gtk::Window::builder()
            .transient_for(&parent)
            .destroy_with_parent(true)
            .modal(false)
            .title("Save a copy")
            .default_width(560)
            .default_height(480)
            .build();
        chooser.add_css_class("wcos-files");
        let root = gtk::Box::new(gtk::Orientation::Vertical, 10);
        root.set_margin_top(14);
        root.set_margin_bottom(14);
        root.set_margin_start(14);
        root.set_margin_end(14);
        root.append(&archive_save_label(
            "Choose a folder and a new file name. Existing files are never replaced.",
        ));
        root.append(&archive_save_label("Destination folder"));
        let folder = gtk::Entry::new();
        folder.set_hexpand(true);
        folder.update_property(&[gtk::accessible::Property::Label("Destination folder")]);
        let up = gtk::Button::with_label("Up one folder");
        let folder_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        folder_row.append(&folder);
        folder_row.append(&up);
        root.append(&folder_row);

        let folders = gtk::Box::new(gtk::Orientation::Vertical, 2);
        let scroll = gtk::ScrolledWindow::new();
        scroll.set_hscrollbar_policy(gtk::PolicyType::Never);
        scroll.set_vexpand(true);
        scroll.set_child(Some(&folders));
        root.append(&scroll);

        root.append(&archive_save_label("File name"));
        let name = gtk::Entry::new();
        name.update_property(&[gtk::accessible::Property::Label("File name")]);
        name.set_text(
            &target
                .path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
        );
        root.append(&name);
        let message = archive_save_label("");
        root.append(&message);

        let buttons = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        buttons.set_halign(gtk::Align::End);
        let cancel = gtk::Button::with_label("Cancel");
        let confirm = gtk::Button::with_label("Save copy");
        confirm.add_css_class("wcos-action");
        buttons.append(&cancel);
        buttons.append(&confirm);
        root.append(&buttons);
        chooser.set_child(Some(&root));

        let browser = Rc::new(ArchiveSaveBrowser {
            folder: folder.clone(),
            folders,
            message: message.clone(),
        });
        let initial = self
            .preview
            .original_archive_folder()
            .or_else(|| self.explorer.upgrade().map(|e| e.home.clone()))
            .unwrap_or_default();
        browser.load(&initial);

        let b = browser.clone();
        up.connect_clicked(move |_| {
            let current = PathBuf::from(b.folder.text().as_str());
            if let Some(parent) = current.parent() {
                b.load(parent);
            }
        });
        let b = browser.clone();
        folder.connect_activate(move |entry| {
            b.load(Path::new(entry.text().as_str()));
        });

        let weak = Rc::downgrade(self);
        cancel.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.dismiss_save_dialog();
            }
        });

        let weak = Rc::downgrade(self);
        let source = target.path.clone();
        confirm.connect_clicked(move |_| {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            if ui.closed.get() || ui.saving.borrow().is_some() {
                return;
            }
            let destination = match save_destination(
                Path::new(folder.text().as_str()),
                name.text().as_str(),
            ) {
                Ok(path) => path,
                Err(reason) => {
                    message.set_text(&clean(&reason, 500));
                    return;
                }
            };
            let started = {
                let job = ui.job.borrow();
                match job.as_ref() {
                    Some(job)
                        if matches!(job.state(), ArchiveScanState::Clean { ref path, .. } if path == &source) =>
                    {
                        job.start_save_copy(&destination)
                    }
                    _ => Err("only a clean staged file can be saved".into()),
                }
            };
            match started {
                Ok(save) => {
                    *ui.saving.borrow_mut() = Some(save);
                    ui.dismiss_save_dialog();
                    ui.set_save_status("Saving and verifying the copy…");
                    ui.refresh();
                }
                Err(reason) => {
                    message.set_text(&format!(
                        "Copy not saved: {}",
                        clean(&wcos_shell::text::scrub_user_path(&reason), 500)
                    ));
                    ui.refresh();
                }
            }
        });

        let weak = Rc::downgrade(self);
        chooser.connect_destroy(move |window| {
            if let Some(ui) = weak.upgrade() {
                let same = ui
                    .save_dialog
                    .borrow()
                    .as_ref()
                    .is_some_and(|d| d == window);
                if same {
                    *ui.save_dialog.borrow_mut() = None;
                }
            }
        });
        *self.save_dialog.borrow_mut() = Some(chooser.clone());
        chooser.present();
    }
}

impl ArchiveScanUi {
    fn show_in_folder(&self) {
        if self.closed.get() {
            return;
        }
        let target = {
            let job = self.job.borrow();
            match job.as_ref() {
                Some(job) => job.reveal_target(),
                None => Err("only a clean staged file can be shown in its folder".into()),
            }
        };
        let target = match target {
            Ok(t) => t,
            Err(reason) => {
                self.leave_removed_folder(true);
                self.refresh();
                if !matches!(
                    self.job.borrow().as_ref().map(|j| j.state()),
                    Some(
                        wcos_shell::files_tabs_archive::archive_extract::ArchiveScanState::Blocked(
                            _
                        )
                    )
                ) {
                    self.status.set_text(&Self::blocked(&reason));
                }
                return;
            }
        };
        let Some(explorer) = self.explorer.upgrade() else {
            return;
        };
        let current = explorer.place.borrow().clone();
        let previous = {
            let revealed = self.revealed.borrow();
            match revealed.as_ref() {
                Some(r) if matches!(&current, Place::Folder(p) if p.starts_with(&r.root)) => {
                    r.previous.clone()
                }
                _ => current,
            }
        };
        *explorer.revealed_archive_file.borrow_mut() = Some(target.path.clone());
        explorer.go(Place::Folder(target.folder), true);
        *self.revealed.borrow_mut() = Some(RevealedArchive {
            root: target.root,
            previous,
        });
        let position = (0..explorer.selection.n_items()).find(|pos| {
            explorer
                .row_at(*pos)
                .is_some_and(|r| r.path == target.path && !r.is_dir)
        });
        match position {
            Some(pos) => {
                explorer.selection.select_item(pos, true);
                explorer
                    .view
                    .scroll_to(pos, None, gtk::ListScrollFlags::NONE, None);
                explorer.say(&format!(
                    "Showing temporary staged file \"{}\". It has not been opened.",
                    clean(
                        &target
                            .path
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_default(),
                        200
                    )
                ));
            }
            None => {
                explorer.say("The staged file could not be shown in this folder.");
                self.status
                    .set_text("Blocked: the staged file could not be shown in Files.");
                if let Some(job) = self.job.borrow().as_ref() {
                    job.cancel();
                }
                self.leave_removed_folder(true);
                self.refresh();
                return;
            }
        }
        explorer.win.present();
    }

    fn update_show_saved(&self) {
        let available = self
            .job
            .borrow()
            .as_ref()
            .is_some_and(|job| job.has_saved_copy());
        self.show_saved.set_visible(available);
        self.show_saved.set_sensitive(available);
    }

    /// Reveal and select the saved copy in Files without opening it.
    fn show_saved_copy(&self) {
        if self.closed.get() {
            return;
        }
        let Some(explorer) = self.explorer.upgrade() else {
            return;
        };
        let unavailable = "The saved copy is unavailable. It may have been moved or removed.";
        let target = {
            let job = self.job.borrow();
            match job.as_ref() {
                Some(job) => job.saved_copy_target(),
                None => Err(unavailable.to_string()),
            }
        };
        let (path, folder) = match target {
            Ok(target) => target,
            Err(_) => {
                self.set_save_status(unavailable);
                return;
            }
        };
        let listed = fsops::list_dir(&folder).is_ok_and(|entries| {
            entries
                .iter()
                .any(|e| e.path == path && !e.is_dir && !e.is_symlink)
        });
        if !listed {
            self.set_save_status(unavailable);
            return;
        }

        let previous = explorer.place.borrow().clone();
        let history = explorer.history.borrow().clone();
        let future = explorer.future.borrow().clone();
        let search = explorer.search.text().to_string();
        let selected: Vec<PathBuf> = explorer.selected().into_iter().map(|r| r.path).collect();
        let hidden = explorer.revealed_archive_file.borrow().clone();

        *explorer.revealed_archive_file.borrow_mut() = Some(path.clone());
        explorer.go(Place::Folder(folder), true);
        let still_available = self
            .job
            .borrow()
            .as_ref()
            .is_some_and(|job| job.saved_copy_target().is_ok());
        let position = (0..explorer.selection.n_items()).find(|pos| {
            explorer
                .row_at(*pos)
                .is_some_and(|r| r.path == path && !r.is_dir)
        });
        match position {
            Some(pos) if still_available => {
                explorer.selection.select_item(pos, true);
                explorer
                    .view
                    .scroll_to(pos, None, gtk::ListScrollFlags::NONE, None);
                let message = format!(
                    "Showing saved copy \"{}\". It has not been opened.",
                    clean(
                        &path
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_default(),
                        200
                    )
                );
                explorer.say(&message);
                self.set_save_status(&message);
                explorer.win.present();
            }
            _ => {
                *explorer.revealed_archive_file.borrow_mut() = hidden;
                *explorer.history.borrow_mut() = history;
                *explorer.future.borrow_mut() = future;
                explorer.go(previous, false);
                explorer.search.set_text(&search);
                for pos in 0..explorer.selection.n_items() {
                    if explorer
                        .row_at(pos)
                        .is_some_and(|r| selected.contains(&r.path))
                    {
                        explorer.selection.select_item(pos, false);
                    }
                }
                self.set_save_status(unavailable);
            }
        }
    }

    /// Leave the temporary folder once its staged file is no longer available.
    fn leave_removed_folder(&self, force: bool) {
        use wcos_shell::files_tabs_archive::archive_extract::ArchiveScanState;
        if self.revealed.borrow().is_none() {
            return;
        }
        if !force {
            let clean = self
                .job
                .borrow()
                .as_ref()
                .is_some_and(|j| matches!(j.state(), ArchiveScanState::Clean { .. }));
            if clean {
                return;
            }
        }
        let Some(revealed) = self.revealed.borrow_mut().take() else {
            return;
        };
        let Some(explorer) = self.explorer.upgrade() else {
            return;
        };
        let inside =
            |place: &Place| matches!(place, Place::Folder(p) if p.starts_with(&revealed.root));
        let clear_hidden = explorer
            .revealed_archive_file
            .borrow()
            .as_ref()
            .is_some_and(|p| p.starts_with(&revealed.root));
        if clear_hidden {
            *explorer.revealed_archive_file.borrow_mut() = None;
        }
        explorer.history.borrow_mut().retain(|p| !inside(p));
        explorer.future.borrow_mut().retain(|p| !inside(p));
        let current = explorer.place.borrow().clone();
        if inside(&current) {
            let destination = match revealed.previous {
                Place::Folder(ref p) if !p.is_dir() => Place::Folder(explorer.home.clone()),
                other => other,
            };
            explorer.go(destination, false);
            explorer.say("The temporary staged file was removed.");
        } else {
            explorer
                .back
                .set_sensitive(!explorer.history.borrow().is_empty());
            explorer
                .forward
                .set_sensitive(!explorer.future.borrow().is_empty());
        }
    }

    // BEGIN archive member selection
    fn selected(&self) -> Option<usize> {
        let row = self.list.selected_row()?;
        self.member_rows
            .iter()
            .find(|(member, _)| *member == row && member.get_visible())
            .map(|(_, original)| *original)
    }

    fn filter_members(&self, query: &str) {
        if self.closed.get() || !self.list.is_sensitive() {
            return;
        }
        let needle = query.trim().to_lowercase();
        if let Some(row) = self.list.selected_row() {
            let keep = self
                .member_rows
                .iter()
                .find(|(member, _)| *member == row)
                .and_then(|(_, original)| self.preview.entries().get(*original))
                .is_some_and(|entry| archive_member_matches(&entry.name, &needle));
            if !keep {
                self.clearing_search_selection.set(true);
                self.list.unselect_all();
                self.clearing_search_selection.set(false);
                self.scan.set_sensitive(false);
            }
        }
        let mut matched = 0usize;
        for (row, original) in &self.member_rows {
            let visible = self
                .preview
                .entries()
                .get(*original)
                .is_some_and(|entry| archive_member_matches(&entry.name, &needle));
            row.set_visible(visible);
            if visible {
                matched = matched.saturating_add(1);
            }
        }
        self.member_search_status
            .set_visible(matched == 0 && !needle.is_empty());
        self.refresh();
    }
    // END archive member selection

    fn show_selection(&self) {
        let item = self.preview.select(self.selected().unwrap_or(usize::MAX));
        self.command
            .set_text(item.command.as_deref().unwrap_or("No command planned."));
        self.status.set_text(&item.status);
        self.staged.set_text("");
        self.staged.set_visible(false);
    }

    fn blocked(reason: &str) -> String {
        format!(
            "Blocked: {}",
            clean(
                &wcos_shell::text::scrub_user_path(
                    reason.strip_prefix("blocked by ").unwrap_or(reason)
                ),
                500
            )
        )
    }

    fn refresh(&self) {
        use wcos_shell::files_tabs_archive::archive_extract::{display_path, ArchiveScanState};
        if self.closed.get() {
            return;
        }
        self.poll_save();
        self.update_show_saved();
        self.leave_removed_folder(false);
        let current = {
            let job = self.job.borrow();
            job.as_ref()
                .map(|j| (j.state(), j.command(), j.has_staged_files()))
        };
        let Some((state, command, has_files)) = current else {
            self.reveal.set_sensitive(false);
            self.save.set_sensitive(false);
            self.dismiss_save_dialog();
            self.list.set_sensitive(true);
            self.member_search.set_sensitive(true);
            self.scan.set_sensitive(self.selected().is_some());
            self.cancel.set_sensitive(false);
            return;
        };
        if let Some(command) = command {
            if self.command.text().as_str() != command {
                self.command.set_text(&command);
            }
        }
        let busy = matches!(
            state,
            ArchiveScanState::Running | ArchiveScanState::Cancelling
        );
        let saving = self.saving.borrow().is_some();
        let clean_state = matches!(state, ArchiveScanState::Clean { .. });
        self.reveal.set_sensitive(clean_state);
        self.save.set_sensitive(clean_state && !saving);
        if !clean_state {
            self.dismiss_save_dialog();
        }
        self.list.set_sensitive(!busy && !saving);
        self.member_search.set_sensitive(!busy && !saving);
        let replaceable = !has_files || matches!(state, ArchiveScanState::Clean { .. });
        self.scan
            .set_sensitive(!busy && !saving && replaceable && self.selected().is_some());
        self.cancel.set_sensitive(
            matches!(
                state,
                ArchiveScanState::Running | ArchiveScanState::Clean { .. }
            ) || (!busy && has_files),
        );
        if self.rendered.borrow().as_ref() == Some(&state) {
            return;
        }
        self.staged.set_text("");
        self.staged.set_visible(false);
        match &state {
            ArchiveScanState::Running => {
                let name = self
                    .selected()
                    .and_then(|i| self.preview.entries().get(i))
                    .map(|e| clean(&e.name, 1024))
                    .unwrap_or_default();
                self.status.set_text(&format!(
                    "Scanning and extracting {name}. This member remains blocked until the scan is clean."
                ));
            }
            ArchiveScanState::Cancelling => {
                self.status
                    .set_text("Blocked: cancelling extraction and removing staged files.");
            }
            ArchiveScanState::Clean { path, .. } => {
                self.status
                    .set_text("Clean: the scan passed. The extracted file has not been opened.");
                self.staged.set_text(&format!(
                    "Staged file: {}\nThis temporary file is removed when you cancel or close this window.",
                    display_path(path)
                ));
                self.staged.set_visible(true);
            }
            ArchiveScanState::Blocked(reason) => {
                self.status.set_text(&Self::blocked(reason));
            }
            ArchiveScanState::Cancelled => {
                self.status
                    .set_text("Blocked: extraction cancelled. The staged files were removed.");
            }
        }
        *self.rendered.borrow_mut() = Some(state);
    }

    /// Discard the previous job. Returns false if its files could not be removed yet.
    fn discard(&self) -> bool {
        use wcos_shell::files_tabs_archive::archive_extract::ArchiveScanState;
        let mut job = self.job.borrow_mut();
        if let Some(previous) = job.as_ref() {
            previous.cancel();
            let state = previous.state();
            if matches!(
                state,
                ArchiveScanState::Running | ArchiveScanState::Cancelling
            ) || previous.has_staged_files()
            {
                drop(job);
                self.refresh();
                return false;
            }
        }
        *job = None;
        *self.rendered.borrow_mut() = None;
        drop(job);
        self.dismiss_save_dialog();
        self.set_save_status("");
        self.update_show_saved();
        self.leave_removed_folder(true);
        true
    }

    fn start(&self) {
        if self.closed.get() {
            return;
        }
        let Some(index) = self.selected() else {
            self.status
                .set_text("Blocked: no archive member is selected.");
            return;
        };
        if !self.discard() {
            return;
        }
        self.show_selection();
        match self.preview.start_scan_extract(index) {
            Ok(job) => {
                *self.job.borrow_mut() = Some(job);
                self.refresh();
            }
            Err(reason) => {
                self.status.set_text(&Self::blocked(&reason));
                self.refresh();
            }
        }
    }

    fn close(&self) -> bool {
        use wcos_shell::files_tabs_archive::archive_extract::ArchiveScanState;
        if let Some(job) = self.job.borrow().as_ref() {
            job.cancel();
            if let ArchiveScanState::Blocked(reason) = job.state() {
                if job.has_staged_files() {
                    self.staged.set_text("");
                    self.staged.set_visible(false);
                    self.status.set_text(&Self::blocked(&reason));
                    return false;
                }
            }
        }
        self.dismiss_save_dialog();
        self.leave_removed_folder(true);
        self.closed.set(true);
        self.staged.set_text("");
        self.staged.set_visible(false);
        true
    }
}

// BEGIN archive member matching
fn archive_member_matches(name: &str, needle: &str) -> bool {
    needle.is_empty() || name.to_lowercase().contains(needle)
}
// END archive member matching

// BEGIN archive member sorting
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ArchiveMemberSort {
    Archive,
    Name,
    Size,
}

struct ArchiveMemberSortKey {
    lowercase: String,
    name: String,
    size: u64,
    original: usize,
}

fn compare_archive_members(
    a: &ArchiveMemberSortKey,
    b: &ArchiveMemberSortKey,
    sort: ArchiveMemberSort,
) -> std::cmp::Ordering {
    let by_name = || {
        a.lowercase
            .cmp(&b.lowercase)
            .then_with(|| a.name.cmp(&b.name))
    };
    let primary = match sort {
        ArchiveMemberSort::Archive => std::cmp::Ordering::Equal,
        ArchiveMemberSort::Name => by_name(),
        ArchiveMemberSort::Size => a.size.cmp(&b.size).then_with(by_name),
    };
    primary.then_with(|| a.original.cmp(&b.original))
}
// END archive member sorting

fn attach_archive_scan(
    explorer: &Rc<Explorer>,
    dialog: &gtk::Window,
    root: &gtk::Box,
    preview: Rc<wcos_shell::files_tabs_archive::ArchiveExtractPreview>,
    list: &gtk::ListBox,
    command: &gtk::Label,
    status: &gtk::Label,
) {
    let parent = &explorer.win;
    let staged = gtk::Label::new(None);
    staged.set_use_markup(false);
    staged.set_xalign(0.0);
    staged.set_wrap(true);
    staged.set_wrap_mode(gtk::pango::WrapMode::WordChar);
    staged.set_selectable(true);
    staged.set_visible(false);
    root.append(&staged);

    let scan = gtk::Button::with_label("Scan and extract");
    scan.add_css_class("wcos-action");
    let cancel = gtk::Button::with_label("Cancel extraction");
    let reveal = gtk::Button::with_label("Show in folder");
    reveal.set_sensitive(false);
    let save = gtk::Button::with_label("Save a copy");
    save.set_sensitive(false);
    let save_status = archive_save_label("");
    save_status.set_visible(false);
    root.append(&save_status);
    let show_saved = gtk::Button::with_label("Show saved copy");
    show_saved.set_halign(gtk::Align::Start);
    show_saved.set_sensitive(false);
    show_saved.set_visible(false);
    root.append(&show_saved);
    let actions = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    actions.append(&scan);
    actions.append(&reveal);
    actions.append(&save);
    actions.append(&cancel);
    root.append(&actions);
    let save_many = gtk::Button::with_label("Save several files…");
    save_many.set_halign(gtk::Align::Start);
    root.append(&save_many);
    {
        let explorer = Rc::downgrade(explorer);
        let parent = dialog.downgrade();
        let preview = preview.clone();
        let opened: RefCell<Option<glib::object::WeakRef<gtk::Window>>> = RefCell::new(None);
        save_many.connect_clicked(move |_| {
            if let Some(window) = opened.borrow().as_ref().and_then(|w| w.upgrade()) {
                if window.is_visible() {
                    window.present();
                    return;
                }
            }
            if let (Some(explorer), Some(parent)) = (explorer.upgrade(), parent.upgrade()) {
                let window = open_archive_many(
                    &explorer,
                    &parent,
                    ArchiveManySource::Preview(preview.clone()),
                );
                *opened.borrow_mut() = Some(window.downgrade());
            }
        });
    }

    // BEGIN archive member search controls
    let member_search = gtk::Entry::new();
    member_search.set_hexpand(true);
    member_search.set_focusable(true);
    member_search.set_can_focus(true);
    member_search.set_placeholder_text(Some("Member name"));
    member_search.update_property(&[gtk::accessible::Property::Label(
        "Search archive members (Ctrl+F)",
    )]);
    let member_search_label = archive_save_label("Search archive members (Ctrl+F)");
    member_search_label.set_mnemonic_widget(Some(&member_search));
    let member_search_status = archive_save_label(
        "No archive members match your search. Clear the search to show all members.",
    );
    member_search_status.set_visible(false);
    let member_search_box = gtk::Box::new(gtk::Orientation::Vertical, 4);
    member_search_box.append(&member_search_label);
    member_search_box.append(&member_search);
    member_search_box.append(&member_search_status);
    let mut list_container: gtk::Widget = list.clone().upcast();
    while let Some(parent) = list_container.parent() {
        if parent == *root.upcast_ref::<gtk::Widget>() {
            break;
        }
        list_container = parent;
    }
    root.insert_child_after(&member_search_box, list_container.prev_sibling().as_ref());

    let mut member_rows = Vec::new();
    for original in 0..preview.entries().len() {
        if let Some(row) = i32::try_from(original)
            .ok()
            .and_then(|i| list.row_at_index(i))
        {
            member_rows.push((row, original));
        }
    }
    // END archive member search controls

    let ui = Rc::new(ArchiveScanUi {
        preview,
        list: list.clone(),
        member_rows,
        member_search: member_search.clone(),
        member_search_status,
        clearing_search_selection: Cell::new(false),
        command: command.clone(),
        status: status.clone(),
        staged,
        scan: scan.clone(),
        cancel: cancel.clone(),
        job: RefCell::new(None),
        closed: Cell::new(false),
        explorer: Rc::downgrade(explorer),
        reveal: reveal.clone(),
        revealed: RefCell::new(None),
        dialog: dialog.downgrade(),
        save: save.clone(),
        save_status,
        show_saved: show_saved.clone(),
        save_dialog: RefCell::new(None),
        saving: RefCell::new(None),
        rendered: RefCell::new(None),
    });

    let weak = Rc::downgrade(&ui);
    list.connect_row_selected(move |_, _| {
        if let Some(ui) = weak.upgrade() {
            if ui.closed.get() {
                return;
            }
            // Searching only changes the view. Keep any previous extraction
            // until the user selects another member or cancels it.
            if ui.clearing_search_selection.get() {
                if ui.job.borrow().is_none() {
                    ui.show_selection();
                }
                ui.refresh();
                return;
            }
            if ui.discard() {
                ui.show_selection();
            }
            ui.refresh();
        }
    });
    // BEGIN archive member sort controls
    let sort_mode = Rc::new(Cell::new(ArchiveMemberSort::Archive));
    let sort_row = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    let sort_label = archive_save_label("Sort by:");
    sort_label.set_wrap(false);
    sort_row.set_margin_top(4);
    sort_row.set_margin_bottom(4);
    sort_row.append(&sort_label);
    let mut sort_buttons: Vec<gtk::ToggleButton> = Vec::new();
    for (mode, text, description) in [
        (
            ArchiveMemberSort::Archive,
            "Archive order",
            "Show archive members in their original order",
        ),
        (
            ArchiveMemberSort::Name,
            "Name",
            "Sort archive members by name, from A to Z",
        ),
        (
            ArchiveMemberSort::Size,
            "Size",
            "Sort archive members by size, smallest first",
        ),
    ] {
        let button = gtk::ToggleButton::with_label(text);
        button.set_focusable(true);
        button.set_can_focus(true);
        button.set_tooltip_text(Some(description));
        button.update_property(&[gtk::accessible::Property::Description(description)]);
        if let Some(first) = sort_buttons.first() {
            button.set_group(Some(first));
        } else {
            button.set_active(true);
            button.add_css_class("wcos-filter-active");
        }
        let mode_state = sort_mode.clone();
        let weak = Rc::downgrade(&ui);
        button.connect_toggled(move |button| {
            if !button.is_active() {
                button.remove_css_class("wcos-filter-active");
                return;
            }
            button.add_css_class("wcos-filter-active");
            let Some(ui) = weak.upgrade() else {
                return;
            };
            if ui.closed.get() {
                return;
            }
            mode_state.set(mode);
            let previous = ui.list.selected_row();
            ui.clearing_search_selection.set(true);
            ui.list.invalidate_sort();
            if ui.list.selected_row() != previous {
                ui.list.select_row(previous.as_ref());
            }
            ui.clearing_search_selection.set(false);
            ui.refresh();
        });
        sort_row.append(&button);
        sort_buttons.push(button);
    }
    member_search_box.insert_child_after(&sort_row, Some(&member_search));

    // Record the original entry on each row so sorting does not search the
    // whole list for every comparison.
    for (row, original) in &ui.member_rows {
        row.set_widget_name(&format!("archive-member-{original}"));
    }
    let sort_keys: Vec<ArchiveMemberSortKey> = ui
        .preview
        .entries()
        .iter()
        .enumerate()
        .map(|(original, entry)| ArchiveMemberSortKey {
            lowercase: entry.name.to_lowercase(),
            name: entry.name.clone(),
            size: entry.size,
            original,
        })
        .collect();
    list.set_sort_func(move |a, b| {
        let key = |row: &gtk::ListBoxRow| {
            let name = row.widget_name();
            let original = name
                .strip_prefix("archive-member-")?
                .parse::<usize>()
                .ok()?;
            sort_keys.get(original)
        };
        match (key(a), key(b)) {
            (Some(a), Some(b)) => compare_archive_members(a, b, sort_mode.get()).into(),
            (Some(_), None) => gtk::Ordering::Smaller,
            (None, Some(_)) => gtk::Ordering::Larger,
            (None, None) => gtk::Ordering::Equal,
        }
    });
    // END archive member sort controls

    let weak = Rc::downgrade(&ui);
    member_search.connect_changed(move |entry| {
        if let Some(ui) = weak.upgrade() {
            ui.filter_members(entry.text().as_str());
        }
    });

    let find = gtk::EventControllerKey::new();
    find.set_propagation_phase(gtk::PropagationPhase::Capture);
    let weak = Rc::downgrade(&ui);
    find.connect_key_pressed(move |_, key, _, modifiers| {
        let ctrl = modifiers.contains(gdk::ModifierType::CONTROL_MASK);
        let other = modifiers.intersects(
            gdk::ModifierType::ALT_MASK
                | gdk::ModifierType::SHIFT_MASK
                | gdk::ModifierType::SUPER_MASK,
        );
        if ctrl && !other && (key == gdk::Key::f || key == gdk::Key::F) {
            if let Some(ui) = weak.upgrade() {
                if !ui.closed.get() && ui.member_search.is_sensitive() {
                    ui.member_search.grab_focus();
                    ui.member_search.select_region(0, -1);
                    return glib::Propagation::Stop;
                }
            }
        }
        glib::Propagation::Proceed
    });
    dialog.add_controller(find);

    let navigate = gtk::EventControllerKey::new();
    let weak = Rc::downgrade(&ui);
    navigate.connect_key_pressed(move |_, key, _, modifiers| {
        let modifiers = modifiers
            & (gdk::ModifierType::CONTROL_MASK
                | gdk::ModifierType::ALT_MASK
                | gdk::ModifierType::SHIFT_MASK
                | gdk::ModifierType::SUPER_MASK);
        if key == gdk::Key::Down && modifiers.is_empty() {
            if let Some(ui) = weak.upgrade() {
                if !ui.closed.get() && ui.list.is_sensitive() {
                    let target = ui
                        .selected()
                        .and_then(|selected| {
                            ui.member_rows
                                .iter()
                                .find(|(_, original)| *original == selected)
                        })
                        .or_else(|| {
                            ui.member_rows
                                .iter()
                                .filter(|(row, _)| row.get_visible())
                                .min_by_key(|(row, _)| row.index())
                        });
                    if let Some((row, _)) = target {
                        row.grab_focus();
                    }
                    return glib::Propagation::Stop;
                }
            }
        }
        glib::Propagation::Proceed
    });
    member_search.add_controller(navigate);

    let weak = Rc::downgrade(&ui);
    scan.connect_clicked(move |_| {
        if let Some(ui) = weak.upgrade() {
            ui.start();
        }
    });
    let weak = Rc::downgrade(&ui);
    cancel.connect_clicked(move |_| {
        if let Some(ui) = weak.upgrade() {
            if let Some(job) = ui.job.borrow().as_ref() {
                job.cancel();
            }
            ui.refresh();
        }
    });

    let weak = Rc::downgrade(&ui);
    reveal.connect_clicked(move |_| {
        if let Some(ui) = weak.upgrade() {
            ui.show_in_folder();
        }
    });

    let weak = Rc::downgrade(&ui);
    save.connect_clicked(move |_| {
        if let Some(ui) = weak.upgrade() {
            ui.choose_save_destination();
        }
    });

    let weak = Rc::downgrade(&ui);
    show_saved.connect_clicked(move |_| {
        if let Some(ui) = weak.upgrade() {
            ui.show_saved_copy();
        }
    });

    dialog.set_destroy_with_parent(true);
    let weak = Rc::downgrade(&ui);
    dialog.connect_close_request(move |_| match weak.upgrade() {
        Some(ui) if !ui.close() => glib::Propagation::Stop,
        _ => glib::Propagation::Proceed,
    });
    let weak = Rc::downgrade(&ui);
    dialog.connect_destroy(move |_| {
        if let Some(ui) = weak.upgrade() {
            let _ = ui.close();
            ui.closed.set(true);
        }
    });
    let weak = Rc::downgrade(&ui);
    parent.connect_close_request(move |_| {
        if let Some(ui) = weak.upgrade() {
            let _ = ui.close();
            ui.closed.set(true);
        }
        glib::Propagation::Proceed
    });

    ui.refresh();
    let weak_dialog = dialog.downgrade();
    glib::timeout_add_local(Duration::from_millis(80), move || {
        if ui.closed.get() {
            return glib::ControlFlow::Break;
        }
        if weak_dialog.upgrade().is_none() {
            let _ = ui.close();
            ui.closed.set(true);
            return glib::ControlFlow::Break;
        }
        ui.refresh();
        glib::ControlFlow::Continue
    });
}

// BEGIN saving several archive members
#[derive(Clone)]
enum ArchiveManySource {
    Preview(Rc<wcos_shell::files_tabs_archive::ArchiveExtractPreview>),
    Compressed(wcos_shell::files_tabs_archive::archive_extract::CompressedArchive),
}

impl ArchiveManySource {
    fn entries(&self) -> &[wcos_shell::files_tabs_archive::ArchiveEntry] {
        match self {
            Self::Preview(p) => p.entries(),
            Self::Compressed(a) => a.entries(),
        }
    }

    fn folder(&self) -> Option<PathBuf> {
        match self {
            Self::Preview(p) => p.original_archive_folder(),
            Self::Compressed(a) => a.original_folder(),
        }
    }

    fn start(
        &self,
        indices: &[usize],
        destination: &Path,
    ) -> Result<wcos_shell::files_tabs_archive::archive_extract::many::SaveManyJob, String> {
        match self {
            Self::Preview(p) => p.start_save_many(indices, destination),
            Self::Compressed(a) => a.start_save_many(indices, destination),
        }
    }
}

struct ArchiveManyUi {
    source: ArchiveManySource,
    checks: Vec<gtk::CheckButton>,
    count: gtk::Label,
    search: gtk::Entry,
    folder: gtk::Entry,
    status: gtk::Label,
    confirm: gtk::Button,
    close: gtk::Button,
    form: gtk::Box,
    job: RefCell<Option<wcos_shell::files_tabs_archive::archive_extract::many::SaveManyJob>>,
    closed: Cell<bool>,
    saved: Cell<bool>,
    explorer: std::rc::Weak<Explorer>,
}

impl ArchiveManyUi {
    fn selected(&self) -> Vec<usize> {
        self.checks
            .iter()
            .enumerate()
            .filter(|(_, check)| check.is_active())
            .map(|(index, _)| index)
            .collect()
    }

    fn refresh(&self) {
        let selected = self.selected();
        let hidden = selected
            .iter()
            .filter(|index| {
                self.checks
                    .get(**index)
                    .is_some_and(|check| !check.get_visible())
            })
            .count();
        let mut text = format!("{} of {} files selected", selected.len(), self.checks.len());
        if hidden > 0 {
            text.push_str(&format!(", including {hidden} hidden by the search"));
        }
        self.count.set_text(&text);
        let busy = self.job.borrow().is_some();
        self.form.set_sensitive(!busy);
        self.confirm
            .set_sensitive(!busy && !selected.is_empty() && !self.saved.get());
        self.close
            .set_label(if busy { "Cancel saving" } else { "Close" });
    }

    fn changed(&self) {
        if self.saved.replace(false) {
            self.status.set_text("");
        }
        self.refresh();
    }

    fn filter(&self) {
        let query = self.search.text().to_lowercase();
        for (check, entry) in self.checks.iter().zip(self.source.entries()) {
            check.set_visible(entry.name.to_lowercase().contains(&query));
        }
        self.refresh();
    }

    fn error(&self, reason: &str) {
        let reason = clean(&wcos_shell::text::scrub_user_path(reason), 500);
        self.status
            .set_text(&format!("Selected files not saved: {reason}"));
    }

    fn begin(self: &Rc<Self>) {
        if self.closed.get() || self.job.borrow().is_some() || self.saved.get() {
            return;
        }
        let selected = self.selected();
        let destination = PathBuf::from(self.folder.text().as_str());
        match self.source.start(&selected, &destination) {
            Ok(job) => {
                *self.job.borrow_mut() = Some(job);
                self.status.set_text(
                    "Scanning the selected files. They will be saved only if every file is clean…",
                );
                self.refresh();
                let weak = Rc::downgrade(self);
                glib::timeout_add_local(Duration::from_millis(80), move || {
                    let Some(ui) = weak.upgrade() else {
                        return glib::ControlFlow::Break;
                    };
                    if ui.closed.get() {
                        return glib::ControlFlow::Break;
                    }
                    let result = match ui.job.borrow().as_ref() {
                        Some(job) => job.poll(),
                        None => return glib::ControlFlow::Break,
                    };
                    let Some(result) = result else {
                        return glib::ControlFlow::Continue;
                    };
                    ui.job.borrow_mut().take();
                    match result {
                        Ok(saved) => {
                            ui.saved.set(true);
                            let mut message = format!(
                                "Saved {} clean files to {}. Their folders were preserved, and the files have not been opened.",
                                saved.count,
                                archive_saved_display(&saved.folder)
                            );
                            if let Some(warning) = saved.warning {
                                message.push_str(&format!(" Note: {}.", clean(&warning, 300)));
                            }
                            ui.status.set_text(&message);
                            if let Some(explorer) = ui.explorer.upgrade() {
                                if explorer.current_folder().as_deref()
                                    == Some(saved.folder.as_path())
                                {
                                    explorer.reload();
                                }
                            }
                        }
                        Err(reason) => ui.error(&reason),
                    }
                    ui.refresh();
                    glib::ControlFlow::Break
                });
            }
            Err(reason) => {
                self.error(&reason);
                self.refresh();
            }
        }
    }
}

fn open_archive_many(
    explorer: &Rc<Explorer>,
    parent: &gtk::Window,
    source: ArchiveManySource,
) -> gtk::Window {
    let dialog = gtk::Window::builder()
        .transient_for(parent)
        .destroy_with_parent(true)
        .modal(false)
        .title("Save several files")
        .default_width(680)
        .default_height(680)
        .build();
    dialog.add_css_class("wcos-files");

    let root = gtk::Box::new(gtk::Orientation::Vertical, 10);
    root.set_margin_top(14);
    root.set_margin_bottom(14);
    root.set_margin_start(14);
    root.set_margin_end(14);

    let form = gtk::Box::new(gtk::Orientation::Vertical, 8);
    form.set_vexpand(true);
    form.append(&archive_save_label(
        "Choose the files to save. Every selected file is scanned first. If any file is not clean, nothing is saved. Folders are preserved, and existing files are never replaced.",
    ));
    let search = gtk::Entry::new();
    search.set_placeholder_text(Some("Search archive files"));
    search.update_property(&[gtk::accessible::Property::Label("Search archive files")]);
    form.append(&search);

    let selection_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let count = archive_save_label("");
    count.set_hexpand(true);
    let select_all = gtk::Button::with_label("Select all shown");
    let clear_all = gtk::Button::with_label("Clear selection");
    selection_row.append(&count);
    selection_row.append(&select_all);
    selection_row.append(&clear_all);
    form.append(&selection_row);

    let list = gtk::Box::new(gtk::Orientation::Vertical, 2);
    let mut checks = Vec::new();
    for entry in source.entries() {
        let name = clean(&entry.name, 1024);
        let check = gtk::CheckButton::new();
        let label = gtk::Label::new(Some(&name));
        label.set_use_markup(false);
        label.set_xalign(0.0);
        label.set_ellipsize(gtk::pango::EllipsizeMode::Middle);
        check.set_child(Some(&label));
        check.set_tooltip_text(Some(&name));
        check.update_property(&[gtk::accessible::Property::Label(&name)]);
        list.append(&check);
        checks.push(check);
    }
    let scroll = gtk::ScrolledWindow::new();
    scroll.set_hscrollbar_policy(gtk::PolicyType::Never);
    scroll.set_min_content_height(140);
    scroll.set_vexpand(true);
    scroll.set_child(Some(&list));
    form.append(&scroll);

    let folder = gtk::Entry::new();
    folder.set_hexpand(true);
    folder.update_property(&[gtk::accessible::Property::Label("Destination folder")]);
    let folder_label = archive_save_label("Destination folder");
    folder_label.set_mnemonic_widget(Some(&folder));
    form.append(&folder_label);
    let up = gtk::Button::with_label("Up one folder");
    let folder_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    folder_row.append(&folder);
    folder_row.append(&up);
    form.append(&folder_row);

    let folders = gtk::Box::new(gtk::Orientation::Vertical, 2);
    let folder_scroll = gtk::ScrolledWindow::new();
    folder_scroll.set_hscrollbar_policy(gtk::PolicyType::Never);
    folder_scroll.set_min_content_height(60);
    folder_scroll.set_max_content_height(110);
    folder_scroll.set_propagate_natural_height(true);
    folder_scroll.set_child(Some(&folders));
    let expander = gtk::Expander::new(Some("Browse subfolders"));
    expander.set_child(Some(&folder_scroll));
    form.append(&expander);
    root.append(&form);

    let status = archive_save_label("");
    status.set_selectable(true);
    root.append(&status);

    let buttons = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    buttons.set_halign(gtk::Align::End);
    let close = gtk::Button::with_label("Close");
    let confirm = gtk::Button::with_label("Scan and save selected files");
    confirm.add_css_class("wcos-action");
    buttons.append(&close);
    buttons.append(&confirm);
    root.append(&buttons);
    dialog.set_child(Some(&root));

    let browser = Rc::new(ArchiveSaveBrowser {
        folder: folder.clone(),
        folders,
        message: status.clone(),
    });
    let initial = source.folder().unwrap_or_else(|| explorer.home.clone());
    browser.load(&initial);

    let ui = Rc::new(ArchiveManyUi {
        source,
        checks,
        count,
        search: search.clone(),
        folder: folder.clone(),
        status,
        confirm: confirm.clone(),
        close: close.clone(),
        form,
        job: RefCell::new(None),
        closed: Cell::new(false),
        saved: Cell::new(false),
        explorer: Rc::downgrade(explorer),
    });

    for check in &ui.checks {
        let weak = Rc::downgrade(&ui);
        check.connect_toggled(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.changed();
            }
        });
    }
    let weak = Rc::downgrade(&ui);
    search.connect_changed(move |_| {
        if let Some(ui) = weak.upgrade() {
            ui.filter();
        }
    });
    let weak = Rc::downgrade(&ui);
    select_all.connect_clicked(move |_| {
        if let Some(ui) = weak.upgrade() {
            for check in &ui.checks {
                if check.get_visible() {
                    check.set_active(true);
                }
            }
        }
    });
    let weak = Rc::downgrade(&ui);
    clear_all.connect_clicked(move |_| {
        if let Some(ui) = weak.upgrade() {
            for check in &ui.checks {
                check.set_active(false);
            }
        }
    });
    let weak = Rc::downgrade(&ui);
    folder.connect_changed(move |_| {
        if let Some(ui) = weak.upgrade() {
            ui.changed();
        }
    });
    let b = browser.clone();
    up.connect_clicked(move |_| {
        let current = PathBuf::from(b.folder.text().as_str());
        if let Some(parent) = current.parent() {
            b.load(parent);
        }
    });
    let b = browser.clone();
    folder.connect_activate(move |entry| {
        b.load(Path::new(entry.text().as_str()));
    });
    let weak = Rc::downgrade(&ui);
    confirm.connect_clicked(move |_| {
        if let Some(ui) = weak.upgrade() {
            ui.begin();
        }
    });
    let weak = Rc::downgrade(&ui);
    let d = dialog.downgrade();
    close.connect_clicked(move |_| {
        if let Some(ui) = weak.upgrade() {
            if let Some(job) = ui.job.borrow().as_ref() {
                job.cancel();
                ui.status.set_text("Cancelling…");
                return;
            }
        }
        if let Some(d) = d.upgrade() {
            d.close();
        }
    });
    let keep = RefCell::new(Some(ui.clone()));
    dialog.connect_destroy(move |_| {
        if let Some(ui) = keep.borrow_mut().take() {
            ui.closed.set(true);
            ui.job.borrow_mut().take();
        }
    });
    ui.refresh();
    dialog.present();
    dialog
}
// END saving several archive members

// BEGIN compressed archive browser
struct CompressedArchiveUi {
    dialog: glib::object::WeakRef<gtk::Window>,
    listing: RefCell<
        Option<
            wcos_shell::files_tabs_archive::archive_extract::CompressedJob<
                wcos_shell::files_tabs_archive::archive_extract::CompressedArchive,
            >,
        >,
    >,
    opening: RefCell<
        Option<
            wcos_shell::files_tabs_archive::archive_extract::CompressedJob<
                wcos_shell::files_tabs_archive::archive_extract::CompressedContent,
            >,
        >,
    >,
    archive: RefCell<Option<wcos_shell::files_tabs_archive::archive_extract::CompressedArchive>>,
    list: gtk::ListBox,
    search: gtk::Entry,
    status: gtk::Label,
    viewer_title: gtk::Label,
    viewer: gtk::TextView,
    viewer_scroll: gtk::ScrolledWindow,
    open: gtk::Button,
    cancel: gtk::Button,
    closed: Cell<bool>,
    save: gtk::Button,
    save_panel: gtk::Box,
    save_folder: gtk::Entry,
    save_name: gtk::Entry,
    save_browser: Rc<ArchiveSaveBrowser>,
    save_index: Cell<Option<usize>>,
    saving: RefCell<Option<wcos_shell::files_tabs_archive::archive_extract::CompressedSaveJob>>,
    explorer: std::rc::Weak<Explorer>,
}

impl CompressedArchiveUi {
    fn error(&self, action: &str, reason: &str) {
        self.clear_viewer();
        self.status
            .set_text(&format!("{action}: {} No file was opened.", {
                let mut text = clean(&wcos_shell::text::scrub_user_path(reason), 500);
                if !text.ends_with(['.', '!', '?']) {
                    text.push('.');
                }
                text
            }));
    }

    fn clear_viewer(&self) {
        self.viewer.buffer().set_text("");
        self.viewer_title.set_text("");
        self.viewer_title.set_visible(false);
        self.viewer_scroll.set_visible(false);
    }

    fn selected(&self) -> Option<usize> {
        let row = self.list.selected_row()?;
        if !row.get_visible() {
            return None;
        }
        row.widget_name().parse::<usize>().ok()
    }

    fn update_buttons(&self) {
        let listing = self.listing.borrow().is_some();
        let opening = self.opening.borrow().is_some();
        let saving = self.saving.borrow();
        let is_saving = saving.is_some();
        let choosing = self.save_index.get().is_some();
        let available = !self.closed.get()
            && !listing
            && !opening
            && !is_saving
            && self.archive.borrow().is_some()
            && self.selected().is_some();
        self.open.set_sensitive(available && !choosing);
        self.save.set_sensitive(available && !choosing);
        let cancellable = match saving.as_ref() {
            Some(job) => !job.is_cancelled(),
            None => listing || opening,
        };
        self.cancel.set_sensitive(!self.closed.get() && cancellable);
        self.list
            .set_sensitive(!listing && !is_saving && !choosing && self.archive.borrow().is_some());
        self.search.set_sensitive(
            !listing
                && !is_saving
                && !choosing
                && self
                    .archive
                    .borrow()
                    .as_ref()
                    .is_some_and(|a| !a.entries().is_empty()),
        );
    }

    fn open_selected(&self) {
        if self.closed.get()
            || self.listing.borrow().is_some()
            || self.opening.borrow().is_some()
            || self.saving.borrow().is_some()
            || self.save_index.get().is_some()
        {
            return;
        }
        let Some(index) = self.selected() else {
            return;
        };
        let Some(archive) = self.archive.borrow().clone() else {
            return;
        };
        self.clear_viewer();
        match archive.start_open(index) {
            Ok(job) => {
                *self.opening.borrow_mut() = Some(job);
                let name = archive
                    .entries()
                    .get(index)
                    .map(|e| clean(&e.name, 1024))
                    .unwrap_or_default();
                self.status
                    .set_text(&format!("Scanning {name} before opening…"));
            }
            Err(reason) => self.error("Could not open the file", &reason),
        }
        self.update_buttons();
    }

    fn choose_save_destination(&self) {
        if self.closed.get()
            || self.listing.borrow().is_some()
            || self.opening.borrow().is_some()
            || self.saving.borrow().is_some()
            || self.save_index.get().is_some()
        {
            return;
        }
        let Some(index) = self.selected() else {
            return;
        };
        let Some(archive) = self.archive.borrow().clone() else {
            return;
        };
        let Some(entry) = archive.entries().get(index) else {
            return;
        };
        let name = entry.name.rsplit('/').next().unwrap_or(&entry.name);
        self.save_name.set_text(name);
        let folder = archive
            .original_folder()
            .or_else(|| self.explorer.upgrade().map(|e| e.home.clone()))
            .unwrap_or_default();
        self.save_browser.load(&folder);
        self.save_index.set(Some(index));
        self.save_panel.set_visible(true);
        self.status.set_text(&format!(
            "Choose where to save {}. The file will be scanned before saving.",
            clean(&entry.name, 1024)
        ));
        self.update_buttons();
        self.save_name.grab_focus();
    }

    fn hide_save_panel(&self) {
        self.save_index.set(None);
        self.save_panel.set_visible(false);
    }

    fn cancel_save_choice(&self) {
        self.hide_save_panel();
        self.status.set_text("Cancelled. No copy was saved.");
        self.update_buttons();
        self.save.grab_focus();
    }

    fn save_error(&self, reason: &str) {
        let mut text = clean(&wcos_shell::text::scrub_user_path(reason), 500);
        if !text.ends_with(['.', '!', '?']) {
            text.push('.');
        }
        self.status.set_text(&format!("Copy not saved: {text}"));
    }

    fn confirm_save(&self) {
        use wcos_shell::files_tabs_archive::archive_extract::save_destination;
        if self.closed.get() || self.saving.borrow().is_some() {
            return;
        }
        let Some(index) = self.save_index.get() else {
            return;
        };
        let Some(archive) = self.archive.borrow().clone() else {
            return;
        };
        let destination = match save_destination(
            Path::new(self.save_folder.text().as_str()),
            self.save_name.text().as_str(),
        ) {
            Ok(path) => path,
            Err(reason) => {
                self.save_browser.message.set_text(&clean(&reason, 500));
                return;
            }
        };
        match archive.start_save_copy(index, &destination) {
            Ok(job) => {
                *self.saving.borrow_mut() = Some(job);
                self.hide_save_panel();
                self.status
                    .set_text("Scanning the file before saving a copy…");
                self.update_buttons();
                self.cancel.grab_focus();
            }
            Err(reason) => {
                self.save_browser
                    .message
                    .set_text(&clean(&wcos_shell::text::scrub_user_path(&reason), 500));
            }
        }
    }

    fn poll_save(&self) {
        let result = self.saving.borrow().as_ref().and_then(|job| job.poll());
        let Some(result) = result else {
            return;
        };
        let cancelled = self
            .saving
            .borrow_mut()
            .take()
            .is_some_and(|job| job.is_cancelled());
        match result {
            Ok(saved) => {
                let mut message = format!(
                    "Scan clean. Saved a verified copy to {}. It has not been opened.",
                    archive_saved_display(&saved.path)
                );
                if let Some(warning) = saved.warning {
                    message.push_str(&format!(" Warning: {warning}."));
                }
                self.status.set_text(&message);
                if let Some(explorer) = self.explorer.upgrade() {
                    let current = explorer.current_folder();
                    if current.as_deref().is_some() && current.as_deref() == saved.path.parent() {
                        let selected: Vec<PathBuf> =
                            explorer.selected().into_iter().map(|r| r.path).collect();
                        explorer.reload();
                        for pos in 0..explorer.selection.n_items() {
                            if explorer
                                .row_at(pos)
                                .is_some_and(|r| selected.contains(&r.path))
                            {
                                explorer.selection.select_item(pos, false);
                            }
                        }
                    }
                }
            }
            Err(reason) => {
                if cancelled
                    && (reason == "saving the copy was cancelled"
                        || reason == "the archive operation was cancelled")
                {
                    self.status.set_text("Cancelled. No copy was saved.");
                } else {
                    self.save_error(&reason);
                }
            }
        }
    }

    fn poll(&self) {
        if self.closed.get() {
            return;
        }
        let listed = self.listing.borrow().as_ref().and_then(|job| job.poll());
        if let Some(result) = listed {
            self.listing.borrow_mut().take();
            match result {
                Ok(archive) => {
                    for (index, entry) in archive.entries().iter().enumerate() {
                        let row = gtk::ListBoxRow::new();
                        row.set_widget_name(&index.to_string());
                        let label = gtk::Label::new(Some(&format!(
                            "{} ({})",
                            clean(&entry.name, 1024),
                            human_size(entry.size)
                        )));
                        label.set_use_markup(false);
                        label.set_xalign(0.0);
                        label.set_wrap(true);
                        label.set_wrap_mode(gtk::pango::WrapMode::WordChar);
                        row.set_child(Some(&label));
                        self.list.append(&row);
                    }
                    let count = archive.entries().len();
                    *self.archive.borrow_mut() = Some(archive);
                    self.search.set_sensitive(count > 0);
                    if let Some(first) = self.list.row_at_index(0) {
                        self.list.select_row(Some(&first));
                    }
                    self.status.set_text(&match count {
                        0 => "This archive contains no files.".to_string(),
                        1 => "1 file. Select it and choose Scan and open.".to_string(),
                        n => format!("{n} files. Select a file and choose Scan and open."),
                    });
                }
                Err(reason) => {
                    self.archive.borrow_mut().take();
                    self.error("Could not list the archive", &reason);
                }
            }
        }
        self.poll_save();
        let opened = self.opening.borrow().as_ref().and_then(|job| job.poll());
        if let Some(result) = opened {
            self.opening.borrow_mut().take();
            match result {
                Ok(content) => {
                    let kind = if content.binary {
                        "Binary file, shown as hexadecimal bytes"
                    } else {
                        "Read-only text"
                    };
                    self.viewer_title
                        .set_text(&format!("{} — {kind}", clean(&content.member, 1024)));
                    self.viewer.buffer().set_text(&content.text);
                    self.viewer_title.set_visible(true);
                    self.viewer_scroll.set_visible(true);
                    let message = if content.truncated {
                        format!(
                            "Scan clean. Showing the beginning of this {} file.",
                            human_size(content.size)
                        )
                    } else if content.text.is_empty() {
                        "Scan clean. This file is empty.".to_string()
                    } else {
                        "Scan clean. The file is open in the read-only viewer.".to_string()
                    };
                    self.status.set_text(&message);
                }
                Err(reason) => self.error("Could not open the file", &reason),
            }
        }
        self.update_buttons();
    }

    fn cancel_work(&self) {
        if let Some(saving) = self.saving.borrow().as_ref() {
            saving.cancel();
        }
        if self.saving.borrow().is_some() {
            self.status.set_text("Cancelling the copy…");
            self.update_buttons();
            return;
        }
        let listing = self.listing.borrow_mut().take();
        let opening = self.opening.borrow_mut().take();
        if listing.is_some() || opening.is_some() {
            drop(listing);
            drop(opening);
            self.clear_viewer();
            self.status.set_text("Cancelled. No file was opened.");
        }
        self.update_buttons();
    }

    fn close(&self) {
        self.closed.set(true);
        self.saving.borrow_mut().take();
        self.hide_save_panel();
        self.listing.borrow_mut().take();
        self.opening.borrow_mut().take();
        self.clear_viewer();
    }

    fn filter(&self, query: &str) {
        let query = query.to_lowercase();
        let archive = self.archive.borrow().clone();
        let Some(archive) = archive else {
            return;
        };
        let mut child = self.list.first_child();
        let mut visible = 0usize;
        while let Some(widget) = child {
            child = widget.next_sibling();
            if let Ok(row) = widget.downcast::<gtk::ListBoxRow>() {
                let matches = row
                    .widget_name()
                    .parse::<usize>()
                    .ok()
                    .and_then(|i| archive.entries().get(i))
                    .is_some_and(|e| e.name.to_lowercase().contains(&query));
                row.set_visible(matches);
                if matches {
                    visible = visible.saturating_add(1);
                } else if row.is_selected() {
                    self.list.unselect_row(&row);
                }
            }
        }
        if visible == 0 && !query.is_empty() {
            self.status
                .set_text("No files match your search. Clear the search to show all files.");
        } else if self
            .status
            .text()
            .starts_with("No files match your search.")
        {
            self.status
                .set_text("Select a file and choose Scan and open.");
        }
        self.update_buttons();
    }
}

impl Explorer {
    fn compressed_archive_browser(self: &Rc<Self>, path: &Path) {
        use wcos_shell::files_tabs_archive::archive_extract::CompressedArchive;

        let name = path
            .file_name()
            .map(|n| clean(&n.to_string_lossy(), 255))
            .unwrap_or_default();
        let dialog = gtk::Window::builder()
            .transient_for(&self.win)
            .modal(false)
            .title(format!("{name} — Archive"))
            .default_width(720)
            .default_height(650)
            .destroy_with_parent(true)
            .build();
        dialog.add_css_class("wcos-files");
        let root = gtk::Box::new(gtk::Orientation::Vertical, 10);
        root.set_margin_top(14);
        root.set_margin_bottom(14);
        root.set_margin_start(14);
        root.set_margin_end(14);

        let title = archive_save_label(&name);
        title.add_css_class("heading");
        root.append(&title);
        root.append(&archive_save_label(
            "Files are scanned before they open in the read-only viewer or are saved as a copy.",
        ));

        let browse = gtk::Box::new(gtk::Orientation::Vertical, 10);
        browse.set_vexpand(true);
        root.append(&browse);

        let search = gtk::Entry::new();
        search.set_placeholder_text(Some("Search archive files"));
        search.update_property(&[gtk::accessible::Property::Label("Search archive files")]);
        search.set_sensitive(false);
        browse.append(&search);

        let list = gtk::ListBox::new();
        list.add_css_class("wcos-archive-preview-list");
        list.set_selection_mode(gtk::SelectionMode::Single);
        list.update_property(&[gtk::accessible::Property::Label("Archive contents")]);
        let scroll = gtk::ScrolledWindow::new();
        scroll.set_hscrollbar_policy(gtk::PolicyType::Never);
        scroll.set_min_content_height(120);
        scroll.set_vexpand(true);
        scroll.set_child(Some(&list));
        browse.append(&scroll);

        let viewer_title = archive_save_label("");
        viewer_title.add_css_class("heading");
        viewer_title.set_visible(false);
        browse.append(&viewer_title);
        let viewer = gtk::TextView::new();
        viewer.set_editable(false);
        viewer.set_cursor_visible(false);
        viewer.set_monospace(true);
        viewer.set_wrap_mode(gtk::WrapMode::WordChar);
        viewer.set_left_margin(10);
        viewer.set_right_margin(10);
        viewer.set_top_margin(8);
        viewer.set_bottom_margin(8);
        viewer.update_property(&[gtk::accessible::Property::Label(
            "Read-only archive file contents",
        )]);
        let viewer_scroll = gtk::ScrolledWindow::new();
        viewer_scroll.set_hscrollbar_policy(gtk::PolicyType::Never);
        viewer_scroll.set_min_content_height(200);
        viewer_scroll.set_vexpand(true);
        viewer_scroll.set_child(Some(&viewer));
        viewer_scroll.set_visible(false);
        browse.append(&viewer_scroll);

        let status = archive_save_label("Reading the archive contents…");
        status.set_selectable(true);
        root.append(&status);

        let save = gtk::Button::with_label("Save a copy");
        let save_panel = gtk::Box::new(gtk::Orientation::Vertical, 6);
        save_panel.set_visible(false);
        save_panel.append(&archive_save_label(
            "Choose a folder and a new file name. Existing files are never replaced.",
        ));
        save_panel.append(&archive_save_label("Destination folder"));
        let save_folder = gtk::Entry::new();
        save_folder.set_hexpand(true);
        save_folder.update_property(&[gtk::accessible::Property::Label("Destination folder")]);
        let save_up = gtk::Button::with_label("Up one folder");
        let save_folder_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        save_folder_row.append(&save_folder);
        save_folder_row.append(&save_up);
        save_panel.append(&save_folder_row);
        let save_folders = gtk::Box::new(gtk::Orientation::Vertical, 2);
        let save_scroll = gtk::ScrolledWindow::new();
        save_scroll.set_hscrollbar_policy(gtk::PolicyType::Never);
        save_scroll.set_min_content_height(70);
        save_scroll.set_max_content_height(120);
        save_scroll.set_propagate_natural_height(true);
        save_scroll.set_child(Some(&save_folders));
        save_panel.append(&save_scroll);
        save_panel.append(&archive_save_label("File name"));
        let save_name = gtk::Entry::new();
        save_name.update_property(&[gtk::accessible::Property::Label("File name")]);
        save_panel.append(&save_name);
        let save_message = archive_save_label("");
        save_panel.append(&save_message);
        let save_buttons = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        save_buttons.set_halign(gtk::Align::End);
        let save_cancel = gtk::Button::with_label("Cancel saving");
        let save_confirm = gtk::Button::with_label("Scan and save copy");
        save_confirm.add_css_class("wcos-action");
        save_buttons.append(&save_cancel);
        save_buttons.append(&save_confirm);
        root.append(&save_panel);
        let save_browser = Rc::new(ArchiveSaveBrowser {
            folder: save_folder.clone(),
            folders: save_folders,
            message: save_message,
        });

        let open = gtk::Button::with_label("Scan and open");
        open.add_css_class("wcos-action");
        let cancel = gtk::Button::new();
        cancel.set_label("Cancel");
        let close = gtk::Button::with_label("Close");
        let actions = gtk::FlowBox::new();
        actions.set_selection_mode(gtk::SelectionMode::None);
        actions.set_homogeneous(false);
        actions.set_min_children_per_line(1);
        actions.set_max_children_per_line(4);
        actions.set_column_spacing(8);
        actions.set_row_spacing(8);
        let save_many = gtk::Button::with_label("Save several files…");
        for button in [&open, &save, &save_many, &cancel, &close] {
            let child = gtk::FlowBoxChild::new();
            child.set_focusable(false);
            child.set_child(Some(button));
            actions.append(&child);
        }
        // Keep the window within the screen and let smaller windows scroll
        // through the archive or save form. Confirmation buttons stay visible.
        let content_scroll = gtk::ScrolledWindow::new();
        content_scroll.set_widget_name("archive-content-scroll");
        content_scroll.set_policy(gtk::PolicyType::Automatic, gtk::PolicyType::Automatic);
        content_scroll.set_overlay_scrolling(false);
        content_scroll.set_hexpand(true);
        content_scroll.set_vexpand(true);
        content_scroll.set_child(Some(&root));
        root.set_margin_bottom(8);

        let footer = gtk::Box::new(gtk::Orientation::Vertical, 8);
        footer.set_margin_top(8);
        footer.set_margin_bottom(14);
        footer.set_margin_start(14);
        footer.set_margin_end(14);
        save_buttons.set_visible(false);
        footer.append(&save_buttons);
        footer.append(&actions);
        let footer_scroll = gtk::ScrolledWindow::new();
        footer_scroll.set_policy(gtk::PolicyType::Never, gtk::PolicyType::Never);
        footer_scroll.set_propagate_natural_height(true);
        footer_scroll.set_child(Some(&footer));

        {
            let browse = browse.clone();
            let save_buttons = save_buttons.clone();
            let actions = actions.clone();
            let content_scroll = content_scroll.downgrade();
            save_panel.connect_visible_notify(move |panel| {
                let saving = panel.get_visible();
                browse.set_visible(!saving);
                save_buttons.set_visible(saving);
                actions.set_visible(!saving);
                if let Some(content_scroll) = content_scroll.upgrade() {
                    content_scroll.vadjustment().set_value(0.0);
                    content_scroll.hadjustment().set_value(0.0);
                }
            });
        }

        let outer = gtk::Box::new(gtk::Orientation::Vertical, 0);
        outer.append(&content_scroll);
        outer.append(&gtk::Separator::new(gtk::Orientation::Horizontal));
        outer.append(&footer_scroll);
        dialog.set_child(Some(&outer));
        if let Some(monitor) = gdk::Display::default()
            .and_then(|d| d.monitors().item(0).and_downcast::<gdk::Monitor>())
        {
            let geometry = monitor.geometry();
            let (width, height) = wcos_shell::geometry::window_size_for_screen(
                720,
                650,
                geometry.width(),
                geometry.height(),
            );
            dialog.set_default_size(width, height);
        }

        let started = CompressedArchive::start_listing(path, &self.home);
        let (listing, initial_error) = match started {
            Ok(job) => (Some(job), None),
            Err(e) => (None, Some(e)),
        };
        let ui = Rc::new(CompressedArchiveUi {
            dialog: dialog.downgrade(),
            listing: RefCell::new(listing),
            opening: RefCell::new(None),
            archive: RefCell::new(None),
            list: list.clone(),
            search: search.clone(),
            status,
            viewer_title,
            viewer,
            viewer_scroll,
            open: open.clone(),
            cancel: cancel.clone(),
            closed: Cell::new(false),
            save: save.clone(),
            save_panel,
            save_folder: save_folder.clone(),
            save_name: save_name.clone(),
            save_browser: save_browser.clone(),
            save_index: Cell::new(None),
            saving: RefCell::new(None),
            explorer: Rc::downgrade(self),
        });
        if let Some(e) = initial_error {
            ui.error("Could not list the archive", &e);
        }

        let weak = Rc::downgrade(&ui);
        save.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.choose_save_destination();
            }
        });
        {
            let weak = Rc::downgrade(&ui);
            let opened: RefCell<Option<glib::object::WeakRef<gtk::Window>>> = RefCell::new(None);
            save_many.connect_clicked(move |_| {
                let Some(ui) = weak.upgrade() else {
                    return;
                };
                if ui.closed.get() {
                    return;
                }
                if let Some(window) = opened.borrow().as_ref().and_then(|w| w.upgrade()) {
                    if window.is_visible() {
                        window.present();
                        return;
                    }
                }
                let Some(archive) = ui.archive.borrow().clone() else {
                    ui.status
                        .set_text("The archive contents are not available yet.");
                    return;
                };
                if let (Some(explorer), Some(parent)) = (ui.explorer.upgrade(), ui.dialog.upgrade())
                {
                    let window = open_archive_many(
                        &explorer,
                        &parent,
                        ArchiveManySource::Compressed(archive),
                    );
                    *opened.borrow_mut() = Some(window.downgrade());
                }
            });
        }
        let weak = Rc::downgrade(&ui);
        save_confirm.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.confirm_save();
            }
        });
        let weak = Rc::downgrade(&ui);
        save_name.connect_activate(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.confirm_save();
            }
        });
        let weak = Rc::downgrade(&ui);
        save_cancel.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.cancel_save_choice();
            }
        });
        let browser = Rc::downgrade(&save_browser);
        save_up.connect_clicked(move |_| {
            if let Some(browser) = browser.upgrade() {
                let current = PathBuf::from(browser.folder.text().as_str());
                if let Some(parent) = current.parent() {
                    browser.load(parent);
                }
            }
        });
        let browser = Rc::downgrade(&save_browser);
        save_folder.connect_activate(move |entry| {
            if let Some(browser) = browser.upgrade() {
                browser.load(Path::new(entry.text().as_str()));
            }
        });

        let weak = Rc::downgrade(&ui);
        open.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.open_selected();
            }
        });
        let weak = Rc::downgrade(&ui);
        list.connect_row_activated(move |list, row| {
            if let Some(ui) = weak.upgrade() {
                list.select_row(Some(row));
                ui.open_selected();
            }
        });
        let weak = Rc::downgrade(&ui);
        list.connect_row_selected(move |_, _| {
            if let Some(ui) = weak.upgrade() {
                if ui.closed.get() {
                    return;
                }
                let had_opening = ui.opening.borrow_mut().take().is_some();
                let had_viewer = ui.viewer_scroll.get_visible();
                ui.clear_viewer();
                if had_opening || had_viewer {
                    ui.status
                        .set_text("Select a file and choose Scan and open.");
                }
                ui.update_buttons();
            }
        });
        let weak = Rc::downgrade(&ui);
        cancel.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.cancel_work();
            }
        });
        let weak = Rc::downgrade(&ui);
        search.connect_changed(move |entry| {
            if let Some(ui) = weak.upgrade() {
                ui.filter(entry.text().as_str());
            }
        });
        let find = gtk::EventControllerKey::new();
        let weak = Rc::downgrade(&ui);
        find.connect_key_pressed(move |_, key, _, modifiers| {
            if modifiers.contains(gdk::ModifierType::CONTROL_MASK)
                && (key == gdk::Key::f || key == gdk::Key::F)
            {
                if let Some(ui) = weak.upgrade() {
                    if ui.search.is_sensitive() {
                        ui.search.grab_focus();
                        return glib::Propagation::Stop;
                    }
                }
            }
            glib::Propagation::Proceed
        });
        dialog.add_controller(find);

        let d = dialog.downgrade();
        close.connect_clicked(move |_| {
            if let Some(d) = d.upgrade() {
                d.close();
            }
        });
        let weak = Rc::downgrade(&ui);
        dialog.connect_close_request(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.close();
            }
            glib::Propagation::Proceed
        });
        let weak = Rc::downgrade(&ui);
        dialog.connect_destroy(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.close();
            }
        });
        let weak = Rc::downgrade(&ui);
        self.win.connect_close_request(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.close();
            }
            glib::Propagation::Proceed
        });

        ui.update_buttons();
        dialog.present();
        close.grab_focus();
        glib::timeout_add_local(Duration::from_millis(60), move || {
            if ui.closed.get() || ui.dialog.upgrade().is_none() {
                ui.close();
                return glib::ControlFlow::Break;
            }
            ui.poll();
            glib::ControlFlow::Continue
        });
    }
}
// END compressed archive browser

impl Explorer {
    pub fn build(app: &gtk::Application, start: Option<PathBuf>) -> Rc<Explorer> {
        let shell_settings = load_shell_settings();
        let theme = shell_settings.theme;
        let provider = gtk::CssProvider::new();
        provider.load_from_string(&format!(
            "{}\n{}",
            theme.css(),
            "window.wcos-files { background-color: @wcos_base; color: @wcos_text; font-family: Inter, \"Noto Sans\", \"DejaVu Sans\", sans-serif; font-size: 14px; }\n\
             .wcos-files columnview, .wcos-files columnview > listview { background: transparent; color: @wcos_text; }\n\
             .wcos-files columnview > listview > row:selected { background-color: alpha(@wcos_accent,0.22); }\n\
             .wcos-files columnview > listview > row:focus-visible { outline: 2px solid @wcos_accent; outline-offset: -2px; }\n\
             .wcos-files columnview header { background-color: @wcos_raised; color: @wcos_muted; }\n\
             .wcos-places { background-color: @wcos_raised; color: @wcos_text; min-width: 140px; }\n\
             .wcos-places row { padding: 6px 10px; }\n\
             .wcos-places row:focus-visible { outline: 2px solid @wcos_accent; outline-offset: -2px; }\n\
             .wcos-status { color: @wcos_muted; padding: 4px 10px; }\n\
             .wcos-archive-preview-list { background-color: @wcos_raised; color: @wcos_text; }\n\
             .wcos-archive-preview-list row { background: transparent; color: @wcos_text; padding: 6px 10px; }\n\
             .wcos-archive-preview-list row:selected { background-color: alpha(@wcos_accent,0.22); color: @wcos_text; }\n\
             .wcos-toolbar { padding: 6px; }"
        ));
        if let Some(display) = gdk::Display::default() {
            gtk::style_context_add_provider_for_display(
                &display,
                &provider,
                gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
            );
            if let Some(gtk_settings) = gtk::Settings::default() {
                gtk_settings.set_gtk_application_prefer_dark_theme(theme.is_dark());
            }
            crate::scroll::apply_motion_setting(shell_settings.reduce_motion);
        }

        let (def_w, def_h) = gdk::Display::default()
            .and_then(|d| d.monitors().item(0).and_downcast::<gdk::Monitor>())
            .map(|m| {
                let g = m.geometry();
                wcos_shell::geometry::window_size_for_screen(960, 600, g.width(), g.height())
            })
            .unwrap_or((960, 600));
        let win = gtk::ApplicationWindow::builder()
            .application(app)
            .title("Files")
            .default_width(def_w)
            .default_height(def_h)
            .build();
        win.add_css_class("wcos-files");

        let back = button("Back", "Back (Alt+Left)");
        let forward = button("Forward", "Forward (Alt+Right)");
        let up = button("Up", "Up one folder (Alt+Up)");
        let address = gtk::Entry::new();
        address.set_hexpand(true);
        address.set_width_chars(10);
        address.set_placeholder_text(Some("Folder location, for example /home or C:\\Users"));
        address.update_property(&[gtk::accessible::Property::Label("Folder location")]);
        let toolbar = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        toolbar.add_css_class("wcos-toolbar");
        toolbar.append(&back);
        toolbar.append(&forward);
        toolbar.append(&up);
        toolbar.append(&address);
        let search = gtk::SearchEntry::new();
        search.set_placeholder_text(Some("Search this folder"));
        search.set_width_chars(14);
        search.update_property(&[gtk::accessible::Property::Label("Search this folder")]);
        toolbar.append(&search);

        let places = gtk::ListBox::new();
        places.add_css_class("wcos-places");
        places.set_selection_mode(gtk::SelectionMode::None);
        places.update_property(&[gtk::accessible::Property::Label("Places")]);

        let store = gio::ListStore::new::<glib::BoxedAnyObject>();
        let sort_model = gtk::SortListModel::new(Some(store.clone()), None::<gtk::Sorter>);
        let selection = gtk::MultiSelection::new(Some(sort_model.clone()));
        let view = gtk::ColumnView::new(Some(selection.clone()));
        view.set_show_row_separators(false);
        view.update_property(&[gtk::accessible::Property::Label("Folder contents")]);
        let folders_first = gtk::CustomSorter::new(|a, b| {
            let (Some(a), Some(b)) = (
                a.downcast_ref::<glib::BoxedAnyObject>(),
                b.downcast_ref::<glib::BoxedAnyObject>(),
            ) else {
                return gtk::Ordering::Equal;
            };
            let (ra, rb) = (a.borrow::<Row>(), b.borrow::<Row>());
            rb.is_dir.cmp(&ra.is_dir).into()
        });
        let multi = gtk::MultiSorter::new();
        multi.append(folders_first);
        if let Some(col_sorter) = view.sorter() {
            multi.append(col_sorter);
        }
        sort_model.set_sorter(Some(&multi));

        let scrolled = gtk::ScrolledWindow::builder()
            .child(&view)
            .hexpand(true)
            .vexpand(true)
            .build();
        crate::scroll::enable_smooth_scroll(&scrolled, "files");
        let side = gtk::ScrolledWindow::builder()
            .child(&places)
            .hscrollbar_policy(gtk::PolicyType::Never)
            .build();
        crate::scroll::enable_smooth_scroll(&side, "places");
        let empty_title = gtk::Label::new(Some("This folder is empty"));
        empty_title.set_use_markup(false);
        empty_title.set_wrap(true);
        empty_title.add_css_class("wcos-app-name");
        let empty_detail = gtk::Label::new(Some(""));
        empty_detail.set_use_markup(false);
        empty_detail.set_wrap(true);
        empty_detail.set_justify(gtk::Justification::Center);
        empty_detail.add_css_class("wcos-app-note");
        let empty_action = gtk::Button::with_label("Go Home");
        empty_action.set_halign(gtk::Align::Center);
        empty_action.set_visible(false);
        let empty_box = gtk::Box::new(gtk::Orientation::Vertical, 8);
        empty_box.set_halign(gtk::Align::Center);
        empty_box.set_valign(gtk::Align::Center);
        empty_box.set_margin_start(24);
        empty_box.set_margin_end(24);
        empty_box.set_margin_top(24);
        empty_box.set_margin_bottom(24);
        empty_box.append(&empty_title);
        empty_box.append(&empty_detail);
        empty_box.append(&empty_action);

        let content_stack = gtk::Stack::new();
        content_stack.set_hexpand(true);
        content_stack.set_vexpand(true);
        content_stack.add_named(&scrolled, Some("list"));
        content_stack.add_named(&empty_box, Some("empty"));
        content_stack.set_visible_child_name("list");

        let body = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        body.append(&side);
        body.append(&content_stack);
        body.set_vexpand(true);

        let status = gtk::Label::new(Some(""));
        status.set_xalign(0.0);
        status.set_hexpand(true);
        status.set_ellipsize(gtk::pango::EllipsizeMode::Middle);
        status.add_css_class("wcos-status");
        let progress = gtk::ProgressBar::new();
        progress.set_hexpand(true);
        progress.set_valign(gtk::Align::Center);
        let cancel_button = button("Stop", "Stop this operation");
        let progress_box = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        progress_box.append(&progress);
        progress_box.append(&cancel_button);
        progress_box.set_visible(false);
        let bottom = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        bottom.append(&status);
        bottom.append(&progress_box);

        let root = gtk::Box::new(gtk::Orientation::Vertical, 0);
        root.append(&toolbar);
        root.append(&body);
        root.append(&bottom);
        win.set_child(Some(&root));

        let locations = Locations::from_env();
        let home = locations.home.clone().unwrap_or_else(|| PathBuf::from("/"));
        let this = Rc::new(Explorer {
            win,
            address,
            search,
            back,
            forward,
            up,
            store,
            selection,
            view,
            content_stack,
            empty_title,
            empty_detail,
            empty_action,
            places,
            status,
            progress,
            cancel_button,
            progress_box,
            place: RefCell::new(Place::Folder(home.clone())),
            rows: RefCell::new(Vec::new()),
            history: RefCell::new(Vec::new()),
            future: RefCell::new(Vec::new()),
            clipboard: RefCell::new(None),
            undo: RefCell::new(UndoStack::default()),
            trash: Trash::home(),
            locations,
            home,
            busy: Cell::new(false),
            cancel: RefCell::new(Cancel::new()),
            rx: RefCell::new(None),
            asking: RefCell::new(None),
            trash_full: RefCell::new(Vec::new()),
            show_hidden: Cell::new(false),
            revealed_archive_file: RefCell::new(None),
            menu_point: Cell::new(None),
            name_items: RefCell::new(Vec::new()),
        });
        {
            let me = Rc::downgrade(&this);
            this.empty_action.connect_clicked(move |_| {
                let Some(me) = me.upgrade() else { return };
                if !me.search.text().trim().is_empty() {
                    me.search.set_text("");
                    me.apply_filter();
                } else {
                    let home = me.home.clone();
                    me.go(Place::Folder(home), true);
                }
            });
        }
        this.add_columns();
        this.connect(&root);
        this.fill_places();
        let first = start
            .filter(|p| p.is_dir())
            .unwrap_or_else(|| this.home.clone());
        this.go(Place::Folder(first), false);
        this.win.present();
        this
    }

    fn column(
        title: &str,
        expand: bool,
        sort_by: SortBy,
        f: fn(&Row) -> String,
    ) -> gtk::ColumnViewColumn {
        let factory = gtk::SignalListItemFactory::new();
        factory.connect_setup(|_, item| {
            let Some(item) = item.downcast_ref::<gtk::ListItem>() else {
                return;
            };
            let label = gtk::Label::new(None);
            label.set_xalign(0.0);
            label.set_ellipsize(gtk::pango::EllipsizeMode::Middle);
            // Plain text only: names are never parsed as markup.
            label.set_use_markup(false);
            item.set_child(Some(&label));
        });
        factory.connect_bind(move |_, item| {
            let Some(item) = item.downcast_ref::<gtk::ListItem>() else {
                return;
            };
            let (Some(obj), Some(child)) = (item.item(), item.child()) else {
                return;
            };
            let (Some(obj), Some(label)) = (
                obj.downcast_ref::<glib::BoxedAnyObject>(),
                child.downcast_ref::<gtk::Label>(),
            ) else {
                return;
            };
            let row = obj.borrow::<Row>();
            label.set_text(&f(&row));
        });
        let sorter = gtk::CustomSorter::new(move |a, b| {
            let (Some(a), Some(b)) = (
                a.downcast_ref::<glib::BoxedAnyObject>(),
                b.downcast_ref::<glib::BoxedAnyObject>(),
            ) else {
                return gtk::Ordering::Equal;
            };
            let (ra, rb) = (a.borrow::<Row>(), b.borrow::<Row>());
            compare_rows(&ra, &rb, sort_by).into()
        });
        let col = gtk::ColumnViewColumn::new(Some(title), Some(factory));
        col.set_expand(expand);
        col.set_sorter(Some(&sorter));
        col
    }

    fn name_column(self: &Rc<Self>) -> gtk::ColumnViewColumn {
        let factory = gtk::SignalListItemFactory::new();
        let me_setup = self.clone();
        factory.connect_setup(move |_, item| {
            let Some(item) = item.downcast_ref::<gtk::ListItem>() else {
                return;
            };
            let label = gtk::Label::new(None);
            label.set_xalign(0.0);
            label.set_ellipsize(gtk::pango::EllipsizeMode::Middle);
            label.set_use_markup(false);

            let drag = gtk::DragSource::new();
            drag.set_actions(gdk::DragAction::MOVE | gdk::DragAction::COPY);
            let me = me_setup.clone();
            let item_weak = item.downgrade();
            drag.connect_prepare(move |_, _, _| {
                if me.in_trash() {
                    return None;
                }
                let item = item_weak.upgrade()?;
                let obj = item.item()?;
                let obj = obj.downcast_ref::<glib::BoxedAnyObject>()?;
                let dragged = obj.borrow::<Row>().path.clone();
                if dragged.as_os_str().is_empty() {
                    return None;
                }
                let selected: Vec<PathBuf> = me.selected().into_iter().map(|r| r.path).collect();
                let paths = if selected.iter().any(|p| p == &dragged) {
                    selected
                } else {
                    vec![dragged]
                };
                Some(file_list_provider(&paths))
            });
            label.add_controller(drag);

            let drop_target = gtk::DropTarget::new(
                gdk::FileList::static_type(),
                gdk::DragAction::MOVE | gdk::DragAction::COPY,
            );
            let me = me_setup.clone();
            let item_weak = item.downgrade();
            drop_target.connect_drop(move |target, value, _, _| {
                if me.in_trash() {
                    return false;
                }
                let Some(item) = item_weak.upgrade() else {
                    return false;
                };
                let Some(obj) = item.item() else {
                    return false;
                };
                let Some(obj) = obj.downcast_ref::<glib::BoxedAnyObject>() else {
                    return false;
                };
                let row = obj.borrow::<Row>().clone();
                if !row.is_dir || row.path.as_os_str().is_empty() {
                    return false;
                }
                let Ok(list) = value.get::<gdk::FileList>() else {
                    return false;
                };
                let paths = local_paths_from_file_list(&list);
                let copy = target
                    .current_drop()
                    .map(|d| d.actions() == gdk::DragAction::COPY)
                    .unwrap_or(false);
                me.handle_drop(paths, row.path, copy)
            });
            label.add_controller(drop_target);

            {
                let mut items = me_setup.name_items.borrow_mut();
                items.retain(|w| w.upgrade().is_some());
                items.push(item.downgrade());
            }
            item.set_child(Some(&label));
        });
        factory.connect_bind(move |_, item| {
            let Some(item) = item.downcast_ref::<gtk::ListItem>() else {
                return;
            };
            let (Some(obj), Some(child)) = (item.item(), item.child()) else {
                return;
            };
            let (Some(obj), Some(label)) = (
                obj.downcast_ref::<glib::BoxedAnyObject>(),
                child.downcast_ref::<gtk::Label>(),
            ) else {
                return;
            };
            let row = obj.borrow::<Row>();
            if row.is_dir {
                label.set_text(&format!("{}  (folder)", row.name));
            } else {
                label.set_text(&row.name);
            }
        });
        let sorter = gtk::CustomSorter::new(move |a, b| {
            let (Some(a), Some(b)) = (
                a.downcast_ref::<glib::BoxedAnyObject>(),
                b.downcast_ref::<glib::BoxedAnyObject>(),
            ) else {
                return gtk::Ordering::Equal;
            };
            let (ra, rb) = (a.borrow::<Row>(), b.borrow::<Row>());
            compare_rows(&ra, &rb, SortBy::Name).into()
        });
        let col = gtk::ColumnViewColumn::new(Some("Name"), Some(factory));
        col.set_expand(true);
        col.set_sorter(Some(&sorter));
        col
    }

    fn add_columns(self: &Rc<Self>) {
        let name_col = self.name_column();
        self.view.append_column(&name_col);
        self.view
            .append_column(&Self::column("Size", false, SortBy::Size, |r| {
                r.size.clone()
            }));
        self.view
            .append_column(&Self::column("Modified", false, SortBy::Modified, |r| {
                r.modified.clone()
            }));
        self.view
            .sort_by_column(Some(&name_col), gtk::SortType::Ascending);
        if self.trash.is_some() {
            // Original location is shown in the status line when selected.
        }
    }

    fn fill_places(self: &Rc<Self>) {
        let mut items: Vec<(String, Place)> =
            vec![("Home".into(), Place::Folder(self.home.clone()))];
        items.push(("Recycle Bin".into(), Place::Trash));
        for (letter, path) in self.locations.drives() {
            items.push((
                format!("{}: Windows drive", letter.to_ascii_uppercase()),
                Place::Folder(path),
            ));
        }
        for (name, path) in mounted_drives() {
            items.push((name, Place::Folder(path)));
        }
        for (name, place) in items {
            let label = gtk::Label::new(Some(&name));
            label.set_xalign(0.0);
            label.set_use_markup(false);
            label.set_ellipsize(gtk::pango::EllipsizeMode::End);
            let row = gtk::ListBoxRow::new();
            row.set_child(Some(&label));
            self.places.append(&row);
            let me = self.clone();
            let click_place = place.clone();
            let gesture = gtk::GestureClick::new();
            gesture.connect_released(move |_, _, _, _| me.go(click_place.clone(), true));
            row.add_controller(gesture);
            let me_key = self.clone();
            let key_place = place.clone();
            row.connect_activate(move |_| me_key.go(key_place.clone(), true));

            let drop_target = gtk::DropTarget::new(
                gdk::FileList::static_type(),
                gdk::DragAction::MOVE | gdk::DragAction::COPY,
            );
            let me = self.clone();
            drop_target.connect_drop(move |target, value, _, _| {
                let Ok(list) = value.get::<gdk::FileList>() else {
                    return false;
                };
                let paths = local_paths_from_file_list(&list);
                if paths.is_empty() {
                    return false;
                }
                match &place {
                    Place::Folder(dest) => {
                        let copy = target
                            .current_drop()
                            .map(|d| d.actions() == gdk::DragAction::COPY)
                            .unwrap_or(false);
                        me.handle_drop(paths, dest.clone(), copy)
                    }
                    Place::Trash => {
                        me.start(Job::Recycle(paths));
                        true
                    }
                }
            });
            row.add_controller(drop_target);
        }
    }

    // -------------------------------------------------------------------------------------
    // Navigation

    fn go(self: &Rc<Self>, place: Place, record: bool) {
        if record {
            let current = self.place.borrow().clone();
            if current != place {
                self.history.borrow_mut().push(current);
                self.future.borrow_mut().clear();
            }
        }
        *self.place.borrow_mut() = place;
        if !self.search.text().is_empty() {
            self.search.set_text("");
        }
        self.reload();
    }

    fn reload(self: &Rc<Self>) {
        let place = self.place.borrow().clone();
        let mut rows = Vec::new();
        let mut problem = None;
        match &place {
            Place::Folder(dir) => {
                self.address.set_text(&address::display_path(dir));
                match fsops::list_dir(dir) {
                    Ok(entries) => {
                        for e in entries {
                            if e.is_hidden()
                                && !self.show_hidden.get()
                                && self.revealed_archive_file.borrow().as_ref() != Some(&e.path)
                            {
                                continue;
                            }
                            rows.push(row_from_entry(e));
                        }
                    }
                    Err(e) => problem = Some(e.message()),
                }
                self.win.set_title(Some(&format!(
                    "{} - Files",
                    clean(&fsops::display_name(dir), 80)
                )));
            }
            Place::Trash => {
                self.address.set_text("Recycle Bin");
                self.win.set_title(Some("Recycle Bin - Files"));
                match self.trash.as_ref().map(|t| t.list()) {
                    Some(Ok(items)) => {
                        for t in items {
                            rows.push(Row {
                                name: t.display(),
                                size: if t.is_dir {
                                    String::new()
                                } else {
                                    human_size(t.size)
                                },
                                size_bytes: if t.is_dir { 0 } else { t.size },
                                modified: clean(&t.deleted.replace('T', " "), 40),
                                modified_ts: 0,
                                is_dir: t.is_dir,
                                path: PathBuf::new(),
                                trash_name: Some(t.name),
                                original: Some(t.original),
                            });
                        }
                    }
                    Some(Err(e)) => problem = Some(e.message()),
                    None => problem = Some("The Recycle Bin isn't available.".into()),
                }
            }
        }
        *self.rows.borrow_mut() = rows;
        self.apply_filter_with_problem(problem);
        self.back.set_sensitive(!self.history.borrow().is_empty());
        self.forward.set_sensitive(!self.future.borrow().is_empty());
        let can_up = matches!(&place, Place::Folder(p) if p.parent().is_some());
        self.up.set_sensitive(can_up);
    }

    fn say(&self, text: &str) {
        self.status.set_text(text);
    }

    fn apply_filter(&self) {
        self.apply_filter_with_problem(None);
    }

    fn apply_filter_with_problem(&self, problem: Option<String>) {
        let query = self.search.text().to_string();
        let all_rows = self.rows.borrow();
        let total = all_rows.len();
        let visible = filter_rows(&all_rows, &query);
        self.store.remove_all();
        for r in &visible {
            self.store.append(&glib::BoxedAnyObject::new(r.clone()));
        }
        let shown = visible.len();
        let place = self.place.borrow().clone();
        let trimmed = query.trim();
        match problem {
            Some(ref p) => self.say(p),
            None if !trimmed.is_empty() && shown == 0 => {
                self.say(&format!("No items match \"{}\".", clean(trimmed, 60)));
            }
            None if !trimmed.is_empty() => {
                self.say(&format!(
                    "{shown} of {total} items matching \"{}\"",
                    clean(trimmed, 60)
                ));
            }
            None if shown == 0 => self.say(if place == Place::Trash {
                "The Recycle Bin is empty."
            } else {
                "This folder is empty."
            }),
            None => self.say(&if shown == 1 {
                "1 item".to_string()
            } else {
                format!("{shown} items")
            }),
        }
        if let Some((title, detail, action_label)) =
            empty_or_error_state(&place, &query, shown, problem.as_deref())
        {
            self.empty_title.set_text(&title);
            self.empty_detail.set_text(&detail);
            if let Some(lbl) = action_label {
                self.empty_action.set_label(lbl);
                self.empty_action.set_visible(true);
            } else {
                self.empty_action.set_visible(false);
            }
            self.content_stack.set_visible_child_name("empty");
        } else {
            self.content_stack.set_visible_child_name("list");
        }
    }

    fn go_back(self: &Rc<Self>) {
        // Release the history borrow before navigating, which reads it again.
        let previous = self.history.borrow_mut().pop();
        if let Some(p) = previous {
            let current = self.place.borrow().clone();
            self.future.borrow_mut().push(current);
            self.go(p, false);
        }
    }

    fn go_forward(self: &Rc<Self>) {
        let next = self.future.borrow_mut().pop();
        if let Some(p) = next {
            let current = self.place.borrow().clone();
            self.history.borrow_mut().push(current);
            self.go(p, false);
        }
    }

    fn go_up(self: &Rc<Self>) {
        let place = self.place.borrow().clone();
        match place {
            Place::Folder(p) => {
                if let Some(parent) = p.parent() {
                    self.go(Place::Folder(parent.to_path_buf()), true);
                }
            }
            Place::Trash => self.go(Place::Folder(self.home.clone()), true),
        }
    }

    fn go_address(self: &Rc<Self>) {
        let text = self.address.text().to_string();
        if text.trim() == "Recycle Bin" {
            self.go(Place::Trash, true);
            return;
        }
        let current = match self.place.borrow().clone() {
            Place::Folder(p) => p,
            Place::Trash => self.home.clone(),
        };
        match address::resolve(&text, &current, &self.locations) {
            Ok(p) => self.go(Place::Folder(p), true),
            Err(e) => {
                self.say(&e.message());
                // Put the current location back so the bar isn't misleading.
            }
        }
    }

    fn row_at(&self, pos: u32) -> Option<Row> {
        let obj = self.selection.item(pos)?;
        let boxed = obj.downcast_ref::<glib::BoxedAnyObject>()?;
        let row = boxed.borrow::<Row>().clone();
        Some(row)
    }

    fn selected(&self) -> Vec<Row> {
        let bits = self.selection.selection();
        let mut out = Vec::new();
        for i in 0..bits.size() {
            let Ok(idx_u32) = u32::try_from(i) else {
                break;
            };
            let pos = bits.nth(idx_u32);
            if let Some(r) = self.row_at(pos) {
                out.push(r);
            }
        }
        out
    }

    fn in_trash(&self) -> bool {
        *self.place.borrow() == Place::Trash
    }

    fn current_folder(&self) -> Option<PathBuf> {
        match self.place.borrow().clone() {
            Place::Folder(p) => Some(p),
            Place::Trash => None,
        }
    }

    // -------------------------------------------------------------------------------------
    // Opening

    fn activate(self: &Rc<Self>, pos: u32) {
        let Some(row) = self.row_at(pos) else {
            return;
        };
        if self.in_trash() {
            if let Some(o) = &row.original {
                self.say(&format!("Was in: {}", clean(&o.to_string_lossy(), 200)));
            }
            return;
        }
        if row.is_dir {
            self.go(Place::Folder(row.path.clone()), true);
            return;
        }
        self.open_file(&row);
    }

    fn open_file(self: &Rc<Self>, row: &Row) {
        if !row.is_dir
            && !self.in_trash()
            && (wcos_shell::files_tabs_archive::archive_extract::is_compressed_tar(&row.path)
                || wcos_shell::files_tabs_archive::archive_extract::is_7z_archive(&row.path)
                || wcos_shell::files_tabs_archive::archive_extract::is_cab_archive(&row.path))
        {
            self.compressed_archive_browser(&row.path);
            return;
        }
        if !row.is_dir
            && !self.in_trash()
            && wcos_shell::files_tabs_archive::is_supported_archive(&row.path)
        {
            self.archive_preview_row(row);
            return;
        }
        if is_windows_program_path(&row.path) {
            self.open_windows(row.path.clone(), row.name.clone(), false);
            return;
        }
        let content_type = detect_content_type(&row.path);
        let (explicit_default, candidates) =
            wcos_shell::registry::user_apps_for_mime(&content_type);
        if let Some(reg) = explicit_default {
            self.open_windows_with_args(
                PathBuf::from(&reg.exe),
                reg.file_launch_args(&row.path),
                format!("{} ({})", reg.name, row.name),
                false,
            );
            return;
        }
        let uri = gio::File::for_path(&row.path).uri();
        let context = gdk::Display::default().map(|d| d.app_launch_context());
        if gio::AppInfo::launch_default_for_uri(&uri, context.as_ref()).is_ok() {
            return;
        }
        if let Some(reg) = candidates.into_iter().next() {
            self.open_windows_with_args(
                PathBuf::from(&reg.exe),
                reg.file_launch_args(&row.path),
                format!("{} ({})", reg.name, row.name),
                false,
            );
            return;
        }
        self.say(&format!(
            "There is no app on this computer that opens {}.",
            row.name
        ));
    }

    fn open_windows(self: &Rc<Self>, path: PathBuf, display_name: String, anyway: bool) {
        self.open_windows_with_args(path, Vec::new(), display_name, anyway);
    }

    fn open_windows_with_args(
        self: &Rc<Self>,
        path: PathBuf,
        extra_args: Vec<std::ffi::OsString>,
        display_name: String,
        anyway: bool,
    ) {
        // Never run a Windows program directly: only through wcos-open and its checks.
        let program = wcos_open();
        let mut argv: Vec<&OsStr> = vec![program.as_os_str(), OsStr::new("start")];
        if anyway {
            argv.push(OsStr::new("--anyway"));
        }
        argv.push(path.as_os_str());
        for arg in &extra_args {
            argv.push(arg.as_os_str());
        }
        let process = match gio::Subprocess::newv(&argv, gio::SubprocessFlags::STDOUT_PIPE) {
            Ok(p) => p,
            Err(_) => {
                self.say(&format!(
                    "{display_name} couldn't be opened. Windows programs need the Windows app support."
                ));
                self.show_open_card(events::could_not_open(&display_name), path, display_name);
                return;
            }
        };
        self.say(&format!("Opening {display_name}..."));
        let me = self.clone();
        glib::spawn_future_local(async move {
            me.follow_windows(process, path, display_name).await;
        });
    }

    async fn follow_windows(
        self: Rc<Self>,
        process: gio::Subprocess,
        path: PathBuf,
        display_name: String,
    ) {
        let mut reported = false;
        if let Some(out) = process.stdout_pipe() {
            let mut lines = events::Lines::default();
            while let Ok(bytes) = out.read_bytes_future(4096, glib::Priority::DEFAULT).await {
                if bytes.is_empty() {
                    break;
                }
                for line in lines.push(&bytes) {
                    if let Some(event) = events::parse(&line) {
                        reported = true;
                        if let Some(card) = events::card(event) {
                            self.show_open_card(card, path.clone(), display_name.clone());
                        }
                    }
                }
            }
        }
        let _ = process.wait_future().await;
        if !reported && process.has_exited() && process.exit_status() != 0 {
            self.show_open_card(events::could_not_open(&display_name), path, display_name);
        }
    }

    fn show_open_card(self: &Rc<Self>, mut card: Card, path: PathBuf, display_name: String) {
        filter_card_actions(&mut card, |id| find_compat_app(id).is_some());
        let asked = card.actions.contains(&Action::NotNow);
        let dialog = gtk::Window::builder()
            .transient_for(&self.win)
            .modal(asked)
            .title(&card.title)
            .default_width(360)
            .build();
        dialog.add_css_class("wcos-files");

        let body = gtk::Box::new(gtk::Orientation::Vertical, 8);
        body.set_margin_top(14);
        body.set_margin_bottom(14);
        body.set_margin_start(14);
        body.set_margin_end(14);

        let add_text = |s: &str, bold_title: bool| {
            let l = gtk::Label::new(Some(s));
            l.set_xalign(0.0);
            l.set_wrap(true);
            l.set_wrap_mode(gtk::pango::WrapMode::WordChar);
            l.set_max_width_chars(44);
            l.set_use_markup(false);
            if bold_title {
                l.add_css_class("title-4");
            }
            body.append(&l);
        };
        add_text(&card.title, true);
        for line in &card.lines {
            add_text(line, false);
        }

        // One button per row so text does not clip in larger fonts.
        for action in card.actions {
            let b = gtk::Button::with_label(&action.text());
            if let Some(l) = b.child().and_downcast::<gtk::Label>() {
                l.set_ellipsize(gtk::pango::EllipsizeMode::End);
            }
            let me = self.clone();
            let d = dialog.clone();
            let path = path.clone();
            let display_name = display_name.clone();
            b.connect_clicked(move |_| {
                d.close();
                me.handle_open_action(&action, &path, &display_name);
            });
            body.append(&b);
        }

        dialog.set_child(Some(&body));
        dialog.present();
    }

    fn handle_open_action(self: &Rc<Self>, action: &Action, path: &Path, display_name: &str) {
        match action {
            Action::TryAnyway => {
                self.open_windows(path.to_path_buf(), display_name.to_string(), true);
            }
            Action::NotNow => remember_open_choice("later", path),
            Action::Mute => remember_open_choice("mute", path),
            Action::OpenAlternative(alt) => {
                if let Some(info) = find_compat_app(&alt.id) {
                    let context = gdk::Display::default().map(|d| d.app_launch_context());
                    if info.launch(&[], context.as_ref()).is_err() {
                        self.say(&format!("{} couldn't be opened.", alt.name));
                    }
                }
            }
            Action::Dismiss | Action::Details(_) | Action::EndApp | Action::Wait => {}
        }
    }

    fn open_with_selection(self: &Rc<Self>) {
        if self.in_trash() {
            return;
        }
        let sel = self.selected();
        let [row] = sel.as_slice() else {
            self.say("Select one file for Open with.");
            return;
        };
        if row.is_dir {
            self.say("Choose a file for Open with.");
            return;
        }
        if is_windows_program_path(&row.path) {
            self.say("Windows programs open through Windows app support.");
            self.open_windows(row.path.clone(), row.name.clone(), false);
            return;
        }
        self.show_open_with(&row.path, &row.name);
    }

    fn show_open_with(self: &Rc<Self>, path: &Path, display_name: &str) {
        let file = gio::File::for_path(path);
        let content_type = file
            .query_info(
                "standard::content-type",
                gio::FileQueryInfoFlags::NONE,
                gio::Cancellable::NONE,
            )
            .ok()
            .and_then(|info| info.content_type())
            .map(|s| s.to_string())
            .unwrap_or_else(|| {
                let (ct, _) = gio::content_type_guess(Some(path), None::<&[u8]>);
                ct.to_string()
            });

        enum OpenWithChoice {
            Registered(Box<wcos_shell::registry::RegisteredApp>),
            System(gio::AppInfo),
        }
        impl OpenWithChoice {
            fn display_name(&self) -> String {
                match self {
                    Self::Registered(r) => r.name.clone(),
                    Self::System(a) => a.display_name().to_string(),
                }
            }
        }

        let mut seen = std::collections::HashSet::new();
        let mut apps: Vec<OpenWithChoice> = Vec::new();
        let (_, reg_for_mime) = wcos_shell::registry::user_apps_for_mime(&content_type);
        for reg in reg_for_mime {
            if seen.insert(reg.id.clone()) {
                apps.push(OpenWithChoice::Registered(Box::new(reg)));
            }
        }
        for list in [
            gio::AppInfo::recommended_for_type(&content_type),
            gio::AppInfo::all_for_type(&content_type),
        ] {
            for app in list {
                let key = app
                    .id()
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| app.display_name().to_string());
                if seen.insert(key) {
                    apps.push(OpenWithChoice::System(app));
                }
            }
        }
        let recommended_count = apps.len();
        for reg in wcos_shell::registry::discover_user_apps() {
            if reg.accepts_file && seen.insert(reg.id.clone()) {
                apps.push(OpenWithChoice::Registered(Box::new(reg)));
            }
        }
        for app in gio::AppInfo::all().into_iter().filter(|a| a.should_show()) {
            let key = app
                .id()
                .map(|s| s.to_string())
                .unwrap_or_else(|| app.display_name().to_string());
            if seen.insert(key) {
                apps.push(OpenWithChoice::System(app));
            }
        }

        let dialog = gtk::Window::builder()
            .transient_for(&self.win)
            .modal(true)
            .title(format!("Open \"{}\" with", clean(display_name, 60)))
            .default_width(420)
            .default_height(420)
            .build();
        dialog.add_css_class("wcos-files");

        let root = gtk::Box::new(gtk::Orientation::Vertical, 10);
        root.set_margin_top(12);
        root.set_margin_bottom(12);
        root.set_margin_start(12);
        root.set_margin_end(12);

        let intro = gtk::Label::new(Some(if recommended_count == 0 {
            "No app is set for this file type. Choose an app to try:"
        } else {
            "Choose an app to open this file:"
        }));
        intro.set_xalign(0.0);
        intro.set_wrap(true);
        intro.set_use_markup(false);
        root.append(&intro);

        let list = gtk::ListBox::new();
        list.set_selection_mode(gtk::SelectionMode::Single);
        for app in &apps {
            let name = clean(&app.display_name(), 80);
            let label = gtk::Label::new(Some(&name));
            label.set_xalign(0.0);
            label.set_use_markup(false);
            label.set_margin_top(6);
            label.set_margin_bottom(6);
            label.set_margin_start(8);
            label.set_margin_end(8);
            let row = gtk::ListBoxRow::new();
            row.set_child(Some(&label));
            list.append(&row);
        }
        if let Some(first) = list.row_at_index(0) {
            list.select_row(Some(&first));
        }

        let scroller = gtk::ScrolledWindow::builder()
            .child(&list)
            .vexpand(true)
            .build();
        root.append(&scroller);

        let make_default = gtk::CheckButton::with_label("Always use this app for this file type");
        root.append(&make_default);

        let cancel = gtk::Button::with_label("Cancel");
        let open = gtk::Button::with_label("Open");
        open.add_css_class("wcos-action");
        open.set_sensitive(!apps.is_empty());
        let buttons = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        buttons.set_halign(gtk::Align::End);
        buttons.append(&cancel);
        buttons.append(&open);
        root.append(&buttons);

        dialog.set_child(Some(&root));

        let launch_selected = {
            let me = self.clone();
            let dialog = dialog.clone();
            let list = list.clone();
            let make_default = make_default.clone();
            let path = path.to_path_buf();
            let display_name = display_name.to_string();
            let content_type = content_type.clone();
            let apps = Rc::new(apps);
            Rc::new(move || {
                let Some(row) = list.selected_row() else {
                    return;
                };
                let Ok(idx) = usize::try_from(row.index()) else {
                    return;
                };
                let Some(app) = apps.get(idx) else {
                    return;
                };
                match app {
                    OpenWithChoice::Registered(reg) => {
                        if make_default.is_active() {
                            if let Some(info) =
                                gio::DesktopAppInfo::from_filename(&reg.desktop_path)
                            {
                                let _ = info.set_as_default_for_type(&content_type);
                            }
                        }
                        me.open_windows_with_args(
                            PathBuf::from(&reg.exe),
                            reg.file_launch_args(&path),
                            format!("{} ({})", reg.name, display_name),
                            false,
                        );
                    }
                    OpenWithChoice::System(app) => {
                        if make_default.is_active() {
                            let _ = app.set_as_default_for_type(&content_type);
                        }
                        let context = gdk::Display::default().map(|d| d.app_launch_context());
                        let f = gio::File::for_path(&path);
                        if app.launch(&[f], context.as_ref()).is_err() {
                            me.say(&format!(
                                "{} couldn't open {}.",
                                clean(&app.display_name(), 60),
                                display_name
                            ));
                        }
                    }
                }
                dialog.close();
            })
        };

        let run = launch_selected.clone();
        open.connect_clicked(move |_| run());
        let run = launch_selected.clone();
        list.connect_row_activated(move |_, _| run());
        let d = dialog.clone();
        cancel.connect_clicked(move |_| d.close());
        dialog.present();
    }

    fn archive_preview_selection(self: &Rc<Self>) {
        if self.in_trash() {
            return;
        }
        let sel = self.selected();
        let [row] = sel.as_slice() else {
            self.say("Select one archive to preview extraction.");
            return;
        };
        if row.is_dir || !wcos_shell::files_tabs_archive::is_supported_archive(&row.path) {
            self.say("Select one archive to preview extraction.");
            return;
        }
        self.archive_preview_row(row);
    }

    fn archive_preview_row(self: &Rc<Self>, row: &Row) {
        use wcos_shell::files_tabs_archive::{ArchiveExtractPreview, ARCHIVE_PREVIEW_ENV};

        let input = std::env::var_os(ARCHIVE_PREVIEW_ENV);
        if input.is_none()
            && (wcos_shell::files_tabs_archive::archive_extract::is_compressed_tar(&row.path)
                || wcos_shell::files_tabs_archive::archive_extract::is_7z_archive(&row.path)
                || wcos_shell::files_tabs_archive::archive_extract::is_cab_archive(&row.path))
        {
            self.compressed_archive_browser(&row.path);
            return;
        }

        fn label(text: &str) -> gtk::Label {
            let l = gtk::Label::new(Some(text));
            l.set_use_markup(false);
            l.set_xalign(0.0);
            l.set_wrap(true);
            l.set_wrap_mode(gtk::pango::WrapMode::WordChar);
            l.set_selectable(false);
            l
        }

        let dialog = gtk::Window::builder()
            .transient_for(&self.win)
            .modal(false)
            .title("Archive extraction preview")
            .default_width(680)
            .default_height(610)
            .build();
        dialog.add_css_class("wcos-files");
        let root = gtk::Box::new(gtk::Orientation::Vertical, 10);
        root.set_margin_top(14);
        root.set_margin_bottom(14);
        root.set_margin_start(14);
        root.set_margin_end(14);
        root.append(&label(
            "Select one member, then choose Scan and extract. The file is extracted only if the scan is clean and is never opened automatically.",
        ));

        match ArchiveExtractPreview::for_selection(
            &row.path,
            &self.home,
            input.as_deref().map(Path::new),
        ) {
            Err(reason) => {
                root.append(&label(&format!(
                    "Blocked: {}",
                    clean(&wcos_shell::text::scrub_user_path(&reason), 500)
                )));
            }
            Ok(preview) => {
                let preview = Rc::new(preview);
                let title = label(preview.title());
                title.add_css_class("heading");
                root.append(&title);

                let list = gtk::ListBox::new();
                list.add_css_class("wcos-archive-preview-list");
                list.set_selection_mode(gtk::SelectionMode::Single);
                list.update_property(&[gtk::accessible::Property::Label("Archive contents")]);
                for entry in preview.entries() {
                    let item = gtk::ListBoxRow::new();
                    let l = gtk::Label::new(Some(&format!(
                        "{} ({})",
                        clean(&entry.name, 1024),
                        human_size(entry.size)
                    )));
                    l.set_use_markup(false);
                    l.set_xalign(0.0);
                    l.set_wrap(true);
                    l.set_wrap_mode(gtk::pango::WrapMode::WordChar);
                    item.set_child(Some(&l));
                    list.append(&item);
                }
                let scroll = gtk::ScrolledWindow::new();
                scroll.set_hscrollbar_policy(gtk::PolicyType::Never);
                scroll.set_vexpand(true);
                scroll.set_child(Some(&list));
                root.append(&scroll);

                root.append(&label("Planned extract command"));
                let command = label("");
                command.set_selectable(true);
                root.append(&command);
                let status = label("");
                root.append(&status);

                let show = {
                    let preview = preview.clone();
                    let command = command.clone();
                    let status = status.clone();
                    move |index: Option<usize>| {
                        let item = preview.select(index.unwrap_or(usize::MAX));
                        command.set_text(item.command.as_deref().unwrap_or("No command planned."));
                        status.set_text(&item.status);
                    }
                };
                if let Some(first) = list.row_at_index(0) {
                    list.select_row(Some(&first));
                    show(Some(0));
                } else {
                    show(None);
                }
                attach_archive_scan(
                    self,
                    &dialog,
                    &root,
                    preview.clone(),
                    &list,
                    &command,
                    &status,
                );
            }
        }

        let close = gtk::Button::with_label("Close");
        close.set_halign(gtk::Align::End);
        let d = dialog.clone();
        close.connect_clicked(move |_| d.close());
        root.append(&close);
        dialog.set_child(Some(&root));
        dialog.present();
        close.grab_focus();
    }

    fn properties_selection(self: &Rc<Self>) {
        if self.in_trash() {
            let sel = self.selected();
            if let [row] = sel.as_slice() {
                if let Some(orig) = &row.original {
                    self.say(&format!(
                        "Original location: {}",
                        clean(&orig.to_string_lossy(), 200)
                    ));
                }
            }
            return;
        }
        let sel = self.selected();
        let [row] = sel.as_slice() else {
            self.say("Select one item to see Properties.");
            return;
        };
        let props = match fsops::properties(&row.path) {
            Ok(p) => p,
            Err(e) => {
                self.say(&e.message());
                return;
            }
        };

        let dialog = gtk::Window::builder()
            .transient_for(&self.win)
            .modal(false)
            .title(format!("{} - Properties", clean(&props.name, 60)))
            .default_width(420)
            .build();
        dialog.add_css_class("wcos-files");

        let root = gtk::Box::new(gtk::Orientation::Vertical, 12);
        root.set_margin_top(14);
        root.set_margin_bottom(14);
        root.set_margin_start(14);
        root.set_margin_end(14);

        let grid = gtk::Grid::new();
        grid.set_row_spacing(8);
        grid.set_column_spacing(14);

        let add_row = |idx: i32, key: &str, val: &str| -> gtk::Label {
            let k = gtk::Label::new(Some(key));
            k.set_xalign(0.0);
            k.set_valign(gtk::Align::Start);
            k.add_css_class("wcos-status");
            k.set_use_markup(false);

            let v = gtk::Label::new(Some(val));
            v.set_xalign(0.0);
            v.set_hexpand(true);
            v.set_wrap(true);
            v.set_wrap_mode(gtk::pango::WrapMode::WordChar);
            v.set_selectable(true);
            v.set_use_markup(false);

            grid.attach(&k, 0, idx, 1, 1);
            grid.attach(&v, 1, idx, 1, 1);
            v
        };

        let mut r = 0;
        add_row(r, "Name", &props.name);
        r += 1;
        add_row(r, "Type", &props.kind);
        r += 1;
        add_row(r, "Location", &props.location);
        r += 1;
        let size_label = add_row(
            r,
            "Size",
            &if props.is_dir {
                "Calculating...".to_string()
            } else {
                format!("{} ({} bytes)", human_size(props.size), props.size)
            },
        );
        r += 1;
        add_row(r, "Modified", &fsops::format_time(props.modified));
        r += 1;
        add_row(r, "Permissions", &props.permissions);
        r += 1;
        if let Some(target) = &props.link_target {
            add_row(r, "Points to", target);
        }
        root.append(&grid);

        let close = gtk::Button::with_label("Close");
        let buttons = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        buttons.set_halign(gtk::Align::End);
        buttons.append(&close);
        root.append(&buttons);
        dialog.set_child(Some(&root));

        let cancel = Cancel::new();
        if props.is_dir {
            let dir = row.path.clone();
            let c = cancel.clone();
            let (tx, rx) = mpsc::channel();
            std::thread::spawn(move || {
                let res = fsops::summarize_folder(&dir, &c);
                let _ = tx.send(res);
            });
            glib::timeout_add_local(Duration::from_millis(80), move || match rx.try_recv() {
                Ok(Ok(s)) => {
                    size_label.set_text(&format!(
                        "{} ({} files, {} folders)",
                        human_size(s.bytes),
                        s.files,
                        s.folders
                    ));
                    glib::ControlFlow::Break
                }
                Ok(Err(_)) | Err(mpsc::TryRecvError::Disconnected) => {
                    size_label.set_text("Unavailable");
                    glib::ControlFlow::Break
                }
                Err(mpsc::TryRecvError::Empty) => glib::ControlFlow::Continue,
            });
        }

        let c = cancel.clone();
        dialog.connect_close_request(move |_| {
            c.cancel();
            glib::Propagation::Proceed
        });
        let d = dialog.clone();
        close.connect_clicked(move |_| d.close());
        dialog.present();
    }

    // -------------------------------------------------------------------------------------
    // Commands

    fn copy_selection(self: &Rc<Self>, cut: bool) {
        if self.in_trash() {
            return;
        }
        let paths: Vec<PathBuf> = self.selected().into_iter().map(|r| r.path).collect();
        if paths.is_empty() {
            self.say("Select something first.");
            return;
        }
        let n = paths.len();
        let gnome = glib::Bytes::from_owned(encode_clipboard_files(&paths, cut).into_bytes());
        let uris = glib::Bytes::from_owned(encode_uri_list(&paths).into_bytes());
        let provider = gdk::ContentProvider::new_union(&[
            gdk::ContentProvider::for_bytes("x-special/gnome-copied-files", &gnome),
            gdk::ContentProvider::for_bytes("text/uri-list", &uris),
        ]);
        let _ = self.win.clipboard().set_content(Some(&provider));
        *self.clipboard.borrow_mut() = Some(Clipboard { paths, cut });
        self.say(&format!(
            "{} {}. Open a folder and choose Paste.",
            n,
            if cut {
                "ready to move"
            } else {
                "ready to copy"
            }
        ));
    }

    fn paste(self: &Rc<Self>) {
        let Some(dest) = self.current_folder() else {
            self.say("Items can't be pasted into the Recycle Bin.");
            return;
        };
        if let Some(clip) = self.clipboard.borrow().clone() {
            match plan_paste(&clip, &dest) {
                Ok(plan) => {
                    if !plan.copy {
                        *self.clipboard.borrow_mut() = None;
                    }
                    self.run_drop_plan(plan);
                }
                Err(msg) => self.say(msg),
            }
            return;
        }
        let me = self.clone();
        self.win.clipboard().read_async(
            &["x-special/gnome-copied-files", "text/uri-list"],
            glib::Priority::DEFAULT,
            None::<&gio::Cancellable>,
            move |res| {
                let Ok((stream, _mime)) = res else {
                    me.say("Nothing has been copied yet.");
                    return;
                };
                let mut bytes = Vec::new();
                let mut buf = [0u8; 4096];
                while let Ok(n) = stream.read(&mut buf, None::<&gio::Cancellable>) {
                    if n == 0 || bytes.len() > 1_048_576 {
                        break;
                    }
                    bytes.extend_from_slice(&buf[..n]);
                }
                let text = String::from_utf8_lossy(&bytes);
                let Some((paths, cut)) = decode_clipboard_files(&text) else {
                    me.say("Nothing has been copied yet.");
                    return;
                };
                let clip = Clipboard { paths, cut };
                match plan_paste(&clip, &dest) {
                    Ok(plan) => me.run_drop_plan(plan),
                    Err(msg) => me.say(msg),
                }
            },
        );
    }

    fn handle_drop(self: &Rc<Self>, paths: Vec<PathBuf>, dest: PathBuf, copy: bool) -> bool {
        match plan_drop(&paths, &dest, copy) {
            Ok(plan) => {
                self.run_drop_plan(plan);
                true
            }
            Err(msg) => {
                self.say(msg);
                false
            }
        }
    }

    fn run_drop_plan(self: &Rc<Self>, plan: DropPlan) {
        if plan.copy {
            self.start(Job::Copy(plan.paths, plan.dest));
        } else {
            self.start(Job::Move(plan.paths, plan.dest));
        }
    }

    fn recycle_selection(self: &Rc<Self>) {
        let sel = self.selected();
        if sel.is_empty() {
            self.say("Select something first.");
            return;
        }
        if self.in_trash() {
            let names = sel.into_iter().filter_map(|r| r.trash_name).collect();
            self.confirm_delete_forever_trash(names);
            return;
        }
        self.start(Job::Recycle(sel.into_iter().map(|r| r.path).collect()));
    }

    fn delete_forever_selection(self: &Rc<Self>) {
        let sel = self.selected();
        if sel.is_empty() {
            self.say("Select something first.");
            return;
        }
        if self.in_trash() {
            self.confirm_delete_forever_trash(
                sel.into_iter().filter_map(|r| r.trash_name).collect(),
            );
        } else {
            let paths: Vec<PathBuf> = sel.iter().map(|r| r.path.clone()).collect();
            let names = describe(&sel);
            let me = self.clone();
            ask_buttons(
                &self.win,
                &format!("Delete {names} permanently?"),
                "This can't be undone.",
                &["Cancel", "Delete permanently"],
                move |i| {
                    if i == 1 {
                        me.start(Job::DeleteForever(paths.clone()));
                    }
                },
            );
        }
    }

    fn confirm_delete_forever_trash(self: &Rc<Self>, names: Vec<OsString>) {
        if names.is_empty() {
            return;
        }
        let me = self.clone();
        let n = names.len();
        ask_buttons(
            &self.win,
            &format!(
                "Delete {} permanently?",
                if n == 1 {
                    "this item".to_string()
                } else {
                    format!("these {n} items")
                }
            ),
            "This can't be undone.",
            &["Cancel", "Delete permanently"],
            move |i| {
                if i == 1 {
                    me.start(Job::DeleteTrashForever(names.clone()));
                }
            },
        );
    }

    fn confirm_empty_trash(self: &Rc<Self>) {
        let me = self.clone();
        ask_buttons(
            &self.win,
            "Empty the Recycle Bin?",
            "Everything in it will be deleted permanently. This can't be undone.",
            &["Cancel", "Empty Recycle Bin"],
            move |i| {
                if i == 1 {
                    me.start(Job::EmptyTrash);
                }
            },
        );
    }

    fn restore_selection(self: &Rc<Self>) {
        if !self.in_trash() {
            return;
        }
        let names: Vec<OsString> = self
            .selected()
            .into_iter()
            .filter_map(|r| r.trash_name)
            .collect();
        if names.is_empty() {
            self.say("Select something first.");
            return;
        }
        self.start(Job::Restore(names));
    }

    fn undo_last(self: &Rc<Self>) {
        if self.undo.borrow().is_empty() {
            self.say("There is nothing to undo.");
            return;
        }
        self.start(Job::Undo);
    }

    fn rename_selection(self: &Rc<Self>) {
        if self.in_trash() {
            return;
        }
        let sel = self.selected();
        let [row] = sel.as_slice() else {
            self.say("Select one item to rename.");
            return;
        };
        let path = row.path.clone();
        let current = row
            .path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let me = self.clone();
        ask_text(
            &self.win,
            "Rename",
            "New name",
            &current,
            "Rename",
            move |text| {
                me.start(Job::Rename(path.clone(), OsString::from(text), false));
            },
        );
    }

    fn new_folder(self: &Rc<Self>) {
        let Some(dir) = self.current_folder() else {
            return;
        };
        let me = self.clone();
        ask_text(
            &self.win,
            "New folder",
            "Folder name",
            "New folder",
            "Create",
            move |text| {
                me.start(Job::NewFolder(dir.clone(), OsString::from(text)));
            },
        );
    }

    fn open_selection(self: &Rc<Self>) {
        let sel = self.selection.selection();
        if sel.size() == 1 {
            self.activate(sel.nth(0));
        }
    }

    /// Right-clicking an archive targets that archive unless it is already selected.
    fn select_archive_at(&self, x: f64, y: f64) {
        if self.in_trash() {
            return;
        }
        let view: &gtk::Widget = self.view.upcast_ref();
        for weak in self.name_items.borrow().iter() {
            let Some(item) = weak.upgrade() else {
                continue;
            };
            let Some(child) = item.child() else {
                continue;
            };
            if !child.is_mapped() {
                continue;
            }
            let mut row_widget = child;
            while row_widget.css_name() != "row" {
                match row_widget.parent() {
                    Some(parent) if &parent != view => row_widget = parent,
                    _ => break,
                }
            }
            if row_widget.css_name() != "row" {
                continue;
            }
            let Some(bounds) = row_widget.compute_bounds(&self.view) else {
                continue;
            };
            let left = f64::from(bounds.x());
            let top = f64::from(bounds.y());
            if x < left
                || y < top
                || x >= left + f64::from(bounds.width())
                || y >= top + f64::from(bounds.height())
            {
                continue;
            }
            let pos = item.position();
            if let Some(row) = self.row_at(pos) {
                if !row.is_dir
                    && wcos_shell::files_tabs_archive::is_supported_archive(&row.path)
                    && !self.selection.is_selected(pos)
                {
                    self.selection.select_item(pos, true);
                }
            }
            return;
        }
    }

    fn show_menu(self: &Rc<Self>) {
        let menu = gtk::Box::new(gtk::Orientation::Vertical, 2);
        let pop = gtk::Popover::new();
        let trash = self.in_trash();
        let mut items: Vec<(&str, u8)> = Vec::new();
        if trash {
            items.extend([
                ("Restore", 1),
                ("Delete permanently", 2),
                ("Empty Recycle Bin", 3),
            ]);
        } else {
            items.extend([
                ("Open", 4),
                ("Open with...", 12),
                ("Copy", 5),
                ("Cut", 6),
                ("Paste", 7),
                ("Rename", 8),
                ("New folder", 9),
                ("Move to Recycle Bin", 10),
                ("Delete permanently", 2),
                ("Undo", 11),
                ("Properties", 13),
            ]);
        }
        if !trash {
            let sel = self.selected();
            if let [row] = sel.as_slice() {
                if !row.is_dir && wcos_shell::files_tabs_archive::is_supported_archive(&row.path) {
                    items.push(("Preview archive extraction", 14));
                }
            }
        }
        for (label, id) in items {
            let b = gtk::Button::with_label(label);
            b.set_halign(gtk::Align::Fill);
            if let Some(l) = b.child().and_downcast::<gtk::Label>() {
                l.set_xalign(0.0);
            }
            let me = self.clone();
            let p = pop.clone();
            b.connect_clicked(move |_| {
                p.popdown();
                match id {
                    1 => me.restore_selection(),
                    2 => me.delete_forever_selection(),
                    3 => me.confirm_empty_trash(),
                    4 => me.open_selection(),
                    5 => me.copy_selection(false),
                    6 => me.copy_selection(true),
                    7 => me.paste(),
                    8 => me.rename_selection(),
                    9 => me.new_folder(),
                    10 => me.recycle_selection(),
                    11 => me.undo_last(),
                    12 => me.open_with_selection(),
                    13 => me.properties_selection(),
                    14 => me.archive_preview_selection(),
                    _ => {}
                }
            });
            menu.append(&b);
        }
        pop.set_child(Some(&menu));
        let (x, y) = self.menu_point.take().unwrap_or_else(|| {
            gtk::prelude::RootExt::focus(&self.win)
                .filter(|w| w.is_ancestor(&self.view))
                .and_then(|w| w.compute_bounds(&self.view))
                .map(|bounds| {
                    (
                        wcos_shell::geometry::trunc_f64_to_i32(f64::from(bounds.x())),
                        wcos_shell::geometry::trunc_f64_to_i32(f64::from(
                            bounds.y() + bounds.height(),
                        )),
                    )
                })
                .unwrap_or((20, 20))
        });
        let x = x.clamp(0, self.view.width().saturating_sub(1).max(0));
        let y = y.clamp(0, self.view.height().saturating_sub(1).max(0));
        pop.set_pointing_to(Some(&gdk::Rectangle::new(x, y, 1, 1)));
        pop.set_position(gtk::PositionType::Bottom);
        pop.set_parent(&self.view);
        pop.connect_closed(|p| p.unparent());
        pop.popup();
    }

    // -------------------------------------------------------------------------------------
    // Worker thread

    fn start(self: &Rc<Self>, job: Job) {
        if self.busy.get() {
            self.say("Please wait for the current operation to finish.");
            return;
        }
        self.busy.set(true);
        let cancel = Cancel::new();
        *self.cancel.borrow_mut() = cancel.clone();
        let (tx, rx) = mpsc::channel();
        *self.rx.borrow_mut() = Some(rx);
        self.progress.set_fraction(0.0);
        self.progress_box.set_visible(true);

        let trash = self.trash.clone();
        let undo = self.undo.replace(UndoStack::default());
        std::thread::spawn(move || {
            run_job(job, trash, undo, cancel, tx);
        });

        let me = self.clone();
        glib::timeout_add_local(Duration::from_millis(60), move || {
            if me.poll() {
                glib::ControlFlow::Continue
            } else {
                glib::ControlFlow::Break
            }
        });
    }

    /// Handle messages from the worker. False when it has finished.
    fn poll(self: &Rc<Self>) -> bool {
        loop {
            let msg = {
                let rx = self.rx.borrow();
                match rx.as_ref() {
                    Some(rx) => rx.try_recv(),
                    None => return false,
                }
            };
            match msg {
                Ok(Msg::Progress(p)) => {
                    if p.bytes_total > 0 {
                        self.progress
                            .set_fraction((p.bytes_done as f64 / p.bytes_total as f64).min(1.0));
                    } else {
                        self.progress.pulse();
                    }
                    self.progress
                        .set_text(Some(&format!("Working on {}", clean(&p.current, 80))));
                    self.progress.set_show_text(true);
                }
                Ok(Msg::Conflict(info, reply)) => self.ask_conflict(info, reply),
                Ok(Msg::Done(d)) => {
                    let DoneMsg {
                        kind,
                        result,
                        partial,
                        undo: stack,
                        paths,
                        rename,
                    } = *d;
                    *self.undo.borrow_mut() = stack;
                    self.finish(kind, result, partial, paths, rename);
                    return false;
                }
                Err(mpsc::TryRecvError::Empty) => return true,
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.busy.set(false);
                    self.progress_box.set_visible(false);
                    *self.rx.borrow_mut() = None;
                    self.say("The operation stopped unexpectedly.");
                    self.reload();
                    return false;
                }
            }
        }
    }

    fn ask_conflict(self: &Rc<Self>, info: ConflictInfo, reply: Sender<Answer>) {
        *self.asking.borrow_mut() = Some(reply);
        let name = clean(&fsops::display_name(&info.destination), 120);
        let detail = if info.destination_is_dir && info.source_is_dir {
            "A folder with this name is already here. Replacing it removes the old folder and everything in it."
        } else {
            "An item with this name is already here."
        };
        let dialog = gtk::Window::builder()
            .transient_for(&self.win)
            .modal(true)
            .title(format!("\"{name}\" already exists"))
            .default_width(420)
            .build();
        dialog.add_css_class("wcos-files");

        let body = gtk::Label::new(Some(detail));
        body.set_xalign(0.0);
        body.set_wrap(true);

        let apply_all = gtk::CheckButton::with_label("Apply to all remaining conflicts");

        let buttons = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        buttons.set_halign(gtk::Align::End);
        for (idx, label) in [(0, "Skip"), (1, "Keep both"), (2, "Replace"), (3, "Stop")] {
            let btn = gtk::Button::with_label(label);
            if idx == 0 {
                btn.add_css_class("wcos-action");
            }
            let me = self.clone();
            let check = apply_all.clone();
            let dlg = dialog.clone();
            btn.connect_clicked(move |_| {
                let answer = conflict_answer(idx, check.is_active());
                if let Some(tx) = me.asking.borrow_mut().take() {
                    let _ = tx.send(answer);
                }
                dlg.close();
            });
            buttons.append(&btn);
        }

        let me = self.clone();
        dialog.connect_close_request(move |_| {
            if let Some(tx) = me.asking.borrow_mut().take() {
                let _ = tx.send(Answer::Skip);
            }
            glib::Propagation::Proceed
        });

        let box_ = gtk::Box::new(gtk::Orientation::Vertical, 10);
        box_.set_margin_top(14);
        box_.set_margin_bottom(14);
        box_.set_margin_start(14);
        box_.set_margin_end(14);
        box_.append(&body);
        box_.append(&apply_all);
        box_.append(&buttons);
        dialog.set_child(Some(&box_));
        dialog.present();
    }

    fn finish(
        self: &Rc<Self>,
        kind: JobKind,
        result: Result<Outcome, Error>,
        partial: Option<fsops::Undo>,
        paths: Vec<PathBuf>,
        rename: Option<(PathBuf, OsString)>,
    ) {
        self.busy.set(false);
        self.progress_box.set_visible(false);
        *self.rx.borrow_mut() = None;
        *self.asking.borrow_mut() = None;
        match result {
            Ok(out) => {
                let note = if out.skipped > 0 {
                    format!(" {} skipped.", out.skipped)
                } else {
                    String::new()
                };
                if kind != JobKind::Undo {
                    self.undo.borrow_mut().push(out.undo);
                }
                self.reload();
                if !note.is_empty() {
                    let s = self.status.text().to_string();
                    self.say(&format!("{s}.{note}"));
                }
            }
            Err(e) => {
                if kind != JobKind::Undo {
                    self.undo.borrow_mut().push(partial);
                }
                self.reload();
                if let (Some((path, name)), Error::AlreadyExists(_)) = (rename, &e) {
                    self.offer_rename_replace(path, name);
                } else if let Some((heading, detail)) = permanent_delete_prompt(&e) {
                    *self.trash_full.borrow_mut() = paths;
                    self.offer_permanent_delete(&e, heading, detail);
                } else {
                    self.say(&e.message());
                }
            }
        }
    }

    fn offer_rename_replace(self: &Rc<Self>, path: PathBuf, name: OsString) {
        let shown = clean(&name.to_string_lossy(), 120);
        let me = self.clone();
        ask_buttons(
            &self.win,
            &format!("\"{shown}\" already exists"),
            "Replacing it removes the item that is already there.",
            &["Cancel", "Replace"],
            move |i| {
                if i == 1 {
                    me.start(Job::Rename(path.clone(), name.clone(), true));
                }
            },
        );
    }

    /// Recycling failed (disk full, cross-device/non-home drive, or Recycle Bin unavailable).
    /// Nothing was deleted; permanent deletion is offered separately and only runs on explicit OK.
    fn offer_permanent_delete(self: &Rc<Self>, err: &Error, heading: &str, detail: &str) {
        let paths = self.trash_full.borrow().clone();
        self.say(&err.message());
        if paths.is_empty() {
            return;
        }
        let me = self.clone();
        ask_buttons(
            &self.win,
            heading,
            detail,
            &["Keep it", "Delete permanently"],
            move |i| {
                if i == 1 {
                    me.start(Job::DeleteForever(paths.clone()));
                }
            },
        );
    }

    fn cancel_running(&self) {
        self.cancel.borrow().cancel();
        if let Some(tx) = self.asking.borrow_mut().take() {
            let _ = tx.send(Answer::Cancel);
        }
    }

    // -------------------------------------------------------------------------------------
    // Wiring

    fn connect(self: &Rc<Self>, root: &gtk::Box) {
        let me = self.clone();
        self.back.connect_clicked(move |_| me.go_back());
        let me = self.clone();
        self.forward.connect_clicked(move |_| me.go_forward());
        let me = self.clone();
        self.up.connect_clicked(move |_| me.go_up());
        let me = self.clone();
        self.address.connect_activate(move |_| me.go_address());
        let me = self.clone();
        self.search
            .connect_search_changed(move |_| me.apply_filter());
        let me = self.clone();
        self.view.connect_activate(move |_, pos| me.activate(pos));

        let view_drop = gtk::DropTarget::new(
            gdk::FileList::static_type(),
            gdk::DragAction::MOVE | gdk::DragAction::COPY,
        );
        let me = self.clone();
        view_drop.connect_drop(move |target, value, _, _| {
            let Some(dest) = me.current_folder() else {
                return false;
            };
            let Ok(list) = value.get::<gdk::FileList>() else {
                return false;
            };
            let paths = local_paths_from_file_list(&list);
            let copy = target
                .current_drop()
                .map(|d| d.actions() == gdk::DragAction::COPY)
                .unwrap_or(false);
            me.handle_drop(paths, dest, copy)
        });
        self.view.add_controller(view_drop);
        let me = self.clone();
        self.cancel_button
            .connect_clicked(move |_| me.cancel_running());

        let me = self.clone();
        let right = gtk::GestureClick::new();
        right.set_button(gdk::BUTTON_SECONDARY);
        right.connect_pressed(move |_, _, x, y| {
            me.select_archive_at(x, y);
            me.menu_point.set(Some((
                wcos_shell::geometry::trunc_f64_to_i32(x),
                wcos_shell::geometry::trunc_f64_to_i32(y),
            )));
            me.show_menu();
        });
        self.view.add_controller(right);

        let keys = gtk::EventControllerKey::new();
        keys.set_propagation_phase(gtk::PropagationPhase::Capture);
        let me = self.clone();
        let address = self.address.clone();
        let search = self.search.clone();
        keys.connect_key_pressed(move |_, key, _, state| {
            let ctrl = state.contains(gdk::ModifierType::CONTROL_MASK);
            let shift = state.contains(gdk::ModifierType::SHIFT_MASK);
            let alt = state.contains(gdk::ModifierType::ALT_MASK);
            use gdk::Key;
            if ctrl && matches!(key, Key::f | Key::F) {
                search.grab_focus();
                search.select_region(0, -1);
                return glib::Propagation::Stop;
            }
            if key == Key::Escape && (search.has_focus() || !search.text().is_empty()) {
                search.set_text("");
                me.view.grab_focus();
                return glib::Propagation::Stop;
            }
            if key == Key::Escape && address.has_focus() {
                me.view.grab_focus();
                return glib::Propagation::Stop;
            }
            // Typing in the address or search bar keeps its own keys.
            let typing = address.has_focus() || search.has_focus();
            if alt {
                match key {
                    Key::Left => me.go_back(),
                    Key::Right => me.go_forward(),
                    Key::Up => me.go_up(),
                    Key::Return | Key::KP_Enter => me.properties_selection(),
                    _ => return glib::Propagation::Proceed,
                }
                return glib::Propagation::Stop;
            }
            if typing {
                return glib::Propagation::Proceed;
            }
            let in_view = me.view.has_focus()
                || gtk::prelude::RootExt::focus(&me.win).is_some_and(|w| w.is_ancestor(&me.view));
            match key {
                Key::Delete if shift && in_view => me.delete_forever_selection(),
                Key::Delete | Key::KP_Delete if in_view => me.recycle_selection(),
                Key::F2 if in_view => me.rename_selection(),
                Key::BackSpace if in_view => me.go_up(),
                Key::Return | Key::KP_Enter if in_view => me.open_selection(),
                Key::Menu if in_view => me.show_menu(),
                Key::z | Key::Z if ctrl => me.undo_last(),
                Key::c | Key::C if ctrl => me.copy_selection(false),
                Key::x | Key::X if ctrl => me.copy_selection(true),
                Key::v | Key::V if ctrl => me.paste(),
                Key::h | Key::H if ctrl => {
                    me.show_hidden.set(!me.show_hidden.get());
                    me.reload();
                }
                Key::n | Key::N if ctrl && shift => me.new_folder(),
                Key::a | Key::A if ctrl => {
                    me.selection.select_all();
                }
                _ => return glib::Propagation::Proceed,
            }
            glib::Propagation::Stop
        });
        root.add_controller(keys);

        // Closing the window stops a running operation.
        let me = self.clone();
        self.win.connect_close_request(move |_| {
            me.cancel_running();
            glib::Propagation::Proceed
        });
    }
}

fn wcos_open() -> OsString {
    std::env::var_os("WCOS_OPEN").unwrap_or_else(|| WCOS_OPEN.into())
}

fn remember_open_choice(command: &str, path: &Path) {
    let program = wcos_open();
    let argv: Vec<&OsStr> = vec![program.as_os_str(), OsStr::new(command), path.as_os_str()];
    if let Err(e) = gio::Subprocess::newv(&argv, gio::SubprocessFlags::STDOUT_SILENCE) {
        eprintln!(
            "wcos-explorer: can't save the answer: {}",
            wcos_shell::text::clean(&wcos_shell::text::scrub_user_path(&e.to_string()), 200)
        );
    }
}

fn detect_content_type(path: &Path) -> String {
    gio::File::for_path(path)
        .query_info(
            "standard::content-type",
            gio::FileQueryInfoFlags::NONE,
            gio::Cancellable::NONE,
        )
        .ok()
        .and_then(|info| info.content_type())
        .map(|s| s.to_string())
        .unwrap_or_else(|| {
            let (ct, _) = gio::content_type_guess(Some(path), None::<&[u8]>);
            ct.to_string()
        })
}

fn find_compat_app(compat_id: &str) -> Option<gio::AppInfo> {
    if let Some(info) = gio::AppInfo::all().into_iter().find(|info| {
        info.downcast_ref::<gio::DesktopAppInfo>()
            .and_then(|d| d.string("X-WCOS-App"))
            .as_deref()
            == Some(compat_id)
    }) {
        return Some(info);
    }
    let reg = wcos_shell::registry::find_user_app_by_compat_id(compat_id)?;
    gio::DesktopAppInfo::from_filename(&reg.desktop_path).map(|d| d.upcast::<gio::AppInfo>())
}

fn is_windows_program_path(path: &Path) -> bool {
    let Some(name) = path.file_name() else {
        return false;
    };
    let lower = name.as_bytes().to_ascii_lowercase();
    [".exe", ".msi", ".bat", ".cmd", ".com", ".lnk"]
        .iter()
        .any(|e| lower.len() > e.len() && lower.ends_with(e.as_bytes()))
}

/// Remove actions that `wcos-explorer` doesn't handle (Compatibility Center Details,
/// taskbar EndApp/Wait, or an alternative that isn't installed).
fn filter_card_actions(card: &mut Card, has_alternative: impl Fn(&str) -> bool) {
    card.actions.retain(|a| match a {
        Action::OpenAlternative(alt) => has_alternative(&alt.id),
        Action::Details(_) | Action::EndApp | Action::Wait => false,
        Action::TryAnyway | Action::NotNow | Action::Mute | Action::Dismiss => true,
    });
}

fn compare_rows(a: &Row, b: &Row, by: SortBy) -> std::cmp::Ordering {
    let by_name = || {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.name.cmp(&b.name))
    };
    match by {
        SortBy::Name => by_name(),
        SortBy::Size => a.size_bytes.cmp(&b.size_bytes).then_with(by_name),
        SortBy::Modified => a
            .modified_ts
            .cmp(&b.modified_ts)
            .then_with(|| a.modified.cmp(&b.modified))
            .then_with(by_name),
    }
}

fn row_from_entry(e: Entry) -> Row {
    Row {
        name: e.display(),
        size: if e.is_dir {
            String::new()
        } else {
            human_size(e.size)
        },
        size_bytes: if e.is_dir { 0 } else { e.size },
        modified: fsops::format_time(e.modified),
        modified_ts: e.modified,
        is_dir: e.is_dir,
        path: e.path,
        trash_name: None,
        original: None,
    }
}

fn describe(rows: &[Row]) -> String {
    match rows {
        [one] => format!("\"{}\"", one.name),
        many => format!("these {} items", many.len()),
    }
}

/// Question with buttons. `done` gets the index of the button pressed, or the last index
/// (treated by callers as cancel/skip only if it is) ... callers pass Cancel first.
fn ask_buttons(
    parent: &gtk::ApplicationWindow,
    message: &str,
    detail: &str,
    buttons: &[&str],
    done: impl FnOnce(i32) + 'static,
) {
    let dialog = gtk::AlertDialog::builder()
        .message(message)
        .detail(detail)
        .modal(true)
        .build();
    dialog.set_buttons(buttons);
    dialog.set_cancel_button(0);
    dialog.set_default_button(0);
    let n = i32::try_from(buttons.len()).unwrap_or(i32::MAX);
    dialog.choose(Some(parent), gio::Cancellable::NONE, move |r| {
        // Closing the dialog counts as the first button, which callers make the safe choice.
        done(r.unwrap_or(0).clamp(0, n - 1));
    });
}

/// Ask for a name.
fn ask_text(
    parent: &gtk::ApplicationWindow,
    title: &str,
    label: &str,
    initial: &str,
    ok: &str,
    done: impl FnOnce(String) + 'static,
) {
    let dialog = gtk::Window::builder()
        .transient_for(parent)
        .modal(true)
        .title(title)
        .default_width(360)
        .build();
    dialog.add_css_class("wcos-files");
    let text = gtk::Label::new(Some(label));
    text.set_xalign(0.0);
    let entry = gtk::Entry::new();
    entry.set_text(initial);
    let cancel = gtk::Button::with_label("Cancel");
    let accept = gtk::Button::with_label(ok);
    accept.add_css_class("wcos-action");
    let buttons = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    buttons.set_halign(gtk::Align::End);
    buttons.append(&cancel);
    buttons.append(&accept);
    let content = gtk::Box::new(gtk::Orientation::Vertical, 8);
    content.set_margin_top(12);
    content.set_margin_bottom(12);
    content.set_margin_start(12);
    content.set_margin_end(12);
    content.append(&text);
    content.append(&entry);
    content.append(&buttons);
    dialog.set_child(Some(&content));

    let done = Rc::new(RefCell::new(Some(done)));
    let finish = {
        let dialog = dialog.clone();
        let entry = entry.clone();
        let done = done.clone();
        Rc::new(move || {
            if let Some(f) = done.borrow_mut().take() {
                f(entry.text().to_string());
            }
            dialog.close();
        })
    };
    let f = finish.clone();
    accept.connect_clicked(move |_| f());
    let f = finish.clone();
    entry.connect_activate(move |_| f());
    let d = dialog.clone();
    cancel.connect_clicked(move |_| d.close());
    dialog.present();
    entry.grab_focus();
}

fn run_job(job: Job, trash: Option<Trash>, mut undo: UndoStack, cancel: Cancel, tx: Sender<Msg>) {
    let kind = match job {
        Job::Recycle(_) => JobKind::Recycle,
        Job::Undo => JobKind::Undo,
        _ => JobKind::Normal,
    };
    let rename = match &job {
        Job::Rename(p, n, _) => Some((p.clone(), n.clone())),
        _ => None,
    };
    let recycle_paths = match &job {
        Job::Recycle(p) => p.clone(),
        _ => Vec::new(),
    };
    let result = {
        let progress_tx = tx.clone();
        let mut progress = move |p: &Progress| {
            let _ = progress_tx.send(Msg::Progress(p.clone()));
        };
        let ask_tx = tx.clone();
        let mut ask = move |info: &ConflictInfo| -> Answer {
            let (rtx, rrx) = mpsc::channel();
            if ask_tx.send(Msg::Conflict(info.clone(), rtx)).is_err() {
                return Answer::Cancel;
            }
            rrx.recv().unwrap_or(Answer::Cancel)
        };
        let mut ctl = Control {
            cancel,
            progress: &mut progress,
            conflict: Conflict::Ask,
            ask: &mut ask,
        };
        let no_trash = || Error::TrashUnavailable;
        let count = |done: usize| Outcome {
            undo: None,
            done,
            skipped: 0,
        };
        match job {
            Job::Copy(s, d) => fsops::copy(&s, &d, &mut ctl),
            Job::Move(s, d) => fsops::move_into(&s, &d, &mut ctl),
            Job::Rename(p, n, replace) => fsops::rename(&p, &n, replace, &mut ctl),
            Job::NewFolder(p, n) => fsops::new_folder(&p, &n, false).map(|(_, o)| o),
            Job::Recycle(p) => trash
                .as_ref()
                .ok_or_else(no_trash)
                .and_then(|t| t.recycle_checked(&p, false, &mut ctl)),
            Job::DeleteForever(p) => fsops::delete_permanently(&p, &mut ctl),
            Job::Restore(names) => trash.as_ref().ok_or_else(no_trash).and_then(|t| {
                let mut done = 0;
                for n in &names {
                    t.restore(n, &mut ctl)?;
                    done += 1;
                }
                Ok(count(done))
            }),
            Job::DeleteTrashForever(names) => trash
                .as_ref()
                .ok_or_else(no_trash)
                .and_then(|t| t.delete(&names, &mut ctl))
                .map(count),
            Job::EmptyTrash => trash
                .as_ref()
                .ok_or_else(no_trash)
                .and_then(|t| t.empty(&mut ctl))
                .map(count),
            Job::Undo => undo.undo(trash.as_ref(), &mut ctl).map(|_| count(1)),
        }
    };
    let partial = fsops::take_partial_undo();
    let _ = tx.send(Msg::Done(Box::new(DoneMsg {
        kind,
        result,
        partial,
        undo,
        paths: recycle_paths,
        rename,
    })));
}

pub const ID: &str = APP_ID;

#[derive(Clone, Debug, PartialEq, Eq)]
struct DropPlan {
    paths: Vec<PathBuf>,
    dest: PathBuf,
    copy: bool,
}

/// Plain-language offline empty or error state for the Files pane when 0 rows are shown.
/// Returns `(headline, detail, optional_recovery_button_label)`.
fn empty_or_error_state(
    place: &Place,
    query: &str,
    shown: usize,
    problem: Option<&str>,
) -> Option<(String, String, Option<&'static str>)> {
    if shown > 0 {
        return None;
    }
    if let Some(err) = problem {
        let title = if *place == Place::Trash {
            "Recycle Bin isn't available"
        } else {
            "Couldn't open this folder"
        };
        return Some((
            title.to_string(),
            format!("{err} Use Back, Up, or Go Home to keep working."),
            Some("Go Home"),
        ));
    }
    let trimmed = query.trim();
    if !trimmed.is_empty() {
        return Some((
            format!("No items match \"{}\"", clean(trimmed, 60)),
            "Press Escape or clear the search box to see everything in this folder.".to_string(),
            Some("Clear search"),
        ));
    }
    if *place == Place::Trash {
        Some((
            "The Recycle Bin is empty".to_string(),
            "Files you delete from your home folders appear here until you restore or empty them."
                .to_string(),
            None,
        ))
    } else {
        Some((
            "This folder is empty".to_string(),
            "Create a new folder or paste files here to get started.".to_string(),
            None,
        ))
    }
}

fn filter_rows(rows: &[Row], query: &str) -> Vec<Row> {
    let terms: Vec<String> = query.split_whitespace().map(|s| s.to_lowercase()).collect();
    if terms.is_empty() {
        return rows.to_vec();
    }
    rows.iter()
        .filter(|r| {
            let hay = r.name.to_lowercase();
            terms.iter().all(|t| hay.contains(t.as_str()))
        })
        .cloned()
        .collect()
}

fn encode_file_uri(path: &Path) -> String {
    let mut out = String::from("file://");
    for &b in path.as_os_str().as_bytes() {
        let keep = b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~');
        if keep {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_file_uri(uri: &str) -> Option<PathBuf> {
    let rest = uri.trim().strip_prefix("file://")?;
    let path_part = if rest.starts_with('/') {
        rest
    } else if let Some(after_local) = rest.strip_prefix("localhost/") {
        return decode_file_uri(&format!("file:///{after_local}"));
    } else {
        // Reject remote hosts or non-local file URIs.
        return None;
    };
    let raw = path_part.as_bytes();
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while let Some(&cur) = raw.get(i) {
        if cur == b'%' {
            if let (Some(&b1), Some(&b2)) = (raw.get(i + 1), raw.get(i + 2)) {
                if let (Some(hi), Some(lo)) = (hex_val(b1), hex_val(b2)) {
                    let byte = (hi << 4) | lo;
                    if byte == 0 {
                        return None;
                    }
                    out.push(byte);
                    i += 3;
                    continue;
                }
            }
        }
        if cur == 0 {
            return None;
        }
        out.push(cur);
        i += 1;
    }
    if out.is_empty() {
        return None;
    }
    Some(PathBuf::from(OsString::from_vec(out)))
}

fn encode_uri_list(paths: &[PathBuf]) -> String {
    let mut out = String::new();
    for p in paths {
        out.push_str(&encode_file_uri(p));
        out.push_str("\r\n");
    }
    out
}

fn encode_clipboard_files(paths: &[PathBuf], cut: bool) -> String {
    let mut out = String::from(if cut { "cut" } else { "copy" });
    for p in paths {
        out.push('\n');
        out.push_str(&encode_file_uri(p));
    }
    out
}

fn decode_clipboard_files(text: &str) -> Option<(Vec<PathBuf>, bool)> {
    let mut lines = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'));
    let first = lines.next()?;
    let (cut, first_uri) = match first {
        "copy" => (false, None),
        "cut" => (true, None),
        uri => (false, Some(uri)),
    };
    let mut paths = Vec::new();
    for uri in first_uri.into_iter().chain(lines) {
        if let Some(p) = decode_file_uri(uri) {
            paths.push(p);
        }
    }
    if paths.is_empty() {
        None
    } else {
        Some((paths, cut))
    }
}

fn plan_drop(sources: &[PathBuf], dest: &Path, copy: bool) -> Result<DropPlan, &'static str> {
    if sources.is_empty() {
        return Err("Nothing to drop.");
    }
    let mut kept = Vec::with_capacity(sources.len());
    for src in sources {
        if dest == src || dest.starts_with(src) {
            return Err("A folder can't be moved or copied into itself.");
        }
        if !copy && src.parent() == Some(dest) {
            continue;
        }
        if !kept.iter().any(|existing| existing == src) {
            kept.push(src.clone());
        }
    }
    if kept.is_empty() {
        return Err("Already in this folder.");
    }
    Ok(DropPlan {
        paths: kept,
        dest: dest.to_path_buf(),
        copy,
    })
}

fn plan_paste(clip: &Clipboard, dest: &Path) -> Result<DropPlan, &'static str> {
    plan_drop(&clip.paths, dest, !clip.cut)
}

fn file_list_provider(paths: &[PathBuf]) -> gdk::ContentProvider {
    let files: Vec<gio::File> = paths.iter().map(gio::File::for_path).collect();
    let list = gdk::FileList::from_array(&files);
    let uris = glib::Bytes::from_owned(encode_uri_list(paths).into_bytes());
    gdk::ContentProvider::new_union(&[
        gdk::ContentProvider::for_value(&list.to_value()),
        gdk::ContentProvider::for_bytes("text/uri-list", &uris),
    ])
}

fn local_paths_from_file_list(list: &gdk::FileList) -> Vec<PathBuf> {
    list.files().into_iter().filter_map(|f| f.path()).collect()
}

/// Map conflict dialog button index + "Apply to all" toggle into an `fsops::Answer`.
fn conflict_answer(button: usize, apply_all: bool) -> Answer {
    match (button, apply_all) {
        (1, false) => Answer::KeepBoth,
        (1, true) => Answer::KeepBothAll,
        (2, false) => Answer::Replace,
        (2, true) => Answer::ReplaceAll,
        (3, _) => Answer::Cancel,
        (_, true) => Answer::SkipAll,
        (_, false) => Answer::Skip,
    }
}

/// Errors where moving to the Recycle Bin cannot complete cleanly and the user should be offered
/// an explicit permanent-delete confirmation (never deleting silently).
fn permanent_delete_prompt(err: &Error) -> Option<(&'static str, &'static str)> {
    match err {
        Error::TrashDiskFull => Some((
            "There isn't enough space to move this to the Recycle Bin.",
            "It is still where it was. You can delete it permanently instead, which can't be undone.",
        )),
        Error::TrashCrossDevice(_) => Some((
            "This item is on another drive and can't be moved to the Recycle Bin.",
            "It is still where it was. You can delete it permanently instead, which can't be undone.",
        )),
        Error::TrashUnavailable => Some((
            "The Recycle Bin isn't available.",
            "The item is still where it was. You can delete it permanently instead, which can't be undone.",
        )),
        _ => None,
    }
}

/// Resolve a safe starting folder when `$HOME` or a requested path is missing on a bare-metal Live USB boot.
#[allow(dead_code)]
fn safe_initial_dir(candidate: Option<&Path>, home: Option<&Path>) -> PathBuf {
    for p in [candidate, home].into_iter().flatten() {
        if p.is_absolute() {
            if let Ok(meta) = std::fs::metadata(p) {
                if meta.is_dir() {
                    return p.to_path_buf();
                }
            }
        }
    }
    PathBuf::from("/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use wcos_shell::compat::Alternative;

    #[test]
    fn detects_windows_program_extensions() {
        assert!(is_windows_program_path(Path::new("/tmp/setup.exe")));
        assert!(is_windows_program_path(Path::new("/tmp/TOOL.MSI")));
        assert!(is_windows_program_path(Path::new("/tmp/run.bat")));
        assert!(is_windows_program_path(Path::new("/tmp/app.lnk")));
        assert!(!is_windows_program_path(Path::new("/tmp/.exe")));
        assert!(!is_windows_program_path(Path::new("/tmp/readme.txt")));
    }

    #[test]
    fn filters_card_actions_for_explorer() {
        let mut card = Card {
            title: "App: Unstable".into(),
            lines: vec!["Known issues.".into()],
            actions: vec![
                Action::TryAnyway,
                Action::OpenAlternative(Alternative {
                    id: "alt-installed".into(),
                    name: "Other".into(),
                    reason: "Works better.".into(),
                }),
                Action::OpenAlternative(Alternative {
                    id: "alt-missing".into(),
                    name: "Missing".into(),
                    reason: "Not here.".into(),
                }),
                Action::Details(Some("app-1".into())),
                Action::Mute,
                Action::NotNow,
                Action::EndApp,
            ],
        };
        filter_card_actions(&mut card, |id| id == "alt-installed");
        let texts: Vec<String> = card.actions.iter().map(Action::text).collect();
        assert_eq!(
            texts,
            ["Try anyway", "Open Other", "Mute for this app", "Not now"]
        );
    }

    #[test]
    fn compares_rows_by_name_size_and_modified() {
        let mk = |name: &str, size_bytes: u64, modified_ts: i64| Row {
            name: name.into(),
            size: human_size(size_bytes),
            size_bytes,
            modified: String::new(),
            modified_ts,
            is_dir: false,
            path: PathBuf::from(name),
            trash_name: None,
            original: None,
        };
        let a = mk("alpha.txt", 500, 100);
        let b = mk("Beta.txt", 100, 200);
        assert_eq!(compare_rows(&a, &b, SortBy::Name), std::cmp::Ordering::Less);
        assert_eq!(
            compare_rows(&a, &b, SortBy::Size),
            std::cmp::Ordering::Greater
        );
        assert_eq!(
            compare_rows(&a, &b, SortBy::Modified),
            std::cmp::Ordering::Less
        );
    }

    #[test]
    fn in_folder_search_filters_case_insensitively_and_by_multiple_terms() {
        let mk = |name: &str, is_dir: bool| Row {
            name: name.into(),
            size: String::new(),
            size_bytes: 0,
            modified: String::new(),
            modified_ts: 0,
            is_dir,
            path: PathBuf::from(name),
            trash_name: None,
            original: None,
        };
        let rows = vec![
            mk("Project Notes", true),
            mk("budget-2026.csv", false),
            mk("Quarterly Report 2026.pdf", false),
            mk("readme.txt", false),
        ];
        assert_eq!(filter_rows(&rows, "").len(), 4);
        assert_eq!(filter_rows(&rows, "   ").len(), 4);
        let hits: Vec<String> = filter_rows(&rows, "2026 report")
            .into_iter()
            .map(|r| r.name)
            .collect();
        assert_eq!(hits, vec!["Quarterly Report 2026.pdf"]);
        let notes: Vec<String> = filter_rows(&rows, "NOTE")
            .into_iter()
            .map(|r| r.name)
            .collect();
        assert_eq!(notes, vec!["Project Notes"]);
        assert!(filter_rows(&rows, "nonexistent").is_empty());
    }

    #[test]
    fn clipboard_uri_round_trip_handles_spaces_cut_copy_and_rejects_network_uris() {
        let paths = vec![
            PathBuf::from("/home/user/My Notes (1).txt"),
            PathBuf::from("/home/user/100% done.pdf"),
        ];
        let cut_payload = encode_clipboard_files(&paths, true);
        assert_eq!(
            decode_clipboard_files(&cut_payload),
            Some((paths.clone(), true))
        );
        let copy_payload = encode_clipboard_files(&paths, false);
        assert_eq!(
            decode_clipboard_files(&copy_payload),
            Some((paths.clone(), false))
        );
        let uri_list = encode_uri_list(&paths);
        assert_eq!(
            decode_clipboard_files(&uri_list),
            Some((paths.clone(), false))
        );
        // Network URIs and remote hosts must be refused (P12 no-network).
        assert_eq!(
            decode_clipboard_files("copy\nhttps://example.com/a.txt\nfile://remote/share/x"),
            None
        );
        // Non-UTF-8 Unix path round-trip.
        let weird = PathBuf::from(OsStr::from_bytes(b"/tmp/bad-\xff-name"));
        assert_eq!(decode_file_uri(&encode_file_uri(&weird)), Some(weird));
    }

    #[test]
    fn drop_and_paste_plan_handles_move_copy_same_folder_and_self_drop() {
        let a = PathBuf::from("/home/user/a.txt");
        let dir = PathBuf::from("/home/user/docs");
        let sub = PathBuf::from("/home/user/docs/sub");

        // Move into same parent is a no-op; copy into same parent is allowed.
        assert!(plan_drop(std::slice::from_ref(&a), Path::new("/home/user"), false).is_err());
        assert_eq!(
            plan_drop(std::slice::from_ref(&a), Path::new("/home/user"), true),
            Ok(DropPlan {
                paths: vec![a.clone()],
                dest: PathBuf::from("/home/user"),
                copy: true,
            })
        );

        // Moving or copying a folder into itself or a descendant is refused.
        assert!(plan_drop(std::slice::from_ref(&dir), &dir, false).is_err());
        assert!(plan_drop(std::slice::from_ref(&dir), &sub, true).is_err());

        // Cut vs Copy paste plans.
        let cut_clip = Clipboard {
            paths: vec![a.clone()],
            cut: true,
        };
        assert_eq!(
            plan_paste(&cut_clip, &dir),
            Ok(DropPlan {
                paths: vec![a.clone()],
                dest: dir.clone(),
                copy: false,
            })
        );
        let copy_clip = Clipboard {
            paths: vec![a],
            cut: false,
        };
        assert_eq!(
            plan_paste(&copy_clip, &dir),
            Ok(DropPlan {
                paths: vec![PathBuf::from("/home/user/a.txt")],
                dest: dir,
                copy: true,
            })
        );
    }

    #[test]
    fn conflict_dialog_maps_apply_to_all_and_stop() {
        assert_eq!(conflict_answer(0, false), Answer::Skip);
        assert_eq!(conflict_answer(0, true), Answer::SkipAll);
        assert_eq!(conflict_answer(1, false), Answer::KeepBoth);
        assert_eq!(conflict_answer(1, true), Answer::KeepBothAll);
        assert_eq!(conflict_answer(2, false), Answer::Replace);
        assert_eq!(conflict_answer(2, true), Answer::ReplaceAll);
        assert_eq!(conflict_answer(3, false), Answer::Cancel);
        assert_eq!(conflict_answer(3, true), Answer::Cancel);
    }

    #[test]
    fn permanent_delete_prompt_only_triggers_for_trash_refusals() {
        assert!(permanent_delete_prompt(&Error::TrashDiskFull).is_some());
        assert!(
            permanent_delete_prompt(&Error::TrashCrossDevice(PathBuf::from("/mnt/usb/a")))
                .is_some()
        );
        assert!(permanent_delete_prompt(&Error::TrashUnavailable).is_some());
        assert!(permanent_delete_prompt(&Error::Cancelled).is_none());
        assert!(
            permanent_delete_prompt(&Error::PermissionDenied(PathBuf::from("/root/a"))).is_none()
        );
    }

    #[test]
    fn clipboard_decodes_rfc2483_comments_crlf_localhost_and_rejects_nul_or_remote_uris() {
        let payload = concat!(
            "# comment line from RFC 2483
",
            "file://localhost/home/user/Report%20%231.txt
",
            "file:///home/user/nul%00bad.txt
",
            "smb://nas.local/share/doc.txt
",
            "ftp://files.local/file.txt
",
            "file://remotehost/etc/passwd
",
            "file:///home/user/100%25%20ready.pdf
",
        );
        let (paths, cut) = decode_clipboard_files(payload).expect("valid local URIs survive");
        assert!(!cut);
        assert_eq!(
            paths,
            vec![
                PathBuf::from("/home/user/Report #1.txt"),
                PathBuf::from("/home/user/100% ready.pdf"),
            ]
        );
        assert_eq!(decode_file_uri("file:///tmp/a%00b"), None);
        assert_eq!(decode_file_uri("file://other-host/tmp/a"), None);
        assert_eq!(
            decode_clipboard_files(
                "# only comments

"
            ),
            None
        );
    }

    #[test]
    fn file_list_provider_exposes_uri_list_and_round_trips_local_paths() {
        let paths = vec![
            PathBuf::from("/tmp/My File #1.txt"),
            PathBuf::from("/tmp/50% budget.csv"),
        ];
        let provider = file_list_provider(&paths);
        assert!(provider.formats().contain_mime_type("text/uri-list"));

        let files: Vec<gio::File> = paths.iter().map(gio::File::for_path).collect();
        let list = gdk::FileList::from_array(&files);
        assert_eq!(local_paths_from_file_list(&list), paths);
    }

    #[test]
    fn drop_and_paste_plan_dedupes_sources_and_handles_mixed_and_empty_drops() {
        let dest = Path::new("/home/user/docs");
        assert!(plan_drop(&[], dest, false).is_err());

        let in_dest = PathBuf::from("/home/user/docs/existing.txt");
        let external = PathBuf::from("/home/user/downloads/new.txt");

        // Move drops same-folder items and deduplicates repeated external sources.
        let plan = plan_drop(
            &[in_dest.clone(), external.clone(), external.clone()],
            dest,
            false,
        )
        .expect("mixed move keeps external item once");
        assert_eq!(plan.paths, vec![external.clone()]);
        assert!(!plan.copy);

        // Copy keeps both unique items even when one is already in dest.
        let copy_plan = plan_drop(
            &[in_dest.clone(), external.clone(), in_dest.clone()],
            dest,
            true,
        )
        .expect("copy keeps deduplicated items");
        assert_eq!(copy_plan.paths, vec![in_dest, external]);
        assert!(copy_plan.copy);
    }

    #[test]
    fn registered_windows_file_association_builds_wcos_open_args_with_file_path() {
        let desktop = "\
[Desktop Entry]
Type=Application
Version=1.5
Name=Notepad++
Exec=/usr/bin/wcos-open start \"/opt/wcos/apps/notepadpp-x64-8.9.9.1/notepad++.exe\" %f
Terminal=false
StartupWMClass=notepad++.exe
X-WCOS-App=notepadpp-x64-8.9.9.1
MimeType=text/plain;application/json;
";
        let reg = wcos_shell::registry::parse_registered_desktop(
            "wcos-notepadpp-x64-8.9.9.1.desktop",
            PathBuf::from("/tmp/wcos-notepadpp-x64-8.9.9.1.desktop"),
            desktop,
        )
        .expect("registered desktop entry parses");
        let doc = Path::new("/home/user/My Notes (1).txt");
        assert_eq!(
            reg.file_launch_args(doc),
            vec![std::ffi::OsString::from("/home/user/My Notes (1).txt")]
        );
    }

    #[test]
    fn files_error_states_and_address_bar_reject_missing_and_corrupt_paths() {
        use wcos_shell::address::{self, Locations};
        use wcos_shell::fsops::{self, Error};

        let missing = PathBuf::from("/tmp/wcos-definitely-missing-dir-999999");
        let err = fsops::list_dir(&missing).expect_err("missing dir must fail");
        let msg = err.to_string();
        assert!(!msg.trim().is_empty());
        assert!(!msg.contains('<'));
        assert!(permanent_delete_prompt(&err).is_none());

        // Permission-denied error contracts produce non-empty plain text.
        let perm = Error::PermissionDenied(PathBuf::from("/root/secret"));
        assert!(!perm.to_string().trim().is_empty());
        assert!(permanent_delete_prompt(&perm).is_none());

        // Missing or unmapped drives and empty address inputs return plain-text errors.
        let loc = Locations {
            home: Some(PathBuf::from("/tmp")),
            prefix: None,
        };
        let cur = Path::new("/tmp");
        for bad in ["", "   ", r"C:\Users", r"Z:\missing"] {
            let e = address::resolve(bad, cur, &loc).expect_err("invalid address must fail");
            assert!(!e.message().trim().is_empty());
            assert!(!e.message().contains('<'));
        }
    }

    #[test]
    fn files_empty_and_error_states_are_plain_language_and_recoverable() {
        let home = Place::Folder(PathBuf::from("/tmp"));
        let err = empty_or_error_state(&home, "", 0, Some("Permission denied.")).unwrap();
        assert_eq!(err.0, "Couldn't open this folder");
        assert!(err.1.contains("Permission denied.") && err.1.contains("Go Home"));
        assert_eq!(err.2, Some("Go Home"));

        let miss = empty_or_error_state(&home, "missing.txt", 0, None).unwrap();
        assert!(miss.0.contains("No items match"));
        assert_eq!(miss.2, Some("Clear search"));

        let empty_dir = empty_or_error_state(&home, "", 0, None).unwrap();
        assert_eq!(empty_dir.0, "This folder is empty");
        assert_eq!(empty_dir.2, None);

        let empty_trash = empty_or_error_state(&Place::Trash, "", 0, None).unwrap();
        assert_eq!(empty_trash.0, "The Recycle Bin is empty");
        assert_eq!(empty_trash.2, None);

        assert!(empty_or_error_state(&home, "", 3, None).is_none());
    }

    #[test]
    fn mountinfo_parser_rejects_traversal_nul_and_bounds_drives() {
        let sample = concat!(
            "20 1 8:1 / / rw - ext4 /dev/sda1 rw\n",
            "21 20 8:2 / /mnt/../etc rw - ext4 /dev/sda2 rw\n",
            "22 20 8:3 / /mnt/bad\0drive rw - ext4 /dev/sda3 rw\n",
            "23 20 8:4 / /media/USB1 rw - vfat /dev/sdb1 rw\n",
        );
        let drives = parse_mountinfo(sample);
        assert_eq!(drives.len(), 2);
        assert_eq!(drives[0].1, PathBuf::from("/"));
        assert_eq!(drives[1].1, PathBuf::from("/media/USB1"));
    }

    #[test]
    fn explorer_safe_initial_dir_falls_back_when_home_or_candidate_missing() {
        assert_eq!(safe_initial_dir(None, None), PathBuf::from("/"));
        assert_eq!(
            safe_initial_dir(
                Some(Path::new("/nonexistent-wcos-usb-dir")),
                Some(Path::new("relative/home"))
            ),
            PathBuf::from("/")
        );
        let tmp = std::env::temp_dir();
        assert_eq!(safe_initial_dir(None, Some(&tmp)), tmp);
    }
}
