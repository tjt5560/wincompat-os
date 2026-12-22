// SPDX-License-Identifier: MPL-2.0
//! The Files window: address bar, back/forward/up, places, and a virtual column view of the
//! folder. File operations run on a worker thread, so the window stays responsive.
//!
//! File names are untrusted: they are shown with plain labels, cleaned like window titles.
//! Windows programs are only started through /usr/bin/wcos-open. No network access.

use std::cell::{Cell, RefCell};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Duration;

use gtk4 as gtk;
use gtk4::prelude::*;
use gtk4::{gdk, gio, glib};

use wcos_shell::address::{self, Locations};
use wcos_shell::fsops::{
    self, Answer, Cancel, Conflict, ConflictInfo, Control, Entry, Error, Outcome, Progress, Trash,
    UndoStack,
};
use wcos_shell::settings;
use wcos_shell::text::clean;
use wcos_shell::theme::Theme;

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
    modified: String,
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
    back: gtk::Button,
    forward: gtk::Button,
    up: gtk::Button,
    store: gio::ListStore,
    selection: gtk::MultiSelection,
    view: gtk::ColumnView,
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
}

fn theme_from_settings() -> Theme {
    let path = glib::user_config_dir().join("wcos").join("shell.conf");
    let text = fs::read_to_string(path).unwrap_or_default();
    settings::parse(&text).theme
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
    format!("{v:.1} {}", UNITS[i])
}

/// Mounted file systems worth showing: real storage, not kernel bookkeeping.
fn mounted_drives() -> Vec<(String, PathBuf)> {
    let Ok(text) = fs::read_to_string("/proc/self/mountinfo") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in text.lines() {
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
        if pseudo
            || mount.starts_with("/proc")
            || mount.starts_with("/sys")
            || mount.starts_with("/dev")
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

impl Explorer {
    pub fn build(app: &gtk::Application, start: Option<PathBuf>) -> Rc<Explorer> {
        let theme = theme_from_settings();
        let provider = gtk::CssProvider::new();
        provider.load_from_string(&format!(
            "{}\n{}",
            theme.css(),
            "window.wcos-files { background-color: @wcos_base; color: @wcos_text; font-family: Inter, \"Noto Sans\", \"DejaVu Sans\", sans-serif; font-size: 14px; }\n\
             .wcos-files columnview, .wcos-files columnview > listview { background: transparent; color: @wcos_text; }\n\
             .wcos-files columnview > listview > row:selected { background-color: alpha(@wcos_accent,0.22); }\n\
             .wcos-files columnview header { background-color: @wcos_raised; color: @wcos_muted; }\n\
             .wcos-places { background-color: @wcos_raised; color: @wcos_text; min-width: 180px; }\n\
             .wcos-places row { padding: 6px 10px; }\n\
             .wcos-status { color: @wcos_muted; padding: 4px 10px; }\n\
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
        }

        let win = gtk::ApplicationWindow::builder()
            .application(app)
            .title("Files")
            .default_width(960)
            .default_height(600)
            .build();
        win.add_css_class("wcos-files");

        let back = button("Back", "Back (Alt+Left)");
        let forward = button("Forward", "Forward (Alt+Right)");
        let up = button("Up", "Up one folder (Alt+Up)");
        let address = gtk::Entry::new();
        address.set_hexpand(true);
        address.set_placeholder_text(Some("Folder location, for example /home or C:\\Users"));
        address.update_property(&[gtk::accessible::Property::Label("Folder location")]);
        let toolbar = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        toolbar.add_css_class("wcos-toolbar");
        toolbar.append(&back);
        toolbar.append(&forward);
        toolbar.append(&up);
        toolbar.append(&address);

        let places = gtk::ListBox::new();
        places.add_css_class("wcos-places");
        places.set_selection_mode(gtk::SelectionMode::None);

        let store = gio::ListStore::new::<glib::BoxedAnyObject>();
        let selection = gtk::MultiSelection::new(Some(store.clone()));
        let view = gtk::ColumnView::new(Some(selection.clone()));
        view.set_show_row_separators(false);

        let scrolled = gtk::ScrolledWindow::builder()
            .child(&view)
            .hexpand(true)
            .vexpand(true)
            .build();
        let side = gtk::ScrolledWindow::builder()
            .child(&places)
            .hscrollbar_policy(gtk::PolicyType::Never)
            .build();
        let body = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        body.append(&side);
        body.append(&scrolled);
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
            back,
            forward,
            up,
            store,
            selection,
            view,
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
        });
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

    fn column(title: &str, expand: bool, f: fn(&Row) -> String) -> gtk::ColumnViewColumn {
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
        let col = gtk::ColumnViewColumn::new(Some(title), Some(factory));
        col.set_expand(expand);
        col
    }

    fn add_columns(&self) {
        self.view.append_column(&Self::column("Name", true, |r| {
            if r.is_dir {
                format!("{}  (folder)", r.name)
            } else {
                r.name.clone()
            }
        }));
        self.view
            .append_column(&Self::column("Size", false, |r| r.size.clone()));
        self.view
            .append_column(&Self::column("Modified", false, |r| r.modified.clone()));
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
            let row = gtk::ListBoxRow::new();
            row.set_child(Some(&label));
            self.places.append(&row);
            let me = self.clone();
            let gesture = gtk::GestureClick::new();
            gesture.connect_released(move |_, _, _, _| me.go(place.clone(), true));
            row.add_controller(gesture);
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
                            if e.is_hidden() && !self.show_hidden.get() {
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
                                modified: clean(&t.deleted.replace('T', " "), 40),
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
        self.store.remove_all();
        for r in &rows {
            self.store.append(&glib::BoxedAnyObject::new(r.clone()));
        }
        let n = rows.len();
        *self.rows.borrow_mut() = rows;
        match problem {
            Some(p) => self.say(&p),
            None if n == 0 => self.say(if place == Place::Trash {
                "The Recycle Bin is empty."
            } else {
                "This folder is empty."
            }),
            None => self.say(&if n == 1 {
                "1 item".to_string()
            } else {
                format!("{n} items")
            }),
        }
        self.back.set_sensitive(!self.history.borrow().is_empty());
        self.forward.set_sensitive(!self.future.borrow().is_empty());
        let can_up = matches!(&place, Place::Folder(p) if p.parent().is_some());
        self.up.set_sensitive(can_up);
    }

    fn say(&self, text: &str) {
        self.status.set_text(text);
    }

    fn go_back(self: &Rc<Self>) {
        if let Some(p) = self.history.borrow_mut().pop() {
            let current = self.place.borrow().clone();
            self.future.borrow_mut().push(current);
            self.go(p, false);
        }
    }

    fn go_forward(self: &Rc<Self>) {
        if let Some(p) = self.future.borrow_mut().pop() {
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

    fn selected(&self) -> Vec<Row> {
        let bits = self.selection.selection();
        let rows = self.rows.borrow();
        let mut out = Vec::new();
        for i in 0..bits.size() {
            let pos = bits.nth(i as u32) as usize;
            if let Some(r) = rows.get(pos) {
                out.push(r.clone());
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
        let Some(row) = self.rows.borrow().get(pos as usize).cloned() else {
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
        let lower = row.path.as_os_str().as_bytes().to_ascii_lowercase();
        let windows = [".exe", ".msi", ".bat", ".cmd", ".com", ".lnk"]
            .iter()
            .any(|e| lower.len() > e.len() && lower.ends_with(e.as_bytes()));
        if windows {
            // Never run a Windows program directly: only through wcos-open and its checks.
            let program = std::env::var_os("WCOS_OPEN").unwrap_or_else(|| WCOS_OPEN.into());
            let argv: Vec<&OsStr> = vec![
                program.as_os_str(),
                OsStr::new("start"),
                row.path.as_os_str(),
            ];
            match gio::Subprocess::newv(&argv, gio::SubprocessFlags::STDOUT_SILENCE) {
                Ok(_) => self.say(&format!("Opening {}...", row.name)),
                Err(_) => self.say(&format!(
                    "{} couldn't be opened. Windows programs need the Windows app support.",
                    row.name
                )),
            }
            return;
        }
        let uri = gio::File::for_path(&row.path).uri();
        let context = gdk::Display::default().map(|d| d.app_launch_context());
        if gio::AppInfo::launch_default_for_uri(&uri, context.as_ref()).is_err() {
            self.say(&format!(
                "There is no app on this computer that opens {}. ",
                row.name
            ));
        }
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
        let Some(clip) = self.clipboard.borrow().clone() else {
            self.say("Nothing has been copied yet.");
            return;
        };
        if clip.cut {
            *self.clipboard.borrow_mut() = None;
            self.start(Job::Move(clip.paths, dest));
        } else {
            self.start(Job::Copy(clip.paths, dest));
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
                ("Copy", 5),
                ("Cut", 6),
                ("Paste", 7),
                ("Rename", 8),
                ("New folder", 9),
                ("Move to Recycle Bin", 10),
                ("Delete permanently", 2),
                ("Undo", 11),
            ]);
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
                    _ => {}
                }
            });
            menu.append(&b);
        }
        pop.set_child(Some(&menu));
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
        let me = self.clone();
        ask_buttons(
            &self.win,
            &format!("\"{name}\" already exists"),
            detail,
            &["Skip", "Keep both", "Replace", "Stop"],
            move |i| {
                let answer = match i {
                    1 => Answer::KeepBoth,
                    2 => Answer::Replace,
                    3 => Answer::Cancel,
                    _ => Answer::Skip,
                };
                if let Some(tx) = me.asking.borrow_mut().take() {
                    let _ = tx.send(answer);
                }
            },
        );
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
                } else if e == Error::TrashDiskFull {
                    *self.trash_full.borrow_mut() = paths;
                    self.offer_delete_after_full_trash();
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

    /// Recycling failed because the disk is full. Permanent deletion is offered separately and
    /// only happens if the user chooses it.
    fn offer_delete_after_full_trash(self: &Rc<Self>) {
        let paths = self.trash_full.borrow().clone();
        self.say(&Error::TrashDiskFull.message());
        if paths.is_empty() {
            return;
        }
        let me = self.clone();
        ask_buttons(
            &self.win,
            "There isn't enough space to move this to the Recycle Bin.",
            "It is still where it was. You can delete it permanently instead, which can't be undone.",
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
        self.view.connect_activate(move |_, pos| me.activate(pos));
        let me = self.clone();
        self.cancel_button
            .connect_clicked(move |_| me.cancel_running());

        let me = self.clone();
        let right = gtk::GestureClick::new();
        right.set_button(gdk::BUTTON_SECONDARY);
        right.connect_pressed(move |_, _, _, _| me.show_menu());
        self.view.add_controller(right);

        let keys = gtk::EventControllerKey::new();
        keys.set_propagation_phase(gtk::PropagationPhase::Capture);
        let me = self.clone();
        let address = self.address.clone();
        keys.connect_key_pressed(move |_, key, _, state| {
            let ctrl = state.contains(gdk::ModifierType::CONTROL_MASK);
            let shift = state.contains(gdk::ModifierType::SHIFT_MASK);
            let alt = state.contains(gdk::ModifierType::ALT_MASK);
            // Typing in the address bar keeps its own keys, except Enter which it handles.
            let typing = address.has_focus();
            use gdk::Key;
            if alt {
                match key {
                    Key::Left => me.go_back(),
                    Key::Right => me.go_forward(),
                    Key::Up => me.go_up(),
                    _ => return glib::Propagation::Proceed,
                }
                return glib::Propagation::Stop;
            }
            if typing {
                return glib::Propagation::Proceed;
            }
            match key {
                Key::Delete if shift => me.delete_forever_selection(),
                Key::Delete | Key::KP_Delete => me.recycle_selection(),
                Key::F2 => me.rename_selection(),
                Key::BackSpace => me.go_up(),
                Key::Return | Key::KP_Enter => me.open_selection(),
                Key::Menu => me.show_menu(),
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

fn row_from_entry(e: Entry) -> Row {
    Row {
        name: e.display(),
        size: if e.is_dir {
            String::new()
        } else {
            human_size(e.size)
        },
        modified: fsops::format_time(e.modified),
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
    let n = buttons.len() as i32;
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
        let no_trash = || Error::Other("The Recycle Bin isn't available.".into());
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
                .and_then(|t| t.recycle(&p, &mut ctl)),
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
