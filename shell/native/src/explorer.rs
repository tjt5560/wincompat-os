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
use wcos_shell::events::{self, Action, Card};
use wcos_shell::fsops::{
    self, Answer, Cancel, Conflict, ConflictInfo, Control, Entry, Error, Outcome, Progress, SortBy,
    Trash, UndoStack,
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
        let sort_model = gtk::SortListModel::new(Some(store.clone()), None::<gtk::Sorter>);
        let selection = gtk::MultiSelection::new(Some(sort_model.clone()));
        let view = gtk::ColumnView::new(Some(selection.clone()));
        view.set_show_row_separators(false);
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

    fn add_columns(&self) {
        let name_col = Self::column("Name", true, SortBy::Name, |r| {
            if r.is_dir {
                format!("{}  (folder)", r.name)
            } else {
                r.name.clone()
            }
        });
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
            let pos = bits.nth(i as u32);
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
        if is_windows_program_path(&row.path) {
            self.open_windows(row.path.clone(), row.name.clone(), false);
            return;
        }
        let uri = gio::File::for_path(&row.path).uri();
        let context = gdk::Display::default().map(|d| d.app_launch_context());
        if gio::AppInfo::launch_default_for_uri(&uri, context.as_ref()).is_err() {
            self.say(&format!(
                "There is no app on this computer that opens {}.",
                row.name
            ));
        }
    }

    fn open_windows(self: &Rc<Self>, path: PathBuf, display_name: String, anyway: bool) {
        // Never run a Windows program directly: only through wcos-open and its checks.
        let program = wcos_open();
        let mut argv: Vec<&OsStr> = vec![program.as_os_str(), OsStr::new("start")];
        if anyway {
            argv.push(OsStr::new("--anyway"));
        }
        argv.push(path.as_os_str());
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

        let mut seen = std::collections::HashSet::new();
        let mut apps: Vec<gio::AppInfo> = Vec::new();
        let mut push_unique = |list: Vec<gio::AppInfo>| -> usize {
            for app in list {
                let key = app
                    .id()
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| app.display_name().to_string());
                if seen.insert(key) {
                    apps.push(app);
                }
            }
            apps.len()
        };
        push_unique(gio::AppInfo::recommended_for_type(&content_type));
        let recommended_count = push_unique(gio::AppInfo::all_for_type(&content_type));
        push_unique(
            gio::AppInfo::all()
                .into_iter()
                .filter(|a| a.should_show())
                .collect(),
        );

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
                let idx = row.index();
                if idx < 0 {
                    return;
                }
                let Some(app) = apps.get(idx as usize) else {
                    return;
                };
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
                    Key::Return | Key::KP_Enter => me.properties_selection(),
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

fn wcos_open() -> OsString {
    std::env::var_os("WCOS_OPEN").unwrap_or_else(|| WCOS_OPEN.into())
}

fn remember_open_choice(command: &str, path: &Path) {
    let program = wcos_open();
    let argv: Vec<&OsStr> = vec![program.as_os_str(), OsStr::new(command), path.as_os_str()];
    if let Err(e) = gio::Subprocess::newv(&argv, gio::SubprocessFlags::STDOUT_SILENCE) {
        eprintln!("wcos-explorer: can't save the answer: {e}");
    }
}

fn find_compat_app(compat_id: &str) -> Option<gio::AppInfo> {
    gio::AppInfo::all().into_iter().find(|info| {
        info.downcast_ref::<gio::DesktopAppInfo>()
            .and_then(|d| d.string("X-WCOS-App"))
            .as_deref()
            == Some(compat_id)
    })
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
}
