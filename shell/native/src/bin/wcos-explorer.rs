// SPDX-License-Identifier: MPL-2.0
//! wcos-explorer: the WCOS file manager, shown as "Files".
//!
//! `wcos-explorer [FOLDER]` opens FOLDER, or the home folder.
#![forbid(unsafe_code)]

#[path = "../explorer.rs"]
mod explorer;
#[path = "../scroll.rs"]
mod scroll;
use wcos_shell::timing;

use std::path::PathBuf;

use gtk4 as gtk;
use gtk4::gio::prelude::*;

fn main() -> gtk::glib::ExitCode {
    let app = gtk::Application::builder()
        .application_id(explorer::ID)
        .flags(gtk::gio::ApplicationFlags::HANDLES_OPEN | gtk::gio::ApplicationFlags::NON_UNIQUE)
        .build();
    app.connect_activate(|app| {
        explorer::Explorer::build(app, None);
    });
    app.connect_open(|app, files, _| {
        let start: Option<PathBuf> = files.first().and_then(|f| f.path());
        explorer::Explorer::build(app, start);
    });
    app.run()
}
