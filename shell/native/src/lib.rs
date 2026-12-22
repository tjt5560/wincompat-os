// SPDX-License-Identifier: MPL-2.0
//! Code shared by `wcos-shell` and `wcos-explorer`: the file manager's operation core and
//! address bar, and the shell's text cleaning, themes and settings.
//!
//! The modules are the same source files the shell binary compiles itself, so nothing is copied.
//! No network access. No unsafe code.
#![forbid(unsafe_code)]

#[path = "geometry.rs"]
pub mod geometry;
#[path = "settings.rs"]
pub mod settings;
#[path = "text.rs"]
pub mod text;
#[path = "theme.rs"]
pub mod theme;

pub mod address;
pub mod fsops;
