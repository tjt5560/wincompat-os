// SPDX-License-Identifier: MPL-2.0
//! gtk4-layer-shell replaces some libwayland-client functions, so the loader must find it first.
//! Naming it here puts it ahead of the libraries that our dependencies ask for. Extra linker
//! arguments don't work: cargo adds those last. tests/live_shell_test.py checks the order.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rustc-link-lib=dylib=gtk4-layer-shell");
}
