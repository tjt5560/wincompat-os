// SPDX-License-Identifier: MPL-2.0
//! gtk4-layer-shell replaces some libwayland-client functions, so the loader must find it first.
//! Because this package has both [lib] and [[bin]], .cargo/config.toml also sets
//! `-l dylib=gtk4-layer-shell` so wcos-shell gets libgtk4-layer-shell ahead of libwayland-client.
//! tests/live_shell_test.py checks the DT_NEEDED order with readelf.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rustc-link-lib=dylib=gtk4-layer-shell");
}
