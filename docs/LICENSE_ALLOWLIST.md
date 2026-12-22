# WCOS licence allow-list for third-party code

| | |
|---|---|
| Status | Starting policy set by the coordinator, Dec 15, 2026. Applies to crates and other third-party code. |
| Owner | Security & Trust |
| Canonical licensing rules | [CLEAN_ROOM_AND_IP_GUIDELINES.md](CLEAN_ROOM_AND_IP_GUIDELINES.md), which wins if the two differ; see also sections 4.6, 10 and 13 there, and [OPEN_SOURCE.md](OPEN_SOURCE.md) |

> **Not legal advice.** This is project policy. Get advice from qualified counsel before a public release.

## 1. Policy

- **Allowed:** MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, Zlib, Unicode-3.0, MPL-2.0, NCSA.
  NCSA was added by the coordinator on Dec 15, 2026 for all uses, as a permissive BSD-like licence.
- **Needs a Coordinator OK:** LGPL, CC0, and anything unusual.
- **Denied:** GPL or AGPL in statically linked userspace code, SSPL, and anything with no licence or an unknown one.

Notes:
- SPDX expressions: in an \`OR\` expression, the component is acceptable if one branch is allowed. In an \`AND\`
  expression, every part must be acceptable.
- "Needs a Coordinator OK" entries are listed in section 3 once approved, with the reason and scope of the OK.
- This list covers licence acceptance only. Notices, source offers and SBOM records still follow the clean-room
  guidelines (sections 4.6 and 10).

## 2. Vendored crates

Each vendored crate gets a row with its name, version, licence (SPDX) and SHA, meaning either the \`.crate\`
file's SHA-256 or the checksum recorded in \`Cargo.lock\`. Transitive dependencies are listed the same way.

| Crate | Version | Licence (SPDX) | SHA-256 (.crate or Cargo.lock checksum) | Direct or transitive |
|---|---|---|---|---|
| arbitrary | 1.5.0 | MIT OR Apache-2.0 | 3bc62ac97cc33321f50863d514c3bc38a453947a8f9e781137e47c7401020aed | Transitive (fuzz only) |
| block-buffer | 0.10.4 | MIT OR Apache-2.0 | 3078c7629b62d3f0439517fa394996acacc5cbc91c5a20d8c658e77abd503a71 | Transitive |
| cc | 1.14.0 | MIT OR Apache-2.0 | e2c83b047f9bcb5587644e37662f4d130495e397921920a78a9f7508bb9f9fc9 | Transitive (fuzz only) |
| cfg-if | 1.0.5 | MIT OR Apache-2.0 | 4e7648175b45a9a48536d676f68d918270699102aa8dab5496df06904c914600 | Transitive |
| cpufeatures | 0.2.17 | MIT OR Apache-2.0 | 59ed5838eebb26a2bb2e58f6d5b5316989ae9d08bab10e0e6d103e656d1b0280 | Transitive |
| crypto-common | 0.1.7 | MIT OR Apache-2.0 | 78c8292055d1c1df0cce5d180393dc8cce0abec0a7102adb6c7b1eef6016d60a | Transitive |
| curve25519-dalek | 4.1.3 | BSD-3-Clause | 97fb8b7c4503de7d6ae7b42ab72a5a59857b4c937ec27a3d4539dba95b5ab2be | Transitive |
| curve25519-dalek-derive | 0.1.1 | MIT OR Apache-2.0 | f46882e17999c6cc590af592290432be3bce0428cb0d5f8b6715e4dc7b383eb3 | Transitive |
| digest | 0.10.7 | MIT OR Apache-2.0 | 9ed9a281f7bc9b7576e61468ba615a66a5c8cfdff42420a70aa82701a3b1e292 | Transitive |
| ed25519 | 2.2.3 | Apache-2.0 OR MIT | 115531babc129696a58c64a4fef0a8bf9e9698629fb97e9e40767d235cfbcd53 | Transitive |
| ed25519-dalek | 2.2.0 | BSD-3-Clause | 70e796c081cee67dc755e1a36a0a172b897fab85fc3f6bc48307991f64e4eca9 | Direct (verifier, fuzz) |
| fiat-crypto | 0.2.9 | MIT OR Apache-2.0 OR BSD-1-Clause | 28dea519a9695b9977216879a3ebfddf92f1c08c05d984f8996aecd6ecdc811d | Transitive (only with `--cfg curve25519_dalek_backend="fiat"`, which WCOS never sets); **stub**, see notes (Dec 16, 2026) |
| find-msvc-tools | 0.1.18 | MIT OR Apache-2.0 | 4bdf85a5bc8b49a7a104626cda0d7687a65acf630529b5486b88f92a0d1160c1 | Transitive (fuzz only) |
| generic-array | 0.14.7 | MIT | 85649ca51fd72272d7821adaf274ad91c288277713d9c18820d8499a7ff69e9a | Transitive |
| getrandom | 0.4.4 | MIT OR Apache-2.0 | 5f75376cdd048a779756122d303fbc591883b726d51683b0d6f681990d188f3f | Transitive (fuzz only; jobserver needs it on Windows only); **stub**, see notes (Dec 16, 2026) |
| jobserver | 0.1.35 | MIT OR Apache-2.0 | 1c00acbd29eabad4a2392fa0e921c874934dbbf4194312ad20f04a0ed67a3cb3 | Transitive (fuzz only) |
| libc | 0.2.191 | MIT OR Apache-2.0 | 65cd87c9a6d60536580b316ad985726104730a5151c99845f2490428ef91240a | Direct (verifier; constants only) |
| libfuzzer-sys | 0.4.13 | (MIT OR Apache-2.0) AND NCSA | a9fd2f41a1cba099f79a0b6b6c35656cf7c03351a7bae8ff0f28f25270f929d2 | Direct (fuzz only, not shipped) |
| proc-macro2 | 1.0.107 | MIT OR Apache-2.0 | 985e7ec9bb745e6ce6535b544d84d6cd6f7ad8bd711c398938ae983b91a766d9 | Transitive |
| quote | 1.0.47 | MIT OR Apache-2.0 | 1fbf4db142a473a8d80c26bbf18454ed458bf8d26c8219c331daecfdbd079001 | Transitive |
| r-efi | 7.2.0 | MIT OR Apache-2.0 OR LGPL-2.1-or-later | 985ede7b27e96936c369ba18787c9178af0ef38d130792fc88e936242a7071c4 | Transitive (fuzz only; getrandom needs it on UEFI targets only); **stub**, see notes (Dec 16, 2026) |
| rustc_version | 0.4.1 | MIT OR Apache-2.0 | cfcb3a22ef46e85b45de6ee7e79d063319ebb6594faafcf1c225ea92ab6e9b92 | Transitive |
| semver | 1.0.28 | MIT OR Apache-2.0 | 8a7852d02fc848982e0c167ef163aaff9cd91dc640ba85e263cb1ce46fae51cd | Transitive |
| sha2 | 0.10.9 | MIT OR Apache-2.0 | a7507d819769d01a365ab707794a4084392c824f54a7a6a7862f8c3d0892b283 | Direct (verifier) |
| shlex | 2.0.1 | MIT OR Apache-2.0 | f8fadd59c855ef2080decdef8ff161eb6661b86933c9d82e5ba29dc602a55aba | Transitive (fuzz only) |
| signature | 2.2.0 | Apache-2.0 OR MIT | 77549399552de45a898a580c1b41d445bf730df867cc44e6c0233bbc4b8329de | Transitive |
| subtle | 2.6.1 | BSD-3-Clause | 13c2bddecc57b384dee18652358fb23172facb8a2c51ccc10d74c157bdea3292 | Transitive |
| syn | 2.0.119 | MIT OR Apache-2.0 | 872831b642d1a07999a962a351ed35b955ea2cfc8f3862091e2a240a84f17297 | Transitive |
| typenum | 1.20.1 | MIT OR Apache-2.0 | b6f5e870be6c3b371b77fe0ee0bafb859fa4964b4404c27de1d380043c4dda20 | Transitive |
| unicode-ident | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 | a2c754d6c33795a1c324727428e5a7dedb5b06195f9890bdbcba760d3e246563 | Transitive |
| version_check | 0.9.5 | MIT OR Apache-2.0 | 0b928f33d975fc6ad9f86c8f283853ad26bdd5b10b7f1542aa2fa15e2289105a | Transitive |

### Notes on the vendored set (Dec 15, 2026)

Vendored for the \`wcos-verify\` crate ([security/rust-verifier/](../security/rust-verifier/)) under
\`security/rust-verifier/vendor/\` with \`cargo vendor --versioned-dirs\`, from crates.io, resolved for Rust 1.85.1.
Licences were read from each vendored \`Cargo.toml\`; SHA-256 is the \`Cargo.lock\` checksum, which equals the
vendored \`.cargo-checksum.json\` package hash. Every licence is on the Allowed list or is an \`OR\` expression with an
allowed branch (fiat-crypto adds BSD-1-Clause, r-efi adds LGPL-2.1-or-later, both as alternatives); unicode-ident's
\`AND Unicode-3.0\` and libfuzzer-sys's \`AND NCSA\` parts are allowed.

- Changed from the earlier plan: no serde, serde_json or base64. The verifier has its own strict JSON reader and
  canonical base64 so it accepts exactly what the Python verifier accepts. ed25519-dalek is 2.2.0 and sha2 0.10.9
  (sha2 0.11.1 and later need rustc 1.88). libc is used for open-flag constants only.
- "Transitive" crates include target-specific and build-time ones that \`Cargo.lock\` records for every platform
  (for example r-efi, fiat-crypto, rustc_version). "Fuzz only" crates are in \`fuzz/Cargo.lock\` and never shipped.

### Trimmed vendored set (Dec 16, 2026)

Cargo resolves `Cargo.lock` for every platform, so `cargo vendor` copies crates that the Linux x86-64 build never
compiles, and a feature change cannot drop them (no feature pulls them in). Three such crates are now **stubs**,
made offline with `security/rust-verifier/tools/stub_vendored_crate.py` (the method `cargo-vendor-filterer` uses):
the original `Cargo.toml` and licence or attribution files stay, all other files are removed, and `src/lib.rs` is a
single `compile_error!`, so building for a target that really needs one fails loudly instead of silently. The
`.cargo-checksum.json` keeps the original `package` checksum, which is still the SHA-256 in the table above and
in `Cargo.lock`, and lists the hashes of the files that remain. Licences are unchanged.

| Crate | Why the WCOS build never compiles it |
|---|---|
| fiat-crypto 0.2.9 | curve25519-dalek uses it only under `cfg(curve25519_dalek_backend = "fiat")` |
| getrandom 0.4.4 | jobserver (fuzz build only) uses it only under `cfg(windows)` |
| r-efi 7.2.0 | getrandom uses it only on `target_os = "uefi"` |

Size of `security/rust-verifier/vendor/`: 17,105,547 bytes before, 12,929,613 bytes after (`du -sh`: 22M before,
17M after). The other 28 crates are compiled on Linux x86-64 (`cargo tree -e normal,build` for the crate and its
fuzz crate) and stay complete. To re-vendor: run `cargo vendor --versioned-dirs`, then the stub script on the
three directories, then `make rust-check`.

## 3. Existing Coordinator-OK exceptions

| Component | Licence | Approval | Scope |
|---|---|---|---|
| Wine | LGPL-2.1-or-later | Approved by tjt5560's project rules; Compat asked for it to be listed here | Dynamically loaded, shipped unmodified from upstream Debian packages (Wine 10.0). See [compat/WINE_INTEGRATION.md](compat/WINE_INTEGRATION.md) sections 1 and 2 (LGPL-2.1+, shipped as shared libraries and PE modules) and clean-room guidelines section 4.5 ("Wine is LGPL-2.1-or-later ... keep it replaceable (shared libraries / PE modules, dynamic linking)"). |
| 7-Zip test corpus | LGPL-2.1-or-later (\`compat/apps/corpus.toml\`: "LGPL-2.1-or-later (7-Zip; see https://www.7-zip.org/license.txt)"; the 7z installer entry adds "with unRAR restriction") | Compat asked for it to be listed here as an existing Coordinator-OK LGPL entry | Test corpus only: binaries are not committed, downloaded from the official source by \`compat/apps/fetch-apps.sh\`, pinned by SHA-256, and not shipped in a release. Note: the Wine test image build does copy the pinned \`7zr.exe\` into \`/opt/wcos/apps/\` (\`kernel/systemd-image/build-image.sh\`), so "never shipped" holds only as long as that image stays a test image. If the Wine image ever goes beyond test-only, this entry is reviewed again first. |
| Shell toolkits: GTK 4, Qt 6, layer-shell-qt (candidates in [ADR-0003](adr/0003-shell-on-wayland.md); at most one toolkit will ship) | GTK 4: LGPL-2.1-or-later (some files LGPL-2.0-or-later). Qt 6 libraries used: LGPL-3.0-only OR GPL-2.0-only, some files other LGPL/GPL choices. layer-shell-qt: LGPL-3.0-or-later. From the Debian copyright files, which also list permissively licensed files | Coordinator, 2026-12-22 | The desktop shell only. Conditions: (1) dynamic linking to unmodified Debian packages, never static; (2) for Qt, only modules offered under the LGPL, each one listed in ADR-0003; (3) ship the licence texts and notices and provide the matching source; (4) users can replace the library and still run the shell. gtk4-layer-shell is MIT and needs no OK. |
| hexf-parse 0.2.1 | CC0-1.0 | Coordinator, 2026-12-22 | This crate and version only (Cargo.lock checksum `dfa686283ad6dd069f105e5ab091b04c62850d3e4cf5d67debad1933f55023df`), as a dependency of iced through wgpu/naga, if iced is chosen. CC0 does not grant patent rights. Not a general OK for CC0 code. |
| target-lexicon 0.13.5 | Apache-2.0 WITH LLVM-exception | Coordinator, 2026-12-22 | This crate and version only (Cargo.lock checksum `adb6935a6f5c20170eeceb1a3835a49e12e19d792f6dd344ccc76a985ca5a6ca`), as a build-time dependency of the GTK 4 Rust bindings through system-deps and cfg-expr. It is not linked into the shell. Not a general OK for this licence expression. |
| labwc (Debian package, 0.8.3 in trixie) | GPL-2.0-only | Coordinator, 2026-12-22 | The desktop image only, as a separate, unmodified Debian program that is never linked into our code. Its licence text and matching source must be available with any image we ship. |
| liblzo2 (Debian package `liblzo2-2`, 2.10 in trixie) | GPL-2.0-or-later | Coordinator, 2026-12-22 | The testing-only desktop image only, as the unmodified Debian library that GTK 4 loads through cairo. Not approved for any image we release: the GTK licence review must settle that first. |

## 4. Security references (docs/research/security-references.md, commit be377fd)

| Component | Licence (as recorded there) | Status |
|---|---|---|
| YARA engine (libyara) | BSD-3-Clause (\`COPYING\` and the Debian copyright file). The Debian copyright file for libyara 4.5.2 also lists Apache-2.0, which covers Debian packaging files. | Allowed. Third-party YARA rule sets have their own terms and are checked one by one. |
| bubblewrap | LGPL. Source headers say \`LGPL-2.0-or-later\`, but the repository \`COPYING\` is the LGPL 2.1 text; Debian records LGPL-2.1+ (box package bubblewrap 0.12.0). So the exact version is **to verify** if we ever ship it. | Not yet used, needs OK before shipping. Today we only borrow ideas. |
| Flatpak | LGPL-2.1-or-later | Not planned to ship; ideas only. Needs OK if that changes. |
| ClamAV engine | GPL-2.0 | Deferred, owner's decision pending. Never statically linked: linking libclamav into \`wcos-scan\` would make that engine GPL-2.0; a separate \`clamd\` process keeps licence separation simpler. Either needs a licence review. |
| ClamAV official databases | GPL version 2 text in each \`COPYING\` | May only be fetched with FreshClam or \`cvdupdate\`; scripted curl/wget downloads are explicitly denied by the FreshClam FAQ. Redistribution terms: counsel to confirm. |

## 5. Existing components, to review

Found by searching the repo for packages installed into images or used by tests and tools. Licences come from
the Debian copyright files or Python package metadata on the box, as noted. "To review" means not yet placed
against section 1; it is not a finding of non-compliance. Separate programs run as their own processes are not
"statically linked userspace code", but the review should confirm how each one is used.

Note (coordinator ruling, Dec 15, 2026): GPL programs shipped as separate binaries (the kernel, systemd,
BusyBox, util-linux, nftables) are fine to bundle alongside our code if we include their source and licence
texts. Completing this table, meaning confirming that and recording each component's source origin, is
Phase 2 Security work.

| Component | Where used | Licence | Source of licence | Status |
|---|---|---|---|---|
| Linux kernel | Base of the OS | GPL-2.0-only (project docs) | [OPEN_SOURCE.md](OPEN_SOURCE.md), clean-room guidelines section 10 | Separate, required by Linux; to review |
| systemd | PID 1 in the systemd guest image (\`kernel/systemd-image/build-image.sh\`) | LGPL-2.1+ for most files; also GPL-2+, Expat, CC0-1.0 | \`/usr/share/doc/systemd/copyright\` | To review (LGPL needs OK if shipped as a linked library) |
| nftables | Per-app firewall, systemd guest image | GPL-2 (some files GPL-2+) | \`/usr/share/doc/nftables/copyright\` | To review; used as the separate \`nft\` program |
| D-Bus (\`dbus\`, \`dbus-daemon\`) | Broker bus, both rootfs builds | "GPL-2+ or AFL-2.1" for most of the package, certain utilities GPL-2+ only | \`/usr/share/doc/dbus-daemon/copyright\` | To review; run as a separate daemon |
| python3-dbus-next (dbus-next) | Broker and D-Bus clients, both rootfs builds | MIT (Expat); pip metadata says MIT. Debian packaging files are CC0-1.0. | \`/usr/share/doc/python3-dbus-next/copyright\`, pip metadata | Allowed (MIT) |
| python3-yara (yara-python) | Scanner in the Wine guest image | Apache-2.0; Debian packaging files GPL-2+ | \`/usr/share/doc/python3-yara/copyright\`, pip metadata | Allowed (Apache-2.0) |
| cryptography (Python) | Ed25519 checks in the definitions client | Apache-2.0 OR BSD-3-Clause | pip metadata; Debian copyright lists Apache and Expat | Allowed |
| BusyBox (static) | Initramfs | GPL-2 | \`/usr/share/doc/busybox-static/copyright\` | To review; separate program |
| util-linux | Both rootfs builds | Mixed: GPL-2+, LGPL-2.1+, BSD, public domain | \`/usr/share/doc/util-linux/copyright\` | To review |
| OpenSSL | Build dependency (\`libssl-dev\`), signature checks | Apache-2.0 for most files | \`/usr/share/doc/openssl/copyright\` | Allowed as far as verified; to review for linking |
| DejaVu fonts (fonts-dejavu-core) | Wine images | Bitstream Vera licence; some files GPL-2+ | \`/usr/share/doc/fonts-dejavu-core/copyright\` | To review (fonts; Bitstream Vera is not on the list) |
| QEMU | Test host only, not shipped | To verify (Debian copyright file is multi-licence) | not checked in detail | To review |
| xz-utils, zstd | Build and image tooling | Mixed (0BSD, LGPL, GPL parts; zstd BSD or GPL-2) | Debian copyright files | To review |
| hypothesis | Test tooling, \`.venv-fuzz/\` | MPL-2.0 | package metadata | Allowed; not shipped |
| atheris | Test tooling, \`.venv-fuzz/\` | Apache-2.0 | LICENSE file in package metadata | Allowed; not shipped |
| PyYAML | CI validation, \`.venv-fuzz/\` | MIT | pip metadata | Allowed; not shipped |
| Playwright | \`tools/install-deps.sh\`, \`shell/mockup/screenshot.py\` | Apache-2.0 | pip metadata | Allowed; tooling only |
| Pillow | \`shell/mockup/screenshot.py\` | MIT-CMU | pip metadata | Unusual SPDX id (a historical MIT variant): to review |
| Corpus test apps other than 7-Zip | Downloaded at test time, \`compat/apps/corpus.toml\` | Various (MIT, BSD-2-Clause, GPL-3.0, AGPL-3.0 for SumatraPDF, public domain) | \`compat/apps/corpus.toml\` | To review as test-only downloads |

## 6. Enforcement with cargo-deny

Testing's Rust gates will run \`cargo-deny\` offline against the vendored tree, checking licences against this file.
The snippet below is a **proposal for Testing to place** (for example in \`deny.toml\`); it is not in the repo yet.

\`\`\`toml
# PROPOSAL for Testing. Mirrors docs/LICENSE_ALLOWLIST.md section 1.
[licenses]
allow = [
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "Zlib",
    "Unicode-3.0",
    "MPL-2.0",
    "NCSA",
]
# Anything not listed fails the check, including GPL, AGPL, SSPL, LGPL, CC0 and unknown licences.
# Crates with an approved Coordinator OK are added one by one, for example:
# exceptions = [
#     { allow = ["LGPL-2.1-or-later"], crate = "<crate approved in section 3>" },
# ]
\`\`\`

## Next steps / decisions needed
- Security (Phase 2): complete the "Existing components, to review" table, confirming the separate-binary GPL note and recording each component's source origin.
- Testing: place the proposed deny.toml snippet (or an equivalent) in the Rust gates.
- Before any public release: a proper licence review of LGPL replaceability for the shell toolkit. Can users replace the library and still run the shell on a signed, read-only system image, and what does LGPL-3.0 (Qt, layer-shell-qt) require beyond LGPL-2.1 (GTK)? GTK 4 also loads `libcloudproviders` (LGPL-3.0-or-later) and `liblzo2` (GPL-2.0-or-later): does the combined shell process have to follow GPL-3.0 terms? The approvals above are project policy, not legal advice.
