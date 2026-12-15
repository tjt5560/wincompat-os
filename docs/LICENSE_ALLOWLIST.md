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
| *(none yet: nothing is vendored)* | | | | |

### Planned, not yet vendored

Planned for the Rust signed-update and definition verifier
([security/rust-verifier/DESIGN.md](../security/rust-verifier/DESIGN.md), section on dependencies). No SHAs yet.
Licences were read from crates.io metadata on Dec 15, 2026 and must be confirmed from the vendored files.

| Crate | Latest stable on crates.io | Licence (SPDX) | Policy status |
|---|---|---|---|
| ed25519-dalek | 3.0.0 | BSD-3-Clause | Allowed |
| sha2 | 0.11.3 | MIT OR Apache-2.0 | Allowed |
| serde | 1.0.230 | MIT OR Apache-2.0 | Allowed |
| serde_json | 1.0.157 | MIT OR Apache-2.0 | Allowed |
| base64 | 0.23.1 | MIT OR Apache-2.0 | Allowed |
| libfuzzer-sys (fuzz target only, not shipped) | 0.4.13 | (MIT OR Apache-2.0) AND NCSA | Allowed: NCSA is on the Allowed list for all uses (coordinator ruling, Dec 15, 2026) |

Transitive dependencies of these crates are not listed: there is no local crate cache or \`Cargo.lock\` to read
them from offline. \`cargo-deny\` will enforce this policy on them at vendoring time, and each one then gets a row
in the table above.

## 3. Existing Coordinator-OK exceptions

| Component | Licence | Approval | Scope |
|---|---|---|---|
| Wine | LGPL-2.1-or-later | Approved by tjt5560's project rules; Compat asked for it to be listed here | Dynamically loaded, shipped unmodified from upstream Debian packages (Wine 10.0). See [compat/WINE_INTEGRATION.md](compat/WINE_INTEGRATION.md) sections 1 and 2 (LGPL-2.1+, shipped as shared libraries and PE modules) and clean-room guidelines section 4.5 ("Wine is LGPL-2.1-or-later ... keep it replaceable (shared libraries / PE modules, dynamic linking)"). |
| 7-Zip test corpus | LGPL-2.1-or-later (\`compat/apps/corpus.toml\`: "LGPL-2.1-or-later (7-Zip; see https://www.7-zip.org/license.txt)"; the 7z installer entry adds "with unRAR restriction") | Compat asked for it to be listed here as an existing Coordinator-OK LGPL entry | Test corpus only: binaries are not committed, downloaded from the official source by \`compat/apps/fetch-apps.sh\`, pinned by SHA-256, and not shipped in a release. Note: the Wine test image build does copy the pinned \`7zr.exe\` into \`/opt/wcos/apps/\` (\`kernel/systemd-image/build-image.sh\`), so "never shipped" holds only as long as that image stays a test image. If the Wine image ever goes beyond test-only, this entry is reviewed again first. |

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
