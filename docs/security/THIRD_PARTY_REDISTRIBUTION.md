# WCOS Third-Party & Bundled-Component Redistribution Note
<!-- SPDX-License-Identifier: MPL-2.0 -->

**Status:** Phase 6 offline inventory verified; human legal/source-packaging sign-off still required before general public binary ISO release.
**Verifiers:** `security/scanner-proto/license_inventory.py` and `security/scanner-proto/source_offer_audit.py` (both chained automatically by `security/scanner-proto/release_security_audit.py`).

This note records the licence posture and redistribution obligations for third-party components bundled in WCOS preview and release images, backed by automated offline verification of the repository.

---

## 1. Bundled Core Components & Copyleft Obligations

| Component | SPDX Licence | Linkage / Boundary | Redistribution Requirement Before General Public ISO Release |
|---|---|---|---|
| **WCOS first-party code** | `MPL-2.0` | Project source (`LICENSE` == `LICENSES/MPL-2.0.txt`, 100% SPDX headers) | Include `LICENSE` / `LICENSES/MPL-2.0.txt` and source availability for MPL-covered files. |
| **Linux kernel** | `GPL-2.0-only` | Standalone kernel image (`vmlinuz`) + modules | Ship exact kernel source archive or a valid 3-year written offer alongside public binary ISOs, plus exact `.config` and any local patches. |
| **Wine** | `LGPL-2.1-or-later` | Dynamically linked Win32/Win64 compatibility layer | Preserve LGPL notices, keep Wine dynamically linked, and ship corresponding source / written offer for the exact Wine version and any patches. |
| **GTK 4** | `LGPL-2.1-or-later` | Dynamically linked by native Wayland shell (`wcos-shell`, `wcos-explorer`) | Keep GTK 4 dynamically linked so users can relink/replace the library, include LGPL-2.1-or-later notices, and provide corresponding source / written offer for the shipped GTK 4 build. |

---

## 2. Vendored Rust Crates (125 Crates Verified Offline)

Both offline Rust builds vendor their dependencies in-tree so builds remain reproducible and zero-network:

- **`security/rust-verifier/vendor/`:** **31** crates
- **`shell/native/vendor/`:** **94** crates
- **Total vendored crates:** **125** (0 missing licences, 0 forbidden copyleft/proprietary licences)

Verified SPDX licence distribution across all 125 vendored crates (from `license_inventory.py`, inventory SHA-256 `f786425dfd4910d7...`):

| SPDX Expression | Crate Count |
|---|---:|
| `MIT OR Apache-2.0` | 60 |
| `MIT` | 39 |
| `Apache-2.0 OR MIT` | 6 |
| `MIT/Apache-2.0` | 4 |
| `Apache-2.0` | 3 |
| `BSD-3-Clause` | 3 |
| `(MIT OR Apache-2.0) AND Unicode-3.0` | 2 |
| `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | 2 |
| `(MIT OR Apache-2.0) AND NCSA` | 1 |
| `Apache-2.0 WITH LLVM-exception` | 1 |
| `ISC` | 1 |
| `MIT OR Apache-2.0 OR BSD-1-Clause` | 1 |
| `MIT OR Apache-2.0 OR LGPL-2.1-or-later` (selected under `MIT` / `Apache-2.0`) | 1 |
| `Unlicense OR MIT` | 1 |

Every vendored crate is checked fail-closed by `security/scanner-proto/license_inventory.py` against an explicit OSI permissive allowlist (`MIT`, `Apache-2.0`, `BSD-1-Clause`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Unlicense`, `0BSD`, `Zlib`, `BSL-1.0`, `Unicode-3.0`, `Unicode-DFS-2016`, `NCSA`, `CC0-1.0`, `MPL-2.0`). Any crate with a missing licence, symlinked manifest, `license-file` path traversal, unknown identifier, or unwaived `GPL` / `AGPL` / `SSPL` / `BUSL` / proprietary term fails the unified release audit.

---

## 3. Verification & Remaining Human Gate

Run either the standalone inventory or the unified Phase 6 release security audit (which chains it automatically):

```bash
python3 security/scanner-proto/license_inventory.py \
  --out /tmp/wcos-phase6-license-inventory.json

python3 security/scanner-proto/source_offer_audit.py \
  --out /tmp/wcos-phase6-source-offer-audit.json \
  --checklist-out /tmp/wcos-phase6-legal-review-checklist.json

python3 security/scanner-proto/release_security_audit.py \
  --out /tmp/wcos-phase6-release-audit.json
```

### Corresponding-source bundle manifest

Generate a draft packaging plan outside the repository, then verify it against the current tree:

```bash
python3 -B security/scanner-proto/source_bundle_manifest.py \
  --out /tmp/wcos-source-bundle-manifest.json

python3 -B security/scanner-proto/source_bundle_manifest.py \
  --verify /tmp/wcos-source-bundle-manifest.json
```

The generator reads the Linux release-packaging default from `kernel/preview/package-vm-preview.sh` and the previously recorded Wine and GTK 4 versions from `kernel/systemd-image/WINE_IN_SYSTEMD_IMAGE.md` and `kernel/systemd-image/DESKTOP_PACKAGES.md`. It lists licence files, repository configuration and build files, and a draft three-year written offer, and validates the result with `security/scanner-proto/source_offer_audit.py`. Repeat `--source-archive COMPONENT=PATH` (`linux-kernel`, `wine`, or `gtk4`) to record the SHA-256 of a local source archive. Without that option, archive hashes remain unset.

Wine and GTK 4 versions are recorded inventory values, not locks in the image build. A maintainer must compare all versions with the final release image, collect the sources, and complete the distributor contact in the written offer. The manifest remains a draft with `"public_release_human_review_still_required": true`; generating it does not package sources or create signing keys.

#### Offline source-bundle layout check

First record the hashes of all three local source archives by generating a manifest with `--source-archive` for `linux-kernel`, `wine`, and `gtk4`. The repository records component versions; it does not contain independently published upstream archive hashes. The maintainer must compare the recorded hashes with the official upstream or distribution checksums.

```bash
python3 -B security/scanner-proto/source_bundle_manifest.py \
  --check-layout /tmp/wcos-source-bundle-manifest.json \
  --source-archive linux-kernel=/tmp/sources/linux-source.tar.xz \
  --source-archive wine=/tmp/sources/wine.orig.tar.xz \
  --source-archive gtk4=/tmp/sources/gtk4.orig.tar.xz \
  --distribution-dsc wine=/tmp/sources/wine.dsc \
  --distribution-dsc gtk4=/tmp/sources/gtk4.dsc \
  --layout-out /tmp/wcos-source-bundle-layout.json \
  --offer-out /tmp/wcos-written-offer.txt
```

The check compares each archive with the saved manifest, reads the version and licence files inside the tar archives without extracting them, and lists the planned bundle contents. Linux, Wine, and GTK 4 versions come from `Makefile`, `VERSION`, and `meson.build`, respectively. Wine and GTK 4 must also contain the exact distribution version in `debian/changelog`. For split Debian source packages, `--distribution-dsc` reads the local `.dsc` and checks every file it lists in the same directory. The `.dsc` signature is not verified, and the maintainer must also authenticate that file against the distribution's published checksums.

Without `--offer-contact`, the written offer remains a draft. Pass `--offer-contact` with the distributor's contact details to produce the completed offer text for review. Output files must be new files outside the repository and are created with mode `0600`. A failed check writes no output. The check uses no network or signing keys, does not package the bundle, and always keeps `"public_release_human_review_still_required": true`.

**Remaining human legal gate (honest status):** Automated verification confirms clean vendored-crate licensing and in-tree documentation, and explicitly sets `"public_release_human_review_still_required": true`. Before broad public binary ISO redistribution, a human maintainer must package the GPL-2.0-only (Linux) and LGPL-2.1-or-later (Wine, GTK 4) corresponding-source or written-offer bundle and verify dynamic-linking compliance on the final release image.
