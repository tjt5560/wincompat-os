<!-- SPDX-License-Identifier: MPL-2.0 -->
# Public Release Gate #2: GPL/LGPL Corresponding-Source Review Packet

This packet is for the person doing the human legal review of GPL and LGPL corresponding source before any public binary release. Nothing here is approved. Every sign-off box below is empty on purpose and must be filled in by that reviewer, not by automation.

## How this packet was produced

Both tools are offline and only read the repository. Write their output to a folder outside the repository.

```bash
python3 -B security/scanner-proto/source_offer_audit.py --repo-root . --out <outside-dir>/audit.json --checklist-out <outside-dir>/checklist.json
python3 -B security/scanner-proto/source_bundle_manifest.py --repo-root . --out <outside-dir>/manifest.json
```

On 2026-12-29 both runs passed their automated checks:

- `PHASE6-SOURCE-OFFER-AUDIT: PASS (linux=True, wine=True, gtk4=True, human_review_required=True)`
- `SOURCE-BUNDLE-MANIFEST: PASS (generated, components=3, status=DRAFT_PENDING_PACKAGING_AND_HUMAN_REVIEW, human_review_required=True)`

The manifest is unsigned (`signed: false`), the source bundle has not been packaged (`source_offer_bundle_packaged: false`), and the checklist item `GATE2-OFFER-01` is `PENDING_HUMAN_SIGNOFF`. The doc test `security/scanner-proto/tests/test_gpl_source_review_packet_contract.py` reruns both tools and fails if the component list, versions or licences below stop matching their output.

## Components

| Component | Version | Licence | Linkage | Where the exact source lives or will live | How it was checked |
|---|---|---|---|---|---|
| `linux-kernel` | `7.3.9` | `GPL-2.0-only` | standalone kernel image and modules | Upstream `https://cdn.kernel.org/pub/linux/kernel/v7.x/linux-7.3.9.tar.xz`, to be packaged as `sources/linux-kernel/source-archive` with the shipped `.config`, local patches and build scripts (`kernel/boot/build-kernel.sh`, `kernel/config/wcos.config`). Archive status: `TO_COLLECT`. | Audit hashed `wcos.config` and the build script, and confirmed `CONFIG_IKCONFIG` and `CONFIG_IKCONFIG_PROC` are on with local version `-wcos`. The version is the packaging default in `kernel/preview/package-vm-preview.sh`. |
| `wine` | `10.0~repack-6` | `LGPL-2.1-or-later` | dynamic, out-of-process shared libraries | Debian source package `https://sources.debian.org/src/wine/10.0~repack-6/` (`.dsc`, original archives and Debian patches), to be packaged as `sources/wine/source-archive`. Archive status: `TO_COLLECT`. | Audit found no static linking and confirmed the `wine-10` series in `docs/compat/WINE_INTEGRATION.md`. The version is recorded in `kernel/systemd-image/WINE_IN_SYSTEMD_IMAGE.md`; the image build does not lock an exact Wine version. |
| `gtk4` | `4.18.6+ds-2` | `LGPL-2.1-or-later` | dynamic shared library | Debian source package `https://sources.debian.org/src/gtk4/4.18.6+ds-2/` (`.dsc`, original archives and Debian patches), to be packaged as `sources/gtk4/source-archive`. Archive status: `TO_COLLECT`. | Audit found no static linking and checked the pinned Rust binding crates in `shell/native/Cargo.lock` (`gtk4 0.10.3`, `gdk4-wayland 0.10.3`, `gtk4-layer-shell 0.7.1`). Those crate versions are not the GTK 4 library version, which is recorded in `kernel/systemd-image/DESKTOP_PACKAGES.md` from an earlier package simulation. |

The licence texts to ship are `COPYING`, `LICENSES/preferred/GPL-2.0` and `LICENSES/exceptions/Linux-syscall-note` for Linux, `LICENSE`, `COPYING.LIB` and `debian/copyright` for Wine, and `COPYING` and `debian/copyright` for GTK 4, all taken from the matching source package. The written offer in the manifest is a draft and still says `[MAINTAINER MUST ADD DISTRIBUTOR CONTACT]`.

## Reviewer sign-off

Answer each item yes or no after checking it against the final release image, not this repository. Leave a box empty if it has not been checked.

### `linux-kernel`

- [ ] Yes / [ ] No: The released image runs Linux `7.3.9` built from the archived upstream source, the shipped `.config` and every local patch.
- [ ] Yes / [ ] No: The source bundle includes the scripts used to build and install the kernel and its modules.
- [ ] Yes / [ ] No: The GPL-2.0 licence text and the Linux syscall note are shipped with the binaries.

### `wine`

- [ ] Yes / [ ] No: The Wine version in the released image matches the archived Debian source package exactly, including Debian patches and any WCOS changes.
- [ ] Yes / [ ] No: Wine stays dynamically linked, and users can replace it with a rebuilt version.
- [ ] Yes / [ ] No: The LGPL licence texts and `debian/copyright` are shipped with the binaries.

### `gtk4`

- [ ] Yes / [ ] No: The GTK 4 library version in the released image matches the archived Debian source package exactly.
- [ ] Yes / [ ] No: GTK 4 stays dynamically linked, and users can relink or replace it.
- [ ] Yes / [ ] No: The open licensing questions for GTK 4 dependencies in `kernel/systemd-image/DESKTOP_PACKAGES.md`, including `libcloudproviders` (LGPL-3-or-later) and LZO, are resolved.

### Whole release (`GATE2-OFFER-01`)

- [ ] Yes / [ ] No: Corresponding source for every other GPL or LGPL package in the final image is included. The automated tools cover only Linux, Wine and GTK 4.
- [ ] Yes / [ ] No: Either the full corresponding source ships next to the binaries, or the 3-year written offer is completed with a real distributor contact.
- [ ] Yes / [ ] No: I approve public redistribution of this release under Gate #2.

Reviewer: ____________________ Date: ____________ Release image SHA-256: ____________________
