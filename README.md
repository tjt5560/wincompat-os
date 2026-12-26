# WCOS — a Windows-compatible operating system (working name)
<!-- SPDX-License-Identifier: MPL-2.0 -->

[![Team Journal](https://img.shields.io/badge/%F0%9F%93%93_Team_Journal-read_the_diary-2ea44f?style=for-the-badge)](docs/JOURNAL.md)
[![Roadmap](https://img.shields.io/badge/%F0%9F%97%BA%EF%B8%8F_Roadmap-see_the_plan-0969da?style=for-the-badge)](docs/ROADMAP.md)

> **Early research / alpha.** WCOS is not usable as a daily-driver OS yet. It boots in a virtual
> machine and runs a few real Windows programs under Wine; nothing here has been run on real
> hardware. Expect things to change quickly. Status, goals and plans are in the
> [roadmap](docs/ROADMAP.md) and [product direction](docs/PRODUCT_DIRECTION.md), and day-to-day
> progress is in the [team journal](docs/JOURNAL.md).

**In short:** a privacy-first, open-source operating system for people who want to leave Windows
but still need some Windows apps. It combines a Linux kernel, a Wine-based Windows compatibility
layer, a Windows-like desktop shell and a built-in security suite that stays quiet when healthy.
Licence: [MPL-2.0](LICENSE) (see [Licence](#licence)). Contributions are welcome under the
[DCO](CONTRIBUTING.md).

## About WCOS

**WCOS** (working name) is a free, open-source operating system that runs many Windows applications while giving you a smoother, more private, and more transparent desktop experience.

### Why it’s being built
Many people want to move away from Windows because of telemetry, forced accounts, update friction, or simply a desire for something lighter and more controllable — but they still need specific Windows software for work, school, or personal use. Existing options (dual-booting, virtual machines, or compatibility layers alone) often feel incomplete or cumbersome.

WCOS aims to close that gap with:
- **Strong Windows application compatibility** so familiar programs just work
- **A clean, modern desktop** that feels smooth and responsive (fast scrolling, instant theme switching, thoughtful animations)
- **Privacy by default** — no forced accounts, telemetry only if you opt in
- **Built-in security** that protects without constant nagging
- **Easy to try** — excellent dual-boot and live experience so you can test it safely
- **Fully open source** with a clear clean-room process, so the community can trust and improve it

In short: a familiar, capable desktop that respects your privacy and stays out of your way, while still running the Windows software you rely on.

WCOS is a long-term project to build an operating system that runs Windows applications well while
being its own clean-room product. The architecture is a **hybrid**:

1. **Base kernel**: a modified Linux kernel (a Rust microkernel stays an option for later; see
   [ADR-0001](docs/adr/0001-linux-base-kernel.md)).
2. **Win32/Win64 compatibility layer**: derived from Wine (LGPL-2.1+), integrated with kernel
   primitives such as `/dev/ntsync` ([ADR-0002](docs/adr/0002-wine-derived-compat.md),
   [WINE_INTEGRATION](docs/compat/WINE_INTEGRATION.md)).
3. **First-party Windows-like shell**: desktop, taskbar, Start menu and file explorer on a
   Wayland compositor ([ADR-0003](docs/adr/0003-shell-on-wayland.md)).
4. **Reliability and privacy by default**: fault isolation in three tiers on the Linux base
   ([ADR-0004](docs/adr/0004-reliability-and-fault-isolation.md)), and no telemetry, ads, forced
   online account or bundled apps by default ([ADR-0005](docs/adr/0005-privacy-defaults.md)).

The charter, teams and milestones are in [docs/PROJECT_PLAN.md](docs/PROJECT_PLAN.md). See the [roadmap](docs/ROADMAP.md) for what's done, in progress and planned.

## Status (Dec 14, 2026 — bootstrap, "M0")

Everything below was built and run on a single Debian 13 box (8 vCPU, no KVM). Nothing here has
run on real hardware. Details: [Wine bring-up](docs/compat/WINE_BRINGUP.md),
[testing M1 spec section 3](testing/M1_SPEC.md), [next actions](docs/NEXT_ACTIONS.md).

| Area | What exists | Verified |
|---|---|---|
| Kernel | Linux 7.3.9 built from kernel.org with `x86_64_defconfig` + [`kernel/config/wcos.config`](kernel/config/wcos.config); boots in QEMU (TCG) from an initramfs (static busybox) with `-smp 4`, registers a binfmt_misc handler and runs **`hello_min.exe` directly**; `/dev/ntsync` present. A kernel rebuild (security-suite and ADR-0004 options) was in progress on Dec 14 evening | yes (QEMU only), on the pre-rebuild image |
| Compat (Wine) | Debian's prebuilt **Wine 10.0** on the 7.3.9-wcos kernel in QEMU, Debian rootfs on a disk image: **7-Zip 26.06** `7zr.exe` (32-bit) compresses and extracts 3 files with matching SHA-256; the official 7-Zip x64 installer installs silently and the installed 64-bit `7z.exe` passes its archive test; Wine's `cmd` and `reg` work (`wine-boot-test: 6 passed, 0 failed`, 107 s). Wine is not a WCOS fork; ntsync use by Wine was not checked | yes (QEMU only), 21:08 |
| Compat (Wine GUI) | Notepad and Minesweeper (`winemine`) open windows under Xvfb; screenshots in [`docs/compat/img/`](docs/compat/img/). No window manager in the guest, so no title bars; no input automation | screenshots exist |
| Compat (PE loader) | Clean-room PE/COFF parser + x86-64 image loader (`compat/peloader`); mingw-w64 fixtures `hello_min.exe` (runs, exit 42) and `msgbox.exe` (runs); `hello_crt.exe` / `hello_crt32.exe` parsed but CRT apps do **not** run (prototype shim) | 29 unit checks (normal + ASan/UBSan), 25 CLI checks, seeded fuzz |
| Compat (apps) | Pinned app corpus [`compat/apps/corpus.toml`](compat/apps/corpus.toml): 2 entries (7-Zip 26.06 `7zr.exe` and x64 installer), SHA-256 pinned | hashes checked by `fetch-apps.sh` |
| Security | Built-in security suite: architecture, M1 spec, kernel config proposal; on-demand scanner prototype (YARA + SHA-256, EICAR detection, quarantine) with **bounded archive scanning for zip/7z/cab** (fails closed, frozen v1 JSON verdict) | scanner smoke: 17 unit + 8 fault-injection + 60 archive tests pass |
| Shell | HTML/CSS/JS mockup of desktop, taskbar (4 edges), Start (removable Recommended), never-combine, search-provider choice, settings page; 150%/200% scaling, keyboard and performance checks not done | 6 baseline screenshots in `shell/mockup/baseline/` (pixel-diff checked; run output in `testing/results/shell-mockup/`), 18 behaviour cases in `shell/mockup/` |
| Testing | Smoke runner (`testing/smoke/`) with TOML suite, JUnit + JSON results; local CI mirror `testing/ci_local.sh`. `make smoke` runs the fast suite; `make smoke-all` adds the slow QEMU boots (kernel and Wine) | yes (run it yourself; results land in `testing/results/`) |
| DevEx | Top-level `Makefile`, `.github/workflows/ci.yml` | Makefile yes; CI workflow is drafted but has not run on GitHub yet |

## Quick start

```sh
tools/install-deps.sh     # Debian/Ubuntu packages (mingw-w64, qemu, busybox-static, kernel build deps)
make test                 # PE loader unit + ASan + CLI tests
make smoke                # fast smoke suite
make kernel               # build the WCOS kernel (~4 min on 8 cores)
make boot                 # build initramfs, boot in QEMU, assert markers
make smoke-all            # everything, including both QEMU boots
compat/peloader/build/wcos-peload --coverage compat/peloader/fixtures/bin/hello_crt.exe
```

## Layout

| Path | Owner team | Contents |
|---|---|---|
| `kernel/` | Kernel & Core | M1 spec, kernel config fragment, boot/initramfs/rootfs/QEMU scripts, guest scripts (`kernel/boot/guest/`), Wine boot test |
| `compat/` | Win32/Win64 Compat | M1 spec, PE loader prototype, fixtures, pinned app corpus (`compat/apps/`) |
| `graphics/` | Graphics & Display | M1 stub spec |
| `shell/` | Shell & UX | M1 spec (incl. personalization criteria P1–P12), HTML mockup + screenshots |
| `drivers/` | Drivers & Hardware | M1 stub spec |
| `testing/` | Testing & Compat | M1 spec, smoke harness, local CI mirror (`testing/ci_local.sh`) |
| `security/` | Security & Trust + built-in security suite | M1 spec, M2–M4 roadmap, scanner prototype (`security/scanner-proto/`) |
| `installer/` | Installer/Updates | M1 spec (ease-of-use, local account, privacy and search-choice criteria) |
| `legal/` | Legal/Clean-room | pointer to the clean-room process, contribution rules |
| `devex/` | DevEx/Tooling | M1 stub spec |
| `docs/` | all | plan, dependencies, architecture, ADRs 0001–0005 (`docs/adr/`), Wine integration and bring-up (`docs/compat/`), security suite docs (`docs/security/`), clean-room rules, licensing, workboard, next actions |
| `CONTRIBUTING.md`, `.github/` | all | contribution workflow, PR template, CI workflow draft |
| `tools/`, `ci/` | DevEx | dependency installer, CI notes |

Rebuildable output lives in `compat/peloader/build/`, `kernel/boot/work/` (kernel sources, images,
initramfs, Wine rootfs and downloaded apps) and `testing/results/`; all are git-ignored.

## Ground rules

- Clean-room only: read [docs/CLEAN_ROOM_AND_IP_GUIDELINES.md](docs/CLEAN_ROOM_AND_IP_GUIDELINES.md), the canonical clean-room and IP guidelines (summary: [docs/LEGAL_CLEANROOM.md](docs/LEGAL_CLEANROOM.md)), before contributing.
- Licence and governance: [docs/OPEN_SOURCE.md](docs/OPEN_SOURCE.md). Contribution workflow: [CONTRIBUTING.md](CONTRIBUTING.md); PR template: [.github/pull_request_template.md](.github/pull_request_template.md).
- Never claim something boots or runs unless a test in this repo shows it.

## Licence

WCOS's own code and documents are licensed under the **Mozilla Public License 2.0** ([LICENSE](LICENSE)).
Third-party software keeps its own licence and is not relicensed by this repository: **Wine stays
LGPL-2.1-or-later** (any Wine-derived files keep that licence in their headers), and the Linux kernel
stays GPL-2.0-only. This repository holds build scripts and configuration for them, not their
sources. Contributions need a `Signed-off-by` line (the [Developer Certificate of
Origin](https://developercertificate.org/)); details in [CONTRIBUTING.md](CONTRIBUTING.md).
