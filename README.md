# WCOS — a Windows-compatible operating system (working name)

WCOS is a long-term project to build an operating system that runs Windows applications well while
being its own clean-room product. The architecture is a **hybrid**:

1. **Base kernel**: a modified Linux kernel (a Rust microkernel stays an option for later; see
   [ADR-0001](docs/adr/0001-linux-base-kernel.md)).
2. **Win32/Win64 compatibility layer**: derived from Wine (LGPL-2.1+), integrated with kernel
   primitives such as `/dev/ntsync` ([ADR-0002](docs/adr/0002-wine-derived-compat.md),
   [WINE_INTEGRATION](docs/compat/WINE_INTEGRATION.md)).
3. **First-party Windows-like shell**: desktop, taskbar, Start menu and file explorer on a
   Wayland compositor ([ADR-0003](docs/adr/0003-shell-on-wayland.md)).

The charter, teams and milestones are in [docs/PROJECT_PLAN.md](docs/PROJECT_PLAN.md).

## Status (Dec 14, 2026 — bootstrap, "M0")

Everything below was built and run on a single Debian 13 box (8 vCPU, no KVM). Nothing here has
run on real hardware.

| Area | What exists | Verified |
|---|---|---|
| Compat | Clean-room PE/COFF parser + x86-64 image loader (`compat/peloader`): headers, sections, imports, base relocations, mapping with page protections, 14 stub kernel32/user32 functions using the ms_abi calling convention | 29 unit checks (normal + ASan/UBSan build, incl. every truncated prefix and 20k mutations), 12 CLI checks |
| Compat | mingw-w64 test fixtures: `hello_min.exe` (runs, exit 42, relocations exercised), `msgbox.exe` (runs), `hello_crt.exe` / `hello_crt32.exe` (parsed; CRT apps do **not** run yet — 2/47 imports implemented) | yes |
| Kernel | Linux 7.3.9 built from kernel.org with `x86_64_defconfig` + [`kernel/config/wcos.config`](kernel/config/wcos.config) (4 min build); all fragment options present | yes |
| Kernel | initramfs (static busybox + static loader) booted in QEMU (TCG): the WCOS kernel registers a binfmt_misc handler and runs **`hello_min.exe` directly as a program** inside the VM; `/dev/ntsync` present | yes (QEMU only) |
| Shell | HTML/CSS/JS prototype of desktop, taskbar, Start menu, Explorer; rendered headlessly | screenshot in `shell/mockup/` |
| Testing | Smoke runner (`testing/smoke/`) with a TOML suite, JUnit + JSON results; `make smoke-all` = 9/9 pass | yes |
| DevEx | Top-level `Makefile`, `.github/workflows/ci.yml` | Makefile yes; CI file never run (no remote) |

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
| `kernel/` | Kernel & Core | M1 spec, kernel config fragment, boot/initramfs/QEMU scripts |
| `compat/` | Win32/Win64 Compat | M1 spec, PE loader prototype, fixtures |
| `graphics/` | Graphics & Display | M1 stub spec |
| `shell/` | Shell & UX | M1 spec, HTML mockup + screenshots |
| `drivers/` | Drivers & Hardware | M1 stub spec |
| `testing/` | Testing & Compat | M1 spec, smoke harness |
| `security/` | Security & Trust | M1 stub spec |
| `installer/` | Installer/Updates | M1 stub spec |
| `legal/` | Legal/Clean-room | pointer to the clean-room process, contribution rules |
| `devex/` | DevEx/Tooling | M1 stub spec |
| `docs/` | all | plan, dependencies, ADRs, Wine integration, clean-room rules, next actions |
| `tools/`, `ci/` | DevEx | dependency installer, CI notes |

Rebuildable output lives in `compat/peloader/build/`, `kernel/boot/work/` (kernel sources, images,
initramfs) and `testing/results/`; all are git-ignored.

## Ground rules

- Clean-room only: read [docs/CLEAN_ROOM_AND_IP_GUIDELINES.md](docs/CLEAN_ROOM_AND_IP_GUIDELINES.md), the canonical clean-room and IP guidelines (summary: [docs/LEGAL_CLEANROOM.md](docs/LEGAL_CLEANROOM.md)), before contributing.
- Licensing and governance proposal: [docs/OPEN_SOURCE.md](docs/OPEN_SOURCE.md). Contribution workflow: [CONTRIBUTING.md](CONTRIBUTING.md); PR template: [.github/pull_request_template.md](.github/pull_request_template.md).
- Never claim something boots or runs unless a test in this repo shows it.
- No git remote is configured; nothing has been pushed anywhere.
