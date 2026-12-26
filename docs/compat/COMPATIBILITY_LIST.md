# WCOS Windows App Compatibility List
<!-- SPDX-License-Identifier: MPL-2.0 -->

<!-- Generated directly from compat/apps/compat_center.json via compat/apps/demo_smoke_plan.py --write-compat-list -->

This public compatibility list is derived directly from the pinned local Compatibility Center
(`compat/apps/compat_center.json`). Current verified corpus: **23 Works**,
**1 Unstable** (24 total pinned entries, all tested offline).

## Verified Works Apps

| App ID | Name | Version | Arch | Kind |
|---|---|---|---|---|
| `7zip-7za-x64-26.06` | 7-Zip command line (7za) | 26.06 | x64 | console |
| `7zip-7zr-26.06` | 7-Zip command line (7zr) | 26.06 | x86 | console |
| `7zip-x64-installer-26.06` | 7-Zip installer | 26.06 | x64 | installer |
| `age-1.4.0-x64` | age | 1.4.0 | x64 | console |
| `cpython-3.13.17-x64` | Python 3.13 | 3.13.17 | x64 | console |
| `curl-8.24.0_1` | curl | 8.24.0_1 | x64 | console |
| `flac-1.5.0-x64` | FLAC command line | 1.5.0 | x64 | console |
| `jq-1.8.2` | jq | 1.8.2 | x64 | console |
| `keepassxc-portable-2.7.12` | KeePassXC | 2.7.12 | x64 | gui |
| `nasm-3.02` | NASM | 3.02 | x64 | console |
| `notepadpp-x64-8.9.9.1` | Notepad++ | 8.9.9.1 | x64 | gui |
| `notepadpp-x86-8.9.9.1` | Notepad++ (32-bit) | 8.9.9.1 | x86 | gui |
| `peazip-portable-11.5.0` | PeaZip | 11.5.0 | x64 | gui |
| `plink-0.85` | Plink (PuTTY command line) | 0.85 | x64 | console |
| `psftp-0.85` | PSFTP (PuTTY file transfer) | 0.85 | x64 | console |
| `putty-0.85` | PuTTY | 0.85 | x64 | gui |
| `qview-7.1-x64` | qView | 7.1 | x64 | gui |
| `ripgrep-16.0.0` | ripgrep | 16.0.0 | x64 | console |
| `sqlite-tools-3.55.0` | SQLite command line (sqlite3) | 3.55.0 | x64 | console |
| `sumatrapdf-3.6.1-x64` | SumatraPDF | 3.6.1 | x64 | gui |
| `syncthing-2.2.0-x64` | Syncthing | 2.2.0 | x64 | console |
| `windirstat-2.9.3-x64` | WinDirStat | 2.9.3 | x64 | gui |
| `winscp-portable-6.7.2` | WinSCP | 6.7.2 | x86 | gui |

## Known Unstable Apps

| App ID | Name | Version | Arch | Tested Alternative | Notes |
|---|---|---|---|---|---|
| `sqlitebrowser-3.13.1-x86` | DB Browser for SQLite | 3.13.1 | x86 | SQLite command line (sqlite3) (`sqlite-tools-3.55.0`) — Opens and edits the same SQLite database files reliably in the terminal without the startup crash. | Crashed at startup in some software-emulated tests (likely a QEMU AVX2 emulation fault, not yet confirmed); passed on hardware-accelerated runs. Save your work often, or use the tested SQLite command-line alternative. |

## Graceful Alternatives (Tested on WCOS)

When an unfamiliar or unstable Windows app is encountered, WCOS only suggests alternatives
that are verified **Works** in the local corpus:

| Category | Common Windows Apps | Verified WCOS Alternative(s) | Note |
|---|---|---|---|
| Archive manager | WinRAR, WinZip, Bandizip | PeaZip (`peazip-portable-11.5.0`), 7-Zip command line (7za) (`7zip-7za-x64-26.06`) | Graphical archive manager (PeaZip) and fast command-line archiver (7-Zip). |
| PDF & eBook reader | Adobe Acrobat Reader, Foxit PDF Reader | SumatraPDF (`sumatrapdf-3.6.1-x64`) | Lightweight offline PDF, EPUB, and document viewer. |
| Text & code editor | Windows Notepad, Sublime Text, UltraEdit | Notepad++ (`notepadpp-x64-8.9.9.1`) | Fast tabbed text and code editor verified on WCOS. |
| SSH & serial terminal | Tera Term, KiTTY, MobaXterm | PuTTY (`putty-0.85`), Plink (PuTTY command line) (`plink-0.85`) | Graphical SSH/serial client (PuTTY) and CLI companion (Plink). |
| SFTP & file transfer | FileZilla, Cyberduck, CoreFTP | WinSCP (`winscp-portable-6.7.2`), PSFTP (PuTTY file transfer) (`psftp-0.85`) | Graphical SFTP/SCP browser (WinSCP) and CLI client (PSFTP). |
| Password manager | KeePass, 1Password, Bitwarden | KeePassXC (`keepassxc-portable-2.7.12`) | Offline KeePass-compatible password vault. |
| Image viewer | IrfanView, FastStone Image Viewer, XnView | qView (`qview-7.1-x64`) | Minimal, fast offline image viewer. |
| Disk usage analyzer | TreeSize, WizTree, SpaceSniffer | WinDirStat (`windirstat-2.9.3-x64`) | Visual folder-size treemap analyzer. |
| SQLite database tool | DB Browser for SQLite, HeidiSQL, Navicat | SQLite command line (sqlite3) (`sqlite-tools-3.55.0`) | Works with the same SQLite database files via command line while DB Browser stays Unstable. |
| Folder sync | OneDrive, Dropbox, Resilio Sync | Syncthing (`syncthing-2.2.0-x64`) | Peer-to-peer local-network folder sync with no cloud account required. |
| File encryption | Gpg4win, AxCrypt, VeraCrypt CLI | age (`age-1.4.0-x64`) | Simple, audited offline file encryption tool. |
| Fast text search | Agent Ransack, AstroGrep, findstr | ripgrep (`ripgrep-16.0.0`) | High-speed recursive file and regex search tool. |
| JSON command-line tool | JSONBuddy CLI, PowerShell ConvertFrom-Json | jq (`jq-1.8.2`) | Portable offline JSON filter and formatter. |
| Lossless audio encoder | Exact Audio Copy CLI, dBpoweramp CLI | FLAC command line (`flac-1.5.0-x64`) | Reference offline FLAC lossless audio encoder and decoder. |
| HTTP transfer CLI | wget, HTTPie CLI, Invoke-WebRequest | curl (`curl-8.24.0_1`) | Standard curl CLI verified on WCOS (offline/loopback tested). |
| Python runtime | ActivePython, Anaconda, WinPython | Python 3.13 (`cpython-3.13.17-x64`) | Official embeddable CPython 3.13 x64 runtime verified on WCOS. |
| x86/x64 assembler | MASM, FASM, TASM | NASM (`nasm-3.02`) | Portable Netwide Assembler (NASM) verified on WCOS. |

## Exporting an Opt-In Redacted Compatibility Report

WCOS never sends telemetry or app reports automatically. To generate a privacy-checked
`wcos-compat-report-v1` file locally from the Live-USB tester bundle:

```bash
# 1. Preview the exact redacted JSON first (nothing is written):
python3 compat_cli.py report --app putty-0.85 --status works --comment "Clean launch on Live USB"

# 2. Save locally (mode 0600) only after reviewing the preview:
python3 compat_cli.py report --app putty-0.85 --status works --comment "Clean launch on Live USB" \
  --save /tmp/wcos-compat-feedback.json --opt-in
```

Personal file paths, emails, IP addresses, MAC addresses, UUIDs, and tokens are automatically
redacted before preview or save.
