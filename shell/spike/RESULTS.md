# ADR-0003 toolkit spike: results

- Date: 2026-12-21 (America/Toronto)
- Rubric: [RUBRIC.md](RUBRIC.md), fixed in bf8cdd7 and corrected in a0f33fa (weights summed to 97;
  C1, C2 and C5 raised by 1), both before any measurement. Changed once more in 9b0e78b, **after**
  the trial runs below and before any final run: gate G6 (all four screen edges) added.
- **Status: NOT FINISHED. No final measurement has been run.** The numbers below come from short
  trial runs of the harness while another team's QEMU run was active, so they are **non-final**.
  The iced (Rust) prototype is written but **not built**, because the box heavy-job slot was not
  free. Nothing here decides the recommendation on its own.

## 1. Environment

- Debian 13, 8 cores, 15 GB RAM, headless software rendering (wlroots headless backend,
  pixman renderer). **This is not GPU performance and does not prove the 60 fps exit criterion.**
- labwc 0.8.3 (wlroots 0.18), grim 1.4.0, wlr-randr 0.4.1, wtype 0.4; output 1280x800.
- GTK 4.18.6 + gtk4-layer-shell 1.0.4; Qt 6.8.2 + layer-shell-qt 6.3.4; Rust 1.85.1 (unchanged).
- Packages installed from Debian: 215 + 1 (layer-shell-qt plugin) + 1 (wlr-randr); the dry runs
  showed 0 upgrades and 0 removals.

## 2. Rust toolkit viability (RUBRIC.md section 2)

| Toolkit | Layer-shell | Licence | Usable with Rust 1.85.1 | Verdict |
|---|---|---|---|---|
| Slint | No layer-shell support in Slint itself (backends are winit, linuxkms, Qt, Android). Third-party adapters: layer-shika 0.3.1 (**AGPL-3.0-or-later**, "early development... not ready for production" per its README) and spell-framework (**GPL-3.0-or-later**) | GPL-3.0-only OR Slint Royalty-free 2.0 OR commercial. Royalty-free requires showing the AboutSlint widget or badge, is not on the allow-list, and GPL is denied for statically linked userspace | Newest 1.13.1 (MSRV 1.85); 1.14+ needs 1.88+ | **Not viable** for this spike: no permissively licensed layer-shell adapter |
| iced | iced_layershell (MIT, maintained, multi-window layer surfaces, exclusive zone, popups) | MIT | iced_layershell 0.13.7 with iced 0.13.1; 0.14+ needs Rust 1.88 | **Viable**; chosen as the Rust candidate |

iced caveat found by reading the sources: none of the iced 0.13 crates in the dependency tree
mention AccessKit or AT-SPI, and iced 0.13.1 / 0.14.0 list no accessibility dependency. A
third-party crate, iced-accessibility-kora 0.16.0 (MIT, a fork of iced_accessibility), exists.
Whether iced exposes the Start button on AT-SPI is **untested** until the prototype runs; if it
does not, gate G4 fails.

iced dependency licences (Cargo.lock, 425 packages): mostly MIT/Apache-2.0/BSD/Zlib/ISC.
Outside the allow-list: hexf-parse 0.2.1 (CC0-1.0, via wgpu/naga; CC0 needs a coordinator OK).
clipboard-win and error-code (BSL-1.0) are Windows-only and not built on Linux.

## 3. Prototype notes

- GTK 4: taskbar and Start popup are both layer-shell surfaces. Works as written.
- Qt 6/QML: declaring the windows as QML Window items with the org.kde.layershell attached
  properties did **not** give them a layer-shell role (surfaces were created, never got a role,
  nothing mapped). The prototype creates QQuickViews in C++ and calls
  LayerShellQt::Window::get() before showing them, which works. Qt list items were missing from
  AT-SPI until Accessible.role: Accessible.ListItem was added to the delegate (8add09b).
- Look: all use Inter, the same colours and layout. Screenshots of GTK and Qt were inspected and
  show the same taskbar and popup. The first list row is highlighted blue in both.

## 4. Trial measurements (NON-FINAL)

Trial run at 22:29-22:31 ET, load average 1.9-2.5, while another team's QEMU guest was running.
Startup: 3 runs (rubric asks >= 20). Other metrics: 1 run (rubric asks >= 5). Idle CPU window 5 s
(rubric asks 30 s). Raw files: shell/spike/results/preliminary-2240/ (git-ignored).

| Metric | GTK 4 | Qt 6/QML | iced |
|---|---|---|---|
| Startup to first frame, median / p95 (ms), n=3 | 142.0 / 145.5 | 233.7 / 305.8 | not built |
| PSS, taskbar only, 10 s after start (MiB), n=1 | 101.5 | 129.8 | not built |
| RSS, same moment (MiB), n=1 | 142.4 | 180.7 | not built |
| Idle CPU, 5 s (% of one core), n=1 | 0.0 | 0.0 | not built |
| Scroll frame interval p95 (ms), 300 frames | 16.4 | 16.6 | not built |
| Search keystroke to frame, p95 (ms), 9 keys | 15.9 | 8.8 | not built |
| IP sockets while running (G5) | none | none | not built |

## 5. Protocol, accessibility and visual checks

| Check | GTK 4 | Qt 6/QML | iced |
|---|---|---|---|
| G2 layer-shell + exclusive zone 48 | yes: get_layer_surface, set_anchor(14), set_exclusive_zone(48) in WAYLAND_DEBUG | yes, same requests | not built |
| G6 four edges (2026-12-22) | pass: bottom, top, left and right each request the right anchors and zone (48, or 160 vertical); screenshots show bar and popup in place | pass, same | not built |
| Maximised test window respects exclusive zone | untested (no terminal client installed) | untested | untested |
| AT-SPI (pyatspi) | Start, Files, Notes, Settings buttons named; clock label "09:41"; search entry "Search apps"; list "Apps"; 21 list items | Start, Files, Notes, Settings buttons named; "Clock 09:41"; search field "Search apps" (role text); list "Apps"; 31 list items after 8add09b | not built |
| RTL (WCOS_SPIKE_RTL=1) | taskbar mirrored (Start right, clock left), popup on the right, Arabic placeholder joined; list rows stay left-aligned | same, and list rows right-aligned | not built |
| IME (text-input-v3) | object created with popup open; no enable() seen in the log | same | not built |
| Scaling 100/150/200% | bar height 48 / 72 / 96 px, text crisp | same | not built |
| Foreign-toplevel | not bound by the prototype | not bound | not built |

G6 note: raw files are in shell/spike/results/edges-20261222/ (git-ignored). Checked at 100% and
left-to-right only; a vertical bar with RTL or at 150/200% is untested. No window was opened
against the reserved space.

Scaling note: the 560 px popup is taller than the logical screen at 150% (533 px) and 200%
(400 px) of a 1280x800 output, so its top is cut off in both toolkits. The bar itself scales
correctly. A real Start menu must size itself to the available logical height.

IME note: no input method (IBus/Fcitx) is installed, and neither toolkit sent enable().
Committed IME text is **untested**.

## 6. Footprint and licence (not timing-dependent)

Runtime disk footprint, measured as installed size of packages mapped by the running prototype
(from /proc/<pid>/maps, including QML modules and plugins), counting only packages not mapped
by the other toolkit. This is a proxy for "beyond a base Wayland system".

| | GTK 4 | Qt 6/QML |
|---|---|---|
| All mapped packages | 254.3 MiB (93 packages) | 349.2 MiB (114 packages) |
| Not shared with the other toolkit | 22.8 MiB | 117.7 MiB |
| Shared by both | 231.5 MiB | 231.5 MiB |

Licences: GTK 4 is LGPL-2.1+, gtk4-layer-shell MIT; Qt 6 is LGPL-3.0 (or GPL), layer-shell-qt
LGPL-3.0-or-later. Both are dynamically linked, so both need a coordinator OK under the allow-list.
That OK was given on 2026-12-22 with conditions (docs/LICENSE_ALLOWLIST.md section 3). It also covers
hexf-parse 0.2.1 for iced. C13 is still scored by the rubric as written.

## 7. Gaps

- Final runs (>= 20 startups, >= 5 repeats, 30 s idle) for GTK and Qt: not run.
- iced prototype: not built or run.
- Foreign-toplevel listing of a test window: not implemented in any prototype.
- IME committed text: untested.
- Scored totals: not computed, because manual scores and final numbers are incomplete.

## 8. Provisional recommendation (not a decision)

On the evidence so far, **GTK 4** looks like the better fit: in the non-final trial it started
faster and used less memory than Qt, its toolkit-specific disk footprint is much smaller, and it
exposes the accessibility tree fully by default. Qt matched it on frame timing, RTL, scaling and
layer-shell. iced is the only viable Rust option, but its accessibility story is the open risk.
This stays provisional until the final runs and the iced build are done. ADR-0003 stays
**proposed**.
