# ADR-0003 toolkit spike: results
<!-- SPDX-License-Identifier: MPL-2.0 -->

- Date: 2026-12-22 (America/Toronto)
- Rubric: [RUBRIC.md](RUBRIC.md), fixed in bf8cdd7 and corrected in a0f33fa (weights summed to 97;
  C1, C2 and C5 raised by 1), both before any measurement. Changed once more in 9b0e78b, **after**
  the trial runs and before any final run: gate G6 (all four screen edges) added.
- **Status: FINISHED.** Final run id **final-20261222**, 02:54-03:13 ET Dec 22, 20 startup runs,
  5 repeats, 30 s idle. The harness reported non_final=False for all three candidates: no other
  heavy job was seen at the start or end of any candidate. Raw JSON and screenshots are in the
  git-ignored shell/spike/results/final-20261222/.
- Recommendation from the scores: **GTK 4**. iced fails gate G4 (no AT-SPI). The
  coordinator **accepted** ADR-0003 with GTK 4 on Dec 22, 2026.

## 1. Environment

- Debian 13, 8 cores, 15 GB RAM, headless software rendering (wlroots headless backend,
  pixman renderer). **This is not GPU performance and does not prove the 60 fps exit criterion.**
- labwc 0.8.3 (wlroots 0.18), grim 1.4.0, wlr-randr 0.4.1, wtype 0.4; output 1280x800.
- GTK 4.18.6 + gtk4-layer-shell 1.0.4; Qt 6.8.2 + layer-shell-qt 6.3.4; Rust 1.85.1 (unchanged).
- iced 0.13.1 + iced_layershell 0.13.7, built with cargo build --release --locked --offline.

## 2. Rust toolkit viability (RUBRIC.md section 2)

| Toolkit | Layer-shell | Licence | Usable with Rust 1.85.1 | Verdict |
|---|---|---|---|---|
| Slint | No layer-shell support in Slint itself. Third-party adapters: layer-shika 0.3.1 (AGPL-3.0-or-later) and spell-framework (GPL-3.0-or-later) | GPL-3.0-only OR Slint Royalty-free 2.0 OR commercial | Newest 1.13.1 | **Not viable**: no permissively licensed layer-shell adapter |
| iced | iced_layershell (MIT, multi-window layer surfaces, exclusive zone) | MIT | iced_layershell 0.13.7 with iced 0.13.1 | Built and run; **fails gate G4** (see section 5) |

## 3. iced build and prototype fixes

The first build compiled every dependency, then spike-iced failed with 6 errors. Fixed in the
prototype, against the iced 0.13.1 and iced_layershell 0.13.7 sources:

- libc tm had #[derive(Default)], which *const i8 cannot satisfy. The struct is now zeroed.
- window::frames() yields Instant, not a window id, and Event::Opened has no id field in 0.13.
  event::listen_with gives each event with its window id.
- iced::time::every does not exist unless an async runtime feature is on. Enabled iced's tokio
  feature. iced_futures then links tokio 1.55.0 (MIT), which was already in Cargo.lock. The lock
  file only gained that dependency edge; no crate was added or upgraded. The advanced feature was
  enabled for the custom draw wrapper below; it adds no crate either. Licence check of the Linux
  dependency graph (296 packages): the only licence outside the allow-list is still hexf-parse
  0.2.1 (CC0-1.0), already covered by the coordinator OK for that version.
- left used after move in the bar layout: the unused mutable binding was removed.

Later fixes after the first iced runs:

- Subscribing to redraw requests through listen_raw made every window redraw forever, because
  iced_layershell redraws all windows after any message. Frame timing is now recorded by a
  transparent wrapper widget in draw(), and redraw requests are not turned into messages.
- The default renderer was wgpu on llvmpipe, which kept presenting about 60 frames a second while
  idle (about 13% of one core, all threads). The prototype now sets ICED_BACKEND=tiny-skia unless
  the variable is already set. Idle CPU then fell to about 3%.
- Keyboard keys reached the application (logged), but the search field did not take them even
  after text_input::focus(), both when the popup opened and on its first frame. The prototype
  types printable keys and Backspace into the search query itself while the popup is open. The
  search screenshot shows the typed text and the filtered list.
- iced_layershell calls ui.draw() twice per refresh (first only to read the mouse interaction).
  Counting every draw halved the intervals. The prototype now counts only the second draw of each
  pair. That removed the ~0.2 ms intervals, but the printed intervals are still not presented
  frames: see the C5 note in section 4.

## 4. Final measurements (run final-20261222)

Median and p95 (nearest rank). Spread is min-max.

| Metric | GTK 4 | Qt 6/QML | iced |
|---|---|---|---|
| Startup to first frame, median / p95 (ms), n=20 | 131.5 / 141.5 (122.7-144.1) | 224.6 / 233.9 (215.0-248.7) | 61.9 / 75.0 (60.0-100.3) |
| PSS, taskbar only, median (MiB), n=5 | 83.1 (83.0-83.2) | 128.8 (128.7-135.6) | 19.8 (19.8-19.8) |
| RSS, same moment, median (MiB), n=5 | 142.6 (142.5-142.8) | 180.9 (180.8-181.1) | 22.7 (22.6-22.8) |
| Idle CPU over 30 s, median (% of one core), n=5 | 0.0 | 0.0 | 3.17 (3.00-3.20) |
| Scroll frame interval, median / p95 (ms), 5 x 300 | 16.14 / 16.22 | 16.30 / 16.59 | 2.67 / 5.17 (not comparable, see below) |
| Intervals > 33.3 ms | 5 of 1500 | 5 of 1500 | 0 of 1500 (not comparable) |
| Search keystroke to frame, median / p95 (ms), 5 x 12 keys | 9.53 / 15.84 | 3.83 / 6.62 | 0.92 / 2.18 |
| IP sockets while running (G5) | none | none | none |

C5 note for iced: after counting only the second draw of each pair, the prototype still printed
300 intervals while the popup surface was attached about 126 times in the same period (checked
with WAYLAND_DEBUG on a separate run). Some draw pairs are not followed by an attach, and the
popup also attaches more than once per 16 ms refresh, unlike GTK and Qt, which attach about once
per 16 ms. The prototype cannot see surface commits, so its printed iced frame intervals are
**not presented-frame intervals and not comparable** with GTK and Qt. iced's C5 band (p95 5.2 ms,
10 points) should not be read as faster frames. iced is ineligible on G4 regardless. On a
separate debug run the attach intervals of the iced popup had median 5.4 ms and p95 14.9 ms;
that is a diagnostic, not the scored value.

Search and SPIKE_READY for iced are timed in the second draw of the pair, which is the draw that
is presented, just before the attach. GTK and Qt time after painting / frame swap. The difference
is well under a millisecond and does not change a band.

## 5. Gates

| Gate | GTK 4 | Qt 6/QML | iced |
|---|---|---|---|
| G1 runs, taskbar visible | pass | pass | pass (bottom, top, left, right screenshots viewed) |
| G2 layer-shell + exclusive zone 48 | pass; maximised terminal stops above the bar | pass; same | pass; same |
| G3 licence | pass, coordinator OK with conditions | pass, coordinator OK with conditions | pass, MIT; hexf-parse CC0 OK for 0.2.1 |
| G4 AT-SPI Start button | pass | pass | **fail** |
| G6 all four edges | pass | pass | pass: anchors and zones correct, screenshots viewed |
| G5 no network | pass | pass | pass |

**iced G4, what was seen:** with the popup open, the pyatspi walk of the desktop found no
application for the iced process: "apps": [], "nodes": []. No Start button, no other control.
iced-atspi.json in the final run shows the same. iced 0.13 has no accessibility bridge. G4 fails,
so iced is **ineligible**, whatever its weighted score.

## 6. Protocol, accessibility and visual checks

| Check | GTK 4 | Qt 6/QML | iced |
|---|---|---|---|
| Maximised window vs reserved space | xfce4-terminal --maximize ends above the 48 px bar (viewed) | same | same |
| AT-SPI | Start, Files, Notes, Settings buttons; clock label "09:41"; entry "Search apps"; list "Apps"; 21 list items | same buttons; label "Clock 09:41"; text "Search apps"; list "Apps"; 31 list items | no application on the bus |
| RTL | mirrored, Start right, clock left, popup right, Arabic placeholder joined; list rows stay left-aligned | same, list rows right-aligned | **crashes**: panic in tiny-skia-path 0.11.4 size.rs:88 while drawing text (backtrace: iced_tiny_skia text draw), black screenshot |
| IME text-input-v3 | object created, no enable() | same | not bound |
| Scaling 100/150/200% | bar 48 / 71 / 96 px, text crisp | same | same |
| Edges with RTL or 150/200% | left and bottom edges: RTL mirrored; at 150/200% bar in place, popup top cut off | same | left and bottom at 150/200% bar in place, popup cut off; RTL crashes |
| Foreign-toplevel listing | not bound; untested | not bound; untested | not bound; untested |

RTL crash: with the Arabic placeholder replaced by English, the RTL layout ran without a panic,
so the crash is triggered by drawing Arabic text. With the wgpu backend the same RTL screen did
not crash, but the Arabic placeholder was not visible either. The prototype uses Inter, which has
no Arabic glyphs, and iced did not fall back to an Arabic font. This is a toolkit limitation of
this iced version and renderer, not a layout mistake in the prototype. Recorded as a failure.

IME: no input method is installed, enable() was not seen, committed IME text is **untested**.

Foreign-toplevel: no prototype binds zwlr_foreign_toplevel_manager_v1, and no listing tool is
installed. Listing a test window is **untested**.

## 7. Footprint

Installed size of packages mapped by the running prototype, fonts excluded. "Toolkit-specific"
means packages not mapped by either other candidate.

| | GTK 4 | Qt 6/QML | iced |
|---|---|---|---|
| All mapped packages | 254.3 MiB (93) | 349.2 MiB (114) | 15.6 MiB (9, base libraries only) |
| Toolkit-specific | 22.8 MiB | 117.7 MiB | 0 MiB of packages; the static binary is 16.5 MiB (17,306,664 bytes) |

iced C12 uses the binary size, 16.5 MiB, as its runtime beyond a base system.

## 8. Scores

manual_scores.json, scored with --score on final-20261222.

| Criterion | Weight | GTK 4 | Qt 6/QML | iced |
|---|---|---|---|---|
| C1 startup | 13 | 10 | 10 | 10 |
| C2 PSS | 13 | 7 | 4 | 10 |
| C3 RSS | 4 | 7 | 4 | 10 |
| C4 idle CPU | 8 | 10 | 10 | 0 |
| C5 frame timing | 11 | 10 | 10 | 10 (not comparable) |
| C6 search | 6 | 10 | 10 | 10 |
| C7 AT-SPI | 8 | 10 | 10 | 0 |
| C8 RTL | 5 | 10 | 10 | 0 |
| C9 IME | 5 | 0 | 0 | 0 |
| C10 foreign-toplevel | 5 | 5 | 5 | 5 |
| C11 scaling | 8 | 10 | 10 | 10 |
| C12 footprint | 4 | 10 | 4 | 10 |
| C13 licence | 4 | 6 | 6 | 6 |
| C14 maintenance | 6 | 8 | 7 | 4 |
| **Weighted total** | 100 | **84.6** | **76.5** | **66.3, ineligible (G4)** |

Why the manual values:

- C7: GTK and Qt expose all 8 items (Start, 3 window buttons, clock, search field, list, list
  items) with the right roles, share 1.0. iced exposes none, share 0.
- C8: GTK and Qt mirror the bar and popup and draw the Arabic placeholder joined, 10. GTK list
  rows stay left-aligned, noted, but the rubric asks for mirrored layout and joined Arabic, both
  seen. iced crashes in RTL, so neither could be checked, 0.
- C9: no candidate sent text-input enable(), and committed text is untested, so 0 for all.
- C10: none wired a foreign-toplevel client. GTK, Qt and iced can use Wayland protocol bindings
  (wayland-client is already in the iced tree), so 5 "possible via a documented binding not wired"
  for each. Listing is untested.
- C11: bar height 48, 71 (150% of a 799 px image) and 96 px, text crisp, all three scales, share
  1.0 for all. The 560 px popup is cut off at 150% and 200% in all three alike.
- C12: GTK 22.8 MiB and iced 16.5 MiB are <= 25 (10); Qt 117.7 MiB is <= 120 (4).
- C13, rubric as written: 10 only if every licence is allowed outright; 6 if a coordinator OK is
  needed. GTK and Qt need the LGPL OK. iced is MIT but depends on hexf-parse CC0-1.0, which needed
  an OK. So 6 for all three.
- C14: GTK 8: mature toolkit, gtk4-layer-shell maintained, AT-SPI built in; C is used in compat,
  though Rust is the project language. Qt 7: mature, layer-shell-qt maintained, AT-SPI works,
  larger dependency set and stricter LGPL-3.0 replaceability. iced 4: Rust fits ADR-0004 and the
  binary is small, but this version is pinned by the Rust 1.85 toolchain, the layer-shell binding
  is third-party, there is no AT-SPI, and Arabic text crashes the CPU renderer.

## 9. Limits

- Headless software rendering. Frame numbers compare candidates on this box only and **do not
  prove 60 fps** on a GPU or the reference laptop.
- iced frame intervals are not presented-frame intervals (section 4).
- Committed IME text and foreign-toplevel listing are untested for all candidates.
- One compositor (labwc), one output size.

## 10. Recommendation

**GTK 4.** It is eligible, scores 84.6 against Qt 76.5, a gap of 8.1 points, so the result is not
close. It agrees with the earlier GTK leaning. iced is ineligible because it fails G4.

## 11. Earlier trial (NON-FINAL, kept for history)

Trial at 22:29-22:31 ET Dec 21, while another team's QEMU guest ran: startup median GTK 142.0 ms,
Qt 233.7 ms; PSS GTK 101.5 MiB, Qt 129.8 MiB. Superseded by the final run.

## 12. GTK 4 from Rust (gtk-rs), NON-FINAL

Run gtk-rs-checks-20261222-051045, 05:10-05:22 ET Dec 22, 20 startups, 5 repeats, 30 s idle.
**Non-final**: another team's security smoke tests were running when the C candidate ended and the
Rust one started, so the timings need a rerun on a quiet box. The gates do not depend on timing.

| Gate | Rust result |
|---|---|
| G1 runs, taskbar visible | pass (screenshot viewed) |
| G2 layer-shell + exclusive zone 48 | pass: layer surface and zone 48; maximised window stops at the bar (run on the box, 06:27 ET Dec 22) |
| G3 licence | licence check passes; links dynamically to Debian's GTK 4 and gtk4-layer-shell |
| G4 AT-SPI Start button | pass: button "Start", also the other buttons, the search entry and the list |
| G5 no network | pass: no IP sockets in 5 samples |
| G6 all four edges | pass: anchors 14/13/7/11, zones 48/48/160/160; bottom, top, left, right viewed |

| Non-final measurement | C (gtk) | Rust (gtk-rs) |
|---|---|---|
| Startup median (ms) | 123.7 | 135.0 |
| PSS median (MiB) | 83.4 | 85.6 |
| Idle CPU median (%) | 0.0 | 0.0 |

RTL is mirrored as in the C version (viewed). Committed IME text is still untested, and cargo fmt
and clippy were not run because they are not installed on the build box.

The iced code was removed after this run; it is in git history, for example at commit 1b53b8b.

The Rust prototype's code was removed on Dec 22, 2026, once the real taskbar in shell/native passed its
live check. It is in git history, for example at commit b43b3d0. The quiet timing rerun was dropped,
so the measurements above stay non-final.
