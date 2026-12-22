# ADR-0003: Native Wayland shell, not a Win32 explorer.exe

- Status: proposed, Dec 14, 2026 (decide by end of Shell M1 month 2)
- Options: (a) Win32 shell running on the compat layer (like ReactOS/Wine explorer.exe);
  (b) native Wayland clients using layer-shell for taskbar/Start/desktop plus a native file
  explorer; (c) web-tech shell (as in the mockup) inside a WebView.
- Proposal: (b). Native clients do not depend on Compat maturity, start fast and render well with
  DPI scaling, and the compositor (Graphics M1) supplies the needed protocols
  (wlr-layer-shell, wlr-foreign-toplevel-management, xdg-activation). The HTML mockup is for UX
  iteration only.
- Open question: toolkit (Qt 6/QML vs GTK 4 vs Rust Slint/iced). Decided by a 2-week spike that
  measures startup time, memory, accessibility (AT-SPI) and RTL/IME support.

## Toolkit choice: recommendation drafted, awaiting decision (Shell, 2026-12-22)

The toolkit is **not chosen yet**: this ADR stays proposed. The recommendation below comes from
the final scores of the spike. Evidence:
[RUBRIC.md](../../shell/spike/RUBRIC.md) (gates and weights) and
[RESULTS.md](../../shell/spike/RESULTS.md) (numbers and gaps).

### Candidates

| | GTK 4 + gtk4-layer-shell | Qt 6/QML + layer-shell-qt | iced + iced_layershell (Rust) |
|---|---|---|---|
| State | prototype runs | prototype runs | written, not built |
| Four screen edges (gate G6) | works | works | untested |
| Startup, trial median (ms) | 142.0 | 233.7 | untested |
| Memory (PSS), trial (MiB) | 101.5 | 129.8 | untested |
| Search keystroke to frame, trial p95 (ms) | 15.9 | 8.8 | untested |
| Disk not shared with the other C/C++ toolkit (MiB) | 22.8 | 117.7 | untested |
| Named controls on AT-SPI | yes | yes, list items needed an explicit role | untested; no accessibility dependency found in iced 0.13 |
| Right-to-left bar and popup | yes | yes | untested |
| Licence | LGPL-2.1+ / MIT: OK with conditions | LGPL-3.0 / LGPL-3.0+: OK with conditions | MIT; one CC0-1.0 dependency, OK for that version |

Trial numbers are **non-final**: 3 startups, 1 run of everything else, taken while another heavy
job ran, with software rendering. They cannot decide this ADR and say nothing about the 60 fps
exit criterion. Slint was ruled out: it has no layer-shell support of its own, and its third-party
adapters are AGPL or GPL, which the licence allow-list denies.

### What the evidence supports so far

- The proposal, option (b), holds on labwc: ordinary clients can place a taskbar on any of the
  four edges, reserve its space and open a Start popup beside it.
- GTK 4 leads provisionally on startup, memory and disk. Qt was faster on search latency.
- iced's main risk is accessibility. If it does not expose the Start button on AT-SPI it fails
  gate G4 and cannot be recommended, whatever its score.

### Consequences to accept with any choice

- The shell depends on `wlr-layer-shell`, so the compositor must provide it.
- The Start menu must size itself to the available height: the fixed 560 px popup is cut off at
  150% and 200% on a 1280x800 output.
- GTK or Qt would be LGPL libraries, linked dynamically and kept replaceable. With GTK the shell
  code is C or uses Rust bindings, and the bindings were not tested. With Qt it is C++ and QML.
  With iced it is Rust, the project's systems language (ADR-0004).

### Licence conditions (coordinator OK, 2026-12-22)

Recorded in [LICENSE_ALLOWLIST.md](../LICENSE_ALLOWLIST.md) section 3. No candidate is blocked by
licensing. This is project policy, not legal advice.

- GTK 4, Qt 6 and layer-shell-qt: link dynamically to unmodified Debian packages, never
  statically; ship the licence texts and notices; provide the matching source; and let users
  replace the library and still run the shell.
- Qt: only modules offered under the LGPL. The prototype loads these, as seen in its memory map:
  Core, DBus, Gui, Network, OpenGL, Qml, QmlMeta, QmlModels, QmlWorkerScript, Quick,
  QuickControls2 (with Basic and Impl), QuickLayouts, QuickTemplates2, WaylandClient and its EGL
  client integration, plus layer-shell-qt. In Debian's copyright files, the GPL-only source paths
  are tests, build tools, QML compiler and debug client code, the WebAssembly plugin and the
  Wayland **compositor** module; none of the loaded libraries is one of those. Any new module
  must be checked and added here first.
- Qt Network is loaded because Qt Qml links to it. The prototype opened no IP sockets, but the
  library is present, so the no-network test (P12) matters more with Qt.
- iced: `hexf-parse` 0.2.1 only. CC0 does not grant patent rights.

**Replaceability is a real cost for Qt.** Our planned system image is signed and read-only, so a
user cannot simply swap a library file. LGPL-2.1 (GTK) asks that users can run the shell with a
modified library. LGPL-3.0 (Qt, layer-shell-qt) is stricter: for consumer devices it can also
require the information needed to install the modified library, including any keys or
authorization codes. How we would meet it, **proposed and not built or tested**:

1. Let the machine's owner enrol their own signing key, which the clean-room guidelines already
   ask Secure Boot to allow.
2. Publish the build scripts and steps to rebuild the image, or a signed system extension, with
   a changed library.
3. Test it: replace the library with a rebuilt one, boot, and check that the shell runs.

The same route would serve GTK. Whether it satisfies either licence needs a proper licence review
before any public release.

### Before this can be decided

1. Build iced and run its gates, including the four-edge gate, before scoring it.
2. Final runs for every candidate: at least 20 startups, 5 repeats and 30 s idle, with no other
   heavy job on the box.
3. Close or record as untested: a maximised window against the reserved space, committed IME
   text, and listing foreign toplevels.
4. Score licence fit by the rubric as written, now that the coordinator has ruled.

### Decision

**Recommendation: GTK 4 with gtk4-layer-shell.** Status stays **proposed**; accepting it is for
the owner or coordinator.

Final run final-20261222 (20 startups, 5 repeats, 30 s idle, no other heavy job, software
rendering):

| | GTK 4 | Qt 6/QML | iced |
|---|---|---|---|
| Gates G1-G6 | all pass | all pass | **G4 fails**: no application, no Start button on AT-SPI |
| Startup median (ms) | 131.5 | 224.6 | 61.9 |
| PSS median (MiB) | 83.1 | 128.8 | 19.8 |
| Idle CPU median (%) | 0.0 | 0.0 | 3.17 |
| Weighted score | **84.6** | 76.5 | 66.3, ineligible |

GTK 4 leads Qt by 8.1 weighted points, more than the 3-point tie margin, and agrees with the
earlier GTK leaning. iced is the fastest to start and uses the least memory, but it exposes no
controls on the accessibility bus, crashes when drawing Arabic text with its CPU renderer, and
uses about 3% of one core while idle. It cannot be recommended while G4 fails.

Consequences:

- The shell is written in C (or Rust through GTK bindings, not tested in the spike).
- GTK 4 is LGPL-2.1+: dynamic linking to unmodified Debian packages, licence texts and source
  provided, and users able to replace the library. How replacement works on a signed read-only
  image is still unproven.
- The Start menu must size itself to the available height at 150% and 200%.

Still unproven: committed IME text, foreign-toplevel listing, GPU performance and the 60 fps
exit criterion, and iced frame timing on presented frames.
