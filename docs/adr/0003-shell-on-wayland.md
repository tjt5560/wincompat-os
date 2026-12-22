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

## Toolkit choice: DRAFT, left open (Shell, 2026-12-22)

The toolkit is **not chosen yet**. The text below is drafted from interim evidence. The scores and
the recommendation are filled in after the final runs. Evidence:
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
| Licence | LGPL-2.1+ / MIT: needs a coordinator OK | LGPL-3.0 / LGPL-3.0+: needs a coordinator OK | MIT; one dependency is CC0-1.0 and needs a coordinator OK |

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

### Before this can be decided

1. Build iced and run its gates.
2. Final runs for every candidate: at least 20 startups, 5 repeats and 30 s idle, with no other
   heavy job on the box.
3. Close or record as untested: a maximised window against the reserved space, committed IME
   text, and listing foreign toplevels.
4. Coordinator ruling on the licences above.

### Decision

_Open. To be written from the final scores. Status stays **proposed**; accepting it is for the
owner or coordinator._
