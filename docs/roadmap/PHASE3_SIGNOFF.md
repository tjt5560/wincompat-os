# Phase 3 sign-off record (DRAFT — pending Exits 3–5 and test PC 60 fps run)

**Status:** Drafted 2026-12-22 (America/Toronto). Not signed off yet. Exits 1 and 2 passed on the rebuilt desktop
testing image (`a6b41156…`) under software emulation on the box. Exits 3, 4 (60 fps reference run on the test PC),
and 5 remain open pending the next desktop image rebuild.

The criteria are copied in short form from [PHASES.md](PHASES.md), section "Phase 3", which stays the authority.

## What is being signed off

- **Image (provisional, pre-sign-off):** testing-only desktop image (`WCOS-TEST-ONLY`, DN-0002) built from commit
  `b2cc282` (Shell `20b29e3`, `wcos-open` >= `e85ccf9`, `wcos-run-helper` >= `dda7aa1`, `wcos-hung.exe`, `fonts-wine`
  `10.0~repack-6`).
  - SHA-256: `a6b41156af337cb48c1732e47ee1b7fce0a533d251979ec2fff3e3ba80967d79`
  - **Final sign-off image SHA-256:** _TBD — fill in once the desktop image is rebuilt with the `wcos-desktop-session`
    restart-loop fix and `/etc/hosts` `127.0.1.1 wcos` entry, and all five exits are rerun on that single image._
- **What this image contains (and does not):** the desktop image is testing-only (`WCOS-TEST-ONLY`), excludes `grim`,
  and does not ship Notepad++ or its Start entry (the test injects both for Exit 2).

## Exit criteria

| # | Criterion | Evidence today (on `a6b41156…`, box TCG) | Still missing for sign-off |
|---|---|---|---|
| 1 | Boots straight to the desktop with taskbar and Start menu (screenshot) | **PASS** — `desktop_screenshot.py` (46 s, `20261222-171824-1406768`); `WCOS-BOOTCHECK: OK`, `WCOS-SYSTEMD-OK`. Also previously met on `37d3e07e…` | Rerun on final Phase 3 sign-off image (and included in `desktop_reference.sh` on the test PC) |
| 2 | Notepad++ opens from Start, is moved, minimised, restored, and closed from the taskbar in a scripted guest run | **PASS** — `desktop_window.py` (90 s, `20261222-171910-1408589`); all guest checks (`files`, `clean-start`, `window`, `text`, `account`, `environment`, `wayland`, `no-x11`, `compositor`, `after-move`, `close`) passed; `WCOS-SYSTEMD-OK` | Rerun on final Phase 3 sign-off image (and included in `desktop_reference.sh` on the test PC) |
| 3 | Switching among all three original themes (Aurora, Glass Silk, Dusk Ridges) works without restarting the shell (screenshot) | **FAIL** on `a6b41156…` (`20261222-182252-1446332`): live switching (`aurora -> glass-silk -> dusk-ridges -> aurora`), `fresh-dusk-ridges`, and all 6 screenshots passed, but `fresh-glass-silk` failed because 4 extra `wcos-shell` launches fired during `systemctl restart wcos-desktop.service` | Fix `wcos-desktop-session` restart-loop race, rebuild desktop image, and pass `shell_live.py` (`SHELL-LIVE-THEMES: PASS`) |
| 4 | Scrolling at or near 60 fps on the reference session (frame timing recorded) | **Box recorded only (not proof):** `43.9 fps`, 525 frames, median `26.67 ms`, p95 `26.67 ms`, over-33 ms `10`, longest `40.0 ms` (`QEMU tcg`, `-vga none -device virtio-gpu-pci`, software graphics: `labwc=pixman`, `wcos-shell=cairo`, `-virgl`). Box numbers cannot pass or fail Exit 4 | Run `desktop_reference.sh` (`shell_live.py --reference`, 3 consecutive runs, `QEMU_ACCEL=kvm`) on the test PC on the final sign-off image; record display setup and hardware vs software graphics (`>= 57 fps`, p95 `<= 20 ms`, max gap `<= 100 ms`) |
| 5 | No ads (P11) and no network requests from the shell or whole system while update checks are off (P12) | `shell_quiet.py --scan-only` PASS (static/string scan). **`network_quiet.py` FAIL** (`20261222-172129-1415443`): `early` 0 packets, `desktop`/`off-timer`/`off-button`/`other-timers` PASS, but 12 DNS packets looked up local hostname `wcos` at `198.18.0.53` during `off` (`sudo` + Wine) and `wcos-run` hung on inherited `wineserver -p` stdio pipes | Add `127.0.1.1 wcos` to `/etc/hosts`, keep `guest_network.py` file-backed stdio (and close `wineserver -p` stdio in `wcos-run-helper`), rebuild desktop image, and pass `network_quiet.py` (`NETWORK-QUIET: PASS`) |

## Run plan (Coordinator's ruling, 2026-12-22)

- **Box (emulation, `QEMU_ACCEL=tcg`):** run `desktop_screenshot.py`, `desktop_window.py`, `shell_live.py` (recording
  box scroll numbers), and `network_quiet.py` on the final sign-off desktop image, plus a clean fast-suite run
  (`make smoke`).
- **Test PC (KVM, `QEMU_ACCEL=kvm`, reference machine for Exit 4):** once the box checks pass, run
  `testing/smoke/desktop_reference.sh <image> <sha256> <out>` (covers Exits 1, 2, 3, and 3 consecutive `--reference`
  runs of Exit 4). Record display setup and whether graphics are hardware or software rendered.
- **Suite promotion:** `desktop_window.py`, `shell_live.py`, and `network_quiet.py` stay out of `testing/smoke/suite.toml`
  until each passes on the sign-off image.

## Sign-off run (to be filled in)

### Box (emulation, `-vga none -device virtio-gpu-pci`, software graphics)

- Image SHA-256: _TBD_
- Commit under test: _TBD_
- `desktop_screenshot.py`: _TBD_
- `desktop_window.py`: _TBD_
- `shell_live.py`: _TBD_ (themes verdict + recorded scroll numbers)
- `network_quiet.py`: _TBD_
- `make smoke` (fast suite): _TBD_

### Test PC (KVM reference machine)

- Image SHA-256: _TBD_
- Commit under test: _TBD_
- Display setup & graphics rendering (`hardware` vs `software`): _TBD_
- `desktop_reference.sh` summary (Exit 1, Exit 2, Exit 3, Exit 4 × 3 runs): _TBD_

## Known limits, whatever the result

- The desktop image used for Phase 3 sign-off is testing-only (`WCOS-TEST-ONLY`, DN-0002) and does not ship Notepad++.
- Box scroll numbers are recorded for comparison only and never pass or fail Exit 4.
- GTK licence review remains an open gate before any public release, separate from Phase 3 exit criteria.

## Where each criterion stands

| # | State |
|---|---|
| 1 | Met on `a6b41156…` (box); rerun on final sign-off image |
| 2 | Met on `a6b41156…` (box); rerun on final sign-off image |
| 3 | Open — awaiting `wcos-desktop-session` restart-loop fix and rebuild |
| 4 | Open — box recorded (`43.9 fps`, software graphics); awaiting test PC KVM reference run on final image |
| 5 | Open — awaiting `/etc/hosts` `127.0.1.1 wcos` fix and rebuild |
