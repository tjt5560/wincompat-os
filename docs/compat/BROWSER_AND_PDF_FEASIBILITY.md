# Feasibility Note: Windows PDF Reader and Web Browser in the WCOS Corpus
<!-- SPDX-License-Identifier: MPL-2.0 -->

## Summary

- **PDF reader:** **Already verified `Works` in the pinned 24-app corpus.** `sumatrapdf-3.6.1-x64`
  (SumatraPDF 3.6.1 x64, portable, GPLv3, ~8 MiB) runs offline under Wine on WCOS with zero
  network calls and is already mapped as the verified graceful alternative for Adobe Acrobat
  Reader and Foxit PDF Reader.
- **Windows web browser (Firefox ESR Portable / Chromium Portable):** **Feasible for a
  post-Phase-6 online-opt-in evaluation, NOT recommended for the offline Live-USB image.**

## PDF Reader Status (Done)

- **Corpus entry:** `sumatrapdf-3.6.1-x64` (`compat/apps/corpus.toml`, `compat/apps/compat_center.json`).
- **Why it fits WCOS cleanly:** Single portable x64 binary, fast cold start, no background updater
  service, no multi-process OS sandbox requirements, and full offline document rendering (PDF,
  EPUB, DjVu, XPS, CHM).
- **Remaining gap:** None for Phase 6.

## Windows Web Browser Feasibility

Evaluating a Windows browser (such as Firefox ESR Portable x64 or an ungoogled Chromium portable
build) under Wine on WCOS surfaces four concrete engineering constraints:

1. **Multi-process sandboxing under Wine:** Modern Windows browsers rely on Windows Job Objects,
   restricted tokens, AppContainer, and Win32k/DirectComposition surfaces. Under Wine, Chromium's
   GPU and renderer sandboxes typically require `--no-sandbox` (weakening isolation), whereas
   Firefox ESR has historically been more forgiving under Wine when Direct2D/hardware acceleration
   is disabled, though still heavier than native Linux builds.
2. **Live-ISO footprint & cold-start cost:** A Windows browser portable bundle adds roughly
   150–300 MiB uncompressed (70–130 MiB compressed in SquashFS), which would more than double
   the current 65.2 MiB Live ISO and slow QEMU/USB boot times.
3. **Offline-by-default Live session:** WCOS Live USB boots offline (`wcos.offline=1`, zero
   telemetry, zero auto-updates). Shipping a browser whose primary workflows expect live internet
   access creates confusing UX during offline testing unless paired with local HTML test fixtures.
4. **Security posture:** Running a Windows browser with weakened Wine sandboxing is strictly less
   isolated than running a native Linux Wayland browser confined by WCOS's kernel LSM/Landlock
   and per-app nftables firewall.

## Recommendation

1. **Keep `sumatrapdf-3.6.1-x64` as the verified Windows PDF reader** in the corpus and Live-USB
   Compatibility Center (no extra PDF work needed for Phase 6).
2. **Do not add a Windows browser to the Phase 6 offline Live ISO.**
3. **Post-Phase-6 path:**
   - For everyday web browsing on WCOS, prefer a **native Linux Wayland browser** (confined by
     Landlock + nftables) rather than a Win32 browser under Wine.
   - If a Windows browser is needed for Windows-specific compatibility testing later, start with
     **Firefox ESR Portable x64** pinned by SHA-256 in the optional corpus test harness against a
     local loopback HTTP fixture (never bundled into the base Live ISO) before attempting Chromium.
