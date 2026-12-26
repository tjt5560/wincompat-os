# Phase 7 Security Boundary Spec: Clipboard Sign-Off (`P7-04`), Sandboxed Previewers (`P7-07`), and Opt-In Local LAN Nearby Drop (`P7-32`)
<!-- SPDX-License-Identifier: MPL-2.0 -->

Clean-room security boundary specification for Phase 7 features **`P7-04`**, **`P7-07`**, and **`P7-32`**. All rules are **offline-first**, **fail-closed**, **zero-telemetry**, and aligned with [Clean-Room & IP Guidelines](../CLEAN_ROOM_AND_IP_GUIDELINES.md), [WCOS Firewall](FIREWALL.md), and [Phase 7 Security Spec](PHASE7_PERMISSIONS_SANDBOX_RECEIPTS_SPEC.md).

## 1. `P7-04` — Clipboard History Security Audit & Sign-Off

- **Audited implementation:** `shell/native/src/clipboard.rs` (commit `9ead326`).
- **Verdict:** **SIGNED OFF** for `P7-04` promotion to `VERIFIED`.
- **Verified invariants:**
  - Zero `unsafe`, zero network I/O, zero off-device sync, bounded memory (`MAX_CLIPBOARD_ENTRIES = 40`, `MAX_PINS = 12`, `MAX_ENTRY_BYTES = 64 KiB`), and `RetentionPolicy::Session` default (`forever` explicitly rejected).
  - Automatic secret skipping on both `record_text` and `record_image_meta` for `explicit_secret`, password-manager MIME hints (`passwordmanagerhint`, `x-kde-password`, `x-keepass`, `x-bitwarden`, `x-1password`, `text/x-password`, `application/x-secret`, `/x-sensitive`), and PEM private-key blocks (`-----BEGIN ... PRIVATE KEY-----`), recording only `skipped_secret_count` and never storing secret bytes.
  - **Future Wine clipboard bridge note (non-blocking):** when a Wine clipboard daemon feeds `ClipboardHistory`, treat Windows `ExcludeClipboardContentFromMonitorProcessing` and `CanIncludeInClipboardHistory = 0` formats as `explicit_secret = true`.

## 2. `P7-07` — Sandboxed Space-Bar File Previewers (Quick Look)

- **Threat model:** Pressing Space on an untrusted file downloaded from the web (PDF, image, archive, audio/video, office document) invokes complex native parsers. A parser bug must never read user files, escape to the network, or execute code.
- **Mandatory sandbox boundary (`wcos-previewer-sandbox-v1`):**
  1. **Zero network:** every preview worker runs inside `bwrap --unshare-net --unshare-pid --unshare-ipc --unshare-uts --unshare-cgroup --new-session --die-with-parent --clearenv`.
  2. **Single-file read-only view:** refuses symlinks (`O_NOFOLLOW`) and `/dev`/`/proc`/`/sys` paths; mounts only the single target file read-only at `/preview/in/<sanitized-name>` (`0400`) with a bounded ephemeral `tmpfs` (`nosuid,nodev`) for decoded output. Never mounts `/home`, `wcos-data`, or removable media.
  3. **Resource & time caps:** `PR_SET_NO_NEW_PRIVS` / `NoNewPrivileges=yes`, `MemoryMax=512M`, `TasksMax=32`, wall-clock timeout `<= 5 s` (SIGKILL on expiry).
  4. **Allowlisted passive renderers only:** dispatch by **magic bytes** (never filename extension alone) across passive formats (`PNG`, `JPEG`, `WebP`, `GIF`, `SVG` without script/external entities, `PDF` without JavaScript/launch actions, plain UTF-8 text, `ZIP`/`TAR` directory listing without extraction, audio/video metadata). Never execute `.exe`, `.msi`, `.sh`, `.desktop`, or office macros during preview.
  5. **Fail-closed fallback:** oversized (`> 64 MiB` for inline decode), unrecognized, or crashed preview workers display a calm metadata-only card (name, size, MIME, SHA-256) and log no file contents.

## 3. `P7-32` — Opt-In Local LAN Nearby Drop Listener

- **Threat model:** An always-on LAN file receiver expands the inbound network attack surface. WCOS's default firewall is **deny-inbound** ([WCOS Firewall](FIREWALL.md)).
- **Mandatory security boundary (`wcos-nearby-drop-v1`):**
  1. **Off by default (`enabled: false`):** the listener process is stopped and **no inbound port is opened** in `nftables` until the user explicitly enables *"Receive nearby files"* in Quick Settings or Settings.
  2. **Auto-timeout:** when turned on, defaults to a **10-minute** receive window (or *"This session only"*), after which the listener shuts down and the temporary LAN-only firewall rule is removed automatically.
  3. **LAN-only binding & firewall scoping:** binds only to local link/RFC1918/ULA LAN interfaces (never WAN/default-route public interfaces) with an explicit `nftables` inbound rule scoped to the active LAN subnet and ephemeral receiver port; zero cloud relay and zero telemetry (`telemetry_enabled: false`).
  4. **Explicit sender confirmation & transport encryption:** every transfer uses TLS 1.3 with a 6-digit Short Authentication String (SAS) / PIN confirmation shown on both devices, requiring an explicit **Accept** click before writing to disk.
  5. **Mandatory scanner & path containment:** incoming transfers stream into a quarantined staging directory (`0700`, hard size cap configurable with `2 GiB` default), run through `wcos_scan` (SHA-256 + YARA) **before** moving into `~/Downloads/NearbyDrop/`, reject symlinks and `..` path traversal, sanitize filenames, and record a redacted receipt in `P7-26` (`app_receipts.py`).
