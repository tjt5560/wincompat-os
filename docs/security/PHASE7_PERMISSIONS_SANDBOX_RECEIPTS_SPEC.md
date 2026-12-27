# Phase 7 Security Spec: Privacy Indicators, Per-App Permissions, Disposable Sandbox, and App Activity Receipts
<!-- SPDX-License-Identifier: MPL-2.0 -->

Clean-room specification for Phase 7 security and privacy features **`P7-09`**, **`P7-24`**, **`P7-25`**, and **`P7-26`**. All four features are **offline-only**, **zero-telemetry**, **zero-ad**, and **fail-closed**, following [Clean-Room & IP Guidelines](../CLEAN_ROOM_AND_IP_GUIDELINES.md) and [Security Suite Architecture](SECURITY_SUITE_ARCHITECTURE.md).

## 1. P7-09 — Microphone, Camera, and Screen-Capture Active Indicators

- **Goal:** Show an unmistakable, low-noise status indicator in the `wcos-shell` taskbar/tray whenever any app actively captures the microphone, camera, or screen, with a one-click popover naming the capturing app(s).
- **Implementation:** `security/scanner-proto/privacy_indicators.py` (standalone module, never imported by `wcos_dbus.py` or `engine_worker.py` so the [Security Broker Contract](../contracts/security-broker.md) stays minimal).
- **Probe sources (local-only, metadata-only — never records audio, video, or pixels):**
  1. **PipeWire (`pw-dump` JSON):** classifies `PipeWire:Interface:Node` objects with `info.state == "running"` into `microphone` (`Stream/Input/Audio`), `camera` (`Stream/Input/Video`), and `screen_capture` (`Stream/Input/Video` or `Video/Source` tagged `screencast`/`xdg-desktop-portal`).
  2. **Portal session descriptors (`/run/wcos/portal-sessions/*.json`):** bounded regular non-symlink files (`O_NOFOLLOW`, `<= 64 KiB`, max `64` files) exported by local `xdg-desktop-portal` hooks.
- **State feed for `wcos-shell` (`wcos-privacy-indicators-v1`):**
  - Atomic JSON file (`/run/wcos/privacy-indicators.json`, mode `0640`, written via `mkstemp` + `fsync` + `os.replace`, refusing symlinks) and optional local `AF_UNIX` stream socket (`/run/wcos/privacy-indicators.sock`, mode `0660`, zero TCP/UDP sockets).
  - Top-level `status` is `"active"`, `"idle"`, or `"degraded"`. If any probe fails, times out, hits a symlink, or receives malformed/oversized input, it marks `probes.<name>.status = "degraded"` rather than silently reporting `"idle"`.
  - Application labels are clamped to `128` characters and scrubbed of emails, `/home/<user>` / `C:\Users\<user>` paths, IPv4 addresses, and token-like prefixes before export.
- **Exit criteria:** Unit + CLI + `AF_UNIX` contract tests green in `security/scanner-proto/tests/test_privacy_indicators.py`, zero network imports beyond `AF_UNIX`, and `wcos-shell` consumes `wcos-privacy-indicators-v1` without blocking the UI thread.

## 2. P7-24 — Per-App Permissions Page

- **Goal:** Give users one plain-language Settings page listing each installed Linux and Windows/Wine app with per-capability toggles so permissions are visible and revocable without editing config files.
- **Capabilities & defaults (offline-first, deny-by-default for sensitive devices):**
  - **Filesystem:** app's own data directory allowed; `Documents`, `Downloads`, `Pictures`, removable drives, and arbitrary home paths require explicit grant (enforced via Linux **Landlock** ruleset + Wine `dosdevices` mount filtering).
  - **Network egress:** inherits the [WCOS Firewall](FIREWALL.md) quiet-when-healthy default (deny-inbound, allow-outbound for standard apps, per-app block/allow override enforced via `nftables` cgroup/UID sets).
  - **Microphone, Camera, Screen capture:** **ask-once / deny by default** for newly installed Windows/Wine apps; revoking immediately tears down active PipeWire/portal links and reflects in `P7-09`.
  - **USB / HID devices & Autostart:** deny by default; explicit opt-in per app.
- **Policy storage & IPC:**
  - Stored locally under `/var/lib/wcos-security/app-permissions.json` (`0640`, owned by `wcos-sec`, schema `wcos-app-permissions-v1`, atomic writes, `O_NOFOLLOW`).
  - Read/write mediated over the local system bus with Polkit / peer-UID authorization; Windows/Wine apps running as `wcos-app` can never modify their own permission record.
- **Exit criteria:** Policy store + Landlock/firewall rule generator + fail-closed schema/privilege unit tests, plus Shell Settings page wired to live policy snapshots.

## 3. P7-25 — Run Once in a Disposable Sandbox

- **Goal:** Let a user right-click any `.exe`, `.msi`, archive, or Linux binary in `wcos-explorer` and choose **"Run once in a disposable sandbox"** to inspect an untrusted program with zero lasting changes to the OS or user files.
- **Isolation layers (clean-room Linux namespaces, zero vendor code):**
  - **Filesystem:** read-only bind-mount of system libraries and Wine runtime, ephemeral `tmpfs`-backed Wine prefix overlay (`nosuid,nodev`), and a single read-only copy of the target file inside `/sandbox/in/`. No access to `/home`, `wcos-data`, or removable media unless the user explicitly chooses a single-file read-only share.
  - **Network:** `--unshare-net` (loopback-only, **no LAN and no internet**) by default; optional explicit one-run toggle to allow outbound-only network if the user requests it.
  - **Process, IPC & Resources:** `--unshare-pid`, `--unshare-ipc`, `--unshare-uts`, private Wayland/X11 sub-socket (no clipboard read/write, no screenshot access to host windows), `seccomp` filter + `PR_SET_NO_NEW_PRIVS`, and cgroup v2 caps (`MemoryMax=2G`, `PidsMax=256`, `CPUQuota=200%`).
  - **Scanner pre-check:** runs `wcos_scan` (SHA-256 + precompiled YARA) before launch; known malicious verdicts are blocked unless explicitly quarantined/reviewed.
  - **Zero-residue teardown:** on process exit (or user click "End sandbox"), kills the cgroup, unmounts the ephemeral `tmpfs`, and deletes the staging directory.
- **Exit criteria:** Host-only launcher + namespace/cgroup argument builder + fail-closed cleanup unit tests, plus KVM guest verification launching a clean-room PE fixture inside the sandbox and proving zero host filesystem writes survive exit.

## 4. P7-26 — App Activity Receipts

- **Goal:** Provide a calm, human-readable local timeline showing what each app actually did — without nagging popups and without sending a single byte off the machine.
- **Schema (`wcos-app-receipt-v1`, local-only JSONL ring buffer):**
  - Stored under `/var/lib/wcos-security/receipts/` (`0640`, max `10 MiB` total rotated ring buffer, default `7`-day retention, one-click "Clear all receipts" in Settings).
  - Event types recorded (high-level summaries only, never keystrokes or file contents):
    1. `device_access`: microphone, camera, or screen-capture start/stop (fed from `P7-09`).
    2. `permission_denied`: blocked filesystem, device, or firewall egress attempt (fed from `P7-24` / `nftables` / Landlock).
    3. `scan_verdict`: on-demand or background scan result from `wcos_scan` / `wcos_open_gate`.
    4. `sandbox_run`: disposable sandbox start/exit summary (fed from `P7-25`).
    5. `file_touch_summary`: rolled-up directory-level counts when an app writes outside its own data directory.
  - **Privacy redaction:** every receipt passes through the same PII/secret redactor used by `privacy_indicators.py` and `security_center_status.py` before being written to disk.
- **Exit criteria:** Append-only bounded ring-buffer writer, retention/clear CLI, PII-redaction unit tests, and read-only view in Security Center / Shell Settings.

### Optional broker scan receipts

The broker configuration key `receipts_store` is an absolute path. It is empty or absent by default, which disables recording. Set it to enable one `scan_verdict` receipt for each caller-initiated `Scan`, `ScanPath`, `ScanMemfd` or `ScanBuffer` request, and for each scan request on the private scan-on-open socket. Reloading the configuration with SIGHUP can enable or disable it. The guest configuration does not enable it.

The broker loads `app_receipts.py` only when recording is enabled. Each receipt uses the app ID derived from the caller's process credentials and cgroup, never an ID supplied by the caller. Sensitive derived IDs are recorded as `unknown`. Receipts contain no file paths, caller context, file contents or detection details.

A fully clean scan is recorded as `clean`. Detections, unscannable files, errors and rejected requests are recorded as `denied`. Administrator exclusions and scans with some contents not inspected are recorded as `info`. Internal self-checks and status requests write no receipts. If writing fails, the broker logs a generic warning and returns the original scan result; a damaged receipt store is left unchanged. `GetStatus()` is unchanged.

Before enabling this in a guest, confirm that `app_receipts.py` is installed beside the broker and that the broker service can write to the chosen receipts directory.
