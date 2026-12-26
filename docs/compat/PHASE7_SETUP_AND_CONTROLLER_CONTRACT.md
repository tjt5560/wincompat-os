# Phase 7 Compatibility Handoff Contract — Setup Manifest (`P7-38`) & Controller Launch (`P7-36`)
<!-- SPDX-License-Identifier: MPL-2.0 -->

**Status:** Locked for Shell Tier 3 integration (offline-first, zero telemetry, zero network).
**Owners:** Compat (producers & CLI), Shell (Tier 3 UI consumers), Kernel (`P7-DRV` gaming HID udev rules).
**Sources:**
- [setup_manifest.py](../../compat/apps/setup_manifest.py)
- [controller_launch.py](../../compat/apps/controller_launch.py)
- [compat_cli.py](../../compat/apps/compat_cli.py)
- [compat_profile.py](../../compat/apps/compat_profile.py)
- [profile_bridge.py](../../compat/launcher/profile_bridge.py)
- [compat_center.json](../../compat/apps/compat_center.json)
- [PHASE7_PLAN.md](../roadmap/PHASE7_PLAN.md)
- [CLEAN_ROOM_AND_IP_GUIDELINES.md](../CLEAN_ROOM_AND_IP_GUIDELINES.md)

## 1. `P7-38` Setup Manifest Export & Restore Contract (`wcos-compat-setup-manifest-v1`)

Shell's "Export and restore my setup" workflow calls `compat_cli.py manifest` (or `setup_manifest.py` directly) to back up and restore Windows app metadata and per-app compatibility profiles without cloud accounts, network access, or copying proprietary binaries.

### CLI Entrypoints

- `compat_cli.py manifest [--state-root DIR] [--profiles-dir DIR] export [--output FILE]`
- `compat_cli.py manifest validate <FILE>`
- `compat_cli.py manifest [--state-root DIR] [--profiles-dir DIR] restore <FILE> [--dry-run] [--overwrite]`

### Locked Schema & Invariants

- `schema`: `"wcos-compat-setup-manifest-v1"`
- `offline_only`: `true` (required; non-`true` fails closed)
- `telemetry_enabled`: `false` (required; non-`false` fails closed)
- `contains_binaries`: `false` (required; any binary payload key such as `binary`, `exe_bytes`, `payload_b64`, `prefix_archive`, or `raw_pe` fails closed)
- `integrity_sha256`: lowercase 64-hex SHA-256 over canonical compact JSON (`sort_keys=True, separators=(",", ":")`) of `{"apps": ..., "standalone_profiles": ...}`
- `counts`: `{"apps": <int>, "standalone_profiles": <int>}`
- `apps`: sorted list of installed-app metadata records:
  - `app_id`, `display_name`, `arch` (`"x86_64"` or `"x86"`), `source_filename` (basename only; slashes, backslashes, `..`, and NUL bytes fail closed), `source_sha256`, `source_bytes`, `terminal`, `categories`, and normalized `profile` (`wcos-compat-profile-v1`).
- `standalone_profiles`: sorted list of `wcos-compat-profile-v1` profiles present in `profiles_dir` without a matching installed app record.

### Round-Trip & Fail-Closed Guarantees

1. **Atomic `0600` writes & safe reads:** Exported manifests and restored per-app profiles are written atomically (`tempfile` + `fchmod(0o600)` + `fsync` + `os.replace`) and read via `O_RDONLY | O_NOFOLLOW` with a `2 MiB` manifest cap and `S_ISREG` check.
2. **Symlink & system-path refusal:** Any symlink (manifest input, output file, parent directory, or target profile) or `/dev`, `/proc`, `/sys` path fails closed.
3. **Clean-profile restore semantics:**
   - `--dry-run` validates and computes the restore plan without creating directories or writing files.
   - Default `overwrite=false` preserves existing local per-app profiles (`skipped_existing_profiles`); `--overwrite` replaces them.
   - Restore **never** synthesizes `.exe` files, Wine prefixes, or `.desktop` shortcuts. Missing apps are returned under `pending_reinstall` with `status: "reinstall-required"` and their expected `source_filename` and `source_sha256` so the user can reinstall from their own media and cross-reference status/notes in `compat_center.json`.
   - Already-installed apps are returned under `already_installed` with `sha256_match` (`"installed"` vs `"sha256-mismatch"`).

## 2. `P7-36` Gamepad-Profile Handoff Contract (`wcos-controller-app-v1` & `wcos-controller-launch-v1`)

Shell's Tier 3 controller-friendly full-screen launcher reads and updates per-app gamepad/full-screen launch metadata via `compat_cli.py controller` (or `controller_launch.py`).

### CLI Entrypoints

- `compat_cli.py controller [--state-root DIR] [--controller-dir DIR] show <app_id>`
- `compat_cli.py controller [--state-root DIR] [--controller-dir DIR] set <app_id> [--fullscreen-mode ...] [--controller-profile ...] [--hud-preset ...] [--sort-category ...] [--visible true|false] [--launch-arg ...]`
- `compat_cli.py controller [--state-root DIR] [--controller-dir DIR] reset <app_id>`
- `compat_cli.py controller [--state-root DIR] [--profiles-dir DIR] [--controller-dir DIR] catalog [--gpu-tier ...] [--cache-root DIR] [--input-dir DIR] [--only-visible]`

### Per-App Metadata Schema (`wcos-controller-app-v1`)

Stored atomically as `0600` JSON under `<controller-dir>/<app_id>.json`:

- `schema`: `"wcos-controller-app-v1"`
- `app_id`: validated slug (`^[a-z0-9][a-z0-9._-]{0,63}$`, no `..`)
- `show_in_big_screen`: boolean (default `true`)
- `fullscreen_mode`: `"borderless"` (default) | `"exclusive"` | `"windowed"`
- `controller_profile`: `"auto"` (default) | `"gamepad"` | `"kb-mouse-emulated"` | `"disabled"`
- `supported_hid_drivers`: non-empty subset of `["xpad", "hid-playstation", "hid-nintendo", "generic-hid"]`
- `hud_preset`: `"inherit"` (default) | `"none"` | `"fps"` | `"full"`
- `sort_category`: `"game"` | `"app"` (default) | `"utility"`
- `launch_args`: up to 16 non-empty strings (`<= 128` chars each, no ASCII control characters)

### Catalog Handoff Schema (`wcos-controller-launch-v1`)

Returned by `controller catalog`:

- `schema`: `"wcos-controller-launch-v1"`
- `offline_only`: `true`, `telemetry_enabled`: `false`
- `gpu_tier`: resolved from `--gpu-tier` or `/run/wcos-hwcheck.json` (`Full`, `virtual-kms`, `virtual-basic`, `Unsupported`)
- `hid_drivers_supported`: `["xpad", "hid-playstation", "hid-nintendo", "generic-hid"]`
- `detected_controllers`: read-only `os.scandir` listing of `{"device_name": "<entry>", "driver_hint": "<driver>"}` objects for joystick/gamepad entries under `input_dir` (default `/dev/input/by-id`); **never** opens device nodes directly
- `navigation_hints`: clean-room gamepad action map (`confirm`, `back`, `profile`, `search`, `exit_fullscreen`)
- `items`: sorted by `sort_category` (`game` -> `app` -> `utility`), then `display_name`, then `app_id`; each item contains:
  - `app_id`, `display_name`, `arch`, `sort_category`, `show_in_big_screen`, `fullscreen_mode`, `controller_profile`, `supported_hid_drivers`, `effective_hud`, `d3d_backend`
  - `launch_via`: `"/usr/bin/wcos-open"` (locked)
  - `scanner_enforced`: `true` (locked)
  - `launch_argv`: `["/usr/bin/wcos-open", "start", "<app_id>", ...launch_args]`
  - `env`: merged `profile_bridge` + `shader_cache` + `WCOS_FULLSCREEN_MODE` + `WCOS_CONTROLLER_PROFILE` + resolved `MANGOHUD*` env (with forbidden display/loader vars such as `DISPLAY`, `XAUTHORITY`, `WAYLAND_DISPLAY`, `LD_PRELOAD` stripped, and automatic WineD3D fallback on non-Vulkan tiers).

### Security Boundary for Shell

- Shell **must** execute `item["launch_argv"]` through `/usr/bin/wcos-open` (`wcos-run` + security scanner) and never invoke `wine` directly.
- Every read and write remains strictly local and offline with zero telemetry.
