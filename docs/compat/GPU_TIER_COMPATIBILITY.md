# WCOS GPU-Tier Compatibility: DXVK vs WineD3D
<!-- SPDX-License-Identifier: MPL-2.0 -->

**Owner:** Compat  
**Aligned with:** `kernel/systemd-image/wcos-hwcheck.py` (`TIER_RANK`), [docs/kernel/GPU_DRIVER_PACKAGING.md](../kernel/GPU_DRIVER_PACKAGING.md), [docs/compat/COMPATIBILITY_CENTER.md](COMPATIBILITY_CENTER.md)  
**Machine-readable source:** `compat/apps/gpu_tiers.py`, embedded in `compat/apps/compat_center.json` (`gpu_tiers` and per-app `min_gpu_tier` / `d3d_backend` / `gpu_fallback_note`).

---

## 1. Purpose

Windows apps do not all need the same graphics stack. Command-line tools and installers need no GPU at all, everyday 2D desktop apps work over Wine's built-in GDI/OpenGL path (**WineD3D**), and 3D DirectX 9–11 apps benefit from **DXVK** (Direct3D translated to Vulkan).

WCOS's hardware preflight (`wcos-hwcheck.py`) classifies every machine's display adapter into one of five tiers. Compatibility Center uses the exact same tier names to tell users in plain language what works on their GPU and when WineD3D or software fallback is active.

---

## 2. GPU Tiers and Direct3D Backend Expectations

| `wcos-hwcheck` Tier | Rank | Hardware / Environment | Default Direct3D Backend | Vulkan / DXVK | Plain-language user expectation |
|---|---:|---|---|---:|---|
| **`Full`** | 4 | AMD GCN/Vega/RDNA (`amdgpu`), Intel Gen9–Gen12/Xe-LP (`i915`), Intel Arc/Xe2+ (`xe`), NVIDIA Turing+ (`nvidia-open-wcos` opt-in), NVIDIA Maxwell/Pascal/Volta (`nvidia-580-wcos` opt-in) | **DXVK** (Vulkan) | Yes* | Everyday 2D apps and Direct3D 9–11 apps via DXVK. *NVIDIA cards boot out of the box on `nouveau` (WineD3D) until the user opts in to the matching optional NVIDIA driver package.* |
| **`virtual-kms`** | 3 | QEMU / VM `virtio-gpu` KMS/DRM | **WineD3D** (OpenGL) | No | Wayland desktop and 2D Windows apps work; hardware Vulkan/DXVK 3D acceleration is unavailable inside the default VM. |
| **`Desktop-only`** | 2 | Pre-GCN AMD/ATI (`radeon`), NVIDIA Fermi/Kepler (`nouveau`, `470.xx` EOL), NVIDIA Tesla (`nouveau`, `340.xx` unsupported), unclassified NVIDIA (`nouveau`) | **WineD3D** (OpenGL) | No | Wayland desktop and 2D Windows apps work normally via OpenGL/WineD3D. 3D DirectX apps fall back to WineD3D with lower performance or graphical limitations. |
| **`virtual-basic`** | 1 | QEMU Bochs standard VGA (`bochs-drm`) | Software | No | Console and minimal 2D tests only; switch the VM to `virtio-gpu-pci` for the Wayland desktop. |
| **`Unsupported`** | 0 | Unrecognized PCI display adapter (`simpledrm` early framebuffer) | Software | No | Basic display only; hardware 3D acceleration and DXVK are unavailable, and GUI apps may render slowly or fail. |

---

## 3. Per-App Metadata in Compatibility Center (`compat_center.json`)

Each entry in `compat/apps/compat_center.json` carries three GPU fields derived from `compat/apps/corpus.toml` by `compat/apps/gpu_tiers.py` and `compat/apps/gen_compat_center.py`:

| Field | Allowed values | Meaning |
|---|---|---|
| `min_gpu_tier` | `"none"`, `"Desktop-only"`, `"Full"` | Minimum GPU tier needed for expected behaviour (`"none"` for console/installer apps, `"Desktop-only"` for 2D/GDI GUI apps, `"Full"` for 3D DirectX/DXVK apps). |
| `d3d_backend` | `"none"`, `"wined3d"`, `"dxvk"` | Expected Direct3D backend (`"none"` for non-GUI apps, `"wined3d"` for 2D/OpenGL GUI apps, `"dxvk"` for Direct3D 9–11 apps targeting Vulkan). |
| `gpu_fallback_note` | Plain-language string (`""` when `min_gpu_tier == "none"`) | Short user-facing note explaining what happens on `Desktop-only` or VM graphics. |

### Fail-closed rules

- An unknown or missing `wcos-hwcheck` tier is treated as **`Unsupported`** (never promoted to `Full` or `Desktop-only`).
- A `Full`-tier NVIDIA card whose active driver is still `nouveau` reports `effective_backend = "wined3d"` with `fallback_active = true` and a plain-language note naming the optional driver package (`nvidia-open-wcos` or `nvidia-580-wcos`), rather than claiming DXVK is active before opt-in.
- Reading `/run/wcos-hwcheck.json` uses `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, verifies `S_ISREG`, and enforces a `1 MiB` size cap so symlinks, FIFOs, or corrupt files fail closed without hanging or crashing Compatibility Center.

---

## 4. Honest Current Verification State

- **Verified today:** All 24 pinned corpus apps in `compat/apps/corpus.toml` are console, installer, or 2D desktop GUI apps (`min_gpu_tier` of `"none"` or `"Desktop-only"`) and have been tested in QEMU (`virtio-gpu` / `virtual-kms` or headless).
- **Not yet verified on bare metal:** Real-hardware Vulkan/DXVK runs on AMD `amdgpu`, Intel `i915`/`xe`, and opt-in NVIDIA (`nvidia-open-wcos` / `nvidia-580-wcos`) await real-hardware USB-boot testing once bare-metal GPU modules are built. No app in `corpus.toml` claims a verified DXVK pass today.
---

## 5. Launcher Direct3D Selection & Diagnostics Contract

The launcher (`compat/launcher/wcos_d3d.py`, wired into `wcos-run-helper` and `wcos-open status`) selects the Direct3D backend fail-closed from `/run/wcos-hwcheck.json` and SHA-256-verified app metadata in `compat_center.json`.

### Structured diagnostic fields

Surfaced in `wcos-run-helper --plan --json` (`plan["d3d"]`), `wcos-open status EXE` (`event["d3d"]`), and `wcos_d3d.py --json`:

| Field | Type | Meaning |
|---|---|---|
| `host_tier` | `string` | Canonical `wcos-hwcheck` tier (`Full`, `virtual-kms`, `Desktop-only`, `virtual-basic`, or `Unsupported`). |
| `hwcheck_valid` | `bool` | `true` only when `/run/wcos-hwcheck.json` opened as a regular file (`O_NOFOLLOW \| O_NONBLOCK \| O_CLOEXEC`, `S_ISREG`, `<= 1 MiB`) with valid JSON and a known tier. |
| `hwcheck_error_code` | `string \| null` | `null` when valid; otherwise one of `missing`, `symlink_or_nofollow`, `not_regular_file`, `oversized`, `invalid_json`, `unknown_tier`, `io_error` (never leaks raw paths or tracebacks). |
| `min_gpu_tier` | `string` | App's required tier (`none`, `Desktop-only`, or `Full`; untested apps default to `Desktop-only`). |
| `requested_backend` | `string` | App's requested backend (`none`, `wined3d`, or `dxvk`; untested apps default to `wined3d`). |
| `effective_backend` | `string` | Backend actually selected (`none`, `wined3d`, `dxvk`, or `software`). |
| `tier_met` | `bool` | `true` when the host satisfies the app's graphics requirement without fallback; `false` on tier/driver fallback or missing/invalid `wcos-hwcheck.json` for GUI apps. |
| `fallback_active` | `bool` | `true` whenever the host fell back from DXVK to WineD3D or from hardware to software rendering. |
| `nouveau_fallback` | `bool` | `true` when a `Full`-tier report only has NVIDIA GPU(s) bound to `nouveau` (no Vulkan/DXVK). |
| `dxvk_overrides_enabled` | `bool` | `true` **only** when `requested_backend == "dxvk"` and `effective_backend == "dxvk"`. |
| `recommended_driver_pkg` | `string \| null` | Optional validated NVIDIA driver package name (e.g. `nvidia-open-wcos` or `nvidia-580-wcos`) when `nouveau_fallback` is active and present in the report; otherwise `null`. |
| `reason_code` | `string` | Stable machine-readable code: `not_required`, `dxvk_active`, `wined3d_default`, `tier_below_dxvk`, `nouveau_fallback`, `tier_software_fallback`, or `hwcheck_unavailable`. |
| `reason` | `string` | Plain-language explanation suitable for CLI or Compatibility Center display. |

### Environment isolation

- Caller-supplied `WINEDLLOVERRIDES`, `WCOS_D3D_BACKEND`, `WCOS_GPU_TIER`, `WCOS_HWCHECK_PATH`, and any `DXVK_*` variables are dropped unconditionally by `wcos-run-helper`.
- When `dxvk_overrides_enabled` is `false` (the default on `virtual-kms`, `Desktop-only`, `virtual-basic`, `Unsupported`, NVIDIA `nouveau`, and unknown/missing reports), `WINEDLLOVERRIDES` is left unset so Wine uses its built-in WineD3D path.
- In text mode (`wcos-run --dry-run`), `wcos-run-helper` prints a single-line summary (`d3d=<backend> host_tier=<tier> requested=<req> tier_met=<bool> fallback=<bool> reason_code=<code>`) so CLI users and smoke tests can inspect the exact selection without parsing JSON.
