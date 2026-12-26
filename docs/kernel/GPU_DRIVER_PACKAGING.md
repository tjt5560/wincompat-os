<!-- SPDX-License-Identifier: MPL-2.0 -->
# WCOS GPU Driver Packaging & Real-Hardware Kernel Config Audit

**Owner:** Kernel  
**Supporting:** Testing (GPU hardware tiers), Compat (DXVK vs WineD3D), Security (Secure Boot & module signing)  
**Policy reference:** [docs/roadmap/PHASES.md](../roadmap/PHASES.md#gpu-support-policy-proposal-2026-12-15)  
**Related ADRs:** [ADR-0001 (Linux base kernel)](../adr/0001-linux-base-kernel.md), [ADR-0003 (Shell on Wayland)](../adr/0003-shell-on-wayland.md), [ADR-0004 (Reliability & A/B fault isolation)](../adr/0004-reliability-and-fault-isolation.md)  
**Status:** Design & config audit (2026-12-18). No kernel config changes or rebuilds are applied by this document.

---

## 1. Goals & Policy Summary

Per the proposed GPU support policy in [PHASES.md](../roadmap/PHASES.md#gpu-support-policy-proposal-2026-12-15):

1. **Out-of-the-box fallback (`nouveau` + in-tree AMD/Intel DRM):** Every supported PC boots to a usable Wayland desktop without downloading proprietary drivers.
2. **Optional packaged NVIDIA drivers (opt-in):** Users with supported NVIDIA GPUs can opt in via a first-boot or Driver Manager prompt to either:
   - **NVIDIA Open GPU Kernel Modules** (Turing and newer: GTX 16-series, RTX 20/30/40/50+), or
   - **NVIDIA `580.xx` legacy proprietary driver** (Maxwell, Pascal, Volta: GTX 900/10-series, Titan V).
3. **No `340.xx` legacy support:** Tesla-era NVIDIA GPUs (GeForce 8/9/200/300) stay on `nouveau` (**Desktop-only** tier: OpenGL + WineD3D, no Vulkan/DXVK). WCOS will not package or patch `340.xx`.
4. **A/B slot reliability:** Installing, upgrading, or removing a GPU driver must never break an A/B slot or strand a machine at a black screen.
5. **Clean-room & IP discipline:** Proprietary binaries are never committed to the WCOS git repository or enabled by default; they are user-selected optional packages fetched from official upstream releases, pinned by SHA-256, and subject to [CLEAN_ROOM_AND_IP_GUIDELINES.md](../CLEAN_ROOM_AND_IP_GUIDELINES.md).

---

## 2. Audit of Current Kernel Config (`7.3.9-wcos`)

Audited `kernel/config/wcos.config` and the built `kernel/boot/work/linux-7.3.9/.config` on 2026-12-18.

### 2.1 Virtual / VM Graphics & Input (Already Ready)

| Config Symbol | Current Value | Source | Notes |
|---|---|---|---|
| `CONFIG_DRM` | `=y` | `wcos.config` | Core DRM subsystem |
| `CONFIG_DRM_KMS_HELPER` | `=y` | selected | KMS helpers |
| `CONFIG_DRM_GEM_SHMEM_HELPER` | `=y` | selected | GEM shmem buffers |
| `CONFIG_DRM_VIRTIO_GPU` | `=y` | `wcos.config` | Live-verified via `kernel/systemd-image/virtio-gpu-test.sh` (`/dev/dri/card0`, 26 modes, `1280x800`) |
| `CONFIG_DRM_VIRTIO_GPU_KMS` | `=y` | selected | KMS for `virtio-gpu` |
| `CONFIG_DRM_BOCHS` | `=y` | `wcos.config` | QEMU `-vga std` fallback |
| `CONFIG_DMA_SHARED_BUFFER` | `=y` | selected | `dma-buf` zero-copy sharing (Wayland + Vulkan/Wine) |
| `CONFIG_SYNC_FILE` | `=y` | selected | Explicit sync fences |
| `CONFIG_INPUT_EVDEV` | `=y` | `wcos.config` | `/dev/input/event*` for `libinput` |
| `CONFIG_VIRTIO_INPUT` | `=y` | defconfig | Live-verified Virtio keyboard + tablet |
| `CONFIG_VT` | `=y` | defconfig | Virtual terminals |

### 2.2 Real-Hardware GPU Drivers, Firmware & Early Display (Config Gap)

| Config Symbol | Current Value | Gap / Target for Real Hardware | Why |
|---|---|---|---|
| `CONFIG_DRM_I915` | `=y` (defconfig) | Change to `=m` once module builds are enabled | Intel Gen9–Gen12/Xe-LP; needs `/lib/firmware/i915/` from rootfs/initramfs |
| `CONFIG_DRM_XE` | **unset** | Enable `=m` | Modern Intel Arc / Meteor Lake / Lunar Lake+ GPUs |
| `CONFIG_DRM_AMDGPU` | **unset** | Enable `=m` (+ `CONFIG_DRM_AMDGPU_SI=y`, `CONFIG_DRM_AMDGPU_CIK=y` optional) | AMD GCN/RDNA/RDNA3 discrete and integrated GPUs; needs `/lib/firmware/amdgpu/` |
| `CONFIG_DRM_RADEON` | **unset** | Optional `=m` | Older pre-GCN AMD/ATI cards for Desktop-only coverage |
| `CONFIG_DRM_NOUVEAU` | **unset** | **Must be `=m`** (not `=y`) | NVIDIA fallback for all generations; **must be a module** so `modprobe.blacklist=nouveau` works cleanly when the optional NVIDIA driver is installed |
| `CONFIG_DRM_SIMPLEDRM` | **unset** | Enable `=y` | Early UEFI GOP framebuffer handoff before GPU modules load; rescue/safe-mode display |
| `CONFIG_DRM_FBDEV_EMULATION` | **unset** | Enable `=y` | Early boot console / rescue shell on bare metal, and avoids unprobed KMS connectors at boot |
| `CONFIG_ACPI_VIDEO` | `=y` | Keep `=y` | Laptop backlight & ACPI display switching |
| `CONFIG_BACKLIGHT_CLASS_DEVICE` | `=y` | Keep `=y` | Laptop panel brightness control |
| `CONFIG_IOMMU_SUPPORT` / `AMD_IOMMU` / `INTEL_IOMMU` | `=y` | Keep `=y` | DMA isolation & GPU IOMMU groups |
| `CONFIG_FW_LOADER` | `=y` | Keep `=y` (+ `CONFIG_FW_LOADER_COMPRESS_ZSTD=y` recommended) | Loads `/lib/firmware/{amdgpu,i915,xe,nvidia}/` blobs |

### 2.3 Module Build & Signing Infrastructure (Current State vs Gap)

| Item | Current State (`7.3.9-wcos`) | Gap to Close Before Real-Hardware GPU Testing |
|---|---|---|
| Kernel build (`kernel/boot/build-kernel.sh`) | Runs `make bzImage` **only**; no `.ko` modules are built or installed | Add `make modules` + `make modules_install INSTALL_MOD_PATH=...` and package `/lib/modules/<kver>/` into `wcos-systemd.img` (keep `virtio-*` and `simpledrm` `=y` so minimal QEMU boots stay self-contained) |
| Firmware blobs | No `linux-firmware` blobs in rootfs | Bundle pruned, redistributable `linux-firmware` subsets (`/lib/firmware/{amdgpu,i915,xe,nvidia}/`) into the bare-metal image |
| `CONFIG_MODULES` / `CONFIG_MODULE_UNLOAD` | `=y` | Already enabled |
| `CONFIG_MODULE_SIG` / `CONFIG_MODULE_SIG_ALL` | `=y` | Already enabled; uses ephemeral `certs/signing_key.pem` |
| `CONFIG_MODULE_SIG_FORCE` | **unset** | Keep unset during dev; enable (or enforce via `lockdown=integrity`) once release signing keys are in place |
| `CONFIG_SECURITY_LOCKDOWN_LSM` | `=y` (in `CONFIG_LSM`) | Already enabled; under UEFI Secure Boot, `lockdown=integrity` rejects unsigned `.ko` modules |
| `CONFIG_SYSTEM_TRUSTED_KEYRING` | `=y` | Holds the WCOS release module-signing cert |
| `CONFIG_SECONDARY_TRUSTED_KEYRING` / `INTEGRITY_MACHINE_KEYRING` | **unset** | Only needed if we later support user-enrolled MOK keys for custom/DKMS builds |

---

## 3. NVIDIA Driver Matrix & Branch Selection

| NVIDIA Architecture | Example GPUs | Out-of-Box Fallback | Optional WCOS Package | Expected Tier (Pending Hardware Test) |
|---|---|---|---|---|
| **Tesla** (2006–2010) | GeForce 8/9/200/300, 9400M | `nouveau` (OpenGL + WineD3D) | **None** (`340.xx` unsupported) | **Desktop-only** |
| **Fermi / Kepler** (2010–2014) | GeForce 400–700 | `nouveau` (+ Mesa NVK on Kepler) | None planned (`470.xx` is EOL) | Desktop-only / TBD on hardware |
| **Maxwell / Pascal / Volta** (2014–2018) | GTX 900, GTX 1060/1070/1080, Titan V | `nouveau` (boot-clocked; usable desktop) | `nvidia-580-wcos` (NVIDIA `580.xx` legacy proprietary kernel + userspace) | **Full** (Vulkan/DXVK) |
| **Turing and newer** (2018+) | GTX 16-series, RTX 20/30/40/50 | `nouveau` + Mesa NVK | `nvidia-open-wcos` (MIT/GPLv2 Open GPU Kernel Modules + matching NVIDIA userspace) | **Full** (Vulkan/DXVK) |

**PCI ID auto-selection:** The Driver Manager / first-boot prompt inspects `/sys/bus/pci/devices/*/vendor` (`0x10de`) and device ID against the shipped PCI-ID table from NVIDIA's `supported-gpus.json` (converted to a clean-room lookup table) to offer only the matching branch (`nvidia-open-wcos` vs `nvidia-580-wcos`), or explain clearly why a Tesla card stays on `nouveau`.

---

## 4. Packaging Design: Prebuilt Kernel Modules vs DKMS (with A/B Slots)

### Recommendation: **Prebuilt, ABI-Locked Kernel Modules** (Not On-Device DKMS)

| Dimension | Prebuilt Version-Locked Modules (**Recommended**) | On-Device DKMS |
|---|---|---|
| **A/B immutable root compatibility** ([ADR-0004](../adr/0004-reliability-and-fault-isolation.md)) | Native fit — ships as a read-only, hash-verified `systemd-sysext` image (`/var/lib/extensions/wcos-nvidia-<branch>-<kver>.raw`) or slot-staged package | Poor fit — requires writable `/lib/modules`, GCC/Clang, `make`, and kernel headers on every user machine |
| **Failure mode on kernel update** | Tested in CI against exact `7.3.9-wcos` before release; zero surprise compile breaks on user machines | Kernel API breaks silently leave the user without a driver mid-update |
| **Secure Boot UX** | Signed by WCOS release key in CI -> **zero MOK prompts** | Requires user to generate and enroll a Machine Owner Key (MOK) in firmware |
| **Disk / RAM footprint** | Small (~60–150 MB compressed extension, no compiler toolchain) | Adds 400+ MB of toolchain + kernel headers |
| **Developer escape hatch** | N/A | Can be offered separately as an unsupported dev package for custom kernels |

### 4.1 Build Pipeline (`7.3.9-wcos` + Driver Extensions)

1. **Kernel build artifact:** `kernel/boot/build-kernel.sh` outputs:
   - `bzImage-wcos` (`7.3.9-wcos-<buildid>`)
   - `/lib/modules/7.3.9-wcos-<buildid>/` (in-tree modules: `nouveau.ko.zst`, `amdgpu.ko.zst`, `i915.ko.zst`, `xe.ko.zst`)
   - A `kernel-devel` tarball (`Module.symvers`, `include/`, `scripts/`, `.config`) used **only in CI** to build out-of-tree modules.
2. **Driver build in CI (two branches):**
   - `wcos-nvidia-open-<drvver>-<kver>.raw`: built from official NVIDIA `open-gpu-kernel-modules` source against `kernel-devel`, plus matching userspace GLX/Vulkan/EGL/Wayland (`egl-wayland`, `nvidia_icd.json`, `libgbm`) and `nvidia-smi`.
   - `wcos-nvidia-580-<drvver>-<kver>.raw`: built from official NVIDIA `580.xx` release against `kernel-devel` (subject to NVIDIA's upstream kernel compatibility for `7.3.9`; if `7.3.9` outpaces `580.xx`, CI catches the build failure before promoting the kernel bump).
3. **Activation & `nouveau` handoff:**
   - Enabling an NVIDIA extension installs a `systemd-boot` loader drop-in / boot-entry option adding `modprobe.blacklist=nouveau nvidia_drm.modeset=1 nvidia_drm.fbdev=1` and enables the matching `systemd-sysext` image.
   - `nouveau` stays intact inside the base slot image so removing the extension or choosing the `WCOS Safe Graphics (nouveau)` boot entry immediately restores `nouveau` with zero reinstall.

### 4.2 A/B Slot Updates & Automatic Rollback

- **Lockstep update rule:** When an A/B OS update targets the inactive slot with a new `<kver'>`:
  1. If an NVIDIA extension is active on the current slot, the updater stages the matching `wcos-nvidia-<branch>-<kver'>.raw` alongside the inactive slot before arming the new `systemd-boot` entry.
  2. If no prebuilt driver exists yet for `<kver'>` (for example, `580.xx` lagging a new kernel), the updater **blocks the kernel upgrade by default** and offers either "Wait for driver update" or "Switch back to `nouveau` and upgrade now".
- **Automatic rollback:** The new slot boots with `systemd-boot` boot-counting (`+3`). If the compositor or `nvidia-drm` fails to reach `boot-complete.target`, `systemd-bless-boot` does not bless the slot and the system automatically rolls back to the previous working A/B slot after failed attempts.

---

## 5. Secure Boot & Module Signing Path

Coordinate final key custody and enrollment with **Security**:

1. **Prebuilt WCOS modules (zero-friction path):**
   - CI generates/holds the WCOS kernel-module signing key in a protected signing service (never committed to git; replaces the dev-only ephemeral `certs/signing_key.pem`).
   - The public X.509 certificate is compiled into the kernel (`CONFIG_SYSTEM_TRUSTED_KEYS`).
   - Both in-tree GPU modules (`nouveau`, `amdgpu`, `i915`, `xe`) and prebuilt NVIDIA modules (`nvidia.ko`, `nvidia-modeset.ko`, `nvidia-drm.ko`, `nvidia-uvm.ko`) are signed with `scripts/sign-file sha512` using that key before being compressed (`.ko.zst`) and packaged.
   - When UEFI Secure Boot is enabled (`lockdown=integrity`), the kernel trusts the WCOS key in `CONFIG_SYSTEM_TRUSTED_KEYRING` and loads the signed NVIDIA modules automatically — **no MOK enrollment required**.
2. **A/B key rotation:** Each A/B slot pairs its own `bzImage` (with its embedded trusted cert) and its own `/lib/modules/<kver>/` + extension, so rotating the signing key on a future release never breaks rollback to the previous slot.
3. **Optional future MOK path (dev / DKMS only):** Enabling `CONFIG_SECONDARY_TRUSTED_KEYRING=y` + `CONFIG_INTEGRITY_MACHINE_KEYRING=y` allows advanced users to enroll a local MOK via `mokutil` for self-compiled modules without weakening `lockdown=integrity`.

---

## 6. Proposed Next Steps (Before Any Kernel Rebuild)

1. **Kernel (when bare-metal / USB boot work begins — requires announced rebuild in WCOS Build Room):**
   - Update `kernel/boot/build-kernel.sh` to build `bzImage` + `modules` + `modules_install`.
   - Apply the proposed `kernel/config/wcos.config` delta: `CONFIG_DRM_SIMPLEDRM=y`, `CONFIG_DRM_FBDEV_EMULATION=y`, `CONFIG_FW_LOADER_COMPRESS_ZSTD=y`, and `=m` for `CONFIG_DRM_NOUVEAU`, `CONFIG_DRM_AMDGPU`, `CONFIG_DRM_I915`, `CONFIG_DRM_XE` (keeping `CONFIG_DRM_VIRTIO_GPU=y` and `CONFIG_DRM_BOCHS=y`).
2. **Security:** Confirm release key-custody design for `CONFIG_SYSTEM_TRUSTED_KEYS` + UEFI Secure Boot (`shim` / `systemd-boot` UKI signing).
3. **Testing:** Add the GPU hardware tiers (`Full`, `Desktop-only`, `Unsupported`) to the real-hardware USB-boot test plan (covering AMD RDNA/GCN, Intel i915/Xe, and human-tester NVIDIA Maxwell/Pascal/Turing+ cards).
4. **Compat:** Document DXVK vs WineD3D expectations per GPU tier in `docs/compat/`.
