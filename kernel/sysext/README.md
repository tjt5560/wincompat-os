<!-- SPDX-License-Identifier: MPL-2.0 -->
# WCOS GPU `systemd-sysext` Packaging Scaffold

Implements the ABI-locked `systemd-sysext` module packaging contract from
[`docs/kernel/GPU_DRIVER_PACKAGING.md`](../../docs/kernel/GPU_DRIVER_PACKAGING.md).

## Files
- `build-gpu-sysext.py`: packages prebuilt, signed optional NVIDIA kernel modules
  (`nvidia`, `nvidia-modeset`, `nvidia-drm`, `nvidia-uvm`) and optional matching
  userspace files into a read-only, ABI-locked `systemd-sysext` artifact:
  - `--branch nvidia-open` -> `nvidia-open-wcos` (Turing and newer)
  - `--branch nvidia-580` -> `nvidia-580-wcos` (Maxwell, Pascal, Volta)
  - Legacy `340.xx` / Tesla is rejected (`nouveau` Desktop-only tier).
  - Supports zero-`sudo` `--format ext4` (via `mke2fs -d`), `--format squashfs`
    (when `mksquashfs` is installed), and `--format dir`.
  - Embeds `usr/lib/extension-release.d/extension-release.<name>` with
    `WCOS_KERNEL_RELEASE` and optional `WCOS_KERNEL_ABI_SHA256` (from `Module.symvers`),
    `usr/lib/modprobe.d/60-wcos-nvidia.conf` (`blacklist nouveau` + `nvidia_drm.modeset=1`),
    a `systemd-boot` snippet preserving `WCOS Safe Graphics (nouveau)`, and a
    per-file SHA-256 manifest.
- `verify-gpu-sysext.py`: zero-`sudo` verifier for `.raw` (ext4 via `debugfs`) or
  directory extensions. Enforces exact `--expected-kernel-release` and optional
  `--abi-file` / `--expected-abi-sha256` lockstep matching for A/B slot updates,
  plus `.raw.sha256` and per-file manifest integrity.
- `tests/test_gpu_sysext.py`: offline unit tests covering `kernel/config/gpu-hardware.config`
  and the full build/verify/ABI-mismatch/tamper matrix.

## Clean-room note
No proprietary binaries are committed to this repository. Real driver builds fetch
official upstream releases pinned by SHA-256 in CI against `kernel-devel` for the
exact target `7.3.9-wcos` kernel release.
