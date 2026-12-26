# Boot environment (Kernel M0)
<!-- SPDX-License-Identifier: MPL-2.0 -->

| Script | Does |
|---|---|
| `build-kernel.sh [ver]` | downloads kernel.org stable (default: latest), `x86_64_defconfig` + `../config/wcos.config`, builds `work/bzImage-wcos`, runs `verify-config.sh` |
| `fetch-distro-kernel.sh` | fallback: extracts Debian's prebuilt kernel + `binfmt_misc.ko` into `work/` |
| `build-initramfs.sh` | static busybox + static `wcos-peload` + PE fixtures + `init` → `work/initramfs.cpio.gz` (no modules) and, for the Debian test kernel only, `work/initramfs-distro.cpio.gz` with its vermagic-matched `binfmt_misc.ko`; `run-qemu.sh` picks the distro image for `vmlinuz-distro` and logs the initrd sha256 |
| `init` | PID 1: mounts, registers binfmt_misc for `MZ`, runs `.exe` files directly, prints `WCOS-INIT:` markers, powers off |
| `run-qemu.sh [kernel]` | QEMU q35, serial console, KVM if available else TCG, timeout |
| `boot-test.sh [kernel]` | builds initramfs, boots, asserts 4 markers |

`work/` is git-ignored (kernel tarball, source tree, images, logs).
