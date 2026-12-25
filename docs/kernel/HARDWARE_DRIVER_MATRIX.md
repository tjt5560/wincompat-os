# WCOS Hardware & Driver Compatibility Matrix (`P7-DRV`)

<!-- SPDX-License-Identifier: MPL-2.0 -->

This document defines the WCOS Phase 7 bare-metal hardware and driver strategy
(`P7-DRV`). Its goal is maximum out-of-the-box hardware compatibility across
desktops, laptops, mini-PCs, and handheld/gaming machines without breaking
minimal QEMU boot (`kernel/config/wcos.config`), A/B slot rollback, or
offline-first / zero-telemetry defaults.

Related documents:
- [GPU Driver Packaging & Audit](GPU_DRIVER_PACKAGING.md)
- [Clean-Room & IP Guidelines](../CLEAN_ROOM_AND_IP_GUIDELINES.md)
- [Phase 7 Roadmap](../roadmap/PHASES.md)

---

## 1. Design Principles

1. **Minimal QEMU boot stays untouched.** `kernel/config/wcos.config` remains
   a self-contained `bzImage`-only configuration (`=y` only, zero `=m`) so
   fast QEMU/KVM smoke tests and CI never break.
2. **Modular bare-metal fragments.** All real-hardware drivers live in
   `kernel/config/hardware/*.config` and are validated and merged on top of
   `kernel/config/wcos.config` by `kernel/config/merge_hardware_config.py`
   when building bare-metal or Live-USB kernels.
3. **Offline `linux-firmware` first.** Every driver that requires device
   firmware loads zstd-compressed blobs from `/lib/firmware` bundled in the
   read-only rootfs image (`CONFIG_FW_LOADER_COMPRESS_ZSTD=y`) — zero
   first-boot network downloads.
4. **Loadable modules (`=m`) for hardware, built-ins (`=y`) for boot.**
   Storage controllers needed to mount root (`nvme`, `ahci`, `vmd`, `xhci`),
   early UEFI GOP (`simpledrm`), and core ACPI/HID stay built-in (`=y`) so
   every system reaches initramfs and safe-mode console even if modules fail.
   GPU, Wi-Fi, Bluetooth, Ethernet, audio, webcam, and controller drivers
   stay `=m` so Safe Mode (`wcos-safe.conf`) and A/B rollback can cleanly
   blacklist or swap them.
5. **Prebuilt ABI-locked `systemd-sysext` for out-of-tree drivers (no on-device DKMS).**
   Following [GPU_DRIVER_PACKAGING.md](GPU_DRIVER_PACKAGING.md), NVIDIA
   open-kernel modules ship as signed, ABI-locked `systemd-sysext` images
   matched to the exact `uname -r` of each A/B slot, with `nouveau` (`=m`)
   always retained as the safe-mode fallback.

---

## 2. Hardware Domain Matrix

| Domain | Fragment | Primary Kernel Drivers | Firmware / Userspace Package | Notes |
|---|---|---|---|---|
| **Base Modules & Firmware** | `00-base-modules-firmware.config` | `simpledrm`, `fbdev`, zstd modules & fw loader | `linux-firmware` (zstd-compressed) | Guarantees early UEFI GOP handoff and safe-mode display |
| **GPUs (AMD, Intel, NVIDIA)** | `10-gpu.config` | `amdgpu` (+SI/CIK), `radeon`, `i915`, `xe`, `nouveau` (`=m`) | `linux-firmware` (`amdgpu/`, `radeon/`, `i915/`, `xe/`, `nvidia/`), Mesa (`RADV`, `ANV`, `NVK`), optional ABI-locked NVIDIA open-kernel `sysext` | Builds on `kernel/config/gpu-hardware.config`; `nouveau` MUST remain `=m` for clean `modprobe.blacklist=nouveau` |
| **Wi-Fi** | `20-wifi-bluetooth.config` | `iwlwifi` (`iwlmvm`/`iwldvm`), `rtw88`/`rtw89`, `mt76` (`mt7921e`/`mt7921u`/`mt7925e`), `ath10k`/`ath11k`/`ath12k`, `brcmfmac` | `linux-firmware` (`iwlwifi-*.ucode`, `rtw88/`, `rtw89/`, `mediatek/`, `ath10k/`, `ath11k/`, `ath12k/`, `brcm/`), `wireless-regdb`, `wpa_supplicant` / `iwd` | Offline regulatory DB (`wireless-regdb`); zero cloud Wi-Fi probes |
| **Bluetooth** | `20-wifi-bluetooth.config` | `btusb`, `btintel`, `btrtl`, `btmtk`, `btqca`, `rfcomm`, `bnep`, `hidp`, `rfkill` | `linux-firmware` (`intel/ibt-*`, `rtl_bt/`, `mediatek/BT_RAM_CODE*`, `qca/`), BlueZ + PipeWire audio | Supports HID keyboards/mice/controllers and A2DP/HFP headsets |
| **Ethernet (PCIe & USB)** | `30-ethernet.config` | `e1000e`, `igb`, `igc`, `ixgbe`, `r8169`, `atlantic` (Aquantia/Marvell), `r8152`, `ax88179_178a`, `cdc_ether`, `rndis_host` | `linux-firmware` (`rtl_nic/` for `r8169`) | Covers 1G/2.5G/10G onboard NICs and USB-C docks/dongles |
| **Storage & Buses** | `40-storage-buses.config` | `nvme`, `ahci`, `vmd`, `usb4` (Thunderbolt), `xhci_pci`, `uas`, `usb-storage`, `typec`/`ucsi_acpi`, `sdhci_pci`/`sdhci_acpi`, `rtsx_pci_sdmmc`/`rtsx_usb_sdmmc` | Built-in (`=y`) for NVMe/AHCI/VMD/xHCI; modules (`=m`) for USB4/SD/MMC | VMD built-in avoids missing-disk boot failures on modern Intel laptops |
| **Audio** | `50-audio.config` | `snd_hda_intel` (`Realtek`, `HDMI`, `generic`), Intel SOF (`snd_sof_pci`, `snd_sof_intel_*`), AMD ACP (`snd_soc_amd_acp`), `snd_usb_audio` | `firmware-sof-signed`, `alsa-ucm-conf`, PipeWire + WirePlumber | Covers desktop HDA, modern Intel/AMD laptop DSPs, HDMI/DP audio, USB DACs/headsets |
| **Input & Gaming** | `60-input-gaming-webcam.config` | `hid-generic`, `usbhid`, `i2c-hid-acpi`, `hid-multitouch`, `elan_i2c`, Synaptics/Elantech PS/2, `xpad`, `hid-playstation`, `hid-nintendo`, `hid-sony`, `hid-steam`, `uinput`, `hidraw` | `libinput`, `udev` input rules | Precision touchpads + Xbox, DualSense/DualShock, Switch Pro, and Steam controllers |
| **Webcams** | `60-input-gaming-webcam.config` | `uvcvideo` (`CONFIG_USB_VIDEO_CLASS=m`) | PipeWire camera portal (`xdg-desktop-portal`) | Feeds Security's `P7-09` active camera indicator cleanly |
| **Printers** | `70-acpi-power-printers.config` | `usblp` (`CONFIG_USB_PRINTER=m`) fallback | Driverless IPP Everywhere / AirPrint / Mopria via CUPS + `cups-filters` + `ipp-usb` + local mDNS (`avahi` LAN-only) | Zero proprietary vendor printer blobs required for modern USB/LAN printers |
| **ACPI, Power & Suspend** | `70-acpi-power-printers.config` | ACPI AC/Battery/Button/Thermal/Platform Profile, `intel_pstate`, `amd_pstate`, `s2idle`/S3 suspend, `coretemp`, `k10temp` | `upower`, `power-profiles-daemon` (offline local daemon) | Supports battery reporting, lid suspend, and balanced/performance/saver profiles |

---

## 3. GPU & NVIDIA `sysext` Integration

Building directly on `kernel/config/gpu-hardware.config` and
[GPU_DRIVER_PACKAGING.md](GPU_DRIVER_PACKAGING.md):

- **AMD (`amdgpu` + `radeon`) & Intel (`i915` + `xe`):** Out-of-the-box in the
  base bare-metal image with zstd-compressed `linux-firmware` blobs and Mesa
  Vulkan/OpenGL (`RADV`, `ANV`) for DXVK / VKD3D-Proton.
- **NVIDIA (Turing / RTX 20xx and newer):** Optional signed, ABI-locked
  `systemd-sysext` shipping the upstream open-kernel module (`nvidia-open`,
  dual MIT/GPL) + matched userspace Vulkan/EGL ICDs. When enabled, the
  active slot's boot entry passes `modprobe.blacklist=nouveau`; `wcos-safe.conf`
  and the fallback A/B slot omit the extension and boot cleanly on `nouveau`
  or `simpledrm` + `GSK_RENDERER=cairo`.
- **Legacy pre-Turing NVIDIA (Maxwell/Pascal/Kepler):** `nouveau` (`=m`) +
  Mesa (`NVK` / `nvc0`) in the base image, clearly labelled as community
  support.

---

## 4. `linux-firmware` Bundling & Licensing Hygiene

- Only upstream redistributable firmware packages (`linux-firmware`,
  `firmware-sof-signed`, `wireless-regdb`) with their upstream `WHENCE` and
  `LICENCE.*` files preserved under `/usr/share/licenses/wcos-firmware/` are
  bundled.
- All blobs are zstd-compressed at image build time (`CONFIG_FW_LOADER_COMPRESS_ZSTD=y`)
  to keep Live-USB and A/B slot rootfs footprints compact.
- No proprietary driver installers, vendor telemetry daemons, or network
  auto-downloaders are included.

---

## 5. Merging & Verification Workflow

`kernel/config/merge_hardware_config.py` validates and merges
`kernel/config/wcos.config` with `kernel/config/hardware/*.config`:

```bash
# Validate all fragments against wcos.config (host-only, fail-closed)
python3 kernel/config/merge_hardware_config.py --check

# Produce a merged bare-metal config fragment for kernel/boot/build-kernel.sh
python3 kernel/config/merge_hardware_config.py --merge --out /tmp/wcos-baremetal.config
```

Invariants enforced by `merge_hardware_config.py` (and its contract test suite):
1. `kernel/config/wcos.config` is never modified by the merge tool.
2. No hardware fragment may disable or weaken any baseline QEMU boot or
   security option from `wcos.config` (e.g., `CONFIG_DRM_VIRTIO_GPU=y`,
   `CONFIG_DRM_BOCHS=y`, `CONFIG_BINFMT_MISC=y`, `CONFIG_NTSYNC=y`,
   `CONFIG_BPF_LSM=y`, `CONFIG_SECURITY_LANDLOCK=y`, `CONFIG_NF_TABLES=y`).
3. No two hardware fragments may assign conflicting values to the same
   `CONFIG_*` key.
4. `CONFIG_DRM_NOUVEAU` must always be `=m` (never `=y`).
5. Any bare-metal kernel rebuild must be announced in the WCOS Build Room
   first and verified under KVM before replacing any published Live ISO.
