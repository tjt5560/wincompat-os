<!-- SPDX-License-Identifier: MPL-2.0 -->
# Drivers & Hardware — Milestone 1 (stub, due M6)

**Goal:** boot and basic I/O on QEMU and two reference PCs using mainline Linux drivers.

- **Reference hardware (proposal):** (1) Intel Core Ultra laptop with iGPU, NVMe, Wi-Fi 6E; (2) AMD Ryzen desktop with Radeon dGPU, NVMe, Ethernet. The test mini PC (AMD Ryzen with integrated Radeon graphics) is a candidate third machine once the project may use it.
- **M1 device classes:** storage (NVMe/AHCI/USB mass storage), input (USB/I2C HID, touchpads), display (i915/xe, amdgpu, simpledrm fallback), network (Ethernet + one Wi-Fi chipset), audio (HDA/SOF via PipeWire), USB, ACPI power buttons/suspend.
- **Acceptance (draft):** all M1 classes work on both reference PCs; suspend/resume 100 cycles without failure; hardware-probe report collected automatically by the farm.
- **Later:** Windows driver layer (M3) is a research item with Legal review.
- **Staffing:** 5.
