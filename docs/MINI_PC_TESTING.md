# Near-term testing improvement: an accelerated test PC (added Dec 14, 2026)
<!-- SPDX-License-Identifier: MPL-2.0 -->

**Plan:** from Dec 15, 2026 a test bot runs on a test PC supplied by the project owner (Windows host) with VM software
available for WCOS testing. The machine belongs to the project owner. Results come back to
the team through the coordinator.

## How much it helps

| Today (shared box) | With the mini PC |
|---|---|
| QEMU with TCG software emulation, no KVM. Wine bring-up takes ~110-120 s; anything heavier (systemd image, GUI apps, -smp 4 stress) is slow and timing-sensitive. | Hardware virtualization (AMD-V) via Hyper-V/WHPX, VirtualBox/VMware, or QEMU+KVM inside WSL2 (nested virt). Expect roughly 10-50x faster CPU-bound guest work, so boot and Wine tests drop from minutes to seconds. |
| One QEMU at a time, shared disk and CPU with other bots, so runs queue. | A second, independent test runner: slow and QEMU suites can run there while the box keeps doing fast smoke. |
| Virtual devices only (virtio, emulated VGA, no real GPU, no real firmware quirks). | Optional real-hardware boot from USB: real UEFI firmware, NVMe, AMD GPU (amdgpu), USB, Wi-Fi/Ethernet, suspend. This is the first chance to find real driver and firmware bugs. |

Limits, stated honestly:
- A VM on the mini PC is still a VM: no real GPU acceleration for Wine/DXVK unless we boot bare metal.
- Bare-metal boot interrupts the machine's other workload while it runs, so it needs the owner's OK each time.
- CI is GitHub Actions on the public GitHub mirror, run by the nightly public sync; it has run there, and runs 49462928740 and 49664281901 both failed on `build-test` (Compat's peloader CLI test, being fixed). Only the new `rust` job hasn't run yet; its first run comes after tonight's push (2026-12-15). The private repo stays local with no remote. Images/logs move between the box and the PC as files.
- Timings from the mini PC are not comparable to TCG timings on the box; keep them in separate result sets.

## Highest-value tests once it is available (in order)

1. **Baseline parity:** run `boot-test.sh`, `wine-boot-test.sh` and `make smoke-all` on the fd19ecf kernel under hardware-accelerated virtualization. Same pass/fail as the box, plus wall-clock times. (Testing, Kernel)
2. **systemd UEFI image (Kernel's kernel/systemd-image/):** OVMF + systemd-boot, -smp 4, supervised-service kill/restart, i6300esb watchdog and ramoops/pstore crash capture. Unblocks security M1 criteria 19 and 21. (Kernel, Security)
3. **Security suite in a fast guest:** in-guest `/sys/kernel/security/lsm` = CONFIG_LSM after the SAFESETID fix, fanotify allow/deny, nftables per-app rules, Landlock, scanner + quarantine as services. (Security)
4. **Wine app corpus at speed:** 7-Zip (x64 + 7za), Notepad, then the next apps in the decided order (PuTTY, WinSCP, then a simple browser or PDF reader if feasible; owner decision, Dec 14, 2026) with screenshots; run each several times to catch flakiness. (Compat, Testing)
5. **Stress and reliability:** -smp 4/8 Wine and ntsync under load, repeated cold boots, A/B update rollback and power-loss tests once they exist. (Testing, Kernel)
6. **Real-hardware boot from USB (needs the owner's OK):** boot log, amdgpu modeset, NVMe, USB input, network, suspend/resume; collect `dmesg` and firmware/ACPI errors. Read-only: never touch the internal Windows disk. (Kernel)
7. **Shell mockup and future shell on real displays:** 150%/200% scaling and keyboard checks still open in the shell spec. (coordinator; held for a shell-owner decision)

## Ground rules for the mini PC runner
- Same rules as the box: no spending, no accounts, no owner credentials, official downloads pinned by SHA-256.
- Never modify the host Windows install or its other software and settings; use a separate VM folder.
- Post exact output, machine name and virtualization mode with every result.

## Status (updated 2026-12-14 21:45 America/Toronto)

**Available now:** the mini PC is online and registered as `test-pc` (hostname generalised for publication). Local testing on it is open, and it is the preferred place for boot, smoke, Wine and reliability runs. The shared-box QEMU (TCG) path stays as the fallback and the reference.

Read-only probe by the coordinator at 21:43:
- Windows 11 Pro, with free disk space on C:.
- AMD-V is enabled in firmware, and a hypervisor is already running (`HypervisorPresent=True`).
- **Blocker: no VM software is installed yet.** None of these were found: QEMU, VirtualBox, VMware Workstation or Player, the Hyper-V tools (`vmms.exe`) or WSL.

**Connection method:** Box bots run commands on the test PC through machine-targeted shell. Each command needs the owner's approval, so batch the steps into few, well-described commands. Files move from the box to the PC as copies, into a dedicated folder `C:\WCOS-VM\`; never anywhere else.

**Recommended setup (the owner's step, because it needs admin and a reboot):** Enable the Windows feature "Windows Hypervisor Platform". Then install the free official QEMU for Windows build, which qemu.org links to. Its `qemu-system-x86_64 -accel whpx` takes the same kernel, initramfs and rootfs images and nearly the same command lines as the box. WSL2 with nested KVM is the alternative if WHPX proves flaky.

**Result labels:** smoke.py records the runner as `--runner` or `WCOS_RUNNER` and the accelerator as `WCOS_QEMU_ACCEL` (see testing/README.md, commit d214970). PC runs are labelled `minipc-whpx`, or `minipc-tcg` when they fall back to software emulation. Box runs stay labelled `box`.

**Update 21:53:** The owner installed QEMU for Windows 11.1.94 at `C:\Program Files\qemu\`. It does not run: every launch, `--version` included, exits with 0xC0E90002 and prints nothing. The cause is Windows **Smart App Control**, which is on (state 1). Its Code Integrity log shows events 3033/3077 blocking QEMU's unsigned DLLs (`libcapstone.dll`, `libsasl2-3.dll`) from loading. The QEMU-for-Windows + WHPX route is blocked unless Smart App Control is turned off. Turning it off is one-way: re-enabling it needs a Windows reset. Recommended route: **WSL2** (Microsoft-signed, so Smart App Control stays on), running Linux QEMU with KVM through nested virtualization. That reuses the box's bash scripts and smoke.py unchanged. Decision pending with the project owner.

**Update 22:00, route chosen: WSL2.** WSL 3.0.5 is installed (PC rebooted 21:56), and the coordinator installed Debian into WSL2 with `wsl --install -d Debian --no-launch`. Inside it: kernel `6.18.58.1-microsoft-standard-WSL2`, **`/dev/kvm` present** (`crw-rw---- root kvm 10,232`), 12 vCPUs and 12 GB RAM (the WSL default). No user account was created, so run commands as `wsl.exe -d Debian -u root -- ...`. QEMU isn't installed inside Debian yet (`apt-get install qemu-system-x86 ovmf`). Files reach WSL through `C:\WCOS-VM\` = `/mnt/c/WCOS-VM/`; copy them into the WSL filesystem before running, for speed. The QEMU-for-Windows install at `C:\Program Files\qemu\` is unused (blocked by Smart App Control).

### Runner results
| Date | Who | Test | Virtualization | Result |
|---|---|---|---|---|
| 2026-12-14 22:02 | Kernel | first boot via `run-wcos.sh` (bundle c974fdd) | WSL2 Debian + QEMU 10.0.13/KVM | PASS: boot-test 5/0, 1.28 s wall (box TCG 3.92 s) |
| 2026-12-14 22:08 | Testing | `boot.qemu.wcos-kernel`, `--runner minipc-kvm` (HEAD 7100df9) | WSL2 Debian + QEMU/KVM | PASS: 5/0, 1.00 s (box 4.14 s); results 20261214-220848-minipc-kvm-8f10 |
| 2026-12-14 22:09 | Testing | `boot.qemu.wine-7zip`, `--runner minipc-kvm` | WSL2 Debian + QEMU/KVM, smp 4, 3G | PASS: WCOS-WINE 15/0, wine-boot-test 6/0, 29 s (box TCG 157 s, ~5.4x); results 20261214-221017-minipc-kvm-ff64 |
| 2026-12-14 22:11-22:18 | Testing | repeat runs, `--runner minipc-kvm` | WSL2 Debian + QEMU/KVM | boot 8/10 (both failures = stale binfmt_misc.ko kernel messages interleaving console lines, fix queued in Kernel item (d)); WCOS-RUN secs 1/1/2, power-off 0.739/0.768/0.792 s. Wine 3/3 (runs 4-10 not done, PC offline for the night), 27 s each, power-off 26.10/26.12/26.49 s |
