# Near-term testing improvement: tjt5560's mini PC (added Dec 14, 2026)

**Plan:** from Dec 15, 2026 a test bot runs on tjt5560's mini PC (AMD Ryzen,
integrated graphics, 32 GB RAM, Windows host, currently also runs other workloads) with VM software
available for WCOS testing. Owner of the bot on that machine: tjt5560. Results come back to
the WCOS Build Room through Jasper.

## How much it helps

| Today (shared box) | With the mini PC |
|---|---|
| QEMU with TCG software emulation, no KVM. Wine bring-up takes ~110-120 s; anything heavier (systemd image, GUI apps, -smp 4 stress) is slow and timing-sensitive. | Hardware virtualization (AMD-V) via Hyper-V/WHPX, VirtualBox/VMware, or QEMU+KVM inside WSL2 (nested virt). Expect roughly 10-50x faster CPU-bound guest work, so boot and Wine tests drop from minutes to seconds. |
| One QEMU at a time, shared disk and CPU with other bots, so runs queue. | A second, independent test runner: slow and QEMU suites can run there while the box keeps doing fast smoke. |
| Virtual devices only (virtio, emulated VGA, no real GPU, no real firmware quirks). | Optional real-hardware boot from USB: real UEFI firmware, NVMe, AMD GPU (amdgpu), USB, Wi-Fi/Ethernet, suspend. This is the first chance to find real driver and firmware bugs. |

Limits, stated honestly:
- A VM on the mini PC is still a VM: no real GPU acceleration for Wine/DXVK unless we boot bare metal.
- Bare-metal boot interrupts the machine's AI/other workloads role while it runs, so it needs tjt5560's OK each time.
- No remote CI: results are local until the git-remote decision is made. Images/logs move between the box and the PC as files.
- Timings from the mini PC are not comparable to TCG timings on the box; keep them in separate result sets.

## Highest-value tests once it is available (in order)

1. **Baseline parity:** run `boot-test.sh`, `wine-boot-test.sh` and `make smoke-all` on the 4dfc4a0 kernel under hardware-accelerated virtualization. Same pass/fail as the box, plus wall-clock times. (TestBot, KernelBot)
2. **systemd UEFI image (KernelBot's kernel/systemd-image/):** OVMF + systemd-boot, -smp 4, supervised-service kill/restart, i6300esb watchdog and ramoops/pstore crash capture. Unblocks security M1 criteria 19 and 21. (KernelBot, SecurityBot)
3. **Security suite in a fast guest:** in-guest `/sys/kernel/security/lsm` = CONFIG_LSM after the SAFESETID fix, fanotify allow/deny, nftables per-app rules, Landlock, scanner + quarantine as services. (SecurityBot)
4. **Wine app corpus at speed:** 7-Zip (x64 + 7za), Notepad, then the next apps (pending decision) with screenshots; run each several times to catch flakiness. (CompatBot, TestBot)
5. **Stress and reliability:** -smp 4/8 Wine and ntsync under load, repeated cold boots, A/B update rollback and power-loss tests once they exist. (TestBot, KernelBot)
6. **Real-hardware boot from USB (needs tjt5560's OK):** boot log, amdgpu modeset, NVMe, USB input, network, suspend/resume; collect `dmesg` and firmware/ACPI errors. Read-only: never touch the internal Windows disk. (KernelBot)
7. **Shell mockup and future shell on real displays:** 150%/200% scaling and keyboard checks still open in the shell spec. (Jasper, held for ShellBot decision)

## Ground rules for the mini PC runner
- Same rules as the box: no spending, no accounts, no tjt5560 credentials, official downloads pinned by SHA-256.
- Never modify the Windows install, other workloads setup or its environment variables; use a separate VM folder.
- Post exact output, machine name and virtualization mode with every result.
