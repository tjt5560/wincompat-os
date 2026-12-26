<!-- SPDX-License-Identifier: MPL-2.0 -->
# Kernel & Core Systems — Milestone 1 spec (due M6)

**Goal:** a bootable WCOS base kernel with process, memory and thread management that hosts the
Win32 compatibility layer, on QEMU and two reference PCs.

## 1. Scope

In scope: kernel selection and configuration, patch queue, boot chain to a minimal init, the
kernel interfaces Compat M1 needs, kernel CI, crash/console diagnostics.
Out of scope (later milestones): in-kernel NT object manager (M2), custom scheduler and security
model (M3), Secure Boot/TPM hardening (M4; Security M1 delivers signing earlier).

## 2. Design

| Component | Design | Status at M0 |
|---|---|---|
| Kernel source | kernel.org stable, newest release with ntsync (≥ 6.14); pinned per release in `kernel/boot/work/VERSION`; upstream-first patch queue in `kernel/patches/` (quilt series) | 7.3.9 builds, no patches yet |
| Configuration | `x86_64_defconfig` + `kernel/config/wcos.config` merged by `merge_config.sh`; `verify-config.sh` fails the build if any fragment line is dropped by Kconfig | 0 missing |
| Boot | M1: UEFI → systemd-boot → kernel + initramfs (unified kernel image from M10 for Secure Boot). QEMU tests use `-kernel/-initrd` direct boot | QEMU direct boot works |
| Early userspace | `kernel/boot/init` (busybox) for test images; full images use systemd as PID 1 (journald, logind, udev are needed by Graphics/Shell) | test init works |
| PE execution hook | binfmt_misc `:wcos-pe:M::MZ::<loader>:` registered at boot; M1 points it at the Wine loader | works with prototype loader |
| Win32 support primitives | `/dev/ntsync` (NT mutex/semaphore/event + WaitForMultipleObjects semantics), `futex_waitv` (fsync fallback), `modify_ldt`, IA32 emulation, syscall user dispatch (direct-syscall apps), `memfd`, `userfaultfd` (write-watch) | ntsync present in VM |
| Diagnostics | serial console, `pstore`/ramoops for oops capture, `kdump` evaluation for M3 crash dumps | serial only |

### Interfaces provided to other teams

| Consumer | Interface | Contract |
|---|---|---|
| Compat | binfmt_misc entry, `/dev/ntsync` ioctls, `futex_waitv(2)`, `modify_ldt(2)`, 32-bit syscall entry | present and enabled in every WCOS kernel; config verified in CI |
| Graphics | DRM/KMS, `simpledrm` fallback, evdev input | vendor drivers per Drivers M1 list |
| Drivers | module policy: everything needed to boot is built-in; other drivers as signed modules (Security M1) | |
| Testing | `boot-test.sh` markers on serial (`WCOS-INIT:`, `WCOS-BOOT-OK`) | stable strings, changes need Testing sign-off |
| Security | kernel lockdown, module signing key slot, seccomp/namespaces enabled | |

### Settled decisions affecting Kernel M1 (2026-12-14)

- **A/B updates stay on the current timeline (not moved to M14).** The systemd image already
  installs a boot-counting loader entry; the second slot and `systemd-bless-boot` marking land with
  the M2 systemd-image work, and the watchdog-reset/rollback test is part of M1 acceptance.
- **Firewall boot unit:** the image starts the per-app firewall with deny inbound / allow outbound
  before networking comes up, together with Security. If the rules fail to load, inbound stays denied.
- **Security IPC is D-Bus** and **scanning fails closed** (block on scan failure). The systemd image
  ships the system bus; no kernel config change is needed unless that work shows one, in which case
  it goes through the normal config-change process.
- No other kernel configuration changes follow from these decisions.

### Phase 1 exits 2-5: status (2026-12-15)

Done in the repo. Static tests pass and image trees were built. **Nothing below has been booted.**

- **Exit 2, non-root guest:** the Wine checks run as `wcos-app` (uid/gid **1001**, home
  `/var/lib/wcos-app`, prefix `/var/lib/wcos-app/.wine`). The guest init stays root for mounts,
  `/results`, ntsync access and binfmt_misc. binfmt_misc writes go through a root FIFO helper that
  accepts only the test's own writes. The guest prints `PHASE1-NONROOT: uid <n> PASS` (or
  `PHASE1-NONROOT: uid 0 FAIL`) and `WCOS-WINE: id -u = <n>` before the first check. Verified in a
  chroot of a scratch copy: `id -u` = 1001, the prefix is owned by 1001, and `wineboot -i` works as
  wcos-app. Test: `kernel/boot/tests/test-nonroot-guest.sh`. **Needs a rootfs-wine rebuild and a
  QEMU run.**
- **D-Bus and the scan broker in both images:** python3-dbus-next, dbus-daemon and Security's broker
  files (`kernel/boot/install-security.sh`), plus Compat's `wcos_scan.py`. rootfs-wine has no
  systemd or system bus at boot, so bus activation there still needs the guest init to start them.
- **Exits 3/4, boot firewall and app scopes (systemd image):** `wcos.slice` (system manager, no
  Delegate), the `wcos-app` account via sysusers.d (the same uid), and `wcos-firewall.service`
  before `network-pre.target`. It falls back from Security's policy to Security's built-in fallback,
  then to a static last-resort inbound deny, and finally takes links down and fails; networkd
  Requires the unit. All of these paths ran in a private network namespace. Test:
  `kernel/systemd-image/tests/test_units.py`. **Not booted:** unit order at boot, and the
  `app-<id>.scope` launch (Compat's launcher is not installed in the image yet).
- **Exit 5, A/B and bless-boot:** two kernel slots with counting entries (`wcos-a+3`, `wcos-b+3`),
  `systemd-boot` for `systemd-bless-boot`, and `wcos-boot-check.service` gating
  `boot-complete.target`. The watchdog-reset/rollback test `kernel/systemd-image/ab-rollback-test.sh`
  (`MODE=bootcheck|watchdog`) is **written, not run**; it needs a QEMU slot. Test:
  `kernel/systemd-image/tests/test_bless.py`.

## 3. Acceptance criteria (all measured in CI unless noted)

1. **Build:** kernel builds from a clean checkout with one command (`make kernel`) in ≤ 10 min on an
   8-core runner; `verify-config.sh` reports 0 missing options. *(M0: 242 s, 0 missing.)*
2. **QEMU boot:** boots to `WCOS-BOOT-OK` in ≤ 10 s with KVM and ≤ 60 s under TCG, 100 consecutive
   boots without a hang or oops. *(M0: ~3–4 s under TCG for a busybox initramfs, single runs.)*
3. **Hardware boot (manual + farm):** boots to a login prompt on 2 reference PCs (one Intel + iGPU
   laptop, one AMD desktop + discrete GPU) in ≤ 15 s from firmware handoff.
4. **Process/memory/thread:** LTP `syscalls`, `mm`, `sched` subsets: ≥ 99% pass of the selected
   list (list frozen at M2); `stress-ng --class cpu,vm,scheduler` 24 h without oops.
5. **Compat hosting:** the Wine test suite's `ntdll` and `kernel32` sync tests pass with ntsync
   enabled at the same rate as on the upstream reference kernel; kernel `ntsync` selftests pass.
6. **PE execution:** a PE launched as `./app.exe` reaches the compat layer via binfmt_misc
   (smoke test `boot.qemu.wcos-kernel`). *(M0: passes with the prototype loader.)*
7. **Diagnostics:** an induced oops is captured via pstore and retrieved after reboot.

## 4. Risks

| Risk | Likelihood | Mitigation |
|---|---|---|
| Kernel patch queue grows and rebases become expensive | high | upstream-first rule; patch count budget (≤ 15 out-of-tree patches at M6) |
| ntsync API or Wine support changes | medium | pin Wine + kernel pairs; Compat and Kernel share a weekly sync |
| No KVM on build boxes (current state) | certain now | TCG boot is fast enough for smoke; get KVM runners for stress tests |
| Hardware variety exceeds team capacity | high | 2 reference machines for M1; broaden in Drivers M2 |

## 5. Staffing assumption (M1)

8 engineers: 1 lead, 3 core kernel (MM/sched/sync), 2 boot/early userspace, 1 kernel CI/tooling,
1 shared with Drivers. Skills: Linux upstream experience required for at least 3.

## 6. Work breakdown (first 6 months)

| Month | Deliverable |
|---|---|
| M1 | pinned kernel + fragment + CI build (done in M0 bootstrap); patch queue skeleton |
| M2 | systemd-based image, UEFI boot on QEMU (OVMF), pstore |
| M3 | reference hardware boots; LTP/stress-ng in nightly |
| M4 | ntsync + Wine sync tests in CI; binfmt to Wine loader |
| M5 | performance baseline (boot time, context-switch, futex/ntsync wait latency) |
| M6 | acceptance run, M1 sign-off |
