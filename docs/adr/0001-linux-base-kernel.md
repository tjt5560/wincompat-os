# ADR-0001: Linux as the base kernel for M1–M4
<!-- SPDX-License-Identifier: MPL-2.0 -->

- Status: accepted (bootstrap), Dec 14, 2026
- Context: the charter allows "modified Linux kernel (or Rust microkernel later)". M1 needs a bootable
  kernel with process/memory/thread management and real hardware support by M6.
- Decision: use upstream Linux stable, configured by `kernel/config/wcos.config`, with a small,
  upstream-first patch queue. Track the newest stable that has the features we need (ntsync, 6.14+).
- Consequences: hardware support and maturity come free; NT semantics live in user space
  (wineserver) and in focused kernel drivers (ntsync). GPL-2.0 applies to kernel changes. A Rust
  microkernel would be a separate research track with its own ADR and gate; nothing in M1–M2
  depends on it.
- Evidence: Linux 7.3.9 + fragment built in 242 s on 8 vCPU and booted in QEMU (see testing).
