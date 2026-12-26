# ADR-0004: Reliability model and fault isolation on a Linux base
<!-- SPDX-License-Identifier: MPL-2.0 -->

- Status: accepted, Dec 14, 2026 (owner research input: stability and reliability over flashy
  features; fewer errors through modular, tested, isolated components)
- Related: [ADR-0001](0001-linux-base-kernel.md), [ARCHITECTURE.md](../ARCHITECTURE.md) "Reliability model",
  [ADR-0005](0005-privacy-defaults.md), [testing/M1_SPEC.md](../../testing/M1_SPEC.md)

## Context

Users ranked stability, speed and "updates that do not break things" among their top complaints
(owner-reported research, Dec 14, 2026). The research points at well-known design lines:
strong modularity with black-box components (OSDev wiki guidance), fault isolation with
user-mode drivers and self-healing restarts (MINIX 3), a formally verified kernel as the gold
standard (seL4), strict error handling (SerenityOS-style `ErrorOr`/`TRY`), and tests plus
fuzzing at every boundary.

WCOS is built on the Linux kernel (ADR-0001), which is a **monolithic** kernel. Drivers, file
systems and the network stack run in kernel mode; a bug there can still take the whole machine
down. We will not pretend otherwise.

## Decision

1. **WCOS is not a microkernel and makes no formal-verification claim.** seL4 and MINIX 3 are
   references for the *design habits* we copy where Linux lets us; the Rust-microkernel track in
   ADR-0001 stays a research option with its own gate. Nothing in M1–M2 depends on it.
2. **Three fault-isolation tiers:**

   | Tier | What lives there | Failure domain | Self-heal |
   |---|---|---|---|
   | 0 Kernel | Linux + the WCOS config fragment, in-kernel drivers (DRM/GPU, storage, network), ntsync, fanotify/BPF-LSM hooks | whole machine | panic ⇒ reboot (`panic=-1` / watchdog), pstore keeps the oops, boot-count rollback to the previous OS slot (update model) |
   | 1 Supervised user-mode services | shell panel/Start/desktop, settings daemon, search indexer, notification daemon, wineserver (one per prefix), security broker, scanner workers, firewall manager, update agent, audio/Bluetooth/network managers | one service | systemd supervision: `Restart=on-failure`, short `RestartSec`, `WatchdogSec`, start-rate limits with a degraded mode; state kept on disk so a restart loses nothing important |
   | 2 Sandboxed applications | every Windows app (Wine process tree per prefix) and every native app | one app | the shell and other apps are unaffected; per-prefix cgroup limits (memory, tasks) and Landlock/seccomp/namespace profiles; the shell offers "restart app" |

3. **Push work out of tier 0 where Linux makes it practical.** Prefer: libinput/evdev
   user-space input, FUSE for virtual file systems (Explorer's C:\ view, MTP, network shares),
   libusb/UIO/VFIO for specific devices and test hardware, user-space print and Bluetooth stacks,
   eBPF (verifier-checked, sandboxed) for monitoring and policy instead of new kernel modules.
   **No out-of-tree kernel modules in M1–M2**; kernel changes are a small upstream-first patch
   queue. GPU drivers stay in the kernel (DRM); we cannot isolate them, and say so.
4. **Components are black boxes behind interfaces.** Every component ships an interface
   description (D-Bus or varlink IDL, CLI contract with exit codes, or file format with a schema)
   in its team directory; components talk only through those interfaces and never read another
   component's files or internals. Interfaces are versioned; unknown fields are ignored, unknown
   versions are refused with a clear error.
5. **Error-handling convention (our own code):**
   - C: functions return 0 or a negative errno-style code and put results in out-parameters; no
     `exit()` in libraries; every allocation and syscall result is checked; resources released on
     all paths (goto-cleanup). Parsers never read outside their buffer (enforced by fuzz + ASan).
   - Rust (preferred for new parsers and services): `Result<T, E>` with `?`; no `unwrap()`/`expect()`
     outside tests; `#![forbid(unsafe_code)]` unless a reviewed exception is recorded.
   - C++ (only if a component needs it): an `ErrorOr<T>` type with a `TRY()` macro, the pattern
     used by SerenityOS (public design only; we write our own implementation).
   - Python (tools, prototypes): typed exceptions, never a bare `except`; CLIs use exit codes
     **0 = ok, 1 = findings (where applicable), 2 = error**, so a failure can never look like a
     scan result. (A fuzz test found exactly this bug in the scanner prototype on Dec 14, 2026.)
   - Every user-visible error has a plain-language message and one suggested action
     ([shell/M1_SPEC.md](../../shell/M1_SPEC.md) section 1).
6. **Testing is part of the design, not a phase.** Every change ships a test (CONTRIBUTING.md);
   untrusted-input boundaries (PE loader, archive unpackers, scanner rules, IPC messages,
   manifests, settings files) have a fuzz target; stateful operations (quarantine, updates,
   ruleset load) have fault-injection tests; C code runs under ASan/UBSan; QEMU boots use
   `-smp 4` so locking and ordering bugs surface early; commits are small and bisectable.
7. **A feature needs a userland use case.** No kernel patch, service or setting is added
   "because we can"; the PR links the user task (or a corpus app) that needs it.
8. **Resource budgets are acceptance criteria** (shell idle RAM ≤ 250 MB, suite idle CPU ≤ 0.5%,
   etc., in the team specs), checked in the farm, because "fast and light" is a stated priority.

## What is achievable on Linux, honestly

| Idea | Achievable? | How / limit |
|---|---|---|
| Self-healing user-mode services (MINIX 3 "reincarnation server") | **Yes** | systemd supervision plus on-disk state; services must be restart-safe, and we test it by killing them |
| Isolated drivers | **Partly** | input, USB, file systems (FUSE), Bluetooth, printing in user space; GPU, storage and network drivers stay in the kernel |
| Compositor crash recovery | **Partly** | the panel and Start restart in ≤ 2 s without losing windows; a Wayland compositor crash still ends its client connections, so app windows are lost. Mitigation: keep the compositor small, fuzz protocol handling, and evaluate session-restore helpers. |
| Formal verification (seL4) | **No** (not for Linux) | we use the testing stack above and a small attack surface; verification would need a different kernel |
| Fault-tolerant kernel | **No** | a bad in-kernel driver can panic the machine; mitigated by rollback and a short, tested hardware list |
| Safe updates | **Yes** | A/B slots plus automatic rollback (ARCHITECTURE.md "Update model") |

## Consequences

- Services must be written restart-safe (idempotent start, state on disk, no lost user data);
  this is a review checklist item and a smoke test (kill and assert recovery).
- A **systemd-based QEMU guest image** becomes a near-term prerequisite (supervision, update and
  fault-injection tests all need it); the busybox initramfs stays for fast boot tests.
- Rust enters the toolchain for new parsers and services; DevEx adds `clippy`/`rustfmt` gates
  (CONTRIBUTING.md already outlines them) before the first Rust component lands. Until then the
  parsers stay in C with the sanitizer and fuzz gates.
- Slightly more IPC and process overhead than a monolith; budgeted by the performance criteria.
- Honest messaging: documentation never says "microkernel", "unbreakable" or "verified".

## Alternatives rejected

- **Start a microkernel now:** loses Linux drivers and maturity; years before it runs Wine.
- **Run everything in one process for speed:** one crash takes down the desktop.
- **Out-of-tree kernel drivers for convenience:** breaks the upstream-first rule and the update model.
