# Architecture overview
<!-- SPDX-License-Identifier: MPL-2.0 -->

```mermaid
flowchart TB
  subgraph User["User space"]
    Apps["Windows apps (.exe/.msi)"]
    Shell["WCOS Shell: desktop, taskbar, Start, Explorer, Settings"]
    subgraph Compat["Win32/Win64 layer (Wine-derived)"]
      PE["PE loader / ntdll (PE side)"]
      Unix["ntdll.so / win32u unix side"]
      Srv["wineserver -> object manager service"]
      DX["DXVK / vkd3d-proton (D3D -> Vulkan)"]
    end
    Comp["Compositor + WM (Wayland)"]
  end
  subgraph Kernel["Modified Linux kernel"]
    Sched["processes, threads, VM"]
    NT["ntsync, futex_waitv, binfmt_misc, seccomp/SUD"]
    Drv["drivers: storage, input, net, DRM/KMS"]
  end
  Apps --> PE --> Unix --> Kernel
  Unix <--> Srv
  Unix --> DX --> Drv
  Shell --> Comp --> Drv
  Apps -. windows .-> Comp
```

## Layer responsibilities

| Layer | Responsibility | M1 technology choice |
|---|---|---|
| Kernel | processes/threads/VM, sync primitives Windows semantics need, drivers | Linux stable + WCOS config fragment + small patch queue |
| Object manager | NT objects, handles, waits (M2 moves hot paths into the kernel) | wineserver (M1) + `/dev/ntsync` |
| Compat | PE loading, ntdll, kernel32/user32/gdi32..., registry, COM | Wine fork, PE-format modules |
| Graphics | compositing, window management, KMS, GPU API | wlroots-based compositor; Mesa/Vulkan; Wine Wayland driver |
| Shell | desktop, taskbar, Start, Explorer, Settings | native Wayland clients (layer-shell) |
| Security | boot chain, code signing, sandboxing, built-in security suite | shim + signed kernel/UKI (M1), seccomp/namespaces (M2); suite as supervised user-mode services (see below) |
| Supervision | start, watch and restart user-mode services; boot health check | systemd (units with `Restart=`, `WatchdogSec=`, sandboxing options) |
| Updates | atomic OS updates with automatic rollback | A/B slots + systemd-boot boot counting (see "Update model") |

## Executing a Windows program (M0 path that works today)

1. User runs `./hello_min.exe`; the kernel sees the `MZ` magic.
2. binfmt_misc (registered by init: `:wcos-pe:M::MZ::/bin/wcos-binfmt:`) runs the loader with the
   file path.
3. `wcos-peload` parses and maps the image, applies DIR64 relocations if the preferred base is
   taken, binds imports to its shim table, and calls the entry point with the ms_abi convention.
4. `ExitProcess` unwinds back to the loader, which exits with the Windows exit code.

In M1 the same binfmt_misc hook points at the Wine loader instead; the in-house loader remains a
diagnostic and test tool (import coverage scanning, fuzzing PE parsing).

## Reliability model (Dec 14, 2026)

Decision record: [ADR-0004](adr/0004-reliability-and-fault-isolation.md). Privacy policy:
[ADR-0005](adr/0005-privacy-defaults.md). WCOS is a Linux-based system; it is **not** a
microkernel and nothing here claims formal verification. What we can do is shrink what runs in the
kernel, isolate everything else, restart what fails, test every boundary, and make updates
reversible.

### Component boundaries and interfaces

Each box is a black box with a documented interface; nothing reaches into another component's
files or memory.

```mermaid
flowchart LR
  subgraph T0["Tier 0: kernel (whole-machine failure domain)"]
    K["Linux + wcos.config: sched, VM, ntsync, DRM, storage, net, fanotify/BPF-LSM, nftables"]
  end
  subgraph T1["Tier 1: supervised user-mode services (one failure domain each)"]
    PANEL["wcos-panel / start / desktop"]
    SET["wcos-settingsd (settings store)"]
    SRCH["wcos-search (index + providers)"]
    WS["wineserver (per prefix)"]
    SEC["wcos-secd + wcos-scan workers + firewall mgr"]
    UPD["wcos-updated (A/B, definitions)"]
    COMP["Wayland compositor"]
  end
  subgraph T2["Tier 2: sandboxed apps"]
    WA["Windows apps (Wine, one prefix each)"]
    NA["native apps"]
  end
  SYSD["systemd: supervise, restart, watchdog, boot health"]
  PANEL & SRCH & SEC & UPD & WS & COMP -. supervised by .-> SYSD
  PANEL <--> SET
  PANEL <--> SRCH
  WA <--> WS
  WA --> COMP
  PANEL --> COMP
  T1 --> K
  T2 --> K
```

| Interface | Form | Owner | Rule |
|---|---|---|---|
| Shell ⇄ settings | D-Bus or varlink API plus a validated `settings.toml` schema ([shell spec](../shell/M1_SPEC.md) section 6) | Shell | unknown keys ignored, invalid values fall back to defaults, file fuzzed |
| Shell ⇄ search | provider interface: local index + optional web provider chosen by the user | Shell | web provider absent until chosen |
| Shell ⇄ compositor | Wayland protocols (layer-shell, foreign-toplevel, xdg-activation) | Graphics | any compliant compositor works |
| Apps ⇄ Wine | PE modules + wineserver socket | Compat | upstream Wine ABI |
| Suite broker ⇄ UI/CLI | D-Bus (owner decision, Dec 14, 2026) | Security | broker validates every request |
| Scan engine ⇄ broker | fd passing over a Unix socket, JSON verdicts | Security | worker has no `open`/`exec`/network |
| Updater ⇄ installer slots | signed manifest + slot layout | Installer/Updates | never writes the active slot |

### Fault-isolation tiers and self-healing

| Failure | Blast radius | What happens | Verified by |
|---|---|---|---|
| Windows or native app crashes | that app (tier 2) | shell unaffected; user can restart; per-prefix cgroup limits stop runaway memory/tasks | compat corpus runs; cgroup limit tests |
| wineserver of a prefix dies | apps in that prefix | prefix restarts, apps are told to close cleanly | planned guest test |
| Panel/Start/desktop crashes | the shell UI | systemd restarts within 2 s; open app windows stay (shell M1 criterion 3) | planned guest test; 72 h soak |
| Search indexer or settings daemon crashes | that feature | restart; Start falls back to app-list search; settings read from the file | planned guest test |
| Security worker crashes | one file's verdict | verdict `error` (never `clean`), next file continues | fault-injection tests (quarantine/scan loop done on Dec 14) |
| Firewall manager crashes | none (rules live in the kernel) | restart, re-apply last known good ruleset | planned guest test |
| Compositor crashes | the session's windows | session restart; apps that cannot survive a display reset are lost. Honest limit of Wayland; mitigated by a small, fuzzed compositor | soak tests |
| Kernel panic / driver bug / hang | the machine | watchdog reboot; `pstore` keeps the oops; after 3 failed boots the previous OS slot is booted | QEMU panic injection |
| Bad update | the new slot only | boot health check fails ⇒ automatic rollback (below) | QEMU "corrupt slot B" test |

### Error-handling convention

One rule across languages: **errors are values that must be handled, and a failure must never look
like a success or a finding.** C returns negative errno codes; Rust uses `Result` and `?` with no
`unwrap()` outside tests; C++ (if any) uses `ErrorOr<T>`/`TRY()` in the style of SerenityOS;
Python tools use typed exceptions and exit codes 0 / 1 (findings) / 2 (error). Details and the
review checklist: ADR-0004 decision 5.

### Update model: A/B slots with automatic rollback

1. The disk has two OS slots (A, B) plus shared user data, created by `systemd-repart` at install
   time (Installer M1 already requires an A/B-ready layout).
2. The updater downloads a signed image to the **inactive** slot, verifies signature and hash,
   and writes a boot entry with a try counter (systemd-boot automatic boot assessment: `+3` tries).
   The active slot is never modified.
3. On the next boot the new slot must reach the **health check**: `multi-user` target up, the
   compositor and shell session reached, the settings and security services running, and no
   service in a failed or crash-looping state. Only then does a "bless" step make it permanent.
4. If the health check fails, or the machine hangs or panics, the counter runs out and the boot
   manager falls back to the previous slot automatically; the user sees one plain message and the
   failure reason is stored locally.
5. User data and settings live outside the slots, with schema versioning so an older slot can still
   read what a newer one wrote (settings keys are additive; unknown keys ignored).
6. Updates are never forced to restart the machine during active use (user-chosen restart window).
7. Security definitions update separately (no reboot; signed; slot A/B for definitions with
   rollback, security architecture section 7).

Status: design only. The A/B layout and boot-counting need the systemd-based guest image;
"corrupt slot B ⇒ boots slot A" is the acceptance test (Installer/Updates M2, proposed earlier,
see PROJECT_PLAN "Re-sequenced delivery order").

### Telemetry and diagnostics stance

Off by default, opt-in and itemised; local-only diagnostics; no advertising ID; update checks are
anonymous static fetches, on by default with an easy opt-out (owner decision, Dec 14, 2026); the security suite makes no cloud lookups unless the user opts in
(ADR-0005). Developers get quality data from the app corpus, the test farm, the isolated malware
lab and voluntary reports whose content the user can read before sending.

### SMP and concurrency

Boot tests run with `-smp 4` (QEMU) from now on (smoke asserts all CPUs online), the loader and
services are written thread-safe from the start, and sanitizer builds (ASan/UBSan, later TSan for
threaded components) run in CI. Real-time scanning and Wine's sync paths (ntsync) are the first
heavy users.
