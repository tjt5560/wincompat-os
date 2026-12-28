# Reusing Wine in WCOS
<!-- SPDX-License-Identifier: MPL-2.0 -->

Status: design notes for Compat M1, Dec 14, 2026. Claims about upstream projects describe their
public documentation and source as of late 2025/2026; re-verify version-specific details before
relying on them.

## 1. Why Wine

Wine is a ~30-year clean-room implementation of the Win32 API, licensed **LGPL-2.1-or-later**,
with a large test suite (conformance tests that also run on real Windows). Re-implementing that
surface would cost hundreds of engineer-years. WCOS's job is to *integrate* Wine with a kernel,
compositor, shell, installer and test farm that are built for it, and to upstream fixes.

## 2. License obligations (LGPL-2.1+)

| Obligation | What WCOS does |
|---|---|
| Distribute source of the Wine-derived library, including our modifications | public `compat/wine` tree with full history; source tarball per release on the same server as binaries |
| Keep license notices and copyright headers | never strip headers; `LICENSE` + `COPYING.LIB` shipped in the image under `/usr/share/licenses/wine` |
| Allow users to modify and relink / replace the library | Wine is shipped as shared libraries/PE modules, not statically merged into proprietary code; any WCOS-proprietary component (if ever) links dynamically |
| Modified files must carry notices of change | patch series with "Modified by WCOS" notes + git history |
| No additional restrictions | no DRM or signing scheme that prevents a user from running a rebuilt Wine on their own machine (Secure Boot policy must allow user-enrolled keys — coordinate with Security M1) |
| Combining with GPL kernel | no issue: separate programs communicating via syscalls |

Our own code can be LGPL-2.1+ for anything that might flow upstream into Wine (see
[OPEN_SOURCE.md](../OPEN_SOURCE.md)).

## 3. Architecture we inherit

- **PE-format modules:** since Wine 6/7, most built-in DLLs (ntdll, kernel32, user32, …) are built
  as real PE files with mingw, with a separate Unix-side library (`ntdll.so`, `win32u.so`,
  `winevulkan.so`, …) for host calls. Windows code calls PE ntdll, which enters the Unix side
  through a syscall-like dispatcher. This matters for apps/anti-tamper that inspect DLLs on disk
  and in memory.
- **WoW64 mode:** newer Wine can run 32-bit Windows apps with a 64-bit-only Unix side (thunking in
  the PE layer, like Windows WoW64). This lets WCOS ship without 32-bit Linux libraries. Kernel
  still needs 32-bit code segments (already true on x86-64) and `modify_ldt` for some old apps.
- **wineserver:** a single per-prefix user-space process that implements the NT object manager:
  handles, named objects, processes/threads bookkeeping, synchronisation waits, the registry,
  window-manager state for user32 (message queues, hooks), and file locking. Clients talk to it
  over a Unix socket + shared memory. It is a known throughput bottleneck for sync-heavy apps.
- **Display drivers:** `winex11.drv` (mature) and `winewayland.drv` (newer, improving each
  release). WCOS defaults to Wayland and falls back to X11 via Xwayland per app (AppDB flag).

## 4. wineserver vs. a kernel object manager (Kernel M2 question)

| Approach | Pros | Cons |
|---|---|---|
| Keep wineserver (M1) | zero kernel work, upstream compatible | round-trips for every wait/handle op; single point of contention |
| esync (eventfd) / fsync (futex_waitv) — Proton/wine-staging lineage | big speedups for games; fsync uses a mainline syscall (Linux 5.16+) | semantic gaps vs NT (e.g. some `PulseEvent`/mutant-abandon cases), fd exhaustion (esync) |
| **ntsync** (`/dev/ntsync`, mainline driver, fully enabled in Linux 6.14) | NT-exact semantics for mutexes, semaphores, events and `NtWaitForMultipleObjects` incl. wait-all, in kernel; upstream Wine support landed in 2025 development releases | only sync objects; handles/names still in wineserver |
| Full in-kernel NT object manager + handle tables (WCOS Kernel M2 option) | removes most server round-trips; enables native-like `NtDuplicateObject`, security descriptors on objects | large out-of-tree kernel code, upstream unlikely; must stay ABI-stable for Wine |

**Recommendation:** M1 = wineserver + ntsync (enabled in `wcos.config`; `/dev/ntsync` confirmed
present in the WCOS QEMU boot). Kernel M2 begins with a profiling study of wineserver hot paths on
the corpus; only paths that show > 5% of app wall time are candidates for a kernel object-manager
interface, designed so Wine can use it optionally (fallback to wineserver).

## 5. ntdll and system calls

- Windows code expects to call `ntdll` exports (`NtCreateFile`, …), not raw syscalls; Wine's PE
  ntdll dispatches to the Unix side. A few apps (anti-cheat, DRM, some runtimes) issue **raw
  `syscall` instructions** with Windows syscall numbers. Wine handles those via Linux **Syscall
  User Dispatch** (SUD, Linux 5.11+), which traps syscalls originating outside allowed code ranges.
  Keep SUD enabled in every WCOS kernel.
- WCOS does **not** add Windows syscall numbers to the Linux syscall table: numbers change between
  Windows builds and are undocumented, and a binfmt/personality ABI in the kernel would be a large
  maintenance and legal surface. Revisit only with evidence.

## 6. Learnings to adopt from wine-staging and Proton

| Source | Learning | WCOS action |
|---|---|---|
| wine-staging | large experimental patch set; useful patches eventually go upstream | cherry-pick by need with corpus evidence, never wholesale |
| Proton (Valve) | DXVK (D3D9–11 → Vulkan), vkd3d-proton (D3D12 → Vulkan), fsync, per-game config, wine-mono/FAudio, media foundation work | Graphics/Compat M3 adopt DXVK + vkd3d-proton; per-app config becomes AppDB-driven |
| Proton | container runtime ("Steam Linux Runtime") gives stable host libraries | WCOS controls the whole OS, so pin the library stack per release instead |
| Proton | huge game corpus testing drove quality | Testing M3 (500+ apps per change) |
| CrossOver (CodeWeavers) | commercial model funding upstream Wine work | consider funding/contract upstream maintainers (Governance in OPEN_SOURCE.md) |

## 7. Integration plan (Compat M1 months 1–6)

1. Import Wine stable as a git subtree at `compat/wine`; build WoW64 mode with mingw; add to CI.
2. Point binfmt_misc `:wcos-pe:` at the Wine loader (replacing `wcos-binfmt`); keep the prototype
   for `--coverage`.
3. Prefix management: `wcos-prefix create` seeds registry defaults (locale, fonts, shell folders),
   maps C:, hides Z: by default.
4. Enable ntsync; run Wine conformance tests (`make test` in Wine) on the WCOS kernel in the farm.
5. Wayland driver default + Xwayland fallback; menu/association/tray integration with the shell.
6. Corpus runs; upstream every fix possible.

## 8. Optional Wine attribution mapping

The root-owned launcher configuration `/etc/wcos/launcher.conf` can enable a private mapping file:

```toml
wine_mapping = "/run/wcos/wine-mapping/wine-map.json"
```

`wine_mapping` defaults to an empty string, which disables the writer. Only this trusted configuration
enables it; the calling application cannot set it. The file follows section 10 of
[the event producer contract](../security/EVENT_PRODUCER_CONTRACT.md). The launcher creates the final
directory with mode `0700` if its parent exists, and writes the file with mode `0600`. The directory
and file must belong to root (or to the user running a host test). Symbolic links, hard-linked files,
unsafe permissions, and invalid existing mappings are refused and left unchanged.

The launcher records a process only after observing that it is running Wine, so a process waiting for
or blocked by the launch scan is not attributed. It reads the process ID, start time, and real user ID
from `/proc`, checks them again, and finds the wineserver in its own cgroup. Each observed Wine
descendant in the application's cgroup gets a separate entry for the application that launched it.
Concurrent launchers serialize updates with a lock on the private directory and publish each update
by renaming a new file in that directory.

When a process exits or is observed running a program other than Wine, its entry is closed with
`valid_until`. Closed entries remain available for offline attribution until the file reaches its
limits, when the oldest closed entries are removed. A mapping from a previous boot is replaced.
Mapping errors produce a warning and do not change launch-scan decisions or the application's exit code.

The monitor polls approximately every 0.1 seconds, so very short-lived processes or transitions can be
missed. If the launched process exits while its children continue running, those children keep their
entries until a later mapping update observes that they have exited. If the launcher itself is killed,
a later update likewise closes entries for exited processes.

Host contract: `compat/launcher/tests/test_launcher_wine_mapping_contract.py`. This writer has been
tested on the host with temporary data; it has not been verified with Wine in a guest.
