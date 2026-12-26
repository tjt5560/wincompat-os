# WCOS built-in security suite: architecture
<!-- SPDX-License-Identifier: MPL-2.0 -->

| | |
|---|---|
| Status | Draft design, Dec 14, 2026 (Security & Trust team, new "built-in security suite" scope) |
| Owner | Security & Trust team |
| Related | [security/M1_SPEC.md](../../security/M1_SPEC.md) (M1 spec + M2–M4 roadmap), [KERNEL_CONFIG_PROPOSAL.md](KERNEL_CONFIG_PROPOSAL.md), [PROJECT_PLAN.md](../PROJECT_PLAN.md), [DEPENDENCIES.md](../DEPENDENCIES.md), [CLEAN_ROOM_AND_IP_GUIDELINES.md](../CLEAN_ROOM_AND_IP_GUIDELINES.md) section 13 (security-suite clean-room rules) |
| Prototype | [security/scanner-proto/](../../security/scanner-proto/) (M0 on-demand scanner: YARA + SHA-256, quarantine) |

The suite is a **first-party, original** product comparable in scope to the built-in protection
Windows users expect: real-time protection, firewall, exploit protection, quarantine, definition
updates and a Security Center. It is built only from open-source components we are licensed to
use and from our own code. It copies no vendor product's code, signatures, assets or UI
(section 9).

Working names: **wcos-secd** (privileged broker), **wcos-scan** (engine), **wcos-secctl** (CLI).
The user-facing product name is decided together with the OS name (trademark review).

---

## 1. Overview

```mermaid
flowchart TB
  subgraph UI["User space: unprivileged UI"]
    SC["Security Center<br/>(page in Settings)"]
    CLI["wcos-secctl CLI"]
    NOTIF["Shell notifications / tray status"]
  end

  subgraph BROKER["wcos-secd: minimal privileged broker"]
    POL["Policy and config<br/>(admin, enterprise policy M4)"]
    RT["Real-time dispatcher<br/>(fanotify permission events)"]
    PROC["Process monitor<br/>(BPF-LSM exec/fork/connect)"]
    FW["Firewall manager<br/>(nftables + cgroup BPF)"]
    QUAR["Quarantine store<br/>(root-only, scrambled blobs)"]
    UPD["Update client<br/>(signed definitions, A/B)"]
    WMAP["Wine process map<br/>(PID, prefix, wineserver, PE path)"]
    TEL["Telemetry (opt-in only)"]
  end

  subgraph ENGINE["wcos-scan: unprivileged sandboxed engine pool"]
    SIG["Signature engines<br/>YARA + SHA-256 (ClamAV deferred)"]
    PE["PE-aware parsing<br/>(headers, sections, imports, overlays)"]
    ARC["Archive / installer unpack<br/>(bounded depth and size)"]
    HEUR["Heuristics / ML (M3)"]
    BEH["Behavioural rules"]
  end

  subgraph K["WCOS kernel (Linux 7.3.9 base)"]
    FAN["fanotify<br/>FAN_OPEN_PERM / FAN_OPEN_EXEC_PERM"]
    LSM["BPF-LSM hooks<br/>bprm_check, task_alloc, inode_rename,<br/>socket_connect, file_mprotect"]
    NFT["nftables + cgroup BPF"]
    MIT["Exploit mitigations<br/>ASLR, NX / W^X, CET shadow stack,<br/>seccomp, Landlock"]
    IMA["IMA/EVM appraisal (M3-M4)"]
  end

  subgraph COMPAT["Wine-derived Win32 layer"]
    WINE["Wine processes (Windows apps)"]
    AMSI["AMSI-compatible scan provider<br/>(clean-room, public AMSI docs)"]
    WS["wineserver per prefix"]
  end

  UPDCH["Definition update channel<br/>(Installer/Updates, signed)"]
  CLOUD["Cloud reputation (M4, opt-in)"]

  SC --> |D-Bus| POL
  CLI --> |D-Bus| POL
  POL --> NOTIF
  FAN --> RT
  LSM --> PROC
  RT --> |"scan job: fd + path + PID"| SIG
  PROC --> BEH
  WINE --> AMSI
  AMSI --> |"buffer scan via broker"| SIG
  WS --> WMAP
  SIG --> PE --> ARC
  SIG --> |verdict| RT
  HEUR --> RT
  BEH --> RT
  RT --> |allow / deny| FAN
  RT --> QUAR
  FW --> NFT
  PROC --> FW
  WMAP --> FW
  MIT -.-> POL
  IMA -.-> POL
  UPD <--> UPDCH
  TEL -.-> |opt-in| CLOUD
```

Design rules:

1. **Observe in the kernel, decide in user space.** The kernel reports and enforces; detection
   logic, which must parse hostile files, runs in an unprivileged sandboxed engine.
2. **Least privilege.** Only the broker holds capabilities. The engine runs as a dedicated user
   with no capabilities, seccomp-filtered, in its own namespaces. The UI holds none.
3. **Fail closed (project-owner decision, 2026-12-14).** If the engine dies the broker restarts it.
   While it is down, or when a scan fails or cannot finish, access is *denied* (block on scan
   failure) and the status shows protection as degraded, on consumer and managed systems alike,
   for M1 and all later milestones. The earlier *allow + log + notify* default is superseded.
   Kernel-side timeouts on permission events prevent hangs; a timed-out permission event is
   answered with deny.
4. **One view of both worlds.** Windows apps are Linux processes running Wine; the suite treats
   them as first-class, with PE metadata and the Wine prefix attached (section 4).

## 2. Kernel integration

| Mechanism | Used for | Kernel option(s) | Milestone |
|---|---|---|---|
| **fanotify permission events** (`FAN_CLASS_CONTENT`, `FAN_OPEN_PERM`, `FAN_OPEN_EXEC_PERM`, `FAN_CLOSE_WRITE`) | Real-time scan on open/execute; rescan after writes; allow/deny verdict | `CONFIG_FANOTIFY=y` (present); `CONFIG_FANOTIFY_ACCESS_PERMISSIONS=y` (**missing** in the WCOS kernel build) | M2 |
| **BPF LSM** | Process monitor: exec (`bprm_check_security`: file + argv), fork/clone, exit, `inode_rename`/`inode_unlink` (mass rename = ransomware signal), `socket_connect`/`socket_bind` (per-app network view), `mmap_file`/`file_mprotect` (W^X policy) | `CONFIG_BPF_SYSCALL`, `CONFIG_BPF_JIT`, `CONFIG_BPF_LSM`, `bpf` listed in `CONFIG_LSM` (**all missing**) | M2 monitor, M3 enforcement |
| **audit** | Tamper-evident log of security-relevant syscalls and policy changes; fallback event source | `CONFIG_AUDIT=y` (present in build) | M1 |
| **seccomp** | Sandbox the engine (syscall allow-list); "exploit protection" profiles for native and Wine processes | `CONFIG_SECCOMP_FILTER=y` (in fragment) | M1 engine, M3 apps |
| **Landlock** | Confine the engine's filesystem view; basis of the Security M2 sandboxing milestone; unprivileged app self-sandboxing | `CONFIG_SECURITY_LANDLOCK=y` (**missing**) | M2 |
| **IMA / EVM** | Appraise executables; detect tampering with suite binaries and definitions | `CONFIG_IMA`, `CONFIG_EVM` (**missing**) | M3–M4 |
| **nftables + cgroup BPF** | Inbound/outbound firewall; per-app rules by putting an app's processes in a cgroup and matching on it (`socket cgroupv2`, cgroup-skb programs) | `CONFIG_NF_TABLES=y` (present); cgroup matching needs `CONFIG_CGROUP_BPF` + BPF syscall (**BPF syscall missing**) | M1 nftables, M2 per-app |
| **CET / shadow stack** | Hardware control-flow enforcement for user processes (Intel CET, AMD shadow stacks) | `CONFIG_X86_USER_SHADOW_STACK` (**not set**) | M3 |
| **W^X / NX, ASLR** | No page writable and executable at once unless the app opts in (JIT); address randomization | NX is default on x86-64; `CONFIG_RANDOMIZE_BASE=y` (present). User-space W^X via memory-deny-write-execute (`prctl(PR_SET_MDWE)`) as policy | M1 baseline, M3 policy |
| **Module signing, lockdown, Secure Boot** | Existing Security M1 scope; also keeps unsigned code away from the suite's kernel hooks | `CONFIG_MODULE_SIG`, `CONFIG_SECURITY_LOCKDOWN_LSM` (missing; Security M1) | M1 (M10) |

Kernel work stays **upstream-first**: the suite uses existing kernel facilities and asks the
Kernel team for config options, not out-of-tree patches. Proposed fragment additions are in
[KERNEL_CONFIG_PROPOSAL.md](KERNEL_CONFIG_PROPOSAL.md). `kernel/config/wcos.config` is **not**
edited by this work.

Event-volume control: BPF-LSM programs filter in the kernel (for example only renames under user
data directories, only exec of PE/ELF files) and write to ring buffers, so the broker is not
woken for every syscall.

## 3. Components

| Component | Privilege | Responsibilities |
|---|---|---|
| `wcos-secd` (broker) | root with a minimal capability set (`CAP_SYS_ADMIN` for fanotify marks, `CAP_BPF` + `CAP_PERFMON` for BPF, `CAP_NET_ADMIN` for nftables), others dropped; systemd hardening (`NoNewPrivileges`, `ProtectSystem=strict`) | Owns kernel event sources; dispatches scan jobs; applies verdicts; manages quarantine, firewall rules, updates, policy; exposes the UI API |
| `wcos-scan` (engine pool) | dedicated `wcos-scan` user, no capabilities, seccomp allow-list, user/mount/PID/network namespaces, Landlock; receives files **as file descriptors** and never opens paths itself | Signature matching (YARA and SHA-256; ClamAV deferred, project-owner decision, 2026-12-14), PE-aware checks, bounded archive extraction, heuristics; returns verdicts |
| Definition store | written only by the broker's update client | Two slots (A/B) of signed definition sets; the engine maps the active slot read-only |
| Quarantine store | root-owned `/var/lib/wcos-sec/quarantine`, mode 0700 | Detected files are moved here and stored scrambled/encrypted with metadata so they cannot run by accident; restore/delete through the UI with admin authentication |
| `wcos-secctl` | user | Scriptable CLI: `scan`, `status`, `quarantine list/restore/delete`, `firewall`, `update` |
| Security Center (Settings page) | user session | Status dashboard, scan controls, protection history, firewall and exploit-protection settings, update status, telemetry toggle (off by default). Talks only to the broker |
| Wine-side scan provider | inside Wine processes | AMSI-compatible interface that forwards buffers to the broker (section 4) |

### 3.1 Interfaces

- **Broker API (UI/CLI/Security Center and the Wine scan hook to broker):** D-Bus
  `org.wcos.Security1` (project-owner decision, 2026-12-14). The JSON-over-Unix-socket prototype stays until the
  D-Bus port lands; see the D-Bus migration plan in [ENGINE_BROKER_IPC.md](ENGINE_BROKER_IPC.md).
  The broker never trusts a client-supplied `app_id`: for each `Scan` it derives the app_id from the D-Bus caller's peer pid and `/proc/<pid>/cgroup` (`/wcos.slice/app-<id>.scope`, else `unknown`) and records it in the scan log (ENGINE_BROKER_IPC.md, "Broker-side app_id lookup").
  Methods: `StartScan(kind, paths)`,
  `CancelScan(id)`, `GetStatus()`, `ListDetections()`, `QuarantineAction(id, restore|delete)`,
  `SetFirewallRule(app, direction, action)`, `CheckUpdates()`, `SetTelemetry(bool)`. Polkit
  authorizes admin actions. Signals: `DetectionFound`, `ScanProgress`, `ProtectionStateChanged`.
- **Broker to engine:** Unix socket with length-prefixed messages; file descriptors passed with
  `SCM_RIGHTS`. Request: {job id, fd, display path, origin (realtime / on-demand / amsi /
  installer), process info}. Response: {verdict clean | suspicious | malicious, detections
  [{name, engine, severity}], timings}. If a worker crashes the job is retried once in a fresh
  worker.
- **Verdicts:** `clean`; `suspicious` (notify, do not block by default); `malicious` (block and
  quarantine); `error` / `timeout` (policy-dependent, always logged).

## 4. Compatibility-layer integration (Windows apps)

Windows programs run as Linux processes under Wine, so kernel hooks see them automatically.
What is special:

| Need | Design |
|---|---|
| **Recognise a Windows app** | The broker keeps a **Wine process map**: for each PID, whether it is a Wine process (loader path, or started through the binfmt_misc `MZ` handler), the PE image path (argv and `/proc/PID/maps`), the prefix (`WINEPREFIX`), the wineserver PID for that prefix, and parent/child links. Built from BPF-LSM exec events and refreshed from `/proc`. |
| **Group processes per app** | One Windows app often means several processes (app, helpers, `winedevice.exe`, `services.exe`, wineserver). Per-app firewall rules and behavioural scoring group by prefix + root PE, not by a single PID. Wine infrastructure processes are not blocked in a way that breaks the prefix unless the whole app is quarantined. |
| **Scan before a Windows app runs** | The launcher scans the PE file before it starts Wine. **Programs started by another Windows program, and DLLs, aren't scanned today, and we have no tested fix yet.** The kernel-side hook for M2 is not chosen: `FAN_OPEN_EXEC_PERM` misses these files, because Wine opens them as ordinary files (measured on the test PC's kernel and in our guest, see `docs/compat/SCAN_HOOK.md`); `FAN_OPEN_PERM` covers ordinary opens but fires far more often. Its cost and blocking behaviour still have to be measured in the guest. The design is in `docs/design-notes/DN-0005-scan-on-open.md` (updated Dec 22, 2026). The engine parses the PE header (same clean-room format knowledge as `compat/peloader`), scans sections, resources and overlays, and records anomalies (writable + executable sections, high-entropy packed sections, unusual import sets) as heuristic features, never as the only reason to block in M1–M2. |
| **In-memory and script scanning** | Windows apps and script hosts can call the public **AMSI** API (`AmsiScanBuffer`, `AmsiScanString`) to ask installed protection to scan buffers (scripts, macros, assemblies). We implement an AMSI-compatible provider DLL in the Wine fork from **Microsoft's public AMSI documentation only**, registered as documented for providers. It forwards buffers to the broker; the target IPC is D-Bus (project-owner decision, 2026-12-14), and the
  JSON-over-Unix-socket prototype stays until the port lands. Matching the documented API is interoperability; no Microsoft code is used. Target: provider stub in M2, script hosts in M3. |
| **Installers and archives** | Today the engine unpacks only zip, 7z and cab, also behind a self-extractor. MSI, NSIS and Inno Setup contents aren't inspected; DN-0004 adds a note to the result that says so. The design goal: installers and archives (MSI, NSIS, Inno Setup, self-extracting 7-Zip, zip/7z/cab) are unpacked by the engine under strict limits (depth 5 or less, total expanded size 1 GiB or less, time limit) and each member is scanned. Download folders and removable media get priority. Files written by an installer are scanned on close-write. |
| **Persistence** | Behavioural rules watch writes to autorun locations (Run keys stored in the prefix's `system.reg`/`user.reg`, Startup folders) as persistence signals (M3). |
| **Windows kernel drivers** | Out of scope for M1–M3: WCOS does not load Windows kernel drivers (Drivers M3 plans an "initial Windows driver layer"); revisit then. |

## 5. Detection pipeline

1. **Cache check:** key (device, inode, mtime, ctime, size) gives a cached verdict; if the file
   changed, its SHA-256 is looked up in the hash verdict cache. Known-good hashes of OS files
   from the signed image skip scanning.
2. **Hash signatures:** exact SHA-256 matches for known malware (fast; no false positives for
   exact matches).
3. **Signatures:** YARA rules (engine BSD-3-Clause) plus lightweight SHA-256 signatures
   (project-owner decision, 2026-12-14). ClamAV-format databases through libclamav (GPL-2.0) are deferred and kept
   only as a possible future option; they are not planned (M1 spec section 8).
4. **Format-aware checks:** PE/ELF parsing, archive unpacking.
5. **Heuristics / ML (M3):** static features scored by a model trained on licensed corpora; only
   raises `suspicious` unless other signals agree.
6. **Behaviour (rules in M2, scoring in M3):** process tree, mass file modification or rename
   with rising entropy (ransomware), persistence writes, injection-like `ptrace` /
   `process_vm_writev` / remote memory writes, unexpected outbound connections.
7. **Verdict and action:** allow / notify / block / quarantine; every action is written to the
   local protection history.

## 6. Privilege separation and threat model

The scanner parses attacker-controlled files, so it is the most exposed component.

| Threat | Mitigation |
|---|---|
| Exploit in a parser (archive, PE, signature bytecode) | Engine unprivileged + seccomp allow-list (read/write on passed fds, memory, futex, exit; no `open`, `exec`, network, `ptrace`) + namespaces + Landlock; worker restarted after a crash; parsers fuzzed in CI |
| Malicious or tampered definitions | Definitions signed with an offline key; monotonic versions (no downgrade); verified before activation; test-loaded in a sandbox worker |
| Malware disabling the suite | Tamper protection (M4): suite services protected; binaries and definitions under IMA appraisal or on the immutable image; disabling needs admin authentication and is logged |
| UI or CLI abusing the broker | Broker validates every request; polkit for privileged actions; paths opened with `openat2` and symlink restrictions where relevant |
| Quarantined file executed again | Stored scrambled, non-executable, in a root-only directory |
| Denial of service through scan storms | Per-process rate limits, bounded queues, size limits, timeouts on permission events |

## 7. Update pipeline (definitions)

```text
 build + sign (offline key) --> signed manifest {version, created, min_engine,
        |                                        files[{name, sha256, size}], signature}
        v
 update channel (Installer/Updates team; HTTPS static hosting or mirror)
        |   periodic check (default every 4 h, jittered) + manual "Check for updates"
        v
 update client in wcos-secd:
   download into inactive slot B -> verify signature -> verify hashes
     -> test-load in a sandbox worker -> atomic switch active := B -> keep A for rollback
                                              |
                                 test-load fails, or engine crash loop within N minutes
                                              v
                                   automatic rollback to A + user notification
```

- Prototype status (S6, Dec 14, 2026): manifest format, Ed25519 verification, rollback counter, A/B slots,
  atomic apply and automatic rollback are built; the downloader, schedule and real keys are not.
  Details and open decisions: docs/security/DEFINITIONS_UPDATE.md.
- Kept separate from Installer M2 A/B OS updates (M20) so definitions can change daily without a
  reboot, but uses the same signing and rollback principles.
- Delta updates (M2+) to save bandwidth.
- Offline update from a file for air-gapped machines.
- **Stateless and anonymous (owner priority, [ADR-0005](../adr/0005-privacy-defaults.md)):** the client fetches static signed files with plain `GET`s; the request carries no installation ID, no file hashes and no telemetry (section 12.1).
- **Update checks (project-owner decision, 2026-12-14):** definition and OS update checks are anonymous, on by
  default, with an easy opt-out, and carry no personal data.
- Each third-party feed's licence is recorded (M1 spec section 8).

### 7.1 OS update slots and the Wine runtime (design note, approved by the coordinator 2026-12-15)

Each A/B OS slot's signed UKI embeds the dm-verity root hash of that slot's read-only `/usr`
image (for example `usrhash=` / `roothash=` on the sealed kernel command line), so the UKI
vouches for the whole slot and a tampered slot fails to mount or read. Wine, `wcos-run`, the
broker and the shipped security rules sit inside that verified `/usr` and need no separate
signing step. Writable per-user Wine prefixes can't be signed and stay covered by scan-at-launch
and on-access scanning; a future prefix template ships read-only in `/usr` and is copied out
owned by the app user with mode 0700. Definition updates keep the separate Ed25519-signed A/B
store above, because they change outside OS slot updates. Design only; needs `CONFIG_DM_VERITY`
and a verity image-build step via Kernel later. Details: [M1 spec](../../security/M1_SPEC.md) section 2.

## 8. Performance design

| Technique | Effect |
|---|---|
| Verdict cache by inode/mtime and by SHA-256 | Reopening unchanged files costs a cache lookup |
| Scan on execute and close-write, not on every read | Reading data files stays cheap; executables are always checked before they run |
| Skip known-good OS files (allow-list hashes from the signed image) | Lower boot and app-launch overhead |
| Exclusions (path, extension, process; admin-controlled, logged) | Build trees, VM images and databases can be excluded |
| Idle and scheduled scans at low priority (`ionice` idle, `nice 19`, low cgroup CPU weight) | Full scans do not disturb interactive use |
| Per-file size and time limits; partial, format-aware scanning of very large files | Bounded latency |
| Worker pool sized to cores minus one | Leaves capacity for the UI |
| In-kernel BPF filtering of process events | Low monitoring overhead |

Budgets (targets, measured on the reference laptop; details in the M1/M2 specs): real-time
scanning adds 5% or less to a standard compile workload and 10% or less to app launch time;
engine idle memory 150 MB or less with definitions loaded (M2 target, depends on engine choice).

## 9. Clean-room and IP for the security suite

Full rules: [CLEAN_ROOM_AND_IP_GUIDELINES.md](../CLEAN_ROOM_AND_IP_GUIDELINES.md), section 13.
In short: no code, signatures, rule sets, proprietary detection-name lists, assets, icons,
sounds or UI layouts from Microsoft Defender, Bitdefender or any other security vendor; no
reverse engineering or decompilation of their engines or clients; interoperability only through
public documentation (for example the AMSI API docs); third-party signature feeds only under
their licences and recorded in the SBOM; rules and signatures we ship are written by us or come
from sources whose licence allows redistribution. Generic concepts (a protection status, "Scan
now", a quarantine list) are fine; the visual expression is original.

## 10. Opt-in telemetry design

- **Off by default.** Asked once during first-boot setup in plain language; changeable any time
  in Security Center. No dark patterns.
- **Purpose-limited:** improve detection (false positives and negatives) and reliability.
- **May be sent if opted in:** suite and definition versions, OS version, detection name and
  engine, verdict, file type and size bucket, SHA-256 of a detected file, action taken, crash
  reports of suite components with paths scrubbed. Uploading a quarantined sample needs a
  **separate** consent.
- **Never sent:** file contents without separate consent, file names or paths (they can contain
  personal data), user names, browsing history, document contents.
- **Identifiers:** random installation ID that the user can reset; not derived from hardware IDs.
- **Transparency:** published schema in the repo; a local view showing exactly what was sent;
  documented retention.
- **Legal:** privacy review (for example PIPEDA in Canada, GDPR for EU users) before any
  collection endpoint is enabled.

## 11. Open questions

1. Engine base: **decided (project-owner decision, 2026-12-14)**: YARA plus lightweight SHA-256 signatures.
   ClamAV is deferred and kept only as a possible future option. See M1 spec section 8.
2. IPC: **decided (project-owner decision, 2026-12-14)**: D-Bus for the broker API.
3. Malware-sample handling: **closed (project-owner decision, 2026-12-14)**: no malware-lab budget; tests use only
   EICAR generated at test time and synthetic tests.
4. Definition hosting: our own mirror or upstream feeds directly.
5. Telemetry policy, and whether any cloud reputation lookup is acceptable.

## 12. Privacy by default and reliability (revision of Dec 14, 2026)

Input: the owner's priorities (minimal or no telemetry, strong privacy by default, stability over
flashy features, a security suite that needs no third-party antivirus, no nag screens) and the
reliability principles in [ADR-0004](../adr/0004-reliability-and-fault-isolation.md) and
[ADR-0005](../adr/0005-privacy-defaults.md). Nothing in sections 1–11 is removed; this section
tightens them.

### 12.1 Privacy by default

| Rule | Consequence |
|---|---|
| **No cloud lookups unless the user opts in.** | Detection works fully offline from local signatures/rules. The M4 "cloud reputation" feature stays opt-in, off by default, and is designed so it never sends names, paths or contents (hash lookups only; evaluate prefix-based lookups to limit exposure). |
| **Definition updates send no user data.** | Update = download of a static signed manifest and the files it lists, by plain HTTPS GET from a mirror-able URL. No cookies, no installation or device ID, no hashes of local files, no inventory. The only information implied is the client's IP address to the host, so the channel supports user-chosen mirrors and offline update files. A test asserts the request contains only the method, path and a fixed User-Agent. |
| **Samples never leave the machine without separate consent** (section 10), and with telemetry off the suite makes **zero** unsolicited network connections other than the update fetch (which can itself be turned off). | Enforced by an egress test in the QEMU guest (nftables counters/log on the outbound chain while the suite runs a scan, an update and a quarantine cycle). |
| **No nag, no upsell.** | The Security Center has no advertising, trials, upgrade prompts, "your PC is at risk" scare banners, or bundled third-party products. Notifications are limited to events that need a user decision (a detection, protection turned off, an update that failed twice). A declined opt-in is never re-asked automatically; it stays available in Settings. |
| **Local, inspectable data.** | Protection history, quarantine metadata and diagnostics are local JSON-lines files the user can read, export or delete. |

### 12.2 Supervised user-mode services

Every suite component runs as a supervised user-mode service (tier 1 of ADR-0004), never inside
the kernel except for the kernel features it configures (fanotify, BPF-LSM, nftables).

| Service | Privilege | Supervision (systemd unit properties) | Behaviour when it fails |
|---|---|---|---|
| `wcos-secd` (broker) | small capability set | `Restart=on-failure`, `RestartSec=500ms` (prototype unit; guest check requires the broker back within 2 s, see ENGINE_BROKER_IPC.md), `WatchdogSec=30`, start-rate limit with a degraded state | restarted in about 1 s; state re-read from disk; status shows "restarting" |
| `wcos-scan` worker(s) | none; seccomp + namespaces + Landlock | restarted per crash; a crashed worker's file gets verdict `error`, never `clean` | scan continues with the next file; repeated crash on the same file marks it `unscannable` (a parser-bug signal for the fuzz corpus) |
| firewall manager | `CAP_NET_ADMIN` only | restart + watchdog | the rules already loaded in the kernel keep filtering while the manager restarts; on restart it re-applies the last known good ruleset; a ruleset that fails to load is rolled back automatically |
| definition update client | unprivileged + broker call to activate | timer-driven, `Restart=on-failure` | a crash during download or verification leaves the active slot untouched; a crash loop after activation triggers rollback to the previous slot |

Fail-closed (project-owner decision, 2026-12-14, see [M2_M4_ROADMAP.md](../../security/M2_M4_ROADMAP.md) and
M1 spec section 8, item 7): when the engine is unavailable, or a scan fails or cannot finish,
permission events are **denied** (access blocked) and the status shows protection as degraded,
for M1 and all later milestones. The earlier fail-open recommendation is superseded. Because a
suite fault can then block access, supervision, fast restart and a documented recovery path
(installer media) matter more; recovery must not require turning protection into fail-open.

### 12.3 Testing the boundaries

| Boundary (untrusted input) | Fuzz / property test | Fault injection | State on Dec 14, 2026 |
|---|---|---|---|
| YARA rule files and hash list | `tests/fuzz_rules.py` (seeded, 4,500 inputs per run) | corrupt file ⇒ exit code 2, never a traceback or "detections found" (exit 1) | done; found and fixed a real bug (exit 1 on corrupt rules) |
| PE headers (scanner and `compat/peloader`) | `make -C compat/peloader fuzz` (ASan/UBSan; 1M inputs run once with no findings) and a libFuzzer entry point | truncated and mutated images | done for the loader; the scanner's PE probe is covered through `scan_file` fuzzing |
| Archive unpacker (M1) | bomb limits (depth, size, ratio, members, time) implemented in the Python prototype with seeded mutation fuzzing in `scanner-proto/tests/test_archive.py`; libFuzzer entry point for the production unpacker still to add | truncated, nested, overlapping, lying-size and bomb archives | prototype done (S3 in NEXT_ACTIONS); production port open |
| Broker IPC messages | `tests/fuzz_ipc.py` (seeded loop, atheris when installed): frame parser, verdict validator, service loop; checks no exception, no hang, no fd leak | malformed, oversized, wrong-id and self-contradictory messages (`tests/test_broker.py`) | done for the skeleton (30,000 inputs per run); nightly corpus run not set up |
| Definition manifests, signature and key files | tests/fuzz_manifest.py (seeded loop, atheris when installed): parsers, tampered-manifest and tampered-signature rejection, accepted manifests re-checked against the schema | crash at each apply step, ENOSPC/EIO, tampered files at rest, failed health check (tests/test_definitions.py, 35 tests) | done for the client prototype (S6); policy-file parser not built; real key and hosting open |
| Quarantine store | n/a | `tests/test_fault_injection.py`: ENOSPC/EIO/EACCES at every step; the user's file is never lost. `tests/test_quarantine_hardening.py`: symlink and TOCTOU, id collision, fsync ordering, hostile metadata | the 8 injection tests cover the step ordering but not directory fsync, id collisions or hostile records, which the review found and 23 new tests now cover; power-loss (real crash) testing is not done |
| Service crash and restart | n/a | kill each service in a systemd QEMU guest, assert restart within 2 s and no lost state | planned; needs the systemd guest image (NEXT_ACTIONS) |

C components (engine glue, unpackers) are built with ASan/UBSan in CI; parsers prefer a
memory-safe language (M1 spec section 3). Fuzzers run on every change for a short seeded budget
and nightly for longer with a persistent corpus.

### 12.4 Honest limits

The suite reduces risk; it does not make the system invulnerable. A kernel bug can still defeat
user-mode protections (we are not a microkernel, ADR-0004). Signature-only detection misses new
malware until M2–M3. Privacy rules limit what we can measure, so detection quality is measured
with EICAR generated at test time and synthetic tests; there is no malware-lab budget
(project-owner decision, 2026-12-14), so real-malware detection rates cannot be measured for now.
