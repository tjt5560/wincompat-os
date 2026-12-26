# Engine / broker split and IPC (skeleton, protocol v1)
<!-- SPDX-License-Identifier: MPL-2.0 -->

Status: working skeleton, Dec 14, 2026 (NEXT_ACTIONS S2 / S5). Code: `security/scanner-proto/`
(`wcos_broker.py`, `engine_worker.py`, `ipc.py`, `sandbox.py`); tests: `tests/test_broker.py` (31 tests).
It implements the privilege separation in [SECURITY_SUITE_ARCHITECTURE.md](SECURITY_SUITE_ARCHITECTURE.md)
for the on-demand scanner. It is a skeleton: see "What is not done".

## Roles

| Process | Runs as | May | May not |
|---|---|---|---|
| **Broker** (`wcos_broker.py`) | the service account (root or a dedicated user in the real system) | open files, hand an open read-only fd to the engine, validate the engine's reply, quarantine, restore, delete, talk to UI clients, restart the engine | parse untrusted file formats |
| **Engine worker** (`engine_worker.py`) | child of the broker, sandboxed | read the fd it is given, run YARA / SHA-256 / archive unpacking, answer on its socket | open any path, create sockets, exec, fork, write files, change identity, quarantine anything |
| **UI / CLI client** | the user | ask the broker to scan (by passing an fd) | anything privileged directly |

Everything that parses attacker-controlled bytes (PE headers, archives, YARA matching) is in the engine.
Everything that changes the system (quarantine, restore, delete, policy) is in the broker. The
broker never trusts the engine: its reply is rebuilt field by field (`validate_result`).

## Transport and framing

AF_UNIX `SOCK_STREAM`. Engine: a `socketpair` created by the broker and inherited by the worker as
fd N (`--fd N`); the worker's environment is scrubbed to `PATH`, `LANG`, `PYTHONDONTWRITEBYTECODE`
(no inherited secrets). UI clients: a named socket created mode 0600 in a 0700 directory; the broker
checks `SO_PEERCRED` against an allow-list of uids and silently closes other peers.

Each message: 4-byte big-endian length N (1 ≤ N ≤ 1 MiB), then N bytes of UTF-8 JSON (one object).
File descriptors travel as `SCM_RIGHTS` with the message. The receiver declares the fd counts it
accepts; any other count is a protocol error and every received fd is closed. Violations drop the
connection (engine side: the worker exits and the broker starts a fresh one).

Every request: `{"v":1,"id":<int>,"op":"..."}`. Every reply: `{"v":1,"id":<same>,"ok":true|false, ...}`;
failures carry `"error":{"code","message"}`. A reply whose `id` does not match is a protocol error.

## Operations

Broker to engine:

| op | fds | request fields | reply |
|---|---|---|---|
| (engine start) | 0 | engine to broker first: `{"op":"hello","ok":true,"pid","sandbox":{...},"engines":[...]}` | broker refuses an engine whose sandbox lacks `rlimits`, `no_new_privs` or `seccomp` |
| `scan` | 1 (read-only regular file) | `name` (label only) | `result`: the verdict object of [VERDICT_FORMAT.md](../../security/scanner-proto/VERDICT_FORMAT.md) |
| `quit` | 0 | | `ok` |
| `probe` | 0 | `name` | sandbox self-tests; **refused unless the broker started the worker with `--test-probes`** (tests only) |

Client to broker (`wcos_broker.py serve`):

| op | fds | notes |
|---|---|---|
| `ping` | 0 | `pong`, engine sandbox status, restart count (feeds the Security Center protection status) |
| `scan` | 1 | the client proves it can read the file by passing it; works for any allow-listed uid |
| `scan_path` | 0 | broker opens the path (`O_NOFOLLOW`, regular files only, never blocks on FIFOs); only for the broker's own uid, to avoid a confused deputy; optional `quarantine` |
| `quarantine_list` | 0 | broker's own uid only |

## Sandbox layers (`sandbox.py`, reported in `hello.sandbox`)

`rlimits` (address space 4 GiB, CPU, 32 fds, file size 0, no core), `net_ns` (empty network
namespace: `unshare(CLONE_NEWNET)` first while still root, else the user-namespace fallback after the uid drop),
`uid_dropped` (started as root, or with CAP_SETUID),
`no_new_privs`, `seccomp` (BPF with an architecture check; x86-64 only). Converted to an
**allow-list** (default `EPERM`) on Dec 17, 2026: only the small set of syscalls the warmed-up worker
needs (`sandbox.ALLOWED`: I/O on already-open fds, memory management, signal handlers, clocks/sleep,
pid/uid queries, `futex`, `getrandom`, `exit`/`exit_group`) plus two argument-filtered rules are
permitted. Every other syscall — including all path-taking calls (even metadata-only ones like `stat`,
`lstat`, `newfstatat`, `statx`, `access`, `readlink`, `getxattr`), socket creation, `exec`, `fork`/`clone`,
`ptrace`, pidfds, mounts, namespaces, `bpf`, `io_uring`, module/key calls, identity changes, `memfd`,
and any unknown or future syscall — returns `EPERM`. Rules and a warm-up scan are loaded before the
filter goes on, so the worker never needs to open a file later.

Argument rules: **ioctl** allows only a small set of read-only tty/queue queries and fd flags
(`sandbox.ALLOWED_IOCTLS`: `TCGETS`, `TIOCOUTQ`, `TIOCGWINSZ`, `FIONREAD`, `FIONBIO`, `FIOCLEX`,
`FIONCLEX`); every other ioctl, including `TIOCSTI`, `TIOCLINUX` and `TCSETS`, gets `EPERM` (low 32
bits of `args[1]` compared, as the kernel does). **Signals:** `kill`, `tgkill`, `rt_sigqueueinfo` and
`rt_tgsigqueueinfo` work only on the worker's own pid (so `os.abort()` still crashes it cleanly); pid 0,
-1 and every other process of the same uid get `EPERM`. Tests: `tests/test_seccomp_filter.py` runs the
program through a BPF interpreter across the entire 0..512 syscall table plus high-bit ioctl and pid
edge cases; the live probes (`open_read`, `open_write`, `socket`, `exec`, `fork`, `unlink`, `mkdir`,
`stat`, `readlink`, `tiocsti`, `tcsets`, `kill_parent`, `pidfd_open`, `kill_self`) in
`tests/test_broker.py` verify the kernel's answer.

### Threads, Landlock TSYNC and `io_uring` (Dec 21, 2026)

**Rule 1: apply the sandbox while the process has one thread.** Our seccomp call (`prctl`), `no_new_privs` and
`unshare` cover only the calling thread and what it creates later. An older thread would stay outside.
`sandbox.apply()` now counts `/proc/self/task` first and raises `SandboxError` if there is more than one thread
or it cannot tell, so the worker exits 4 and the broker does not scan. A worker that must have threads first
would need `SECCOMP_FILTER_FLAG_TSYNC`, and Landlock's own flag below.

**Rule 2: if Landlock is added** (nothing here uses it yet), call `landlock_restrict_self` while single-threaded,
or pass `LANDLOCK_RESTRICT_SELF_TSYNC` and treat an ABI below 8 as a failed sandbox. Do not drop the flag and
continue, unless the process is known to have one thread.

**Rule 3: never let an `io_uring` ring cross the broker/engine boundary**, in either direction. Work submitted to
a ring can run with credentials saved on it, including a Landlock domain: those of the ring's creator with
`IORING_SETUP_SQPOLL`, or those of whoever registered a personality. A sandboxed process that can submit to
someone else's ring can therefore borrow their access. If a process ever needs its own ring, restrict it first
and create the ring afterwards, because later restrictions do not update saved credentials.

What was checked, and where:

| Claim | Source | In 7.3.9 (what we ship)? |
|---|---|---|
| Without TSYNC only the calling thread is restricted; TSYNC needs ABI 8 | `Documentation/userspace-api/landlock.rst`; the ABI is 11 in `security/landlock/syscalls.c` | yes |
| TSYNC holds `exec_update_lock` while it waits for the other threads | `security/landlock/tsync.c` | yes, and still in the 7.4 tag |
| TSYNC no longer takes that lock | mainline commit `a739eede4a0a`, after 7.4 | no |
| SQPOLL and personalities use saved credentials | `io_uring/sqpoll.c`, `io_uring/register.c`, `io_uring/io_uring.c` | yes |
| The kernel's own warning about sharing rings | documentation in the [Landlock pull request for 7.5-rc1](https://lkml.iu.edu/2612.2/10652.html), tag commit `72f1b2f6248c`; not yet in mainline when checked on Dec 21 | no, but the behaviour it describes is |
| A ring cannot be sent over a Unix socket (`EINVAL`) | `net/core/scm.c` | yes |

The `exec_update_lock` change does not affect us today, because we use neither Landlock nor TSYNC.

What our code relies on, with its test:

- one thread when the sandbox goes on: `SingleThreadTests` in `tests/test_sandbox_drop.py`, including a real
  worker with a second thread;
- the worker starts with only stdin, stdout, stderr and its socket, even if the broker holds an inheritable fd,
  and has one thread once running: `tests/test_broker.py`;
- all three `io_uring` calls return `EPERM` in the live worker: `tests/test_broker.py`;
- a real ring is refused as a scan fd by the broker and by the worker's own check: `tests/test_broker.py`
  (skipped where the host has no `io_uring`).

These ran on the build box's 6.12 kernel, not yet on 7.3.9 in the guest.

### Order and diagnostics of the privilege drop (Dec 15, 2026)

Order inside `sandbox.apply()`: (1) `unshare(CLONE_NEWNET)` while still root (it needs CAP_SYS_ADMIN, which the
drop removes); (2) rlimits; (3) `setgroups([])`, `setgid`, `setuid` in the starting user namespace, then proof:
real/effective/saved ids all equal the target, `setuid(0)` is refused, no capabilities left; (4) only if step 1
failed: `unshare(CLONE_NEWUSER|CLONE_NEWNET)` after the drop (no capability needed), `setgroups=deny` and
`gid_map`/`uid_map` written, capabilities cleared with `capset`; (5) `no_new_privs`, seccomp. Any failure of
step 3 raises `SandboxError`: the worker sends `hello ok=false` with the reason and exits with status 4, and the
broker logs `engine start failed`. The system-bus service passes `--require-uid-drop`, so a worker that is not
root and has no CAP_SETUID also fails instead of running as whatever uid it got.

The worker writes up to three `sandbox: ...` lines to stderr (logged as `wcos-broker: engine[pid] stderr:`) when
anything fails, and the same data is in `hello.sandbox.diag`: ruid/euid/suid and rgid/egid/sgid before and
after, CapEff/CapBnd, PPid, `/proc/self/cgroup` (which unit the worker is in), `/proc/self/uid_map`, inherited
NoNewPrivs/Seccomp, the active LSM list and whether SafeSetID has a policy directory, which unshare path was taken
and the errno of the first one that failed, and the errno of the failing id step.

### Why the unit has no `User=` (Dec 15, 2026, slot 3 run 3)

In the guest the engine's `setuid(65534)` failed with EPERM. The worker's own diagnostics showed
`CapEff=000001f3fdfeff7f` against `CapBnd=000001f3fdfeffff`: only CAP_SETUID (bit 7) was missing, before the worker
did anything. Cause, from systemd 257.13's `src/core/exec-invoke.c` (the version in the image): when a unit sets
`User=` (even `User=root`), uses any seccomp-based option (`MemoryDenyWriteExecute`, `RestrictNamespaces`, ...)
and has no `SystemCallFilter`, systemd sets `keep_seccomp_privileges` and, after switching user, calls
`drop_capability(CAP_SETUID)`, which clears the bit from the inheritable, permitted and effective sets. The bounding
set keeps it, but `NoNewPrivileges=yes` makes the kernel cap the exec's permitted set at the old one, so the
service's `python3` never gets it back: a permanent drop (CapPrm lacks bit 7 as well), not a lowered effective set.
`systemd-run` sets no `User=`, so the bisection never hit it. The fix is to leave `User=` out (a system service
runs as root anyway). `NoNewPrivileges` and the other hardening are unchanged. The conclusion comes from reading
the source plus the guest's capability masks; it was reproduced offline for the kernel half and for the fail-closed
behaviour (`tests/test_broker_caps.py`, in a user namespace), not yet in the guest.

The broker logs one `CAPS euid=... CapInh=... CapPrm=... CapEff=... CapBnd=... CapAmb=... CAP_SETUID=yes|no ...` line
at start (plus `CAPS WARNING` when it is root without CAP_SETUID, CAP_SETGID or CAP_SYS_ADMIN), and the worker's
`sandbox: before=... caps=...` line carries the same five sets. CapPrm lacking a bit that CapBnd has means it was
dropped for good; CapEff lacking a bit that CapPrm has means it was only lowered.

A least-privilege follow-up, not done because it cannot be tested without a guest boot: a `CapabilityBoundingSet=`
of exactly what the broker needs (CAP_SETUID, CAP_SETGID, CAP_SYS_ADMIN for the network namespace, plus whatever
the quarantine and definitions code needs as root).

## Fail closed

| Situation | Verdict | `reason_code` |
|---|---|---|
| engine crashes mid-scan | `unscannable` | `engine_crash` (worker restarted; the same file is not retried) |
| engine does not answer within the timeout (90 s) | `unscannable`, worker killed | `engine_timeout` |
| garbled, oversized, mismatched or self-contradictory reply | `unscannable` | `engine_protocol` |
| engine reports an internal error | `unscannable` | `engine_error` |
| sandbox incomplete, rules unreadable, worker will not start | no scan, exit 2 | (BrokerError) |
| file replaced between scan and quarantine | verdict kept, not quarantined | `quarantine_error` |

The worker is recycled after 500 requests. A file that kills the engine gets no second attempt.

## What is not done (honest list)

- seccomp is now an x86-64 allow-list (default `EPERM`, converted Dec 17, 2026) and verified live on the
  Debian trixie (glibc 2.41) box; live guest-image verification waits for the next `wcos-systemd.img`
  rebuild. x86-64 only.
- Dropping to a dedicated uid needs the broker to run as root; this box has no root, so
  `uid_dropped` is false here; the drop order and failure paths are tested offline with a fake kernel
  (`tests/test_sandbox_drop.py`). In the guest the drop failed with EPERM at `setuid` on Dec 15 (slot 3);
  the cause was found by reading systemd's source and is described in "Why the unit has no `User=`"; the next
  guest boot should show `CAPS ... CAP_SETUID=yes` and the engine starting. Landlock and a mount/PID namespace are not applied yet
  (Landlock needs the kernel option in [KERNEL_CONFIG_PROPOSAL.md](KERNEL_CONFIG_PROPOSAL.md)).
- Systemd unit and bus activation: written on Dec 15, 2026 (see "Service unit and bus activation"); not yet
  installed or run in the guest image.
- One engine, requests handled one at a time; no pool, no priorities, no per-user rate limit.
- Quarantine still works by path with an inode/size/mtime check. Closing the remaining
  window needs a quarantine API that works on the scanned fd (open item with the quarantine fixes).
- The client wire format is JSON over a Unix socket. **Decided (project-owner decision, 2026-12-14):** security IPC
  is D-Bus. The broker side of the D-Bus port exists for `Scan` and `ScanPath` (see "D-Bus front"
  below); the CLI, the Security Center and the launcher still have to move over, so this JSON
  prototype stays until they have.

## D-Bus migration plan

Status on Dec 15, 2026: the broker's D-Bus front for the scan-hook interface is implemented
(`wcos_dbus.py`, see "D-Bus front" below). The JSON-over-Unix-socket service stays beside it until
every client has moved. Items below that the front does not cover yet (`Ping`, `QuarantineList`,
polkit admin methods) are still plan only.

- **Scope:** the client-to-broker API used by the CLI, the Security Center and the Wine scan hook
  (today `ping`, `scan`, `scan_path`, `quarantine_list`). The private broker-to-engine channel
  (socketpair, inherited fd) is internal to the suite and can stay a Unix socket; it is not a
  public security IPC.
- **Names:** bus name `org.wcos.Security1`, interface `org.wcos.Security1`, object path
  `/org/wcos/Security1` (working names, as in the architecture doc). One method per current op
  (`Ping`, `Scan`, `ScanPath`, `QuarantineList`), plus the methods and signals listed in the
  architecture doc section 3.1 as they are added.
- **File descriptors:** files and buffers travel as the D-Bus `UNIX_FD` type (`h`), which the bus
  passes like `SCM_RIGHTS`. `Scan` takes one read-only fd, as today; the Wine scan hook passes a
  buffer as a sealed memfd. The receiver checks the fd count and that the fd is a regular file
  (or memfd), and closes every fd it does not use.
- **System bus vs dedicated bus:** default plan is the system bus, which fits systemd activation
  and polkit for admin actions. A dedicated `wcos-security` bus is the fallback if fd passing or
  policy isolation on the system bus turns out to be a problem (for example bus policy limits on
  passed fds). Decide during the port, with the kernel/image owner if a bus daemon config changes.
- **Peer-credential checks:** keep today's rule. The broker reads the caller's uid/pid from the bus
  (`GetConnectionUnixUser` / `GetConnectionCredentials`, backed by `SO_PEERCRED`) and applies the
  same allow-list. `ScanPath` and `QuarantineList` stay limited to the broker's own uid; other
  callers must pass an fd, which proves they can read the file (no confused deputy).
- **Policy file:** a D-Bus policy file for `org.wcos.Security1`: only the broker's user may own the
  name; clients may call the scan methods; admin actions (quarantine restore/delete, firewall
  changes, disabling protection) need polkit authorization. Default deny for anything not listed.
- **Same fail-closed semantics:** if the broker is not on the bus, a call times out, or the reply
  is malformed, the caller treats the result as a failed scan and blocks (project-owner decision, 2026-12-14: block on
  scan failure). The Wine scan hook does the same. Engine crash, timeout, protocol and internal
  errors keep the verdicts and reason codes in the "Fail closed" table above.
- **Same fields and limits:** keep the v1 verdict fields ([VERDICT_FORMAT.md](../../security/scanner-proto/VERDICT_FORMAT.md)),
  the request id, `ok` and `error{code,message}` semantics, the 1 MiB message limit, and the
  fd-count rules. Oversized messages are rejected before parsing.
- **Tests to port:** `tests/test_broker.py` (peer-credential allow-list, fd passing, crash, hang and
  garbage replies fail closed, restart), `tests/fuzz_ipc.py` (message parsing; add a D-Bus message
  parser target or fuzz method arguments), and the exit-code tests in
  `tests/test_quarantine_hardening.py`. Add tests for bus policy denial, a missing broker
  (fail closed), and fd leaks. The JSON transport tests stay until the prototype is retired.
- **Order:** broker D-Bus service beside the JSON socket, then CLI, then Security Center, then the
  Wine scan hook (designed with the compat layer owner); remove the JSON socket only after all
  clients use D-Bus and the smoke suite covers it.

## Agreed scan-hook interface (2026-12-15)

Interface agreed with Compat on Dec 15, 2026. Details and the launcher order are in
[docs/compat/SCAN_HOOK.md](../compat/SCAN_HOOK.md). The broker side is implemented in
`security/scanner-proto/wcos_dbus.py` (see "D-Bus front" below); the launcher's client is Compat's
and not written yet. Where this section differs from the migration plan above, this section wins.

- **Bus:** `org.wcos.Security1` on the **system bus**. A dedicated bus is only a fallback, under the same name
  `org.wcos.Security1`. Interface `org.wcos.Security1`, object path `/org/wcos/Security1`.
- **`Scan`:** `Scan(h fd, a{sv} context)` returns an `a{sv}` verdict.
  - `context` keys are allow-listed to `app_id`, `exe_path` and `purpose`; unknown keys are
    ignored. `exe_path` is a label only and is never opened by the broker.
  - The fd is read-only, opened with `O_RDONLY|O_NOFOLLOW`. The hook re-stats dev, ino, size and
    mtime_ns just before "go"; any change blocks. M2 adds a fanotify
    check; which event is open (see SECURITY_SUITE_ARCHITECTURE.md section 4).
- **Verdict dict:** required keys `verdict` (s), `sha256` (s), `detections` (as),
  `defs_version` (s) and `reason_code` (s, may be empty). Clients ignore unknown keys. A missing
  required key, a wrong type or an unknown `verdict` value is malformed and blocks. Only `clean`
  allows the launch.
- **`skipped`** blocks for exec targets.
- **`ScanPath`** is limited to the broker's own uid.
- **Degraded state:** signal `Degraded(s reason)` plus a read-only `State` property (`ok` or
  `degraded`). `degraded` blocks; an unreadable `State` blocks.
- **Blocked launch:** exit code 126 with `wcos-run: blocked: <file>: <reason>`.
- **Cache:** the broker owns the verdict cache. The hook keeps no cache between launches and may
  only dedupe within one launch.
- **Bus policy:** the `wcos-app` uid and group may call `Scan` and read properties; `ScanPath` and
  admin methods are denied to them; default deny otherwise. The broker checks peer credentials on
  every call.
- **Timeouts:** client timeout 30 s. On `Busy`, retry once after 500 ms. A timeout, `Busy` after the
  retry, or `EngineUnavailable` blocks.
- **Test-only launcher switch:** `use_gate=false` is honored only with an explicit test switch
  (for example `WCOS_TEST_MODE=1` plus a test policy); anywhere else it is refused with exit 126.

### Coordinator interim positions (pending the project owner)

- **Expired definitions:** warn and keep scanning; they do not block (see
  [DEFINITIONS_UPDATE.md](DEFINITIONS_UPDATE.md) section 6).
- **Sample upload:** no sample upload at all.

## Start order and NotReady (Dec 15, 2026)

The broker used to load the engine and only then claim `org.wcos.Security1`. With the systemd unit
(`Type=dbus`, `RestartSec=500ms`) that put the whole engine start between a restart and "the unit is active":
4320 ms in the first guest run of the restart check on software emulation. `serve` now starts the engine
load on the worker thread first (so it runs in parallel with the bus setup), claims the bus name as early as
possible and does not wait for the engine.

- **Hard rule:** until the engine has loaded, `Scan` and `ScanPath` never get a verdict. The call waits for
  the load for at most `ready_wait` seconds (config key, default 20 s, below the client's 30 s; `0` = answer at
  once) and then gets the error `org.wcos.Security1.Error.NotReady`. Callers block on it (fail closed); a
  caller may retry. More than `max_pending` waiting scans get `Busy`. A call that waited and then finds the
  load finished is scanned normally.
- **A failed load** (the engine refuses to start, or cannot be spawned) sets `State` to `degraded`, sends
  `Degraded`, wakes the waiting scans, and the normal path then retries the engine start: a scan gets the
  engine's real verdict if the retry works and `EngineUnavailable` if it does not. It is never `clean` by default.
- **`State` stays `ok` while the engine loads.** The launcher client reads `State` first and blocks on any
  value other than `ok`, so a new value would turn the wait into a blocked launch. The gate is in `Scan` and
  `ScanPath`, not in `State`. There is no new property.
- **Journal (one line each, stderr of the unit):**
  `wcos-broker: BUS-NAME owned ms=<n> engine=loading` and `wcos-broker: ENGINE ready ms=<n>` (or
  `ENGINE load failed ms=<n> state=<s>`), with `ms` counted from the first line of `wcos_dbus.py`. Every Scan
  that is refused with NotReady still writes its `SCAN` record, with `outcome=not_ready` (ScanPath: `app_id=unknown
  reason=scanpath`). `READY state=<s> defs_version=<v>` on stdout keeps meaning "the engine load has finished".
- **Test-only knobs** (read in `serve` only; capped at 60000 ms; announced by `wcos-broker: TEST-HOOK
  engine_delay_ms=<n> ready_wait_ms=<n>`; a bad value is ignored and logged): `WCOS_BROKER_TEST_ENGINE_DELAY_MS` sleeps
  before the engine load, `WCOS_BROKER_TEST_READY_WAIT_MS` replaces `ready_wait`. Nothing in the installed unit sets
  them. The slot-3 check sets them through a transient drop-in under `/run/systemd/system` and removes it, which
  makes the "scan during the load" case deterministic.
- **Clients:** `compat/launcher/wcos_scan.py` maps unknown error names to "scan failed". A reason text for
  `NotReady` ("scan engine starting") would be an improvement; that file is Compat's.

## D-Bus front (implemented, Dec 15, 2026)

The versioned agreement for callers and for the image is the contract
[security-broker](../contracts/security-broker.md); this section explains the implementation.

`security/scanner-proto/wcos_dbus.py` serves the agreed interface above. It is additive: the engine is the same
sandboxed `engine_worker.py` child as in the JSON prototype, reached over the private socketpair, which
never appears on any bus.

- **Library:** `python3-dbus-next` (Debian package; 0.2.3 on the build box), asyncio API with
  `negotiate_unix_fd`. `python3-gi` also works on the box but is not used. **Request for Kernel:** the guest
  image needs `python3-dbus-next` and `dbus-daemon`, plus the policy file below. Nothing was installed
  with pip.
- **Run:** `wcos_dbus.py serve [--system | --address ADDR] [--config FILE]`. Prints
  `READY state=<state> defs_version=<v>` once it owns the name. SIGHUP reloads the definitions (new
  engine, cache dropped, `DefinitionsChanged` sent); SIGTERM stops it. The systemd unit is described in "Service unit and bus activation".
- **Config (JSON, strict: unknown keys and wrong types are errors):** `allow_uids`, `allow_gids` (callers
  allowed to `Scan` and read properties), `broker_uid` (the uid allowed to call `ScanPath`; default the
  broker's own euid; tests set another uid to check the denial), `max_file_size` (default 256 MiB),
  `max_pending` (8), `queue_timeout` (5 s), `ready_wait` (20 s, how long a scan waits for the engine to load), `engine_timeout` (20 s, below the client's 30 s),
  `cache_entries` (4096), `rules`, `hashes`, `defs_version`. Example: `dbus/broker.example.json`.
- **Peer credentials:** on every call (including property reads) the broker asks the bus daemon for
  `GetConnectionCredentials(sender)` (backed by `SO_PEERCRED`). Allowed: the broker uid, a uid in
  `allow_uids`, or any group in `allow_gids`. Anything else, or missing credentials, gets
  `AccessDenied`. `ScanPath` additionally requires the broker uid.
- **Received fds:** `fstat`; must be a regular file opened for reading (not `O_WRONLY`, not `O_PATH`),
  otherwise `BadFd`; over `max_file_size` gives `TooLarge`. The broker reads the fd with `pread`
  (the caller's offset is untouched) into a sealed memfd while hashing it, and hands the engine the
  memfd, so the engine scans exactly the bytes that were hashed. No path is ever opened for `Scan`.
  Every received fd is closed after the call, including extra fds and fds attached to messages the
  broker does not handle. A file that changes while it is read gives `unscannable`/`file_changed`.
- **Verdict:** the required keys, mapped from VERDICT_FORMAT v1. `sha256` is the broker's own hash;
  `detections` are `engine:name` strings (`engine:name in member` for archive members). Extra keys:
  `reason` (s), `size` (t), `cached` (b). Clients ignore unknown keys.
- **Errors:** `Busy` when `max_pending` scans are running or queued; `Timeout` when a scan waited longer
  than `queue_timeout` for the engine; `EngineUnavailable` when the engine cannot be (re)started;
  `NotReady` when the engine is still loading after `ready_wait` seconds (see "Start order and NotReady"). Bad
  arguments get `org.freedesktop.DBus.Error.InvalidArgs`; internal errors get a generic
  `org.freedesktop.DBus.Error.Failed` with no traceback.
- **Fail closed:** a Scan or ScanPath that arrives while the engine is still loading never gets a verdict
  (see "Start order and NotReady"); engine crash, hang and protocol errors give `unscannable` with the codes in "Fail closed"
  above, never `clean`, and are not cached. An engine that cannot start sets `State` to `degraded`,
  sends `Degraded(reason)` and `PropertiesChanged`, drops the cache and answers `EngineUnavailable`. The
  next proper engine answer sets `State` back to `ok`.
- **Cache:** in memory, LRU, keyed by (dev, ino, mtime_ns, size, sha256, defs_version); only `clean` and
  `malicious`. Dropped on `DefinitionsChanged`, on `degraded` and on restart.
- **Policy file:** `security/scanner-proto/dbus/org.wcos.Security1.conf`, to be installed as
  `/usr/share/dbus-1/system.d/org.wcos.Security1.conf`. Default deny; root owns the name and may call
  everything; the `wcos-app` user and group may call only `Scan` and `Properties.Get`/`GetAll`. The test
  runs a real `dbus-daemon` with this file, with the test account standing in for `wcos-app`, and checks
  that `ScanPath`, `Set` and `Introspect` are refused by the daemon and that the account cannot own the name.
- **dbus-next quirk:** 0.2.3 shuts the socket down on `disconnect()` but never closes it; `close_bus()` in
  `wcos_dbus.py` closes it, so long-lived processes do not leak one fd per connection.
- **Tests:** `tests/test_dbus_broker.py` (26 tests, about 4 s, private `dbus-daemon`; skips without
  `dbus-daemon` or `python3-dbus-next`). Marker `dbus_broker OK` in `tests/smoke.sh`.
- **Not done:** not run on the real system bus or in the guest (no root on the build box);
  `ScanPath` options are ignored (no quarantine over D-Bus yet); no `Ping`/`QuarantineList`, no polkit
  admin methods; definition updates (`wcos_defs.py apply`) do not signal the broker yet (SIGHUP does);
  the systemd unit and bus activation file are in "Service unit and bus activation" (not yet run in the guest).

**SIGHUP re-reads `broker.json` (Dec 16, 2026).** `systemctl reload` (SIGHUP) now re-reads the `--config` file
before restarting the engine, so a changed allow-list, limit, rules path or cache size takes effect without a
restart. The file is read strictly: a regular file only, at most 64 KiB, UTF-8, no
duplicate keys, and the usual unknown-key and type checks. If it is missing, unreadable or invalid, the reload
is rejected and the previous config stays exactly as it was (fail closed), and the definitions are still
reloaded. Without `--config` there is nothing to re-read. The log line gains `config=reloaded changed=<keys>`,
`config=rejected kept=previous reason=<why>` or `config=unchanged`. Tests: `tests/test_config_reload.py`.

## Broker-side app_id lookup (Dec 15, 2026)

Design agreed in the build room. The broker does **not** trust an `app_id` sent by a client. For every
`Scan` call it derives the app_id itself from the caller's cgroup. Code: the "broker-side app_id lookup"
part of `security/scanner-proto/wcos_dbus.py` (`lookup_app_id(pid, proc_root)`, a pure function whose
`proc_root` parameter lets tests use fake `/proc` trees). It is kept in `wcos_dbus.py` because
`kernel/boot/install-security.sh` installs a fixed list of modules; a new module would be missing in the guest.

1. **Peer pid:** from `ProcessID` in the bus daemon's `GetConnectionCredentials(sender)` reply. This is the
   same call and the same `SO_PEERCRED` data the allow-list check already makes, so there is no second round
   trip. (`GetConnectionUnixProcessID` would give the same pid.)
2. **Cgroup:** read `/proc/<pid>/cgroup` and take the cgroup v2 line `0::<path>`. There must be exactly one.
3. **Match:** `app_id = <id>` only if `<path>` is exactly `/wcos.slice/app-<id>.scope` and `<id>` matches
   the launcher's app-id charset `[a-z0-9][a-z0-9_-]{0,47}`. That is what `compat/launcher/wcos-run-helper`
   accepts and what `fw_policy` generates (`<name>-<16 hex>`, at most 48 characters). It is stricter than
   the example `[A-Za-z0-9._-]{1,128}`: no uppercase, no dots, and the first character is a letter or digit.
4. **Otherwise `unknown`:** no pid from the bus, the pid is gone, `/proc` is unreadable, the cgroup file is
   malformed or has no v2 line, the caller is not in an app scope (for example the root helper, a shell or a
   service), the path is nested or in another slice, or the id is outside the charset.

**Client `app_id`:** still accepted in `context` (allow-listed as before), so existing clients do not break,
but it is never used for any decision. If it differs from the derived app_id, the scan log line records it as
`client_app_id=<value> client_app_id_ignored=mismatch`. Child-exec scans (`wcos-run` inside an app scope)
send no `app_id`; the broker derives it the same way.

**Scan record:** every `Scan` call, including ones that end in an error reply such as `BadFd` or `Busy`,
writes one line to the broker's stderr (the journal under systemd):

```
wcos-broker: SCAN app_id=<id|unknown> reason=<scope|no_pid|pid_gone|unreadable|no_cgroup_v2|not_app_scope|pid_reused|error> peer_pid=<pid|-> uid=<uid> outcome=<verdict|error:Name> label=<exe_path or "fd"> [client_app_id=... client_app_id_ignored=mismatch|same]
```

Client-controlled text is passed through `printable()` (ASCII printable, bounded), so it cannot forge log
lines. The verdict reply is unchanged: no `app_id` key is added. `ScanPath` (broker uid only) is not labelled.

**Never allow, never block:** the lookup only labels a scan. It runs after the allow-list check and does not
affect it. Any failure, including an unexpected exception, gives `unknown`. It never changes the verdict,
never turns a failure into `clean`, and never makes a scan fail or wait.

**PID reuse:** `SO_PEERCRED` records the peer pid when the caller connects. While that process lives, its
pid cannot be reused. If the caller exits while its call is still being handled, or the connection was passed
to another process, the pid can be reused, and `/proc/<pid>` then describes the new process, possibly in a
different app scope. Mitigations: the lookup runs as soon as the `Scan` call arrives, before the scan is
queued, and the start time (field 22 of `/proc/<pid>/stat`) is read before and after the cgroup read. If it
changes, or `/proc/<pid>` disappears in between, the result is `unknown` (`pid_reused`). A reuse that
finished before the lookup began cannot be detected, because `SO_PEERCRED` carries no start time to compare
against. `pidfd_getfd`/`SO_PEERPIDFD` would close that gap, but the bus daemon does not expose a pidfd for
a client. The impact is limited to a wrong label in the scan log, since the derived app_id is not used for
verdicts or access decisions today. Anything that later makes decisions on it (per-app policy, quarantine
attribution) must treat `unknown` as untrusted and consider this gap.

**Known limitation (launcher order):** `wcos-run-helper` runs the pre-scan `Scan` *before* the app scope
exists (the scope is created later, under the launch lock). The helper is root and not in an app scope, so
launch-time scans from the helper are recorded as `app_id=unknown`, with a mismatch note when the helper sent
its `app_id`. Only callers that are already inside `/wcos.slice/app-<id>.scope`, such as the child-exec path
in `wcos-run`, get a derived id. Attributing launch-time scans would need a launcher change agreed with
Compat, for example scanning from inside the scope. It is not solved by trusting the client's `app_id`.

**Tests:** `tests/test_app_id.py` (16 tests), marker `app_id_lookup OK` in `tests/smoke.sh`. Lookup tests on
fake `/proc` trees: valid scope (including the shortest and longest ids and a hybrid v1/v2 file), nested
paths rejected, non-wcos slices, garbage, missing pid and invalid pid values, hostile id charset, PID-reuse
detection (start time changed, process gone during the read), and no exception escapes. Broker tests on a
private `dbus-daemon`: the id is derived from the real peer pid, a differing client `app_id` is ignored and
logged, a child-exec style scan without `app_id`, a caller outside an app scope gives `unknown`, a failed or
raising lookup still gives the normal verdict (`clean` stays `clean`, EICAR stays `malicious`), error
replies are recorded, and a hostile client `app_id` cannot forge a log line.

**Not verified:** in the guest, on the real system bus, with real `app-<id>.scope` scopes. The unit has
`ProtectControlGroups=yes`, which makes `/sys/fs/cgroup` read-only and does not hide `/proc/<pid>/cgroup`,
but this has not been checked under systemd.

## Fake broker for the launcher tests

`security/scanner-proto/tests/fake_broker.py` is a fake `org.wcos.Security1` on a private bus for the
test plan in [SCAN_HOOK.md](../compat/SCAN_HOOK.md) section 11. It speaks the agreed interface but scans
nothing unless asked. It needs only `dbus-daemon` and `python3-dbus-next`, no QEMU and no root.

**Start it** (from the repo root; `PYTHONDONTWRITEBYTECODE=1` recommended):

```sh
python3 security/scanner-proto/tests/fake_broker.py --spawn-bus --mode busy,clean --log calls.jsonl
# stdout: WCOS_SECURITY_BUS_ADDRESS=unix:path=/tmp/wcos-bus-XXXX/bus,guid=...
#         READY
```

`--spawn-bus` starts a throwaway `dbus-daemon` and removes it on exit; `--address ADDR` joins an existing
private bus instead. Wait for `READY`, then point the launcher's client at the printed address.

**Bus address for the launcher:** the proposal is that the launcher's client uses the system bus
unless `WCOS_SECURITY_BUS_ADDRESS` is set, and honours that variable **only in test mode**
(`WCOS_TEST_MODE=1` plus a test policy, the same switch as `use_gate=false`). Anywhere else it must ignore
it or refuse to start, because SCAN_HOOK.md section 6 allows no bypass variable and a redirected bus
would let any fake answer "clean". Compat decides the exact switch.

**Modes** (`--mode M[,M...]`: one per `Scan` call, the last one repeats) and the launcher result the
reference client (`tests/hook_client.py`) gets:

| Mode | Fake answers | Expected launcher result (SCAN_HOOK section 6) |
|---|---|---|
| `clean` | verdict `clean` | allowed |
| `malicious` | `malicious`, detection `fake:WCOS_EICAR_Test_File` | `detected (fake:WCOS_EICAR_Test_File)` |
| `content` | reads the fd: `malicious` if it holds the EICAR test string, else `clean` | as above; use EICAR generated at test time |
| `unscannable`, `skipped` | that verdict | `not fully scanned` |
| `error` | verdict `error` | `scan failed` |
| `malformed` | `clean` without `defs_version` | `scan failed` |
| `wrong-type` | `clean` with `detections` as `s` | `scan failed` |
| `unknown-verdict` | verdict `probably-fine` | `scan failed` |
| `busy` | error `Busy` | `scanner busy` after one retry; `busy,clean` is allowed |
| `timeout` | error `Timeout` | `scan timed out` |
| `engine-unavailable` | error `EngineUnavailable` | `scan engine unavailable` |
| `access-denied`, `too-large`, `bad-fd` | that error | `scan failed` |
| `no-reply` | never answers | `scan timed out` (after the client timeout) |
| `disconnect` | the fake exits without answering (exit 3) | `scan failed` (the daemon answers `NoReply`) |

`--state ok|degraded|unreadable` sets the `State` property: `degraded` gives `scanner degraded`,
`unreadable` (property reads fail with `AccessDenied`) gives `scan unavailable`. A broker that is not on the
bus (fake not started, or stopped) also gives `scan unavailable`. `ScanPath` always gets `AccessDenied`.

**Control on stdin**, one command per line; the fake answers `OK <cmd>` or `ERR <why>`:
`mode M[,M...]`, `state ok|degraded|unreadable`, `degraded REASON` (State becomes `degraded` and
`Degraded(REASON)` plus `PropertiesChanged` are sent), `defs VERSION` (sends `DefinitionsChanged`),
`quit`. SIGTERM also stops it.

**Call log:** `--log FILE` appends one JSON line per call: `member`, `mode`, `signature`, `context` (string
values), `fd_passed`, `fd_regular`, `fd_readable`. Tests can check that the launcher sent
`purpose: "wine-preexec"` and a readable regular fd. The fake closes every fd it receives.

**Mapping to SCAN_HOOK section 11:** items 1-3 (verdict modes), 4 (do not start the fake, or stop it),
5 (`--state`), 6 (`no-reply`; tests need a lower client timeout than 30 s, behind the same test switch),
7 (`busy,clean` and `busy`), 8 (`engine-unavailable`), 9 (`malformed`, `wrong-type`, `unknown-verdict`),
14 (call log; the fake itself does not leak fds). Items 10-13, 15 and 16 are launcher-side checks.

**In-process use** (Python tests): `fake_broker.FakeBroker(modes, state, log)` with `await start(address)`,
`set_modes()`, `emit_degraded()`, `emit_definitions_changed()`, `await stop()`; `tests/private_bus.py`
starts the private daemon. `tests/hook_client.py` implements SCAN_HOOK section 10.2 steps 2-4 and the section
6 reasons as a reference for the launcher's client; it is not the launcher.

**Tests:** `tests/test_fake_broker.py` (12 tests, about 1.5 s): every mode through the reference client,
`busy,clean`, EICAR through `content`, both states, the signals, broker absent and bus unreachable, the
call log, fd leaks, and the CLI with `--spawn-bus` and stdin control. Marker `dbus_fake_broker OK` in
`tests/smoke.sh`.

## Service unit and bus activation (Dec 15, 2026)

Files:

- `security/scanner-proto/systemd/wcos-security-broker.service`: `Type=dbus`, `BusName=org.wcos.Security1`,
  `ExecReload=/bin/kill -HUP $MAINPID` (SIGHUP reloads the definitions), `Restart=on-failure` with `RestartSec=500ms`, a start limit
  (5 starts in 30 s), `Slice=system.slice`, and deliberately no `User=` (see "Why the unit has no `User=`"). The broker is a system service, not an app, so it
  never runs in `wcos.slice` or an `app-<id>.scope`.
- `security/scanner-proto/dbus/org.wcos.Security1.service`: system-bus activation file, `Name=org.wcos.Security1`,
  `Exec=/bin/false`, `User=root`, `SystemdService=wcos-security-broker.service`. With `SystemdService`, the bus
  daemon asks systemd to start the unit instead of running `Exec`, so `/bin/false` only makes sure nothing is
  started outside systemd.

**Restart timing (Dec 15, 2026, Phase 1 criterion 13).** `Restart=on-failure` restarts the broker after a crash or a
SIGKILL, `RestartSec=500ms` (it was 2 s). Requirement: after SIGKILL of the main PID the unit is active again with
a new MainPID, and answers a Scan with `verdict=clean`, within 2000 ms. That leaves 1500 ms for the Python start and
the bus-name acquisition (`Type=dbus` is only active once the name is owned). The start limit is 5 starts in 30 s:
with a 500 ms restart delay, a crash loop reaches it in about 2.5 s and the unit then stays failed, so the bus
activation fails and the launcher blocks the launch (fail closed, never allow). After 30 s without a start the
counter is clear and the next activation starts the broker again. A SIGTERM or clean exit is not restarted
(`on-failure`). The guest check is `broker-restart` in the slot 3 payload
(`guest/sec3-units/usr/local/sbin/wcos-sec3`, section 4b). The unit is baked into the image, so the check runs
and counts only if `systemctl show -p RestartUSec` is `500ms`. On an older image it prints
`WCOS-SEC: broker-restart NOT-RUN (image unit RestartSec=2s, needs rebuild)` and counts nothing (summary stays
10). After the rebuild the summary is 11. Not yet observed in the guest: the first measured `restart_ms` comes with
the first boot of a rebuilt image. The restart time includes the broker's start in software emulation (no KVM).

**Install prefix:** `/usr/lib/wcos/security/`. It holds `wcos_dbus.py` and the modules it imports
(`wcos_broker.py`, `wcos_scan.py`, `engine_worker.py`, `ipc.py`, `sandbox.py`, `archive_scan.py`,
`quarantine.py`) plus `rules/`. The unit runs
`/usr/bin/python3 -B /usr/lib/wcos/security/wcos_dbus.py serve --system --config /etc/wcos/security/broker.json`.
`-B` keeps Python from writing `.pyc` files into the read-only prefix.

**Guest install list for Kernel:**

| Source (security/scanner-proto/) | Guest path |
|---|---|
| `wcos_dbus.py`, `wcos_broker.py`, `wcos_scan.py`, `engine_worker.py`, `ipc.py`, `sandbox.py`, `archive_scan.py`, `quarantine.py`, `rules/` | `/usr/lib/wcos/security/` |
| `dbus/broker.example.json`, edited: `allow_gids` must list the `wcos-app` gid (1001) | `/etc/wcos/security/broker.json` (root, 0644) |
| `systemd/wcos-security-broker.service` | `/usr/lib/systemd/system/wcos-security-broker.service` |
| `dbus/org.wcos.Security1.service` | `/usr/share/dbus-1/system-services/org.wcos.Security1.service` |
| `dbus/org.wcos.Security1.conf` | `/usr/share/dbus-1/system.d/org.wcos.Security1.conf` |
| packages | `python3-dbus-next`, `dbus` (dbus-daemon), `python3-yara` (optional; without it only SHA-256 is used) |

The unit does not need to be enabled: the first `Scan` or property call activates it through the bus. Enabling
it (`systemctl enable`) is optional and starts it at boot. `allow_gids` matters: the example config leaves it
empty, and then only root may call `Scan`, so every app launch would be refused with `AccessDenied` (blocked,
which is fail-closed, but wrong).

**Hardening:** `NoNewPrivileges`, `ProtectSystem=strict`, `ReadWritePaths=-/var/lib/wcos-sec -/var/lib/wcos/security`
(state, quarantine and definition slots; the `-` lets the unit start before they exist), `ProtectHome=read-only`,
`PrivateTmp`, `ProtectKernel*`/`ProtectControlGroups`/`ProtectClock`/`ProtectHostname`, `RestrictAddressFamilies=AF_UNIX`
(D-Bus and the engine socketpair are Unix sockets; fds passed over D-Bus arrive by `SCM_RIGHTS` on that socket),
`RestrictNamespaces=net user` (the engine worker unshares a network namespace), `RestrictRealtime`,
`RestrictSUIDSGID`, `LockPersonality`, `SystemCallArchitectures=native`, `MemoryDenyWriteExecute`, `UMask=0077`.
No `SystemCallFilter`, so `memfd_create` (the broker copies each received fd into a sealed memfd) stays allowed.
`MemoryDenyWriteExecute` was checked on the build box (Python 3.13.5, libffi 3.4.8): with MDWE set through
`prctl`, the engine started with its sandbox complete and scanned a clean file and EICAR correctly. It has not
been run under systemd itself (no systemd as PID 1 and no root on the build box).

**Fail closed:** if the broker is down, crashes, or hits the start limit and stays down, the bus returns an error
(or the client's 30 s timeout runs out) and the launcher blocks the launch with exit 126. The restart policy only
brings the broker back; it never lets a launch through unscanned. Clients do not need to wait for boot: activation
starts the broker on the first call.

**Tests:** `tests/test_broker_unit.py` (8 tests, under 1 s, no root, no QEMU), marker `broker_unit OK` in
`tests/smoke.sh`. Static checks: `Type`/`BusName`/`ExecReload`/`Restart`, `Slice=system.slice`, the hardening
settings, the `ExecStart` flags exist in `wcos_dbus.py`'s argparse, and the activation file's `Name`,
`SystemdService` and `User` match the unit file name, `BusName` and the policy (only root may own the name).
`systemd-analyze verify` runs on the unit with the install paths stubbed; this box cannot write `/run`, so it runs
inside a throwaway user and mount namespace with a tmpfs on `/run`. Activation: a private session-style
`dbus-daemon` with a `servicedir` holding a copy of the activation file whose `Exec` starts the real broker
(`serve --address`, using the address the daemon puts in `DBUS_SESSION_BUS_ADDRESS`; `SystemdService` and `User`
removed because there is no systemd and no root). The test checks that the name has no owner before the first
call, that a `Scan` call starts the broker and gets a `clean` verdict with all required keys, that `State` is
`ok`, and that a second call reuses the same broker. A second test keeps `Exec=/bin/false` and checks that the
failed activation gives an error reply, never a verdict. Each part skips cleanly when its tool is missing.
