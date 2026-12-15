# Engine / broker split and IPC (skeleton, protocol v1)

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
namespace via unshare, user namespace if unprivileged), `uid_dropped` (only when started as root),
`no_new_privs`, `seccomp` (BPF with an architecture check; x86-64 only). The seccomp policy is a
**deny-list**: opening any path, sockets, exec, fork/clone, ptrace, mounts, namespaces, bpf,
io_uring, module and key syscalls, creating or changing files, identity changes, memfd. Rules and
a warm-up scan are loaded before the filter goes on, so the worker never needs to open a file later.
Verified by probes: the worker really gets EPERM for each of them.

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

- seccomp is a deny-list, not the allow-list the architecture calls for; that needs a syscall trace
  of the engine in the target image. x86-64 only.
- Dropping to a dedicated uid needs the broker to run as root; this box has no root, so
  `uid_dropped` is false here and untested. Landlock and a mount/PID namespace are not applied yet
  (Landlock needs the kernel option in [KERNEL_CONFIG_PROPOSAL.md](KERNEL_CONFIG_PROPOSAL.md)).
- No systemd units (supervision, restart policy, socket activation): blocked on the systemd guest image.
- One engine, requests handled one at a time; no pool, no priorities, no per-user rate limit.
- Quarantine still works by path with an inode/size/mtime check. Closing the remaining
  window needs a quarantine API that works on the scanned fd (open item with the quarantine fixes).
- The client wire format is JSON over a Unix socket. **Decided (project-owner decision, 2026-12-14):** security IPC
  is D-Bus. The broker, the Security Center and the Wine scan hook move to D-Bus; this JSON
  prototype stays until the port lands. See "D-Bus migration plan" below (plan only, not done).

## D-Bus migration plan

Plan only: nothing here is implemented yet. Status on Dec 14, 2026: the prototype in
`security/scanner-proto/` still speaks JSON over a Unix socket, and it stays that way until the
D-Bus port lands.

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
[docs/compat/SCAN_HOOK.md](../compat/SCAN_HOOK.md). Nothing here is implemented yet; it waits for
the D-Bus broker port. Where this section differs from the migration plan above, this section wins.

- **Bus:** `org.wcos.Security1` on the **system bus**. A dedicated bus is only a fallback, under the same name
  `org.wcos.Security1`. Interface `org.wcos.Security1`, object path `/org/wcos/Security1`.
- **`Scan`:** `Scan(h fd, a{sv} context)` returns an `a{sv}` verdict.
  - `context` keys are allow-listed to `app_id`, `exe_path` and `purpose`; unknown keys are
    ignored. `exe_path` is a label only and is never opened by the broker.
  - The fd is read-only, opened with `O_RDONLY|O_NOFOLLOW`. The hook re-stats dev, ino, size and
    mtime_ns just before "go"; any change blocks. M2 adds fanotify `FAN_OPEN_EXEC_PERM`.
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
