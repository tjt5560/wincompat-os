# Wine scan hook: D-Bus interface (agreed with Security)
<!-- SPDX-License-Identifier: MPL-2.0 -->

Status: **interface agreed with Security**, Dec 15, 2026. **Launcher side implemented** on Dec 15, 2026
(section 10.8) and tested host-side against Security's fake broker on a private bus (section 11.1). Not run on
a real system bus, under systemd or in the guest yet.
Implementation waits for Security's D-Bus broker port. It follows the project-owner decisions of
Dec 14, 2026 (security IPC is D-Bus; block on scan failure) and Security's "D-Bus migration plan" in
[ENGINE_BROKER_IPC.md](../security/ENGINE_BROKER_IPC.md). The first version of this document was a
proposal; Security answered all ten open questions, and those answers are recorded below as the
agreed interface. See also [compat/M1_SPEC.md](../../compat/M1_SPEC.md) section 8.2 and
[LAUNCHER.md](LAUNCHER.md).

## 1. Where the hook sits

Pre-exec, before Wine maps the PE:

- **Launcher path.** `wcos-run` (the binfmt_misc MZ interpreter, or run by hand) hands the exe to the
  root helper `wcos-run-helper`. The helper starts the app scope with `wcos-gate`, which holds the
  app on a FIFO until the firewall apply succeeds, then `exec`s `wine`. The scan runs in the helper,
  and the gate is released only after the scan allows it. Section 10 gives the exact order.
- **Child processes.** Inside an app scope the recursion guard makes `wcos-run` `exec /usr/bin/wine`
  directly, with no helper. A Windows app that starts another exe would skip the hook, so on this
  path `wcos-run` scans the child exe itself before `exec`ing wine (section 10.4). This only covers a
  child that the kernel executes, such as from a Unix script. A Windows program started with Wine's own
  `CreateProcess` never reaches `wcos-run`, so it isn't scanned (see the M2 note below).
- **Direct Wine in the test guest.** The Wine guest test image runs `wine` directly without the
  launcher. That path has no hook in M1; it is a test image, not the product path.
- **M2 correction (Dec 22, 2026).** This document used to say that a `FAN_OPEN_EXEC_PERM` check in M2 would
  close the remaining gaps. It won't: that event is for files the kernel executes, and Wine's loader opens the
  Windows program as an ordinary file. `FAN_OPEN_PERM` covers ordinary opens (DLLs too) but fires much more often.
  The choice is open. Measured on the test PC's Debian with our Wine version (10.0~repack-6) and the matching
  notify-only events: a program, the program it started and a DLL it loaded all got ordinary opens and no execute
  opens, in 3 of 3 runs. See `compat/launcher/guest/child-start/`. Repeated on our kernel in
  the guest through the launcher: one scan per start, for the first program only, and no execute opens for the child or DLL.
- **Later milestones:** M2 adds a kernel-side check, hook not chosen yet (see above). Hooks on DLL loads
  and file opens inside Wine, and an AMSI-style provider for buffers, are future work.

The hook only reads the PE file. It does not change Wine, the prefix or the firewall.

## 2. D-Bus interface (agreed)

- Bus name `org.wcos.Security1`, interface `org.wcos.Security1`, object path `/org/wcos/Security1`.
- **System bus.** A dedicated bus is only a fallback, under the same name `org.wcos.Security1`.
- Files travel as `UNIX_FD` (`h`).

```
interface org.wcos.Security1

  Scan(h fd, a{sv} context) -> a{sv} verdict
  ScanPath(s path, a{sv} context) -> a{sv} verdict      broker's own uid only; not used by the hook

  properties (read-only):
    Version       u        interface version
    Capabilities  as
    State         s        "ok" or "degraded"

  signal:
    Degraded(s reason)
```

- **`fd`**: a read-only fd on the PE, opened with `O_RDONLY|O_NOFOLLOW` and checked with `fstat`.
  A read-only fd is enough for M1; no memfd is used.
- **`context`**: allow-listed keys `exe_path` and `purpose` (the launcher no longer sends `app_id`: the broker derives it, section 10.9; a client `app_id` is still accepted but never used). The broker ignores any other
  key. `exe_path` is a label only and is never opened by the broker. The hook sends
  `purpose` = `"wine-preexec"`.
- **`ScanPath`** stays limited to the broker's own uid (no confused deputy), so the hook always uses
  `Scan` with an fd.

### Verdict dict

The reply is an `a{sv}` dict. Required keys:

| Key | Type | Meaning |
|---|---|---|
| `verdict` | s | `clean`, `malicious`, `unscannable`, `skipped` or `error` (VERDICT_FORMAT v1) |
| `sha256` | s | hash of the scanned file |
| `detections` | as | detection names |
| `defs_version` | s | definitions version used for this scan |
| `reason_code` | s | may be empty |

Unknown keys are ignored. A missing required key, a wrong type, or an unknown `verdict` value is a
malformed reply and blocks the launch. Only `clean` allows it.

### State

The hook reads `State` at startup. `"degraded"` blocks. If `State` cannot be read, block. The
broker also emits `Degraded(s reason)`; the hook does not stay connected between launches, so it
relies on reading `State` on each launch.

## 3. Access control (agreed)

- The bus policy lets the `wcos-app` uid and group call `Scan` and read properties. `ScanPath` and
  the admin methods are denied to them. Default deny for anything not listed.
- The broker checks peer credentials on every call.

## 4. Errors

D-Bus error names (proposed names, carried over from the first draft; Security's answers did not
rename them): `org.wcos.Security1.Error.` followed by `AccessDenied`, `BadFd`, `TooLarge`,
`EngineUnavailable`, `Timeout`, `Busy`. Any error, and any standard bus error such as
`org.freedesktop.DBus.Error.ServiceUnknown`, `NoReply` or `AccessDenied`, means block.

## 5. Timeouts and retries (agreed)

- The `Scan` timeout is **30 s**.
- On `Busy`, retry **once** after **500 ms**.
- A timeout, `Busy` after the retry, or `EngineUnavailable` then blocks the launch, each with its
  own reason (section 6).
- Waiting for the bus name or reading `State`: if it fails, block (no separate limit was agreed).

## 6. Fail-closed rules (agreed)

Block the launch when any of these happens:

- the broker is not on the bus or cannot be reached;
- `State` cannot be read, or is `"degraded"`;
- the call times out (30 s), stays `Busy` after one retry, or returns `EngineUnavailable`;
- the reply is malformed (missing required key, wrong type, unknown verdict);
- the verdict is `malicious`, `unscannable`, `error` or `skipped` (`skipped` blocks);
- the file changed between the scan and the release of the gate (section 10.2);
- the hook itself fails (cannot open the exe, cannot connect to the bus, internal error).

Only a well-formed `clean` verdict allows the launch.

**What the user and launcher see:**

- stderr, one line: `wcos-run: blocked: <file>: <reason>`
- exit code **126**
- There is no bypass flag, environment variable or config key in M1.

Reasons:

| Reason text | Cause |
|---|---|
| `detected (<name>)` | verdict `malicious` |
| `scan unavailable` | broker not on the bus, unreachable, or `State` unreadable |
| `scanner degraded` | `State` is `"degraded"` |
| `scan timed out` | no reply within 30 s |
| `scanner busy` | `Busy` after the one retry |
| `scan engine unavailable` | `EngineUnavailable` |
| `scan failed` | malformed reply, other D-Bus error, verdict `error`, hook internal error |
| `not fully scanned` | verdict `unscannable` or `skipped` |
| `file changed before start` | the stat recheck differs |

## 7. Caching (agreed)

The **broker owns the cache**. The hook keeps no cache between launches. Within one launch it may
reuse a verdict only for the same fd and the same definitions version (`defs_version`). Cache keys,
invalidation on definitions changes, and cache lifetime are the broker's job, so the earlier
hook-side cache and its cache-dropping rules are removed from this document.

## 8. Ownership

| Part | Owner |
|---|---|
| D-Bus service, bus policy file, verdict semantics, definitions, `State`, `Degraded`, verdict cache | Security |
| Hook placement in `wcos-run` / `wcos-run-helper` / gate, launch blocking, exit code, messages | Compat |
| Bus daemon and installing the service and policy in the image | Kernel with Security |
| Smoke entries for the hook | Testing |

## 9. Questions from the first draft: resolved

| # | Question | Agreed answer |
|---|---|---|
| 1 | Method name and context | `Scan(h fd, a{sv} context)`; context keys allow-listed to `app_id`, `exe_path`, `purpose`, others ignored; `ScanPath` broker uid only |
| 2 | Verdict shape | `a{sv}` dict; required `verdict`, `sha256`, `detections`, `defs_version`, `reason_code` (may be empty); unknown keys ignored; missing required key = malformed = block |
| 3 | Degraded reporting | `Degraded(s reason)` signal and read-only `State` property (`"ok"`/`"degraded"`), read at startup; unreadable `State` blocks |
| 4 | `skipped` | blocks |
| 5 | fd type | read-only fd is enough for M1; open `O_RDONLY\|O_NOFOLLOW`, `fstat`, send that fd; re-stat the path just before `go` and compare dev, ino, size, mtime_ns, ctime_ns; any change blocks; M2 adds a kernel-side check (hook open, section 1) |
| 6 | Exit code | 126, with `wcos-run: blocked: <file>: <reason>` |
| 7 | Cache owner | broker; hook keeps no cache between launches |
| 8 | Bus policy for the app uid | `wcos-app` uid and group may call `Scan` and read properties; `ScanPath` and admin methods denied; peer credentials checked on every call |
| 9 | Timeout | 30 s; on `Busy` retry once after 500 ms; timeout, `Busy` or `EngineUnavailable` blocks, each with its own reason |
| 10 | Bus | system bus; dedicated bus only as fallback, same name `org.wcos.Security1` |

## 10. Launcher design

Based on the current code in `compat/launcher/`. Line numbers refer to that code as of commit
ed746fe (before the implementation; section 10.8 has the current references). Implemented as described in
10.2-10.6.1 with the lock placement of 10.6.1.

### 10.1 Current flow (for reference)

1. `wcos-run` resolves the exe and, unless already inside an app scope, `exec`s
   `sudo -n -- wcos-run-helper ...` (`wcos-run` lines 53-78).
2. The helper validates the exe (`validate_exe`, lines 160-211; it opens the file with
   `O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC` at line 203 and closes it at line 210), takes the lock (line 441)
   and ensures the wineserver scope.
3. It creates the gate FIFO (lines 458-460) and starts `systemd-run ... wcos-gate FIFO -- wine EXE`
   (line 463). The gate blocks in `read` on the FIFO (`wcos-gate` line 11).
4. It waits up to 10 s for the scope cgroup (line 467), runs `wcos_fw --json apply` (line 469) and
   checks the result (lines 470-476).
5. It opens the FIFO for writing, retrying up to 10 s (lines 482-490), writes `go\n` (line 491) and
   closes it. The gate checks the word and `exec`s wine (`wcos-gate` lines 11-13).
6. On any exception before that, the helper kills the child, removes the FIFO and exits
   (lines 493-503).

### 10.2 Step order with the scan hook (new scope)

The scan steps go **after** the firewall apply succeeds and **before** the FIFO is opened for
writing:

1. **Open and fstat.** Open the validated exe with `O_RDONLY|O_NOFOLLOW|O_CLOEXEC` and `fstat` it;
   keep `dev`, `ino`, `size`, `mtime_ns`, `ctime_ns`. Keep this fd open until the recheck in step 5. Failure
   to open blocks (`scan failed`).
2. **State check.** Connect to the system bus and read `State`. Unreadable blocks
   (`scan unavailable`); `"degraded"` blocks (`scanner degraded`).
3. **Scan with retry.** Call `Scan(fd, {"app_id", "exe_path", "purpose": "wine-preexec"})` with a
   30 s timeout. On `Busy`, wait 500 ms and call once more. Timeout, `Busy` after the retry and
   `EngineUnavailable` block with their own reasons.
4. **Verdict validation.** Check the reply is a dict with all required keys and correct types. Only
   `clean` continues; every other verdict blocks with its reason (section 6).
5. **Stat recheck, right before `go`.** `stat` the exe path (without following a symlink) and
   compare `dev`, `ino`, `size`, `mtime_ns`, `ctime_ns` with step 1, and with the `fstat` of the kept fd. Any
   difference blocks (`file changed before start`). Then open the FIFO and write `go\n` as today.

On any failure in steps 1-5 the helper tears the launch down exactly as a failed firewall apply
does: the existing handler (lines 493-503) kills the child, which is the gate still blocked on the
FIFO, removes the FIFO and exits. The gate sees EOF and exits 126 without starting wine
(`wcos-gate` line 11). The helper's exit status for a scan block is 126 instead of the 1 used for
firewall failures.

### 10.3 Join-scope path (same exe started twice)

When the scope already exists, the helper re-applies the firewall and then starts the process
directly, with no gate (`run_real`, lines 444-454). There is no FIFO to hold the app, so the scan
must finish **before** `subprocess.Popen` at line 452: steps 1-4, then the stat recheck, then start.
A block exits 126 and starts nothing.

### 10.4 Child-exec path inside a scope

When `wcos-run` is already inside `/wcos.slice/app-*.scope`, it `exec`s wine directly
(`wcos-run` lines 53-64). Design:

1. Open the child exe with `O_RDONLY|O_NOFOLLOW|O_CLOEXEC` and `fstat` it.
2. Read `State`; call `Scan` with the same retry and timeout rules; validate the verdict.
3. Re-stat the path and compare.
4. Only then `exec /usr/bin/wine`. Any failure prints the blocked line and exits 126.

`wcos-run` runs here as the app user, which the bus policy allows to call `Scan` (section 3).
`--dry-run` never executes and does not scan.

### 10.5 Output

- stderr: `wcos-run: blocked: <file>: <reason>`, with the reasons in section 6. The helper's own
  failures today print `wcos-run-helper: <code>: <message>` (line 343-345); the blocked line uses the
  `wcos-run:` prefix as agreed, including when the helper prints it.
- exit code: 126.
- `--json`: the result gains `"blocked": true`, `"block_reason": "<reason>"`,
  `"verdict": "<verdict or empty>"` and `"defs_version": "<version or empty>"`. Today `--json` is
  only honoured with `--dry-run`/`--plan`, so this applies to the plan output until real launches
  print JSON.

### 10.6.1 Lock placement (agreed with Security, Dec 15, 2026)

Security agreed that scanning before the launch lock is fine. The scan steps that do not need the
lock (open and fstat, the `State` check, `Scan` with its retry, and verdict validation) run **before**
the helper takes the lock on `run_dir/lock` (line 441), so a slow scan does not stall other launches.
Under the lock only these happen, in this order: the `State` re-read, the re-stat of the exe path,
the firewall apply (already under the lock today), and writing `go`. The re-stat under the lock must
stay, so no other launch or file change can slip in between the recheck and `go`. A `State` that
turned `"degraded"`, or cannot be read, during the scan blocks. This replaces the lock note in
section 10.6.

### 10.6 Conflicts and timing notes (checked against the code)

- **No gate timeout.** `wcos-gate` blocks in `read` with no timeout (line 11). The helper's 10 s
  waits are for the scope cgroup to appear (line 467) and for the FIFO to get a reader (lines 482-490).
  Both happen before the scan, so a 30 s scan (or 30 s + 500 ms + 30 s with the retry) does not run
  into them. The gate simply keeps waiting.
- **Lock held during the scan** (superseded by 10.6.1 and implemented that way: the scan now runs before
  the lock). The helper holds an exclusive `flock` on `run_dir/lock` from
  line 441 until after `go` (line 509). A scan of up to about 60 s therefore stalls every other
  launch on the system. This is a throughput issue, not a correctness one; moving the scan before
  the lock, or narrowing the lock, is an implementation choice to settle.
- **Time-of-check gap after `go`.** The recheck is just before `go`, but wine opens the exe after
  the gate is released. A replacement in that gap is not caught in M1. The M2
  check must cover ordinary opens to catch it (section 1).
- **Signals during the scan.** Signal forwarding is installed only after `go` (line 510). Before
  that, a SIGTERM to the helper ends it without running the cleanup handler, so the FIFO is not
  unlinked and the gate may stay blocked until the scope is stopped. This is existing behaviour, and
  a 30 s scan makes the window longer.
- **Join-scope path** has no gate (section 10.3); the scan has to be placed before the process starts.
- **Exit codes.** Helper runtime failures exit 1 (line 503) and rejected input exits 2. A scan
  block exits 126 as agreed. The gate itself already exits 126 when it is not released
  (`wcos-gate` lines 8-12), so a blocked launch and a gate that never got `go` share the code.

### 10.7 Full ordering with the firewall constraints (Security) and the scope layout (Kernel)

Agreed constraints:

- Kernel: `wcos.slice` runs under the system manager, not a user manager, because `wcos-app` is a
  system account with no login session. Each app gets a transient scope under
  `/sys/fs/cgroup/wcos.slice/<app-scope>`, started over the system bus. None of this is built yet.
- Security: each app scope is named exactly `app-<id>.scope`, directly under `wcos.slice` with no
  nested slice. The firewall matches `socket cgroupv2 level 2 "wcos.slice/app-<id>.scope"`.
- Security: `wcos_fw apply` must run before the scope's first process starts. The wineserver scope
  is denied, as today.

Full order for a new scope:

1. Validate the exe and take the lock; make sure the wineserver scope exists.
2. Create the gate FIFO and start `systemd-run --scope ... --slice=wcos.slice --unit=app-<id>` with
   `wcos-gate` as the scope's first process. The gate blocks on the FIFO, so no app process runs.
3. Wait for the scope cgroup `/sys/fs/cgroup/wcos.slice/app-<id>.scope/` to exist.
4. Run `wcos_fw --json apply` and check the result (fail closed).
5. Scan steps: open and fstat, `State` check, `Scan` with retry, verdict validation.
6. Stat recheck of the exe path.
7. Write `go` to the FIFO; the gate `exec`s wine.

The scope's first process is the gate, not the app. The gate is started before `wcos_fw apply`,
but it runs no app code until `go`, so the app never runs before the firewall is applied. If
Security's "before the scope's first process starts" means before any process at all, the current
design cannot satisfy it, because the cgroup must exist before nft can resolve it (comment at helper
lines 464-466). Security should confirm which reading is meant.

Checked against the current code:

- **Scope naming matches.** The unit is `app-` + id (helper line 278) and the cgroup is
  `<slice>/<unit>.scope` (line 279), with slice `wcos.slice` (line 23). A slice name containing a
  dash is rejected because it would nest slices (lines 113-114). The plan reports `level: 2`
  (line 304). The wineserver scope is `wineserver-<uid>.scope` or `wineserver.scope` directly under
  the slice (lines 283-284).
- **Order matches, with the gate reading above.** The scope is created with the gate as its first
  process (line 463), the helper waits for the cgroup (line 467), applies the firewall (line 469)
  and checks it (lines 470-476), and only then writes `go` (line 491). The scan steps and the stat
  recheck fit between lines 476 and 482.
- **Test-only path without the gate.** With `use_gate = false` (helper line 35, tests only) the
  app itself is the scope's first process and starts at line 463, before the apply at line 469.
  That breaks "apply before the first process starts". It is documented as tests only, but it must
  never be used where the firewall matters.
- **Join-scope path.** A second start of the same exe re-applies the firewall (line 447) and then
  starts the process inside the existing scope (line 452). The scope already exists and is already
  covered, so apply precedes the new process. The scan must also finish before line 452.
- **System manager and system bus.** The code runs `systemd-run` without `--user` (lines 255-258),
  so it addresses the system manager, which matches Kernel's layout. It does not call the system bus
  directly; it runs the `systemd-run` binary, which talks to the system manager over the bus. That
  is equivalent for the resulting cgroup path, but it is an implementation detail, and none of the
  real path has been executed yet (LAUNCHER.md status line). The scan hook's own D-Bus connection
  is a separate connection to the system bus for `org.wcos.Security1`.

### 10.8 Implementation status (Dec 15, 2026)

Code: `compat/launcher/wcos_scan.py` (the client), `wcos-run-helper` (new-scope and join-scope paths, test switch,
plan-mode scan), `wcos-run` (child-exec path). Line numbers are as of the implementing commit.

- **Client** (`wcos_scan.py`, class `ScanHook`). D-Bus library: **dbus-next**, the library Security's broker and
  reference client use, imported lazily. If it is missing, the launch is **blocked** (`scan failed`). There is no
  other fallback.
  - `open_exe` (line 98): `O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC`, then `fstat`; the file must be a regular
    file. `O_NONBLOCK` is added so a FIFO swapped in cannot hang the helper. The fd stays open until the launch is
    released.
  - `check_state`: `Properties.Get(State)`. A reply that is not a string variant, an error reply or a timeout gives
    `scan unavailable`. `"degraded"` gives `scanner degraded`. Any value other than `"ok"` gives `scan unavailable`.
  - `scan`: `Scan(h, a{sv})` with only `app_id`, `exe_path` and `purpose` (`"wine-preexec"`), a 30 s timeout,
    and one retry after 500 ms on `Busy`. Error names map to the section 6 reasons. The verdict must have all five
    keys with the right types and a known verdict; only `clean` passes.
  - `recheck` (line 115): `lstat` of the path and `fstat` of the kept fd. `dev`, `ino`, `size`, `mtime_ns` and `ctime_ns` must
    equal the values from open time, else `file changed before start`.
  - Bus: always `unix:path=/run/dbus/system_bus_socket`, passed explicitly, so `DBUS_SYSTEM_BUS_ADDRESS` is never
    consulted.
- **Helper, order per 10.6.1** (`run_real`, line 494). `prescan` (open, fstat, State, Scan with retry, verdict) runs
  **before** the `flock` on `run_dir/lock` (line 510). Under the lock:
  - New scope: wineserver, gate start, wait for the cgroup, then `confirm` (State re-read and re-stat, line 559),
    `wcos_fw apply`, one more re-stat (line 574), then `go` (line 584).
  - Join scope: wineserver, `confirm` (line 519), apply, re-stat (line 524), then `Popen` (line 533).

  The extra re-stat after the apply narrows the window before `go`, and it still runs under the lock. Any `Blocked`
  tears the gate down as a failed apply does. It prints the blocked line plus a `wcos-run-helper: scan: <detail>`
  diagnostic and exits **126**.
- **Child-exec path** (`wcos-run` `scan_child`, line 46; called at line 114): `prescan` and `confirm` against the
  system bus, then `exec wine`. This path has no lock and no helper. `app_id` is not sent here because the client
  has no `fw_policy`; `exe_path` and `purpose` are sent.
- **Test switch.** The helper's `test_switch()` (line 127) is the same switch that already guarded `use_gate = false`
  (b231826): `WCOS_TEST_MODE=1`, plus `--plan`, plus an explicit `--config` that is not `/etc/wcos/launcher.conf`.
  Under it, and only under it, the helper honours:
  - `WCOS_SECURITY_BUS_ADDRESS`: the private bus address.
  - `WCOS_SCAN_TEST_TIMEOUT`: the client timeout in seconds, in the range (0, 30]. It applies to connect, State and
    Scan, and lets the no-reply case finish fast.

  Outside the switch, either variable is **refused** if it is present, even when empty: exit 126 with
  `wcos-run: blocked: <VAR> not allowed` (`main`, line 674). `wcos-run` refuses both the same way on any launch
  that is not `--dry-run`, before it calls sudo (line 100).
- **Switch extension (minimal).** Plan mode never scanned before. Now, under the switch and only when
  `WCOS_SECURITY_BUS_ADDRESS` is set, `--plan` runs the real sequence against that bus with no side effects:
  prescan, then confirm, then re-stat (`plan_scan`, line 611). It adds `blocked`, `block_reason`, `verdict`,
  `defs_version` and `scan_calls` to the JSON plan, or a `scan=...` line to the text plan. A block exits 126.
  Without the address, plan mode does not scan, as before.
- **Still pending:**
  - Not yet available: a real system bus, the broker's systemd unit and bus activation (Security's work in
    progress), the bus policy for `wcos-app`, and runs in the guest.
  - Not built: real JSON output for non-plan launches (10.5).
  - The `Degraded` signal is not listened to. State is re-read under the lock instead.
  - The gap after `go` remains until an M2 check that covers ordinary opens (section 1).
  - The SIGTERM-during-scan note in 10.6 now applies only to the part under the lock, because prescan runs before
    anything is started.

### 10.9 The launch scan runs inside the app scope (Dec 15, 2026; supersedes the "scan before the scope" order of 10.2, 10.6.1 and 10.8 for gated launches)

Why: the broker (Security, c90219e) derives the app id from the caller's pid: D-Bus peer pid, then
§/proc/<pid>/cgroup§, then §/wcos.slice/app-<id>.scope§. A helper outside the scope therefore logged
§app_id=unknown§ for every launch scan. The client never sends an §app_id§ any more.

Order for a gated launch (§use_gate = true§, the only mode a real image accepts):

1. Helper (root): lock, wineserver scope, FIFO, §systemd-run --scope ... -- wcos-gate FIFO -- wcos-scan-step ID EXE -- wine EXE ARGS§.
   The gate is still the scope's first process and opens no sockets.
2. Helper: wait for the scope cgroup, §wcos_fw apply§, check the result, write §go§, release the lock. The helper no
   longer opens, scans or re-stats the exe itself (§NoHook§).
3. Gate: reads §go§, §exec§s §wcos-scan-step§ (same pid, still in §app-<id>.scope§, still the app user).
4. §wcos-scan-step§: checks that its own cgroup line is exactly §0::/wcos.slice/app-<id>.scope§ (anything else blocks
   with no Scan call), refuses the scan-hook test variables, then §open_exe§ (one open, one fstat), State, Scan on that
   fd, State re-read, re-stat of the path and the fd, and once more right before exec. Only then it §exec§s
   §wine EXE ARGS§. Any problem prints §wcos-run: blocked: <file>: <reason>§ and exits 126: the scope ends and the app
   never ran. The helper returns the child's exit code, so a block is still 126.
5. Join-scope (second start of the same exe): the helper re-applies the firewall, then starts
   §wcos-scan-step ... -- wine ...§ through the same join-the-cgroup-and-drop-privileges §Popen§, so that scan is in the scope too.

Changes of behaviour, stated plainly:

- The lock is held through the apply and §go§ only; the scan (up to about 60 s with the retry) now runs after the lock is
  released, so a slow scan does not stall other launches (10.6.1's goal, reached differently).
- A blocked launch now creates its scope first; it ends right away. Before, nothing was started.
- The scan happens after the firewall apply and after §go§. The step only talks to the system bus over an §AF_UNIX§ socket.
- The identity compared is now §dev, ino, size, mtime_ns, ctime_ns§ (Security, Dec 15). Refusal on any difference, no retry.
- §use_gate = false§ (unit tests only, refused outside the test switch) keeps the old helper-side scan, outside any scope,
  so the broker logs §unknown§ there. The helper's §--plan§ scan simulation (test switch) runs the same §ScanHook§ sequence
  against a test bus; real launches run it in §wcos-scan-step§.

Known limitation (not possible to fix here): the task is §wine EXE§, so the kernel execs the Wine binary and Wine opens EXE
by path afterwards. §execveat(fd, "", ..., AT_EMPTY_PATH)§ would exec the scanned file itself, which is not what runs. The
window between the last re-stat and Wine's own §open()§ stays open until an M2 check that covers ordinary opens (section 1). A binfmt_misc
registration with the open-binary flag would pass the scanned fd to the interpreter; that is a Kernel/Compat change not
made here. The Wine binary itself is not scanned.

Tests: §compat/launcher/tests/test_scan_step.py§ (host, fake broker, stub systemd-run chain) and the guest check
§compat/launcher/tests/launch-scan-test.sh§ (not run yet: needs a QEMU slot; see its header for the command and pass bar).

### 10.10 Caveat, NotReady and the stand-in result (Dec 15, 2026)

**Security's caveat.** The launch scan runs as the app's own uid (the app user, 1001), inside the app scope. It is
therefore a *cooperative* gate on the launch path, not an enforcement boundary: code already running as that uid is
not stopped by it. Enforcement arrives with fanotify (the S-series).

**NotReady.** Security's broker (b4bec95) claims its bus name before the engine is loaded and answers
`org.wcos.Security1.Error.NotReady` while the engine loads, never a verdict. The client (`wcos_scan.py`, used by
`wcos-scan-step`, the helper and the child-exec path) treats it like a transient `Busy`: it waits and retries for at
most 5 s in total, then blocks with exit 126 and the reason `scan engine starting`. It never allows. Host tests:
`compat/launcher/tests/test_notready.py` with the Compat test double `notready_broker.py`.

**Stand-in result.** `testing/results/launch-scan-20261215-103339/`, image sha256 `edd10da9…ac78b`, mode standin,
`via=helper-direct` (no sudo in that image). The run is a FAIL in the records. The app_id stage counts as met, as a
stand-in only: the launch scan line was
`wcos-broker: SCAN app_id=wcos-launchscan-clean-exe-ade5ab9f53cf25fc reason=scope peer_pid=354 uid=1001 outcome=clean`.
The block stage failed: the engine of that image is SHA-256 only (no python3-yara), and the SHA list only matches the
bare EICAR file, so the MZ-prefixed EICAR sample came back `outcome=clean` and ran. Decision: the block stage uses a
test-time hash list by default on the stand-in image (`--block-defs hash`). `--mode 7zip` on the WINE=1 image
defaults to `--block-defs yara`, which requires `engines=yara+sha256` and a `yara:` detection. The full bar needs
a real run through sudo on the WINE=1 image.

**Hash block stage (Security option (a), Dec 15, 2026).** The earlier plan pointed `broker.json` at a test list.
That cannot work: the broker reads `broker.json` once at start, and SIGHUP only reloads the definition files at the
paths it already knows. The guest test now, inside the guest:

1. Writes a superset of `/usr/lib/wcos/security/rules/hashes.json`, in the same JSON format, to
   `/run/wcos-launchscan/hashes.json`. It keeps every existing entry, including EICAR, and adds the SHA-256 of the
   MZ-prefixed sample generated at test time. Neither the sample nor its hash is committed.
2. Runs `mount --bind` of that file over `/usr/lib/wcos/security/rules/hashes.json`.
3. Records the current `defs_version` and sends the broker `kill -HUP`. It requires a journal line
   `RELOAD signal=HUP defs_version=<new> state=ok` with a value different from the recorded one.
4. Runs the block stage: it requires `outcome=malicious`, exit 126, the app not running, and the derived app_id
   with `reason=scope`.
5. Always cleans up (try/finally, atexit and the SIGTERM/SIGINT handlers): `umount`, SIGHUP again, and requires
   `defs_version` back at its original value. The guest logs `hash defs: bind mount removed ...` and adds
   `MISMATCH` if the value did not come back. The host judge requires the cleanup line and fails on `MISMATCH`.

`broker.json` is never edited and never gets a `defs_version`. Not verified in a guest yet. Also unverified: that
the `READY ... defs_version=` line and the `RELOAD` lines print the same kind of value.

**7-Zip must run as a real user.** A 7-Zip pass that ran only as root does not count. `--mode 7zip` launches with
`runuser -u wcos-user -- wcos-run ...` (default `--user wcos-user`, uid 1002, in `wcos-users`). If that user is
missing or not in `wcos-users`, or sudo or runuser is missing, the guest fails with "no fallback to root". The
judge requires `via=sudo` and a SCAN line with the derived app_id, `reason=scope` and `uid=1001`. The root
fallback stays only in standin mode, labelled `via=sudo-root`, and the 7-Zip judge rejects that label. Security's
group check: in the guest, `id -nG wcos-app` must not contain `wcos-users`, otherwise the run fails with
`group check: FAIL ...`. The guest also checks the SHA-256 of `/opt/wcos/apps/7zr.exe` against the
`7zip-7zr-26.06` pin in `compat/apps/corpus.toml`, staged by the host as `/etc/wcos-launch-scan.7zr-sha256`.
Not verified in a guest yet.


**More 7-Zip requirements (coordinator and Security, Dec 15, 2026).**
- The first 7zr launch also initialises the Wine prefix, which is slow under software emulation. It gets its own
  budget of 600 s (staged by the host as `/etc/wcos-launch-scan.first-budget`, overridable with
  `WCOS_LAUNCHSCAN_FIRST_BUDGET`). The guest logs `first-launch prefix_init_s=<n>`. If the budget runs out, the guest
  logs `TIMEOUT stage=first-launch ...`, the host prints `LAUNCHSCAN: 7zip TIMEOUT stage=first-launch` and exits 77
  (SKIP), unless the guest also printed a FAIL line. It is not reported as a Wine FAIL. Any other failure is still a
  FAIL. For the WINE image boot the host raises the QEMU limit to 2400 s, and the payload unit allows 2400 s.
- Before launching, 7-Zip mode logs `prefix dir: /var/lib/wcos-app/.wcos/prefix exists=... owner=... mode=...`
  (Kernel creates that directory 0700, owned by wcos-app, at boot). This is logged only and not judged.
- Yara mode requires the blocked line to name `detected (yara:WCOS_EICAR_Test_File)`.
- If a Scan call is rejected with `AccessDenied` (the caller is not on the allow-list; `allow_gids` is [1001]), or a
  SCAN line has `uid=1002`, that means the drop to wcos-app did not happen. It is a FAIL, printed as such, and is
  never worked around.

## 11. Test plan (implemented host-side, see 11.1)

Use a fake broker on a private bus, for example `dbus-daemon --session` with a temporary config, or
`dbus-run-session`. `dbus-daemon` and `busctl` are installed on the build box, and the Python
package `dbus-next` is importable. The fake broker implements `Scan`, `State` and the error replies.
The launcher's client is `compat/launcher/wcos_scan.py`. These tests need no QEMU.

1. `clean`: launch proceeds.
2. `malicious`: blocked, reason `detected (...)`, exit 126. Use EICAR generated at test time only,
   never committed raw, or a fake `malicious` reply.
3. `unscannable`, `error`, `skipped`: blocked.
4. Broker absent: blocked, `scan unavailable`.
5. `State` = `"degraded"`, and `State` unreadable: blocked.
6. No reply within 30 s: blocked, `scan timed out`.
7. `Busy` once then `clean`: allowed. `Busy` twice: blocked, `scanner busy`.
8. `EngineUnavailable`: blocked, `scan engine unavailable`.
9. Missing required key, wrong type, unknown verdict: blocked, `scan failed`.
10. File replaced, resized or modified between scan and `go`: blocked, `file changed before start`.
11. Gate teardown on a block: the gate never execs wine, the FIFO is removed, no scope left running.
12. Join-scope path and child-exec path: blocked the same way.
13. No bypass: no flag or environment variable lets a blocked launch through.
14. fd leaks: none after each case.
15. **Gate opens no sockets before `go`** (Security, Dec 15, 2026): the gate may be the scope's first
    process before the firewall apply only because it is our code, runs no app code, never opens a
    socket and only reads the FIFO. Start `wcos-gate` on a FIFO, and while it blocks check
    `/proc/<pid>/fd` (and its child processes) for `socket:` links; there must be none. Implemented
    host-side in `compat/launcher/tests/test_launcher.py`.
16. **`use_gate = false` is refused outside test mode** (Security, Dec 15, 2026): it is honoured only
    when `WCOS_TEST_MODE=1` is set and a test policy is in use; anywhere else, including the guest
    image and runs as `wcos-app`, the launch is refused with exit 126 and
    `wcos-run: blocked: use_gate=false not allowed`. Test the refusal without the switch, and with the
    switch but a non-test policy. Implemented in `compat/launcher/tests/test_launcher.py`.

### 11.1 Implemented tests (Dec 15, 2026)

The tests are in `compat/launcher/tests/test_launcher.py`, sections 9 and 10. Each case prints one line,
`SCAN-CASE <name>: PASS|FAIL|SKIP`, and the run ends with `test_launcher scan cases: N passed, M skipped, F failed`.
They use Security's `security/scanner-proto/tests/fake_broker.py` with `--spawn-bus`, which starts a throwaway
`dbus-daemon`. If `dbus-daemon`, dbus-next or the fake is missing, the broker cases SKIP with the reason; no case is
faked as a pass.

| Plan item | Cases |
|---|---|
| 1 | clean-go (also checks that the fd is passed, regular and readable, and that the context is exactly exe_path and purpose=wine-preexec, no app_id) |
| 2 | malicious-block, eicar-content-block (EICAR built at test time by Security's fixture) |
| 3 | unscannable-block, error-block, skipped-block |
| 4 | broker-absent-bus (no socket), broker-not-on-bus (a private bus without the name) |
| 5 | degraded-state, unreadable-state, degraded-during-scan (State turns degraded during the scan, and the re-read under the lock blocks) |
| 6 | no-reply-timeout (test timeout of 1 s), timeout-error |
| 7 | busy-then-retry (2 calls, at least 0.5 s), busy-twice |
| 8 | engine-unavailable |
| 9 | missing-verdict-key, wrong-type, unknown-verdict, access-denied, broker-disconnect |
| 10 | swap-replace, swap-modify (the file changes while the fake answers Busy), swap-after-scan-inprocess |
| 12 | child-exec-no-system-bus (blocks with scan unavailable and never execs wine) |
| 13 | env-refused-without-switch, plan-without-address-no-scan |
| 14 | no-fd-leaks (in-process) |
| 15, 16 | item15-gate-no-sockets, item16-use-gate-false-refused (the existing checks) |
| extra | symlink-nofollow, dbus-next-missing, text-plan-scan-line |

Not covered host-side:
- Item 11, beyond the existing gate tests.
- A real join-scope launch for item 12. Both need systemd and root.
- Anything on a real system bus.
