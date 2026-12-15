# Wine scan hook: D-Bus interface proposal

Status: **proposal for co-design with Security**, Dec 15, 2026. Docs only: nothing here is
implemented. It follows the project-owner decisions of Dec 14, 2026 (security IPC is D-Bus; block on
scan failure) and Security's "D-Bus migration plan" in
[ENGINE_BROKER_IPC.md](../security/ENGINE_BROKER_IPC.md). Names and choices that Security has already
made are reused; everything marked *proposed* is open for Security to change. See also
[compat/M1_SPEC.md](../../compat/M1_SPEC.md) section 8.2.

## 1. Where the hook sits

Pre-exec, before Wine maps the PE:

- **Launcher path.** `wcos-run` (the binfmt_misc MZ interpreter, `:wcos-wine:M::MZ::/usr/bin/wcos-run:F`,
  or run by hand) hands the exe to the root helper `wcos-run-helper`. The helper starts the app
  scope with `wcos-gate`, which holds the app on a FIFO until the firewall apply succeeds, then
  `exec`s `wine`. *Proposed:* the scan runs in the helper after the exe is validated and before
  `go` is written to the gate FIFO. A blocked scan kills the gate exactly as a failed firewall
  apply does, so the app never starts. The helper is root, so it can open the exe read-only and pass
  the fd.
- **Child processes.** Inside an app scope the recursion guard makes `wcos-run` `exec /usr/bin/wine`
  directly, with no helper. A Windows app that starts another exe would skip the hook.
  *Proposed:* on this path `wcos-run` scans the child exe itself before `exec`ing wine, as the app
  user, by passing an fd (never a path, see section 3). If it cannot scan, it exits without exec.
- **Direct Wine in the test guest.** The Wine guest test image runs `wine` directly without the
  launcher. That path has no hook in M1; it is a test image, not the product path.
- **Future work, not M1:** hooks on DLL loads and on file opens inside Wine (an AMSI-style provider
  for buffers is planned by Security for M2/M3), and kernel-side `FAN_OPEN_EXEC_PERM`.

The hook only reads the PE file. It does not change Wine, the prefix or the firewall.

## 2. Proposed D-Bus interface

Reused from Security's plan: bus name `org.wcos.Security1`, object path `/org/wcos/Security1`,
interface `org.wcos.Security1`, the system bus by default (dedicated `wcos-security` bus as
fallback), `UNIX_FD` (`h`) for files, peer-credential checks, and a default-deny policy file.
Security's plan names the fd method `Scan`; the task wording "ScanFd" means the same method.

```
interface org.wcos.Security1            (proposed additions for the scan hook)

  Scan(h fd, a{sv} context) -> (u schema_version, s verdict, a(sss) detections,
                                s sha256, t size, s reason_code, s reason, a{sv} extra)
  ScanPath(s path, a{sv} context) -> (same)        optional for the hook; broker's own uid only

  properties:
    Version       u        read-only, interface version (1)
    Capabilities  as       read-only, e.g. ["scan-fd", "scan-memfd", "pe"]

  signals:
    DefinitionsChanged(s definitions_version, s rules_sha256)
    Degraded(b degraded, s reason)          proposed; not in Security's plan yet
```

- **`fd`**: a read-only fd on the PE (regular file), or a sealed memfd holding a buffer, as
  Security's plan says for the hook. The broker checks the fd count and type and closes fds it does
  not use.
- **`context`** *(proposed keys)*: `origin` = `"wine-preexec"`, `name` (display label only, never
  opened), `app_id` (the launcher's app id), `arch` (`x86`/`x64`). Unknown keys are ignored.
- **Verdict struct** maps onto [VERDICT_FORMAT.md](../../security/scanner-proto/VERDICT_FORMAT.md)
  version 1: `schema_version`, `verdict` (`clean`, `malicious`, `unscannable`, `skipped`,
  `error`), `detections` as `(engine, name, member)` with `member` empty when not in an archive,
  `sha256` (empty string when null), `size`, `reason_code`, `reason`. `extra` carries optional
  fields such as `pe` and `archive` so new fields do not change the signature. Only `clean` allows
  the launch.
- **Signals.** `DefinitionsChanged` tells clients to drop cached verdicts. `Degraded` is
  *proposed*: the broker reports that it cannot scan reliably (engine will not start, rules
  unreadable, restart loop). While degraded, the hook blocks.

## 3. Errors

D-Bus error names, *proposed* under `org.wcos.Security1.Error.`:

| Error | Meaning | Hook result |
|---|---|---|
| `AccessDenied` | caller not allowed by policy or peer-credential allow-list | block |
| `BadFd` | fd missing, wrong count, or not a regular file or memfd | block |
| `TooLarge` | message or file over the limit | block |
| `EngineUnavailable` | engine cannot start or sandbox incomplete | block |
| `Timeout` | broker gave up on the engine | block |
| `Busy` | broker overloaded or rate limited | block |

`ScanPath` stays limited to the broker's own uid (no confused deputy), so the hook always uses
`Scan` with an fd. Any error, and any standard bus error such as
`org.freedesktop.DBus.Error.ServiceUnknown`, `NoReply` or `AccessDenied`, means block.

## 4. Timeouts and limits

From Security's documents: engine timeout 90 s (`engine_timeout`), 1 MiB message limit, fd-count
rules, archive wall-clock limit 60 s per top-level file. *Proposed* for the hook:

- Client call timeout: 90 s plus a small margin (proposed 100 s) so the broker's own timeout and
  verdict arrive before the client gives up. A client timeout is a failed scan.
- Waiting for the bus name at launch: at most 5 s, then block.
- Files over the scanner's whole-file size limit come back `skipped`; `skipped` is not `clean`,
  so the hook blocks (*proposed*, question 4).

## 5. Fail-closed rules

Block the launch when any of these happens:

- the broker is not on the bus or cannot be reached;
- the call times out;
- the reply is malformed, has an unknown `schema_version` major, or an unknown `verdict`;
- the verdict is `malicious`, `unscannable`, `error` or `skipped`;
- the broker reports `Degraded`, or the engine failed (`engine_crash`, `engine_timeout`,
  `engine_protocol`, `engine_error`);
- the hook itself fails (cannot open the exe, cannot connect to the bus, internal error).

Only a well-formed `clean` verdict allows the launch.

**What the user and launcher see** *(proposed)*:

- The launcher prints one line to stderr:
  `wcos-run: blocked: <file>: <reason>`, where reason is one of `detected (<name>)`,
  `scan unavailable`, `scan timed out`, `scan failed`, `not fully scanned`.
- Exit code **126** (command found but cannot be executed), *proposed*. It is distinct from the
  launcher's usage errors (2) and from the app's own exit codes where possible. Question 6.
- With `--json`, the launcher result includes `"blocked": true` and the reason.
- No dialog in M1; a Security Center notification is future work.

**No bypass in M1.** There is no flag, environment variable or config key that skips the scan or
turns a failed scan into allow. `WINEDEBUG` and test-only launcher settings do not affect it.

## 6. Caching

*Proposed:* the hook (or the broker, question 7) caches verdicts by
`(st_dev, st_ino, st_mtime_ns, sha256)`, taken from the opened fd with `fstat`, plus the
definitions version. Only `clean` and `malicious` are cached; failures are never cached. The whole
cache is dropped on `DefinitionsChanged`, on `Degraded`, and when the broker restarts or the name
leaves the bus. A cache hit still requires the fd to be opened and fstat'ed at launch, so a replaced
file misses the cache. The cache lives in root-owned memory or a root-owned file, never writable by
the app user.

## 7. Ownership

| Part | Owner |
|---|---|
| D-Bus service, bus policy file, verdict semantics, definitions, `DefinitionsChanged`/`Degraded` | Security |
| Hook placement in `wcos-run` / `wcos-run-helper` / gate, launch blocking, exit code, messages, client cache | Compat |
| Bus daemon choice if config changes, installing the service and policy in the image | Kernel with Security |
| Smoke entries for the hook | Testing |

## 8. Test plan

Host-side first, with a fake D-Bus service; guest tests later in a QEMU slot.

1. Clean exe: verdict `clean`, launch proceeds.
2. EICAR: generated at test time only, never committed raw; launch blocked, reason `detected`.
3. Broker not on the bus: blocked, `scan unavailable`, exit 126.
4. Broker hangs: blocked after the client timeout.
5. Malformed reply, unknown verdict, wrong type: blocked.
6. Engine crash, timeout, protocol error (`unscannable`): blocked.
7. `Degraded` true: blocked; cleared: allowed again.
8. Cache: second launch of an unchanged file hits; touch or replace misses; `DefinitionsChanged`
   clears it.
9. Child exe started by a Windows app inside a scope is scanned too.
10. No bypass: every documented flag and environment variable still blocks.
11. fd leaks: no fd left open in broker or hook after each case.

## 9. Open questions for Security

1. Is the fd method named `Scan` (as in the plan) and does it accept the `context` dict?
2. Will the verdict be returned as the struct above, or as a dict `a{sv}` close to the JSON?
3. Will the broker emit `Degraded`, and how does a client learn the current state at start
   (a property)?
4. Should `skipped` (not a regular file, over the size limit) block? This proposal says yes.
5. Is a sealed memfd needed for the pre-exec hook, or is a read-only file fd enough?
6. Which exit code should a blocked launch use? 126 is proposed.
7. Should the verdict cache live in the hook or in the broker?
8. May `wcos-run` (running as the app user, possibly `wcos-app`) call `Scan` under the bus policy
   and peer-credential allow-list?
9. Client timeout: is 100 s acceptable for an interactive launch, or should the hook use a shorter
   limit?
10. System bus or dedicated bus: does the choice change anything for the hook (fd passing limits)?
