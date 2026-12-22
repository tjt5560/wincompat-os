# Contract: security broker (`org.wcos.Security1`)

| | |
|---|---|
| version | 1.0 |
| owner | Security |
| consumers | Compat (the launcher's scan hook), Kernel (image install list), Testing (import and image checks) |
| status | active since 2026-12-22, after one objection round (Compat, Kernel and Testing: no objections) |
| test | `testing/contracts/test_security_broker_contract.py` |
| source | [wcos_dbus.py](../../security/scanner-proto/wcos_dbus.py), [bus policy](../../security/scanner-proto/dbus/org.wcos.Security1.conf), [install-security.sh](../../kernel/boot/install-security.sh) |

Background and design: [ENGINE_BROKER_IPC.md](../security/ENGINE_BROKER_IPC.md). The launcher's side:
[SCAN_HOOK.md](../compat/SCAN_HOOK.md).

## The one rule

**Only a well-formed reply with `verdict` = `clean` allows anything.** An error, a timeout, a missing broker, a
missing or mistyped key, an unknown verdict, or a `State` other than `ok` means block.

## Address

System bus, name and interface `org.wcos.Security1`, object path `/org/wcos/Security1`. The `Version` property
is `1` and changes only with this contract's MAJOR version.

## Methods

| Method | In | Out | Who may call it in the image |
|---|---|---|---|
| `Scan` | `ha{sv}` | `a{sv}` | root, `wcos-app` |
| `ScanPath` | `sa{sv}` | `a{sv}` | root; the broker also requires its own uid |
| `ScanMemfd` | `ha{sv}` | `a{sv}` | root |
| `ScanBuffer` | `aya{sv}` | `a{sv}` | root |
| `ReportEvent` | `s` | `s` | root |

Two checks apply: the bus policy (the last column), then the broker's own allow-list on the caller's uid and
groups, on every call except `Introspect`. The broker's allow-list does not separate `Scan` from `ScanMemfd`,
`ScanBuffer` and `ReportEvent`; in the image only the bus policy keeps apps away from those three.

- **`Scan`** takes a regular file opened for reading. Context keys `app_id`, `exe_path` and `purpose` are labels:
  other keys are ignored, no path is opened, and the broker works out the real app id itself.
- **`ScanPath`** opens the path itself without following a final symlink. Options are ignored. A file that cannot
  be opened gives `error`; something that is not a regular file gives `skipped`.
- **`ScanMemfd`** and **`ScanBuffer`** scan script content, up to 4 MiB and 1 MiB (or `max_file_size` if lower).
- **`ReportEvent`** takes one behavioural event as JSON and returns the alerts as a JSON array.

Properties, all read-only: `Version` (`u`), `Capabilities` (`as`), `State` (`s`, `ok` or `degraded`). `State` stays
`ok` while the engine is still loading; `NotReady` covers that case.

Signals: `Degraded` (`s`, reason), `DefinitionsChanged` (`s`, new version), `BehaviouralAlert` (`s`, JSON).

## Verdict

Always present: `verdict` (`s`), `sha256` (`s`), `detections` (`as`), `defs_version` (`s`), `reason_code` (`s`, may be
empty). May be present: `reason` (`s`), `size` (`t`), `cached` (`b`). `ScanMemfd` and `ScanBuffer` add
`amsi_result` (`u`), `allowed` (`b`, true only for `clean`) and `app_id` (`s`). Callers ignore keys they don't know.

| `verdict` | Meaning | Caller |
|---|---|---|
| `clean` | fully scanned, nothing found; or an admin exclusion matched (`reason_code` is `excluded`) | allow |
| `malicious` | at least one detection | block |
| `unscannable` | some or all of it could not be inspected | block |
| `skipped` | not a regular file | block |
| `error` | could not be read | block |

`reason_code` values set by the broker: `engine_crash`, `engine_timeout`, `engine_protocol`, `engine_error`,
`file_changed`, `exclusion_error`, `cache_error` (all `unscannable`) and `excluded` (`clean`). Archive codes are in
[VERDICT_FORMAT.md](../../security/scanner-proto/VERDICT_FORMAT.md).

## Errors

An error reply never carries a verdict. Names start with `org.wcos.Security1.Error.`

| Error | When | Caller |
|---|---|---|
| `AccessDenied` | the caller is not allowed, or its credentials could not be read | block |
| `BadFd` | no fd, not a regular file, or not readable | block |
| `TooLarge` | over the size limit | block |
| `EngineUnavailable` | the engine could not be started; `State` becomes `degraded` | block |
| `Timeout` | waited longer than `queue_timeout` for its turn | block |
| `Busy` | `max_pending` scans already waiting or running | may retry, then block |
| `NotReady` | the engine is still loading after `ready_wait` | may retry, then block |

Standard errors (`org.freedesktop.DBus.Error.*`): `InvalidArgs`, `UnknownMethod`, `PropertyReadOnly`, and `Failed` for
an internal error. The bus itself can also answer, for example when the policy denies a call or the broker cannot
be started. All of them block.

## Failure behaviour

| Failure | Result |
|---|---|
| engine still loading | the scan waits up to `ready_wait` (20 s), then `NotReady` |
| engine crashes, hangs past `engine_timeout` (20 s) or answers wrongly | `unscannable`; the worker is replaced on the next scan |
| engine cannot start, or its sandbox is incomplete | `EngineUnavailable`, `State` = `degraded`, signal `Degraded` |
| the file changes while it is read | `unscannable`, `file_changed` |
| new config is missing or invalid on reload | the old config stays in force |
| broker crashes | systemd restarts it, up to 5 starts in 30 s, then it stays down; callers block meanwhile |

The launcher gives up after 30 s on each D-Bus call, not on the whole launch. The broker's waits can add up to more
than that, in which case the call times out and the launch is blocked. The launcher retries `Busy` once, and
`NotReady` for up to 5 s counted from the first `NotReady` reply, so a blocked launch can take longer than 30 s.
It still never starts the app without `clean`.

## Runtime files

All of these modules must be installed together in `/usr/lib/wcos/security/`. `wcos_dbus.py` does not start if one of
its imports is missing, and `engine_worker.py` is started as a separate program, so an import check of
`wcos_dbus.py` alone does not cover it.

`wcos_dbus`, `wcos_broker`, `wcos_scan`, `engine_worker`, `ipc`, `sandbox`, `archive_scan`, `quarantine`, `definitions`,
`crash_rollback`, `amsi_stub`, `behavioural_rules`, `behavioural_cli`

Also needed: the `rules/` folder beside them, `/etc/wcos/security/broker.json`, the systemd unit, the bus activation file
and the bus policy. From Debian: `python3` and `python3-dbus-next` (required), and `python3-yara` (without it only
SHA-256 matching runs, and `Capabilities` has no `engine:yara`). `/proc` must be mounted.

## Changing this contract

A new method, optional key, error or module raises MINOR. Removing or retyping something, or changing what a
caller must do, raises MAJOR. Either way: a design note, one objection round, and the test in the same commit.
A new error is safe for existing callers because unknown errors already block.
