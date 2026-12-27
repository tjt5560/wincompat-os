# Contract: security broker (`org.wcos.Security1`)
<!-- SPDX-License-Identifier: MPL-2.0 -->

| | |
|---|---|
| version | 1.2 |
| owner | Security |
| consumers | Compat (the launcher's scan hook), Kernel (image install list), Testing (import and image checks), Shell (desktop status) |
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
| `GetStatus` | `` | `a{sv}` | root, `wcos-users` |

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

Signals: `Degraded` (`s`, reason), `DefinitionsChanged` (`s`, new version), `BehaviouralAlert` (`s`, JSON),
`StatusChanged` (no arguments).

## Status (`GetStatus`, since 1.1)

From [DN-0001](../design-notes/DN-0001-desktop-security-status.md). Read-only: it answers from memory, never
waits for the engine or a scan, and starts no scan. Only root and the groups in `status_gids` may call it. If
`status_gids` is missing, only root may. `wcos-app` may not, even though it can scan. Anyone else gets
`AccessDenied`. The bus policy says the same for the group `wcos-users`. If that group does not exist,
dbus-daemon 1.16 logs `Unknown group` and still starts; the rule then matches nobody.

| Key | Type | Meaning |
|---|---|---|
| `engine` | `s` | `starting` during any engine start, restart or definitions reload; `blocked` when `State` is `degraded`, or after 3 engine failures in a row until the engine answers properly; otherwise `ready` |
| `defs_version` | `s` | version in use |
| `defs_source` | `s` | `builtin` or `signed` |
| `defs_created`, `defs_expires` | `t` | Unix seconds from the verified manifest; both absent for `builtin` |
| `detection_record` | `s` | `ok`, or `unavailable` if the saved record can't be read or written |
| `detections` | `aa{sv}` | newest detection for each app ID, newest first, at most 8; each has `time` (`t`), `names` (`as`, at most 8) and `app_id` (`s`, may be `unknown`) |
| `detections_total` | `t` | every detection so far, repeats included; absent when the record is `unavailable` |
| `detections_dropped` | `b` | true once an entry was dropped to make room or an older record was lost; never goes back to false |
| `not_inspected` | `aa{sv}` | since 1.2: apps with packed contents we couldn't open, newest first, at most 8; each has `time` (`t`, latest such scan), `app_id` (`s`, may be `unknown`) and `formats` (`as`, every value seen for that app ID) |
| `not_inspected_dropped` | `b` | since 1.2: true once a ninth app ID pushed an entry out, until the broker restarts |

- `signed` only when the loaded rule files are those of a slot in the definitions store that passes verification.
  Dates come from that manifest, never from file times.
- A detection is a `malicious` verdict from any scan method, cache hits included. `app_id` comes from the
  caller's cgroup. `names` holds `engine:name`, printable, at most 128 characters, without archive member names.
- The record is `/var/lib/wcos-sec/detections.json` (`status_dir` in tests), root only, replaced atomically.
  It is written at once, then at most every 10 s while detections continue, and on a clean stop.
- A damaged record is moved aside and the status says `unavailable`. The next detection starts a new record
  with `detections_dropped` set. A failed save never changes a verdict.
- `not_inspected` ([DN-0004](../design-notes/DN-0004-contents-not-inspected.md)) is a history kept in memory only. A
  later scan adds formats and never removes any, because an app could otherwise clear its own entry by scanning a
  harmless file. All `unknown` apps share one entry. An empty list doesn't mean everything was inspected.
- `StatusChanged` has no arguments and only asks the desktop to call `GetStatus` again. At most one per
  second, and one after the last change.
- New config keys: `status_gids` (list of ids) and `status_dir` (absolute path). Both optional.

**Self-check.** The broker scans a small harmless sample of its own through the normal engine path: at once
after the third engine failure in a row, and 5 s after `State` becomes `degraded`. After a failed self-check it
waits 5, 10, 20, 40, then 60 s between tries, and keeps 60 s. A proper answer sets `State` to `ok` and the
status to `ready`. Only `clean` counts as a proper answer. A real scan that is
waiting or running goes first. One that arrives during a self-check waits for it, at most 2 s once the engine is up. A self-check never changes a verdict,
never counts as a detection, never touches the cache, and does not feed the crash guard. Scans stay
fail-closed throughout: while `State` is `degraded` the launcher blocks, and a scan that fails still answers
`unscannable` or `EngineUnavailable`.

The unit sets `StateDirectory=wcos-sec` and `StateDirectoryMode=0700`, so the folder exists.

## Verdict

Always present: `verdict` (`s`), `sha256` (`s`), `detections` (`as`), `defs_version` (`s`), `reason_code` (`s`, may be
empty). May be present: `reason` (`s`), `size` (`t`), `cached` (`b`),
`not_inspected` (`as`, since 1.2, see below). `ScanMemfd` and `ScanBuffer` add
`amsi_result` (`u`), `allowed` (`b`, true only for `clean`) and `app_id` (`s`). Callers ignore keys they don't know.

| `verdict` | Meaning | Caller |
|---|---|---|
| `clean` | nothing found in what was inspected; `not_inspected` names contents we recognised but couldn't inspect; or an admin exclusion matched (`reason_code` is `excluded`) | allow |
| `malicious` | at least one detection | block |
| `unscannable` | some or all of it could not be inspected | block |
| `skipped` | not a regular file | block |
| `error` | could not be read | block |

`not_inspected` is present only with `clean`. Each value appears once: `nsis`, `inno`, `msi`, `upx`, `tar`, `rar`, `iso`,
`gzip`, `xz`, `zstd`. The file may start. A missing key doesn't mean the file was fully inspected, only that we
recognised no gap, so no caller may treat it as proof. New values may be added in a MINOR version.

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

The same folder may also hold separate programs that the broker doesn't need to start: `wcos_update_check`, `wcos_update_install`, `wcos_open_gate`, `security_center_status`, `app_permissions`, `app_receipts`.

`app_receipts` is an optional module. The broker loads it only when the configuration key `receipts_store` is set to an absolute path (default: empty, disabled). It then writes redacted scan receipts; see [optional broker scan receipts](../security/PHASE7_PERMISSIONS_SANDBOX_RECEIPTS_SPEC.md#optional-broker-scan-receipts). A missing module or a failed write does not change the scan result or `GetStatus()`.

Also needed: the `rules/` folder beside them, `/etc/wcos/security/broker.json`, the systemd unit, the bus activation file
and the bus policy. From Debian: `python3` and `python3-dbus-next` (required), and `python3-yara` (without it only
SHA-256 matching runs, and `Capabilities` has no `engine:yara`). `/proc` must be mounted.

## Changing this contract

A new method, optional key, error or module raises MINOR. Removing or retyping something, or changing what a
caller must do, raises MAJOR. Either way: a design note, one objection round, and the test in the same commit.
A new error is safe for existing callers because unknown errors already block.
