# M2 BPF-LSM & fanotify Event-Producer Contract (`wcos.security.event.v1`)
<!-- SPDX-License-Identifier: MPL-2.0 -->

Status: **Draft v1 (M2)**. Companion to [security/M2_M4_ROADMAP.md](../../security/M2_M4_ROADMAP.md),
[docs/security/SECURITY_SUITE_ARCHITECTURE.md](SECURITY_SUITE_ARCHITECTURE.md), and
[docs/security/ENGINE_BROKER_IPC.md](ENGINE_BROKER_IPC.md).

## 1. Purpose & Trust Boundaries

This contract defines the local-only event stream emitted by the kernel-side **BPF-LSM** process
monitor and the **fanotify** file-access producer into `wcos-secd`, which enriches events with
Wine process-map attribution and feeds `BehaviouralEvaluator`
(`security/scanner-proto/behavioural_rules.py`) and the local alert log reader
(`security/scanner-proto/behavioural_cli.py`).

Hard rules:
- **Local-only, zero upload:** Events and alerts stay on-device (`0o600`, no symlinks). Nothing
  is transmitted off-host.
- **Broker-derived identity:** `pid`, `ppid`, `uid`, `app_id` (from `/proc/<pid>/cgroup`
  `app-<id>.scope` or Wine process map), and fanotify file paths (resolved from
  `/proc/self/fd/<fd>`) are always derived by the kernel/broker, never trusted from unprivileged
  client metadata.
- **Fail-closed real-time gate:** On `FAN_OPEN_EXEC_PERM` permission events, if the sandboxed
  scanner engine is unavailable, timed out, or returns a protocol error, `wcos-secd` replies
  `FAN_DENY` and reports degraded status (M2 acceptance #8).
- **Bounded memory under flood:** Ring buffers and per-PID maps are strictly size-capped. On
  ring-buffer overflow, the producer increments a monotonic `ring_drops` counter rather than
  growing unbounded queues.

## 2. Event Sources & Event Kinds

| Source (`source`) | Kernel hook / mask | Contract `kind` | Mapped `ProcessEvent.kind` | Notes |
|---|---|---|---|---|
| `bpf_lsm` | `bprm_committed_creds` | `exec` | `exec` | Native ELF or Wine PE launch |
| `bpf_lsm` | `task_alloc` / `sched_process_fork` | `fork` | *(state update only)* | Propagates Wine prefix/wineserver to child PID |
| `bpf_lsm` | `task_free` / `sched_process_exit` | `exit` | `exit` | Immediately frees per-PID & Wine-map state |
| `bpf_lsm` | `inode_rename` | `rename` | `rename` | Carries canonical `path` and `dst_path` |
| `bpf_lsm` | `inode_unlink` | `unlink` | `unlink` | Carries canonical `path` |
| `bpf_lsm` | `socket_connect` | `connect` | *(telemetry/firewall hook)* | Local metadata (`dst_addr`, `dst_port`, `proto`) |
| `fanotify` | `FAN_CLOSE_WRITE` | `write` | `write` | Path resolved via `/proc/self/fd/<fd>` |
| `fanotify` | `FAN_OPEN_EXEC_PERM` | `open_exec_perm` | `exec` | Synchronous fail-closed scan gate. Most likely fires for Wine's loader, not the Windows program it opens; the M2 hook is open until a guest test |

## 3. Canonical Record Schema (`wcos.security.event.v1`)

Each line in the local JSONL adapter (max `16384` bytes, UTF-8, no NUL bytes, no `NaN`/`Infinity`)
is a JSON object with:

```json
{
  "schema": "wcos.security.event.v1",
  "seq": 1042,
  "ts": 1734470400.125,
  "source": "fanotify",
  "kind": "write",
  "pid": 4201,
  "ppid": 4180,
  "uid": 1000,
  "app_id": "app-wine.scope",
  "exe": "/usr/bin/wine64",
  "path": "/home/wcos-user/Documents/report_0.docx",
  "dst_path": "",
  "bytes_written": 4096,
  "ring_drops": 0,
  "wine": {
    "pid": 4201,
    "wineserver_pid": 4180,
    "prefix": "/home/wcos-user/.wine",
    "pe_path": "C:\\Users\\wcos-user\\Downloads\\locker.exe"
  }
}
```

Required fields: `schema` (`"wcos.security.event.v1"`), `ts` (finite number), `source`
(`"bpf_lsm"` or `"fanotify"`), `kind` (from Section 2), `pid` (positive integer).

Optional fields: `seq` (non-negative int), `ppid`, `uid`, `app_id`, `exe`, `path`, `dst_path`,
`bytes_written`, `ring_drops` (non-negative int), `wine` (object or `null`).
Optional process identity fields `process_start_time` and `boot_id` are described in Section 10.

## 4. Wine Process-Map Attribution

Per `security/M2_M4_ROADMAP.md` (M2 process monitor & acceptance #3), Windows apps running under
Wine and native Linux processes appear in one unified view:

- `wine.pid`: Linux PID of the Wine process (must match top-level `pid` when present).
- `wine.wineserver_pid`: Linux PID of the owning `wineserver` instance (positive int).
- `wine.prefix`: Canonical `WINEPREFIX` directory path (e.g. `/home/wcos-user/.wine`).
- `wine.pe_path`: PE image path (Windows or POSIX path, e.g. `C:\Program Files\7-Zip\7z.exe`).

Enrichment rules implemented in `security/scanner-proto/event_consumer.py`:
1. When an event carries a valid `wine` object, `WineProcessMap` records `(pid -> WineProcessInfo)`
   in an LRU-bounded table (`max_entries=1024`).
2. On `fork` (`pid = child`, `ppid = parent`), if `ppid` is tracked in `WineProcessMap` and the
   event does not supply a new `wine` object, the child inherits the parent's `prefix` and
   `wineserver_pid` until it `exec`s a new PE/ELF or exits.
3. On `exit`, the PID is removed immediately from both `WineProcessMap` and `BehaviouralEvaluator`.
4. When adapting a tracked Wine process to `BehaviouralEvaluator`'s `ProcessEvent`:
   - `app_id` is normalized to `wine:<pe_basename>` (lowercased, bounded to 64 chars) so alerts and
     exclusions attribute activity to the Windows app rather than generic `wine64-preloader`.
   - `exe` prefers the Wine `pe_path` when available, falling back to the Linux `exe`.
   - Alerts emitted for a Wine process carry `wine` attribution (`prefix`, `wineserver_pid`,
     `pe_path`) alongside standard `BehaviouralAlert` fields when serialized by the consumer.

## 5. Optional App Activity Receipts

`EventConsumer(receipts_store=PATH)` appends receipts to the existing `wcos-app-receipt-v1`
store through `security/scanner-proto/app_receipts.py`. Without this argument, the consumer
writes no receipts and accepts the same records as before.

- Each validated `connect` event writes one `network_egress` receipt. A `bpf_lsm` connect event
  may include all three of `dst_addr` (IPv4 or IPv6), `dst_port` (1–65535), and `proto`
  (`tcp` or `udp`). These fields are accepted only when receipts are enabled. A connect event
  without them remains valid and writes a generic receipt.
- Each behavioural alert writes one `file_touch_summary` receipt whose summary identifies it as
  a behavioural alert, with its rule ID and severity. Other events without alerts write no receipt.
- Both receipt types use outcome `info`, because these events do not establish that an action was
  allowed or blocked. Receipts omit file paths, destination addresses and ports, and alert evidence.
  Wine IDs such as `wine:tool.exe` become `wine.tool.exe`. App IDs containing private data or
  unsupported characters are recorded as `unknown`.
- Invalid records raise `ValueError` before writing a receipt. Events with a negative timestamp
  also write no receipt, while their original processing and alerts are preserved.
- A failed receipt write increments `stats["receipt_write_failures"]`, sets `last_receipt_error`
  to `receipt_write_failed`, and logs a warning without the event or path. The consumer still
  returns the original event and alerts. `consume_jsonl_stream()` includes `receipts_written`,
  `receipt_write_failures`, and `last_receipt_error` only when receipts are enabled; these counts
  are cumulative for the consumer. The stream refuses to use the receipts store as its event or
  alert output file.

This integration is host-only and opt-in. It does not change the guest status files.

## 6. Host-Only Command Line

```sh
python3 -B security/scanner-proto/event_consumer.py events.jsonl
python3 -B security/scanner-proto/event_consumer.py - --receipts-store receipts/receipts.jsonl --alerts-out alerts.jsonl
```

The input is a regular JSONL file or `-` for standard input (the default). The command prints
the stream summary as JSON. Without `--receipts-store`, it uses the default consumer and writes
no receipts. `--events-out` and `--alerts-out` optionally write normalized events and alerts.
Input, event output, alert output, and receipts must use distinct files.

Before writing anything, the command reads the input into a private temporary file and checks
the total limits: `--max-lines` (default 100,000, including blank lines) and `--max-input-bytes`
(default and maximum 64 MiB). Exceeding either limit exits with an error and writes no output.
A line longer than `--max-line-bytes` (default 16 KiB, maximum 1 MiB) is counted as malformed.
Input files and event or alert output files must not be symlinks.

Exit codes: `0` for success without alerts, `1` when behavioural alerts were emitted, `2` for
an input, usage, or output error, and `3` when one or more receipt writes failed. With `--strict`,
malformed lines also cause exit code `2`. Receipt write failures take precedence over the other
summary-based exit codes; the summary and any requested alert output are still written.
This command is not installed in or enabled for the guest.

## 7. Host-Only Receipts Status Check

```sh
python3 -B security/scanner-proto/event_receipts_status_check.py
```

This command feeds synthetic events through `event_consumer.py --receipts-store` and reads the
resulting temporary store with `security_center_status.py --receipts-store`. It confirms that
redacted network and behavioural receipts appear, that invalid events write nothing, and that
missing, corrupt, or symlinked stores remain degraded without displaying receipts. It prints a
JSON result and exits `0` on success or `1` on failure. All data is temporary; the command installs
and enables nothing in the guest.

## 8. Reference Implementation & Verification

- Consumer & Wine process-map enricher: `security/scanner-proto/event_consumer.py`
- Mock producer, 10,000-exec attribution workload, and CLI integration tests:
  `security/scanner-proto/tests/test_event_consumer.py` (wired into
  `security/scanner-proto/tests/smoke.sh`).
- Optional receipts contract with synthetic events:
  `security/scanner-proto/tests/test_event_consumer_app_receipts_contract.py`.
- Host-only command-line contract with synthetic events:
  `security/scanner-proto/tests/test_event_consumer_cli_contract.py`.
- Host-only receipts status check contract:
  `security/scanner-proto/tests/test_event_receipts_status_check_contract.py`.

## 9. Optional Open-Gate Event Output

`security/scanner-proto/wcos_open_gate.py` can append `FAN_CLOSE_WRITE` events as
`wcos.security.event.v1` JSONL records with `source` set to `fanotify` and `kind` set to `write`.
This output is disabled by default and is not enabled in the guest. Enable it on an enabled gate
with `run --config FILE --events-out /absolute/path/events.jsonl`, or set the JSON configuration
key `events_out` to that path. If the gate itself is disabled, it exits without creating the file.

- The gate opens the output before placing fanotify marks. The file must be a regular file owned
  by the gate, with mode `0600`, no symbolic links, and a single hard link. It must differ from the
  gate's configuration, pending-file, denial-log, and broker-socket paths. Only one gate can write
  to the file at a time. Existing content is preserved and new records are appended.
- If a restarted gate inherits fanotify marks and the output is on a marked filesystem, the gate
  skips opening the output to avoid a deadlock.
- The output includes every `FAN_CLOSE_WRITE` event received from the marked filesystems, including
  non-executable files, except events from the gate itself or events concerning the output file.
- The PID comes from the kernel event. The gate checks the pidfd when one is supplied and reads
  the parent PID, real UID, executable, and cgroup from `/proc`. The application ID is the
  `app-<id>.scope` cgroup component, or `unknown`. The file path comes from `/proc/self/fd/<fd>`.
  The gate does not read process command lines or environment variables. Wine attribution remains
  the responsibility of `event_consumer.py`.
- Fanotify does not report how many bytes were written, so `bytes_written` is omitted and the
  consumer treats it as zero.
- A background thread writes from a queue bounded by `events_queue_size` (default 256, range
  1–4096). When the queue is full, the new event is dropped. Events whose identity or path cannot
  be recorded, failed writes, and kernel `FAN_Q_OVERFLOW` notifications also count as drops; one
  overflow notification counts as one drop because the kernel does not report the number lost.
- Each written record's `ring_drops` contains the drops not yet reported by an earlier record.
  `event_consumer.py` adds these values together. On shutdown, the gate prints the total and any
  still-unreported drops to standard error if any occurred.
- The output file is limited to 64 MiB, matching the consumer's input limit. It is not rotated
  automatically; once full, further events are dropped.
- If the output cannot be opened or written, the gate continues with its existing scanning and
  fail-closed permission decisions. Invalid output configuration is rejected at startup.
- The private output contains local file paths and is not uploaded.

Host contract: `security/scanner-proto/tests/test_open_gate_event_output_contract.py`.

## 10. Optional Wine Attribution from a Trusted Mapping

The host-only event consumer can attribute `fanotify` write events to Windows applications using
a private mapping file written by the trusted compatibility launcher:

```sh
python3 -B security/scanner-proto/wcos_open_gate.py run --config gate.json \
  --events-out /absolute/private/events.jsonl --events-process-identity
python3 -B security/scanner-proto/event_consumer.py /absolute/private/events.jsonl \
  --wine-map /absolute/private/wine-map.json --events-out /absolute/private/normalized.jsonl
```

Both options are disabled by default and neither is enabled in the guest. Without `--wine-map`,
the consumer keeps its existing behavior and reads no mapping file. The Python equivalent is
`EventConsumer(wine_mapping=PATH)`.

The open gate's existing write events do not contain the process start time. Enable
`--events-process-identity`, or set the gate configuration field `events_process_identity` to
`true`, to add two optional fields to those events:

- `process_start_time`: field 22 of `/proc/<pid>/stat`, the process start time in clock ticks
  since boot.
- `boot_id`: the contents of `/proc/sys/kernel/random/boot_id`, without the trailing newline.

These fields are recorded when the gate receives the event, so the consumer can process the file
after the process exits. If the boot ID cannot be read, the gate still records the event without
it, and the consumer leaves that event unattributed.

### Mapping format for the compatibility launcher

The mapping is one UTF-8 JSON object:

```json
{
  "schema": "wcos.wine.mapping.v1",
  "boot_id": "01234567-89ab-cdef-0123-456789abcdef",
  "processes": [
    {
      "pid": 4201,
      "process_start_time": 123456,
      "uid": 1000,
      "wineserver_pid": 4180,
      "prefix": "/srv/wine/example",
      "pe_path": "C:\\Program Files\\Example\\Editor.exe"
    }
  ]
}
```

| Field | Meaning |
|---|---|
| `schema` | Must be `wcos.wine.mapping.v1`. |
| `boot_id` | Lowercase boot ID of the Linux boot in which these processes ran. |
| `processes` | List of process entries; may be empty. |
| `pid` | Positive Linux PID of the process that writes files, in the same PID namespace as the gate. |
| `process_start_time` | Non-negative integer from field 22 of that process's `/proc/<pid>/stat`. |
| `uid` | Real user ID of the process, the first `Uid` value in `/proc/<pid>/status`. |
| `wineserver_pid` | Positive Linux PID of the owning `wineserver`. |
| `prefix` | Normalized absolute POSIX path of the Wine prefix. |
| `pe_path` | Absolute Windows or POSIX path of the Windows program. |
| `valid_from`, `valid_until` | Optional Unix timestamps in seconds. The entry applies from `valid_from` (inclusive) until `valid_until` (exclusive). An omitted boundary is unbounded. |

Paths are limited to 512 characters and must not contain control characters. The file may be at
most 1 MiB and contain at most 4096 entries. Unknown fields, duplicate JSON keys, and overlapping
entries for the same PID and start time reject the entire file. Different generations of a reused
PID can appear as separate entries.

The trusted launcher must record the PID, start time, and user ID itself and verify that the
process did not change while reading them. It must not accept these identities directly from an
untrusted Windows application. Each child process needs its own entry; mapped write attribution
is not inherited from a parent. If a process replaces its program with `exec`, its PID and start
time stay the same. In that case, close the previous entry with `valid_until` and add a new entry
with the same time as `valid_from`, or remove the old entry.

Store the file with mode `0600` in a directory with mode `0700`. Both must be owned by root or the
user running the consumer. The file must be a regular file with one hard link, and no component
of its path may be a symbolic link. Publish updates by writing a new private file in the same
directory and atomically renaming it over the previous one. The consumer reads one snapshot when
it starts. An unsafe, missing, or invalid mapping causes the command to exit with status 2 before
writing output. The mapping cannot also be an output or receipts file.

### Matching behavior

A `fanotify` write is attributed only when its PID, process start time, boot ID, and user ID match
an entry and its timestamp falls within that entry's interval. The normalized event then uses
`wine:<pe_basename>` and the Windows program path, and behavioural alerts and optional receipts
use the same application.

Unknown processes, reused PIDs, different users or boots, and older events without process start
information remain unattributed. They keep their original Linux application ID and executable,
except that an original application ID beginning with `wine:` becomes `unknown`. In this mode,
embedded `wine` data and earlier consumer state do not attribute `fanotify` writes. Other event
types retain their existing behavior. When the process identity or attribution changes between
write events, the consumer clears that PID's previous behavioural state so separate processes do
not share attribution or document counts.

The summary includes `wine_mapping_attributed` and `wine_mapping_unattributed` only when the
mapping is enabled. The mapping is local and is not uploaded.

Host contract: `security/scanner-proto/tests/test_event_consumer_wine_mapping_contract.py`.

## 11. Optional Monitoring Health Record

The open gate can maintain a separate private health record for its event output. This is disabled
by default and is not enabled in the guest. Enable it together with `events_out` using
`run --config FILE --events-out /absolute/path/events.jsonl --events-health /absolute/private/health.json`,
or set the JSON configuration key `events_health`.

- The health file must be a regular `0600` file owned by the gate, with a single hard link and no
  symbolic links. Its parent directory must be owned by the gate and have mode `0700`. The file
  must differ from the event output and the other gate files, and only one gate can write it.
- The gate opens the health file before placing fanotify marks and updates it through that open
  descriptor. The fixed 2048-byte file contains two checksummed copies, written alternately. If one
  copy is interrupted, the other remains readable.
- A separate background thread updates the record when events are dropped or event output fails,
  without waiting for another event or for shutdown. The record contains the schema
  `wcos.security.monitoring-health.v1`, a generation number, `dropped_events`, `output_failures`,
  `last_output_failure`, `pending_events`, the gate state (`running` or `stopped`), and a checksum.
  It contains no file paths, process identifiers, or error messages.
- Failure codes are `output_unavailable`, `output_full`, `write_failed`, and `shutdown_timeout`.
  `pending_events` is the number of queued events remaining if shutdown timed out.
- Counts accumulate across restarts that use the same health file. To reset them, stop the gate and
  remove the health file.
- If a restarted gate inherits fanotify marks and the health file is on a marked filesystem, the
  gate skips opening it. Any previous health record then remains unchanged, so place the health
  file on a filesystem that the gate does not mark.
- If the health record cannot be opened or written, the gate continues with its existing scanning
  and fail-closed permission decisions. Failed health writes are retried while the gate runs.

Read the record with `security/scanner-proto/security_center_status.py --monitoring-health
/absolute/private/health.json`. The reader must be the file owner or root. The resulting
`monitoring` object contains the same counts and fixed failure code. Any recorded drop or output
failure makes both `monitoring.status` and the overall status `degraded`. A missing, unsafe, or
unreadable record also makes them `degraded`. Without this option, the status report is unchanged.

Host contract: `security/scanner-proto/tests/test_open_gate_monitoring_health_contract.py`.

## 12. Optional Event Output Rotation

Rotation is disabled by default. Enable it on an enabled gate with
`run --config FILE --events-out /absolute/private/events.jsonl --events-rotation`,
or set `events_rotation` to `true` in the gate configuration. `--events-segments N`, or
`events_segments`, sets the number of retained segments, including the active one. The default is
4 and the allowed range is 2 to 16. Each segment holds at most 64 MiB.

- The parent directory must be owned by the gate and have mode `0700`. All segments and the
  supporting files are private `0600` regular files without symbolic links or additional hard links.
- The segments are `events.jsonl`, `events.jsonl.1`, and so on. The gate opens all of them before
  placing fanotify marks and reuses the oldest segment when all are full. The active segment is
  therefore not always `events.jsonl`; use the rotated consumer option to read the complete set.
- `events.jsonl.rotation` stores the segment order and loss counts. `events.jsonl.cursor` stores
  the progress of a single consumer. Keep the same segment count when restarting. A rotated set
  cannot be reopened with rotation disabled.
- An existing event file is retained as the first segment when rotation is first enabled.
  Sequence numbers continue across restarts while rotation is enabled.

Read unconsumed events with:

```sh
python3 -B security/scanner-proto/event_consumer.py /absolute/private/events.jsonl --rotated
```

The consumer reads retained segments from oldest to newest and saves its cursor after processing.
Subsequent runs return only newer events. If the unconsumed data exceeds the consumer's input
limits, it processes a prefix and reports `rotation_remaining`; run it again to read the rest.
The summary also includes `rotation_consumed` and `rotation_lost_events`, the latter being the
number of events removed since the previous cursor. Only one rotated consumer can run at a time
for the same set. The consumer holds a shared lock while reading and processing, so the gate's
background event writer waits during that period; permission decisions do not wait for it.
Before publishing output, the rotated consumer saves the prepared batch in the private file
`events.jsonl.consumer-pending`. Normalized events and alerts are published by atomic replacement.
Receipts are appended in one atomic replacement together with a recovery marker stored as an
extended attribute, so the receipt format stays unchanged. If extended attributes are unavailable,
recovery uses the identity of the replacement receipt file instead. In that case, if another writer
has changed the receipt store before recovery, the consumer stops and keeps the recovery file.

If the consumer stops before saving its cursor, the next `event_consumer.py --rotated` run completes
the saved batch in its original output files without appending its receipts again, then saves the
cursor. The recovered summary includes `"rotation_recovered": true`. Newer events are left for the
following run. A retry that names different output files or a different receipts store is rejected
while the interrupted batch is pending. A damaged or unsafe recovery file also stops consumption.
If a receipt write fails, the consumer reports the failure and advances the cursor as before.

If rotation removes a segment containing events the consumer has not read, the monitoring health
record from Section 11 records `rotation_lost_segments` and `rotation_lost_events`. Security Center
reports `monitoring_rotation_loss` and marks monitoring as degraded. These counts persist across
restarts. If health recording is enabled later, it picks up the loss counts stored with the
rotated set. Rotation or output failures do not change the gate's fail-closed permission decisions.

Host contract: `security/scanner-proto/tests/test_open_gate_event_rotation_contract.py`.

Recovery contract: `security/scanner-proto/tests/test_event_consumer_rotation_recovery_contract.py`.
