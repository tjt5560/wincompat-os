# wcos-scan JSON verdict format, version 1 (frozen)

`wcos_scan.py scan ... --json` prints one JSON document. Fields may be **added** in later versions;
existing fields and the meaning of existing values will not change within `schema_version` 1.
Consumers must ignore unknown fields.

```json
{
  "schema_version": 1,
  "summary": {"files_scanned": 3, "detected": 1, "unscannable": 1, "engines": ["yara", "sha256"],
              "yara_available": true, "seconds": 0.02},
  "results": [ { "path": "...", "verdict": "...", "detections": [], "sha256": "..." } ]
}
```

## Result object

| Field | Type | Meaning |
|---|---|---|
| `path` | string | file as given |
| `verdict` | string | `clean`, `malicious`, `unscannable`, `skipped` or `error` (below) |
| `detections` | array | `{"engine": "yara"\|"sha256", "name": string, "member"?: string}`; `member` is present when the hit was inside an archive and is the member path with `!` between nesting levels, for example `outer.zip!inner.7z!dir/file.exe` |
| `sha256` | string or null | hash of the whole file |
| `size`, `ms`, `pe` | | as before (`pe` only for PE files) |
| `reason`, `reason_code` | string | for `unscannable`, `skipped`, `error`: human text and (unscannable only) the stable code |
| `archive` | object | present only for zip/7z/cab: `format`, `members` (scanned), `expanded_bytes`, `max_depth`, and `problems` (array of `{"code", "reason", "member"?}`) when something could not be inspected |
| `quarantined_as`, `quarantine_error` | string | with `--quarantine` |

## Verdicts

- `malicious`: at least one detection (also when the archive had other problems; the problems are
  still listed under `archive.problems`).
- `unscannable`: no detection, but part of the file could not be inspected. **Fail closed: never
  treat as clean.** `reason_code` is the first problem's code. Unscannable files are never
  quarantined or deleted automatically; policy (block, warn, ask) belongs to the caller.
- `clean`: everything was inspected and nothing matched.
- `skipped`: not a regular file, or over the whole-file size limit. `error`: could not be read, or the
  rule engine failed.

## Exit codes

**Open decision (pending tjt5560 / the coordinator):** the exit code for per-file `error` verdicts
(unreadable file, rule engine failure) and for a failed quarantine of a detected file is *not*
decided. Today they leave the exit code unchanged (1 if anything was detected, else 0 or 3).
Do not rely on this.

0 all clean; 1 at least one detection; 2 usage or runtime error (bad rules, missing path); 3 no
detections but at least one `unscannable` file.

## Archive limits and reason codes

Defaults (override on the command line: `--max-archive-depth`, `--max-archive-members`,
`--max-archive-expanded-mb`, `--max-archive-ratio`, `--max-archive-seconds`). Other limits are
constants in `archive_scan.Limits`. All sizes are counted from bytes actually produced by the
decompressor; sizes declared in headers are used only to reject early, never to trust.

| Limit | Default | Code |
|---|---|---|
| nested archive depth | 3 | `limit_depth` |
| members (entries) over the whole tree, checked from headers before unpacking | 10,000 | `limit_members` |
| total expanded bytes over the whole tree | 256 MiB | `limit_expanded` |
| one member | 64 MiB | `limit_member` |
| expanded : compressed ratio, enforced once 8 MiB have been produced | 200 : 1 | `limit_ratio` |
| wall-clock per top-level file | 60 s | `limit_time` |
| codec dictionary (LZMA/LZMA2) | 64 MiB | `limit_memory` |
| 7z header size | 16 MiB | `corrupt` |

Broker-only codes (`wcos_broker.py`, see [ENGINE_BROKER_IPC.md](../../docs/security/ENGINE_BROKER_IPC.md)): `engine_crash`, `engine_timeout`, `engine_protocol`, `engine_error`. The engine could not give a trustworthy answer, so the verdict is `unscannable`.

Other codes: `encrypted` (encrypted member or header; contents not inspected), `unsupported`
(valid archive using a feature this prototype does not implement: see README), `corrupt`
(malformed, truncated, overlapping zip entries, checksum mismatch, parser failure),
`engine_error` (rule engine failed on a member).

A limit code aborts the scan of that top-level file (detections found before it are kept). The
other codes affect only the member or nested archive concerned; scanning continues with the rest.

## Safety properties

Nothing from an archive is written to disk, no member name is ever used as a path (names are
sanitised for display only), symlink entries are just bytes, and every parser failure becomes a
`corrupt` problem rather than an exception.
