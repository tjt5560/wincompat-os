# Extracting Several Archive Members
<!-- SPDX-License-Identifier: MPL-2.0 -->

The optional `extract-many` command extracts selected regular files from one archive into a new private directory, preserving their folder structure.

```sh
python3 -B security/scanner-proto/archive_scan_hook.py extract-many --staging-root /path/to/staging -- archive.zip docs/a.txt images/b.png
```

It supports the same archive formats as `extract`: `.zip`, `.tar`, `.tar.gz`, `.tar.xz`, `.tar.bz2`, `.tbz2`, `.7z`, and `.cab`. It accepts the same `--rules`, `--hashes`, `--definitions`, and `--keys` options. Put `--` before the archive name so that names beginning with a dash are treated as arguments.

The command reads all selected members from one private copy of the archive and scans every selected member before arranging the returned files. Only if every member is clean does it write one JSON object to standard output. The object contains `schema`, `verdict`, the absolute `extracted_dir`, a `members` list in the order requested, `total_bytes`, and `telemetry_enabled`. Each item in `members` has `member`, `verdict`, `extracted_path`, `sha256`, and `byte_size`. The caller is responsible for removing `extracted_dir` when it is no longer needed.

If any member is detected, cannot be scanned, or is missing, or if the command receives SIGTERM or SIGINT, the whole batch directory is removed and no result is returned. Existing files in the staging directory are left alone. Exit codes match `extract`: `0` for success, `1` for a detection, `3` for an unscannable member, and `2` for other errors or cancellation. Forced termination, such as SIGKILL, cannot run cleanup.

Duplicate selections, ambiguous archive entries, and selections in which one file would also be another file's parent directory are rejected. The existing archive limits apply, including the xz memory limit. The temporary copy of the archive requires additional space in the staging directory while the command runs.

The library function `extract_and_scan_members(archive_path, member_names, *, staging_root, scanner_fn)` provides the same operation. The existing `extract` command and `extract_and_scan_member()` function are unchanged. `extract-many` does not write receipts. Files does not yet call this command.

Host contract:

```sh
python3 -B security/scanner-proto/tests/test_archive_extract_many_contract.py
```
