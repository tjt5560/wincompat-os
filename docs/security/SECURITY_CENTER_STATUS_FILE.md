# Security Center Status File
<!-- SPDX-License-Identifier: MPL-2.0 -->

`security/scanner-proto/security_center_status.py` prints its report to standard output by default. The optional `--output PATH` publishes the report as a file instead and prints nothing on success. The desktop reads this file through `WCOS_SECURITY_STATUS_FILE`.

```sh
python3 -B security/scanner-proto/security_center_status.py \
  --permissions-store "$PERMISSIONS" \
  --output "$STATUS_DIR/status.json"
```

The parent directory must already exist. The command writes a temporary file in that directory, synchronizes it, and atomically replaces the destination, so the desktop always reads a complete report. It can create a new file or replace an earlier Security Center status report.

The file is limited to 65,536 bytes, including the final newline. If pretty-printed output is too large, the command writes compact JSON. If that is also too large, it publishes a small report with `overall` set to `degraded` and the reason `security_status_too_large`. That report contains no granted permissions or receipts.

Degraded inputs still produce a published report with `overall` set to `degraded`, replacing any earlier report.

The command refuses symlinks in the output path, directories, and special files. It also refuses to write to any supplied input file, including a hard link to one, or anywhere inside a supplied definitions, keys, or quarantine directory. It does not overwrite an existing unrelated file. On refusal or a write error, it exits with status `2` and reports the error on standard error.

## File permissions

The published file has mode `0600` by default. If its parent directory has the setgid bit, the file inherits the directory's group and has mode `0640`. Other users never receive read access.

## Proposed guest integration

This integration has not been added to guest images.

- Create `/run/wcos/security-status` with mode `2750`, owner `root`, and group `wcos-users`.
- Run the status command as root with `--output /run/wcos/security-status/status.json`. The resulting file is owned by `root:wcos-users` with mode `0640`.
- Set `WCOS_SECURITY_STATUS_FILE=/run/wcos/security-status/status.json` for the desktop session.
- Do not add the application account `wcos-app` to `wcos-users`. The report can contain application activity and permission details.
- Publish the first report before starting the desktop, and refresh it periodically. Remove the report when the publishing service stops so that the desktop does not continue to show an old one.

The status command and its dependencies must be installed in the guest before this integration can run there.
