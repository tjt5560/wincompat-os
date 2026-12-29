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

## Host-only installation check

```sh
python3 -B security/scanner-proto/security_center_install_check.py
python3 -B security/scanner-proto/security_center_install_check.py --installed-root /path/to/staged-root
```

The first command stages the status command and its dependencies from `security/scanner-proto/` into a temporary root. The second checks the files already present under the given root by copying them into a temporary root, leaving the given root unchanged. Both run only the staged copies, publish synthetic reports with `--output`, and remove the temporary root afterwards.

The check publishes a protected report from signed synthetic definitions, then verifies that corrupt or missing inputs, tampered definitions, and an oversized report each publish a degraded report. Every published file must be a regular JSON file of at most 65,536 bytes with mode `0640` in the setgid directory. It also checks that the command refuses symlinks and input-store overwrites. The command prints JSON and exits with `0` on success or `1` on failure.

Install these 15 files together in `/usr/lib/wcos/security/`, owned by `root:root` with mode `0644`:

```text
amsi_stub.py
app_permissions.py
app_receipts.py
archive_scan.py
behavioural_cli.py
behavioural_rules.py
crash_rollback.py
definitions.py
ipc.py
quarantine.py
sandbox.py
security_center_status.py
wcos_broker.py
wcos_dbus.py
wcos_scan.py
```

These 15 files are the core set needed to publish the status report. Desktop images also install two optional helpers in the same folder, with the same owner and mode, so that `--pack-status` can work:

```text
precompiled_rules.py
wcos_defs.py
```

They are only used when `--pack-status` is passed, and `wcos-security-status.service` does not pass it. If they are missing, `--pack-status` reports `status: "unknown"` with `reason: "pack_status_module_unavailable"` and core protection is not marked degraded. See `GUEST_PACK_STATUS.md`.

Run the installed command with Python 3. Verifying signed definitions also requires one of `libcrypto.so.3`, the Python `cryptography` package, or OpenSSL 3. YARA and `dbus_next` are optional for publishing this report. The separate launcher client at `/usr/libexec/wcos/wcos_scan.py` is not used.

The output field `missing_dependencies` lists files missing from the checked source or staged root. The separate field `guest_installer` lists required files that `kernel/boot/install-security.sh` does not currently install. The latter is informational and does not change the exit status of the staged check. This check does not install anything in a guest image.
