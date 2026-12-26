# How to Test and Report Windows App Compatibility on WCOS
<!-- SPDX-License-Identifier: MPL-2.0 -->

This plain-language guide explains how outside testers and community reporters can test a Windows
`.exe` offline on WCOS, export an opt-in redacted compatibility report (`wcos-compat-report-v1`),
inspect every field before sharing, and triage collected reports locally.

WCOS never sends telemetry or compatibility reports automatically. Everything in this workflow runs
100% offline.

## 1. Before You Test

- Verify your Live USB image offline using [Live ISO Verification](../security/LIVE_ISO_VERIFICATION.md).
- Check whether the app is already listed in the [Compatibility List](COMPATIBILITY_LIST.md)
  (generated from `compat/apps/compat_center.json`: currently **23 Works** and **1 Unstable**,
  `sqlitebrowser-3.13.1-x86`, with tested alternative `sqlite-tools-3.55.0`) or the detailed
  [Compatibility Status](COMPATIBILITY_STATUS.md) and
  [Browser and PDF Feasibility Note](BROWSER_AND_PDF_FEASIBILITY.md).
- Look up verified **Works** alternatives offline for an unstable app or unsupported category
  (such as `SQLite GUI`, `PDF reader`, `archive manager`, or `web browser`) using `compat_cli.py`:

  ```bash
  # Human-readable suggestions (also shown automatically when `search` finds no direct match):
  python3 compat_cli.py alternatives "SQLite GUI"
  python3 compat_cli.py alternatives "web browser"

  # Machine-readable JSON output:
  python3 compat_cli.py alternatives "PDF reader" --json
  ```

## 2. Test a Windows `.exe` Offline

1. Boot the WCOS Live USB offline (**Try WCOS without installing**) with no network connection or
   account prompt.
2. Double-click the `.exe` in the file manager, or launch it from a terminal:

   ```bash
   python3 compat_cli.py check /path/to/app.exe
   wcos-open start /path/to/app.exe
   ```

3. **What happens automatically:**
   - WCOS checks the local Compatibility Center metadata (`compat_center.json`).
   - `wcos-run` runs the mandatory local security scan before launching the app in an offline Wine
     prefix (no automatic Gecko/Mono downloads).
   - `.msi` installers fail closed (`msi-unsupported`) until package-level scanning is enabled;
     prefer portable or standalone `.exe` builds during testing.
   - If an app is marked **Unstable**, choosing **Try anyway** still goes through `wcos-run` and
     its local security scan, and closing a normally running app never counts as a crash.
   - `compat_cli.py check` also runs a bounded, read-only (`O_NOFOLLOW`) PE import-table preflight
     and flags tracked Wine 10.0 DLL gaps before you hit a cryptic exit code.

### Check Known Wine Gaps Before Filing a Report (`compat_cli.py triage`)

Before exporting a new compatibility report for an app that exits immediately or reports a missing
DLL, run the offline triage helper against the `.exe`, exit code, or missing DLL name:

```bash
# Inspect a Windows .exe import table for known Wine 10.0 gaps:
python3 compat_cli.py triage --file /path/to/app.exe

# Or triage by observed Wine exit code, missing DLL, or app category:
python3 compat_cli.py triage --exit-code 53 --dll icuuc.dll --query "password manager"
python3 compat_cli.py triage --file /path/to/app.exe --json
```

- **GAP-001 (`icuuc.dll` / `icuin.dll` / `icu.dll`, Wine exit code `53` / `ERROR_MOD_NOT_FOUND`):**
  Qt6 Windows builds that import Windows ICU runtime DLLs exit immediately under Wine 10.0.
  **Workaround:** try a Qt5 or portable build when available (for example, `keepassxc-portable-2.7.12`
  is verified **Works** in Compatibility Center). See
  [Wine 10.0 Known Compatibility Gaps](WINE_KNOWN_GAPS.md) for the full tracked list.
- Malformed or truncated PE headers fail closed during import preflight so corrupt downloads are
  flagged clearly before you file a report.

## 3. Export an Opt-In Redacted Report (`wcos-compat-report-v1`)

Choose either the desktop UI or the offline CLI from the Live-USB tester bundle:

### Option A: Desktop Compatibility Center

1. Open **Compatibility Center** and select the app.
2. Click **Report issue…** to open the offline **Export Report** dialog.
3. Pick an `observed_status` (`works`, `works_with_issues`, `unstable`, or `not_working`) and add an
   optional short note.
4. Review the **read-only JSON preview** — personal paths, email addresses, IPv4 addresses, MAC
   addresses, UUIDs, and tokens are redacted live.
5. Toggle the **opt-in switch** (off by default) and click **Save local report** to write a mode
   `0600` JSON file locally.

### Option B: Offline CLI (`compat_cli.py report`)

```bash
# 1. Preview the exact redacted JSON first (nothing is written):
python3 compat_cli.py report --app putty-0.85 --status works   --comment "Clean launch on Live USB"

# 2. Save locally (mode 0600) only after reviewing every field:
python3 compat_cli.py report --app putty-0.85 --status works   --comment "Clean launch on Live USB"   --save /tmp/wcos-compat-feedback.json --opt-in
```

## 4. Inspect the Exact 10-Key JSON Schema Before Sharing

Every `wcos-compat-report-v1` file contains **exactly 10 keys** (extra keys, symlinks, FIFOs, and
files over 16 KiB are rejected fail-closed):

| Key | Meaning |
|---|---|
| `schema` | Always `"wcos-compat-report-v1"` |
| `app_id` | Corpus app ID or normalized app identifier |
| `app_version` | Tested application version string |
| `observed_status` | One of `works`, `works_with_issues`, `unstable`, `not_working` |
| `wcos_version` | WCOS image or Live-USB version label |
| `wine_version` | Wine runtime version string |
| `gpu_tier` | Detected graphics tier (`Full`, `Desktop-only`, `virtual-kms`, or `unknown`) |
| `alternative_installed` | Boolean indicating whether a tested alternative was used |
| `failed_checks` | List of short failure labels, if any |
| `comment` | Optional redacted short note (emails, paths, IPs, MACs, UUIDs, tokens scrubbed) |

Always open the saved JSON file and verify it contains no personal details before sharing it.

## 5. Triage Collected Reports Offline (`feedback_triage.py`)

Maintainers and community coordinators can aggregate one or more saved `wcos-compat-report-v1`
files offline against `compat/apps/compat_center.json`:

```bash
python3 compat/apps/feedback_triage.py /path/to/reports_dir   --out-json /tmp/triage.json   --out-md /tmp/triage.md
```

Each valid report is classified into one of four buckets (`confirmed_works`, `known_unstable`,
`new_regression`, `unknown_app`) in a deterministic `wcos-compat-feedback-triage-v1` summary, while
any malformed, oversized, symlinked, or PII-bearing report is rejected fail-closed.

## 6. Combine a Compatibility Report with Hardware Diagnostics Offline (`compat_cli.py triage-bundle`)

When testing on bare metal or the WCOS Live USB, you can pair a saved `wcos-compat-report-v1`
file with an optional redacted `wcos-hw-report-v1` hardware diagnostic bundle captured by
`wcos-hw-report` using the offline `triage-bundle` subcommand (included in the staged Live-USB
tester bundle so it runs completely out-of-tree):

```bash
# Combine both reports into deterministic PII-redacted JSON + plain-language Markdown:
python3 compat_cli.py triage-bundle \
  --compat-report /tmp/wcos-compat-feedback.json \
  --hw-report /tmp/wcos-hw-report.json

# Or save atomic 0600 JSON and Markdown files locally:
python3 compat_cli.py triage-bundle \
  --compat-report /tmp/wcos-compat-feedback.json \
  --hw-report /tmp/wcos-hw-report.json \
  --out-json /tmp/triage-bridge.json \
  --out-md /tmp/triage-bridge.md
```

- `--hw-report` is optional; omitting it still validates and classifies the `wcos-compat-report-v1`
  file offline (`gpu_tier_match: "not_attached"`).
- Both inputs and the merged `wcos-compat-triage-bridge-v1` summary fail closed (exit `2`) on
  malformed or truncated JSON, oversized files, schema/version mismatches, symlinks or
  `/dev`/`/proc`/`/sys` paths, or any unredacted PII or secrets.
