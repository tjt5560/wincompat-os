# Optional Security Center Hardware Security Diagnostics
<!-- SPDX-License-Identifier: MPL-2.0 -->

`security/scanner-proto/security_center_status.py --hardware-diagnostics` adds the read-only kernel and CPU hardware security diagnostics from `security/scanner-proto/security_system_check.py` to the Security Center report. It is disabled by default.

```sh
python3 -B security/scanner-proto/security_center_status.py --hardware-diagnostics
python3 -B security/scanner-proto/security_center_status.py --hardware-diagnostics --output /path/to/status.json
```

Without `--hardware-diagnostics`, the default Security Center report is unchanged and `security_system_check.py` is not loaded or executed.

- `--hardware-root PATH` selects an alternate root directory for host testing. It requires `--hardware-diagnostics`, rejects symlinks or unsafe paths, and `--output` refuses to write inside it.

Python callers can use:

```python
report = security_center_status.build_status(
    hardware_diagnostics=True,
    hardware_root="/path/to/synthetic-root",  # optional; defaults to /
)
```

## Published fields

The report keeps its existing schema, `wcos.security_center.status.v1`, and adds one top-level object, `hardware_diagnostics`, using `wcos.security_hardware_diagnostics.v1`:

- `status`: `pass`, `warn`, or `unknown`
- `checks`: five fixed read-only checks (`address_space_randomization`, `kernel_pointer_restriction`, `ptrace_restriction`, `kernel_lockdown`, `cpu_vulnerabilities`)
- `counts`: `{"pass": N, "warn": N, "unknown": N}`
- `reason` (only when the diagnostic module or output is unavailable): `hardware_module_unavailable` or `diagnostic_unavailable`

| `hardware_diagnostics.status` | Added to top-level `reasons` | Effect on top-level `overall` |
|---|---|---|
| `pass` | None | No change |
| `warn` | `hardware_diagnostics_warn` | `attention`, unless another problem makes it `degraded` |
| `unknown` | `hardware_diagnostics_unknown` | `attention`, unless another problem makes it `degraded` |

Security Center rebuilds `hardware_diagnostics` from allow-listed check IDs, statuses, values, reasons, and known CPU vulnerability names, discarding any unexpected fields. Malformed or inconsistent results fail closed to `unknown` (`diagnostic_unavailable`). The oversized desktop fallback report retains this sanitized object.

## Desktop integration note

When enabled, Security Center loads `security_system_check.py` from its own directory (with a fallback to `/usr/libexec/wcos/security_system_check.py` only for an installed copy in `/usr/lib/wcos/security`). The diagnostic only reads fixed `/proc/sys/kernel` and `/sys/kernel`/`/sys/devices/system/cpu/vulnerabilities` interfaces and requires no network access or privilege changes.
