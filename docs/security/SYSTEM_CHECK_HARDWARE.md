# Optional System Check Hardware Security Diagnostics
<!-- SPDX-License-Identifier: MPL-2.0 -->

`security/scanner-proto/security_system_check.py` can add a read-only diagnostic of kernel and CPU protections. It is off unless requested and is not yet connected to the combined System Check.

```sh
python3 -B security/scanner-proto/security_system_check.py --json --hardware-diagnostics
python3 -B security/scanner-proto/security_system_check.py --json --hardware-diagnostics --hardware-root /path/to/fixture
```

Without `--json`, the command appends a text section after the usual output. `--hardware-root` reads an offline directory containing `proc/` and `sys/`; it requires `--hardware-diagnostics`. The alternate root must not be under `/dev`, `/proc`, or `/sys`, and must not contain `..` or symlinks. An invalid root exits with code 2.

## Integration

The combined System Check (`kernel/systemd-image/wcos_system_check.py`) can call either function:

```python
report = security_system_check.run_security_system_check(hardware_diagnostics=True)
hardware = report["hardware_diagnostics"]

# Or collect only this diagnostic:
hardware = security_system_check.check_hardware_diagnostics()
```

Pass `hardware_root=` to `run_security_system_check()`, or `root=` to `check_hardware_diagnostics()`, to use a fixture.

The default JSON and text reports are unchanged, and the default run does not read these interfaces. When enabled, the JSON report gains only the top-level `hardware_diagnostics` object. The existing `status`, `checks`, and `counts`, and the command's exit code, remain as they would be without the option. Consumers should display the new object's own status and should not treat an absent object as a passing diagnostic.

## Output

```json
{
  "schema": "wcos.security_hardware_diagnostics.v1",
  "status": "warn",
  "checks": [
    {"id": "address_space_randomization", "status": "pass", "value": "full"},
    {"id": "kernel_pointer_restriction", "status": "warn", "value": "unrestricted"},
    {"id": "ptrace_restriction", "status": "unknown", "value": "unknown", "reason": "missing"},
    {"id": "kernel_lockdown", "status": "pass", "value": "integrity"},
    {
      "id": "cpu_vulnerabilities",
      "status": "pass",
      "value": "mitigated",
      "vulnerabilities": [
        {"name": "meltdown", "state": "mitigated"},
        {"name": "spectre_v1", "state": "not_affected"}
      ],
      "unrecognized_count": 0
    }
  ],
  "counts": {"pass": 3, "warn": 1, "unknown": 1}
}
```

Each check has `id`, `status`, and `value`. `status` is `pass`, `warn`, or `unknown`. An unknown check has `value` set to `unknown` and a `reason`: `missing`, `unreadable`, `invalid`, `incomplete`, or `too_many_entries`. The overall diagnostic status is `warn` if any check warns, otherwise `unknown` if any check is unknown, otherwise `pass`. A warning can therefore coexist with unknown checks; inspect `counts` and the individual checks.

| Check | Source | Reported values |
|---|---|---|
| `address_space_randomization` | `/proc/sys/kernel/randomize_va_space` | `0`: `disabled` (warn); `1`: `partial` (warn); `2`: `full` (pass) |
| `kernel_pointer_restriction` | `/proc/sys/kernel/kptr_restrict` | `0`: `unrestricted` (warn); `1`: `restricted` (pass); `2`: `hidden` (pass) |
| `ptrace_restriction` | `/proc/sys/kernel/yama/ptrace_scope` | `0`: `classic` (warn); `1`: `restricted` (pass); `2`: `admin_only` (pass); `3`: `no_attach` (pass) |
| `kernel_lockdown` | `/sys/kernel/security/lockdown` | The bracketed active mode: `none` (warn), `integrity` (pass), or `confidentiality` (pass) |
| `cpu_vulnerabilities` | `/sys/devices/system/cpu/vulnerabilities/` | `vulnerable` (warn), `mitigated` (pass), `not_affected` (pass), or `unknown` |

The CPU check lists recognized vulnerability interfaces in sorted order under `vulnerabilities`. Each entry has a `name` and a `state` of `not_affected`, `mitigated`, `vulnerable`, or `unknown`. Unknown entries also have a `reason`. A mitigation that still describes a remaining vulnerability, such as one involving simultaneous multithreading, is reported as `vulnerable`. A mitigation that describes an unknown state is reported as `unknown`.

If any recognized CPU entry is vulnerable, the CPU check warns. Otherwise, if any entry is unknown or unrecognized, the CPU check is unknown. Unrecognized interface names are not opened or named in the output; they are counted in `unrecognized_count`. A missing or empty CPU vulnerability directory is unknown. More than 128 entries makes the CPU check unknown.

## Reading and privacy

The diagnostic opens files only for reading and does not change settings. It refuses symlinks and non-regular files, and reads at most 4096 bytes per file. Missing, unreadable, and malformed values, including files with no read permission bits, are unknown. Some kernels do not expose Yama ptrace restrictions or lockdown; those checks remain unknown on such systems.

The output contains only fixed categories and recognized vulnerability names. The diagnostic never reads `/proc/cmdline` or device information files, and it does not copy raw CPU status text or fixture paths into the report.

## Tests

```sh
security/scanner-proto/tests/test_security_system_check_hardware_contract.py
```

This host-only contract uses synthetic fixtures.
