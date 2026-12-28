# Optional Security Center Loaded Firewall Diagnostic
<!-- SPDX-License-Identifier: MPL-2.0 -->

`security/scanner-proto/security_center_status.py --firewall-live` adds the read-only diagnostic from [SYSTEM_CHECK_FIREWALL_LIVE.md](SYSTEM_CHECK_FIREWALL_LIVE.md) to the Security Center report. It is disabled by default.

```sh
python3 -B security/scanner-proto/security_center_status.py --firewall-live
python3 -B security/scanner-proto/security_center_status.py --firewall-live --output /path/to/status.json
```

The same JSON is written to standard output or published with `--output`. Without `--firewall-live`, the report is unchanged and the command doesn't load or run this diagnostic.

- `--firewall-policy PATH` selects the saved policy. The default is `/etc/wcos/firewall.toml`. The bundled example policy is never used as a substitute.
- `--firewall-cgroup-root PATH` selects the cgroup root. The default is `/sys/fs/cgroup`.
- Both path options require `--firewall-live`. `--output` refuses to overwrite the policy or write inside the cgroup root.

Python callers can use:

```python
report = security_center_status.build_status(firewall_live=True)
```

`build_status()` also accepts `firewall_policy_path`, `firewall_cgroup_root`, and `firewall_nft_run`, the last for supplying a simulated command runner in host tests.

## Published fields

The report keeps its existing schema, `wcos.security_center.status.v1`, and gains one top-level object, `firewall_live`. This object uses the same schema as the System Check diagnostic.

```json
{
  "firewall_live": {
    "schema": "wcos.security_firewall_live.v1",
    "status": "warn",
    "state": "missing",
    "reason": "rules_missing",
    "counts": {
      "expected_rules": 16,
      "loaded_rules": 15,
      "missing_rules": 1,
      "changed_rules": 0,
      "extra_rules": 0,
      "missing_chains": 0,
      "changed_chains": 0,
      "extra_chains": 0,
      "extra_object_lines": 0
    }
  }
}
```

| `firewall_live.state` | `firewall_live.status` | Added to top-level `reasons` | Effect on top-level `overall` |
|---|---|---|---|
| `matching` | `pass` | None | No change |
| `fallback` | `warn` | `firewall_live_fallback` | `attention`, unless another problem makes it `degraded` |
| `missing` | `warn` | `firewall_live_missing` | `degraded` |
| `changed` | `warn` | `firewall_live_changed` | `degraded` |
| `unknown` | `unknown` | `firewall_live_unknown` | `degraded` |

`firewall_live.reason` is one of the fixed reasons listed in [SYSTEM_CHECK_FIREWALL_LIVE.md](SYSTEM_CHECK_FIREWALL_LIVE.md). A matching firewall doesn't clear problems reported by other checks.

`counts` contains only the nine nonnegative integers shown above. It is omitted when the loaded table or the expected rules couldn't be read, and always for `unknown`. Security Center rebuilds this object from allowed values and discards any other fields. An invalid or inconsistent diagnostic becomes `unknown` with reason `diagnostic_unavailable`. The object contains no IP addresses, rule text, application names, file paths, or error messages.

If the published report exceeds its size limit, the existing degraded replacement report retains this diagnostic.

## Integration for the desktop

The desktop publisher, `kernel/systemd-image/desktop/wcos_security_status_publisher.py`, doesn't pass `--firewall-live` yet. To enable this optionally, it can append `--firewall-live` to the command for `/usr/lib/wcos/security/security_center_status.py`.

When enabled, Security Center loads `security_system_check.py` from its own directory. In the repository, that file loads the firewall implementation from `security/firewall/`; in a flat installation, it loads `wcos_fw.py` and `fw_policy.py` beside itself. Only the installed copy in `/usr/lib/wcos/security` falls back to `/usr/libexec/wcos/security_system_check.py` if the file is absent beside it. That installed System Check and its dependencies must include the loaded firewall diagnostic. If the diagnostic is unavailable, Security Center publishes `unknown`.

The current `kernel/systemd-image/desktop/wcos-security-status.service` sets `PrivateNetwork=yes` and `RestrictAddressFamilies=AF_UNIX`. The first puts the service in a separate network namespace, which doesn't contain the system's firewall rules. The second blocks the netlink sockets that `nft` uses. Don't forward the option through this service unchanged: doing so would report missing or unknown firewall rules rather than the system's state. A separate optional collector in the system's network namespace could publish a redacted result for the desktop publisher, but that interface doesn't exist yet. Any change should preserve the default service restrictions.

The diagnostic itself runs only `nft list table inet wcos_fw`. It doesn't apply, remove, or repair rules and doesn't write firewall state. Reading the rules normally requires root or equivalent network administration privileges.

## Display

Show the firewall as matching the saved policy only when `firewall_live.state` is `matching` and `firewall_live.status` is `pass`. Show `fallback`, `missing`, and `changed` as warnings, and show `unknown` as unknown. If the object is present but malformed, show it as unknown.

An absent `firewall_live` object means the diagnostic wasn't included, as in default reports and older reports. Keep those reports readable, but don't treat the absence as evidence that the loaded firewall matches. Use the top-level `overall` value for the overall status. The command exits with 0 after successfully printing or publishing a report, even when the firewall diagnostic reports a problem.

## Tests

```sh
security/scanner-proto/tests/test_security_center_firewall_live_contract.py
```

This host-only contract uses a simulated `nft` command and temporary files.
