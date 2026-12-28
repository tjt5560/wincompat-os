# Optional System Check Loaded Firewall Diagnostic
<!-- SPDX-License-Identifier: MPL-2.0 -->

The normal firewall check in `security/scanner-proto/security_system_check.py` only validates the saved policy file. The optional `--firewall-live` diagnostic compares that policy with the rules currently loaded in the nftables table `inet wcos_fw`. It is off unless requested and is not yet connected to the combined System Check.

```sh
python3 -B security/scanner-proto/security_system_check.py --json --firewall-live
python3 -B security/scanner-proto/security_system_check.py --json --firewall-live --firewall-policy /etc/wcos/firewall.toml
python3 -B security/firewall/wcos_fw.py --json diagnose /etc/wcos/firewall.toml
```

The diagnostic uses `--firewall-policy` when given and otherwise `/etc/wcos/firewall.toml`. Unlike the existing offline policy check, it never substitutes the bundled example policy when the saved file is absent.

`--firewall-cgroup-root PATH` selects another cgroup root and requires `--firewall-live`. The default is `/sys/fs/cgroup`. The standalone firewall command uses its global `--cgroup-root` option (or `WCOS_FW_CGROUP_ROOT`) and accepts `--nft`.

## Integration

The combined System Check (`kernel/systemd-image/wcos_system_check.py`) can call:

```python
report = security_system_check.run_security_system_check(firewall_live=True)
live = report["firewall_live"]

# Or collect only this diagnostic:
live = security_system_check.check_firewall_live()
```

`run_security_system_check()` uses its `firewall_policy_path` argument and also accepts `firewall_cgroup_root=`. `check_firewall_live(policy_path=None, *, cgroup_root=None, nft_run=None)` accepts an optional subprocess runner for host tests.

The security System Check loads the firewall implementation only when this diagnostic is requested. It looks first in the repository's `security/firewall/` directory, then beside itself, which covers the installed layout where `security_system_check.py`, `wcos_fw.py`, and `fw_policy.py` are all in `/usr/libexec/wcos/`. Both firewall files must be present as regular files.

The default JSON and text reports are unchanged, and the default run does not invoke `nft`. When enabled, the JSON report gains only the top-level `firewall_live` object. The existing `status`, `checks`, and `counts`, and the command's exit code, remain as they would be without the option. Without `--json`, one line is appended, for example `Loaded firewall: matching (policy_matches)`. The standalone `wcos_fw.py diagnose` command also exits with 0 after producing a diagnostic, regardless of the reported state. Consumers must read the diagnostic itself and must not treat an absent object as a passing result.

## Output

```json
{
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
```

`status` is `pass` for `matching`, `unknown` for `unknown`, and `warn` for every other state.

| `state` | `reason` | Meaning |
|---|---|---|
| `matching` | `policy_matches` | The loaded table matches the rules generated from the saved policy and current cgroups. |
| `fallback` | `builtin_fallback` | The loaded table is the built-in inbound-deny fallback. |
| `fallback` | `last_resort_fallback` | The loaded table is the static last-resort inbound-deny ruleset used at boot. |
| `missing` | `table_missing` | The `inet wcos_fw` table does not exist. |
| `missing` | `rules_missing` | The table exists, but all or some expected rules or chains are absent. The remaining rules are unchanged and in their original order. |
| `changed` | `rules_changed` | The loaded table differs in another way, such as changed rules, reordered rules, changed chain policies, or additional rules, chains, or objects. |
| `unknown` | `permission_denied` | The process does not have permission to read the firewall. |
| `unknown` | `rules_unreadable` | `nft` is unavailable, failed, or timed out. |
| `unknown` | `rules_unrecognized` | The output could not be read as a single `inet wcos_fw` table. |
| `unknown` | `policy_unavailable` | The saved policy is missing, unsafe, unreadable, or invalid, and the loaded rules are not a recognized fallback. |
| `unknown` | `expected_rules_unavailable` | The cgroup tree could not be read, or the expected rules could not be generated. |
| `unknown` | `firewall_module_unavailable` | The firewall implementation files are missing or unsafe. |
| `unknown` | `diagnostic_unavailable` | The diagnostic could not complete for another reason. |

A match with the saved policy takes precedence if that policy generates exactly the same rules as the built-in fallback. Fallback rules are recognized even when the saved policy is unavailable.

`counts` is present when both the loaded table and the expected rules from a valid saved policy could be read. Otherwise it is omitted. Differences are counted by aligning the ordered rules in each chain, so these numbers summarize the difference rather than identify individual rules. `changed_chains` counts chains whose hook, priority, or default policy differs. `extra_object_lines` counts lines belonging to unexpected objects in the table.

## Reading and privacy

The diagnostic runs only `nft list table inet wcos_fw`. It does not list other tables, apply or remove rules, or write firewall state. Reading nftables normally requires root or equivalent network administration privileges; an unprivileged run reports `unknown`.

Expected rules are generated the same way as when applying a policy: rules for absent application cgroups and absent wineserver scopes are omitted. If cgroups change after the policy was applied, the diagnostic can report a difference until the policy is applied again. Packet and byte counter values are ignored, as are equivalent ways of printing the same rules, such as `priority filter` for `priority 0`.

The diagnostic output contains only fixed categories and counts. It does not include IP addresses, rule text, comments, application names, cgroup names, file paths, or error messages from `nft`. This applies to the new diagnostic object; the existing policy check still reports its usual details.

## Tests

```sh
security/scanner-proto/tests/test_security_system_check_firewall_live_contract.py
```

This host-only contract uses a simulated `nft` command and temporary files.
