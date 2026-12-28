# Optional Separate Firewall Collector
<!-- SPDX-License-Identifier: MPL-2.0 -->

`security/scanner-proto/firewall_live_collector.py` collects the read-only loaded firewall diagnostic in the system's network namespace and saves a protected, redacted result. Security Center can read that result without running `nft`. Both sides are disabled by default. Nothing installs or enables the collector automatically.

## Collecting a result

```sh
sudo install -d -o root -g root -m 0700 /run/wcos-firewall-collector
sudo python3 -B security/scanner-proto/firewall_live_collector.py --enable
sudo python3 -B security/scanner-proto/security_center_status.py --firewall-collected /run/wcos-firewall-collector/result.json
```

Without `--enable`, the collector writes nothing, doesn't run `nft`, and exits with 0.

- `--output PATH` sets the absolute path of the result. The default is `/run/wcos-firewall-collector/result.json`. Its parent directory must already exist.
- `--firewall-policy PATH` selects the saved policy. The default is `/etc/wcos/firewall.toml`.
- `--firewall-cgroup-root PATH` selects the cgroup root. The default is `/sys/fs/cgroup`.

Before collecting, and again afterwards, the collector compares its network namespace with that of PID 1. If they differ or can't be compared, it saves an unknown result. If they differ before collecting, it doesn't run `nft`. Reading PID 1's namespace normally requires root.

The collector uses the existing diagnostic described in [SYSTEM_CHECK_FIREWALL_LIVE.md](SYSTEM_CHECK_FIREWALL_LIVE.md), which runs only `nft list table inet wcos_fw`. It doesn't apply, remove, or repair firewall rules.

The collector exits with 0 after saving a known state, including `fallback`, `missing`, or `changed`; with 3 after saving an unknown result; and with 2 if it couldn't publish a protected result.

## Stored result

The result is a JSON object of at most 8,192 bytes:

```json
{
  "schema": "wcos.security_firewall_collected.v1",
  "collected_at": 1800000000.0,
  "collected_boottime": 120.0,
  "boot_id": "00000000-0000-4000-8000-000000000000",
  "firewall_live": {
    "schema": "wcos.security_firewall_live.v1",
    "status": "warn",
    "state": "missing",
    "reason": "table_missing"
  }
}
```

`collected_at` is Unix time and `collected_boottime` is the Linux boot-time clock, including time spent suspended. Both are recorded before collection. `firewall_live` contains only the fixed categories and counts of the existing diagnostic. The collector discards extra fields. The boot identifier and timestamps stay in the protected file and aren't copied into the Security Center report.

The collector writes a temporary file in the same directory, synchronizes it, and atomically replaces the previous result. It serializes concurrent collections with a lock on the directory. If writing fails, it tries to remove the previous collector result so that readers don't use it. It refuses to replace an unrelated, malformed, or untrusted existing file; an administrator must remove such a file before the collector can write there again.

The directory must have mode `0700`, and the file must be a regular file with mode `0600`, one link, and the same owner as the directory. No component of the path may be a symbolic link. Ancestor directories must be owned by a trusted user and must not be writable by group or others, unless they have the sticky bit, as `/tmp` does. A root reader trusts only root-owned files and directories. A non-root reader, mainly for host testing, also trusts files and directories owned by its own user.

## Reading from Security Center

`--firewall-collected PATH` is optional and reads only the specified file. It can't be combined with `--firewall-live`, `--firewall-policy`, or `--firewall-cgroup-root`. Python callers use:

```python
report = security_center_status.build_status(
    firewall_collected_path="/run/wcos-firewall-collector/result.json")
```

Security Center adds the saved diagnostic as the existing top-level `firewall_live` object. The effect on overall status is the same as for the direct diagnostic; see [SECURITY_CENTER_FIREWALL_LIVE.md](SECURITY_CENTER_FIREWALL_LIVE.md).

A result is valid for 300 seconds according to both clocks. Missing, stale, future-dated, malformed, or untrusted results, and results from another boot, become `unknown` and make the Security Center report `degraded`. The corresponding reasons are `collector_missing`, `collector_stale`, `collector_malformed`, and `collector_untrusted`. If the collector module itself is unavailable, the reason is `firewall_module_unavailable`. Security Center doesn't fall back to running the live diagnostic. Its `--output` can't overwrite the collector's file or write inside the collector's directory.

## Integration for the system image

1. Install `security/scanner-proto/firewall_live_collector.py` as `/usr/libexec/wcos/firewall_live_collector.py`, beside `security_system_check.py`, `wcos_fw.py`, and `fw_policy.py`. Security Center in `/usr/lib/wcos/security/` looks beside itself first and then falls back to `/usr/libexec/wcos/firewall_live_collector.py`.
2. Create a separate optional oneshot service, for example:

```ini
[Unit]
Description=WCOS optional firewall status collector
After=local-fs.target wcos-firewall.service

[Service]
Type=oneshot
User=root
Group=root
ExecStart=/usr/bin/python3 -B -E /usr/libexec/wcos/firewall_live_collector.py --enable
RuntimeDirectory=wcos-firewall-collector
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateNetwork=no
RestrictAddressFamilies=AF_UNIX AF_NETLINK
CapabilityBoundingSet=CAP_NET_ADMIN CAP_SYS_PTRACE
LockPersonality=yes
```

   `CAP_NET_ADMIN` lets the diagnostic read nftables. `CAP_SYS_PTRACE` is needed to read PID 1's network namespace; without it, the collector saves an unknown result. This service example hasn't been run under systemd.

3. To refresh the result, use an optional timer that runs more often than every 300 seconds, for example every 120 seconds. Leave both units disabled unless the user opts in. When disabling them, remove the saved result.
4. Only when opted in, have `kernel/systemd-image/desktop/wcos_security_status_publisher.py` append `--firewall-collected=/run/wcos-firewall-collector/result.json` to its Security Center command. Pass this argument even if the result file is missing, so the report shows the firewall as unknown. Don't pass `--firewall-live` through the desktop service.

Keep `wcos-security-status.service` with `PrivateNetwork=yes` and `RestrictAddressFamilies=AF_UNIX`. It runs as root and can read the collector's root-only file without access to the system's network namespace. The desktop publisher doesn't forward the new option yet.

## Tests

```sh
security/scanner-proto/tests/test_firewall_live_collector_contract.py
```

This host-only contract uses a simulated `nft` command and temporary files.
