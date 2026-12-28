# Guest Verification of the Separate Firewall Collector
<!-- SPDX-License-Identifier: MPL-2.0 -->

`security/scanner-proto/guest_firewall_collector/` is a separate, test-only bundle for the collector described in [FIREWALL_LIVE_COLLECTOR.md](FIREWALL_LIVE_COLLECTOR.md). It is not enabled by default.

```sh
python3 -B security/scanner-proto/guest_firewall_collector/verify_firewall_collector.py --stage /path/to/new-injection-directory
kernel/systemd-image/run-uefi-qemu.sh --extra-units /path/to/new-injection-directory [image]
```

The staging destination must not already exist. The bundle contains its own copies of the collector, Security Center, and their dependencies, a SHA-256 manifest, and `wcos-firewall-collector-test.service`. The service runs in the system's network namespace after boot completion and before the guest self-test. Use a disposable desktop guest in which `wcos-security-status.service` is running. Leave the optional installed collector and its timer disabled during this test, because a concurrent refresh would change the installed collector's files. The bundle doesn't replace installed security files or enable the collector service.

To run the host checks as root:

```sh
sudo python3 -B security/scanner-proto/guest_firewall_collector/verify_firewall_collector.py
```

## Checks

The verifier requires root, `nft`, network namespace and seccomp support on x86-64 or AArch64, and the `nobody` account. It reads the firewall in the system's network namespace, using the installed firewall policy and cgroups when `/etc/wcos/firewall.toml` exists. Otherwise it uses a temporary policy and an empty temporary cgroup directory.

It checks that:

- The collector writes nothing without `--enable`, and the default Security Center report omits firewall data.
- A fresh result matches a direct read-only diagnostic, and Security Center reads it from a separate network namespace where only Unix sockets are allowed.
- The result directory and file are root-only, and replacing the result is atomic. A second collection runs with only `CAP_NET_ADMIN` and `CAP_SYS_PTRACE`.
- Missing results, results stale by the wall clock or boot clock, results from another boot, and a result with unsafe permissions are reported as unknown and make Security Center degraded.
- A new collection restores a fresh result.
- A collector running in another network namespace saves an unknown result without running `nft`.

All test results are written to a temporary directory. The boot-clock case advances that clock only inside the test reader, so it also works shortly after boot. Security Center must not run `nft` when reading collected results. A wrapper records the commands issued to `nft` and blocks anything other than `nft list table inet wcos_fw`.

In guest mode, the verifier checks the installed desktop status service, including its drop-ins, through `systemctl show` and the unit files. It requires `PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`, and the service's other restrictions. It also checks that the running service has a separate network namespace, no-new-privileges, and seccomp filtering. Host mode checks a bundled copy of the desktop service definition instead.

Before and after the checks, the verifier compares the full nftables ruleset, ignoring only packet and byte counter values, as well as installed firewall files, the default collector directory, and the desktop service. It doesn't change firewall rules or start, stop, or reconfigure the desktop service.

## Output

Output lines start with `FIREWALL-COLLECTOR:`.

- Guest success ends with `FIREWALL-COLLECTOR: RESULT PASS` and exit code 0.
- Host success ends with `FIREWALL-COLLECTOR: RESULT HOST PASS` and exit code 0. This doesn't verify an installed guest service.
- Failure ends with `FIREWALL-COLLECTOR: RESULT FAIL` and exit code 1.
- An unprivileged host run exits with 3 and `FIREWALL-COLLECTOR: RESULT PARTIAL`.

## Host contract

```sh
security/scanner-proto/tests/test_guest_firewall_collector_contract.py
sudo security/scanner-proto/tests/test_guest_firewall_collector_contract.py
```

Without root, the three tests that use real nftables are skipped. The contract also checks the guest's desktop service inspection with simulated systemd output.
