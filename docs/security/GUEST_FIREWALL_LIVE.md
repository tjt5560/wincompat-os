# Guest Verification of the Loaded Firewall Diagnostic
<!-- SPDX-License-Identifier: MPL-2.0 -->

`security/scanner-proto/guest_firewall_live/` is a separate, test-only bundle for the optional diagnostic described in [SYSTEM_CHECK_FIREWALL_LIVE.md](SYSTEM_CHECK_FIREWALL_LIVE.md). It is not enabled by default.

```sh
python3 -B security/scanner-proto/guest_firewall_live/verify_firewall_live.py --stage /path/to/new-injection-directory
kernel/systemd-image/run-uefi-qemu.sh --extra-units /path/to/new-injection-directory [image]
```

The staging destination must not already exist. The bundle contains its own copies of the diagnostic and its dependencies, a SHA-256 manifest, and `wcos-firewall-live-test.service`. The service runs after boot completion and before the guest self-test. Use a disposable guest; the bundle does not replace the installed security files.

To run the same checks on the host as root:

```sh
sudo python3 -B security/scanner-proto/guest_firewall_live/verify_firewall_live.py
```

## Checks

The verification process creates a new network namespace and stops if it cannot do so. It requires root, `nft`, kernel support for network namespaces and nftables, and the `nobody` account. It uses a temporary policy and an empty temporary cgroup directory, so it does not create or change cgroups.

It runs both the System Check `--firewall-live` option and the standalone `wcos_fw.py diagnose` command. The cases cover:

- A missing table, a missing rule, and an empty table.
- Rules matching the saved policy.
- The built-in fallback and the last-resort fallback.
- An added rule and a changed chain policy.
- Unknown results caused by insufficient privileges, an invalid or missing policy, or an unavailable `nft` binary.

The test setup changes rules only inside the new namespace. For each diagnostic case, a wrapper records the commands issued by the diagnostic and requires that it only runs `nft list table inet wcos_fw`. The verifier compares the namespace's full ruleset, including an unrelated test table, before and after each case, ignoring only packet and byte counter values. It also checks that temporary files are unchanged, that diagnostic output omits private details, and that the default System Check report remains unchanged.

Before and after the isolated run, the parent process compares the original namespace's ruleset and the installed firewall policy and state files. It does not print those rules.

Output lines start with `FIREWALL-LIVE:`. Success ends with `FIREWALL-LIVE: RESULT PASS` and exit code 0. A failure ends with `FIREWALL-LIVE: RESULT FAIL` and exit code 1. An unprivileged host run exits with 3 and `FIREWALL-LIVE: RESULT PARTIAL`.

## Host contract

```sh
security/scanner-proto/tests/test_guest_firewall_live_contract.py
sudo security/scanner-proto/tests/test_guest_firewall_live_contract.py
```

Without root, the two tests that use real nftables are skipped.
