# 7-Zip launch-scan PASS under KVM on the test mini PC, 2026-12-15 18:51 (WINE image 8e5d43ab)
<!-- SPDX-License-Identifier: MPL-2.0 -->

Tracked summary of Compat's `boot.qemu.launch-scan.7zip` run (`compat/launcher/tests/launch-scan-test.sh`, mode 7zip) under KVM on the test mini PC, run 3 of Compat's script `run-7zip-kvm-v3.sh`. Testing did not run QEMU or touch the test mini PC; everything below was read from the box copy `compat/launcher/work/minipc-7zip/results-v3/` (git-ignored): the PC log `20261215-1851-compat-7zip-kvm.log` and `20261215-185125/` (`host.out`, `boot-test.out`, `serial.clean.log`, `image-sha256.txt`, `qemu-cmdline.txt`, `qemu.out`, `rc.txt`). Times are America/Toronto (EST). Box TCG PASS of the same entry: [RUN_20261215-1824-box-tcg-7zip-launchscan-PASS-8e5d43ab.md](RUN_20261215-1824-box-tcg-7zip-launchscan-PASS-8e5d43ab.md).

This was a direct script run, not a smoke.py run: there is no `summary.json` or JUnit for it.

## Run identity

- Source: PC log `repo: git archive d8cb3da`. The bundled `src-d8cb3da.tgz` contains `.git-archive-commit` = `d8cb3da`, and its extracted contents are identical to `git archive d8cb3da` (`diff -r`, apart from that marker file). `d8cb3da` is Testing's journal commit for the smoke-all rerun record.
- Bundle: `bundle SHA256SUMS-v3: OK`; re-checked on the box with `sha256sum -c SHA256SUMS-v3`: all 6 entries OK.
- Timing: script start `18:51:18`, `start 2026-12-15T18:51:25-05:00 accel=kvm`, `end 2026-12-15T18:51:41-05:00 rc=0 wall_s=16`. `rc.txt`: `rc=0`. The claim's 18:51:25-18:51:41 is the launch-scan part; the script itself began at 18:51:18.
- Accelerator: `qemu-system-x86_64 -machine q35,accel=kvm -cpu max -smp 4 -m 2G ...`; `qemu.out`: `booting ... (UEFI, accel=kvm, smp=4)`.
- Image: `8e5d43abbf12dcbde525daf4089bf611d04ea46eee6e8d72449380d950b10248` before and after (`image-sha256.txt`, PC log `image sha before:` / `image sha after:`).
- `qemu before: []`, `qemu after: []`.

## Result: PASS

Host output:
```
LAUNCHSCAN: boot finished in 13s, boot test exit 0
  | systemd-boot-test: 5 passed, 0 failed
LAUNCHSCAN: image sha256 after the boot 8e5d43abbf12dcbde525daf4089bf611d04ea46eee6e8d72449380d950b10248 (...)
LAUNCHSCAN: 7zip PASS
```

Guest lines (serial, journal prefixes omitted):
```
LAUNCHSCAN-GUEST: launch rc=0 after 6.1s
LAUNCHSCAN-GUEST: first-launch prefix_init_s=6.1
LAUNCHSCAN-GUEST:   | 7-Zip (r) 26.06 (x86) : Igor Pavlov : Public domain : 2026-11-06
LAUNCHSCAN-GUEST:   | Everything is Ok
LAUNCHSCAN-GUEST: SCAN wcos-broker: SCAN app_id=7zr-exe-5f52aa7e5f613f70 reason=scope peer_pid=369 uid=1001 outcome=clean label=/opt/wcos/apps/7zr.exe
LAUNCHSCAN-GUEST: launch rc=0 after 0.4s
LAUNCHSCAN-GUEST: SCAN wcos-broker: SCAN app_id=7zr-exe-5f52aa7e5f613f70 reason=scope peer_pid=464 uid=1001 outcome=clean label=/opt/wcos/apps/7zr.exe
LAUNCHSCAN-GUEST: stage roundtrip: PASS
LAUNCHSCAN-GUEST: stage launch: PASS
LAUNCHSCAN-GUEST: launch rc=126 after 0.3s
LAUNCHSCAN-GUEST:   | sudo: unable to resolve host wcos: Temporary failure in name resolution
LAUNCHSCAN-GUEST:   | wcos-run: blocked: /opt/wcos-launchscan/wcos-launchscan-eicar.exe: detected (yara:WCOS_EICAR_Test_File)
LAUNCHSCAN-GUEST: stage blocked: PASS
LAUNCHSCAN-GUEST: RESULT launch-scan 7zip via=sudo PASS (launch scan app_id=7zr-exe-5f52aa7e5f613f70 reason=scope; blocked launch app_id=wcos-launchscan-eicar-exe-f4475b2af3c378cd outcome=malicious; block-defs=yara)
LAUNCHSCAN-GUEST: DONE
```

## Offline evaluation of `boot.qemu.launch-scan.7zip` (not a smoke.py run)

Substring matching as `smoke.py` does it, applied by a separate script to the current suite.toml entry (13 expects, 12 forbids):

- `host.out`: 13 of 13 expects matched, 0 of 12 forbids hit.
- `serial.clean.log` and `boot-test.out`: 12 of 13 expects matched, 0 forbids hit. The missing one is `LAUNCHSCAN: 7zip PASS`, a host line not printed on the serial console, as in the 1824 record.

Offline verdict: PASS. Note: since `d8cb3da`, suite.toml changed only in the `testing.ci.unit` expect (`cfaa607`); the 7zip entry is unchanged.

## Timings compared with box TCG

| | box TCG (18:24) | test mini PC KVM (18:51) |
|---|---|---|
| first launch | `launch rc=0 after 61.2s` | `launch rc=0 after 6.1s` |
| boot | `boot finished in 96s` | `boot finished in 13s` |
| whole run | 104.66 s (smoke entry) | 16 s wall (script) |

The first launch is about 10 times faster under KVM. Both are well inside the 600 s first-launch budget.

## Caveats

- One run only.
- Compat deleted the old `3be4c3d0` image on the test mini PC by hand, so the v3 script's delete-stale-image path (`deleting old repo image ...` / `deleting old work-dir image ...`) is untested. The PC log has no `deleting` or `reused` line, which fits that path not being exercised, but the hand deletion itself is Compat's account and is not shown in the saved files.
- The original PC log and the PC-side results folder are only on the test mini PC; this record uses the box copy.

## Evidence hashes (box copy)

```
1fa0b3fdc1b35872279b3b93c492202f566306a6bffdd344422b60c0c0a1f022  20261215-1851-compat-7zip-kvm.log
45333a326bb2c9df667a6f1217bba319221f212b7c20515792b5cb0fae433085  20261215-185125/boot-test.out
1192760377a31cc4f0697bf1806c84873d7aeae22487e95920f1fadfd3f492df  20261215-185125/host.out
5b83872ed9a6f7b7dbc02b5f19bbb6bde336da0b768092d9fbbbd5d88db8556f  20261215-185125/image-sha256.txt
2c7f88b78c5c0827c588e4d8d16533d61307d394f155e3fc7ac8cf2c3f391123  20261215-185125/qemu-cmdline.txt
87d1461703812d75c7a19b6e9b82e40b17cffcb36af89e68a19269459b79a760  20261215-185125/qemu.out
93ff7811a209e2a8479230bbb9b6bc19f7f311d3af383ec350c1db2a7e7d5494  20261215-185125/rc.txt
9208511d53697ce463c2e901a1961dcc1a971ee5d7d3ff4b30cc961d1c8feb6d  20261215-185125/serial.clean.log
```

No raw EICAR string (`EICAR-STANDARD`) in any of these files. Checked directly against the 9 privacy-lint patterns: 0 hits.

## Corpus and AppDB

`1fc65db` adds `launch_scan_kvm_status` and `launch_scan_kvm_log` to `7zip-7zr-26.06`. The AppDB generator (`testing/appdb/gen_list.py`) reads only the `launch_scan_*` fields, so the Launcher path column still shows the box TCG result: `pass; image 8e5d43ab; first launch 61.2 s; log ...; record ...`. The KVM result is not shown. (`launch_scan_kvm_log` also names a Windows path on the test mini PC, which the generator would print if it were used as is.)
