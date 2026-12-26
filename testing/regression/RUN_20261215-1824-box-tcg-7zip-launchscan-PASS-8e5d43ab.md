# First guest PASS of boot.qemu.launch-scan.7zip, box TCG, 2026-12-15 18:24 (WINE image 8e5d43ab)
<!-- SPDX-License-Identifier: MPL-2.0 -->

Tracked summary of Compat's box TCG run of `boot.qemu.launch-scan.7zip` (`compat/launcher/tests/launch-scan-test.sh --mode 7zip --user wcos-user`), run id `20261215-182452-box-f2f3`, started 18:24:52 EST, finished 18:26:36 EST. This is the first guest PASS of this entry. Testing did not run QEMU; the files were read as saved (git-ignored) in `testing/results/20261215-182452-box-f2f3/` and `testing/results/launch-scan-20261215-182452/`. Times are America/Toronto (EST). Earlier failures: [RUN_20261215-1722-minipc-kvm-7zip.md](RUN_20261215-1722-minipc-kvm-7zip.md) (KVM on the test mini PC, rc=53) and [RUN_20261215-1750-box-tcg-7zip-after-b08fff5.md](RUN_20261215-1750-box-tcg-7zip-after-b08fff5.md) (box TCG, rc=53, disk full).

## Result

- `summary.json`: `status: pass`, `seconds: 104.66`, `exit: 0`; counts `pass 1, fail 0, skip 0, timeout 0`. JUnit: `tests="1" failures="0" errors="0" skipped="0" ... time="104.66"`.
- Accelerator: `tcg` (`qemu.out`: `booting ... (UEFI, accel=tcg, smp=4)`; summary `runner.kvm: false`, `runner_label: box`).
- Git: `88bb18c`, `dirty: true`, 8 files: `docs/WORKBOARD.md`, six Security files under `security/firewall/` and `security/scanner-proto/tests/`, and `testing/smoke/suite.toml`. The suite.toml change was Testing's uncommitted slot3 TCG pin (later `e1f177a`), not another team's file. Between `88bb18c` and now the 7zip entry itself did not change (the suite diff only touches `security.firewall-guest-build` and `boot.qemu.slot3-security`), and `compat/launcher` did not change either.
- Image: `kernel/systemd-image/work/wcos-systemd-wine.img` sha256 `8e5d43abbf12dcbde525daf4089bf611d04ea46eee6e8d72449380d950b10248` before and after (`image-sha256.txt`, and host lines 1 and 68).
- Host: `LAUNCHSCAN: boot finished in 96s, boot test exit 0`, then `LAUNCHSCAN: 7zip PASS`.

## Key serial lines (`serial.clean.log`, journal prefixes omitted)

```
149 LAUNCHSCAN-GUEST: mode=7zip block-defs=yara via=sudo
156 LAUNCHSCAN-GUEST: group check: wcos-app is not in wcos-users
157 LAUNCHSCAN-GUEST: wcos-run check: PASS sha256=8b6f2785026fbdff
161 LAUNCHSCAN-GUEST: launch via=sudo argv=/usr/sbin/runuser -u wcos-user -- /usr/bin/wcos-run /opt/wcos/apps/7zr.exe a -mx=1 ...
167 LAUNCHSCAN-GUEST: launch rc=0 after 61.2s
168 LAUNCHSCAN-GUEST: first-launch prefix_init_s=61.2
170 LAUNCHSCAN-GUEST:   | 7-Zip (r) 26.06 (x86) : Igor Pavlov : Public domain : 2026-11-06
182 LAUNCHSCAN-GUEST:   | Everything is Ok
183 LAUNCHSCAN-GUEST: SCAN wcos-broker: SCAN app_id=7zr-exe-5f52aa7e5f613f70 reason=scope peer_pid=371 uid=1001 outcome=clean label=/opt/wcos/apps/7zr.exe
185 LAUNCHSCAN-GUEST: launch rc=0 after 5.5s
187 LAUNCHSCAN-GUEST:   | 7-Zip (r) 26.06 (x86) : Igor Pavlov : Public domain : 2026-11-06
200 LAUNCHSCAN-GUEST: SCAN wcos-broker: SCAN app_id=7zr-exe-5f52aa7e5f613f70 reason=scope peer_pid=489 uid=1001 outcome=clean label=/opt/wcos/apps/7zr.exe
201 LAUNCHSCAN-GUEST: stage roundtrip: PASS
202 LAUNCHSCAN-GUEST: stage launch: PASS
204 LAUNCHSCAN-GUEST: broker engines=yara+sha256 capabilities=scan-fd,scan-path,verdict-cache,engine:yara,engine:sha256
206 LAUNCHSCAN-GUEST: launch rc=126 after 3.9s
207 LAUNCHSCAN-GUEST:   | sudo: unable to resolve host wcos: Temporary failure in name resolution
208 LAUNCHSCAN-GUEST:   | wcos-run: blocked: /opt/wcos-launchscan/wcos-launchscan-eicar.exe: detected (yara:WCOS_EICAR_Test_File)
210 LAUNCHSCAN-GUEST: SCAN wcos-broker: SCAN app_id=wcos-launchscan-eicar-exe-f4475b2af3c378cd reason=scope peer_pid=500 uid=1001 outcome=malicious ...
211 LAUNCHSCAN-GUEST: stage blocked: PASS
212 LAUNCHSCAN-GUEST: RESULT launch-scan 7zip via=sudo PASS (launch scan app_id=7zr-exe-5f52aa7e5f613f70 reason=scope; blocked launch app_id=wcos-launchscan-eicar-exe-f4475b2af3c378cd outcome=malicious; block-defs=yara)
213 LAUNCHSCAN-GUEST: DONE
```

`sudo: unable to resolve host wcos` appears once, on the blocked EICAR launch (line 207). It is harmless noise.

## Offline evaluation of `boot.qemu.launch-scan.7zip` (not a smoke.py run)

Substring matching as `smoke.py` `evaluate()` does it, applied by a separate script to the current suite.toml (13 expects, 12 forbids; entry unchanged since `cec52c7`).

- Smoke log / `host.out` (identical files): 13 of 13 expects matched, 0 of 12 forbids hit.
- `serial.clean.log` alone: 12 of 13 expects matched, 0 forbids hit. The one missing is `LAUNCHSCAN: 7zip PASS`, which is a host line and is not printed on the serial console. smoke.py judges the host script's output, so this is expected.

Offline verdict: PASS, matching the recorded result.

## First-launch time and budget

The first launch took 61.2 s under TCG. The first-launch budget is 600 s: the staged `payload/etc/wcos-launch-scan.first-budget` is `600`, `launch-scan-test.sh` defaults `WCOS_LAUNCHSCAN_FIRST_BUDGET` to 600, and the guest script defaults `FIRST_LAUNCH_BUDGET` to 600. The suite entry timeout is 2700 s. So 61.2 s is about 10% of the 600 s budget, not close to it. It is, though, much slower than the later launches (extract 5.5 s, blocked launch 3.9 s), because the first launch builds the Wine prefix.

Coordinator decision: ship a prefix template rather than raise the budget; keep the current budget for now.

## Notes

- Free space: `8a6ca27` adds a prefix-filesystem `df` line to the diag, which only prints on a failed or timed-out first launch. This passing run has no `df` line, so the roughly 1566 MiB free reported elsewhere is not confirmed by this guest log.
- A KVM run of this entry on the test mini PC is still pending.
- Corpus: `628a519` adds `launch_scan_status`, `launch_scan_image_sha256`, `launch_scan_log` and `launch_scan_first_launch_s` to `7zip-7zr-26.06`. `testing/appdb/gen_list.py` does not read those fields; it derives status from `boot.qemu.wine-7zip` CHECK lines only, so AppDB output is unchanged. The `launch_scan_log` path points into git-ignored `testing/results/`.

## Evidence

`testing/evidence/` is git-ignored (`.gitignore` line 6); earlier evidence folders sit there with a sibling `.sha256` manifest. Copied there, not committed: `testing/evidence/20261215-182452-box-f2f3/` (`serial.clean.log`, `host.out`, `image-sha256.txt`, `summary.json`, `junit.xml`) and `testing/evidence/20261215-182452-box-f2f3.sha256` (manifest sha256 `74ae31b7d15b4472e99cea4454745e9f7a87a87adf0eb6fe4a3d12025a1862af`).

- `serial.clean.log` sha256 `1a3e842e6dc8e4fea7c05a47672da6cc751c58618d05d5bcfcf3b0021619c0b8`
- `host.out` sha256 `920d3aeb9a77dc474ce7acac429a6d1a8a9519a37fdfc3d222099e48b69a2430`

The serial log and host.out contain no raw EICAR string (`EICAR-STANDARD` not found). Checked against the 9 privacy-lint patterns directly: 0 hits in serial.clean.log, host.out and boot-test.out.

Follow-up: same entry PASS under KVM on the test mini PC at 18:51 (first launch 6.1 s): see `RUN_20261215-1851-minipc-kvm-7zip-launchscan-PASS-8e5d43ab.md`.
