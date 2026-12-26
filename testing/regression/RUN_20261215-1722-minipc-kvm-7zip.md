# 7-Zip launch-scan KVM run on the test mini PC, 2026-12-15 17:22 (FAIL, rc=53)
<!-- SPDX-License-Identifier: MPL-2.0 -->

Tracked summary of Compat's KVM run of the launch-scan 7zip mode (`compat/launcher/tests/launch-scan-test.sh --mode 7zip --user wcos-user`, suite entry `boot.qemu.launch-scan.7zip`, last changed in `cec52c7`), run by Compat on the test mini PC at 17:22 EST. Testing did not run QEMU or touch the test mini PC for this record. Results are git-ignored and kept on the shared box under `<box-results>/wcos-runs/minipc-7zip/` (results dir `compat-7zip/results/20261215-172253/`: `serial.clean.log`, `boot-test.out`, `image-sha256.txt`, `qemu-cmdline.txt`, `qemu.out`, `rc.txt`). Times are America/Toronto (EST).

**Result: FAIL (exit code 53 from the 7zr launches), not a TIMEOUT.** The guest finished on its own: `LAUNCHSCAN-GUEST: DONE` is printed, and no timeout line appears anywhere in the serial log.

- Commit: `fa969af` (compat/launcher: launch-scan 7zip dumps diagnostics on first-launch timeout), per Compat's handoff and the header of the PC log copy.
- QEMU: `-machine q35,accel=kvm -cpu max -smp 4 -m 2G`, so accel is `kvm`.
- Image: `kernel/systemd-image/work/wcos-systemd-wine.img` sha256 `3be4c3d02de8d4ec5f5b6316f647f107e7cce6951aab2810a73aa965a6fe64fc`, the same before and after (`image-sha256.txt`, mode 7zip, block-defs yara).
- Exit: `rc.txt` is `rc=1`. Boot test: `systemd-boot-test: 5 passed, 0 failed`, `WCOS-BOOTCHECK: OK firewall=policy live=ok wcos.slice=active`.
- Boot time 12 s: from Compat's handoff. No saved file on the box records it (the host's "boot finished in" line was not saved).
- PC log copy `<vm-logs>/20261215-1722-compat-7zip-kvm.log` (box copy at `<box-results>/wcos-runs/minipc-7zip/logs/`) is **POST-HOC**: its first line says it was written at 17:37 EST from the saved results because the live tee did not take effect. It holds the boot-test output, the image hashes and `rc=1`, but no host `LAUNCHSCAN:` verdict lines. The host-side stdout of the run is not saved anywhere on the box.

## Key serial lines (`serial.clean.log`, lines 149-200; journal prefixes omitted)

```
149 LAUNCHSCAN-GUEST: mode=7zip block-defs=yara via=sudo
156 LAUNCHSCAN-GUEST: group check: wcos-app is not in wcos-users
157 LAUNCHSCAN-GUEST: wcos-run check: PASS sha256=8b6f2785026fbdff
159 LAUNCHSCAN-GUEST: prefix dir: /var/lib/wcos-app/.wcos/prefix exists=yes owner=wcos-app:wcos-app mode=0700
161 LAUNCHSCAN-GUEST: launch via=sudo argv=/usr/sbin/runuser -u wcos-user -- /usr/bin/wcos-run /opt/wcos/apps/7zr.exe a -mx=1 ...
166 LAUNCHSCAN-GUEST: launch rc=53 after 5.3s
167 LAUNCHSCAN-GUEST: first-launch prefix_init_s=5.3
168 LAUNCHSCAN-GUEST:   | sudo: unable to resolve host wcos: Temporary failure in name resolution
169 LAUNCHSCAN-GUEST:   | 0024:err:file:init_redirects /var/lib/wcos-app/.wcos/prefix/dosdevices/c:/windows: No such file or directory
171 LAUNCHSCAN-GUEST:   | 002c:err:wineboot:main Cannot set the dir to L"C:\\windows" (2)
176 LAUNCHSCAN-GUEST:   | error: XDG_RUNTIME_DIR is invalid or not set in the environment.
180 LAUNCHSCAN-GUEST:   | 0054:err:winediag:nodrv_CreateWindow L"The explorer process failed to start."
182 LAUNCHSCAN-GUEST: SCAN wcos-broker: SCAN app_id=7zr-exe-5f52aa7e5f613f70 reason=scope peer_pid=369 uid=1001 outcome=clean label=/opt/wcos/apps/7zr.exe
183 LAUNCHSCAN-GUEST: launch via=sudo argv=/usr/sbin/runuser -u wcos-user -- /usr/bin/wcos-run /opt/wcos/apps/7zr.exe x -y -o... ...
184 LAUNCHSCAN-GUEST: launch rc=53 after 0.3s
186 LAUNCHSCAN-GUEST:   | wine: could not load kernel32.dll, status c0000135
188 LAUNCHSCAN-GUEST: stage roundtrip: FAIL 7zr add exit code 53, want 0; 7zr extract exit code 53, want 0; the extracted files differ from the originals (or are missing)
189 LAUNCHSCAN-GUEST: stage launch: FAIL launch exit code 53, want 0; 7zr.exe output has no '7-Zip' banner; ...
191 LAUNCHSCAN-GUEST: broker engines=yara+sha256 capabilities=scan-fd,scan-path,verdict-cache,engine:yara,engine:sha256
193 LAUNCHSCAN-GUEST: launch rc=126 after 0.3s
195 LAUNCHSCAN-GUEST:   | wcos-run: blocked: /opt/wcos-launchscan/wcos-launchscan-eicar.exe: detected (yara:WCOS_EICAR_Test_File)
197 LAUNCHSCAN-GUEST: SCAN wcos-broker: SCAN app_id=wcos-launchscan-eicar-exe-f4475b2af3c378cd reason=scope peer_pid=450 uid=1001 outcome=malicious ...
198 LAUNCHSCAN-GUEST: stage blocked: PASS
199 LAUNCHSCAN-GUEST: RESULT launch-scan FAIL (RuntimeError: launch: launch exit code 53, want 0; launch: 7zr.exe output has no '7-Zip' banner; ...)
200 LAUNCHSCAN-GUEST: DONE
```

Wine failed in 5.3 s on the first launch because `drive_c/windows` was never created in the prefix, and the extract launch failed with rc=53 after 0.3 s (`kernel32.dll` not loadable). The blocking stage worked: the EICAR test file was detected by yara and blocked with rc=126. All three launches used `via=sudo` with the `runuser -u wcos-user` argv.

## Offline evaluation of `boot.qemu.launch-scan.7zip` (not a smoke.py run)

Substring matching as `smoke.py` `evaluate()` does it, applied by a separate script to `serial.clean.log`; the same result comes from `boot-test.out` and from the post-hoc PC log copy. Suite entry as committed at `cec52c7` (unchanged since).

- expects matched (10 of 13): `via=sudo`, `runuser -u wcos-user -- /usr/bin/wcos-run`, `engines=yara+sha256`, `detected (yara:`, `outcome=malicious`, `launch rc=126 `, `reason=scope`, `uid=1001`, `LAUNCHSCAN-GUEST: group check: wcos-app is not in wcos-users`, `LAUNCHSCAN-GUEST: DONE`.
- expects missed (3): `LAUNCHSCAN: 7zip PASS` (host line, also not in the saved files), `LAUNCHSCAN-GUEST: RESULT launch-scan 7zip via=sudo PASS`, `LAUNCHSCAN-GUEST: stage roundtrip: PASS`.
- forbids hit (3): `stage launch: FAIL`, `stage roundtrip: FAIL`, `RESULT launch-scan FAIL`.
- forbids clean: `LAUNCHSCAN: 7zip FAIL` (host line, not saved), `helper-direct`, `LAUNCHSCAN: SKIP`, `stage blocked: FAIL`, `engine has no yara`, `app_id=unknown`, `group check: FAIL`, `LAUNCHSCAN: 7zip TIMEOUT`, `WCOS-BOOTCHECK: FAIL`.
- exit 1 != expected 0.

Offline verdict: FAIL. The suite entry reports this failure correctly, so no suite change is needed.

## Notes

- Host reason text: Compat reports that its host printed `LAUNCHSCAN: 7zip FAIL` with the reason "7zip mode did not go through sudo (via=sudo)". That line is not in any saved file, so Testing could not verify it directly. `launch-scan-test.sh` adds that reason whenever the guest RESULT line is not `RESULT launch-scan 7zip via=sudo PASS`, and the guest printed `via=sudo` and the runuser argv for every launch, so the reason is misleading. Fixing the wording is a Compat item.
- `compat/apps/corpus.toml` is not changed by this run. Compat says it stays not-run for 7-Zip; the file as committed still records `7zip-7zr-26.06` as `passes-in-guest` from the 08:11 box `boot.qemu.wine-7zip` run, which is a different test path (not this launch-scan run).
- Not a flake: this is a deterministic failure with a stated cause under investigation by Compat, so nothing is added to `FLAKES.md`.

Follow-up: box TCG runs after `b08fff5` are still FAIL (rc=53); see `RUN_20261215-1750-box-tcg-7zip-after-b08fff5.md`.

Follow-up: first guest PASS of `boot.qemu.launch-scan.7zip` on WINE image 8e5d43ab (box TCG, 18:24): see `RUN_20261215-1824-box-tcg-7zip-launchscan-PASS-8e5d43ab.md`.
