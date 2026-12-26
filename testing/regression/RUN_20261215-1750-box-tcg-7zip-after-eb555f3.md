# 7-Zip launch-scan box TCG runs after b08fff5, 2026-12-15 17:50 and 17:53 (still FAIL, rc=53)
<!-- SPDX-License-Identifier: MPL-2.0 -->

Tracked summary of Compat's two box TCG runs of the launch-scan 7zip mode (`compat/launcher/tests/launch-scan-test.sh --mode 7zip --user wcos-user`, suite entry `boot.qemu.launch-scan.7zip`) after `b08fff5`. Testing did not run QEMU for this record; the files were read as saved. Results are git-ignored, kept on the shared box under `<box-results>/wcos-runs/box-tcg/` and identically under `testing/results/launch-scan-tcg-b08fff5/` and `testing/results/launch-scan-tcg-diag1/` (`cmp` confirms the serial logs, host.out and image-sha256 files are the same). Times are America/Toronto (EST). Follow-up to `RUN_20261215-1722-minipc-kvm-7zip.md`.

**Status: still FAIL, rc=53.** Cause 1 (no prefix skeleton, so `C:\windows` was never created) is fixed by `b08fff5`. The remaining cause is reported by Compat as the guest disk being full. Waiting on Kernel's fix: strip debug info from the WINE=1 build plus `mkfs.ext4 -m 1`, then an image rebuild.

## Commits

- `b08fff5` (17:50 EST): the launcher lays out the prefix skeleton (`dosdevices`, `drive_c`, `c:` and `z:` links) as wcos-app before `wineserver -p`; `launch-scan-test.sh` keeps its output in `<results>/host.out` and only gives the "did not go through sudo" reason when no `launch via=sudo` line is seen.
- `c8aa6d9` (18:00 EST): launch-scan prints the bounded diag when the first launch fails too, with system32/syswow64 state.

## Runs

Both runs: image `kernel/systemd-image/work/wcos-systemd-wine.img` sha256 `3be4c3d02de8d4ec5f5b6316f647f107e7cce6951aab2810a73aa965a6fe64fc`, unchanged before and after; `accel=tcg`; boot "finished in 83s, boot test exit 0"; `systemd-boot-test: 5 passed, 0 failed`; guest helper `/usr/libexec/wcos/wcos-run-helper sha256=3458a4e43daddde0`, which matches the helper at `b08fff5`. Neither results dir has an `rc.txt`; the exit code is taken from the host verdict line. Both host verdicts are `LAUNCHSCAN: 7zip FAIL (...)`, and the script returns 1 on FAIL.

| run dir | started (EST) | first launch | diag lines |
|---|---|---|---|
| `launch-scan-tcg-b08fff5` | 17:50 | `launch rc=53 after 47.5s` | none (before the diag-on-failure change) |
| `launch-scan-tcg-diag1` | 17:53 | `launch rc=53 after 49.3s` | yes, c8aa6d9-style: `diag: begin \| first launch pid=361 exited rc=53 after 49s; budget 600 s` |

The diag1 run is dated 17:53-17:54 by file times, before `c8aa6d9` was committed at 18:00, so it ran on an uncommitted version of that change.

### Run b08fff5 (`serial.clean.log`, journal prefixes omitted)

```
167 LAUNCHSCAN-GUEST: launch rc=53 after 47.5s
168 LAUNCHSCAN-GUEST: first-launch prefix_init_s=47.5
184 LAUNCHSCAN-GUEST: launch rc=53 after 4.4s
185 LAUNCHSCAN-GUEST:   | wine: could not load kernel32.dll, status c0000135
188 LAUNCHSCAN-GUEST: stage roundtrip: FAIL 7zr add exit code 53, want 0; 7zr extract exit code 53, want 0; ...
189 LAUNCHSCAN-GUEST: stage launch: FAIL launch exit code 53, want 0; ...
198 LAUNCHSCAN-GUEST: stage blocked: PASS
199 LAUNCHSCAN-GUEST: RESULT launch-scan FAIL (RuntimeError: launch: launch exit code 53, want 0; ...)
200 LAUNCHSCAN-GUEST: DONE
```

`host.out` line 58: `LAUNCHSCAN: 7zip FAIL (guest: RESULT launch-scan FAIL (...);no passing 7zr add+extract round trip;guest printed a FAIL line)`. The "did not go through sudo" reason is no longer in it.

### Run diag1 (`serial.clean.log`)

```
167 LAUNCHSCAN-GUEST: diag: begin | first launch pid=361 exited rc=53 after 49s; budget 600 s
186 LAUNCHSCAN-GUEST: diag: prefix |       4096 drive_c/windows/
187 LAUNCHSCAN-GUEST: diag: prefix | system.reg exists=no size=-
190 LAUNCHSCAN-GUEST: diag: winedirs | windows/system32 exists=yes entries=611 kernel32.dll=yes
191 LAUNCHSCAN-GUEST: diag: winedirs | windows/syswow64 exists=yes entries=75 kernel32.dll=no
195 LAUNCHSCAN-GUEST: diag: stderr | 00e0:err:setupapi:SetupDefaultQueueCallbackW copy error 112 L"\\?\Z:\usr\share\wine\nls\c_28596.nls" -> L"C:\windows\system32\c_28596.nls"
232 LAUNCHSCAN-GUEST: diag: stderr | 00e0:err:shell:SHGetFolderPathAndSubDirW Failed to create directory L"C:\users\wcos-app\AppData\Roaming\Microsoft\Windows\Start Menu\Programs".
234 LAUNCHSCAN-GUEST: diag: stderr | wine: could not load kernel32.dll, status c0000135
247 LAUNCHSCAN-GUEST: launch rc=53 after 49.3s
248 LAUNCHSCAN-GUEST: first-launch prefix_init_s=49.3
265 LAUNCHSCAN-GUEST: launch rc=53 after 3.9s
267 LAUNCHSCAN-GUEST:   | wine: could not load kernel32.dll, status c0000135
271 LAUNCHSCAN-GUEST: stage roundtrip: FAIL ...
272 LAUNCHSCAN-GUEST: stage launch: FAIL ...
281 LAUNCHSCAN-GUEST: stage blocked: PASS
282 LAUNCHSCAN-GUEST: RESULT launch-scan FAIL (...)
283 LAUNCHSCAN-GUEST: DONE
```

There are 37 `copy error 112` lines, all for files copied into `C:\windows\system32\`.

### Checked against Compat's description

- Confirmed in both runs: rc=53, `kernel32.dll ... c0000135`, and no `init_redirects` or `Cannot set the dir` line.
- `C:\windows` created, `syswow64` at 75 entries with `kernel32.dll=no`, and `copy error 112`: only in diag1, which has the new diag. The b08fff5 run prints no prefix state.
- 47.5 s first launch: the b08fff5 run. The diag1 run took 49.3 s.
- `system32` has `kernel32.dll=yes` (611 entries) while the 32-bit `syswow64` copy is missing; 7zr.exe is x86, so it loads from syswow64.
- Not verifiable from these files: "wcos-app can use only 593 MiB". No disk-space line appears in either run. The copy errors themselves are the evidence of a full disk.
- Minor: the diag1 prefix listing shows `system.reg exists=no`.

## Offline evaluation of `boot.qemu.launch-scan.7zip` (not a smoke.py run)

Substring matching as `smoke.py` `evaluate()` does it, applied by a separate script to each run's `serial.clean.log` and `host.out`. The suite entry is unchanged since `cec52c7`. Both runs give the same result.

- expects matched (10 of 13): `via=sudo`, `runuser -u wcos-user -- /usr/bin/wcos-run`, `engines=yara+sha256`, `detected (yara:`, `outcome=malicious`, `launch rc=126 `, `reason=scope`, `uid=1001`, `LAUNCHSCAN-GUEST: group check: wcos-app is not in wcos-users`, `LAUNCHSCAN-GUEST: DONE`.
- expects missed (3): `LAUNCHSCAN: 7zip PASS`, `LAUNCHSCAN-GUEST: RESULT launch-scan 7zip via=sudo PASS`, `LAUNCHSCAN-GUEST: stage roundtrip: PASS`.
- forbids hit, serial log (3): `stage launch: FAIL`, `stage roundtrip: FAIL`, `RESULT launch-scan FAIL`.
- forbids hit, `host.out` (4): the same three plus `LAUNCHSCAN: 7zip FAIL`.
- The new `diag:` lines match no expect or forbid. `TIMEOUT` does not appear.

Offline verdict: FAIL for both runs.

## Notes

- `host.out` is a copy of the script's own stdout, which is what smoke.py judges, so it adds nothing the suite misses. It does keep the host verdict line, which the 17:22 run lost.
- Not a flake: deterministic, so nothing is added to `FLAKES.md`.

Follow-up: first guest PASS of `boot.qemu.launch-scan.7zip` on WINE image 8e5d43ab (box TCG, 18:24): see `RUN_20261215-1824-box-tcg-7zip-launchscan-PASS-8e5d43ab.md`.
