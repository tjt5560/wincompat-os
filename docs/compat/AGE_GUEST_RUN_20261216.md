# age 1.4.0 (x64, Go) guest run, 2026-12-16 15:50-15:57 ET (Compat)
<!-- SPDX-License-Identifier: MPL-2.0 -->

Tracked summary of the QEMU guest run that exercised age 1.4.0 as the sixth corpus app. The full logs are
git-ignored and kept on the shared box under `testing/evidence/20261216-155041-box-compat-age/`
(manifest `testing/evidence/20261216-155041-box-compat-age.sha256`). Times are America/Toronto (ET).

## Image

The box has no sudo, so the rootfs could not be rebuilt with `kernel/boot/build-rootfs.sh`. Instead a copy of
rootfs-wine `07526b5aea2ccf776ee0ad84093723e347040e8e32b3a87724e4b8f4ef380323` was made outside the repo and two
files were written into the copy with `debugfs -w` (no mount):

- `/opt/wcos/apps/age.exe`, SHA-256 `9524968f96e3295ff5366c722aa60270e6833f3e4f6886660558fba34fc377a7`
  (member `age/age.exe` of the pinned zip, extracted and verified by `compat/apps/fetch-apps.sh`), mode 0644 like the other apps.
- `/opt/wcos/wcos-wine-tests.sh`, replaced by the repo version with the age check, SHA-256
  `75187f0d0eebc079f8e359326ca21e63915ea4b0d28ae9c9217d6b477e7cf93e`, mode 0755.

Both files were dumped back out and their SHA-256 matched the sources. `e2fsck -fn` on the copy reported no errors.

| item | sha256 |
|---|---|
| base image `kernel/boot/work/rootfs-wine.ext4` (unchanged) | `07526b5aea2ccf776ee0ad84093723e347040e8e32b3a87724e4b8f4ef380323` |
| modified copy used for this run | `26a909d379b54d5fda375c3f81c1aa640a2fc5e0c66074b30fb3558a8c59b1b1` |
| kernel `kernel/boot/work/bzImage-wcos` | `84c3120e22fdbf8aaf86b3667357ffd620d6b0d91c8cfa5a68f0e0c9d4f5b9c2` |
| guest console log `boot.qemu.wine-age.log` | `c1317fd717514cfeeb3d4f4c16c27e782287ac3185de38f2a211e90cfc48d835` |

## Run

- Command: the same QEMU line as `kernel/boot/wine-boot-test.sh` (q35, `-cpu max -smp 4 -m 3G`, `-snapshot`,
  results disk), with the modified copy as the root disk and output kept outside `kernel/boot/work`.
- Accel: tcg (no KVM on the box). Started 15:50:41 ET, finished 15:57:23 ET, qemu exit 0 after 402 s.
- `pgrep -a qemu-system` before the run: no QEMU processes. After the run: no QEMU processes.

## Guest console lines (copied from the log)

```
WCOS-GUEST: kernel 7.3.9-wcos, 4 cpus, 2909 MB
WCOS-GUEST: running the Wine checks as wcos-app (uid 1001)
PHASE1-NONROOT: uid 1001 PASS
WCOS-WINE: wine-10.0 (Debian 10.0~repack-6)
WCOS-WINE: CHECK age-encrypt-decrypt-verify PASS (13s) - version rc=0 version-ok=1 (v1.4.0); arch=x64; identity rc=0; encrypt rc=0 header-ok=1 ciphertext-differs=1 (1250504 bytes); decrypt rc=0 cmp=0; sha256 plain=7f309c5d5ef13522 dec=7f309c5d5ef13522; output tail: age: warning: the encrypted file could be decrypted by a future quantum computer, see https://age-encryption.org/pq-warning|
WCOS-WINE: summary 25 passed, 0 failed
WCOS-WINE: done
```

All 25 CHECK lines passed (24 existing checks plus age). `age-version.log` holds `v1.4.0`. The warning in the
output tail is age's normal notice for classic X25519 recipients; it goes to stderr and does not change the exit code.

## Limits

- One run, tcg only, on a copy modified by hand with debugfs, not on an image built by `build-rootfs.sh`.
- The standard rootfs-wine image 07526b5a does not contain age.exe yet, so on that image the new check prints
  `CHECK age-encrypt-decrypt-verify SKIP` and the summary stays `24 passed, 0 failed, 1 skipped`.
- When the rootfs is rebuilt with age.exe included, the guest summary becomes `25 passed, 0 failed`, and the
  `boot.qemu.wine-7zip` smoke entry (owned by Testing) expects `summary 24 passed, 0 failed`.
