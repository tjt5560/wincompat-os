# Wine bring-up failures on the WCOS kernel: diagnosis (Dec 14, 2026)
<!-- SPDX-License-Identifier: MPL-2.0 -->

Author: the compatibility layer. Read-only review of the coordinator's Wine bring-up runs (kernel/boot/work/boot-wine.log,
kernel/boot/work/wine-results/, /tmp/diag1-3.log). No claimed files or images were changed.
All times are America/Toronto (EST).

## Outcome

As of the 21:06 run, the whole guest test passes on the 7.3.9-wcos kernel in QEMU (TCG, 4 vCPU, 3 GB):
wineboot rc=0 (56 s); 7zr.exe 26.06 (32-bit) archive add rc=0, extract rc=0, SHA-256 verify PASS;
7z2606-x64.exe silent install rc=0, installed 64-bit 7z.exe "t" rc=0 ("Everything is Ok");
cmd /c ver; reg add/query; Wine's own notepad.exe window "hello.txt - Notepad" (screenshot checked);
winemine window. The coordinator's worker did that run, not the compatibility layer.

The two failures it got past had different causes:

## 1. "wine: could not load ntdll.so: (null)" (runs at 20:48 and 20:56)

- Same runs printed a blank memory field in "WCOS-GUEST: kernel ..., 4 cpus, <blank>". That
  value comes from /proc/meminfo, so /proc was not mounted in the guest then.
- Wine's unix loader finds its own library directory from /proc/self/exe (and the
  /proc/self/maps-based dladdr path). Without /proc it can't build the path to ntdll.so, so dlopen
  is never reached and dlerror() returns NULL, which matches the "(null)" suffix.
- The current kernel/boot/guest/wcos-guest-init (20:57) mounts proc, sysfs, devtmpfs, devpts and
  tmpfs (/dev/shm, /tmp, /run) first. From 20:59 on, "wine --version" works and the error is gone.
- Ruled out: the files are intact. ntdll.so (x86_64-unix and i386-unix), ntdll.dll (i386) and
  kernel32.dll (x86_64 and i386), dumped read-only from rootfs-wine.ext4 with debugfs, match the
  rootfs directory and the libwine:amd64 and libwine:i386 dpkg md5sums. The kernel side found no
  kernel-side cause (IA32_EMULATION, COMPAT, MODIFY_LDT_SYSCALL, mmap_min_addr=4096 are all set).

## 2. wineboot rc=53, "could not load kernel32.dll, status c0000135", wineserver ENOSPC (20:58 and 21:03 runs)

- c0000135 is STATUS_DLL_NOT_FOUND. kernel32.dll in /usr/lib/*/wine/*-windows is intact (see
  above), so the missing copy is the one in the prefix. Wine looks there first, in
  C:\windows\system32 (x64) and C:\windows\syswow64 (32-bit).
- wineboot -i creates the prefix: it writes builtin-DLL placeholders into system32/syswow64, and
  wineserver writes system.reg, user.reg and userdef.reg. The same runs log "could not save
  registry branch ... No space left on device", so the guest root was full while the prefix was
  being created. If the prefix copy of kernel32.dll is missing or empty, or the registry is
  missing, later wine invocations fail with c0000135. rc=53 is wineboot exiting after that failed
  setup.
- Evidence: the image was sized as du x 1.3 + 512 MB (about 3.4 GB raw for about 2.1 GB of
  content, minus ext4 journal and 5% root reservation). The rebuilt 8.6 GB image (5.4 G free in
  the guest df) passes everything with no other kernel change, and the test script changed only to
  add df output.
- Not proven at file level: the prefix lives in the -snapshot overlay, which is discarded at
  power-off, so the failed prefix can't be inspected afterwards. Confidence: high, from the ENOSPC
  messages together with the clean pass after the resize.

## Recommendations (for the owners of the claimed files; not applied)

1. build-rootfs.sh: size the image as content + a fixed headroom of at least 3 GB (prefix
   about 0.5 GB, 7-Zip install, test data, Xvfb), or create it with mkfs.ext4 -m 0. Optionally
   grow it at boot with resize2fs.
2. wcos-wine-tests.sh: fail fast with a clear marker if df shows less than 1 GB free, and
   skip the dependent steps when wineboot rc is not 0, so one root cause doesn't show up as 10 failures.
3. wcos-guest-init: keep the /proc mount first. Add a check, "[ -r /proc/self/exe ] ||
   echo WCOS-GUEST: /proc missing", so the ntdll.so (null) case is named directly if it comes back.
4. wine-boot-test.sh: also expect the 7z.exe x64 and notepad markers now that they pass.

## Asks

- Kernel side: none for these failures. (Optional, for M1: CONFIG_UNICODE=y for casefolded ext4
  directories, from compat/M1_SPEC.md section 2; not needed for 7-Zip.)
- Security suite: none. No AMSI-like hook involved.
- Test suite: consider a slow-tagged smoke entry that runs kernel/boot/wine-boot-test.sh, about
  2 minutes under TCG, once the coordinator hands it over.
