# Guest Wine Run Record: FLAC 1.5.0 (x64 lossless audio codec) — Box TCG
<!-- SPDX-License-Identifier: MPL-2.0 -->

- **Date:** 2026-12-21 16:40 EST (QEMU TCG `-snapshot` overlay via `/sbin/wcos-guest-init`)
- **Host / accelerator:** shared box QEMU TCG (`-M q35 -cpu max -smp 4 -m 2048 -snapshot`, non-root `wcos-app`)
- **Kernel:** `kernel/boot/work/bzImage-wcos` (`7.3.9-wcos`)
- **Base rootfs (untouched):** `kernel/boot/work/rootfs-wine.ext4` (`sha256: ccb315dcb23dc71553a4b99e0cdc7d91076f0cd8f6a10a94402eaec030bb5493`)
- **Overlay injected via read-only `/dev/vdc`:** `/opt/wcos/appdirs/flac-x64` (`flac-1.5.0-win.zip`, `sha256: 53f1500f0d6e7c61379d7fee50d4a9f7f504c650009506d9ba015530d76c0dde`, 20 files, `flac-1.5.0-win/Win64/flac.exe` `sha256: ff23d9cbc11d18c02f262c3ee455830ea13fbe8d9876249f0bdf101e3ad66709`), `/opt/wcos/apps/WinDirStat.exe`, `/opt/wcos/apps/syncthing.exe`, `/opt/wcos/appdirs/keepassxc`, `/opt/wcos/appdirs/peazip`, `/opt/wcos/appdirs/python-3.13`, `/opt/wcos/appdirs/sqlitebrowser-x86`, `/opt/wcos/appdirs/qview-x64`, and updated `/opt/wcos/wcos-wine-tests.sh`
- **Evidence directory (git-ignored):** `testing/evidence/20261221-164010-box-flac-x64-ccb315dc/`

## Verbatim Guest Output (FLAC 1.5.0 x64 + Summary)

```text
PHASE1-NONROOT: uid 1001 PASS
WCOS-WINE: CHECK qview-x64-window PASS (17s) - qView (x64 Qt6) opened sample.png: class='Qt683QWindowIcon' title='sample.png' dlg-rc=0
WCOS-WINE: CHECK qview-x64-close PASS (2s) - close rc=0 close-retry=0; qView (x64 Qt6) exited without a kill
WCOS-WINE: CHECK syncthing-generate-device-id PASS (21s) - ver rc=0 ('syncthing v2.2.0 "Hafnium Hornet" (go1.27.4 windows-amd64) builder@github.syncthing.net 2026-12-08 09:51:34 UTC'); generate rc=0 (cert.pem=623B key.pem=119B config.xml=6650B); device-id rc=0 matched config.xml (77DPMM3-RWKEPLI-JL7KBCD-AAIPWMO-ITLX3SE-NYUCXRW-TQVIF32-YI5MDQ3)
WCOS-WINE: CHECK cpython-stdlib-ctypes-roundtrip PASS (11s) - ver rc=0 ('Python 3.13.17'); roundtrip rc=0 (PY_OK 3.13.17 AMD64 pid=316 sqlite=3.50.4 openssl=OpenSSL 3.5.9 29 Sep 2026 sha256=cbf744768f0ff1c2; test.db=8192B a.zip=153B)
WCOS-WINE: CHECK flac-x64-roundtrip PASS (4s) - ver='flac 1.5.0' enc/meta/dec rc=0/0/0 wav=4140B flac=8797B cmp=identical meta='44100 1 16 2048 d06bf1a8b30686f399a1a3939c26e3eb'
WCOS-WINE: summary 42 passed, 2 failed (failed: sqlitebrowser-x86-window sqlitebrowser-x86-close)
WCOS-WINE: done
```

## Notes

- `flac-x64-roundtrip` passed in 4s under non-root `wcos-app` (`flac.exe --version`, `flac.exe --silent --verify -8`, `metaflac.exe` STREAMINFO/MD5 verification, `flac.exe --silent -d`, and byte-for-byte `cmp -s` against the 4140-byte deterministic 44.1 kHz 16-bit mono PCM WAV).
- The full suite was NOT clean: `sqlitebrowser-x86-window` and `sqlitebrowser-x86-close` failed after `wine: Unhandled page fault on read access to 01E9FFF0 at address 771A9E19`. Both passed in the 2026-12-18 and 2026-12-19 box TCG runs.
- **Rerun:** 2026-12-21 22:21 to 22:30 EST, same settings and overlay: again `42 passed, 2 failed`, the same two checks, with the same fault address and code address. Evidence: `testing/evidence/20261221-222135-box-flac-x64-rerun-ccb315dc/`. An attempt at 22:16 reused an old results disk, panicked at boot and ran no checks.

## Most likely cause: QEMU's software emulation of an AVX2 instruction

- **What crashes:** the code address fits `Qt5Gui.dll` offset `0x19e19`, `vpmaskmovd ymm4,ymm6,[esi+eax*4]`, in an AVX2 drawing loop. It loads 8 pixels but masks off the ones before the start of the image. A real CPU must not fault on masked-off elements.
- **Reproduced without Wine:** the program below makes the same kind of load, 16 bytes before a mapped page. It passes on the box's real CPU. Under QEMU 10.0.13 user-mode emulation (`-cpu max`) it faults at exactly `map-16`, 2 of 2 tries. The guest fault, `01E9FFF0`, is also 16 bytes before a 64 KiB boundary.
- **Why it looked like a regression:** the passing 2026-12-18 and 2026-12-19 box runs did not pass `-cpu`. QEMU's usual default, `qemu64`, reports no AVX2; those runs' logs were not checked for the CPU model. Both failing runs used `-cpu max`, which does.
- **On real hardware:** the same overlay passed 44 of 44 in three KVM boots (`RUN_20261221-minipc-kvm-flac-x64-PASS-ccb315dc.md`).
- **Not shown directly:** no backtrace was captured, so the `Qt5Gui.dll` match comes from the offset, the instruction and the fault address. A full emulated run with AVX2 turned off (`-cpu max,avx2=off`) has not been done yet.

```c
#include <immintrin.h>
#include <stdio.h>
#include <signal.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/mman.h>
static char*g; static int step;
static void h(int s,siginfo_t*i,void*u){printf("%s FAULT at map%+ld\n",step?"store":"load",(long)((char*)i->si_addr-g));fflush(stdout);_exit(1);}
int main(void){char*p=mmap(0,8192,3,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);mprotect(p,4096,PROT_NONE);g=p+4096;
struct sigaction a={0};a.sa_sigaction=h;a.sa_flags=SA_SIGINFO;sigaction(SIGSEGV,&a,0);
((int*)g)[0]=7;volatile int z=0;__m256i m=_mm256_setr_epi32(z,z,z,z,-1,-1,-1,-1);
__m256i v=_mm256_maskload_epi32((int*)(g-16),m);int o[8];_mm256_storeu_si256((void*)o,v);
printf("load OK %d %d\n",o[0],o[4]);step=1;_mm256_maskstore_epi32((int*)(g-16),m,v);puts("store OK");return 0;}
```

Build: `gcc -O1 -mavx2 -static`. Run natively, then with `qemu-x86_64 -cpu max`.
