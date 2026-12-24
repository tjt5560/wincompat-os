#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# No-QEMU test: boot-test.sh echoes run-qemu.sh's 'initrd <path> sha256 <sha>' line (stderr, captured in
# the log) to stdout, so smoke.py can record which initramfs was booted.
# Copies boot-test.sh into a temp dir with fake build-initramfs.sh and run-qemu.sh.
set -uo pipefail
SRC="$(cd "$(dirname "$0")/.." && pwd)/boot-test.sh"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
pass=0; fail=0
ok() { pass=$((pass+1)); echo "ok   $1"; }; bad() { fail=$((fail+1)); echo "FAIL $1"; }
mk() { # $1 = dir, $2 = 1 to inject the kernel message
  mkdir -p "$1/work"; cp "$SRC" "$1/boot-test.sh"; : > "$1/work/bzImage-wcos"
  printf '#!/bin/sh\nexit 0\n' > "$1/build-initramfs.sh"
  cat > "$1/run-qemu.sh" <<EOS
#!/bin/sh
[ "$2" = 1 ] && echo "initrd /x/work/initramfs-distro.cpio.gz sha256 $(printf %064d 7)" >&2
echo "WCOS-INIT: started on kernel 7.3.9"
echo "WCOS-INIT: cpus 4"
[ "$2" = 2 ] && echo "[    0.646134] module binfmt_misc: .gnu.linkonce.this_module section size must match the kernel's built struct module size at run time"
echo "Hello from a Windows PE executable, loaded by wcos-peload!"
echo "WCOS-INIT: hello_min.exe exit=42 (via binfmt_misc)"
echo "WCOS-BOOT-OK"
EOS
  chmod +x "$1"/*.sh
}
mk "$T/with" 1; out=$(QEMU_SMP=4 "$T/with/boot-test.sh"); rc=$?
[ $rc -eq 0 ] && ok "boot still passes (exit 0)" || bad "exit $rc"
grep -qx "initrd /x/work/initramfs-distro.cpio.gz sha256 $(printf %064d 7)" <<<"$out" && ok "initrd line echoed to stdout" || bad "initrd line missing from stdout"
grep -q "boot-test: 5 passed, 0 failed" <<<"$out" && ok "summary unchanged" || bad "summary changed"
mk "$T/without" 0; out=$(QEMU_SMP=4 "$T/without/boot-test.sh")
grep -q "initrd: (no initrd line in log)" <<<"$out" && ok "missing initrd line is reported" || bad "missing line not reported"
bash -n "$SRC" && ok "bash -n boot-test.sh" || bad "bash -n"
echo "test-boot-test-initrd-line: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
