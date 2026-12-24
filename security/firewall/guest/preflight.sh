#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Checks run before a guest boot. Exit 0 = ok to boot, 3 = a qemu-system process is running (refuse),
# 77 = cannot run here (no kernel image, no qemu, no pgrep/python3). Kept separate from boot.sh so the exit codes
# can be tested without ever starting QEMU (tests/test_guest_build.sh).
set -u
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
command -v pgrep >/dev/null || { echo "preflight: SKIP: pgrep not found, cannot check for a running QEMU" >&2; exit 77; }
# decide by what pgrep prints, not by its exit code: any output means some qemu-system is running
running=$(pgrep -a qemu-system 2>/dev/null || true)
if [ -n "$running" ]; then
  echo "preflight: another qemu-system is running; not booting:" >&2
  echo "$running" >&2
  exit 3
fi
[ -f "$KERNEL" ] || { echo "preflight: SKIP: kernel image not found: $KERNEL (build kernel/boot/work/bzImage-wcos or set WCOS_KERNEL)" >&2; exit 77; }
command -v qemu-system-x86_64 >/dev/null || { echo "preflight: SKIP: qemu-system-x86_64 not found" >&2; exit 77; }
command -v python3 >/dev/null || { echo "preflight: SKIP: python3 not found (host UDP sender)" >&2; exit 77; }
echo "preflight: ok (kernel $KERNEL)"
exit 0
