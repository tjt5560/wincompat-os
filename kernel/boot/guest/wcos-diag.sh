#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Diagnostics for Wine bring-up (selected with kernel parameter wcos.diag=1).
export HOME=/root WINEPREFIX=/root/.wine
echo "WCOS-DIAG: start"
echo "cpu flags: $(grep -o -w -E 'la57|lm|pku|umip' /proc/cpuinfo | sort | uniq -c | tr '\n' ' ')"
echo "mmap_min_addr=$(cat /proc/sys/vm/mmap_min_addr) vsyscall32=$(cat /proc/sys/abi/vsyscall32 2>&1)"
echo "--- wine64 --version"; /usr/lib/wine/wine64 --version 2>&1
echo "--- wine (32-bit loader) --version"; /usr/lib/wine/wine --version 2>&1
echo "--- 32-bit loader debug"; WINEDEBUG=+loaddll,+module,+virtual /usr/lib/wine/wine --version 2>&1 | head -40
echo "--- 32-bit maps of a sleeping process"; /usr/lib/wine/wine /nonexistent >/dev/null 2>&1 &
echo "WCOS-DIAG: end"
