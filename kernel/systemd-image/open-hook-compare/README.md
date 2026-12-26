# open-hook-compare
<!-- SPDX-License-Identifier: MPL-2.0 -->

Measures how much a blocking file-open check slows a Windows program's start, to help choose the M2 scan hook. Each case
runs 5 times, interleaved, with no check, with `FAN_OPEN_EXEC_PERM` and with `FAN_OPEN_PERM`.

`open_hook.c` allows every open and reads only two bytes of each file. So it shows the cost of the hook itself, on the
whole root filesystem. Real scanning adds to that. It also lists which of the test program's files each hook saw.

A second check asks whether one slow answer freezes other Windows apps. `ticker.exe` runs while `parent.exe` starts, and
the answer for `childstart.dll` is held back for 2 s (`hold`). A `server_gap_ms` near 2000 in `hold`, but not in `open`,
means the second app stopped getting answers from `wineserver`.

    open-hook-guest-test.sh IMAGE OUTDIR

Times from an emulated boot are much slower than real hardware. Compare the percentages, and repeat under KVM before
relying on them. Not run in the guest yet.
