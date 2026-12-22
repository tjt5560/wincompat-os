# open-hook-compare

Measures how much a blocking file-open check slows a Windows program's start, to help choose the M2 scan hook. Each case
runs 5 times, interleaved, with no check, with `FAN_OPEN_EXEC_PERM` and with `FAN_OPEN_PERM`.

`open_hook.c` allows every open and reads only two bytes of each file. So it shows the cost of the hook itself, on the
whole root filesystem. Real scanning adds to that. It also lists which of the test program's files each hook saw.

    open-hook-guest-test.sh IMAGE OUTDIR

Times from an emulated boot are much slower than real hardware. Compare the percentages, and repeat under KVM before
relying on them. Not run in the guest yet.
