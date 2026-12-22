# child-start

A small Windows program for one question: when a Windows program starts another one or loads a DLL inside Wine, which
checks see the file?

`parent.exe` loads `childstart.dll`, then starts `child.exe` with `CreateProcessW`. A good run prints `CHILDSTART OK` and
exits 0.

## Result on the test PC (Dec 22, 2026)

Run in Debian with Wine 10.0~repack-6, the version in our image, on that PC's own kernel (6.18), with `wine` started
directly and no launcher. `watch_opens.py` counted the opens. All 3 runs gave the same numbers:

| File | Ordinary opens | Execute opens |
|---|---|---|
| `parent.exe` | 4 | 0 |
| `child.exe` | 2 | 0 |
| `childstart.dll` | 1 | 0 |
| control: a Linux program | 1 | 1 |

So the kernel never executes these files; Wine opens them. `wcos-run` can't see the child, and `FAN_OPEN_EXEC_PERM` can't
either. This used the notify-only events, so it says nothing about the cost or behaviour of blocking on every open.
The kernel can merge repeated events, so read the open counts as "at least".

## Planned guest check (not run yet)


1. Put the three files in one folder in the guest and start `parent.exe` through `wcos-run`.
2. For each file, note whether `FAN_OPEN_EXEC_PERM` and `FAN_OPEN_PERM` fire, and how much time `FAN_OPEN_PERM` adds.
3. Count the broker's `SCAN` lines. We expect one, for `parent.exe`. More would mean our reading of Wine is wrong.
4. Check that `child.exe` runs in the parent's `app-<id>.scope`.

Build with `make` here. The output goes to `compat/launcher/work/child-start/`, which git ignores.
