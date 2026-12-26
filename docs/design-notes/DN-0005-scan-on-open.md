<!-- SPDX-License-Identifier: MPL-2.0 -->
# DN-0005: Scanning programs and DLLs as they are opened

- id: DN-0005
- date: 2026-12-22
- proposing team: Security
- teams affected: Kernel, Compat, Shell, Testing
- status: accepted 2026-12-22

## Problem

The launcher scans the program it starts. If that program starts another one, or loads a DLL, nothing scans the second file.
Compat measured this on our kernel, through the launcher ([result](../../compat/launcher/guest/child-start/README.md)). This note
covers how to check those files when they are opened. It is a design only. The coordinator chooses the hook after Kernel's comparison.

## Proposal

### The two hooks

Both make the program opening a file wait until we answer "allow" or "deny".

| | `FAN_OPEN_EXEC_PERM` | `FAN_OPEN_PERM` |
|---|---|---|
| Fires when | Linux itself executes a file | any file is opened |
| Second program, DLL | **missed**: no execute opens in any guest run | **seen**: 2 opens of the program and 1 of the DLL per start |
| Cost | low | every open on the marked filesystem waits for an answer; not measured yet |

Only `FAN_OPEN_PERM` closes the gap. Adding the other one gains nothing, because an executed file is also opened. If
`FAN_OPEN_PERM` turns out too slow, the fallback is a check inside Wine (see Alternatives), not `FAN_OPEN_EXEC_PERM`.

**Opens wait inside Wine's server.** In Wine 10.0, `wineserver` opens files for the apps (`server/fd.c`, `open_fd`), and it handles
one request at a time. This has two consequences:

- While one file is being scanned, every app sharing that `wineserver` probably freezes. Today that is every Windows app of the
  account. This is from reading the source and isn't measured.
- The kernel names `wineserver` as the opener, so we know which file was blocked but not which app asked for it.

So most opens must be answered from memory, and new files should be scanned before anyone needs them.

### Which apps and files

1. **Only opens from `wcos.slice`**, which holds the apps and `wineserver`. The process is identified with a pidfd
   (`FAN_REPORT_PIDFD`), so a reused process number can't fool the check. All other opens are allowed at once.
2. **Only Windows and Linux programs and libraries**, recognised by their first bytes (`MZ` or ELF), never by file name.
   Everything else is allowed at once. Scripts, `.msi` files and documents are therefore not covered in the first version.
3. **Not system files**: on the system's own filesystem, a file owned by root that nobody else can write is skipped. This covers
   Wine's own DLLs. It doesn't apply to USB sticks or network drives, where the owner shown can't be trusted.
4. **Every filesystem an app can write to is marked**, including `/tmp` and `/dev/shm`. The mark is on the filesystem, not on one
   mount point, because a copied mount point would escape it.

A `malicious` or failed result means "deny", and Wine reports "access denied". The kernel doesn't tell us whether a file is being
opened to run, copy, repair or delete it, so all of those are denied too. That may break apps that reopen a half-written download.
Real installers must be tested for it.

### Remembering results

- A small list in memory maps a file to its last `clean` result. The key is device, inode, size, both change times (`mtime`, `ctime`)
  and the definitions version. Any difference means a new scan. The existing cache can't do this alone, because its key includes the
  SHA-256, so it reads the whole file first.
- A result is stored or used **only if nobody has the file open for writing**. We ask the kernel for a read lease and give it back at
  once; it is refused while a writer or a writable memory mapping exists. The key is compared before and after the scan.
- **Nothing is remembered on `tmpfs`** (`/dev/shm`, and `/tmp` where it is one) or on network drives.
- **The kernel's own "ignore this file" marks are not used.** They would be faster, but they can hide a change.
- When an app closes a file it has written (`FAN_CLOSE_WRITE`), it is scanned in the background, so its next open is usually answered
  from memory. The launcher's scan also fills the list.

I checked these points on the development box (kernel 6.12, not ours) with a throwaway test on its own temporary files:

| Check | Result |
|---|---|
| File with an ignore mark, changed through a memory mapping | next open gave **no event**, so changed contents would go unscanned |
| Second change to a page already being written | `ctime` did not move |
| Change through a memory mapping on `tmpfs` | `ctime` did not move when the page had been read first |
| Read lease while a writer or writable mapping exists | refused; granted once it was gone |

### Not blocking ourselves

- A small separate process, the **gate**, reads the events and answers them. It opens nothing on a marked filesystem after it starts,
  so it can't wait for itself. The file handles it gets from the kernel cause no new events.
- The gate never waits for the broker. It passes the open file over a private socket and keeps answering other opens meanwhile.
- The broker, the engine, `systemd` and D-Bus run outside `wcos.slice`, so rule 1 allows their opens at once.
- Opens wait behind other work today, because one engine does one scan at a time. They need their own engine process, so a long
  launch scan can't freeze running apps. Its memory use must be measured.
- Every open has a deadline. When it passes, the answer is "deny". I'd start from the current 20 s engine limit and lower it once we
  have real times, because 20 s is a long freeze.

### When the scanner is down

The rule stays fail-closed: what can't be checked doesn't open.

| What fails | What happens |
|---|---|
| Engine or broker | The gate denies programs and DLLs that need a scan. Remembered unchanged files still open, and so do documents. `State` is `degraded`, so the launcher starts nothing new. |
| Gate crashes | **By default the kernel then allows every waiting and later open.** To prevent that, `systemd` keeps a copy of the event handle (its file descriptor store) and gives it to the restarted gate. Opens wait until then. |
| Gate restarts | Opens the old gate had read but not answered would wait forever. The new gate first denies them by their old numbers, then reads new events. |
| Gate can't restart | Apps' opens stay blocked and `State` is `degraded`. It must keep retrying without a start limit, because `systemd` drops the handle when it gives up. |

On the box, an open stayed blocked after its reader died while another process held the handle, a new process could deny it by number,
and closing the last handle let it through.

**This needs a separate filesystem for app files.** If the system's own filesystem is marked and the gate dies, `systemd` has to open
files there to restart it, and those opens wait for the gate. The machine would lock up. Until the split exists we can't be fail-closed
against a gate crash. The interim choice would be to let the opens through and freeze `wcos.slice` until the gate is back, which leaves a short gap.

### Who would build what

- **Kernel:** a separate filesystem for app-writable places, and marks on any drive attached later before apps can see it.
- **Security:** gate, broker socket, second engine, remembered results. The launcher's broker contract keeps its verdicts; `State`
  would also cover the gate.
- **Compat:** confirm how Wine and common installers behave when an open is slow or denied.
- **Shell:** a message for a blocked file without an app name.

### What it still won't cover

- A running program can load code without opening a file, for example from memory or the network. Scanning isn't isolation.
- Another app can change a file after we allow it and before Wine reads it. Windows normally prevents this; Wine on Linux doesn't.
- Scripts, `.msi` files and documents, as said above.
- Changes made on a network drive by another computer cause no events here.

## Alternatives

- **Check inside Wine before it loads a program or DLL.** It would know the app and might freeze only that app. But it means changing
  Wine, and it runs inside the app's own process, so a hostile app can skip it. It is the fallback if `FAN_OPEN_PERM` is too slow.
- **`FAN_PRE_ACCESS`** (waits on read or memory mapping instead of open). `wineserver` also reads program headers, so it would freeze
  in the same way, with more events.
- **Scan only after a file is written.** Never freezes an app, but a file can be used before its scan ends. Required as preparation (see the ruling), not as a replacement.
- **BPF-LSM.** It can deny quickly from a list but can't wait for a scan.

## Tests

Needed before the hook is chosen:

1. Kernel's comparison: start time with no hook and with each hook, and how many opens are programs or DLLs. It answers every open at
   once, so it shows neither scan time nor the freeze.
2. **One addition:** hold one DLL open for 2 s and see whether a second Windows app stops responding.
3. My self-check timing in the same guest, for a first idea of scan times there.

Shipped with the code, all in the guest:

- An EICAR test file inside a made-up child program and DLL is blocked; clean ones run. EICAR is generated at test time.
- A file changed by writing, through a memory mapping, or with its `mtime` set back is scanned again.
- Engine, broker and gate are each killed during an open: nothing unchecked opens, nothing waits forever, the machine keeps working.
- Many opens at once, and a large file, stay within the deadline.
- App start time and a real installer, with and without the gate.
- Every denied open is logged with its reason: malicious, deadline passed, or scanner down. The EICAR test requires "malicious".
- With the gate off, the same EICAR program and DLL do open.
- All 24 pinned apps run with the gate on before it is on by default.
- The deadline can be set for a test run. A lower normal deadline is chosen only from times measured with hardware virtualisation or on a real machine.
- `wcos-app` can't write anywhere on the system filesystem.

## Objection round
| Team | Objection or "no objection" | Answer |
|---|---|---|
| Kernel | No objection. App-writable places can go on a third partition: `/home`, `/var/lib/wcos-app` and `/var/tmp`. `/tmp`, `/dev/shm` and `/run` are already separate `tmpfs` mounts and need marks too. Programs shipped in the image stay on the system filesystem, so rule 3 must cover them. Nothing is built yet | Agreed. With that partition the system filesystem doesn't need a mark, so programs in the image cause no events and the gate can always be restarted. That is safe only while apps can't write anywhere on the system filesystem, so a guest test must check that |
| Compat | No objection. From reading Wine 10.0's source, not measured. **Slow:** `wineserver` opens Windows files in its one main loop, so one waiting open should stall every app that needs the server. The open has no timeout: the app waits, but an installer with its own time limit may give up. **Denied:** the app gets "access denied". For a DLL, Wine stops there and doesn't try the next folder. Wine's `.msi` code retries a denied copy once, then reports the error. Wine also opens a file to delete or rename it, so an installer can't clean up a blocked file. Creating a new file should be fine, because it is still empty when opened. How common installers cope is unknown until we run some | Agreed, and it fits the freeze risk above. Deleting or renaming a blocked file goes through quarantine, not the app. The real-installer test must record what an installer does after a denied open and after a long wait, before the gate is on by default |
| Shell | No objection. The blocked-file message will show the file name as plain text and won't name an app. The message isn't built yet | Agreed |
| Testing | No objection to the design. Four additions to the tests. (1) Every denied open is logged with its reason: malicious, deadline passed, or scanner down. Otherwise an EICAR test also passes when the engine is dead. (2) The same EICAR program and DLL do open with the gate off, so a block shows that the gate did it. (3) All 24 pinned apps run with the gate on before it is on by default. (4) The deadline can be set for a test run, because emulation is slow and could deny clean files at the normal limit. A lower deadline is then chosen only from times measured with hardware virtualisation or on a real machine | All four accepted and added to the tests above. The test deadline is a setting only root can change, and passing it still means "deny" |

## Coordinator ruling

Accepted, Dec 22, 2026, with `FAN_OPEN_PERM`. It is the only hook that sees the second program and the DLL.

- **Measured in an emulated guest, median start time:** 7-Zip +4.1%, the parent and child test +7.7%. This doesn't include scanning.
- **The freeze is real:** holding one DLL open for 2 s froze a second app for about 2 s in all three tries. Scanning files in the
  background after they are written is therefore required, not optional.
- **Self-check:** at most 6.2 ms idle and 10.7 ms busy in the emulated guest, against the 2,000 ms limit.
- **Folders apps can write to move to a third partition**, as Kernel proposed.
- **The gate stays off by default** until that partition exists and every test above passes, including all 24 apps and a real installer.
