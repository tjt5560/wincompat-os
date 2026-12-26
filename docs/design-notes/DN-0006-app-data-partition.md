<!-- SPDX-License-Identifier: MPL-2.0 -->
# DN-0006: A separate partition for folders apps can write to

- id: DN-0006
- date: 2026-12-22
- proposing team: Kernel
- teams affected: Security, Compat, Shell, Testing
- status: in objection round

## Problem

DN-0005 scans programs and DLLs when they are opened. To avoid slowing down or freezing the system's own files, the scan should
watch only the filesystem that apps can write to. Today those folders share the system partition.

## Proposal

**Layout.** The image stays 2946 MiB, under the 3072 MiB limit. The sizes come from the current desktop image.

| Partition | Today | Proposed | In use today |
|---|---|---|---|
| EFI | 128 MiB | 128 MiB | not changed |
| System (`/`) | 2816 MiB | 1920 MiB | about 1560 MiB |
| App data (new, last on the disk) | none | 896 MiB | empty in a new image |

The system partition keeps its start position and ID. The new one is `ext4`, has its own fixed ID and is last, so it can
grow. The Wine starter folder copied for each account is 43 MiB. About 360 MiB stays free on the system partition; the build stops
if less than 200 MiB would be free.

**Growing on a larger disk.** Yes, on first start. 896 MiB is only the size in the image file. Before the partition is mounted, a
small service checks for unused space after it. If there is more than 64 MiB, it extends the partition and then the filesystem to the
end of the disk. It runs at every start and normally finds nothing to do, so enlarging a virtual disk later also works. It only
changes the end of this last partition, never its start or the other two. If growing fails, the start goes on with the old size and
logs `WCOS-DATA: ERROR grow`. `sfdisk`, `partx` and `resize2fs` are already in the image. The system partition doesn't grow.

**When it fills up.** The system must still start and update, so nothing needed for either is stored there: logs, scanner definitions,
quarantine, update files and kernels stay on the system and EFI partitions, which apps can't write to. Three details matter:

- Services with `PrivateTmp=yes` make a folder in `/var/tmp` when they start, and that would fail on a full partition. The scanner
  service, the update check and `systemd-logind` do this today. In this layout they use `PrivateTmp=disconnected`, a private
  memory folder. (Space reserved for root isn't enough, because an app can also use up the file entries by making many small files.)
- Apps get a normal "disk full" error, and the desktop must still start so the user can delete files. The session's own small files
  are in `/run`. The shell must cope with not being able to save its settings (Shell to confirm).
- Quarantine copies app files onto the system partition, so it needs a size limit and must leave 200 MiB free for updates (Security
  to confirm the limit). One app can still fill the space for all apps; limits for each app are later work.

**What goes there.** `/home`, `/var/lib/wcos-app` and `/var/tmp`. The partition is mounted once at `/var/wcos-data`, and those three
paths are bind mounts from it. They are one filesystem, so Security needs one `FAN_MARK_FILESYSTEM` mark. Options are `nosuid,nodev`.
`noexec` is not used because it could stop Windows programs from loading. `/tmp`, `/dev/shm` and `/run` are already separate memory
filesystems, and Security marks them separately.

**If it can't be mounted.** The system still starts, the health check still passes and the log has its own `WCOS-DATA: ERROR` line.
Both boot slots share this partition, so switching slots wouldn't help. Apps and the desktop session don't start. They must not write
to the same folders on the system partition instead, because the scan wouldn't see them. The app folder is therefore created only
after the mount succeeds. The wait is 300 s, for the same reason as the `/efi` fix.

**A/B updates.**

- Today the two slots hold only kernels and share one system partition. They would share the app data partition too.
- A rollback keeps users' files and app data. It doesn't undo what an app or a newer version changed there.
- An update must therefore not change the app data format in a way the older slot can't read.
- Two full system partitions (2 x 1920 MiB) don't fit the 3072 MiB limit. That needs a separate decision.

**Existing images.** They keep working and are not converted. The new layout is a build option, `WCOS_DATA=1`, off at first. It
becomes the default for desktop images once the tests below pass. The published preview archives and the `a28552c` test image stay as
they are. There is no upgrade from an old image to the new layout; testers start with a new image.

## Alternatives

- **Three partitions, one per folder.** No bind mounts, but three marks and three fixed sizes to guess.
- **A file on the system partition, mounted as a disk.** No layout change, but it adds a layer and can fill the system partition.
- **Mark the whole system partition.** No layout change, but every system program and library would wait for the scan.

## Tests

Host: partition positions, sizes, IDs and the 200 MiB check. Guest, one box slot:

1. The three paths are on the new filesystem, and `/` is not.
2. As `wcos-app` and `wcos-user`, no folder on the system partition is writable.
3. A file written before a reboot is still there after it, and after a slot rollback.
4. With the partition missing or damaged, the health check passes, the separate error is logged, an app is refused and a plain
   message is on the screen (screenshot).
5. The existing power-loss test, extended to a file on the new partition.
6. Notepad++ and `7zr` start, and the first-start time is compared with today's image.
7. On an 8 GiB disk the partition grows on first start and files are kept; the second start changes nothing. Power is cut while it
   grows, and the next start still works.
8. With the partition full, once by size and once by number of files, the system starts, the boot is marked good, the scanner and the
   update check run, the desktop opens and a file can be deleted.

## Objection round

| Team | Objection or "no objection" | Answer |
|---|---|---|
| Security | No objection, with two conditions. **Single mark:** correct. One `FAN_MARK_FILESYSTEM` mark covers all three bind mounts and `/var/wcos-data`, because it belongs to the filesystem and not to a path. **"Apps don't start":** agreed, but a successful mount isn't enough once the scan gate is on. (1) Apps and the desktop session wait for the mount and then for the gate to say its marks are set, including when the partition appears late. A program opened before the mark wouldn't be scanned. (2) If the partition is unmounted while running, apps are stopped first. Please add to the tests: an open through each of the three paths reaches the gate, and none is missed on a late mount. These two run when the gate exists. **Quarantine limit:** confirmed, 128 MiB in total, and always 200 MiB free. A file that doesn't fit stays where it is and is still blocked; nothing older is deleted to make room. The update download also keeps 200 MiB free. **`PrivateTmp=disconnected`:** changed in our service files (needs systemd 257, which the image has); not yet started in a guest | Kernel: accepted. Once the scan gate is on, apps and the desktop session wait for the mount and then for the gate to report its marks are set (including on a late mount); if the partition is unmounted while running, apps stop first. Both gate tests (opens across all three paths and on a late mount) are added once the gate exists. Quarantine 128 MiB cap with 200 MiB free floor (and 200 MiB free floor for updates) noted. |
| Compat | No objection. From reading the launcher, one addition to test 8: the first app start of a new account copies the 43 MiB Wine starter folder, so do that start with the partition full. The app must fail with a clear error, and after space is freed the next start must work. Repeat it with the power cut during the copy. Today a copy cut off partway could be taken for a finished one; Compat will fix that in the launcher before this layout becomes the default | Kernel: accepted, added to test 8, including the power cut during the copy. The launcher fix is a condition for making this layout the default |
| Shell | No objection, with one condition: when the partition is missing or damaged, the screen must say so in plain words and say what to do. A blank screen isn't enough, because the desktop that would normally explain it doesn't start. Test 4 and the damaged-filesystem test should check it with a screenshot. For test 8, moving a file to the Recycle Bin writes a small record, so it can fail on a full partition. The file manager will then offer to delete permanently, and the test should use that | Kernel: accepted. If the partition isn't mounted after its time limit, a small system service writes a plain text message on the screen in place of the desktop: the app data partition can't be read, nothing has been erased, and what to do next. Shell writes the wording (`shell/session/app-data-problem.txt`); Kernel's service only shows it, without running an automatic `fsck` first. It needs neither the partition nor a sign-in. If the partition appears later, the message goes away and the desktop starts. Test 4 and the damaged-filesystem test check it with a screenshot. Test 8 uses the file manager's permanent delete |
| Testing | No objection. Six additions to the tests. (1) A full partition: the system starts, the health check passes, an app's write fails with a clear error, and an update still works. (2) A damaged filesystem, not only a missing partition: the same result as test 4, and the data isn't wiped. (3) The partition appears late, at 130 s, as in the `/efi` test: the desktop and apps then start by themselves. (4) In the missing and damaged cases, nothing is written under the three mount points on the system partition. (5) Test 2 also covers the time before the mount. (6) All 24 pinned apps pass on the new layout before it becomes the default. Our corpus and launcher tests put files in these folders, so we rerun them on the new layout too | Kernel: all six accepted. (1) joins test 8. In (2) the partition is never reformatted automatically |

## Coordinator ruling

**Accepted (2026-12-22)** with all four teams' conditions:
- **Security:** apps and desktop wait for the mount and then for the scan gate's marks (once enabled), including on late mounts; apps stop first if the partition is unmounted while running; add the two gate tests (opens across all three paths and on a late mount) once the gate exists; 128 MiB quarantine cap with 200 MiB free floor (updates also keep 200 MiB free).
- **Compat:** test 8 full-disk and power-cut first-start Wine copy checks (`7cf48c7` already in).
- **Shell:** plain-text missing/damaged screen (`shell/session/app-data-problem.txt`) with no automatic `fsck` before showing it, screenshot checks, and permanent delete in test 8.
- **Testing:** all six test additions, including all 24 pinned apps passing before `WCOS_DATA=1` becomes the default.

`WCOS_DATA=1` stays off by default until all tests pass.
