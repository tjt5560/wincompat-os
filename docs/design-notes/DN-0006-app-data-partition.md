# DN-0006: A separate partition for folders apps can write to

- id: DN-0006
- date: 2026-12-22
- proposing team: Kernel
- teams affected: Security, Compat, Shell, Testing
- status: draft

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

The system partition keeps its start position and ID. The new one is `ext4`, has its own fixed ID and is last, so an installer can
grow it later. The Wine starter folder copied for each account is 43 MiB. About 360 MiB stays free on the system partition; the build stops if less than 200 MiB would be free.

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
4. With the partition missing, the health check passes, the separate error is logged and an app is refused.
5. The existing power-loss test, extended to a file on the new partition.
6. Notepad++ and `7zr` start, and the first-start time is compared with today's image.

## Objection round

| Team | Objection or "no objection" | Answer |
|---|---|---|
| Security | | |
| Compat | | |
| Shell | | |
| Testing | No objection. Six additions to the tests. (1) A full partition: the system starts, the health check passes, an app's write fails with a clear error, and an update still works. (2) A damaged filesystem, not only a missing partition: the same result as test 4, and the data isn't wiped. (3) The partition appears late, at 130 s, as in the `/efi` test: the desktop and apps then start by themselves. (4) In the missing and damaged cases, nothing is written under the three mount points on the system partition. (5) Test 2 also covers the time before the mount. (6) All 24 pinned apps pass on the new layout before it becomes the default. Our corpus and launcher tests put files in these folders, so we rerun them on the new layout too | |

## Coordinator ruling

Pending.
