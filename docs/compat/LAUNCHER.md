# WCOS app launcher (`wcos-run`)
<!-- SPDX-License-Identifier: MPL-2.0 -->

Owner: the compatibility layer. Status: **prototype, tested only through `--dry-run` / `--plan` and the gate script**. The real
path (systemd scopes, sudo, firewall apply, wineserver scope) has **never been executed**: the box has no systemd
and nothing here was run in QEMU or on the mini PC. Everything marked *unverified* below is a design claim, not a
measurement.

Code: `compat/launcher/` — `wcos-run` (unprivileged client and binfmt interpreter), `wcos-run-helper` (root helper),
`wcos-gate` (tiny sh script that runs inside the new scope), `tests/test_launcher.py`.

## 1. What it does

`./app.exe` (or `wcos-run app.exe`) starts the program as its own systemd **scope** in `wcos.slice`, run by the
**system** manager (not a user manager, because under a user manager an app can move itself out of its cgroup), as a
fixed unprivileged account, with a fixed environment, under a cgroup path the firewall can match:

```
systemd-run --scope --quiet --collect --uid=<uid> --gid=<gid> --slice=wcos.slice --unit=app-<id> \
    -E <allow-listed vars> -- [wcos-gate <fifo> --] /usr/bin/wine <exe> [args]
```

Real output of `wcos-run --dry-run` for an example path (the id is the one `wcos_fw app-id` prints for that path;
the test suite cross-checks this):

```
id=notepad-exe-b0a4e258
cgroup=wcos.slice/app-notepad-exe-b0a4e258.scope      (socket cgroupv2 level 2)
```

Flow of a real launch (client = user, helper = root through sudo):

1. `wcos-run` (user): if `/proc/self/cgroup` says we are already in `/wcos.slice/app-*.scope`, `exec wine`
   directly (recursion guard, section 7). Otherwise make the exe path absolute (`realpath`), collect the allow-listed
   environment and `exec sudo -n -- /usr/libexec/wcos/wcos-run-helper --exec EXE --cwd CWD --env K=V… -- ARGS`.
2. `wcos-run-helper` (root): load `/etc/wcos/launcher.conf` (root-owned), resolve the run-as user, **re-validate
   everything**, derive id/unit/cgroup/argv itself (section 3, 4, 5).
3. Under a lock: make sure `wcos.slice/wineserver-<uid>.scope` is running for the prefix (section 9), else start it.
4. Start `systemd-run … -- wcos-gate FIFO -- wcos-scan-step ID EXE -- wine EXE`. The gate blocks (as the app user, inside the new scope) on a
   root-created FIFO. systemd creates the scope cgroup.
5. Helper waits for `/sys/fs/cgroup/wcos.slice/app-<id>.scope/`, then runs
   `wcos_fw --json apply /etc/wcos/firewall.toml`. nft resolves `socket cgroupv2 level 2 "<path>"` when the rules
   load, so the cgroup must exist first; that is why the app cannot simply start first (section 8).
6. If apply succeeded **and** our cgroup is not in `skipped_apps`: write `go` into the FIFO; the gate `exec`s
   `wcos-scan-step`, which scans the exe from inside the scope (so the broker can derive the app id, SCAN_HOOK 10.9) and
   `exec`s wine only on a clean verdict (a block exits 126). Otherwise (default `on_firewall_failure = "block"`) kill the gate: the app never ran, exit code 1.
7. Helper forwards signals and exits with the app's exit code. If the scope is already active (second instance of the
   same exe) the helper joins it instead (section 10).

## 2. Files and entry points

| file | runs as | job |
|---|---|---|
| `/usr/bin/wcos-run` | the user | client, binfmt interpreter, `--dry-run` |
| `/usr/libexec/wcos/wcos-run-helper` | root (sudo) | validate, derive, start |
| `/usr/libexec/wcos/wcos-gate` | app uid, in the scope | wait for "firewall is in place" |
| `/usr/libexec/wcos/wcos-scan-step` | app uid, in the scope | the launch scan, then `exec wine` (after the gate) |
| `/usr/libexec/wcos/wcos_scan.py` | imported by the helper and by `wcos-run` | scan-hook D-Bus client (needs python3-dbus-next) |
| `/etc/wcos/launcher.conf` | root-owned TOML | slice, run-as account, tool paths, switches |
| `/etc/wcos/firewall.toml` | root-owned | the security policy |

Both Python programs use `#!/usr/bin/python3` (not `env`) and the standard library only (Python 3.11+ for
`tomllib`; Debian trixie has 3.13). Config keys: `run_as` (`"wcos-app"`, the default, or `"invoker"` or another account name), `min_uid`, `slice`,
`cgroup_root`, `firewall_policy`, `wcos_fw`, `wine`, `wineserver`, `systemd_run`, `gate`, `run_dir`,
`allow_world_writable_dirs`, `allow_winedebug`, `use_gate`, `on_firewall_failure`, `display`, `display_socket`, `display_user`. Unknown keys and wrong types are
rejected. In real mode the config must be root-owned and not group/world writable; `--config` is only honoured with
`--plan`.

## 3. The app id

**There is one definition of the id: the security suite's `fw_policy.app_id_for_path`, the function behind
`wcos_fw.py app-id`.** The launcher does not contain a copy of the rule. `wcos-run-helper` imports
`fw_policy.py` from the directory that holds the configured `wcos_fw` (`/usr/libexec/wcos/`; in a development
checkout, `security/firewall/` beside `compat/launcher/`) and uses its return value. `wcos-run` computes no id at
all; it passes the path to the helper. A change to the rule, including the hash length, therefore needs no change
here. If the module is missing or the result is not a valid app id, the launch is rejected (`no-fw-policy`,
`bad-app-id`).

The rule as the security suite describes it (their file is authoritative): lowercase basename, every run of characters
outside `[a-z0-9_-]` becomes one `-`, leading/trailing `-` removed, name cut to a limit, and a name that is empty or
does not start with `[a-z0-9]` gets the prefix `app` and is cut to the limit again; then `-` and the first hex
characters of SHA-256 of the path. The total id is at most 48 characters. The security suite is moving the hash from 8 to
16 hex characters (name limit 39 to 31); see section 14.

* The hashed string is the **Unix realpath of the exe**, not the Windows path, not the path as typed, not the
  symlink. `wcos-run` resolves it with `realpath` before handing it over, and the helper rejects any path that is not
  equal to its own realpath (`symlink-in-path`). The same realpath string is what the id is computed from and what is
  passed to wine, so anyone who wants the id of an installed app asks `wcos_fw app-id <realpath>`. `apply` itself takes
  only the policy file; it does not receive a path. Two different symlinks to one file share an id.
* Characters in the id are only `[a-z0-9_-]`, so `systemd-escape` is never needed.
* `test_launcher.py` compares the launcher's id, unit, cgroup and level with `wcos_fw app-id <realpath>` for names
  starting with `_` (short and long), very long names, unicode, spaces, uppercase and a leading dot, and checks the
  length is 48 or less. The expected values are read from `wcos_fw`, not recomputed, so no length is hardcoded.
  Earlier the launcher had its own copy of the rule, which differed for a long name starting with `_` (it produced a
  52-character id that the firewall rejects as `bad-app-id`); that copy is gone.

## 4. Validation (helper, root side)

The caller supplies: exe path, args, cwd, a few env pairs. Never: id, slice, unit, uid, gid, wine path, prefix.

| check | reject code |
|---|---|
| empty / NUL / > 4096 bytes | `bad-path` |
| not absolute | `not-absolute` |
| `normpath(p) != p` (`..`, `.`, `//`) | `not-canonical` |
| `realpath(p) != p` (symlink anywhere in the path) | `symlink-in-path` |
| missing / not a regular file (dir, fifo, device) | `not-found`, `not-regular` |
| exe group/world writable | `writable-exe` |
| exe owner not root and not the run-as uid | `bad-owner` |
| any ancestor directory not a directory / owner not root or run-as | `bad-dir`, `bad-dir-owner` |
| any ancestor directory group/world writable (including sticky `/tmp`) unless `allow_world_writable_dirs` | `writable-dir` |
| `open(O_NOFOLLOW)` then `fstat` differs from `lstat` (swapped while checking) | `raced` |
| < 64 bytes | `too-small` |
| first two bytes not `MZ` | `not-mz` |
| cwd not an existing absolute dir | `bad-cwd` |
| > 1024 args or > 128 KiB of args | `args-too-big` |
| run-as uid 0, or (invoker mode) SUDO_UID missing or < `min_uid` | `uid-zero`, `no-invoker`, `uid-too-low` |

Be clear about what this is: **hygiene, not the security boundary.** The boundary is "different uid + own cgroup +
firewall". The checks keep non-programs, planted symlinks and other users' files out, and make the id stable. There
is an unavoidable gap between the check and Wine opening the file by path (TOCTOU). It cannot be closed by passing an
fd, because Wine wants a path, and it does not matter for the boundary because the app is unprivileged either way.

## 5. Environment

Client forwards only these names (the helper re-filters, it does not trust the client): `WINEPREFIX,
LANG, LC_*, WINEDEBUG`. Values are validated by pattern: `LANG/LC_*` `[A-Za-z0-9_.@-]{1,64}`, `WINEDEBUG` `[-+A-Za-z0-9_,]{0,256}` (switchable
off), `WINEPREFIX` exactly the fixed prefix. Unlisted names (`LD_PRELOAD`,
`WINEDLLOVERRIDES`, `WINESERVER`, `BASH_ENV`, caller `PATH`/`HOME`…) are **dropped**; an allow-listed name with a bad
value **rejects the launch** (`bad-env`, `prefix-not-allowed`).

**Display (DN-0003).** The caller's `DISPLAY`, `WAYLAND_DISPLAY`, `WAYLAND_SOCKET` and `XDG_RUNTIME_DIR` are always
dropped, whatever they hold. The helper decides from its own config:

* `display = "none"` (default): the app gets no display variable. Console programs work; windows can't open.
* `display = "wayland"`: the helper sets `WAYLAND_DISPLAY` to `display_socket` (default
  `/run/wcos-app-display/wayland-0`, a full path, so no `XDG_RUNTIME_DIR` is needed). This applies to every launch,
  console programs too, because the helper can't tell them apart. There is no X11 fallback.

With `wayland`, before anything starts, the folder and the socket must belong to `display_user` (default `wcos-user`),
have the app account's group, give that group only passage through the folder (`2710`) and connection to the socket
(`0660`), give other accounts nothing, involve no symlink, and have a program listening. Otherwise the launch ends with
exit code 126 and two lines on stderr:

    wcos-run: blocked: <file>: desktop unavailable
    wcos-run-helper: display: <technical reason, for the log>

An app can exit with 126 and print the same text itself, so the desktop may show this as information but must not treat
it as proof. The socket can also go away between this check and Wine connecting; then Wine reports its own error.
Tested so far only with `--plan` and stand-in sockets: no Windows app has opened a window through this path yet.

The helper then sets fixed values that the caller cannot override: `HOME` (run-as user's home), `USER`, `LOGNAME`,
`PATH=/usr/local/bin:/usr/bin:/bin`, `WINEPREFIX=<home>/.wcos/prefix` (one prefix per account in M1; this is also
what makes "the wineserver" a single thing). The same set is passed twice: as `-E` flags (as decided) and as the
**complete environment of the `systemd-run` process**. The second matters: for `--scope`, `systemd-run` execs the
command with its own environment, so `-E` alone would let the helper's environment leak.

## 6. Privilege: sudo rule (request to the kernel side)

Recommended for M1: **sudo**, no password, group-gated. `/etc/sudoers.d/wcos-launcher` (`0440 root:root`):

```
Cmnd_Alias WCOS_RUN = /usr/libexec/wcos/wcos-run-helper
Defaults!WCOS_RUN  env_reset, !setenv, !use_pty, !requiretty, secure_path="/usr/bin:/bin"
%wcos-users ALL = (root) NOPASSWD: WCOS_RUN
```

Notes: no argument list is given because the arguments are the exe and its arguments; the helper validates them.
`!use_pty` is required: sudo ≥ 1.9.14 defaults to a pty, which would turn the app's stdout into a terminal (CRLF
translation, buffering, no binary output) and break stdio passthrough. `env_reset` means the helper never sees the
caller's environment; the client passes the allow-listed values as arguments. Polkit (`pkexec`) works in principle
but needs an agent for the password prompt, sets `PKEXEC_UID` rather than `SUDO_UID` (not implemented in the helper),
and gives no benefit for a non-interactive wrapper; not recommended for M1.

Needed from the kernel side (systemd image; I have not edited `kernel/`):

* `/etc/systemd/system/wcos.slice`: `[Unit] Description=WCOS Windows apps` / `[Slice]` with limits you choose
  (suggest `TasksMax=2048`, `MemoryHigh=`/`MemoryMax=` as a share of RAM, `CPUWeight=`). No `Delegate=`: delegation
  would let the app uid write `cgroup.procs` and is exactly what must not be offered.
* Group `wcos-users` containing the interactive user(s). Account `wcos-app` (system account, home `/var/lib/wcos-app`,
  shell `/usr/sbin/nologin`, **not** in `wcos-users`, no sudo) — see decision A below.
* `/etc/sudoers.d/wcos-launcher` as above; `/etc/wcos/launcher.conf` (root-owned `0644`), for example
  `run_as = "wcos-app"` and nothing else (everything else has a default).
* Install `wcos-run` → `/usr/bin/wcos-run`, `wcos-run-helper`, `wcos-gate` and `wcos-scan-step` → `/usr/libexec/wcos/` (root-owned `0755`),
  `security/firewall/wcos_fw.py` (+`fw_policy.py`) → `/usr/libexec/wcos/`, policy → `/etc/wcos/firewall.toml`.
* `/run/wcos/launcher` (`0755 root`, created by the helper if absent; or a `tmpfiles.d` line).
* Packages: `python3` (≥3.11), `nftables`, `sudo`, `systemd`; cgroup v2 unified at `/sys/fs/cgroup` (systemd default).
* Registration of the binfmt entry (section 7).

**Decided by the coordinator (interim): apps run as the dedicated account `wcos-app`** (`run_as = "wcos-app"`, the default).
`run_as = "invoker"` (uses `SUDO_UID`) stays available as an option. With `invoker` the app
is the user: it can read and write everything the user can, including `~/.ssh` and browser profiles, and could call
sudo itself if the user is allowed to. `run_as = "<account>"` (recommended) gives apps their own uid and home; they
then can only touch what that account can, cannot call the helper (not in `wcos-users`), and the user hands files over
through a shared folder. The code supports both; the price of the account is that exes must be readable by it (put
them in `/opt/wcos/appdirs`, not in a `0700` home). If the account does not exist, a real launch fails closed
(`no-user`). `--dry-run`/`--plan` still prints a plan, using placeholder uid/gid 65534 and home `/nonexistent`, so a
build box without the account can preview; the placeholder is never used to run anything.

## 7. binfmt_misc and the recursion guard

Register (kernel side, in the guest init / image) **instead of** a direct Wine entry:

```
echo ':wcos-wine:M::MZ::/usr/bin/wcos-run:F' > /proc/sys/fs/binfmt_misc/register
```

The kernel then runs `/usr/bin/wcos-run /path/as/exec'd/app.exe args…`; `F` opens the interpreter at registration, so
it works from any chroot/mount namespace. **Decided by the coordinator (interim):** in the systemd image, `wcos-wine` (through `wcos-run`) is the MZ binfmt handler.
`wcos-pe` stays in the test initramfs only, and the two are never registered in the same image. For reference, 7.3.9
inserts new entries at the head of the list and the first match wins,
so if the clean-room `wcos-pe` handler is also registered for MZ, whichever was registered **last** gets the file
(see `docs/compat/WINE_INTEGRATION.md`); disable one with `echo 0 > …/<name>`. Every exe launched from a shell is a
separate scope, `app-<id>.scope` per exe path.

Recursion guard: a Windows app that makes the kernel execute an exe (for example through a Unix script it runs)
hits binfmt again, now inside `/wcos.slice/app-X.scope`. `wcos-run` reads
`/proc/self/cgroup` — set by the kernel, not spoofable like an environment variable — and when it matches
`^0::/wcos.slice/app-[a-z0-9_-]+\.scope$` it `exec`s `/usr/bin/wine <exe> args` at once: no sudo, no new scope, same
uid, same firewall rules as the parent. Child processes thus **inherit the parent's confinement**, which is the right
default (a sandboxed app must not get a different, possibly looser id by spawning a sibling). The wineserver scope and
ordinary login sessions do not match the guard. (Inside the scope, `WCOS_RUN_PROC_CGROUP` is ignored; it only exists
for `--dry-run` tests.)

A Windows program started with Wine's own `CreateProcess` doesn't hit binfmt, so `wcos-run` never sees it and it isn't
scanned. It does stay in the parent's scope: checked in the guest on Dec 22, 2026, in 4 of 4 starts
(`compat/launcher/guest/child-start/`, and `SCAN_HOOK.md` section 1).

## 8. Firewall ordering (for the security suite)

* Path: `wcos.slice/app-<id>.scope`, matched as `socket cgroupv2 level 2 "wcos.slice/app-<id>.scope"` (level 1 is
  `wcos.slice`). Check: `wcos_fw app-id <realpath>` prints the same id/cgroup/level; the test compares them.
* Call: `/usr/bin/python3 /usr/libexec/wcos/wcos_fw.py [--cgroup-root R] --json apply /etc/wcos/firewall.toml`
  (the helper adds `--cgroup-root` only when its config differs from `/sys/fs/cgroup`). Not `--strict-cgroups` (stale
  policy entries for apps that are not running would make it fail every time). Not `--fallback-on-error` either: the
  helper wants an exact outcome. It requires rc 0 and our cgroup absent from `skipped_apps`; anything else blocks the
  start. The check fails closed: a non-zero exit, output that is not JSON, a missing or non-list `skipped_apps`, or an
  entry whose `id` or `cgroup` is ours all count as failure, and the cgroup must still exist after apply. With the gate
  on (the default) any such failure blocks the app, whatever `on_firewall_failure` says; that switch only matters
  with `use_gate = false`.
* **Window problem.** The cgroup does not exist until systemd creates the scope, and the scope starts its first
  process immediately. Without the gate, the app would run its first milliseconds (and may connect) with no
  app-specific rule, i.e. only the default policy. That is why the default argv contains `wcos-gate`: the first
  process in the new scope is the gate, which cannot reach the network by itself (it only reads a FIFO), and wine is
  `exec`ed only after `apply` returned. If the helper dies or refuses, the gate reads EOF/garbage and exits 126.
  **Deviation from the agreed command shape**: `-- wine <exe>` becomes `-- wcos-gate <fifo> -- wine <exe>`.
  **Decided by the coordinator (interim):** the gate is on and fails closed; `use_gate = false` is for tests only. Set
  `use_gate = false` for the bare shape (then apply runs a few ms after wine starts and the window is real).
* Unverified: that `systemd-run --scope --uid` really runs the gate as the app uid before it touches the FIFO and
  that `nft` accepts the cgroup path immediately after the scope directory appears.
* Wineserver: since the security suite's commit 75ea4da, `wcos_fw apply` denies every wineserver scope that **exists** below the
  slice (`wineserver.scope` and `wineserver-<uid>.scope`; policy `[wineserver] network`, default deny) and lists them
  in the apply JSON as `wineserver_scopes`. The unit is also started with `-p IPAddressDeny=any`, a second,
  independent layer (cgroup BPF), *unverified* for scopes.
* **Ordering with the wineserver scope.** The helper calls `ensure_wineserver` before it starts the app scope, and
  that call returns only once the wineserver scope's `cgroup.procs` is non-empty (or fails the launch). So when
  `apply` runs, after the app scope exists, the wineserver scope exists too. After apply the helper requires that
  `wineserver_scopes` is a list containing our expected `wcos.slice/wineserver-<uid>.scope`; otherwise the result
  counts as a firewall failure and, with the gate on, the app does not start. This is checked in unit tests on the
  JSON only; the real ordering is *unverified*.
* **Second start of the same exe (join-scope).** The app scope is already covered, but the wineserver may have
  restarted in a new scope since the last apply. The helper therefore runs `apply` again before starting the joined
  process and applies the same checks; a failure stops the launch (exit 1). This path has no gate, so the check
  happens before the process is created. Not covered by the unit tests (they only exercise `--dry-run`);
  *unverified*.
* Suggested hardening (the security suite's call): a fail-closed default for the whole slice
  (`socket cgroupv2 level 1 "wcos.slice"` → drop, evaluated after the per-app rules) so a scope that exists but is
  not (yet) in the policy gets no network.

## 9. wineserver scope

Wine clients auto-start `wineserver` if none is running **as a child of the first app**, i.e. inside that app's
cgroup, with that app's network rights. To prevent it the helper starts it first, under a lock:
`systemd-run --scope --uid --gid --slice=wcos.slice --unit=wineserver-<uid> -p IPAddressDeny=any -E HOME -E WINEPREFIX --
/usr/bin/wineserver -p`. **Decided by the coordinator:** the scope is `/wcos.slice/wineserver-<uid>.scope`, where uid is the run_as account's uid (default `wineserver_scope = "wineserver-uid"`; `wineserver` gives the older `/wcos.slice/wineserver.scope`). "running" means its
`cgroup.procs` is non-empty, `-p` keeps it alive (default exit is 3 s after the last client, which would race with the
next launch). One prefix per account in M1, so one wineserver scope. Consequence to know: **a Wine prefix is one trust
domain**; apps in the same prefix share a wineserver and can inspect and drive each other's windows and handles.
Per-app prefixes are the fix and are out of scope for M1.

## 10. Same exe twice

Unit names must be unique, but the id depends only on the path, so a second start of the same exe cannot create
`app-<id>.scope` again. If the scope has processes, the helper starts the new process as a child that first writes its
own pid to the scope's `cgroup.procs` (as root), then drops to the run-as uid (`initgroups, setgid, setuid`), then
execs wine with the same clean environment. No firewall re-apply (the scope is already covered). *Unverified* — it
relies on systemd tolerating foreign pids in a scope it created (it does track the cgroup, not the pid list).
The dry-run reports this as `mode=join-scope`.

## 10a. Scan hook (implemented Dec 15, 2026, host-tested only)

The contract and details are in [SCAN_HOOK.md](SCAN_HOOK.md) sections 10.6.1 and 10.8. The client is
`compat/launcher/wcos_scan.py` (dbus-next). If dbus-next is missing, the launch is blocked.

Helper order:
- **Before the lock:** open the exe with `O_RDONLY|O_NOFOLLOW`, fstat, read State, call Scan (30 s timeout, one retry
  after 500 ms on Busy) and validate the verdict.
- **Under the lock:** State re-read, re-stat, `wcos_fw apply`, re-stat again, then `go` (new scope) or `Popen`
  (join scope).

The child-exec path in `wcos-run` scans before it execs wine. Any failure prints
`wcos-run: blocked: <file>: <reason>` and exits 126; only `clean` proceeds.

The system bus is always used. `WCOS_SECURITY_BUS_ADDRESS` and `WCOS_SCAN_TEST_TIMEOUT` are honoured only under the
test switch (`WCOS_TEST_MODE=1`, `--plan` and a test `--config`). Anywhere else they are refused with exit 126.

Not run yet on a real system bus, under systemd, or in the guest.

## 11. Exit code, stdio, signals

* stdio: sudo with `!use_pty` → helper → `systemd-run` → gate → wine, all inherit fds 0/1/2 unchanged.
* exit code: wine's code; killed by signal N → 128+N. Helper failures: 1 (runtime, e.g. firewall), 2 (rejected input), 126 (blocked by the scan, or no safe display, section 5).
  `wcos-run --dry-run` exits 2 and prints `error=<code>` on a rejected input.
* signals: INT/TERM/HUP/QUIT/USR1/USR2 are forwarded to the child (pid of systemd-run, which becomes gate then wine).
  A terminal ^C already reaches the child through the process group, so INT/QUIT are not forwarded again when we share
  its group and the terminal's foreground group. SIGKILL of sudo/helper cannot be forwarded: the scope keeps running;
  stop it with `systemctl stop app-<id>.scope`. *Unverified.*

## 12. Threat model

Assume the Windows app is hostile and runs arbitrary code, as the run-as uid U, in `wcos.slice/app-<id>.scope`.

**Cannot (if the pieces above are installed as described):**
* leave its cgroup or the slice: the system manager owns the scopes, `Delegate` is off, the cgroup tree is not
  writable by U, and nothing the app can reach is a user manager;
* choose its id, unit, slice, uid or environment, or start anything with another uid: the helper derives them, and with
  decision A=`wcos-app` the app is not even allowed to run sudo;
* change firewall rules (no `CAP_NET_ADMIN`) or evade per-app rules through a different cgroup (it cannot create or
  join one);
* become root through the launcher: the sudo rule exposes one root program that validates all input. Its attack
  surface is the argument parser and the validation above; it never passes caller strings to a shell, and builds argv
  lists only.

**Can:**
* use its own uid's privileges for **files** — with `run_as=invoker` that is the user's whole home (decision A);
  even with `wcos-app`, everything that account can read or write;
* talk to the shared wineserver and every other process in the prefix; spawn children (they stay in its scope and are
  limited by `TasksMax`/`MemoryMax` if the kernel side sets them; without limits, fork bombs and memory hogs hit the box);
* reach any UNIX socket U may open (the app display socket, D-Bus, etc.). The launcher never passes on an X11 display,
  because X11 has no isolation; what a Wayland app can reach is set by the restricted socket (DN-0003). The firewall only governs IP sockets;
* exploit kernel bugs (no seccomp/no user-namespace restrictions are set by this launcher);
* grind an id collision to inherit another app's firewall rule. Options for the security suite and the coordinator:
  longer hash (`[:16]` in both implementations, a one-line change each; the test will catch a mismatch) or pin the
  policy to the exe SHA-256 in addition to the id;
* race the path check (TOCTOU), which does not matter for the boundary (section 4);
* run unfirewalled if `on_firewall_failure = "allow"` or `use_gate = false`.

**Not provided by the launcher:** filesystem sandboxing, Wine-level isolation between apps, X11/Wayland isolation,
resource limits (they come from `wcos.slice`), seccomp, auditing.

## 13. Notepad++ settings in a read-only app folder

App folders are root-owned and read-only in the systemd image (`/opt/wcos/appdirs/<name>`), and the app runs as
`wcos-app` (or the user), neither of which may write there. Notepad++ keeps config, session and backups next to the
exe **only if** a file named `doLocalConf.xml` sits beside `notepad++.exe` (the portable zip ships one); without it
it uses `%APPDATA%\Notepad++`, which Wine maps to
`<home>/.wcos/prefix/drive_c/users/<user>/AppData/Roaming/Notepad++` in the run-as account's prefix — writable and
per user. So the install step must **not** contain `doLocalConf.xml`. Done in `compat/apps`: `corpus.toml` gained
`install_remove = ["doLocalConf.xml"]` on both Notepad++ bundles and `fetch-apps.sh` deletes those files from the
extracted copy **after** the folder was verified against the committed per-file manifest (so the pin still covers the
whole archive). `test_corpus.py` checks the field and, when the pinned downloads are cached, that the file is gone.
Existing copies in `kernel/boot/work/app-cache/appdirs` (not touched by me) still contain it until `fetch-apps.sh` is
re-run. Not run under Wine yet: first-start behaviour without `doLocalConf.xml` (settings dir creation, session
file) is *unverified*; the existing QEMU guest check does not depend on it.

## 14. Tests

`python3 compat/launcher/tests/test_launcher.py` — about 4 s, no root, no systemd. Last line `test_launcher: OK`.
Covers: id derivation against §wcos_fw app-id§ (expected ids are read from it, nothing recomputed), sanitizing of
awkward names, exact §systemd-run§ argv with and without the gate, realpath handling through a symlink, env filtering
(client and helper), path rejects, recursion guard, join-scope and wineserver detection with a fake cgroup root,
config hygiene, the dry-run placeholder when §wcos-app§ is missing and the real-mode §no-user§ rejection, the
fail-closed firewall result check, and the gate script with a real FIFO. Mutation-checked: restoring the old local id
rule, disabling the symlink check, removing the dry-run placeholder and making a non-object apply result pass each
turn it red. The cross-check reads the security suite's current output; while their 16-hex change is in progress in their
working tree, that output is not final.

Scan hook: sections 9 and 10 of the same file run 33 `SCAN-CASE` checks against Security's fake broker on a private
`dbus-daemon`. They add about 10 s to the run. Without `dbus-daemon` or dbus-next, the broker cases SKIP and print
the reason (see [SCAN_HOOK.md](SCAN_HOOK.md) 11.1).

## 15. Open items

* Real run on a systemd image (a kernel-side QEMU slot): `wcos-run /opt/wcos/appdirs/…/7za.exe` end to end, then check
  `cat /proc/<pid>/cgroup`, `nft list ruleset` for the app path, wineserver scope, join-scope, signal handling.
* Decided by the coordinator (interim): `run_as = wcos-app`, gate on and fails closed, `wcos-wine` is the MZ handler in the
  systemd image. Decided by the coordinator: the wineserver scope is `wcos.slice/wineserver-<uid>.scope` (default `wineserver_scope = "wineserver-uid"`).
* Scan hook in the image: install `wcos_scan.py` beside the helper, add python3-dbus-next and a system
  `dbus-daemon`, and install Security's broker and policy. Then test a real launch on the system bus.
* A sudo-less path for the test suite's QEMU runs: tests that call Wine directly keep working; the launcher is additive.
