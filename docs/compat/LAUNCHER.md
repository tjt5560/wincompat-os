# WCOS app launcher (`wcos-run`)

Owner: CompatBot. Status: **prototype, tested only through `--dry-run` / `--plan` and the gate script**. The real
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
3. Under a lock: make sure `wcos.slice/wineserver.scope` is running for the prefix (section 9), else start it.
4. Start `systemd-run … -- wcos-gate FIFO -- wine EXE`. The gate blocks (as the app user, inside the new scope) on a
   root-created FIFO. systemd creates the scope cgroup.
5. Helper waits for `/sys/fs/cgroup/wcos.slice/app-<id>.scope/`, then runs
   `wcos_fw --json apply /etc/wcos/firewall.toml`. nft resolves `socket cgroupv2 level 2 "<path>"` when the rules
   load, so the cgroup must exist first; that is why the app cannot simply start first (section 8).
6. If apply succeeded **and** our cgroup is not in `skipped_apps`: write `go` into the FIFO; the gate `exec`s wine.
   Otherwise (default `on_firewall_failure = "block"`) kill the gate: the app never ran, exit code 1.
7. Helper forwards signals and exits with the app's exit code. If the scope is already active (second instance of the
   same exe) the helper joins it instead (section 10).

## 2. Files and entry points

| file | runs as | job |
|---|---|---|
| `/usr/bin/wcos-run` | the user | client, binfmt interpreter, `--dry-run` |
| `/usr/libexec/wcos/wcos-run-helper` | root (sudo) | validate, derive, start |
| `/usr/libexec/wcos/wcos-gate` | app uid, in the scope | wait for "firewall is in place" |
| `/etc/wcos/launcher.conf` | root-owned TOML | slice, run-as account, tool paths, switches |
| `/etc/wcos/firewall.toml` | root-owned | SecurityBot's policy |

Both Python programs use `#!/usr/bin/python3` (not `env`) and the standard library only (Python 3.11+ for
`tomllib`; Debian trixie has 3.13). Config keys: `run_as` (`"invoker"` or an account name), `min_uid`, `slice`,
`cgroup_root`, `firewall_policy`, `wcos_fw`, `wine`, `wineserver`, `systemd_run`, `gate`, `run_dir`,
`allow_world_writable_dirs`, `allow_winedebug`, `use_gate`, `on_firewall_failure`. Unknown keys and wrong types are
rejected. In real mode the config must be root-owned and not group/world writable; `--config` is only honoured with
`--plan`.

## 3. The app id (exact rule)

```
real  = os.path.realpath(exe)                       # absolute Unix path, every symlink resolved
base  = basename(real).lower()
name  = re.sub(r"[^a-z0-9_-]+", "-", base)          # every run of other characters becomes one "-"
name  = re.sub(r"-{2,}", "-", name).strip("-")[:39].strip("-")
if name is empty or does not start with [a-z0-9]:   # e.g. "_x" or "" (all non-ASCII)
    name = ("app-" + name).strip("-") if name else "app"
id    = name + "-" + sha256(real as UTF-8 bytes (surrogateescape for non-UTF-8 names)).hexdigest()[:8]
unit  = "app-" + id + ".scope"        cgroup = "wcos.slice/" + unit        level = 2
```

* The hashed string is the **Unix realpath of the exe**, not the Windows path, not the path as typed, not the
  symlink. The binfmt interpreter and `wcos-run` resolve it before anything else, and the helper insists that the path
  it receives already equals its own realpath. Two different symlinks to one file therefore share an id.
* Characters in the id are only `[a-z0-9_-]`, so `systemd-escape` is never needed and no sanitized name can contain
  `.`, `/`, `:` or `\`. Id length ≤ 48, unit name ≤ 60.
* This is the same function as `security/firewall/fw_policy.app_id_for_path` (SecurityBot). `test_launcher.py`
  compares both for a set of nasty names (spaces, parentheses, upper case, non-ASCII, leading `_`/`.`, 80 chars) and
  prints a SKIP line, not a failure, if `wcos_fw.py` cannot be run. If SecurityBot changes the rule, that test goes
  red on purpose: the two sides must move together.
* **Caveat (decision needed)**: 8 hex digits = 32 bits. An attacker who can create files under the run-as account
  can grind path names until `basename + hash32` equals the id of an app the policy trusts (about 2^32 SHA-256s, hours
  on one CPU), then inherit that app's firewall rules. See section 12.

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

Client forwards only these names (the helper re-filters, it does not trust the client): `WINEPREFIX, WAYLAND_DISPLAY,
DISPLAY, XDG_RUNTIME_DIR, LANG, LC_*, WINEDEBUG`. Values are validated by pattern: `DISPLAY` `[A-Za-z0-9_.:-]{1,64}`,
`WAYLAND_DISPLAY` without `/`, `LANG/LC_*` `[A-Za-z0-9_.@-]{1,64}`, `WINEDEBUG` `[-+A-Za-z0-9_,]{0,256}` (switchable
off), `XDG_RUNTIME_DIR` exactly `/run/user/<uid>`, `WINEPREFIX` exactly the fixed prefix. Unlisted names (`LD_PRELOAD`,
`WINEDLLOVERRIDES`, `WINESERVER`, `BASH_ENV`, caller `PATH`/`HOME`…) are **dropped**; an allow-listed name with a bad
value **rejects the launch** (`bad-env`, `prefix-not-allowed`).

The helper then sets fixed values that the caller cannot override: `HOME` (run-as user's home), `USER`, `LOGNAME`,
`PATH=/usr/local/bin:/usr/bin:/bin`, `WINEPREFIX=<home>/.wcos/prefix` (one prefix per account in M1; this is also
what makes "the wineserver" a single thing). The same set is passed twice: as `-E` flags (as decided) and as the
**complete environment of the `systemd-run` process**. The second matters: for `--scope`, `systemd-run` execs the
command with its own environment, so `-E` alone would let the helper's environment leak.

## 6. Privilege: sudo rule (ask for KernelBot)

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

Needed from KernelBot (systemd image; I have not edited `kernel/`):

* `/etc/systemd/system/wcos.slice`: `[Unit] Description=WCOS Windows apps` / `[Slice]` with limits you choose
  (suggest `TasksMax=2048`, `MemoryHigh=`/`MemoryMax=` as a share of RAM, `CPUWeight=`). No `Delegate=`: delegation
  would let the app uid write `cgroup.procs` and is exactly what must not be offered.
* Group `wcos-users` containing the interactive user(s). Account `wcos-app` (system account, home `/var/lib/wcos-app`,
  shell `/usr/sbin/nologin`, **not** in `wcos-users`, no sudo) — see decision A below.
* `/etc/sudoers.d/wcos-launcher` as above; `/etc/wcos/launcher.conf` (root-owned `0644`), for example
  `run_as = "wcos-app"` and nothing else (everything else has a default).
* Install `wcos-run` → `/usr/bin/wcos-run`, `wcos-run-helper` and `wcos-gate` → `/usr/libexec/wcos/` (root-owned `0755`),
  `security/firewall/wcos_fw.py` (+`fw_policy.py`) → `/usr/libexec/wcos/`, policy → `/etc/wcos/firewall.toml`.
* `/run/wcos/launcher` (`0755 root`, created by the helper if absent; or a `tmpfiles.d` line).
* Packages: `python3` (≥3.11), `nftables`, `sudo`, `systemd`; cgroup v2 unified at `/sys/fs/cgroup` (systemd default).
* Registration of the binfmt entry (section 7).

**Decision A (needs tjt5560/Jasper): who do apps run as?** `run_as = "invoker"` (default, uses `SUDO_UID`) means the app
is the user: it can read and write everything the user can, including `~/.ssh` and browser profiles, and could call
sudo itself if the user is allowed to. `run_as = "<account>"` (recommended) gives apps their own uid and home; they
then can only touch what that account can, cannot call the helper (not in `wcos-users`), and the user hands files over
through a shared folder. The code supports both; the price of the account is that exes must be readable by it (put
them in `/opt/wcos/appdirs`, not in a `0700` home).

## 7. binfmt_misc and the recursion guard

Register (KernelBot, in the guest init / image) **instead of** a direct Wine entry:

```
echo ':wcos-wine:M::MZ::/usr/bin/wcos-run:F' > /proc/sys/fs/binfmt_misc/register
```

The kernel then runs `/usr/bin/wcos-run /path/as/exec'd/app.exe args…`; `F` opens the interpreter at registration, so
it works from any chroot/mount namespace. 7.3.9 inserts new entries at the head of the list and the first match wins,
so if the clean-room `wcos-pe` handler is also registered for MZ, whichever was registered **last** gets the file
(see `docs/compat/WINE_INTEGRATION.md`); disable one with `echo 0 > …/<name>`. Every exe launched from a shell is a
separate scope, `app-<id>.scope` per exe path.

Recursion guard: a Windows app that starts another program (Wine `CreateProcess` → exec of a Unix path, or a user
script run from inside the app) hits binfmt again, now inside `/wcos.slice/app-X.scope`. `wcos-run` reads
`/proc/self/cgroup` — set by the kernel, not spoofable like an environment variable — and when it matches
`^0::/wcos.slice/app-[a-z0-9_-]+\.scope$` it `exec`s `/usr/bin/wine <exe> args` at once: no sudo, no new scope, same
uid, same firewall rules as the parent. Child processes thus **inherit the parent's confinement**, which is the right
default (a sandboxed app must not get a different, possibly looser id by spawning a sibling). The wineserver scope and
ordinary login sessions do not match the guard. (Inside the scope, `WCOS_RUN_PROC_CGROUP` is ignored; it only exists
for `--dry-run` tests.)

## 8. Firewall ordering (for SecurityBot)

* Path: `wcos.slice/app-<id>.scope`, matched as `socket cgroupv2 level 2 "wcos.slice/app-<id>.scope"` (level 1 is
  `wcos.slice`). Check: `wcos_fw app-id <realpath>` prints the same id/cgroup/level; the test compares them.
* Call: `/usr/bin/python3 /usr/libexec/wcos/wcos_fw.py [--cgroup-root R] --json apply /etc/wcos/firewall.toml`
  (the helper adds `--cgroup-root` only when its config differs from `/sys/fs/cgroup`). Not `--strict-cgroups` (stale
  policy entries for apps that are not running would make it fail every time). Not `--fallback-on-error` either: the
  helper wants an exact outcome. It requires rc 0 and our cgroup absent from `skipped_apps`; anything else blocks the
  start (switch: `on_firewall_failure = "allow"` starts anyway, loudly).
* **Window problem.** The cgroup does not exist until systemd creates the scope, and the scope starts its first
  process immediately. Without the gate, the app would run its first milliseconds (and may connect) with no
  app-specific rule, i.e. only the default policy. That is why the default argv contains `wcos-gate`: the first
  process in the new scope is the gate, which cannot reach the network by itself (it only reads a FIFO), and wine is
  `exec`ed only after `apply` returned. If the helper dies or refuses, the gate reads EOF/garbage and exits 126.
  **Deviation from the agreed command shape**: `-- wine <exe>` becomes `-- wcos-gate <fifo> -- wine <exe>`. Set
  `use_gate = false` for the bare shape (then apply runs a few ms after wine starts and the window is real).
* Unverified: that `systemd-run --scope --uid` really runs the gate as the app uid before it touches the FIFO and
  that `nft` accepts the cgroup path immediately after the scope directory appears.
* Wineserver: please add a policy entry with explicit `cgroup = "wcos.slice/wineserver.scope"` and action deny for all
  network (the unit is also started with `-p IPAddressDeny=any`, a second, independent layer — cgroup BPF —
  *unverified* for scopes). Our `id` format would not be generated for it, so it needs the explicit-cgroup form if your
  policy format allows one; otherwise tell me the id you want and I will generate it.
* Suggested hardening (SecurityBot's call): a fail-closed default for the whole slice
  (`socket cgroupv2 level 1 "wcos.slice"` → drop, evaluated after the per-app rules) so a scope that exists but is
  not (yet) in the policy gets no network.

## 9. wineserver scope

Wine clients auto-start `wineserver` if none is running **as a child of the first app**, i.e. inside that app's
cgroup, with that app's network rights. To prevent it the helper starts it first, under a lock:
`systemd-run --scope --uid --gid --slice=wcos.slice --unit=wineserver -p IPAddressDeny=any -E HOME -E WINEPREFIX --
/usr/bin/wineserver -p`. The scope is `/wcos.slice/wineserver.scope` (Jasper's name), "running" means its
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

## 11. Exit code, stdio, signals

* stdio: sudo with `!use_pty` → helper → `systemd-run` → gate → wine, all inherit fds 0/1/2 unchanged.
* exit code: wine's code; killed by signal N → 128+N. Helper failures: 1 (runtime, e.g. firewall), 2 (rejected input).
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
  limited by `TasksMax`/`MemoryMax` if KernelBot sets them; without limits, fork bombs and memory hogs hit the box);
* reach any UNIX socket U may open (X11/Wayland, D-Bus, etc.). **X11 has no isolation**: an app on the shared display
  can read other windows' contents and inject keystrokes. The firewall only governs IP sockets;
* exploit kernel bugs (no seccomp/no user-namespace restrictions are set by this launcher);
* grind an id collision (section 3 caveat) to inherit another app's firewall rule. Options for SecurityBot/Jasper:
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
Covers: id derivation (independent re-statement of the rule and the `wcos_fw app-id` cross-check), sanitizing of 12
awkward names, exact `systemd-run` argv with and without the gate, same id through a symlink, env filtering (client and
helper), ~25 rejects, recursion guard incl. non-matching cgroups, join-scope and wineserver detection with a fake
cgroup root, config hygiene, wineserver and firewall argv, the gate script with a real FIFO. Mutation-checked: a
shortened name cap, a longer hash and a disabled symlink check each turn it red.

## 15. Open items

* Real run on a systemd image (KernelBot's slot): `wcos-run /opt/wcos/appdirs/…/7za.exe` end to end, then check
  `cat /proc/<pid>/cgroup`, `nft list ruleset` for the app path, wineserver scope, join-scope, signal handling.
* Decision A (account), the id length (section 12), `use_gate` default, and what `wcos-pe` vs `wcos-wine` should win
  for MZ files.
* A sudo-less path for TestBot's QEMU runs: tests that call Wine directly keep working; the launcher is additive.
