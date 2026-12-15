# Kernel config proposal for the built-in security suite (proposal only)

Status: proposal, Dec 14, 2026. **`kernel/config/wcos.config` has not been changed.** The Wine
bring-up work may be rebuilding the kernel, so the additions live here as a separate fragment,
[security-suite.proposed.config](security-suite.proposed.config), until the Kernel team agrees
to merge them.

## Why

The current WCOS kernel (Linux 7.3.9, `x86_64_defconfig` + `kernel/config/wcos.config`) has
`CONFIG_FANOTIFY=y`, seccomp and audit, but is missing the options real-time scanning, process
monitoring, sandboxing and the firewall need. Checked by reading
`kernel/boot/work/linux-7.3.9/.config` (read only).

## Proposed options

| Option | WCOS kernel now | Proposed | Needed for | Suite milestone |
|---|---|---|---|---|
| `CONFIG_FANOTIFY_ACCESS_PERMISSIONS` | not set | y | fanotify permission events: scan before open/execute and allow or deny | M2 |
| `CONFIG_BPF_SYSCALL`, `CONFIG_BPF_JIT` | not set (defconfig disables them) | y | load BPF programs; JIT for low overhead | M2 |
| `CONFIG_BPF_LSM` (+ `bpf` in `CONFIG_LSM`) | absent / `bpf` not listed | y | process, exec, rename and socket hooks for the process monitor and behavioural rules | M2 |
| `CONFIG_CGROUP_BPF` | absent | y | per-app firewall by cgroup | M2 |
| `CONFIG_NF_TABLES`, `CONFIG_NF_TABLES_INET`, `CONFIG_NF_CONNTRACK` | not set | y | inbound/outbound firewall | M1 |
| `CONFIG_NFT_CT`, `CONFIG_NFT_SOCKET`, `CONFIG_NFT_REJECT`, `CONFIG_NFT_REJECT_INET`, `CONFIG_NFT_LIMIT`, `CONFIG_NFT_LOG` | absent | **y (built in)** | stateful rules (ct state), per-app rules by cgroup (socket cgroupv2), reject verdict, rate limiting, drop logging. Added by KernelBot | M1 |
| `CONFIG_SECURITY_LANDLOCK` | not set | y | engine sandbox; app sandboxing (Security M2) | M2 |
| `CONFIG_SECURITY_YAMA` | not set | y | restrict `ptrace` between processes (anti-injection) | M2–M3 |
| `CONFIG_AUDIT`, `CONFIG_AUDITSYSCALL` | y (build) | y | audit trail | M1 |
| `CONFIG_X86_USER_SHADOW_STACK` | not set | y | CET / shadow-stack exploit mitigation (needs CET-capable CPU at runtime; harmless elsewhere) | M3 |
| `CONFIG_IMA`, `CONFIG_EVM`, `CONFIG_INTEGRITY_SIGNATURE` | not set | y | integrity measurement, tamper protection | M3–M4 |
| `CONFIG_IMA_APPRAISE` | not set | **deferred** (left out, see Decisions) | appraisal, once measurement has run for a while | M3–M4 |
| `CONFIG_MODULE_SIG`, `CONFIG_SECURITY_LOCKDOWN_LSM` | not set | y | existing Security M1 signing/lockdown scope | M1 (M10) |
| `CONFIG_FORTIFY_SOURCE`, `CONFIG_INIT_ON_ALLOC_DEFAULT_ON`, `CONFIG_RANDOMIZE_KSTACK_OFFSET_DEFAULT` | not set | y | kernel hardening baseline | M1 baseline |

The `CONFIG_LSM` list is `"landlock,lockdown,yama,safesetid,integrity,bpf"` (updated Dec 14, 2026 21:31, see Decisions, item 2).
SELinux, Smack, Tomoyo, AppArmor and IPE are dropped from the default list because WCOS does not
plan to use them; any of them can be added back. LSMs that are built in but not enabled at boot
can also be enabled with the `lsm=` kernel command line, but listing `bpf` is required for
BPF-LSM.

## Verification performed

On a **scratch copy** of the kernel tree (nothing under `kernel/boot/work/` was written; that
temporary directory has been deleted). KernelBot's reviewed, merged draft of the same change, with
a per-option table, is at `/scratch/wcos-merged.config` (notes beside it:
`/scratch/NOTES.md`; outside the repo, draft only, not applied). The commands
used for the dry run were:

```sh
cp -a kernel/boot/work/linux-7.3.9 "$SCRATCH/linux" && cd "$SCRATCH/linux"
./scripts/kconfig/merge_config.sh -m .config /workspace/wincompat-os/kernel/config/wcos.config \
    /workspace/wincompat-os/docs/security/security-suite.proposed.config
make olddefconfig
```

Result: after `olddefconfig`, every option in the table above is `=y`, `CONFIG_LSM` equals the
proposed list, and the existing WCOS options (`CONFIG_NTSYNC=y`, `CONFIG_BINFMT_MISC=y`) are
kept. The merge reported only expected "redefined" notices where the proposal turns on an option
the defconfig had off. **The kernel was not rebuilt and not booted with these options**; that is a
Kernel-team step.

## Decisions (Dec 14, 2026, aligned with KernelBot's merged draft)

1. **`CONFIG_IMA_APPRAISE` is deferred.** Enable IMA measurement first; add appraisal only after a
   policy has been tested (M3–M4). It is removed from the fragment.
2. **`CONFIG_LSM="landlock,lockdown,yama,safesetid,integrity,bpf"` with `CONFIG_SECURITY_SAFESETID=y` added** (KernelBot's decision, Dec 14, 2026 21:31;
   it replaces the earlier list that contained `loadpin`). **LoadPin is dropped until the M1 verified rootfs.**
   Reason: the guest check of kernel build 4dfc4a0 showed `/sys/kernel/security/lsm` =
   `capability,landlock,lockdown,yama,bpf,ima,evm`: `loadpin` and `safesetid` were named in `CONFIG_LSM` but their
   options were not enabled, so they were silently absent. Rule from this: every name in `CONFIG_LSM` must have its
   option `=y`. KernelBot applies this in his next rebuild and extends `verify-config.sh` to map each `CONFIG_LSM`
   name to an enabled option. `kernel/config` is KernelBot's file; this document does not change it.
3. **BTF (`CONFIG_DEBUG_INFO_BTF`) is deferred until the M2 BPF-LSM process monitor.** BPF-LSM
   itself does not need BTF at build time, but CO-RE programs and bpftool do. BTF needs DWARF
   debug info and `pahole` (package `dwarves`, not installed), so it needs a separate kernel
   rebuild with a longer build and bigger objects. Until then the build stays
   `CONFIG_DEBUG_INFO_NONE=y`.
4. **`CONFIG_NFT_CT`, `CONFIG_NFT_SOCKET`, `CONFIG_NFT_REJECT`, `CONFIG_NFT_REJECT_INET`,
   `CONFIG_NFT_LIMIT` and `CONFIG_NFT_LOG` must be `=y`, not `=m`.** `build-kernel.sh` builds only
   `bzImage` and no modules, so a modular option would be missing at run time. Rule for this
   kernel: every option the suite needs is built in.

## In-guest results (kernel build 4dfc4a0, Dec 14, 2026)

From guest boots of build 4dfc4a0; the fanotify and nftables rows come from the rerun log named below.

| Check | Result |
|---|---|
| Landlock | ABI version 11; a ruleset that denies writes made a write fail with EACCES |
| Active LSMs | `capability,landlock,lockdown,yama,bpf,ima,evm` (no `loadpin`, no `safesetid`: see Decisions, item 2) |
| BPF LSM | `bpf` is active. BTF is absent, as decided (deferred, item 3) |
| `/proc/config.gz` | `CONFIG_NFT_*` (including CT, SOCKET, REJECT, LIMIT, LOG), `CONFIG_NF_LOG_SYSLOG`, `CONFIG_FANOTIFY` and `CONFIG_FANOTIFY_ACCESS_PERMISSIONS` are `=y` |
| fanotify events | **passed** in the rerun on 4dfc4a0 (Dec 14, 2026, 21:32:41-21:32:46 ET): a `FAN_OPEN_PERM` event arrived; responding `FAN_ALLOW` let the open succeed (fd 3), responding `FAN_DENY` made it fail with errno 1 (EPERM) |
| nftables rule loading | **passed** in the same rerun: a ruleset using `ct state`, `socket cgroupv2`/`transparent`/`mark`, `tcp reset` and `udp reject`, and `limit` + `log` loaded (`nft -f` rc 0). The log rule fired in dmesg, and a connection to the rejected port 9 got "connection refused". **Not exercised:** matching of the `socket cgroupv2` rule and per-rule counters |

Log of the rerun: `/scratch/lsm-check/qemu-lsm-v2.log` (outside the repo). Still open for the
per-app firewall: the `socket cgroupv2` match itself (traffic from a process in the cgroup must be dropped) and the
counters, which this run did not test.

## Risks and notes

- BPF syscall availability: unprivileged BPF stays disabled (`BPF_UNPRIV_DEFAULT_OFF`); only the
  privileged broker loads programs.
- Lockdown and module signing interact with out-of-tree drivers and with Wine's expectations
  only indirectly; Kernel and Drivers should review before merging.
- IMA appraisal with a wrong policy can stop programs from running; measurement first,
  appraisal deferred (Decisions, item 1).
- Shadow stack support for Wine processes depends on Wine and the toolchain marking binaries as
  compatible; to be evaluated by Compat in M3.

## Suggested merge procedure

1. Kernel team reviews this proposal after the Wine bring-up kernel work settles.
2. Append the fragment to `kernel/config/wcos.config` (or merge it as a second fragment in
   `build-kernel.sh`), rebuild, run `verify-config.sh`, and run the smoke boot tests.
3. Add a kernel self-check to the smoke suite: `/proc/config.gz` shows the options, and
   `/sys/kernel/security/lsm` lists `bpf` and `landlock`.
