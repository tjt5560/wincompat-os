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
| `CONFIG_SECURITY_LANDLOCK` | not set | y | engine sandbox; app sandboxing (Security M2) | M2 |
| `CONFIG_SECURITY_YAMA` | not set | y | restrict `ptrace` between processes (anti-injection) | M2–M3 |
| `CONFIG_AUDIT`, `CONFIG_AUDITSYSCALL` | y (build) | y | audit trail | M1 |
| `CONFIG_X86_USER_SHADOW_STACK` | not set | y | CET / shadow-stack exploit mitigation (needs CET-capable CPU at runtime; harmless elsewhere) | M3 |
| `CONFIG_IMA`, `CONFIG_IMA_APPRAISE`, `CONFIG_EVM`, `CONFIG_INTEGRITY_SIGNATURE` | not set | y | integrity appraisal, tamper protection | M3–M4 |
| `CONFIG_MODULE_SIG`, `CONFIG_SECURITY_LOCKDOWN_LSM` | not set | y | existing Security M1 signing/lockdown scope | M1 (M10) |
| `CONFIG_FORTIFY_SOURCE`, `CONFIG_INIT_ON_ALLOC_DEFAULT_ON`, `CONFIG_RANDOMIZE_KSTACK_OFFSET_DEFAULT` | not set | y | kernel hardening baseline | M1 baseline |

The `CONFIG_LSM` list is proposed as `"landlock,lockdown,yama,loadpin,safesetid,integrity,bpf"`.
SELinux, Smack, Tomoyo, AppArmor and IPE are dropped from the default list because WCOS does not
plan to use them; any of them can be added back. LSMs that are built in but not enabled at boot
can also be enabled with the `lsm=` kernel command line, but listing `bpf` is required for
BPF-LSM.

## Verification performed

On a **copy** of the kernel tree in `/tmp/wcos-kcfg-proposal/` (nothing under `kernel/boot/work/`
was written):

```sh
cp -a kernel/boot/work/linux-7.3.9 /tmp/wcos-kcfg-proposal/linux && cd /tmp/wcos-kcfg-proposal/linux
./scripts/kconfig/merge_config.sh -m .config /workspace/wincompat-os/kernel/config/wcos.config \
    /workspace/wincompat-os/docs/security/security-suite.proposed.config
make olddefconfig
```

Result: after `olddefconfig`, every option in the table above is `=y`, `CONFIG_LSM` equals the
proposed list, and the existing WCOS options (`CONFIG_NTSYNC=y`, `CONFIG_BINFMT_MISC=y`) are
kept. The merge reported only expected "redefined" notices where the proposal turns on an option
the defconfig had off. **The kernel was not rebuilt and not booted with these options**; that is a
Kernel-team step.

## Risks and notes

- BPF syscall availability: unprivileged BPF stays disabled (`BPF_UNPRIV_DEFAULT_OFF`); only the
  privileged broker loads programs.
- Lockdown and module signing interact with out-of-tree drivers and with Wine's expectations
  only indirectly; Kernel and Drivers should review before merging.
- IMA appraisal with a wrong policy can stop programs from running; enable measurement first,
  appraisal later (M3–M4).
- Shadow stack support for Wine processes depends on Wine and the toolchain marking binaries as
  compatible; to be evaluated by Compat in M3.

## Suggested merge procedure

1. Kernel team reviews this proposal after the Wine bring-up kernel work settles.
2. Append the fragment to `kernel/config/wcos.config` (or merge it as a second fragment in
   `build-kernel.sh`), rebuild, run `verify-config.sh`, and run the smoke boot tests.
3. Add a kernel self-check to the smoke suite: `/proc/config.gz` shows the options, and
   `/sys/kernel/security/lsm` lists `bpf` and `landlock`.
