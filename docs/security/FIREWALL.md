# WCOS per-app firewall (S4 baseline)
<!-- SPDX-License-Identifier: MPL-2.0 -->

Owner: Security. Status: prototype, unit-tested and exercised in a user+net namespace on the dev box. It ran in the WCOS QEMU guest from a scratch copy of the probe (48 passed, 0 failed on Dec 14). The repo probe `security/firewall/guest/boot.sh` passed 53/0 on box TCG on Dec 14 and is the smoke entry `boot.qemu.fwcheck` (see "Guest verification"). Code: `security/firewall/`.

## Defaults (Dec 14, 2026)

1. **Inbound / outbound (project-owner decision, 2026-12-14):** deny inbound, allow outbound, with per-app blocks (`outbound.default = "allow"`). A per-app prompt or rule UI comes later and must stay quiet when healthy.
2. **Denied apps (security-team / coordinator default, not part of the owner decision):** `reject` (`outbound.deny_mode` defaults to `"reject"`; `"drop"` is still a valid explicit option).
3. **Missing or invalid policy at boot (security-team / coordinator default, not part of the owner decision):** load the built-in inbound-deny-only baseline (see "Boot fallback").

App cgroups (coordinator, confirmed Dec 14, 2026): Kernel adds `wcos.slice` to the systemd image; Compat's Wine launch path starts each app with `systemd-run --scope --slice=wcos.slice --unit=app-<id>` and calls `wcos_fw apply` first. **Settled (Dec 15, 2026): `wcos.slice` runs under the systemd SYSTEM manager.** Reasons: the `wcos-app` uid is a system account with no user manager; the system manager gives the fixed path `/sys/fs/cgroup/wcos.slice/<scope>` that `socket cgroupv2 level 2` needs; and the firewall boot unit starts before login. Requirements:
- Each app scope is named exactly `app-<id>.scope`, directly under `wcos.slice`, with no nested slice.
- The launcher's gate process (our code, no sockets, reads only its FIFO) may be the first process in the scope before `wcos_fw apply`; app code never runs before the apply.

The policy key `cgroup_base` stays `wcos.slice` (system manager).

Clean-room note (CLEAN_ROOM_AND_IP_GUIDELINES section 13): everything here is written from the nftables and kernel documentation and our own requirements. No vendor firewall code, rule sets, UI text or assets were consulted or copied. Names such as `WCOS-FW-...` log prefixes are ours.

## What it is

A policy-driven generator for **one** nftables table, `inet wcos_fw`, plus a small CLI that applies it atomically, rolls back on failure and reports per-rule counters.

- **Inbound:** default deny. Allowed: loopback, established/related, and optionally IPv6 neighbour discovery and the DHCP client exchange.
- **Outbound:** a default (allow or deny) and per-app rules. An app is identified by its **cgroup v2 path**, matched with `socket cgroupv2 level N "<path>"` (N = number of path components). Actions: `allow`, `deny`, `prompt`. `prompt` is "deny + log" until the UI exists (the log line carries the app id so the Security Center can pick it up later).
- Every rule has a counter and a unique comment tag. Drops are logged through a rate limit with a WCOS prefix.
- The table is never edited in place: apply replaces it in one transaction. Tables we do not own are never listed, flushed, or deleted.

```
wcos_fw.py validate|generate|check|apply POLICY.toml
wcos_fw.py apply POLICY.toml --fallback-on-error
                                as apply; if POLICY is missing or invalid, load the built-in inbound-deny-only
                                fallback instead, warn on stderr and exit 3
wcos_fw.py apply-fallback       always load the fallback baseline (exit 0)
wcos_fw.py generate-fallback    print the fallback nft script
wcos_fw.py app-id PATH [--cgroup-base BASE]
                                print id, unit, scope_unit, cgroup and level for an executable path
wcos_fw.py status [--json]      per-rule counters from `nft -j list ruleset`, our table only
wcos_fw.py rollback             restore the table as it was before the last apply (twice = redo)
wcos_fw.py remove               delete inet wcos_fw (firewall off)
options: --nft PATH  --state-dir DIR (default /var/lib/wcos/fw)  --cgroup-root DIR (default /sys/fs/cgroup)  --json
         apply/check/generate: --strict-cgroups
         --json goes BEFORE the subcommand (it is a global option)
exit codes: 0 ok, 1 runtime/apply failure (state rolled back), 2 invalid policy or usage,
            3 apply --fallback-on-error: policy missing/invalid, the fallback baseline was loaded instead
```

## Policy file (TOML, version 1)

```toml
version = 1
unlisted_apps = "allow"      # optional: "allow" | "deny" for processes in <cgroup_base> with no per-app rule; unset = follows outbound.default
cgroup_base = "wcos.slice"   # optional: slice holding the app scopes (see "App ids and cgroups")

[inbound]                    # optional; inbound is always default-deny
allow_icmpv6_nd = false      # both directions of neighbour discovery (types 133-136)
allow_dhcp_client = false    # DHCPv4 (67/68) and DHCPv6 (546/547), both directions

[outbound]
default = "allow"            # REQUIRED: "allow" | "deny" for apps with no rule
deny_mode = "reject"         # optional: "reject" (fast failure; default, security-team/coordinator) | "drop" (silent)

[logging]                    # optional
log_drops = true
rate_per_second = 5          # 1..1000
burst = 10                   # 1..10000

[wineserver]                 # optional
network = "deny"             # default "deny": no network for wineserver scopes

[[app]]                      # zero or more; first match wins, in file order
id = "browser"               # [a-z0-9][a-z0-9_-]{0,47}; launcher ids: see "App ids and cgroups"
action = "deny"              # "allow" | "deny" | "prompt"
cgroup = "wcos.slice/app-browser.scope"   # optional; default "<cgroup_base>/app-<id>.scope"
```

Parsing is **fail-closed**: unknown keys, wrong types (a boolean is not an integer), out-of-range numbers, duplicate ids or cgroup paths, a missing `version` or `outbound.default`, invalid UTF-8, NUL bytes, files over 256 KiB, more than 256 apps or any TOML error reject the whole file. There is no partial load. Examples: `security/firewall/examples/`.

### Why `drop` versus `reject`

With `drop`, a denied app's TCP `connect()` hangs until its own timeout (measured in the namespace test: the connect is still pending after 0.7 s), UDP sends fail immediately with EPERM. With `reject` (`reject with icmpx type admin-prohibited`) a TCP connect fails at once (measured: errno 113 in under 10 ms). Until Dec 14, 2026 the default was `drop` (silent, nothing leaks to the app about the policy). The **default is now `reject`** (coordinator default, Dec 14, 2026; not part of the project-owner decision, 2026-12-14, which covers only deny inbound / allow outbound); `deny_mode = "drop"` still selects the silent behaviour. Note that a rejected UDP `sendto()` also fails with EPERM in the namespace test, like drop.

## Generated ruleset (shape)

```
add table inet wcos_fw
delete table inet wcos_fw           # both in the same transaction as the definition below
table inet wcos_fw {
  chain input  { type filter hook input  priority 0; policy drop;
    iifname "lo" accept | ct state invalid drop | spoofed-127/8,::1 drop | ct established,related accept
    [nd] [dhcp] | limit rate N/second burst B packets log prefix "WCOS-FW-IN-DROP " | drop }
  chain output { type filter hook output priority 0; policy accept|drop;
    oifname "lo" accept | [nd] [dhcp client out]
    per app:  allow -> accept | deny/prompt -> [rate-limited log "WCOS-FW-OUT-DENY|PROMPT app=<id> "] + drop/reject
    default:  allow -> accept | deny -> [log "WCOS-FW-OUT-DEFAULT-DENY "] + drop/reject }
}
```

Every rule line is `<match> counter <statement> comment "<tag>"` (the log rule counts only the packets that passed the limiter; the drop rule counts all drops). Tags look like `in:default-drop`, `out:app:browser:deny`, `out:default-allow`. Golden outputs: `security/firewall/tests/golden/`.

Notes:
- **Loopback is exempt from per-app rules** (local IPC must keep working); loopback traffic is counted by `out:loopback`/`in:loopback`.
- There is no outbound `ct state established` shortcut, so denying an app cuts its existing connections at once.
- There is no forward chain: WCOS is an endpoint, and hooking forward would break container/VM networking. If routing is ever enabled, that needs its own design.
- Packets the kernel generates without a socket (TCP RSTs, ICMP errors) match no app rule; with `outbound.default = "deny"` they fall to the default deny (silent, usually what you want).
- Apps are matched by **cgroup, not by executable path or name**. A process can only evade by moving itself out of its cgroup, which needs privileges the sandboxed app should not have (Landlock/seccomp are Security M2). Children inherit the cgroup, so launching an app into its scope `<cgroup_base>/app-<id>.scope` is the contract the launcher must keep.

### Cgroup lifecycle (important)

nft resolves a `socket cgroupv2` path **when the ruleset is loaded**; if the directory does not exist, the whole transaction fails. So:
- `apply` skips apps whose cgroup directory does not exist yet and prints a warning (and returns them as `skipped_apps` with `--json`). `--strict-cgroups` turns that into an error instead.
- A skipped app is **not enforced** until the policy is re-applied. The launcher must make sure the app's scope exists and re-run `apply` so the rule is loaded **before** the app can use the network (cheap: one nft transaction). The agreed order is: the launcher calls `wcos_fw apply`, then starts the app with `systemd-run`. A scope that does not exist yet at apply time means that app's rule is skipped until the next apply, so the launcher should re-apply once the scope exists if the app is denied. Until then a denied app that is not running cannot talk anyway, but the order matters.
- The cgroup is owned by systemd (transient scope). The firewall only needs the path.

## App ids and cgroups

The launcher and the policy must agree on the app id. Helper: `fw_policy.app_id_for_path(path)` (also `app_unit_for_path`, `app_scope_cgroup`) and the CLI `wcos_fw.py app-id <path> [--cgroup-base BASE]`.

- `<id>` = `<name>` + `-` + the first **16** lowercase hex characters (64 bits) of SHA-256 of the path encoded as UTF-8. The launcher passes the realpath. Changed on Dec 14, 2026 from 8 hex characters (32 bits), which could be ground until it collided with a trusted app's id. **Assumption:** the separator is `-` (the coordinator's wording did not say).
- **Assumption (sanitising):** the basename may contain characters the id whitelist forbids (spaces, `.`, `+`, unicode). `<name>` is the lowercase basename (`os.path.basename`); each run of characters outside `[a-z0-9_-]` becomes one `-`; leading/trailing `-` are stripped; the name is cut to **31** characters and trailing `-` stripped again; if it is then empty or does not start with `[a-z0-9]`, `app` (or `app-`) is prefixed and the result is cut to 31 again. Maximum total length 31 + 1 + 16 = 48, the parser limit. Test vectors (path -> id): `/home/u/My Apps/Notepad++.exe` -> `notepad-exe-0336912da7cc037c`; `/opt/wcos/メモ帳.exe` -> `exe-36f01c157d25d2f3`; `/opt/wcos/_____________________________________________.exe` -> `app-___________________________-e0b7095903fc7d7d`. Compat's `compat/launcher/wcos-run-helper` must implement exactly this rule.
- The path is hashed exactly as given. The launcher must pass the same absolute path it starts (no symlink resolution is done).
- Unit: `app-<id>`; with `--scope` systemd creates the scope unit `app-<id>.scope`. (`.service` would only apply if apps were ever run as services; that is not planned, mentioned only as a possible future option.)
- Canonical cgroup path: `<cgroup_base>/app-<id>.scope`, matched with `socket cgroupv2 level N "<path>"`, N = depth of the full path.
  - system manager (default `cgroup_base = "wcos.slice"`): `wcos.slice/app-<id>.scope`, level 2.
  - user manager (`cgroup_base = "user.slice/user-1000.slice/user@1000.service/wcos.slice"`): `user.slice/user-1000.slice/user@1000.service/wcos.slice/app-<id>.scope`, level 5.
- `cgroup_base` validation: same whitelist as cgroup paths (no `..`, no leading or trailing `/`, no empty components, only `[A-Za-z0-9_.@-]` per component), at most 7 levels, the last component must be a slice (`*.slice`), and in any `user-<uid>.slice` or `user@<uid>.service` component the uid must be ASCII digits only. An explicit per-app `cgroup = "..."` is used as written and is not rebased.
- Every generated id passes the parser's id whitelist `[a-z0-9][a-z0-9_-]{0,47}` (tested, including unicode and spaces).
- Output of `app-id`: text lines `id=`, `unit=`, `scope_unit=`, `cgroup=`, `level=`; `--json` before the subcommand gives JSON.

## Boot fallback (default 3, security-team/coordinator default, boot-only)

`wcos_fw apply POLICY --fallback-on-error` behaves like `apply`, except that when POLICY is missing, unreadable or invalid:
- **no `inet wcos_fw` table loaded** (boot): it loads the built-in **inbound-deny-only baseline** (inbound default deny with loopback and established/related allowed, no ND/DHCP exceptions; outbound allow, except the wineserver deny and the slice rule described below; counters and rate-limited logging), prints `wcos_fw: WARNING: FALLBACK firewall loaded (...)` on stderr and exits **3**.
- **a table is already loaded**: it keeps the current ruleset unchanged, prints `wcos_fw: WARNING: ... is already loaded, keeping the current ruleset unchanged (the fallback is only loaded at boot, when no table exists)` and exits **2**. So a broken policy edit can never loosen a running firewall.
- if it cannot read the ruleset to decide, it changes nothing and exits 1.

If loading the fallback itself fails it exits 1. Without the flag, a missing or invalid policy still exits 2 and changes nothing. `apply-fallback` loads the baseline unconditionally (exit 0), even over a loaded table. The fallback goes through the same lint, `nft -c`, snapshot, atomic replace and verification as a normal apply, and only touches `inet wcos_fw`. Golden: `tests/golden/fallback.nft`. A boot unit should treat exit 3 as "running on fallback, raise a Security Center warning", not as success. Runtime errors (nft missing, apply failure) never trigger the fallback.

## wineserver and unlisted apps

**wineserver.** `[wineserver] network = "deny"` (the default) denies outbound network for the wineserver scopes directly below `<cgroup_base>`: `wineserver.scope` and the per-uid `wineserver-<uid>.scope` (uid = decimal digits). `network = "allow"` turns it off. The rules come before the per-app rules, and an `[[app]]` entry whose cgroup is a wineserver scope is rejected (`reserved-cgroup`), so no app entry can re-allow wineserver. Loopback stays allowed (it is accepted before any of these rules), so local Wine IPC keeps working.

Approach for nft's load-time path resolution: at `check`/`apply` time wcos_fw lists `<cgroup-root>/<cgroup_base>` and emits one concrete `socket cgroupv2` rule pair (rate-limited log + deny) for each wineserver scope that exists. A scope that does not exist gets no rule, and apply warns `no wineserver scope exists ...`. nft has no wildcard or set match on cgroup paths, so this is the sound option; the consequence is that **the policy must be re-applied after a wineserver scope is created**. The launcher starts wineserver before it calls `wcos_fw apply`, so the scope exists at that apply. A wineserver scope created later (for example a new per-uid scope) is not denied until the next apply; until then it falls to the slice rule / outbound default. Pure `generate` (and the golden files) shows the canonical `<cgroup_base>/wineserver.scope` rule. Apply's JSON lists the matched scopes as `wineserver_scopes`. The fallback also denies existing wineserver scopes.

**Unlisted apps.** `unlisted_apps = "allow" | "deny"` applies to processes in `<cgroup_base>` that no wineserver or per-app rule matched. **When it is not set, it follows `outbound.default`** (`"allow"` gives allow, `"deny"` gives deny); an explicit `unlisted_apps` always overrides, in either direction (deny under an outbound allow default, or allow under an outbound deny default). It is one `socket cgroupv2 level N "<cgroup_base>"` rule placed after the per-app rules and before the outbound default, with N = depth of the base (1 for `wcos.slice`, 4 for the user-manager base). Because it matches the whole subtree, it covers app scopes that exist but are not in the policy. With a deny value, a scope that exists but whose rule was skipped is denied (using the policy's `deny_mode`, with a rate-limited `WCOS-FW-OUT-DENY unlisted` log line) instead of falling through to the outbound default. If the base directory does not exist, the rule is omitted with a warning.

Why it follows the default (decision 2026-12-14, approved by the coordinator): earlier, `unlisted_apps` defaulted to `"allow"` on its own. With `outbound.default = "deny"` that put a level-1 `wcos.slice` accept in front of the default deny, so every process in the slice still got online, and a deny default was silently undone by an unset key. A security setting must not be quietly cancelled by an unrelated default, so the unset value now takes the outbound default. Policies with `outbound.default = "allow"` are unchanged (unset still means allow), and the boot fallback (outbound allow) is unchanged. To keep the old behaviour under a deny default, write `unlisted_apps = "allow"` explicitly. Tests: `UnlistedFollowsOutboundDefaultTests` in `test_firewall.py` (unset+allow, unset+deny with reject and drop, explicit allow under deny, explicit deny under allow).

## Launcher contract

The launcher runs `wcos_fw --cgroup-root R --json apply /etc/wcos/firewall.toml` and requires rc 0 and its own cgroup absent from `skipped_apps`. On success stdout is one JSON object with `"applied": true`, `"rules"`, `"had_previous"`, `"sha256"`, `"skipped_apps"` (always present; a list of `{"id": <app id>, "cgroup": <path>}` objects, empty if nothing was skipped) and `"wineserver_scopes"`. Pinned by `test_launcher_json_contract_skipped_apps`.

## Apply, rollback, status

`apply` runs: validate and generate -> grammar lint -> `nft -c -f -` -> snapshot the current table text -> write it to `<state>/previous.nft` -> `nft -f -` (single transaction) -> verify via `nft -j list ruleset` that exactly the expected rule tags exist -> write `<state>/current.nft`.
- Check or snapshot failure: nothing changed.
- `nft -f` failure: the kernel transaction is atomic, so the old table is still there; the code confirms that (comparing rulesets while ignoring counter drift) and restores it if not.
- Verification failure after a successful load: restore the previous table, or delete ours if there was none. A failed restore is reported loudly as `ROLLBACK FAILED`; the previous ruleset stays in `previous.nft`.
- `rollback` re-applies `previous.nft` after checking that it only touches `inet wcos_fw`; a second `rollback` undoes the first. State files are 0600, written atomically.
- Not implemented: a "confirm within N seconds or roll back" timer (useful for remote sessions), persistence across reboots (a systemd unit that re-applies the policy at boot, before the network comes up), and a live cgroup watcher.

`status` prints `chain / packets / bytes / tag` per rule, or JSON with `--json`. It reads `nft -j list ruleset` and keeps only `inet wcos_fw` rules.

## Injection resistance

Policy strings that reach nft syntax are app ids and cgroup paths. Defences, each tested separately:
1. Whitelist in the parser: ids `[a-z0-9][a-z0-9_-]{0,47}`; cgroup components `[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}`, at most 8 levels and 256 characters, no `.`/`..`, no empty parts, no leading or trailing `/`. TOML escapes are decoded first, so `\u0022` or `\n` cannot sneak a quote or newline past it. Numbers and booleans are strictly typed; the log rate is an integer, never a string.
2. The generator quotes through one function that refuses anything outside the whitelist, independent of the parser.
3. A line-grammar lint runs over the final script (and over restore scripts): only our table may be added, defined or deleted, only `type filter` base chains, no `flush`, `include`, `jump`, NAT or other keywords, every rule ends in a comment tag. `apply` refuses a script that fails it.
4. nft is run with a fixed argument list (no shell), script on stdin, a timeout and a minimal environment.

## Testing

`security/firewall/tests/test_firewall.py` (95 tests, marker `firewall_unit OK` in the scanner-proto smoke) covers parser, validation, hostile strings, golden generator output, apply/rollback/state-file logic against a fake nft, status parsing, CLI exit codes, an `nft -c` syntax check, and the real-kernel namespace probe (`netns_probe.py`). `fuzz_fw_policy.py` (marker `fuzz_fw_policy OK`) fuzzes parser and generator; seeded loop by default, `--atheris` if installed.

What the namespace probe really exercises (real `nft` 1.1.3, real kernel, `unshare -rn`, a veth pair to a peer namespace, real cgroup2 paths):
- `nft -c` and `nft -f` accept the generated rulesets; the `socket cgroupv2` match is hit for this process's cgroup (deny counter increments, UDP send gets EPERM) and not hit for another cgroup;
- loopback exemption, `ct state established` for the reply of an allowed flow, inbound default-deny with counters and the log rule's counter on a real unsolicited datagram from the peer;
- outbound default-deny; status via `nft -j`; the rollback command; failed `nft -f` leaving the table unchanged; a forced post-apply verification failure rolled back for real; `remove` leaving a foreign table intact; drop versus reject behaviour for TCP (the reject case is the policy with `deny_mode` omitted, i.e. the default); the boot fallback loaded for real through `apply --fallback-on-error` for a missing and an invalid policy (exit 3), with outbound allowed and unsolicited inbound dropped under it. The namespace probe matches this process's own cgroup through an explicit `cgroup = ...`, so the `.scope` default paths and the user-manager level-5 path are unit/golden/nft -c tested only, not matched against real systemd scopes.

What it does **not** prove: the kernel log text (`WCOS-FW-...` lines) because `nf_log` only logs from the initial network namespace (the log rules' counters are checked instead); the WCOS guest kernel itself (the dev box kernel is 6.12, the guest is 7.3.9); the app-cgroup lifecycle with the real launcher; ICMPv6 ND and DHCP rules against real traffic (only syntax-checked); behaviour under real load.

## Guest verification

The probe lives in `security/firewall/guest/` (`init`, `fwprobe.c`, `policies/`, `gen.sh`, `build.sh`, `preflight.sh`, `boot.sh`, `parse-result.sh`, `README.md`, a no-QEMU self-test `tests/test_guest_build.sh`). It was moved from a scratch folder on Dec 14, 2026 so that a suite entry can point at the repo. The guest applies the generated rulesets with the real nft, creates `wcos.slice/app-probe.scope`, `app-other.scope` and the wineserver scopes, sends UDP and TCP from each over QEMU user networking, reads the counters, forwards a host UDP datagram into the guest for the inbound drop, checks that a ruleset with a missing cgroup fails atomically, and that a foreign table survives. Build outputs go to the git-ignored `security/firewall/guest/work/`. `build.sh` takes busybox and nft from the host (with their libraries) or from `WCOS_FW_STAGE=<dir>, and exits 77 (skip) if they or a static `gcc` are missing; `boot.sh` exits 77 without a kernel image (`WCOS_KERNEL`, default `kernel/boot/work/bzImage-wcos`) and 3 if any `qemu-system` is running.

Results so far (scratch copy, 7.3.9-wcos guest, TCG): the first run (Dec 14, 21:59 ET) reported 15 passed, 5 failed, all caused by the probe tooling (busybox `nc` has no `-u`, so no UDP was sent, and `nc -ul` wrote usage text that was counted as delivered data). After the tooling fixes (static `fwprobe`, scope-path cgroups, wineserver and unlisted-app section F, fallback section E) and two test-script fixes, the Dec 14 22:34 ET run printed `FWCHECK summary: 48 passed, 0 failed, 0 skipped`. That result confirms the firewall rules on the real kernel for the policies in that run; it does not cover apps started through systemd and the launcher.

Section B2 (outbound default deny, `unlisted_apps` unset, must deny an unlisted `wcos.slice` scope, counter `out:slice:unlisted:deny`) adds 5 PASS lines. **The repo copy has since been booted: `security/firewall/guest/boot.sh` printed `FWCHECK summary: 53 passed, 0 failed, 0 skipped` on box TCG on Dec 14, 2026 (smoke run 20261214-231425-box-7a31, `PASS boot.qemu.fwcheck`).** It is the smoke entry `boot.qemu.fwcheck`, which expects `FWCHECK summary: 53 passed, 0 failed`. `deny.toml` keeps `unlisted_apps = "deny"` explicit; `denyunset.toml` tests the new default. The log-line checks are SKIP (not FAIL) when no netfilter logger is registered; the log rule counters are checked instead.

## Kernel dependencies

All already `=y` in `kernel/config/wcos.config` since fd19ecf: `NF_TABLES`, `NF_TABLES_INET`, `NF_CONNTRACK`, `NFT_CT`, `NFT_SOCKET`, `NFT_REJECT`, `NFT_REJECT_INET`, `NFT_LIMIT`, `NFT_LOG`, `NF_LOG_SYSLOG`, `CGROUPS`, `SOCK_CGROUP_DATA`. Confirmed in the 7.3.9-wcos guest (nft loaded a ruleset using ct, socket, reject, limit and log). Runtime needs `CAP_NET_ADMIN` and the cgroup2 hierarchy mounted at `/sys/fs/cgroup`.

## Decisions and open items

1. **Outbound default: decided (project-owner decision, 2026-12-14).** Deny inbound, allow outbound, with per-app blocks. A per-app prompt or rule UI comes later and must stay quiet when healthy. The generator supports both outbound defaults.
2. **drop versus reject** for denied apps: default = reject. This is a security-team / coordinator default, not part of the owner decision; still open if the owner wants to revisit it.
3. **Boot behaviour** if the policy file is missing or invalid: default = inbound-deny-only fallback. This is a security-team / coordinator default, not part of the owner decision; still open if the owner wants to revisit it.
4. **App ids:** confirmation of the `-` separator and basename sanitising. (System vs user manager for `wcos.slice` is settled: system manager, see the top of this document.)
5. **Prompt UX**: how a `WCOS-FW-OUT-PROMPT` event reaches the Security Center (kernel log today; the later monitor can read nflog instead).
