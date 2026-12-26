<!-- SPDX-License-Identifier: MPL-2.0 -->
# Security & Trust + Built-in Security Suite — Milestone 1 spec (due M10)

This team keeps its original scope, **Secure Boot and code signing (M10)**, and adds the
**built-in security suite** requested by the project owner on Dec 14, 2026: real-time and on-demand malware
scanning, firewall, exploit protection, quarantine, definition updates, a Security Center UI and
opt-in telemetry. Architecture: [docs/security/SECURITY_SUITE_ARCHITECTURE.md](../docs/security/SECURITY_SUITE_ARCHITECTURE.md).
Kernel options: [docs/security/KERNEL_CONFIG_PROPOSAL.md](../docs/security/KERNEL_CONFIG_PROPOSAL.md).
Roadmap for M2–M4: section 10 and [M2_M4_ROADMAP.md](M2_M4_ROADMAP.md).

**M1 goal:** on top of Secure Boot and signing, ship an **on-demand scanner** (signature and
hash based) with **quarantine**, and an **nftables firewall** with per-app rules, integrated into
the first bootable system, with measured detection, false-positive and performance results.

Status (Dec 14, 2026): a prototype in [scanner-proto/](scanner-proto/), all in the smoke suite
(`security.scanner-proto`):
- on-demand scanner (YARA + SHA-256) with quarantine/restore and a frozen v1 JSON verdict format
  ([VERDICT_FORMAT.md](scanner-proto/VERDICT_FORMAT.md)); exit 3 for "unscannable";
- **S1 done** (654f379): bounded zip/7z/cab scanning (depth, members, expanded size, ratio, time,
  dictionary limits), fail closed with reason codes, 60 tests, checked against independent writers;
- **S2 skeleton done** (7e249f6): a sandboxed unprivileged engine worker plus a broker that owns files,
  quarantine and the local socket ([ENGINE_BROKER_IPC.md](../docs/security/ENGINE_BROKER_IPC.md)),
  31 tests; seccomp is a deny-list, no systemd units, no uid drop on this box;
- inherited from the Forge/Security work and kept: fail-closed rule and hash loading and crash-safe
  quarantine with fault injection (04c8210), privacy, supervision and fuzz/fault-injection
  acceptance criteria and gates (55339c6, ca695df). The quarantine code was hardened after review
  (restore symlink/TOCTOU, id collisions, directory fsync, untrusted metadata; 4d7c0e8);
- fuzz targets: rule/hash parsers, the archive unpacker and broker IPC messages (seeded loop,
  atheris when installed) and, since S6, the definition manifest / signature / key-file parsers
  (docs/security/DEFINITIONS_UPDATE.md).
- signed definition updates (S6): strict manifest parser, Ed25519 verification (cryptography or
  openssl CLI), rollback protection, A/B slots with atomic apply and automatic rollback, scanner
  integration (`--definitions`). Test key only; real signing key and update hosting are open
  (project owner).
- Project-owner decisions, 2026-12-14, recorded in this revision: scanner **fail-closed** (block on scan
  failure, M1 and all later milestones), security IPC **D-Bus**, detection **YARA + lightweight
  SHA-256** (ClamAV deferred), firewall **deny inbound, allow outbound**, **no malware-lab budget**
  (EICAR generated at test time plus synthetic tests only), and **anonymous update checks, on by
  default, with an easy opt-out**. See section 8.

Not built: firewall, real-time scanning, Secure Boot and signing, the definition downloader and real keys, the status
CLI (`wcos-secctl`) and the clean corpus. There is no malware lab: there is no malware-lab
budget (project-owner decision, 2026-12-14), so tests use only EICAR generated at test time and synthetic files.

## 1. Scope

In scope for M1:
- Secure Boot chain and signing (unchanged original scope, section 2).
- On-demand and scheduled scans of files, folders, removable media, and archives/installers.
- Signature detection: YARA rules + lightweight SHA-256 block list (project-owner decision, 2026-12-14).
  ClamAV is deferred and kept only as a possible future option; it is not planned.
- Quarantine, restore, delete; protection history log.
- Firewall: nftables baseline (inbound default deny for unsolicited traffic, outbound allow),
  per-app rules by cgroup where the kernel supports it, simple profiles (home / public).
- Exploit-protection **baseline** from existing OS features (ASLR, NX/W^X, seccomp for the engine).
- CLI (`wcos-secctl`) and a minimal status view; the full Security Center UI is M2 (Shell M2
  Settings arrives M15).
- Security update channel design shared with Installer/Updates (signed definitions; automatic
  updates land in M2).

Out of scope for M1 (later): real-time fanotify scanning, process/behaviour monitor, automatic
definition updates, Security Center v1 (all M2); ML, ransomware protection, CET (M3); enterprise
policy, tamper protection, cloud reputation (M4).

## 2. Secure Boot and code signing (original M1 scope, due M10)

- **Design direction:** shim (Microsoft-signed, standard Linux path) → systemd-boot → signed
  unified kernel image (UKI); kernel module signing; package/image signing keys in an HSM;
  user-enrolled keys (MOK) so users can run their own builds (also an LGPL/GPL user-freedom
  requirement, see [docs/OPEN_SOURCE.md](../docs/OPEN_SOURCE.md)).
- **Acceptance:** boots with Secure Boot enabled on both reference PCs; unsigned kernel/module
  refused; key-rotation drill done; signing in CI without exposing private keys to runners.
- **From day one:** secrets never in the repo (.gitignore + secret scanning in CI); dependency
  SBOM per build.
- Note: the shim path uses a Microsoft-signed shim binary distributed by Linux distributions.
  Using that signed binary is normal for Linux distributions; it does not involve Microsoft
  source or assets. Counsel should confirm redistribution terms before release.
- **Slot and runtime integrity (design note, approved by the coordinator 2026-12-15):**
  each A/B slot's signed UKI embeds the dm-verity root hash of that slot's read-only `/usr`
  image (for example `usrhash=` / `roothash=` on the kernel command line sealed inside the
  UKI), so the signed UKI vouches for the whole slot and a tampered slot fails to mount or
  read. Wine, `wcos-run`, the broker and the shipped security rules live in that verified
  `/usr` and need no separate signing step. Writable per-user Wine prefixes (for example
  `/var/lib/wcos-app/.wcos/prefix`) can't be signed and stay covered by scan-at-launch and
  on-access scanning; a future baked prefix template ships read-only in `/usr` and is copied
  out owned by the app user with mode 0700. Definition updates keep their own Ed25519-signed
  A/B store ([architecture](../docs/security/SECURITY_SUITE_ARCHITECTURE.md) section 7), since
  they update outside OS slot updates. Needs `CONFIG_DM_VERITY` (and likely
  `CONFIG_DM_VERITY_VERIFY_ROOTHASH_SIG` as an option) plus a verity build step in the image
  build, a separate later request through Kernel. Status: design only, nothing implemented.

## 3. Components and interfaces (suite part)

| Component | M1 form | Interface |
|---|---|---|
| Scan engine `wcos-scan` | library + CLI; prototype in Python, production in Rust or C (decision at M1 design review; memory-safe language preferred for parsers) | input: file descriptor or path; output: JSON verdict `{path, sha256, verdict, detections[], ms}` |
| Signature store | YARA rule files + SHA-256 list, with a manifest listing version and hashes (ClamAV deferred, project-owner decision, 2026-12-14) | loaded read-only by the engine |
| Scan scheduler | systemd timers for scheduled scans; on-demand via CLI | `wcos-secctl scan quick|full|<paths>` |
| Archive/installer unpacker | bounded extraction (zip, 7z, cab; depth ≤ 5, ≤ 1 GiB expanded, time limit). Prototype defaults are tighter than these ceilings: depth 3, 256 MiB, ratio 200:1, 10,000 members, 60 s, all configurable | internal |
| PE inspection | header/section parsing for PE files (format knowledge shared with `compat/peloader`) | internal; reports PE metadata in the verdict |
| Quarantine | directory store with metadata (original path, owner, mode, time, detection, sha256); prototype stores files XOR-scrambled with mode 0600 | `wcos-secctl quarantine list|restore|delete` |
| Firewall manager | nftables ruleset generated from a policy file; per-app rules via cgroups | `wcos-secctl firewall status|allow|block <app>` |
| Logging | local JSON-lines protection history | read by CLI / later UI |
| Broker `wcos-secd` | design + skeleton in M1 (needed for M2 real-time) | D-Bus (project-owner decision, 2026-12-14); the prototype uses JSON over a Unix socket until the D-Bus port lands (see [ENGINE_BROKER_IPC.md](../docs/security/ENGINE_BROKER_IPC.md)) |

Interfaces with other teams: see [docs/DEPENDENCIES.md](../docs/DEPENDENCIES.md). Kernel: config
options (proposal). Compat: PE format knowledge now, AMSI-compatible provider in M2. Shell:
notifications in M1 if available, Security Center in M2. Installer/Updates: definition channel.
Testing: smoke tests with EICAR generated at test time and synthetic files (no malware-lab budget, project-owner decision, 2026-12-14).

## 4. Test corpora

| Corpus | Contents | Source / handling |
|---|---|---|
| **EICAR** | the standard, harmless anti-malware test file (68 bytes), plain, inside a zip, inside a zip-in-zip, and appended to a PE fixture | generated at test time from split pieces; never committed as a raw file |
| **Synthetic detection corpus** | files matching our own test rules (harmless markers we define) | in repo as rules; files generated at test time |
| **Real malware corpus (former M1 target)** | not used: the earlier ≥ 1,000-sample Windows malware corpus is replaced by EICAR (generated at test time) and synthetic tests | no malware-lab budget (project-owner decision, 2026-12-14); no real malware is downloaded or stored; only relevant again if a real malware lab is approved in the future |
| **Clean corpus** | ≥ 10,000 clean files: WCOS/Debian packages, open-source Windows apps from the compat corpus (e.g. 7-Zip), installers, documents, archives | licence-checked, hashed, versioned by manifest |

There is no malware-lab budget (project-owner decision, 2026-12-14), so tests use **only** EICAR generated at
test time (never committed raw) plus synthetic tests. Detection-rate criteria on real malware are
therefore **not measurable**. The M0 prototype is tested only with EICAR and synthetic files.

## 5. Acceptance criteria (measured in CI or the lab unless noted)

### Secure Boot / signing (original)
1. As in section 2.

### On-demand scanner
2. **EICAR:** detects the EICAR file in 100% of runs, plain and inside one and two levels of zip;
   detects EICAR appended to a PE test fixture. *(Prototype: plain EICAR detected by YARA and by
   SHA-256; EICAR inside zip, 7z and cab, nested up to the depth limit, is detected; EICAR appended
   to a PE fixture not yet tested. Limits and verdicts: [scanner-proto/VERDICT_FORMAT.md](scanner-proto/VERDICT_FORMAT.md).)*
3. **Detection (EICAR + synthetic):** 100% of the synthetic detection corpus is detected, with the
   EICAR checks of criterion 2. There is no malware-lab budget (project-owner decision, 2026-12-14), so the earlier
   real-malware target (≥ 90% of a ≥ 1,000-sample Windows PE corpus) is not measurable and is not an
   M1 criterion; it would only apply if a real malware lab is approved in the future.
4. **False positives:** ≤ 0.01% of the clean corpus (≥ 10,000 files) flagged, and **zero** false
   positives on files shipped in the WCOS image. *(M0 prototype: 0 detections scanning the repo's
   own source tree.)*
5. **Quarantine:** detected files are moved, not deleted; metadata allows exact restore
   (path, owner, mode, content hash equal before and after); quarantined files are not
   executable in place; restore refuses to overwrite an existing file unless told to.
   *(M0 prototype: move, list, restore, collision refusal tested.)*
6. **Robustness:** scanning 20,000 randomly corrupted PE/zip files causes no crash, hang or
   memory error (ASan/UBSan or memory-safe language); per-file timeout enforced.
7. **Scan performance:** full scan of the clean corpus reports throughput (MB/s) per release;
   target ≥ 50 MB/s on the reference laptop with a warm cache excluded (baseline to be set in M1).

### Firewall
8. Default ruleset: unsolicited inbound connections to listening ports are dropped from outside;
   established/related traffic and loopback allowed; outbound allowed by default.
9. Per-app rule: blocking one app's outbound connections stops that app's connections while other
   apps keep working (test with two processes in different cgroups).
10. Rules survive reboot; a broken ruleset is rolled back automatically to the last good one.

### Performance and resource budgets (suite as installed, real-time off in M1)
11. Idle CPU of suite services ≤ 0.5% averaged over 10 minutes.
12. Idle memory (RSS) of suite services ≤ 150 MB with definitions loaded (YARA + SHA-256,
    project-owner decision, 2026-12-14).
13. On-demand scan impact: interactive responsiveness unaffected — UI input latency increase
    ≤ 10 ms p95 during a scan at idle priority.
14. For M2 real-time scanning (recorded here so the budget is fixed early): ≤ 5% overhead on a
    standard kernel/compile build workload and ≤ 10% on application launch time with real-time
    scanning on, versus off.
15. Disk: definitions + suite ≤ 600 MB installed (YARA rules and the SHA-256 list are small;
    ClamAV databases are large but ClamAV is deferred, project-owner decision, 2026-12-14).

### Security of the suite itself
16. Engine runs unprivileged and seccomp-filtered (M1 skeleton); broker holds only the listed
    capabilities.
17. Fuzzing of PE and archive parsing runs in CI nightly.

### Clean-room / licensing
18. Every signature, rule and asset shipped has a recorded source and licence; no vendor AV
    code, signatures, assets or UI is present (review checklist,
    [CLEAN_ROOM_AND_IP_GUIDELINES.md](../docs/CLEAN_ROOM_AND_IP_GUIDELINES.md) section 13).

### Privacy, reliability and testing additions (owner priorities, Dec 14, 2026)

Source: the owner's research input (minimal telemetry and strong privacy by default, stability
over flashy features, built-in protection with no third-party AV, no nag screens, fewer errors
through tested, isolated components). Design: [SECURITY_SUITE_ARCHITECTURE.md](../docs/security/SECURITY_SUITE_ARCHITECTURE.md)
section 12; policy: [ADR-0005](../docs/adr/0005-privacy-defaults.md); fault isolation:
[ADR-0004](../docs/adr/0004-reliability-and-fault-isolation.md).

19. **No cloud lookups, no data sent:** with default settings a scan, quarantine and update cycle
    in the QEMU guest makes no outbound connection except the (optional, disable-able) definition
    fetch, and that request contains no identifier or file-derived data (egress test).
    *(**Blocked** on the systemd QEMU guest image with egress capture; no definition fetch exists
    yet. Nothing implemented.)*
20. **No nag or upsell UI:** the M1 CLI/status view and the M2 Security Center contain no ads,
    trials, upgrade prompts or scare banners; a UI test greps the shipped strings and screens.
21. **Supervised services:** `wcos-secd`, `wcos-scan` workers and the firewall manager run under
    systemd with restart and watchdog; killing each one (SIGKILL) restores service in ≤ 2 s
    without losing quarantine or protection-history data (systemd QEMU guest test).
    *(**Blocked** on the systemd QEMU guest image (Kernel); nothing implemented. The broker/engine
    skeleton restarts a crashed engine itself, tested without systemd, but that is not this criterion.)*
    *(**Broker restart limit, coordinator decision 2026-12-15.** The slot 3 `broker-restart` check times SIGKILL of
    the broker until the first clean verdict. It must be ≤ 2000 ms under KVM and ≤ 8000 ms under software emulation
    (QEMU TCG). Measured under TCG: 4320 ms (10:20, image edd10da9, broker loading the engine before it claimed its
    bus name) and 4014 ms (10:43, image 574684c1 built from b4bec95, bus name claimed early and engine loaded in the
    background). Confirmed under KVM on the mini PC (17:06 to 17:08, image 574684c1, entry
    `boot.qemu.slot3-security.kvm` from 81490c4, 3 of 3 PASS at 13/0): 932, 936 and 928 ms against 2000 ms. **Correction
    2026-12-21:** this note used to say the engine takes about 15 s to become ready under KVM. That was a misreading:
    `engine_ready_ms` ≈ 15090 comes from the `broker-not-ready` check, which injects a 15000 ms test delay
    (`WCOS_BROKER_TEST_ENGINE_DELAY_MS`). Normal starts in the same KVM runs logged `ENGINE ready` at 109 to 119 ms,
    counted from the start of `wcos_dbus.py` and with the small bundled test rule set. The check picks the limit with `systemd-detect-virt --vm`
    and prints `virt=kvm` or `virt=tcg`.)*
22. **Fail safe on bad inputs:** a corrupt, truncated or hostile rule file, hash list, manifest or
    policy file makes the tool exit with code 2 and a one-line message, never a traceback, never
    exit code 1 (which means "detections found"), and never silently runs with weaker protection.
    *(**Partly done**, not "done". Covered and tested: corrupt rule files and hash lists, missing
    default rules or hash list, an empty `--rules` directory, an unusable quarantine store, corrupt or
    hostile quarantine records (`fuzz_rules.py`, `test_scanner.py`, `test_quarantine_hardening.py`);
    all exit 2 without a traceback. Not covered: manifests and policy files (no parser exists yet).
    Per-file `error` verdicts and a failed quarantine now exit 2 (implemented in
    `wcos_scan.exit_code`); this is decided fail-closed behaviour, see VERDICT_FORMAT.md.)*
23. **Fuzzing of every parser boundary:** rule/hash parsers, PE probing, the archive unpacker,
    broker IPC messages and manifests each have a fuzz target; per change a short seeded run,
    nightly ≥ 1M executions per target with a persistent corpus; zero open findings to release.
    *(Prototype: rule/hash parsers, the PE loader parser, the archive unpacker and broker IPC
    messages have targets; per-change seeded runs are in the smoke suite, atheris-aware. Manifests:
    no parser yet. The nightly >= 1M-execution runs with a persistent corpus are not set up.)*
24. **Fault injection:** disk-full, I/O error, permission error and crash are injected at every
    step of quarantine, restore, definition activation and ruleset load; the user's file is
    never lost and no partial state remains. *(Prototype: quarantine and restore: 8 injection tests
    plus 23 hardening regression tests; definition activation and ruleset load: not built.)*
25. **Sanitizers:** C components build and pass their tests under ASan and UBSan.
26. **Failure never reports clean:** a scan that could not be completed (crash, timeout, read
    error) is reported as `error` or `unscannable`, never `clean`.

## 6. Signature and engine licensing

Checked on Dec 14, 2026 on this box and on the web; "verified" means read directly.

| Item | Licence / terms | Verification |
|---|---|---|
| **YARA engine** (4.5.2, Debian package) | **BSD-3-Clause** | verified: `/usr/share/doc/yara/copyright` |
| **ClamAV engine** (1.4.6) | **GPL-2.0** (some files GPL-2 with OpenSSL exception) | verified: `/usr/share/doc/clamav/copyright` and ClamAV docs ("licensed under the GNU General Public License, Version 2") |
| **ClamAV official signature databases** (`main.cvd`, `daily.cvd`, `bytecode.cvd`) | Distributed under **GPL version 2**: each unpacked CVD contains a `COPYING` file with the GNU GPL v2 text | verified by downloading with `freshclam` on this box and unpacking all three CVDs with `sigtool --unpack`; `COPYING` = GPL v2 in each. No separate signature licence or usage terms document from Cisco was found; third-party summaries also describe the database as GPL. **Counsel should confirm** before redistribution, and check Cisco's download/usage policies (rate limits, private mirror guidance). |
| Direct download of CVDs with `curl` | HTTP 403 from `database.clamav.net` | observed; `freshclam` works. Use `freshclam` or Cisco's `cvdupdate` for mirrors, not custom downloaders. |
| EICAR test file | Published by EICAR as a freely usable test string; harmless | widely documented; not a licence issue, but kept out of git as a raw file to avoid tripping other scanners |
| Third-party YARA rule sets (e.g. community repositories) | Vary per repository (some restrict commercial use or redistribution) | **not verified**; each set must be checked and recorded before use |
| Malware sample feeds | Vary; many forbid redistribution | **not verified**; lab policy must record terms per source |

Implications:
- **YARA + our own rules/hashes**: permissive engine licence, compatible with any WCOS component
  licence; detection coverage depends entirely on rules we write or license.
- **ClamAV**: strong, maintained signature coverage at no cost, but GPL-2.0. Running `clamd` as a
  separate process communicating over a socket keeps licensing separation simple; linking
  libclamav into our engine would make that engine GPL-2.0. Redistributing ClamAV databases in
  WCOS images or mirrors is allowed under GPL-2.0 with its obligations (licence text, notices).
  Our own definitions layered on top can use our own licence if distributed separately.

## 7. Risks

| Risk | Likelihood | Mitigation |
|---|---|---|
| Signature-only detection misses new malware | high | heuristics/behaviour in M2–M3; layered verdicts |
| False positives break Windows apps or installers | medium | clean corpus incl. installers and packed apps; `suspicious` never blocks by default; allow-lists from signed image |
| Scanner itself exploited through crafted files | medium | privilege separation, seccomp, sandbox, fuzzing |
| Handling live malware samples infects build machines | medium | isolated lab, no network, snapshots, no samples in git or CI artifacts |
| Kernel options missing (fanotify permissions, BPF-LSM) | certain now | proposal in docs/security; Kernel review |
| Performance complaints | medium | budgets in section 5, caches, idle scanning |
| Signature licensing or redistribution limits | low–medium | section 6; counsel review |
| Users disable protection or are confused by prompts | medium | familiar Security Center, plain-language prompts, sensible defaults |
| Staffing: team grows from Secure Boot scope to a full suite | high | see section 8 staffing; re-baseline dates |

## 8. Decisions (owner)

1. **Engine base: decided (project-owner decision, 2026-12-14).** YARA plus lightweight SHA-256 signatures.
   ClamAV is deferred and kept only as a possible future option; it is not planned.
2. **Malware-sample lab: closed (project-owner decision, 2026-12-14).** There is no malware-lab budget. Tests use
   only EICAR generated at test time (never committed raw) plus synthetic tests, so real-malware
   detection rates cannot be measured.
3. **Definition hosting:** our own signed mirror vs upstream feeds directly on clients.
4. **Telemetry policy:** confirm opt-in only, default off; whether sample upload is offered.
5. **Firewall defaults: decided (project-owner decision, 2026-12-14).** Deny inbound, allow outbound, with
   per-app blocks. A per-app prompt or rule UI comes later and must stay quiet when healthy.
   See [FIREWALL.md](../docs/security/FIREWALL.md).
6. **Update-check default: decided (project-owner decision, 2026-12-14).** Definition and OS update checks are
   anonymous, on by default, with an easy opt-out, and carry no personal data.
7. **Fail-open or fail-closed: decided (project-owner decision, 2026-12-14).** **Fail-closed**: block on scan
   failure, for M1 and all later milestones, including the M2 real-time engine. When the engine
   is unavailable, access is blocked and the status shows protection as degraded. The earlier
   fail-open recommendation is superseded. For the M1 on-demand scanner this means a per-file
   `error` verdict or a failed quarantine exits 2 (see VERDICT_FORMAT.md).

Also decided (project-owner decision, 2026-12-14): **security IPC is D-Bus**. The broker, the Security Center and
the Wine scan hook move from JSON over a Unix socket to D-Bus; the current JSON prototype stays
until the port lands. Plan: [ENGINE_BROKER_IPC.md](../docs/security/ENGINE_BROKER_IPC.md),
"D-Bus migration plan".

## 9. Staffing assumption (M1)

Original Secure Boot/signing scope: 4. Added suite scope: +6 → **10 engineers**: 1 lead,
1 Secure Boot/signing, 2 scan engine and signatures, 1 quarantine/remediation, 1 firewall and
kernel integration, 1 update pipeline, 1 security QA/fuzzing, 1 detection research (signatures,
corpus), 1 shared UI liaison with Shell. Plus shared legal review for licensing. Today: one AI
assistant on a shared box.

## 10. Work breakdown (suite, to M10)

| Month | Deliverable |
|---|---|
| M0 (now) | architecture, specs, kernel config proposal, on-demand scanner prototype with EICAR detection and quarantine (done, smoke-tested) |
| M1–M2 | engine decision; production engine skeleton; JSON verdict format frozen; broker API design |
| M3–M4 | archive/installer scanning; PE-aware checks; quarantine store hardening; smoke + fuzz tests in farm |
| M5–M6 | nftables firewall baseline and per-app rules prototype; clean corpus assembled |
| M7–M8 | scheduled scans; signed definition format and update client prototype; kernel proposal merged |
| M9 | Secure Boot on reference PCs (original scope); detection measured with EICAR and synthetic tests (no malware-lab budget) |
| M10 | M1 acceptance run and sign-off |

## 11. Roadmap summary (details in [M2_M4_ROADMAP.md](M2_M4_ROADMAP.md))

| Milestone | Due | Suite scope |
|---|---|---|
| M1 | M10 | Secure Boot + signing; on-demand/scheduled scanner; quarantine; nftables firewall |
| M2 | M18 | real-time fanotify scanning; process monitor (BPF-LSM); behavioural rules; signed automatic definition updates with A/B rollback; Security Center UI v1; AMSI-compatible provider stub |
| M3 | M30 | ML/heuristics; ransomware protection (controlled folders); exploit protection incl. CET/shadow stacks and W^X policy; sandboxing ties; script-host scanning |
| M4 | M36 | enterprise policy; tamper protection; opt-in cloud reputation; mature incident response |
