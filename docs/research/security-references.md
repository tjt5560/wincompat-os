<!-- SPDX-License-Identifier: MPL-2.0 -->
# Security references: bubblewrap/Flatpak and ClamAV/YARA

- 2026-12-15, Security & Trust team. Licences checked upstream the same day. Ideas, architecture and licences only;
  no upstream code or signatures copied, links instead ([clean-room guidelines](../CLEAN_ROOM_AND_IP_GUIDELINES.md)
  section 13). Our design: [architecture](../security/SECURITY_SUITE_ARCHITECTURE.md), [M1 spec](../../security/M1_SPEC.md).

## 1. Sandboxing: bubblewrap and Flatpak

**bubblewrap** is a small tool that builds a sandbox from Linux namespaces around one command. Flatpak uses it.
**Licence:** LGPL. The source headers say `LGPL-2.0-or-later`, but the repository's `COPYING` is the LGPL **2.1** text
(Debian records LGPL-2.1+). **Reuse:** yes. It is a separate executable, so calling it would not put our code under the
LGPL, while copying or modifying its code would. For now we only borrow ideas, since our engine sets up its own
namespaces ([sandbox.py](../../security/scanner-proto/sandbox.py)).
1. **Start empty, add back only what is needed.** It starts from an empty tmpfs root in a new mount namespace, and bind
   mounts are `nodev` by default and can be read-only. A minimal root for `wcos-scan` would back up "receives fds,
   never opens paths" at the filesystem level as well as in seccomp.
2. **No privilege gain.** It sets `PR_SET_NO_NEW_PRIVS` (our sandbox already does) and has dropped its setuid mode.
   Privileged steps stay in the broker.
3. **The tool is not the policy.** Protection depends on the arguments, and sockets or D-Bus endpoints mounted into a
   sandbox can become escape routes. The engine should get no bus socket and use only the fds the broker passes it.
4. **Block terminal injection.** Without a seccomp filter on `TIOCSTI`, a sandbox needs a new session to stop injected
   terminal input (CVE-2017-5226). Seccomp profiles for `app-<id>.scope` should deny that ioctl.
5. **Let apps restrict themselves.** Blocking the `seccomp` syscall stops programs such as browsers from adding their
   own filters, so M3 exploit-protection profiles must still allow it.

Links: [README (design, limitations)](https://github.com/containers/bubblewrap/blob/main/README.md), [COPYING](https://github.com/containers/bubblewrap/blob/main/COPYING).

**Flatpak** packages desktop apps and runs each one in a bubblewrap sandbox with declared permissions.
**Licence:** LGPL-2.1-or-later (`COPYING` is LGPL 2.1; the headers say "version 2.1 ... or any later version").
**Reuse:** yes, under LGPL terms. We do not plan to ship it; its permission model is the useful part.
1. **Deny by default, grant per app.** By default an app gets no host files beyond its own folders, no network, no
   devices and no view of other processes. For WCOS apps (uid `wcos-app`) this maps to per-app Landlock rules plus the
   nftables per-app firewall. Our outbound default is allow, so per-app outbound limits would need an owner decision.
2. **Static permissions.** They come from a manifest and allow no variable expansion. Our firewall TOML could likewise
   hold fixed, auditable per-app profiles.
3. **Mediated access.** Portals grant one resource at a time, for example through a file chooser. This fits a later
   per-app prompt and M3 controlled-folder (ransomware) protection.
4. **Filter bus access.** An app may own only its own session-bus name. Likewise, `org.wcos.Security1` should let each
   client call only the methods meant for its role.

Links: [Sandbox permissions and portals](https://docs.flatpak.org/en/latest/sandbox-permissions.html), [COPYING](https://github.com/flatpak/flatpak/blob/main/COPYING).

## 2. Scanning: YARA and ClamAV

**YARA** is a rule-based pattern-matching engine. It is our signature engine, together with the SHA-256 list.
**Licence:** BSD-3-Clause (`COPYING`, and the Debian copyright file). **Reuse:** yes. We can link libyara under any WCOS
licence if we keep the notice. Our rules are our own.
1. **Ship compiled rules.** Saved compiled rules skip compiling at start-up, which could shorten the roughly 15 s
   `engine_ready_ms` seen under KVM. Saved rules depend on the YARA version, so pin it in the manifest and fall back to
   compiling the source rules.
2. **Always set a scan timeout.** A match that times out raises an error. Map it to `timeout`/`error`, never `clean`
   (fail-closed).
3. **Use the rule structure.** The PE module supports format-aware conditions, private rules act as shared building
   blocks, global rules can apply size limits to every rule, and `meta` can hold provenance and severity.
4. **Third-party rules have their own terms.** BSD covers the engine only, so check each community rule set.

Links: [Writing rules](https://yara.readthedocs.io/en/stable/writingrules.html), [C API (save/load, timeout)](https://yara.readthedocs.io/en/stable/capi.html), [COPYING](https://github.com/VirusTotal/yara/blob/master/COPYING).

**ClamAV** is an antivirus engine with hash, pattern, logical and bytecode signatures, archive unpacking, the `clamd`
daemon and signed official databases. It is deferred for WCOS and kept only as a possible future option.
**Licence:** engine GPL-2.0 (README and `COPYING.txt`). The libclamav docs say all software using it "must be GPL
compliant". **Reuse:** only with care. Linking libclamav into `wcos-scan` would make that engine GPL-2.0. Running
`clamd` as a separate process that the broker reaches over a socket keeps the licence separation simpler. Either needs
a licence review.
**Official signature databases** (`main`, `daily`, `bytecode`): I unpacked the copies already on this box, and each has a
`COPYING` file with the GPL **version 2** text. I found no separate signature licence or usage-terms document. There are
**download rules**: the FreshClam FAQ says only FreshClam and `cvdupdate` are supported, that scripted curl/wget
downloads "are explicitly denied", and that CVD downloads are rate-limited per IP. CVDs are digitally signed by
Cisco-Talos. Redistribution is allowed under GPL-2.0 with its obligations, but counsel should confirm.
1. **Allow-lists as signed data.** False-positive hashes go in `.fp`/`.sfp` files. A signature can be ignored by name,
   optionally tied to the hash of its entry so the ignore expires when the signature changes. Our signed definitions
   could carry the same kind of allow-list (an M1 false-positive mitigation).
2. **Explicit scan limits.** ClamAV bounds files per container, scan size and scan time, and can alert when a limit is
   exceeded. A file that hits one of our archive limits should get a distinct verdict, not `clean`.
3. **Definition code is hostile unless signed.** Bytecode signatures run inside the engine. `BytecodeSecurity` trusts
   signed databases and adds runtime checks for other sources. Any future logic in our definitions should load only
   from signed sets and be test-loaded in a sandbox worker.
4. **Signed containers with per-file hashes.** A CVD is a signed archive whose `.info` lists each member's size and
   SHA-256, much like our manifest. Incremental CDIFF patches are worth considering for large sets later.

Links: [libclamav (licence, limits, CVD header)](https://docs.clamav.net/manual/Development/libclamav.html), [allow lists](https://docs.clamav.net/manual/Signatures/AllowLists.html), [bytecode signatures](https://docs.clamav.net/manual/Signatures/BytecodeSignatures.html), [FreshClam FAQ (download rules)](https://docs.clamav.net/faq/faq-freshclam.html), [COPYING.txt](https://github.com/Cisco-Talos/clamav/blob/main/COPYING.txt).

## Next steps / decisions needed
- Security (offline): measure whether precompiled YARA rules shorten engine start-up, with a version check and fallback.
- Security: consider denying `TIOCSTI` in app-scope seccomp profiles while keeping apps able to add their own filters; decide whether a signed allow-list belongs in the definition format.
- Owner: ClamAV stays deferred. If it is reconsidered, choose between `clamd` as a separate process and linking
  libclamav (GPL-2.0), and get counsel to confirm the database terms and download rules.
