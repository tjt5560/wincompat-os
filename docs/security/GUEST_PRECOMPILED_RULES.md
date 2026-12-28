# Guest verification bundle for optional precompiled YARA rules
<!-- SPDX-License-Identifier: MPL-2.0 -->

This document describes the injectable guest verification bundle for
`security/scanner-proto/precompiled_rules.py` and its host contract test.
Precompiled YARA rule packs remain **optional and disabled by default** unless
explicitly configured and present; this bundle never enables them in any image
or modifies `/etc/wcos/security/broker.json`.

## Files

- `security/scanner-proto/guest_precompiled_rules/verify_precompiled_rules.py`
  — standalone verifier (`--stage DIR`, `--guest`, or host mode with no flags).
- `security/scanner-proto/guest_precompiled_rules/wcos-precompiled-rules-test.service`
  — oneshot unit (`Before=wcos-selftest.service`, no `[Install]` section) for
  injection via `kernel/systemd-image/run-uefi-qemu.sh --extra-units DIR`.
- `security/scanner-proto/tests/test_guest_precompiled_rules_contract.py`
  — self-contained host contract test covering staging, manifest integrity,
  default-disabled configuration, fail-closed flags, and a full staged host run.

## Staging and running in a disposable guest

```bash
STAGE_DIR="$(mktemp -d /tmp/wcos-precomp-stage.XXXXXX)"
python3 -I -B security/scanner-proto/guest_precompiled_rules/verify_precompiled_rules.py --stage "$STAGE_DIR"
kernel/systemd-image/run-uefi-qemu.sh --extra-units "$STAGE_DIR" <disposable-image>
```

On the host (without QEMU), the staged bundle or the repo script runs the same
sandboxed worker verification against the host's YARA build:

```bash
python3 -I -B "$STAGE_DIR/usr/local/lib/wcos-precompiled-rules-test/verify_precompiled_rules.py"
```

## Checks performed

Every check runs inside a private temporary directory with an ephemeral
per-run Ed25519 key (using `cryptography`, `libcrypto.so.3` via `ctypes`, or
the `openssl` CLI) and a small 3-rule synthetic YARA set plus an empty SHA-256
blocklist so detections must come from YARA rather than hash matching. EICAR is
assembled at runtime and never committed raw.

1. `bundle-integrity` — verifies SHA-256 hashes of every staged file against
   `manifest.json` (rejecting symlinks and tampered files).
2. `default-disabled` — verifies `/etc/wcos/security/broker.json` (in `--guest`
   mode) or `dbus/broker.guest.json` (in host mode) sets no `compiled_pack_dir`,
   confirms `load_rules_with_fallback(..., pack_dir=None)` and a missing pack
   directory return `source_fallback` (`pack_missing`), and starts a default
   sandboxed worker (`rules_source == "source"`) that detects generated EICAR.
3. `guest-yara-compile-and-sign` — compiles and signs the 3-rule synthetic
   definition set inside the guest against `precompiled_rules.current_yara_build()`.
4. `valid-pack-sealed-memfd-worker` — verifies pack metadata, copies
   `rules.bin` into a kernel-sealed memfd (`F_SEAL_WRITE | F_SEAL_SHRINK |
   F_SEAL_GROW | F_SEAL_SEAL`), overwrites `rules.bin` on disk after sealing to
   confirm TOCTOU immunity, loads the sealed memfd inside the sandboxed worker
   (`rules_source == "compiled"`, active seccomp/rlimits/no_new_privs and
   `uid_dropped` + `net_ns` when run as root), and confirms YARA detection of
   generated EICAR and the synthetic marker while passing a clean file.
5. `tampered-rules-fallback` — flips a byte in `rules.bin` and confirms the
   provider rejects it before worker launch, falls back to signed source rules
   (`rules_source == "source"`), and still detects generated EICAR.
6. `tampered-signature-fallback` — flips a byte in `pack.sig` and confirms
   fail-closed fallback to signed source rules with EICAR detection intact.
7. `mismatched-yara-build-fallback` — signs a pack with a mismatched
   `yara_build` and confirms fallback to signed source rules with EICAR detection.
8. `mismatched-definitions-fallback` — pairs a seq 1 pack with seq 2 signed
   definitions and confirms fallback to signed source rules with EICAR detection.
9. `bad-pack-skip-record` — signs invalid bytecode so metadata and memfd copy
   succeed while the sandboxed worker fails to parse it; verifies the first
   start writes the `0600` skip record and falls back to source rules, a second
   start skips the bad pack without opening a memfd, replacing the pack with a
   valid pack clears the skip record and loads compiled rules, and advancing to
   seq 2 definitions also clears a seq 1 skip record and loads compiled rules.
10. `broker-config-unchanged` — confirms the broker config file SHA-256 is
    unchanged at the end of the run.

A successful guest run ends with `PRECOMPILED-RULES: RESULT GUEST PASS` (host
mode prints `PRECOMPILED-RULES: RESULT HOST PASS`).
