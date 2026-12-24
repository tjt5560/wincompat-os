#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""wcos-defs: install and manage signed definition sets (prototype). Client side only: no signing.

  wcos_defs.py apply  --source DIR --store DIR --keys DIR [--health-check] [--rust-verifier BIN] [--json]
  wcos_defs.py verify --source DIR --keys DIR [--json]        check signature and file hashes, install nothing
  wcos_defs.py status --store DIR --keys DIR [--json]
  wcos_defs.py rollback --store DIR --keys DIR [--json]

Exit codes: 0 success; 2 any failure (fail closed, one line on stderr: "wcos-defs: <code>: <message>").
Project-owner decision 2026-12-14 (fail-closed): every error exits 2. See docs/security/DEFINITIONS_UPDATE.md.

--rust-verifier BIN (optional): also ask the Rust wcos-verify binary (absolute path) for a verdict on the staged
set. Python stays the default and the reference; the update is installed only if both accept and agree. A missing
or failing binary, or any disagreement, rejects the update (codes verifier_unavailable, verifier_disagree).
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import definitions as d  # noqa: E402

DEFAULT_KEYS = "/usr/lib/wcos/security/keys"  # read-only, verified /usr (moved from /etc, Dec 15, 2026)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="wcos-defs", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("apply", "verify", "status", "rollback"):
        p = sub.add_parser(name)
        p.add_argument("--keys", default=DEFAULT_KEYS, help="directory of trusted <key_id>.pub files")
        p.add_argument("--json", action="store_true")
        if name in ("apply", "verify"):
            p.add_argument("--source", required=True)
        if name != "verify":
            p.add_argument("--store", required=True)
        if name == "apply":
            p.add_argument("--health-check", action="store_true",
                           help="start the sandboxed engine on the new set; roll back automatically if it fails")
            p.add_argument("--rust-verifier", metavar="BIN",
                           help="absolute path of wcos-verify; both verifiers must accept (fail closed)")
    a = ap.parse_args(argv)
    try:
        keys = d.load_keys(a.keys)
        if a.cmd == "verify":
            m = d.verify_set(a.source, keys)
            out = {"valid": True, "sequence": m["sequence"], "version": m["version"], "expires": m["expires"],
                   "files": len(m["files"])}
        else:
            rv = getattr(a, "rust_verifier", None)
            store = d.DefinitionStore(a.store, keys, health_check=d.engine_health_check if getattr(a, "health_check", False) else None,
                                      rust_verifier=d.RustVerifier(rv, a.keys) if rv is not None else None)
            if a.cmd == "apply":
                out = store.apply(a.source)
            elif a.cmd == "rollback":
                out = store.rollback("manual")
            else:
                out = store.status()
    except d.DefinitionsError as e:
        print(f"wcos-defs: {e.code}: {e}", file=sys.stderr)
        return 2
    except OSError as e:
        print(f"wcos-defs: io: {e.strerror or e}", file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps(out, indent=2, sort_keys=True))
    else:
        print(" ".join(f"{k}={v}" for k, v in out.items() if not isinstance(v, (dict, list))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
