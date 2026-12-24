#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Replace target-only vendored crates with stubs (method of cargo-vendor-filterer), offline.

Keeps the original Cargo.toml (name, version, licence, dependency metadata, so the lockfile still
resolves for every platform), the licence files, and adds an empty src/lib.rs. Everything else is
removed. .cargo-checksum.json keeps the original "package" checksum (the Cargo.lock checksum) and
lists the hashes of the files that remain, so cargo's directory-source integrity check still passes.
"""
import hashlib, json, os, shutil, sys

STUB_LIB = "// WCOS: stubbed vendored crate. Only needed on targets or cfgs WCOS does not build;\n" \
           "// sources removed to save space. See docs/LICENSE_ALLOWLIST.md.\n" \
           "compile_error!(\"this vendored crate is a stub; re-vendor it before building for this target\");\n"

def keep(name):
    n = name.upper()
    return name == "Cargo.toml" or n.startswith(("LICENSE", "COPYING", "COPYRIGHT", "NOTICE", "AUTHORS", "CONTRIBUTORS"))

def stub(d):
    ck = json.load(open(os.path.join(d, ".cargo-checksum.json")))
    for n in os.listdir(d):
        p = os.path.join(d, n)
        if n == ".cargo-checksum.json" or (keep(n) and os.path.isfile(p)):
            continue
        shutil.rmtree(p) if os.path.isdir(p) and not os.path.islink(p) else os.remove(p)
    os.mkdir(os.path.join(d, "src"))
    open(os.path.join(d, "src", "lib.rs"), "w").write(STUB_LIB)
    files = {}
    for root, _, names in os.walk(d):
        for n in names:
            p = os.path.join(root, n)
            rel = os.path.relpath(p, d)
            if rel == ".cargo-checksum.json":
                continue
            files[rel] = hashlib.sha256(open(p, "rb").read()).hexdigest()
    json.dump({"files": dict(sorted(files.items())), "package": ck["package"]},
              open(os.path.join(d, ".cargo-checksum.json"), "w"), separators=(",", ":"))

for d in sys.argv[1:]:
    stub(d)
    print("stubbed", os.path.basename(d.rstrip("/")))
