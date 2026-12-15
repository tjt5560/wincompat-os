#!/usr/bin/env python3
"""Per-app PE coverage report for the pinned app corpus (compat/apps/corpus.toml).

Runs 'wcos-peload --coverage --json' on every corpus executable that is present in the (git-ignored)
fetch locations and summarises imports, delay imports, exports and TLS. Apps whose files are absent
are listed as skipped, never failed. Binaries are never modified or committed.

  corpus_coverage.py [--peload BIN] [--work DIR] [--json] [--out FILE] [--all-images]

--all-images also walks every .exe/.dll inside bundle folders (plugins, helper DLLs) and adds the
union of their imports to the bundle row. Output: Markdown table (default) or JSON with
schema "wcos-peload/corpus-coverage-v1".
"""
import argparse, hashlib, json, os, subprocess, sys
import tomllib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))


def run(peload, path):
    p = subprocess.run([peload, "--coverage", "--json", path], capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        try:
            return None, json.loads(p.stdout).get("error", "unparsable")
        except Exception:
            return None, "exit %d" % p.returncode
    return json.loads(p.stdout), None


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def summarise(rep):
    dlls = {}
    miss = {}
    for d in rep["imports"]["dlls"]:
        dlls[d["name"].lower()] = len(d["functions"])
        for fn in d["functions"]:
            if not fn.get("implemented"):
                miss["%s!%s" % (d["name"].lower(), fn.get("name", "#%d" % fn.get("ordinal", 0)))] = 1
    c = rep["coverage"]
    errs = [k for k in ("imports", "delay_imports", "exports", "tls") if rep[k].get("error")]
    return {
        "format": rep["format"], "subsystem": rep["subsystem"], "is_dll": rep["is_dll"],
        "imports": c["total"], "implemented": c["implemented"], "percent": c["percent"],
        "delay_imports": rep["delay_imports"]["total"], "delay_implemented": c["delay_implemented"],
        "exports": rep["exports"]["total"], "forwarders": sum(1 for f in rep["exports"]["functions"] if f["forwarder"]),
        "tls_callbacks": len(rep["tls"].get("callbacks", [])) if rep["tls"]["present"] else None,
        "dlls": dlls, "errors": errs,
    }, miss


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--peload", default=os.path.join(ROOT, "compat/peloader/build/wcos-peload"))
    ap.add_argument("--work", default=os.path.join(ROOT, "kernel/boot/work"))
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--out")
    ap.add_argument("--all-images", action="store_true")
    a = ap.parse_args()
    if not os.access(a.peload, os.X_OK):
        print("SKIP: %s not built (run make -C compat/peloader)" % a.peload, file=sys.stderr)
        return 77
    with open(os.path.join(ROOT, "compat/apps/corpus.toml"), "rb") as f:
        corpus = tomllib.load(f)
    rows = []
    entries = [(e["name"], os.path.join(a.work, "apps", e["file"]), e["file"], None) for e in corpus.get("app", [])]
    entries += [(e["name"], os.path.join(a.work, "app-cache", "appdirs", e["install_dir"], e["exe"]), e["exe"],
                 os.path.join(a.work, "app-cache", "appdirs", e["install_dir"])) for e in corpus.get("bundle", [])]
    entries += [(e.get("name", e["file"]), os.path.join(a.work, "apps", e["file"]), e["file"], None) for e in corpus.get("helper", [])]
    for name, path, fname, folder in entries:
        row = {"app": name, "file": fname}
        if not os.path.isfile(path):
            row["status"] = "skipped (file not fetched)"
            rows.append(row)
            continue
        rep, err = run(a.peload, path)
        row["sha256"] = sha256(path)
        if rep is None:
            row["status"] = "parse error: " + err
            rows.append(row)
            continue
        row["status"] = "ok"
        s, _missing = summarise(rep)
        row.update(s)
        if folder and a.all_images:
            extra = []
            for dp, _, fs in os.walk(folder):
                for fn in sorted(fs):
                    if fn.lower().endswith((".dll", ".exe")) and os.path.join(dp, fn) != path:
                        r2, e2 = run(a.peload, os.path.join(dp, fn))
                        extra.append({"file": os.path.relpath(os.path.join(dp, fn), folder), "error": e2,
                                      **({} if r2 is None else {k: v for k, v in summarise(r2)[0].items() if k != "dlls"})})
            row["other_images"] = extra
        rows.append(row)
    if a.json:
        out = json.dumps({"schema": "wcos-peload/corpus-coverage-v1", "resolver": "wcos-m0-shim", "apps": rows}, indent=2) + "\n"
    else:
        lines = ["| app | file | fmt | imports impl/total | delay | exports | tls cb | errors |", "|---|---|---|---|---|---|---|---|"]
        for r in rows:
            if r["status"] != "ok":
                lines.append("| %s | %s | - | %s | | | | |" % (r["app"], r["file"], r["status"]))
                continue
            lines.append("| %s | %s | %s | %d/%d (%s%%) | %d | %d | %s | %s |" % (
                r["app"], r["file"], r["format"], r["implemented"], r["imports"], r["percent"], r["delay_imports"], r["exports"],
                "-" if r["tls_callbacks"] is None else r["tls_callbacks"], ",".join(r["errors"]) or "none"))
        out = "\n".join(lines) + "\n"
    if a.out:
        with open(a.out, "w") as f:
            f.write(out)
    else:
        sys.stdout.write(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
