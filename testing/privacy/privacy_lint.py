#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""privacy-lint: fail if tracked files contain private names, hosts, paths (see patterns.txt).

Usage: privacy_lint.py [--repo DIR] [--patterns FILE] [--gitleaks PATH] [--no-gitleaks]

Scans tracked files with git grep -nIiE, one pattern at a time. Hits are printed as
  file:line: <line with every match replaced by [redacted:<label>]>
so logs never spread the matched text; decoded patterns are never printed.
Then, if the gitleaks binary exists, scans the tracked content with .gitleaks.toml.
Ends with 'privacy-lint: N hits' and, on zero hits and no gitleaks failure, 'privacy-lint: OK'.
Exit 1 on hits or a gitleaks failure, 2 on a usage/config error.
"""
import argparse, base64, codecs, os, pathlib, re, shutil, subprocess, sys, tempfile

HERE = pathlib.Path(__file__).resolve().parent
SELF_PATHS = ["testing/privacy/patterns.txt", "testing/privacy/privacy_lint.py",
              "testing/privacy/privacy_lint.sh"]
DEFAULT_GITLEAKS = "/tmp/gobin/gitleaks"


def decode(enc, pat):
    if enc == "plain":
        return pat
    if enc == "b64":
        return base64.b64decode(pat.encode()).decode()
    if enc == "rot13":
        return codecs.decode(pat, "rot13")
    raise ValueError(f"unknown encoding {enc!r}")


def load_patterns(path):
    pats = []
    for n, line in enumerate(pathlib.Path(path).read_text().splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        parts = line.split("|", 2)
        if len(parts) != 3:
            sys.exit(f"privacy-lint: {path}: line {n}: expected <label>|<encoding>|<pattern>")
        label, enc, pat = parts
        try:
            pats.append((label.strip(), decode(enc.strip(), pat)))
        except Exception:
            sys.exit(f"privacy-lint: {path}: line {n}: cannot decode pattern ({label.strip()})")
    return pats


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True)


def scan(repo, pats):
    """Return {(file, line): text} of matching lines and the compiled regexes for masking."""
    found = {}
    compiled = []
    excludes = [f":(exclude){p}" for p in SELF_PATHS]
    for label, pat in pats:
        try:
            compiled.append((label, re.compile(pat, re.I)))
        except re.error:
            sys.exit(f"privacy-lint: pattern for {label} is not a valid regex")
        p = git(repo, "grep", "-nIiE", "-e", pat, "--", ".", *excludes)
        if p.returncode not in (0, 1):
            sys.stderr.write(p.stderr.decode("utf-8", "replace"))
            sys.exit(2)
        for raw in p.stdout.decode("utf-8", "replace").splitlines():
            m = re.match(r"^(.*?):(\d+):(.*)$", raw)
            if m:
                found[(m.group(1), int(m.group(2)))] = m.group(3)
    return found, compiled


def mask(text, compiled):
    for label, rx in compiled:
        text = rx.sub(f"[redacted:{label}]", text)
    return text


def gitleaks_scan(repo, binary):
    if not binary or not (os.path.isfile(binary) and os.access(binary, os.X_OK)):
        print("gitleaks: skipped (binary not found)")
        return True
    cfg = pathlib.Path(repo) / ".gitleaks.toml"
    if not cfg.is_file():
        print("gitleaks: FAILED (.gitleaks.toml missing)")
        return False
    with tempfile.TemporaryDirectory() as d:
        # tracked content only: export HEAD-index tracked files into a temp dir
        files = git(repo, "ls-files", "-z").stdout.decode().split("\0")
        for f in filter(None, files):
            src = pathlib.Path(repo) / f
            if src.is_file() and not src.is_symlink():
                dst = pathlib.Path(d) / f
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, dst)
        p = subprocess.run([binary, "dir", d, "--config", str(cfg), "--no-banner", "--redact",
                            "--report-format", "json", "--report-path", str(pathlib.Path(d) / "report.json")],
                           capture_output=True)
        n = 0
        try:
            import json
            rep = json.loads((pathlib.Path(d) / "report.json").read_text() or "[]")
            n = len(rep)
            for f in rep:
                print(f"gitleaks: {f.get('File', '?').replace(d + '/', '')}:{f.get('StartLine', '?')} "
                      f"rule={f.get('RuleID', '?')} [redacted:secret]")
        except Exception:
            pass
    if p.returncode == 0:
        print("gitleaks: OK (0 leaks in tracked content)")
        return True
    print(f"gitleaks: FAILED ({n} finding(s), exit {p.returncode})")
    return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=None)
    ap.add_argument("--patterns", default=str(HERE / "patterns.txt"))
    ap.add_argument("--gitleaks", default=os.environ.get("PRIVACY_LINT_GITLEAKS", DEFAULT_GITLEAKS))
    ap.add_argument("--no-gitleaks", action="store_true")
    a = ap.parse_args()
    repo = a.repo or git(HERE, "rev-parse", "--show-toplevel").stdout.decode().strip()
    pats = load_patterns(a.patterns)
    found, compiled = scan(repo, pats)
    for (f, ln) in sorted(found):
        print(f"{f}:{ln}: {mask(found[(f, ln)], compiled)}")
    hits = len(found)
    print(f"privacy-lint: {hits} hits")
    gl_ok = True if a.no_gitleaks else gitleaks_scan(repo, a.gitleaks)
    if hits == 0 and gl_ok:
        print("privacy-lint: OK")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
