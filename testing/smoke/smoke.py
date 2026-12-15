#!/usr/bin/env python3
"""WCOS smoke-test runner (Testing M1 seed).

Runs the [[test]] entries of suite.toml, prints a table, and writes
testing/results/<run-id>/{summary.json,junit.xml,<test>.log}.

  smoke.py [--tags fast,slow|all] [--only NAME_SUBSTRING] [--suite FILE]
           [--results-dir DIR] [--list]

  --list         print the selected tests (name, tags, timeout, requires, whether a missing
                 tool would make it SKIP) and exit 0 without running anything or writing results.
  --tags all     select every test regardless of tags.
  --results-dir  where run directories go (default: <repo>/testing/results).

Skip: besides a missing tool in `requires`, a test that exits with the skip exit code (default 77,
the automake convention; per-entry `skip_exit_code = N`, or `skip_exit_code = false` to disable) is
recorded as "skip", with the reason taken from the first output line starting with "SKIP:" (else
"exit N (skip exit code)"). An entry whose expect_exit equals its skip exit code is not skipped.

Statuses: pass | fail | skip | timeout.  A timeout is its own status (exit recorded as 124, the
GNU timeout convention, never null) and counts as a failure for the process exit code; the whole
process tree of the test is killed so no orphans (e.g. a QEMU) keep running.

Exit code: 0 if no test failed or timed out (skips are allowed), 1 otherwise.

Run ids are <YYYYmmdd-HHMMSS>-<4 hex>, created with an exclusive mkdir, so concurrent runs in the
same second never collide. summary.json (schema 2) records what is needed to reproduce a run: git
SHA + dirty flag, runner host/ID, suite hash, sha256 of the kernel/rootfs images the executed tests
referenced, and the exact command to re-run it. A test may name extra images explicitly with
images = ["kernel/boot/work/rootfs-x.ext4"] in suite.toml (optional; old suites need no change).
"""
import argparse, datetime, hashlib, json, os, pathlib, platform, re, secrets, shutil, signal
import socket, subprocess, sys, time, tomllib
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parents[2]
TIMEOUT_EXIT = 124
SKIP_EXIT = 77  # automake convention; override per entry with skip_exit_code


def skip_exit_code(t):
    """The exit code that means SKIP for this entry, or None if disabled."""
    v = t.get("skip_exit_code", SKIP_EXIT)
    if v is False or v is None:
        return None
    if not isinstance(v, int) or isinstance(v, bool) or not 0 < v < 256:
        raise ValueError(f"{t['name']}: skip_exit_code must be an exit code 1-255 or false, got {v!r}")
    return v


def skip_reason(out, code):
    for line in out.splitlines():
        if line.lstrip().startswith("SKIP:"):
            return line.strip()
    return f"exit {code} (skip exit code)"


IMAGE_RE = re.compile(r"kernel/boot/work/[A-Za-z0-9_./+-]+")
IMAGE_NAME = re.compile(r"(^bzImage|^vmlinuz|^Image|\.ext4$|\.img$|\.qcow2$|\.iso$|^initramfs.*\.cpio(\.gz)?$)")
# Scripts that build/consume an image without naming it on the command line.
IMPLICIT_IMAGES = {"boot-test.sh": ["kernel/boot/work/initramfs.cpio.gz"]}


def descendants(pid):
    """All live descendants of pid, from /proc (no psutil needed)."""
    kids = {}
    for d in os.listdir("/proc"):
        if d.isdigit():
            try:
                stat = pathlib.Path(f"/proc/{d}/stat").read_text()
                ppid = int(stat.rsplit(")", 1)[1].split()[1])
                kids.setdefault(ppid, []).append(int(d))
            except (OSError, ValueError, IndexError):
                pass
    out, todo = [], [pid]
    while todo:
        for c in kids.get(todo.pop(), []):
            out.append(c)
            todo.append(c)
    return out


def kill_tree(p):
    pids = descendants(p.pid)  # collected first: grandchildren may sit in their own process group
    for sig_target in [lambda s: os.killpg(p.pid, s)] + [(lambda s, k=k: os.kill(k, s)) for k in pids]:
        try:
            sig_target(signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass


def run_test(t, outdir):
    name = t["name"]
    base = {"name": name, "cmd": t["cmd"], "tags": t.get("tags", [])}
    missing = [r for r in t.get("requires", []) if not shutil.which(r)]
    if missing:
        return {**base, "status": "skip", "reason": "missing " + ", ".join(missing), "seconds": 0.0}
    limit = t.get("timeout", 120)
    start = time.monotonic()
    p = subprocess.Popen(["bash", "-c", t["cmd"]], cwd=ROOT, stdin=subprocess.DEVNULL, text=True,
                         errors="replace", stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         start_new_session=True)
    timed_out = False
    try:
        so, se = p.communicate(timeout=limit)
    except subprocess.TimeoutExpired:
        timed_out = True
        kill_tree(p)
        try:
            so, se = p.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            so, se = "", ""
    out, code = (so or "") + (se or ""), p.returncode
    if timed_out:
        out += f"\n[smoke] TIMEOUT after {limit}s (process tree killed)"
        code = TIMEOUT_EXIT
    secs = round(time.monotonic() - start, 2)
    (outdir / f"{name}.log").write_text(out)
    sc = skip_exit_code(t)
    if not timed_out and sc is not None and code == sc and t.get("expect_exit", 0) != sc:
        return {**base, "status": "skip", "reason": skip_reason(out, code), "seconds": secs, "exit": code}
    problems = []
    if timed_out:
        problems.append(f"timeout after {limit}s")
    elif code != t.get("expect_exit", 0):
        problems.append(f"exit {code} != {t.get('expect_exit', 0)}")
    for s in t.get("expect_stdout", []):
        if s not in out:
            problems.append(f"missing output {s!r}")
    status = "timeout" if timed_out else ("fail" if problems else "pass")
    return {**base, "status": status, "reason": "; ".join(problems), "seconds": secs, "exit": code}


def write_junit(results, path, meta):
    n = lambda s: str(sum(r["status"] == s for r in results))
    suite = ET.Element("testsuite", name="wcos-smoke", tests=str(len(results)), failures=n("fail"),
                       errors=n("timeout"), skipped=n("skip"), timestamp=meta["started"],
                       time=str(round(sum(r["seconds"] for r in results), 2)))
    props = ET.SubElement(suite, "properties")
    for k in ("git_full", "dirty", "runner_id", "run_id"):
        ET.SubElement(props, "property", name=k, value=str(meta[k]))
    for r in results:
        tc = ET.SubElement(suite, "testcase", classname="smoke", name=r["name"], time=str(r["seconds"]))
        if r["status"] == "fail":
            ET.SubElement(tc, "failure", message=r["reason"])
        elif r["status"] == "timeout":
            ET.SubElement(tc, "error", type="timeout", message=r["reason"])
        elif r["status"] == "skip":
            ET.SubElement(tc, "skipped", message=r["reason"])
    ET.ElementTree(suite).write(path, encoding="utf-8", xml_declaration=True)


def git(*args):
    p = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True)
    return p.stdout.strip() if p.returncode == 0 else ""


def dirty_paths():
    """Paths from `git status --porcelain -z`. Not run through git(), whose .strip() would eat the
    leading space of a first line like " M path" and make the [3:] slice cut off its first character.
    -z also leaves paths with spaces or non-ASCII bytes unquoted. For renames/copies the entry is
    "XY NEW\0OLD\0"; both paths are listed."""
    p = subprocess.run(["git", "status", "--porcelain", "-z"], cwd=ROOT, capture_output=True)
    if p.returncode != 0:
        return []
    fields = p.stdout.decode("utf-8", "surrogateescape").split("\0")
    files, i = [], 0
    while i < len(fields):
        entry = fields[i]
        i += 1
        if len(entry) < 4:
            continue
        files.append(entry[3:])
        if entry[0] in "RC" or entry[1] in "RC":
            if i < len(fields) and fields[i]:
                files.append(fields[i])
            i += 1
    return files


def git_state():
    """SHA + dirty flag. Dirty = tracked changes or untracked (non-ignored) files in the tree."""
    files = dirty_paths()
    diff = subprocess.run(["git", "diff", "HEAD"], cwd=ROOT, capture_output=True).stdout
    return {"git": git("rev-parse", "--short", "HEAD"), "git_full": git("rev-parse", "HEAD"),
            "branch": git("branch", "--show-current"), "dirty": bool(files), "dirty_files": files[:50],
            "dirty_file_count": len(files),
            # hash of tracked-file changes only; untracked files are listed but not hashed
            "dirty_diff_sha256": hashlib.sha256(diff).hexdigest() if diff else None}


def runner_info():
    host = socket.gethostname()
    try:
        mid = hashlib.sha256(pathlib.Path("/etc/machine-id").read_bytes()).hexdigest()[:8]
    except OSError:
        mid = hashlib.sha256(host.encode()).hexdigest()[:8]
    return {"runner_host": host, "runner_id": os.environ.get("WCOS_RUNNER_ID") or f"{host}-{mid}",
            "runner": {"os": platform.platform(), "python": platform.python_version(),
                       "cpus": os.cpu_count(), "kvm": os.access("/dev/kvm", os.W_OK)}}


def sha256_file(path, cache, cache_file):
    st = path.stat()
    key = f"{path}|{st.st_size}|{int(st.st_mtime)}"
    if key in cache:
        return cache[key]
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8 << 20), b""):
            h.update(chunk)
    cache[key] = h.hexdigest()
    try:
        cache_file.write_text(json.dumps(cache))
    except OSError:
        pass
    return cache[key]


def image_hashes(executed, results_root):
    """sha256 of kernel/rootfs/initramfs images referenced by the tests that actually ran.
    Hashed after the run, so an initramfs rebuilt by the test is the one recorded."""
    refs = {}
    for t in executed:
        for m in IMAGE_RE.findall(t["cmd"]):
            refs.setdefault(m.rstrip(".,;)"), t["name"])
        for key, extra in IMPLICIT_IMAGES.items():
            if key in t["cmd"]:
                for m in extra:
                    refs.setdefault(m, t["name"])
        for m in t.get("images", []):
            refs.setdefault(m, t["name"])
    cache_file = results_root / ".image-hash-cache.json"
    try:
        cache = json.loads(cache_file.read_text())
    except (OSError, ValueError):
        cache = {}
    out = {}
    for rel in sorted(refs):
        p = ROOT / rel
        if p.is_file() and (IMAGE_NAME.search(p.name) or rel in {i for t in executed for i in t.get("images", [])}):
            real = p.resolve()
            out[rel] = {"sha256": sha256_file(real, cache, cache_file), "bytes": real.stat().st_size,
                        "resolved": str(real.relative_to(ROOT)) if real.is_relative_to(ROOT) else str(real),
                        "used_by": refs[rel]}
    return out


def select(suite_path, tags, only):
    doc = tomllib.loads(pathlib.Path(suite_path).read_text())
    tests = doc.get("test", [])
    seen = set()
    for t in tests:
        for req in ("name", "cmd"):
            if req not in t:
                sys.exit(f"smoke: {suite_path}: a [[test]] is missing '{req}': {t}")
        if t["name"] in seen:
            sys.exit(f"smoke: {suite_path}: duplicate test name {t['name']!r}")
        seen.add(t["name"])
        try:
            skip_exit_code(t)
        except ValueError as e:
            sys.exit(f"smoke: {suite_path}: {e}")
    want = None if "all" in tags else set(tags)
    return tests, [t for t in tests if (want is None or want & set(t.get("tags", []))) and only in t["name"]]


def list_tests(all_tests, selected):
    sel = {t["name"] for t in selected}
    print(f"{'NAME':<36} {'TAGS':<26} {'TIMEOUT':>7}  NOTES")
    for t in selected:
        missing = [r for r in t.get("requires", []) if not shutil.which(r)]
        notes = ("would SKIP: missing " + ", ".join(missing)) if missing else ""
        if t.get("requires"):
            notes = (notes + "; " if notes else "") + "requires " + ",".join(t["requires"])
        print(f"{t['name']:<36} {','.join(t.get('tags', [])):<26} {str(t.get('timeout', 120)) + 's':>7}  {notes}")
    print(f"smoke: {len(sel)} of {len(all_tests)} tests selected")


def new_run_dir(root):
    root.mkdir(parents=True, exist_ok=True)
    while True:
        run_id = f"{datetime.datetime.now().strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(2)}"
        try:
            (root / run_id).mkdir()  # exclusive: raises if it exists
            return run_id, root / run_id
        except FileExistsError:
            continue


def set_latest(root, run_id):
    tmp = root / f".latest-{os.getpid()}"
    if tmp.is_symlink() or tmp.exists():
        tmp.unlink()
    tmp.symlink_to(run_id)
    os.replace(tmp, root / "latest")  # atomic: readers never see a missing/half-updated link


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tags", default="fast")
    ap.add_argument("--only", default="")
    ap.add_argument("--suite", default=str(ROOT / "testing/smoke/suite.toml"))
    ap.add_argument("--results-dir", default=str(ROOT / "testing/results"))
    ap.add_argument("--list", action="store_true", help="list selected tests and exit")
    a = ap.parse_args()
    tags = set(a.tags.split(","))
    all_tests, tests = select(a.suite, tags, a.only)
    if a.list:
        list_tests(all_tests, tests)
        return 0
    results_root = pathlib.Path(a.results_dir).resolve()
    run_id, outdir = new_run_dir(results_root)
    started = datetime.datetime.now().astimezone()
    results = []
    for t in tests:
        r = run_test(t, outdir)
        results.append(r)
        print(f"{r['status'].upper():5} {r['name']:<36} {r['seconds']:7.2f}s  {r['reason']}", flush=True)
    executed = [t for t, r in zip(tests, results) if r["status"] != "skip"]
    counts = {s: sum(r["status"] == s for r in results) for s in ("pass", "fail", "skip", "timeout")}
    meta = {"run_id": run_id, "started": started.isoformat(timespec="seconds"), **git_state(), **runner_info()}
    suite_bytes = pathlib.Path(a.suite).read_bytes()
    rel = lambda p: os.path.relpath(p, ROOT) if str(p).startswith(str(ROOT)) else str(p)
    rerun = ["python3", "testing/smoke/smoke.py", "--tags", a.tags] + (["--only", a.only] if a.only else []) \
        + ([] if pathlib.Path(a.suite).resolve() == ROOT / "testing/smoke/suite.toml" else ["--suite", rel(a.suite)])
    summary = {"schema": 2, "tags": sorted(tags), "only": a.only, **meta,
               "finished": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
               "suite": rel(pathlib.Path(a.suite).resolve()), "suite_sha256": hashlib.sha256(suite_bytes).hexdigest(),
               "images": image_hashes(executed, results_root), "rerun": " ".join(rerun),
               "counts": counts, "results": results}
    (outdir / "summary.json").write_text(json.dumps(summary, indent=2))
    write_junit(results, outdir / "junit.xml", meta)
    set_latest(results_root, run_id)
    c = counts
    extra = f", {c['timeout']} timed out" if c["timeout"] else ""
    print(f"smoke: {c['pass']} passed, {c['fail']} failed, {c['skip']} skipped{extra}  -> {rel(outdir)}")
    return 1 if (c["fail"] or c["timeout"]) else 0


if __name__ == "__main__":
    sys.exit(main())
