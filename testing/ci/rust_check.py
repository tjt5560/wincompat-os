#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Rust gates required by ADR-0004 (consequences: clippy/rustfmt gates before the first Rust
component lands) and CONTRIBUTING.md section 4 (rustfmt defaults, clippy -D warnings), plus the
licence gate (cargo-deny against docs/LICENSE_ALLOWLIST.md) and the stable-toolchain fuzz gates.

    rust_check.py [--smoke] [--root DIR] [--gate fmt|clippy|test|license|fuzz]...
    rust_check.py --libfuzzer [--smoke] [--root DIR]      short timed libFuzzer run (stable)

Discovers crates automatically:
  * the repository root Cargo.toml, if present;
  * every other Cargo.toml in the tree, except files under a directory named target/ or
    vendor/, under .git/, or under a directory that is git-ignored (scratch/, build outputs,
    downloaded sources).
Crates that are members of a discovered [workspace] are checked through that workspace
(cargo --workspace); every other crate is checked on its own (--manifest-path). A cargo-fuzz
crate in <crate>/fuzz/ is its own workspace and is checked like any other crate.

One prototype is exempt by exact path (EXEMPT below), and its own licence check runs in the smoke suite instead.
The exemption ends by itself as soon as another crate exists under shell/ outside shell/spike/.

Gates, per crate or workspace, always offline (no network, vendored or cached deps only):
  fmt      cargo fmt --all --check
  clippy   cargo clippy --workspace --all-targets --all-features --locked --offline -- -D warnings
  test     cargo test   --workspace --all-targets --all-features --locked --offline
  license  cargo-deny --frozen check licenses, with testing/rust/deny.toml whose [licenses]
           allow list must equal the "Allowed:" line of docs/LICENSE_ALLOWLIST.md; plus a check
           that every third-party crate in Cargo.lock is vendored and has a row in the
           allow-list's vendored-crate table with the same version, licence and SHA-256.
  fuzz     (a) every target in <crate>/fuzz/fuzz_targets/ builds on stable, and its checked-in
           corpus <crate>/fuzz/corpus/<target>/ replays without a crash (libFuzzer -runs=0).
--locked refuses a missing or stale Cargo.lock, so dependencies stay pinned. Build output goes
to a temporary directory, never into the tree.

--libfuzzer (b): builds each fuzz target on stable with libfuzzer-sys and the coverage
RUSTFLAGS (-Cpasses=sancov-module, sanitizer-coverage level=4, inline-8bit-counters, pc-table,
trace-compares, --cfg fuzzing), applied to target code only so build scripts still link, with
no ASan and no nightly; then runs it for RUST_FUZZ_SECONDS (default 30) per target from the
checked-in corpus. Any crash, panic or leak fails. libFuzzer exits 77 on a crash, so that exit
code is reported as a failure here, never as a SKIP.

No crates found:
  default mode: prints "rust-check: no Rust crates found" and exits 0. If cargo, rustfmt,
                clippy or cargo-deny is also missing it adds "SKIP: rust-check: ..." but still
                exits 0, because there is nothing to check.
  --smoke:      prints "SKIP: rust-check: no Rust crates found" and exits 77 (smoke SKIP).
Crates found but a needed tool missing or broken, or docs/LICENSE_ALLOWLIST.md missing: prints
"FAIL: rust-check: ..." and exits 1, in both modes, so Rust code is never reported as checked
when it was not.
Exit: 0 pass | 1 gate failure / missing tool or allow-list with crates | 77 SKIP (smoke only).
"""
import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import stat
import tomllib

MAX_TOML_BYTES = 4 * 1024 * 1024
MAX_ALLOWLIST_BYTES = 1 * 1024 * 1024
MAX_JSON_BYTES = 2 * 1024 * 1024
_FORBIDDEN_SYS_PREFIXES = ("/dev", "/proc", "/sys")


def _is_forbidden_sys_path(raw: str) -> bool:
    collapsed = "/" + raw.lstrip("/") if raw.startswith("/") else raw
    norm = os.path.normpath(collapsed)
    return any(norm == p or norm.startswith(p + "/") for p in _FORBIDDEN_SYS_PREFIXES)


def _has_control_chars(raw: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in raw)


_PII_PATH_RE = re.compile(
    r"""(?:[/\\]root(?:[/\\][^/\\\s'"\):]+)?(?![A-Za-z0-9_-])|[/\\](?:home|Users|run[/\\]media|media|mnt)[/\\][^/\\\s'"\):]+|[A-Za-z]:[/\\]+Users[/\\]+[^/\\\s'"\):]+)""",
    re.IGNORECASE,
)


def _scrub_pii(text: str) -> str:
    s = str(text)
    if "%" not in s and "&" not in s:
        return _PII_PATH_RE.sub("/<user-dir>", s)
    chars = list(s)
    starts = list(range(len(s)))
    ends = [i + 1 for i in range(len(s))]
    for _ in range(4):
        dec: list[str] = []
        nstarts: list[int] = []
        nends: list[int] = []
        i = 0
        n = len(chars)
        changed = False
        while i < n:
            if chars[i] == "%":
                if i + 5 < n and chars[i + 1] in ("u", "U"):
                    h4 = "".join(chars[i + 2 : i + 6])
                    if all(c in "0123456789abcdefABCDEF" for c in h4):
                        val = int(h4, 16)
                        if 0x20 <= val <= 0x7E:
                            dec.append(chr(val))
                            nstarts.append(starts[i])
                            nends.append(ends[i + 5])
                            i += 6
                            changed = True
                            continue
                if i + 2 < n:
                    h = chars[i + 1] + chars[i + 2]
                    if h[0] in "0123456789abcdefABCDEF" and h[1] in "0123456789abcdefABCDEF":
                        val = int(h, 16)
                        if 0x20 <= val <= 0x7E:
                            dec.append(chr(val))
                            nstarts.append(starts[i])
                            nends.append(ends[i + 2])
                            i += 3
                            changed = True
                            continue
            elif chars[i] == "&":
                semi = -1
                limit = min(n, i + 10)
                for j in range(i + 1, limit):
                    if chars[j] == ";":
                        semi = j
                        break
                    if chars[j] in ("&", " ", "\t", "\n", "\r"):
                        break
                if semi > i + 1:
                    ent = "".join(chars[i + 1 : semi])
                    ent_l = ent.lower()
                    rep = ""
                    if ent_l == "bsol":
                        rep = "\\"
                    elif ent_l == "sol":
                        rep = "/"
                    elif ent_l.startswith("#x") and len(ent_l) > 2 and all(c in "0123456789abcdef" for c in ent_l[2:]):
                        val = int(ent_l[2:], 16)
                        if 0x20 <= val <= 0x7E:
                            rep = chr(val)
                    elif ent_l.startswith("#") and len(ent_l) > 1 and ent_l[1:].isdigit():
                        val = int(ent_l[1:], 10)
                        if 0x20 <= val <= 0x7E:
                            rep = chr(val)
                    if rep:
                        dec.append(rep)
                        nstarts.append(starts[i])
                        nends.append(ends[semi])
                        i = semi + 1
                        changed = True
                        continue
            dec.append(chars[i])
            nstarts.append(starts[i])
            nends.append(ends[i])
            i += 1
        chars, starts, ends = dec, nstarts, nends
        if not changed:
            break
    decoded = "".join(chars)
    out: list[str] = []
    last = 0
    for m in _PII_PATH_RE.finditer(decoded):
        if m.start() == m.end():
            continue
        os_ = starts[m.start()]
        oe = ends[m.end() - 1]
        out.append(s[last:os_])
        out.append("/<user-dir>")
        last = oe
    out.append(s[last:])
    return "".join(out)


def _assert_safe_path(path: pathlib.Path, label: str = "path") -> pathlib.Path:
    raw = os.fspath(path) if not isinstance(path, str) else path
    if not isinstance(raw, str) or not raw or not raw.strip() or "\x00" in raw or _has_control_chars(raw):
        raise ValueError(f"{label}: empty, whitespace-only, NUL, or control-character path")
    path = Path(raw) if "Path" in globals() else pathlib.Path(raw)
    if ".." in path.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"{label}: refusing parent traversal in {_scrub_pii(str(path))}")
    if _is_forbidden_sys_path(raw):
        raise ValueError(f"{label}: refusing system path {path}")
    cur = path if path.is_absolute() else (pathlib.Path.cwd() / path)
    for anc in cur.parents:
        try:
            ast = os.lstat(anc)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(ast.st_mode) or not stat.S_ISDIR(ast.st_mode):
            raise ValueError(f"{label}: refusing non-directory or symlinked ancestor {anc}")
    try:
        st = os.lstat(cur)
    except FileNotFoundError:
        st = None
    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"{label}: refusing symlink {cur}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise ValueError(f"{label}: refusing special file {cur}")
    resolved = os.path.realpath(str(cur))
    if _is_forbidden_sys_path(resolved):
        raise ValueError(f"{label}: refusing resolved system path {resolved}")
    return path


def _strict_json_loads(raw: str):
    def _no_dups(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k!r}")
            out[k] = v
        return out

    def _no_nonfinite(tok: str):
        raise ValueError(f"non-finite JSON constant: {tok!r}")

    return json.loads(raw, object_pairs_hook=_no_dups, parse_constant=_no_nonfinite)


def _assert_writable_dir(path: pathlib.Path, label: str = "directory") -> pathlib.Path:
    p = _assert_safe_path(path, label=label)
    cur = p if p.is_absolute() else (pathlib.Path.cwd() / p)
    while not os.path.lexists(cur) and cur != cur.parent:
        cur = cur.parent
    try:
        st = os.lstat(cur)
    except OSError as exc:
        raise PermissionError(f"{label}: cannot stat {_scrub_pii(str(cur))}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"{label}: not a directory ({_scrub_pii(str(cur))})")
    if (stat.S_IMODE(st.st_mode) & 0o222) == 0:
        raise PermissionError(f"{label}: read-only directory ({_scrub_pii(str(cur))})")
    if hasattr(os, "statvfs"):
        try:
            vfs = os.statvfs(cur)
        except OSError:
            vfs = None
        flag = getattr(vfs, "f_flag", None)
        if isinstance(flag, int) and (flag & getattr(os, "ST_RDONLY", 1)):
            raise PermissionError(f"{label}: read-only filesystem ({_scrub_pii(str(cur))})")
    return p


def _read_regular_bytes(path: pathlib.Path, max_bytes: int, label: str = "path") -> bytes:
    _assert_safe_path(path, label=label)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label}: refusing non-regular file {path}")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise PermissionError('file has no read permission bits')
        if st.st_size > max_bytes:
            raise ValueError(f"{label}: {path} exceeds {max_bytes} bytes")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"{label}: {path} exceeds {max_bytes} bytes")
            chunks.append(chunk)
    finally:
        os.close(fd)
    return b"".join(chunks)


def _read_regular_text(path: pathlib.Path, max_bytes: int, label: str = "path") -> str:
    return _read_regular_bytes(path, max_bytes, label=label).decode("utf-8")

SKIP_DIRS = {"target", "vendor", ".git", "__pycache__", "node_modules"}
TOOLS = [("cargo", ["cargo", "--version"]),
         ("rustfmt", ["cargo", "fmt", "--version"]),
         ("clippy", ["cargo", "clippy", "--version"])]
GATES = ["fmt", "clippy", "test", "license", "fuzz"]
EXEMPT = {"shell/spike/gtk-rs/Cargo.toml"}  # Coordinator ruling, 2026-12-22. Prototype only, never product code.
ALLOWLIST = "docs/LICENSE_ALLOWLIST.md"
DENY_CONFIG = "testing/rust/deny.toml"
COVERAGE_FLAGS = ["--cfg", "fuzzing", "-Cpasses=sancov-module",
                  "-Cllvm-args=-sanitizer-coverage-level=4",
                  "-Cllvm-args=-sanitizer-coverage-inline-8bit-counters",
                  "-Cllvm-args=-sanitizer-coverage-pc-table",
                  "-Cllvm-args=-sanitizer-coverage-trace-compares"]


def git_ignored(root, rel_dirs):
    """Return the subset of rel_dirs that git ignores (empty set outside a git repo)."""
    if not rel_dirs or not shutil.which("git") or not (root / ".git").exists():
        return set()
    try:
        p = subprocess.run(["git", "-C", str(root), "check-ignore", "-z", "--stdin"],
                           input="\0".join(rel_dirs) + "\0", capture_output=True, text=True)
    except OSError:
        return set()
    if p.returncode not in (0, 1):
        return set()
    return {x for x in p.stdout.split("\0") if x}


def find_manifests(root):
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        rel = pathlib.Path(dirpath).relative_to(root)
        dirnames[:] = sorted(d for d in dirnames
                             if d not in SKIP_DIRS and not (pathlib.Path(dirpath) / d).is_symlink())
        if dirnames:
            ignored = git_ignored(root, [str(rel / d) if str(rel) != "." else d for d in dirnames])
            dirnames[:] = [d for d in dirnames
                           if (str(rel / d) if str(rel) != "." else d) not in ignored]
        if "Cargo.toml" in filenames:
            found.append(pathlib.Path(dirpath) / "Cargo.toml")
    return found


def split_exempt(root, manifests):
    """(crates to check, exempt crates)."""
    rels = {m: m.relative_to(root).as_posix() for m in manifests}
    product = any(r.startswith("shell/") and not r.startswith("shell/spike/") for r in rels.values())
    exempt = [] if product else [m for m in manifests if rels[m] in EXEMPT]
    return [m for m in manifests if m not in exempt], exempt


def load(manifest):
    try:
        return tomllib.loads(_read_regular_text(pathlib.Path(manifest), MAX_TOML_BYTES, label="Cargo.toml"))
    except (OSError, ValueError, tomllib.TOMLDecodeError) as e:
        print(f"FAIL: rust-check: cannot read {manifest}: {e}")
        sys.exit(1)


def workspace_units(manifests):
    """Split manifests into check units: (manifest, is_workspace)."""
    data = {m: load(m) for m in manifests}
    covered = set()
    for m in manifests:
        ws = data[m].get("workspace")
        if ws is None:
            continue
        if not isinstance(ws, dict):
            print(f"FAIL: rust-check: invalid [workspace] table in {m}")
            sys.exit(1)
        members = ws.get("members", [])
        exclude = ws.get("exclude", [])
        if not isinstance(members, list) or not all(isinstance(x, str) for x in members):
            print(f"FAIL: rust-check: invalid workspace.members in {m}")
            sys.exit(1)
        if not isinstance(exclude, list) or not all(isinstance(x, str) for x in exclude):
            print(f"FAIL: rust-check: invalid workspace.exclude in {m}")
            sys.exit(1)
        wdir = m.parent
        for other in manifests:
            if other == m or other in covered:
                continue
            rel = os.path.relpath(other.parent, wdir)
            if rel.startswith(".."):
                continue
            hit = any(pathlib.PurePath(rel).full_match(pat.rstrip("/")) for pat in members)
            ex = any(pathlib.PurePath(rel).full_match(pat.rstrip("/")) or
                     rel == pat.rstrip("/") or rel.startswith(pat.rstrip("/") + "/")
                     for pat in exclude)
            if hit and not ex:
                covered.add(other)
    return [(m, "workspace" in data[m]) for m in manifests if m not in covered]


def tool_works(cmd):
    if not shutil.which(cmd[0]):
        return False
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=60).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def missing_tools():
    return [name for name, cmd in TOOLS if not tool_works(cmd)]


def find_cargo_deny():
    exe = shutil.which("cargo-deny")
    if exe:
        return exe
    home = pathlib.Path(os.environ.get("CARGO_HOME", pathlib.Path.home() / ".cargo"))
    cand = home / "bin" / "cargo-deny"
    return str(cand) if cand.is_file() and os.access(cand, os.X_OK) else None


def clean_env(**extra):
    """Environment without inherited RUSTFLAGS, so builds match CI."""
    env = {k: v for k, v in os.environ.items()
           if k not in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS")
           and not (k.startswith("CARGO_TARGET_") and k.endswith("_RUSTFLAGS"))}
    env["CARGO_NET_OFFLINE"] = "true"
    env.update(extra)
    return env


def host_triple():
    try:
        out = subprocess.run(["rustc", "-vV"], capture_output=True, text=True, timeout=60).stdout
    except (OSError, subprocess.TimeoutExpired):
        return None
    m = re.search(r"^host:\s*(\S+)", out, re.M)
    return m.group(1) if m else None


def run_gate(manifest, is_ws, gate, target_dir):
    m = str(manifest)
    if gate == "fmt":
        cmd = ["cargo", "fmt", "--all", "--check"] if is_ws else \
              ["cargo", "fmt", "--manifest-path", m, "--all", "--check"]
    else:
        cmd = ["cargo", gate, "--manifest-path", m, "--all-targets", "--all-features",
               "--locked", "--offline"]
        if is_ws:
            cmd.append("--workspace")
        if gate == "clippy":
            cmd += ["--", "-D", "warnings"]
    env = clean_env(CARGO_TARGET_DIR=target_dir)
    print(f"rust-check: [{gate}] {' '.join(cmd)}", flush=True)
    p = subprocess.run(cmd, cwd=manifest.parent, env=env)
    return p.returncode == 0


# ---------------------------------------------------------------- licences

def norm_license(s):
    s = s.replace("`", "").strip()
    s = re.sub(r"\s*/\s*", " OR ", s)  # old cargo "MIT/Apache-2.0" syntax
    return re.sub(r"\s+", " ", s)


def parse_allowlist(path):
    """Return (allowed SPDX ids, vendored rows) from docs/LICENSE_ALLOWLIST.md."""
    text = _read_regular_text(pathlib.Path(path), MAX_ALLOWLIST_BYTES, label="allowlist")
    m = re.search(r"^- \*\*Allowed:\*\*\s*(.+)$", text, re.M)
    if not m:
        raise ValueError("no '- **Allowed:**' line in section 1")
    allowed = [x.strip().strip("`").rstrip(".") for x in m.group(1).split(",")]
    allowed = [x for x in allowed if x]
    rows = []
    sec = re.search(r"^## 2\. Vendored crates\s*$(.*?)(?=^### |^## |\Z)", text, re.M | re.S)
    if sec:
        for line in sec.group(1).splitlines():
            if not line.startswith("|"):
                continue
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if len(cells) < 4 or cells[0] in ("Crate",) or set(cells[0]) <= set("-: "):
                continue
            name = cells[0].strip("`*")
            if not name or name.startswith("("):
                continue  # placeholder row such as "(none yet)"
            rows.append({"name": name, "version": cells[1].strip("`"),
                         "license": norm_license(cells[2]),
                         "sha": cells[3].strip("`").lower()})
    return allowed, rows


def deny_allow_list(path):
    data = tomllib.loads(_read_regular_text(pathlib.Path(path), MAX_TOML_BYTES, label="deny.toml"))
    return list(data.get("licenses", {}).get("allow", []))


def lock_packages(lock):
    data = tomllib.loads(_read_regular_text(pathlib.Path(lock), MAX_TOML_BYTES, label="Cargo.lock"))
    return data.get("package", [])


def vendor_dirs_for(manifest):
    """Vendored sources configured for this manifest (.cargo/config.toml), else vendor/ nearby."""
    dirs = []
    d = manifest.parent
    for anc in [d, *d.parents]:
        for name in ("config.toml", "config"):
            cfg = anc / ".cargo" / name
            if cfg.is_file():
                try:
                    data = tomllib.loads(_read_regular_text(cfg, MAX_TOML_BYTES, label="cargo config"))
                except (OSError, ValueError, tomllib.TOMLDecodeError):
                    continue
                src = data.get("source", {})
                for key, val in src.items():
                    if isinstance(val, dict) and "directory" in val:
                        vd = pathlib.Path(val["directory"])
                        dirs.append(vd if vd.is_absolute() else anc / vd)
        if (anc / ".git").exists():
            break
    if (manifest.parent / "vendor").is_dir():
        dirs.append(manifest.parent / "vendor")
    return dirs


def sha256_file(p):
    _assert_safe_path(pathlib.Path(p), label="vendor file")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(str(p), flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f"vendor file: refusing non-regular file {p}")
    except Exception:
        os.close(fd)
        raise
    h = hashlib.sha256()
    with os.fdopen(fd, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def license_gate(root, manifest, is_ws, deny_exe, target_dir):
    label = os.path.relpath(manifest, root)
    ok = True
    allow_path = root / ALLOWLIST
    deny_path = root / DENY_CONFIG
    try:
        allowed, rows = parse_allowlist(allow_path)
    except (OSError, ValueError) as e:
        print(f"FAIL: rust-check: cannot read {ALLOWLIST}: {e}")
        return False
    if not deny_path.is_file():
        print(f"FAIL: rust-check: {DENY_CONFIG} missing")
        return False
    try:
        configured = deny_allow_list(deny_path)
    except (OSError, ValueError, tomllib.TOMLDecodeError) as e:
        print(f"FAIL: rust-check: cannot read {DENY_CONFIG}: {e}")
        return False
    if sorted(configured) != sorted(allowed):
        print(f"FAIL: rust-check: {DENY_CONFIG} [licenses] allow {sorted(configured)} differs from "
              f"{ALLOWLIST} Allowed list {sorted(allowed)}")
        ok = False
    else:
        print(f"rust-check: {DENY_CONFIG} allow list matches {ALLOWLIST}: {', '.join(allowed)}")

    lock = manifest.parent / "Cargo.lock"
    if not lock.is_file():
        print(f"FAIL: rust-check: {label}: Cargo.lock missing (dependencies must be pinned)")
        return False
    try:
        third = [p for p in lock_packages(lock) if isinstance(p, dict) and p.get("source")]
    except (OSError, ValueError, tomllib.TOMLDecodeError) as e:
        print(f"FAIL: rust-check: cannot read {lock}: {e}")
        return False
    vdirs = vendor_dirs_for(manifest)
    vendored = {}
    for vd in vdirs:
        if not vd.is_dir():
            continue
        for sub in sorted(vd.iterdir()):
            ct = sub / "Cargo.toml"
            if ct.is_file():
                data = load(ct)
                pkg = data.get("package", {})
                vendored[(pkg.get("name"), pkg.get("version"))] = (sub, pkg)
    by_key = {(r["name"], r["version"]): r for r in rows}
    for p in third:
        key = (p["name"], p["version"])
        problems = []
        lic = None
        if key not in vendored:
            problems.append("not found in a vendored source directory")
        else:
            sub, pkg = vendored[key]
            lic = pkg.get("license")
            if not lic and pkg.get("license-file"):
                problems.append(f"only license-file ({pkg['license-file']}), no SPDX license field")
            elif not lic:
                problems.append("no license field")
        row = by_key.get(key)
        if row is None:
            problems.append(f"no row in {ALLOWLIST} section 2 vendored-crate table")
        else:
            if lic and norm_license(lic) != row["license"]:
                problems.append(f"licence {norm_license(lic)!r} differs from allow-list row {row['license']!r}")
            sums = {p.get("checksum", "").lower()}
            if key in vendored:
                ck = vendored[key][0] / ".cargo-checksum.json"
                if ck.is_file():
                    try:
                        sums.add((_strict_json_loads(_read_regular_text(ck, MAX_JSON_BYTES, label="cargo checksum")).get("package") or "").lower())
                    except ValueError:
                        pass
            sums.discard("")
            if not row["sha"]:
                problems.append("allow-list row has no SHA-256")
            elif row["sha"] not in sums:
                problems.append(f"SHA-256 {row['sha']} matches neither the Cargo.lock checksum "
                                f"nor the vendored .cargo-checksum.json ({', '.join(sorted(sums)) or 'none'})")
        if problems:
            ok = False
            print(f"FAIL: rust-check: {label}: {p['name']} {p['version']}: " + "; ".join(problems))
    if third:
        print(f"rust-check: {label}: {len(third)} third-party crate(s) in Cargo.lock checked "
              f"against vendored sources and {ALLOWLIST}")
    else:
        print(f"rust-check: {label}: no third-party crates in Cargo.lock")

    cmd = [deny_exe, "--manifest-path", str(manifest), "--frozen", "check", "licenses",
           "--config", str(deny_path)]
    if is_ws:
        cmd.insert(1, "--workspace")
    env = clean_env(CARGO_TARGET_DIR=target_dir)
    print(f"rust-check: [license] {' '.join(os.path.basename(c) if c == deny_exe else c for c in cmd)}",
          flush=True)
    p = subprocess.run(cmd, cwd=manifest.parent, env=env)
    if p.returncode != 0:
        ok = False
    return ok


# ---------------------------------------------------------------- fuzzing

def fuzz_targets(fuzz_dir):
    tdir = fuzz_dir / "fuzz_targets"
    if not tdir.is_dir():
        return []
    return sorted(p.stem for p in tdir.glob("*.rs"))


def find_fuzz_dirs(manifests):
    return sorted({m.parent for m in manifests if m.parent.name == "fuzz"})


def build_fuzz(fuzz_dir, target_dir, triple, coverage):
    env = clean_env(CARGO_TARGET_DIR=str(target_dir))
    cmd = ["cargo", "build", "--manifest-path", str(fuzz_dir / "Cargo.toml"), "--bins",
           "--locked", "--offline"]
    if coverage:
        # Target-specific flags: plain RUSTFLAGS would also instrument build scripts, which then
        # fail to link with undefined __sanitizer_cov_* references.
        key = "CARGO_TARGET_" + triple.replace("-", "_").upper() + "_RUSTFLAGS"
        env[key] = "\x1f".join(COVERAGE_FLAGS)
        env["CARGO_ENCODED_RUSTFLAGS"] = ""
        cmd += ["--target", triple]
        out = pathlib.Path(target_dir) / triple / "debug"
    else:
        out = pathlib.Path(target_dir) / "debug"
    print(f"rust-check: [fuzz] {' '.join(cmd)}", flush=True)
    p = subprocess.run(cmd, cwd=fuzz_dir, env=env)
    return p.returncode == 0, out


def fuzz_gate(root, fuzz_dir, target_dir, triple):
    label = os.path.relpath(fuzz_dir, root)
    targets = fuzz_targets(fuzz_dir)
    if not targets:
        print(f"FAIL: rust-check: {label}: fuzz crate without fuzz_targets/*.rs")
        return False
    ok, out = build_fuzz(fuzz_dir, target_dir, triple, coverage=False)
    if not ok:
        print(f"rust-check: {label} fuzz build on stable: FAIL")
        return False
    print(f"rust-check: {label} fuzz build on stable: PASS ({len(targets)} target(s))")
    good = True
    for t in targets:
        binary = out / t
        corpus = fuzz_dir / "corpus" / t
        seeds = [p for p in corpus.rglob("*") if p.is_file()] if corpus.is_dir() else []
        if not binary.is_file():
            print(f"FAIL: rust-check: {label}: fuzz binary for target {t} not built")
            good = False
            continue
        if not seeds:
            print(f"FAIL: rust-check: {label}: target {t} has no checked-in corpus in corpus/{t}/")
            good = False
            continue
        with tempfile.TemporaryDirectory(prefix="wcos-fuzz-replay-") as art:
            cmd = [str(binary), str(corpus), "-runs=0", f"-artifact_prefix={art}/"]
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
            crashes = list(pathlib.Path(art).iterdir())
        if p.returncode != 0 or crashes:
            print((p.stdout + p.stderr)[-4000:])
            print(f"rust-check: {label} corpus replay {t}: FAIL (exit {p.returncode}, "
                  f"{len(crashes)} artifact(s))")
            good = False
        else:
            print(f"rust-check: {label} corpus replay {t}: PASS ({len(seeds)} input(s))")
    return good


def libfuzzer_run(root, fuzz_dirs, triple, seconds):
    failed = []
    with tempfile.TemporaryDirectory(prefix="wcos-rust-fuzz-") as td:
        for fuzz_dir in fuzz_dirs:
            label = os.path.relpath(fuzz_dir, root)
            ok, out = build_fuzz(fuzz_dir, os.path.join(td, "target"), triple, coverage=True)
            if not ok:
                print(f"rust-fuzz: {label} instrumented build on stable: FAIL")
                failed.append(label)
                continue
            for t in fuzz_targets(fuzz_dir):
                binary = out / t
                corpus = fuzz_dir / "corpus" / t
                work = pathlib.Path(td) / "corpus" / label.replace(os.sep, "_") / t
                art = pathlib.Path(td) / "artifacts" / t
                _assert_writable_dir(work, label="fuzz corpus work dir")
                _assert_writable_dir(art, label="fuzz artifacts dir")
                work.mkdir(parents=True, exist_ok=True)
                art.mkdir(parents=True, exist_ok=True)
                if corpus.is_dir():
                    for s in corpus.rglob("*"):
                        if s.is_file():
                            shutil.copy(s, work / s.name)
                cmd = [str(binary), str(work), f"-max_total_time={seconds}",
                       f"-artifact_prefix={art}/", "-print_final_stats=1"]
                print(f"rust-fuzz: [libfuzzer] {label} target {t}, {seconds} s", flush=True)
                try:
                    p = subprocess.run(cmd, capture_output=True, text=True, timeout=seconds + 300)
                    rc, log = p.returncode, p.stdout + p.stderr
                except subprocess.TimeoutExpired as e:
                    rc, log = 124, (e.stdout or "") if isinstance(e.stdout, str) else ""
                arts = sorted(x.name for x in art.iterdir())
                bad = rc != 0 or arts or "panicked at" in log or "ERROR: libFuzzer" in log
                tail = [l for l in log.splitlines() if re.search(
                    r"panicked|ERROR|SUMMARY|stat::number_of_executed_units|Test unit written|^Done", l)]
                print("\n".join(tail[-12:]))
                if bad:
                    print(f"rust-fuzz: {label} {t}: FAIL (exit {rc}, artifacts: {', '.join(arts) or 'none'})")
                    failed.append(f"{label} {t}")
                else:
                    print(f"rust-fuzz: {label} {t}: PASS")
    return failed


def main(argv=None):
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Rust fmt/clippy/test/license/fuzz gates (ADR-0004).")
    ap.add_argument("--smoke", action="store_true", help="SKIP (exit 77) when no crates exist")
    ap.add_argument("--root", default=None, help="tree to scan (default: repository root)")
    ap.add_argument("--gate", action="append", choices=GATES,
                    help="run only this gate (repeatable); default: all")
    ap.add_argument("--libfuzzer", action="store_true", help="short timed libFuzzer run on stable")
    ap.add_argument("--list", action="store_true", help="list discovered crates and exit")
    a = ap.parse_args(argv)
    if a.root is not None:
        try:
            _assert_safe_path(a.root, label="--root")
            root = pathlib.Path(a.root).resolve()
            if not root.is_dir():
                raise ValueError(f"--root: not a directory: {a.root!r}")
        except (ValueError, OSError) as e:
            print(f"rust-check: ERROR {_scrub_pii(str(e))}", file=sys.stderr)
            return 2
    else:
        root = pathlib.Path(__file__).resolve().parents[2]
    gates = a.gate or GATES
    tag = "rust-fuzz" if a.libfuzzer else "rust-check"

    manifests = find_manifests(root)
    if a.list:
        for m in manifests:
            print(os.path.relpath(m, root))
        return 0
    manifests, exempt = split_exempt(root, manifests)
    for m in exempt:
        print(f"{tag}: {os.path.relpath(m, root)}: EXEMPT prototype, not checked here")
    if not manifests:
        if a.smoke:
            print(f"SKIP: {tag}: no Rust crates found")
            return 77
        print(f"{tag}: no Rust crates found")
        missing = missing_tools()
        if not a.libfuzzer and not find_cargo_deny():
            missing.append("cargo-deny")
        if not a.libfuzzer and not (root / ALLOWLIST).is_file():
            missing.append(ALLOWLIST)
        if missing:
            print(f"SKIP: {tag}: {', '.join(missing)} not available, "
                  "but no Rust crates found, so nothing to check")
        return 0

    units = workspace_units(manifests)
    print(f"{tag}: {len(manifests)} Cargo.toml found, {len(units)} crate/workspace unit(s): " +
          ", ".join(os.path.relpath(m, root) for m, _ in units))
    missing = missing_tools()
    deny_exe = None
    if not a.libfuzzer and "license" in gates:
        deny_exe = find_cargo_deny()
        if not deny_exe:
            missing.append("cargo-deny")
        if not (root / ALLOWLIST).is_file():
            print(f"FAIL: rust-check: Rust crates found but {ALLOWLIST} is missing; "
                  "licences cannot be checked")
            return 1
    if missing:
        print(f"FAIL: {tag}: Rust crates found but {', '.join(missing)} missing or not "
              "working; Rust code cannot be checked")
        return 1
    triple = host_triple()

    if a.libfuzzer:
        fuzz_dirs = find_fuzz_dirs(manifests)
        if not fuzz_dirs:
            if a.smoke:
                print("SKIP: rust-fuzz: no Rust fuzz targets found (no <crate>/fuzz/ crate)")
                return 77
            print("rust-fuzz: no Rust fuzz targets found (no <crate>/fuzz/ crate)")
            return 0
        try:
            seconds = int(os.environ.get("RUST_FUZZ_SECONDS", "30"))
            if seconds < 1 or seconds > 3600:
                raise ValueError("RUST_FUZZ_SECONDS must be between 1 and 3600")
        except ValueError as e:
            print(f"rust-fuzz: ERROR {_scrub_pii(str(e))}", file=sys.stderr)
            return 2
        failed = libfuzzer_run(root, fuzz_dirs, triple, seconds)
        if failed:
            print("rust-fuzz: FAIL (" + "; ".join(failed) + ")")
            return 1
        print(f"rust-fuzz: PASS ({len(fuzz_dirs)} fuzz crate(s), {seconds} s per target)")
        return 0

    failed = []
    try:
        td_ctx = tempfile.TemporaryDirectory(prefix="wcos-rust-target-")
    except OSError as e:
        print(f"rust-check: ERROR cannot create temporary build dir: {_scrub_pii(str(e))}", file=sys.stderr)
        return 2
    with td_ctx as td:
        for manifest, is_ws in units:
            label = os.path.relpath(manifest, root)
            kind = "workspace" if is_ws else "crate"
            tdir = os.path.join(td, label.replace(os.sep, "_"))
            for gate in gates:
                if gate in ("fmt", "clippy", "test"):
                    if manifest.parent.name == "fuzz" and gate == "test":
                        # fuzz crates are binaries driven by libFuzzer; gate fuzz replays them.
                        print(f"rust-check: {label} test: skipped for fuzz crate (see fuzz gate)")
                        continue
                    ok = run_gate(manifest, is_ws, gate, tdir)
                elif gate == "license":
                    ok = license_gate(root, manifest, is_ws, deny_exe, tdir)
                elif gate == "fuzz":
                    if manifest.parent.name != "fuzz":
                        continue
                    ok = fuzz_gate(root, manifest.parent, tdir, triple)
                if ok:
                    if not (gate == "fuzz" and manifest.parent.name != "fuzz"):
                        print(f"rust-check: {label} ({kind}) {gate}: PASS", flush=True)
                else:
                    print(f"rust-check: {label} ({kind}) {gate}: FAIL", flush=True)
                    failed.append(f"{label} {gate}")
    if failed:
        print("rust-check: FAIL (" + "; ".join(failed) + ")")
        return 1
    print(f"rust-check: PASS ({len(units)} unit(s), gates: {', '.join(gates)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
