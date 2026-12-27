#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""privacy-lint: fail if tracked files contain private names, hosts, paths (see patterns.txt).

Usage: privacy_lint.py [--repo DIR] [--patterns FILE] [--gitleaks PATH] [--no-gitleaks] [--rev REF]

Scans tracked files with git grep -nIiE, one pattern at a time, both as on disk (working tree)
and as staged (git grep --cached); a hit present in both is reported once, tagged [index] or
[worktree] when it is in only one of them. --rev REF scans the committed tree REF instead
(e.g. --rev HEAD). Untracked files and history are never scanned. Hits are printed as
  file:line: <line with every match replaced by [redacted:<label>]>
so logs never spread the matched text; decoded patterns are never printed.
Then, if the gitleaks binary exists, scans the tracked content with .gitleaks.toml.
Ends with 'privacy-lint: N hits' and, on zero hits and no gitleaks failure, 'privacy-lint: OK'.
Exit 1 on hits or a gitleaks failure, 2 on a usage/config error.
"""
import argparse, base64, codecs, json, os, pathlib, re, shutil, stat, subprocess, sys, tempfile

MAX_PATTERNS_BYTES = 1 * 1024 * 1024
MAX_REPORT_BYTES = 16 * 1024 * 1024
_FORBIDDEN_SYS_PREFIXES = ("/dev", "/proc", "/sys")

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


def _is_forbidden_sys_path(raw: str) -> bool:
    collapsed = "/" + raw.lstrip("/") if raw.startswith("/") else raw
    norm = os.path.normpath(collapsed)
    return any(norm == p or norm.startswith(p + "/") for p in _FORBIDDEN_SYS_PREFIXES)


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _assert_safe_raw_path(raw: str, label: str = "path") -> pathlib.Path:
    if not isinstance(raw, str) or not raw or not raw.strip() or "\x00" in raw or _has_control_chars(raw):
        raise ValueError(f"{label}: empty, NUL, or control-character path")
    return _assert_safe_path(pathlib.Path(raw), label=label)


def _validate_rev(rev: str) -> str:
    if (
        not isinstance(rev, str)
        or not rev
        or rev.startswith("-")
        or "\x00" in rev
        or _has_control_chars(rev)
        or any(ch.isspace() for ch in rev)
        or len(rev) > 256
    ):
        raise ValueError(f"--rev: unsafe git revision {rev!r}")
    return rev


def _assert_safe_path(path: pathlib.Path, label: str = "path") -> pathlib.Path:
    raw = str(path)
    if not raw or not raw.strip() or "\x00" in raw or _has_control_chars(raw):
        raise ValueError(f"{label}: empty, NUL, or control-character path")
    if ".." in path.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"{label}: refusing parent traversal in {_scrub_pii(str(path))}")
    if _is_forbidden_sys_path(raw):
        raise ValueError(f"{label}: refusing system path {_scrub_pii(str(path))}")
    cur = path if path.is_absolute() else (pathlib.Path.cwd() / path)
    for anc in cur.parents:
        try:
            ast = os.lstat(anc)
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"{label}: non-directory ancestor in {_scrub_pii(str(anc))}") from exc
        if stat.S_ISLNK(ast.st_mode) or not stat.S_ISDIR(ast.st_mode):
            raise ValueError(f"{label}: refusing non-directory or symlinked ancestor {_scrub_pii(str(anc))}")
    try:
        st = os.lstat(cur)
    except FileNotFoundError:
        st = None
    except NotADirectoryError as exc:
        raise ValueError(f"{label}: non-directory ancestor in {_scrub_pii(str(cur))}") from exc
    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"{label}: refusing symlink {_scrub_pii(str(cur))}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise ValueError(f"{label}: refusing special file {_scrub_pii(str(cur))}")
    resolved = os.path.realpath(str(cur))
    if _is_forbidden_sys_path(resolved):
        raise ValueError(f"{label}: refusing resolved system path {_scrub_pii(str(resolved))}")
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


def _read_regular_text(path: pathlib.Path, max_bytes: int, label: str = "path") -> str:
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
            raise ValueError(f"{label}: refusing non-regular file {_scrub_pii(str(path))}")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise PermissionError(f"{label}: file has no read permission bits ({_scrub_pii(str(path))})")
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
    return b"".join(chunks).decode("utf-8")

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
    try:
        text = _read_regular_text(pathlib.Path(path), MAX_PATTERNS_BYTES, label="--patterns")
    except (OSError, ValueError) as e:
        print(f"privacy-lint: ERROR {_scrub_pii(str(e))}", file=sys.stderr)
        sys.exit(2)
    for n, line in enumerate(text.splitlines(), 1):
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


def parse_grep(out, strip_rev=None):
    found = {}
    for raw in out.decode("utf-8", "replace").splitlines():
        if strip_rev and raw.startswith(strip_rev + ":"):
            raw = raw[len(strip_rev) + 1:]
        m = re.match(r"^(.*?):(\d+):(.*)$", raw)
        if m:
            found[(m.group(1), int(m.group(2)))] = m.group(3)
    return found


def scan(repo, pats, sources=("worktree", "index"), rev=None):
    """Return {(file, line): (text, {sources})} of matching lines and compiled regexes.

    sources: "worktree" (tracked files as on disk) and/or "index" (staged content, git grep --cached).
    rev: lint the committed tree <rev> instead (git grep <rev>). Hits seen in several sources are merged."""
    found = {}
    compiled = []
    excludes = [f":(exclude){p}" for p in SELF_PATHS]
    for label, pat in pats:
        try:
            compiled.append((label, re.compile(pat, re.I)))
        except re.error:
            sys.exit(f"privacy-lint: pattern for {label} is not a valid regex")
        runs = []
        if rev:
            runs.append((rev, ["grep", "-nIiE", "-e", pat, rev, "--", ".", *excludes]))
        else:
            if "worktree" in sources:
                runs.append(("worktree", ["grep", "-nIiE", "-e", pat, "--", ".", *excludes]))
            if "index" in sources:
                runs.append(("index", ["grep", "--cached", "-nIiE", "-e", pat, "--", ".", *excludes]))
        for src, args in runs:
            p = git(repo, *args)
            if p.returncode not in (0, 1):
                sys.stderr.write(p.stderr.decode("utf-8", "replace"))
                sys.exit(2)
            for key, text in parse_grep(p.stdout, strip_rev=rev).items():
                if key in found:
                    found[key][1].add(src)
                else:
                    found[key] = (text, {src})
    return found, compiled


def mask(text, compiled):
    for label, rx in compiled:
        text = rx.sub(f"[redacted:{label}]", text)
    return text


def resolve_gitleaks(explicit):
    if explicit:
        if os.path.sep in explicit or (os.path.altsep and os.path.altsep in explicit):
            return explicit if (os.path.isfile(explicit) and os.access(explicit, os.X_OK)) else None
        return shutil.which(explicit)
    found = shutil.which("gitleaks")
    if found:
        return found
    if os.path.isfile(DEFAULT_GITLEAKS) and os.access(DEFAULT_GITLEAKS, os.X_OK):
        return DEFAULT_GITLEAKS
    return None


def gitleaks_supports_dir(binary):
    try:
        h = subprocess.run([binary, "--help"], capture_output=True, text=True, timeout=10)
    except Exception:
        return False
    out = (h.stdout or "") + (h.stderr or "")
    return bool(re.search(r"(?m)^\s+dir\s+", out))


def gitleaks_scan(repo, binary, rev=None):
    resolved = resolve_gitleaks(binary)
    if not resolved:
        print("gitleaks: skipped (binary not found)")
        return True
    cfg = pathlib.Path(repo) / ".gitleaks.toml"
    try:
        _assert_safe_path(cfg, label=".gitleaks.toml")
        st = os.lstat(cfg)
    except FileNotFoundError:
        print("gitleaks: FAILED (.gitleaks.toml missing)")
        return False
    except (OSError, ValueError):
        print("gitleaks: FAILED (.gitleaks.toml unsafe)")
        return False
    if not stat.S_ISREG(st.st_mode):
        print("gitleaks: FAILED (.gitleaks.toml not a regular file)")
        return False
    if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
        print("gitleaks: FAILED (.gitleaks.toml unreadable)")
        return False
    with tempfile.TemporaryDirectory() as d:
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass
        # tracked content only: export HEAD-index tracked files into a temp dir
        if rev:
            # committed tree: export it
            tar = subprocess.run(["git", "-C", str(repo), "archive", rev], capture_output=True)
            if tar.returncode != 0:
                print(f"gitleaks: FAILED (cannot export {rev})")
                return False
            subprocess.run(["tar", "-x", "-C", d], input=tar.stdout, check=True)
        else:
            # index (staged) content of tracked files
            co = git(repo, "checkout-index", "-a", f"--prefix={d}/")
            if co.returncode != 0:
                print("gitleaks: FAILED (cannot export the index)")
                return False
        common = ["--config", str(cfg), "--no-banner", "--redact",
                  "--report-format", "json", "--report-path", str(pathlib.Path(d) / "report.json")]
        if gitleaks_supports_dir(resolved):
            cmd = [resolved, "dir", d, *common]
        else:
            cmd = [resolved, "detect", "--no-git", "--source", d, *common]
        p = subprocess.run(cmd, capture_output=True)
        n = 0
        try:
            rep_txt = _read_regular_text(pathlib.Path(d) / "report.json", MAX_REPORT_BYTES, label="gitleaks report")
            rep = _strict_json_loads(rep_txt or "[]")
            n = len(rep)
            for f in rep:
                print(f"gitleaks: {f.get('File', '?').replace(d + '/', '')}:{f.get('StartLine', '?')} "
                      f"rule={f.get('RuleID', '?')} [redacted:secret]")
        except Exception:
            pass
    if p.returncode == 0:
        print("gitleaks: OK (0 leaks in " + (f"{rev}" if rev else "staged") + " tracked content)")
        return True
    print(f"gitleaks: FAILED ({n} finding(s), exit {p.returncode})")
    return False


def main():
    os.umask(0o077)
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=None)
    ap.add_argument("--patterns", default=str(HERE / "patterns.txt"))
    ap.add_argument("--gitleaks", default=os.environ.get("PRIVACY_LINT_GITLEAKS"))
    ap.add_argument("--no-gitleaks", action="store_true")
    ap.add_argument("--rev", default=None, metavar="REF", help="lint the committed tree REF (e.g. HEAD)")
    a = ap.parse_args()
    # The repo root is derived from this script's own location, not from git. In a linked git
    # worktree git exports GIT_DIR as an absolute path, and with no GIT_WORK_TREE set,
    # `git -C testing/privacy rev-parse --show-toplevel` then reports testing/privacy/ itself
    # as the top level, so .gitleaks.toml looked missing and every commit there was blocked.
    try:
        if a.repo is not None:
            _assert_safe_raw_path(a.repo, label="--repo")
            repo = a.repo
        else:
            repo = str(HERE.parents[1])
            _assert_safe_path(pathlib.Path(repo), label="--repo")
        if not pathlib.Path(repo).is_dir():
            raise ValueError(f"--repo: not a directory ({_scrub_pii(str(repo))})")
        _assert_safe_raw_path(a.patterns, label="--patterns")
        if a.gitleaks is not None and a.gitleaks != "":
            if _has_control_chars(a.gitleaks) or "\x00" in a.gitleaks:
                raise ValueError("--gitleaks: NUL or control-character path")
            if os.path.sep in a.gitleaks or (os.path.altsep and os.path.altsep in a.gitleaks):
                _assert_safe_raw_path(a.gitleaks, label="--gitleaks")
        if a.rev is not None:
            _validate_rev(a.rev)
        pats = load_patterns(a.patterns)
        found, compiled = scan(repo, pats, rev=a.rev)
    except (ValueError, OSError) as e:
        print(f"privacy-lint: ERROR {_scrub_pii(str(e))}", file=sys.stderr)
        return 2
    for (f, ln) in sorted(found):
        text, srcs = found[(f, ln)]
        tag = ""
        if not a.rev and len(srcs) == 1:
            tag = f" [{next(iter(srcs))}-only]"
        print(f"{f}:{ln}:{tag} {mask(text, compiled)}")
    hits = len(found)
    print(f"privacy-lint: {hits} hits")
    gl_ok = True if a.no_gitleaks else gitleaks_scan(repo, a.gitleaks, a.rev)
    if hits == 0 and gl_ok:
        print("privacy-lint: OK")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
