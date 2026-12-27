#!/usr/bin/python3
# SPDX-License-Identifier: MIT
"""Guest side of testing/smoke/desktop_window.py. The Notepad++ steps are Compat's (compat/apps/desktop/guest_npp.py):
this only runs them in step with the host, which works the keyboard and mouse from outside the guest. Nothing here starts
Notepad++: the host opens it from Start."""
import importlib.machinery
import importlib.util
import os
import pathlib
import re
import stat
import sys

DEFAULT_NPP_PATH = "/usr/local/sbin/wcos-npp"
MAX_NPP_BYTES = 4 * 1024 * 1024
_VIRTUAL_PREFIXES = ("/dev", "/proc", "/sys")
_USR_MERGE_DIRS = frozenset({"/bin", "/sbin", "/lib", "/lib64"})
_npp_cache = None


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


def _safe_chmod(path: pathlib.Path, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _is_virtual_fs(path_str: str) -> bool:
    norm = path_str.replace("\\", "/")
    if norm.startswith("/"):
        norm = "/" + norm.lstrip("/")
    return any(norm == p or norm.startswith(p + "/") for p in _VIRTUAL_PREFIXES)


def _assert_writable_dir(path, label: str = "directory") -> pathlib.Path:
    p = (_validate_safe_path(path) if "_validate_safe_path" in globals() else _assert_safe_npp_path(path))
    target = p if p.is_absolute() else (pathlib.Path.cwd() / p)
    while not target.exists() and target != target.parent:
        target = target.parent
    try:
        st = os.lstat(target)
    except OSError as exc:
        raise ValueError(f"{label} is inaccessible: {_scrub_pii(str(target))}") from exc
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"{label} is not a directory: {_scrub_pii(str(target))}")
    if (stat.S_IMODE(st.st_mode) & 0o222) == 0 or not os.access(target, os.W_OK):
        raise PermissionError(f"{label} is read-only: {_scrub_pii(str(target))}")
    try:
        vfs = os.statvfs(target)
    except OSError:
        vfs = None
    if vfs is not None and hasattr(os, "ST_RDONLY") and isinstance(getattr(vfs, "f_flag", None), int) and (vfs.f_flag & os.ST_RDONLY):
        raise PermissionError(f"{label} is on a read-only filesystem: {_scrub_pii(str(target))}")
    return p


def _assert_safe_npp_path(raw) -> pathlib.Path:
    s = os.fspath(raw)
    if not isinstance(s, str) or not s or not s.strip() or "\x00" in s or _has_control_chars(s):
        raise ValueError("npp helper path must be a non-empty path without whitespace-only, NUL, or control characters")
    p = pathlib.Path(s)
    if ".." in s.replace("\\", "/").split("/") or ".." in p.parts:
        raise ValueError(f"npp helper path must not contain '..' traversal: {_scrub_pii(repr(s))}")
    abs_norm = os.path.normpath(os.path.abspath(s))
    if _is_virtual_fs(s) or _is_virtual_fs(abs_norm):
        raise ValueError(f"npp helper path must not point into /dev, /proc, or /sys: {_scrub_pii(repr(s))}")
    resolved = os.path.realpath(abs_norm)
    if _is_virtual_fs(resolved):
        raise ValueError(f"npp helper path resolves into /dev, /proc, or /sys: {_scrub_pii(repr(resolved))}")
    cur = pathlib.Path(abs_norm)
    for anc in cur.parents:
        anc_s = str(anc)
        if anc_s in ("", "/", "."):
            continue
        try:
            ast = os.lstat(anc_s)
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"npp helper path has non-directory ancestor: {_scrub_pii(repr(anc_s))}") from exc
        if stat.S_ISLNK(ast.st_mode) and anc_s not in _USR_MERGE_DIRS:
            raise ValueError(f"npp helper path must not traverse a symlink: {_scrub_pii(repr(anc_s))}")
        if not stat.S_ISLNK(ast.st_mode) and not stat.S_ISDIR(ast.st_mode):
            raise ValueError(f"npp helper path has non-directory ancestor: {_scrub_pii(repr(anc_s))}")
    try:
        st = os.lstat(str(cur))
    except FileNotFoundError:
        st = None
    except NotADirectoryError as exc:
        raise ValueError(f"npp helper path has non-directory ancestor: {cur}") from exc
    if st is not None:
        if stat.S_ISLNK(st.st_mode) and str(cur) not in _USR_MERGE_DIRS:
            raise ValueError(f"npp helper path must not be a symlink: {cur}")
        if (
            stat.S_ISFIFO(st.st_mode)
            or stat.S_ISSOCK(st.st_mode)
            or stat.S_ISBLK(st.st_mode)
            or stat.S_ISCHR(st.st_mode)
        ):
            raise ValueError(f"npp helper path must not be a special file: {cur}")
    return p


def _read_safe_npp_source(path) -> tuple[pathlib.Path, bytes]:
    p = _assert_safe_npp_path(path)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0)
    try:
        fd = os.open(p, flags)
    except OSError as exc:
        raise OSError(exc.errno, f"npp helper unreadable: {_scrub_pii(str(p))}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"npp helper path is not a regular file: {_scrub_pii(str(p))}")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise PermissionError(f"npp helper has no read permission bits: {_scrub_pii(str(p))}")
        if st.st_size > MAX_NPP_BYTES:
            raise ValueError(f"npp helper exceeds {MAX_NPP_BYTES} bytes: {_scrub_pii(str(p))}")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, MAX_NPP_BYTES - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_NPP_BYTES:
                raise ValueError(f"npp helper exceeds {MAX_NPP_BYTES} bytes: {_scrub_pii(str(p))}")
            chunks.append(chunk)
        return p, b"".join(chunks)
    finally:
        os.close(fd)


def load_npp(path=DEFAULT_NPP_PATH):
    global _npp_cache
    if _npp_cache is not None and path == DEFAULT_NPP_PATH:
        _assert_safe_npp_path(path)
        return _npp_cache
    p, src_bytes = _read_safe_npp_source(path)
    spec = importlib.util.spec_from_loader("guest_npp", loader=None, origin=str(p))
    if spec is None:
        raise RuntimeError(f"failed to build module spec for {p}")
    mod = importlib.util.module_from_spec(spec)
    mod.__file__ = str(p)
    exec(compile(src_bytes, str(p), "exec"), mod.__dict__)
    if path == DEFAULT_NPP_PATH:
        _npp_cache = mod
    return mod


def opened(npp_mod=None):
    mod = load_npp() if npp_mod is None else npp_mod
    text, rc = mod.wintext("window", mod.TITLE, "600")
    ok = mod.tried("window", lambda: mod.judge_window(text, rc))
    return mod.tried("text", lambda: mod.judge_text(text)) and ok


def main(argv=None, npp_mod=None):
    os.umask(0o077)
    args = list(sys.argv[1:] if argv is None else argv)
    if args:
        print("usage: guest_window.py (takes no arguments)", file=sys.stderr)
        return 2
    try:
        mod = load_npp() if npp_mod is None else npp_mod
    except (OSError, ValueError, RuntimeError) as e:
        print(f"NPP-GUEST: FAIL loading guest_npp helper: {_scrub_pii(str(e))}", file=sys.stderr)
        return 2
    try:
        host = mod.Host()
        host.wait("begin")
        ok = [mod.tried("files", mod.files)]
        ok.append(mod.tried("clean-start", lambda: [f"already running: {p['name']}" for p in mod.app_processes()]))
        host.wait("opened")
        ok += [opened(mod), mod.prove()]
        host.wait("moved")          # the same app, still on the restricted socket, after the window was moved and restored
        ok.append(mod.tried("after-move", lambda: mod.judge_wayland(mod.app_processes())
                            + mod.judge_compositor(mod.desktop_windows())))
        host.wait("closed")
        # An app that was never open is "gone" too, so that must not count.
        ok.append(mod.gone() if all(ok) else mod.report("close", ["not judged: an earlier check failed"]))
    except (OSError, ValueError, RuntimeError) as e:
        print(f"NPP-GUEST: FAIL runtime error: {_scrub_pii(str(e))}", file=sys.stderr)
        return 2
    print("NPP-GUEST: done", flush=True)
    return 0 if all(ok) else 1


if __name__ == "__main__":
    sys.exit(main())
