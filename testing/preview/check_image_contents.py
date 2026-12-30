#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Check that a preview bundle's disk image holds the files of the commit its MANIFEST.json names.

verify-preview-release.sh proves an archive is intact. It cannot tell whether the image was built from
the named commit: the packager records its own checkout, not the image's. This check reads the guest
root filesystem (no QEMU boot, no sudo, no mount) and compares every repo file that the image scripts
install with the same file at that commit.

The list of installed files is read from kernel/systemd-image/build-image.sh and
kernel/boot/install-security.sh *at that commit*, so it follows the scripts. It also checks that every
sibling module the installed security broker imports, at start-up or later, is in the image. In broker.json it
allows the one value the build adds, status_gids, if that is the number of the image's own wcos-users group.

Not checked: the kernel in the ESP, Debian packages, generated files, and install sources that are not
in git (listed as "not checked"). A pass does not mean the image boots.

Usage: check_image_contents.py [--commit REV] [--repo DIR] <bundle-dir|archive.tar.zst|archive.tar.gz> [...]
Exit 0 all match, 1 mismatch, 2 usage or environment error.
"""
import argparse
import ast
import json
import os
import pathlib
import re
import shlex
import shutil
import stat
import struct
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
BUILD = "kernel/systemd-image/build-image.sh"
INSTALL_SEC = "kernel/boot/install-security.sh"
SCANNER = "security/scanner-proto"
BROKER_CONF = "/etc/wcos/security/broker.json"
BROKER_DIR = "/usr/lib/wcos/security"
ROOT_PARTITION = "root-x86-64"


MAX_MANIFEST_BYTES = 2 * 1024 * 1024
MAX_BROKER_JSON_BYTES = 1 * 1024 * 1024
_FORBIDDEN_SYS_PREFIXES = ("/dev", "/proc", "/sys")


class CheckError(Exception):
    """The check could not be carried out (exit 2)."""


def _is_forbidden_sys_path(raw: str) -> bool:
    collapsed = "/" + raw.lstrip("/") if raw.startswith("/") else raw
    norm = os.path.normpath(collapsed)
    return any(norm == p or norm.startswith(p + "/") for p in _FORBIDDEN_SYS_PREFIXES)


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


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


def _assert_safe_raw_path(raw: str, label: str = "path") -> pathlib.Path:
    if not isinstance(raw, str) or not raw or not raw.strip() or "\x00" in raw or _has_control_chars(raw):
        raise CheckError(f"{label}: empty, NUL, or control-character path")
    return _assert_safe_path(pathlib.Path(raw), label=label)


def _validate_commit_ref(ref: str) -> str:
    if (
        not isinstance(ref, str)
        or not ref
        or ref.startswith("-")
        or "\x00" in ref
        or _has_control_chars(ref)
        or any(ch.isspace() for ch in ref)
        or len(ref) > 256
    ):
        raise CheckError(f"--commit: unsafe git revision {ref!r}")
    return ref


def _assert_safe_path(path: pathlib.Path, label: str = "path") -> pathlib.Path:
    raw = str(path)
    if not raw or not raw.strip() or "\x00" in raw or _has_control_chars(raw):
        raise CheckError(f"{label}: empty, NUL, or control-character path")
    if ".." in raw.replace("\\", "/").split("/") or ".." in path.parts:
        raise CheckError(f"{label}: refusing parent traversal in {_scrub_pii(str(path))}")
    if _is_forbidden_sys_path(raw):
        raise CheckError(f"{label}: refusing system path {path}")
    cur = path if path.is_absolute() else (pathlib.Path.cwd() / path)
    for anc in cur.parents:
        try:
            ast = os.lstat(anc)
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise CheckError(f"{label}: non-directory ancestor in {_scrub_pii(str(anc))}") from exc
        if stat.S_ISLNK(ast.st_mode) or not stat.S_ISDIR(ast.st_mode):
            raise CheckError(f"{label}: refusing non-directory or symlinked ancestor {_scrub_pii(str(anc))}")
    try:
        st = os.lstat(cur)
    except FileNotFoundError:
        st = None
    except NotADirectoryError as exc:
        raise CheckError(f"{label}: non-directory ancestor in {_scrub_pii(str(cur))}") from exc
    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise CheckError(f"{label}: refusing symlink {_scrub_pii(str(cur))}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise CheckError(f"{label}: refusing special file {_scrub_pii(str(cur))}")
    resolved = os.path.realpath(str(cur))
    if _is_forbidden_sys_path(resolved):
        raise CheckError(f"{label}: refusing resolved system path {resolved}")
    return path


def _safe_chmod(path: pathlib.Path, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _assert_writable_dir(path: pathlib.Path, label: str = "directory") -> pathlib.Path:
    p = _assert_safe_path(path, label=label)
    target = p if p.is_absolute() else (pathlib.Path.cwd() / p)
    while not target.exists() and target != target.parent:
        target = target.parent
    try:
        st = os.lstat(target)
    except OSError as exc:
        raise CheckError(f"{label}: inaccessible directory ({_scrub_pii(str(target))})") from exc
    if not stat.S_ISDIR(st.st_mode):
        raise CheckError(f"{label}: not a directory ({_scrub_pii(str(target))})")
    if (stat.S_IMODE(st.st_mode) & 0o222) == 0 or not os.access(target, os.W_OK):
        raise PermissionError(f"{label}: read-only directory ({_scrub_pii(str(target))})")
    try:
        vfs = os.statvfs(target)
    except OSError:
        vfs = None
    if vfs is not None and hasattr(os, "ST_RDONLY"):
        fl = getattr(vfs, "f_flag", None)
        if isinstance(fl, int) and (fl & os.ST_RDONLY):
            raise PermissionError(f"{label}: read-only filesystem ({_scrub_pii(str(target))})")
    return p


def _strict_json_loads(raw):
    if isinstance(raw, (bytes, bytearray)):
        if len(raw) > MAX_BROKER_JSON_BYTES:
            raise ValueError("JSON exceeds size cap")
        raw = raw.decode("utf-8")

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
    try:
        fd = os.open(str(path), flags)
    except OSError as e:
        raise CheckError(f"{label}: cannot open {path}: {e}") from e
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise CheckError(f"{label}: refusing non-regular file {path}")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise CheckError('file has no read permission bits')
        if st.st_size > max_bytes:
            raise CheckError(f"{label}: {path} exceeds {max_bytes} bytes")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise CheckError(f"{label}: {path} exceeds {max_bytes} bytes")
            chunks.append(chunk)
    finally:
        os.close(fd)
    try:
        return b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError as e:
        raise CheckError(f"{label}: {path} is not valid UTF-8") from e


def tool(name):
    p = shutil.which(name) or shutil.which(name, path="/usr/sbin:/sbin")
    if not p:
        raise CheckError(f"required tool not found: {name}")
    return p


def git(repo, *args):
    r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True)
    if r.returncode:
        raise CheckError(f"git {' '.join(args[:2])} failed: {r.stderr.decode(errors='replace').strip()}")
    return r.stdout


def expand(text, env):
    """Expand $VAR, ${VAR} and ${VAR:-default}. Unknown variables stay as they are."""
    text = re.sub(r"\$\{(\w+):-([^{}]*)\}", lambda m: env.get(m[1], m[2]), text)
    return re.sub(r"\$\{(\w+)\}|\$(\w+)", lambda m: env.get(m[1] or m[2], m[0]), text)


def parse_installs(script, env, tracked, variant="wine"):
    """Return (wanted {guest path: repo path}, unchecked [source]); Wine-only installs need variant wine."""
    env, wanted, unchecked, in_wine = dict(env), {}, [], False
    for raw in script.replace("\\\n", " ").splitlines():
        line = raw.strip()
        if raw.startswith("if ") and "WCOS_WINE" in raw:
            in_wine = True
        elif raw == "fi":
            in_wine = False
        for m in re.finditer(r'(?:^|;\s*)(\w+)="?(\$\w+/[^";\s]*)"?(?=\s*(?:;|#|$))', line):
            env.setdefault(m[1], expand(m[2], env))
        # stage_system_check_into_rootfs installs through "${_inst[@]}" (sudo install for the image)
        # into "$dst" (the image root) and ends each line with "|| return $?".
        if line.startswith('"${_inst[@]}" install ') or line.startswith('"${_inst[@]}" '):
            line = "sudo install " + line.split(" ", 1)[1].split(" || ", 1)[0]
        if not line.startswith("sudo install ") or (in_wine and variant != "wine"):
            continue
        words = shlex.split(line, comments=True)[2:]
        args, i, directory = [], 0, False
        while i < len(words):
            if words[i] in ("-m", "-o", "-g"):
                i += 1
            elif words[i] == "-d":
                directory = True
            elif not words[i].startswith("-"):
                args.append(expand(words[i], env))
            i += 1
        if directory or len(args) < 2 or not args[-1].startswith("@DIR@/"):
            continue
        dest = args[-1][len("@DIR@"):]
        for src in args[:-1]:
            if "$" in src or "$" in dest or src not in tracked:
                unchecked.append(src)
                continue
            target = dest + src.rsplit("/", 1)[-1] if dest.endswith("/") or len(args) > 2 else dest
            wanted[target] = src
    return wanted, unchecked


def expected_files(repo, commit, variant):
    tracked = set(git(repo, "ls-tree", "-r", "--name-only", commit).decode().splitlines())
    for p in (BUILD, INSTALL_SEC):
        if p not in tracked:
            raise CheckError(f"{p} does not exist at {commit}")
    build = git(repo, "show", f"{commit}:{BUILD}").decode()
    # Repo-relative values: $ROOT/x -> x once the leading "@ROOT@/" is dropped below.
    env = {"ROOT": "@ROOT@", "HERE": "@ROOT@/kernel/systemd-image", "DIR": "@DIR@", "dst": "@DIR@"}
    wanted, unchecked = parse_installs(build, env, {f"@ROOT@/{t}" for t in tracked}, variant)
    wanted = {g: s[len("@ROOT@/"):] for g, s in wanted.items()}

    sec = git(repo, "show", f"{commit}:{INSTALL_SEC}").decode()
    mods = re.search(r'^MODS="([^"]+)"', sec, re.M)
    if not mods or not wanted:
        raise CheckError("could not read the install list from the image scripts; update this check")
    for name in mods[1].split():
        wanted[f"{BROKER_DIR}/{name}.py"] = f"{SCANNER}/{name}.py"
    for t in tracked:
        if t.startswith(f"{SCANNER}/rules/"):
            wanted[f"{BROKER_DIR}/{t[len(SCANNER) + 1:]}"] = t
    sec_env = {"ROOT": "@ROOT@", "D": "@DIR@", "SP": f"@ROOT@/{SCANNER}"}
    more, _ = parse_installs(sec, sec_env, {f"@ROOT@/{t}" for t in tracked})
    wanted.update({g: s[len("@ROOT@/"):] for g, s in more.items()})
    return wanted, sorted({u.replace("@ROOT@/", "") for u in unchecked})


def root_offset(raw):
    """Byte offset of the guest root partition in a GPT disk image."""
    _assert_safe_path(pathlib.Path(raw), label="disk image")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(str(raw), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            raise CheckError(f"disk image is not a regular file: {raw}")
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    with os.fdopen(fd, "rb") as f:
        f.seek(512)
        head = f.read(92)
        if len(head) < 92 or head[:8] != b"EFI PART":
            raise CheckError("image has no GPT partition table")
        lba, count, size = struct.unpack_from("<QII", head, 72)
        if size < 128 or size > 4096:
            raise CheckError(f"invalid GPT partition entry size: {size}")
        f.seek(lba * 512)
        table = f.read(min(count, 1024) * size)
    for i in range(0, len(table), size):
        entry = table[i:i + size]
        if len(entry) < 128:
            break
        if entry[56:128].decode("utf-16-le", "replace").rstrip("\0") == ROOT_PARTITION:
            return struct.unpack_from("<Q", entry, 32)[0] * 512
    raise CheckError(f"image has no {ROOT_PARTITION} partition")


class Guest:
    def __init__(self, raw, tmp):
        self.dev, self.tmp, self.debugfs = f"{raw}?offset={root_offset(raw)}", tmp, tool("debugfs")
        if not self.ls("/"):
            raise CheckError("could not read the guest root filesystem")

    def run(self, commands):
        script = self.tmp / "debugfs.cmd"
        fd = os.open(script, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
            os.write(fd, ("\n".join(commands) + "\n").encode("utf-8"))
        finally:
            os.close(fd)
        return subprocess.run([self.debugfs, "-f", str(script), self.dev], capture_output=True, text=True).stdout

    def ls(self, path):
        names = [ln.split("/")[5] for ln in self.run([f"ls -p {path}"]).splitlines() if re.match(r"/\d+/", ln)]
        return [n for n in names if n not in ("", ".", "..")]

    def read(self, paths):
        """Return {path: bytes}; missing files are left out."""
        out = self.tmp / "files"
        shutil.rmtree(out, ignore_errors=True)
        out.mkdir()
        self.run([f"dump {p} {out / str(i)}" for i, p in enumerate(paths)])
        return {p: (out / str(i)).read_bytes() for i, p in enumerate(paths) if (out / str(i)).exists()}


def sibling_imports(source):
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            yield from (a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            yield node.module.split(".")[0]


def broker_config_problem(got, want, groups, needs_status):
    """None when the image's broker.json is the commit's plus the build's status_gids, which must name wcos-users."""
    try:
        got, want = _strict_json_loads(got), _strict_json_loads(want)
    except ValueError:
        return "is not valid JSON"
    if not isinstance(got, dict) or not isinstance(want, dict):
        return "is not a JSON object"
    if "status_gids" not in want:
        gids = got.pop("status_gids", None)
        rows = [ln.split(":") for ln in groups.decode("utf-8", "replace").splitlines()]
        users = [int(r[2]) for r in rows if len(r) == 4 and r[0] == "wcos-users" and r[2].isdigit()]
        if gids is None and needs_status:
            return "has no status_gids, so only root can read the security status"
        if gids is not None and (
            not isinstance(gids, list)
            or any(isinstance(x, bool) or not isinstance(x, int) for x in gids)
            or len(users) != 1
            or gids != users
        ):
            return f"has status_gids {gids}, but the image's wcos-users group is {users or 'missing'}"
    return None if got == want else "differs from commit"


def compare(guest, repo, commit, variant):
    """Return (number of files that match, problems, unchecked)."""
    wanted, unchecked = expected_files(repo, commit, variant)
    found, problems, good = guest.read(sorted(wanted) + ["/etc/group"]), [], 0
    groups = found.pop("/etc/group", b"")
    needs_status = b"set_status_gids.py" in git(repo, "show", f"{commit}:{BUILD}")
    for path, src in sorted(wanted.items()):
        if path not in found:
            problems.append(f"missing from image: {path} ({src})")
        elif path == BROKER_CONF:
            # The build adds status_gids here, because the group's number is only known then.
            bad = broker_config_problem(found[path], git(repo, "show", f"{commit}:{src}"), groups, needs_status)
            if bad:
                problems.append(f"{path} {bad} ({src})")
            else:
                good += 1
        elif found[path] != git(repo, "show", f"{commit}:{src}"):
            problems.append(f"differs from commit: {path} ({src})")
        else:
            good += 1
    present = {n for n in guest.ls(BROKER_DIR) if n.endswith(".py")}
    for name in sorted(present):
        if f"{BROKER_DIR}/{name}" not in wanted:
            problems.append(f"not installed by this commit: {BROKER_DIR}/{name}")
    ours = {pathlib.PurePosixPath(p).stem for p in git(repo, "ls-tree", "--name-only", commit, f"{SCANNER}/")
            .decode().splitlines() if p.endswith(".py")}
    for path, data in sorted(guest.read([f"{BROKER_DIR}/{n}" for n in sorted(present)]).items()):
        for mod in sorted(set(sibling_imports(data)) & ours):
            if f"{mod}.py" not in present:
                problems.append(f"broker module not in image: {mod} (imported by {path})")
    return good, problems, unchecked


def unpack(target, tmp):
    _assert_safe_path(target, label="target")
    if target.is_dir():
        return target
    try:
        st = os.lstat(target)
    except OSError as e:
        raise CheckError(f"cannot stat target {target}: {e}") from e
    if not stat.S_ISREG(st.st_mode):
        raise CheckError(f"refusing non-regular target: {_scrub_pii(str(target))}")
    if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
        raise CheckError(f"target has no read permission bits: {_scrub_pii(str(target))}")
    names = target.name
    flag = f"--use-compress-program={tool('zstd')}" if names.endswith(".tar.zst") else "-z"
    if not names.endswith((".tar.zst", ".tar.gz", ".tgz")):
        raise CheckError(f"unsupported target: {target}")
    r = subprocess.run(["tar", flag, "-xf", str(target), "-C", str(tmp)], capture_output=True, text=True)
    if r.returncode:
        raise CheckError(f"cannot unpack {target.name}: {r.stderr.strip()}")
    dirs = [d for d in tmp.iterdir() if (d / "MANIFEST.json").is_file()]
    if len(dirs) != 1:
        raise CheckError(f"{target.name}: expected one bundle directory with a MANIFEST.json")
    return dirs[0]


def check_target(target, repo, override=None):
    target = _assert_safe_path(pathlib.Path(target), label="target")
    repo = _assert_safe_path(pathlib.Path(repo), label="--repo")
    if not repo.is_dir():
        raise CheckError(f"--repo: not a directory ({_scrub_pii(str(repo))})")
    if override is not None:
        override = _validate_commit_ref(override)
    with tempfile.TemporaryDirectory(prefix="wcos-image-contents-") as t:
        tmp = pathlib.Path(t)
        _safe_chmod(tmp, 0o700)
        _assert_writable_dir(tmp / "bundle", label="unpack temp directory")
        (tmp / "bundle").mkdir(mode=0o700)
        bundle = unpack(target, tmp / "bundle")
        try:
            man_text = _read_regular_text(bundle / "MANIFEST.json", MAX_MANIFEST_BYTES, label="MANIFEST.json")
            man = _strict_json_loads(man_text)
            if not isinstance(man, dict):
                raise ValueError("MANIFEST.json is not a JSON object")
            variant, named, image = man["variant"], man["git_commit"], man["packaged_image"]["name"]
        except (OSError, ValueError, KeyError, TypeError) as e:
            raise CheckError(f"{target.name}: unusable MANIFEST.json ({e!r})") from e
        if not isinstance(variant, str) or not variant.strip() or _has_control_chars(variant):
            raise CheckError(f"{target.name}: MANIFEST.json variant is invalid")
        if not override and (not isinstance(named, str) or not re.fullmatch(r"[0-9a-f]{7,40}", named)):
            raise CheckError(f"{target.name}: MANIFEST.json git_commit is not a commit hash: {named!r}")
        if (
            not isinstance(image, str)
            or not image
            or not image.strip()
            or image in (".", "..")
            or "/" in image
            or "\\" in image
            or "\x00" in image
            or _has_control_chars(image)
            or pathlib.PurePath(image).name != image
        ):
            raise CheckError(f"{target.name}: unsafe image name in MANIFEST.json")
        commit = git(repo, "rev-parse", "--verify", f"{override or named}^{{commit}}").decode().strip()
        print(f"=== {target.name}: {variant} image against {commit[:12]} ===", flush=True)
        img_path = _assert_safe_path(bundle / image, label="packaged image")
        try:
            img_st = os.lstat(img_path)
            if not stat.S_ISREG(img_st.st_mode):
                raise CheckError(f"{target.name}: packaged image is not a regular file")
            if (stat.S_IMODE(img_st.st_mode) & 0o444) == 0:
                raise CheckError(f"{target.name}: packaged image has no read permission bits")
        except OSError as e:
            raise CheckError(f"{target.name}: packaged image missing or unreadable ({e})") from e
        raw = tmp / "image.raw"
        r = subprocess.run([tool("qemu-img"), "convert", "-O", "raw", str(bundle / image), str(raw)],
                           capture_output=True, text=True)
        if r.returncode:
            raise CheckError(f"qemu-img convert failed: {r.stderr.strip()}")
        good, problems, unchecked = compare(Guest(raw, tmp), repo, commit, variant)
        if man.get("git_dirty") is not False:
            problems.insert(0, "manifest says the checkout had uncommitted changes")
        for p in problems:
            print(f"  FAIL {p}")
        for u in unchecked:
            print(f"  not checked (not in git): {u}")
        print(f"image-contents: {'FAIL' if problems else 'PASS'} {target.name}: "
              f"{good} files match, {len(problems)} problem(s)")
        return not problems


def main(argv=None):
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Check preview image contents against the manifest's commit")
    ap.add_argument("targets", nargs="+")
    ap.add_argument("--repo", default=str(ROOT))
    ap.add_argument("--commit", help="compare with this commit instead of the manifest's (diagnosis only)")
    args = ap.parse_args(argv)
    try:
        repo_path = _assert_safe_raw_path(args.repo, label="--repo")
        commit_override = _validate_commit_ref(args.commit) if args.commit is not None else None
        target_paths = [_assert_safe_raw_path(t, label="target") for t in args.targets]
        results = [check_target(t, repo_path, commit_override) for t in target_paths]
    except (CheckError, OSError, ValueError) as e:
        print(f"image-contents: ERROR {_scrub_pii(str(e))}", file=sys.stderr)
        return 2
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
