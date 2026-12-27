# SPDX-License-Identifier: MPL-2.0
"""Which font files the committed mockup baselines were made with, and whether this machine has them.

Without them text gets a different width, so every screenshot differs and it looks like a layout bug. The name isn't
enough: Debian's fonts-inter is also called "Inter", but it is another build and made all six screenshots differ."""
import hashlib
import re
import os
import shutil
import stat
import subprocess

# name the mockup asks for -> (family fontconfig must pick for it, SHA-256 of that font file)
# (Arial is what the browser uses for buttons, which do not inherit the page font; DejaVu Sans draws the symbols.)
# Update the hashes together with the baselines.
REQUIRED = {
    "Inter": ("Inter", "0be2399ea925f1f83ff974764761da9860ec50742ed29a5d4c1ffd0c5c7ac3a8"),
    "Arial": ("Arimo", "4ad7cb9f3c49026954eb6a340af040ad8de24d017ecfe94ab43eab6e243c2571"),
    "DejaVu Sans": ("DejaVu Sans", "57f73e11f51999432bf7ab22ce55b6f945d5eca1bf824404cfa9ec2e3718c84e"),
    "monospace": ("DejaVu Sans Mono", "54bf827eb99404e8f430c330ad30f063334f637eba0109b6a18d4f566a8e9dd8"),
}

MAX_FONT_NAME_BYTES = 128
MAX_FONT_PATH_BYTES = 4096
MAX_FONT_FILE_BYTES = 32 * 1024 * 1024
_VIRTUAL_FS_PREFIXES = ("/dev", "/proc", "/sys")


_USER_PATH_RE = re.compile(r"(?:[A-Za-z]:\\Users\\[^\\\s'\":,)]+|[/\\]root(?:[/\\][^\s'\":,;)\]]*|(?![A-Za-z0-9_-]))|[/\\](?:home|Users|run[/\\]media|media|mnt)[/\\][^/\\\s'\":,)]+)", re.IGNORECASE)


def _scrub_pii(text: str) -> str:
    raw = str(text)
    if "%" not in raw and "&" not in raw:
        return _USER_PATH_RE.sub("<user-path>", raw)
    cur = raw
    orig_starts = list(range(len(raw) + 1))
    for _ in range(4):
        if "%" not in cur and "&" not in cur:
            break
        decoded_chars = []
        step_starts = []
        changed = False
        i = 0
        n = len(cur)
        while i < n:
            if cur[i] == "%" and i + 5 < n:
                u6 = cur[i : i + 6].lower()
                if u6 == "%u005c":
                    decoded_chars.append("\\")
                    step_starts.append(i)
                    i += 6
                    changed = True
                    continue
                if u6 == "%u002f":
                    decoded_chars.append("/")
                    step_starts.append(i)
                    i += 6
                    changed = True
                    continue
            if cur[i] == "&":
                e5 = cur[i : i + 5].lower()
                if e5 == "&#92;":
                    decoded_chars.append("\\")
                    step_starts.append(i)
                    i += 5
                    changed = True
                    continue
                if e5 in ("&#47;", "&sol;"):
                    decoded_chars.append("/")
                    step_starts.append(i)
                    i += 5
                    changed = True
                    continue
                e6 = cur[i : i + 6].lower()
                if e6 in ("&#x5c;", "&bsol;"):
                    decoded_chars.append("\\")
                    step_starts.append(i)
                    i += 6
                    changed = True
                    continue
                if e6 == "&#x2f;":
                    decoded_chars.append("/")
                    step_starts.append(i)
                    i += 6
                    changed = True
                    continue
            if i + 2 < n and cur[i] == "%":
                hex_pair = cur[i + 1 : i + 3]
                if all(ch in "0123456789abcdefABCDEF" for ch in hex_pair):
                    byte_val = int(hex_pair, 16)
                    if 0x20 <= byte_val < 0x7F:
                        decoded_chars.append(chr(byte_val))
                        step_starts.append(i)
                        i += 3
                        changed = True
                        continue
            decoded_chars.append(cur[i])
            step_starts.append(i)
            i += 1
        if not changed:
            break
        step_starts.append(n)
        cur = "".join(decoded_chars)
        orig_starts = [orig_starts[idx] for idx in step_starts]
    matches = list(_USER_PATH_RE.finditer(cur))
    if not matches:
        return raw
    out = []
    cursor = 0
    for m in matches:
        o_start = orig_starts[m.start()]
        o_end = orig_starts[m.end()]
        if o_start < cursor:
            continue
        out.append(raw[cursor:o_start])
        out.append("<user-path>")
        cursor = o_end
    out.append(raw[cursor:])
    return "".join(out)


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _is_virtual_fs_path(path: str) -> bool:
    norm = os.path.normpath(path)
    return any(norm == pfx or norm.startswith(pfx + "/") for pfx in _VIRTUAL_FS_PREFIXES)


def _has_symlink_component(path: str) -> bool:
    norm = os.path.normpath(path)
    if norm in ("", "."):
        return False
    cur = "/" if norm.startswith("/") else ""
    parts = [p for p in norm.split("/") if p]
    for idx, part in enumerate(parts):
        cur = os.path.join(cur, part) if cur else part
        try:
            st = os.lstat(cur)
        except NotADirectoryError:
            return True
        except OSError:
            return False
        if stat.S_ISLNK(st.st_mode):
            return True
        if idx < len(parts) - 1 and not stat.S_ISDIR(st.st_mode):
            return True
    return False


def _validate_font_path(path: str) -> str:
    if not isinstance(path, str) or not path or not path.strip():
        raise ValueError("font path must not be empty")
    if len(path.encode("utf-8", errors="surrogateescape")) > MAX_FONT_PATH_BYTES:
        raise ValueError("font path exceeds maximum length")
    if _has_control_chars(path):
        raise ValueError("font path contains forbidden control characters")
    if ".." in path.replace("\\", "/").split("/"):
        raise ValueError("font path must not contain '..' traversal")
    if _is_virtual_fs_path(path):
        raise ValueError("font path must not target /dev, /proc, or /sys")
    if _has_symlink_component(path):
        raise ValueError("font path must not be or traverse a symlink")
    return path


def _sha256_regular_file(path: str, max_bytes: int = MAX_FONT_FILE_BYTES) -> str:
    safe_path = _validate_font_path(path)
    flags = os.O_RDONLY
    for attr in ("O_NOFOLLOW", "O_NONBLOCK", "O_CLOEXEC", "O_NOCTTY"):
        flags |= getattr(os, attr, 0)
    fd = os.open(safe_path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("font path must be a regular file")
        if (st.st_mode & 0o444) == 0:
            raise PermissionError("font file has no read permission bits")
        if st.st_size > max_bytes:
            raise ValueError(f"font file exceeds {max_bytes} bytes")
        h = hashlib.sha256()
        total = 0
        with os.fdopen(fd, "rb", closefd=False) as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(f"font file exceeds {max_bytes} bytes")
                h.update(chunk)
        return h.hexdigest()
    finally:
        os.close(fd)


def fc_match(name):
    """The families and the SHA-256 of the file fontconfig picks for a name."""
    if (
        not isinstance(name, str)
        or not name.strip()
        or len(name.encode("utf-8", errors="surrogateescape")) > MAX_FONT_NAME_BYTES
        or _has_control_chars(name)
        or name.startswith("-")
    ):
        return [""], ""
    try:
        out = subprocess.run(
            ["fc-match", "-f", "%{family}\n%{file}", "--", name],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return [""], ""
    if out.returncode != 0:
        return [""], ""
    families, _, path = out.stdout.partition("\n")
    path = path.rstrip("\r\n")
    try:
        digest = _sha256_regular_file(path)
    except (OSError, ValueError):
        digest = ""
    return [f.strip() for f in families.split(",")], digest


def problem(match=None):
    """None when every font is there, else one line naming each missing or different font."""
    if match is None:
        if not shutil.which("fc-match"):
            return "fc-match (package fontconfig) is not installed, so the fonts cannot be checked"
        match = fc_match
    missing, other = [], []
    for name, (family, digest) in REQUIRED.items():
        got, got_digest = match(name)
        if family not in got:
            missing.append(f"{family} (would use {_scrub_pii(got[0]) if got[0] else 'nothing'})")
        elif got_digest != digest:
            other.append(f"{family} (sha256 {got_digest[:12] or 'unreadable'}, expected {digest[:12]})")
    parts = []
    if missing:
        parts.append("missing fonts the baselines need: " + ", ".join(missing))
    if other:
        parts.append("different font files from the ones the baselines need: " + ", ".join(other))
    return "; ".join(parts) or None
