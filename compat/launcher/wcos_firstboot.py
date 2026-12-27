# SPDX-License-Identifier: MPL-2.0
"""Offline first-boot Wine prefix & .exe/.msi file-association handoff for WCOS.

Used by wcos-open (init-session / .msi preflight) and wcos-run-helper (prefix
integrity and offline guardrails) so fresh user sessions (live ISO or fresh
install) start fail-closed with zero network requests:

- Suppresses Wine-Mono (mscoree), Wine-Gecko (mshtml), and unmanaged
  winemenubuilder.exe desktop spam via prefix registry overrides and offline env.
- Rejects missing, symlinked, read-only, unwritable, or corrupt prefixes with
  structured, actionable diagnostics.
- Installs clean-room .desktop, mimeapps.list, and shared-mime-info XML
  associations for .exe and .msi files routing through wcos-open.
"""

from __future__ import annotations

import errno
import json
import os
import re
import pathlib
import secrets
import shutil
import stat
import subprocess
import tempfile
from typing import Any

# Suppress Wine-Mono (mscoree) and Wine-Gecko (mshtml) auto-download prompts,
# and disable winemenubuilder.exe so WCOS owns .desktop/MIME associations.
OFFLINE_WINEDLLOVERRIDES = "mscoree,mshtml=;winemenubuilder.exe=d"

WINE_REG_MAGIC = b"WINE REGISTRY Version"
MZ_MAGIC = b"MZ"
OLE2_MSI_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"

OFFLINE_MARKER = ".wcos-offline"
COPY_MARK = ".wcos-copying"

DESKTOP_ENTRY_NAME = "wcos-open-windows.desktop"
MIME_PACKAGE_NAME = "wcos-windows-exec.xml"

EXE_MIME_TYPES = (
    "application/vnd.microsoft.portable-executable",
    "application/x-ms-dos-executable",
    "application/x-msdownload",
)
MSI_MIME_TYPES = (
    "application/x-msi",
)
ALL_WINDOWS_MIME_TYPES = EXE_MIME_TYPES + MSI_MIME_TYPES

OFFLINE_USER_REG = (
    "WINE REGISTRY Version 2\n"
    ";; WCOS offline first-boot defaults: suppress Gecko/Mono downloads and winemenubuilder\n"
    "\n"
    "[Software\\Wine\\DllOverrides]\n"
    '"mscoree"=""\n'
    '"mshtml"=""\n'
    '"winemenubuilder.exe"=""\n'
)


class PrefixError(OSError):
    """Structured fail-closed prefix error with machine-readable diagnostic code."""

    def __init__(self, code: str, message: str, err_no: int = errno.EINVAL) -> None:
        super().__init__(err_no, message)
        self.code = code
        self.message = message


def offline_wine_env(home: str, prefix: str, path_env: str = "/usr/bin:/bin") -> dict[str, str]:
    """Return a zero-network Wine environment for offline prefix initialization."""
    return {
        "HOME": home,
        "PATH": path_env,
        "WINEPREFIX": prefix,
        "WINEDLLOVERRIDES": OFFLINE_WINEDLLOVERRIDES,
        "WINEDEBUG": "-all",
        "http_proxy": "",
        "https_proxy": "",
        "HTTP_PROXY": "",
        "HTTPS_PROXY": "",
        "ALL_PROXY": "",
        "no_proxy": "*",
    }


def _check_not_symlink(path: str, label: str) -> os.stat_result | None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise PrefixError("prefix-corrupt", f"cannot stat {label} {_scrub_user_path(path)}: {exc.strerror or exc}", exc.errno or errno.EIO) from exc
    if stat.S_ISLNK(st.st_mode):
        raise PrefixError("prefix-corrupt", f"refusing symlinked {label}: {_scrub_user_path(path)}", errno.ELOOP)
    return st


def _check_writable_dir(path: str, label: str) -> None:
    try:
        stv = os.statvfs(path)
        if isinstance(stv.f_flag, int) and (stv.f_flag & getattr(os, "ST_RDONLY", 1)):
            raise PrefixError("app-data-readonly", f"{label} {_scrub_user_path(path)} is on a read-only filesystem", errno.EROFS)
    except PrefixError:
        raise
    except OSError:
        pass
    st_dir = os.lstat(path)
    if (st_dir.st_mode & 0o222) == 0 or not os.access(path, os.W_OK | os.X_OK):
        raise PrefixError("app-data-unwritable", f"{label} {_scrub_user_path(path)} is not writable", errno.EACCES)


def _validate_reg_file(reg_path: str, label: str) -> None:
    st = _check_not_symlink(reg_path, label)
    if st is None:
        return
    if not stat.S_ISREG(st.st_mode):
        raise PrefixError("prefix-corrupt", f"{label} is not a regular file: {_scrub_user_path(reg_path)}", errno.EINVAL)
    if st.st_size < len(WINE_REG_MAGIC):
        raise PrefixError("prefix-corrupt", f"{label} is empty or truncated ({st.st_size} bytes): {_scrub_user_path(reg_path)}", errno.EINVAL)
    try:
        fd = os.open(reg_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0))
    except OSError as exc:
        raise PrefixError("prefix-corrupt", f"cannot open {label} {_scrub_user_path(reg_path)}: {exc.strerror or exc}", exc.errno or errno.EIO) from exc
    try:
        head = os.read(fd, 64)
    except OSError as exc:
        raise PrefixError("prefix-corrupt", f"cannot read {label} {_scrub_user_path(reg_path)}: {exc.strerror or exc}", exc.errno or errno.EIO) from exc
    finally:
        os.close(fd)
    if not head.startswith(WINE_REG_MAGIC):
        raise PrefixError("prefix-corrupt", f"{label} has corrupt header (expected Wine registry): {_scrub_user_path(reg_path)}", errno.EINVAL)


_USER_PATH_RE = re.compile(
    r"(?:/(?:home|Users|run/media|media|mnt)/[^/\s:\x27\x22\)\]]+|/root(?:[\\/][^\\/\s:\x27\x22\)\]]*)?(?![A-Za-z0-9_-])|[A-Za-z]:[\\/]+Users[\\/]+[^\\/\s:\x27\x22\)\]]+)",
    re.IGNORECASE,
)


def _safe_chmod(path: str | pathlib.Path, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError as exc:
        if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, getattr(errno, "ENOTSUP", errno.EOPNOTSUPP), errno.EINVAL, getattr(errno, "ENOSYS", errno.EOPNOTSUPP)):
            raise



def _scrub_pct_tokens(text: str, scrub_fn) -> str:
    if "%" not in text and "\\" not in text and "&" not in text:
        return text

    def _dec(m):
        tok = m.group(0)
        if "%" not in tok and "\\" not in tok and "&" not in tok:
            return tok
        decoded = tok
        if "%" in tok or "&" in tok:
            for _ in range(3):
                next_dec = decoded
                if "%" in next_dec:
                    next_dec = re.sub(
                        r"%[uU]00([0-9A-Fa-f]{2})",
                        lambda h: chr(int(h.group(1), 16)) if 0x20 <= int(h.group(1), 16) <= 0x7E else h.group(0),
                        next_dec,
                    )
                    next_dec = re.sub(
                        r"%([0-9A-Fa-f]{2})",
                        lambda h: chr(int(h.group(1), 16)) if 0x20 <= int(h.group(1), 16) <= 0x7E else h.group(0),
                        next_dec,
                    )
                if "&" in next_dec:
                    next_dec = re.sub(
                        r"&#(?:(\d{1,7})|[xX]([0-9A-Fa-f]{1,6}));",
                        lambda h: (
                            chr(int(h.group(1), 10) if h.group(1) else int(h.group(2), 16))
                            if 0x20 <= (int(h.group(1), 10) if h.group(1) else int(h.group(2), 16)) <= 0x7E
                            else h.group(0)
                        ),
                        next_dec,
                    )
                    next_dec = re.sub(r"&bsol;", lambda _h: "\\", next_dec, flags=re.IGNORECASE)
                    next_dec = re.sub(r"&sol;", "/", next_dec, flags=re.IGNORECASE)
                if next_dec == decoded:
                    break
                decoded = next_dec
        if decoded != tok:
            scrubbed = scrub_fn(decoded)
            if scrubbed != decoded:
                return scrubbed
        if "\\" in decoded and not (len(decoded) >= 2 and decoded[0].isalpha() and decoded[1] == ":"):
            norm = decoded.replace("\\", "/")
            scrubbed_norm = scrub_fn(norm)
            if scrubbed_norm != norm:
                return scrubbed_norm
        return tok

    return re.sub(r"(?:&#?[A-Za-z0-9]+;|[^\s\"'()\[\]{}<>,;=])+", _dec, text)

def _scrub_user_path_raw(text: object) -> str:
    return _USER_PATH_RE.sub("/<user-dir>", str(text))


def _scrub_user_path(text: object) -> str:
    return _scrub_user_path_raw(_scrub_pct_tokens(str(text), _scrub_user_path_raw))

def _check_not_system_path(path: str | pathlib.Path, label: str) -> None:
    raw = os.fspath(path)
    if not raw or not raw.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise PrefixError("prefix-corrupt", f"refusing empty, whitespace-only, or control-character path for {label}", errno.EINVAL)
    p_obj = pathlib.Path(raw)
    if ".." in p_obj.parts or ".." in raw.replace("\\", "/").split("/"):
        raise PrefixError("prefix-corrupt", f"refusing parent traversal path for {label}: {_scrub_user_path(raw)}", errno.EINVAL)
    for candidate in (raw, re.sub(r"/+", "/", raw), os.path.abspath(raw), str(p_obj.resolve(strict=False))):
        for pref in ("/dev", "/proc", "/sys"):
            if candidate == pref or candidate.startswith(pref + "/"):
                raise PrefixError("prefix-corrupt", f"refusing system path for {label}: {_scrub_user_path(raw)}", errno.EACCES)
    cur = pathlib.Path(os.path.abspath(raw))
    for anc in cur.parents:
        if anc == pathlib.Path(anc.anchor):
            break
        try:
            ast_st = os.lstat(str(anc))
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise PrefixError("prefix-corrupt", f"refusing non-directory ancestor for {label}: {_scrub_user_path(anc)}", errno.ENOTDIR) from exc
        if stat.S_ISLNK(ast_st.st_mode):
            raise PrefixError("prefix-corrupt", f"refusing symlinked ancestor for {label}: {_scrub_user_path(anc)}", errno.ELOOP)
        if not stat.S_ISDIR(ast_st.st_mode):
            raise PrefixError("prefix-corrupt", f"refusing non-directory ancestor for {label}: {_scrub_user_path(anc)}", errno.ENOTDIR)
    try:
        st = os.lstat(raw)
    except FileNotFoundError:
        return
    except NotADirectoryError as exc:
        raise PrefixError("prefix-corrupt", f"refusing non-directory ancestor for {label}: {_scrub_user_path(raw)}", errno.ENOTDIR) from exc
    if stat.S_ISLNK(st.st_mode):
        raise PrefixError("prefix-corrupt", f"refusing symlink for {label}: {_scrub_user_path(raw)}", errno.ELOOP)
    if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
        raise PrefixError("prefix-corrupt", f"refusing special file for {label}: {_scrub_user_path(raw)}", errno.EINVAL)
    if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
        raise PrefixError("prefix-corrupt", f"refusing special file for {label}: {_scrub_user_path(raw)}", errno.EINVAL)


def _read_regular_text_bounded(path: str | pathlib.Path, max_bytes: int, label: str) -> str:
    _check_not_system_path(path, label)
    p_obj = pathlib.Path(path)
    if p_obj.is_symlink():
        raise PrefixError("prefix-corrupt", f"refusing symlinked {label}: {_scrub_user_path(path)}", errno.ELOOP)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0)
    try:
        fd = os.open(os.fspath(path), flags)
    except OSError as exc:
        raise PrefixError("prefix-corrupt", f"cannot open {label}: {exc.strerror or exc}", exc.errno or errno.EIO) from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PrefixError("prefix-corrupt", f"{label} is not a regular file: {_scrub_user_path(path)}", errno.EINVAL)
        if (st.st_mode & 0o444) == 0:
            raise PrefixError("prefix-corrupt", f"{label} is unreadable: {_scrub_user_path(path)}", errno.EACCES)
        if st.st_size > max_bytes:
            raise PrefixError("prefix-corrupt", f"{label} exceeds size limit: {_scrub_user_path(path)}", errno.EFBIG)
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise PrefixError("prefix-corrupt", f"{label} exceeds size limit: {_scrub_user_path(path)}", errno.EFBIG)
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8", errors="replace")
    finally:
        os.close(fd)


def validate_prefix_dir(home: str | None, prefix: str) -> None:
    """Fail closed if home or prefix is missing, symlinked, read-only, unwritable, or corrupt."""
    _check_not_system_path(prefix, "Wine prefix")
    if home:
        _check_not_system_path(home, "app data home")
        hst = _check_not_symlink(home, "app data home")
        if hst is None:
            raise PrefixError("app-data-missing", f"app data folder {_scrub_user_path(home)} is missing or not mounted", errno.ENOENT)
        if not stat.S_ISDIR(hst.st_mode):
            raise PrefixError("app-data-missing", f"app data path {_scrub_user_path(home)} is not a directory", errno.ENOTDIR)

    parent = os.path.dirname(os.path.normpath(prefix))
    if parent and parent != home:
        pst = _check_not_symlink(parent, "prefix parent")
        if pst is not None and not stat.S_ISDIR(pst.st_mode):
            raise PrefixError("prefix-corrupt", f"prefix parent {_scrub_user_path(parent)} is not a directory", errno.ENOTDIR)

    pref_st = _check_not_symlink(prefix, "Wine prefix")
    if pref_st is not None:
        if not stat.S_ISDIR(pref_st.st_mode):
            raise PrefixError("prefix-corrupt", f"Wine prefix path {_scrub_user_path(prefix)} is not a directory", errno.ENOTDIR)
        _check_writable_dir(prefix, "Wine prefix")
        dd_st = _check_not_symlink(os.path.join(prefix, "dosdevices"), "dosdevices")
        if dd_st is not None and not stat.S_ISDIR(dd_st.st_mode):
            raise PrefixError("prefix-corrupt", f"dosdevices is not a directory in {prefix}", errno.ENOTDIR)
        dc_st = _check_not_symlink(os.path.join(prefix, "drive_c"), "drive_c")
        if dc_st is not None and not stat.S_ISDIR(dc_st.st_mode):
            raise PrefixError("prefix-corrupt", f"drive_c is not a directory in {prefix}", errno.ENOTDIR)
        _validate_reg_file(os.path.join(prefix, "system.reg"), "system.reg")
        _validate_reg_file(os.path.join(prefix, "user.reg"), "user.reg")
    else:
        check_target = parent if (parent and os.path.isdir(parent)) else home
        if check_target:
            _check_writable_dir(check_target, "app data folder")


def _atomic_write_text(dest: pathlib.Path, content: str, mode: int = 0o600) -> None:
    _check_not_system_path(dest, "output file")
    if dest.is_symlink():
        raise PrefixError("prefix-corrupt", f"refusing to overwrite symlink: {dest}", errno.ELOOP)
    if dest.exists() and dest.is_dir():
        raise PrefixError("prefix-corrupt", f"refusing directory target: {dest}", errno.EISDIR)
    if dest.parent.is_symlink():
        raise PrefixError("prefix-corrupt", f"refusing symlinked parent directory: {dest.parent}", errno.ELOOP)
    existing_anc = None
    for cand in (dest.parent, *dest.parent.parents):
        if cand.exists():
            existing_anc = cand
            break
    if existing_anc is not None:
        try:
            stv = os.statvfs(str(existing_anc))
        except OSError:
            stv = None
        if stv is not None and isinstance(stv.f_flag, int) and (stv.f_flag & getattr(os, "ST_RDONLY", 1)):
            raise PrefixError("read-only", f"output directory is read-only: {_scrub_user_path(existing_anc)}", errno.EROFS)
        st_anc = os.lstat(str(existing_anc))
        if stat.S_ISLNK(st_anc.st_mode):
            raise PrefixError("prefix-corrupt", f"output directory ancestor is a symlink: {_scrub_user_path(existing_anc)}", errno.ELOOP)
        if (st_anc.st_mode & 0o222) == 0 or not os.access(str(existing_anc), os.W_OK | os.X_OK):
            raise PrefixError("read-only", f"output directory is not writable: {_scrub_user_path(existing_anc)}", errno.EACCES)
    dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp_name = str(dest.parent / f".wcos-tmp-{os.getpid()}-{secrets.token_hex(6)}")
    fd = os.open(
        tmp_name,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0),
        mode,
    )
    try:
        try:
            os.fchmod(fd, mode)
        except OSError as exc:
            if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL):
                raise
        view = memoryview(content.encode("utf-8"))
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short write")
            view = view[written:]
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, dest)
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def write_offline_guardrails(prefix: str) -> dict[str, Any]:
    """Write offline Wine registry defaults (if user.reg absent) and .wcos-offline metadata."""
    pref = pathlib.Path(prefix)
    user_reg = pref / "user.reg"
    wrote_user_reg = False
    if not user_reg.exists() and not user_reg.is_symlink():
        _atomic_write_text(user_reg, OFFLINE_USER_REG, mode=0o600)
        wrote_user_reg = True
    marker_data = {
        "schema": "wcos-offline-prefix-v1",
        "network_downloads": False,
        "winedlloverrides": OFFLINE_WINEDLLOVERRIDES,
        "suppressed": ["mscoree", "mshtml", "winemenubuilder.exe"],
    }
    _atomic_write_text(pref / OFFLINE_MARKER, json.dumps(marker_data, indent=2, allow_nan=False) + "\n", mode=0o600)
    return {"wrote_user_reg": wrote_user_reg, "marker": str(pref / OFFLINE_MARKER), "winedlloverrides": OFFLINE_WINEDLLOVERRIDES}


def _template_matches_wine(template_dir: str, wine_bin: str | None) -> bool:
    if not template_dir or not os.path.isdir(template_dir):
        return False
    ver_file = os.path.join(template_dir, ".wcos-template-version")
    reg_file = os.path.join(template_dir, "system.reg")
    if not os.path.isfile(ver_file) or not os.path.isfile(reg_file):
        return False
    try:
        tpl_ver = _read_regular_text_bounded(ver_file, 4096, "template version").strip()
    except (OSError, PrefixError):
        return False
    if not tpl_ver:
        return False
    if not wine_bin:
        return False
    try:
        proc = subprocess.run([wine_bin, "--version"], capture_output=True, text=True, timeout=5, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0 and proc.stdout.strip() == tpl_ver


def init_offline_prefix(
    home: str | None,
    prefix: str,
    template_dir: str | None = None,
    wine_bin: str | None = None,
) -> dict[str, Any]:
    """Initialize or verify a per-user Wine prefix completely offline, fail-closed."""
    validate_prefix_dir(home, prefix)
    sys_reg = os.path.join(prefix, "system.reg")
    if os.path.isfile(sys_reg):
        guard = write_offline_guardrails(prefix)
        return {"mode": "existing", "prefix": prefix, "offline": guard}

    parent = os.path.dirname(os.path.normpath(prefix))
    if parent:
        os.makedirs(parent, mode=0o700, exist_ok=True)

    # Recover from an interrupted copy if present
    mark = os.path.join(prefix, COPY_MARK)
    if os.path.lexists(mark):
        for name in os.listdir(prefix):
            p = os.path.join(prefix, name)
            if os.path.isdir(p) and not os.path.islink(p):
                shutil.rmtree(p)
            else:
                os.unlink(p)

    if template_dir and _template_matches_wine(template_dir, wine_bin):
        os.makedirs(prefix, mode=0o700, exist_ok=True)
        _safe_chmod(prefix, 0o700)
        _atomic_write_text(pathlib.Path(mark), "copying\n", mode=0o600)
        try:
            shutil.copytree(
                template_dir,
                prefix,
                symlinks=True,
                dirs_exist_ok=True,
                ignore=shutil.ignore_patterns("system.reg", ".wcos-template-version"),
            )
            shutil.copyfile(os.path.join(template_dir, "system.reg"), sys_reg)
            _safe_chmod(sys_reg, 0o600)
            os.unlink(mark)
        except BaseException:
            if os.path.exists(sys_reg):
                try:
                    os.unlink(sys_reg)
                except OSError:
                    pass
            raise
        validate_prefix_dir(home, prefix)
        guard = write_offline_guardrails(prefix)
        return {"mode": "template", "prefix": prefix, "offline": guard}

    # Clean offline skeleton (zero network requests)
    if not os.path.isdir(prefix):
        os.mkdir(prefix, 0o700)
    _safe_chmod(prefix, 0o700)
    dd = os.path.join(prefix, "dosdevices")
    dc = os.path.join(prefix, "drive_c")
    if not os.path.lexists(dc):
        os.mkdir(dc, 0o700)
    if not os.path.lexists(dd):
        os.mkdir(dd, 0o700)
        os.symlink("../drive_c", os.path.join(dd, "c:"))
        os.symlink("/", os.path.join(dd, "z:"))
    guard = write_offline_guardrails(prefix)
    return {"mode": "skeleton", "prefix": prefix, "offline": guard}


def _check_safe_xdg_dir(xdg_data_home: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path]:
    raw = str(xdg_data_home)
    if not raw or not os.path.isabs(raw) or ".." in xdg_data_home.parts:
        raise ValueError("XDG_DATA_HOME must be an absolute path without '..'")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ValueError("XDG_DATA_HOME contains control characters")
    try:
        _check_not_system_path(xdg_data_home, "XDG_DATA_HOME")
    except PrefixError as exc:
        raise ValueError(exc.message) from exc
    for p in (xdg_data_home, xdg_data_home / "applications", xdg_data_home / "mime", xdg_data_home / "mime" / "packages"):
        if p.is_symlink():
            raise ValueError(f"refusing symlinked XDG directory: {p}")
    if xdg_data_home.exists() and not xdg_data_home.is_dir():
        raise ValueError(f"XDG_DATA_HOME is not a directory: {xdg_data_home}")
    apps_dir = xdg_data_home / "applications"
    mimeapps = apps_dir / "mimeapps.list"
    mime_pkg_dir = xdg_data_home / "mime" / "packages"
    if mimeapps.is_symlink():
        raise ValueError(f"refusing symlinked mimeapps.list: {mimeapps}")
    check_dir = apps_dir
    while not check_dir.is_dir() and check_dir != check_dir.parent:
        check_dir = check_dir.parent
    if check_dir.is_dir():
        _check_writable_dir(str(check_dir), "XDG_DATA_HOME")
    return apps_dir, mimeapps, mime_pkg_dir


def _update_mimeapps(mimeapps_path: pathlib.Path, desktop_name: str, mime_types: tuple[str, ...]) -> None:
    sections: dict[str, list[tuple[str, str]]] = {}
    order: list[str] = []
    cur: str | None = None
    if mimeapps_path.exists():
        if not mimeapps_path.is_file():
            raise PrefixError("mimeapps-corrupt", f"mimeapps.list is not a regular file: {_scrub_user_path(mimeapps_path)}", errno.EINVAL)
        for line in _read_regular_text_bounded(mimeapps_path, 1024 * 1024, "mimeapps.list").splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if s.startswith("[") and s.endswith("]"):
                cur = s[1:-1]
                if cur not in sections:
                    sections[cur] = []
                    order.append(cur)
            elif "=" in s and cur is not None:
                k, v = s.split("=", 1)
                sections[cur].append((k.strip(), v.strip()))

    for sec in ("Default Applications", "Added Associations"):
        if sec not in sections:
            sections[sec] = []
            order.append(sec)
        existing = {k: v for k, v in sections[sec]}
        for mt in mime_types:
            if sec == "Default Applications":
                existing[mt] = desktop_name
            else:
                vals = [x for x in existing.get(mt, "").split(";") if x]
                if desktop_name not in vals:
                    vals.insert(0, desktop_name)
                existing[mt] = ";".join(vals) + ";"
        sections[sec] = list(existing.items())

    out_lines: list[str] = []
    for sec in order:
        out_lines.append(f"[{sec}]")
        for k, v in sections[sec]:
            out_lines.append(f"{k}={v}")
        out_lines.append("")
    _atomic_write_text(mimeapps_path, "\n".join(out_lines), mode=0o644)


def install_file_associations(
    xdg_data_home: pathlib.Path,
    wcos_open_bin: str = "/usr/bin/wcos-open",
) -> dict[str, Any]:
    """Install clean-room .exe/.msi desktop entry, mimeapps.list, and MIME XML in XDG_DATA_HOME."""
    if not isinstance(wcos_open_bin, str) or not wcos_open_bin.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in wcos_open_bin):
        raise ValueError("wcos_open_bin must be a non-empty string without control characters")
    apps_dir, mimeapps, mime_pkg_dir = _check_safe_xdg_dir(xdg_data_home)
    probe_xdg = xdg_data_home
    while not probe_xdg.exists() and probe_xdg != probe_xdg.parent:
        probe_xdg = probe_xdg.parent
    if probe_xdg.exists():
        try:
            stv_xdg = os.statvfs(str(probe_xdg))
            if isinstance(stv_xdg.f_flag, int) and (stv_xdg.f_flag & getattr(os, "ST_RDONLY", 1)):
                raise PermissionError(errno.EROFS, "XDG_DATA_HOME is read-only", _scrub_user_path(probe_xdg))
        except OSError as exc:
            if exc.errno == errno.EROFS:
                raise
        st_xdg = os.lstat(str(probe_xdg))
        if stat.S_ISLNK(st_xdg.st_mode):
            raise ValueError(f"XDG_DATA_HOME ancestor is a symlink: {_scrub_user_path(probe_xdg)}")
        if (st_xdg.st_mode & 0o222) == 0 or not os.access(str(probe_xdg), os.W_OK | os.X_OK):
            raise PermissionError(errno.EACCES, "XDG_DATA_HOME is not writable", _scrub_user_path(probe_xdg))
    apps_dir.mkdir(parents=True, exist_ok=True)
    mime_pkg_dir.mkdir(parents=True, exist_ok=True)

    desktop_path = apps_dir / DESKTOP_ENTRY_NAME
    desktop_content = (
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Version=1.5\n"
        "Name=WCOS Windows App Launcher\n"
        "Comment=Run Windows executables through the WCOS compatibility and security launcher\n"
        f"Exec={wcos_open_bin} start %f\n"
        "Terminal=false\n"
        "NoDisplay=true\n"
        f"MimeType={';'.join(ALL_WINDOWS_MIME_TYPES)};\n"
        "Categories=System;\n"
    )
    _atomic_write_text(desktop_path, desktop_content, mode=0o644)
    _update_mimeapps(mimeapps, DESKTOP_ENTRY_NAME, ALL_WINDOWS_MIME_TYPES)

    mime_xml_path = mime_pkg_dir / MIME_PACKAGE_NAME
    mime_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<mime-info xmlns="http://www.freedesktop.org/standards/shared-mime-info">\n'
        '  <mime-type type="application/vnd.microsoft.portable-executable">\n'
        "    <comment>Windows executable</comment>\n"
        '    <glob pattern="*.exe"/>\n'
        "  </mime-type>\n"
        '  <mime-type type="application/x-msi">\n'
        "    <comment>Windows Installer package</comment>\n"
        '    <glob pattern="*.msi"/>\n'
        "  </mime-type>\n"
        "</mime-info>\n"
    )
    _atomic_write_text(mime_xml_path, mime_xml, mode=0o644)

    return {
        "desktop_file": str(desktop_path),
        "mimeapps": str(mimeapps),
        "mime_package": str(mime_xml_path),
        "mime_types": list(ALL_WINDOWS_MIME_TYPES),
    }


def classify_windows_target(path: str) -> dict[str, Any]:
    try:
        _check_not_system_path(path, "target")
    except PrefixError as exc:
        return {"kind": "invalid", "supported": False, "code": "unsafe-path", "message": exc.message}
    """Fail-closed preflight classification for .exe vs .msi vs corrupt/invalid targets."""
    sp = _scrub_user_path(path)
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return {"kind": "invalid", "supported": False, "code": "missing", "message": f"Target file not found: {sp}"}
    except OSError as exc:
        return {"kind": "invalid", "supported": False, "code": "unreadable", "message": f"Cannot access target {sp}: {exc.strerror or exc}"}

    if stat.S_ISLNK(st.st_mode):
        return {"kind": "invalid", "supported": False, "code": "symlink", "message": f"Refusing symlink target: {sp}"}
    if not stat.S_ISREG(st.st_mode):
        return {"kind": "invalid", "supported": False, "code": "not-regular", "message": f"Target is not a regular file: {sp}"}
    if (st.st_mode & 0o444) == 0:
        return {"kind": "invalid", "supported": False, "code": "unreadable", "message": f"Target file is unreadable (mode 0000): {sp}"}
    if st.st_size < 2:
        return {"kind": "invalid", "supported": False, "code": "empty", "message": f"Target file is empty or truncated: {sp}"}

    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0))
        try:
            head = os.read(fd, 8)
        finally:
            os.close(fd)
    except OSError as exc:
        return {"kind": "invalid", "supported": False, "code": "unreadable", "message": f"Cannot read target {sp}: {exc.strerror or exc}"}

    lower = os.path.basename(path).casefold()
    if lower.endswith(".msi") or head.startswith(OLE2_MSI_MAGIC):
        return {
            "kind": "msi",
            "supported": False,
            "code": "msi-unsupported",
            "message": "Windows Installer (.msi) packages are not supported yet; WCOS refuses .msi files until package-level scanning is enabled.",
        }
    if head.startswith(MZ_MAGIC):
        return {"kind": "exe", "supported": True, "code": "ok", "message": "Valid MZ/PE executable"}
    return {
        "kind": "other",
        "supported": False,
        "code": "not-mz",
        "message": f"File is not a Windows PE/MZ executable: {os.path.basename(path)}",
    }
