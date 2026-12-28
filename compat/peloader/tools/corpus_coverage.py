#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Per-app PE coverage report for the pinned app corpus (compat/apps/corpus.toml).

Runs 'wcos-peload --coverage --json' on every corpus executable that is present in the (git-ignored)
fetch locations and summarises imports, delay imports, exports, TLS, imported DLLs, and top Win32
APIs. Apps whose files are absent are listed as skipped, never failed. Binaries are never modified
or committed.

  corpus_coverage.py [--peload BIN] [--work DIR] [--corpus TOML] [--json] [--report]
                     [--all-images] [--out FILE] [--write] [--check]

--all-images also walks every .exe/.dll inside bundle folders (plugins, helper DLLs) and records
their parse status on the bundle row.
--report renders the full deterministic Markdown report (docs/compat/PE_COVERAGE_REPORT.md).
--write writes --report --all-images to docs/compat/PE_COVERAGE_REPORT.md (or --out).
--check compares docs/compat/PE_COVERAGE_REPORT.md (or --out) against the generated report and
exits 1 with a unified diff if stale (returns 77 SKIP if no corpus binaries are fetched).
"""
import errno
import re

_USER_PATH_RE = re.compile(
    r"(?:/(?:home|Users|run/media|media|mnt)/[^/\s:\x27\x22\)\]]+|/root(?:[\\/][^\\/\s:\x27\x22\)\]]*)?(?![A-Za-z0-9_-])|[A-Za-z]:[\\/]+Users[\\/]+[^\\/\s:\x27\x22\)\]]+)",
    re.IGNORECASE,
)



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
    return _USER_PATH_RE.sub("<user-path>", str(text))
import argparse, difflib, hashlib, json, os, subprocess, sys
import pathlib
import shutil
import secrets
import stat
import tempfile
import tomllib

def _scrub_user_path(text: object) -> str:
    return _scrub_user_path_raw(_scrub_pct_tokens(str(text), _scrub_user_path_raw))

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
DEFAULT_REPORT = os.path.join(ROOT, "docs/compat/PE_COVERAGE_REPORT.md")
DEFAULT_CORPUS = os.path.join(ROOT, "compat/apps/corpus.toml")


def _reject_json_constant(token):
    raise ValueError(f"disallowed JSON constant: {token}")


def _strict_json_pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _loads_strict_json(text):
    return json.loads(text, object_pairs_hook=_strict_json_pairs, parse_constant=_reject_json_constant)


def run(peload, path):
    p = subprocess.run([peload, "--coverage", "--json", path], capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        try:
            return None, _loads_strict_json(p.stdout).get("error", "unparsable")
        except Exception:
            return None, "exit %d" % p.returncode
    return _loads_strict_json(p.stdout), None


_FORBIDDEN_SYS_PREFIXES = ("/dev", "/proc", "/sys")
_MAX_TEXT_BYTES = 4 * 1024 * 1024


def _assert_safe_path(path, label="path"):
    raw = os.fspath(path)
    if not raw or not raw.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ValueError(f"{label}: refusing empty, whitespace-only, or control-character path")
    p = pathlib.Path(raw)
    if ".." in p.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"{label}: refusing parent traversal {_scrub_user_path(raw)}")
    norm_raw = re.sub(r"/+", "/", raw.replace("\\", "/"))
    for cand in (raw, norm_raw, os.path.abspath(raw), str(p.resolve(strict=False))):
        for pref in _FORBIDDEN_SYS_PREFIXES:
            if cand == pref or cand.startswith(pref + "/"):
                raise ValueError(f"{label}: refusing system path {_scrub_user_path(raw)}")
    cur = pathlib.Path(os.path.abspath(raw))
    for anc in cur.parents:
        if anc == pathlib.Path(anc.anchor):
            break
        try:
            ast_st = os.lstat(str(anc))
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"{label}: refusing non-directory ancestor {_scrub_user_path(anc)}") from exc
        if stat.S_ISLNK(ast_st.st_mode):
            raise ValueError(f"{label}: refusing symlinked ancestor {_scrub_user_path(anc)}")
        if not stat.S_ISDIR(ast_st.st_mode):
            raise ValueError(f"{label}: refusing non-directory ancestor {_scrub_user_path(anc)}")
    try:
        st = os.lstat(raw)
    except FileNotFoundError:
        return p
    except NotADirectoryError as exc:
        raise ValueError(f"{label}: refusing non-directory ancestor {_scrub_user_path(raw)}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"{label}: refusing symlink {_scrub_user_path(raw)}")
    if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
        raise ValueError(f"{label}: refusing special file {_scrub_user_path(raw)}")
    return p


def _read_regular_bytes(path, label, max_bytes=_MAX_TEXT_BYTES):
    p = _assert_safe_path(path, label)
    pre_st = os.lstat(str(p))
    if stat.S_ISLNK(pre_st.st_mode) or not stat.S_ISREG(pre_st.st_mode):
        raise ValueError(f"{label}: refusing non-regular file {_scrub_user_path(path)}")
    if (pre_st.st_mode & 0o444) == 0:
        raise ValueError(f"{label}: refusing unreadable file (mode 0000) {_scrub_user_path(path)}")
    fd = os.open(
        str(p),
        os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0),
    )
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label}: refusing non-regular file {_scrub_user_path(path)}")
        if (st.st_mode & 0o444) == 0:
            raise ValueError(f"{label}: refusing unreadable file (mode 0000) {_scrub_user_path(path)}")
        if st.st_size > max_bytes:
            raise ValueError(f"{label}: exceeds {max_bytes} byte limit")
        raw = os.read(fd, max_bytes + 1)
    finally:
        os.close(fd)
    if len(raw) > max_bytes:
        raise ValueError(f"{label}: exceeds {max_bytes} byte limit")
    return raw


def _atomic_write_text(path, text, mode=0o644):
    p = _assert_safe_path(path, "output")
    if p.exists() and p.is_dir():
        raise ValueError(f"output: path is a directory {_scrub_user_path(path)}")
    existing_anc = None
    for cand in (p.parent, *p.parent.parents):
        if cand.exists():
            existing_anc = cand
            break
    if existing_anc is not None:
        fl = None
        try:
            fl = getattr(os.statvfs(str(existing_anc)), "f_flag", None)
        except OSError:
            fl = None
        if isinstance(fl, int) and (fl & getattr(os, "ST_RDONLY", 1)):
            raise PermissionError(errno.EROFS, "output directory is read-only", _scrub_user_path(existing_anc))
        st_par = os.lstat(str(existing_anc))
        if (st_par.st_mode & 0o222) == 0 or not os.access(str(existing_anc), os.W_OK | os.X_OK):
            raise PermissionError(errno.EACCES, "output directory is not writable", _scrub_user_path(existing_anc))
    if not p.parent.exists():
        p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp_name = str(p.parent / f".{p.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp")
    fd = os.open(
        tmp_name,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0),
        mode,
    )
    try:
        try:
            os.fchmod(fd, mode)
        except OSError as exc:
            if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL, errno.ENOSYS):
                raise
        view = memoryview(text.encode("utf-8"))
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short write")
            view = view[written:]
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, str(p))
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


def sha256(path):
    p = _assert_safe_path(path, "binary")
    pre_st = os.lstat(str(p))
    if stat.S_ISLNK(pre_st.st_mode) or not stat.S_ISREG(pre_st.st_mode):
        raise ValueError(f"binary: refusing non-regular file {_scrub_user_path(path)}")
    if (pre_st.st_mode & 0o444) == 0:
        raise ValueError(f"binary: refusing unreadable file (mode 0000) {_scrub_user_path(path)}")
    h = hashlib.sha256()
    fd = os.open(
        str(p),
        os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0),
    )
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"binary: refusing non-regular file {_scrub_user_path(path)}")
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            h.update(chunk)
    finally:
        os.close(fd)
    return h.hexdigest()


def summarise(rep):
    dlls = {}
    delay_dlls = {}
    apis = {}
    for d in rep["imports"]["dlls"]:
        dname = d["name"].lower()
        dlls[dname] = dlls.get(dname, 0) + len(d["functions"])
        for fn in d["functions"]:
            fname = fn.get("name") or ("#%d" % fn.get("ordinal", 0))
            key = "%s!%s" % (dname, fname)
            apis[key] = bool(fn.get("implemented"))
    for d in rep.get("delay_imports", {}).get("dlls", []):
        dname = d["name"].lower()
        delay_dlls[dname] = delay_dlls.get(dname, 0) + len(d["functions"])
        for fn in d["functions"]:
            fname = fn.get("name") or ("#%d" % fn.get("ordinal", 0))
            key = "%s!%s" % (dname, fname)
            apis.setdefault(key, bool(fn.get("implemented")))
    c = rep["coverage"]
    errs = [k for k in ("imports", "delay_imports", "exports", "tls") if rep[k].get("error")]
    return {
        "format": rep["format"], "subsystem": rep["subsystem"], "is_dll": rep["is_dll"],
        "imports": c["total"], "implemented": c["implemented"], "percent": c["percent"],
        "delay_imports": rep["delay_imports"]["total"], "delay_implemented": c["delay_implemented"],
        "exports": rep["exports"]["total"], "forwarders": sum(1 for f in rep["exports"]["functions"] if f["forwarder"]),
        "tls_callbacks": len(rep["tls"].get("callbacks", [])) if rep["tls"]["present"] else None,
        "dlls": dlls, "delay_dlls": delay_dlls, "errors": errs,
    }, apis


def collect(peload, work_dir, corpus_path, all_images=False):
    corpus = tomllib.loads(_read_regular_bytes(corpus_path, "corpus.toml").decode("utf-8"))
    rows = []
    dll_stats = {}  # dll -> {apps: set, imports: int, delay_imports: int}
    api_stats = {}  # dll!fn -> {apps: set, implemented: bool}

    entries = [(e["id"], e["name"], os.path.join(work_dir, "apps", e["file"]), e["file"], None) for e in corpus.get("app", [])]
    entries += [(e["id"], e["name"], os.path.join(work_dir, "app-cache", "appdirs", e["install_dir"], e["exe"]), e["exe"],
                 os.path.join(work_dir, "app-cache", "appdirs", e["install_dir"])) for e in corpus.get("bundle", [])]
    entries += [(e.get("id", e["file"]), e.get("name", e["file"]), os.path.join(work_dir, "apps", e["file"]), e["file"], None)
                for e in corpus.get("helper", [])]

    for eid, name, path, fname, folder in entries:
        row = {"id": eid, "app": name, "file": fname}
        if not os.path.lexists(path):
            row["status"] = "skipped (file not fetched)"
            rows.append(row)
            continue
        _assert_safe_path(path, "binary")
        row["sha256"] = sha256(path)
        rep, err = run(peload, path)
        if rep is None:
            row["status"] = "parse error: " + err
            rows.append(row)
            continue
        row["status"] = "ok"
        s, apis = summarise(rep)
        row.update(s)
        for dname, cnt in s["dlls"].items():
            st = dll_stats.setdefault(dname, {"apps": set(), "imports": 0, "delay_imports": 0})
            st["apps"].add(eid)
            st["imports"] += cnt
        for dname, cnt in s["delay_dlls"].items():
            st = dll_stats.setdefault(dname, {"apps": set(), "imports": 0, "delay_imports": 0})
            st["apps"].add(eid)
            st["delay_imports"] += cnt
        for key, impl in apis.items():
            st = api_stats.setdefault(key, {"apps": set(), "implemented": impl})
            st["apps"].add(eid)
            st["implemented"] = st["implemented"] or impl
        if folder and all_images:
            extra = []
            for dp, _, fs in os.walk(folder):
                for fn in sorted(fs):
                    if fn.lower().endswith((".dll", ".exe")) and os.path.join(dp, fn) != path:
                        r2, e2 = run(peload, os.path.join(dp, fn))
                        extra.append({"file": os.path.relpath(os.path.join(dp, fn), folder), "error": e2,
                                      **({} if r2 is None else {k: v for k, v in summarise(r2)[0].items()
                                                                if k not in ("dlls", "delay_dlls")})})
            row["other_images"] = extra
        rows.append(row)

    ok_rows = [r for r in rows if r["status"] == "ok"]
    top_dlls = sorted(
        [{"dll": d, "apps": len(v["apps"]), "imports": v["imports"], "delay_imports": v["delay_imports"]}
         for d, v in dll_stats.items()],
        key=lambda x: (-x["apps"], -(x["imports"] + x["delay_imports"]), x["dll"]),
    )
    top_apis = sorted(
        [{"api": k, "apps": len(v["apps"]), "implemented": v["implemented"]}
         for k, v in api_stats.items()],
        key=lambda x: (-x["apps"], x["api"]),
    )
    summary = {
        "total_entries": len(rows),
        "parsed": len(ok_rows),
        "skipped": sum(1 for r in rows if r["status"].startswith("skipped")),
        "parse_errors": sum(1 for r in rows if r["status"].startswith("parse error")),
        "total_imports": sum(r["imports"] for r in ok_rows),
        "total_implemented": sum(r["implemented"] for r in ok_rows),
        "total_delay_imports": sum(r["delay_imports"] for r in ok_rows),
        "total_delay_implemented": sum(r["delay_implemented"] for r in ok_rows),
        "unique_dlls": len(dll_stats),
        "unique_apis": len(api_stats),
        "unique_apis_implemented": sum(1 for v in api_stats.values() if v["implemented"]),
        "dlls": top_dlls,
        "top_apis": top_apis[:30],
    }
    return rows, summary


def render_table(rows):
    lines = ["| id | app | file | fmt | imports impl/total | delay | exports | tls cb | errors |",
             "|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        if r["status"] != "ok":
            lines.append("| `%s` | %s | %s | - | %s | | | | |" % (r["id"], r["app"], r["file"], r["status"]))
            continue
        lines.append("| `%s` | %s | %s | %s | %d/%d (%s%%) | %d | %d | %s | %s |" % (
            r["id"], r["app"], r["file"], r["format"], r["implemented"], r["imports"], r["percent"],
            r["delay_imports"], r["exports"],
            "-" if r["tls_callbacks"] is None else r["tls_callbacks"], ",".join(r["errors"]) or "none"))
    return "\n".join(lines) + "\n"


def render_report(rows, summary):
    lines = [
        "# PE coverage report for the pinned app corpus",
        "<!-- SPDX-License-Identifier: MPL-2.0 -->",
        "",
        "Generated by `compat/peloader/tools/corpus_coverage.py` (clean-room parser `wcos-peload`, see",
        "`compat/peloader/README.md`) from the binaries pinned in `compat/apps/corpus.toml`. Regenerate with:",
        "",
        "```sh",
        "make -C compat/peloader && python3 compat/peloader/tools/corpus_coverage.py --write",
        "```",
        "",
        "This is a static report of what each binary asks of the platform. \"implemented\" counts imports",
        "that the 387-function M0 shim in `wcos-peload` resolves; it is not a measure of what runs under Wine.",
        "The apps themselves are verified by the Wine guest checks (`kernel/boot/guest/wcos-wine-tests.sh`",
        "and `docs/compat/COMPATIBILITY_STATUS.md`).",
        "The ten `wininet.dll` shims are fail-closed: every call returns failure with error 12163 (disconnected).",
        "The eight shims for `comdlg32.dll`, `userenv.dll`, `powrprof.dll`, `virtdisk.dll` and `mpr.dll` are also fail-closed: every call fails as unsupported.",
        "The seven shims for `QISearch`, `urlmon.dll` and `uiautomationcore.dll` are also fail-closed: every call fails without returning an object or sending an event.",
        "The fifteen `gdiplus.dll` lifecycle and cleanup shims are also fail-closed: every call fails without allocating, freeing or drawing.",
        "The twenty-two `gdiplus.dll` creation and cloning shims are also fail-closed: every call fails and returns no object.",
        "The twenty `gdiplus.dll` query shims are also fail-closed: every call fails and returns no data or object.",
        "The twenty `gdiplus.dll` state shims are also fail-closed: every call fails and changes no object.",
        "The ten `gdiplus.dll` transform shims are also fail-closed: every call fails and changes no object.",
        "The ten `gdiplus.dll` image and text shims are also fail-closed: every call fails and returns no object or data.",
        "The eleven `gdiplus.dll` drawing shims are also fail-closed: every call fails and draws nothing.",
        "The ten WinSCP delay-import shims (`kernel32.dll`, `advapi32.dll`, `rpcrt4.dll`) are also fail-closed: every call fails and changes no caller memory.",
        "The eleven WinSCP `crypt32.dll` shims are also fail-closed: every call fails, returns no certificate or store, and changes no caller memory.",
        "The eleven WinSCP `uxtheme.dll` shims are also fail-closed: every call fails, draws nothing, returns no theme or paint object, and changes no caller memory.",
        "The ten WinSCP `user32.dll` DPI and gesture shims are also fail-closed: every call fails and changes no caller memory.",
        "The six WinSCP `dwmapi.dll` shims are also fail-closed: every call fails and changes no caller memory.",
        "The eight WinSCP `imm32.dll` shims are also fail-closed: every call fails, returns no input context, and changes no caller memory.",
        "The eight remaining WinSCP delay-import shims (`shcore.dll`, `shell32.dll`, `wtsapi32.dll`, `windowscodecs.dll`) are also fail-closed: every call fails and changes no caller memory.",
        "The eleven 7za `advapi32.dll` and `user32.dll` ordinary-import shims are also fail-closed: every call fails and changes no caller memory.",
        "The three 7za `oleaut32.dll` ordinal shims (4, 7 and 10) are also fail-closed: every call fails and changes no caller memory.",
        "The eight `msvcrt.dll` memory and string functions (`memcpy`, `memmove`, `memset`, `memcmp`, `strlen`, `strcmp`, `wcscmp`, `wcsstr`) are working implementations.",
        "The three `msvcrt.dll` allocation functions (`malloc`, `realloc`, `free`) are working implementations.",
        "The four `kernel32.dll` time functions (`CompareFileTime`, `FileTimeToSystemTime`, `FileTimeToDosDateTime`, `DosDateTimeToFileTime`) are working implementations.",
        "The two `kernel32.dll` virtual memory functions (`VirtualAlloc`, `VirtualFree`) are working implementations.",
        "The `msvcrt.dll` standard stream data export `_iob` and the functions `fflush`, `fputc`, `fputs` and `fgetc` are working implementations.",
        "The five `msvcrt.dll` startup and exit functions (`__getmainargs`, `_initterm`, `_onexit`, `exit`, `_exit`) are working implementations.",
        "The six `kernel32.dll` directory and file management functions (`CreateDirectoryW`, `RemoveDirectoryW`, `DeleteFileW`, `MoveFileW`, `GetCurrentDirectoryW`, `SetCurrentDirectoryW`) are working implementations.",
        "The five `kernel32.dll` file search and information functions (`FindFirstFileW`, `FindNextFileW`, `FindClose`, `GetFileAttributesW`, `GetFileInformationByHandle`) are working implementations.",
        "The six `kernel32.dll` file position, time and attribute functions (`GetFileSize`, `SetFilePointer`, `SetEndOfFile`, `GetTempPathW`, `SetFileTime`, `SetFileAttributesW`) are working implementations.",
        "The six `kernel32.dll` system information, disk space and local time functions (`GetSystemInfo`, `GlobalMemoryStatusEx`, `GetDiskFreeSpaceExW`, `GetDiskFreeSpaceW`, `FileTimeToLocalFileTime`, `LocalFileTimeToFileTime`) are working implementations.",
        "The seven `kernel32.dll` file mapping and synchronization functions (`CreateFileMappingW`, `OpenFileMappingW`, `MapViewOfFile`, `UnmapViewOfFile`, `WaitForMultipleObjects`, `CreateSemaphoreW`, `ReleaseSemaphore`) are working implementations.",
        "The six thread, named event and processor affinity functions (`msvcrt.dll!_beginthreadex` and `kernel32.dll` `ResumeThread`, `OpenEventW`, `GetProcessAffinityMask`, `SetProcessAffinityMask`, `SetThreadAffinityMask`) are working implementations.",
        "The seven additional `msvcrt.dll` startup and file-descriptor exports (`__initenv`, `__setusermatherr`, `_commode`, `_fmode`, `__set_app_type`, `_isatty`, `_get_osfhandle`) are resolved. `__initenv` provides the initial environment, and `_isatty` and `_get_osfhandle` support the three standard descriptors. `__setusermatherr`, `_commode`, `_fmode` and `__set_app_type` only store settings.",
        "The six `kernel32.dll` console, code page and version functions (`SetConsoleMode`, `GetConsoleScreenBufferInfo`, `SetConsoleCtrlHandler`, `GetOEMCP`, `SetFileApisToOEM`, `GetVersion`) are working implementations. Console functions use the host terminal, the code page is UTF-8 (65001), and `GetVersion` reports the compatibility version 10.0.19043.",
        "The six `kernel32.dll` module, process time, large page, and message functions (`GetLargePageMinimum`, `GetProcessTimes`, `GetModuleFileNameW`, `FormatMessageW`, `LoadLibraryW`, `FreeLibrary`) are working implementations. `GetLargePageMinimum` returns 0 because `VirtualAlloc` does not allocate large pages, `GetProcessTimes` reads host process CPU usage, `GetModuleFileNameW` reports the executable or built-in DLL path, `FormatMessageW` formats system or template messages (supporting `LocalFree`-managed allocation), and `LoadLibraryW`/`FreeLibrary` resolve built-in shim modules and fail closed on unknown DLLs.",
        "",
        "The final six `kernel32.dll` imports for `7za.exe` (`MoveFileWithProgressW`, `CreateHardLinkW`, `FindFirstStreamW`, `FindNextStreamW`, `GetLogicalDriveStringsW`, `DeviceIoControl`) are clean-room implementations: `MoveFileWithProgressW` supports replace, cross-volume copy, write-through, and progress callbacks while rejecting `MOVEFILE_DELAY_UNTIL_REBOOT`; `CreateHardLinkW` creates POSIX hard links for non-directory files; `FindFirstStreamW`/`FindNextStreamW` report the default `::$DATA` stream on regular files and `ERROR_HANDLE_EOF` on directories or subsequent calls (closed via `FindClose`); `GetLogicalDriveStringsW` exposes `C:\\`; and `DeviceIoControl` handles `FSCTL_SET_SPARSE`, `FSCTL_GET_REPARSE_POINT`, and `FSCTL_QUERY_ALLOCATED_RANGES` on open file handles while failing closed on unsupported IOCTLs.",
        "",
        "The final ten `msvcrt.dll` CRT lifecycle and exception-runtime exports for `7za.exe` (`_cexit`, `_c_exit`, `__dllonexit`, `_XcptFilter`, `?terminate@@YAXXZ`, `_purecall`, `??1type_info@@UEAA@XZ`, `__C_specific_handler`, `__CxxFrameHandler`, `_CxxThrowException`) are clean-room minimal implementations: `_cexit` runs `_onexit` callbacks LIFO and flushes stdio without exiting, `_c_exit` clears `_onexit` callbacks without invoking them, `__dllonexit` appends to caller-owned `[*pbegin, *pend)` tables, `_XcptFilter` / `__C_specific_handler` / `__CxxFrameHandler` return continue-search, `??1type_info@@UEAA@XZ` is a safe no-op, and `?terminate@@YAXXZ` / `_purecall` / `_CxxThrowException` fail closed via `_exit(3)` (unwinding cleanly inside `win32_run_exe`). `7za.exe` now binds 145/145 (100.0%) of its imports strictly without execution.",
        "",
        "## Summary",
        "",
        "- Entries parsed: %d/%d (skipped: %d, parse errors: %d)" % (
            summary["parsed"], summary["total_entries"], summary["skipped"], summary["parse_errors"]),
        "- Total ordinary imports: %d (%d resolved by M0 shim); total delay imports: %d" % (
            summary["total_imports"], summary["total_implemented"], summary["total_delay_imports"]),
        "- Delay imports with a matching M0 shim: %d/%d (static match; the loader binds delay imports at load time "
        "for x86-64 images and rejects unresolved ones unless --lenient is used)" % (
            summary["total_delay_implemented"], summary["total_delay_imports"]),
        "- Unique imported DLLs: %d" % summary["unique_dlls"],
        "- Unique imported Win32 APIs: %d (%d resolved by M0 shim)" % (
            summary["unique_apis"], summary["unique_apis_implemented"]),
        "",
        "## Per-binary import and directory summary",
        "",
        render_table(rows).rstrip("\n"),
        "",
        "## Imported DLLs across the corpus",
        "",
        "| DLL | binaries | ordinary imports | delay imports |",
        "|---|---:|---:|---:|",
    ]
    for d in summary["dlls"]:
        lines.append("| `%s` | %d | %d | %d |" % (d["dll"], d["apps"], d["imports"], d["delay_imports"]))

    lines += [
        "",
        "## Most frequently imported Win32 APIs (top 30)",
        "",
        "| API (`dll!symbol`) | binaries | M0 shim |",
        "|---|---:|---|",
    ]
    for api in summary["top_apis"]:
        lines.append("| `%s` | %d | %s |" % (api["api"], api["apps"], "yes" if api["implemented"] else "Wine"))

    bundles = [r for r in rows if r.get("other_images")]
    if bundles:
        lines += ["", "## Bundle helper/plugin images (`--all-images`)", ""]
        for b in bundles:
            total = len(b["other_images"])
            clean = sum(1 for x in b["other_images"] if not x.get("error") and not x.get("errors"))
            lines.append("- `%s` (%s): %d extra images (%d parsed cleanly)" % (b["id"], b["file"], total, clean))

    lines += [
        "",
        "Re-run with `--json` for the machine-readable form (schema `wcos-peload/corpus-coverage-v1`,",
        "includes per-DLL import counts, corpus summary, and SHA-256 of each main executable).",
        "",
    ]
    return "\n".join(lines)


def _ensure_default_peload(peload):
    """Build the default wcos-peload from the tracked sources when a clean checkout has not built it.

    Only the default build path is built, and only from compat/peloader/src with the local gcc.
    An explicit --peload path is never created. Returns True if the binary is executable afterwards.
    """
    default = os.path.join(ROOT, "compat", "peloader", "build", "wcos-peload")
    if os.path.abspath(peload) != default or os.path.lexists(peload):
        return os.access(peload, os.X_OK)
    src_dir = os.path.join(ROOT, "compat", "peloader", "src")
    srcs = [os.path.join(src_dir, n) for n in ("pe.c", "loader.c", "win32.c", "main.c")]
    cc = shutil.which("gcc")
    if cc is None or not all(os.path.isfile(x) and not os.path.islink(x) for x in srcs):
        return False
    build_dir = os.path.dirname(default)
    try:
        os.makedirs(build_dir, mode=0o755, exist_ok=True)
        if os.path.islink(build_dir) or not os.path.isdir(build_dir):
            return False
        fd, tmp = tempfile.mkstemp(prefix=".wcos-peload.", dir=build_dir)
        os.close(fd)
    except OSError:
        return False
    try:
        cp = subprocess.run(
            [cc, "-O2", "-g", "-std=c11", "-Wall", "-Wextra", "-Wno-unused-parameter", "-o", tmp] + srcs,
            capture_output=True, timeout=300, check=False,
        )
        if cp.returncode != 0 or not os.path.isfile(tmp):
            return False
        os.chmod(tmp, 0o755)
        os.replace(tmp, default)
    except (OSError, subprocess.SubprocessError):
        return False
    finally:
        try:
            if os.path.lexists(tmp):
                os.unlink(tmp)
        except (OSError, UnboundLocalError):
            pass
    return os.access(default, os.X_OK)


def main():
    os.umask(0o077)
    ap = argparse.ArgumentParser()
    ap.add_argument("--peload", type=str, default=os.path.join(ROOT, "compat/peloader/build/wcos-peload"))
    ap.add_argument("--work", type=str, default=os.path.join(ROOT, "kernel/boot/work"))
    ap.add_argument("--corpus", type=str, default=DEFAULT_CORPUS)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--report", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--out", type=str, default=None)
    ap.add_argument("--all-images", action="store_true")
    a = ap.parse_args()

    _assert_safe_path(a.peload, "peload")
    _assert_safe_path(a.work, "work")
    _assert_safe_path(a.corpus, "corpus")
    if a.out is not None:
        _assert_safe_path(a.out, "output")

    if os.path.isdir(a.peload):
        raise ValueError(f"peload: refusing directory path {_scrub_user_path(a.peload)}")
    if os.path.lexists(a.work):
        st_w = os.lstat(a.work)
        if not stat.S_ISDIR(st_w.st_mode):
            raise ValueError(f"work: refusing non-directory path {_scrub_user_path(a.work)}")
        if (st_w.st_mode & 0o444) == 0 or not os.access(a.work, os.R_OK | os.X_OK):
            raise PermissionError(f"work: directory is unreadable {_scrub_user_path(a.work)}")
    if not os.access(a.peload, os.X_OK):
        _ensure_default_peload(a.peload)
    if not os.access(a.peload, os.X_OK):
        print("SKIP: %s not built (run make -C compat/peloader)" % _scrub_user_path(a.peload), file=sys.stderr)
        return 77

    all_images = a.all_images or a.write or a.check
    rows, summary = collect(a.peload, a.work, a.corpus, all_images=all_images)

    if a.check:
        if summary["parsed"] == 0:
            print("SKIP: no fetched corpus binaries found under %s" % _scrub_user_path(a.work), file=sys.stderr)
            return 77
        target = a.out or DEFAULT_REPORT
        want = render_report(rows, summary)
        if not os.path.isfile(target):
            print("corpus_coverage: missing report %s" % _scrub_user_path(target), file=sys.stderr)
            return 1
        got = _read_regular_bytes(target, "report").decode("utf-8")
        if got != want:
            diff = "".join(difflib.unified_diff(
                got.splitlines(True), want.splitlines(True),
                fromfile=_scrub_user_path(target), tofile="generated",
            ))
            sys.stderr.write(diff)
            print("corpus_coverage: %s is stale (run python3 compat/peloader/tools/corpus_coverage.py --write)" % _scrub_user_path(target), file=sys.stderr)
            return 1
        print("corpus_coverage: %s is up to date (%d/%d binaries, %d unique DLLs, %d unique APIs)" % (
            _scrub_user_path(target), summary["parsed"], summary["total_entries"], summary["unique_dlls"], summary["unique_apis"]))
        return 0

    if a.write:
        target = a.out or DEFAULT_REPORT
        out = render_report(rows, summary)
        _atomic_write_text(target, out, mode=0o644)
        print("corpus_coverage: wrote %s (%d/%d binaries, %d unique DLLs, %d unique APIs)" % (
            _scrub_user_path(target), summary["parsed"], summary["total_entries"], summary["unique_dlls"], summary["unique_apis"]))
        return 0

    if a.json:
        out = json.dumps({
            "schema": "wcos-peload/corpus-coverage-v1",
            "resolver": "wcos-m0-shim",
            "summary": summary,
            "apps": rows,
        }, indent=2, allow_nan=False) + "\n"
    elif a.report:
        out = render_report(rows, summary)
    else:
        out = render_table(rows)

    if a.out:
        _atomic_write_text(a.out, out, mode=0o600)
    else:
        sys.stdout.write(out)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError) as exc:
        msg = _scrub_user_path(exc)
        print(f"corpus_coverage: error: {msg}", file=sys.stderr)
        sys.exit(2)
