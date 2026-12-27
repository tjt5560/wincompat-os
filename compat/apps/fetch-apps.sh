#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Download every corpus app (compat/apps/corpus.toml), verify SHA-256, extract archive members,
# verify those, and write the runnable files to the apps dir; extract + verify whole-folder apps
# ([[bundle]]) into <cache>/appdirs/<install_dir>/; build the in-repo helpers.
# Env: WCOS_APPS_DIR   (default kernel/boot/work/apps)       runnable .exe files for the guest image
#      WCOS_APPS_CACHE (default kernel/boot/work/app-cache)  downloaded archives and host tools
# Exit 1 if any pin does not match (the file is then not installed).
set -euo pipefail
IFS=$'\n\t'
umask 077
if [ "$#" -gt 0 ]; then
  echo "fetch-apps: unexpected arguments" >&2
  exit 2
fi
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
if [ "${WCOS_APPS_DIR+set}" = "set" ] && [ -z "${WCOS_APPS_DIR}" ]; then
  echo "fetch-apps: WCOS_APPS_DIR: empty path" >&2; exit 2
fi
if [ "${WCOS_APPS_CACHE+set}" = "set" ] && [ -z "${WCOS_APPS_CACHE}" ]; then
  echo "fetch-apps: WCOS_APPS_CACHE: empty path" >&2; exit 2
fi
DEST="${WCOS_APPS_DIR:-$ROOT/kernel/boot/work/apps}"
CACHE="${WCOS_APPS_CACHE:-$ROOT/kernel/boot/work/app-cache}"

scrub_path() {
  local s="${1:-}" _sed _expr
  _sed="$(command -v sed 2>/dev/null || { [ -x /usr/bin/sed ] && echo /usr/bin/sed || echo /bin/sed; })"
  _expr='s#[A-Za-z]:[/\\]+Users[/\\]+[^]/\\[:space:]"'\''):]+#/<user-dir>#gI; s#[/\\](home|Users|run[/\\]media|media|mnt)[/\\][^]/\\[:space:]"'\''):]+#/<user-dir>#gI; s#[/\\]root[/\\][^]/\\[:space:]"'\''):]+#/<user-dir>#gI; s#[/\\]root($|[^A-Za-z0-9_-])#/<user-dir>\1#gI'
  if [[ "$s" == *%* || "$s" == *"&"* ]]; then
    local out="" rest="$s" tok dec prev pass hex val ch scrubbed tmp i len tail
    local _re_u='^[uU]00([0-9A-Fa-f]{2})$'
    local _re_named='^&([Bb][Ss][Oo][Ll]|[Ss][Oo][Ll]);'
    local _re_dec='^&#([0-9]{1,7});'
    local _re_hex='^&#[xX]([0-9A-Fa-f]{1,6});'
    while [ -n "$rest" ]; do
      if [[ "$rest" =~ ^([[:space:]]+) ]]; then
        out+="${BASH_REMATCH[1]}"
        rest="${rest#"${BASH_REMATCH[1]}"}"
        continue
      fi
      if [[ "$rest" =~ ^([^[:space:]]+) ]]; then
        tok="${BASH_REMATCH[1]}"
        rest="${rest#"$tok"}"
      else
        break
      fi
      if [[ "$tok" == *%* || "$tok" == *"&"* ]]; then
        dec="$tok"
        for pass in 1 2 3; do
          prev="$dec"
          tmp=""
          i=0
          len=${#dec}
          while [ "$i" -lt "$len" ]; do
            if [ "${dec:i:1}" = "%" ]; then
              if [ $((i + 5)) -lt "$len" ] && [[ "${dec:i+1:5}" =~ $_re_u ]]; then
                hex="${BASH_REMATCH[1]}"
                val=$((16#$hex))
                if [ "$val" -ge 32 ] && [ "$val" -le 126 ]; then
                  printf -v ch "\x$hex"
                  tmp+="$ch"
                  i=$((i + 6))
                  continue
                fi
              elif [ $((i + 2)) -lt "$len" ] && [[ "${dec:i+1:2}" =~ ^[0-9A-Fa-f]{2}$ ]]; then
                hex="${dec:i+1:2}"
                val=$((16#$hex))
                if [ "$val" -ge 32 ] && [ "$val" -le 126 ]; then
                  printf -v ch "\x$hex"
                  tmp+="$ch"
                  i=$((i + 3))
                  continue
                fi
              fi
            elif [ "${dec:i:1}" = "&" ]; then
              tail="${dec:i}"
              if [[ "$tail" =~ $_re_named ]]; then
                if [[ "${BASH_REMATCH[1]}" == [Bb]* ]]; then
                  tmp+='\'
                else
                  tmp+='/'
                fi
                i=$((i + ${#BASH_REMATCH[0]}))
                continue
              elif [[ "$tail" =~ $_re_dec ]]; then
                val=$((10#${BASH_REMATCH[1]}))
                if [ "$val" -ge 32 ] && [ "$val" -le 126 ]; then
                  printf -v hex '%02x' "$val"
                  printf -v ch "\x$hex"
                  tmp+="$ch"
                  i=$((i + ${#BASH_REMATCH[0]}))
                  continue
                fi
              elif [[ "$tail" =~ $_re_hex ]]; then
                val=$((16#${BASH_REMATCH[1]}))
                if [ "$val" -ge 32 ] && [ "$val" -le 126 ]; then
                  printf -v hex '%02x' "$val"
                  printf -v ch "\x$hex"
                  tmp+="$ch"
                  i=$((i + ${#BASH_REMATCH[0]}))
                  continue
                fi
              fi
            fi
            tmp+="${dec:i:1}"
            i=$((i + 1))
          done
          dec="$tmp"
          if [ "$dec" = "$prev" ]; then
            break
          fi
        done
        if [ "$dec" != "$tok" ]; then
          scrubbed="$(printf '%s' "$dec" | "$_sed" -E "$_expr")"
          if [ "$scrubbed" != "$dec" ]; then
            out+="$scrubbed"
            continue
          fi
        fi
      fi
      out+="$tok"
    done
    s="$out"
  fi
  printf '%s' "$s" | "$_sed" -E "$_expr"
}

check_safe_dir() {
  local label="$1" p="$2" cur sp perm
  sp="$(scrub_path "$p")"
  [ -n "$p" ] && [[ "$p" =~ [^[:space:]] ]] || { echo "fetch-apps: $label: empty path" >&2; exit 2; }
  case "$p" in *[[:cntrl:]]*) echo "fetch-apps: $label: refusing control characters" >&2; exit 2;; esac
  case "/${p//\\//}/" in */../*) echo "fetch-apps: $label: refusing parent traversal: $sp" >&2; exit 2;; esac
  local _norm="${p//\\//}"
  while [[ "$_norm" == //* ]]; do _norm="${_norm#/}"; done
  for cand in "$p" "$_norm" "$(realpath -m -- "$p" 2>/dev/null || printf '%s' "$p")"; do
    case "$cand" in
      /|/dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
        echo "fetch-apps: $label: refusing system path: $sp" >&2; exit 2;;
    esac
  done
  [ ! -L "$p" ] || { echo "fetch-apps: $label: refusing symlink: $sp" >&2; exit 2; }
  [ ! -e "$p" ] || [ -d "$p" ] || { echo "fetch-apps: $label: refusing non-directory path: $sp" >&2; exit 2; }
  cur="$p"
  while [ "$cur" != "/" ] && [ "$cur" != "." ]; do
    cur="$(dirname -- "$cur")"
    [ ! -L "$cur" ] || { echo "fetch-apps: $label: refusing symlinked ancestor: $(scrub_path "$cur")" >&2; exit 2; }
    [ ! -e "$cur" ] || [ -d "$cur" ] || { echo "fetch-apps: $label: refusing non-directory ancestor: $(scrub_path "$cur")" >&2; exit 2; }
  done
  local probe="$p"
  while [ ! -e "$probe" ] && [ "$probe" != "/" ] && [ "$probe" != "." ]; do
    probe="$(dirname -- "$probe")"
  done
  if [ -e "$probe" ] && [ ! -d "$probe" ]; then
    echo "fetch-apps: $label: refusing non-directory ancestor: $(scrub_path "$probe")" >&2; exit 2
  fi
  if [ -d "$probe" ]; then
    perm="$(stat -c %a -- "$probe" 2>/dev/null || echo 0)"
    if [ $(( 8#$perm & 0222 )) -eq 0 ] || [ ! -w "$probe" ] || (command -v python3 >/dev/null 2>&1 && ! python3 -c 'import os,sys; fl=os.statvfs(sys.argv[1]).f_flag; sys.exit(1 if (isinstance(fl,int) and (fl & getattr(os,"ST_RDONLY",1))) else 0)' "$probe" 2>/dev/null); then
      echo "fetch-apps: $label: refusing read-only directory: $sp" >&2; exit 2
    fi
  fi
  cur="$p"
  while [ "$cur" != "/" ] && [ "$cur" != "." ]; do
    cur="$(dirname -- "$cur")"
    [ ! -L "$cur" ] || { echo "fetch-apps: $label: refusing symlinked ancestor: $(scrub_path "$cur")" >&2; exit 2; }
  done
}

command -v python3 >/dev/null 2>&1 || { echo "fetch-apps: missing required tool: python3" >&2; exit 2; }
check_safe_dir "WCOS_APPS_DIR" "$DEST"
check_safe_dir "WCOS_APPS_CACHE" "$CACHE"
mkdir -p "$DEST" "$CACHE"
python3 - "$ROOT" "$DEST" "$CACHE" <<'PY'
import errno, hashlib, io, os, pathlib, re, shutil, stat, subprocess, sys, tarfile, tempfile, tomllib, zipfile

_FORBIDDEN_SYS = ("/dev", "/proc", "/sys")
_MAX_META_BYTES = 4 * 1024 * 1024
_USER_PATH_RE = re.compile(
    r"(?:/(?:home|Users|run/media|media|mnt)/[^/\s:\x27\x22\)\]]+|/root(?:/[^/\s:\x27\x22\)\]]*)?(?![A-Za-z0-9_-])|[A-Za-z]:[\\/]+Users[\\/]+[^\\/\s:\x27\x22\)\]]+)",
    re.IGNORECASE,
)


def _scrub_user_path(text: object) -> str:
    return _USER_PATH_RE.sub("/<user-dir>", str(text))


def _safe_chmod(path: pathlib.Path | str, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError as exc:
        if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, getattr(errno, "ENOTSUP", errno.EOPNOTSUPP), errno.EINVAL, getattr(errno, "ENOSYS", errno.EOPNOTSUPP)):
            raise


def _has_control_chars(raw: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw)


def _assert_safe_path(p: pathlib.Path, label: str) -> pathlib.Path:
    raw = str(p)
    if not raw or "\x00" in raw or _has_control_chars(raw):
        raise SystemExit(f"BAD  {label}: empty or control-character path")
    if ".." in p.parts or ".." in raw.replace("\\", "/").split("/"):
        raise SystemExit(f"BAD  {label}: refusing parent traversal {_scrub_user_path(p)}")
    for cand in (raw, re.sub(r"/+", "/", raw.replace("\\", "/")), os.path.abspath(raw), str(p.resolve(strict=False))):
        for pref in _FORBIDDEN_SYS:
            if cand == pref or cand.startswith(pref + "/"):
                raise SystemExit(f"BAD  {label}: refusing system path {_scrub_user_path(p)}")
    cur = pathlib.Path(os.path.abspath(raw))
    for anc in cur.parents:
        if anc == pathlib.Path(anc.anchor):
            break
        try:
            if stat.S_ISLNK(os.lstat(str(anc)).st_mode):
                raise SystemExit(f"BAD  {label}: refusing symlinked ancestor {_scrub_user_path(anc)}")
        except FileNotFoundError:
            continue
    if p.is_symlink():
        raise SystemExit(f"BAD  {label}: refusing symlink {_scrub_user_path(p)}")
    return p


def _assert_safe_rel(rel: str, label: str) -> str:
    norm = rel.replace("\\", "/")
    if not norm or "\x00" in norm or _has_control_chars(norm) or norm.startswith("/") or ":" in norm or ".." in pathlib.PurePosixPath(norm).parts:
        raise SystemExit(f"BAD  {label}: unsafe relative path {rel!r}")
    return norm


def _read_regular_text(p: pathlib.Path, label: str, max_bytes: int = _MAX_META_BYTES) -> str:
    _assert_safe_path(p, label)
    st0 = os.lstat(str(p))
    if not stat.S_ISREG(st0.st_mode):
        raise SystemExit(f"BAD  {label}: refusing non-regular file {_scrub_user_path(p)}")
    if (st0.st_mode & 0o444) == 0:
        raise SystemExit(f"BAD  {label}: refusing unreadable file {_scrub_user_path(p)}")
    fd = os.open(str(p), os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SystemExit(f"BAD  {label}: refusing non-regular file {p}")
        if (st.st_mode & 0o444) == 0:
            raise SystemExit(f"BAD  {label}: refusing unreadable file {p}")
        if st.st_size > max_bytes:
            raise SystemExit(f"BAD  {label}: exceeds {max_bytes} byte limit")
        raw = os.read(fd, max_bytes + 1)
    finally:
        os.close(fd)
    if len(raw) > max_bytes:
        raise SystemExit(f"BAD  {label}: exceeds {max_bytes} byte limit")
    return raw.decode("utf-8")


def _atomic_write_bytes(p: pathlib.Path, data: bytes, mode: int = 0o644) -> None:
    _assert_safe_path(p, "output")
    try:
        st_dst = os.lstat(str(p))
        if not stat.S_ISREG(st_dst.st_mode):
            raise SystemExit(f"BAD  output: refusing non-regular target {p}")
    except FileNotFoundError:
        pass
    probe = p.parent
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    if probe.exists():
        try:
            sv = os.statvfs(str(probe))
            if isinstance(sv.f_flag, int) and (sv.f_flag & getattr(os, "ST_RDONLY", 1)):
                raise PermissionError(errno.EROFS, "output directory is read-only", _scrub_user_path(probe))
        except OSError as exc:
            if exc.errno == errno.EROFS:
                raise
        st_par = os.lstat(str(probe))
        if (st_par.st_mode & 0o222) == 0 or not os.access(str(probe), os.W_OK | os.X_OK):
            raise PermissionError(errno.EACCES, "output directory is not writable", _scrub_user_path(probe))
    if not p.parent.exists():
        p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{p.name}.", suffix=".tmp", dir=str(p.parent))
    try:
        try:
            os.fchmod(fd, mode)
        except OSError as exc:
            if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL):
                raise
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, str(p))
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


root, dest, cache = (_assert_safe_path(pathlib.Path(p), n) for p, n in zip(sys.argv[1:4], ("root", "dest", "cache")))
corpus = tomllib.loads(_read_regular_text(root / "compat/apps/corpus.toml", "corpus.toml"))
sha = lambda b: hashlib.sha256(b).hexdigest()
bad = 0

def fetch(url, want):
    if not str(url).startswith("https://"):
        raise SystemExit(f"BAD  url: refusing non-HTTPS URL {url!r}")
    fname = _assert_safe_rel(url.rsplit("/", 1)[1], "download_name")
    f = _assert_safe_path(cache / fname, "cache_file")
    if not f.exists() or sha(f.read_bytes()) != want:
        tmp = f.with_suffix(f.suffix + ".part")
        subprocess.run(["curl", "-fsSL", "--retry", "2", "-o", str(tmp), url], check=True)
        tmp.replace(f)
    data = f.read_bytes()
    return f, data, sha(data) == want

def seven_zip():
    t = corpus["tool"][0]
    exe = cache / "7zz"
    if exe.exists():
        return exe
    f, data, ok = fetch(t["url"], t["sha256"])
    if not ok:
        raise SystemExit("BAD  host tool " + t["id"] + " sha256 mismatch")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:xz") as tf:
        exe.write_bytes(tf.extractfile(t["member"]).read())
    _safe_chmod(exe, 0o755)
    return exe

for a in corpus["app"]:
    try:
        f, data, ok = fetch(a["url"], a["sha256"])
    except subprocess.CalledProcessError as e:
        print(f"BAD  {a['id']:28} download failed ({e.returncode})"); bad += 1; continue
    if not ok:
        print(f"BAD  {a['id']:28} download sha256 {sha(data)} != pin"); bad += 1; continue
    kind = a.get("archive")
    if kind == "zip":
        out = zipfile.ZipFile(f).read(a["member"])
    elif kind == "7z":
        tmpd = cache / ("x-" + a["id"])
        shutil.rmtree(tmpd, ignore_errors=True)
        subprocess.run([str(seven_zip()), "x", "-y", "-o" + str(tmpd), str(f), a["member"]],
                       check=True, stdout=subprocess.DEVNULL)
        out = (tmpd / a["member"]).read_bytes()
        shutil.rmtree(tmpd, ignore_errors=True)
    else:
        out = data
    if kind and sha(out) != a["member_sha256"]:
        print(f"BAD  {a['id']:28} member {a['member']} sha256 {sha(out)} != pin"); bad += 1; continue
    _assert_safe_rel(a["file"], a["id"])
    _atomic_write_bytes(dest / a["file"], out, mode=0o644)
    print(f"OK   {a['id']:28} {a['file']:16} {sha(out)}")

# Whole-folder apps ([[bundle]]): extract the verified archive into <cache>/appdirs/<install_dir>/
# and check every file against the committed per-file SHA-256 list (and that nothing is extra).
def folder_manifest(d):
    files = sorted((p for p in d.rglob("*") if p.is_file() and not p.is_symlink()),
                   key=lambda p: p.relative_to(d).as_posix().encode())
    return "".join(f"{sha(p.read_bytes())}  {p.relative_to(d).as_posix()}\n" for p in files)

for b in corpus.get("bundle", []):
    try:
        f, data, ok = fetch(b["url"], b["sha256"])
    except subprocess.CalledProcessError as e:
        print(f"BAD  {b['id']:28} download failed ({e.returncode})"); bad += 1; continue
    if not ok:
        print(f"BAD  {b['id']:28} download sha256 {sha(data)} != pin"); bad += 1; continue
    out = cache / "appdirs" / b["install_dir"]
    tmpd = cache / "appdirs" / (b["install_dir"] + ".part")
    shutil.rmtree(tmpd, ignore_errors=True)
    tmpd.mkdir(parents=True)
    if b.get("archive") == "zip":
        with zipfile.ZipFile(f) as zf:
            for m in zf.infolist():
                n = m.filename.replace("\\", "/")
                if n.startswith("/") or ".." in pathlib.PurePosixPath(n).parts or ":" in n:
                    raise SystemExit(f"BAD  {b['id']}: unsafe path in archive: {m.filename}")
                if stat.S_ISLNK((m.external_attr >> 16) & 0o170000):
                    raise SystemExit(f"BAD  {b['id']}: refusing symlink in archive: {m.filename}")
            zf.extractall(tmpd)
    else:
        raise SystemExit(f"BAD  {b['id']}: unsupported archive type {b.get('archive')}")
    _assert_safe_rel(b["files_manifest"], b["id"])
    want = _read_regular_text(root / b["files_manifest"], b["files_manifest"])
    got = folder_manifest(tmpd)
    exe = tmpd / b["exe"]
    problems = []
    if got != want:
        wl, gl = set(want.splitlines()), set(got.splitlines())
        problems.append(f"file list differs ({len(gl - wl)} changed/extra, {len(wl - gl)} missing/changed)")
    if not exe.is_file() or sha(exe.read_bytes()) != b["exe_sha256"]:
        problems.append(f"{b['exe']} sha256 mismatch")
    nplug = sum(1 for p in (tmpd / "plugins").rglob("*.dll")) if (tmpd / "plugins").is_dir() else 0
    if "plugins" in b and nplug != b["plugins"]:
        problems.append(f"{nplug} plugin DLLs, expected {b['plugins']}")
    if problems:
        shutil.rmtree(tmpd, ignore_errors=True)
        print(f"BAD  {b['id']:28} " + "; ".join(problems)); bad += 1; continue
    for rel in b.get("install_remove", []):   # verified above; now drop files the read-only install must not have
        q = tmpd / rel
        if q.is_file():
            q.unlink()
    shutil.rmtree(out, ignore_errors=True)
    tmpd.rename(out)
    nfiles = len(got.splitlines())
    size_mb = sum(p.stat().st_size for p in out.rglob("*") if p.is_file()) / 1e6
    print(f"OK   {b['id']:28} appdirs/{b['install_dir']:8} {nfiles} files, {size_mb:.1f} MB, {nplug} plugin DLLs, folder verified")

for h in corpus.get("helper", []):
    cc = shutil.which("x86_64-w64-mingw32-gcc")
    if not cc:
        print(f"SKIP {h['id']:28} (x86_64-w64-mingw32-gcc not installed)"); continue
    subprocess.run([cc, "-O2", "-s", "-Wall", "-municode", "-Wl,--no-insert-timestamp",
                    f"-ffile-prefix-map={root}=.", "-o", str(dest / h["file"]),
                    str(root / h["source"]), "-luser32"], check=True)
    print(f"OK   {h['id']:28} {h['file']:16} built from {h['source']}")
sys.exit(1 if bad else 0)
PY
