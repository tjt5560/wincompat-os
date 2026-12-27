#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Package a WCOS UEFI VM image into a reproducible, self-contained tester preview bundle.
# Produces a directory containing:
#   - wcos-<variant>.qcow2  (compressed qcow2 converted from the raw image, or raw with --raw)
#   - run-wcos-vm.sh        (zero-sudo Linux/WSL2 QEMU/OVMF launcher using a non-destructive overlay)
#   - run-wcos-vm.ps1       (non-admin Windows PowerShell QEMU/OVMF launcher using a non-destructive overlay)
#   - README.md             (tester quickstart, expectations, and troubleshooting)
#   - MANIFEST.json         (build provenance, file sizes, and SHA-256 digests)
#   - SHA256SUMS            (standard sha256sum -c manifest for all bundle files)
# Optionally packs the bundle into a deterministic tarball (.tar.zst or .tar.gz) plus .sha256.
#
# Usage:
#   package-vm-preview.sh [options]
#   package-vm-preview.sh --verify BUNDLE_DIR
#
# Options:
#   --variant systemd|wine   Image variant (default: systemd)
#   --image PATH             Source raw/qcow2 image (default: kernel/systemd-image/work/wcos-systemd[.wine].img)
#   --out-dir DIR            Output root directory (default: kernel/preview/work)
#   --version VER            Preview version tag (default: 0.1.0-preview)
#   --compress zstd|gz|none  Archive compression (default: zstd if available else gz; 'none' skips archive)
#   --no-tar                 Same as --compress none
#   --raw                    Copy raw image instead of converting to compressed qcow2
#   --from-git-ref REF       Package launchers & metadata from a clean temporary git worktree at REF
#   --gpu-sysext RAW         Opt-in ABI-locked GPU systemd-sysext .raw to verify & bundle
#   --gpu-sysext-krelease V  Expected kernel release for GPU sysext verification (default: KVER)
#   --gpu-sysext-abi-file F  Expected kernel ABI file (MODULES_ABI.sha256 or Module.symvers)
#   --gpu-sysext-abi-sha256 H Explicit 64-hex expected kernel ABI SHA-256
#   --dry-run                Validate inputs & GPU sysext, print resolved plan, exit 0 without writing
#   --verify DIR             Verify an existing unpacked bundle (SHA256SUMS, MANIFEST.json, qcow2 check)
#   --help                   Show this help
#
# Reproducibility: honors SOURCE_DATE_EPOCH (defaults to git HEAD commit timestamp or 0).
set -euo pipefail
IFS=$'\n\t'
umask 077

_scrub_path() {
  local s="${1:-}"
  local sed_bin="" tr_bin=""
  local dec="" dec_out="" pct_matched=0
  sed_bin="$(command -v sed 2>/dev/null || true)"
  if [ -z "$sed_bin" ] && [ -x /usr/bin/sed ]; then sed_bin=/usr/bin/sed; fi
  if [ -z "$sed_bin" ] && [ -x /bin/sed ]; then sed_bin=/bin/sed; fi
  tr_bin="$(command -v tr 2>/dev/null || true)"
  if [ -z "$tr_bin" ] && [ -x /usr/bin/tr ]; then tr_bin=/usr/bin/tr; fi
  if [ -z "$tr_bin" ] && [ -x /bin/tr ]; then tr_bin=/bin/tr; fi
  if [ -n "$sed_bin" ]; then
    pct_matched=0
    case "$s" in
      *%*|*\&*)
        dec="$(printf '%s' "$s" | "$sed_bin" -E \
          -e 's#%25#%#gI' -e 's#%25#%#gI' -e 's#%25#%#gI' \
          -e 's#%u002[fF]#/#gI' -e 's#%u005[cC]#\\#gI' \
          -e 's@&#92;|&#x0*5[cC];|&bsol;@\\@gI' -e 's@&#47;|&#x0*2[fF];|&sol;@/@gI' \
          -e 's#%2[fF]#/#g' -e 's#%5[cC]#\\#g' -e 's#%72#r#g' -e 's#%52#R#g' -e 's#%3[aA]#:#g')"
        if [ "$dec" != "$s" ]; then
          dec_out="$(printf '%s' "$dec" | "$sed_bin" -E \
      -e 's#([A-Za-z]:[/\\]+Users[/\\]+)[^/\\[:space:]:",;'\'']+#\1[REDACTED]#gI' \
      -e 's#([/\\](home|Users|run[/\\]media|media|mnt)[/\\])[^/\\[:space:]:",;'\'']+#\1[REDACTED]#gI' \
      -e 's#(^|file://localhost|[^A-Za-z0-9_])[/\\]root([/\\][^/\\[:space:]:",;'\'')]*)?([^A-Za-z0-9_-]|$)#\1/<user-dir>\3#gI')"
          if [ "$dec_out" != "$dec" ]; then
            s="$dec_out"
            pct_matched=1
          fi
        fi
        ;;
    esac
    if [ "$pct_matched" -eq 0 ]; then
      s="$(printf '%s' "$s" | "$sed_bin" -E \
      -e 's#([A-Za-z]:[/\\]+Users[/\\]+)[^/\\[:space:]:",;'\'']+#\1[REDACTED]#gI' \
      -e 's#([/\\](home|Users|run[/\\]media|media|mnt)[/\\])[^/\\[:space:]:",;'\'']+#\1[REDACTED]#gI' \
      -e 's#(^|file://localhost|[^A-Za-z0-9_])[/\\]root([/\\][^/\\[:space:]:",;'\'')]*)?([^A-Za-z0-9_-]|$)#\1/<user-dir>\3#gI')"
    fi
  fi
  if [ -n "$tr_bin" ]; then
    s="$(printf '%s' "$s" | "$tr_bin" '\000-\037\177' ' ')"
  fi
  printf '%s' "$s"
}

_reject_unreadable_file() {
  local label="$1" p="$2"
  if [ -e "$p" ] && [ ! -d "$p" ]; then
    local mode_oct=""
    mode_oct="$(stat -c '%a' -- "$p" 2>/dev/null || true)"
    if [ -n "$mode_oct" ] && (( (8#${mode_oct} & 8#444) == 0 )); then
      echo "error: refusing unreadable ${label}: $(_scrub_path "$p")" >&2
      exit 2
    fi
    if [ ! -r "$p" ]; then
      echo "error: refusing unreadable ${label}: $(_scrub_path "$p")" >&2
      exit 2
    fi
  fi
}

_reject_readonly_dir() {
  local label="$1" dir="$2"
  local probe="$dir"
  while [ ! -e "$probe" ] && [ ! -L "$probe" ] && [ "$probe" != "/" ] && [ "$probe" != "." ]; do
    probe="$(dirname -- "$probe")"
  done
  if [ ! -L "$probe" ] && [ -d "$probe" ]; then
    local mode_oct=""
    mode_oct="$(stat -c '%a' -- "$probe" 2>/dev/null || true)"
    if [ -n "$mode_oct" ] && (( (8#${mode_oct} & 8#222) == 0 )); then
      echo "error: refusing read-only directory for ${label}: $(_scrub_path "$dir")" >&2
      exit 2
    fi
    if command -v python3 >/dev/null 2>&1; then
    local ro_flag
    ro_flag="$(python3 - "$probe" <<'PYRO'
import os, stat, sys
p = sys.argv[1]
try:
    st = os.lstat(p)
    if stat.S_ISLNK(st.st_mode):
        print("rw")
        raise SystemExit(0)
    if stat.S_ISDIR(st.st_mode) and (stat.S_IMODE(st.st_mode) & 0o222) == 0:
        print("ro")
        raise SystemExit(0)
except OSError:
    pass
try:
    sv = os.statvfs(p)
    fl = getattr(sv, "f_flag", None)
    if isinstance(fl, int) and bool(fl & getattr(os, "ST_RDONLY", 1)):
        print("ro")
        raise SystemExit(0)
except OSError:
    pass
if os.geteuid() != 0 and not os.access(p, os.W_OK):
    print("ro")
else:
    print("rw")
PYRO
    )"
    if [ "$ro_flag" = "ro" ]; then
      echo "error: refusing read-only directory for ${label}: $(_scrub_path "$dir")" >&2
      exit 2
    fi
    elif [ ! -w "$probe" ]; then
      echo "error: refusing read-only directory for ${label}: $(_scrub_path "$dir")" >&2
      exit 2
    fi
  fi
}

_reject_unsafe_path() {
  local label="$1" p="$2"
  if [ -z "$p" ] || [[ "$p" =~ ^[[:space:]]+$ ]]; then
    echo "error: ${label} path must not be empty or whitespace" >&2
    exit 2
  fi
  if [[ "$p" == *[[:cntrl:]]* ]]; then
    echo "error: refusing control character in ${label}" >&2
    exit 2
  fi
  case "$p" in
    *".."*)
      local old_ifs="$IFS" comp norm_p="${p//\\//}"
      IFS='/'
      for comp in $norm_p; do
        if [ "$comp" = ".." ]; then
          IFS="$old_ifs"
          echo "error: refusing '..' traversal in ${label}: $(_scrub_path "$p")" >&2
          exit 2
        fi
      done
      IFS="$old_ifs"
      ;;
  esac
  local p_slash="${p//\\//}"
  while [[ "$p_slash" == //* ]]; do
    p_slash="${p_slash#/}"
  done
  case "$p_slash" in
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      echo "error: refusing virtual system path in ${label}: $(_scrub_path "$p")" >&2
      exit 2
      ;;
  esac
  if [ -L "$p" ]; then
    echo "error: refusing symlink in ${label}: $(_scrub_path "$p")" >&2
    exit 2
  fi
  if [ -p "$p" ] || [ -S "$p" ] || [ -b "$p" ] || [ -c "$p" ]; then
    echo "error: refusing special file in ${label}: $(_scrub_path "$p")" >&2
    exit 2
  fi
  local cur="$p" parent=""
  while :; do
    parent="$(dirname -- "$cur")"
    if [ "$parent" = "$cur" ] || [ "$parent" = "." ] || [ "$parent" = "/" ]; then
      break
    fi
    if [ -L "$parent" ]; then
      echo "error: refusing symlinked ancestor in ${label}: $(_scrub_path "$parent")" >&2
      exit 2
    fi
    if [ -e "$parent" ] && [ ! -d "$parent" ]; then
      echo "error: refusing non-directory ancestor in ${label}: $(_scrub_path "$parent")" >&2
      exit 2
    fi
    cur="$parent"
  done
  local check_dir
  check_dir="$(dirname -- "$p")"
  if [ -d "$check_dir" ]; then
    local rp
    rp="$(realpath -m -- "$p" 2>/dev/null || true)"
    case "$rp" in
      /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
        echo "error: refusing resolved virtual system path in ${label}: $(_scrub_path "$rp")" >&2
        exit 2
        ;;
    esac
  fi
}
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
TEST_ONLY_CHECK="$HERE/check_test_only.py"   # set before --from-git-ref moves HERE

VARIANT="systemd"
SRC_IMG=""
OUT_DIR="$HERE/work"
VERSION="0.1.0-preview"
COMPRESS=""
RAW_COPY=0
VERIFY_DIR=""
FROM_GIT_REF=""
GPU_SYSEXT=""
GPU_SYSEXT_KRELEASE=""
GPU_SYSEXT_ABI_FILE=""
GPU_SYSEXT_ABI_SHA256=""
DRY_RUN=0

usage() {
  sed -n '2,31p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
  case "$1" in
    --variant) [ $# -ge 2 ] || { echo "error: --variant needs systemd or wine" >&2; exit 2; }; VARIANT="$2"; shift 2 ;;
    --image) [ $# -ge 2 ] || { echo "error: --image needs a path" >&2; exit 2; }; _reject_unsafe_path "--image" "$2"; SRC_IMG="$2"; shift 2 ;;
    --out-dir) [ $# -ge 2 ] || { echo "error: --out-dir needs a directory" >&2; exit 2; }; _reject_unsafe_path "--out-dir" "$2"; OUT_DIR="$2"; shift 2 ;;
    --version) [ $# -ge 2 ] || { echo "error: --version needs a value" >&2; exit 2; }; VERSION="$2"; shift 2 ;;
    --compress) [ $# -ge 2 ] || { echo "error: --compress needs zstd, gz, or none" >&2; exit 2; }; [ -n "$2" ] || { echo "error: --compress must not be empty" >&2; exit 2; }; COMPRESS="$2"; shift 2 ;;
    --no-tar) COMPRESS="none"; shift ;;
    --raw) RAW_COPY=1; shift ;;
    --from-git-ref) [ $# -ge 2 ] || { echo "error: --from-git-ref needs a git ref" >&2; exit 2; }; [ -n "$2" ] && [[ "$2" != *[[:cntrl:]]* ]] || { echo "error: unsafe --from-git-ref" >&2; exit 2; }; FROM_GIT_REF="$2"; shift 2 ;;
    --gpu-sysext) [ $# -ge 2 ] || { echo "error: --gpu-sysext needs a .raw path" >&2; exit 2; }; _reject_unsafe_path "--gpu-sysext" "$2"; GPU_SYSEXT="$2"; shift 2 ;;
    --gpu-sysext=*) _reject_unsafe_path "--gpu-sysext" "${1#*=}"; GPU_SYSEXT="${1#*=}"; shift ;;
    --gpu-sysext-krelease) [ $# -ge 2 ] || { echo "error: --gpu-sysext-krelease needs a value" >&2; exit 2; }; [ -n "$2" ] && [[ "$2" != *[[:cntrl:]]* ]] || { echo "error: unsafe --gpu-sysext-krelease" >&2; exit 2; }; GPU_SYSEXT_KRELEASE="$2"; shift 2 ;;
    --gpu-sysext-krelease=*) [ -n "${1#*=}" ] && [[ "${1#*=}" != *[[:cntrl:]]* ]] || { echo "error: unsafe --gpu-sysext-krelease" >&2; exit 2; }; GPU_SYSEXT_KRELEASE="${1#*=}"; shift ;;
    --gpu-sysext-abi-file) [ $# -ge 2 ] || { echo "error: --gpu-sysext-abi-file needs a path" >&2; exit 2; }; _reject_unsafe_path "--gpu-sysext-abi-file" "$2"; GPU_SYSEXT_ABI_FILE="$2"; shift 2 ;;
    --gpu-sysext-abi-file=*) _reject_unsafe_path "--gpu-sysext-abi-file" "${1#*=}"; GPU_SYSEXT_ABI_FILE="${1#*=}"; shift ;;
    --gpu-sysext-abi-sha256) [ $# -ge 2 ] || { echo "error: --gpu-sysext-abi-sha256 needs a 64-hex sha256" >&2; exit 2; }; [ -n "$2" ] || { echo "error: --gpu-sysext-abi-sha256 must not be empty" >&2; exit 2; }; GPU_SYSEXT_ABI_SHA256="$2"; shift 2 ;;
    --gpu-sysext-abi-sha256=*) [ -n "${1#*=}" ] || { echo "error: --gpu-sysext-abi-sha256 must not be empty" >&2; exit 2; }; GPU_SYSEXT_ABI_SHA256="${1#*=}"; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --verify) [ $# -ge 2 ] || { echo "error: --verify needs a bundle directory" >&2; exit 2; }; _reject_unsafe_path "--verify" "$2"; VERIFY_DIR="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown option: $1" >&2; exit 2 ;;
  esac
done

verify_bundle() {
  local dir="$1" q
  [ ! -L "$dir" ] && [ -d "$dir" ] || { echo "verify: not a regular directory: $(_scrub_path "$dir")" >&2; return 1; }
  for req in SHA256SUMS MANIFEST.json README.md run-wcos-vm.sh run-wcos-vm.ps1; do
    [ ! -L "$dir/$req" ] && [ -f "$dir/$req" ] || { echo "verify: missing or symlink $req in $dir" >&2; return 1; }
  done
  (cd "$dir" && sha256sum -c --quiet SHA256SUMS) || {
    echo "verify: SHA256SUMS mismatch in $dir" >&2
    return 1
  }
  bash -n "$dir/run-wcos-vm.sh" || { echo "verify: run-wcos-vm.sh syntax error" >&2; return 1; }
  if command -v pwsh >/dev/null 2>&1; then
    pwsh -NoProfile -Command "[System.Management.Automation.Language.Parser]::ParseFile('$dir/run-wcos-vm.ps1', [ref]\$null, [ref]\$e) | Out-Null; if (\$e.Count -gt 0) { exit 1 }" \
      || { echo "verify: run-wcos-vm.ps1 syntax error" >&2; return 1; }
  fi
  python3 - "$dir" <<'PYEOF'
import hashlib, json, os, sys
d = sys.argv[1]
def _no_dups(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k}")
        out[k] = v
    return out

def _no_const(tok):
    raise ValueError(f"disallowed JSON constant: {tok}")

mp = os.path.join(d, "MANIFEST.json")
if os.path.islink(mp) or not os.path.isfile(mp) or os.path.getsize(mp) > 4 * 1024 * 1024:
    raise SystemExit("verify: MANIFEST.json invalid or exceeds 4 MiB cap")
with open(mp, "r", encoding="utf-8") as _mf:
    m = json.loads(_mf.read(4 * 1024 * 1024 + 1), object_pairs_hook=_no_dups, parse_constant=_no_const)
for k in ("format_version", "variant", "preview_version", "built_at_utc", "files"):
    if k not in m:
        raise SystemExit(f"verify: MANIFEST.json missing key {k}")
if not m["files"]:
    raise SystemExit("verify: MANIFEST.json files list is empty")
for entry in m["files"]:
    ename = entry.get("name", "")
    if not isinstance(ename, str) or not ename or "/" in ename or ename in (".", ".."):
        raise SystemExit(f"verify: unsafe manifest filename: {ename!r}")
    path = os.path.join(d, ename)
    if os.path.islink(path) or not os.path.isfile(path):
        raise SystemExit(f"verify: listed file missing: {entry['name']}")
    sz = os.path.getsize(path)
    if sz != entry["bytes"]:
        raise SystemExit(f"verify: size mismatch for {entry['name']}: {sz} != {entry['bytes']}")
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1048576), b""):
            h.update(chunk)
    if h.hexdigest() != entry["sha256"]:
        raise SystemExit(f"verify: sha256 mismatch for {entry['name']}")
PYEOF
  for q in "$dir"/wcos-*.qcow2 "$dir"/wcos-*.img; do
    [ ! -f "$q" ] || python3 "$TEST_ONLY_CHECK" "$q" >/dev/null || { echo "verify: refused $q" >&2; return 1; }
  done
  if command -v qemu-img >/dev/null 2>&1; then
    for q in "$dir"/wcos-*.qcow2; do
      if [ -f "$q" ]; then
        qemu-img check -q "$q" || { echo "verify: qemu-img check failed on $q" >&2; return 1; }
      fi
    done
  fi
  echo "verify: OK ($dir)"
}

if [ -n "$VERIFY_DIR" ]; then
  _reject_unsafe_path "--verify" "$VERIFY_DIR"
  verify_bundle "$VERIFY_DIR"
  exit 0
fi

if ! [[ "$VERSION" =~ ^[A-Za-z0-9._+-]+$ ]] || [[ "$VERSION" == *".."* ]]; then
  echo "error: unsafe --version value (allowed: [A-Za-z0-9._+-], no '..'): $VERSION" >&2
  exit 2
fi
_reject_unsafe_path "--out-dir" "$OUT_DIR"
if [ -n "$SRC_IMG" ]; then
  _reject_unsafe_path "--image" "$SRC_IMG"
  _reject_unreadable_file "--image" "$SRC_IMG"
fi
if [ -n "$GPU_SYSEXT" ]; then
  _reject_unsafe_path "--gpu-sysext" "$GPU_SYSEXT"
  _reject_unreadable_file "--gpu-sysext" "$GPU_SYSEXT"
fi
if [ -n "$GPU_SYSEXT_ABI_FILE" ]; then
  _reject_unsafe_path "--gpu-sysext-abi-file" "$GPU_SYSEXT_ABI_FILE"
  _reject_unreadable_file "--gpu-sysext-abi-file" "$GPU_SYSEXT_ABI_FILE"
fi
if [ -n "$GPU_SYSEXT_ABI_SHA256" ] && ! [[ "$GPU_SYSEXT_ABI_SHA256" =~ ^[0-9a-fA-F]{64}$ ]]; then
  echo "error: --gpu-sysext-abi-sha256 must be 64 hex chars" >&2
  exit 2
fi
if [ -n "${SOURCE_DATE_EPOCH+x}" ] && ! [[ "$SOURCE_DATE_EPOCH" =~ ^[0-9]+$ ]]; then
  echo "error: SOURCE_DATE_EPOCH must be a non-negative integer" >&2
  exit 2
fi
if [ -n "${TMPDIR+x}" ]; then
  _reject_unsafe_path "TMPDIR" "$TMPDIR"
fi

case "$VARIANT" in
  systemd|wine) ;;
  *) echo "error: --variant must be systemd or wine (got '$VARIANT')" >&2; exit 2 ;;
esac
if [ -n "$COMPRESS" ]; then
  case "$COMPRESS" in
    zstd|gz|none) ;;
    *) echo "error: --compress must be zstd, gz, or none (got '$COMPRESS')" >&2; exit 2 ;;
  esac
fi
if [ -e "$OUT_DIR" ] && [ ! -d "$OUT_DIR" ]; then
  echo "error: --out-dir exists and is not a directory: $(_scrub_path "$OUT_DIR")" >&2
  exit 2
fi
if [ "$(realpath -m -- "$OUT_DIR" 2>/dev/null || true)" = "/" ]; then
  echo "error: refusing root directory for --out-dir" >&2
  exit 2
fi
if [ -z "$VERSION" ] || [[ "$VERSION" == */* ]] || [[ "$VERSION" == *".."* ]] || [[ "$VERSION" =~ [[:space:][:cntrl:]] ]]; then
  echo "error: unsafe --version value" >&2
  exit 2
fi

if [ -z "$SRC_IMG" ]; then
  if [ "$VARIANT" = "systemd" ]; then
    SRC_IMG="$ROOT/kernel/systemd-image/work/wcos-systemd.img"
  else
    SRC_IMG="$ROOT/kernel/systemd-image/work/wcos-systemd-wine.img"
  fi
fi
if [ "$DRY_RUN" = 0 ]; then
  [ ! -L "$SRC_IMG" ] && [ ! -p "$SRC_IMG" ] && [ -f "$SRC_IMG" ] && [ -r "$SRC_IMG" ] || { echo "error: source image not a readable regular file: $(_scrub_path "$SRC_IMG")" >&2; exit 1; }
  _reject_readonly_dir "--out-dir" "$OUT_DIR"
  SRC_IMG="$(realpath "$SRC_IMG")"
  mkdir -p "$OUT_DIR"
  _reject_readonly_dir "--out-dir" "$OUT_DIR"
  OUT_DIR="$(cd "$OUT_DIR" && pwd)"
else
  if [ -e "$SRC_IMG" ]; then
    SRC_IMG="$(realpath "$SRC_IMG")"
  fi
fi

# The desktop image signs in without a password: never package it, whatever its file name (DN-0002).
if [ -f "$SRC_IMG" ]; then
  python3 "$TEST_ONLY_CHECK" "$SRC_IMG" >/dev/null || exit 1
fi

ORIG_ROOT="$ROOT"
WT_DIR=""
cleanup_worktree() {
  if [ -n "$WT_DIR" ]; then
    git -C "$ORIG_ROOT" worktree remove --force "$WT_DIR" >/dev/null 2>&1 || rm -rf "$WT_DIR"
  fi
}
if [ -n "$FROM_GIT_REF" ]; then
  git -C "$ORIG_ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1 || {
    echo "error: --from-git-ref requires a git repository" >&2; exit 1
  }
  RESOLVED_REF="$(git -C "$ORIG_ROOT" rev-parse --verify "${FROM_GIT_REF}^{commit}" 2>/dev/null)" || {
    echo "error: --from-git-ref could not resolve commit: $FROM_GIT_REF" >&2; exit 1
  }
  WT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/wcos-preview-wt.XXXXXX")"
  chmod 700 "$WT_DIR" 2>/dev/null || true
  trap cleanup_worktree EXIT INT TERM
  git -C "$ORIG_ROOT" worktree add --detach --quiet "$WT_DIR" "$RESOLVED_REF"
  ROOT="$WT_DIR"
  HERE="$WT_DIR/kernel/preview"
  if [ ! -f "$HERE/run-wcos-vm.sh" ] || [ ! -f "$HERE/run-wcos-vm.ps1" ]; then
    echo "error: ref $FROM_GIT_REF does not contain kernel/preview/ launchers" >&2
    exit 1
  fi
fi

if [ -z "$COMPRESS" ]; then
  if command -v zstd >/dev/null 2>&1; then COMPRESS="zstd"; else COMPRESS="gz"; fi
fi
case "$COMPRESS" in
  zstd|gz|none) ;;
  *) echo "error: --compress must be zstd, gz, or none (got '$COMPRESS')" >&2; exit 2 ;;
esac

if [ "$RAW_COPY" = 0 ]; then
  command -v qemu-img >/dev/null 2>&1 || { echo "error: qemu-img required to convert to qcow2 (or pass --raw)" >&2; exit 1; }
fi

# Reproducible timestamp
if [ -n "${SOURCE_DATE_EPOCH:-}" ]; then
  EPOCH="$SOURCE_DATE_EPOCH"
elif git -C "$ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  EPOCH="$(git -C "$ROOT" log -1 --format=%ct 2>/dev/null || echo 0)"
else
  EPOCH=0
fi
BUILT_UTC="$(python3 -c "import datetime, sys; print(datetime.datetime.fromtimestamp(int(sys.argv[1]), datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'))" "$EPOCH")"

GIT_COMMIT="unknown"
GIT_DIRTY="false"
if git -C "$ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  GIT_COMMIT="$(git -C "$ROOT" rev-parse --short=12 HEAD 2>/dev/null || echo unknown)"
  if [ -n "$(git -C "$ROOT" status --porcelain --untracked-files=no -- . ':!docs/WORKBOARD.md' 2>/dev/null || true)" ]; then
    GIT_DIRTY="true"
  fi
fi
KVER="7.3.9"
for _vf in "$ORIG_ROOT/kernel/boot/work/VERSION" "$ROOT/kernel/boot/work/VERSION"; do
  if [ ! -L "$_vf" ] && [ ! -p "$_vf" ] && [ -f "$_vf" ] && [ -r "$_vf" ]; then
    _vraw="$(head -c 128 "$_vf" | tr -d '\r\n')"
    [ -n "$_vraw" ] && { KVER="$_vraw"; break; }
  fi
done

BUNDLE_NAME="wcos-vm-preview-${VARIANT}-${VERSION}"
BUNDLE_DIR="$OUT_DIR/$BUNDLE_NAME"

GPU_SYSEXT_JSON=""
if [ -n "$GPU_SYSEXT" ]; then
  [ ! -L "$GPU_SYSEXT" ] && [ ! -p "$GPU_SYSEXT" ] && [ -f "$GPU_SYSEXT" ] || { echo "error: GPU sysext not found or non-regular: $GPU_SYSEXT" >&2; exit 2; }
  case "$GPU_SYSEXT" in
    *.raw) ;;
    *) echo "error: GPU sysext must be a .raw image: $GPU_SYSEXT" >&2; exit 2 ;;
  esac
  GPU_SYSEXT="$(realpath "$GPU_SYSEXT")"
  SYSEXT_VERIFIER="$ORIG_ROOT/kernel/sysext/verify-gpu-sysext.py"
  [ -f "$SYSEXT_VERIFIER" ] || SYSEXT_VERIFIER="$ROOT/kernel/sysext/verify-gpu-sysext.py"
  [ -f "$SYSEXT_VERIFIER" ] || { echo "error: missing verifier $SYSEXT_VERIFIER" >&2; exit 1; }
  TARGET_KREL="${GPU_SYSEXT_KRELEASE:-$KVER}"
  vargs=(python3 "$SYSEXT_VERIFIER" "$GPU_SYSEXT" --expected-kernel-release "$TARGET_KREL" --json)
  if [ -n "$GPU_SYSEXT_ABI_SHA256" ]; then
    vargs+=(--expected-abi-sha256 "$GPU_SYSEXT_ABI_SHA256")
  else
    abi_f="$GPU_SYSEXT_ABI_FILE"
    if [ -z "$abi_f" ] && [ -f "$ORIG_ROOT/kernel/boot/work/MODULES_ABI.sha256" ]; then
      abi_f="$ORIG_ROOT/kernel/boot/work/MODULES_ABI.sha256"
    fi
    if [ -n "$abi_f" ]; then
      [ ! -L "$abi_f" ] && [ ! -p "$abi_f" ] && [ -f "$abi_f" ] || { echo "error: GPU sysext ABI file not found or non-regular: $abi_f" >&2; exit 2; }
      fsize=$(stat -c %s "$abi_f")
      first_tok=$(head -c 256 "$abi_f" | awk 'NR==1 {print $1; exit}')
      if [ "$fsize" -le 128 ] && [[ "$first_tok" =~ ^[0-9a-fA-F]{64}$ ]]; then
        vargs+=(--expected-abi-sha256 "$first_tok")
      else
        vargs+=(--abi-file "$abi_f")
      fi
    fi
  fi
  if [ -f "${GPU_SYSEXT}.sha256" ]; then
    vargs+=(--sha256-file "${GPU_SYSEXT}.sha256")
  fi
  GPU_SYSEXT_JSON="$("${vargs[@]}")" || {
    echo "error: GPU sysext verification failed for $GPU_SYSEXT" >&2
    exit 1
  }
fi

if [ "$DRY_RUN" = 1 ]; then
  echo "PACKAGE-VM-PREVIEW-DRY-RUN:"
  echo "  variant=$VARIANT"
  echo "  version=$VERSION"
  echo "  kernel_version=${GPU_SYSEXT_KRELEASE:-$KVER}"
  echo "  source_image=$SRC_IMG"
  echo "  bundle_dir=$BUNDLE_DIR"
  echo "  compress=$COMPRESS"
  if [ -n "$GPU_SYSEXT" ]; then
    python3 - "$GPU_SYSEXT" "$GPU_SYSEXT_JSON" <<'PYDRY'
import json, os, sys
raw_path, raw_json = sys.argv[1], sys.argv[2]
rep = json.loads(raw_json)
print(f"  gpu_sysext={os.path.basename(raw_path)}")
print(f"  gpu_sysext_extension={rep.get('extension_name')}")
print(f"  gpu_sysext_branch={rep.get('branch')}")
print(f"  gpu_sysext_driver_version={rep.get('driver_version')}")
print(f"  gpu_sysext_kernel_release={rep.get('kernel_release')}")
print(f"  gpu_sysext_abi_sha256={rep.get('kernel_abi_sha256')}")
PYDRY
  else
    echo "  gpu_sysext=none"
  fi
  exit 0
fi

mkdir -p "$OUT_DIR"
rm -rf "$BUNDLE_DIR"
mkdir -p "$BUNDLE_DIR"

# 1. Package disk image
if [ "$RAW_COPY" = 1 ]; then
  IMG_NAME="wcos-${VARIANT}.img"
  cp --sparse=auto "$SRC_IMG" "$BUNDLE_DIR/$IMG_NAME"
else
  IMG_NAME="wcos-${VARIANT}.qcow2"
  SRC_FMT="raw"
  case "$SRC_IMG" in *.qcow2) SRC_FMT="qcow2" ;; esac
  qemu-img convert -f "$SRC_FMT" -O qcow2 -c "$SRC_IMG" "$BUNDLE_DIR/$IMG_NAME"
fi

# 2. Copy launcher scripts (Linux/WSL2 bash + Windows PowerShell)
install -m 0755 "$HERE/run-wcos-vm.sh" "$BUNDLE_DIR/run-wcos-vm.sh"
install -m 0644 "$HERE/run-wcos-vm.ps1" "$BUNDLE_DIR/run-wcos-vm.ps1"
if [ -n "$GPU_SYSEXT" ]; then
  install -m 0644 "$GPU_SYSEXT" "$BUNDLE_DIR/$(basename "$GPU_SYSEXT")"
fi

# 3. Generate tester README.md inside the bundle
if [ "$VARIANT" = "wine" ]; then
  VARIANT_INCLUDED="WCOS Linux ${KVER} kernel, systemd UEFI boot with A/B boot
  counting (\`systemd-boot\` + \`systemd-bless-boot\`), default-deny \`nftables\`
  boot firewall, built-in YARA+SHA-256 security scanner broker (with seccomp-BPF
  allow-list), Wine 10.0 (\`amd64\`+\`i386\`) with pre-baked read-only
  \`/usr/share/wcos/wine-prefix-template\`, \`wcos-run\` two-scope launcher +
  \`binfmt_misc\` (\`wcos-wine\`), pinned \`7zr.exe\` (\`/opt/wcos/apps/7zr.exe\`),
  and non-root test user \`wcos-user\`. Launchers default to \`3G\` RAM for the
  Wine variant (override with \`--mem\` / \`-Mem\`)."
else
  VARIANT_INCLUDED="WCOS Linux ${KVER} kernel, systemd UEFI boot with A/B boot
  counting (\`systemd-boot\` + \`systemd-bless-boot\`), default-deny \`nftables\`
  boot firewall, and the built-in security scanner broker. Launchers default to
  \`2G\` RAM (override with \`--mem\` / \`-Mem\`)."
fi
cat <<READMEEOF > "$BUNDLE_DIR/README.md"
# WCOS VM Image Preview (${VARIANT}, ${VERSION})

This is a technical tester preview of **WCOS** (working name) packaged as a UEFI
QEMU virtual machine image.

## What this preview includes (and does not include yet)
- **Included:** ${VARIANT_INCLUDED}
- **Not included yet:** the WCOS desktop shell (targeted for Phase 3). This
  preview boots on the serial console and runs the built-in boot self-test.
- **Clean-room & open source:** no proprietary OS binaries or assets are
  included. See the repository's \`docs/CLEAN_ROOM_AND_IP_GUIDELINES.md\`.

## Host prerequisites (Linux / WSL2)
Install QEMU (x86_64) and OVMF UEFI firmware (no \`sudo\` is needed to boot):
- Debian / Ubuntu: \`sudo apt install qemu-system-x86 qemu-utils ovmf\`
- Fedora: \`sudo dnf install qemu-system-x86 qemu-img edk2-ovmf\`
- Arch: \`sudo pacman -S qemu-full edk2-ovmf\`

For fast hardware-accelerated boots (\`accel=kvm\`), your user should have
read/write access to \`/dev/kvm\` (usually membership in the \`kvm\` group).
Without \`/dev/kvm\`, the launcher automatically falls back to software
emulation (\`accel=tcg\`).

## Quick start
1. Verify integrity:
   \`\`\`bash
   sha256sum -c SHA256SUMS
   \`\`\`
2. Check host prerequisites without booting:
   \`\`\`bash
   ./run-wcos-vm.sh --check
   \`\`\`
3. Boot the VM (writes go to a temporary overlay; \`${IMG_NAME}\` is never modified):
   \`\`\`bash
   ./run-wcos-vm.sh
   \`\`\`
   To capture the serial console to a file instead of the terminal:
   \`\`\`bash
   ./run-wcos-vm.sh --serial-log boot.log --timeout 300
   \`\`\`
   To keep changes across runs in a folder:
   \`\`\`bash
   ./run-wcos-vm.sh --persist ./vm-state
   \`\`\`

## Host prerequisites (Windows PowerShell)
Install QEMU for Windows (includes OVMF UEFI firmware under \`share\`):
- \`winget install SoftwareFreedomConservancy.QEMU\`

No administrator rights are needed to boot. Enable **Windows Hypervisor Platform**
for fast \`whpx\` acceleration; otherwise \`run-wcos-vm.ps1\` automatically falls
back to software emulation (\`tcg\`).

1. Check host prerequisites and \`SHA256SUMS\` without booting:
   \`\`\`powershell
   .\\run-wcos-vm.ps1 -Check
   \`\`\`
2. Boot the VM (writes go to a temporary overlay; \`${IMG_NAME}\` is never modified):
   \`\`\`powershell
   .\\run-wcos-vm.ps1
   \`\`\`
   To capture the serial console to a file:
   \`\`\`powershell
   .\\run-wcos-vm.ps1 -SerialLog .\\boot.log -Timeout 300
   \`\`\`
   To keep changes across runs in a folder:
   \`\`\`powershell
   .\\run-wcos-vm.ps1 -Persist .\\vm-state
   \`\`\`

## Expected boot output
Look for:
- \`WCOS-SELFTEST: boot-assessment ... boot-complete=active ... bless=good\`
- \`WCOS-SELFTEST: phase1-slot3 firewall=active ...\`
- Clean power-off (\`reboot: Power down\`) at the end of the self-test boot.

## Build provenance
- Variant: \`${VARIANT}\`
- Preview version: \`${VERSION}\`
- Kernel version: \`${KVER}\`
- Built at (UTC): \`${BUILT_UTC}\`
- See \`MANIFEST.json\` for full SHA-256 digests and sizes.
READMEEOF

# 4. Write MANIFEST.json (deterministic key order)
python3 - "$BUNDLE_DIR" "$SRC_IMG" "$IMG_NAME" "$VARIANT" "$VERSION" "${GPU_SYSEXT_KRELEASE:-$KVER}" "$GIT_COMMIT" "$GIT_DIRTY" "$BUILT_UTC" "$GPU_SYSEXT" "$GPU_SYSEXT_JSON" <<'PYEOF'
import hashlib, json, os, sys

bundle_dir, src_img, img_name, variant, version, kver, commit, dirty, built_utc, gpu_sysext_path, gpu_sysext_json = sys.argv[1:12]

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1048576), b""):
            h.update(chunk)
    return h.hexdigest()

files = []
for name in sorted(os.listdir(bundle_dir)):
    if name in ("MANIFEST.json", "SHA256SUMS"):
        continue
    p = os.path.join(bundle_dir, name)
    if os.path.isfile(p):
        files.append({
            "name": name,
            "bytes": os.path.getsize(p),
            "sha256": sha256_file(p),
        })

base_features = [
    "systemd-uefi",
    "ab-boot-counting",
    "nftables-firewall",
    "scanner-broker",
]
features = base_features + (
    ["wine-10", "wine-prefix-template", "wcos-run-launcher"]
    if variant == "wine"
    else []
)

manifest = {
    "format_version": 1,
    "variant": variant,
    "recommended_mem_mib": 3072 if variant == "wine" else 2048,
    "features": features,
    "preview_version": version,
    "kernel_version": kver,
    "git_commit": commit,
    "git_dirty": dirty == "true",
    "built_at_utc": built_utc,
    "source_image": {
        "basename": os.path.basename(src_img),
        "bytes": os.path.getsize(src_img),
        "sha256": sha256_file(src_img),
    },
    "packaged_image": next(f for f in files if f["name"] == img_name),
    "files": files,
}
if gpu_sysext_path:
    rep = json.loads(gpu_sysext_json)
    sysext_name = os.path.basename(gpu_sysext_path)
    sysext_entry = next(f for f in files if f["name"] == sysext_name)
    features.append("gpu-sysext")
    manifest["gpu_sysext"] = {
        "name": sysext_name,
        "bytes": sysext_entry["bytes"],
        "sha256": sysext_entry["sha256"],
        "extension_name": rep.get("extension_name"),
        "branch": rep.get("branch"),
        "driver_version": rep.get("driver_version"),
        "kernel_release": rep.get("kernel_release"),
        "kernel_abi_sha256": rep.get("kernel_abi_sha256"),
    }

m_tmp = os.path.join(bundle_dir, "MANIFEST.json.tmp")
with open(m_tmp, "w", encoding="utf-8") as out:
    json.dump(manifest, out, indent=2, sort_keys=False, allow_nan=False)
    out.write("\n")
    out.flush()
    os.fsync(out.fileno())
os.replace(m_tmp, os.path.join(bundle_dir, "MANIFEST.json"))
PYEOF

# 5. Write deterministic SHA256SUMS covering every file in the bundle (including MANIFEST.json)
(
  cd "$BUNDLE_DIR"
  LC_ALL=C find . -maxdepth 1 -type f ! -name 'SHA256SUMS*' -printf '%f\n' \
    | LC_ALL=C sort \
    | xargs sha256sum > SHA256SUMS.tmp
  mv SHA256SUMS.tmp SHA256SUMS
)

# Normalize mtimes for reproducible archives
find "$BUNDLE_DIR" -exec touch -h -d "@$EPOCH" {} +

# Verify the freshly built bundle
verify_bundle "$BUNDLE_DIR"

# 6. Optional deterministic tarball
ARCHIVE=""
if [ "$COMPRESS" != "none" ]; then
  if [ "$COMPRESS" = "zstd" ]; then
    ARCHIVE="$OUT_DIR/${BUNDLE_NAME}.tar.zst"
    tar --sort=name --mtime="@$EPOCH" --owner=0 --group=0 --numeric-owner -C "$OUT_DIR" -cf - "$BUNDLE_NAME" \
      | zstd -q -f -19 --no-progress -o "$ARCHIVE"
  else
    ARCHIVE="$OUT_DIR/${BUNDLE_NAME}.tar.gz"
    tar --sort=name --mtime="@$EPOCH" --owner=0 --group=0 --numeric-owner -C "$OUT_DIR" -cf - "$BUNDLE_NAME" \
      | gzip -n -9 > "$ARCHIVE"
  fi
  (cd "$OUT_DIR" && sha256sum "$(basename "$ARCHIVE")" > "$(basename "$ARCHIVE").sha256")
  echo "archive: $ARCHIVE ($(du -sh "$ARCHIVE" | cut -f1))"
fi

echo "bundle:  $BUNDLE_DIR ($(du -sh "$BUNDLE_DIR" | cut -f1))"
