#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Preflight release verifier for WCOS VM preview bundles and archives (.tar.zst / .tar.gz).
# Zero sudo, read-only on inputs. Verifies archive .sha256 sidecars, safe tar paths,
# bundle cleanliness, SHA256SUMS, MANIFEST.json schema, and Linux/Windows launchers.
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
SKIP_LAUNCHER_CHECK=0
REQUIRE_SIDECAR=1
STRICT_RELEASE=0
REQUIRE_GPU_SYSEXT=0
EXPECTED_KERNEL_ABI_FILE=""
EXPECTED_KERNEL_ABI_SHA256=""
TARGETS=()

usage() {
  cat <<'USAGE'
Usage: verify-preview-release.sh [options] <bundle-dir|archive.tar.zst|archive.tar.gz> [...]

Options:
  --skip-launcher-check   Skip invoking run-wcos-vm.sh --check (syntax/presence still checked)
  --allow-missing-sidecar Do not fail if an archive lacks a .sha256 sidecar file
  --strict-release        Publish gate: require git_dirty=false, valid git_commit, and .sha256 sidecars
  --require-gpu-sysext    Require an ABI-locked GPU systemd-sysext .raw and manifest entry
  --expected-kernel-abi-file PATH   Require GPU sysext ABI lockstep with MODULES_ABI.sha256 or Module.symvers
  --expected-kernel-abi-sha256 HEX  Require GPU sysext ABI lockstep with this 64-hex SHA-256
  -h, --help              Show this help
USAGE
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --skip-launcher-check) SKIP_LAUNCHER_CHECK=1; shift ;;
    --allow-missing-sidecar) REQUIRE_SIDECAR=0; shift ;;
    --strict-release) STRICT_RELEASE=1; REQUIRE_SIDECAR=1; shift ;;
    --require-gpu-sysext) REQUIRE_GPU_SYSEXT=1; shift ;;
    --expected-kernel-abi-file)
      [ $# -ge 2 ] || { echo "verify-preview-release: --expected-kernel-abi-file requires a path" >&2; exit 2; }
      _reject_unsafe_path "--expected-kernel-abi-file" "$2"
      EXPECTED_KERNEL_ABI_FILE="$2"; shift 2 ;;
    --expected-kernel-abi-file=*)
      _reject_unsafe_path "--expected-kernel-abi-file" "${1#*=}"
      EXPECTED_KERNEL_ABI_FILE="${1#*=}"; shift ;;
    --expected-kernel-abi-sha256)
      [ $# -ge 2 ] || { echo "verify-preview-release: --expected-kernel-abi-sha256 requires a 64-hex sha256" >&2; exit 2; }
      [ -n "$2" ] || { echo "verify-preview-release: --expected-kernel-abi-sha256 must not be empty" >&2; exit 2; }
      EXPECTED_KERNEL_ABI_SHA256="$2"; shift 2 ;;
    --expected-kernel-abi-sha256=*)
      [ -n "${1#*=}" ] || { echo "verify-preview-release: --expected-kernel-abi-sha256 must not be empty" >&2; exit 2; }
      EXPECTED_KERNEL_ABI_SHA256="${1#*=}"; shift ;;
    -h|--help) usage; exit 0 ;;
    -*) echo "verify-preview-release: unknown option: $1" >&2; exit 2 ;;
    *) TARGETS+=("$1"); shift ;;
  esac
done

if [ "${#TARGETS[@]}" -eq 0 ]; then
  usage >&2
  exit 2
fi

RESOLVED_EXPECTED_ABI=""
if [ -n "$EXPECTED_KERNEL_ABI_SHA256" ] && [ -n "$EXPECTED_KERNEL_ABI_FILE" ]; then
  echo "verify-preview-release: pass only one of --expected-kernel-abi-file or --expected-kernel-abi-sha256" >&2
  exit 2
fi
if [ -n "$EXPECTED_KERNEL_ABI_SHA256" ]; then
  if ! [[ "$EXPECTED_KERNEL_ABI_SHA256" =~ ^[0-9a-fA-F]{64}$ ]]; then
    echo "verify-preview-release: --expected-kernel-abi-sha256 must be 64 hex chars" >&2
    exit 2
  fi
  RESOLVED_EXPECTED_ABI="$EXPECTED_KERNEL_ABI_SHA256"
elif [ -n "$EXPECTED_KERNEL_ABI_FILE" ]; then
  _reject_unsafe_path "--expected-kernel-abi-file" "$EXPECTED_KERNEL_ABI_FILE"
  _reject_unreadable_file "--expected-kernel-abi-file" "$EXPECTED_KERNEL_ABI_FILE"
  [ ! -L "$EXPECTED_KERNEL_ABI_FILE" ] && [ ! -p "$EXPECTED_KERNEL_ABI_FILE" ] && [ -f "$EXPECTED_KERNEL_ABI_FILE" ] || { echo "verify-preview-release: ABI file not found or non-regular: $(_scrub_path "$EXPECTED_KERNEL_ABI_FILE")" >&2; exit 2; }
  fsize=$(stat -c %s "$EXPECTED_KERNEL_ABI_FILE")
  first_tok=$(head -c 256 "$EXPECTED_KERNEL_ABI_FILE" | awk 'NR==1 {print $1; exit}')
  if [ "$fsize" -le 128 ] && [[ "$first_tok" =~ ^[0-9a-fA-F]{64}$ ]]; then
    RESOLVED_EXPECTED_ABI="$first_tok"
  else
    RESOLVED_EXPECTED_ABI="$(sha256sum "$EXPECTED_KERNEL_ABI_FILE" | awk '{print $1}')"
  fi
fi

PASS=0
FAIL=0
ok()   { PASS=$((PASS + 1)); echo "  ok   $1"; }
fail() { FAIL=$((FAIL + 1)); echo "  FAIL $1" >&2; }

if [ -n "${TMPDIR+x}" ]; then _reject_unsafe_path "TMPDIR" "$TMPDIR"; fi
TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/wcos-verify-release.XXXXXX")"
chmod 700 "$TMP_ROOT" 2>/dev/null || true
trap 'rm -rf "$TMP_ROOT"' EXIT INT TERM

verify_bundle_dir() {
  local dir="$1"
  local label="$2"
  echo "=== Verifying $label ==="

  if [ -L "$dir" ] || [ ! -d "$dir" ]; then
    fail "$label: directory does not exist or is a symlink ($dir)"
    return
  fi

  # 1. Required metadata & launcher files
  local req
  for req in MANIFEST.json SHA256SUMS README.md run-wcos-vm.sh run-wcos-vm.ps1; do
    if [ ! -L "$dir/$req" ] && [ -f "$dir/$req" ] && [ -s "$dir/$req" ]; then
      ok "$label: $req present and non-empty"
    else
      fail "$label: missing or empty $req"
    fi
  done

  # 2. SHA256SUMS verification
  if (cd "$dir" && sha256sum -c SHA256SUMS >/dev/null 2>&1); then
    ok "$label: SHA256SUMS verified"
  else
    fail "$label: SHA256SUMS verification failed"
  fi

  # 3. MANIFEST.json schema, cross-checks, and bundle cleanliness (no stray files)
  if python3 - "$dir" "$STRICT_RELEASE" "$REQUIRE_GPU_SYSEXT" "$RESOLVED_EXPECTED_ABI" <<'PY'
import hashlib
import json
import os
import sys

bdir = sys.argv[1]
strict_release = (sys.argv[2] == "1")
require_gpu_sysext = (sys.argv[3] == "1")
expected_abi = sys.argv[4].strip().lower()
manifest_path = os.path.join(bdir, "MANIFEST.json")
sums_path = os.path.join(bdir, "SHA256SUMS")

def _no_dups(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ValueError(f"duplicate JSON key: {k}")
        d[k] = v
    return d

def _no_const(tok):
    raise ValueError(f"disallowed JSON constant: {tok}")

assert not os.path.islink(manifest_path) and os.path.isfile(manifest_path), "MANIFEST.json must be a regular file"
assert os.path.getsize(manifest_path) <= 4 * 1024 * 1024, "MANIFEST.json exceeds 4 MiB cap"
with open(manifest_path, encoding="utf-8") as f:
    m = json.loads(f.read(4 * 1024 * 1024 + 1), object_pairs_hook=_no_dups, parse_constant=_no_const)

assert not isinstance(m.get("format_version"), bool) and m.get("format_version") == 1, f"bad format_version: {m.get('format_version')}"
variant = m.get("variant")
assert variant in ("systemd", "wine"), f"bad variant: {variant}"
mem = m.get("recommended_mem_mib")
assert isinstance(mem, int) and not isinstance(mem, bool), f"bad recommended_mem_mib: {mem}"
if variant == "wine":
    assert mem >= 3072, f"wine recommended_mem_mib too low: {mem}"
else:
    assert mem >= 2048, f"systemd recommended_mem_mib too low: {mem}"

for k in ("preview_version", "kernel_version", "built_at_utc"):
    assert isinstance(m.get(k), str) and m[k].strip(), f"missing/empty {k}"
if strict_release:
    assert m.get("git_dirty") is False, f"strict-release: git_dirty must be false (got {m.get('git_dirty')!r})"
    gc = str(m.get("git_commit", "")).strip()
    assert len(gc) >= 7 and gc != "unknown" and all(c in "0123456789abcdefABCDEF" for c in gc), f"strict-release: invalid git_commit {gc!r}"

feats = m.get("features")
assert isinstance(feats, list) and "systemd-uefi" in feats, f"bad features: {feats}"
if variant == "wine":
    for need in ("wine-10", "wine-prefix-template"):
        assert need in feats, f"wine manifest missing feature {need}"

pkg = m.get("packaged_image") or {}
img_name = pkg.get("name", "")
assert img_name.endswith(".qcow2") and "/" not in img_name, f"bad packaged_image.name: {img_name}"
img_path = os.path.join(bdir, img_name)
assert os.path.isfile(img_path), f"missing packaged image: {img_name}"
assert os.path.getsize(img_path) == pkg.get("bytes"), "packaged_image.bytes mismatch"

# Parse SHA256SUMS (bounded 1 MiB, non-symlink regular file)
assert not os.path.islink(sums_path) and os.path.isfile(sums_path), "SHA256SUMS must be a regular file"
assert os.path.getsize(sums_path) <= 1024 * 1024, "SHA256SUMS exceeds 1 MiB cap"
sums = {}
with open(sums_path, encoding="utf-8") as f:
    for line in f.read(1024 * 1024 + 1).splitlines():
        line = line.strip()
        if not line:
            continue
        digest, fname = line.split(None, 1)
        fname = fname.lstrip("*")
        assert len(digest) == 64, f"bad digest in SHA256SUMS: {digest}"
        sums[fname] = digest.lower()

# Cross-check MANIFEST files vs SHA256SUMS and disk
files_list = m.get("files") or []
manifest_names = set()
for entry in files_list:
    name = entry.get("name")
    assert name and "/" not in name, f"bad file name in manifest: {name}"
    manifest_names.add(name)
    fpath = os.path.join(bdir, name)
    assert not os.path.islink(fpath) and os.path.isfile(fpath), f"manifest file missing or symlink: {name}"
    assert os.path.getsize(fpath) == entry.get("bytes"), f"size mismatch for {name}"
    assert sums.get(name) == str(entry.get("sha256", "")).lower(), f"SHA256SUMS mismatch for {name}"

expected_names = {"README.md", "run-wcos-vm.sh", "run-wcos-vm.ps1", img_name}
gpu_sysext = m.get("gpu_sysext")
if require_gpu_sysext:
    assert isinstance(gpu_sysext, dict), "missing required gpu_sysext metadata in MANIFEST.json"
if gpu_sysext is not None:
    assert isinstance(gpu_sysext, dict), "gpu_sysext must be an object"
    assert "gpu-sysext" in feats, "manifest with gpu_sysext must list 'gpu-sysext' in features"
    sname = gpu_sysext.get("name", "")
    assert isinstance(sname, str) and sname.endswith(".raw") and "/" not in sname, f"bad gpu_sysext.name: {sname!r}"
    spath = os.path.join(bdir, sname)
    assert os.path.isfile(spath), f"missing gpu_sysext file: {sname}"
    assert os.path.getsize(spath) == gpu_sysext.get("bytes"), "gpu_sysext.bytes mismatch"
    assert sums.get(sname) == str(gpu_sysext.get("sha256", "")).lower(), "gpu_sysext.sha256 mismatch vs SHA256SUMS"
    for rk in ("extension_name", "branch", "driver_version", "kernel_release"):
        assert isinstance(gpu_sysext.get(rk), str) and gpu_sysext[rk].strip(), f"missing gpu_sysext.{rk}"
    assert gpu_sysext["kernel_release"] == m["kernel_version"], (
        f"kernel lockstep mismatch: gpu_sysext.kernel_release={gpu_sysext['kernel_release']!r} "
        f"!= manifest.kernel_version={m['kernel_version']!r}"
    )
    if expected_abi:
        actual_abi = str(gpu_sysext.get("kernel_abi_sha256") or "").strip().lower()
        assert actual_abi == expected_abi, (
            f"kernel ABI lockstep mismatch: gpu_sysext.kernel_abi_sha256={actual_abi!r} != expected={expected_abi!r}"
        )
    expected_names.add(sname)
assert manifest_names == expected_names, f"manifest files {sorted(manifest_names)} != expected {sorted(expected_names)}"
expected_sums = expected_names | {"MANIFEST.json"}
assert set(sums.keys()) == expected_sums, f"SHA256SUMS keys {sorted(sums.keys())} != expected {sorted(expected_sums)}"

# Cleanliness: no stray files or subdirectories inside bundle
actual_entries = set(os.listdir(bdir))
allowed_entries = expected_names | {"MANIFEST.json", "SHA256SUMS"}
stray = sorted(actual_entries - allowed_entries)
assert not stray, f"stray/untracked files in bundle: {stray}"
PY
  then
    ok "$label: MANIFEST.json schema, sizes, SHA256SUMS cross-check, and cleanliness OK"
  else
    fail "$label: MANIFEST.json schema or cleanliness check failed"
  fi

  # 3a. No test-only image (the desktop image signs in without a password, DN-0002)
  local q found=0 refused=0
  for q in "$dir"/*.qcow2 "$dir"/*.img; do
    [ -f "$q" ] || continue
    found=1
    python3 "$ROOT/kernel/preview/check_test_only.py" "$q" >/dev/null || refused=1
  done
  if [ "$found" = 1 ] && [ "$refused" = 0 ]; then
    ok "$label: disk image isn't marked test-only"
  else
    fail "$label: disk image missing, unreadable or a test-only image"
  fi

  # 3b. Opt-in GPU systemd-sysext .raw deep verification (kernel/ABI lockstep + ext4 contents)
  local sysext_info=""
  sysext_info="$(python3 - "$dir/MANIFEST.json" <<'PYINFO' 2>/dev/null || true
import json, os, sys
if os.path.islink(sys.argv[1]) or not os.path.isfile(sys.argv[1]) or os.path.getsize(sys.argv[1]) > 4 * 1024 * 1024:
    raise SystemExit(1)
with open(sys.argv[1], encoding="utf-8") as _mf:
    m = json.loads(_mf.read(4 * 1024 * 1024 + 1))
g = m.get("gpu_sysext")
if isinstance(g, dict) and g.get("name"):
    print(g["name"])
    print(m.get("kernel_version", ""))
    print(g.get("kernel_abi_sha256") or "")
PYINFO
  )"
  if [ -n "$sysext_info" ]; then
    local sx_name sx_kver sx_abi sx_verifier
    sx_name="$(printf '%s\n' "$sysext_info" | sed -n '1p')"
    sx_kver="$(printf '%s\n' "$sysext_info" | sed -n '2p')"
    sx_abi="$(printf '%s\n' "$sysext_info" | sed -n '3p')"
    sx_verifier="$ROOT/kernel/sysext/verify-gpu-sysext.py"
    if [ ! -f "$sx_verifier" ]; then
      fail "$label: verify-gpu-sysext.py missing at $sx_verifier"
    else
      local -a sx_args=(python3 "$sx_verifier" "$dir/$sx_name" --expected-kernel-release "$sx_kver")
      local check_abi="${RESOLVED_EXPECTED_ABI:-$sx_abi}"
      if [ -n "$check_abi" ]; then
        sx_args+=(--expected-abi-sha256 "$check_abi")
      fi
      if "${sx_args[@]}" >/dev/null 2>&1; then
        ok "$label: GPU sysext $sx_name verified (krelease=$sx_kver ABI lockstep OK)"
      else
        fail "$label: GPU sysext $sx_name failed verify-gpu-sysext.py"
      fi
    fi
  fi

  # 4. Linux launcher checks
  if [ -x "$dir/run-wcos-vm.sh" ] && bash -n "$dir/run-wcos-vm.sh"; then
    ok "$label: run-wcos-vm.sh executable and bash -n clean"
  else
    fail "$label: run-wcos-vm.sh not executable or failed bash -n"
  fi

  if [ "$SKIP_LAUNCHER_CHECK" -eq 0 ] && command -v qemu-system-x86_64 >/dev/null 2>&1; then
    if "$dir/run-wcos-vm.sh" --check >/dev/null 2>&1; then
      ok "$label: run-wcos-vm.sh --check OK"
    else
      fail "$label: run-wcos-vm.sh --check failed"
    fi
  fi

  # 5. Windows PowerShell launcher sanity checks (balanced braces, code-only OVMF, PS5.1 quoting)
  if python3 - "$dir/run-wcos-vm.ps1" <<'PY'
import sys
import os
assert not os.path.islink(sys.argv[1]) and os.path.isfile(sys.argv[1]), "run-wcos-vm.ps1 must be regular file"
assert os.path.getsize(sys.argv[1]) <= 1024 * 1024, "run-wcos-vm.ps1 exceeds 1 MiB cap"
with open(sys.argv[1], encoding="utf-8") as _fh:
    t = _fh.read(1024 * 1024 + 1)
assert t.count("{") == t.count("}"), "unbalanced braces in run-wcos-vm.ps1"
for needle in ("code-only", "quotedArgs", "3072", "2048", "-Check", "-NoVerify"):
    assert needle in t, f"run-wcos-vm.ps1 missing {needle!r}"
PY
  then
    ok "$label: run-wcos-vm.ps1 syntax/features sanity OK"
  else
    fail "$label: run-wcos-vm.ps1 sanity check failed"
  fi
}

verify_archive() {
  local archive="$1"
  local base
  base="$(basename "$archive")"
  local dir
  dir="$(dirname "$archive")"

  if [ -L "$archive" ] || [ -p "$archive" ] || [ ! -f "$archive" ]; then
    fail "$base: archive does not exist or is non-regular ($archive)"
    return
  fi

  # 1. Sidecar .sha256 check
  local sidecar="${archive}.sha256"
  if [ -L "$sidecar" ] || [ -p "$sidecar" ]; then
    fail "$base: refusing symlink or FIFO .sha256 sidecar ($sidecar)"
    return
  elif [ -f "$sidecar" ]; then
    if [ "$(stat -c %s "$sidecar")" -gt 65536 ]; then
      fail "$base: .sha256 sidecar exceeds 64 KiB cap"
      return
    fi
    if (cd "$dir" && sha256sum -c "$(basename "$sidecar")" >/dev/null 2>&1); then
      ok "$base: .sha256 sidecar verified"
    else
      fail "$base: .sha256 sidecar mismatch"
    fi
  elif [ "$REQUIRE_SIDECAR" -eq 1 ]; then
    fail "$base: missing required .sha256 sidecar ($sidecar)"
  fi

  # 2. Safe tar member listing check (no absolute paths, no .., single top-level dir)
  local list_file="$TMP_ROOT/${base}.list"
  case "$archive" in
    *.tar.zst) zstd -dc "$archive" | tar -tf - | head -c 1048577 > "$list_file" ;;
    *.tar.gz|*.tgz) tar -tzf "$archive" | head -c 1048577 > "$list_file" ;;
    *) fail "$base: unsupported archive extension"; return ;;
  esac
  if [ "$(stat -c %s "$list_file")" -gt 1048576 ]; then
    fail "$base: tar member listing exceeds 1 MiB cap"
    return
  fi

  local top_dir=""
  if top_dir="$(python3 - "$list_file" <<'PY'
import sys
roots = set()
with open(sys.argv[1], encoding="utf-8") as f:
    for raw in f:
        p = raw.strip()
        if not p:
            continue
        if p.startswith("/") or ".." in p.split("/"):
            raise SystemExit(f"unsafe tar member path: {p}")
        roots.add(p.split("/", 1)[0])
if len(roots) != 1:
    raise SystemExit(f"expected single top-level directory, got: {sorted(roots)}")
print(next(iter(roots)))
PY
  )"; then
    ok "$base: safe tar layout (single root: $top_dir)"
  else
    fail "$base: unsafe or invalid tar member layout"
    return
  fi

  # 3. Extract and verify bundle
  local extract_dir
  extract_dir="$(mktemp -d "$TMP_ROOT/extract.XXXXXX")"
  chmod 700 "$extract_dir" 2>/dev/null || true
  case "$archive" in
    *.tar.zst) zstd -dc "$archive" | tar --no-same-owner --no-same-permissions -xf - -C "$extract_dir" ;;
    *.tar.gz|*.tgz) tar --no-same-owner --no-same-permissions -xzf "$archive" -C "$extract_dir" ;;
  esac

  verify_bundle_dir "$extract_dir/$top_dir" "$base"
  rm -rf "$extract_dir"
}

for target in "${TARGETS[@]}"; do
  _reject_unsafe_path "target" "$target"
  _reject_unreadable_file "target" "$target"
  if [ -d "$target" ]; then
    verify_bundle_dir "$target" "$(basename "$target")"
  else
    verify_archive "$target"
  fi
done

echo "verify-preview-release: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
