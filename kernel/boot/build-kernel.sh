#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Build a WCOS kernel: kernel.org stable + x86_64_defconfig + kernel/config/wcos.config
# (+ optional extra --config-fragment files, --with-modules, or --with-hardware-modules).
# Output: kernel/boot/work/bzImage-wcos  (work/ is gitignored)
# Usage:
#   kernel/boot/build-kernel.sh [options] [version]
# Options:
#   --config-fragment <path>  Merge an additional Kconfig fragment after wcos.config (repeatable)
#   --with-modules            Also build and stage loadable kernel modules (.ko) + Module.symvers hash
#   --with-hardware-modules   Opt-in bare-metal build: validate & merge kernel/config/hardware/*.config,
#                             build modules, and stage zstd-compressed .ko.zst tree (implies --with-modules)
#   --modules-out <dir>       Staging directory for INSTALL_MOD_PATH (default: kernel/boot/work/modules-stage)
#   --dry-run                 Validate arguments and print the resolved build plan without building
#   -h, --help                Show this help and exit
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
      -e 's#[A-Za-z]:[/\\]+Users[/\\]+[^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
      -e 's#([/\\](home|Users|run[/\\]media|media|mnt)[/\\])[^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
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
      -e 's#[A-Za-z]:[/\\]+Users[/\\]+[^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
      -e 's#([/\\](home|Users|run[/\\]media|media|mnt)[/\\])[^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
      -e 's#(^|file://localhost|[^A-Za-z0-9_])[/\\]root([/\\][^/\\[:space:]:",;'\'')]*)?([^A-Za-z0-9_-]|$)#\1/<user-dir>\3#gI')"
    fi
  fi
  if [ -n "$tr_bin" ]; then
    s="$(printf '%s' "$s" | "$tr_bin" '\000-\037\177' ' ')"
  fi
  printf '%s' "$s"
}

_reject_unsafe_path() {
  local label="$1" p="$2"
  local sp
  sp="$(_scrub_path "$p")"
  if [ -z "${p//[[:space:]]/}" ]; then
    echo "error: ${label} path must not be empty" >&2
    exit 2
  fi
  case "$p" in
    *[[:cntrl:]]*)
      echo "error: refusing control character in ${label}: $sp" >&2
      exit 2
      ;;
  esac
  local p_norm="${p//\\//}"
  case "$p_norm" in
    *".."*)
      local old_ifs="$IFS" comp
      IFS='/'
      for comp in $p_norm; do
        if [ "$comp" = ".." ]; then
          IFS="$old_ifs"
          echo "error: refusing '..' traversal in ${label}: $sp" >&2
          exit 2
        fi
      done
      IFS="$old_ifs"
      ;;
  esac
  local p_slash="$p_norm"
  while [[ "$p_slash" == //* ]]; do
    p_slash="${p_slash#/}"
  done
  case "$p_slash" in
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      echo "error: refusing virtual system path in ${label}: $sp" >&2
      exit 2
      ;;
  esac
  if [ -L "$p" ]; then
    echo "error: refusing symlink in ${label}: $sp" >&2
    exit 2
  fi
  if [ -p "$p" ] || [ -S "$p" ] || [ -b "$p" ] || [ -c "$p" ] || { [ -e "$p" ] && [ ! -f "$p" ] && [ ! -d "$p" ]; }; then
    echo "error: refusing special file in ${label}: $sp" >&2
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

_reject_readonly_dir() {
  local label="$1" p="$2"
  local cur="$p"
  while [ ! -e "$cur" ] && [ ! -L "$cur" ]; do
    local parent
    parent="$(dirname -- "$cur")"
    if [ "$parent" = "$cur" ]; then
      break
    fi
    cur="$parent"
  done
  if [ ! -L "$cur" ] && [ -e "$cur" ]; then
    local mode_oct=""
    mode_oct="$(stat -c '%a' -- "$cur" 2>/dev/null || true)"
    if [ -n "$mode_oct" ] && (( (8#${mode_oct} & 8#222) == 0 )); then
      echo "error: refusing read-only ${label} directory: $(_scrub_path "$cur")" >&2
      exit 2
    fi
    if command -v python3 >/dev/null 2>&1; then
      if ! python3 -c 'import os, sys; st = os.statvfs(sys.argv[1]); fl = getattr(st, "f_flag", None); sys.exit(1 if (isinstance(fl, int) and (fl & getattr(os, "ST_RDONLY", 1))) else 0)' "$cur" 2>/dev/null; then
        echo "error: refusing read-only filesystem for ${label}: $(_scrub_path "$cur")" >&2
        exit 2
      fi
    fi
  fi
}

_reject_unreadable_file() {
  local label="$1" p="$2"
  if [ -e "$p" ]; then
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

BUILD_TMP=""
TMP_FILES=()
_cleanup_build_tmp() {
  [ -z "$BUILD_TMP" ] || rm -rf "$BUILD_TMP"
  local tf
  for tf in "${TMP_FILES[@]:-}"; do
    [ -z "$tf" ] || rm -f "$tf"
  done
}
trap _cleanup_build_tmp EXIT INT TERM

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
WORK="$HERE/work"

VER=""
WITH_MODULES=0
WITH_HARDWARE_MODULES=0
MODULES_OUT="$WORK/modules-stage"
DRY_RUN=0
EXTRA_FRAGMENTS=()

usage() {
  sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'
}

resolve_fragment() {
  local p="$1"
  _reject_unsafe_path "--config-fragment" "$p"
  if [ -L "$p" ] || [ -p "$p" ] || [ -d "$p" ]; then
    echo "error: refusing non-regular config fragment: $(_scrub_path "$p")" >&2
    exit 2
  fi
  local resolved=""
  if [ -f "$p" ]; then
    resolved="$(cd "$(dirname "$p")" && printf '%s/%s\n' "$(pwd)" "$(basename "$p")")"
  elif [ -f "$ROOT/$p" ] && [ ! -L "$ROOT/$p" ] && [ ! -p "$ROOT/$p" ]; then
    _reject_unsafe_path "--config-fragment" "$ROOT/$p"
    resolved="$(cd "$(dirname "$ROOT/$p")" && printf '%s/%s\n' "$(pwd)" "$(basename "$ROOT/$p")")"
  else
    return 1
  fi
  _reject_unreadable_file "--config-fragment" "$resolved"
  if [ "$(stat -c %s "$resolved")" -gt 8388608 ]; then
    echo "error: config fragment exceeds 8 MiB cap: $(_scrub_path "$resolved")" >&2
    exit 2
  fi
  printf '%s\n' "$resolved"
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --config-fragment)
      [ "$#" -ge 2 ] || { echo "error: --config-fragment requires a path" >&2; exit 2; }
      frag="$(resolve_fragment "$2")" || { echo "error: config fragment not found: $(_scrub_path "$2")" >&2; exit 2; }
      EXTRA_FRAGMENTS+=("$frag")
      shift 2
      ;;
    --config-fragment=*)
      val="${1#*=}"
      frag="$(resolve_fragment "$val")" || { echo "error: config fragment not found: $(_scrub_path "$val")" >&2; exit 2; }
      EXTRA_FRAGMENTS+=("$frag")
      shift
      ;;
    --with-modules)
      WITH_MODULES=1
      shift
      ;;
    --with-hardware-modules)
      WITH_HARDWARE_MODULES=1
      WITH_MODULES=1
      shift
      ;;
    --modules-out)
      [ "$#" -ge 2 ] || { echo "error: --modules-out requires a directory" >&2; exit 2; }
      MODULES_OUT="$2"
      shift 2
      ;;
    --modules-out=*)
      MODULES_OUT="${1#*=}"
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    -*)
      echo "error: unknown option: $(_scrub_path "$1")" >&2
      exit 2
      ;;
    *)
      if [ -n "$VER" ]; then
        echo "error: unexpected extra positional argument: $(_scrub_path "$1")" >&2
        exit 2
      fi
      VER="$1"
      if ! [[ "$VER" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?(-[0-9A-Za-z._-]+)?$ ]] || [[ "$VER" == *".."* ]]; then
        echo "error: invalid kernel version: $(_scrub_path "$VER")" >&2
        exit 2
      fi
      shift
      ;;
  esac
done

_reject_unsafe_path "--modules-out" "$MODULES_OUT"
MODULES_OUT_RP="$(realpath -m -- "$MODULES_OUT" 2>/dev/null || true)"
if [ "$MODULES_OUT" = "/" ] || [ "$MODULES_OUT_RP" = "/" ] || [ -L "$MODULES_OUT" ] || [ -p "$MODULES_OUT" ] || { [ -e "$MODULES_OUT" ] && [ ! -d "$MODULES_OUT" ]; }; then
  echo "error: --modules-out must be a regular non-root directory path: $(_scrub_path "$MODULES_OUT")" >&2
  exit 2
fi

# Host tools and headers the build needs. All missing ones are named at once, before any download.
PATH="$PATH:/usr/sbin:/sbin"   # depmod lives here on Debian and is not on a normal user's PATH
NEED=(make gcc ld flex bison bc perl python3 tar xz)
if [ -z "$VER" ] || [ ! -f "$WORK/linux-$VER.tar.xz" ]; then NEED+=(curl); fi
if [ "$WITH_MODULES" = 1 ]; then NEED+=(depmod); fi
if [ "$WITH_HARDWARE_MODULES" = 1 ]; then NEED+=(zstd); fi
MISSING=()
for t in "${NEED[@]}"; do command -v "$t" >/dev/null 2>&1 || MISSING+=("$t"); done
if command -v gcc >/dev/null 2>&1; then
  for h in gelf.h openssl/evp.h; do
    printf '#include <%s>\n' "$h" | gcc -E -x c - >/dev/null 2>&1 || MISSING+=("$h")
  done
fi
if [ "$DRY_RUN" = 0 ] && [ "${#MISSING[@]}" -gt 0 ]; then
  echo "error: missing build tools or headers: $(IFS=' '; echo "${MISSING[*]}")" >&2
  echo "hint (Debian): apt-get install make gcc binutils flex bison bc perl python3 tar xz-utils curl kmod zstd libelf-dev libssl-dev" >&2
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "error: missing required tool: python3" >&2
  exit 1
fi

BASE_CFG="$ROOT/kernel/config/wcos.config"
_reject_unsafe_path "base config" "$BASE_CFG"
[ -f "$BASE_CFG" ] || { echo "error: missing base config: $(_scrub_path "$BASE_CFG")" >&2; exit 1; }
_reject_unreadable_file "base config" "$BASE_CFG"

HW_MERGE="$ROOT/kernel/config/merge_hardware_config.py"
HW_DIR="$ROOT/kernel/config/hardware"
HW_MERGED_CFG="$WORK/wcos-hardware.config"
if [ "$WITH_HARDWARE_MODULES" = 1 ]; then
  _reject_unsafe_path "hardware merge tool" "$HW_MERGE"
  [ -f "$HW_MERGE" ] || { echo "error: missing hardware merge tool: $(_scrub_path "$HW_MERGE")" >&2; exit 1; }
  _reject_unreadable_file "hardware merge tool" "$HW_MERGE"
  [ -d "$HW_DIR" ] || { echo "error: missing hardware fragments dir: $(_scrub_path "$HW_DIR")" >&2; exit 1; }
  python3 "$HW_MERGE" --check --base "$BASE_CFG" --hardware-dir "$HW_DIR" >/dev/null
  while IFS= read -r hw_frag; do
    if [ -n "$hw_frag" ]; then
      _reject_unsafe_path "hardware fragment" "$HW_DIR/$hw_frag"
      _reject_unreadable_file "hardware fragment" "$HW_DIR/$hw_frag"
      EXTRA_FRAGMENTS+=("$HW_DIR/$hw_frag")
    fi
  done < <(python3 "$HW_MERGE" --list --hardware-dir "$HW_DIR")
fi

# Stop early if a fragment asks for forced dm-verity signatures without what they depend on
VERITY_CHECK="$ROOT/kernel/config/check_verity_sig.py"
_reject_unsafe_path "verity check tool" "$VERITY_CHECK"
[ -f "$VERITY_CHECK" ] || { echo "error: missing verity check tool: $(_scrub_path "$VERITY_CHECK")" >&2; exit 1; }
_reject_unreadable_file "verity check tool" "$VERITY_CHECK"
python3 "$VERITY_CHECK" "$BASE_CFG" "${EXTRA_FRAGMENTS[@]}"

if [ "$DRY_RUN" = 1 ]; then
  if [ -z "$VER" ]; then
    if [ ! -L "$WORK/VERSION" ] && [ ! -p "$WORK/VERSION" ] && [ -f "$WORK/VERSION" ]; then
      _reject_unreadable_file "VERSION" "$WORK/VERSION"
      VER="$(head -c 256 "$WORK/VERSION")"
    else
      VER="<latest-stable>"
    fi
  fi
  echo "DRY-RUN: version=$VER"
  echo "DRY-RUN: missing_tools=$(IFS=' '; echo "${MISSING[*]:-none}")"
  echo "DRY-RUN: base_config=$BASE_CFG"
  echo "DRY-RUN: extra_fragments=${#EXTRA_FRAGMENTS[@]}"
  for f in "${EXTRA_FRAGMENTS[@]}"; do
    echo "DRY-RUN: fragment=$f"
  done
  echo "DRY-RUN: with_modules=$WITH_MODULES"
  echo "DRY-RUN: with_hardware_modules=$WITH_HARDWARE_MODULES"
  echo "DRY-RUN: modules_out=$MODULES_OUT"
  if [ "$WITH_HARDWARE_MODULES" = 1 ]; then
    echo "DRY-RUN: hardware_merge_tool=$HW_MERGE"
    echo "DRY-RUN: cmd_hardware_merge=python3 $HW_MERGE --merge --base $BASE_CFG --hardware-dir $HW_DIR --out $HW_MERGED_CFG"
  fi
  echo "DRY-RUN: cmd_merge=./scripts/kconfig/merge_config.sh -m .config $BASE_CFG${EXTRA_FRAGMENTS:+ $(IFS=' '; echo "${EXTRA_FRAGMENTS[*]}")}"
  echo "DRY-RUN: cmd_verity_check=$VERITY_CHECK --kconfig drivers/md/Kconfig --resolved .config $BASE_CFG${EXTRA_FRAGMENTS:+ $(IFS=' '; echo "${EXTRA_FRAGMENTS[*]}")}"
  echo "DRY-RUN: cmd_build=make -s -j\$(nproc) bzImage"
  if [ "$WITH_MODULES" = 1 ]; then
    echo "DRY-RUN: cmd_modules=make -s -j\$(nproc) modules"
    echo "DRY-RUN: cmd_modules_install=make -s modules_install INSTALL_MOD_PATH=$MODULES_OUT"
    if [ "$WITH_HARDWARE_MODULES" = 1 ]; then
      echo "DRY-RUN: cmd_modules_zstd=find $MODULES_OUT/lib/modules -type f -name '*.ko' -exec zstd -q -T0 --rm {} +"
    fi
    echo "DRY-RUN: cmd_abi_hash=sha256sum Module.symvers > $WORK/MODULES_ABI.sha256"
  fi
  exit 0
fi

_reject_unsafe_path "WORK" "$WORK"
if [ -e "$WORK" ] && [ ! -d "$WORK" ]; then
  echo "error: refusing non-directory WORK: $(_scrub_path "$WORK")" >&2
  exit 2
fi
_reject_readonly_dir "WORK" "$WORK"
if [ "$WITH_MODULES" = 1 ]; then
  _reject_readonly_dir "--modules-out" "$MODULES_OUT"
fi
for out_f in "$HW_MERGED_CFG" "$WORK/VERSION" "$WORK/MODULES_ABI.sha256"; do
  _reject_unsafe_path "output" "$out_f"
  if [ -d "$out_f" ]; then
    echo "error: refusing directory as output: $(_scrub_path "$out_f")" >&2
    exit 2
  fi
done

mkdir -p "$WORK"; cd "$WORK"
if [ "$WITH_HARDWARE_MODULES" = 1 ]; then
  python3 "$HW_MERGE" --merge --base "$BASE_CFG" --hardware-dir "$HW_DIR" --out "$HW_MERGED_CFG" >/dev/null
fi
if [ -z "$VER" ]; then
  VER="$(curl --connect-timeout 30 --max-time 60 -fsSL https://www.kernel.org/releases.json | python3 -c 'import json,sys; print(json.load(sys.stdin)["latest_stable"]["version"])')"
fi
MAJOR="${VER%%.*}"
TARBALL="linux-$VER.tar.xz"
if [ ! -f "$TARBALL" ]; then
  TAR_TMP="$(mktemp "$WORK/.tarball.XXXXXX")"
  TMP_FILES+=("$TAR_TMP")
  curl --connect-timeout 30 --max-time 600 -fL -o "$TAR_TMP" "https://cdn.kernel.org/pub/linux/kernel/v$MAJOR.x/$TARBALL"
  mv -f "$TAR_TMP" "$TARBALL"
fi
[ -d "linux-$VER" ] || tar xf "$TARBALL"
cd "linux-$VER"
make -s x86_64_defconfig
./scripts/kconfig/merge_config.sh -m .config "$BASE_CFG" "${EXTRA_FRAGMENTS[@]}" >/dev/null
make -s olddefconfig
# Kconfig drops unknown or unmet options silently, so check the resolved config before compiling
python3 "$VERITY_CHECK" --kconfig drivers/md/Kconfig --resolved .config "$BASE_CFG" "${EXTRA_FRAGMENTS[@]}"
start=$(date +%s)
make -s -j"$(nproc)" bzImage
if [ "$WITH_MODULES" = 1 ]; then
  make -s -j"$(nproc)" modules
  mkdir -p "$MODULES_OUT"
  make -s modules_install INSTALL_MOD_PATH="$MODULES_OUT"
  if [ "$WITH_HARDWARE_MODULES" = 1 ]; then
    find "$MODULES_OUT/lib/modules" -type f -name '*.ko' -exec zstd -q -T0 --rm {} +
    KREL="$(make -s kernelrelease)"
    depmod -b "$MODULES_OUT" "$KREL"
  fi
  if [ -f Module.symvers ]; then
    ABI_TMP="$(mktemp "$WORK/.abi.XXXXXX")"
    TMP_FILES+=("$ABI_TMP")
    sha256sum Module.symvers > "$ABI_TMP"
    mv -f "$ABI_TMP" "$WORK/MODULES_ABI.sha256"
  fi
fi
echo "build seconds: $(( $(date +%s) - start ))"
ln -sfn "$WORK/linux-$VER/arch/x86/boot/bzImage" "$WORK/bzImage-wcos"
VER_TMP="$(mktemp "$WORK/.ver.XXXXXX")"
TMP_FILES+=("$VER_TMP")
printf '%s\n' "$VER" > "$VER_TMP"
mv -f "$VER_TMP" "$WORK/VERSION"
"$HERE/verify-config.sh" "$WORK/linux-$VER/.config" || true
for f in "${EXTRA_FRAGMENTS[@]}"; do
  miss=0
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in CONFIG_*) ;; *) continue;; esac
    if ! grep -qxF -- "$line" "$WORK/linux-$VER/.config"; then
      echo "MISSING ($f): $line"
      miss=$((miss+1))
    fi
  done < "$f"
  echo "verify-fragment $(basename "$f"): $miss missing"
done
echo "BUILT: $WORK/bzImage-wcos ($VER)"
if [ "$WITH_MODULES" = 1 ]; then
  echo "MODULES: $MODULES_OUT"
fi
