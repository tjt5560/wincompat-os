#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Build the WCOS systemd UEFI guest image: Debian (official mirror) + systemd/udev as PID 1,
# systemd-boot on a GPT ESP, our own kernel (kernel/boot/work/bzImage-wcos, built-in drivers,
# no initramfs, no modules), i6300esb hardware watchdog via systemd, ramoops/pstore, two
# test units (wcos-heartbeat.service, wcos-selftest.service), the app slice wcos.slice and the
# wcos-app account (uid 1001), the boot firewall unit (wcos-firewall.service, Security's wcos_fw
# and policy from security/firewall/), and A/B boot slots with boot counting and
# systemd-bless-boot gated by wcos-boot-check.service.
# Output: work/wcos-systemd.img (raw GPT, sparse). Needs sudo (mmdebstrap --mode=root, mkfs -d).
# Env: KERNEL (bzImage), DEBIAN_SUITE (default trixie = current Debian stable), MIRROR,
#      ESP_MB (default 128), ROOT_MB (default 1536), REBUILD_ROOTFS=1 to rerun mmdebstrap,
#      KEEP_ROOTFS=0 to delete the unpacked rootfs dir after the image is made (default: keep),
#      FW_POLICY (default security/firewall/examples/default-allow.toml),
#      AB_TEST=bootcheck|watchdog builds the rollback-test variant work/wcos-systemd-abtest.img
#      (slot A gets wcos.abtest=<mode>, slot B wcos.abtest=observe; see ab-rollback-test.sh).
#      WCOS_WINE=1 builds the Wine variant work/wcos-systemd-wine.img (own rootfs dir work/rootfs-wine,
#      amd64+i386, Debian Wine + python3-yara, Compat's launcher, sudo rule, wcos-wine binfmt entry,
#      7zr.exe, read-only /usr/share/wcos/wine-prefix-template; ROOT_MB default 2816; keeps one .prev;
#      see WINE_IN_SYSTEMD_IMAGE.md). Default: 0.
#      WCOS_DESKTOP=1 (with WCOS_WINE=1) builds the testing-only desktop variant work/wcos-systemd-desktop.img
#      (own rootfs dir work/rootfs-desktop, labwc session for wcos-user, no password; DN-0002). Its root
#      label is WCOS-TEST-ONLY, which release packaging refuses. WCOS_SHELL_BIN=<path> installs that
#      program as wcos-shell; without it a coloured placeholder is installed. Default: 0.
#      WCOS_WINE_TEMPLATE=0 skips building /usr/share/wcos/wine-prefix-template (default: 1 when WCOS_WINE=1).
#      IMG_OUT=<path> writes the image somewhere else (the Wine variant refuses the base/abtest names).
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
      -e 's#[/\\](home|Users|run[/\\]media|media|mnt)[/\\][^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
      -e 's#(^|file://localhost|[^A-Za-z0-9_])[/\\]root([/\\][^/\\[:space:]:",;'\'')]*)?([^A-Za-z0-9_-]|$)#\1/<user-dir>\3#gI' \
      -e 's#[A-Za-z]:[/\\]+Users[/\\]+[^/\\[:space:]:",;'\'']+#/<user-dir>#gI')"
          if [ "$dec_out" != "$dec" ]; then
            s="$dec_out"
            pct_matched=1
          fi
        fi
        ;;
    esac
    if [ "$pct_matched" -eq 0 ]; then
      s="$(printf '%s' "$s" | "$sed_bin" -E \
      -e 's#[/\\](home|Users|run[/\\]media|media|mnt)[/\\][^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
      -e 's#(^|file://localhost|[^A-Za-z0-9_])[/\\]root([/\\][^/\\[:space:]:",;'\'')]*)?([^A-Za-z0-9_-]|$)#\1/<user-dir>\3#gI' \
      -e 's#[A-Za-z]:[/\\]+Users[/\\]+[^/\\[:space:]:",;'\'']+#/<user-dir>#gI')"
    fi
  fi
  if [ -n "$tr_bin" ]; then
    s="$(printf '%s' "$s" | "$tr_bin" '\000-\037\177' ' ')"
  fi
  printf '%s' "$s"
}

_reject_readonly_dir() {
  local label="$1" p="$2"
  local probe="$p"
  while [ ! -e "$probe" ] && [ ! -L "$probe" ] && [ "$probe" != "/" ] && [ "$probe" != "." ]; do
    local next_p
    next_p="$(dirname -- "$probe")"
    if [ "$next_p" = "$probe" ]; then
      break
    fi
    probe="$next_p"
  done
  if [ -L "$probe" ] || [ ! -d "$probe" ]; then
    return 0
  fi
  if command -v python3 >/dev/null 2>&1; then
    if ! python3 - "$probe" <<'PY'
import os, stat, sys
p = sys.argv[1]
try:
    st = os.lstat(p)
except OSError:
    sys.exit(1)
if stat.S_ISLNK(st.st_mode):
    sys.exit(0)
if (stat.S_IMODE(st.st_mode) & 0o222) == 0:
    sys.exit(1)
try:
    stv = os.statvfs(p)
    fl = getattr(stv, "f_flag", None)
    st_rdonly = getattr(os, "ST_RDONLY", 1)
    if isinstance(fl, int) and (fl & st_rdonly) != 0:
        sys.exit(1)
except OSError:
    pass
sys.exit(0)
PY
    then
      echo "error: refusing read-only ${label} directory: $(_scrub_path "$p")" >&2
      exit 2
    fi
  else
    local mode
    mode="$(stat -c '%a' "$probe" 2>/dev/null || true)"
    if [ -n "$mode" ] && (( (8#$mode & 8#222) == 0 )); then
      echo "error: refusing read-only ${label} directory: $(_scrub_path "$p")" >&2
      exit 2
    fi
    if [ ! -w "$probe" ]; then
      echo "error: refusing read-only ${label} directory: $(_scrub_path "$p")" >&2
      exit 2
    fi
  fi
}

_reject_unreadable_file() {
  local label="$1" p="$2"
  if [ -e "$p" ]; then
    if [ ! -r "$p" ] || ! python3 -c '
import os, stat, sys
st = os.stat(sys.argv[1])
if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
    sys.exit(1)
' "$p" 2>/dev/null; then
      echo "error: refusing unreadable ${label}: $(_scrub_path "$p")" >&2
      exit 2
    fi
  fi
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
  local norm_p="${p//\\/\/}"
  case "$norm_p" in
    *".."*)
      local old_ifs="$IFS" comp
      IFS='/'
      for comp in $norm_p; do
        if [ "$comp" = ".." ]; then
          IFS="$old_ifs"
          echo "error: refusing '..' traversal in ${label}: $sp" >&2
          exit 2
        fi
      done
      IFS="$old_ifs"
      ;;
  esac
  local p_slash="$norm_p"
  while [[ "$p_slash" == //* ]]; do
    p_slash="${p_slash#/}"
  done
  case "$p_slash" in
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      echo "error: refusing unsafe virtual system path in ${label}: $sp" >&2
      exit 2
      ;;
  esac
  if [ -L "$p" ]; then
    echo "error: refusing symlink in ${label}: $sp" >&2
    exit 2
  fi
  if [ -e "$p" ] && [ ! -f "$p" ] && [ ! -d "$p" ]; then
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
BUILD_TMP=""
_cleanup_build_tmp() { [ -z "$BUILD_TMP" ] || rm -rf "$BUILD_TMP"; }
trap _cleanup_build_tmp EXIT INT TERM
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../.." && pwd)"

usage() {
  cat <<'EOF'
Usage: build-image.sh [options]

Options (all opt-in; default behavior uses env vars as documented in header):
  --with-gpu-sysext <raw>        Verify and stage an ABI-locked GPU systemd-sysext .raw
                                 into /var/lib/extensions/ and enable systemd-sysext.service.
  --gpu-sysext-krelease <ver>    Target kernel release for verify-gpu-sysext.py
                                 (default: kernel/boot/work/VERSION or 7.3.9).
  --gpu-sysext-abi-file <path>   Expected kernel ABI file (MODULES_ABI.sha256 digest file
                                 or raw Module.symvers; default: kernel/boot/work/MODULES_ABI.sha256
                                 if present).
  --gpu-sysext-abi-sha256 <hex>  Explicit 64-hex expected kernel ABI SHA-256 (overrides abi-file).
  --dry-run                      Run host-side preflight & sysext verification, print resolved
                                 plan, and exit 0 without running sudo or building an image.
  --stage-sysext-only <dir>      Verify --with-gpu-sysext and stage it into <dir>/var/lib/extensions/
                                 plus enable symlink under <dir>/etc/systemd/system/sysinit.target.wants/
                                 (zero-sudo helper for offline tests).
  --with-hardware-modules-dir <dir>
                                 Verify and install a zstd-compressed P7-DRV modules-stage tree
                                 (<dir>/lib/modules/<kver>) into /usr/lib/modules/<kver> alongside
                                 /usr/lib/udev/rules.d/70-wcos-gaming-hid.rules.
  --stage-hardware-modules-only <dir>
                                 Verify --with-hardware-modules-dir and stage both /usr/lib/modules/<kver>
                                 and /usr/lib/udev/rules.d/70-wcos-gaming-hid.rules into <dir>
                                 (zero-sudo helper for offline & Live ISO rootfs tests).
  --with-firmware-dir <dir>      Verify and install an offline P7-DRV linux-firmware bundle
                                 (<dir>/FIRMWARE_MANIFEST.json + <dir>/lib/firmware/*.zst + licenses)
                                 into /usr/lib/firmware and /usr/share/licenses/wcos-firmware.
  --stage-firmware-only <dir>    Verify --with-firmware-dir and stage /usr/lib/firmware and
                                 /usr/share/licenses/wcos-firmware into <dir>
                                 (zero-sudo helper for offline & Live ISO rootfs tests).
  --stage-hw-report-only <dir>   Stage /usr/bin/wcos-hw-report, /usr/bin/wcos_hw_report.py,
                                 and diagnostic sibling modules into <dir> (0755, zero-sudo helper).
  --stage-system-check-only <dir>
                                 Stage /usr/bin/wcos-system-check, /usr/bin/wcos_system_check.py,
                                 optional Compat/Security hooks, and optional desktop icon into <dir>
                                 (zero-sudo helper for offline & Live ISO rootfs tests).
  -h, --help                     Show this help message and exit.
EOF
}

GPU_SYSEXT="${WCOS_GPU_SYSEXT:-}"
GPU_SYSEXT_KRELEASE="${WCOS_GPU_SYSEXT_KRELEASE:-}"
GPU_SYSEXT_ABI_FILE="${WCOS_GPU_SYSEXT_ABI_FILE:-}"
GPU_SYSEXT_ABI_SHA256="${WCOS_GPU_SYSEXT_ABI_SHA256:-}"
DRY_RUN=0
STAGE_SYSEXT_ONLY=""
HARDWARE_MODULES_DIR="${WCOS_HARDWARE_MODULES_DIR:-}"
STAGE_HARDWARE_MODULES_ONLY=""
FIRMWARE_DIR="${WCOS_FIRMWARE_DIR:-}"
STAGE_FIRMWARE_ONLY=""
STAGE_HW_REPORT_ONLY=""
STAGE_SYSTEM_CHECK_ONLY=""

while [ $# -gt 0 ]; do
  case "$1" in
    --with-gpu-sysext)
      [ $# -ge 2 ] || { echo "error: --with-gpu-sysext requires a .raw path" >&2; exit 2; }
      GPU_SYSEXT="$2"; shift 2 ;;
    --with-gpu-sysext=*)
      GPU_SYSEXT="${1#*=}"; shift ;;
    --gpu-sysext-krelease)
      [ $# -ge 2 ] || { echo "error: --gpu-sysext-krelease requires a kernel release" >&2; exit 2; }
      GPU_SYSEXT_KRELEASE="$2"; shift 2 ;;
    --gpu-sysext-krelease=*)
      GPU_SYSEXT_KRELEASE="${1#*=}"; shift ;;
    --gpu-sysext-abi-file)
      [ $# -ge 2 ] || { echo "error: --gpu-sysext-abi-file requires a file path" >&2; exit 2; }
      GPU_SYSEXT_ABI_FILE="$2"; shift 2 ;;
    --gpu-sysext-abi-file=*)
      GPU_SYSEXT_ABI_FILE="${1#*=}"; shift ;;
    --gpu-sysext-abi-sha256)
      [ $# -ge 2 ] || { echo "error: --gpu-sysext-abi-sha256 requires a 64-hex sha256" >&2; exit 2; }
      GPU_SYSEXT_ABI_SHA256="$2"; shift 2 ;;
    --gpu-sysext-abi-sha256=*)
      GPU_SYSEXT_ABI_SHA256="${1#*=}"; shift ;;
    --dry-run)
      DRY_RUN=1; shift ;;
    --stage-sysext-only)
      [ $# -ge 2 ] || { echo "error: --stage-sysext-only requires a rootfs directory" >&2; exit 2; }
      STAGE_SYSEXT_ONLY="$2"; shift 2 ;;
    --stage-sysext-only=*)
      STAGE_SYSEXT_ONLY="${1#*=}"; shift ;;
    --with-hardware-modules-dir)
      [ $# -ge 2 ] || { echo "error: --with-hardware-modules-dir requires a directory" >&2; exit 2; }
      HARDWARE_MODULES_DIR="$2"; shift 2 ;;
    --with-hardware-modules-dir=*)
      HARDWARE_MODULES_DIR="${1#*=}"; shift ;;
    --stage-hardware-modules-only)
      [ $# -ge 2 ] || { echo "error: --stage-hardware-modules-only requires a rootfs directory" >&2; exit 2; }
      STAGE_HARDWARE_MODULES_ONLY="$2"; shift 2 ;;
    --stage-hardware-modules-only=*)
      STAGE_HARDWARE_MODULES_ONLY="${1#*=}"; shift ;;
    --with-firmware-dir)
      [ $# -ge 2 ] || { echo "error: --with-firmware-dir requires a directory" >&2; exit 2; }
      FIRMWARE_DIR="$2"; shift 2 ;;
    --with-firmware-dir=*)
      FIRMWARE_DIR="${1#*=}"; shift ;;
    --stage-firmware-only)
      [ $# -ge 2 ] || { echo "error: --stage-firmware-only requires a rootfs directory" >&2; exit 2; }
      STAGE_FIRMWARE_ONLY="$2"; shift 2 ;;
    --stage-firmware-only=*)
      STAGE_FIRMWARE_ONLY="${1#*=}"; shift ;;
    --stage-hw-report-only)
      [ $# -ge 2 ] || { echo "error: --stage-hw-report-only requires a rootfs directory" >&2; exit 2; }
      STAGE_HW_REPORT_ONLY="$2"; shift 2 ;;
    --stage-hw-report-only=*)
      STAGE_HW_REPORT_ONLY="${1#*=}"; shift ;;
    --stage-system-check-only)
      [ $# -ge 2 ] || { echo "error: --stage-system-check-only requires a rootfs directory" >&2; exit 2; }
      STAGE_SYSTEM_CHECK_ONLY="$2"; shift 2 ;;
    --stage-system-check-only=*)
      STAGE_SYSTEM_CHECK_ONLY="${1#*=}"; shift ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      echo "error: unknown argument: $(_scrub_path "$1")" >&2; usage >&2; exit 2 ;;
  esac
done
if [ -n "$GPU_SYSEXT_ABI_SHA256" ] && ! [[ "$GPU_SYSEXT_ABI_SHA256" =~ ^[0-9a-fA-F]{64}$ ]]; then
  echo "error: --gpu-sysext-abi-sha256 must be 64 hex chars" >&2
  exit 2
fi
if [ -n "$GPU_SYSEXT_KRELEASE" ]; then
  if [ -z "${GPU_SYSEXT_KRELEASE//[[:space:]]/}" ] || [[ "$GPU_SYSEXT_KRELEASE" == *[[:cntrl:]]* ]] || [[ "$GPU_SYSEXT_KRELEASE" == */* ]] || [[ "$GPU_SYSEXT_KRELEASE" == *\* ]] || [[ "$GPU_SYSEXT_KRELEASE" == *".."* ]]; then
    echo "error: --gpu-sysext-krelease contains unsafe characters" >&2
    exit 2
  fi
fi
for _pair in   "--with-gpu-sysext:$GPU_SYSEXT"   "--gpu-sysext-abi-file:$GPU_SYSEXT_ABI_FILE"   "--stage-sysext-only:$STAGE_SYSEXT_ONLY"   "--with-hardware-modules-dir:$HARDWARE_MODULES_DIR"   "--stage-hardware-modules-only:$STAGE_HARDWARE_MODULES_ONLY"   "--with-firmware-dir:$FIRMWARE_DIR"   "--stage-firmware-only:$STAGE_FIRMWARE_ONLY"   "--stage-hw-report-only:$STAGE_HW_REPORT_ONLY"   "--stage-system-check-only:$STAGE_SYSTEM_CHECK_ONLY"   "IMG_OUT:${IMG_OUT:-}"; do
  _lbl="${_pair%%:*}"
  _val="${_pair#*:}"
  if [ -n "$_val" ]; then
    _reject_unsafe_path "$_lbl" "$_val"
  fi
done
WORK="$HERE/work"; DIR="$WORK/rootfs"; CACHE="$WORK/apt-cache"; IMG="$WORK/wcos-systemd.img"
AB_TEST="${AB_TEST:-}"
case "$AB_TEST" in ""|bootcheck|watchdog) ;; *) echo "AB_TEST must be bootcheck or watchdog"; exit 1;; esac
[ -z "$AB_TEST" ] || IMG="$WORK/wcos-systemd-abtest.img"
WCOS_WINE="${WCOS_WINE:-0}"
case "$WCOS_WINE" in 0|1) ;; *) echo "WCOS_WINE must be 0 or 1"; exit 1;; esac
WCOS_DESKTOP="${WCOS_DESKTOP:-0}"
case "$WCOS_DESKTOP" in 0|1) ;; *) echo "WCOS_DESKTOP must be 0 or 1"; exit 1;; esac
[ "$WCOS_DESKTOP$WCOS_WINE" != 10 ] || { echo "WCOS_DESKTOP=1 needs WCOS_WINE=1"; exit 1; }
WCOS_WINE_TEMPLATE="${WCOS_WINE_TEMPLATE:-1}"
case "$WCOS_WINE_TEMPLATE" in 0|1) ;; *) echo "WCOS_WINE_TEMPLATE must be 0 or 1"; exit 1;; esac
WCOS_DATA="${WCOS_DATA:-0}"
case "$WCOS_DATA" in 0|1) ;; *) echo "WCOS_DATA must be 0 or 1"; exit 1;; esac
ESP_PART="$WORK/esp.part"; ROOT_PART="$WORK/root.part"; DATA_PART="$WORK/data.part"; ARCHS=""; DEF_ROOT_MB=1536
if [ "$WCOS_WINE" = 1 ]; then
  [ -z "$AB_TEST" ] || { echo "WCOS_WINE=1 cannot be combined with AB_TEST"; exit 1; }
  DIR="$WORK/rootfs-wine"; IMG="$WORK/wcos-systemd-wine.img"; DEF_ROOT_MB=2816
  ESP_PART="$WORK/esp-wine.part"; ROOT_PART="$WORK/root-wine.part"; ARCHS="amd64,i386"
fi
ROOT_LABEL=wcosroot
if [ "$WCOS_DESKTOP" = 1 ]; then
  DIR="$WORK/rootfs-desktop"; IMG="$WORK/wcos-systemd-desktop.img"
  ESP_PART="$WORK/esp-desktop.part"; ROOT_PART="$WORK/root-desktop.part"; DATA_PART="$WORK/data-desktop.part"
  ROOT_LABEL=WCOS-TEST-ONLY   # kernel/preview/check_test_only.py refuses this label
fi
if [ "$WCOS_DATA" = 1 ]; then
  DIR="${DIR}-data"
  DEF_ROOT_MB=1920
fi
IMG="${IMG_OUT:-$IMG}"
case "$IMG" in /*) ;; *) IMG="$PWD/$IMG";; esac
if [ "$WCOS_WINE" = 1 ]; then
  case "$(basename "$IMG")" in wcos-systemd.img|wcos-systemd-abtest.img)
    echo "refusing: WCOS_WINE=1 must not write $IMG (base/abtest image)"; exit 1;; esac
fi
if [ "$WCOS_DESKTOP" = 1 ]; then
  case "$(basename "$IMG")" in *desktop*) ;; *)
    echo "refusing: WCOS_DESKTOP=1 needs \"desktop\" in the image name, not $IMG"; exit 1;; esac
fi
if [ "${KERNEL+set}" = "set" ]; then
  _reject_unsafe_path "KERNEL" "$KERNEL"
else
  KERNEL="$ROOT/kernel/boot/work/bzImage-wcos"
fi
SUITE="${DEBIAN_SUITE:-trixie}"; MIRROR="${MIRROR:-http://deb.debian.org/debian}"
ESP_MB="${ESP_MB:-128}"; ROOT_MB="${ROOT_MB:-$DEF_ROOT_MB}"; DATA_MB="${DATA_MB:-896}"
for _mb_pair in "ESP_MB:$ESP_MB" "ROOT_MB:$ROOT_MB" "DATA_MB:$DATA_MB"; do
  _ml="${_mb_pair%%:*}"; _mv="${_mb_pair#*:}"
  if ! [[ "$_mv" =~ ^[1-9][0-9]*$ ]]; then
    echo "error: $_ml must be a positive integer (got '$(_scrub_path "$_mv")')" >&2; exit 2
  fi
done
# Fixed GPT partition UUIDs: the loader entry uses root=PARTUUID=, fstab uses both, DN-0006 uses DATA_UUID.
ESP_UUID="c12a7328-0000-4000-8000-00000000e5b0"
ROOT_UUID="4f68bce3-0000-4000-8000-0000000000a1"
DATA_UUID="0fc63daf-0000-4000-8000-00000000da7a"
# ramoops: 1 MiB reserved at 1.5 GiB (inside q35's low RAM with -m 2G, clear of OVMF's
# allocations near the top of low RAM). Keep in sync with README.md.
RAMOOPS_ADDR="0x60000000"; RAMOOPS_SIZE="0x100000"
CMDLINE="console=ttyS0,115200 root=PARTUUID=$ROOT_UUID rootfstype=ext4 rw rootwait panic=5 loglevel=4 memmap=1M\$$RAMOOPS_ADDR ramoops.mem_address=$RAMOOPS_ADDR ramoops.mem_size=$RAMOOPS_SIZE ramoops.record_size=0x20000 ramoops.ecc=1 pstore.backend=ramoops"
if [ "$WCOS_DATA" = 1 ]; then
  TOTAL_MB=$(( 1 + ESP_MB + ROOT_MB + DATA_MB + 1 ))
else
  TOTAL_MB=$(( 1 + ESP_MB + ROOT_MB + 1 ))
fi
[ "$TOTAL_MB" -le 3072 ] || { echo "image would be ${TOTAL_MB} MB (> 3 GB limit)"; exit 1; }
# Staging-only modes copy userspace files and exit before building an image.
if [ -z "$STAGE_SYSEXT_ONLY" ] && [ -z "$STAGE_HARDWARE_MODULES_ONLY" ] && [ -z "$STAGE_FIRMWARE_ONLY" ] \
   && [ -z "$STAGE_HW_REPORT_ONLY" ] && [ -z "$STAGE_SYSTEM_CHECK_ONLY" ]; then
  [ -e "$KERNEL" ] || { echo "no kernel at $KERNEL (run kernel/boot/build-kernel.sh)"; exit 1; }
fi
PKGS="systemd,systemd-sysv,udev,systemd-boot-efi,systemd-boot,dbus,util-linux,mount,procps,kmod,iproute2,e2fsprogs,fdisk,dosfstools,mtools,nftables,python3,python3-dbus-next,dbus-daemon"
# Wine variant: Debian Wine 10 (same packages as kernel/boot/build-rootfs.sh, no X), sudo for the
# launcher rule, python3-yara so Security's rules (already installed by install-security.sh) are used.
WINE_PKGS="wine,wine64,wine32:i386,fonts-dejavu-core,sudo,python3-yara"
[ "$WCOS_WINE" != 1 ] || PKGS="$PKGS,$WINE_PKGS"
# Wine is pinned to one exact Debian version (GPL review: the source offer must match what ships).
# apt takes name=version; a version the archive no longer has stops mmdebstrap. After install,
# wine/wine_pin_check.py also requires Wine's Wayland driver (winewayland.drv) in the rootfs.
# Expected fix when Debian moves past this version and mmdebstrap stops: decide between bumping
# WINE_VERSION (with a new GPL source offer) or fetching this exact version from snapshot.debian.org.
# Never drop the pin to get the build going.
WINE_VERSION="10.0~repack-6"
WINE_PINS="wine=$WINE_VERSION,wine64=$WINE_VERSION,wine32:i386=$WINE_VERSION,libwine=$WINE_VERSION,libwine:i386=$WINE_VERSION"
[ "$WCOS_WINE" != 1 ] || PKGS="$PKGS,$WINE_PINS"
[ "$WCOS_DESKTOP" != 1 ] || PKGS="$PKGS,$("$HERE/desktop/install-desktop.sh" --packages)"
# Desktop variant: the graphics stack a Wine Wayland app needs, named explicitly instead of relying on
# dependencies: EGL (libglvnd + Mesa vendor), Mesa gallium/llvmpipe and DRI drivers, GBM and GLES for
# amd64, the same EGL/GL/GBM for i386 (Wine's 32-bit winewayland.so dlopens libEGL.so.1), Xwayland for
# labwc's X11 fallback, and grim/wtype for screenshot and typed-input checks in the guest.
# desktop/desktop_gfx_check.py stops the build if any of their files is missing from the staged rootfs.
DESKTOP_GFX_PKGS="libegl1,libegl-mesa0,libgbm1,libgles2,libgl1,libgl1-mesa-dri,mesa-libgallium,libwayland-egl1,xwayland,grim,wtype,libegl1:i386,libegl-mesa0:i386,libgbm1:i386,libgl1:i386,libgl1-mesa-dri:i386,libwayland-egl1:i386"
[ "$WCOS_DESKTOP" != 1 ] || PKGS="$PKGS,$DESKTOP_GFX_PKGS"
WD="$HERE/wine"; L="$ROOT/compat/launcher"; APP7="$ROOT/kernel/boot/work/apps/7zr.exe"
WINE_TPL="$ROOT/kernel/boot/build-wine-prefix-template.sh"
if [ "$WCOS_WINE" = 1 ]; then
  # host-side checks before any sudo: free disk, launcher files, sudoers syntax, pinned 7zr.exe
  free_gb=$(( $(df -Pk "$HERE" | awk 'NR==2{print $4}') / 1048576 ))
  [ "$free_gb" -ge 30 ] || { echo "only ${free_gb} GB free on the work disk (< 30 GB): not building"; exit 1; }
  for f in "$L/wcos-open" "$ROOT/compat/apps/desktop_metadata.py" "$ROOT/compat/apps/gpu_tiers.py" "$ROOT/compat/apps/compat_center.json" "$L/wcos-run" "$L/wcos-run-helper" "$L/wcos-gate" "$L/wcos-scan-step" "$L/wcos_scan.py" "$L/wcos_d3d.py"            "$WD/wcos-launcher.sudoers" "$WD/launcher.conf" "$WD/wcos-users.sysusers.conf"            "$WD/wcos-wine.tmpfiles.conf" "$WD/wcos-wine.binfmt.conf"; do
    [ -f "$f" ] || { echo "missing ${f#"$ROOT"/}"; exit 1; }
  done
  if [ -x /usr/sbin/visudo ]; then
    /usr/sbin/visudo -cf "$WD/wcos-launcher.sudoers" >/dev/null || { echo "wine/wcos-launcher.sudoers fails visudo -cf"; exit 1; }
  fi
  SHA7=$(python3 -c 'import sys,tomllib; a=[x for x in tomllib.load(open(sys.argv[1],"rb"))["app"] if x["id"]=="7zip-7zr-26.06"]; print(a[0]["sha256"])' "$ROOT/compat/apps/corpus.toml")
  [ -f "$APP7" ] || { echo "no $APP7 (run compat/apps/fetch-apps.sh, official pinned source)"; exit 1; }
  [ "$(sha256sum "$APP7" | cut -d' ' -f1)" = "$SHA7" ] || { echo "7zr.exe sha256 does not match corpus.toml pin $SHA7"; exit 1; }
  if [ "$WCOS_WINE_TEMPLATE" = 1 ]; then
    [ -x "$WINE_TPL" ] || { echo "WCOS_WINE=1: missing executable ${WINE_TPL#"$ROOT"/}"; exit 1; }
  fi
fi

KVER="$([ ! -L "$ROOT/kernel/boot/work/VERSION" ] && [ -f "$ROOT/kernel/boot/work/VERSION" ] && head -c 256 "$ROOT/kernel/boot/work/VERSION" 2>/dev/null || echo 7.3.9)"
GPU_SYSEXT_KRELEASE="${GPU_SYSEXT_KRELEASE:-$KVER}"
SYSEXT_VERIFIER="$ROOT/kernel/sysext/verify-gpu-sysext.py"

verify_gpu_sysext() {
  local raw="$1"
  [ ! -L "$raw" ] && [ ! -p "$raw" ] && [ -f "$raw" ] || { echo "error: GPU sysext not found or non-regular: $(_scrub_path "$raw")" >&2; exit 2; }
  _reject_unreadable_file "GPU sysext" "$raw"
  case "$raw" in
    *.raw) ;;
    *) echo "error: GPU sysext must be a .raw image: $raw" >&2; exit 2 ;;
  esac
  [ -f "$SYSEXT_VERIFIER" ] || { echo "error: missing verifier $SYSEXT_VERIFIER" >&2; exit 1; }
  local -a vargs=(python3 "$SYSEXT_VERIFIER" "$raw" --expected-kernel-release "$GPU_SYSEXT_KRELEASE")
  if [ -n "$GPU_SYSEXT_ABI_SHA256" ]; then
    vargs+=(--expected-abi-sha256 "$GPU_SYSEXT_ABI_SHA256")
  else
    local abi_f="$GPU_SYSEXT_ABI_FILE"
    if [ -z "$abi_f" ] && [ -f "$ROOT/kernel/boot/work/MODULES_ABI.sha256" ]; then
      abi_f="$ROOT/kernel/boot/work/MODULES_ABI.sha256"
    fi
    if [ -n "$abi_f" ]; then
      [ ! -L "$abi_f" ] && [ ! -p "$abi_f" ] && [ -f "$abi_f" ] || { echo "error: GPU sysext ABI file not found or non-regular: $(_scrub_path "$abi_f")" >&2; exit 2; }
      _reject_unreadable_file "GPU sysext ABI file" "$abi_f"
      local fsize first_tok
      fsize=$(stat -c %s "$abi_f")
      first_tok=$(head -c 256 "$abi_f" | awk 'NR==1 {print $1; exit}')
      if [ "$fsize" -le 128 ] && [[ "$first_tok" =~ ^[0-9a-fA-F]{64}$ ]]; then
        vargs+=(--expected-abi-sha256 "$first_tok")
      else
        vargs+=(--abi-file "$abi_f")
      fi
    fi
  fi
  if [ -f "${raw}.sha256" ]; then
    vargs+=(--sha256-file "${raw}.sha256")
  fi
  "${vargs[@]}"
}

if [ -n "$STAGE_SYSEXT_ONLY" ] && [ -z "$GPU_SYSEXT" ]; then
  echo "error: --stage-sysext-only requires --with-gpu-sysext <raw>" >&2
  exit 2
fi

if [ -n "$GPU_SYSEXT" ]; then
  verify_gpu_sysext "$GPU_SYSEXT"
fi

if [ -n "$STAGE_SYSEXT_ONLY" ]; then
  [ -d "$STAGE_SYSEXT_ONLY" ] || { echo "error: stage rootfs directory not found: $(_scrub_path "$STAGE_SYSEXT_ONLY")" >&2; exit 2; }
  _reject_readonly_dir "stage rootfs" "$STAGE_SYSEXT_ONLY"
  install -d -m 0755 "$STAGE_SYSEXT_ONLY/var/lib/extensions"     "$STAGE_SYSEXT_ONLY/etc/systemd/system/sysinit.target.wants"
  install -m 0644 "$GPU_SYSEXT" "$STAGE_SYSEXT_ONLY/var/lib/extensions/$(basename "$GPU_SYSEXT")"
  ln -sfn /usr/lib/systemd/system/systemd-sysext.service     "$STAGE_SYSEXT_ONLY/etc/systemd/system/sysinit.target.wants/systemd-sysext.service"
  echo "STAGE-GPU-SYSEXT: staged=$STAGE_SYSEXT_ONLY/var/lib/extensions/$(basename "$GPU_SYSEXT") unit=systemd-sysext.service"
  exit 0
fi

HW_MODULES_KVER=""
HW_MODULES_ZST_COUNT=0
verify_hardware_modules_dir() {
  local mod_root="$1"
  case "$mod_root" in
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      echo "error: unsafe hardware modules path: $mod_root" >&2; exit 2 ;;
  esac
  [ ! -L "$mod_root" ] || { echo "error: symlink hardware modules dir refused: $mod_root" >&2; exit 2; }
  [ -d "$mod_root/lib/modules" ] || { echo "error: hardware modules dir missing lib/modules/: $mod_root" >&2; exit 2; }
  [ ! -L "$mod_root/lib/modules" ] || { echo "error: symlink lib/modules refused: $mod_root/lib/modules" >&2; exit 2; }
  local -a kdirs=()
  local d
  for d in "$mod_root/lib/modules"/*; do
    [ -d "$d" ] || continue
    [ ! -L "$d" ] || { echo "error: symlink kernel release dir refused: $d" >&2; exit 2; }
    kdirs+=("$(basename "$d")")
  done
  [ "${#kdirs[@]}" -eq 1 ] || { echo "error: expected exactly 1 kernel release under $mod_root/lib/modules, found ${#kdirs[@]}" >&2; exit 2; }
  HW_MODULES_KVER="${kdirs[0]}"
  local kdir="$mod_root/lib/modules/$HW_MODULES_KVER"
  [ -f "$kdir/modules.dep" ] || { echo "error: missing modules.dep under $kdir" >&2; exit 2; }
  local raw_ko
  raw_ko=$(find "$kdir" -type f -name '*.ko' | wc -l)
  [ "$raw_ko" -eq 0 ] || { echo "error: uncompressed .ko files found under $kdir ($raw_ko); P7-DRV requires .ko.zst" >&2; exit 2; }
  HW_MODULES_ZST_COUNT=$(find "$kdir" -type f -name '*.ko.zst' | wc -l)
  [ "$HW_MODULES_ZST_COUNT" -gt 0 ] || { echo "error: no .ko.zst modules found under $kdir" >&2; exit 2; }
  [ -f "$HERE/udev/70-wcos-gaming-hid.rules" ] || { echo "error: missing $HERE/udev/70-wcos-gaming-hid.rules" >&2; exit 1; }
}

if [ -n "$STAGE_HARDWARE_MODULES_ONLY" ] && [ -z "$HARDWARE_MODULES_DIR" ]; then
  echo "error: --stage-hardware-modules-only requires --with-hardware-modules-dir <dir>" >&2
  exit 2
fi

if [ -n "$HARDWARE_MODULES_DIR" ]; then
  verify_hardware_modules_dir "$HARDWARE_MODULES_DIR"
fi

if [ -n "$STAGE_HARDWARE_MODULES_ONLY" ]; then
  case "$STAGE_HARDWARE_MODULES_ONLY" in
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      echo "error: unsafe stage rootfs path: $STAGE_HARDWARE_MODULES_ONLY" >&2; exit 2 ;;
  esac
  [ ! -L "$STAGE_HARDWARE_MODULES_ONLY" ] || { echo "error: symlink stage rootfs refused: $STAGE_HARDWARE_MODULES_ONLY" >&2; exit 2; }
  [ -d "$STAGE_HARDWARE_MODULES_ONLY" ] || { echo "error: stage rootfs directory not found: $(_scrub_path "$STAGE_HARDWARE_MODULES_ONLY")" >&2; exit 2; }
  _reject_readonly_dir "stage rootfs" "$STAGE_HARDWARE_MODULES_ONLY"
  install -d -m 0755 "$STAGE_HARDWARE_MODULES_ONLY/usr/lib/modules/$HW_MODULES_KVER"     "$STAGE_HARDWARE_MODULES_ONLY/usr/lib/udev/rules.d"
  cp -a "$HARDWARE_MODULES_DIR/lib/modules/$HW_MODULES_KVER/."     "$STAGE_HARDWARE_MODULES_ONLY/usr/lib/modules/$HW_MODULES_KVER/"
  chmod -R u=rwX,go=rX "$STAGE_HARDWARE_MODULES_ONLY/usr/lib/modules/$HW_MODULES_KVER" 2>/dev/null || true
  install -m 0644 "$HERE/udev/70-wcos-gaming-hid.rules"     "$STAGE_HARDWARE_MODULES_ONLY/usr/lib/udev/rules.d/70-wcos-gaming-hid.rules"
  echo "STAGE-HARDWARE-MODULES: kver=$HW_MODULES_KVER ko_zst=$HW_MODULES_ZST_COUNT udev=/usr/lib/udev/rules.d/70-wcos-gaming-hid.rules"
  exit 0
fi

FIRMWARE_SUMMARY=""
if [ -n "$STAGE_FIRMWARE_ONLY" ] && [ -z "$FIRMWARE_DIR" ]; then
  echo "error: --stage-firmware-only requires --with-firmware-dir <dir>" >&2
  exit 2
fi

if [ -n "$FIRMWARE_DIR" ]; then
  [ -f "$HERE/stage_firmware.py" ] || { echo "error: missing $HERE/stage_firmware.py" >&2; exit 1; }
  FIRMWARE_SUMMARY="$(python3 "$HERE/stage_firmware.py" verify --firmware-dir "$FIRMWARE_DIR")" || exit $?
fi

if [ -n "$STAGE_FIRMWARE_ONLY" ]; then
  _reject_readonly_dir "stage rootfs" "$STAGE_FIRMWARE_ONLY"
  python3 "$HERE/stage_firmware.py" stage --firmware-dir "$FIRMWARE_DIR" --rootfs "$STAGE_FIRMWARE_ONLY"
  exit $?
fi

stage_hw_report_into_rootfs() {
  local dst="$1"
  local use_sudo="${2:-0}"
  case "$dst" in
    ""|/dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      echo "error: unsafe stage rootfs path refused: $dst" >&2
      return 2 ;;
  esac
  if [ -L "$dst" ]; then
    echo "error: symlink stage rootfs refused: $dst" >&2
    return 2
  fi
  [ -d "$dst" ] || { echo "error: stage rootfs directory not found: $(_scrub_path "$dst")" >&2; return 2; }
  if [ "$use_sudo" -eq 0 ]; then _reject_readonly_dir "stage rootfs" "$dst"; fi
  for p in "$dst/usr" "$dst/usr/bin" "$dst/usr/libexec" "$dst/usr/libexec/wcos"; do
    if [ -L "$p" ]; then
      echo "error: symlink destination refused in rootfs: $p" >&2
      return 2
    fi
  done
  for src in     "$HERE/wcos-hw-report"     "$HERE/wcos_hw_report.py"     "$HERE/wcos-hwcheck.py"     "$HERE/wcos_sleep_check.py"     "$HERE/wcos_display_caps.py"     "$HERE/wcos_ab_rollback.py"; do
    [ -f "$src" ] && [ ! -L "$src" ] || { echo "error: missing or symlinked hw-report source: $src" >&2; return 2; }
  done
  if [ "$use_sudo" -eq 1 ]; then
    sudo install -d -m 0755 "$dst/usr/bin" "$dst/usr/libexec/wcos"
    sudo install -m 0755 "$HERE/wcos-hw-report" "$dst/usr/bin/wcos-hw-report"
    sudo install -m 0755 "$HERE/wcos_hw_report.py" "$dst/usr/bin/wcos_hw_report.py"
    sudo install -m 0755       "$HERE/wcos-hwcheck.py"       "$HERE/wcos_sleep_check.py"       "$HERE/wcos_display_caps.py"       "$HERE/wcos_ab_rollback.py"       "$dst/usr/libexec/wcos/"
  else
    install -d -m 0755 "$dst/usr/bin" "$dst/usr/libexec/wcos"
    install -m 0755 "$HERE/wcos-hw-report" "$dst/usr/bin/wcos-hw-report"
    install -m 0755 "$HERE/wcos_hw_report.py" "$dst/usr/bin/wcos_hw_report.py"
    install -m 0755       "$HERE/wcos-hwcheck.py"       "$HERE/wcos_sleep_check.py"       "$HERE/wcos_display_caps.py"       "$HERE/wcos_ab_rollback.py"       "$dst/usr/libexec/wcos/"
  fi
}

if [ -n "$STAGE_HW_REPORT_ONLY" ]; then
  stage_hw_report_into_rootfs "$STAGE_HW_REPORT_ONLY" 0 || exit $?
  echo "STAGE-HW-REPORT: bin=/usr/bin/wcos-hw-report mod=/usr/bin/wcos_hw_report.py siblings=4 mode=0755"
  exit 0
fi

stage_system_check_into_rootfs() {
  local dst="$1"
  local use_sudo="${2:-0}"
  case "$dst" in
    ""|/dev|/dev/*|/proc|/proc/*|/sys|/sys/*|*../*|*/..|*..)
      echo "error: unsafe stage rootfs path refused: $dst" >&2
      return 2 ;;
  esac
  if [ -L "$dst" ]; then
    echo "error: symlink stage rootfs refused: $dst" >&2
    return 2
  fi
  [ -d "$dst" ] || { echo "error: stage rootfs directory not found: $(_scrub_path "$dst")" >&2; return 2; }
  if [ "$use_sudo" -eq 0 ]; then _reject_readonly_dir "stage rootfs" "$dst"; fi
  for p in "$dst/usr" "$dst/usr/bin" "$dst/usr/libexec" "$dst/usr/libexec/wcos" "$dst/usr/share" "$dst/usr/share/applications" "$dst/etc" "$dst/etc/skel" "$dst/etc/skel/Desktop"; do
    if [ -L "$p" ]; then
      echo "error: symlink destination refused in rootfs: $p" >&2
      return 2
    fi
  done
  for src in "$HERE/wcos-system-check" "$HERE/wcos_system_check.py"; do
    [ -f "$src" ] && [ ! -L "$src" ] || { echo "error: missing or symlinked system-check source: $src" >&2; return 2; }
  done
  local _inst=(install)
  [ "$use_sudo" -eq 1 ] && _inst=(sudo install)
  "${_inst[@]}" -d -m 0755 "$dst/usr/bin" "$dst/usr/libexec/wcos"
  "${_inst[@]}" -m 0755 "$HERE/wcos-system-check" "$dst/usr/bin/wcos-system-check"
  "${_inst[@]}" -m 0755 "$HERE/wcos_system_check.py" "$dst/usr/bin/wcos_system_check.py"
  # Optional Compat & Security hooks when present in the repo
  if [ -f "$ROOT/compat/apps/compat_system_check.py" ] && [ ! -L "$ROOT/compat/apps/compat_system_check.py" ]; then
    "${_inst[@]}" -m 0755 "$ROOT/compat/apps/compat_system_check.py" "$dst/usr/libexec/wcos/compat_system_check.py"
  fi
  if [ -f "$ROOT/security/scanner-proto/security_system_check.py" ] && [ ! -L "$ROOT/security/scanner-proto/security_system_check.py" ]; then
    "${_inst[@]}" -m 0755 "$ROOT/security/scanner-proto/security_system_check.py" "$dst/usr/libexec/wcos/security_system_check.py"
  fi
  if [ -f "$ROOT/security/scanner-proto/live_usb_trust.py" ] && [ ! -L "$ROOT/security/scanner-proto/live_usb_trust.py" ]; then
    "${_inst[@]}" -m 0755 "$ROOT/security/scanner-proto/live_usb_trust.py" "$dst/usr/libexec/wcos/live_usb_trust.py"
  fi
  # Both security modules import these files from their own directory.
  if { [ -f "$ROOT/security/scanner-proto/security_system_check.py" ] && [ ! -L "$ROOT/security/scanner-proto/security_system_check.py" ]; } ||
     { [ -f "$ROOT/security/scanner-proto/live_usb_trust.py" ] && [ ! -L "$ROOT/security/scanner-proto/live_usb_trust.py" ]; }; then
    local _sec_dep
    for _sec_dep in installer_image_verify.py definitions.py; do
      if [ -f "$ROOT/security/scanner-proto/$_sec_dep" ] && [ ! -L "$ROOT/security/scanner-proto/$_sec_dep" ]; then
        if [ -L "$dst/usr/libexec/wcos/$_sec_dep" ]; then
          echo "error: symlink security dependency destination refused: $_sec_dep" >&2
          return 2
        fi
        "${_inst[@]}" -m 0644 "$ROOT/security/scanner-proto/$_sec_dep" "$dst/usr/libexec/wcos/$_sec_dep" || return $?
      fi
    done
  fi
  # Security's firewall tool and policy, copied unchanged (owned by Security, security/firewall/)
  if [ -f "$ROOT/security/firewall/wcos_fw.py" ] && [ ! -L "$ROOT/security/firewall/wcos_fw.py" ]; then
    if [ -L "$dst/usr/libexec/wcos/wcos_fw.py" ]; then
      echo "error: symlink firewall dependency destination refused: wcos_fw.py" >&2
      return 2
    fi
    "${_inst[@]}" -m 0755 "$ROOT/security/firewall/wcos_fw.py" "$dst/usr/libexec/wcos/wcos_fw.py" || return $?
  fi
  if [ -f "$ROOT/security/firewall/fw_policy.py" ] && [ ! -L "$ROOT/security/firewall/fw_policy.py" ]; then
    if [ -L "$dst/usr/libexec/wcos/fw_policy.py" ]; then
      echo "error: symlink firewall dependency destination refused: fw_policy.py" >&2
      return 2
    fi
    "${_inst[@]}" -m 0644 "$ROOT/security/firewall/fw_policy.py" "$dst/usr/libexec/wcos/fw_policy.py" || return $?
  fi
  # Optional desktop icon launcher when Shell lands org.wcos.SystemCheck.desktop
  local desktop_src="$ROOT/shell/session/applications/org.wcos.SystemCheck.desktop"
  if [ -f "$desktop_src" ] && [ ! -L "$desktop_src" ]; then
    "${_inst[@]}" -d -m 0755 "$dst/usr/share/applications" "$dst/etc/skel/Desktop"
    "${_inst[@]}" -m 0644 "$desktop_src" "$dst/usr/share/applications/org.wcos.SystemCheck.desktop"
    "${_inst[@]}" -m 0644 "$desktop_src" "$dst/etc/skel/Desktop/org.wcos.SystemCheck.desktop"
  fi
}

if [ -n "$STAGE_SYSTEM_CHECK_ONLY" ]; then
  stage_hw_report_into_rootfs "$STAGE_SYSTEM_CHECK_ONLY" 0 || exit $?
  stage_system_check_into_rootfs "$STAGE_SYSTEM_CHECK_ONLY" 0 || exit $?
  echo "STAGE-SYSTEM-CHECK: bin=/usr/bin/wcos-system-check mod=/usr/bin/wcos_system_check.py mode=0755"
  exit 0
fi

# Host tools the build needs. All missing ones are named at once, before anything is changed.
PATH="$PATH:/usr/sbin:/sbin"   # mkfs.ext4 and chroot live here and are not on a normal user's PATH
NEED=(sudo mmdebstrap chroot mkfs.ext4 truncate dd python3)
[ "$WCOS_DATA" != 1 ] || NEED+=(dumpe2fs)
if [ "$WCOS_DATA" = 1 ]; then
  [ -f "$ROOT/shell/session/app-data-problem.txt" ] || { echo "missing shell/session/app-data-problem.txt"; exit 1; }
fi
# The Wine variant strips PE debug info (below, before mkfs) with the mingw-w64 binutils
[ "$WCOS_WINE" != 1 ] || NEED+=(x86_64-w64-mingw32-strip i686-w64-mingw32-strip x86_64-w64-mingw32-objdump i686-w64-mingw32-objdump)
[ "$WCOS_DESKTOP" != 1 ] || NEED+=(make x86_64-w64-mingw32-gcc)   # install-desktop.sh builds wcos-hung.exe
MISSING=()
for t in "${NEED[@]}"; do command -v "$t" >/dev/null 2>&1 || MISSING+=("$t"); done
if [ "$DRY_RUN" = 0 ] && [ "${#MISSING[@]}" -gt 0 ]; then
  echo "error: missing image build tools: $(IFS=' '; echo "${MISSING[*]}")" >&2
  echo "hint (Debian): apt-get install sudo mmdebstrap e2fsprogs python3 binutils-mingw-w64-x86-64 binutils-mingw-w64-i686" >&2
  exit 1
fi

# A cached root folder that was copied or restored without root loses file owners and setuid bits, and
# an image made from it would have broken permissions. su must still be root-owned and setuid.
rootfs_perms_ok() { [ "$(stat -c '%u %a' "$1/usr/bin/su" 2>/dev/null)" = "0 4755" ]; }

if [ "$DRY_RUN" = 1 ]; then
  echo "BUILD-IMAGE-DRY-RUN:"
  echo "  missing_tools=${MISSING[*]:-none}"
  echo "  image=$IMG"
  echo "  kernel=$KERNEL"
  echo "  krelease=$GPU_SYSEXT_KRELEASE"
  echo "  wcos_wine=$WCOS_WINE"
  echo "  wcos_desktop=$WCOS_DESKTOP"
  echo "  wcos_data=$WCOS_DATA"
  echo "  root_mb=$ROOT_MB"
  echo "  total_mb=$TOTAL_MB"
  if [ "$WCOS_DATA" = 1 ]; then
    echo "  data_mb=$DATA_MB"
    echo "  data_uuid=$DATA_UUID"
  fi
  echo "  root_label=$ROOT_LABEL"
  if [ "$WCOS_DESKTOP" = 1 ]; then
    shell_pins="${WCOS_SHELL_PINS:-$HERE/desktop/shell-handoff.pins.json}"
    shell_in="${WCOS_SHELL_BIN:-$HERE/desktop/wcos-shell-placeholder}"
    explorer_in="${WCOS_EXPLORER_BIN:-}"
    echo "  manifest=$IMG.manifest.json"
    echo "  shell_pins=$shell_pins"
    pin_args=(python3 "$HERE/build_manifest.py" --check-inputs --pins "$shell_pins" --shell-bin "$shell_in")
    [ -z "$explorer_in" ] || pin_args+=(--explorer-bin "$explorer_in")
    [ -z "${WCOS_SHELL_SHA256:-}" ] || pin_args+=(--shell-sha256 "$WCOS_SHELL_SHA256")
    [ -z "${WCOS_EXPLORER_SHA256:-}" ] || pin_args+=(--explorer-sha256 "$WCOS_EXPLORER_SHA256")
    [ "${WCOS_REQUIRE_PINNED_SHELL:-0}" != 1 ] || pin_args+=(--require-pinned)
    "${pin_args[@]}"
    if [ -n "${WCOS_VERIFY_MANIFEST:-}" ]; then
      python3 "$HERE/build_manifest.py" --check-manifest-pins "$WCOS_VERIFY_MANIFEST" --pins "$shell_pins"
    fi
  fi
  echo "  packages=$PKGS"
  if [ -n "$GPU_SYSEXT" ]; then
    echo "  gpu_sysext=$GPU_SYSEXT"
    echo "  gpu_sysext_dest=/var/lib/extensions/$(basename "$GPU_SYSEXT")"
    echo "  gpu_sysext_unit=systemd-sysext.service"
  else
    echo "  gpu_sysext=none"
  fi
  echo "  gaming_hid_udev_rule=/usr/lib/udev/rules.d/70-wcos-gaming-hid.rules"
  if [ -n "$HARDWARE_MODULES_DIR" ]; then
    echo "  hardware_modules_dir=$HARDWARE_MODULES_DIR"
    echo "  hardware_modules_kver=$HW_MODULES_KVER"
    echo "  hardware_modules_ko_zst=$HW_MODULES_ZST_COUNT"
    echo "  hardware_modules_dest=/usr/lib/modules/$HW_MODULES_KVER"
  else
    echo "  hardware_modules_dir=none"
  fi
  if [ -n "$FIRMWARE_DIR" ]; then
    echo "  firmware_dir=$FIRMWARE_DIR"
    echo "  firmware_summary=$FIRMWARE_SUMMARY"
    echo "  firmware_dest=/usr/lib/firmware"
    echo "  firmware_licenses_dest=/usr/share/licenses/wcos-firmware"
  else
    echo "  firmware_dir=none"
  fi
  echo "  hw_report_bin=/usr/bin/wcos-hw-report"
  echo "  hw_report_mod=/usr/bin/wcos_hw_report.py"
  echo "  hw_report_mode=0755"
  echo "  system_check_bin=/usr/bin/wcos-system-check"
  echo "  system_check_mod=/usr/bin/wcos_system_check.py"
  echo "  system_check_desktop=/usr/share/applications/org.wcos.SystemCheck.desktop"
  exit 0
fi

if [ "$WCOS_DESKTOP" = 1 ]; then
  "$HERE/desktop/install-desktop.sh" --check || exit 1   # before any slow step
  shell_pins="${WCOS_SHELL_PINS:-$HERE/desktop/shell-handoff.pins.json}"
  shell_in="${WCOS_SHELL_BIN:-$HERE/desktop/wcos-shell-placeholder}"
  explorer_in="${WCOS_EXPLORER_BIN:-}"
  pin_args=(python3 "$HERE/build_manifest.py" --check-inputs --pins "$shell_pins" --shell-bin "$shell_in")
  [ -z "$explorer_in" ] || pin_args+=(--explorer-bin "$explorer_in")
  [ -z "${WCOS_SHELL_SHA256:-}" ] || pin_args+=(--shell-sha256 "$WCOS_SHELL_SHA256")
  [ -z "${WCOS_EXPLORER_SHA256:-}" ] || pin_args+=(--explorer-sha256 "$WCOS_EXPLORER_SHA256")
  [ "${WCOS_REQUIRE_PINNED_SHELL:-0}" != 1 ] || pin_args+=(--require-pinned)
  "${pin_args[@]}"
fi
mkdir -p "$WORK" "$CACHE"
start=$(date +%s)

# 1) rootfs (cached; downloaded .debs cached in work/apt-cache so rebuilds don't refetch)
# The package list is recorded in .complete; a changed list reruns mmdebstrap.
if [ -f "$DIR/.complete" ] && ! rootfs_perms_ok "$DIR"; then
  echo "cached root folder has lost its file owners or setuid bits: rebuilding it"
  REBUILD_ROOTFS=1
fi
if [ "${REBUILD_ROOTFS:-0}" = 1 ] || [ ! -f "$DIR/.complete" ] || [ "$(sudo cat "$DIR/.complete")" != "$PKGS" ]; then
  sudo rm -rf "$DIR"
  sudo mmdebstrap --mode=root --variant=apt --include="$PKGS" ${ARCHS:+"--architectures=$ARCHS"} \
    --aptopt='APT::Install-Recommends "false"' \
    --skip=download/empty --skip=essential/unlink \
    --setup-hook='mkdir -p "$1"/var/cache/apt/archives/' \
    --setup-hook="sync-in $CACHE /var/cache/apt/archives/" \
    --customize-hook="sync-out /var/cache/apt/archives $CACHE" \
    --customize-hook='rm -f "$1"/var/cache/apt/archives/*.deb "$1"/var/cache/apt/*.bin; rm -rf "$1"/var/lib/apt/lists/*' \
    "$SUITE" "$DIR" "$MIRROR"
  echo "$PKGS" | sudo tee "$DIR/.complete" >/dev/null
fi
echo "rootfs ready in $(( $(date +%s) - start ))s ($(sudo du -sm "$DIR" | cut -f1) MB)"

# 2) guest configuration (idempotent)
S="$HERE/guest"
sudo install -d "$DIR/efi" "$DIR/var/lib/wcos" "$DIR/etc/systemd/system.conf.d"
echo wcos | sudo tee "$DIR/etc/hostname" >/dev/null
sudo tee "$DIR/etc/hosts" >/dev/null <<'EOF'
127.0.0.1	localhost
127.0.1.1	wcos
::1		localhost ip6-localhost ip6-loopback
ff02::1		ip6-allnodes
ff02::2		ip6-allrouters
EOF
sudo tee "$DIR/etc/fstab" >/dev/null <<EOF
PARTUUID=$ROOT_UUID / ext4 rw,errors=remount-ro 0 1
PARTUUID=$ESP_UUID /efi vfat umask=0077,nofail 0 2
EOF
sudo install -m 0644 "$S/10-wcos-watchdog.conf" "$DIR/etc/systemd/system.conf.d/"
sudo install -m 0644 "$S/wcos-heartbeat.service" "$S/wcos-selftest.service" "$DIR/etc/systemd/system/"
sudo install -m 0755 "$S/wcos-selftest" "$DIR/usr/local/sbin/wcos-selftest"
# app slice, app account, boot firewall (Phase 1 exits 2-4) and the boot health check (exit 5)
sudo install -d "$DIR/usr/libexec/wcos" "$DIR/usr/lib/wcos" "$DIR/etc/wcos" \
  "$DIR/etc/systemd/system/network-pre.target.d"
sudo install -m 0644 "$S/wcos.slice" "$S/wcos-firewall.service" "$S/wcos-boot-check.service" "$DIR/etc/systemd/system/"
sudo install -m 0644 "$S/10-wcos-firewall-required.network-pre.conf" "$DIR/etc/systemd/system/network-pre.target.d/10-wcos-firewall-required.conf"
sudo install -m 0755 "$S/wcos-fw-live" "$DIR/usr/libexec/wcos/"
sudo install -m 0644 "$S/wcos-app.sysusers.conf" "$DIR/usr/lib/sysusers.d/wcos-app.conf"
# The desktop group. The Wine image installs its own file over this one below; that one adds wcos-user too.
sudo install -o root -g root -m 0644 "$S/wcos-users.sysusers.conf" "$DIR/usr/lib/sysusers.d/wcos-users.conf"
sudo install -m 0644 "$S/wcos.tmpfiles.conf" "$DIR/usr/lib/tmpfiles.d/wcos.conf"
# non-root gaming controller HID/joystick seat access via logind uaccess (P7-36)
sudo install -D -o root -g root -m 0644 "$HERE/udev/70-wcos-gaming-hid.rules" "$DIR/usr/lib/udev/rules.d/70-wcos-gaming-hid.rules"
if [ -n "$HARDWARE_MODULES_DIR" ]; then
  sudo install -d -o root -g root -m 0755 "$DIR/usr/lib/modules/$HW_MODULES_KVER"
  sudo cp -a "$HARDWARE_MODULES_DIR/lib/modules/$HW_MODULES_KVER/." "$DIR/usr/lib/modules/$HW_MODULES_KVER/"
  sudo chown -R root:root "$DIR/usr/lib/modules/$HW_MODULES_KVER"
  sudo chmod -R u=rwX,go=rX "$DIR/usr/lib/modules/$HW_MODULES_KVER"
fi
if [ -n "$FIRMWARE_DIR" ]; then
  sudo python3 "$HERE/stage_firmware.py" stage --firmware-dir "$FIRMWARE_DIR" --rootfs "$DIR"
fi
sudo install -m 0644 "$S/firewall-last-resort.nft" "$DIR/usr/lib/wcos/"
sudo install -m 0755 "$S/wcos-firewall-boot" "$S/wcos-boot-check" "$S/wcos-efi-ready" "$DIR/usr/libexec/wcos/"
# a healthy but slow boot still gets marked good: mount /efi again first if the start gave up on it
sudo install -D -m 0644 "$S/10-wcos-efi-ready.bless-boot.conf" "$DIR/etc/systemd/system/systemd-bless-boot.service.d/10-wcos-efi-ready.conf"
# test-only guest-unit injection: no-op unless the harness attaches a virtio disk with serial wcosextra
sudo install -m 0755 "$S/wcos-extra-units" "$DIR/usr/libexec/wcos/"
sudo install -m 0644 "$S/wcos-extra-units.service" "$DIR/etc/systemd/system/"
# hardware preflight & GPU-tier classifier (writes /run/wcos/hwcheck.json at boot)
sudo install -m 0755 "$HERE/wcos-hwcheck.py" "$DIR/usr/bin/wcos-hwcheck"
sudo install -m 0755 "$S/wcos-hwcheck-boot" "$DIR/usr/libexec/wcos/wcos-hwcheck-boot"
sudo install -m 0644 "$S/wcos-hwcheck.service" "$DIR/etc/systemd/system/"
stage_hw_report_into_rootfs "$DIR" 1
stage_system_check_into_rootfs "$DIR" 1
# Security's firewall policy, copied unchanged (wcos_fw.py and fw_policy.py are staged above)
sudo install -m 0644 "${FW_POLICY:-$ROOT/security/firewall/examples/default-allow.toml}" "$DIR/etc/wcos/firewall.toml"
# Security's scan broker (bus-activated, so the unit is not enabled), copied unchanged
"$ROOT/kernel/boot/install-security.sh" "$DIR"
sudo "$ROOT/security/scanner-proto/install-extras.sh" "$DIR" --with-open-gate
# Security's anonymous update check. No server address is set, so the timer contacts nothing (docs/security/UPDATE_CHECK.md).
SU="$ROOT/security/scanner-proto/systemd"
sudo install -o root -g root -m 0644 "$SU/wcos-update-check.service" "$SU/wcos-update-check.timer" "$DIR/usr/lib/systemd/system/"
sudo install -o root -g root -m 0644 "$SU/wcos-update-check.sysusers.conf" "$DIR/usr/lib/sysusers.d/wcos-update-check.conf"
sudo install -o root -g root -m 0644 "$SU/wcos-update-check.tmpfiles.conf" "$DIR/usr/lib/tmpfiles.d/wcos-update-check.conf"
# Compat's launcher scan-hook client, next to where wcos-run-helper goes (copied unchanged)
[ -f "$ROOT/compat/launcher/wcos_scan.py" ] || { echo "missing compat/launcher/wcos_scan.py"; exit 1; }
sudo install -o root -g root -m 0644 "$ROOT/compat/launcher/wcos_scan.py" "$DIR/usr/libexec/wcos/wcos_scan.py"
if [ "$WCOS_WINE" = 1 ]; then
  # Compat's launcher (docs/compat/LAUNCHER.md section 6 + wcos-scan-step), copied unchanged, root 0755
  sudo install -o root -g root -m 0755 "$L/wcos-run" "$DIR/usr/bin/wcos-run"
  # How the desktop starts an app, and the compatibility labels it shows (docs/compat/COMPATIBILITY_CENTER.md section 7)
  sudo install -o root -g root -m 0755 "$L/wcos-open" "$DIR/usr/bin/wcos-open"
  sudo install -D -o root -g root -m 0644 "$ROOT/compat/apps/desktop_metadata.py" "$DIR/usr/lib/wcos/desktop_metadata.py"
  sudo install -D -o root -g root -m 0644 "$ROOT/compat/apps/gpu_tiers.py" "$DIR/usr/lib/wcos/gpu_tiers.py"
  sudo install -D -o root -g root -m 0644 "$ROOT/compat/apps/compat_center.json" "$DIR/usr/share/wcos/compat_center.json"
  sudo install -o root -g root -m 0755 "$L/wcos-run-helper" "$L/wcos-gate" "$L/wcos-scan-step" "$DIR/usr/libexec/wcos/"
  sudo install -o root -g root -m 0644 "$L/wcos_d3d.py" "$DIR/usr/libexec/wcos/wcos_d3d.py"
  sudo install -o root -g root -m 0644 "$WD/launcher.conf" "$DIR/etc/wcos/launcher.conf"
  sudo install -d -o root -g root -m 0750 "$DIR/etc/sudoers.d"
  sudo install -o root -g root -m 0440 "$WD/wcos-launcher.sudoers" "$DIR/etc/sudoers.d/wcos-launcher"
  sudo install -o root -g root -m 0644 "$WD/wcos-users.sysusers.conf" "$DIR/usr/lib/sysusers.d/wcos-users.conf"
  sudo install -o root -g root -m 0644 "$WD/wcos-wine.tmpfiles.conf" "$DIR/usr/lib/tmpfiles.d/wcos-wine.conf"
  sudo install -D -o root -g root -m 0644 "$WD/wcos-wine.binfmt.conf" "$DIR/usr/lib/binfmt.d/wcos-wine.conf"
  # 7zr.exe from the pinned corpus, root-owned read-only (the app account only reads it)
  sudo install -d -o root -g root -m 0755 "$DIR/opt/wcos" "$DIR/opt/wcos/apps"
  sudo install -o root -g root -m 0644 "$APP7" "$DIR/opt/wcos/apps/7zr.exe"
  [ "$(sudo sha256sum "$DIR/opt/wcos/apps/7zr.exe" | cut -d' ' -f1)" = "$SHA7" ] || { echo "7zr.exe sha256 changed on install"; exit 1; }
  # Debian's global Defaults env_reset must still be there; the whole config must parse in the guest
  sudo grep -Eq '^Defaults[[:space:]]+env_reset' "$DIR/etc/sudoers" || { echo "guest /etc/sudoers lost Defaults env_reset"; exit 1; }
  sudo chroot "$DIR" visudo -c >/dev/null || { echo "guest visudo -c failed"; exit 1; }
  sudo chroot "$DIR" sh -c 'test -x "$(readlink -f /usr/bin/wine)" && test -x /usr/lib/wine/wine && test -x "$(readlink -f /usr/bin/wineserver)"'     || { echo "wine / wine32 loader / wineserver missing in the rootfs"; exit 1; }
  sudo chroot "$DIR" python3 -c 'import yara' || { echo "python3-yara not importable in the rootfs"; exit 1; }
  sudo python3 -B -I "$WD/wine_pin_check.py" "$DIR" "$WINE_VERSION" || { echo "WCOS_WINE=1: Wine version pin or Wayland driver check failed"; exit 1; }
  # Compat's PE loader, built twice: ungated (the default wcos-binfmt) and gated by Security's pre-run gate.
  # wcos-peload-select switches between them without a rebuild; nothing registers either with binfmt_misc.
  bash "$HERE/peload/install-peload-variants.sh" "$DIR" || { echo "WCOS_WINE=1: PE loader variants check failed"; exit 1; }
fi
sudo chroot "$DIR" systemd-sysusers
# wcos-users may read the security status (DN-0001). Stops the build if the group's number is in doubt.
sudo python3 "$HERE/set_status_gids.py" "$DIR"
if [ "${WCOS_WINE}" = 1 ]; then
  # wcos-user (uid/gid 1002, in wcos-users, not in sudo/adm, locked) and wcos-app (1001) still out of wcos-users
  sudo chroot "$DIR" sh -euc '
    p=$(getent passwd wcos-user) || { echo "wcos-user not created"; exit 1; }
    [ "$(echo "$p" | cut -d: -f3,4,6,7)" = "1002:1002:/home/wcos-user:/bin/sh" ] || { echo "wcos-user entry wrong: $p"; exit 1; }
    id -nG wcos-user | tr " " "\n" | grep -qx wcos-users || { echo "wcos-user not in wcos-users"; exit 1; }
    ! id -nG wcos-user | tr " " "\n" | grep -qxE "sudo|adm" || { echo "wcos-user is in sudo or adm"; exit 1; }
    case "$(getent shadow wcos-user | cut -d: -f2)" in "!"*|"*"*) ;; *) echo "wcos-user password not locked"; exit 1;; esac
    ! id -nG wcos-app | tr " " "\n" | grep -qx wcos-users || { echo "wcos-app is in wcos-users"; exit 1; }
  ' || { echo "WCOS_WINE=1 account check failed"; exit 1; }
fi
sudo chroot "$DIR" systemctl enable wcos-heartbeat.service wcos-selftest.service wcos-firewall.service wcos-boot-check.service wcos-extra-units.service wcos-hwcheck.service wcos-update-check.timer wcos-update-check.path wcos-update-install.path
if [ -n "$GPU_SYSEXT" ]; then
  sudo install -d -o root -g root -m 0755 "$DIR/var/lib/extensions"
  sudo install -o root -g root -m 0644 "$GPU_SYSEXT" "$DIR/var/lib/extensions/$(basename "$GPU_SYSEXT")"
  sudo chroot "$DIR" systemctl enable systemd-sysext.service
fi
[ "$WCOS_DESKTOP" != 1 ] || "$HERE/desktop/install-desktop.sh" "$DIR"
[ "$WCOS_DESKTOP" != 1 ] || sudo python3 -B -I "$HERE/desktop/desktop_gfx_check.py" "$DIR" || { echo "WCOS_DESKTOP=1: graphics stack check failed"; exit 1; }
if [ "$WCOS_DATA" = 1 ]; then
  # DN-0006: app-data partition mount/grow/umount/problem units + PrivateTmp=disconnected drop-ins
  sudo install -o root -g root -m 0755 "$S/wcos-data-mount" "$S/wcos-data-umount" "$S/wcos-data-problem" "$DIR/usr/libexec/wcos/"
  sudo install -o root -g root -m 0644 "$S/wcos-data-mount.service" "$S/wcos-data-problem.service" "$DIR/usr/lib/systemd/system/"
  sudo install -D -o root -g root -m 0644 "$ROOT/shell/session/app-data-problem.txt" "$DIR/usr/share/wcos/app-data-problem.txt"
  # Override PrivateTmp=yes on Debian/systemd units so no service creates systemd-private-* in /var/tmp on / when app-data is unmounted or full.
  for pt_unit in systemd-logind.service e2scrub_reap.service e2scrub@.service systemd-timedated.service systemd-hostnamed.service systemd-localed.service; do
    sudo install -D -o root -g root -m 0644 "$S/10-wcos-privatetmp.conf" "$DIR/etc/systemd/system/${pt_unit}.d/10-wcos-privatetmp.conf"
  done
  # Override /usr/lib/tmpfiles.d/tmp.conf so systemd-tmpfiles-setup does not chmod unmounted /var/tmp on / to 1777 (wcos-data-mount sets 1777 on /var/wcos-data/var-tmp).
  sudo install -d -o root -g root -m 0755 "$DIR/etc/tmpfiles.d"
  printf 'q /tmp 1777 root root 10d\n' | sudo tee "$DIR/etc/tmpfiles.d/tmp.conf" >/dev/null
  # Fail build if any unit still has PrivateTmp=yes without a 10-wcos-privatetmp.conf drop-in.
  for ufile in $(grep -rl '^PrivateTmp=yes$' "$DIR/usr/lib/systemd/system" "$DIR/etc/systemd/system" 2>/dev/null || true); do
    uname="$(basename "$ufile")"
    if [ ! -f "$DIR/etc/systemd/system/${uname}.d/10-wcos-privatetmp.conf" ]; then
      echo "DN-0006 ERROR: unit $uname has PrivateTmp=yes without 10-wcos-privatetmp.conf drop-in" >&2
      exit 1
    fi
  done
  if [ "$WCOS_DESKTOP" = 1 ]; then
    sudo install -D -o root -g root -m 0644 "$S/10-wcos-desktop-data.conf" "$DIR/etc/systemd/system/wcos-desktop.service.d/10-wcos-desktop-data.conf"
  fi
  # Ensure tmpfiles does not create /home/wcos-user or /var/lib/wcos-app on / if app-data is missing.
  if [ -f "$DIR/usr/lib/tmpfiles.d/wcos-wine.conf" ]; then
    printf 'd /run/wcos/launcher 0755 root root -\n' | sudo tee "$DIR/usr/lib/tmpfiles.d/wcos-wine.conf" >/dev/null
  fi
  if [ -f "$DIR/usr/lib/tmpfiles.d/wcos.conf" ]; then
    sudo sed -i '/\/var\/lib\/wcos-app/d' "$DIR/usr/lib/tmpfiles.d/wcos.conf"
  fi
  sudo chroot "$DIR" systemctl enable wcos-data-mount.service
fi
# Phase 6 constrained-RAM / older-hardware VM tuning (aligned with installer/make_live_iso.sh).
sudo install -d -o root -g root -m 0755 "$DIR/etc/sysctl.d"
sudo tee "$DIR/etc/sysctl.d/90-wcos-constrained-ram.conf" >/dev/null <<'EOF'
# SPDX-License-Identifier: MPL-2.0
# Verified Phase 6 constrained-RAM / older-hardware VM tuning (1 GiB - 4 GiB+).
vm.swappiness = 10
vm.vfs_cache_pressure = 50
vm.dirty_ratio = 10
vm.dirty_background_ratio = 5
EOF
sudo chroot "$DIR" systemctl mask apt-daily.timer apt-daily-upgrade.timer >/dev/null 2>&1 || true
# Debian's nftables.service would flush the ruleset (and inet wcos_fw) from /etc/nftables.conf
sudo chroot "$DIR" systemctl mask nftables.service
sudo rm -f "$DIR/etc/machine-id"; sudo touch "$DIR/etc/machine-id"   # fresh id on each boot of the base image

# 3) ESP (vfat) with systemd-boot as the removable-media loader and two A/B kernel slots, each
#    with a boot-counting loader entry (+3 tries). Slot A (version 2) sorts first and is the
#    default; once its tries are used up without systemd-bless-boot marking it good, systemd-boot
#    sorts it last and boots slot B (version 1). Both slots hold the same kernel for now and share
#    the one root partition (a second root partition does not fit the 3 GB image limit); an
#    update writes the new kernel to the slot that is not running.
T="$DIR/tmp/wcos-esp"; sudo rm -rf "$T"; sudo install -d "$T"
sudo cp -L "$KERNEL" "$T/bzImage-wcos-a"; sudo cp -L "$KERNEL" "$T/bzImage-wcos-b"
SDBOOT=/usr/lib/systemd/boot/efi/systemd-bootx64.efi
KVER="$(cat "$ROOT/kernel/boot/work/VERSION" 2>/dev/null || echo 7.3.9)"
printf 'default wcos-*\ntimeout 0\neditor no\n' | sudo tee "$T/loader.conf" >/dev/null
ABOPT=""; [ -z "$AB_TEST" ] || ABOPT=" wcos.abtest=$AB_TEST"
for slot in a b; do
  if [ $slot = a ]; then ver=2; opt="$CMDLINE$ABOPT"; else ver=1; opt="$CMDLINE${AB_TEST:+ wcos.abtest=observe}"; fi
  sudo tee "$T/wcos-$slot+3.conf" >/dev/null <<EOF
title    WCOS slot $slot (Linux $KVER + systemd)
sort-key wcos
version  $ver
linux    /EFI/wcos/bzImage-wcos-$slot
options  $opt
EOF
done
sudo tee "$T/safe-wcos.conf" >/dev/null <<EOF
title    WCOS Safe Mode (basic graphics, Linux $KVER)
sort-key wcos-safe
version  0
linux    /EFI/wcos/bzImage-wcos-a
options  $CMDLINE wcos.mode=safe wcos.safe_mode=1 wcos.graphics=basic wcos.offline=1 nomodeset
EOF
sudo truncate -s "${ESP_MB}M" "$T/esp.img"
sudo chroot "$DIR" sh -euc '
  cd /tmp/wcos-esp
  mkfs.vfat -F 32 -n ESP esp.img >/dev/null
  export MTOOLS_SKIP_CHECK=1
  mmd -i esp.img ::/EFI ::/EFI/BOOT ::/EFI/systemd ::/EFI/wcos ::/loader ::/loader/entries
  mcopy -i esp.img '"$SDBOOT"' ::/EFI/BOOT/BOOTX64.EFI
  mcopy -i esp.img '"$SDBOOT"' ::/EFI/systemd/systemd-bootx64.efi
  mcopy -i esp.img bzImage-wcos-a ::/EFI/wcos/bzImage-wcos-a
  mcopy -i esp.img bzImage-wcos-b ::/EFI/wcos/bzImage-wcos-b
  mcopy -i esp.img loader.conf ::/loader/loader.conf
  mcopy -i esp.img "wcos-a+3.conf" "::/loader/entries/wcos-a+3.conf"
  mcopy -i esp.img "wcos-b+3.conf" "::/loader/entries/wcos-b+3.conf"
  mcopy -i esp.img "safe-wcos.conf" "::/loader/entries/safe-wcos.conf"
  mdir -i esp.img -/ ::'
sudo mv "$T/esp.img" "$ESP_PART"; sudo rm -rf "$T"

# Wine variant only: strip debug info from Wine's PE files (DLLs, EXEs, drivers) in the staged
# rootfs. Wine copies them into each per-user prefix; with debug info they are 711 + 595 MiB and
# filled the guest disk (Compat: 7-Zip rc=53, copy error 112). --strip-debug cuts them to about
# 231 + 216 MiB. Only files that still have .debug_* sections are stripped: mingw strip rewrites
# the PE TimeDateStamp on every run, so re-stripping a cached rootfs would change the image.
if [ "$WCOS_WINE" = 1 ]; then
  stripped_any=0
  for spec in "x86_64-linux-gnu/wine/x86_64-windows x86_64-w64-mingw32" "i386-linux-gnu/wine/i386-windows i686-w64-mingw32"; do
    # The script's IFS excludes spaces; split the directory and toolchain explicitly.
    IFS=' ' read -r rel tc <<<"$spec"; d="$DIR/usr/lib/$rel"
    sudo test -d "$d" || { echo "WCOS_WINE=1: missing Wine PE directory /usr/lib/$rel in the staged rootfs"; exit 1; }
    echo "wine PE debug strip: /usr/lib/$rel before $(sudo du -sh "$d" | cut -f1)"
    # Collect the files that still carry .debug_* sections, then strip them in one batch, the same
    # as: find "$d" -type f -exec ${tc}-strip --strip-debug {} +
    # (strip given several files at once also lowers their PE FileAlignment to 0x200, which is
    # where the measured 231 + 216 MiB comes from; one file per call keeps 0x1000 and saves less).
    todo=()
    while IFS= read -r -d '' f; do
      hdr=$(sudo "${tc}-objdump" -h "$f" 2>&1) || { echo "WCOS_WINE=1: ${tc}-objdump failed on $f: $hdr"; exit 1; }
      if grep -q '\.debug_' <<<"$hdr"; then todo+=("$f"); fi
    done < <(sudo find "$d" -type f -print0)
    if [ "${#todo[@]}" -gt 0 ]; then
      sudo "${tc}-strip" --strip-debug "${todo[@]}" || { echo "WCOS_WINE=1: ${tc}-strip --strip-debug failed in /usr/lib/$rel"; exit 1; }
      stripped_any=1
    fi
    left=0
    while IFS= read -r -d '' f; do
      hdr=$(sudo "${tc}-objdump" -h "$f" 2>&1) || { echo "WCOS_WINE=1: ${tc}-objdump failed on $f: $hdr"; exit 1; }
      if grep -q '\.debug_' <<<"$hdr"; then left=$((left+1)); fi
    done < <(sudo find "$d" -type f -print0)
    [ "$left" = 0 ] || { echo "WCOS_WINE=1: $left files in /usr/lib/$rel still have .debug_* sections after strip"; exit 1; }
    echo "wine PE debug strip: /usr/lib/$rel after  $(sudo du -sh "$d" | cut -f1) (${#todo[@]} files stripped)"
  done
  # Pre-populate the read-only Wine prefix template (/usr/share/wcos/wine-prefix-template) after
  # PE debug stripping so symlink-deduped builtins match the stripped DLLs byte-for-byte.
  # Compat's wcos-run-helper copies this into wcos-app's 0700 prefix on first launch instead of
  # running a ~56 s wineboot -i in QEMU.
  if [ "$WCOS_WINE_TEMPLATE" = 1 ]; then
    FORCE_WINE_TEMPLATE="${FORCE_WINE_TEMPLATE:-$stripped_any}" "$WINE_TPL" "$DIR"
  fi
fi

# 4) root ext4 (and optional DN-0006 app-data ext4) from the rootfs dir
if [ "$WCOS_DATA" = 1 ]; then
  # Stage the initial app-data tree and leave empty 0555 mountpoints on / so nothing writes to /
  # if the app-data partition is missing or damaged.
  DATA_STAGE="$WORK/data-stage"
  sudo rm -rf "$DATA_STAGE"
  sudo install -d -m 0755 "$DATA_STAGE/home" "$DATA_STAGE/wcos-app" "$DATA_STAGE/var-tmp"
  sudo install -d -m 0750 -o 1002 -g 1002 "$DATA_STAGE/home/wcos-user"
  sudo install -d -m 0750 -o 1001 -g 1001 "$DATA_STAGE/wcos-app"
  sudo install -d -m 0700 -o 1001 -g 1001 "$DATA_STAGE/wcos-app/.wcos" "$DATA_STAGE/wcos-app/.wcos/prefix"
  sudo chmod 1777 "$DATA_STAGE/var-tmp"
  sudo rm -rf "$DIR/var/wcos-data" "$DIR/home" "$DIR/var/lib/wcos-app" "$DIR/var/tmp"
  sudo install -d -m 0555 "$DIR/var/wcos-data" "$DIR/home" "$DIR/var/lib/wcos-app" "$DIR/var/tmp"
  sudo rm -f "$DATA_PART"; sudo truncate -s "${DATA_MB}M" "$DATA_PART"
  sudo mkfs.ext4 -q -F -m 1 -L wcosdata -d "$DATA_STAGE" "$DATA_PART"
  sudo rm -rf "$DATA_STAGE"
fi

# BEGIN staged firmware verification
if [ -n "$FIRMWARE_DIR" ]; then
  fw_verify_rc=0
  sudo python3 "$HERE/stage_firmware.py" verify-staged --firmware-dir "$FIRMWARE_DIR" --rootfs "$DIR" || fw_verify_rc=$?
  if [ "$fw_verify_rc" -ne 0 ]; then
    echo "error: staged firmware verification failed; stopping before packaging" >&2
    exit "$fw_verify_rc"
  fi
fi
# END staged firmware verification

sudo rm -f "$ROOT_PART"; sudo truncate -s "${ROOT_MB}M" "$ROOT_PART"
# Wine variant only: 1% reserved blocks instead of 5% (about 113 MiB more usable by wcos-app)
if [ "$WCOS_WINE" = 1 ]; then
  sudo mkfs.ext4 -q -F -m 1 -L "$ROOT_LABEL" -d "$DIR" "$ROOT_PART"
else
  sudo mkfs.ext4 -q -F -L "$ROOT_LABEL" -d "$DIR" "$ROOT_PART"
fi

if [ "$WCOS_DATA" = 1 ]; then
  # DN-0006: build stops if less than 200 MiB usable space stays free on /.
  free_mib=$(dumpe2fs -h "$ROOT_PART" 2>/dev/null | awk '
    /^Block size:/ { bs=$3 }
    /^Free blocks:/ { fb=$3 }
    /^Reserved block count:/ { rb=$4 }
    END { u=fb-rb; if (u<0) u=0; printf "%d", (u*bs)/(1024*1024) }
  ')
  echo "WCOS_DATA=1: system partition usable free space = ${free_mib} MiB (minimum 200 MiB)"
  [ "${free_mib:-0}" -ge 200 ] || { echo "error: system partition has only ${free_mib} MiB usable free (< 200 MiB)"; exit 1; }
fi

# 5) GPT disk: 1 MiB, ESP, root (x86-64 root type from the discoverable partitions spec), [app-data], 1 MiB.
#    sfdisk comes from the guest rootfs (the host has no partitioning tools).
if [ "$WCOS_WINE" = 1 ] && [ -e "$IMG" ]; then mv -f "$IMG" "$IMG.prev"; fi   # keep at most one .prev
rm -f "$IMG"; truncate -s "${TOTAL_MB}M" "$IMG"
sudo mkdir -p "$DIR/tmp/wcos-gpt"; sudo mv "$IMG" "$DIR/tmp/wcos-gpt/disk.img"
if [ "$WCOS_DATA" = 1 ]; then
  sudo chroot "$DIR" sfdisk -q /tmp/wcos-gpt/disk.img <<EOF
label: gpt
unit: sectors
first-lba: 2048
start=2048, size=$((ESP_MB*2048)), type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, uuid=$ESP_UUID, name="ESP"
start=$((2048+ESP_MB*2048)), size=$((ROOT_MB*2048)), type=4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709, uuid=$ROOT_UUID, name="root-x86-64"
start=$((2048+ESP_MB*2048+ROOT_MB*2048)), size=$((DATA_MB*2048)), type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, uuid=$DATA_UUID, name="app-data"
EOF
else
  sudo chroot "$DIR" sfdisk -q /tmp/wcos-gpt/disk.img <<EOF
label: gpt
unit: sectors
first-lba: 2048
start=2048, size=$((ESP_MB*2048)), type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, uuid=$ESP_UUID, name="ESP"
start=$((2048+ESP_MB*2048)), size=$((ROOT_MB*2048)), type=4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709, uuid=$ROOT_UUID, name="root-x86-64"
EOF
fi
sudo chroot "$DIR" sfdisk -l /tmp/wcos-gpt/disk.img | sed 's/^/  /'
sudo mv "$DIR/tmp/wcos-gpt/disk.img" "$IMG"; sudo rmdir "$DIR/tmp/wcos-gpt"
sudo dd if="$ESP_PART" of="$IMG" bs=1M seek=1 conv=notrunc,sparse status=none
sudo dd if="$ROOT_PART" of="$IMG" bs=1M seek=$((1+ESP_MB)) conv=notrunc,sparse status=none
if [ "$WCOS_DATA" = 1 ]; then
  sudo dd if="$DATA_PART" of="$IMG" bs=1M seek=$((1+ESP_MB+ROOT_MB)) conv=notrunc,sparse status=none
fi
sudo rm -f "$ESP_PART" "$ROOT_PART" "$DATA_PART"
sudo chown "$(id -u):$(id -g)" "$IMG"
if [ "$WCOS_DESKTOP" = 1 ]; then
  sudo chroot "$DIR" dpkg-query -W -f '${source:Package} ${source:Version} ${binary:Package}\n' | sort > "$IMG.packages.txt"
  git_rev=$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)
  shell_src=$(basename "${WCOS_SHELL_BIN:-$HERE/desktop/wcos-shell-placeholder}")
  explorer_src=${WCOS_EXPLORER_BIN:+$(basename "$WCOS_EXPLORER_BIN")}
  firmware_manifest_args=()
  if [ -n "$FIRMWARE_DIR" ]; then
    firmware_manifest_args=(--include-firmware)
  fi
  sudo python3 "$HERE/build_manifest.py" \
    --rootfs "$DIR" \
    --image "$IMG" \
    --kernel "$KERNEL" \
    --git-rev "$git_rev" \
    --wcos-wine "$WCOS_WINE" \
    --wcos-desktop "$WCOS_DESKTOP" \
    --wcos-data "$WCOS_DATA" \
    --root-label "$ROOT_LABEL" \
    --shell-source "$shell_src" \
    --explorer-source "$explorer_src" \
    --output "$IMG.manifest.json" \
    ${firmware_manifest_args[@]+"${firmware_manifest_args[@]}"}
  sudo chown "$(id -u):$(id -g)" "$IMG.manifest.json"
  sudo python3 "$HERE/build_manifest.py" --verify "$IMG.manifest.json" --rootfs "$DIR" --image "$IMG" --kernel "$KERNEL"
fi
if [ "${KEEP_ROOTFS:-1}" != 1 ]; then sudo rm -rf "$DIR"; fi
echo "image: $IMG (${TOTAL_MB} MB apparent, $(du -sm "$IMG" | cut -f1) MB on disk), work/ total $(sudo du -sm "$WORK" | cut -f1) MB, built in $(( $(date +%s) - start ))s"
echo "cmdline: $CMDLINE"
[ "$WCOS_WINE" != 1 ] || echo "wine image sha256: $(sha256sum "$IMG" | cut -d' ' -f1)"
if [ "$WCOS_DESKTOP" = 1 ]; then
  # Never finish with an unmarked desktop image: release packaging relies on the label.
  rc=0; python3 "$ROOT/kernel/preview/check_test_only.py" "$IMG" || rc=$?
  [ "$rc" = 1 ] || { echo "the desktop image isn't marked test-only (check returned $rc): deleting it"; rm -f "$IMG"; exit 1; }
fi
