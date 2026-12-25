#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Build a clean-room, offline UEFI El Torito + GPT hybrid Live ISO for WCOS.
#
# Output defaults to git-ignored <box>/wcos-efi-build/live-iso/wcos-live-x86_64.iso
# plus a matching .sha256 sidecar. Supports --dry-run / --plan-only for fast host-only
# validation without requiring xorriso, mtools, or mkfs.vfat.
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

KERNEL=""
INITRAMFS=""
EFI_BOOT="/usr/lib/systemd/boot/efi/systemd-bootx64.efi"
ROOTFS_SQUASHFS=""
ROOTFS_DIR=""
TESTER_BUNDLE=""
OUT_DIR="<box>/wcos-efi-build/live-iso"
ISO_NAME="wcos-live-x86_64.iso"
VERSION="0.1.0-live"
TIMEOUT_SEC="5"
STAGE_DIR=""
DRY_RUN=0

usage() {
  cat <<'USAGE'
Usage: installer/make_live_iso.sh [options]

Options:
  --kernel PATH           Path to verified WCOS bzImage kernel
  --initramfs PATH        Path to verified WCOS initramfs (.cpio.gz)
  --efi-boot PATH         Path to UEFI bootloader EFI binary (default: systemd-bootx64.efi)
  --rootfs-squashfs PATH  Optional prebuilt SquashFS rootfs image to embed under /live/
  --rootfs-dir PATH       Optional rootfs directory to pack into SquashFS via mksquashfs
  --tester-bundle DIR     Optional Compatibility Tester Bundle directory to embed under /live/
  --out-dir DIR           Output directory (default: <box>/wcos-efi-build/live-iso)
  --iso-name NAME         Output ISO filename (default: wcos-live-x86_64.iso)
  --version VER           Release version tag in manifest (default: 0.1.0-live)
  --timeout SEC           UEFI boot menu timeout seconds (default: 5)
  --stage-dir DIR         Optional directory to retain staged boot configs and manifest
  --dry-run, --plan-only  Validate inputs, stage configs/manifest, emit JSON plan, skip ISO build
  -h, --help              Show this help text
USAGE
}

die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

die_unsafe() {
  printf 'ERROR: unsafe path: %s\n' "$*" >&2
  exit 2
}

while [ $# -gt 0 ]; do
  case "$1" in
    --kernel)          [ $# -ge 2 ] || die "--kernel requires a path"; KERNEL="$2"; shift 2 ;;
    --initramfs)       [ $# -ge 2 ] || die "--initramfs requires a path"; INITRAMFS="$2"; shift 2 ;;
    --efi-boot)        [ $# -ge 2 ] || die "--efi-boot requires a path"; EFI_BOOT="$2"; shift 2 ;;
    --rootfs-squashfs) [ $# -ge 2 ] || die "--rootfs-squashfs requires a path"; ROOTFS_SQUASHFS="$2"; shift 2 ;;
    --rootfs-dir)      [ $# -ge 2 ] || die "--rootfs-dir requires a path"; ROOTFS_DIR="$2"; shift 2 ;;
    --tester-bundle)   [ $# -ge 2 ] || die "--tester-bundle requires a dir"; TESTER_BUNDLE="$2"; shift 2 ;;
    --out-dir)         [ $# -ge 2 ] || die "--out-dir requires a dir"; OUT_DIR="$2"; shift 2 ;;
    --iso-name)        [ $# -ge 2 ] || die "--iso-name requires a filename"; ISO_NAME="$2"; shift 2 ;;
    --version)         [ $# -ge 2 ] || die "--version requires a value"; VERSION="$2"; shift 2 ;;
    --timeout)         [ $# -ge 2 ] || die "--timeout requires seconds"; TIMEOUT_SEC="$2"; shift 2 ;;
    --stage-dir)       [ $# -ge 2 ] || die "--stage-dir requires a dir"; STAGE_DIR="$2"; shift 2 ;;
    --dry-run|--plan-only) DRY_RUN=1; shift ;;
    -h|--help)         usage; exit 0 ;;
    *)                 die "unknown argument: $1" ;;
  esac
done

# Default kernel/initramfs discovery if omitted.
if [ -z "$KERNEL" ]; then
  if [ -e "<box>/wcos-efi-build/kernel/boot/work/bzImage-wcos" ]; then
    KERNEL="<box>/wcos-efi-build/kernel/boot/work/bzImage-wcos"
  else
    KERNEL="$REPO_ROOT/kernel/boot/work/bzImage-wcos"
  fi
fi
if [ -z "$INITRAMFS" ]; then
  INITRAMFS="$REPO_ROOT/kernel/boot/work/initramfs.cpio.gz"
fi

# Validate scalar parameters.
case "$TIMEOUT_SEC" in
  ''|*[!0-9]*) die "--timeout must be a non-negative integer" ;;
esac
if [ "$TIMEOUT_SEC" -gt 3600 ]; then
  die_unsafe "--timeout out of range (0..3600): $TIMEOUT_SEC"
fi
if ! [[ "$VERSION" =~ ^[A-Za-z0-9._+-]{1,64}$ ]]; then
  die_unsafe "--version contains unsafe characters or length: $VERSION"
fi
case "$ISO_NAME" in
  */*|*..*|'') die "--iso-name must be a plain filename ending in .iso" ;;
  *.iso) ;;
  *) die "--iso-name must end in .iso" ;;
esac
if [ -n "$ROOTFS_SQUASHFS" ] && [ -n "$ROOTFS_DIR" ]; then
  die "pass at most one of --rootfs-squashfs or --rootfs-dir"
fi

_reject_unsafe_path() {
  local label="$1" p="$2"
  [ -n "$p" ] || die_unsafe "${label}: empty path"
  case "$p" in
    *$'
'*|*$''*|*$'	'*) die_unsafe "${label}: control character refused" ;;
  esac
  case "$p" in
    *".."*)
      local old_ifs="$IFS" comp
      IFS='/'
      for comp in $p; do
        if [ "$comp" = ".." ]; then
          IFS="$old_ifs"
          die_unsafe "${label}: '..' traversal refused: $p"
        fi
      done
      IFS="$old_ifs"
      ;;
  esac
  case "$p" in
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*) die_unsafe "${label}: virtual system path refused: $p" ;;
  esac
  if [ -L "$p" ]; then
    die_unsafe "${label}: symlink target refused: $p"
  fi
  if [ -p "$p" ] || [ -S "$p" ] || [ -b "$p" ] || [ -c "$p" ]; then
    die_unsafe "${label}: special file refused: $p"
  fi
  local cur="$p" parent=""
  while :; do
    parent="$(dirname -- "$cur")"
    if [ "$parent" = "$cur" ] || [ "$parent" = "." ] || [ "$parent" = "/" ]; then
      break
    fi
    if [ -L "$parent" ]; then
      die_unsafe "${label}: symlinked ancestor refused: $parent"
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
        die_unsafe "${label}: resolved virtual system path refused: $rp"
        ;;
    esac
  fi
}

_reject_unsafe_path "KERNEL" "$KERNEL"
_reject_unsafe_path "INITRAMFS" "$INITRAMFS"
_reject_unsafe_path "EFI_BOOT" "$EFI_BOOT"
if [ -n "$ROOTFS_SQUASHFS" ]; then
  _reject_unsafe_path "ROOTFS_SQUASHFS" "$ROOTFS_SQUASHFS"
fi
if [ -n "$ROOTFS_DIR" ]; then
  _reject_unsafe_path "ROOTFS_DIR" "$ROOTFS_DIR"
fi
if [ -n "$TESTER_BUNDLE" ]; then
  _reject_unsafe_path "TESTER_BUNDLE" "$TESTER_BUNDLE"
fi
_reject_unsafe_path "OUT_DIR" "$OUT_DIR"
_reject_unsafe_path "OUT_ISO" "$OUT_DIR/$ISO_NAME"
if [ -n "$STAGE_DIR" ]; then
  _reject_unsafe_path "STAGE_DIR" "$STAGE_DIR"
fi

# Validate required regular input files.
[ -f "$KERNEL" ] || die "kernel file not found: $KERNEL"
[ -f "$INITRAMFS" ] || die "initramfs file not found: $INITRAMFS"
[ -f "$EFI_BOOT" ] || die "UEFI bootloader file not found: $EFI_BOOT"
if [ -n "$ROOTFS_SQUASHFS" ]; then
  [ -f "$ROOTFS_SQUASHFS" ] || die "rootfs squashfs not found: $ROOTFS_SQUASHFS"
fi
if [ -n "$ROOTFS_DIR" ]; then
  [ -d "$ROOTFS_DIR" ] && [ ! -L "$ROOTFS_DIR" ] || die "rootfs dir invalid: $ROOTFS_DIR"
fi
if [ -n "$TESTER_BUNDLE" ]; then
  [ -d "$TESTER_BUNDLE" ] && [ ! -L "$TESTER_BUNDLE" ] || die "tester bundle dir invalid: $TESTER_BUNDLE"
  [ -f "$TESTER_BUNDLE/MANIFEST.sha256" ] || die "tester bundle missing MANIFEST.sha256: $TESTER_BUNDLE"
fi

# Set up staging workspace.
CLEANUP_WORK=0
TMP_ISO=""
TMP_SHA=""
if [ -n "$STAGE_DIR" ]; then
  mkdir -m 0700 -p "$STAGE_DIR"
  WORK_DIR="$STAGE_DIR"
else
  WORK_DIR="$(mktemp -d /tmp/wcos-live-iso.XXXXXX)"
  chmod 0700 "$WORK_DIR"
  CLEANUP_WORK=1
fi
cleanup() {
  [ -z "$TMP_ISO" ] || rm -f -- "$TMP_ISO"
  [ -z "$TMP_SHA" ] || rm -f -- "$TMP_SHA"
  if [ "$CLEANUP_WORK" -eq 1 ] && [ -d "$WORK_DIR" ]; then
    rm -rf -- "$WORK_DIR"
  fi
}
trap cleanup EXIT INT TERM

ESP_STAGE="$WORK_DIR/esp-stage"
ISO_ROOT="$WORK_DIR/iso-root"
mkdir -p "$ESP_STAGE/loader/entries" "$ISO_ROOT/EFI/wcos" "$ISO_ROOT/live"

# Clean-room UEFI boot loader configuration (zero PII, zero network calls).
cat <<LOADER_EOF > "$ESP_STAGE/loader/loader.conf"
default wcos-try.conf
timeout ${TIMEOUT_SEC}
console-mode keep
editor no
LOADER_EOF

TRY_CMDLINE="console=tty0 console=ttyS0,115200n8 wcos.live=1 wcos.mode=try wcos.offline=1 quiet loglevel=3"
INSTALL_CMDLINE="console=tty0 console=ttyS0,115200n8 wcos.live=1 wcos.mode=install wcos.offline=1 quiet loglevel=3"
SAFE_CMDLINE="console=tty0 console=ttyS0,115200n8 wcos.live=1 wcos.mode=safe wcos.safe_mode=1 wcos.graphics=basic wcos.offline=1 nomodeset quiet loglevel=3"

cat <<TRY_EOF > "$ESP_STAGE/loader/entries/wcos-try.conf"
title   Try WCOS without installing
version ${VERSION}
linux   /EFI/wcos/bzImage-wcos
initrd  /EFI/wcos/initramfs.cpio.gz
options ${TRY_CMDLINE}
TRY_EOF

cat <<INST_EOF > "$ESP_STAGE/loader/entries/wcos-install.conf"
title   Install WCOS
version ${VERSION}
linux   /EFI/wcos/bzImage-wcos
initrd  /EFI/wcos/initramfs.cpio.gz
options ${INSTALL_CMDLINE}
INST_EOF

cat <<SAFE_EOF > "$ESP_STAGE/loader/entries/wcos-safe.conf"
title   WCOS Safe Mode (basic graphics)
version ${VERSION}
linux   /EFI/wcos/bzImage-wcos
initrd  /EFI/wcos/initramfs.cpio.gz
options ${SAFE_CMDLINE}
SAFE_EOF

sha256_of() {
  sha256sum -- "$1" | awk '{print $1}'
}
size_of() {
  stat -c '%s' -- "$1"
}

KERNEL_SHA="$(sha256_of "$KERNEL")"
KERNEL_SIZE="$(size_of "$KERNEL")"
INITRD_SHA="$(sha256_of "$INITRAMFS")"
INITRD_SIZE="$(size_of "$INITRAMFS")"
EFI_SHA="$(sha256_of "$EFI_BOOT")"
EFI_SIZE="$(size_of "$EFI_BOOT")"

# Compute dynamic FAT32 ESP size in MiB (minimum 64 MiB, 16 MiB headroom).
ESP_MB=$(( (KERNEL_SIZE + INITRD_SIZE + EFI_SIZE) / 1048576 + 16 ))
if [ "$ESP_MB" -lt 64 ]; then
  ESP_MB=64
fi

SQUASHFS_SHA=""
SQUASHFS_SIZE=0
if [ -n "$ROOTFS_SQUASHFS" ]; then
  SQUASHFS_SHA="$(sha256_of "$ROOTFS_SQUASHFS")"
  SQUASHFS_SIZE="$(size_of "$ROOTFS_SQUASHFS")"
fi

BUNDLE_PRESENT="false"
if [ -n "$TESTER_BUNDLE" ]; then
  BUNDLE_PRESENT="true"
  mkdir -p "$ISO_ROOT/live/tester-bundle"
  cp -a "$TESTER_BUNDLE"/. "$ISO_ROOT/live/tester-bundle/"
fi

# Stage verified Phase 6 constrained-RAM / older-hardware tuning drop-ins.
mkdir -p "$ISO_ROOT/live/tuning"
cat <<SYSCTL_EOF > "$ISO_ROOT/live/tuning/90-wcos-constrained-ram.conf"
# SPDX-License-Identifier: MPL-2.0
# Verified Phase 6 constrained-RAM / older-hardware VM tuning (1 GiB - 4 GiB+).
vm.swappiness = 10
vm.vfs_cache_pressure = 50
vm.dirty_ratio = 10
vm.dirty_background_ratio = 5
SYSCTL_EOF
cat <<WINE_TUNE_EOF > "$ISO_ROOT/live/tuning/90-wcos-wine-tuning.sh"
# SPDX-License-Identifier: MPL-2.0
# Verified Phase 6 Wine prefix template and persistent wineserver defaults.
export WCOS_WINE_PREFIX_TEMPLATE="\${WCOS_WINE_PREFIX_TEMPLATE:-/usr/share/wcos/wine-prefix-template}"
export WCOS_WINESERVER_PERSIST="\${WCOS_WINESERVER_PERSIST:-30}"
# Aligned with wcos-desktop.service software-rendering defaults (avoids Mesa LLVMpipe RSS spike).
export WLR_RENDERER="\${WLR_RENDERER:-pixman}"
export GSK_RENDERER="\${GSK_RENDERER:-cairo}"
WINE_TUNE_EOF

MANIFEST_PATH="$ISO_ROOT/live/WCOS_LIVE_MANIFEST.json"
python3 - "$MANIFEST_PATH" "$VERSION" "$ISO_NAME" "$ESP_MB" "$TIMEOUT_SEC" \
  "$KERNEL_SHA" "$KERNEL_SIZE" "$INITRD_SHA" "$INITRD_SIZE" "$EFI_SHA" "$EFI_SIZE" \
  "$SQUASHFS_SHA" "$SQUASHFS_SIZE" "$BUNDLE_PRESENT" "$TRY_CMDLINE" "$INSTALL_CMDLINE" "$SAFE_CMDLINE" <<'PY'
import json, sys
from pathlib import Path

(
    out_path, version, iso_name, esp_mb, timeout_sec,
    k_sha, k_sz, i_sha, i_sz, e_sha, e_sz,
    sq_sha, sq_sz, bundle_present, try_cmd, inst_cmd, safe_cmd,
) = sys.argv[1:]

doc = {
    "schema": "wcos-live-iso-manifest-v1",
    "version": version,
    "volume_id": "WCOS_LIVE",
    "iso_name": iso_name,
    "offline_only": True,
    "hybrid_gpt_uefi": True,
    "esp_size_mib": int(esp_mb),
    "boot_menu_timeout_sec": int(timeout_sec),
    "boot_entries": [
        {
            "id": "wcos-try.conf",
            "title": "Try WCOS without installing",
            "default": True,
            "options": try_cmd,
        },
        {
            "id": "wcos-install.conf",
            "title": "Install WCOS",
            "default": False,
            "options": inst_cmd,
        },
        {
            "id": "wcos-safe.conf",
            "title": "WCOS Safe Mode (basic graphics)",
            "default": False,
            "options": safe_cmd,
        },
    ],
    "artifacts": {
        "kernel": {"rel_path": "EFI/wcos/bzImage-wcos", "sha256": k_sha, "size_bytes": int(k_sz)},
        "initramfs": {"rel_path": "EFI/wcos/initramfs.cpio.gz", "sha256": i_sha, "size_bytes": int(i_sz)},
        "efi_loader": {"rel_path": "EFI/BOOT/BOOTX64.EFI", "sha256": e_sha, "size_bytes": int(e_sz)},
    },
    "tester_bundle_embedded": (bundle_present == "true"),
    "constrained_ram_tuning": {
        "kernel_cmdline": ["quiet", "loglevel=3"],
        "sysctl_dropin": "live/tuning/90-wcos-constrained-ram.conf",
        "sysctl": {
            "vm.swappiness": 10,
            "vm.vfs_cache_pressure": 50,
            "vm.dirty_ratio": 10,
            "vm.dirty_background_ratio": 5,
        },
        "wine_profile_dropin": "live/tuning/90-wcos-wine-tuning.sh",
        "wine_prefix_template": "/usr/share/wcos/wine-prefix-template",
        "wineserver_persist_sec": 30,
    },
    "system_check": {
        "bin": "/usr/bin/wcos-system-check",
        "mod": "/usr/bin/wcos_system_check.py",
        "desktop_entry": "/usr/share/applications/org.wcos.SystemCheck.desktop",
        "live_desktop_shortcut": "/etc/skel/Desktop/org.wcos.SystemCheck.desktop",
        "usb_report_dirs": ["/run/wcos/usb-reports", "/mnt/wcos-persist"],
        "pii_scrubbed": True,
        "offline_only": True,
    },
}
if sq_sha:
    doc["artifacts"]["rootfs_squashfs"] = {
        "rel_path": "live/wcos-rootfs.squashfs",
        "sha256": sq_sha,
        "size_bytes": int(sq_sz),
    }

import os, tempfile
payload = (json.dumps(doc, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
parent = os.path.dirname(os.path.abspath(out_path))
fd, tmp = tempfile.mkstemp(prefix=".manifest.", dir=parent)
try:
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fd = -1
        fh.write(payload)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, out_path)
    tmp = None
finally:
    if fd >= 0:
        os.close(fd)
    if tmp and os.path.exists(tmp):
        os.unlink(tmp)
PY

if [ "$DRY_RUN" -eq 1 ]; then
  python3 - "$MANIFEST_PATH" "$OUT_DIR/$ISO_NAME" "$WORK_DIR" <<'PY'
import json, sys
from pathlib import Path

manifest = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
summary = {
    "status": "dry_run_ok",
    "planned_iso_path": sys.argv[2],
    "stage_dir": sys.argv[3],
    "manifest": manifest,
}
print(json.dumps(summary, indent=2, sort_keys=True, allow_nan=False))
PY
  exit 0
fi

# Full ISO build: require host packaging tools.
for tool in xorriso mkfs.vfat mmd mcopy sha256sum; do
  command -v "$tool" >/dev/null 2>&1 || die "required tool missing on PATH: $tool"
done
if [ -n "$ROOTFS_DIR" ]; then
  command -v mksquashfs >/dev/null 2>&1 || die "required tool missing on PATH: mksquashfs"
fi

# Prepare optional SquashFS payload inside ISO_ROOT/live/.
if [ -n "$ROOTFS_SQUASHFS" ]; then
  cp -- "$ROOTFS_SQUASHFS" "$ISO_ROOT/live/wcos-rootfs.squashfs"
elif [ -n "$ROOTFS_DIR" ]; then
  ROOTFS_STAGE="$WORK_DIR/rootfs-stage"
  mkdir -p "$ROOTFS_STAGE"
  cp -a "$ROOTFS_DIR"/. "$ROOTFS_STAGE/"
  mkdir -p "$ROOTFS_STAGE/etc/sysctl.d" "$ROOTFS_STAGE/etc/profile.d"
  cp "$ISO_ROOT/live/tuning/90-wcos-constrained-ram.conf" "$ROOTFS_STAGE/etc/sysctl.d/90-wcos-constrained-ram.conf"
  cp "$ISO_ROOT/live/tuning/90-wcos-wine-tuning.sh" "$ROOTFS_STAGE/etc/profile.d/90-wcos-wine-tuning.sh"
  # Stage WCOS System Check + hw-report diagnostic bundle tools & optional desktop launcher
  if [ -x "$REPO_ROOT/kernel/systemd-image/build-image.sh" ]; then
    "$REPO_ROOT/kernel/systemd-image/build-image.sh" --stage-system-check-only "$ROOTFS_STAGE" >/dev/null
  fi
  mksquashfs "$ROOTFS_STAGE" "$ISO_ROOT/live/wcos-rootfs.squashfs" -comp zstd -noappend -no-progress >/dev/null
  SQUASHFS_SHA="$(sha256_of "$ISO_ROOT/live/wcos-rootfs.squashfs")"
  SQUASHFS_SIZE="$(size_of "$ISO_ROOT/live/wcos-rootfs.squashfs")"
  python3 - "$MANIFEST_PATH" "$SQUASHFS_SHA" "$SQUASHFS_SIZE" <<'PY'
import json, sys
from pathlib import Path
p = Path(sys.argv[1])
doc = json.loads(p.read_text(encoding="utf-8"))
doc["artifacts"]["rootfs_squashfs"] = {
    "rel_path": "live/wcos-rootfs.squashfs",
    "sha256": sys.argv[2],
    "size_bytes": int(sys.argv[3]),
}
p.write_text(json.dumps(doc, indent=2, sort_keys=True, allow_nan=False) + "\n", encoding="utf-8")
PY
fi

# Build FAT32 UEFI El Torito ESP image (no root / no loop mount needed).
EFI_IMG="$ISO_ROOT/EFI/wcos/efiboot.img"
truncate -s "${ESP_MB}M" "$EFI_IMG"
mkfs.vfat -F 32 -n WCOS_ESP "$EFI_IMG" >/dev/null
export MTOOLS_SKIP_CHECK=1
mmd -i "$EFI_IMG" ::/EFI ::/EFI/BOOT ::/EFI/systemd ::/EFI/wcos ::/loader ::/loader/entries
mcopy -i "$EFI_IMG" "$EFI_BOOT" ::/EFI/BOOT/BOOTX64.EFI
mcopy -i "$EFI_IMG" "$EFI_BOOT" ::/EFI/systemd/systemd-bootx64.efi
mcopy -i "$EFI_IMG" "$KERNEL" ::/EFI/wcos/bzImage-wcos
mcopy -i "$EFI_IMG" "$INITRAMFS" ::/EFI/wcos/initramfs.cpio.gz
mcopy -i "$EFI_IMG" "$ESP_STAGE/loader/loader.conf" ::/loader/loader.conf
mcopy -i "$EFI_IMG" "$ESP_STAGE/loader/entries/wcos-try.conf" ::/loader/entries/wcos-try.conf
mcopy -i "$EFI_IMG" "$ESP_STAGE/loader/entries/wcos-install.conf" ::/loader/entries/wcos-install.conf
mcopy -i "$EFI_IMG" "$ESP_STAGE/loader/entries/wcos-safe.conf" ::/loader/entries/wcos-safe.conf

# Deterministic SHA256SUMS inside /live/.
(
  cd "$ISO_ROOT"
  find EFI live -type f ! -name 'SHA256SUMS' | LC_ALL=C sort | xargs sha256sum > live/SHA256SUMS
)

mkdir -m 0700 -p "$OUT_DIR"
OUT_ISO="$OUT_DIR/$ISO_NAME"
TMP_ISO="$OUT_DIR/.${ISO_NAME}.tmp.$$"
rm -f "$TMP_ISO"

xorriso -as mkisofs \
  -iso-level 3 \
  -full-iso9660-filenames \
  -volid "WCOS_LIVE" \
  -eltorito-alt-boot \
  -e "EFI/wcos/efiboot.img" \
  -no-emul-boot \
  -efi-boot-part --efi-boot-image \
  -output "$TMP_ISO" \
  "$ISO_ROOT" >/dev/null 2>&1

mv -f "$TMP_ISO" "$OUT_ISO"
ISO_SHA="$(sha256_of "$OUT_ISO")"
ISO_SIZE="$(size_of "$OUT_ISO")"
SHA_PATH="${OUT_ISO}.sha256"
TMP_SHA="${SHA_PATH}.tmp.$$"
printf '%s  %s\n' "$ISO_SHA" "$ISO_NAME" > "$TMP_SHA"
mv -f "$TMP_SHA" "$SHA_PATH"

python3 - "$OUT_ISO" "$SHA_PATH" "$ISO_SHA" "$ISO_SIZE" "$ESP_MB" "$MANIFEST_PATH" <<'PY'
import json, sys
from pathlib import Path

out_iso, sha_path, iso_sha, iso_sz, esp_mb, manifest_path = sys.argv[1:]
manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
print(json.dumps({
    "status": "ok",
    "iso_path": out_iso,
    "sha256_path": sha_path,
    "iso_sha256": iso_sha,
    "iso_size_bytes": int(iso_sz),
    "esp_size_mib": int(esp_mb),
    "hybrid_gpt_uefi": True,
    "boot_entries": [e["title"] for e in manifest["boot_entries"]],
}, indent=2, sort_keys=True, allow_nan=False))
PY
