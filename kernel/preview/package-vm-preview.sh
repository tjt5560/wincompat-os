#!/usr/bin/env bash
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
#   --verify DIR             Verify an existing unpacked bundle (SHA256SUMS, MANIFEST.json, qcow2 check)
#   --help                   Show this help
#
# Reproducibility: honors SOURCE_DATE_EPOCH (defaults to git HEAD commit timestamp or 0).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"

VARIANT="systemd"
SRC_IMG=""
OUT_DIR="$HERE/work"
VERSION="0.1.0-preview"
COMPRESS=""
RAW_COPY=0
VERIFY_DIR=""
FROM_GIT_REF=""

usage() {
  sed -n '2,26p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
  case "$1" in
    --variant) [ $# -ge 2 ] || { echo "error: --variant needs systemd or wine" >&2; exit 2; }; VARIANT="$2"; shift 2 ;;
    --image) [ $# -ge 2 ] || { echo "error: --image needs a path" >&2; exit 2; }; SRC_IMG="$2"; shift 2 ;;
    --out-dir) [ $# -ge 2 ] || { echo "error: --out-dir needs a directory" >&2; exit 2; }; OUT_DIR="$2"; shift 2 ;;
    --version) [ $# -ge 2 ] || { echo "error: --version needs a value" >&2; exit 2; }; VERSION="$2"; shift 2 ;;
    --compress) [ $# -ge 2 ] || { echo "error: --compress needs zstd, gz, or none" >&2; exit 2; }; COMPRESS="$2"; shift 2 ;;
    --no-tar) COMPRESS="none"; shift ;;
    --raw) RAW_COPY=1; shift ;;
    --from-git-ref) [ $# -ge 2 ] || { echo "error: --from-git-ref needs a git ref" >&2; exit 2; }; FROM_GIT_REF="$2"; shift 2 ;;
    --verify) [ $# -ge 2 ] || { echo "error: --verify needs a bundle directory" >&2; exit 2; }; VERIFY_DIR="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown option: $1" >&2; exit 2 ;;
  esac
done

verify_bundle() {
  local dir="$1"
  [ -d "$dir" ] || { echo "verify: not a directory: $dir" >&2; return 1; }
  for req in SHA256SUMS MANIFEST.json README.md run-wcos-vm.sh run-wcos-vm.ps1; do
    [ -f "$dir/$req" ] || { echo "verify: missing $req in $dir" >&2; return 1; }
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
m = json.load(open(os.path.join(d, "MANIFEST.json"), "r", encoding="utf-8"))
for k in ("format_version", "variant", "preview_version", "built_at_utc", "files"):
    if k not in m:
        raise SystemExit(f"verify: MANIFEST.json missing key {k}")
if not m["files"]:
    raise SystemExit("verify: MANIFEST.json files list is empty")
for entry in m["files"]:
    path = os.path.join(d, entry["name"])
    if not os.path.isfile(path):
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
  verify_bundle "$VERIFY_DIR"
  exit 0
fi

case "$VARIANT" in
  systemd|wine) ;;
  *) echo "error: --variant must be systemd or wine (got '$VARIANT')" >&2; exit 2 ;;
esac

if [ -z "$SRC_IMG" ]; then
  if [ "$VARIANT" = "systemd" ]; then
    SRC_IMG="$ROOT/kernel/systemd-image/work/wcos-systemd.img"
  else
    SRC_IMG="$ROOT/kernel/systemd-image/work/wcos-systemd-wine.img"
  fi
fi
[ -r "$SRC_IMG" ] || { echo "error: source image not readable: $SRC_IMG" >&2; exit 1; }
SRC_IMG="$(realpath "$SRC_IMG")"
mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"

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
  trap cleanup_worktree EXIT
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
KVER="$(cat "$ORIG_ROOT/kernel/boot/work/VERSION" 2>/dev/null || cat "$ROOT/kernel/boot/work/VERSION" 2>/dev/null || echo "7.3.9")"

BUNDLE_NAME="wcos-vm-preview-${VARIANT}-${VERSION}"
BUNDLE_DIR="$OUT_DIR/$BUNDLE_NAME"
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
python3 - "$BUNDLE_DIR" "$SRC_IMG" "$IMG_NAME" "$VARIANT" "$VERSION" "$KVER" "$GIT_COMMIT" "$GIT_DIRTY" "$BUILT_UTC" <<'PYEOF'
import hashlib, json, os, sys

bundle_dir, src_img, img_name, variant, version, kver, commit, dirty, built_utc = sys.argv[1:10]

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

with open(os.path.join(bundle_dir, "MANIFEST.json"), "w", encoding="utf-8") as out:
    json.dump(manifest, out, indent=2, sort_keys=False)
    out.write("\n")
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
