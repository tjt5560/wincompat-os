#!/usr/bin/env bash
# Build a WCOS kernel: kernel.org stable + x86_64_defconfig + kernel/config/wcos.config
# Output: kernel/boot/work/bzImage-wcos  (work/ is gitignored)
# Usage: kernel/boot/build-kernel.sh [version]   e.g. 6.18.1 (default: latest stable)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
WORK="$HERE/work"; mkdir -p "$WORK"; cd "$WORK"
VER="${1:-}"
if [ -z "$VER" ]; then
  VER="$(curl -fsSL https://www.kernel.org/releases.json | python3 -c 'import json,sys; print(json.load(sys.stdin)["latest_stable"]["version"])')"
fi
MAJOR="${VER%%.*}"
TARBALL="linux-$VER.tar.xz"
[ -f "$TARBALL" ] || curl -fL -o "$TARBALL" "https://cdn.kernel.org/pub/linux/kernel/v$MAJOR.x/$TARBALL"
[ -d "linux-$VER" ] || tar xf "$TARBALL"
cd "linux-$VER"
make -s x86_64_defconfig
./scripts/kconfig/merge_config.sh -m .config "$ROOT/kernel/config/wcos.config" >/dev/null
make -s olddefconfig
start=$(date +%s)
make -s -j"$(nproc)" bzImage
echo "build seconds: $(( $(date +%s) - start ))"
ln -sfn "$WORK/linux-$VER/arch/x86/boot/bzImage" "$WORK/bzImage-wcos"
echo "$VER" > "$WORK/VERSION"
"$HERE/verify-config.sh" "$WORK/linux-$VER/.config" || true
echo "BUILT: $WORK/bzImage-wcos ($VER)"
