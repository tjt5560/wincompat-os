#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Install the Debian/Ubuntu packages the WCOS bootstrap uses (needs sudo).
set -euo pipefail
sudo apt-get update
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y \
  build-essential git make python3 python3-pip \
  gcc-mingw-w64-x86-64 gcc-mingw-w64-i686 \
  qemu-system-x86 busybox-static cpio xz-utils \
  flex bison bc libelf-dev libssl-dev curl
python3 -c "import playwright" 2>/dev/null || pip install --user playwright
echo "deps OK"
