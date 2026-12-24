# SPDX-License-Identifier: MPL-2.0
# shellcheck shell=bash
# shellcheck disable=SC2034
# Shared settings for the firewall guest probe scripts (sourced, not run).
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)
FWDIR=$REPO/security/firewall
# build outputs go to a git-ignored folder (security/.gitignore); override for tests with WCOS_FW_WORK
WORK=${WCOS_FW_WORK:-$HERE/work}
KERNEL=${WCOS_KERNEL:-$REPO/kernel/boot/work/bzImage-wcos}
# number of PASS lines the guest prints when everything works (see README.md)
EXPECTED_PASSED=53
