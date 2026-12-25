# SPDX-License-Identifier: MPL-2.0
# shellcheck shell=bash
# shellcheck disable=SC2034
# Shared settings and path guards for the firewall guest probe scripts (sourced, not run).
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)
FWDIR=$REPO/security/firewall
# build outputs go to a git-ignored folder (security/.gitignore); override for tests with WCOS_FW_WORK
WORK=${WCOS_FW_WORK:-$HERE/work}
KERNEL=${WCOS_KERNEL:-$REPO/kernel/boot/work/bzImage-wcos}
# number of PASS lines the guest prints when everything works (see README.md)
EXPECTED_PASSED=53

_fw_reject_unsafe_path() {
  local p=$1 label=${2:-path} allow_final_link=${3:-0}
  if [ -z "$p" ] || [ -z "${p//[[:space:]]/}" ]; then
    echo "firewall-guest: empty $label" >&2
    exit 2
  fi
  case "$p" in
    *[[:cntrl:]]*)
      echo "firewall-guest: control character in $label" >&2
      exit 2
      ;;
  esac
  case "/$p/" in
    */../*)
      echo "firewall-guest: refusing '..' traversal in $label: $p" >&2
      exit 2
      ;;
  esac
  local cand
  for cand in "$p" "$(realpath -m -- "$p" 2>/dev/null || printf '%s' "$p")"; do
    case "$cand" in
      /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
        echo "firewall-guest: refusing system path in $label: $cand" >&2
        exit 2
        ;;
    esac
  done
  if [ -p "$p" ] || [ -S "$p" ] || [ -b "$p" ] || [ -c "$p" ] || { [ "$allow_final_link" != "1" ] && [ -L "$p" ]; }; then
    echo "firewall-guest: refusing symlink or special file in $label: $p" >&2
    exit 2
  fi
  local cur="$p"
  while :; do
    local parent
    parent=$(dirname -- "$cur")
    [ "$parent" = "$cur" ] && break
    if [ -L "$parent" ]; then
      echo "firewall-guest: refusing symlinked ancestor in $label: $parent" >&2
      exit 2
    fi
    cur="$parent"
  done
}

_fw_reject_unsafe_path "$WORK" "WCOS_FW_WORK"
