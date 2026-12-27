#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Check that every CONFIG_ line of the WCOS fragment made it into a final .config,
# and that every LSM named in CONFIG_LSM has its option built in (=y).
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

HERE="$(cd "$(dirname "$0")" && pwd)"
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
  echo "usage: verify-config.sh path/to/.config [path/to/fragment.config]" >&2
  exit 2
fi
CFG="$1"
if [ "$#" -ge 2 ]; then
  FRAG="$2"
else
  FRAG="$(cd "$HERE/.." && pwd)/config/wcos.config"
fi
_reject_unsafe_path "config" "$CFG"
_reject_unsafe_path "fragment" "$FRAG"
if [ -L "$CFG" ] || [ -p "$CFG" ] || [ ! -f "$CFG" ]; then
  echo "verify-config: config is missing or not a regular file: $(_scrub_path "$CFG")" >&2
  exit 2
fi
if [ -L "$FRAG" ] || [ -p "$FRAG" ] || [ ! -f "$FRAG" ]; then
  echo "verify-config: fragment is missing or not a regular file: $(_scrub_path "$FRAG")" >&2
  exit 2
fi
_reject_unreadable_file "config" "$CFG"
_reject_unreadable_file "fragment" "$FRAG"
if [ "$(stat -c %s "$CFG")" -gt 8388608 ] || [ "$(stat -c %s "$FRAG")" -gt 8388608 ]; then
  echo "verify-config: config or fragment exceeds 8 MiB size cap" >&2
  exit 2
fi
miss=0
while IFS= read -r line || [ -n "$line" ]; do
  case "$line" in CONFIG_*) ;; *) continue;; esac
  if ! grep -qxF -- "$line" "$CFG"; then
    echo "MISSING: $line (got: $(grep -E -- "^(# )?${line%%=*}[= ]" "$CFG" || echo unset))"; miss=$((miss+1))
  fi
done < "$FRAG"
echo "verify-config: $miss missing"

# --- LSM list check ---------------------------------------------------------
# CONFIG_LSM is a plain string; a name whose CONFIG_ option is not =y is silently ignored by the
# kernel at boot (the lsm= line just omits it), which is how loadpin/safesetid went missing once.
lsm_opt() {  # LSM name -> CONFIG option name ("" = unknown, "-" = always built in)
  case "$1" in
    landlock)   echo SECURITY_LANDLOCK;;
    lockdown)   echo SECURITY_LOCKDOWN_LSM;;
    yama)       echo SECURITY_YAMA;;
    safesetid)  echo SECURITY_SAFESETID;;
    loadpin)    echo SECURITY_LOADPIN;;
    integrity)  echo INTEGRITY;;
    bpf)        echo BPF_LSM;;
    selinux)    echo SECURITY_SELINUX;;
    apparmor)   echo SECURITY_APPARMOR;;
    tomoyo)     echo SECURITY_TOMOYO;;
    smack)      echo SECURITY_SMACK;;
    ipe)        echo SECURITY_IPE;;
    capability) echo -;;
    *)          echo "";;
  esac
}
lsm_bad=0
frag_lsm="$(sed -n 's/^CONFIG_LSM="\(.*\)"$/\1/p' "$FRAG" | tail -n1)"
if [ -z "$frag_lsm" ]; then
  echo "LSM-CHECK: no CONFIG_LSM in $(_scrub_path "$FRAG")"; lsm_bad=1
else
  built_lsm="$(sed -n 's/^CONFIG_LSM="\(.*\)"$/\1/p' "$CFG" | tail -n1)"
  if [ "$built_lsm" != "$frag_lsm" ]; then
    echo "LSM-CHECK: built CONFIG_LSM is \"$built_lsm\", fragment says \"$frag_lsm\""; lsm_bad=$((lsm_bad+1))
  fi
  # check the names of the BUILT list (what the kernel will really use); it equals the fragment when the first check passes
  IFS=, read -r -a names <<< "${built_lsm:-$frag_lsm}"
  for n in "${names[@]}"; do
    opt="$(lsm_opt "$n")"
    if [ -z "$opt" ]; then
      echo "LSM-CHECK: unknown LSM name '$n' in CONFIG_LSM (add it to lsm_opt in verify-config.sh)"; lsm_bad=$((lsm_bad+1))
    elif [ "$opt" = "-" ]; then
      echo "LSM-CHECK: $n ok (always built in)"
    elif grep -qx "CONFIG_$opt=y" "$CFG"; then
      echo "LSM-CHECK: $n ok (CONFIG_$opt=y)"
    else
      echo "LSM-CHECK: FAIL: '$n' is listed in CONFIG_LSM but CONFIG_$opt is not =y in the built .config (got: $(grep -E -- "^(# )?CONFIG_${opt}[= ]" "$CFG" || echo unset)); the kernel would silently drop it"
      lsm_bad=$((lsm_bad+1))
    fi
  done
fi
echo "verify-config: $lsm_bad LSM problem(s)"
[ "$miss" -eq 0 ] && [ "$lsm_bad" -eq 0 ]
