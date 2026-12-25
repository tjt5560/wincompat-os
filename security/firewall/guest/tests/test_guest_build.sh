#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# No-QEMU fast self-test for the firewall guest probe (security/firewall/guest/). Never starts qemu-system and never
# runs boot.sh: it runs gen.sh, build.sh (or reports the 77 path as a skip), preflight.sh with a fake pgrep, and
# parse-result.sh on sample logs. Prints: "test_guest_build: N passed, 0 failed[, S skipped]"; exit 1 on any failure.
set -euo pipefail
IFS=$'\n\t'
umask 077
if [ "$#" -ne 0 ]; then
  echo "test_guest_build: unexpected arguments" >&2
  exit 2
fi
_reject_unsafe_path() {
  local p="$1" label="${2:-path}" allow_sys="${3:-0}"
  if [ -z "$p" ] || [ -z "${p//[[:space:]]/}" ]; then
    echo "error: empty $label" >&2
    exit 2
  fi
  if [[ "$p" == *[[:cntrl:]]* ]]; then
    echo "error: refusing control characters in $label" >&2
    exit 2
  fi
  case "/$p/" in
    */../*) echo "error: refusing '..' traversal in $label" >&2; exit 2 ;;
  esac
  if [ "$allow_sys" != "1" ]; then
    local norm cand
    norm="$(realpath -m -- "$p" 2>/dev/null || printf '%s' "$p")"
    for cand in "$p" "$norm"; do
      case "$cand" in
        /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
          echo "error: refusing virtual filesystem path in $label" >&2
          exit 2
          ;;
      esac
    done
  fi
  if [ -L "$p" ] || [ -p "$p" ] || [ -S "$p" ] || [ -b "$p" ] || [ -c "$p" ]; then
    echo "error: refusing symlink or special file in $label" >&2
    exit 2
  fi
  local cur="$p"
  while [ "$cur" != "/" ] && [ "$cur" != "." ] && [ -n "$cur" ]; do
    cur="$(dirname -- "$cur")"
    if [ -L "$cur" ]; then
      echo "error: refusing symlinked ancestor in $label" >&2
      exit 2
    fi
  done
}
if [ "${TMPDIR+x}" = "x" ]; then _reject_unsafe_path "$TMPDIR" "TMPDIR"; fi
if [ "${WCOS_TEST_CGROUP_ROOT+x}" = "x" ]; then _reject_unsafe_path "$WCOS_TEST_CGROUP_ROOT" "WCOS_TEST_CGROUP_ROOT" 1; fi
G=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
TMP=$(mktemp -d "${TMPDIR:-/tmp}/wcos-fw-guest-test.XXXXXX")
trap 'rm -rf "$TMP"' EXIT
export WCOS_FW_WORK=$TMP/work
PASS=0; FAIL=0; SKIP=0
ok()   { PASS=$((PASS+1)); echo "  ok   $1"; }
bad()  { FAIL=$((FAIL+1)); echo "  FAIL $1"; }
skip() { SKIP=$((SKIP+1)); echo "  skip $1"; }
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then ok "$n"; else bad "$n"; fi; }

# ---- gen.sh: rules generated from the repo's wcos_fw / fw_policy into the work dir
rc=0; bash "$G/gen.sh" >"$TMP/gen.out" 2>&1 || rc=$?
if [ "$rc" -eq 0 ]; then ok "gen.sh exits 0"; else bad "gen.sh rc=$rc: $(tail -n 3 "$TMP/gen.out")"; fi
R=$WCOS_FW_WORK/rules
for n in allow deny denyunset bad wsallow wstest fallback; do check "rules/$n.nft generated and non-empty" test -s "$R/$n.nft"; done
check "deny.nft: explicit unlisted_apps=deny -> drop verdict on the unlisted rule" grep -q 'drop comment "out:slice:unlisted:deny"' "$R/deny.nft"
check "denyunset.nft: unset unlisted_apps under default deny -> unlisted deny rule" grep -q 'comment "out:slice:unlisted:deny"' "$R/denyunset.nft"
check "denyunset.nft: no unlisted allow rule" bash -c '! grep -q "out:slice:unlisted:allow" "$1"' _ "$R/denyunset.nft"
check "allow.nft: default allow -> unlisted allow rule" grep -q 'comment "out:slice:unlisted:allow"' "$R/allow.nft"
check "wstest.nft covers the per-uid wineserver scope" grep -q 'wcos.slice/wineserver-1000.scope' "$R/wstest.nft"
check "fallback.nft keeps outbound allow (unlisted allow)" grep -q 'comment "out:slice:unlisted:allow"' "$R/fallback.nft"
# no scratch paths anywhere in the probe sources
check "no scratch-dir path in the probe sources" bash -c '! grep -rIl "/workspace/[s]cratch" "$1" --exclude-dir=work --exclude-dir=tests --exclude=README.md' _ "$G"

# ---- nft -c on the generated non-bad rulesets (only where an unprivileged check works)
NFT=$(command -v nft || true); [ -n "$NFT" ] || for c in /usr/sbin/nft /sbin/nft; do [ -x "$c" ] && NFT=$c && break; done
if [ -z "$NFT" ]; then skip "nft -c: nft not installed"
elif ! unshare -rn true >/dev/null 2>&1; then skip "nft -c: unshare -rn not permitted"
else
  # nft resolves 'socket cgroupv2' paths at check time, so each rule's fictional path is mapped to a real cgroup dir of
  # the same depth. That only works if the cgroup root is really a cgroup2 mount (not cgroup v1/hybrid); otherwise skip.
  # WCOS_TEST_CGROUP_ROOT overrides the root for testing the skip path only.
  CGROOT=${WCOS_TEST_CGROUP_ROOT:-/sys/fs/cgroup}
  if ! CGWHY=$(python3 "$G/../tests/cgroup2_fs.py" "$CGROOT" 2>&1); then skip "nft -c: $CGWHY"
  else
  python3 - "$R" "$TMP/checked" <<'PY'
import os, re, sys
rules, out = sys.argv[1:3]
root = os.environ.get("WCOS_TEST_CGROUP_ROOT") or "/sys/fs/cgroup"
real = {1: [], 2: []}
for d1 in sorted(os.listdir(root)) if os.path.isdir(root) else []:
    p1 = os.path.join(root, d1)
    if not os.path.isdir(p1) or not re.fullmatch(r"[A-Za-z0-9_.@-]+", d1):
        continue
    real[1].append(d1)
    for d2 in sorted(os.listdir(p1)):
        if os.path.isdir(os.path.join(p1, d2)) and re.fullmatch(r"[A-Za-z0-9_.@-]+", d2):
            real[2].append(d1 + "/" + d2)
os.makedirs(out, exist_ok=True)
if not real[1] or not real[2]:
    open(os.path.join(out, "SKIP"), "w").write("no real cgroup directories of depth 1 and 2 under " + root + "\n")
    sys.exit(0)
for n in ("allow", "deny", "denyunset", "wsallow", "wstest", "fallback"):
    s = open(os.path.join(rules, n + ".nft")).read()
    s = re.sub(r'socket cgroupv2 level (\d) "[^"]*"', lambda m: 'socket cgroupv2 level %s "%s"' % (m.group(1), real[int(m.group(1))][0]), s)
    open(os.path.join(out, n + ".nft"), "w").write(s)
PY
  if [ -e "$TMP/checked/SKIP" ]; then skip "nft -c: $(cat "$TMP/checked/SKIP")"
  else
    # Functional probe (nft -c, nothing installed): control rule, then level-1 and level-2 'socket cgroupv2'
    # rules against dirs that exist, then the paths the checked rules use. Skip only if the probe for the
    # levels used fails while the control passes. WCOS_TEST_NFT_PROBE_FAIL forces probe failures in tests.
    PROBE=$(python3 "$G/../tests/cgroup2_fs.py" --probe "$NFT" "$TMP"/checked/*.nft 2>/dev/null || true)
    PDEC=${PROBE%%$'\t'*}; PMSG=${PROBE#*$'\t'}
    NFTFAIL=0
    if [ "$PDEC" = skip ]; then skip "nft -c: $PMSG"
    else
    if [ "$PDEC" = fail ]; then bad "nft -c probe: $PMSG"; NFTFAIL=1; fi
    if [ "$PDEC" = run ] && [ -n "$PMSG" ]; then echo "  note $PMSG"; fi
    for n in allow deny denyunset wsallow wstest fallback; do
      if unshare -rn "$NFT" -c -f "$TMP/checked/$n.nft" >"$TMP/nftc.out" 2>&1; then ok "nft -c accepts $n.nft (cgroup paths mapped to real dirs)"; else bad "nft -c rejects $n.nft: $(head -n 2 "$TMP/nftc.out")"; NFTFAIL=1; fi
    done
    printf 'table inet wcos_fw {\n\tchain c {\n\t\tnot-a-statement\n\t}\n}\n' > "$TMP/broken.nft"
    if unshare -rn "$NFT" -c -f "$TMP/broken.nft" >/dev/null 2>&1; then bad "nft -c sanity: a broken ruleset was accepted"; else ok "nft -c sanity: a broken ruleset is rejected"; fi
    # On any nft failure, one diagnostic line so the log shows the cgroup view of this host.
    if [ "$NFTFAIL" = 1 ]; then
      mapfile -t _diag_paths < <(python3 - "$TMP/checked" <<'PY'
import glob, re, sys
seen = []
for f in sorted(glob.glob(sys.argv[1] + "/*.nft")):
    with open(f, encoding="utf-8") as fh:
        for _, p in re.findall(r'socket cgroupv2 level (\d+) "([^"]*)"', fh.read()):
            if p not in seen:
                seen.append(p)
for item in seen:
    print(item)
PY
)
      echo "  diag $(python3 "$G/../tests/cgroup2_fs.py" --diag "${_diag_paths[@]}")"
    fi
    fi
  fi
  fi
fi

# ---- build.sh: bad stage -> 77; real build -> initramfs contents (or 77 -> skip)
rc=0; WCOS_FW_STAGE=$TMP/does-not-exist bash "$G/build.sh" >"$TMP/b1.out" 2>&1 || rc=$?
if [ "$rc" -eq 77 ]; then ok "build.sh with a missing WCOS_FW_STAGE exits 77 (skip)"; else bad "build.sh with a missing WCOS_FW_STAGE: rc=$rc, expected 77"; fi
mkdir -p "$TMP/emptystage/bin"
rc=0; WCOS_FW_STAGE=$TMP/emptystage bash "$G/build.sh" >"$TMP/b2.out" 2>&1 || rc=$?
if [ "$rc" -eq 77 ]; then ok "build.sh with an incomplete WCOS_FW_STAGE exits 77 (skip)"; else bad "build.sh with an incomplete WCOS_FW_STAGE: rc=$rc, expected 77"; fi
rc=0; bash "$G/build.sh" >"$TMP/build.out" 2>&1 || rc=$?
if [ "$rc" -eq 77 ]; then
  skip "build.sh exited 77 on this host: $(grep SKIP "$TMP/build.out" | head -n 1)"
elif [ "$rc" -ne 0 ]; then
  bad "build.sh rc=$rc: $(tail -n 3 "$TMP/build.out")"
else
  ok "build.sh exits 0 ($(grep 'stage from' "$TMP/build.out" | head -n 1))"
  IMG=$WCOS_FW_WORK/initramfs-fw.cpio.gz
  gzip -dc "$IMG" | cpio -tv --quiet 2>/dev/null > "$TMP/listing" || true
  for f in init bin/fwprobe bin/busybox usr/sbin/nft fw/allow.nft fw/deny.nft fw/denyunset.nft fw/fallback.nft fw/wstest.nft fw/wsallow.nft fw/bad.nft; do
    check "initramfs contains /$f" grep -Eq " (\./)?$f\$" "$TMP/listing"
  done
  check "initramfs /init is executable" grep -Eq '^-rwx.* (\./)?init$' "$TMP/listing"
  check "initramfs /bin/fwprobe is executable" grep -Eq '^-rwx.* (\./)?bin/fwprobe$' "$TMP/listing"
  if command -v file >/dev/null 2>&1; then check "fwprobe is statically linked" bash -c 'file "$1" | grep -q "statically linked"' _ "$WCOS_FW_WORK/fwprobe"; fi
  check "the init shebang busybox exists in the image" grep -Eq ' (\./)?bin/busybox$' "$TMP/listing"
  check "staged /init is the repo copy" cmp -s "$G/init" "$WCOS_FW_WORK/stage/init"
fi

# ---- init: the B2 section and the explicit-deny policy are present
check "init has section B2 (unset unlisted_apps under default deny)" grep -q '== B2:' "$G/init"
check "policies/deny.toml keeps unlisted_apps = \"deny\" explicit" grep -q '^unlisted_apps = "deny"' "$G/policies/deny.toml"
check "policies/denyunset.toml leaves unlisted_apps unset" bash -c '! grep -q "^unlisted_apps" "$1"' _ "$G/policies/denyunset.toml"
check "init expects the summary count in common.sh (EXPECTED_PASSED=$(sed -n 's/^EXPECTED_PASSED=//p' "$G/common.sh"))" grep -q '^EXPECTED_PASSED=[0-9]*$' "$G/common.sh"

# ---- preflight.sh with a fake pgrep: exit 3 on any output, 77 with no kernel, 0 otherwise. No QEMU is started.
mkdir -p "$TMP/fakebin"
printf '#!/bin/sh\necho "4242 qemu-system-x86_64 -machine q35"\nexit 0\n' > "$TMP/fakebin/pgrep"
chmod +x "$TMP/fakebin/pgrep"
: > "$TMP/fake-kernel"
rc=0; PATH=$TMP/fakebin:$PATH WCOS_KERNEL=$TMP/fake-kernel bash "$G/preflight.sh" >/dev/null 2>&1 || rc=$?
if [ "$rc" -eq 3 ]; then ok "preflight: pgrep output -> refuse, exit 3"; else bad "preflight: running qemu rc=$rc, expected 3"; fi
printf '#!/bin/sh\nexit 0\n' > "$TMP/fakebin/pgrep"      # prints nothing
rc=0; PATH=$TMP/fakebin:$PATH WCOS_KERNEL=$TMP/no-such-kernel bash "$G/preflight.sh" >/dev/null 2>&1 || rc=$?
if [ "$rc" -eq 77 ]; then ok "preflight: no qemu running but kernel missing -> exit 77"; else bad "preflight: missing kernel rc=$rc, expected 77"; fi
printf '#!/bin/sh\nexit 0\n' > "$TMP/fakebin/pgrep"
printf '#!/bin/sh\necho "1 qemu-system-x86_64"\nexit 1\n' > "$TMP/fakebin/pgrep"   # output with a nonzero exit still refuses
rc=0; PATH=$TMP/fakebin:$PATH WCOS_KERNEL=$TMP/fake-kernel bash "$G/preflight.sh" >/dev/null 2>&1 || rc=$?
if [ "$rc" -eq 3 ]; then ok "preflight: decides by pgrep output, not by its exit code (exit 3)"; else bad "preflight: output+rc1 rc=$rc, expected 3"; fi

# ---- parse-result.sh on sample logs
N=$(sed -n 's/^EXPECTED_PASSED=//p' "$G/common.sh")
printf 'FWCHECK PASS x\r\nFWCHECK summary: %s passed, 0 failed, 0 skipped\r\nFWCHECK-DONE\r\n' "$N" > "$TMP/good.log"
rc=0; bash "$G/parse-result.sh" "$TMP/good.log" >/dev/null 2>&1 || rc=$?; if [ "$rc" -eq 0 ]; then ok "parse-result: '$N passed, 0 failed' + FWCHECK-DONE -> exit 0"; else bad "parse-result good log rc=$rc"; fi
printf 'FWCHECK summary: 40 passed, 2 failed, 0 skipped\nFWCHECK-DONE\n' > "$TMP/fail.log"
rc=0; bash "$G/parse-result.sh" "$TMP/fail.log" >/dev/null 2>&1 || rc=$?; if [ "$rc" -eq 1 ]; then ok "parse-result: failures in the summary -> exit 1"; else bad "parse-result failing log rc=$rc"; fi
printf 'FWCHECK summary: %s passed, 0 failed, 0 skipped\n' "$N" > "$TMP/nodone.log"
rc=0; bash "$G/parse-result.sh" "$TMP/nodone.log" >/dev/null 2>&1 || rc=$?; if [ "$rc" -eq 1 ]; then ok "parse-result: FWCHECK-DONE missing -> exit 1"; else bad "parse-result no-done log rc=$rc"; fi
printf 'Kernel panic - not syncing\n' > "$TMP/panic.log"
rc=0; bash "$G/parse-result.sh" "$TMP/panic.log" >/dev/null 2>&1 || rc=$?; if [ "$rc" -eq 1 ]; then ok "parse-result: panic log without summary -> exit 1"; else bad "parse-result panic log rc=$rc"; fi

echo "test_guest_build: $PASS passed, $FAIL failed$([ "$SKIP" -gt 0 ] && echo ", $SKIP skipped" || true)"
[ "$FAIL" -eq 0 ]
