#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Fast offline unit tests for kernel/preview/package-vm-preview.sh and run-wcos-vm.sh.
# Runs entirely as a normal user (no sudo, no KVM, no network).
set -euo pipefail
IFS=$'\n\t'
umask 077

_reject_unsafe_path() {
  local label="$1" p="$2"
  if [ -z "$p" ] || [[ "$p" =~ ^[[:space:]]+$ ]]; then
    echo "error: ${label} must not be empty or whitespace" >&2; exit 2
  fi
  if [[ "$p" == *[[:cntrl:]]* ]]; then
    echo "error: refusing control character in ${label}" >&2; exit 2
  fi
  if [[ "$p" == *".."* ]]; then
    echo "error: refusing parent traversal in ${label}: $p" >&2; exit 2
  fi
  case "$p" in
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      echo "error: refusing pseudo-filesystem path in ${label}: $p" >&2; exit 2 ;;
  esac
  if [ -L "$p" ]; then
    echo "error: refusing symlink in ${label}: $p" >&2; exit 2
  fi
  if [ -p "$p" ] || [ -S "$p" ] || [ -b "$p" ] || [ -c "$p" ]; then
    echo "error: refusing special file in ${label}: $p" >&2; exit 2
  fi
  local cur="$p"
  while [ "$cur" != "/" ] && [ "$cur" != "." ] && [ -n "$cur" ]; do
    cur="$(dirname "$cur")"
    if [ -L "$cur" ]; then
      echo "error: refusing symlinked ancestor in ${label}: $cur" >&2; exit 2
    fi
  done
}

if [ "$#" -gt 0 ]; then
  echo "error: unexpected CLI argument(s): $*" >&2
  exit 2
fi
if [ -n "${TMPDIR+x}" ]; then
  _reject_unsafe_path "TMPDIR" "$TMPDIR"
fi

HERE="$(cd "$(dirname "$0")" && pwd)"
PREV="$(cd "$HERE/.." && pwd)"
PKG="$PREV/package-vm-preview.sh"
RUN="$PREV/run-wcos-vm.sh"
RUN_PS1="$PREV/run-wcos-vm.ps1"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT INT TERM

pass=0; fail=0
check() {
  local name="$1"; shift
  if "$@"; then pass=$((pass+1)); echo "  ok   $name"; else fail=$((fail+1)); echo "  FAIL $name"; fi
}

# 1. Syntax & shellcheck
check "bash -n package-vm-preview.sh" bash -n "$PKG"
check "bash -n run-wcos-vm.sh" bash -n "$RUN"
if command -v shellcheck >/dev/null 2>&1; then
  check "shellcheck package-vm-preview.sh" shellcheck "$PKG"
  check "shellcheck run-wcos-vm.sh" shellcheck "$RUN"
fi

# 2. Build a tiny synthetic 4 MB raw image and package it twice with the same SOURCE_DATE_EPOCH
IMG="$TMP/fake-wcos.img"
python3 - "$IMG" <<'PYEOF'
import sys
with open(sys.argv[1], "wb") as f:
    f.write(b"WCOS-TEST-IMG" + b"\x00" * (4 * 1024 * 1024 - 13))
PYEOF

OUT1="$TMP/out1"
OUT2="$TMP/out2"
RC1=0; SOURCE_DATE_EPOCH=1700000000 "$PKG" --variant systemd --image "$IMG" --out-dir "$OUT1" --version 0.0.1-test --compress gz >/dev/null || RC1=$?
RC2=0; SOURCE_DATE_EPOCH=1700000000 "$PKG" --variant systemd --image "$IMG" --out-dir "$OUT2" --version 0.0.1-test --compress gz >/dev/null || RC2=$?
check "first packaging run succeeds" test "$RC1" -eq 0
check "second packaging run succeeds" test "$RC2" -eq 0

B1="$OUT1/wcos-vm-preview-systemd-0.0.1-test"
B2="$OUT2/wcos-vm-preview-systemd-0.0.1-test"
A1="$OUT1/wcos-vm-preview-systemd-0.0.1-test.tar.gz"
A2="$OUT2/wcos-vm-preview-systemd-0.0.1-test.tar.gz"

check "bundle contains qcow2, launcher, README, MANIFEST, SHA256SUMS" \
  test -f "$B1/wcos-systemd.qcow2" -a -x "$B1/run-wcos-vm.sh" -a -f "$B1/run-wcos-vm.ps1" -a -f "$B1/README.md" -a -f "$B1/MANIFEST.json" -a -f "$B1/SHA256SUMS"
check "SHA256SUMS verifies cleanly" bash -c "cd '$B1' && sha256sum -c --quiet SHA256SUMS"
check "archive .sha256 verifies cleanly" bash -c "cd '$OUT1' && sha256sum -c --quiet '$(basename "$A1").sha256'"
check "reproducible SHA256SUMS across runs" cmp -s "$B1/SHA256SUMS" "$B2/SHA256SUMS"
check "reproducible MANIFEST.json across runs" cmp -s "$B1/MANIFEST.json" "$B2/MANIFEST.json"
check "reproducible tar.gz archive across runs" cmp -s "$A1" "$A2"
check "--verify passes on valid bundle" "$PKG" --verify "$B1" >/dev/null

# 3. Tamper detection: modify README.md in B2 and confirm --verify fails
printf '\ntampered\n' >> "$B2/README.md"
if "$PKG" --verify "$B2" >/dev/null 2>&1; then
  check "--verify rejects tampered bundle" false
else
  check "--verify rejects tampered bundle" true
fi

# 4. Test run-wcos-vm.sh inside the unpacked bundle under a restricted PATH (no sudo)
SAFEBIN="$TMP/safebin"
mkdir -p "$SAFEBIN" "$TMP/ovmf"
: > "$TMP/ovmf/code.fd"
: > "$TMP/ovmf/vars.fd"
for cmd in bash sh env dirname basename realpath mkdir rm cp mv cat sed grep sha256sum mktemp timeout chmod qemu-img; do
  p="$(command -v "$cmd" 2>/dev/null || true)"
  [ -n "$p" ] && ln -sf "$p" "$SAFEBIN/$cmd"
done
cat <<'STUB' > "$SAFEBIN/qemu-system-x86_64"
#!/usr/bin/env sh
echo "FAKE-QEMU-ARGS: $*"
exit 0
STUB
chmod u+x "$SAFEBIN/qemu-system-x86_64"

BASE_SHA_BEFORE="$(sha256sum "$B1/wcos-systemd.qcow2" | cut -d' ' -f1)"
CHK_RC=0; CHK_OUT="$(env -i PATH="$SAFEBIN" OVMF_CODE="$TMP/ovmf/code.fd" OVMF_VARS="$TMP/ovmf/vars.fd" "$B1/run-wcos-vm.sh" --check 2>&1)" || CHK_RC=$?
check "run-wcos-vm.sh --check passes without sudo" test "$CHK_RC" -eq 0
check "run-wcos-vm.sh --check prints OK" grep -q "wcos-vm-check: OK" <<< "$CHK_OUT"

BOOT_RC=0; BOOT_OUT="$(env -i PATH="$SAFEBIN" TMPDIR="$TMP" OVMF_CODE="$TMP/ovmf/code.fd" OVMF_VARS="$TMP/ovmf/vars.fd" "$B1/run-wcos-vm.sh" --accel tcg 2>&1)" || BOOT_RC=$?
BASE_SHA_AFTER="$(sha256sum "$B1/wcos-systemd.qcow2" | cut -d' ' -f1)"
check "run-wcos-vm.sh boots via overlay without sudo" test "$BOOT_RC" -eq 0
check "run-wcos-vm.sh uses overlay.qcow2" grep -q "overlay.qcow2" <<< "$BOOT_OUT"
check "base qcow2 image is untouched after run" test "$BASE_SHA_BEFORE" = "$BASE_SHA_AFTER"

# Tampered bundle must be rejected by run-wcos-vm.sh --check
if env -i PATH="$SAFEBIN" OVMF_CODE="$TMP/ovmf/code.fd" OVMF_VARS="$TMP/ovmf/vars.fd" "$B2/run-wcos-vm.sh" --check >/dev/null 2>&1; then
  check "run-wcos-vm.sh rejects tampered SHA256SUMS" false
else
  check "run-wcos-vm.sh rejects tampered SHA256SUMS" true
fi


# 5. Windows PowerShell launcher (run-wcos-vm.ps1) static & bundle checks
check "run-wcos-vm.ps1 exists" test -f "$RUN_PS1"
check "run-wcos-vm.ps1 listed in SHA256SUMS" grep -q "  run-wcos-vm.ps1$" "$B1/SHA256SUMS"
check "run-wcos-vm.ps1 listed in MANIFEST.json" grep -q '"run-wcos-vm.ps1"' "$B1/MANIFEST.json"
check "tester README documents run-wcos-vm.ps1" grep -q 'run-wcos-vm.ps1' "$B1/README.md"
check "run-wcos-vm.ps1 has balanced braces and required flags" python3 - "$RUN_PS1" <<'PYEOF'
import sys
text = open(sys.argv[1], encoding="utf-8").read()
# Balanced curly braces outside comments
depth = 0
for line in text.splitlines():
    stripped = line.lstrip()
    if stripped.startswith("#"):
        continue
    depth += line.count("{") - line.count("}")
    assert depth >= 0, f"negative brace depth on line: {line}"
assert depth == 0, f"unbalanced braces: final depth={depth}"
for required in (
    "param(", "-Check", "Accel", "whpx", "tcg", "SHA256SUMS",
    "Get-FileHash", "overlay.qcow2", "OVMF_VARS.fd", "qemu-system-x86_64.exe",
    "qemu-img.exe", "edk2-x86_64-code.fd", "wcos-vm-check: OK",
):
    assert required in text, f"missing required token: {required}"
PYEOF
# Tampering with run-wcos-vm.ps1 inside bundle must fail --verify
cp -a "$B1" "$TMP/bundle-ps1-tamper"
printf '# tampered\n' >> "$TMP/bundle-ps1-tamper/run-wcos-vm.ps1"
if "$PKG" --verify "$TMP/bundle-ps1-tamper" >/dev/null 2>&1; then
  check "verify rejects tampered run-wcos-vm.ps1" false
else
  check "verify rejects tampered run-wcos-vm.ps1" true
fi

# 6. Wine variant (--variant wine) packaging, metadata, and launcher RAM defaults
check "systemd bundle defaults to mem 2G" grep -q "mem:   2G" <<< "$CHK_OUT"
OUT_WINE="$TMP/out-wine"
SOURCE_DATE_EPOCH=1765929600 "$PKG" --variant wine --image "$IMG" --out-dir "$OUT_WINE" --compress none >/dev/null
BW="$OUT_WINE/wcos-vm-preview-wine-0.1.0-preview"
check "wine bundle created wcos-wine.qcow2" test -f "$BW/wcos-wine.qcow2"
check "wine bundle passes --verify" "$PKG" --verify "$BW" >/dev/null
check "wine MANIFEST.json has variant=wine, recommended_mem_mib=3072, and wine features" python3 - "$BW/MANIFEST.json" <<'PYEOF'
import json, sys
m = json.load(open(sys.argv[1]))
assert m["variant"] == "wine"
assert m["recommended_mem_mib"] == 3072
for feat in ("systemd-uefi", "wine-10", "wine-prefix-template", "wcos-run-launcher"):
    assert feat in m["features"], f"missing feature {feat}"
assert m["packaged_image"]["name"] == "wcos-wine.qcow2"
PYEOF
check "wine tester README documents Wine 10.0, wine-prefix-template, and wcos-run" python3 - "$BW/README.md" <<'PYEOF'
import sys
t = open(sys.argv[1], encoding="utf-8").read()
for tok in ("Wine 10.0", "/usr/share/wcos/wine-prefix-template", "wcos-run", "3G"):
    assert tok in t, f"missing token {tok}"
PYEOF
WCHK_RC=0; WCHK_OUT="$(env -i PATH="$SAFEBIN" OVMF_CODE="$TMP/ovmf/code.fd" OVMF_VARS="$TMP/ovmf/vars.fd" "$BW/run-wcos-vm.sh" --check 2>&1)" || WCHK_RC=$?
check "wine run-wcos-vm.sh --check passes without sudo" test "$WCHK_RC" -eq 0
check "wine bundle defaults to mem 3G" grep -q "mem:   3G" <<< "$WCHK_OUT"
WOVR_OUT="$(env -i PATH="$SAFEBIN" OVMF_CODE="$TMP/ovmf/code.fd" OVMF_VARS="$TMP/ovmf/vars.fd" "$BW/run-wcos-vm.sh" --mem 2G --check 2>&1 || true)"
check "wine run-wcos-vm.sh --mem 2G overrides default" grep -q "mem:   2G" <<< "$WOVR_OUT"
check "run-wcos-vm.ps1 auto-selects 3072 MiB for *wine* images" python3 - "$RUN_PS1" <<'PYEOF'
import sys
t = open(sys.argv[1], encoding="utf-8").read()
assert "*wine*" in t and "3072" in t and "2048" in t
PYEOF

check "run-wcos-vm.ps1 supports code-only OVMF fallback for official Windows QEMU" grep -q "code-only" "$RUN_PS1"
check "run-wcos-vm.ps1 quotes Start-Process ArgumentList for paths with spaces" grep -q "quotedArgs" "$RUN_PS1"

VERIFY_REL="$PREV/verify-preview-release.sh"
GEN_NOTES="$PREV/generate-release-notes.sh"
check "bash -n verify-preview-release.sh" bash -n "$VERIFY_REL"
check "bash -n generate-release-notes.sh" bash -n "$GEN_NOTES"
if command -v shellcheck >/dev/null 2>&1; then
  check "shellcheck verify-preview-release.sh" shellcheck "$VERIFY_REL"
  check "shellcheck generate-release-notes.sh" shellcheck "$GEN_NOTES"
fi
check "verify-preview-release passes on valid systemd + wine bundles and archive"   bash "$VERIFY_REL" --skip-launcher-check "$OUT1/wcos-vm-preview-systemd-0.0.1-test.tar.gz" "$BW"
# Stray file cleanliness rejection
STRAY_DIR="$TMP/stray-bundle"
cp -r "$BW" "$STRAY_DIR"
touch "$STRAY_DIR/overlay.qcow2"
check "verify-preview-release rejects bundle with stray overlay.qcow2" bash -c '! bash "$1" --skip-launcher-check "$2" >/dev/null 2>&1' _ "$VERIFY_REL" "$STRAY_DIR"
# Tampered sidecar .sha256 rejection
BAD_ARC="$TMP/bad-arc"
mkdir -p "$BAD_ARC"
cp "$OUT1/wcos-vm-preview-systemd-0.0.1-test.tar.gz" "$BAD_ARC/"
printf '%064d  wcos-vm-preview-systemd-0.0.1-test.tar.gz
' 0 > "$BAD_ARC/wcos-vm-preview-systemd-0.0.1-test.tar.gz.sha256"
check "verify-preview-release rejects archive with mismatched .sha256 sidecar" bash -c '! bash "$1" --skip-launcher-check "$2" >/dev/null 2>&1' _ "$VERIFY_REL" "$BAD_ARC/wcos-vm-preview-systemd-0.0.1-test.tar.gz"


# --strict-release gate & generate-release-notes.sh tests
CLEAN_DIR="$TMP/clean-bundle"
cp -r "$BW" "$CLEAN_DIR"
python3 - "$CLEAN_DIR" <<'PY'
import hashlib, json, os, sys
d = sys.argv[1]
mp = os.path.join(d, "MANIFEST.json")
m = json.load(open(mp, encoding="utf-8"))
m["git_dirty"] = False
m["git_commit"] = "abcdef123456"
open(mp, "w", encoding="utf-8").write(json.dumps(m, indent=2) + "\n")
mh = hashlib.sha256(open(mp, "rb").read()).hexdigest()
sp = os.path.join(d, "SHA256SUMS")
out = [f"{mh}  MANIFEST.json\n" if l.strip().endswith("MANIFEST.json") else l for l in open(sp, encoding="utf-8")]
open(sp, "w", encoding="utf-8").writelines(out)
PY
check "verify-preview-release --strict-release accepts clean manifest" bash "$VERIFY_REL" --strict-release --skip-launcher-check "$CLEAN_DIR"

DIRTY_DIR="$TMP/dirty-bundle"
cp -r "$CLEAN_DIR" "$DIRTY_DIR"
python3 - "$DIRTY_DIR" <<'PY'
import hashlib, json, os, sys
d = sys.argv[1]
mp = os.path.join(d, "MANIFEST.json")
m = json.load(open(mp, encoding="utf-8"))
m["git_dirty"] = True
open(mp, "w", encoding="utf-8").write(json.dumps(m, indent=2) + "\n")
mh = hashlib.sha256(open(mp, "rb").read()).hexdigest()
sp = os.path.join(d, "SHA256SUMS")
out = [f"{mh}  MANIFEST.json\n" if l.strip().endswith("MANIFEST.json") else l for l in open(sp, encoding="utf-8")]
open(sp, "w", encoding="utf-8").writelines(out)
PY
check "verify-preview-release --strict-release rejects git_dirty=true" bash -c '! bash "$1" --strict-release --skip-launcher-check "$2" >/dev/null 2>&1' _ "$VERIFY_REL" "$DIRTY_DIR"

NOTES_OUT="$TMP/RELEASE_NOTES.md"
check "generate-release-notes.sh succeeds with --allow-dirty on test archive" bash "$GEN_NOTES" --allow-dirty --output "$NOTES_OUT" "$OUT1/wcos-vm-preview-systemd-0.0.1-test.tar.gz"
for ghsa in GHSA-3jgj-3phh-hx5j GHSA-5rm9-cc37-35gq; do
  check "release notes list known systemd issue $ghsa" grep -qF "https://github.com/systemd/systemd/security/advisories/$ghsa" "$NOTES_OUT"
done
check "release notes say the Windows apps are not included" grep -qF "**Windows apps are not included:**" "$NOTES_OUT"
check "release notes say the systemd image has no YARA rules" grep -qF "no YARA package" "$NOTES_OUT"
check "generated release notes contain archive, sha256, and both launchers" python3 - "$NOTES_OUT" "$OUT1/wcos-vm-preview-systemd-0.0.1-test.tar.gz.sha256" <<'PY'
import sys
md = open(sys.argv[1], encoding="utf-8").read()
sha = open(sys.argv[2], encoding="utf-8").read().split()[0]
for needle in ("wcos-vm-preview-systemd-0.0.1-test.tar.gz", sha, "./run-wcos-vm.sh", ".\\run-wcos-vm.ps1", "0.0.1-test"):
    assert needle in md, f"missing {needle!r} in release notes"
PY
check "generate-release-notes.sh rejects tampered .sha256 sidecar" bash -c '! bash "$1" --allow-dirty "$2" >/dev/null 2>&1' _ "$GEN_NOTES" "$BAD_ARC/wcos-vm-preview-systemd-0.0.1-test.tar.gz"


# --from-git-ref clean-worktree packaging tests
OUT_WT="$TMP/out-wt"
REPO_ROOT="$(cd "$PREV/../.." && pwd)"
HEAD_SHORT="$(git -C "$REPO_ROOT" rev-parse --short=12 HEAD)"
check "--from-git-ref HEAD packages cleanly" "$PKG" --from-git-ref HEAD --image "$IMG" --out-dir "$OUT_WT" --version 0.0.2-rel --compress gz
WT_ARC="$OUT_WT/wcos-vm-preview-systemd-0.0.2-rel.tar.gz"
check "--from-git-ref archive passes verify-preview-release --strict-release" bash "$VERIFY_REL" --strict-release --skip-launcher-check "$WT_ARC"
check "--from-git-ref MANIFEST has git_dirty=false and exact HEAD commit" python3 - "$OUT_WT/wcos-vm-preview-systemd-0.0.2-rel/MANIFEST.json" "$HEAD_SHORT" <<'PY'
import json, sys
m = json.load(open(sys.argv[1], encoding="utf-8"))
assert m.get("git_dirty") is False, f"expected git_dirty=False, got {m.get('git_dirty')!r}"
assert m.get("git_commit") == sys.argv[2], f"expected {sys.argv[2]!r}, got {m.get('git_commit')!r}"
PY
check "generate-release-notes.sh passes WITHOUT --allow-dirty on --from-git-ref archive" bash "$GEN_NOTES" --output "$TMP/REL_STRICT.md" "$WT_ARC"
check "--from-git-ref rejects invalid git ref" bash -c '! "$1" --from-git-ref nonexistent-ref-0000000 --image "$2" --out-dir "$3" --compress none --raw >/dev/null 2>&1' _ "$PKG" "$IMG" "$OUT_WT"
check "--from-git-ref leaves no temporary worktrees behind" bash -c '! git -C "$1" worktree list | grep -q "wcos-preview-wt\."' _ "$REPO_ROOT"

check "packaging and both verifiers refuse an image marked test-only" python3 "$HERE/test_check_test_only.py"

echo "test_package_vm_preview: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
