#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Host side: generate the rulesets the guest applies from policies/*.toml with the repo's own wcos_fw / fw_policy.
# Pure generation: needs python3 only (no nft, no root). Output: $WORK/rules/*.nft (git-ignored).
set -euo pipefail
IFS=$'\n\t'
umask 077
if [ "$#" -ne 0 ]; then
  echo "gen.sh: unexpected arguments" >&2
  exit 2
fi
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
command -v python3 >/dev/null || { echo "gen.sh: SKIP: python3 not found" >&2; exit 77; }

RULES_DIR=$WORK/rules
_fw_reject_readonly_dir "$WORK" "WCOS_FW_WORK"
_fw_reject_unsafe_path "$RULES_DIR" "rules dir"
mkdir -p "$RULES_DIR"
chmod 700 "$WORK" "$RULES_DIR" 2>/dev/null || true

TMP_NFT=""
cleanup() {
  [ -n "$TMP_NFT" ] && rm -f -- "$TMP_NFT" || true
}
trap cleanup EXIT INT TERM

write_atomic_nft() {
  local dest=$1
  _fw_reject_unsafe_path "$dest" "ruleset output"
  [ ! -d "$dest" ] || { echo "gen.sh: output path is a directory: $(_fw_scrub_path "$dest")" >&2; exit 2; }
  TMP_NFT=$(mktemp "$RULES_DIR/.tmp.XXXXXX")
  chmod 600 "$TMP_NFT" 2>/dev/null || true
  cat > "$TMP_NFT"
  mv -f -- "$TMP_NFT" "$dest"
  TMP_NFT=""
}

cd "$HERE"
for n in allow deny denyunset bad wsallow; do
  _fw_reject_unsafe_path "$HERE/policies/$n.toml" "policy"
  _fw_reject_unreadable_file "$HERE/policies/$n.toml" "policy"
  python3 "$FWDIR/wcos_fw.py" generate "policies/$n.toml" | write_atomic_nft "$RULES_DIR/$n.nft"
done
python3 "$FWDIR/wcos_fw.py" generate-fallback | write_atomic_nft "$RULES_DIR/fallback.nft"

# wstest: include the per-uid wineserver scope too (pure generation only shows the canonical wineserver.scope)
_fw_reject_unsafe_path "$HERE/policies/wstest.toml" "policy"
_fw_reject_unreadable_file "$HERE/policies/wstest.toml" "policy"
_fw_reject_unsafe_path "$RULES_DIR/wstest.nft" "ruleset output"
TMP_NFT=$(mktemp "$RULES_DIR/.tmp.XXXXXX")
chmod 600 "$TMP_NFT" 2>/dev/null || true
python3 - "$FWDIR" "$HERE/policies/wstest.toml" "$TMP_NFT" <<'PY'
import os, sys
fwdir, policy, outp = sys.argv[1:4]
sys.path.insert(0, fwdir)
import fw_policy as fp, wcos_fw as fw
p = fp.load_policy(policy)
s, _ = fw.generate(p, None, ["wcos.slice/wineserver.scope", "wcos.slice/wineserver-1000.scope"], True)
flags = os.O_WRONLY | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0)
with os.fdopen(os.open(outp, flags), "w", encoding="utf-8") as fh:
    fh.write(s)
PY
mv -f -- "$TMP_NFT" "$RULES_DIR/wstest.nft"
TMP_NFT=""
wc -l "$RULES_DIR"/*.nft
