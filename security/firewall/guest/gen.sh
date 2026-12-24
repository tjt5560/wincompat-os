#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Host side: generate the rulesets the guest applies from policies/*.toml with the repo's own wcos_fw / fw_policy.
# Pure generation: needs python3 only (no nft, no root). Output: $WORK/rules/*.nft (git-ignored).
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
command -v python3 >/dev/null || { echo "gen.sh: SKIP: python3 not found" >&2; exit 77; }
mkdir -p "$WORK/rules"
cd "$HERE"
for n in allow deny denyunset bad wsallow; do
  python3 "$FWDIR/wcos_fw.py" generate "policies/$n.toml" > "$WORK/rules/$n.nft"
done
python3 "$FWDIR/wcos_fw.py" generate-fallback > "$WORK/rules/fallback.nft"
# wstest: include the per-uid wineserver scope too (pure generation only shows the canonical wineserver.scope)
python3 - "$FWDIR" "$HERE/policies/wstest.toml" "$WORK/rules/wstest.nft" <<'PY'
import sys
fwdir, policy, outp = sys.argv[1:4]
sys.path.insert(0, fwdir)
import fw_policy as fp, wcos_fw as fw
p = fp.load_policy(policy)
s, _ = fw.generate(p, None, ["wcos.slice/wineserver.scope", "wcos.slice/wineserver-1000.scope"], True)
open(outp, "w").write(s)
PY
wc -l "$WORK"/rules/*.nft
