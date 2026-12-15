#!/usr/bin/env bash
# Check that every CONFIG_ line of the WCOS fragment made it into a final .config.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
FRAG="$HERE/../config/wcos.config"
CFG="${1:?usage: verify-config.sh path/to/.config}"
miss=0
while IFS= read -r line; do
  case "$line" in CONFIG_*) ;; *) continue;; esac
  if ! grep -qxF "$line" "$CFG"; then
    echo "MISSING: $line (got: $(grep -E "^(# )?${line%%=*}[= ]" "$CFG" || echo unset))"; miss=$((miss+1))
  fi
done < "$FRAG"
echo "verify-config: $miss missing"
[ "$miss" -eq 0 ]
