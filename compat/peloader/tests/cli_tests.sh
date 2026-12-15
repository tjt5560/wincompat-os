#!/usr/bin/env bash
# End-to-end checks of the wcos-peload CLI against the committed fixtures.
set -u
BIN="$1"; FIX="$2"; pass=0; fail=0
check() { local name="$1"; shift; if "$@"; then pass=$((pass+1)); echo "  ok   $name"; else fail=$((fail+1)); echo "  FAIL $name"; fi; }

out=$("$BIN" --run "$FIX/hello_min.exe"); rc=$?
check "hello_min exits 42" [ "$rc" -eq 42 ]
check "hello_min prints greeting" grep -q "Hello from a Windows PE executable" <<<"$out"
check "hello_min relocated table" grep -q "base relocations: OK" <<<"$out"
out=$("$BIN" --run --force-relocate "$FIX/hello_min.exe"); rc=$?
check "forced relocation still runs" [ "$rc" -eq 42 ]
out=$("$BIN" --run "$FIX/msgbox.exe"); rc=$?
check "msgbox exits 0" [ "$rc" -eq 0 ]
check "msgbox logged" grep -q "\[MessageBoxA\] WCOS:" <<<"$out"
"$BIN" --run "$FIX/unimpl.exe" >/dev/null 2>&1; rc=$?
check "strict mode rejects unresolved import" [ "$rc" -eq 2 ]
"$BIN" --run --lenient "$FIX/unimpl.exe" >/dev/null 2>&1; rc=$?
check "lenient trap exits 3" [ "$rc" -eq 3 ]
out=$("$BIN" --coverage "$FIX/hello_crt.exe"); rc=$?
check "CRT exe report" [ "$rc" -eq 0 ]
check "coverage line" grep -q "Win32 coverage:" <<<"$out"
out=$("$BIN" --report "$FIX/hello_crt32.exe"); rc=$?
check "PE32 report" grep -q "PE32 i386" <<<"$out"
"$BIN" /etc/hostname >/dev/null 2>&1; rc=$?
check "non-PE rejected" [ "$rc" -eq 2 ]
# --json (schema wcos-peload/report-v1): valid JSON for every fixture, numbers match text mode,
# hostile import names are escaped, errors are JSON too.
if command -v python3 >/dev/null 2>&1; then
  jq_py() { python3 -c "import json,sys; d=json.load(sys.stdin); sys.exit(0 if ($1) else 1)"; }
  for f in "$FIX"/*.exe; do
    out=$("$BIN" --coverage --json "$f"); rc=$?
    check "json valid: $(basename "$f")" jq_py "$rc == 0 and d['schema']=='wcos-peload/report-v1' and d['imports']['error'] is None and d['coverage']['complete']" <<<"$out"
  done
  out=$("$BIN" --coverage --json "$FIX/hello_crt.exe")
  check "json coverage hello_crt 2/47" jq_py "(d['coverage']['implemented'], d['coverage']['total'], d['coverage']['missing']) == (2, 47, 45)" <<<"$out"
  out=$("$BIN" --json "$FIX/hello_crt32.exe")
  check "json PE32 machine, no coverage block" jq_py "d['format']=='PE32' and d['machine']=='i386' and d['coverage'] is None" <<<"$out"
  check "json report without --coverage has no implemented flags" bash -c '! grep -q implemented' <<<"$out"
  tmp=$(mktemp -d)
  python3 - "$FIX/msgbox.exe" "$tmp/evil.exe" <<'PY2'
import sys
b = open(sys.argv[1], "rb").read()
old = b"\x79\x01ExitProcess\0"  # hint/name entry (hint 377) in the import table
assert b.count(old) == 1
open(sys.argv[2], "wb").write(b.replace(old, b'\x79\x01Ex"t\\Pr\x01\xe9ss\0'))
PY2
  out=$("$BIN" --coverage --json "$tmp/evil.exe")
  check "json escapes hostile import name" jq_py "d['imports']['dlls'][0]['functions'][0]['name'] == 'Ex\"t\\\\Pr\\x01\\xe9ss' and d['imports']['dlls'][0]['functions'][0]['implemented'] is False and d['coverage']['implemented'] == 1" <<<"$out"
  check "json output is pure ASCII" bash -c '! LC_ALL=C grep -qP "[^\x00-\x7f]"' <<<"$out"
  rm -rf "$tmp"
  out=$("$BIN" --json /etc/hostname 2>/dev/null); rc=$?
  check "json non-PE exits 2" [ "$rc" -eq 2 ]
  check "json non-PE error object" jq_py "bool(d['error'])" <<<"$out"
  "$BIN" --json --run "$FIX/hello_min.exe" >/dev/null 2>&1; rc=$?
  check "json with --run rejected" [ "$rc" -eq 2 ]
else
  echo "  skip json checks (python3 not installed)"
fi
echo "cli_tests: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
