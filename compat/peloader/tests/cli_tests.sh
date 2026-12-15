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
echo "cli_tests: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
