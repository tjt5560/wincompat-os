#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# End-to-end checks of the wcos-peload CLI against the committed fixtures.
set -euo pipefail
IFS=$'\n\t'
umask 077

_scrub_path() {
  local s="${1:-}" _sed _expr
  _sed="$(command -v sed 2>/dev/null || { [ -x /usr/bin/sed ] && echo /usr/bin/sed || echo /bin/sed; })"
  _expr='s#[A-Za-z]:[/\\]+Users[/\\]+[^]/\\[:space:]"'\''):]+#/<user-dir>#gI; s#[/\\](home|Users|run[/\\]media|media|mnt)[/\\][^]/\\[:space:]"'\''):]+#/<user-dir>#gI; s#[/\\]root[/\\][^]/\\[:space:]"'\''):]+#/<user-dir>#gI; s#[/\\]root($|[^A-Za-z0-9_-])#/<user-dir>\1#gI'
  if [[ "$s" == *%* || "$s" == *"&"* ]]; then
    local out="" rest="$s" tok dec prev pass hex val ch scrubbed tmp i len tail
    local _re_u='^[uU]00([0-9A-Fa-f]{2})$'
    local _re_named='^&([Bb][Ss][Oo][Ll]|[Ss][Oo][Ll]);'
    local _re_dec='^&#([0-9]{1,7});'
    local _re_hex='^&#[xX]([0-9A-Fa-f]{1,6});'
    while [ -n "$rest" ]; do
      if [[ "$rest" =~ ^([[:space:]]+) ]]; then
        out+="${BASH_REMATCH[1]}"
        rest="${rest#"${BASH_REMATCH[1]}"}"
        continue
      fi
      if [[ "$rest" =~ ^([^[:space:]]+) ]]; then
        tok="${BASH_REMATCH[1]}"
        rest="${rest#"$tok"}"
      else
        break
      fi
      if [[ "$tok" == *%* || "$tok" == *"&"* ]]; then
        dec="$tok"
        for pass in 1 2 3; do
          prev="$dec"
          tmp=""
          i=0
          len=${#dec}
          while [ "$i" -lt "$len" ]; do
            if [ "${dec:i:1}" = "%" ]; then
              if [ $((i + 5)) -lt "$len" ] && [[ "${dec:i+1:5}" =~ $_re_u ]]; then
                hex="${BASH_REMATCH[1]}"
                val=$((16#$hex))
                if [ "$val" -ge 32 ] && [ "$val" -le 126 ]; then
                  printf -v ch "\x$hex"
                  tmp+="$ch"
                  i=$((i + 6))
                  continue
                fi
              elif [ $((i + 2)) -lt "$len" ] && [[ "${dec:i+1:2}" =~ ^[0-9A-Fa-f]{2}$ ]]; then
                hex="${dec:i+1:2}"
                val=$((16#$hex))
                if [ "$val" -ge 32 ] && [ "$val" -le 126 ]; then
                  printf -v ch "\x$hex"
                  tmp+="$ch"
                  i=$((i + 3))
                  continue
                fi
              fi
            elif [ "${dec:i:1}" = "&" ]; then
              tail="${dec:i}"
              if [[ "$tail" =~ $_re_named ]]; then
                if [[ "${BASH_REMATCH[1]}" == [Bb]* ]]; then
                  tmp+='\'
                else
                  tmp+='/'
                fi
                i=$((i + ${#BASH_REMATCH[0]}))
                continue
              elif [[ "$tail" =~ $_re_dec ]]; then
                val=$((10#${BASH_REMATCH[1]}))
                if [ "$val" -ge 32 ] && [ "$val" -le 126 ]; then
                  printf -v hex '%02x' "$val"
                  printf -v ch "\x$hex"
                  tmp+="$ch"
                  i=$((i + ${#BASH_REMATCH[0]}))
                  continue
                fi
              elif [[ "$tail" =~ $_re_hex ]]; then
                val=$((16#${BASH_REMATCH[1]}))
                if [ "$val" -ge 32 ] && [ "$val" -le 126 ]; then
                  printf -v hex '%02x' "$val"
                  printf -v ch "\x$hex"
                  tmp+="$ch"
                  i=$((i + ${#BASH_REMATCH[0]}))
                  continue
                fi
              fi
            fi
            tmp+="${dec:i:1}"
            i=$((i + 1))
          done
          dec="$tmp"
          if [ "$dec" = "$prev" ]; then
            break
          fi
        done
        if [ "$dec" != "$tok" ]; then
          scrubbed="$(printf '%s' "$dec" | "$_sed" -E "$_expr")"
          if [ "$scrubbed" != "$dec" ]; then
            out+="$scrubbed"
            continue
          fi
        fi
      fi
      out+="$tok"
    done
    s="$out"
  fi
  printf '%s' "$s" | "$_sed" -E "$_expr"
}

_reject_readonly_dir() {
  local label="$1" p="$2" cur=""
  cur="${p%/}"
  [ -z "$cur" ] && cur="/"
  while [ ! -e "$cur" ] && [ "$cur" != "/" ]; do
    if [[ "$cur" == */* ]]; then
      cur="${cur%/*}"
      [ -z "$cur" ] && cur="/"
    else
      cur="."
      break
    fi
  done
  if [ -L "$cur" ] || [ ! -d "$cur" ]; then
    echo "error: unsafe $label directory: $(_scrub_path "$p")" >&2; exit 2
  fi
  if command -v python3 >/dev/null 2>&1; then
    if ! python3 - "$cur" <<'PYEOF'
import os, stat, sys
p = sys.argv[1]
try:
    st = os.lstat(p)
except OSError:
    sys.exit(1)
if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
    sys.exit(1)
fl = None
try:
    fl = getattr(os.statvfs(p), "f_flag", None)
except OSError:
    fl = None
if isinstance(fl, int) and (fl & getattr(os, "ST_RDONLY", 1)):
    sys.exit(1)
if (st.st_mode & 0o222) == 0 or not os.access(p, os.W_OK | os.X_OK):
    sys.exit(1)
sys.exit(0)
PYEOF
    then
      echo "error: read-only $label directory: $(_scrub_path "$p")" >&2; exit 2
    fi
  elif [ ! -w "$cur" ]; then
    echo "error: read-only $label directory: $(_scrub_path "$p")" >&2; exit 2
  fi
}

_reject_unsafe_path() {
  local label="$1" p="$2" cur="" norm=""
  if [ -z "$p" ] || [[ "$p" =~ ^[[:space:]]+$ ]] || [[ "$p" =~ [[:cntrl:]] ]]; then
    echo "error: unsafe $label path" >&2; exit 2
  fi
  norm="${p//\\//}"
  while [[ "$norm" == *//* ]]; do norm="${norm//\/\///}"; done
  case "$norm" in
    ..|../*|*/..|*/../*|/dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      echo "error: unsafe $label path" >&2; exit 2 ;;
  esac
  if [ -L "$p" ] || [ -p "$p" ] || [ -S "$p" ] || [ -b "$p" ] || [ -c "$p" ]; then
    echo "error: unsafe $label path" >&2; exit 2
  fi
  cur="${p%/}"
  while [[ "$cur" == */* ]]; do
    cur="${cur%/*}"
    [ -z "$cur" ] && cur="/"
    if [ -L "$cur" ] || [ -p "$cur" ] || [ -S "$cur" ] || [ -b "$cur" ] || [ -c "$cur" ]; then
      echo "error: unsafe $label path" >&2; exit 2
    fi
    if [ "$cur" = "/" ]; then break; fi
  done
  return 0
}

[ $# -ge 2 ] && [ $# -le 3 ] || { echo "usage: $0 BIN FIXTURES_DIR [SYNTH_DIR]" >&2; exit 2; }
_reject_unsafe_path "BIN" "$1"
_reject_unsafe_path "FIXTURES_DIR" "$2"
if [ $# -ge 3 ]; then _reject_unsafe_path "SYNTH_DIR" "$3"; fi
if [ -n "${TMPDIR+x}" ]; then _reject_unsafe_path "TMPDIR" "$TMPDIR"; fi
_reject_readonly_dir "TMPDIR" "${TMPDIR:-/tmp}"
tmp=""; btmp=""
trap 'rm -rf "${tmp:-}" "${btmp:-}"' EXIT
BIN="$1"; FIX="$2"; pass=0; fail=0
check() { local name="$1"; shift; if "$@"; then pass=$((pass+1)); echo "  ok   $name"; else fail=$((fail+1)); echo "  FAIL $name"; fi; }

rc=0; out=$("$BIN" --run "$FIX/hello_min.exe") || rc=$?
check "hello_min exits 42" [ "$rc" -eq 42 ]
check "hello_min prints greeting" grep -q "Hello from a Windows PE executable" <<<"$out"
check "hello_min relocated table" grep -q "base relocations: OK" <<<"$out"
rc=0; out=$("$BIN" --run --force-relocate "$FIX/hello_min.exe") || rc=$?
check "forced relocation still runs" [ "$rc" -eq 42 ]
rc=0; out=$("$BIN" --run "$FIX/msgbox.exe") || rc=$?
check "msgbox exits 0" [ "$rc" -eq 0 ]
check "msgbox logged" grep -q "\[MessageBoxA\] WCOS:" <<<"$out"
rc=0; "$BIN" --run "$FIX/unimpl.exe" >/dev/null 2>&1 || rc=$?
check "strict mode rejects unresolved import" [ "$rc" -eq 2 ]
rc=0; "$BIN" --run --lenient "$FIX/unimpl.exe" >/dev/null 2>&1 || rc=$?
check "lenient trap exits 3" [ "$rc" -eq 3 ]
rc=0; out=$("$BIN" --coverage "$FIX/hello_crt.exe") || rc=$?
check "CRT exe report" [ "$rc" -eq 0 ]
check "coverage line" grep -q "Win32 coverage:" <<<"$out"
rc=0; out=$("$BIN" --report "$FIX/hello_crt32.exe") || rc=$?
check "PE32 report" grep -q "PE32 i386" <<<"$out"
rc=0; "$BIN" /etc/hostname >/dev/null 2>&1 || rc=$?
check "non-PE rejected" [ "$rc" -eq 2 ]
# --json (schema wcos-peload/report-v1): valid JSON for every fixture, numbers match text mode,
# hostile import names are escaped, errors are JSON too.
if command -v python3 >/dev/null 2>&1; then
  jq_py() { python3 -c "import json,sys; d=json.load(sys.stdin); sys.exit(0 if ($1) else 1)"; }
  for f in "$FIX"/*.exe; do
    rc=0; out=$("$BIN" --coverage --json "$f") || rc=$?
    check "json valid: $(basename "$f")" jq_py "$rc == 0 and d['schema']=='wcos-peload/report-v1' and d['imports']['error'] is None and d['coverage']['complete']" <<<"$out"
  done
  out=$("$BIN" --coverage --json "$FIX/hello_crt.exe")
  check "json coverage hello_crt 15/47" jq_py "(d['coverage']['implemented'], d['coverage']['total'], d['coverage']['missing']) == (15, 47, 32)" <<<"$out"
  out=$("$BIN" --json "$FIX/hello_crt32.exe")
  check "json PE32 machine, no coverage block" jq_py "d['format']=='PE32' and d['machine']=='i386' and d['coverage'] is None" <<<"$out"
  check "json report without --coverage has no implemented flags" bash -c '! grep -q implemented' <<<"$out"
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/wcos-peload-cli.XXXXXX")
  # Patch the ExitProcess hint/name entry of msgbox.exe into a hostile name of the same length.
  # CI rebuilds the fixtures with the runner's mingw-w64 ('make fixtures'), and the import *hint*
  # (the export-table index of ExitProcess) differs between mingw-w64 releases. So the hint is read
  # from the CLI's own report of the unpatched image instead of being hard-coded; a hard-coded
  # b"\x79\x01ExitProcess\0" made the patch step abort on the runner, evil.exe was never written,
  # and the JSON check then failed on empty input.
  base_impl=$(python3 - "$BIN" "$FIX/msgbox.exe" "$tmp/evil.exe" 2>"$tmp/patch.err" <<'PY2'
import json, struct, subprocess, sys
bin_, src, dst = sys.argv[1:4]
img = open(src, "rb").read()
rep = json.loads(subprocess.run([bin_, "--coverage", "--json", src], capture_output=True, check=True).stdout)
fns = [f for d in rep["imports"]["dlls"] for f in d["functions"] if f.get("name") == "ExitProcess"]
assert len(fns) == 1, "expected exactly one ExitProcess import in %s, report has %r" % (src, fns)
old = struct.pack("<H", fns[0]["hint"]) + b"ExitProcess\0"  # hint/name entry in the import table
assert img.count(old) == 1, "hint/name entry %r found %d times in %s" % (old, img.count(old), src)
open(dst, "wb").write(img.replace(old, struct.pack("<H", fns[0]["hint"]) + b'Ex"t\\Pr\x01\xe9ss\0'))
print(rep["coverage"]["implemented"])
PY2
  )
  check "hostile-name fixture patched (ExitProcess entry located)" [ -s "$tmp/evil.exe" ]
  out=$("$BIN" --coverage --json "$tmp/evil.exe" 2>"$tmp/evil.err" || true)
  # ExitProcess is implemented by the shim, so renaming it must lower the implemented count by exactly one.
  check "json escapes hostile import name" jq_py "[f for dl in d['imports']['dlls'] for f in dl['functions'] if f.get('name') == 'Ex\"t\\\\Pr\\x01\\xe9ss'] and [f for dl in d['imports']['dlls'] for f in dl['functions'] if f.get('name') == 'Ex\"t\\\\Pr\\x01\\xe9ss'][0]['implemented'] is False and d['coverage']['implemented'] == $base_impl - 1" <<<"$out"
  if [ "$fail" -gt 0 ]; then
    echo "  --- diagnostics for the hostile-name checks (only shown when something failed) ---"
    sed 's/^/  patch.err: /' "$tmp/patch.err"; sed 's/^/  evil.err: /' "$tmp/evil.err"
    printf '%s\n' "$out" | head -c 1500 | sed 's/^/  evil.json: /'
  fi
  check "json output is pure ASCII" bash -c '! LC_ALL=C grep -qP "[^\x00-\x7f]"' <<<"$out"
  rm -rf "$tmp"
  rc=0; out=$("$BIN" --json /etc/hostname 2>/dev/null) || rc=$?
  check "json non-PE exits 2" [ "$rc" -eq 2 ]
  check "json non-PE error object" jq_py "bool(d['error'])" <<<"$out"
  rc=0; "$BIN" --json --run "$FIX/hello_min.exe" >/dev/null 2>&1 || rc=$?
  check "json with --run rejected" [ "$rc" -eq 2 ]
  # Malformed/truncated PE boundary and symlink/non-regular file handling
  btmp=$(mktemp -d "${TMPDIR:-/tmp}/wcos-peload-bnd.XXXXXX")
  : > "$btmp/zero.exe"
  rc=0; out=$("$BIN" --json "$btmp/zero.exe" 2>/dev/null) || rc=$?
  check "boundary: zero-length file rejected with json error" jq_py "$rc == 2 and bool(d['error'])" <<<"$out"
  python3 - "$FIX/hello_min.exe" "$btmp" <<'PYB'
import os, struct, sys
src, dst_dir = sys.argv[1], sys.argv[2]
with open(src, "rb") as f:
    raw = bytearray(f.read())
# 1) Truncated PE header (cut mid-optional-header)
with open(os.path.join(dst_dir, "trunc_hdr.exe"), "wb") as f:
    f.write(raw[:128])
# 2) Oversized e_lfanew header offset past EOF
over = bytearray(raw)
struct.pack_into("<I", over, 0x3C, 0x7FFFFF00)
with open(os.path.join(dst_dir, "oversized_lfanew.exe"), "wb") as f:
    f.write(over)
# 3) Out-of-bounds section PointerToRawData past EOF
oob = bytearray(raw)
pe_off = struct.unpack_from("<I", oob, 0x3C)[0]
opt_sz = struct.unpack_from("<H", oob, pe_off + 20)[0]
sec0 = pe_off + 24 + opt_sz
struct.pack_into("<I", oob, sec0 + 20, 0x7FFFF000)
with open(os.path.join(dst_dir, "oob_section.exe"), "wb") as f:
    f.write(oob)
PYB
  rc=0; out=$("$BIN" --json "$btmp/trunc_hdr.exe" 2>/dev/null) || rc=$?
  check "boundary: truncated header rejected" jq_py "$rc == 2 and bool(d['error'])" <<<"$out"
  rc=0; out=$("$BIN" --json "$btmp/oversized_lfanew.exe" 2>/dev/null) || rc=$?
  check "boundary: oversized e_lfanew rejected" jq_py "$rc == 2 and bool(d['error'])" <<<"$out"
  rc=0; out=$("$BIN" --json "$btmp/oob_section.exe" 2>/dev/null) || rc=$?
  check "boundary: out-of-bounds section offset rejected" jq_py "$rc == 2 and bool(d['error'])" <<<"$out"
  ln -s "$FIX/hello_min.exe" "$btmp/symlink.exe"
  rc=0; out=$("$BIN" --json "$btmp/symlink.exe" 2>/dev/null) || rc=$?
  check "boundary: symlinked PE rejected fail-closed" jq_py "$rc == 2 and bool(d['error'])" <<<"$out"
  rc=0; out=$("$BIN" --json "$btmp" 2>/dev/null) || rc=$?
  check "boundary: directory rejected fail-closed" jq_py "$rc == 2 and bool(d['error'])" <<<"$out"
  mkfifo "$btmp/pipe.exe"
  rc=0; out=$("$BIN" --json "$btmp/pipe.exe" 2>/dev/null) || rc=$?
  check "boundary: FIFO rejected non-blocking fail-closed" jq_py "$rc == 2 and bool(d['error'])" <<<"$out"
  rm -rf "$btmp"
else
  echo "  skip json checks (python3 not installed)"
fi
# ---- export / delay-import / TLS directories (synthetic images from test_pe_dirs --emit) -------------
SYN=""; if [ $# -ge 3 ]; then SYN="$3"; fi
if [ -n "$SYN" ] && [ -d "$SYN" ] && command -v python3 >/dev/null 2>&1; then
  jq_py() { python3 -c "import json,sys; d=json.load(sys.stdin); sys.exit(0 if ($1) else 1)"; }
  for w in 32 64; do
    rc=0; out=$("$BIN" --coverage --json "$SYN/exports$w.exe") || rc=$?
    check "exports$w: json" jq_py "$rc == 0 and d['schema_revision']==2 and d['exports']['present'] and d['exports']['dll_name']=='synth.dll' and d['exports']['total']==3 and d['exports']['error'] is None" <<<"$out"
    check "exports$w: names, ordinals, forwarder" jq_py "[(f['ordinal'], f['name'], f['forwarder']) for f in d['exports']['functions']] == [(10,'Alpha',None),(11,None,'NTDLL.Beta'),(12,'Gamma',None)] and d['exports']['ordinal_base']==10" <<<"$out"
    check "exports$w: no delay imports, no TLS" jq_py "d['delay_imports']['total']==0 and not d['tls']['present']" <<<"$out"
    out=$("$BIN" --coverage "$SYN/exports$w.exe")
    check "exports$w: text report lists forwarder" grep -q -- "-> NTDLL.Beta" <<<"$out"
    out=$("$BIN" --coverage --json "$SYN/tls$w.exe")
    check "tls$w: json" jq_py "d['tls']['present'] and len(d['tls']['callbacks'])==2 and d['tls']['size_of_zero_fill']==32 and d['tls']['raw_data_size']==16 and d['tls']['raw_data_in_image'] and d['tls']['error'] is None" <<<"$out"
    out=$("$BIN" --coverage "$SYN/tls$w.exe")
    check "tls$w: text report" grep -q "2 callback(s)" <<<"$out"
  done
  out=$("$BIN" --json "$SYN/tls64.exe")
  check "tls64: callback addresses are hex strings" jq_py "d['tls']['callbacks']==['0x140001400','0x140001410'] and d['tls']['address_of_callbacks']=='0x140001200'" <<<"$out"
  out=$("$BIN" --json "$SYN/tls32.exe")
  check "tls32: callback addresses" jq_py "d['tls']['callbacks']==['0x401400','0x401410']" <<<"$out"
  for v in delay32 delay64 delay_va32; do
    rc=0; out=$("$BIN" --coverage --json "$SYN/$v.exe") || rc=$?
    check "$v: dlls and functions" jq_py "$rc == 0 and [x['name'] for x in d['delay_imports']['dlls']]==['KERNEL32.dll','USERENV.dll'] and d['delay_imports']['total']==3 and d['delay_imports']['error'] is None" <<<"$out"
    check "$v: shim coverage marks ExitProcess and GetUserProfileDirectoryW implemented" jq_py "d['coverage']['delay_implemented']==2 and d['coverage']['delay_missing']==1 and d['coverage']['delay_total']==3 and d['delay_imports']['dlls'][0]['functions'][0]['implemented'] is True and d['delay_imports']['dlls'][0]['functions'][1]['implemented'] is False and d['delay_imports']['dlls'][1]['functions'][0]['implemented'] is True and d['imports']['total']==0" <<<"$out"
  done
  out=$("$BIN" --coverage "$SYN/delay64.exe")
  check "delay64: text report" grep -q "Win32 delay-import coverage: 2/3" <<<"$out"
  out=$("$BIN" --json "$SYN/delay64.exe")
  check "delay64: no implemented flags without --coverage" bash -c '! grep -q "\"implemented\"" ' <<<"$out"
  # malformed directories: the report still prints (exit 0) and carries the error in the failing section only
  rc=0; out=$("$BIN" --json "$SYN/bad_exports64.exe") || rc=$?
  check "bad_exports64: error reported" jq_py "$rc == 0 and 'ordinal index' in d['exports']['error'] and d['imports']['error'] is None" <<<"$out"
  out=$("$BIN" --json "$SYN/bad_exports32.exe")
  check "bad_exports32: unterminated forwarder" jq_py "'forwarder' in d['exports']['error']" <<<"$out"
  out=$("$BIN" --json "$SYN/bad_delay64.exe")
  check "bad_delay64: error reported" jq_py "d['delay_imports']['error'] is not None and d['exports']['error'] is None" <<<"$out"
  out=$("$BIN" --json "$SYN/bad_delay32.exe")
  check "bad_delay32: error reported" jq_py "d['delay_imports']['error'] is not None" <<<"$out"
  out=$("$BIN" --json "$SYN/bad_tls64.exe")
  check "bad_tls64: inverted range" jq_py "d['tls']['present'] and 'inverted' in d['tls']['error']" <<<"$out"
  out=$("$BIN" --json "$SYN/bad_tls32.exe")
  check "bad_tls32: callbacks capped" jq_py "len(d['tls']['callbacks'])==256 and d['tls']['error'] is not None" <<<"$out"
  rc=0; out=$("$BIN" --coverage "$SYN/bad_exports64.exe") || rc=$?
  check "bad_exports64: text report exits 0 with an ERROR line" test "$rc" -eq 0 -a -n "$(grep 'ERROR:' <<<"$out")"
  # existing fixtures carry no exports/delay imports; the sections are valid and error-free
  out=$("$BIN" --coverage --json "$FIX/hello_crt.exe")
  check "hello_crt: new sections present and clean" jq_py "not d['exports']['present'] and d['exports']['error'] is None and d['delay_imports']['error'] is None and d['tls']['error'] is None" <<<"$out"
else
  echo "  skip directory checks (no synthetic images dir or python3)"
fi

# ---- pinned corpus binaries: every image must report without errors. SKIPs when not fetched. ----------
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
WORK="$ROOT/kernel/boot/work"
# (only with the third argument, i.e. from make test; other callers such as the TSan job keep the 25-check base set)
if [ -n "$SYN" ] && ls "$WORK"/apps/*.exe >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then
  jq_py() { python3 -c "import json,sys; d=json.load(sys.stdin); sys.exit(0 if ($1) else 1)"; }
  summary=$(python3 - "$BIN" "$WORK" <<'PY3'
import json, os, subprocess, sys
bin_, work = sys.argv[1], sys.argv[2]
files = []
for top in (os.path.join(work, "apps"), os.path.join(work, "app-cache", "appdirs")):
    for dp, _, fs in os.walk(top):
        files += [os.path.join(dp, f) for f in fs if f.lower().endswith((".exe", ".dll"))]
n = bad = 0
tot = {"delay": 0, "exports": 0, "tls": 0}
for f in sorted(files):
    p = subprocess.run([bin_, "--coverage", "--json", f], capture_output=True, text=True)
    n += 1
    try:
        d = json.loads(p.stdout)
    except Exception:
        bad += 1; print("unparsable output:", f, file=sys.stderr); continue
    if "error" in d:
        continue   # not a PE image the parser accepts (rejected cleanly, never a crash)
    errs = [k for k in ("imports", "delay_imports", "exports", "tls") if d[k].get("error")]
    if p.returncode != 0 or errs:
        bad += 1; print("report errors:", f, errs, file=sys.stderr)
    tot["delay"] += d["delay_imports"]["total"]; tot["exports"] += d["exports"]["total"]; tot["tls"] += 1 if d["tls"]["present"] else 0
print("%d %d %d %d %d" % (n, bad, tot["delay"], tot["exports"], tot["tls"]))
PY3
)
  IFS=' ' read -r c_n c_bad c_delay c_exp c_tls <<<"$summary"
  check "corpus: $c_n pinned images report without errors (delay imports $c_delay, exports $c_exp, TLS dirs $c_tls)" [ "$c_bad" = "0" ]
  W="$WORK/app-cache/appdirs/winscp/WinSCP.exe"
  if [ -f "$W" ]; then
    out=$("$BIN" --coverage --json "$W")
    check "corpus: WinSCP.exe has 67 delay imports and 647 exports" jq_py "d['delay_imports']['total']==67 and d['exports']['total']==647 and d['exports']['dll_name']=='WinSCP.exe'" <<<"$out"
  fi
  J="$WORK/apps/jq.exe"
  if [ -f "$J" ]; then
    out=$("$BIN" --json "$J")
    check "corpus: jq.exe has 3 TLS callbacks" jq_py "len(d['tls']['callbacks'])==3" <<<"$out"
  fi
else
  echo "  SKIP corpus checks: pinned apps not fetched (compat/apps/fetch-apps.sh) or no synthetic-image dir given"
fi

echo "cli_tests: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
