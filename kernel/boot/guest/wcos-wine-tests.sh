#!/bin/sh
# Wine bring-up tests, run inside the WCOS guest. Every step prints a WCOS-WINE: marker with
# its result and wall time (seconds). Results and screenshots go to /results.
export HOME=/root WINEPREFIX=/root/.wine WINEDEBUG=-all WINEDLLOVERRIDES="mscoree,mshtml="
export LANG=C.UTF-8 XDG_RUNTIME_DIR=/tmp/xdg
mkdir -p -m 0700 /tmp/xdg
APPS=/opt/wcos/apps; W=/tmp/7ztest; mkdir -p $W/data $W/out
t0() { S=$(date +%s); }
t1() { echo "WCOS-WINE: $1 ($(( $(date +%s) - S ))s)"; }

echo "WCOS-WINE: $(wine --version)"
df -h / /tmp /dev/shm | sed "s/^/  | df: /"; df -i / | sed "s/^/  | df -i: /"
t0; wineboot -i >/results/wineboot.log 2>&1; rc=$?; wineserver -w; t1 "wineboot rc=$rc"
[ "$rc" -ne 0 ] && tail -n 15 /results/wineboot.log | sed "s/^/  | /"

# --- 1. 7zr.exe (32-bit, real 7-Zip console build) compress + extract + verify ---
head -c 3000000 /dev/urandom > $W/data/random.bin
yes "WCOS says hello to 7-Zip" | head -n 50000 > $W/data/text.txt
cp /opt/wcos/wcos-wine-tests.sh $W/data/script.sh
( cd $W/data && sha256sum random.bin text.txt script.sh ) > $W/orig.sha256
cd $W
t0; wine $APPS/7zr.exe a -mx=5 'Z:\tmp\7ztest\test.7z' 'Z:\tmp\7ztest\data\*' > /results/7zr-add.log 2>&1; rc=$?; t1 "7zr add rc=$rc"
tail -n 4 /results/7zr-add.log | sed 's/^/  | /'
ls -l $W/test.7z | awk '{print "  | archive size " $5 " bytes"}'
t0; wine $APPS/7zr.exe x -y -o'Z:\tmp\7ztest\out' 'Z:\tmp\7ztest\test.7z' > /results/7zr-x.log 2>&1; rc=$?; t1 "7zr extract rc=$rc"
if ( cd $W/out && sha256sum -c $W/orig.sha256 ) > /results/verify.log 2>&1; then
  echo "WCOS-WINE: 7zr checksum verify PASS"; else echo "WCOS-WINE: 7zr checksum verify FAIL"; fi
sed 's/^/  | /' /results/verify.log

# --- 2. 7-Zip x64 installer (silent) + installed 64-bit 7z.exe ---
t0; wine $APPS/7z2606-x64.exe /S > /results/7z-install.log 2>&1; rc=$?; wineserver -w; t1 "7z2606-x64 silent install rc=$rc"
SZ="$WINEPREFIX/drive_c/Program Files/7-Zip/7z.exe"
if [ -f "$SZ" ]; then
  echo "WCOS-WINE: installed: $(ls "$WINEPREFIX/drive_c/Program Files/7-Zip" | tr '\n' ' ')"
  t0; wine "$SZ" t 'Z:\tmp\7ztest\test.7z' > /results/7z-test.log 2>&1; rc=$?; t1 "7z.exe (x64) archive test rc=$rc"
  grep -E "Everything is Ok|Files:|Size:" /results/7z-test.log | sed 's/^/  | /'
else
  echo "WCOS-WINE: installed 7z.exe not found"
fi

# --- 3. Wine's own Win32 programs ---
t0; out=$(wine cmd /c ver 2>&1 | tr -d '\r' | grep -v '^$'); t1 "cmd /c ver -> $out"
t0; wine reg add 'HKCU\Software\WCOS' /v Hello /d World /f >/dev/null 2>&1
out=$(wine reg query 'HKCU\Software\WCOS' /v Hello 2>&1 | tr -d '\r' | grep Hello); t1 "reg query -> $out"

# --- 4. GUI: notepad + winemine under Xvfb, screenshots ---
if command -v Xvfb >/dev/null; then
  Xvfb :1 -screen 0 1024x768x24 -nolisten tcp >/results/xvfb.log 2>&1 &
  sleep 3
  export DISPLAY=:1
  printf 'Hello from Notepad under Wine on the WCOS kernel.\r\nThis file was opened by notepad.exe.\r\n' > /tmp/hello.txt
  t0; wine notepad 'Z:\tmp\hello.txt' >/results/notepad.log 2>&1 &
  for i in $(seq 1 120); do xwininfo -root -tree 2>/dev/null | grep -qi 'hello.txt' && break; sleep 2; done
  t1 "notepad window $(xwininfo -root -tree 2>/dev/null | grep -i -o '"hello.txt[^"]*"' | head -1)"
  sleep 5
  xwd -root -silent | xwdtopnm 2>/dev/null | pnmtopng > /results/notepad.png 2>/dev/null && echo "WCOS-WINE: screenshot notepad.png $(stat -c %s /results/notepad.png) bytes"
  t0; wine winemine >/results/winemine.log 2>&1 &
  for i in $(seq 1 90); do xwininfo -root -tree 2>/dev/null | grep -qi 'mine' && break; sleep 2; done
  t1 "winemine window $(xwininfo -root -tree 2>/dev/null | grep -i -o '"[^"]*Mine[^"]*"' | head -1)"
  sleep 5
  xwd -root -silent | xwdtopnm 2>/dev/null | pnmtopng > /results/desktop.png 2>/dev/null && echo "WCOS-WINE: screenshot desktop.png $(stat -c %s /results/desktop.png) bytes"
  wineserver -k
fi
echo "WCOS-WINE: done"
