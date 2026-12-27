#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Local mirror of .github/workflows/ci.yml (no Docker/act on the reference box).
#
#   testing/ci_local.sh [--job build-test|change-gate|tsan|fuzz|boot|all] [--base REF] [--allow-qemu]
#                       [--rebuild-kernel] [--keep-worktree]
#
# Runs the workflow's jobs from a throw-away git worktree of HEAD, so uncommitted edits by other
# people or bots on the shared box neither leak into nor break the result (and they are NOT tested:
# the summary says how many uncommitted files were left out). Nothing is installed: missing tools
# make a job SKIP. Output (git-ignored): testing/results/ci-local/<id>/
#   build-test.log  boot.log  smoke-results/  ci-local-summary.json
#
# Jobs (see ci.yml):
#   build-test  make test; smoke.py --tags compat   (no `make fixtures`: committed .exe stay pinned)
#   change-gate make test-ci; testing/ci/check_change_ships_test.py --base REF (default REF: merge-base
#               with origin/main if it exists, else HEAD~1); needs git + python3
#   tsan        make tsan (testing/ci/tsan.sh); SKIPs when no TSan-capable compiler is installed
#   fuzz        testing/ci/fuzz.sh ${FUZZ_SECONDS:-10} (libFuzzer, fails on crash/leak/timeout artifacts);
#               SKIPs when clang is missing
#   boot        [make kernel, only with --rebuild-kernel]; kernel/boot/boot-test.sh <bzImage-wcos>
# The boot job starts QEMU, so it is guarded: it reports SKIP (never PASS) unless --allow-qemu is
# given AND no QEMU/kernel build is running AND docs/WORKBOARD.md announces no rebuild.
#
# Exit: 0 all selected jobs passed | 1 a job failed | 2 usage / environment error | 3 incomplete
# (nothing failed but at least one job was skipped, so the result is NOT a full pass).
set -euo pipefail
IFS=$'\n\t'
umask 077

_scrub_pii() {
  local _sed="" _s="" _r=""
  if command -v sed >/dev/null 2>&1; then _sed="$(command -v sed)"
  elif [ -x /usr/bin/sed ]; then _sed=/usr/bin/sed
  elif [ -x /bin/sed ]; then _sed=/bin/sed
  fi
  if [ -n "$_sed" ]; then
    _s='(/|\\|%2[Ff]|%5[Cc]|%252[Ff]|%255[Cc]|%25252[Ff]|%25255[Cc]|%[Uu]002[Ff]|%[Uu]005[Cc]|&#0*47;|&#0*92;|&#[Xx]0*2[Ff];|&#[Xx]0*5[Cc];|&sol;|&bsol;)'
    _r='([Rr]|%72|%52|%2572|%2552|%252572|%252552)[Oo][Oo][Tt]'
    printf '%s' "$*" | "$_sed" -E \
      -e "s~[A-Za-z]:${_s}+Users${_s}+[^/\\[:space:]\"'):%&]+~/<user-dir>~gI" \
      -e "s~${_s}(home|Users|run${_s}media|media|mnt)${_s}[^/\\[:space:]\"'):%&]+~/<user-dir>~gI" \
      -e "s~${_s}${_r}${_s}[^[:space:]\"'):]+~/<user-dir>~g" \
      -e "s~${_s}${_r}([^A-Za-z0-9_-]|\$)~/<user-dir>\\3~g"
  else
    printf '%s' "$*"
  fi
}

_die_usage() {
  echo "ci-local: $(_scrub_pii "$1")" >&2
  exit 2
}

JOB=all; ALLOW_QEMU=0; REBUILD=0; KEEP=0; BASE=""; BASE_SET=0
usage() { sed -n '2,23p' "$0" | sed 's/^# \{0,1\}//'; }
while [ $# -gt 0 ]; do
  case "$1" in
    --job) [ $# -ge 2 ] || _die_usage "--job needs a value"; JOB=$2; shift ;;
    --job=*) JOB=${1#--job=} ;;
    --base) [ $# -ge 2 ] || _die_usage "--base needs a value"; BASE=$2; BASE_SET=1; shift ;;
    --base=*) BASE=${1#--base=}; BASE_SET=1 ;;
    --allow-qemu) ALLOW_QEMU=1 ;;
    --rebuild-kernel) REBUILD=1 ;;
    --keep-worktree) KEEP=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ci-local: unknown argument: $(_scrub_pii "$1")" >&2; usage >&2; exit 2 ;;
  esac
  shift
done
case "$JOB" in build-test|change-gate|tsan|fuzz|boot|all) ;; *) _die_usage "--job must be build-test, change-gate, tsan, fuzz, boot or all (got '$JOB')" ;; esac

_reject_readonly_dir() {
  local label="$1" dir="$2" ro_rc=0 mode=""
  while [ ! -e "$dir" ] && [ ! -L "$dir" ]; do
    local parent; parent="$(dirname -- "$dir")"
    [ "$parent" = "$dir" ] && break
    dir="$parent"
  done
  if [ ! -d "$dir" ]; then
    _die_usage "$label directory does not exist: $dir"
  fi
  mode="$(stat -c '%a' -- "$dir" 2>/dev/null || echo 700)"
  if (( (8#$mode & 0222) == 0 )); then
    _die_usage "$label directory is read-only: $dir"
  fi
  if [ ! -w "$dir" ]; then
    _die_usage "$label directory is not writable (read-only): $dir"
  fi
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$dir" <<'RO_PY' || ro_rc=$?
import os, stat, sys
d = sys.argv[1]
try:
    st = os.lstat(d)
    if not stat.S_ISDIR(st.st_mode):
        sys.exit(2)
    if (stat.S_IMODE(st.st_mode) & 0o222) == 0:
        sys.exit(3)
    vfs = os.statvfs(d)
    flag = getattr(vfs, "f_flag", None)
    if isinstance(flag, int) and hasattr(os, "ST_RDONLY") and (flag & os.ST_RDONLY):
        sys.exit(4)
except OSError:
    sys.exit(5)
RO_PY
    if [ "$ro_rc" -ne 0 ]; then
      _die_usage "$label directory is read-only or inaccessible: $dir"
    fi
  fi
}

_ci_reject_unsafe_path() {
  local label="$1" p="$2" cur=""
  if [ -z "$p" ] || [ -z "${p//[[:space:]]/}" ]; then
    _die_usage "$label must not be empty"
  fi
  local norm="${p//\\//}"
  case "$norm" in
    ..|../*|*/..|*/../*) _die_usage "$label refuses parent traversal: $p" ;;
  esac
  local collapsed="$norm"
  while [[ "$collapsed" == //* ]]; do collapsed="/${collapsed#//}"; done
  case "$p" in
    *[[:cntrl:]]*) _die_usage "$label contains control characters" ;;
    ..|../*|*/..|*/../*) _die_usage "$label refuses parent traversal: $p" ;;
  esac
  case "$collapsed" in
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*) _die_usage "$label refuses system path: $p" ;;
  esac
  if [ -L "$p" ] || [ -p "$p" ] || [ -S "$p" ] || [ -b "$p" ] || [ -c "$p" ]; then
    _die_usage "$label refuses symlink or special file: $p"
  fi
  cur="$p"
  while [ "$cur" != "/" ] && [ "$cur" != "." ] && [ -n "$cur" ]; do
    if [ -L "$cur" ] || [ -p "$cur" ] || [ -S "$cur" ] || [ -b "$cur" ] || [ -c "$cur" ]; then
      _die_usage "$label refuses symlinked or special ancestor: $cur"
    fi
    cur="$(dirname "$cur")"
  done
}

if [ "$BASE_SET" -eq 1 ]; then
  if [ -z "$BASE" ] || [ "${#BASE}" -gt 256 ]; then
    echo "ci-local: invalid --base ref" >&2; exit 2
  fi
  case "$BASE" in
    -*|*[[:cntrl:]]*|*[[:space:]]*|*../*|*/..*)
      _die_usage "unsafe --base ref: $BASE" ;;
  esac
fi

if [ "${FUZZ_SECONDS+x}" = "x" ]; then
  case "$FUZZ_SECONDS" in
    ""|*[!0-9]*) echo "ci-local: FUZZ_SECONDS must be a positive integer (1..3600)" >&2; exit 2 ;;
  esac
  if [ "$FUZZ_SECONDS" -lt 1 ] || [ "$FUZZ_SECONDS" -gt 3600 ]; then
    echo "ci-local: FUZZ_SECONDS out of range (1..3600): $FUZZ_SECONDS" >&2; exit 2
  fi
fi

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(git -C "$HERE" rev-parse --show-toplevel)" || { echo "ci-local: not inside a git repo" >&2; exit 2; }
_ci_reject_unsafe_path "repo" "$REPO"
if [ -n "${TMPDIR:-}" ]; then
  _ci_reject_unsafe_path "TMPDIR" "$TMPDIR"
  _reject_readonly_dir "TMPDIR" "$TMPDIR"
fi
RESULTS_BASE="${CI_LOCAL_RESULTS_DIR:-$REPO/testing/results/ci-local}"
_ci_reject_unsafe_path "results dir" "$RESULTS_BASE"
if [ -e "$RESULTS_BASE" ]; then
  _reject_readonly_dir "results dir" "$RESULTS_BASE"
else
  _reject_readonly_dir "results parent" "$(dirname -- "$RESULTS_BASE")"
fi
ID="$(date +%Y%m%d-%H%M%S)-$(printf '%04x' $RANDOM)"
OUT="$RESULTS_BASE/$ID"
_ci_reject_unsafe_path "out" "$OUT"
WT="$OUT/worktree"
mkdir -p "$RESULTS_BASE"
mkdir "$OUT" || _die_usage "cannot create $OUT" 
if ! git -C "$REPO" check-ignore -q "$OUT/x"; then
  echo "ci-local: $OUT is not git-ignored; refusing to write results there" >&2; rmdir "$OUT"; exit 2
fi
STEPS="$OUT/steps.tsv"; JOBS="$OUT/jobs.tsv"; : > "$STEPS"; : > "$JOBS"
STARTED="$(date -Iseconds)"
SHA="$(git -C "$REPO" rev-parse HEAD)"
UNTESTED="$(git -C "$REPO" status --porcelain | wc -l)"

cleanup() {
  local rc=$?
  if [ "$KEEP" -eq 0 ] && [ -e "$WT" ]; then
    if [ -L "$WT/kernel/boot/work" ]; then rm -f "$WT/kernel/boot/work"; fi   # never follow it into the shared tree
    git -C "$REPO" worktree remove --force "$WT" >/dev/null 2>&1 || rm -rf --one-file-system "$WT"
    git -C "$REPO" worktree prune
  fi
  return $rc
}
trap cleanup EXIT
trap 'echo "ci-local: interrupted" >&2; exit 130' INT TERM

echo "ci-local: run $ID, HEAD $(git -C "$REPO" rev-parse --short HEAD), $UNTESTED uncommitted path(s) in the main tree are NOT tested"
git -C "$REPO" worktree add --detach "$WT" HEAD >/dev/null 2>&1 || { echo "ci-local: git worktree add failed" >&2; exit 2; }

LOG=/dev/null
record_job() {  # name status seconds reason   (a skip reason is also written to the job log)
  printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" >> "$JOBS"
  [ "$2" = skip ] && echo "SKIP: $4" >> "$LOG"
  return 0
}
missing_cmds() { local m=() c; for c in "$@"; do command -v "$c" >/dev/null 2>&1 || m+=("$c"); done; echo "${m[*]:-}"; }
run_step() {  # run_step <job> <step name> <timeout s> <cmd...>   (runs in the worktree, appends to $LOG)
  local job=$1 name=$2 limit=$3 s=$SECONDS rc; shift 3
  echo "=== [$job] $name :: $*" | tee -a "$LOG"
  ( cd "$WT" && timeout -k 10 "$limit" "$@" ) 2>&1 | tee -a "$LOG"; rc=${PIPESTATUS[0]}
  echo "=== [$job] $name -> exit $rc ($((SECONDS - s))s)" | tee -a "$LOG"
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$job" "$name" "$([ "$rc" -eq 0 ] && echo pass || echo fail)" "$((SECONDS - s))" "$rc" "$*" >> "$STEPS"
  return "$rc"
}

job_build_test() {
  local j=build-test t0=$SECONDS m; LOG="$OUT/build-test.log"; : > "$LOG"
  m="$(missing_cmds git make gcc python3 x86_64-w64-mingw32-gcc i686-w64-mingw32-gcc)"
  if [ -n "$m" ]; then
    record_job $j skip 0 "missing dependencies: $m (nothing was installed; see tools/install-deps.sh)"; return; fi
  run_step $j "unit + ASan + CLI tests" 900 make test \
    || { record_job $j fail $((SECONDS - t0)) "step 'make test' failed"; return; }
  local rc=0
  run_step $j "compat smoke tests" 900 python3 testing/smoke/smoke.py --tags compat || rc=$?
  if [ -d "$WT/testing/results" ]; then cp -a "$WT/testing/results" "$OUT/smoke-results"; fi   # the 'upload-artifact' step
  if [ $rc -ne 0 ]; then record_job $j fail $((SECONDS - t0)) "step 'compat smoke tests' failed"; return; fi
  record_job $j pass $((SECONDS - t0)) ""
}

job_change_gate() {
  local j=change-gate t0=$SECONDS m; LOG="$OUT/change-gate.log"; : > "$LOG"
  m="$(missing_cmds git make python3)"
  [ -z "$m" ] || { record_job $j skip 0 "missing dependencies: $m"; return; }
  run_step $j "unit tests of the gate" 300 make test-ci \
    || { record_job $j fail $((SECONDS - t0)) "step 'make test-ci' failed"; return; }
  run_step $j "every change ships a test" 300 python3 testing/ci/check_change_ships_test.py --base "$BASE" \
    || { record_job $j fail $((SECONDS - t0)) "step 'every change ships a test' failed (see $LOG)"; return; }
  record_job $j pass $((SECONDS - t0)) ""
}

job_tsan() {
  local j=tsan t0=$SECONDS m; LOG="$OUT/tsan.log"; : > "$LOG"
  m="$(missing_cmds make bash)"
  [ -z "$m" ] || { record_job $j skip 0 "missing dependencies: $m"; return; }
  local rc=0
  ( cd "$WT" && testing/ci/tsan.sh --probe ) >> "$LOG" 2>&1 || rc=$?
  [ "$rc" -ne 77 ] || { record_job $j skip 0 "no compiler with a working -fsanitize=thread (nothing was installed; apt install clang)"; return; }
  run_step $j "ThreadSanitizer job" 900 make tsan \
    || { record_job $j fail $((SECONDS - t0)) "step 'make tsan' failed"; return; }
  record_job $j pass $((SECONDS - t0)) ""
}

job_fuzz() {
  local j=fuzz t0=$SECONDS m secs="${FUZZ_SECONDS:-10}"; LOG="$OUT/fuzz.log"; : > "$LOG"
  m="$(missing_cmds make bash clang)"
  [ -z "$m" ] || { record_job $j skip 0 "missing dependencies: $m (nothing was installed; apt install clang libclang-rt-19-dev)"; return; }
  local rc=0
  run_step $j "libFuzzer, ${secs} s" $((secs + 300)) env FUZZ_ARTIFACT_DIR="$OUT/fuzz-artifacts" testing/ci/fuzz.sh "$secs" || rc=$?
  [ "$rc" -ne 77 ] || { record_job $j skip 0 "clang not usable for libFuzzer"; return; }
  [ "$rc" -eq 0 ] || { record_job $j fail $((SECONDS - t0)) "step 'libFuzzer' failed (exit $rc; artifacts in $OUT/fuzz-artifacts)"; return; }
  record_job $j pass $((SECONDS - t0)) ""
}

boot_guard() {  # prints the reason to skip, or nothing when it is safe to boot
  local pids row cwd p
  [ "$ALLOW_QEMU" -eq 1 ] || { echo "QEMU not allowed: pass --allow-qemu to run the boot job"; return; }
  pids="$(pgrep -x 'qemu-system.*' | tr '\n' ' ')"; pids="$(echo $pids)"
  [ -z "$pids" ] || { echo "a QEMU is already running (pid $pids); not starting another"; return; }
  if pgrep -f 'kernel/boot/build-kernel\.sh' >/dev/null; then echo "a kernel build is running (build-kernel.sh)"; return; fi
  for p in $(pgrep -x make); do
    cwd="$(readlink "/proc/$p/cwd" 2>/dev/null)"
    case "$cwd" in */kernel/boot/work/linux-*) echo "a kernel build is running (make in $cwd, pid $p)"; return ;; esac
  done
  row="$(grep -E '^\|' "$REPO/docs/WORKBOARD.md" 2>/dev/null | grep -viE '^\| *(Owner|-)' | grep -v '^| *Testing' \
         | grep -iE 'rebuild|kernel build|make kernel|build-kernel' | head -1 | cut -c1-140)"
  [ -z "$row" ] || { echo "WORKBOARD announces a rebuild: $row"; return; }
}

job_boot() {
  local j=boot t0=$SECONDS m why K; LOG="$OUT/boot.log"; : > "$LOG"
  if [ "$JOB" = all ] && ! grep -q '^build-test	pass' "$JOBS"; then
    record_job $j skip 0 "needs build-test, which did not pass"; return; fi
  why="$(boot_guard)"
  [ -z "$why" ] || { record_job $j skip 0 "$why"; return; }
  m="$(missing_cmds qemu-system-x86_64 busybox cpio xz)"
  [ "$REBUILD" -eq 0 ] || m="$m $(missing_cmds make gcc flex bison bc curl)"
  m="$(echo $m)"
  [ -z "$m" ] || { record_job $j skip 0 "missing dependencies: $m (nothing was installed; see tools/install-deps.sh)"; return; }
  if [ "$REBUILD" -eq 1 ]; then
    # Clean worktree = cold CI cache: build in the worktree (slow, large; removed afterwards).
    mkdir -p "$WT/kernel/boot/work"
    V=""; [ -f "$REPO/kernel/boot/work/VERSION" ] && [ ! -L "$REPO/kernel/boot/work/VERSION" ] && [ -r "$REPO/kernel/boot/work/VERSION" ] && V="$(head -c 128 "$REPO/kernel/boot/work/VERSION")"
    [ -n "$V" ] && [ -f "$REPO/kernel/boot/work/linux-$V.tar.xz" ] && ln -s "$REPO/kernel/boot/work/linux-$V.tar.xz" "$WT/kernel/boot/work/linux-$V.tar.xz"
    run_step "$j" "build WCOS kernel" 3000 kernel/boot/build-kernel.sh ${V:+"$V"} \
      || { record_job $j fail $((SECONDS - t0)) "step 'build WCOS kernel' failed"; return; }
  else
    # Stand-in for the actions/cache hit: reuse the already-built images of the main tree.
    [ -e "$REPO/kernel/boot/work/bzImage-wcos" ] \
      || { record_job $j skip 0 "no kernel/boot/work/bzImage-wcos to reuse; pass --rebuild-kernel"; return; }
    rm -rf "$WT/kernel/boot/work"; ln -s "$REPO/kernel/boot/work" "$WT/kernel/boot/work"
  fi
  K=kernel/boot/work/bzImage-wcos
  run_step "$j" "QEMU boot smoke test" 900 kernel/boot/boot-test.sh "$K" \
    || { record_job $j fail $((SECONDS - t0)) "step 'QEMU boot smoke test' failed"; return; }
  record_job $j pass $((SECONDS - t0)) ""
}

case "$JOB" in
  build-test) job_build_test ;;
  change-gate) job_change_gate ;;
  tsan) job_tsan ;;
  fuzz) job_fuzz ;;
  boot) job_boot ;;
  all) job_build_test; job_change_gate; job_tsan; job_fuzz; job_boot ;;
esac

# ---- summary ---------------------------------------------------------------------------------
FIN="$(date -Iseconds)"
OUT="$OUT" ID="$ID" SHA="$SHA" UNTESTED="$UNTESTED" STARTED="$STARTED" FIN="$FIN" JOBSEL="$JOB" \
ALLOW_QEMU="$ALLOW_QEMU" REBUILD="$REBUILD" BASE="$BASE" python3 - <<'PY'
import json, os, socket, pathlib
out = pathlib.Path(os.environ["OUT"])
def rows(p):
    f = out / p
    return [l.rstrip("\n").split("\t") for l in f.read_text().splitlines() if l] if f.exists() else []
steps = [{"job": r[0], "step": r[1], "status": r[2], "seconds": int(r[3]), "exit": int(r[4]), "cmd": r[5]} for r in rows("steps.tsv")]
jobs = []
for name, status, secs, reason in rows("jobs.tsv"):
    jobs.append({"name": name, "status": status, "seconds": int(secs), "reason": reason,
                 "log": f"{name}.log" if (out / f"{name}.log").exists() else None,
                 "steps": [s for s in steps if s["job"] == name]})
st = [j["status"] for j in jobs]
overall = "fail" if "fail" in st else ("incomplete" if "skip" in st or not st else "pass")
def read(p):
    f = out / p
    return dict(reversed(l.split(None, 1)) for l in f.read_text().splitlines() if l) if f.exists() else None
before, after = read("fixtures.before"), read("fixtures.after")
summary = {"id": os.environ["ID"], "git_full": os.environ["SHA"], "tested": "clean git worktree of HEAD",
           "uncommitted_paths_not_tested": int(os.environ["UNTESTED"]), "host": socket.gethostname(),
           "started": os.environ["STARTED"], "finished": os.environ["FIN"],
           "args": {"job": os.environ["JOBSEL"], "base": os.environ.get("BASE") or None, "allow_qemu": os.environ["ALLOW_QEMU"] == "1",
                    "rebuild_kernel": os.environ["REBUILD"] == "1"},
           "overall": overall, "jobs": jobs,
           "fixtures_rebuilt_bit_identical": (before == after) if before and after else None}
import secrets, stat
summary_path = out / "ci-local-summary.json"
tmp_path = out / f".ci-local-summary-{os.getpid()}-{secrets.token_hex(8)}.tmp"
flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0)
fd = os.open(str(tmp_path), flags, 0o600)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(summary, indent=2, allow_nan=False) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp_path, summary_path)
except Exception:
    try:
        os.unlink(tmp_path)
    except OSError:
        pass
    raise
for j in jobs:
    why = f" - {j['reason']}" if j["reason"] else ""
    print(f"ci-local: {j['name']:<10} {j['status'].upper():<5} {j['seconds']}s{why}")
note = {"pass": "all selected jobs passed", "fail": "a job failed",
        "incomplete": "NOT a full pass: at least one job was skipped"}[overall]
print(f"ci-local: overall {overall.upper()} ({note})")
print(f"ci-local: summary -> {(out / 'ci-local-summary.json')}")
PY
OVERALL="$(python3 -c "import json,os,stat,sys; fd=os.open(sys.argv[1], os.O_RDONLY|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)|getattr(os,'O_CLOEXEC',0)|getattr(os,'O_NOCTTY',0)); st=os.fstat(fd); assert stat.S_ISREG(st.st_mode) and st.st_size <= 1048576; raw=os.fdopen(fd,'r',encoding='utf-8').read(1048576); print(json.loads(raw)['overall'])" "$OUT/ci-local-summary.json")"
rm -f "$OUT/steps.tsv" "$OUT/jobs.tsv" "$OUT/fixtures.before" "$OUT/fixtures.after"
case "$OVERALL" in pass) exit 0 ;; fail) exit 1 ;; *) exit 3 ;; esac
