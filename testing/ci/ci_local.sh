#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# ci-local: run every .github/workflows/ci.yml job inside the CI parity image at ONE exact commit.
# See testing/ci/README.md. Coordinator gates each public push on "ci-local: PASS <commit>" for that commit.
#
#   testing/ci/ci_local.sh                      = 'make ci-local': 'local HEAD' if podman/docker exists,
#                                                 otherwise print the test-mini-PC route and exit 2
#   testing/ci/ci_local.sh local [REV] [run options]
#       clone REV (default HEAD) into testing/results/ci-local/<sha12>/src and 'run' there
#   testing/ci/ci_local.sh bundle [REV]
#       write testing/results/ci-local/<sha12>/wcos-<sha12>.bundle for the test mini PC queue
#   testing/ci/ci_local.sh pc-job --bundle FILE --sha SHA [--stage DIR] [--jobs-dir DIR] [run options]
#       on the test mini PC (WSL Debian, normal user or root): clone the bundle into
#       ${WCOS_JOBS_DIR:-$HOME/wcos-jobs}/testing-<sha12>, check out SHA, 'run', and write
#       <stage>/ci-local-<sha12>-results.tar.gz
#   testing/ci/ci_local.sh fetch RESULTS.tar.gz
#       on the box: unpack into testing/results/ci-local/<sha12>/ and print the result
#   testing/ci/ci_local.sh run [--engine podman|docker] [--jobs a,b] [--base REF] [--out DIR]
#                              [--kernel-cache DIR] [--fuzz-seconds N] [--keep]
#       in a CLEAN checkout: build the image from testing/ci/container/Dockerfile, then give each job
#       a fresh clone of HEAD (like a fresh GitHub checkout) and run testing/ci/container/run-job.sh in it.
#
# Jobs (default all, ci.yml order): build-test boot change-gate fuzz tsan rust
# --base: change-gate base commit (CI uses the previous public head on push). Default HEAD~1.
# Output: per-job logs, steps.tsv, versions.txt, image.txt, summary.json and summary.txt, ending with
#   ci-local: PASS <sha>     or     ci-local: FAIL <sha> (<failed jobs>)
# Exit: 0 PASS | 1 FAIL | 2 usage/environment error
set -euo pipefail
IFS=$'\n\t'
umask 077
ALL_JOBS="build-test boot change-gate fuzz tsan rust"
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
die() { echo "ci-local: $(_scrub_pii "$*")" >&2; exit 2; }
_reject_readonly_dir() {
  local label="$1" cur="$2" mode="" ro_rc=0
  while [ ! -e "$cur" ] && [ ! -L "$cur" ]; do
    local parent="${cur%/*}"
    [ "$parent" = "$cur" ] && break
    cur="${parent:-/}"
  done
  [ ! -L "$cur" ] && [ -d "$cur" ] || die "$label: parent is not a directory or is a symlink ($cur)"
  mode="$(stat -c '%a' -- "$cur" 2>/dev/null || echo 700)"
  if (( (8#$mode & 8#222) == 0 )) || [ ! -w "$cur" ]; then
    die "$label: directory is read-only / not writable ($cur)"
  fi
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$cur" <<'RO_PY' || ro_rc=$?
import os, stat, sys
d = sys.argv[1]
try:
    st = os.lstat(d)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        sys.exit(2)
    if (stat.S_IMODE(st.st_mode) & 0o222) == 0:
        sys.exit(3)
    vfs = os.statvfs(d)
    fl = getattr(vfs, "f_flag", None)
    if isinstance(fl, int) and hasattr(os, "ST_RDONLY") and (fl & os.ST_RDONLY):
        sys.exit(4)
except OSError:
    sys.exit(5)
RO_PY
    if [ "$ro_rc" -ne 0 ]; then
      die "$label: directory is read-only or inaccessible ($cur)"
    fi
  fi
}
engine_detect() { local e; for e in podman docker; do command -v "$e" >/dev/null 2>&1 && { echo "$e"; return 0; }; done; return 1; }

_reject_unsafe_path() {
  local label="$1" p="$2"
  [ -n "$p" ] && [ -n "${p//[[:space:]]/}" ] || die "$label: empty path"
  case "$p" in
    *[[:cntrl:]]*) die "$label: control character in path" ;;
  esac
  local norm="${p//\\//}"
  local collapsed="$norm"
  while [[ "$collapsed" == //* ]]; do collapsed="/${collapsed#//}"; done
  case "/$norm/" in
    */../*) die "$label: parent traversal ('..') is forbidden" ;;
  esac
  case "$collapsed" in
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*) die "$label: virtual filesystem path is forbidden" ;;
  esac
  case "/$p/" in
    */../*) die "$label: parent traversal ('..') is forbidden" ;;
  esac
  case "$p" in
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*) die "$label: virtual filesystem path is forbidden" ;;
  esac
  local real_p=""
  if command -v realpath >/dev/null 2>&1; then
    real_p="$(realpath -m -- "$p" 2>/dev/null || true)"
    case "$real_p" in
      /dev|/dev/*|/proc|/proc/*|/sys|/sys/*) die "$label: resolved virtual filesystem path is forbidden" ;;
    esac
  fi
  if [ -L "$p" ]; then
    die "$label: symlink is forbidden"
  fi
  if [ -p "$p" ] || [ -S "$p" ] || [ -b "$p" ] || [ -c "$p" ]; then
    die "$label: special file is forbidden"
  fi
  local cur="$p"
  case "$cur" in
    /*) ;;
    *) cur="$PWD/$cur" ;;
  esac
  local anc="$cur"
  while :; do
    anc="$(dirname -- "$anc")"
    [ "$anc" = "/" ] || [ "$anc" = "." ] && break
    if [ -p "$anc" ] || [ -S "$anc" ] || [ -b "$anc" ] || [ -c "$anc" ]; then
      die "$label: special file ancestor is forbidden ($anc)"
    fi
    if [ -e "$anc" ] && [ ! -d "$anc" ]; then
      die "$label: non-directory ancestor is forbidden ($anc)"
    fi
    if [ -L "$anc" ]; then
      case "$anc" in
        /bin|/sbin|/lib|/lib64) ;;
        *) die "$label: symlinked ancestor is forbidden ($anc)" ;;
      esac
    fi
  done
}

_validate_ref() {
  local label="$1" val="$2"
  [ -n "$val" ] || die "$label: empty revision"
  case "$val" in
    -*) die "$label: revision must not start with '-'" ;;
    *[[:cntrl:]]*|*[[:space:]]*) die "$label: invalid characters in revision" ;;
  esac
}

# User options for the job container, one per line.
# Root host: the Dockerfile 'ci' user (1001:1001), unprivileged like the runner; the checkout is chowned to it.
# Non-root host: --user <uid>:<gid> so the job runs as the host user. With rootless podman that uid would
# otherwise be mapped to a subordinate uid, and container uid 0 (the host user, owner of the bind-mounted
# checkout) would not be the process uid, so the job could not write to its checkout. --userns=keep-id maps
# the host user to the same uid inside the container, so the process is uid=<host uid> (non-root) and owns
# the checkout. docker has no --userns=keep-id, and root podman needs no mapping, so both stay unchanged.
# HOME=/tmp is writable by any uid; run-job.sh also falls back to a temp HOME if HOME is not writable.
container_user_opts() {
  local engine="$1" uid="$2" gid="$3"
  [[ "$uid" =~ ^[0-9]+$ ]] && [[ "$gid" =~ ^[0-9]+$ ]] || die "container_user_opts: invalid uid/gid"
  if [ "$uid" -eq 0 ]; then
    printf '%s\n' --user 1001:1001 -e HOME=/home/ci
    return 0
  fi
  if [ "$(basename "$engine")" = podman ]; then printf '%s\n' --userns=keep-id; fi
  printf '%s\n' --user "$uid:$gid" -e HOME=/tmp
}

cmd_run() {
  local ENGINE="" JOBS="$ALL_JOBS" BASE="" OUT="" KCACHE="" FUZZ=60 KEEP=0
  while [ $# -gt 0 ]; do case "$1" in
    --engine) [ $# -ge 2 ] || die "run: --engine requires a value"; ENGINE=$2; shift ;;
    --jobs) [ $# -ge 2 ] || die "run: --jobs requires a value"; JOBS="$(echo "$2" | tr ',' ' ')"; shift ;;
    --base) [ $# -ge 2 ] || die "run: --base requires a value"; BASE=$2; shift ;;
    --out) [ $# -ge 2 ] || die "run: --out requires a value"; OUT=$2; shift ;;
    --kernel-cache) [ $# -ge 2 ] || die "run: --kernel-cache requires a value"; KCACHE=$2; shift ;;
    --fuzz-seconds) [ $# -ge 2 ] || die "run: --fuzz-seconds requires a value"; FUZZ=$2; shift ;;
    --keep) KEEP=1 ;;
    *) die "run: unknown argument $1" ;;
  esac; shift; done

  [[ "$FUZZ" =~ ^[0-9]+$ ]] && [ "$FUZZ" -ge 1 ] && [ "$FUZZ" -le 86400 ] || die "run: --fuzz-seconds must be an integer in 1..86400"
  if [ -n "$ENGINE" ]; then
    case "$ENGINE" in
      *[[:cntrl:]]*) die "run: invalid --engine" ;;
    esac
    case "/$ENGINE/" in
      */../*) die "run: --engine traversal forbidden" ;;
    esac
    if [[ "$ENGINE" == */* ]]; then
      _reject_unsafe_path "--engine" "$ENGINE"
      [ ! -e "$ENGINE" ] || [ -f "$ENGINE" ] || die "run: --engine must be a regular file ($ENGINE)"
    fi
    local eb; eb="$(basename -- "$ENGINE")"
    [ "$eb" = "podman" ] || [ "$eb" = "docker" ] || die "run: --engine must be podman or docker (got $ENGINE)"
  fi
  if [ -n "$BASE" ]; then
    _validate_ref "--base" "$BASE"
  fi
  if [ -n "$OUT" ]; then
    _reject_unsafe_path "--out" "$OUT"
    [ ! -e "$OUT" ] || [ -d "$OUT" ] || die "--out: exists and is not a directory"
    _reject_readonly_dir "--out" "$OUT"
  fi
  if [ -n "$KCACHE" ]; then
    _reject_unsafe_path "--kernel-cache" "$KCACHE"
    [ ! -e "$KCACHE" ] || [ -d "$KCACHE" ] || die "--kernel-cache: exists and is not a directory"
    _reject_readonly_dir "--kernel-cache" "$KCACHE"
  fi

  local REPO SHA S12 j
  REPO="$(git rev-parse --show-toplevel)" || die "not in a git repo"
  cd "$REPO" || exit 2
  SHA="$(git rev-parse HEAD)"; S12="${SHA:0:12}"
  [ -z "$(git status --porcelain --untracked-files=no)" ] || die "run: tracked files are modified; run in a clean checkout (use 'local' or 'pc-job')"
  [ -n "$(echo "$JOBS" | tr -d '[:space:]')" ] || die "run: --jobs cannot be empty"
  local _jobs_arr=()
  IFS=' ' read -r -a _jobs_arr <<< "$JOBS"
  for j in "${_jobs_arr[@]}"; do case " $ALL_JOBS " in *" $j "*) ;; *) die "unknown job $j" ;; esac; done
  [ -n "$ENGINE" ] || ENGINE="$(engine_detect)" || die "no podman or docker on this host"
  [ -n "$BASE" ] || BASE="$(git rev-parse HEAD~1 2>/dev/null)" || BASE=""
  [ -z "$BASE" ] || BASE="$(git rev-parse "$BASE^{commit}")" || die "bad --base"
  [ -n "$OUT" ] || OUT="$REPO/testing/results/ci-local/$S12/run-$(date +%Y%m%d-%H%M%S)"
  [ -n "$KCACHE" ] || KCACHE="$(dirname "$OUT")/kernel-cache"
  mkdir -p "$OUT" "$KCACHE" || die "cannot create $OUT"
  chmod 0700 "$OUT"
  OUT="$(cd "$OUT" && pwd)"; KCACHE="$(cd "$KCACHE" && pwd)"
  local W="$OUT/work" T0=$SECONDS IMG="wcos-ci:local" STARTED; STARTED="$(date -Iseconds)"
  local rnd_old=""
  _run_cleanup() {
    if [ -n "$rnd_old" ] && [ -w /proc/sys/vm/mmap_rnd_bits ]; then
      echo "$rnd_old" > /proc/sys/vm/mmap_rnd_bits 2>/dev/null || true
      rnd_old=""
    fi
    if [ "$KEEP" -eq 0 ] && [ -d "$W" ]; then
      rm -rf "$W" 2>/dev/null || true
    fi
  }
  trap _run_cleanup EXIT INT TERM
  : > "$OUT/steps.tsv"; : > "$OUT/jobs.tsv"
  echo "ci-local: commit $SHA, base $BASE, engine $ENGINE, jobs: $JOBS" | tee "$OUT/summary.txt"

  echo "ci-local: building $IMG from testing/ci/container/Dockerfile"
  local fmt=(); [ "$(basename "$ENGINE")" = podman ] && fmt=(--format docker)   # keep the Dockerfile SHELL line
  if ! "$ENGINE" build "${fmt[@]}" -t "$IMG" -f testing/ci/container/Dockerfile testing/ci > "$OUT/image-build.log" 2>&1; then
    tail -30 "$OUT/image-build.log"
    echo "ci-local: FAIL $SHA (image-build)" | tee -a "$OUT/summary.txt"; return 1
  fi
  { echo "engine: $ENGINE $("$ENGINE" --version 2>/dev/null | head -1)"
    echo "image: $IMG"
    echo "image id: $("$ENGINE" image inspect --format '{{.Id}}' "$IMG")"
    echo "dockerfile sha256: $(sha256sum testing/ci/container/Dockerfile | cut -d' ' -f1)"
    echo "requirements-ci.txt sha256: $(sha256sum testing/ci/requirements-ci.txt | cut -d' ' -f1)"; } > "$OUT/image.txt"
  "$ENGINE" run --rm "$IMG" cat /etc/wcos-ci/versions.txt > "$OUT/versions.txt" 2>&1
  cat "$OUT/image.txt"

  local KKEY KDIR
  KKEY="kernel-$(sha256sum kernel/config/wcos.config | cut -c1-16)"; KDIR="$KCACHE/$KKEY"; mkdir -p "$KDIR"
  mkdir -p "$W"
  for j in "${_jobs_arr[@]}"; do
    local d="$W/$j" s=$SECONDS rc extra=() envs=()
    rm -rf "$d"
    if ! git clone -q "$REPO" "$d" || ! git -C "$d" checkout -q --detach "$SHA"; then die "clone for $j failed"; fi
    # Step records go to the results dir, not into the per-job checkout, so the checkout stays clean.
    sf="$OUT/$j.ci-steps.tsv"; : > "$sf"; chmod a+rw "$sf"   # the job may run as another uid (1001)
    envs=(-v "$sf:/tmp/wcos-ci-steps.tsv" -e "WCOS_CI_STEPS=/tmp/wcos-ci-steps.tsv" -e "FUZZ_SECONDS=$FUZZ" -e "BASE=$BASE" -e "PR_BODY=")
    [ "$j" = boot ] && extra=(-v "$KDIR:/work/kernel/boot/work")
    if [ "$j" = tsan ] && [ -w /proc/sys/vm/mmap_rnd_bits ]; then   # ci.yml: sudo sysctl -w vm.mmap_rnd_bits=28
      rnd_old="$(cat /proc/sys/vm/mmap_rnd_bits)"; echo 28 > /proc/sys/vm/mmap_rnd_bits
    fi
    local useropt=()
    mapfile -t useropt < <(container_user_opts "$ENGINE" "$(id -u)" "$(id -g)")
    if [ "$(id -u)" -eq 0 ]; then chown -R 1001:1001 "$d"; [ "$j" = boot ] && chown -R 1001:1001 "$KDIR"; fi
    echo "ci-local: === $j"
    "$ENGINE" run --rm --network host "${useropt[@]}" -v "$d:/work" -w /work "${envs[@]}" "${extra[@]}" "$IMG" \
      rc=0
      testing/ci/container/run-job.sh "$j" > "$OUT/$j.log" 2>&1 || rc=$?
    if [ -n "$rnd_old" ]; then echo "$rnd_old" > /proc/sys/vm/mmap_rnd_bits; rnd_old=""; fi
    cat "$sf" >> "$OUT/steps.tsv"
    local failed; failed="$(awk -F'\t' '$3!=0{print $2; exit}' "$sf")"
    [ "$rc" -eq 0 ] || [ -n "$failed" ] || failed="job exited $rc"
    printf '%s\t%s\t%s\t%s\n' "$j" "$([ "$rc" -eq 0 ] && echo pass || echo fail)" "$((SECONDS - s))" "$failed" >> "$OUT/jobs.tsv"
    # the upload-artifact steps
    [ "$j" = build-test ] && [ -d "$d/testing/results" ] && cp -a "$d/testing/results" "$OUT/smoke-results"
    if [ "$j" = fuzz ] && [ "$rc" -ne 0 ]; then mkdir -p "$OUT/fuzz-artifacts"
      cp -a "$d"/testing/results/fuzz "$d"/compat/peloader/crash-* "$d"/compat/peloader/leak-* "$d"/compat/peloader/timeout-* "$OUT/fuzz-artifacts/" 2>/dev/null; fi
    tail -3 "$OUT/$j.log"
    [ "$KEEP" -eq 1 ] || rm -rf "$d"
  done
  [ "$KEEP" -eq 1 ] || rmdir "$W" 2>/dev/null

  OUT="$OUT" SHA="$SHA" BASE="$BASE" STARTED="$STARTED" SECS=$((SECONDS - T0)) python3 - <<'PY'
import json, os, pathlib, tempfile
out = pathlib.Path(os.environ["OUT"])
rows = lambda n: [l.split("\t") for l in (out / n).read_text().splitlines() if l]
steps = rows("steps.tsv")
jobs = [{"job": j, "status": st, "seconds": int(s), "failed_step": f or None, "log": f"{j}.log",
         "steps": [{"step": r[1], "exit": int(r[2]), "seconds": int(r[3])} for r in steps if r[0] == j]}
        for j, st, s, f in rows("jobs.tsv")]
img = dict(l.split(": ", 1) for l in (out / "image.txt").read_text().splitlines() if ": " in l)
failed = [j["job"] for j in jobs if j["status"] != "pass"]
sha = os.environ["SHA"]
res = {"commit": sha, "base": os.environ["BASE"] or None, "overall": "fail" if failed else "pass",
       "failed_jobs": failed, "image": img, "started": os.environ["STARTED"],
       "seconds": int(os.environ["SECS"]), "jobs": jobs}
payload = (json.dumps(res, indent=2, allow_nan=False) + "\n").encode("utf-8")
fd, tmp = tempfile.mkstemp(prefix=".summary.json.", dir=str(out))
try:
    try:
        os.fchmod(fd, 0o600)
    except OSError as _fc_err:
        if _fc_err.errno not in (1, 95, 22):
            raise
    with os.fdopen(fd, "wb") as fh:
        fh.write(payload)
    os.replace(tmp, out / "summary.json")
except BaseException:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    raise
lines = [f"ci-local: {j['job']:<11} {j['status'].upper():<4} {j['seconds']:>5}s"
         + (f"  failed step: {j['failed_step']}" if j["failed_step"] else "") for j in jobs]
lines.append(f"ci-local: image {img.get('image id', '?')}")
lines.append(f"ci-local: PASS {sha}" if not failed else f"ci-local: FAIL {sha} ({', '.join(failed)})")
with open(out / "summary.txt", "a") as f: f.write("\n".join(lines) + "\n")
print("\n".join(lines))
PY
  echo "ci-local: results in $OUT"
  grep -q $'\tfail\t' "$OUT/jobs.tsv" && return 1; return 0
}

resolve() {
  local rev="${1:-HEAD}"
  _validate_ref "revision" "$rev"
  git rev-parse --verify "${rev}^{commit}" 2>/dev/null || die "unknown revision ${rev}"
}

cmd_bundle() {
  [ $# -le 1 ] || die "bundle: unexpected extra arguments"
  local REPO SHA S12 D F REF; REPO="$(git rev-parse --show-toplevel)" || die "not in a git repo"
  SHA="$(resolve "${1:-HEAD}")"; S12="${SHA:0:12}"; D="$REPO/testing/results/ci-local/$S12"; mkdir -p "$D"
  chmod 0700 "$D"
  git -C "$REPO" check-ignore -q "$D/x" || die "$D is not git-ignored"
  F="$D/wcos-$S12.bundle"; REF="refs/ci-local/tmp-$S12-$$"
  _bundle_cleanup() { git -C "$REPO" update-ref -d "$REF" >/dev/null 2>&1 || true; }
  trap _bundle_cleanup EXIT INT TERM
  git -C "$REPO" update-ref "$REF" "$SHA" || die "update-ref failed"
  local rc=0
  git -C "$REPO" bundle create "$F" "$REF" >/dev/null 2>&1 || rc=$?
  git -C "$REPO" update-ref -d "$REF"
  trap - EXIT INT TERM
  [ $rc -eq 0 ] || die "git bundle failed"
  git -C "$REPO" bundle verify "$F" >/dev/null 2>&1 || die "bundle verify failed"
  chmod 0600 "$F"
  echo "ci-local: bundle $F ($(du -h "$F" | cut -f1)) commit $SHA"
  echo "ci-local: on the test mini PC (WSL Debian, after claiming a docs/pc-runner/QUEUE.md row), from a copy of"
  echo "          the bundle and this script in the stage folder:"
  echo "          bash ci_local.sh pc-job --bundle <stage>/wcos-$S12.bundle --sha $SHA --stage <stage> [--base REF]"
}

cmd_pc_job() {
  local BUNDLE="" SHA="" STAGE="" JOBS_DIR="${WCOS_JOBS_DIR:-$HOME/wcos-jobs}" rest=()
  while [ $# -gt 0 ]; do case "$1" in
    --bundle) [ $# -ge 2 ] || die "pc-job: --bundle requires a value"; BUNDLE=$2; shift ;;
    --sha) [ $# -ge 2 ] || die "pc-job: --sha requires a value"; SHA=$2; shift ;;
    --stage) [ $# -ge 2 ] || die "pc-job: --stage requires a value"; STAGE=$2; shift ;;
    --jobs-dir) [ $# -ge 2 ] || die "pc-job: --jobs-dir requires a value"; JOBS_DIR=$2; shift ;;
    *) rest+=("$1") ;;
  esac; shift; done
  if [ -z "$BUNDLE" ] || [ -z "$SHA" ]; then die "pc-job: need --bundle FILE --sha SHA"; fi
  _reject_unsafe_path "--bundle" "$BUNDLE"
  [ -f "$BUNDLE" ] && [ -r "$BUNDLE" ] || die "pc-job: readable --bundle FILE required"
  [[ "$SHA" =~ ^[0-9a-fA-F]{7,40}$ ]] || die "pc-job: --sha must be 7..40 hex chars"
  _reject_unsafe_path "--jobs-dir" "$JOBS_DIR"
  [ ! -e "$JOBS_DIR" ] || [ -d "$JOBS_DIR" ] || die "pc-job: --jobs-dir exists and is not a directory ($JOBS_DIR)"
  _reject_readonly_dir "--jobs-dir" "$JOBS_DIR"
  if [ -n "$STAGE" ]; then
    _reject_unsafe_path "--stage" "$STAGE"
    [ -d "$STAGE" ] || die "pc-job: --stage must be an existing directory"
    _reject_readonly_dir "--stage" "$STAGE"
  fi
  BUNDLE="$(cd "$(dirname "$BUNDLE")" && pwd)/$(basename "$BUNDLE")"
  local S12="${SHA:0:12}" J; J="$JOBS_DIR/testing-$S12"
  mkdir -p "$J"; chmod 0700 "$J"; rm -rf "$J/repo"
  if ! git init -q "$J/repo" || ! git -C "$J/repo" fetch -q "$BUNDLE" '+refs/ci-local/*:refs/ci-local/*'; then
    die "pc-job: fetch from the bundle failed"
  fi
  git -C "$J/repo" checkout -q --detach "$SHA" || die "pc-job: $SHA not in the bundle"
  [ "$(git -C "$J/repo" rev-parse HEAD)" = "$(git -C "$J/repo" rev-parse "$SHA^{commit}")" ] || die "pc-job: HEAD mismatch"
  local OUT rc; OUT="$J/results-$(date +%Y%m%d-%H%M%S)"
  rc=0
  (cd "$J/repo" && bash testing/ci/ci_local.sh run --out "$OUT" --kernel-cache "$JOBS_DIR/ci-local-cache" "${rest[@]}") || rc=$?
  if [ -n "$STAGE" ]; then
    local DST="$STAGE/ci-local-$S12-results.tar.gz"
    [ ! -L "$DST" ] && [ ! -p "$DST" ] && [ ! -d "$DST" ] || die "pc-job: unsafe stage archive target $DST"
    tar -C "$(dirname "$OUT")" -czf "$DST" --transform "s#^$(basename "$OUT")#ci-local-$S12#" "$(basename "$OUT")"
    chmod 0600 "$DST"
    echo "ci-local: results archive $DST"
  fi
  return $rc
}

cmd_fetch() {
  [ $# -eq 1 ] || die "fetch: need RESULTS.tar.gz"
  local A=${1:-} REPO D S12
  _reject_unsafe_path "fetch archive" "$A"
  [ -f "$A" ] && [ -r "$A" ] || die "fetch: need readable RESULTS.tar.gz"
  REPO="$(git rev-parse --show-toplevel)" || die "not in a git repo"
  local listing members first_member
  listing="$(tar -tvzf "$A" 2>/dev/null)" || die "fetch: unreadable tar.gz archive"
  [ -n "$listing" ] || die "fetch: empty archive"
  members="$(tar -tzf "$A" 2>/dev/null)" || die "fetch: unreadable tar.gz archive"
  [ -n "$members" ] || die "fetch: empty archive"
  first_member="${members%%$'\n'*}"
  S12="$(printf '%s\n' "$first_member" | sed -E 's#^ci-local-([0-9a-f]{12})(/.*)?$#\1#')"
  [[ "$S12" =~ ^[0-9a-f]{12}$ ]] || die "fetch: unexpected archive layout"
  local mode member
  while IFS= read -r line; do
    mode="${line%% *}"
    case "$mode" in
      -*|d*) ;;
      *) die "fetch: refusing non-regular/non-dir archive member ($mode)" ;;
    esac
  done <<< "$listing"
  while IFS= read -r member; do
    case "$member" in
      *[[:cntrl:]]*) die "fetch: control character in archive member" ;;
      *\\*) die "fetch: backslash in archive member ($member)" ;;
      /*) die "fetch: absolute path in archive ($member)" ;;
      *../*|*/..|..|*/../*) die "fetch: parent traversal in archive ($member)" ;;
      "ci-local-$S12"|"ci-local-$S12/"*) ;;
      *) die "fetch: archive member outside ci-local-$S12/ ($member)" ;;
    esac
  done <<< "$members"
  D="$REPO/testing/results/ci-local/$S12"
  _reject_readonly_dir "fetch results dir" "$D"
  mkdir -p "$D"
  local R; R="$D/pc-$(date +%Y%m%d-%H%M%S)"; mkdir -p "$R"; chmod 0700 "$R"
  tar --no-same-owner --no-same-permissions -xzf "$A" -C "$R" --strip-components=1 || die "fetch: unpack failed"
  [ -f "$R/summary.txt" ] && [ ! -L "$R/summary.txt" ] || die "fetch: archive missing regular summary.txt"
  echo "ci-local: unpacked to $R"; grep '^ci-local: ' "$R/summary.txt" | tail -12
  grep -q '^ci-local: PASS ' "$R/summary.txt"
}

cmd_local() {
  local REV=HEAD; case "${1:-}" in ""|--*) ;; *) REV=$1; shift ;; esac
  _validate_ref "local revision" "$REV"
  local REPO SHA S12 SRC; REPO="$(git rev-parse --show-toplevel)" || die "not in a git repo"
  engine_detect >/dev/null || die "local: no podman or docker here; use the test mini PC route (testing/ci/README.md)"
  SHA="$(resolve "$REV")"; S12="${SHA:0:12}"; SRC="$REPO/testing/results/ci-local/$S12/src"
  rm -rf "$SRC"
  if ! git clone -q "$REPO" "$SRC" || ! git -C "$SRC" checkout -q --detach "$SHA"; then die "clone failed"; fi
  (cd "$SRC" && bash testing/ci/ci_local.sh run --out "$REPO/testing/results/ci-local/$S12/run-$(date +%Y%m%d-%H%M%S)" "$@")
}

case "${1:-}" in
  "") if engine_detect >/dev/null; then cmd_local HEAD; exit $?; fi
      echo "ci-local: no podman or docker on this host, so the container jobs cannot run here."
      echo "ci-local: use the test mini PC queue (testing/ci/README.md): testing/ci/ci_local.sh bundle [REV], then pc-job there, then fetch."
      exit 2 ;;
  run) shift; cmd_run "$@" ;;
  local) shift; cmd_local "$@" ;;
  bundle) shift; cmd_bundle "$@" ;;
  pc-job) shift; cmd_pc_job "$@" ;;
  fetch) shift; cmd_fetch "$@" ;;
  -h|--help) sed -n '2,27p' "$0" | sed 's/^# \{0,1\}//' ;;
  *) die "unknown subcommand $1 (see --help)" ;;
esac
