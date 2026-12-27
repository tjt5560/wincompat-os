#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Runs ONE .github/workflows/ci.yml job's steps inside the CI parity image (testing/ci/container/).
# This file is the single source of each job's steps: ci.yml calls it after checkout + image build,
# and testing/ci/ci_local.sh ('make ci-local') calls it in the same image at an exact commit.
#
#   testing/ci/container/run-job.sh <build-test|boot|change-gate|fuzz|tsan|rust>
#
# Run from the repo root (the checkout is bind-mounted at the working directory).
# Environment: BASE (change-gate base commit), PR_BODY (change-gate, optional),
#   FUZZ_SECONDS (fuzz, default 60 as in ci.yml), WCOS_CI_STEPS (optional file; one TSV row per step
#   is appended: job, step, exit code, seconds).
# Like GitHub Actions, the job stops at the first failing step and exits with that step's code.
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
    printf '%s' "$1" | "$_sed" -E \
      -e "s~[A-Za-z]:${_s}+Users${_s}+[^/\\[:space:]\"'):%&]+~/<user-dir>~gI" \
      -e "s~${_s}(home|Users|run${_s}media|media|mnt)${_s}[^/\\[:space:]\"'):%&]+~/<user-dir>~gI" \
      -e "s~${_s}${_r}${_s}[^[:space:]\"'):]+~/<user-dir>~g" \
      -e "s~${_s}${_r}([^A-Za-z0-9_-]|\$)~/<user-dir>\\3~g"
  else
    printf '%s' "$1"
  fi
}

_die_usage() {
  echo "run-job: $(_scrub_pii "$1")" >&2
  exit 2
}

_reject_readonly_dir() {
  local label="$1" dir="$2" ro_rc=0 mode=""
  while [ ! -e "$dir" ] && [ ! -L "$dir" ]; do
    local parent="${dir%/*}"
    [ "$parent" = "$dir" ] && break
    dir="${parent:-/}"
  done
  if [ -L "$dir" ] || [ ! -d "$dir" ]; then
    _die_usage "$label directory does not exist or is a symlink: $dir"
  fi
  mode="$(stat -c '%a' -- "$dir" 2>/dev/null || echo 700)"
  if (( (8#$mode & 8#222) == 0 )); then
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
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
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
  return 0
}

_reject_unsafe_path() {
  local label="$1" raw="$2" resolved="" cur=""
  if [ -z "$raw" ] || [ -z "${raw//[[:space:]]/}" ]; then
    _die_usage "$label must not be empty"
  fi
  local norm="${raw//\\//}"
  local collapsed="$norm"
  while [[ "$collapsed" == //* ]]; do collapsed="/${collapsed#//}"; done
  case "$norm" in
    ".."|"../"*|*"/.."|*"/../"*) _die_usage "$label must not contain '..' traversal: $raw" ;;
  esac
  case "$raw" in
    *[[:cntrl:]]*) _die_usage "$label contains control characters" ;;
  esac
  case "$collapsed" in
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*) _die_usage "$label must not point into /dev, /proc, or /sys: $raw" ;;
  esac
  if command -v realpath >/dev/null 2>&1; then
    resolved="$(realpath -m -- "$raw" 2>/dev/null || true)"
    case "$resolved" in
      /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
        _die_usage "$label resolves into /dev, /proc, or /sys: $resolved" ;;
    esac
  fi
  cur="$raw"
  while [ -n "$cur" ] && [ "$cur" != "/" ] && [ "$cur" != "." ]; do
    if [ -L "$cur" ]; then
      _die_usage "$label must not be or traverse a symlink: $cur"
    fi
    if [ -e "$cur" ] && { [ -p "$cur" ] || [ -S "$cur" ] || [ -c "$cur" ] || [ -b "$cur" ]; }; then
      _die_usage "$label must not be or traverse a special file: $cur"
    fi
    local next="${cur%/*}"
    if [ "$next" = "$cur" ]; then
      break
    fi
    cur="${next:-/}"
  done
  return 0
}

if [ "$#" -ne 1 ]; then
  _die_usage "usage: run-job.sh <build-test|boot|change-gate|fuzz|tsan|rust>"
fi
JOB="${1:-}"
case "$JOB" in build-test|boot|change-gate|fuzz|tsan|rust) ;; *)
  _die_usage "usage: run-job.sh <build-test|boot|change-gate|fuzz|tsan|rust>" ;; esac
[ -f Makefile ] && [ -d testing/ci ] || _die_usage "run from the repo root"

if [ -n "${WCOS_CI_STEPS:-}" ]; then
  if [ "$WCOS_CI_STEPS" != "/dev/null" ]; then
    _reject_unsafe_path "WCOS_CI_STEPS" "$WCOS_CI_STEPS"
    if [ -e "$WCOS_CI_STEPS" ]; then
      if [ ! -f "$WCOS_CI_STEPS" ]; then
        _die_usage "WCOS_CI_STEPS must be a regular file: $WCOS_CI_STEPS"
      fi
      if [ ! -w "$WCOS_CI_STEPS" ]; then
        _die_usage "WCOS_CI_STEPS is not writable: $WCOS_CI_STEPS"
      fi
    fi
    steps_parent="$(dirname -- "$WCOS_CI_STEPS")"
    _reject_readonly_dir "WCOS_CI_STEPS parent" "$steps_parent"
  fi
  STEPS="$WCOS_CI_STEPS"
else
  STEPS="/dev/null"
fi

if [ -n "${TMPDIR:-}" ]; then
  _reject_unsafe_path "TMPDIR" "$TMPDIR"
  _reject_readonly_dir "TMPDIR" "$TMPDIR"
fi

if [ -n "${FUZZ_SECONDS:-}" ]; then
  case "$FUZZ_SECONDS" in ''|*[!0-9]*) _die_usage "FUZZ_SECONDS must be a non-negative integer, got '$FUZZ_SECONDS'" ;; esac
  if [ "$FUZZ_SECONDS" -gt 86400 ]; then
    _die_usage "FUZZ_SECONDS exceeds 86400: '$FUZZ_SECONDS'"
  fi
fi

if [ -n "${BASE:-}" ]; then
  case "$BASE" in
    *[[:cntrl:][:space:]]*|*..*|-*) _die_usage "invalid BASE git ref: '$BASE'" ;;
    *[!0-9A-Za-z._/@^{}~:-]*) _die_usage "BASE contains unsafe characters: '$BASE'" ;;
  esac
  if [ "${#BASE}" -gt 128 ]; then
    _die_usage "BASE exceeds 128 characters"
  fi
fi

if [ -n "${WCOS_REQUIRE_DBUS:-}" ]; then
  case "$WCOS_REQUIRE_DBUS" in 0|1) ;; *)
    _die_usage "WCOS_REQUIRE_DBUS must be 0 or 1, got '$WCOS_REQUIRE_DBUS'" ;; esac
fi

_wcos_tmpdirs=()
cleanup_tmpdirs() { [ "${#_wcos_tmpdirs[@]}" -eq 0 ] || rm -rf -- "${_wcos_tmpdirs[@]}"; }
trap cleanup_tmpdirs EXIT INT TERM
# docker run --user <uid> may leave HOME unset or unwritable (pip, cargo and git want one).
if [ ! -w "${HOME:-/nonexistent}" ]; then
  HOME="$(umask 077 && mktemp -d)"
  chmod 0700 "$HOME" 2>/dev/null || true
  _wcos_tmpdirs+=("$HOME")
  export HOME
fi
[ "$(id -u)" -ne 0 ] || echo "run-job: WARNING: running as root; the hosted runner and ci-local run jobs unprivileged"

step() {  # step <name> <cmd...>
  local name=$1 s=$SECONDS rc; shift
  echo "::group::[$JOB] $name"
  echo "+ $*"
  rc=0
  "$@" || rc=$?
  echo "::endgroup::"
  echo "[$JOB] step '$name' -> exit $rc ($((SECONDS - s))s)"
  printf '%s\t%s\t%s\t%s\n' "$JOB" "$name" "$rc" "$((SECONDS - s))" >> "$STEPS"
  if [ "$rc" -ne 0 ]; then echo "run-job: $JOB FAILED at step '$name' (exit $rc)"; exit "$rc"; fi
}
sh_step() { local name=$1; shift; step "$name" bash -o pipefail -c "$*"; }

echo "run-job: $JOB at $(git rev-parse HEAD 2>/dev/null || echo '?') in container=${WCOS_CI_CONTAINER:-0}"
if [ -f /etc/wcos-ci/versions.txt ] && [ ! -L /etc/wcos-ci/versions.txt ] && [ -r /etc/wcos-ci/versions.txt ] && [ "$(wc -c < /etc/wcos-ci/versions.txt 2>/dev/null || echo 0)" -le 65536 ]; then
  sed -n '/^--- /q;p' /etc/wcos-ci/versions.txt
else
  echo "run-job: WARNING: not in the wcos-ci image (/etc/wcos-ci/versions.txt missing); results are not parity results"
fi

case "$JOB" in
  build-test)
    # Coordinator ruling: build-test requires D-Bus, so compat.launcher-scan-step fails instead of skipping
    # when dbus_next or dbus-daemon is missing. ci.yml sets it too; default it here for ci-local.
    export WCOS_REQUIRE_DBUS="${WCOS_REQUIRE_DBUS:-1}"
    sh_step "D-Bus for compat.launcher-scan-step (WCOS_REQUIRE_DBUS=$WCOS_REQUIRE_DBUS)" \
      'python3 -c "import importlib.metadata as m, dbus_next; print(\"dbus-next\", m.version(\"dbus-next\"))" && dbus-daemon --version | head -1'
    # Compat ruling: the committed compat/peloader/fixtures/bin/*.exe stay pinned; CI must not run
    # `make fixtures` over the tracked bin/ (another mingw-w64 rebuilds some .exe with different bytes).
    # ADR-0004: the Rust gates run in the rust job; 'make test' prints a SKIPPED line for them here.
    step "unit + ASan + CLI tests (Rust gates run in the rust job)" env WCOS_TEST_RUST=skip make test
    # needs-image entries boot guest disk images that a fresh checkout does not have; they are
    # covered by the KVM runs on the test mini PC (see the suite.toml header).
    step "compat smoke tests" python3 testing/smoke/smoke.py --tags compat --exclude-tags needs-image
    step "Phase 6 exit criteria dry-run (schema + SPDX)" python3 testing/phase6/check_phase6_exits.py --dry-run
    step "Phase 7 exit criteria dry-run (schema + strict SPDX)" python3 testing/phase7/check_phase7_exits.py --dry-run --strict-spdx
    ;;
  boot)
    # The kernel build is cached by ci.yml (actions/cache on kernel/boot/work) and by ci_local.sh
    # (a host cache dir mounted there), keyed by the hash of kernel/config/wcos.config.
    step "build WCOS kernel" make kernel
    step "QEMU boot smoke test" kernel/boot/boot-test.sh kernel/boot/work/bzImage-wcos
    ;;
  change-gate)
    step "every committed contract is registered" python3 testing/ci/check_suite_registration.py --committed
    step "unit tests of the gate itself" make test-ci
    step "every change ships a test" python3 testing/ci/check_change_ships_test.py --base "${BASE:-}"
    ;;
  fuzz)
    # The peloader Makefile calls 'clang'. On debian:trixie, distro 'clang' is already clang-19;
    # keep a private clang -> clang-19 link first on PATH so non-trixie hosts with clang-18 as
    # default still use clang-19 when installed. Without clang-19, clang is left as is.
    if command -v clang-19 >/dev/null 2>&1; then
      clang19_bin="$(umask 077 && mktemp -d)" && chmod 0700 "$clang19_bin" && _wcos_tmpdirs+=("$clang19_bin") && ln -s "$(command -v clang-19)" "$clang19_bin/clang" && export PATH="$clang19_bin:$PATH"
    else echo "run-job: WARNING: clang-19 not found; fuzz uses $(command -v clang || echo 'no clang')"; fi
    sh_step "clang (clang-19 preferred)" 'clang --version; echo "clang path: $(command -v clang)"'
    step "libFuzzer, ${FUZZ_SECONDS:-60} s" testing/ci/fuzz.sh "${FUZZ_SECONDS:-60}"
    step "Python fuzz tools (hypothesis, atheris) in .venv-fuzz" make fuzz-tools
    step "hypothesis check + atheris runs of the Python fuzz targets" make fuzz-python
    ;;
  tsan)
    # ci.yml sets vm.mmap_rnd_bits=28 on the host before this (a sysctl is not per-container).
    sh_step "mmap_rnd_bits (set on the host)" 'v=$(head -c 64 /proc/sys/vm/mmap_rnd_bits 2>/dev/null || echo "?"); echo "vm.mmap_rnd_bits=$v"; [ "$v" = "?" ] || [ "$v" -le 28 ] || echo "WARNING: vm.mmap_rnd_bits=$v > 28; TSan may fail to map its shadow memory"'
    step "ThreadSanitizer job (peloader tests + seeded-race self-test)" make tsan
    ;;
  rust)
    step "C++ compiler for libfuzzer-sys" g++ --version
    # The image already has the pinned toolchain (1.85.1 + rustfmt + clippy) and cargo-deny 0.18.3.
    sh_step "pinned Rust toolchain with rustfmt and clippy, plus cargo-deny" \
      'rustc --version && cargo fmt --version && cargo clippy --version && cargo-deny --version && rustc --version | grep -q "^rustc 1\.85\.1 "'
    sh_step "GTK4 and gtk4-layer-shell dev packages (debian:trixie parity for shell/native)" \
      'pkg-config --modversion gtk4 && pkg-config --modversion gtk4-layer-shell-0'
    step "Rust gates (fmt, clippy, test, licences, fuzz corpus replay)" make rust-check
    step "Rust libFuzzer run on stable (30 s per target)" make rust-fuzz
    step "verifier CLI contract test" make test-contracts
    ;;
esac
echo "run-job: $JOB PASSED"
