#!/usr/bin/env bash
# Preflight release verifier for WCOS VM preview bundles and archives (.tar.zst / .tar.gz).
# Zero sudo, read-only on inputs. Verifies archive .sha256 sidecars, safe tar paths,
# bundle cleanliness, SHA256SUMS, MANIFEST.json schema, and Linux/Windows launchers.
set -euo pipefail

SKIP_LAUNCHER_CHECK=0
REQUIRE_SIDECAR=1
STRICT_RELEASE=0
TARGETS=()

usage() {
  cat <<'USAGE'
Usage: verify-preview-release.sh [options] <bundle-dir|archive.tar.zst|archive.tar.gz> [...]

Options:
  --skip-launcher-check   Skip invoking run-wcos-vm.sh --check (syntax/presence still checked)
  --allow-missing-sidecar Do not fail if an archive lacks a .sha256 sidecar file
  --strict-release        Publish gate: require git_dirty=false, valid git_commit, and .sha256 sidecars
  -h, --help              Show this help
USAGE
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --skip-launcher-check) SKIP_LAUNCHER_CHECK=1; shift ;;
    --allow-missing-sidecar) REQUIRE_SIDECAR=0; shift ;;
    --strict-release) STRICT_RELEASE=1; REQUIRE_SIDECAR=1; shift ;;
    -h|--help) usage; exit 0 ;;
    -*) echo "verify-preview-release: unknown option: $1" >&2; exit 2 ;;
    *) TARGETS+=("$1"); shift ;;
  esac
done

if [ "${#TARGETS[@]}" -eq 0 ]; then
  usage >&2
  exit 2
fi

PASS=0
FAIL=0
ok()   { PASS=$((PASS + 1)); echo "  ok   $1"; }
fail() { FAIL=$((FAIL + 1)); echo "  FAIL $1" >&2; }

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/wcos-verify-release.XXXXXX")"
trap 'rm -rf "$TMP_ROOT"' EXIT

verify_bundle_dir() {
  local dir="$1"
  local label="$2"
  echo "=== Verifying $label ==="

  if [ ! -d "$dir" ]; then
    fail "$label: directory does not exist ($dir)"
    return
  fi

  # 1. Required metadata & launcher files
  local req
  for req in MANIFEST.json SHA256SUMS README.md run-wcos-vm.sh run-wcos-vm.ps1; do
    if [ -f "$dir/$req" ] && [ -s "$dir/$req" ]; then
      ok "$label: $req present and non-empty"
    else
      fail "$label: missing or empty $req"
    fi
  done

  # 2. SHA256SUMS verification
  if (cd "$dir" && sha256sum -c SHA256SUMS >/dev/null 2>&1); then
    ok "$label: SHA256SUMS verified"
  else
    fail "$label: SHA256SUMS verification failed"
  fi

  # 3. MANIFEST.json schema, cross-checks, and bundle cleanliness (no stray files)
  if python3 - "$dir" "$STRICT_RELEASE" <<'PY'
import hashlib
import json
import os
import sys

bdir = sys.argv[1]
strict_release = (sys.argv[2] == "1")
manifest_path = os.path.join(bdir, "MANIFEST.json")
sums_path = os.path.join(bdir, "SHA256SUMS")

with open(manifest_path, encoding="utf-8") as f:
    m = json.load(f)

assert m.get("format_version") == 1, f"bad format_version: {m.get('format_version')}"
variant = m.get("variant")
assert variant in ("systemd", "wine"), f"bad variant: {variant}"
mem = m.get("recommended_mem_mib")
assert isinstance(mem, int), f"bad recommended_mem_mib: {mem}"
if variant == "wine":
    assert mem >= 3072, f"wine recommended_mem_mib too low: {mem}"
else:
    assert mem >= 2048, f"systemd recommended_mem_mib too low: {mem}"

for k in ("preview_version", "kernel_version", "built_at_utc"):
    assert isinstance(m.get(k), str) and m[k].strip(), f"missing/empty {k}"
if strict_release:
    assert m.get("git_dirty") is False, f"strict-release: git_dirty must be false (got {m.get('git_dirty')!r})"
    gc = str(m.get("git_commit", "")).strip()
    assert len(gc) >= 7 and gc != "unknown" and all(c in "0123456789abcdefABCDEF" for c in gc), f"strict-release: invalid git_commit {gc!r}"

feats = m.get("features")
assert isinstance(feats, list) and "systemd-uefi" in feats, f"bad features: {feats}"
if variant == "wine":
    for need in ("wine-10", "wine-prefix-template"):
        assert need in feats, f"wine manifest missing feature {need}"

pkg = m.get("packaged_image") or {}
img_name = pkg.get("name", "")
assert img_name.endswith(".qcow2") and "/" not in img_name, f"bad packaged_image.name: {img_name}"
img_path = os.path.join(bdir, img_name)
assert os.path.isfile(img_path), f"missing packaged image: {img_name}"
assert os.path.getsize(img_path) == pkg.get("bytes"), "packaged_image.bytes mismatch"

# Parse SHA256SUMS
sums = {}
with open(sums_path, encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        digest, fname = line.split(None, 1)
        fname = fname.lstrip("*")
        assert len(digest) == 64, f"bad digest in SHA256SUMS: {digest}"
        sums[fname] = digest.lower()

# Cross-check MANIFEST files vs SHA256SUMS and disk
files_list = m.get("files") or []
manifest_names = set()
for entry in files_list:
    name = entry.get("name")
    assert name and "/" not in name, f"bad file name in manifest: {name}"
    manifest_names.add(name)
    fpath = os.path.join(bdir, name)
    assert os.path.isfile(fpath), f"manifest file missing: {name}"
    assert os.path.getsize(fpath) == entry.get("bytes"), f"size mismatch for {name}"
    assert sums.get(name) == str(entry.get("sha256", "")).lower(), f"SHA256SUMS mismatch for {name}"

expected_names = {"README.md", "run-wcos-vm.sh", "run-wcos-vm.ps1", img_name}
assert manifest_names == expected_names, f"manifest files {sorted(manifest_names)} != expected {sorted(expected_names)}"
expected_sums = expected_names | {"MANIFEST.json"}
assert set(sums.keys()) == expected_sums, f"SHA256SUMS keys {sorted(sums.keys())} != expected {sorted(expected_sums)}"

# Cleanliness: no stray files or subdirectories inside bundle
actual_entries = set(os.listdir(bdir))
allowed_entries = expected_names | {"MANIFEST.json", "SHA256SUMS"}
stray = sorted(actual_entries - allowed_entries)
assert not stray, f"stray/untracked files in bundle: {stray}"
PY
  then
    ok "$label: MANIFEST.json schema, sizes, SHA256SUMS cross-check, and cleanliness OK"
  else
    fail "$label: MANIFEST.json schema or cleanliness check failed"
  fi

  # 4. Linux launcher checks
  if [ -x "$dir/run-wcos-vm.sh" ] && bash -n "$dir/run-wcos-vm.sh"; then
    ok "$label: run-wcos-vm.sh executable and bash -n clean"
  else
    fail "$label: run-wcos-vm.sh not executable or failed bash -n"
  fi

  if [ "$SKIP_LAUNCHER_CHECK" -eq 0 ] && command -v qemu-system-x86_64 >/dev/null 2>&1; then
    if "$dir/run-wcos-vm.sh" --check >/dev/null 2>&1; then
      ok "$label: run-wcos-vm.sh --check OK"
    else
      fail "$label: run-wcos-vm.sh --check failed"
    fi
  fi

  # 5. Windows PowerShell launcher sanity checks (balanced braces, code-only OVMF, PS5.1 quoting)
  if python3 - "$dir/run-wcos-vm.ps1" <<'PY'
import sys
t = open(sys.argv[1], encoding="utf-8").read()
assert t.count("{") == t.count("}"), "unbalanced braces in run-wcos-vm.ps1"
for needle in ("code-only", "quotedArgs", "3072", "2048", "-Check", "-NoVerify"):
    assert needle in t, f"run-wcos-vm.ps1 missing {needle!r}"
PY
  then
    ok "$label: run-wcos-vm.ps1 syntax/features sanity OK"
  else
    fail "$label: run-wcos-vm.ps1 sanity check failed"
  fi
}

verify_archive() {
  local archive="$1"
  local base
  base="$(basename "$archive")"
  local dir
  dir="$(dirname "$archive")"

  if [ ! -f "$archive" ]; then
    fail "$base: archive does not exist ($archive)"
    return
  fi

  # 1. Sidecar .sha256 check
  local sidecar="${archive}.sha256"
  if [ -f "$sidecar" ]; then
    if (cd "$dir" && sha256sum -c "$(basename "$sidecar")" >/dev/null 2>&1); then
      ok "$base: .sha256 sidecar verified"
    else
      fail "$base: .sha256 sidecar mismatch"
    fi
  elif [ "$REQUIRE_SIDECAR" -eq 1 ]; then
    fail "$base: missing required .sha256 sidecar ($sidecar)"
  fi

  # 2. Safe tar member listing check (no absolute paths, no .., single top-level dir)
  local list_file="$TMP_ROOT/${base}.list"
  case "$archive" in
    *.tar.zst) zstd -dc "$archive" | tar -tf - > "$list_file" ;;
    *.tar.gz|*.tgz) tar -tzf "$archive" > "$list_file" ;;
    *) fail "$base: unsupported archive extension"; return ;;
  esac

  local top_dir=""
  if top_dir="$(python3 - "$list_file" <<'PY'
import sys
roots = set()
with open(sys.argv[1], encoding="utf-8") as f:
    for raw in f:
        p = raw.strip()
        if not p:
            continue
        if p.startswith("/") or ".." in p.split("/"):
            raise SystemExit(f"unsafe tar member path: {p}")
        roots.add(p.split("/", 1)[0])
if len(roots) != 1:
    raise SystemExit(f"expected single top-level directory, got: {sorted(roots)}")
print(next(iter(roots)))
PY
  )"; then
    ok "$base: safe tar layout (single root: $top_dir)"
  else
    fail "$base: unsafe or invalid tar member layout"
    return
  fi

  # 3. Extract and verify bundle
  local extract_dir="$TMP_ROOT/extract-$RANDOM"
  mkdir -p "$extract_dir"
  case "$archive" in
    *.tar.zst) zstd -dc "$archive" | tar -xf - -C "$extract_dir" ;;
    *.tar.gz|*.tgz) tar -xzf "$archive" -C "$extract_dir" ;;
  esac

  verify_bundle_dir "$extract_dir/$top_dir" "$base"
  rm -rf "$extract_dir"
}

for target in "${TARGETS[@]}"; do
  if [ -d "$target" ]; then
    verify_bundle_dir "$target" "$(basename "$target")"
  else
    verify_archive "$target"
  fi
done

echo "verify-preview-release: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
