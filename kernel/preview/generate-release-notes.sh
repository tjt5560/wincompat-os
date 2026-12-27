#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Generate publish-ready Markdown release notes for WCOS VM Image Preview archives.
# Zero sudo, read-only on inputs. Verifies each archive's .sha256 sidecar and
# reads MANIFEST.json from inside each archive.
set -euo pipefail
IFS=$'\n\t'
umask 077

_scrub_path() {
  local s="${1:-}"
  local sed_bin="" tr_bin=""
  local dec="" dec_out="" pct_matched=0
  sed_bin="$(command -v sed 2>/dev/null || true)"
  if [ -z "$sed_bin" ] && [ -x /usr/bin/sed ]; then sed_bin=/usr/bin/sed; fi
  if [ -z "$sed_bin" ] && [ -x /bin/sed ]; then sed_bin=/bin/sed; fi
  tr_bin="$(command -v tr 2>/dev/null || true)"
  if [ -z "$tr_bin" ] && [ -x /usr/bin/tr ]; then tr_bin=/usr/bin/tr; fi
  if [ -z "$tr_bin" ] && [ -x /bin/tr ]; then tr_bin=/bin/tr; fi
  if [ -n "$sed_bin" ]; then
    pct_matched=0
    case "$s" in
      *%*|*\&*)
        dec="$(printf '%s' "$s" | "$sed_bin" -E \
          -e 's#%25#%#gI' -e 's#%25#%#gI' -e 's#%25#%#gI' \
          -e 's#%u002[fF]#/#gI' -e 's#%u005[cC]#\\#gI' \
          -e 's@&#92;|&#x0*5[cC];|&bsol;@\\@gI' -e 's@&#47;|&#x0*2[fF];|&sol;@/@gI' \
          -e 's#%2[fF]#/#g' -e 's#%5[cC]#\\#g' -e 's#%72#r#g' -e 's#%52#R#g' -e 's#%3[aA]#:#g')"
        if [ "$dec" != "$s" ]; then
          dec_out="$(printf '%s' "$dec" | "$sed_bin" -E \
      -e 's#([A-Za-z]:[/\\]+Users[/\\]+)[^/\\[:space:]:",;'\'']+#\1[REDACTED]#gI' \
      -e 's#([/\\](home|Users|run[/\\]media|media|mnt)[/\\])[^/\\[:space:]:",;'\'']+#\1[REDACTED]#gI' \
      -e 's#(^|file://localhost|[^A-Za-z0-9_])[/\\]root([/\\][^/\\[:space:]:",;'\'')]*)?([^A-Za-z0-9_-]|$)#\1/<user-dir>\3#gI')"
          if [ "$dec_out" != "$dec" ]; then
            s="$dec_out"
            pct_matched=1
          fi
        fi
        ;;
    esac
    if [ "$pct_matched" -eq 0 ]; then
      s="$(printf '%s' "$s" | "$sed_bin" -E \
      -e 's#([A-Za-z]:[/\\]+Users[/\\]+)[^/\\[:space:]:",;'\'']+#\1[REDACTED]#gI' \
      -e 's#([/\\](home|Users|run[/\\]media|media|mnt)[/\\])[^/\\[:space:]:",;'\'']+#\1[REDACTED]#gI' \
      -e 's#(^|file://localhost|[^A-Za-z0-9_])[/\\]root([/\\][^/\\[:space:]:",;'\'')]*)?([^A-Za-z0-9_-]|$)#\1/<user-dir>\3#gI')"
    fi
  fi
  if [ -n "$tr_bin" ]; then
    s="$(printf '%s' "$s" | "$tr_bin" '\000-\037\177' ' ')"
  fi
  printf '%s' "$s"
}

_reject_unreadable_file() {
  local label="$1" p="$2"
  if [ -e "$p" ] && [ ! -d "$p" ]; then
    local mode_oct=""
    mode_oct="$(stat -c '%a' -- "$p" 2>/dev/null || true)"
    if [ -n "$mode_oct" ] && (( (8#${mode_oct} & 8#444) == 0 )); then
      echo "error: refusing unreadable ${label}: $(_scrub_path "$p")" >&2
      exit 2
    fi
    if [ ! -r "$p" ]; then
      echo "error: refusing unreadable ${label}: $(_scrub_path "$p")" >&2
      exit 2
    fi
  fi
}

_reject_readonly_dir() {
  local label="$1" dir="$2"
  local probe="$dir"
  while [ ! -e "$probe" ] && [ ! -L "$probe" ] && [ "$probe" != "/" ] && [ "$probe" != "." ]; do
    probe="$(dirname -- "$probe")"
  done
  if [ ! -L "$probe" ] && [ -d "$probe" ]; then
    local mode_oct=""
    mode_oct="$(stat -c '%a' -- "$probe" 2>/dev/null || true)"
    if [ -n "$mode_oct" ] && (( (8#${mode_oct} & 8#222) == 0 )); then
      echo "error: refusing read-only directory for ${label}: $(_scrub_path "$dir")" >&2
      exit 2
    fi
    if command -v python3 >/dev/null 2>&1; then
    local ro_flag
    ro_flag="$(python3 - "$probe" <<'PYRO'
import os, stat, sys
p = sys.argv[1]
try:
    st = os.lstat(p)
    if stat.S_ISLNK(st.st_mode):
        print("rw")
        raise SystemExit(0)
    if stat.S_ISDIR(st.st_mode) and (stat.S_IMODE(st.st_mode) & 0o222) == 0:
        print("ro")
        raise SystemExit(0)
except OSError:
    pass
try:
    sv = os.statvfs(p)
    fl = getattr(sv, "f_flag", None)
    if isinstance(fl, int) and bool(fl & getattr(os, "ST_RDONLY", 1)):
        print("ro")
        raise SystemExit(0)
except OSError:
    pass
if os.geteuid() != 0 and not os.access(p, os.W_OK):
    print("ro")
else:
    print("rw")
PYRO
    )"
    if [ "$ro_flag" = "ro" ]; then
      echo "error: refusing read-only directory for ${label}: $(_scrub_path "$dir")" >&2
      exit 2
    fi
    elif [ ! -w "$probe" ]; then
      echo "error: refusing read-only directory for ${label}: $(_scrub_path "$dir")" >&2
      exit 2
    fi
  fi
}

_reject_unsafe_path() {
  local label="$1" p="$2"
  if [ -z "$p" ] || [[ "$p" =~ ^[[:space:]]+$ ]]; then
    echo "error: ${label} path must not be empty or whitespace" >&2
    exit 2
  fi
  if [[ "$p" == *[[:cntrl:]]* ]]; then
    echo "error: refusing control character in ${label}" >&2
    exit 2
  fi
  case "$p" in
    *".."*)
      local old_ifs="$IFS" comp norm_p="${p//\\//}"
      IFS='/'
      for comp in $norm_p; do
        if [ "$comp" = ".." ]; then
          IFS="$old_ifs"
          echo "error: refusing '..' traversal in ${label}: $(_scrub_path "$p")" >&2
          exit 2
        fi
      done
      IFS="$old_ifs"
      ;;
  esac
  local p_slash="${p//\\//}"
  while [[ "$p_slash" == //* ]]; do
    p_slash="${p_slash#/}"
  done
  case "$p_slash" in
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      echo "error: refusing virtual system path in ${label}: $(_scrub_path "$p")" >&2
      exit 2
      ;;
  esac
  if [ -L "$p" ]; then
    echo "error: refusing symlink in ${label}: $(_scrub_path "$p")" >&2
    exit 2
  fi
  if [ -p "$p" ] || [ -S "$p" ] || [ -b "$p" ] || [ -c "$p" ]; then
    echo "error: refusing special file in ${label}: $(_scrub_path "$p")" >&2
    exit 2
  fi
  local cur="$p" parent=""
  while :; do
    parent="$(dirname -- "$cur")"
    if [ "$parent" = "$cur" ] || [ "$parent" = "." ] || [ "$parent" = "/" ]; then
      break
    fi
    if [ -L "$parent" ]; then
      echo "error: refusing symlinked ancestor in ${label}: $(_scrub_path "$parent")" >&2
      exit 2
    fi
    if [ -e "$parent" ] && [ ! -d "$parent" ]; then
      echo "error: refusing non-directory ancestor in ${label}: $(_scrub_path "$parent")" >&2
      exit 2
    fi
    cur="$parent"
  done
  local check_dir
  check_dir="$(dirname -- "$p")"
  if [ -d "$check_dir" ]; then
    local rp
    rp="$(realpath -m -- "$p" 2>/dev/null || true)"
    case "$rp" in
      /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
        echo "error: refusing resolved virtual system path in ${label}: $(_scrub_path "$rp")" >&2
        exit 2
        ;;
    esac
  fi
}

OUTPUT=""
ALLOW_DIRTY=0
ARCHIVES=()

usage() {
  cat <<'USAGE'
Usage: generate-release-notes.sh [options] <archive.tar.zst|archive.tar.gz> [...]

Options:
  --output PATH    Write Markdown release notes to PATH (default: stdout)
  --allow-dirty    Allow archives whose MANIFEST.json has git_dirty=true
  -h, --help       Show this help
USAGE
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --output) [ $# -ge 2 ] || { echo "generate-release-notes: --output requires a path" >&2; exit 2; }; _reject_unsafe_path "--output" "$2"; OUTPUT="$2"; shift 2 ;;
    --allow-dirty) ALLOW_DIRTY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    -*) echo "generate-release-notes: unknown option: $1" >&2; exit 2 ;;
    *) ARCHIVES+=("$1"); shift ;;
  esac
done

if [ "${#ARCHIVES[@]}" -eq 0 ]; then
  usage >&2
  exit 2
fi

if [ -n "$OUTPUT" ]; then
  _reject_unsafe_path "--output" "$OUTPUT"
  if [ -d "$OUTPUT" ] || [ -L "$OUTPUT" ] || [ -p "$OUTPUT" ]; then
    echo "generate-release-notes: refusing non-regular --output target: $(_scrub_path "$OUTPUT")" >&2
    exit 2
  fi
  _reject_readonly_dir "--output" "$(dirname -- "$OUTPUT")"
fi

if [ -n "${TMPDIR+x}" ]; then _reject_unsafe_path "TMPDIR" "$TMPDIR"; fi
OUT_TMP=""
TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/wcos-relnotes.XXXXXX")"
chmod 700 "$TMP_ROOT" 2>/dev/null || true
trap 'rm -rf "$TMP_ROOT"; [ -n "$OUT_TMP" ] && rm -f "$OUT_TMP" || true' EXIT INT TERM

META_JSON="$TMP_ROOT/records.jsonl"
: > "$META_JSON"

for archive in "${ARCHIVES[@]}"; do
  _reject_unsafe_path "archive" "$archive"
  _reject_unreadable_file "archive" "$archive"
  if [ -L "$archive" ] || [ -p "$archive" ] || [ ! -f "$archive" ]; then
    echo "generate-release-notes: archive not found or non-regular: $(_scrub_path "$archive")" >&2
    exit 1
  fi
  sidecar="${archive}.sha256"
  _reject_unsafe_path "sidecar" "$sidecar"
  _reject_unreadable_file "sidecar" "$sidecar"
  if [ -L "$sidecar" ] || [ -p "$sidecar" ] || [ ! -f "$sidecar" ]; then
    echo "generate-release-notes: missing or non-regular .sha256 sidecar: $(_scrub_path "$sidecar")" >&2
    exit 1
  fi
  if [ "$(stat -c %s "$sidecar")" -gt 65536 ]; then
    echo "generate-release-notes: .sha256 sidecar exceeds 64 KiB cap: $(_scrub_path "$sidecar")" >&2
    exit 1
  fi
  adir="$(dirname "$archive")"
  abase="$(basename "$archive")"
  if ! (cd "$adir" && sha256sum -c "$(basename "$sidecar")" >/dev/null 2>&1); then
    echo "generate-release-notes: .sha256 sidecar mismatch for $abase" >&2
    exit 1
  fi
  asha="$(awk '{print $1}' "$sidecar" | head -n1)"
  abytes="$(stat -c %s "$archive")"

  # Extract only MANIFEST.json from the archive
  mpath="$TMP_ROOT/${abase}.MANIFEST.json"
  case "$archive" in
    *.tar.zst)
      member="$(zstd -dc "$archive" | tar -tf - | grep -E '/MANIFEST\.json$' | head -n1)"
      [ -n "$member" ] || { echo "generate-release-notes: MANIFEST.json missing in $abase" >&2; exit 1; }
      zstd -dc "$archive" | tar -xOf - "$member" | head -c 4194305 > "$mpath"
      if [ "$(stat -c %s "$mpath")" -gt 4194304 ]; then
        echo "generate-release-notes: MANIFEST.json exceeds 4 MiB cap in $abase" >&2
        exit 1
      fi
      ;;
    *.tar.gz|*.tgz)
      member="$(tar -tzf "$archive" | grep -E '/MANIFEST\.json$' | head -n1)"
      [ -n "$member" ] || { echo "generate-release-notes: MANIFEST.json missing in $abase" >&2; exit 1; }
      tar -xOzf "$archive" "$member" | head -c 4194305 > "$mpath"
      if [ "$(stat -c %s "$mpath")" -gt 4194304 ]; then
        echo "generate-release-notes: MANIFEST.json exceeds 4 MiB cap in $abase" >&2
        exit 1
      fi
      ;;
    *)
      echo "generate-release-notes: unsupported archive extension: $abase" >&2
      exit 1
      ;;
  esac

  python3 - "$mpath" "$abase" "$abytes" "$asha" "$ALLOW_DIRTY" >> "$META_JSON" <<'PY'
import json, sys

mpath, abase, abytes_s, asha, allow_dirty_s = sys.argv[1:6]
def _no_dups(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ValueError(f"duplicate JSON key in MANIFEST.json: {k}")
        d[k] = v
    return d

def _no_const(tok):
    raise ValueError(f"disallowed JSON constant in MANIFEST.json: {tok}")

with open(mpath, encoding="utf-8") as f:
    raw = f.read(4 * 1024 * 1024 + 1)
if len(raw.encode("utf-8")) > 4 * 1024 * 1024:
    raise SystemExit(f"generate-release-notes: MANIFEST.json exceeds 4 MiB cap in {abase}")
m = json.loads(raw, object_pairs_hook=_no_dups, parse_constant=_no_const)

if allow_dirty_s != "1" and m.get("git_dirty") is True:
    raise SystemExit(f"generate-release-notes: {abase} has git_dirty=true (pass --allow-dirty for drafts)")

rec = {
    "archive": abase,
    "archive_bytes": int(abytes_s),
    "archive_sha256": asha.lower(),
    "variant": m["variant"],
    "preview_version": m["preview_version"],
    "kernel_version": m["kernel_version"],
    "git_commit": m["git_commit"],
    "git_dirty": bool(m.get("git_dirty", False)),
    "built_at_utc": m["built_at_utc"],
    "recommended_mem_mib": int(m["recommended_mem_mib"]),
    "features": list(m.get("features") or []),
    "packaged_image": m["packaged_image"]["name"],
    "packaged_image_bytes": int(m["packaged_image"]["bytes"]),
}
print(json.dumps(rec, allow_nan=False))
PY
done

MD="$(python3 - "$META_JSON" <<'PY'
import json, sys

records = []
with open(sys.argv[1], encoding="utf-8") as f:
    for line in f:
        if line.strip():
            records.append(json.loads(line))

versions = {r["preview_version"] for r in records}
if len(versions) != 1:
    raise SystemExit(f"generate-release-notes: mixed preview_version values: {sorted(versions)}")
commits = {r["git_commit"] for r in records}
if len(commits) != 1:
    raise SystemExit(f"generate-release-notes: mixed git_commit values: {sorted(commits)}")

version = records[0]["preview_version"]
commit = records[0]["git_commit"]
kver = records[0]["kernel_version"]
built = records[0]["built_at_utc"]
dirty_note = " (draft: dirty tree)" if any(r["git_dirty"] for r in records) else ""

order = {"systemd": 0, "wine": 1}
records.sort(key=lambda r: (order.get(r["variant"], 9), r["archive"]))

lines = [
    f"# WCOS VM Image Preview `{version}`{dirty_note}",
    "",
    "Technical tester virtual-machine preview of **WCOS** (Windows-Compatible OS, working name).",
    "Each archive is self-contained: a compressed UEFI `qcow2` disk image, non-root Linux/WSL2 and",
    "Windows PowerShell QEMU launchers, a `MANIFEST.json`, and `SHA256SUMS`.",
    "",
    f"- **Preview version:** `{version}`",
    f"- **Git commit:** `{commit}`",
    f"- **Kernel:** Linux `{kver}-wcos` (UEFI / OVMF, 4 vCPUs)",
    f"- **Built (UTC):** `{built}`",
    "",
    "## Downloads & SHA-256 Checksums",
    "",
    "| Variant | Archive | Size | Recommended RAM | SHA-256 |",
    "|---|---|---:|---:|---|",
]

for r in records:
    mib = r["archive_bytes"] / (1024 * 1024)
    lines.append(
        f"| `{r['variant']}` | `{r['archive']}` | {mib:.1f} MiB | {r['recommended_mem_mib']} MiB | `{r['archive_sha256']}` |"
    )

first = records[0]
first_dir = first["archive"]
for ext in (".tar.zst", ".tar.gz", ".tgz"):
    if first_dir.endswith(ext):
        first_dir = first_dir[: -len(ext)]
        break

lines += [
    "",
    "## Verify Before Running",
    "",
    "```bash",
    "# Verify archive checksum against its .sha256 sidecar",
    f"sha256sum -c {first['archive']}.sha256",
    "",
    "# Or run the repo's preflight release verifier on all downloaded archives",
    "bash kernel/preview/verify-preview-release.sh --strict-release wcos-vm-preview-*.tar.zst",
    "```",
    "",
    "## Quickstart",
    "",
    "### Linux / WSL2 (no `sudo` required)",
    "",
    "Requires `qemu-system-x86_64`, `qemu-img`, `zstd`, and OVMF firmware (`ovmf`).",
    "Automatically uses `/dev/kvm` when available and falls back to software emulation (`tcg`).",
    "",
    "```bash",
    f"tar --zstd -xf {first['archive']}",
    f"cd {first_dir}",
    "./run-wcos-vm.sh --check",
    "./run-wcos-vm.sh",
    "```",
    "",
    "### Windows 10/11 PowerShell (no Administrator required)",
    "",
    "Requires QEMU for Windows (includes OVMF firmware). Automatically uses Windows Hypervisor",
    "Platform (`whpx`) when enabled and falls back to `tcg`.",
    "",
    "```powershell",
    f"tar --zstd -xf {first['archive']}",
    f"cd {first_dir}",
    ".\\run-wcos-vm.ps1 -Check",
    ".\\run-wcos-vm.ps1",
    "```",
    "",
    "## Scope & Known Limitations",
    "",
    "- **Serial console preview:** Boots a full systemd UEFI guest with A/B boot-counting,",
    "  `nftables` boot firewall, and the scanner broker (plus Wine 10 and a pre-seeded prefix",
    "  template in the `wine` variant). The graphical desktop shell is planned for Phase 3.",
    "- **Non-destructive runs:** Both launchers boot on a per-run `qcow2` overlay so the base",
    "  image is never modified.",
    "- **Performance:** Hardware virtualization (`kvm` on Linux/WSL2, `whpx` on Windows) boots in",
    "  under 10 seconds; software emulation (`tcg`) works without hardware virtualization but is",
    "  significantly slower.",
    "- **Windows apps are not included:** the `wine` image contains Wine and one Windows program,",
    "  7-Zip's console tool `7zr.exe`. The other apps in our test list are attached from a separate",
    "  disk for testing and do not ship in the image.",
    "- **Scanning differs between the images:** the `wine` image scans with YARA rules and SHA-256",
    "  hashes. The `systemd` image has no YARA package, so it matches SHA-256 hashes only.",
    # Known security issues: re-check when the guest's systemd package changes (kernel/systemd-image/README.md).
    "- **Known security issues (`systemd` 257.13, both low severity):** the Debian `systemd` package in",
    "  these images lacks the upstream fixes for two denial-of-service bugs. A program already running",
    "  inside the guest could stall PID 1, the main system process",
    "  ([GHSA-3jgj-3phh-hx5j](https://github.com/systemd/systemd/security/advisories/GHSA-3jgj-3phh-hx5j)),",
    "  or make `systemd` services use a large amount of memory",
    "  ([GHSA-5rm9-cc37-35gq](https://github.com/systemd/systemd/security/advisories/GHSA-5rm9-cc37-35gq)).",
    "  This comes from checking the source code; neither bug has been tried in the guest.",
    "- **License:** MPL-2.0 (see `OPEN_SOURCE.md` and `docs/CLEAN_ROOM_AND_IP_GUIDELINES.md`).",
    "",
]

print("\n".join(lines))
PY
)"

if [ -n "$OUTPUT" ]; then
  out_dir="$(dirname -- "$OUTPUT")"
  _reject_readonly_dir "--output" "$out_dir"
  mkdir -p "$out_dir"
  OUT_TMP="$(mktemp "$out_dir/.wcos-relnotes-out.XXXXXX")"
  chmod 600 "$OUT_TMP" 2>/dev/null || true
  printf '%s\n' "$MD" > "$OUT_TMP"
  mv -f "$OUT_TMP" "$OUTPUT"
  OUT_TMP=""
else
  printf '%s\n' "$MD"
fi
