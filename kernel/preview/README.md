<!-- SPDX-License-Identifier: MPL-2.0 -->
# WCOS Tester VM Image Preview Packaging

This directory contains the reproducible packaging and non-root launcher scripts
for the **WCOS VM Image Preview** (targeted for technical testers on Linux,
WSL2, and Windows; see `docs/ROADMAP.md`).

## Files
- `package-vm-preview.sh` — converts a built UEFI image (`wcos-systemd.img` or
  `wcos-systemd-wine.img`) into a self-contained preview bundle under
  `kernel/preview/work/` (git-ignored) with a compressed `.qcow2`,
  `run-wcos-vm.sh`, `run-wcos-vm.ps1`, tester `README.md`, `MANIFEST.json`, `SHA256SUMS`, and an
  optional deterministic `.tar.zst` / `.tar.gz` archive + `.sha256`.
- `run-wcos-vm.ps1` — standalone, non-admin Windows PowerShell QEMU/OVMF launcher
  (auto-detects QEMU, OVMF, and `whpx`/`tcg`, verifies `SHA256SUMS`, and boots
  on a per-run qcow2 overlay).
- `run-wcos-vm.sh` — standalone, zero-`sudo` Linux/WSL2 QEMU/OVMF launcher. Auto-detects
  `/dev/kvm` (`accel=kvm`, falling back to `accel=tcg`) and distro OVMF paths,
  verifies `SHA256SUMS`, and boots on a per-run qcow2 overlay so the base image
  is never modified.
- `tests/test_package_vm_preview.sh` — fast offline unit test covering syntax,
  `shellcheck`, reproducible packaging (`SOURCE_DATE_EPOCH`), `SHA256SUMS` +
  `MANIFEST.json` verification, tamper detection, and non-root launcher checks.

## Usage
```bash
# Build a preview bundle from the current systemd image (outputs to kernel/preview/work/)
kernel/preview/package-vm-preview.sh --variant systemd --version 0.1.0-preview

# Build a Wine-enabled preview bundle from wcos-systemd-wine.img (launchers auto-select 3G RAM)
kernel/preview/package-vm-preview.sh --variant wine --version 0.1.0-preview

# Verify an unpacked bundle
kernel/preview/package-vm-preview.sh --verify kernel/preview/work/wcos-vm-preview-systemd-0.1.0-preview

# Preflight check without booting
kernel/preview/work/wcos-vm-preview-systemd-0.1.0-preview/run-wcos-vm.sh --check

# Boot with serial output logged to a file
kernel/preview/work/wcos-vm-preview-systemd-0.1.0-preview/run-wcos-vm.sh --serial-log /tmp/wcos-preview.log --timeout 300
```

## Notes
- Large output artifacts stay in `kernel/preview/work/` (git-ignored via `work/`
  and `*.qcow2` / `*.tar.*`).
- Set `SOURCE_DATE_EPOCH` for byte-for-byte reproducible manifests and archives.

## Release Preflight Verification

Cut both variants from a clean temporary `git worktree` (so concurrent edits in the shared repo never dirty `MANIFEST.json`), then run `verify-preview-release.sh --strict-release`:

```bash
REF="$(git rev-parse HEAD)"
kernel/preview/package-vm-preview.sh --from-git-ref "$REF" --variant systemd --version 0.1.0-preview
kernel/preview/package-vm-preview.sh --from-git-ref "$REF" --variant wine --version 0.1.0-preview
```

Before cutting a tester preview, run `verify-preview-release.sh` against both archives (or bundle directories) to verify `.sha256` sidecars, safe tar member layout, bundle cleanliness (no stray overlays/logs), `SHA256SUMS`, `MANIFEST.json` schema, and both Linux/Windows launchers in one command:

```bash
bash kernel/preview/verify-preview-release.sh --strict-release \
  kernel/preview/work/wcos-vm-preview-systemd-0.1.0-preview.tar.zst \
  kernel/preview/work/wcos-vm-preview-wine-0.1.0-preview.tar.zst
```

Generate publish-ready Markdown release notes (with exact archive sizes and SHA-256 checksums) for GitHub Releases:

```bash
bash kernel/preview/generate-release-notes.sh \
  --output kernel/preview/work/RELEASE_NOTES-0.1.0-preview.md \
  kernel/preview/work/wcos-vm-preview-systemd-0.1.0-preview.tar.zst \
  kernel/preview/work/wcos-vm-preview-wine-0.1.0-preview.tar.zst
```
