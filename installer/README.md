# WCOS Installer (Phase 5)

Clean-room partitioning and installer foundation for WCOS (see `installer/M1_SPEC.md` and `docs/roadmap/PHASES.md` Phase 5).

## A/B Partition Layout (`installer/repart.d/`)

Standard `systemd-repart` (`repart.d(5)`) drop-ins creating an A/B-ready GPT layout from day one (Installer M1 criterion 16):

| Order | File | Type | Label | Format | Size | UUID | Notes |
|---|---|---|---|---|---|---|---|
| 1 | `10-esp.conf` | `esp` | `WCOS-ESP` | `vfat` | 512 MiB | `c12a7328-0000-4000-8000-00000000e5b0` | Matches `ESP_UUID` in `kernel/systemd-image/build-image.sh` |
| 2 | `20-root-a.conf` | `root-x86-64` | `wcos-root-a` | `ext4` | 8 GiB | `4f68bce3-0000-4000-8000-0000000000a1` | Matches `ROOT_UUID` in `kernel/systemd-image/build-image.sh` |
| 3 | `30-root-b.conf` | `root-x86-64` | `wcos-root-b` | `ext4` | 8 GiB | `4f68bce3-0000-4000-8000-0000000000b2` | Inactive A/B update slot, equal size to Slot A |
| 4 | `40-data.conf` | `linux-generic` | `wcos-data` | `ext4` | ≥ 4 GiB (`Weight=1000`) | `0fc63daf-0000-4000-8000-00000000da7a` | Matches `DATA_UUID` (DN-0006); `FactoryReset=no` |

## Dry-Run Validator & Unit Tests (Host-Only)

`installer/repart_validate.py` parses `repart.d/*.conf`, enforces WCOS A/B invariants, plans 1 MiB-aligned GPT LBAs, and verifies a spec-compliant UEFI GPT + A/B slot re-image isolation in a sparse temporary file (never touching real disks or `/dev`).

```bash
python3 -W error::ResourceWarning installer/repart_validate.py --verify-temp-gpt
python3 -W error::ResourceWarning -m unittest discover -s installer/tests -v
```

## Unattended Answer-File Validator & Package Allow-List Gate

`installer/answer_file.py` and `installer/package_allowlist.toml` implement Installer M1 criteria 9 (unattended answer file), 11–13 (offline local account, ADR-0005 privacy defaults, neutral search choice), 14 (100% allow-list package diff, zero third-party apps/bloatware), and 17 (validated input: one-line fail-closed errors or safe defaults, never a crash).

```bash
python3 -W error::ResourceWarning installer/answer_file.py check-build-image
python3 -W error::ResourceWarning -m unittest discover -s installer/tests -v
```

## Dry-Run Installer Pipeline & Dual-Boot Preflight

`installer/install_plan.py` wires `repart_validate.py`, `answer_file.py`, and `security/scanner-proto/installer_image_verify.py` (`verify_and_open_verified_image()` TOCTOU-safe FD handoff) into an end-to-end fail-closed sparse-file installer pipeline with Windows/NTFS/BitLocker dual-boot preflight and post-write GPT + Slot A SHA-256 + untouched Slot B verification.

## Power-Loss Recovery Verification & Live-USB Layout Prep

`installer/recovery_verify.py` verifies Installer M1 Criterion 15 (Phase 5 Exit 5) by injecting simulated power loss before partition commit, mid-Slot-A write, and pre-ESP-entry switch against sparse temporary images (proving the disk stays unchanged or Windows remains bootable with one clear recovery step and zero FD leaks), and plans/materializes the 3-partition UEFI GPT Live-USB layout (`WCOS-LIVE-ESP`, `WCOS-LIVE-ROOT`, `WCOS-LIVE-LOGS`).

## Offline Live-USB Builder, Unattended Install & A/B Rollback Verifier

`installer/live_usb_builder.py` wires `install_plan.py`, `recovery_verify.py`, `security/scanner-proto/live_usb_trust.py`, and `security/scanner-proto/ab_slot_policy.py` into an offline Phase 5 Exits 1 & 3 pipeline: Secure Boot Live-USB verification + sparse GPT build, PII-redacted `"save log to USB"` export, timed (`<= 15 min`) unattended install with A/B state initialization, and Slot B signed update + anti-downgrade + automatic rollback verification.

### UEFI Hybrid Live ISO Builder (`make_live_iso.sh`)

`installer/make_live_iso.sh` builds a clean-room, offline UEFI El Torito + GPT hybrid Live ISO
suitable for QEMU UEFI (`OVMF` + `-cdrom`) or USB flashing (`dd`, Rufus, Ventoy), with two
boot entries (`Try WCOS without installing` and `Install WCOS`), zero network calls, and output
defaulting to git-ignored `<box>/wcos-efi-build/live-iso/wcos-live-x86_64.iso` (+ `.sha256`).
Use `--dry-run` / `--plan-only` for fast host-only validation without `xorriso`/`mtools`.

### Offline USB-Flash & Read-Back Verification

Before flashing a USB drive, verify the ISO offline (see also `docs/security/LIVE_ISO_VERIFICATION.md`):

```bash
sha256sum -c wcos-live-x86_64.iso.sha256
python3 security/scanner-proto/phase5_security_verify.py verify-iso --iso wcos-live-x86_64.iso
```

Flash to a dedicated removable USB device (`/dev/sdX`, never an internal disk) and verify the exact written bytes by reading them back:

```bash
sudo dd if=wcos-live-x86_64.iso of=/dev/sdX bs=4M status=progress conv=fsync
ISO_BYTES="$(stat -c '%s' wcos-live-x86_64.iso)"
head -c "$ISO_BYTES" /dev/sdX | sha256sum
cat wcos-live-x86_64.iso.sha256
```

The read-back SHA-256 digest must match `wcos-live-x86_64.iso.sha256` character for character; if it differs, re-flash or replace the USB stick before booting.
