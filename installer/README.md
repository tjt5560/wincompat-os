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
