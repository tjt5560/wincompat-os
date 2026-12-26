# Verifying a WCOS Live ISO Offline
<!-- SPDX-License-Identifier: MPL-2.0 -->

Before flashing a WCOS Live ISO onto a USB stick or booting it, verify that the
file was not corrupted or tampered with. Every check below runs **100% offline**
and requires no account, no internet connection, and no root privileges.

---

## 1. Quick SHA-256 checksum check (any computer)

Keep `wcos-live-x86_64.iso` and its matching `wcos-live-x86_64.iso.sha256` file
in the same folder, then run the command for your operating system:

### Linux
```bash
sha256sum -c wcos-live-x86_64.iso.sha256
```
Expected output:
```text
wcos-live-x86_64.iso: OK
```

### Windows (PowerShell)
```powershell
Get-FileHash .\wcos-live-x86_64.iso -Algorithm SHA256
Get-Content .\wcos-live-x86_64.iso.sha256
```
Compare the 64-character hex digest from `Get-FileHash` (case-insensitive) with
the first column of `wcos-live-x86_64.iso.sha256`. Every character must match.

### macOS
```bash
shasum -a 256 -c wcos-live-x86_64.iso.sha256
```
Expected output:
```text
wcos-live-x86_64.iso: OK
```

If the hash does **not** match, stop immediately, delete the ISO, and obtain a
fresh copy.

---

## 2. Deep offline security verification (ISO + EFI + boot config)

On any Linux machine with Python 3, you can run the standalone WCOS Live-ISO
security verifier. It makes **zero network calls**, does not mount the image,
and requires no external ISO or FAT tools:

```bash
python3 security/scanner-proto/phase5_security_verify.py verify-iso \
  --iso wcos-live-x86_64.iso
```

What this checks, fail-closed:
1. **Sidecar digest pinning:** Streams the ISO and confirms its exact SHA-256
   matches `wcos-live-x86_64.iso.sha256` (rejecting symlinks and device paths).
2. **UEFI hybrid layout:** Confirms the protective MBR, GPT header, ISO9660
   volume label (`WCOS_LIVE`), and El Torito UEFI boot record are intact.
3. **Internal file manifests:** Verifies `live/WCOS_LIVE_MANIFEST.json`, every
   entry in `live/SHA256SUMS` (with no unlisted files under `EFI/` or `live/`),
   and `live/tester-bundle/MANIFEST.sha256` when embedded.
4. **FAT32 ESP & EFI binary pinning:** Reads `EFI/wcos/efiboot.img` directly
   and confirms exact byte sizes and SHA-256 digests for `EFI/BOOT/BOOTX64.EFI`,
   `EFI/systemd/systemd-bootx64.efi`, `EFI/wcos/bzImage-wcos`, and
   `EFI/wcos/initramfs.cpio.gz`. Rejects any unlisted `.efi` binary and checks
   PE32+ headers on every EFI executable.
5. **Offline boot & zero secret leakage:** Confirms `loader/loader.conf` sets
   `editor no` (blocking interactive boot-argument tampering), confirms every
   boot entry sets `wcos.offline=1` with zero network-boot flags, and scans the
   manifest, boot configs, tester bundle, and output receipt for leaked secrets
   or personal data.

To save a deterministic, secret-free JSON verification receipt (`0600`):

```bash
python3 security/scanner-proto/phase5_security_verify.py verify-iso \
  --iso wcos-live-x86_64.iso \
  --out-receipt live-iso-receipt.json
```

---

## 3. Ed25519 signature pinning & Secure Boot Authenticode

When a release ships with a detached Ed25519 signature (`wcos-live-x86_64.iso.sig`,
domain separator `WCOS-LIVE-ISO-v1\0`) and a trusted public keys directory:

```bash
python3 security/scanner-proto/phase5_security_verify.py verify-iso \
  --iso wcos-live-x86_64.iso \
  --sig wcos-live-x86_64.iso.sig \
  --keys /path/to/trusted-keys/ \
  --require-signature
```

For production Secure Boot-signed builds where every `.efi` binary inside the
ESP carries a PE/COFF Authenticode Security Directory, also pass
`--require-authenticode`:

```bash
python3 security/scanner-proto/phase5_security_verify.py verify-iso \
  --iso wcos-live-x86_64.iso \
  --sig wcos-live-x86_64.iso.sig \
  --keys /path/to/trusted-keys/ \
  --require-signature \
  --require-authenticode
```

> **Preview note:** Early developer preview ISOs may ship with an unsigned
> `systemd-bootx64.efi`. In that case, `verify-iso` passes without
> `--require-authenticode` and honestly reports
> `"all_efi_authenticode_present": false` in the receipt, while failing closed
> (exit code `2`) if `--require-authenticode` is requested.

### Maintainer reference: signing a verified Live ISO offline

```bash
python3 security/scanner-proto/phase5_security_verify.py sign-iso \
  --iso wcos-live-x86_64.iso \
  --privkey-pem /path/to/offline-ed25519.pem \
  --out-sig wcos-live-x86_64.iso.sig
```

`sign-iso` runs the full offline verification first and refuses to emit a
signature if any check fails.

---

## 4. If verification fails

- Exit code `2` means a fail-closed security check rejected the ISO or its
  metadata. The error line names the failing stage (for example `iso_sha256`,
  `esp_artifact`, `unlisted_efi_binary`, `iso_signature`, or `secret_leakage`).
- **Do not flash or boot** an ISO that fails verification. Re-download the image
  and sidecar files from the official release source and re-run the checks.
