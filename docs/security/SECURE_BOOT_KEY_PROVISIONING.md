<!-- SPDX-License-Identifier: MPL-2.0 -->
# Secure Boot and Release Key Provisioning (offline runbook)

Status: **runbook only. No production keys exist yet.** This closes the "how" of public-release
gate 1 in [PHASE6_RELEASE_SECURITY_CHECKLIST.md](PHASE6_RELEASE_SECURITY_CHECKLIST.md)
("Production Secure Boot & Release Signing Keys"). The project owner (tjt5560) runs it by hand on
an offline machine. Nobody, including any automation, generates or touches real keys from this repo.

Every path below (`/media/wcos-keys/...`, `/media/wcos-release/...`) is a placeholder for removable
media you choose. Every command runs on the offline machine unless the step says otherwise.

## 1. Keys this runbook creates

| Key | Algorithm | Purpose | Used by | Where the public half goes |
|---|---|---|---|---|
| `WCOS Secure Boot Signing` (MOK / db signer) | RSA-3072, X.509, SHA-256 | Authenticode-signs `BOOTX64.EFI`, `systemd-bootx64.efi` and the UKI | `sbsign` | `secure_boot.db_cert_sha256` in the release manifest; enrolled as a MOK (shim path) or in `db` (owned-firmware path) |
| `WCOS Platform Key` (PK), optional | RSA-3072, X.509 | Owns UEFI variables on machines where the user replaces the vendor keys | `sign-efi-sig-list` | Firmware PK only |
| `WCOS Key Exchange Key` (KEK), optional | RSA-3072, X.509 | Signs `db`/`dbx` updates on owned-firmware machines | `sign-efi-sig-list` | Firmware KEK only |
| Release ISO key | Ed25519 | Detached `.sig` for every release ISO (`WCOS-LIVE-ISO-v1\0` domain) | `phase5_security_verify.py sign-iso` | `<key_id>.pub` in the trusted keys directory |
| Definitions key | Ed25519 | Signs definition sets (see [DEFINITIONS_UPDATE.md](DEFINITIONS_UPDATE.md)) | definitions signing tool | `<key_id>.pub` under `/usr/lib/wcos/security/keys` in the image |

Rules: the ISO key and the definitions key are **separate keys** (compromise of one must not let an
attacker forge the other). Developer test keys are never promoted to production. Kernel module
signing uses a **per-build ephemeral key** that the kernel build generates and discards
(`CONFIG_MODULE_SIG_KEY` default); that change goes through Kernel and is not covered here.

The default boot path stays as designed in [security/M1_SPEC.md](../../security/M1_SPEC.md):
Microsoft-signed shim, then systemd-boot, then a signed UKI, with the WCOS signer enrolled as a
MOK. PK and KEK are only for users who choose to own their firmware keys (section 5.2).

## 2. Before you start

- [ ] An offline machine: Wi-Fi and Ethernet physically off, booted from a known-good live image.
- [ ] Tools on that image: `openssl` 3.x, `sbsigntools` (`sbsign`, `sbverify`), `efitools`
      (`cert-to-efi-sig-list`, `sign-efi-sig-list`), `mokutil`, `python3` and a copy of this repo
      at the release commit (for `phase5_security_verify.py`).
- [ ] Two encrypted USB drives for the **private** keys (primary and backup), each LUKS2 with a
      different passphrase, plus one plain USB drive for **public** material only.
- [ ] A paper ceremony record (section 8) and a pen.
- [ ] Two separate physical storage locations for the two private-key drives.

## 3. Generate the keys (offline)

Run with `umask 077` and write straight to the mounted primary encrypted drive.

```bash
umask 077
K=/media/wcos-keys/primary
mkdir -p "$K"

# 3.1 Secure Boot signer (MOK / db). 10-year validity, RSA-3072, SHA-256.
openssl req -new -x509 -newkey rsa:3072 -sha256 -days 3650 -subj "/CN=WCOS Secure Boot Signing 2027/" \
  -keyout "$K/wcos-sb-signing.key" -out "$K/wcos-sb-signing.crt"   # prompts for a passphrase
openssl x509 -in "$K/wcos-sb-signing.crt" -outform DER -out "$K/wcos-sb-signing.der"   # MOK format

# 3.2 Optional PK and KEK (owned-firmware path only).
openssl req -new -x509 -newkey rsa:3072 -sha256 -days 3650 -subj "/CN=WCOS Platform Key 2027/" \
  -keyout "$K/wcos-pk.key" -out "$K/wcos-pk.crt"
openssl req -new -x509 -newkey rsa:3072 -sha256 -days 3650 -subj "/CN=WCOS Key Exchange Key 2027/" \
  -keyout "$K/wcos-kek.key" -out "$K/wcos-kek.crt"

# 3.3 Ed25519 release ISO key and, separately, the definitions key (PKCS#8 PEM, passphrase-protected).
openssl genpkey -algorithm ed25519 -aes-256-cbc -out "$K/wcos-iso-ed25519.pem"
openssl genpkey -algorithm ed25519 -aes-256-cbc -out "$K/wcos-defs-ed25519.pem"
```

Then derive the public files the image and verifiers trust. The trusted-keys format is one line,
`ed25519 <base64 of the 32-byte raw public key>`, in a file named `<key_id>.pub`, where `key_id` is
the first 16 hex characters of SHA-256 over the 32 raw public-key bytes (the same derivation as
`phase5_security_verify.py` and `definitions.py`).

```bash
P=/media/wcos-release/public
mkdir -p "$P"
for name in iso defs; do
  openssl pkey -in "$K/wcos-$name-ed25519.pem" -pubout -outform DER | tail -c 32 > "/tmp/$name.raw"
  kid=$(sha256sum "/tmp/$name.raw" | cut -c1-16)
  printf 'ed25519 %s\n' "$(base64 -w0 "/tmp/$name.raw")" > "$P/$kid.pub"
  echo "$name key_id=$kid"          # write both on the ceremony record
  shred -u "/tmp/$name.raw"
done
cp "$K/wcos-sb-signing.crt" "$K/wcos-sb-signing.der" "$P/"
openssl x509 -in "$K/wcos-sb-signing.der" -inform DER -noout -fingerprint -sha256   # db_cert_sha256
```

Finally clone the primary drive to the backup drive, verify with `sha256sum` on both, unmount both,
and power the offline machine down.

## 4. Store the keys

- Private keys (`*.key`, `*-ed25519.pem`) live **only** on the two encrypted drives, in two
  different physical places. Passphrases are kept separately from the drives (for example sealed
  paper in a different location).
- Only the public drive leaves the offline room. It carries `*.crt`, `*.der` and `<key_id>.pub`.
- Signing later happens by bringing the release artifacts **to** the offline machine on the public
  drive, never by copying private keys to a networked machine, CI runner or build bot.
- Moving to an HSM or smartcard later is allowed; record it as a new ceremony and retire the file keys.

## 5. Enroll the keys

### 5.1 Default path: shim + MOK (no firmware key changes)

1. Sign the EFI binaries and UKI offline, then verify:
   ```bash
   sbsign --key "$K/wcos-sb-signing.key" --cert "$K/wcos-sb-signing.crt" --output BOOTX64.EFI.signed BOOTX64.EFI
   sbverify --cert "$P/wcos-sb-signing.crt" BOOTX64.EFI.signed
   ```
   (repeat for `systemd-bootx64.efi` and the UKI). When shim is the first stage, `BOOTX64.EFI` is the
   distribution's Microsoft-signed shim and is shipped unchanged; WCOS signs the stages after it.
2. Put `wcos-sb-signing.der` on the image so the user can enroll it on first boot:
   ```bash
   sudo mokutil --import wcos-sb-signing.der   # on the target machine; asks for a one-time password
   ```
   Reboot, confirm the enrollment in MokManager with that one-time password, then check
   `mokutil --list-enrolled` and `mokutil --sb-state`.
3. Record the DER certificate's SHA-256 as `secure_boot.db_cert_sha256` in the release manifest.

### 5.2 Optional owned-firmware path (PK, KEK, db)

Only for test machines or users who deliberately replace vendor keys. Keep the vendor KEK/db
entries too, or option ROMs (GPU firmware) may stop loading.

```bash
GUID=$(uuidgen)   # owner GUID, write it on the ceremony record
for n in pk kek sb-signing; do cert-to-efi-sig-list -g "$GUID" "$K/wcos-$n.crt" "$n.esl"; done
sign-efi-sig-list -g "$GUID" -k "$K/wcos-pk.key"  -c "$K/wcos-pk.crt"  PK  pk.esl  PK.auth
sign-efi-sig-list -g "$GUID" -k "$K/wcos-pk.key"  -c "$K/wcos-pk.crt"  KEK kek.esl KEK.auth
sign-efi-sig-list -g "$GUID" -k "$K/wcos-kek.key" -c "$K/wcos-kek.crt" db  sb-signing.esl db.auth
```

Put the firmware in Setup Mode, enroll `db.auth`, then `KEK.auth`, then `PK.auth` last (enrolling PK
leaves Setup Mode), and confirm Secure Boot reports enabled.

### 5.3 Release signing and verification

```bash
python3 security/scanner-proto/phase5_security_verify.py sign-iso \
  --iso wcos-live-x86_64.iso --privkey-pem "$K/wcos-iso-ed25519.pem" \
  --out-sig wcos-live-x86_64.iso.sig --require-authenticode
python3 security/scanner-proto/phase5_security_verify.py verify-iso \
  --iso wcos-live-x86_64.iso --sig wcos-live-x86_64.iso.sig \
  --keys /media/wcos-release/public --require-signature --require-authenticode
```

The gate is closed only when `verify-iso` reports `"signature_verified": true` and
`"all_efi_authenticode_present": true` on the final image.

## 6. Revocation plan

| Event | Action |
|---|---|
| Ed25519 ISO or definitions key lost or exposed | Generate a replacement (section 3.3), ship its `<key_id>.pub` in an OS update, and add `<key_id>.revoked` for the old key so verifiers reject it. Re-sign current releases and definition sets with the new key. |
| Secure Boot signer exposed (MOK path) | Generate a new signer, re-sign the boot chain, ship an update that asks users to `mokutil --import` the new DER and `mokutil --delete` the old one. Bump the SBAT generation of the affected component so older signed binaries are refused by shim. |
| Secure Boot signer exposed (owned-firmware path) | Use KEK to sign a `dbx` update listing the old certificate (or the affected binary hashes) and a `db` update with the new signer. |
| KEK or PK exposed | Treat the machine's key hierarchy as compromised: re-run section 5.2 from Setup Mode with new keys. |
| Backup drive lost but not exposed | Make a new backup from the primary in a new ceremony; if exposure cannot be ruled out, treat as exposed. |
| Planned expiry | Rotate at least 6 months before the certificate `notAfter` date, overlapping old and new keys for one release. |

Every revocation is written up in the ceremony record and in `docs/JOURNAL.md` (public facts only:
key IDs and fingerprints, never key material).

## 7. What never gets committed

Never put any of these in the repo, an issue, a chat, a CI secret store or a build bot:

- Private keys of any kind: `*.key`, `*.pem`, `*.pfx`, `*.p12` (already in `.gitignore`).
- Passphrases, MOK one-time passwords, LUKS headers or recovery keys.
- Signed `PK.auth`, `KEK.auth`, `db.auth` files or the owner GUID tied to a real machine.
- Photos or scans of the ceremony record.

Public material that may be committed or shipped: `<key_id>.pub`, the signer `.crt`/`.der`, SHA-256
fingerprints and key IDs. Release CI only ever verifies; it never signs.

## 8. Ceremony record (fill in on paper, not here)

- Date and place:
- Operator: tjt5560
- Offline machine and live image SHA-256:
- ISO key_id: ______  Definitions key_id: ______
- Secure Boot signer SHA-256 fingerprint: ______
- Owner GUID (owned-firmware path only): ______
- Primary drive location: ______  Backup drive location: ______
- [ ] Backup verified with `sha256sum`
- [ ] Offline machine powered down and its RAM cleared
