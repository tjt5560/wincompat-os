# Archive Scan-Before-Open Hook
<!-- SPDX-License-Identifier: MPL-2.0 -->

`security/scanner-proto/archive_scan_hook.py` lists `.zip`, `.tar`, `.tar.gz`, `.tar.xz`, `.tar.bz2`, `.tbz2`, `.7z`, and `.cab` archives and extracts one member for opening only after an offline scan. It makes no network requests and sends no telemetry.

## Listing an archive

```sh
python3 -B security/scanner-proto/archive_scan_hook.py inspect archive.zip
```

The JSON response uses schema `wcos-archive-hook-v1`. Each entry in `entries` has the member `name`, `size`, and `compressed_size`. Listing does not extract files.

### Listing compressed tar archives

```sh
python3 -B security/scanner-proto/archive_scan_hook.py inspect archive.tar.gz
python3 -B security/scanner-proto/archive_scan_hook.py inspect archive.tar.xz
python3 -B security/scanner-proto/archive_scan_hook.py inspect archive.tar.bz2
```

The `inspect` command and the library function `list_archive_readonly(archive_path)` decompress gzip, xz, and bzip2 tar archives in memory and return the same JSON listing as for plain tar archives. The response keeps `format` set to `"tar"`. Only regular files are included in `entries`; directories are checked but omitted. Tar has no compressed size for individual members, so each member's `compressed_size` equals its `size`. Listing is not a malware scan.

Compression is detected from the file contents. Files named `.tar.gz` or `.tgz` must contain gzip data, and files named `.tar.xz` or `.txz` must contain xz data, and files named `.tar.bz2` or `.tbz2` must contain bzip2 data. Files named `.tar` or `.zip` that contain bzip2 data are also rejected. A mismatch causes both `inspect` and `extract` to fail without returning a listing or a file. Other archives passed to `list_archive_readonly()` use the existing `inspect_archive_readonly()` behavior.

The compressed listing supports POSIX ustar and pax archives, and GNU tar archives with long file names. It also supports concatenated compressed streams and valid xz stream padding. It rejects absolute paths, drive prefixes, `..` components, backslashes, control characters, duplicate names, and files used as parent directories. Symbolic links, hard links, devices, FIFOs, sparse files, and other unsupported member types are rejected. The whole compressed stream is checked, including checksums, and corrupt or truncated data, unexpected trailing data, and compressed data that does not contain a tar archive are rejected. If any check fails, no partial listing is returned: the library raises an error, and `inspect` exits with status `2`, writes nothing to standard output, and describes the error on standard error.

Limits for this listing:

- The input file can be at most 512 MiB.
- The entire decompressed stream, including tar headers and padding, can be at most 512 MiB. Each member can be at most 128 MiB.
- The decompressed stream and the estimated decoder memory together can use at most 64 MiB, which further limits the size of archives that can be listed. xz archives created with preset 9 exceed this memory limit.
- Above 8 MiB of decompressed data, the expansion ratio can be at most 100:1. Smaller streams are exempt from the ratio check because ordinary small tar archives contain a large proportion of compressible padding.
- An archive can contain at most 4,096 entries, including directories, and at most 4,096 compressed streams. Tar headers and extended metadata can total at most 16 MiB, and each member name can be at most 1,024 bytes.
- Listing has a time limit of 60 seconds.

The existing library function `inspect_archive_readonly()` retains its previous behavior. Use `list_archive_readonly()` or the `inspect` command for the strict compressed listing.

## Extracting a member

```sh
python3 -B security/scanner-proto/archive_scan_hook.py extract --staging-root "$STAGING" -- archive.zip docs/readme.txt
```

`STAGING` is a private directory chosen by the caller. The command creates it with mode `0700` if it does not exist. It creates a separate `0700` directory named `wcos-arc-*` inside it for each extraction and writes the member as a read-only `0400` file, named after the member's final path component. Existing files are never overwritten.

The command calls `security/scanner-proto/wcos_scan.py scan --json` on the staged file. By default it uses that scanner's bundled rules and SHA-256 list. Optional arguments are:

- `--rules FILE`: use a YARA rule file or directory; repeatable.
- `--hashes FILE`: use a SHA-256 block list.
- `--definitions STORE`: use the active signed definition set.
- `--keys DIR`: trusted definition-signing keys, only with `--definitions`.

On success, exit status is `0` and standard output is one JSON object:

```json
{
  "byte_size": 5,
  "extracted_path": "STAGING/wcos-arc-example/readme.txt",
  "member": "docs/readme.txt",
  "schema": "wcos-archive-hook-v1",
  "sha256": "<64 hexadecimal characters>",
  "telemetry_enabled": false,
  "verdict": "clean"
}
```

`extracted_path` is an absolute path. The example above shows only the shape of the response.

| Exit status | Meaning |
| --- | --- |
| `0` | The member is clean and is available at `extracted_path`. |
| `1` | The scanner detected a threat. |
| `2` | Invalid arguments, unsafe or invalid archive, missing member, scanner error, timeout, or malformed scanner result. |
| `3` | The member could not be fully scanned, including formats the scanner reports as not inspected. |

On failure, standard output is empty and standard error describes the problem. The staged member and its private directory are removed. Other files already in the staging directory are left unchanged. The original archive is not modified, and the command does not quarantine files. The scanner has a time limit of 120 seconds. If cleanup itself fails, the command exits with `2` and reports the cleanup error.

### Extracting from compressed tar archives

```sh
python3 -B security/scanner-proto/archive_scan_hook.py extract --staging-root "$STAGING" -- archive.tar.gz docs/readme.txt
python3 -B security/scanner-proto/archive_scan_hook.py extract --staging-root "$STAGING" -- archive.tar.xz docs/readme.txt
python3 -B security/scanner-proto/archive_scan_hook.py extract --staging-root "$STAGING" -- archive.tar.bz2 docs/readme.txt
```

The `extract` command and `extract_and_scan_member()` extract one regular file from a gzip, xz, or bzip2 tar archive. Before creating a staging directory, they validate the entire archive using the same checks and limits as the compressed listing described above. The selected file is taken from that same validated data and written to the isolated staging directory. Directories and missing members cannot be extracted.

The file is returned only after the scanner reports it as clean. If the scan detects a threat, fails, or cannot fully inspect the file, or if the staged file changes during scanning, the staged file and its directory are removed. Exit statuses and optional receipts are the same as for other archives. This extraction support has not been added to the guest image.

## Listing and extracting 7z archives

```sh
python3 -B security/scanner-proto/archive_scan_hook.py inspect archive.7z
python3 -B security/scanner-proto/archive_scan_hook.py extract --staging-root "$STAGING" -- archive.7z docs/readme.txt
```

The same commands are available to library callers as `list_archive_readonly(archive_path)` and `extract_and_scan_member(archive_path, member_name, staging_root=..., scanner_fn=...)`. Both use the existing 7z reader in `security/scanner-proto/archive_scan.py`. The older `inspect_archive_readonly()` function is unchanged; use `list_archive_readonly()` or `inspect` for 7z.

The listing uses `wcos-archive-hook-v1` with `format` set to `"7z"`. Entries follow the order in the archive. Directories are checked but omitted, and empty regular files are included. Because several members of a solid 7z archive can share one compressed stream, each entry's `compressed_size` equals its uncompressed `size`, as with tar archives. Listing decodes and checks the archive in memory but is not a malware scan.

Supported compression is stored data, LZMA, LZMA2, Deflate, and bzip2, including solid archives and compressed headers. The reader's existing LZMA filter chains and BCJ2 decoding are also supported. A file named `.7z` must contain 7z data. A 7z archive named as a zip or tar archive is rejected.

Both operations reject the entire archive if its contents or header are encrypted, if it uses an unsupported feature, or if it is damaged or truncated. Every nonempty file must have a checksum. The hook also rejects unsafe paths, duplicate names, files used as parent directories, links, special files, and deletion entries. No partial listing is returned.

The limits are the same as those for compressed tar listing and extraction above: at most 4,096 entries including directories, 512 MiB for the input archive, 512 MiB of total uncompressed data, 128 MiB per member, 16 MiB per header, 1,024 bytes per member name, and 60 seconds. Decoded contents, decoded headers, and estimated decoder memory together are limited to 64 MiB. Above 8 MiB, the expansion ratio is limited to 100:1. Archives that need a larger decoder dictionary, such as those created with high LZMA compression settings, are rejected.

Extraction validates the whole archive before creating a staging directory and takes the selected member from the same decoded data. The member is returned only after a clean scan. Exit statuses, cancellation, and optional receipts are the same as for other archives.

### Staging 7z support

No external 7z program or third-party Python package is needed. The reader uses only the Python standard library, including `lzma`, `bz2`, `zlib`, and `dataclasses`.

- In a source checkout, keep `security/scanner-proto/archive_scan.py` beside `security/scanner-proto/archive_scan_hook.py`.
- For an installed hook at `/usr/libexec/wcos/archive_scan_hook.py`, stage the updated `archive_scan.py` as `/usr/lib/wcos/security/archive_scan.py`, beside `/usr/lib/wcos/security/wcos_scan.py`.
- Extraction also needs the existing scanner and its rules. Listing needs only the hook and `archive_scan.py`.
- If `archive_scan.py` is missing, 7z listing and extraction fail closed. Listing and extracting zip and tar archives do not require the hook to load `archive_scan.py`; the separate malware scanner may still use it.

The desktop file manager can use the same procedure described below, checking for `format` equal to `"7z"` when it needs to identify this format. This support has been tested on the host only; the desktop file manager and guest image have not been changed to enable it.

## Listing and extracting cabinet archives

```sh
python3 -B security/scanner-proto/archive_scan_hook.py inspect archive.cab
python3 -B security/scanner-proto/archive_scan_hook.py extract --staging-root "$STAGING" -- archive.cab docs/readme.txt
```

`list_archive_readonly()` and `extract_and_scan_member()` use the existing cabinet reader in `security/scanner-proto/archive_scan.py`. The listing reports `format` as `"cab"`. Entries follow the order in the archive's file table. Cabinet directory separators written as backslashes are returned as forward slashes. Because several members can share compressed data, each entry's `compressed_size` equals its `size`. Listing decodes and checks the archive in memory but is not a malware scan.

Supported data is stored, MSZIP, and LZX, including multiple folders and optional reserved fields. A file named `.cab` must contain cabinet data, and cabinet data named as a zip or tar archive is rejected. The older `inspect_archive_readonly()` function is unchanged.

Both operations reject the entire archive if it belongs to a multi-cabinet set, is damaged or truncated, uses unsupported compression, or contains unlisted data. Nonzero data block checksums are verified; a zero checksum means the cabinet does not provide one. Unsafe paths, duplicate names (including names that differ only by letter case), files used as parent directories, and directory or reparse-point entries are also rejected. Member names must be valid UTF-8 and at most 256 bytes. No partial listing is returned.

The limits are at most 4,096 files and 4,096 folders, 512 MiB for the input archive, 128 MiB per member, 16 MiB for headers, and 60 seconds. Decoded contents, headers, and the LZX window together are limited to 64 MiB. Above 8 MiB, the expansion ratio is limited to 100:1.

Extraction validates the whole archive before creating a staging directory and returns the selected member only after a clean scan. Detected threats, scanner failures, and cancellation remove the staged member. The reader is staged in the same locations as for 7z. This support has been tested on the host only; the desktop file manager and guest image have not been changed to enable it.

## Optional extraction receipts

Receipts are disabled by default. For host-only use, add `--receipts-store PATH` to `extract`, where `PATH` is an absolute path to a receipt store:

```sh
python3 -B security/scanner-proto/archive_scan_hook.py extract --staging-root "$STAGING" --receipts-store "$RECEIPTS" -- archive.zip docs/readme.txt
```

The library function `extract_and_scan_member()` accepts the same path as the optional `receipts_store` argument. Each extraction writes one `wcos-app-receipt-v1` receipt with event type `scan_verdict`. A clean extraction is recorded as `clean`. A detection, an unscannable member, or an error is recorded as `denied`. Receipts contain only fixed descriptions, without file paths or member names. `inspect` does not write receipts.

If the receipt cannot be written, the command prints `archive-scan-hook: receipt write failed` to standard error and keeps the original extraction result and exit status. The hook refuses to write receipts over the archive or scanner inputs, into the extracted member's staging directory, through symlinks, or over an existing file that is not a valid receipt store. The desktop file manager and the default guest image do not enable these receipts.

## Use from the desktop file manager

1. Run `inspect` and let the user choose one of the listed members.
2. Launch `extract` directly as an argument list, without a shell. Put `--` before the archive and member names so that names beginning with `-` are treated as positional arguments.
3. Open the file only if the exit status is `0`, the JSON `schema` is `wcos-archive-hook-v1`, `verdict` is `clean`, and `member` matches the requested member. Check that `extracted_path` is a regular file in a new `wcos-arc-*` directory directly under the chosen staging directory.
4. For any other result, show an error and do not open a file.
5. Remove the private `wcos-arc-*` directory after the application has finished using the clean file.

If the file manager needs to cancel an extraction, send `SIGTERM` to the hook and wait for it to remove the staged file. Do not open any file while the command is still running. On `SIGTERM` or `SIGINT`, the hook stops the scanner and its child processes, removes the staged file, and exits with status 2 without returning a file. The scanner remains in the hook's process group.

## Installation

In a source checkout, the hook uses `wcos_scan.py` from its own directory. When the hook is installed in `/usr/libexec/wcos`, it uses `/usr/lib/wcos/security/wcos_scan.py`. The separate `/usr/libexec/wcos/wcos_scan.py` is the launcher's D-Bus client and is not used. If the required scanner is missing, extraction fails closed. Installing the hook itself into guest images is a separate integration step.
