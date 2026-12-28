# Archive Scan-Before-Open Hook
<!-- SPDX-License-Identifier: MPL-2.0 -->

`security/scanner-proto/archive_scan_hook.py` lists `.zip`, `.tar`, `.tar.gz`, `.tar.xz`, `.tar.bz2`, and `.tbz2` archives and extracts one member for opening only after an offline scan. It makes no network requests and sends no telemetry.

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
