# wcos-peload — clean-room PE/COFF loader prototype
<!-- SPDX-License-Identifier: MPL-2.0 -->

Written from the public PE Format specification only (see docs/LEGAL_CLEANROOM.md).

| File | Purpose |
|---|---|
| `src/pe.c`, `src/pe.h` | bounds-checked parser: DOS/PE headers, PE32 and PE32+, data directories, sections, imports, delay imports, exports (names, ordinals, forwarders), TLS directory, base relocations |
| `src/loader.c` | maps x86-64 images (preferred base via `MAP_FIXED_NOREPLACE`, else relocate), binds imports, page protections |
| `src/win32.c` | 14 shim functions (kernel32 + user32!MessageBoxA) using `__attribute__((ms_abi))`; `ExitProcess` longjmps back |
| `src/main.c` | CLI; runs in binfmt_misc mode when invoked as `wcos-binfmt` |
| `tests/test_pe.c` | 29 checks: fixture parsing, malformed input, every truncated prefix, 20k mutations, run/relocate/strict/lenient in a forked child |
| `tests/test_pe_dirs.c` | 151 checks for exports, delay imports and TLS on PE32 and PE32+ images generated at test time (no binaries needed): valid layouts, 50+ malformed cases, every truncated prefix and 48k seeded mutations; `--emit DIR` writes the images for the CLI tests and the fuzz seeds |
| `tests/cli_tests.sh` | 58 end-to-end CLI checks: fixtures, `--json`, the synthetic directory images, and (SKIPs when absent) every pinned corpus image |
| `tools/corpus_coverage.py` | per-app coverage report over the pinned corpus (Markdown or JSON, SKIPs apps that are not fetched) |
| `fixtures/` | mingw-w64 sources + committed binaries |

```sh
make test                                   # normal + ASan/UBSan + directory tests + CLI
build/wcos-peload --report fixtures/bin/hello_min.exe
build/wcos-peload --run fixtures/bin/hello_min.exe; echo $?        # prints 2 lines, exit 42
build/wcos-peload --coverage fixtures/bin/hello_crt.exe            # 2/47 imports implemented
build/wcos-peload --coverage --json fixtures/bin/hello_crt.exe     # same, machine-readable
make fuzz                                   # seeded ASan/UBSan mutation fuzz (smoke)
make fuzz-hour                              # 4 x 15 min libFuzzer = 1 CPU-hour (needs clang; weekly)
python3 tools/corpus_coverage.py [--json] [--all-images]           # report for every fetched corpus app
```

### JSON report (`--json`, schema `wcos-peload/report-v1`)

`--json` prints the report as one JSON object (add `--coverage` for per-import `implemented`
flags and a `coverage` block). It can't be combined with `--run`. Top-level keys: `schema`,
`file`, `format` (`PE32`/`PE32+`), `is64`, `machine`, `machine_id`, `subsystem`, `subsystem_id`,
`subsystem_version`, `image_base` (hex string), `size_of_image`, `entry_rva`, `characteristics`,
`dll_characteristics`, `is_dll`, `entry_section`, `data_directories[]` (`index`, `name`, `rva`,
`size`), `sections[]` (`name`, `virtual_address`, `virtual_size`, `raw_offset`, `raw_size`,
`characteristics`, `flags`), `imports` (`dlls[]` with `name` and `functions[]` of `name`+`hint` or
`ordinal`, `iat_rva`, `implemented`; per-DLL `implemented`/`missing`; `total`; `error`),
`coverage` (`resolver`, `resolver_exports`, `implemented`, `missing`, `total`, `percent`,
`complete`; `null` without `--coverage`) and `relocations` (`total`, `dir64`, `highlow`,
`absolute`, `error`). A file that doesn't parse gives `{"schema", "file", "error"}` and exit 2.
Strings taken from the image are escaped to pure ASCII (`\u00XX` for control and non-ASCII bytes).
The resolver is still the 387-function M0 shim; reading Wine `.spec` files is the next step.

#### Schema revision 2 (additive; the schema id stays `wcos-peload/report-v1`)

Revision 2 adds keys only; nothing in revision 1 changed meaning, so old consumers keep working.
Top level gains `schema_revision` (the number 2) and three members that are always present for a
parsed image:

- `delay_imports`: `{dlls[], total, error}`, same shape as `imports` (`dlls[].name`, `functions[]` with
  `name`+`hint` or `ordinal`, `iat_rva`; `implemented` flags and per-DLL `implemented`/`missing` only with `--coverage`).
  Both the RVA-based descriptor layout (Attributes bit 0 set, all PE32+ images) and the older
  address-based one (PE32 only) are read.
- `exports`: `{present, dll_name, timestamp, ordinal_base, number_of_functions, number_of_names, functions[], total, error}`.
  Each `functions[]` entry is `{ordinal, rva, name, forwarder}` in ordinal order; empty table slots are skipped,
  `name` is `null` for ordinal-only exports and `forwarder` is `"DLL.Func"` / `"DLL.#N"` (otherwise `null`).
- `tls`: `{present, ...}`; when present also `start_address_of_raw_data`, `end_address_of_raw_data` (hex strings,
  virtual addresses as stored in the file), `raw_data_size`, `raw_data_in_image`, `address_of_index`, `address_of_callbacks`
  (hex strings), `size_of_zero_fill`, `characteristics`, `callbacks[]` (hex virtual addresses, terminator excluded, at most 256)
  and `error`.

`coverage` gains `delay_implemented`, `delay_missing`, `delay_total`. Its existing counters still describe the ordinary import
table only. A malformed export, delay-import or TLS directory is reported in that member's `error` string (whatever was
parsed before the problem is kept); the rest of the report and the exit status 0 are unaffected. Text mode prints matching
`Delay imports:`, `Exports:` and `TLS:` sections, and `ERROR:` lines for malformed directories.

**Parser limits** (so hostile input stays cheap): at most 65536 exports, 4096 import and delay-import descriptors, 65536 thunks
per descriptor, 256 TLS callbacks. Every RVA and virtual address is checked against the headers or the file-backed part of a
section before it is read.

#### Per-app report

`tools/corpus_coverage.py` runs `--coverage --json` over every executable named in `compat/apps/corpus.toml` that has been fetched
(`kernel/boot/work/apps` and `app-cache/appdirs`), and prints one Markdown row per app (or JSON, schema
`wcos-peload/corpus-coverage-v1`). `--all-images` also checks the DLLs and plugins in bundle folders. The committed snapshot is
`docs/compat/PE_COVERAGE_REPORT.md`. Note that "implemented" here means the 387-function M0 shim; the apps themselves run
under Wine, whose coverage is tracked by the guest checks, not by this number.

**File, console and event shims:** `GetCommandLineW` returns the command line as UTF-16.
`GetConsoleMode` and `WriteConsoleW` work only when the standard stream is a terminal; redirected streams fail.
`CreateFileW` opens or creates regular files synchronously and supports all five creation dispositions, with sharing
checks between handles in the same loader. Backslashes are treated as path separators. Drive letters, UNC and device
paths, directories, overlapped I/O, security attributes and template files are rejected. The diagnostic loader is not a
sandbox: file access uses the permissions of the process running it. `ReadFile` and `WriteFile` support these files and
the standard streams. `CreateEventW`, `SetEvent`, `ResetEvent` and `WaitForSingleObject` support named and unnamed
manual-reset and auto-reset events. If no other guest thread is running, an infinite wait on an unsignaled object fails with
`ERROR_NOT_SUPPORTED` instead of hanging; finite waits longer than 60 seconds are also refused in that case. At most 64
object handles can be open at once, and they are closed when a run ends.

**SHLWAPI path shims:** `PathFindFileNameA`, `PathFindExtensionA`, `PathIsRelativeW`,
`PathIsNetworkPathW`, `PathAppendW`, `PathFileExistsW` and `PathMatchSpecW` are available to ordinary and delay-load
imports and through `GetProcAddress`. `PathAppendW` appends beneath the first path, normalizes separators and resolves
`.` and `..` components; its destination holds 260 UTF-16 units, and it leaves the destination unchanged on failure.
`PathIsNetworkPathW` recognizes UNC paths only. `PathFileExistsW` uses the same host path rules as `CreateFileW`.
`PathMatchSpecW` supports semicolon-separated patterns with `*` and `?`, folding ASCII and Latin-1 letter case;
it matches `*.*` only against names containing a dot. Other SHLWAPI functions remain unresolved, as do SHLWAPI ordinal imports other than 219 (`QISearch`).

**SHLWAPI string shims:** `StrStrW` finds the first case-sensitive occurrence of a UTF-16 substring,
`StrStrIW` finds the first case-insensitive occurrence, and `StrRStrIW` finds the last case-insensitive occurrence.
These return a pointer into the original string. `StrRStrIW` considers only matches starting at or before its second
argument; NULL searches the whole string. NULL inputs, empty search strings and missing matches return NULL.
Case-insensitive searches use locale-independent, single-unit Unicode case mappings for the Basic Multilingual Plane;
supplementary characters are compared as exact surrogate pairs.

**bcrypt hash shims:** `BCryptOpenAlgorithmProvider`, `BCryptGetProperty`, `BCryptCreateHash`, `BCryptHashData`,
`BCryptFinishHash`, `BCryptDestroyHash` and `BCryptCloseAlgorithmProvider` support incremental MD5, SHA-1, SHA-256,
SHA-384 and SHA-512, including HMAC and reusable hashes. Supported properties are `ObjectLength`, `HashDigestLength`
and `AlgorithmName`. Unsupported algorithms, unsupported properties and invalid handles return errors.
The implementation is self-contained and works in the fully static loader.

**msimg32 drawing shims:** `GradientFill` draws horizontal and vertical rectangle gradients and triangle gradients.
`AlphaBlend` scales with nearest-neighbor sampling and blends with constant or premultiplied per-pixel alpha.
Both draw only to 32-bit uncompressed memory bitmaps created with `gdi32.dll` `CreateCompatibleDC`, `CreateDIBSection`
and `SelectObject`, and released with `DeleteDC` and `DeleteObject`. Top-down and bottom-up bitmaps are supported.
Destination drawing is clipped to the bitmap. Invalid handles, malformed meshes, unsupported blend flags and source
rectangles outside the source bitmap return failure. There is still no display device context.

**SHLWAPI registry and URL shims:** `SHGetValueW`, `SHSetValueW`, `SHDeleteValueW` and `SHDeleteKeyW` use a private
in-memory registry under the predefined root keys. Key and value names are case-insensitive, setting a value creates
missing subkeys, and deleting a key removes its descendants. The registry is limited to 64 MiB, is cleared for each
program run, and is not shared with Wine or written to disk. `UrlEscapeW` percent-encodes URLs with the documented
escape flags. SHLWAPI ordinal 219 is `QISearch`, a separate COM interface lookup function described below.

**WinINet shims:** The diagnostic loader has no network access. `InternetOpenW`, `InternetConnectW`,
`HttpOpenRequestW` and `InternetOpenUrlW` always return NULL, and `HttpSendRequestA`, `InternetReadFile`,
`HttpQueryInfoW`, `InternetSetOptionW`, `InternetGetLastResponseInfoA` and `InternetCloseHandle` always return FALSE.
All ten set `GetLastError()` to `ERROR_INTERNET_DISCONNECTED` (12163). No Internet handles are created and no files
or network connections are opened. `InternetReadFile` sets its byte count to zero when that output pointer is present;
other output buffers are left unchanged. These imports are counted as resolved because they bind to a shim, but they
do not provide working network functionality.

**OLEAUT32 shims:** `SysAllocString`, `SysFreeString`, `VariantInit`, `VariantClear` and `VariantChangeType`
resolve by name and by ordinals 2, 6, 8, 9 and 12, for both ordinary and delay-load imports. SHLWAPI ordinal 219 (`QISearch`) also resolves; the three fail-closed OLEAUT32 ordinals below also resolve; all other ordinal imports remain unresolved. Strings use the standard BSTR length prefix.
At most 2,048 strings and 16 MiB in total are allocated, and each string holds at most 1 MiB of UTF-16 data;
remaining strings are released at the start and end of each program run. Variants support empty and null values,
signed and unsigned integers, single and double floating-point values, booleans and strings. Arrays, references,
COM objects and other variant types return `DISP_E_BADVARTYPE`. A failed conversion leaves the destination unchanged;
the destination must be initialized before conversion. Numeric string conversions use a locale-independent decimal format.

**Unavailable dialog and system shims:** `comdlg32.dll` `ChooseColorW`, `GetSaveFileNameW` and `GetOpenFileNameW`,
`userenv.dll` `GetUserProfileDirectoryW`, `powrprof.dll` `CallNtPowerInformation`, `virtdisk.dll` `OpenVirtualDisk`
and `CompactVirtualDisk`, and `mpr.dll` `WNetAddConnection2W` always fail. They set the last error to 50
(`ERROR_NOT_SUPPORTED`). The dialog and profile functions return FALSE; the virtual disk and network functions return 50;
`CallNtPowerInformation` returns `STATUS_NOT_SUPPORTED` (0xC00000BB). `OpenVirtualDisk` clears a non-null output handle.
Other caller data is left unchanged, and no dialogs, disks or network connections are opened. These imports count as
resolved because they bind to a shim, but they do not provide the corresponding functionality.

**Unavailable COM, internet session and UI Automation shims:** `shlwapi.dll` `QISearch` (by name and ordinal 219),
`urlmon.dll` `CoInternetGetSession`, and `uiautomationcore.dll` `UiaRaiseStructureChangedEvent`,
`UiaGetReservedNotSupportedValue`, `UiaRaiseAutomationEvent`, `UiaReturnRawElementProvider` and `UiaHostProviderFromHwnd`
always fail. `QISearch` returns `E_NOINTERFACE`; `UiaReturnRawElementProvider` returns zero, exposing no provider;
the others return `E_NOTIMPL`. All seven set the last error to 50 (`ERROR_NOT_SUPPORTED`) and clear non-null output
pointers. They do not inspect input objects, create internet sessions or send accessibility events. They count as
resolved because they bind to a shim, but they do not provide the corresponding functionality.

**Unavailable GDI+ lifecycle and cleanup shims:** `gdiplus.dll` provides fail-closed shims for
`GdiplusStartup`, `GdiplusShutdown`, `GdipAlloc`, `GdipFree`, `GdipDeleteBrush`, `GdipDeleteFont`,
`GdipDeleteFontFamily`, `GdipDeleteGraphics`, `GdipDeleteMatrix`, `GdipDeletePath`, `GdipDeletePen`,
`GdipDeleteRegion`, `GdipDeleteStringFormat`, `GdipDisposeImage` and `GdipDisposeImageAttributes`.
Startup and the delete and dispose calls return GDI+ status 6 (`NotImplemented`), and `GdipAlloc` returns NULL.
`GdiplusShutdown` and `GdipFree` return no value. All fifteen set the last error to 50 (`ERROR_NOT_SUPPORTED`).
Startup clears a non-null token and the two callbacks in a non-null output structure. Nothing is allocated,
freed or drawn, and cleanup calls leave their objects untouched. These imports count as resolved because they bind
to a shim, but they do not provide GDI+ functionality.

**Unavailable GDI+ creation and cloning shims:** `gdiplus.dll` also provides fail-closed shims for
`GdipCreateImageAttributes`, `GdipCreateBitmapFromScan0`, `GdipCreateBitmapFromGraphics`,
`GdipCreateBitmapFromGdiDib`, `GdipCreateBitmapFromHBITMAP`, `GdipCreateBitmapFromStream`, `GdipCreatePath`,
`GdipCreateFont`, `GdipCreateFontFamilyFromName`, `GdipCreateFontFromDC`, `GdipCreateFontFromLogfontA`,
`GdipCreateStringFormat`, `GdipCreateRegion`, `GdipCreateMatrix`, `GdipCreateSolidFill`, `GdipCreatePen1`,
`GdipCreatePen2`, `GdipCreateHatchBrush`, `GdipCreateFromHDC`, `GdipCloneBrush`, `GdipCloneImage`,
`GdipCloneStringFormat`. All 22 return GDI+ status 6 (`NotImplemented`), set the last error to 50
(`ERROR_NOT_SUPPORTED`), and clear a non-null output pointer. They do not inspect their input objects, allocate
memory or create objects. They count as resolved because they bind to a shim, but they do not provide GDI+
functionality.

**Unavailable GDI+ query shims:** `gdiplus.dll` also provides fail-closed shims for `GdipGetImagePixelFormat`,
`GdipGetImageHorizontalResolution`, `GdipGetPropertyItem`, `GdipGetPropertyItemSize`, `GdipGetImageHeight`,
`GdipGetImageWidth`, `GdipGetFamily`, `GdipGetFamilyName`, `GdipGetLogFontW`, `GdipGetFontHeight`, `GdipGetClip`,
`GdipGetRegionHRgn`, `GdipGetRegionBounds`, `GdipGetStringFormatFlags`, `GdipGetImageEncodersSize`,
`GdipGetImageEncoders`, `GdipImageGetFrameCount`, `GdipStringFormatGetGenericDefault`,
`GdipStringFormatGetGenericTypographic`, `GdipGetGenericFontFamilySansSerif`. All 20 return GDI+ status 6
(`NotImplemented`) and set the last error to 50 (`ERROR_NOT_SUPPORTED`). They clear non-null scalar and object
outputs, the family name buffer and the region bounds rectangle. `GdipGetPropertyItem`, `GdipGetLogFontW`,
`GdipGetImageEncoders` and `GdipGetClip` leave their output buffers or existing clip region unchanged. None of them
inspects input objects, allocates memory or returns data or objects. They count as resolved because they bind to a
shim, but they do not provide GDI+ functionality.

**Unavailable GDI+ state shims:** `gdiplus.dll` also provides fail-closed shims for `GdipImageSelectActiveFrame`,
`GdipSetPageUnit`, `GdipCloneBitmapAreaI`, `GdipSetInterpolationMode`, `GdipSetSmoothingMode`,
`GdipBitmapLockBits`, `GdipBitmapUnlockBits`, `GdipSetCompositingQuality`, `GdipBitmapSetResolution`,
`GdipSetStringFormatFlags`, `GdipSetStringFormatAlign`, `GdipSetSolidFillColor`, `GdipSetImageAttributesWrapMode`,
`GdipSetTextRenderingHint`, `GdipSetCompositingMode`, `GdipSetStringFormatTrimming`,
`GdipSetStringFormatLineAlign`, `GdipSetStringFormatMeasurableCharacterRanges`, `GdipSetPropertyItem`,
`GdipSetPenDashStyle`. All 20 return GDI+ status 6 (`NotImplemented`) and set the last error to 50
(`ERROR_NOT_SUPPORTED`). They neither read nor change caller memory, including objects, bitmap data and output
pointers, and they allocate nothing. Callers must check the returned status and must not use any output after a
failure. They count as resolved because they bind to a shim, but they do not provide GDI+ functionality.

**Unavailable GDI+ transform shims:** `gdiplus.dll` also provides fail-closed shims for
`GdipTranslateWorldTransform`, `GdipRotateWorldTransform`, `GdipResetWorldTransform`, `GdipScaleWorldTransform`,
`GdipSetWorldTransform`, `GdipInvertMatrix`, `GdipTranslateMatrix`, `GdipTransformMatrixPoints`, `GdipScaleMatrix`,
`GdipRotateMatrix`. All 10 return GDI+ status 6 (`NotImplemented`) and set the last error to 50
(`ERROR_NOT_SUPPORTED`). They neither read nor change caller memory, including graphics objects, matrices and point
arrays, and they allocate nothing. They count as resolved because they bind to a shim, but they do not provide GDI+
functionality.

**Unavailable GDI+ image and text shims:** `gdiplus.dll` also provides fail-closed shims for
`GdipGetImageGraphicsContext`, `GdipMeasureString`, `GdipWindingModeOutline`, `GdipAddPathRectangleI`, `GdipGetDC`,
`GdipReleaseDC`, `GdipCreateHBITMAPFromBitmap`, `GdipSaveImageToFile`, `GdipMeasureCharacterRanges`,
`GdipImageRotateFlip`. All 10 return GDI+ status 6 (`NotImplemented`) and set the last error to 50
(`ERROR_NOT_SUPPORTED`). They clear non-null graphics, device context and bitmap outputs, and the bounding box and
optional counts returned by `GdipMeasureString`. Existing images, paths and character-range regions are left
unchanged, and `GdipSaveImageToFile` neither creates nor overwrites a file. None of them inspects input objects or
allocates memory. They count as resolved because they bind to a shim, but they do not provide GDI+ functionality.

**Unavailable GDI+ drawing shims:** `gdiplus.dll` also provides fail-closed shims for `GdipDrawLine`,
`GdipDrawImageRectRect`, `GdipDrawImageI`, `GdipDrawString`, `GdipFillPath`, `GdipFillEllipseI`,
`GdipDrawImageRectRectI`, `GdipDrawLineI`, `GdipDrawRectangleI`, `GdipFillRectangleI`, `GdipDrawPath`. All 11
return GDI+ status 6 (`NotImplemented`) and set the last error to 50 (`ERROR_NOT_SUPPORTED`). They draw nothing,
neither read nor change caller memory, invoke no callback, and allocate nothing. With these shims, every GDI+ delay
import of the pinned SumatraPDF binary binds to a shim. They count as resolved because they bind to a shim, but
they do not provide GDI+ functionality. Other GDI+ functions remain unresolved.

**Unavailable WinSCP delay-import shims:** `kernel32.dll` provides fail-closed shims for
`GetFinalPathNameByHandleW`, `GetLogicalProcessorInformation`, `GetNativeSystemInfo`, `GetSystemTimes`,
`GetTimeZoneInformationForYear`, `IsWow64Process`, `LocaleNameToLCID`, `ProcessIdToSessionId`. `advapi32.dll`
provides `RegDeleteKeyExW`, and `rpcrt4.dll` provides `UuidCreate`. All 10 set the last error to 50
(`ERROR_NOT_SUPPORTED`), neither read nor change caller memory, and allocate nothing. The kernel32 functions with a
return value return 0; `GetNativeSystemInfo` returns nothing, as its public signature is `void`, so a caller can
detect its failure only through the last error. `RegDeleteKeyExW` and `UuidCreate` return 50 directly and neither
delete a registry key nor create a UUID. These imports can be resolved statically from PE32 images, including both
RVA-based and address-based delay descriptors. The diagnostic loader still loads and executes only x86-64 PE32+
images. They count as resolved because they match a shim, but they do not provide the underlying functionality.

**Unavailable WinSCP certificate shims:** `crypt32.dll` provides fail-closed shims for `CertCloseStore`,
`CertDuplicateCertificateContext`, `CertFindCertificateInStore`, `CertFindChainInStore`,
`CertFreeCertificateContext`, `CertGetNameStringW`, `CertNameToStrW`, `CertOpenStore`, `CertOpenSystemStoreW`,
`CryptDecodeObject`, `PFXImportCertStore`. All eleven return zero or `NULL`, set the last error to 50
(`ERROR_NOT_SUPPORTED`), neither read nor change caller memory, and neither allocate nor free memory. This includes
previous certificate and chain contexts passed to the search functions. `CertFreeCertificateContext` also returns
`FALSE`, unlike the Windows function, which always returns nonzero. These imports can be resolved statically from
PE32 images; the diagnostic loader still loads and executes only x86-64 PE32+ images.

**Unavailable WinSCP theme shims:** `uxtheme.dll` provides fail-closed shims for `BeginBufferedAnimation`,
`BeginBufferedPaint`, `BufferedPaintInit`, `BufferedPaintRenderAnimation`, `BufferedPaintSetAlpha`,
`BufferedPaintStopAllAnimations`, `BufferedPaintUnInit`, `DrawThemeTextEx`, `EndBufferedAnimation`,
`EndBufferedPaint`, `OpenThemeDataForDpi`. Functions returning `HRESULT` return `E_NOTIMPL` (`0x80004001`); the
others return zero or `NULL`. All eleven set the last error to 50 (`ERROR_NOT_SUPPORTED`), draw nothing, neither
read nor change caller memory, and neither allocate nor free memory. Unlike the Windows functions,
`BeginBufferedPaint` and `BeginBufferedAnimation` leave their output device-context pointers unchanged. These
imports can be resolved statically from PE32 images; the diagnostic loader still loads and executes only x86-64
PE32+ images.

**Unavailable WinSCP DPI and gesture shims:** `user32.dll` provides fail-closed shims for
`AdjustWindowRectExForDpi`, `AreDpiAwarenessContextsEqual`, `CloseGestureInfoHandle`, `GetDpiForWindow`,
`GetGestureInfo`, `GetSystemMetricsForDpi`, `GetWindowDpiAwarenessContext`, `PhysicalToLogicalPoint`,
`SetGestureConfig`, `SystemParametersInfoForDpi`. All ten return zero, `FALSE`, or `NULL`, set the last error to 50
(`ERROR_NOT_SUPPORTED`), neither read nor change caller memory, and neither allocate nor free memory.
`GetSystemMetricsForDpi` also sets this last error, because zero can be a valid system metric. These imports can be
resolved statically from PE32 images; the diagnostic loader still loads and executes only x86-64 PE32+ images.

**Unavailable WinSCP desktop window manager shims:** `dwmapi.dll` provides fail-closed shims for
`DwmDefWindowProc`, `DwmExtendFrameIntoClientArea`, `DwmGetColorizationColor`, `DwmGetWindowAttribute`,
`DwmIsCompositionEnabled`, `DwmSetWindowAttribute`. `DwmDefWindowProc` returns `FALSE`, and the other five return
`E_NOTIMPL` (`0x80004001`). All six set the last error to 50 (`ERROR_NOT_SUPPORTED`), neither read nor change
caller memory, and neither allocate nor free memory. These imports can be resolved statically from PE32 images; the
diagnostic loader still loads and executes only x86-64 PE32+ images.

**Unavailable WinSCP input method shims:** `imm32.dll` provides fail-closed shims for `ImmAssociateContextEx`,
`ImmGetContext`, `ImmGetConversionStatus`, `ImmGetVirtualKey`, `ImmIsIME`, `ImmReleaseContext`,
`ImmSetConversionStatus`, `ImmSetOpenStatus`. `ImmGetContext` returns `NULL`, and the other seven return zero or
`FALSE`. All eight set the last error to 50 (`ERROR_NOT_SUPPORTED`), neither read nor change caller memory, and
neither allocate nor free memory. These imports can be resolved statically from PE32 images; the diagnostic loader
still loads and executes only x86-64 PE32+ images.

**Unavailable remaining WinSCP shims:** fail-closed shims are provided for `shcore.dll!GetDpiForMonitor`,
`shcore.dll!GetProcessDpiAwareness`, `shcore.dll!GetScaleFactorForMonitor`,
`shell32.dll!SHCreateItemFromParsingName`, `shell32.dll!SHGetKnownFolderPath`,
`wtsapi32.dll!WTSRegisterSessionNotification`, `wtsapi32.dll!WTSUnRegisterSessionNotification`,
`windowscodecs.dll!WICConvertBitmapSource`. The two `wtsapi32.dll` functions return `FALSE`, and the other six
return `E_NOTIMPL` (`0x80004001`). All eight set the last error to 50 (`ERROR_NOT_SUPPORTED`), neither read nor
change caller memory, and neither allocate nor free memory. Unlike the Windows functions, these shims leave output
pointers unchanged. These imports can be resolved statically from PE32 images; the diagnostic loader still loads
and executes only x86-64 PE32+ images.

**Unavailable 7za ordinary-import shims:** fail-closed shims are provided for `advapi32.dll!OpenProcessToken`,
`advapi32.dll!SystemFunction036`, `advapi32.dll!GetFileSecurityW`, `advapi32.dll!SetFileSecurityW`,
`advapi32.dll!RegOpenKeyExW`, `advapi32.dll!AdjustTokenPrivileges`, `advapi32.dll!LookupPrivilegeValueW`,
`advapi32.dll!RegQueryValueExW`, `advapi32.dll!RegCloseKey`, `user32.dll!CharUpperW`, `user32.dll!CharPrevExA`. The
three registry functions return `ERROR_NOT_SUPPORTED` (50), and the other eight return `FALSE` or `NULL`. All
eleven set the last error to 50, neither read nor change caller memory, and neither allocate nor free memory.
Unlike the Windows functions, these shims leave output values unchanged.

**7za OLEAUT32 & USER32 character shims:** `oleaut32.dll` ordinals 4 (`SysAllocStringLen`), 7 (`SysStringLen`), and
10 (`VariantCopy`) are clean-room implementations backed by the tracked BSTR table (supporting embedded NULs,
`SysAllocStringLen(NULL, len)` zero-initialized BSTRs, deep-copied `VT_BSTR` variants, and fail-closed rejection of
untracked BSTR pointers). `user32.dll!CharUpperW` (single-character atom and in-place UTF-16 string) and
`user32.dll!CharPrevExA` (ASCII and UTF-8 CP 65001 step-back with clamping) are also implemented cleanly.

**Per-thread TEB through GS:** before an EXE entry point runs, and at the start of every thread created through
`_beginthreadex`/`CreateThread`, the loader maps a zeroed 8 KiB block and sets it as the thread's GS segment base
(`arch_prctl(ARCH_SET_GS)`). Only the publicly documented x64 `NT_TIB`/TEB header fields are filled in:
`ExceptionList` (`gs:0x00`, -1), `StackBase` (`gs:0x08`, top of the thread stack), `StackLimit` (`gs:0x10`, the
lowest usable address of the thread stack, or 0 when it is unknown), `Self` (`gs:0x30`), `ClientId` (`gs:0x40`/`gs:0x48`,
process and thread id) and a zeroed PEB pointer (`gs:0x60`). Compiler stack-probe helpers compare against
`StackLimit` and, when the new stack pointer is below it, store a zero byte at every page from `StackLimit` down.
Windows lowers `StackLimit` as its guard page is touched; nothing does that here, so `StackLimit` is the stack
floor and probes only run on a real overflow. An earlier version used the page of the stack pointer at install
time, and those probe stores zeroed bytes inside live frames once the stack grew past it, which made
multi-threaded `.7z` test and extract fail at random (about 1 run in 20). The block is removed and GS reset to 0
when the EXE returns or the thread finishes. Without it, any GS-relative read faults (`.7z` test and extract in
pinned `7za.exe` used to crash with SIGSEGV inside its stack probe).

**Guest 7-Zip round trip (test-only):** `guest_7za_roundtrip/verify_7za_roundtrip.py --stage DIR` builds
`wcos-peload`, copies it with the pinned `7za.exe` (SHA-256 checked, never committed) into
`DIR/usr/local/lib/wcos-7za-roundtrip-test/` with a SHA-256 manifest, and enables
`wcos-7za-roundtrip-test.service`. Pass `--extra-units DIR` to `run-uefi-qemu.sh` on a disposable image. In the
guest the unit generates three files (one 300 KB), then for `.zip` and `.7z` creates, lists, tests and extracts
an archive and compares every file with `cmp`, printing one `7ZA-ROUNDTRIP: PASS <step>` line per step and
`7ZA-ROUNDTRIP: RESULT GUEST PASS` (or `RESULT FAIL: ...`). Run the script with no flags for the same checks on
the host.

**Working MSVCRT memory and string functions:** `msvcrt.dll` provides working implementations of `memcpy`,
`memmove`, `memset`, `memcmp`, `strlen`, `strcmp`, `wcscmp` and `wcsstr`, using the Windows x64 calling convention.
`size_t` is 64-bit and Windows `wchar_t` is an unsigned 16-bit code unit. Comparisons treat bytes and wide code
units as unsigned and return -1, 0 or 1. These functions allocate nothing and preserve the last error.

With a count of zero, `memcpy`, `memmove` and `memset` return the destination, and `memcmp` returns zero; none of
them reads or writes memory, so null pointers are accepted for a zero count. Empty strings have length zero and
compare equal. `wcsstr` returns the start of the searched string for an empty substring, and null when no match
exists. All other calls require valid buffers or null-terminated strings.

`memmove` supports overlapping regions in either direction. ISO C leaves overlapping `memcpy` undefined, but this
`memcpy` also preserves the original source contents, like `memmove`. `memcmp` accepts overlapping inputs because
it only reads them. `memset` affects a single region. String functions accept overlapping inputs, including
identical strings, because they only read them; comparisons stop at the first difference or terminator. Other
`msvcrt.dll` imports remain unresolved.

**Working MSVCRT allocation functions:** `msvcrt.dll` provides working implementations of `malloc`, `realloc` and
`free`, using the Windows x64 calling convention and 64-bit sizes. Returned blocks are aligned to at least 16
bytes. Newly allocated memory and the additional bytes of a grown block are uninitialized. Unlike the KERNEL32 heap
shims, these functions have no fixed 64 MiB limit per allocation.

`malloc(0)` and `realloc(NULL, 0)` return a distinct, freeable block. `realloc(NULL, size)` behaves like
`malloc(size)`. Resizing a non-null block to zero frees it and returns null. Otherwise, resizing preserves the
smaller of the old and new sizes in bytes. `free(NULL)` does nothing.

If the host cannot allocate memory, `malloc` and `realloc` return null and set the last error to 8
(`ERROR_NOT_ENOUGH_MEMORY`). A failed resize leaves the original block and its contents unchanged. Successful calls
preserve the last error. Freeing or resizing a pointer that is not a live MSVCRT allocation terminates the program
with exit code 3.

Any remaining MSVCRT allocations are released when the loaded program returns or calls `ExitProcess`, when it
terminates through an unimplemented import or an invalid allocation, and at normal host process exit for
allocations made outside a loaded program.

**Working KERNEL32 time functions:** `kernel32.dll` provides working implementations of `CompareFileTime`,
`FileTimeToSystemTime`, `FileTimeToDosDateTime` and `DosDateTimeToFileTime`, using the Windows x64 calling
convention. File times count 100 ns intervals since 1601-01-01. `CompareFileTime` compares all 64 bits as unsigned
values and returns -1, 0 or 1. None of these conversions applies a time zone or daylight saving adjustment.

`FileTimeToSystemTime` accepts values from zero through `0x7fffffffffffffff`, which ends on 30828-09-14, and
truncates fractional time to milliseconds. Sunday is weekday 0. The DOS formats cover 1980-01-01 through 2107-12-31
with two-second precision; converting to DOS time truncates to the preceding even second. The Gregorian leap-year
rules apply, including the non-leap centuries 1700, 1800, 1900 and 2100.

Conversions fail with error 87 (`ERROR_INVALID_PARAMETER`) for null pointers, out-of-range times and invalid DOS
dates or times, and leave their outputs unchanged. `CompareFileTime` also sets error 87 and returns zero if either
pointer is null. Successful calls preserve the last error.

**Working KERNEL32 virtual memory functions:** `kernel32.dll` provides working implementations of `VirtualAlloc`
and `VirtualFree`, using the Windows x64 calling convention. Reservations are aligned to 64 KiB and pages are 4
KiB. A region can be reserved and committed together, or reserved first and committed in parts. `MEM_COMMIT` with a
null address also creates a new committed region. Newly committed and recommitted decommitted pages are
zero-filled; committing an already committed page preserves its contents and applies the requested protection.
`MEM_TOP_DOWN` is accepted as a hint. Each reservation is limited to 4 GiB.

Supported protections are no access, read-only, read-write, execute and execute-read. Writable-and-executable
protections, including write-copy executable protection, fail with error 5 (`ERROR_ACCESS_DENIED`) and create no
mapping. Other unsupported protections and allocation types fail with error 50 (`ERROR_NOT_SUPPORTED`). Invalid
sizes, flags or protection values fail with error 87 (`ERROR_INVALID_PARAMETER`). Addresses outside a tracked
region, occupied fixed addresses and ranges crossing a region's end fail with error 487 (`ERROR_INVALID_ADDRESS`).
Host allocation failures return error 8 (`ERROR_NOT_ENOUGH_MEMORY`).

`MEM_DECOMMIT` discards the contents of the selected pages and keeps the address range reserved. `MEM_RELEASE`
requires the original base address and a size of zero, and releases the whole region. Successful calls preserve the
last error. Any remaining regions are released when the loaded program ends and at normal host process exit.

**Working MSVCRT standard streams:** `msvcrt.dll` exports the data array `_iob` and working implementations of
`fflush`, `fputc`, `fputs` and `fgetc`, using the Windows x64 calling convention. The first three 48-byte entries
of `_iob` are standard input, standard output and standard error, connected to host file descriptors 0, 1 and 2.
The remaining entries are unused. Streams are unbuffered and transfer bytes unchanged, without translating newlines
or treating Ctrl-Z as end-of-file. `fgetc` returns an unsigned byte or -1 at end-of-file or on error; `fputc`
writes and returns the character converted to an unsigned byte; `fputs` writes a string without adding a newline.

The end-of-file indicator remains set until the loaded program ends, and stream indicators are reset before the
next program. Null, unknown or wrong-direction streams return -1 without accessing unknown memory. A null string
passed to `fputs` also returns -1. `fflush(NULL)` checks both output streams and returns -1 if either descriptor is
closed. Failures set the last error and, for known streams, the stream's error indicator. Successful calls preserve
the last error.

**Working MSVCRT startup and exit:** `msvcrt.dll` provides working Windows x64 implementations of `__getmainargs`,
`_initterm`, `_onexit`, `exit` and `_exit`. `__getmainargs` parses the command line into null-terminated argument
and environment arrays, copying the host environment; a wildcard flag of 1 expands `*` and `?` in arguments other
than the program name. The optional startup information is ignored. `_initterm` calls each non-null initializer in
order, and `_onexit` registers up to 65536 exit callbacks.

`exit` runs registered callbacks in reverse order, including callbacks registered by those callbacks, then flushes
standard output and standard error. `_exit` skips callbacks and the CRT flush. Both return the requested exit code
to the loader and release the program's arguments, environment, callbacks and remaining allocations. The current
MSVCRT streams are unbuffered, so their output is already written when each write returns. Returning directly from
the entry point or calling `ExitProcess` releases memory without running CRT exit callbacks.

**MSVCRT initial environment, startup settings and file descriptors:** `__initenv` is a data export pointing to a
copy of the environment captured before the program starts; later changes to the host environment do not change it.
`_fmode` and `_commode` are writable data exports that start as `_O_TEXT` (0x4000) and 0. `__setusermatherr` stores
or clears a math error handler, and `__set_app_type` records an application type of 0 (unknown), 1 (console) or
2 (GUI). These four settings are only stored: the loader has no MSVCRT math functions or MSVCRT file-opening
functions that would use them, and its standard streams remain unbuffered. All of this state is reset when the
program ends. `_isatty` reports whether a standard descriptor is a terminal. `_get_osfhandle` returns the same
handle as `GetStdHandle` for descriptors 0, 1 and 2, -2 for a closed standard descriptor, and -1 for any other
descriptor. Both descriptor functions support only the three standard descriptors.

**KERNEL32 console, code page and version:** `SetConsoleMode` changes the host terminal settings for the three
standard handles. Input supports processed, line, echo and virtual-terminal modes; output supports processed output,
end-of-line wrapping, virtual-terminal processing and disabling newline conversion. Other mode flags fail with
`ERROR_INVALID_PARAMETER`. Redirected streams fail with `ERROR_INVALID_HANDLE`. Original terminal settings are
restored when the program ends.

`GetConsoleScreenBufferInfo` reads the terminal dimensions and queries the cursor position with a terminal escape
sequence. If the terminal does not answer, or input is already waiting, the cursor is reported as 0,0. Input arriving
during the query can be consumed. The color attribute is always reported as light gray on black, and a terminal with
no reported size is treated as 80 by 24.

`SetConsoleCtrlHandler` registers up to 32 handlers and calls them on a separate thread, most recent first.
`SIGINT`, `SIGQUIT` and `SIGHUP` map to Ctrl+C, Ctrl+Break and close events. A null handler ignores or restores Ctrl+C.
If no handler handles an event, the program ends with `0xC000013A`. Removing the last handler, or ending the program,
restores the previous signal dispositions.

`GetOEMCP` returns 65001 because the loader uses UTF-8. `SetFileApisToOEM` records the choice of that same code page;
the loader currently exports only wide-character file functions. `GetVersion` returns the compatibility version
10.0.19043, matching the version reported by Wine in this project.

**Working KERNEL32 directory and file management:** `kernel32.dll` provides working Windows x64 implementations of
`CreateDirectoryW`, `RemoveDirectoryW`, `DeleteFileW`, `MoveFileW`, `GetCurrentDirectoryW` and
`SetCurrentDirectoryW`. Paths use the same strict UTF-16 conversion as `CreateFileW`: both slash types are
accepted, while drive letters, UNC paths and device namespaces are unsupported. `GetCurrentDirectoryW` returns the
host's absolute path with forward slashes, and its lengths count UTF-16 code units. The loader restores its
original working directory when a loaded program finishes.

`CreateDirectoryW` creates only the final directory and rejects custom security attributes. `RemoveDirectoryW`
removes only empty directories and refuses to remove the current directory. `DeleteFileW` refuses directories and
read-only files, and deletes symbolic links themselves. Deleting or moving a file opened without delete sharing
fails with a sharing violation. `MoveFileW` never replaces an existing destination; it copies regular files and
symbolic links when moving between file systems, and rejects cross-file-system directory moves. Deletion is
immediate rather than deferred until open handles close.

**Working KERNEL32 file search and information:** `kernel32.dll` provides working Windows x64 implementations of
`FindFirstFileW`, `FindNextFileW`, `FindClose`, `GetFileAttributesW` and `GetFileInformationByHandle`.
Searches enumerate one directory, including `.` and `..` when they match. The final path component may contain
`*` (zero or more characters) or `?` (one Unicode character); `*.*` matches every entry. Matching ignores case for
the Basic Multilingual Plane and a few supplementary alphabets. A search without wildcards prefers an exactly
matching name and otherwise finds a case-insensitive match. Host names that are not valid UTF-8 or do not fit in
the returned name field are skipped, and no 8.3 alternate names are generated. Up to 64 searches can be open at
once; search handles must be closed with `FindClose`, and any remaining searches are released when the program ends.

Symbolic links are reported as reparse points without following them. Dot-prefixed names are reported as hidden,
and files without write permissions are reported as read-only. Creation time comes from the host filesystem when
available and is zero otherwise. `GetFileInformationByHandle` reads the open file itself, so it still works after
the file is unlinked.

**Working KERNEL32 file position, time and attributes:** `kernel32.dll` provides working Windows x64 implementations of
`GetFileSize`, `SetFilePointer`, `SetEndOfFile`, `GetTempPathW`, `SetFileTime` and `SetFileAttributesW`.
`GetFileSize` and `SetFilePointer` support 64-bit offsets and clear the last error on success. Seeking beyond the end
of a file does not change its size; `SetEndOfFile` truncates or extends the file to the current position, filling any
extension with zeroes. Truncation and timestamp changes require a handle opened for writing.

`GetTempPathW` uses the first nonempty value of `TMP`, `TEMP`, `USERPROFILE` and `TMPDIR`, falling back to `/tmp`.
It returns a lexically normalized absolute path ending in `/`, consistent with `GetCurrentDirectoryW`, without
checking that the directory exists. Drive letters and UNC paths are not supported.

`SetFileTime` changes access and modification times; NULL or zero timestamps leave a value unchanged. Explicitly set
creation times are stored in the `user.wcos.creationtime` extended attribute and returned by the file information
functions. Disabling or restoring automatic timestamp updates is not supported. `SetFileAttributesW` maps read-only
files to host write permissions and stores other supported attributes in `user.wcos.fileattributes`. It does not change
directory permissions or follow a final symbolic link. Filesystems without user extended attributes return
`ERROR_NOT_SUPPORTED` when a requested change needs them.

**Working KERNEL32 system information, disk space and local time:** `kernel32.dll` provides working Windows x64
implementations of `GetSystemInfo`, `GlobalMemoryStatusEx`, `GetDiskFreeSpaceExW`, `GetDiskFreeSpaceW`,
`FileTimeToLocalFileTime` and `LocalFileTimeToFileTime`. `GetSystemInfo` reports the x64 architecture, page size and
the processors available to the calling process, up to 64. `GlobalMemoryStatusEx` reads current memory information
from the host and respects the process address-space limit. Its commit figures use physical memory plus swap, or the
kernel commit limit when strict accounting is enabled.

Both disk space functions accept a directory and follow symbolic links. A NULL directory refers to the filesystem
containing the current directory. `GetDiskFreeSpaceW` increases the reported cluster size if necessary to keep cluster
counts within 32 bits. Per-user disk quotas are not queried separately. Drive letters and UNC paths are not supported.
`FileTimeToLocalFileTime` and `LocalFileTimeToFileTime` apply the host's current time zone offset, including its current
daylight saving adjustment, to every converted value, and preserve 100-nanosecond precision.

**Working KERNEL32 file mappings, semaphores and multiple-object waits:** `kernel32.dll` provides working Windows x64
implementations of `CreateFileMappingW`, `OpenFileMappingW`, `MapViewOfFile`, `UnmapViewOfFile`, `WaitForMultipleObjects`,
`CreateSemaphoreW` and `ReleaseSemaphore`. `CreateFileMappingW` creates named or unnamed mappings backed by a regular file
or by zero-filled memory. Views support shared reading and writing and private copy-on-write access, and remain valid
after their mapping handles close. Executable views, image mappings, security attributes and inherited handles are not
supported. Anonymous mappings are limited to 1 GiB.

Named mappings and semaphores exist only within the current diagnostic process. A name can be reopened while at least
one handle to the object remains open. `WaitForSingleObject` and `WaitForMultipleObjects` support events, semaphores and threads.
`WaitForMultipleObjects` can wait for any one or all of up to 64 objects, and a wait for all consumes none unless every
object is signaled. If no other guest thread is running, an unsatisfied infinite wait or a wait longer than 60000 ms
fails with `ERROR_NOT_SUPPORTED`.

**Working threads, named events and processor affinity:** `msvcrt.dll!_beginthreadex` starts up to 64 concurrent host
threads, using the Windows x64 calling convention. It supports custom stack sizes and `CREATE_SUSPENDED`;
`kernel32.dll!ResumeThread` starts a suspended thread and returns its previous suspend count. Each thread has its own last
error. Closing a thread handle does not stop the thread, and a thread handle becomes signaled when the thread finishes.
Compatibility API calls are serialized by one recursive lock, which is released while a thread waits.

`CreateEventW` creates named events, and `OpenEventW` opens another handle to an existing one. Names are case-sensitive and
exist only within the current diagnostic process. Opened handles enforce the requested modify and wait access rights.
Security attributes and inherited handles are not supported.

`GetProcessAffinityMask`, `SetProcessAffinityMask` and `SetThreadAffinityMask` read and change the host processors available
to the current process and its threads. Up to 64 processors are represented. The original affinity is restored when the run
ends. When a run returns or exits, remaining guest threads are stopped at their next compatibility API call or wait and
joined before the image is released. If a thread does not stop within three seconds, the diagnostic process terminates with
exit code 3. There is no `SuspendThread` or `CreateThread` implementation.

**Limits (honest):** executes only x86-64 images; no TEB/PEB (`gs`), SEH/unwind tables, DLL loading,
resources, or full CRT thread support, so normal CRT programs don't run. Delay imports are bound at load time through the same resolver as ordinary imports; unresolved delay imports
reject the image unless `--lenient` binds them to a trap stub. Malformed delay-import tables are always rejected.
Exports and the TLS directory are parsed and reported but not acted on: TLS callbacks are never run.
Images with SectionAlignment below the page size are mapped RWX. It is a test/diagnostic tool;
the product loader comes from Wine (ADR-0002).

**KERNEL32 module, process time, large page, and message APIs:** `GetLargePageMinimum` returns `0` because `VirtualAlloc` does not allocate `MEM_LARGE_PAGES`. `GetProcessTimes` validates `GetCurrentProcess()` and all four `FILETIME` pointers, returns the run's UTC creation time, zero exit time, and host kernel/user CPU time from `getrusage(RUSAGE_SELF)`. `GetModuleFileNameW` returns the command-line executable path (or `/proc/self/exe`) for `NULL`/`WIN32_HMOD_SELF` and `C:\Windows\System32\<dll>` for built-in shim module handles, truncating with `ERROR_INSUFFICIENT_BUFFER` when `nSize` is too small. `FormatMessageW` formats clean-room system error messages (`FORMAT_MESSAGE_FROM_SYSTEM`) and template strings (`FORMAT_MESSAGE_FROM_STRING` with `FORMAT_MESSAGE_ARGUMENT_ARRAY` or `FORMAT_MESSAGE_IGNORE_INSERTS`), supporting `FORMAT_MESSAGE_ALLOCATE_BUFFER` (freed by `LocalFree`) and returning `ERROR_MR_MID_NOT_FOUND` for unknown message IDs or `FORMAT_MESSAGE_FROM_HMODULE`. `LoadLibraryW` strips leading path components and resolves built-in shim DLLs with per-run refcounting, failing closed with `ERROR_MOD_NOT_FOUND` on unknown DLLs; `FreeLibrary` decrements the refcount for built-in handles and rejects invalid handles with `ERROR_INVALID_HANDLE`.

**KERNEL32 filesystem, stream, drive, and DeviceIoControl APIs:** `MoveFileWithProgressW` supports `MOVEFILE_REPLACE_EXISTING`, `MOVEFILE_COPY_ALLOWED`, `MOVEFILE_WRITE_THROUGH`, and `LPPROGRESS_ROUTINE` callbacks (honoring cancel/stop with `ERROR_REQUEST_ABORTED`), while rejecting `MOVEFILE_DELAY_UNTIL_REBOOT` with `ERROR_NOT_SUPPORTED`. `CreateHardLinkW` creates POSIX hard links for non-directory files (`ERROR_ALREADY_EXISTS` on existing target, `ERROR_ACCESS_DENIED` on directories). `FindFirstStreamW` and `FindNextStreamW` expose the default `::$DATA` stream with real file size on regular files and return `ERROR_HANDLE_EOF` for directories or subsequent calls, closing cleanly via `FindClose`. `GetLogicalDriveStringsW` exposes `C:\` with Win32 buffer-sizing semantics. `DeviceIoControl` validates open file handles and handles `FSCTL_SET_SPARSE`, `FSCTL_GET_REPARSE_POINT` (`ERROR_NOT_A_REPARSE_POINT`), and `FSCTL_QUERY_ALLOCATED_RANGES`, failing closed with `ERROR_INVALID_FUNCTION` on unsupported IOCTLs.

**MSVCRT CRT lifecycle and minimal C++/SEH exception-runtime exports:** `_cexit` runs `_onexit` callbacks in LIFO order and flushes stdio without exiting; `_c_exit` clears `_onexit` callbacks without invoking them; `__dllonexit` appends to caller-owned `[*pbegin, *pend)` tables; `_XcptFilter`, `__C_specific_handler`, and `__CxxFrameHandler` return continue-search; `??1type_info@@UEAA@XZ` is a safe no-op; and `?terminate@@YAXXZ`, `_purecall`, and `_CxxThrowException` fail closed via `_exit(3)` (unwinding cleanly inside `win32_run_exe`).

## Pre-run security gate

A build configured with `-DWCOS_PE_GATE_PATH="\"/abs/path/pe_prerun_gate.py\""` runs the
security pre-run gate (`docs/security/PE_PRERUN_GATE.md`) as a separate process before
`--run` (or the `wcos-binfmt` entry) maps anything: `python3 -I <gate> check --with-imports -- FILE`,
with stdin and stderr on `/dev/null` and an environment of only `PATH` and `LC_ALL`.
The program runs only when the gate exits 0 with exactly one JSON line whose schema is
`wcos-pe-prerun-gate-v1`, decision `allow`, reason `clean`, and whose `sha256` equals the
SHA-256 of the bytes the loader read and maps. Anything else (a block, a missing gate or
interpreter, a crash, extra or malformed output, a timeout after `WCOS_PE_GATE_TIMEOUT_S`,
default 120 s, or a hash mismatch) exits `126` with one line,
`wcos-peload: blocked by security scan (<reason>)`. Optional build defines:
`WCOS_PE_GATE_PYTHON` (default `/usr/bin/python3`), and `WCOS_PE_GATE_DEFINITIONS` with
`WCOS_PE_GATE_KEYS` for a signed definition set. A gated build has no runtime flag or
environment variable that skips the gate. Builds without `WCOS_PE_GATE_PATH` (developer and
unit-test builds) run no gate. `LoadLibrary` currently returns only built-in modules and never
maps a DLL from disk, so the runtime scan service is not needed by this loader yet.
Contract: `tests/test_peloader_prerun_gate_contract.py`.
