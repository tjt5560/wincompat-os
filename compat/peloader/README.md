# wcos-peload — clean-room PE/COFF loader prototype

Written from the public PE Format specification only (see docs/LEGAL_CLEANROOM.md).

| File | Purpose |
|---|---|
| `src/pe.c`, `src/pe.h` | bounds-checked parser: DOS/PE headers, PE32 and PE32+, data directories, sections, imports, base relocations |
| `src/loader.c` | maps x86-64 images (preferred base via `MAP_FIXED_NOREPLACE`, else relocate), binds imports, page protections |
| `src/win32.c` | 14 shim functions (kernel32 + user32!MessageBoxA) using `__attribute__((ms_abi))`; `ExitProcess` longjmps back |
| `src/main.c` | CLI; runs in binfmt_misc mode when invoked as `wcos-binfmt` |
| `tests/test_pe.c` | 29 checks: fixture parsing, malformed input, every truncated prefix, 20k mutations, run/relocate/strict/lenient in a forked child |
| `tests/cli_tests.sh` | 25 end-to-end CLI checks (13 for `--json`) |
| `fixtures/` | mingw-w64 sources + committed binaries |

```sh
make test                                   # normal + ASan/UBSan + CLI
build/wcos-peload --report fixtures/bin/hello_min.exe
build/wcos-peload --run fixtures/bin/hello_min.exe; echo $?        # prints 2 lines, exit 42
build/wcos-peload --coverage fixtures/bin/hello_crt.exe            # 2/47 imports implemented
build/wcos-peload --coverage --json fixtures/bin/hello_crt.exe     # same, machine-readable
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
The resolver is still the 14-function M0 shim; reading Wine `.spec` files is the next step.

**Limits (honest):** executes only x86-64 images; no TEB/PEB (`gs`), TLS, SEH/unwind tables,
DLL loading, delay imports, exports, resources, or threads, so normal CRT programs don't run.
Images with SectionAlignment below the page size are mapped RWX. It is a test/diagnostic tool;
the product loader comes from Wine (ADR-0002).
