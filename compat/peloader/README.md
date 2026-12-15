# wcos-peload — clean-room PE/COFF loader prototype

Written from the public PE Format specification only (see docs/LEGAL_CLEANROOM.md).

| File | Purpose |
|---|---|
| `src/pe.c`, `src/pe.h` | bounds-checked parser: DOS/PE headers, PE32 and PE32+, data directories, sections, imports, base relocations |
| `src/loader.c` | maps x86-64 images (preferred base via `MAP_FIXED_NOREPLACE`, else relocate), binds imports, page protections |
| `src/win32.c` | 14 shim functions (kernel32 + user32!MessageBoxA) using `__attribute__((ms_abi))`; `ExitProcess` longjmps back |
| `src/main.c` | CLI; runs in binfmt_misc mode when invoked as `wcos-binfmt` |
| `tests/test_pe.c` | 29 checks: fixture parsing, malformed input, every truncated prefix, 20k mutations, run/relocate/strict/lenient in a forked child |
| `tests/cli_tests.sh` | 12 end-to-end CLI checks |
| `fixtures/` | mingw-w64 sources + committed binaries |

```sh
make test                                   # normal + ASan/UBSan + CLI
build/wcos-peload --report fixtures/bin/hello_min.exe
build/wcos-peload --run fixtures/bin/hello_min.exe; echo $?        # prints 2 lines, exit 42
build/wcos-peload --coverage fixtures/bin/hello_crt.exe            # 2/47 imports implemented
```

**Limits (honest):** executes only x86-64 images; no TEB/PEB (`gs`), TLS, SEH/unwind tables,
DLL loading, delay imports, exports, resources, or threads, so normal CRT programs don't run.
Images with SectionAlignment below the page size are mapped RWX. It is a test/diagnostic tool;
the product loader comes from Wine (ADR-0002).
