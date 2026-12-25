/* SPDX-License-Identifier: MPL-2.0 */
/* Fixture: import-light console EXE, no CRT. Uses a static pointer table so
 * the image carries DIR64 base relocations, which the loader must apply when
 * it cannot map at the preferred ImageBase. Built with mingw-w64. */
#include <windows.h>

#define HELLO_MIN_MAX_LINE_BYTES 4096U

/* non-static and read through a volatile index so the compiler keeps the
 * table (and its absolute pointers) instead of folding it away */
const char *lines[] = {
    "Hello from a Windows PE executable, loaded by wcos-peload!\r\n",
    "pointer table resolved through base relocations: OK\r\n",
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(lines) / sizeof(lines[0]) == 2U, "expected 2 relocation lines");
_Static_assert(HELLO_MIN_MAX_LINE_BYTES <= 65536U, "line bound too large");
#endif

void __stdcall start(void)
{
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD written = 0;
    int write_failed = 0;
    if (out != NULL && out != INVALID_HANDLE_VALUE) {
        for (volatile unsigned i = 0; i < sizeof lines / sizeof lines[0]; i++) {
            const char *s = lines[i];
            if (s != NULL) {
                int len = lstrlenA(s);
                if (len > 0 && (unsigned)len <= HELLO_MIN_MAX_LINE_BYTES) {
                    if (!WriteFile(out, s, (DWORD)len, &written, NULL)) {
                        write_failed = 1;
                    }
                }
            }
        }
    }
    if (write_failed) {
        ExitProcess(1);
    }
    ExitProcess(42);
}
