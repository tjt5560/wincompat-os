/* SPDX-License-Identifier: MPL-2.0 */
/* Fixture: GUI-subsystem EXE importing user32!MessageBoxA (no CRT). */
#include <windows.h>

#define MSGBOX_TEXT "WCOS can call user32 from a PE image."
#define MSGBOX_TITLE "WCOS"

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(MSGBOX_TEXT) > 1U && sizeof(MSGBOX_TITLE) > 1U,
               "MessageBoxA text and title must be non-empty");
#endif

void __stdcall start(void)
{
    int r = MessageBoxA(NULL, MSGBOX_TEXT, MSGBOX_TITLE, MB_OK);
    ExitProcess(r == IDOK ? 0 : 1);
}
