/* SPDX-License-Identifier: MIT
 * The DLL that parent.exe loads at run time, so its file is opened after the program has started. */
#define CHILDSTART_EXPORT_VALUE 42

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(CHILDSTART_EXPORT_VALUE == 42, "CHILDSTART_EXPORT_VALUE must stay 42");
#endif

#ifdef _WIN32
#include <windows.h>
#define CHILDSTART_EXPORT __declspec(dllexport)

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH && hinst != NULL) {
        DisableThreadLibraryCalls(hinst);
    }
    return TRUE;
}
#else
#define CHILDSTART_EXPORT
#endif

CHILDSTART_EXPORT int childstart_value(void)
{
    return CHILDSTART_EXPORT_VALUE;
}
