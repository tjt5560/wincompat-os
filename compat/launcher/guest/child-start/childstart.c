/* SPDX-License-Identifier: MIT
 * The DLL that parent.exe loads at run time, so its file is opened after the program has started. */
#define CHILDSTART_EXPORT_VALUE 42

__declspec(dllexport) int childstart_value(void)
{
    return CHILDSTART_EXPORT_VALUE;
}
