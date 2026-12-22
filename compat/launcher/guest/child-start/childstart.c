/* SPDX-License-Identifier: MIT
 * The DLL that parent.exe loads at run time, so its file is opened after the program has started. */
__declspec(dllexport) int childstart_value(void)
{
    return 42;
}
