/* SPDX-License-Identifier: MIT
 * Loads childstart.dll, then starts child.exe with CreateProcessW, both from this program's own folder.
 * Purpose: see which kernel checks and launcher scans happen for a program and a DLL opened from inside Wine.
 * Exit 0 only if the DLL answered 42 and the child exited with 7. */
#include <windows.h>
#include <stdio.h>

static int sibling(wchar_t *out, const wchar_t *name)
{
    DWORD n = GetModuleFileNameW(NULL, out, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return 0;
    while (n > 0 && out[n - 1] != L'\\') n--;
    if (n + wcslen(name) >= MAX_PATH) return 0;
    wcscpy(out + n, name);
    return 1;
}

int main(void)
{
    wchar_t dll[MAX_PATH], exe[MAX_PATH];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    HMODULE mod;
    FARPROC fn;
    DWORD code = 0;
    int value;

    printf("CHILDSTART parent pid=%lu\n", GetCurrentProcessId());
    fflush(stdout);
    if (!sibling(dll, L"childstart.dll") || !sibling(exe, L"child.exe")) {
        printf("CHILDSTART FAIL path\n");
        return 1;
    }
    mod = LoadLibraryW(dll);
    fn = mod ? GetProcAddress(mod, "childstart_value") : NULL;
    if (!fn) {
        printf("CHILDSTART FAIL dll error=%lu\n", GetLastError());
        return 2;
    }
    value = ((int (*)(void))(void (*)(void))fn)();
    printf("CHILDSTART dll value=%d\n", value);
    fflush(stdout);
    if (value != 42) return 2;

    ZeroMemory(&si, sizeof si);
    si.cb = sizeof si;
    if (!CreateProcessW(exe, NULL, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
        printf("CHILDSTART FAIL start error=%lu\n", GetLastError());
        return 3;
    }
    if (WaitForSingleObject(pi.hProcess, 120000) != WAIT_OBJECT_0 || !GetExitCodeProcess(pi.hProcess, &code)) {
        printf("CHILDSTART FAIL wait\n");
        TerminateProcess(pi.hProcess, 1);
        return 4;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    printf("CHILDSTART child exit=%lu\n", code);
    if (code != 7) return 5;
    printf("CHILDSTART OK\n");
    return 0;
}
