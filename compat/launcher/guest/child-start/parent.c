/* SPDX-License-Identifier: MIT
 * Loads childstart.dll, then starts child.exe with CreateProcessW, both from this program's own folder.
 * Purpose: see which kernel checks and launcher scans happen for a program and a DLL opened from inside Wine.
 * Exit 0 only if the DLL answered 42 and the child exited with 7. */
#include <windows.h>
#include <stdio.h>
#include <wchar.h>

#define CHILDSTART_WAIT_MS 120000U
#define CHILDSTART_EXPECTED_DLL_VAL 42
#define CHILDSTART_EXPECTED_EXIT 7U

static int valid_sibling_name(const wchar_t *name)
{
    if (!name || !name[0]) return 0;
    for (size_t i = 0; name[i]; i++) {
        wchar_t ch = name[i];
        if (ch < 0x20 || ch == 0x7f || ch == L'\\' || ch == L'/') return 0;
    }
    if (wcscmp(name, L".") == 0 || wcscmp(name, L"..") == 0) return 0;
    return 1;
}

static int sibling(wchar_t *out, size_t out_cap, const wchar_t *name)
{
    if (!out || out_cap == 0 || !valid_sibling_name(name)) return 0;
    DWORD n = GetModuleFileNameW(NULL, out, (DWORD)out_cap);
    if (n == 0 || (size_t)n >= out_cap) return 0;
    for (DWORD i = 0; i < n; i++) {
        if (out[i] < 0x20 || out[i] == 0x7f) return 0;
    }
    while (n > 0 && out[n - 1] != L'\\' && out[n - 1] != L'/') n--;
    if (n == 0) return 0;
    size_t nlen = wcslen(name);
    if (nlen >= out_cap || (size_t)n > out_cap - 1 - nlen) return 0;
    wmemcpy(out + n, name, nlen);
    out[(size_t)n + nlen] = L'\0';
    return 1;
}

int main(int argc, char **argv)
{
    wchar_t dll[MAX_PATH], exe[MAX_PATH];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    HMODULE mod;
    FARPROC fn;
    DWORD code = 0;
    int value;

    (void)argv;
    if (argc != 1 || !argv || !argv[0]) return 2;

    printf("CHILDSTART parent pid=%lu\n", (unsigned long)GetCurrentProcessId());
    fflush(stdout);
    if (!sibling(dll, MAX_PATH, L"childstart.dll") || !sibling(exe, MAX_PATH, L"child.exe")) {
        printf("CHILDSTART FAIL path\n");
        return 1;
    }
    mod = LoadLibraryW(dll);
    fn = mod ? GetProcAddress(mod, "childstart_value") : NULL;
    if (!fn) {
        printf("CHILDSTART FAIL dll error=%lu\n", (unsigned long)GetLastError());
        if (mod) FreeLibrary(mod);
        return 2;
    }
    value = ((int (*)(void))(void (*)(void))fn)();
    printf("CHILDSTART dll value=%d\n", value);
    fflush(stdout);
    if (value != CHILDSTART_EXPECTED_DLL_VAL) {
        FreeLibrary(mod);
        return 2;
    }

    ZeroMemory(&si, sizeof si);
    si.cb = sizeof si;
    ZeroMemory(&pi, sizeof pi);
    if (!CreateProcessW(exe, NULL, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
        printf("CHILDSTART FAIL start error=%lu\n", (unsigned long)GetLastError());
        FreeLibrary(mod);
        return 3;
    }
    if (WaitForSingleObject(pi.hProcess, CHILDSTART_WAIT_MS) != WAIT_OBJECT_0 || !GetExitCodeProcess(pi.hProcess, &code)) {
        printf("CHILDSTART FAIL wait\n");
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        FreeLibrary(mod);
        return 4;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    FreeLibrary(mod);
    printf("CHILDSTART child exit=%lu\n", (unsigned long)code);
    if (code != CHILDSTART_EXPECTED_EXIT) return 5;
    printf("CHILDSTART OK\n");
    return 0;
}
