/* wcos-wintext: scriptable window check for the WCOS Wine guest tests.
 * Written by WCOS from the public Win32 API documentation (EnumWindows, GetWindowTextW,
 * EnumChildWindows, WM_GETTEXT, WM_CLOSE). Build:
 *   x86_64-w64-mingw32-gcc -O2 -municode -o wcos-wintext.exe wcos-wintext.c -luser32
 *
 * Usage: wcos-wintext.exe [--close] TITLE-SUBSTRING [TIMEOUT-SECONDS]
 * Waits (default 60 s) for a visible top-level window whose title contains TITLE-SUBSTRING,
 * then prints, as UTF-8:
 *   WINTEXT title=<window title>
 *   WINTEXT class=<window class>
 *   WINTEXT edit=<text of the first Edit/RichEdit child, CR/LF shown as \n>   (if any)
 *   WINTEXT sci_class=<class of the first Scintilla child>                  (if any)
 *   WINTEXT sci_encoding=<Scintilla code page, SCI_GETCODEPAGE; 65001 = UTF-8>
 *   WINTEXT scintilla=<text of that Scintilla control, SCI_GETTEXT, CR/LF shown as \n>
 * Notepad++ uses Scintilla, not an Edit control, so the editor text comes from the scintilla line.
 * --class CLASS   only match top-level windows of this class ("*" = any class, the default). Pass --class Notepad++ for Notepad++ so a
 *                 dialog or another app with the file name in its title is not matched.
 * --noedit        do not read the Edit control (its text can be a file dialog's file name).
 * --saveas FILE   open Save As with Ctrl+Alt+S, type FILE and press Enter ("WINTEXT saveas=sent").
 * --save          press Ctrl+S ("WINTEXT save=sent").
 * --type TEXT     type TEXT as Unicode characters.
 * With --close it then posts WM_CLOSE to the window and waits up to 20 s for it to go away
 * (prints "WINTEXT closed=1" or "WINTEXT closed=0").
 * Exit: 0 found (and closed, with --close), 1 not found in time, 2 usage, 3 did not close. */
#define WIN32_LEAN_AND_MEAN
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static const wchar_t *g_want;
static HWND g_found;
static HWND g_edit;
static HWND g_sci;
static const wchar_t *g_cls = L"*";
static const wchar_t *g_saveas, *g_type;
static int g_save, g_noedit;
static wchar_t buf_cls[128];

static void put_utf8(const char *label, const wchar_t *w)
{
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    char *s = malloc(n > 0 ? (size_t)n : 1);
    if (!s) return;
    if (n <= 0) s[0] = 0; else WideCharToMultiByte(CP_UTF8, 0, w, -1, s, n, NULL, NULL);
    printf("WINTEXT %s=", label);
    for (char *p = s; *p; p++) {
        if (*p == '\r') continue;
        if (*p == '\n') fputs("\\n", stdout); else putchar(*p);
    }
    putchar('\n');
    free(s);
}

/* Print bytes that should be UTF-8 (Scintilla stores UTF-8 when its code page is 65001);
 * control bytes are escaped as \xNN. */
static void put_bytes(const char *label, const unsigned char *s)
{
    printf("WINTEXT %s=", label);
    for (; *s; s++) {
        if (*s == '\r') continue;
        if (*s == '\n') { fputs("\\n", stdout); continue; }
        if (*s < 0x20 || *s == 0x7f) { printf("\\x%02x", *s); continue; }
        putchar(*s);
    }
    putchar('\n');
}

/* Keyboard input to whatever has focus (SendInput, Unicode characters and virtual keys). */
static void send_vk(WORD vk, int up)
{
    INPUT in;
    memset(&in, 0, sizeof in);
    in.type = INPUT_KEYBOARD;
    in.ki.wVk = vk;
    in.ki.dwFlags = up ? KEYEVENTF_KEYUP : 0;
    SendInput(1, &in, sizeof in);
}
static void tap(WORD vk) { send_vk(vk, 0); send_vk(vk, 1); }
static void type_text(const wchar_t *w)
{
    for (; *w; w++) {
        INPUT in[2];
        memset(in, 0, sizeof in);
        in[0].type = in[1].type = INPUT_KEYBOARD;
        in[0].ki.wScan = in[1].ki.wScan = *w;
        in[0].ki.dwFlags = KEYEVENTF_UNICODE;
        in[1].ki.dwFlags = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP;
        SendInput(2, in, sizeof in);
    }
}
static void focus(HWND h)
{
    HWND fg = GetForegroundWindow();
    DWORD me = GetCurrentThreadId(), other = fg ? GetWindowThreadProcessId(fg, NULL) : 0;
    if (other && other != me) AttachThreadInput(me, other, TRUE);
    SetForegroundWindow(h);
    BringWindowToTop(h);
    if (other && other != me) AttachThreadInput(me, other, FALSE);
    Sleep(300);
}

static BOOL CALLBACK top_cb(HWND h, LPARAM lp)
{
    (void)lp;
    if (wcscmp(g_cls, L"*") != 0 && (GetClassNameW(h, buf_cls, 128) <= 0 || _wcsicmp(buf_cls, g_cls) != 0)) return TRUE;
    wchar_t title[512];
    if (!IsWindowVisible(h)) return TRUE;
    if (GetWindowTextW(h, title, 512) <= 0) return TRUE;
    if (wcsstr(title, g_want)) { g_found = h; return FALSE; }
    return TRUE;
}

static BOOL CALLBACK child_cb(HWND h, LPARAM lp)
{
    (void)lp;
    wchar_t cls[128];
    if (GetClassNameW(h, cls, 128) <= 0) return TRUE;
    if (!g_sci && _wcsnicmp(cls, L"Scintilla", 9) == 0 && IsWindowVisible(h)) g_sci = h;
    if (!g_edit && (_wcsicmp(cls, L"Edit") == 0 || wcsstr(cls, L"RichEdit") || wcsstr(cls, L"RICHEDIT"))) g_edit = h;
    return TRUE;
}

int wmain(int argc, wchar_t **argv)
{
    int i = 1, do_close = 0;
    for (; i < argc && argv[i][0] == L'-' && argv[i][1] == L'-'; i++) {
        if (wcscmp(argv[i], L"--close") == 0) do_close = 1;
        else if (wcscmp(argv[i], L"--save") == 0) g_save = 1;
        else if (wcscmp(argv[i], L"--noedit") == 0) g_noedit = 1;
        else if (wcscmp(argv[i], L"--class") == 0 && i + 1 < argc) g_cls = argv[++i];
        else if (wcscmp(argv[i], L"--saveas") == 0 && i + 1 < argc) g_saveas = argv[++i];
        else if (wcscmp(argv[i], L"--type") == 0 && i + 1 < argc) g_type = argv[++i];
        else { fprintf(stderr, "wcos-wintext: bad option\n"); return 2; }
    }
    if (i >= argc) { fprintf(stderr, "usage: wcos-wintext [--class CLASS|*] [--noedit] [--type TEXT] [--saveas FILE] [--save] [--close] TITLE-SUBSTRING [TIMEOUT-SECONDS]\n"); return 2; }
    g_want = argv[i++];
    int timeout = (i < argc) ? _wtoi(argv[i]) : 60;
    if (timeout <= 0) timeout = 60;
    for (int t = 0; t < timeout * 4 && !g_found; t++) {
        EnumWindows(top_cb, 0);
        if (!g_found) Sleep(250);
    }
    if (!g_found) { printf("WINTEXT found=0\n"); return 1; }
    wchar_t buf[512];
    printf("WINTEXT found=1\n");
    GetWindowTextW(g_found, buf, 512); put_utf8("title", buf);
    GetClassNameW(g_found, buf, 512); put_utf8("class", buf);
    EnumChildWindows(g_found, child_cb, 0);
    if (g_sci) {
        GetClassNameW(g_sci, buf, 128); put_utf8("sci_class", buf);
        printf("WINTEXT sci_encoding=%lld\n", (long long)SendMessageW(g_sci, 2139 /* SCI_GETCODEPAGE */, 0, 0));
        LRESULT n = SendMessageW(g_sci, 2183 /* SCI_GETTEXTLENGTH */, 0, 0);
        if (n < 0) n = 0;
        if (n > 1 << 20) n = 1 << 20;
        char *t = calloc((size_t)n + 2, 1);
        if (t) {
            SendMessageW(g_sci, 2182 /* SCI_GETTEXT */, (WPARAM)(n + 1), (LPARAM)t);
            put_bytes("scintilla", (unsigned char *)t);
            free(t);
        }
    }
    if (g_edit && !g_noedit) {
        LRESULT n = SendMessageW(g_edit, WM_GETTEXTLENGTH, 0, 0);
        if (n > 1 << 20) n = 1 << 20;
        wchar_t *text = calloc((size_t)n + 1, sizeof(wchar_t));
        if (text) {
            SendMessageW(g_edit, WM_GETTEXT, (WPARAM)(n + 1), (LPARAM)text);
            put_utf8("edit", text);
            free(text);
        }
    }
    fflush(stdout);
    if (g_type || g_saveas || g_save) {
        focus(g_found);
        if (g_type) { type_text(g_type); printf("WINTEXT type=sent\n"); Sleep(300); }
        if (g_saveas) {
            send_vk(VK_CONTROL, 0); send_vk(VK_MENU, 0); tap('S'); send_vk(VK_MENU, 1); send_vk(VK_CONTROL, 1);
            Sleep(2500);
            type_text(g_saveas);
            Sleep(500);
            tap(VK_RETURN);
            Sleep(2500);
            printf("WINTEXT saveas=sent\n");
        }
        if (g_save) {
            send_vk(VK_CONTROL, 0); tap('S'); send_vk(VK_CONTROL, 1);
            Sleep(1500);
            printf("WINTEXT save=sent\n");
        }
        fflush(stdout);
    }
    if (!do_close) return 0;
    PostMessageW(g_found, WM_CLOSE, 0, 0);
    for (int t = 0; t < 80; t++) {
        if (!IsWindow(g_found)) { printf("WINTEXT closed=1\n"); return 0; }
        Sleep(250);
    }
    printf("WINTEXT closed=0\n");
    return 3;
}
