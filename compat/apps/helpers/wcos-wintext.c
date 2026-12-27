/* SPDX-License-Identifier: MPL-2.0 */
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
 * --sci-type TEXT post TEXT as WM_CHAR straight to the editor control (needs no keyboard focus).
 * --cmd N         post WM_COMMAND N to the main window (Notepad++ menu IDs: IDM_FILE_SAVE 41006,
 *                 IDM_FILE_SAVEAS 41008, from the public menuCmdID.h).
 * --dialog-file F after --cmd, find the dialog the app opened, set its file-name Edit to F, press OK.
 * --dump          list the visible top-level windows (hwnd, owner, title, class) at the end.
 * --dump-all      list EVERY top-level window, hidden ones too, on one line each:
 *                   WINTEXT win hwnd=<h> owner=<h> pid=<n> vis=<0|1> en=<0|1> class=<class> title=<title>
 *                 (en=0 means the window is disabled, which is what a modal dialog does to its parent).
 * --dialog close|ok  act on a dialog of the app, after the main window was found: wait up to 20 s for a
 *                 visible top-level window that is not the main window and not a "TApplication"
 *                 (Delphi/C++Builder hidden application window), then
 *                   close: post WM_CLOSE to it (the same as its title-bar X / Esc / Close button);
 *                   ok:    post WM_COMMAND IDOK, and if it is still there after 5 s IDYES (message boxes).
 *                 Prints "WINTEXT dialog=<h> class=<c> title=<t>" and "WINTEXT dialog-action=<close|ok>
 *                 gone=<0|1>". Exit 0 dialog gone, 3 dialog still open, 4 no dialog appeared.
 * --dialog-wait N  with --dialog: wait up to N seconds (default 20) for the dialog to become visible.
 *                 The dialog must belong to the same process as the main window (same pid).
 * --wait-enabled N before --close: wait up to N s until the main window is enabled (a window with a modal
 *                 dialog open is disabled and may ignore WM_CLOSE). Prints "WINTEXT main-enabled=<0|1> waited=<s>".
 * --close-retry   with --close: wait 10 s, and if the window is still there and enabled, post WM_CLOSE once
 *                 more (prints "WINTEXT close-retry=1"), then wait 10 s more. Without it: one WM_CLOSE, 20 s.
 * --type TEXT     type TEXT as Unicode characters.
 * With --close it then posts WM_CLOSE to the window and waits up to 20 s for it to go away
 * (prints "WINTEXT closed=1" or "WINTEXT closed=0").
 * Exit: 0 found (and closed, with --close), 1 not found in time, 2 usage, 3 did not close,
 *       4 (--dialog only) no dialog appeared. */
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
#include <errno.h>
#include <limits.h>
#include <wchar.h>

#define WINTEXT_MAX_ARG_WCHARS 4096
#define WINTEXT_MAX_TIMEOUT_SECS 3600
#define WINTEXT_MAX_CMD_ID 65535

static const wchar_t *g_want;
static HWND g_found;
static HWND g_edit;
static HWND g_sci;
static int g_sci_count;
static long long g_sci_area;
static const wchar_t *g_scitype;
static int g_cmd, g_dump;
static const wchar_t *g_dlgfile;
static HWND g_dlg, g_dlg_edit;
static const wchar_t *g_cls = L"*";
static const wchar_t *g_saveas, *g_type;
static int g_save, g_noedit, g_dump_all;
static const wchar_t *g_dialog_act;
static int g_dialog_wait = 20, g_wait_enabled, g_close_retry;
static DWORD g_main_pid;
static wchar_t buf_cls[128];

static int parse_bounded_int(const wchar_t *s, int min_v, int max_v, int *out)
{
    if (!s || !s[0]) return 0;
    if (!(s[0] >= L'0' && s[0] <= L'9') && !(s[0] == L'-' && s[1] >= L'0' && s[1] <= L'9')) return 0;
    errno = 0;
    wchar_t *end = NULL;
    long v = wcstol(s, &end, 10);
    if (errno != 0 || end == s || *end != L'\0' || v < min_v || v > max_v) return 0;
    *out = (int)v;
    return 1;
}

static int valid_arg_wstr(const wchar_t *s)
{
    if (!s) return 0;
    size_t len = wcsnlen(s, WINTEXT_MAX_ARG_WCHARS + 1);
    return len <= WINTEXT_MAX_ARG_WCHARS;
}

static int is_whitespace_only_wstr(const wchar_t *s)
{
    if (!s || !s[0]) return 1;
    for (const wchar_t *p = s; *p; p++) {
        if (*p != L' ' && *p != L'\t' && *p != L'\r' && *p != L'\n' && *p != L'\v' && *p != L'\f')
            return 0;
    }
    return 1;
}

static int has_dotdot_wpath(const wchar_t *p)
{
    if (!p || !p[0]) return 1;
    const wchar_t *s = p;
    while (*s) {
        while (*s == L'/' || *s == L'\\') s++;
        if (!*s) break;
        const wchar_t *e = s;
        while (*e && *e != L'/' && *e != L'\\') e++;
        if ((e - s) == 2 && s[0] == L'.' && s[1] == L'.') return 1;
        s = e;
    }
    return 0;
}

static int valid_safe_arg_wstr(const wchar_t *s)
{
    if (!s || !s[0] || !valid_arg_wstr(s) || is_whitespace_only_wstr(s)) return 0;
    for (const wchar_t *p = s; *p; p++) {
        if (*p < 0x20 || *p == 0x7f) return 0;
    }
    return 1;
}

static int wt_is_path_delim(unsigned char c)
{
    return c == '/' || c == '\\' || c == ' ' || c == '\t' || c == '\n' || c == '\r' ||
           c == '\'' || c == '"' || c == ')';
}

static int wt_is_root_boundary(unsigned char c)
{
    return !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
             (c >= '0' && c <= '9') || c == '_' || c == '-');
}

static int wt_is_file_uri_authority_end(const char *base, const char *s)
{
    const char *p = s;
    while (p > base) {
        unsigned char c = (unsigned char)p[-1];
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
            p--;
        } else {
            break;
        }
    }
    if (p - base < 7) return 0;
    const char *f = p - 7;
    static const char scheme[7] = "file://";
    for (size_t i = 0; i < 7; i++) {
        unsigned char a = (unsigned char)f[i];
        if (a >= 'A' && a <= 'Z') a = (unsigned char)(a - 'A' + 'a');
        if (a != (unsigned char)scheme[i]) return 0;
    }
    return 1;
}

static void scrub_user_path_utf8_raw(const char *src, char *out, size_t outsz)
{
    if (!out || outsz == 0) return;
    out[0] = '\0';
    if (!src) return;
    static const char *const prefixes[] = {"/home/", "/root/", "/Users/", "/run/media/", "/media/", "/mnt/"};
    const char *s = src;
    size_t pos = 0;
    while (*s && pos + 1 < outsz) {
        int matched = 0;
        if (s == src || wt_is_path_delim((unsigned char)s[-1]) || s[-1] == '(' || s[-1] == '[' || s[-1] == '{' || s[-1] == ':' || wt_is_file_uri_authority_end(src, s)) {
            unsigned char d0 = (unsigned char)s[0];
            if (((d0 >= 'A' && d0 <= 'Z') || (d0 >= 'a' && d0 <= 'z')) && s[1] == ':' &&
                (s[2] == '\\' || s[2] == '/')) {
                const char *q = s + 2;
                while (*q == '\\' || *q == '/') q++;
                static const char users[] = "users";
                int uok = 1;
                for (size_t i = 0; i < 5; i++) {
                    unsigned char c = (unsigned char)q[i];
                    if (c >= 'A' && c <= 'Z') c = (unsigned char)(c - 'A' + 'a');
                    if (c != (unsigned char)users[i]) { uok = 0; break; }
                }
                if (uok && (q[5] == '\\' || q[5] == '/')) {
                    q += 5;
                    while (*q == '\\' || *q == '/') q++;
                    if (*q && !wt_is_path_delim((unsigned char)*q)) {
                        while (*q && !wt_is_path_delim((unsigned char)*q)) q++;
                        const char *rep = "/<user-dir>";
                        size_t rlen = strlen(rep);
                        if (pos + rlen >= outsz) rlen = outsz - 1 - pos;
                        memcpy(out + pos, rep, rlen);
                        pos += rlen;
                        s = q;
                        matched = 1;
                    }
                }
            }
            for (size_t k = 0; !matched && k < sizeof(prefixes) / sizeof(prefixes[0]); k++) {
                size_t plen = strlen(prefixes[k]);
                int pok = 1;
                for (size_t j = 0; j < plen; j++) {
                    unsigned char a = (unsigned char)s[j];
                    unsigned char b = (unsigned char)prefixes[k][j];
                    if (a >= 'A' && a <= 'Z') a = (unsigned char)(a - 'A' + 'a');
                    if (b >= 'A' && b <= 'Z') b = (unsigned char)(b - 'A' + 'a');
                    if (a != b) { pok = 0; break; }
                }
                if (pok) {
                    const char *u = s + plen;
                    if (*u && !wt_is_path_delim((unsigned char)*u)) {
                        while (*u && !wt_is_path_delim((unsigned char)*u)) u++;
                        const char *rep = "/<user-dir>";
                        size_t rlen = strlen(rep);
                        if (pos + rlen >= outsz) rlen = outsz - 1 - pos;
                        memcpy(out + pos, rep, rlen);
                        pos += rlen;
                        s = u;
                        matched = 1;
                    }
                }
            }
            if (!matched && s[0] == '/' &&
                (s[1] == 'r' || s[1] == 'R') && (s[2] == 'o' || s[2] == 'O') &&
                (s[3] == 'o' || s[3] == 'O') && (s[4] == 't' || s[4] == 'T') &&
                wt_is_root_boundary((unsigned char)s[5])) {
                const char *rep = "/<user-dir>";
                size_t rlen = strlen(rep);
                if (pos + rlen >= outsz) rlen = outsz - 1 - pos;
                memcpy(out + pos, rep, rlen);
                pos += rlen;
                if (s[5] == '/' || s[5] == '\\') {
                    const char *u = s + 6;
                    while (*u && !wt_is_path_delim((unsigned char)*u)) u++;
                    s = u;
                } else {
                    s += 5;
                }
                matched = 1;
            }
        }
        if (matched) continue;
        out[pos++] = *s++;
    }
    out[pos] = '\0';
}

static int wt_hex_val(unsigned char c)
{
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
    return -1;
}

static int wt_is_pct_tok_delim(unsigned char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' ||
           c == '"' || c == '\'' || c == '(' || c == ')' ||
           c == '[' || c == ']' || c == '{' || c == '}' ||
           c == '<' || c == '>' || c == ',' || c == ';' || c == '=';
}

static void scrub_user_path_utf8(const char *src, char *dst, size_t dst_cap)
{
    if (!dst || dst_cap == 0) return;
    if (!src || (!strchr(src, '%') && !strchr(src, '\\') && !strchr(src, '&'))) {
        scrub_user_path_utf8_raw(src, dst, dst_cap);
        return;
    }

    char mid[2048];
    size_t mid_cap = sizeof(mid);
    size_t d = 0;
    const char *p = src;
    while (*p && d + 1 < mid_cap) {
        if (wt_is_pct_tok_delim((unsigned char)*p)) {
            mid[d++] = *p++;
            continue;
        }
        const char *tok_start = p;
        int has_special = 0;
        int in_amp = 0;
        while (*p) {
            unsigned char uc = (unsigned char)*p;
            if (uc == ';' && in_amp) {
                in_amp = 0;
                p++;
                continue;
            }
            if (wt_is_pct_tok_delim(uc)) break;
            if (uc == '%' || uc == '\\' || uc == '&') has_special = 1;
            if (uc == '&') {
                in_amp = 1;
            } else if (in_amp && !(uc == '#' || (uc >= '0' && uc <= '9') ||
                                   (uc >= 'A' && uc <= 'Z') || (uc >= 'a' && uc <= 'z'))) {
                in_amp = 0;
            }
            p++;
        }
        size_t tok_len = (size_t)(p - tok_start);
        const char *emit = tok_start;
        size_t emit_len = tok_len;
        char dec[512];
        char scrubbed[512];
        if (has_special && tok_len < sizeof(dec)) {
            memcpy(dec, tok_start, tok_len);
            dec[tok_len] = '\0';
            int any_changed = 0;
            for (int pass = 0; pass < 3; pass++) {
                char next_dec[512];
                size_t cur_len = strlen(dec);
                size_t di = 0;
                int pass_changed = 0;
                for (size_t k = 0; k < cur_len && di + 1 < sizeof(next_dec); ) {
                    if (dec[k] == '%') {
                        if (k + 5 < cur_len &&
                            (dec[k + 1] == 'u' || dec[k + 1] == 'U') &&
                            dec[k + 2] == '0' && dec[k + 3] == '0') {
                            int hi = wt_hex_val((unsigned char)dec[k + 4]);
                            int lo = wt_hex_val((unsigned char)dec[k + 5]);
                            if (hi >= 0 && lo >= 0) {
                                int val = (hi << 4) | lo;
                                if (val >= 0x20 && val <= 0x7E) {
                                    next_dec[di++] = (char)val;
                                    k += 6;
                                    pass_changed = 1;
                                    continue;
                                }
                            }
                        }
                        if (k + 2 < cur_len) {
                            int hi = wt_hex_val((unsigned char)dec[k + 1]);
                            int lo = wt_hex_val((unsigned char)dec[k + 2]);
                            if (hi >= 0 && lo >= 0) {
                                int val = (hi << 4) | lo;
                                if (val >= 0x20 && val <= 0x7E) {
                                    next_dec[di++] = (char)val;
                                    k += 3;
                                    pass_changed = 1;
                                    continue;
                                }
                            }
                        }
                    } else if (dec[k] == '&') {
                        if (k + 5 < cur_len &&
                            (dec[k + 1] == 'b' || dec[k + 1] == 'B') &&
                            (dec[k + 2] == 's' || dec[k + 2] == 'S') &&
                            (dec[k + 3] == 'o' || dec[k + 3] == 'O') &&
                            (dec[k + 4] == 'l' || dec[k + 4] == 'L') &&
                            dec[k + 5] == ';') {
                            next_dec[di++] = '\\';
                            k += 6;
                            pass_changed = 1;
                            continue;
                        }
                        if (k + 4 < cur_len &&
                            (dec[k + 1] == 's' || dec[k + 1] == 'S') &&
                            (dec[k + 2] == 'o' || dec[k + 2] == 'O') &&
                            (dec[k + 3] == 'l' || dec[k + 3] == 'L') &&
                            dec[k + 4] == ';') {
                            next_dec[di++] = '/';
                            k += 5;
                            pass_changed = 1;
                            continue;
                        }
                        if (k + 3 < cur_len && dec[k + 1] == '#') {
                            size_t q = k + 2;
                            int is_hex = 0;
                            if (dec[q] == 'x' || dec[q] == 'X') {
                                is_hex = 1;
                                q++;
                            }
                            size_t dstart = q;
                            unsigned int val = 0;
                            int overflow = 0;
                            while (q < cur_len && dec[q] != ';') {
                                int dv = is_hex ? wt_hex_val((unsigned char)dec[q])
                                                : ((dec[q] >= '0' && dec[q] <= '9') ? (dec[q] - '0') : -1);
                                if (dv < 0) { overflow = 1; break; }
                                if (val > 0x10000U) { overflow = 1; }
                                else { val = val * (is_hex ? 16U : 10U) + (unsigned int)dv; }
                                q++;
                            }
                            if (!overflow && q > dstart && q < cur_len && dec[q] == ';' &&
                                val >= 0x20U && val <= 0x7EU) {
                                next_dec[di++] = (char)val;
                                k = q + 1;
                                pass_changed = 1;
                                continue;
                            }
                        }
                    }
                    next_dec[di++] = dec[k++];
                }
                next_dec[di] = '\0';
                if (!pass_changed) break;
                memcpy(dec, next_dec, di + 1);
                any_changed = 1;
            }
            int matched = 0;
            if (any_changed) {
                scrub_user_path_utf8_raw(dec, scrubbed, sizeof(scrubbed));
                if (strcmp(dec, scrubbed) != 0) {
                    emit = scrubbed;
                    emit_len = strlen(scrubbed);
                    matched = 1;
                }
            }
            if (!matched && strchr(dec, '\\') != NULL) {
                int is_win_drive = ((((unsigned char)dec[0] >= 'A' && (unsigned char)dec[0] <= 'Z') ||
                                     ((unsigned char)dec[0] >= 'a' && (unsigned char)dec[0] <= 'z')) &&
                                    dec[1] == ':');
                if (!is_win_drive) {
                    char norm[512];
                    size_t nlen = strlen(dec);
                    for (size_t k = 0; k < nlen && k + 1 < sizeof(norm); k++) {
                        norm[k] = (dec[k] == '\\') ? '/' : dec[k];
                    }
                    norm[nlen < sizeof(norm) ? nlen : sizeof(norm) - 1] = '\0';
                    scrub_user_path_utf8_raw(norm, scrubbed, sizeof(scrubbed));
                    if (strcmp(norm, scrubbed) != 0) {
                        emit = scrubbed;
                        emit_len = strlen(scrubbed);
                    }
                }
            }
        }
        for (size_t k = 0; k < emit_len && d + 1 < mid_cap; k++) {
            mid[d++] = emit[k];
        }
    }
    mid[d] = '\0';
    scrub_user_path_utf8_raw(mid, dst, dst_cap);
}

static void sanitize_utf8_inplace(char *s, size_t cap)
{
    if (!s || cap == 0) return;
    char tmp[1024];
    scrub_user_path_utf8(s, tmp, sizeof tmp);
    size_t n = strlen(tmp);
    if (n >= cap) n = cap - 1;
    memcpy(s, tmp, n);
    s[n] = '\0';
    for (unsigned char *p = (unsigned char *)s; *p; p++) {
        if (*p < 0x20 || *p == 0x7f) *p = ' ';
    }
}

static void put_utf8(const char *label, const wchar_t *w)
{
    if (!w) w = L"";
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    if (n <= 0 || n > (4 << 20)) {
        printf("WINTEXT %s=\n", label);
        return;
    }
    char *s = malloc((size_t)n);
    if (!s) return;
    if (WideCharToMultiByte(CP_UTF8, 0, w, -1, s, n, NULL, NULL) <= 0) s[0] = 0;
    s[n - 1] = 0;
    size_t scrubbed_cap = (size_t)n + 32;
    char *scrubbed = malloc(scrubbed_cap);
    if (scrubbed) {
        scrub_user_path_utf8(s, scrubbed, scrubbed_cap);
    }
    const unsigned char *src_p = (const unsigned char *)(scrubbed ? scrubbed : s);
    printf("WINTEXT %s=", label);
    for (const unsigned char *p = src_p; *p; p++) {
        if (*p == '\r') continue;
        if (*p == '\n') { fputs("\\n", stdout); continue; }
        if (*p < 0x20 || *p == 0x7f) { printf("\\x%02x", *p); continue; }
        putchar(*p);
    }
    putchar('\n');
    free(scrubbed);
    free(s);
}

/* Print bytes that should be UTF-8 (Scintilla stores UTF-8 when its code page is 65001);
 * control bytes are escaped as \xNN. */
static void put_bytes(const char *label, const unsigned char *s)
{
    if (!s) s = (const unsigned char *)"";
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
    if (_wcsnicmp(cls, L"Scintilla", 9) == 0 && IsWindowVisible(h)) {
        /* Notepad++ can have several visible Scintilla children (second view, helper views);
         * take the one with the largest area, not the first one enumerated. */
        RECT rc;
        GetWindowRect(h, &rc);
        long long w = rc.right > rc.left ? (long long)rc.right - (long long)rc.left : 0;
        long long hh = rc.bottom > rc.top ? (long long)rc.bottom - (long long)rc.top : 0;
        long long area = w * hh;
        g_sci_count++;
        if (!g_sci || area > g_sci_area) { g_sci = h; g_sci_area = area; }
    }
    if (!g_edit && (_wcsicmp(cls, L"Edit") == 0 || wcsstr(cls, L"RichEdit") || wcsstr(cls, L"RICHEDIT"))) g_edit = h;
    return TRUE;
}

/* Read the Scintilla text with WM_GETTEXTLENGTH/WM_GETTEXT, standard messages whose buffer the
 * system copies across processes. SCI_GETTEXT takes a raw pointer into THIS process, which the
 * Notepad++ process cannot write to, so it returns nothing. SCI_GETTEXTLENGTH is printed only to
 * compare. */
static void read_sci(const char *label)
{
    LRESULT n = SendMessageW(g_sci, WM_GETTEXTLENGTH, 0, 0);
    printf("WINTEXT %s_len_wm=%lld %s_len_sci=%lld\n", label, (long long)n, label,
           (long long)SendMessageW(g_sci, 2183 /* SCI_GETTEXTLENGTH */, 0, 0));
    if (n < 0) n = 0;
    if (n > 1 << 20) n = 1 << 20;
    /* Byte buffer: WM_GETTEXT is sent with SendMessageA so a Unicode control's text is
     * converted to ANSI/UTF-8 bytes (SendMessageW would return UTF-16LE, and put_bytes
     * would stop at the first zero byte). */
    char *t = calloc((size_t)n + 2, 1);
    if (t) {
        SendMessageA(g_sci, WM_GETTEXT, (WPARAM)(n + 1), (LPARAM)t);
        put_bytes(label, (unsigned char *)t);
        free(t);
    }
}

static BOOL CALLBACK dump_cb(HWND h, LPARAM lp)
{
    wchar_t cls[128], title[256];
    char u[1024];
    (void)lp;
    if (!IsWindowVisible(h)) return TRUE;
    cls[0] = title[0] = 0;
    GetClassNameW(h, cls, 128);
    GetWindowTextW(h, title, 256);
    u[0] = 0;
    WideCharToMultiByte(CP_UTF8, 0, title, -1, u, (int)sizeof u, NULL, NULL);
    u[sizeof u - 1] = 0;
    sanitize_utf8_inplace(u, sizeof u);
    printf("WINTEXT window hwnd=%p owner=%p title=%s\n", (void *)h, (void *)GetWindow(h, GW_OWNER), u);
    put_utf8("window-class", cls);
    return TRUE;
}

/* --dump-all: every top-level window with its visibility and enabled state, one line each. */
static BOOL CALLBACK dump_all_cb(HWND h, LPARAM lp)
{
    wchar_t cls[128], title[256];
    char ut[1024], uc[512];
    DWORD pid = 0;
    (void)lp;
    cls[0] = title[0] = 0;
    GetClassNameW(h, cls, 128);
    GetWindowTextW(h, title, 256);
    GetWindowThreadProcessId(h, &pid);
    ut[0] = uc[0] = 0;
    WideCharToMultiByte(CP_UTF8, 0, title, -1, ut, (int)sizeof ut, NULL, NULL);
    WideCharToMultiByte(CP_UTF8, 0, cls, -1, uc, (int)sizeof uc, NULL, NULL);
    ut[sizeof ut - 1] = uc[sizeof uc - 1] = 0;
    sanitize_utf8_inplace(ut, sizeof ut);
    sanitize_utf8_inplace(uc, sizeof uc);
    printf("WINTEXT win hwnd=%p owner=%p pid=%lu vis=%d en=%d class=%s title=%s\n", (void *)h,
           (void *)GetWindow(h, GW_OWNER), (unsigned long)pid, IsWindowVisible(h) ? 1 : 0,
           IsWindowEnabled(h) ? 1 : 0, uc, ut);
    return TRUE;
}

/* --dialog: a visible top-level window that is neither the main window nor the hidden
 * "TApplication" window. EnumWindows goes top to bottom, so the first match is the topmost. */
static HWND g_dlg2;
static BOOL CALLBACK dialog_cb(HWND h, LPARAM lp)
{
    wchar_t cls[128];
    (void)lp;
    if (h == g_found || !IsWindowVisible(h)) return TRUE;
    if (g_main_pid) {
        DWORD pid = 0;
        GetWindowThreadProcessId(h, &pid);
        if (pid != g_main_pid) return TRUE;   /* a window of another process (Wine services, tray) is not the app's dialog */
    }
    cls[0] = 0;
    GetClassNameW(h, cls, 128);
    if (_wcsicmp(cls, L"TApplication") == 0) return TRUE;
    g_dlg2 = h;
    return FALSE;
}
static int wait_gone(HWND h, int quarter_seconds)
{
    for (int t = 0; t < quarter_seconds; t++) {
        if (!IsWindow(h) || !IsWindowVisible(h)) return 1;
        Sleep(250);
    }
    return !IsWindow(h) || !IsWindowVisible(h);
}
static int dialog_action(const wchar_t *act)
{
    wchar_t buf[512];
    for (int t = 0; t < g_dialog_wait * 4 && !g_dlg2; t++) { EnumWindows(dialog_cb, 0); if (!g_dlg2) Sleep(250); }
    if (!g_dlg2) { printf("WINTEXT dialog=none\n"); return 4; }
    printf("WINTEXT dialog=%p enabled=%d\n", (void *)g_dlg2, IsWindowEnabled(g_dlg2) ? 1 : 0);
    GetClassNameW(g_dlg2, buf, 512); put_utf8("dialog-class", buf);
    GetWindowTextW(g_dlg2, buf, 512); put_utf8("dialog-title", buf);
    fflush(stdout);
    int gone;
    if (wcscmp(act, L"close") == 0) {
        PostMessageW(g_dlg2, WM_CLOSE, 0, 0);
        gone = wait_gone(g_dlg2, 40);
    } else {
        PostMessageW(g_dlg2, WM_COMMAND, (WPARAM)IDOK, 0);
        gone = wait_gone(g_dlg2, 20);
        if (!gone) {
            PostMessageW(g_dlg2, WM_COMMAND, (WPARAM)IDYES, 0);
            gone = wait_gone(g_dlg2, 20);
        }
    }
    printf("WINTEXT dialog-action=%ls gone=%d\n", act, gone);
    return gone ? 0 : 3;
}

/* A dialog opened by the app (for Save As): a visible top-level window owned by the main window. */
static BOOL CALLBACK dlg_top_cb(HWND h, LPARAM lp)
{
    (void)lp;
    if (h != g_found && IsWindowVisible(h) && GetWindow(h, GW_OWNER) == g_found) { g_dlg = h; return FALSE; }
    return TRUE;
}
static BOOL CALLBACK dlg_edit_cb(HWND h, LPARAM lp)
{
    wchar_t cls[64];
    (void)lp;
    if (!g_dlg_edit && IsWindowVisible(h) && GetClassNameW(h, cls, 64) > 0 && _wcsicmp(cls, L"Edit") == 0) g_dlg_edit = h;
    return TRUE;
}
/* Put FILE into the dialog's file-name Edit control (WM_SETTEXT) and press its default button
 * (WM_COMMAND IDOK). Prints what it found so a failure can be read from the log. */
static void fill_dialog(const wchar_t *file)
{
    for (int t = 0; t < 20 && !g_dlg; t++) { EnumWindows(dlg_top_cb, 0); if (!g_dlg) Sleep(250); }
    if (!g_dlg) { printf("WINTEXT dialog=none\n"); return; }
    EnumChildWindows(g_dlg, dlg_edit_cb, 0);
    printf("WINTEXT dialog=%p edit=%p\n", (void *)g_dlg, (void *)g_dlg_edit);
    if (!g_dlg_edit) return;
    SendMessageW(g_dlg_edit, WM_SETTEXT, 0, (LPARAM)file);
    PostMessageW(g_dlg, WM_COMMAND, (WPARAM)IDOK, 0);
    Sleep(2500);
    printf("WINTEXT dialog-file=sent\n");
}

int wmain(int argc, wchar_t **argv)
{
    if (argc <= 0 || !argv) return 2;
    int i = 1, do_close = 0;
    for (; i < argc && argv[i][0] == L'-' && argv[i][1] == L'-'; i++) {
        if (wcscmp(argv[i], L"--close") == 0) do_close = 1;
        else if (wcscmp(argv[i], L"--save") == 0) g_save = 1;
        else if (wcscmp(argv[i], L"--noedit") == 0) g_noedit = 1;
        else if (wcscmp(argv[i], L"--class") == 0 && i + 1 < argc) { g_cls = argv[++i]; if (!valid_safe_arg_wstr(g_cls)) { fprintf(stderr, "wcos-wintext: invalid --class\n"); return 2; } }
        else if (wcscmp(argv[i], L"--saveas") == 0 && i + 1 < argc) { g_saveas = argv[++i]; if (!valid_safe_arg_wstr(g_saveas) || has_dotdot_wpath(g_saveas)) { fprintf(stderr, "wcos-wintext: invalid --saveas\n"); return 2; } }
        else if (wcscmp(argv[i], L"--type") == 0 && i + 1 < argc) { g_type = argv[++i]; if (!valid_arg_wstr(g_type)) { fprintf(stderr, "wcos-wintext: invalid --type\n"); return 2; } }
        else if (wcscmp(argv[i], L"--sci-type") == 0 && i + 1 < argc) { g_scitype = argv[++i]; if (!valid_arg_wstr(g_scitype)) { fprintf(stderr, "wcos-wintext: invalid --sci-type\n"); return 2; } }
        else if (wcscmp(argv[i], L"--cmd") == 0 && i + 1 < argc) { if (!parse_bounded_int(argv[++i], 1, WINTEXT_MAX_CMD_ID, &g_cmd)) { fprintf(stderr, "wcos-wintext: invalid --cmd\n"); return 2; } }
        else if (wcscmp(argv[i], L"--dump") == 0) g_dump = 1;
        else if (wcscmp(argv[i], L"--dump-all") == 0) g_dump_all = 1;
        else if (wcscmp(argv[i], L"--dialog-wait") == 0 && i + 1 < argc) { if (!parse_bounded_int(argv[++i], 1, WINTEXT_MAX_TIMEOUT_SECS, &g_dialog_wait)) { fprintf(stderr, "wcos-wintext: invalid --dialog-wait\n"); return 2; } }
        else if (wcscmp(argv[i], L"--wait-enabled") == 0 && i + 1 < argc) { if (!parse_bounded_int(argv[++i], 0, WINTEXT_MAX_TIMEOUT_SECS, &g_wait_enabled)) { fprintf(stderr, "wcos-wintext: invalid --wait-enabled\n"); return 2; } }
        else if (wcscmp(argv[i], L"--close-retry") == 0) g_close_retry = 1;
        else if (wcscmp(argv[i], L"--dialog") == 0 && i + 1 < argc) {
            g_dialog_act = argv[++i];
            if (wcscmp(g_dialog_act, L"close") != 0 && wcscmp(g_dialog_act, L"ok") != 0) { fprintf(stderr, "wcos-wintext: --dialog needs close or ok\n"); return 2; }
        }
        else if (wcscmp(argv[i], L"--dialog-file") == 0 && i + 1 < argc) { g_dlgfile = argv[++i]; if (!valid_safe_arg_wstr(g_dlgfile) || has_dotdot_wpath(g_dlgfile)) { fprintf(stderr, "wcos-wintext: invalid --dialog-file\n"); return 2; } }
        else { fprintf(stderr, "wcos-wintext: bad option\n"); return 2; }
    }
    if (i >= argc) { fprintf(stderr, "usage: wcos-wintext [--class CLASS|*] [--noedit] [--type TEXT] [--saveas FILE] [--save] [--dump] [--dump-all] [--dialog close|ok] [--dialog-wait N] [--wait-enabled N] [--close] [--close-retry] TITLE-SUBSTRING [TIMEOUT-SECONDS]\n"); return 2; }
    g_want = argv[i++];
    if (!valid_safe_arg_wstr(g_want)) { fprintf(stderr, "wcos-wintext: invalid TITLE-SUBSTRING\n"); return 2; }
    int timeout = 60;
    if (i < argc) {
        if (!parse_bounded_int(argv[i++], 1, WINTEXT_MAX_TIMEOUT_SECS, &timeout)) { fprintf(stderr, "wcos-wintext: invalid TIMEOUT-SECONDS\n"); return 2; }
    }
    if (i < argc) { fprintf(stderr, "wcos-wintext: unexpected extra argument\n"); return 2; }
    for (int t = 0; t < timeout * 4 && !g_found; t++) {
        EnumWindows(top_cb, 0);
        if (!g_found) Sleep(250);
    }
    if (!g_found) { printf("WINTEXT found=0\n"); return 1; }
    wchar_t buf[512];
    printf("WINTEXT found=1\n");
    GetWindowThreadProcessId(g_found, &g_main_pid);
    buf[0] = L'\0';
    if (GetWindowTextW(g_found, buf, 512) <= 0) buf[0] = L'\0';
    buf[511] = L'\0';
    put_utf8("title", buf);
    buf[0] = L'\0';
    if (GetClassNameW(g_found, buf, 512) <= 0) buf[0] = L'\0';
    buf[511] = L'\0';
    put_utf8("class", buf);
    EnumChildWindows(g_found, child_cb, 0);
    if (g_sci) {
        buf[0] = L'\0';
        if (GetClassNameW(g_sci, buf, 128) <= 0) buf[0] = L'\0';
        buf[127] = L'\0';
        put_utf8("sci_class", buf);
        printf("WINTEXT sci_count=%d sci_hwnd=%p sci_area=%lld\n", g_sci_count, (void *)g_sci, g_sci_area);
        printf("WINTEXT sci_encoding=%lld\n", (long long)SendMessageW(g_sci, 2137 /* SCI_GETCODEPAGE */, 0, 0));
        read_sci("scintilla");
    }
    if (g_edit && !g_noedit) {
        LRESULT n = SendMessageW(g_edit, WM_GETTEXTLENGTH, 0, 0);
        if (n < 0) n = 0;
        if (n > 1 << 20) n = 1 << 20;
        wchar_t *text = calloc((size_t)n + 1, sizeof(wchar_t));
        if (text) {
            SendMessageW(g_edit, WM_GETTEXT, (WPARAM)(n + 1), (LPARAM)text);
            put_utf8("edit", text);
            free(text);
        }
    }
    fflush(stdout);
    if (g_scitype && g_sci) {
        for (const wchar_t *w = g_scitype; *w; w++) SendMessageW(g_sci, WM_CHAR, (WPARAM)*w, 1);
        printf("WINTEXT sci-type=sent\n");
        read_sci("scintilla_after");
    }
    if (g_cmd) {
        /* Posted, not sent: Save As runs a modal dialog inside the command and SendMessage would
         * block until it closes. */
        PostMessageW(g_found, WM_COMMAND, (WPARAM)g_cmd, 0);
        Sleep(2500);
        printf("WINTEXT cmd=%d posted\n", g_cmd);
        if (g_dlgfile) fill_dialog(g_dlgfile);
    }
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
    if (g_dump) EnumWindows(dump_cb, 0);
    if (g_dump_all) EnumWindows(dump_all_cb, 0);
    if (g_dialog_act) {
        int rc = dialog_action(g_dialog_act);
        fflush(stdout);
        if (g_dump_all) { printf("WINTEXT after-dialog:\n"); EnumWindows(dump_all_cb, 0); }
        return rc;
    }
    if (!do_close) return 0;
    if (g_wait_enabled > 0) {
        int t = 0;
        while (t < g_wait_enabled * 4 && IsWindow(g_found) && !IsWindowEnabled(g_found)) { Sleep(250); t++; }
        printf("WINTEXT main-enabled=%d waited=%d\n", IsWindow(g_found) && IsWindowEnabled(g_found) ? 1 : 0, t / 4);
        fflush(stdout);
    }
    PostMessageW(g_found, WM_CLOSE, 0, 0);
    int quarters = g_close_retry ? 40 : 80;
    for (int t = 0; t < quarters; t++) {
        if (!IsWindow(g_found)) { printf("WINTEXT closed=1\n"); return 0; }
        Sleep(250);
    }
    if (g_close_retry && IsWindow(g_found) && IsWindowEnabled(g_found)) {
        /* The first WM_CLOSE may have been dropped while the app was still starting up or showing a modal dialog. */
        printf("WINTEXT close-retry=1\n");
        fflush(stdout);
        PostMessageW(g_found, WM_CLOSE, 0, 0);
        for (int t = 0; t < 40; t++) {
            if (!IsWindow(g_found)) { printf("WINTEXT closed=1\n"); return 0; }
            Sleep(250);
        }
    }
    printf("WINTEXT closed=0\n");
    if (g_dump_all) { printf("WINTEXT after-close:\n"); EnumWindows(dump_all_cb, 0); }
    return 3;
}
