/* SPDX-License-Identifier: MPL-2.0 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "pe.h"
#include "win32.h"

#define WINAPI __attribute__((ms_abi))
typedef uint32_t DWORD;
typedef int32_t BOOL;
typedef void *HANDLE;

#define INVALID_HANDLE_VALUE ((HANDLE)(uintptr_t)-1)

#define MOVEFILE_REPLACE_EXISTING   0x00000001u
#define MOVEFILE_COPY_ALLOWED       0x00000002u
#define MOVEFILE_DELAY_UNTIL_REBOOT 0x00000004u
#define MOVEFILE_WRITE_THROUGH      0x00000008u

#define FSCTL_GET_REPARSE_POINT       0x000900A8u
#define FSCTL_SET_SPARSE              0x000900C4u
#define FSCTL_QUERY_ALLOCATED_RANGES  0x000940CFu

typedef struct {
    int64_t stream_size;
    uint16_t stream_name[296];
} find_stream_data_t;

typedef struct {
    int64_t file_offset;
    int64_t length;
} alloc_range_t;

typedef DWORD (WINAPI *fn_GetLastError)(void);
typedef BOOL (WINAPI *fn_MoveFileWithProgressW)(const uint16_t *, const uint16_t *, void *, void *, DWORD);
typedef BOOL (WINAPI *fn_CreateHardLinkW)(const uint16_t *, const uint16_t *, void *);
typedef HANDLE (WINAPI *fn_FindFirstStreamW)(const uint16_t *, DWORD, void *, DWORD);
typedef BOOL (WINAPI *fn_FindNextStreamW)(HANDLE, void *);
typedef BOOL (WINAPI *fn_FindClose)(HANDLE);
typedef HANDLE (WINAPI *fn_FindFirstFileW)(const uint16_t *, void *);
typedef BOOL (WINAPI *fn_FindNextFileW)(HANDLE, void *);
typedef DWORD (WINAPI *fn_GetLogicalDriveStringsW)(DWORD, uint16_t *);
typedef BOOL (WINAPI *fn_DeviceIoControl)(HANDLE, DWORD, void *, DWORD, void *, DWORD, DWORD *, void *);
typedef HANDLE (WINAPI *fn_CreateFileW)(const uint16_t *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
typedef BOOL (WINAPI *fn_CloseHandle)(HANDLE);

static int g_checks = 0;
static int g_fails = 0;

static void check(int cond, const char *what)
{
    g_checks++;
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", what);
        g_fails++;
    }
}

static void ascii_to_u16(const char *s, uint16_t *out, size_t cap)
{
    size_t i = 0;
    while (s[i] && i + 1 < cap) {
        out[i] = (unsigned char)s[i];
        i++;
    }
    out[i] = 0;
}

static int u16_eq_ascii(const uint16_t *w, const char *s)
{
    size_t i = 0;
    while (s[i]) {
        if (w[i] != (unsigned char)s[i]) return 0;
        i++;
    }
    return w[i] == 0;
}

static int write_file_bytes(const char *path, const char *data, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    size_t wrote = fwrite(data, 1, len, f);
    fclose(f);
    return wrote == len ? 0 : -1;
}

static int read_file_str(const char *path, char *buf, size_t cap)
{
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    size_t n = fread(buf, 1, cap - 1, f);
    fclose(f);
    buf[n] = 0;
    return (int)n;
}

typedef struct {
    int calls;
    DWORD last_reason;
    int64_t last_total;
    int64_t last_transferred;
    DWORD action;
} progress_ctx_t;

static WINAPI DWORD test_progress_cb(
    int64_t total_size, int64_t total_transferred,
    int64_t stream_size, int64_t stream_transferred,
    DWORD stream_number, DWORD callback_reason,
    HANDLE src_file, HANDLE dst_file, void *data)
{
    (void)stream_size;
    (void)stream_transferred;
    (void)stream_number;
    (void)src_file;
    (void)dst_file;
    progress_ctx_t *ctx = (progress_ctx_t *)data;
    ctx->calls++;
    ctx->last_reason = callback_reason;
    ctx->last_total = total_size;
    ctx->last_transferred = total_transferred;
    return ctx->action;
}

/* Minimal PE32+ image builder importing GetLogicalDriveStringsW + ExitProcess */
static void put16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }
static void put32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void put64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }

static int build_synthetic_pe(uint8_t **out_buf, size_t *out_len)
{
    const size_t file_size = 0x1000;
    uint8_t *img = calloc(1, file_size);
    if (!img) return -1;

    /* DOS header */
    img[0] = 'M'; img[1] = 'Z';
    put32(img + 0x3C, 0x80);

    /* PE signature + COFF header */
    uint8_t *pe = img + 0x80;
    pe[0] = 'P'; pe[1] = 'E';
    put16(pe + 4, 0x8664); /* AMD64 */
    put16(pe + 6, 2);      /* NumberOfSections */
    put16(pe + 20, 0xF0);  /* SizeOfOptionalHeader */
    put16(pe + 22, 0x0022);/* EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE */

    /* Optional header PE32+ */
    uint8_t *opt = pe + 24;
    put16(opt + 0, 0x20B);
    put32(opt + 16, 0x1000);         /* AddressOfEntryPoint */
    put64(opt + 24, 0x140000000ULL); /* ImageBase */
    put32(opt + 32, 0x1000);         /* SectionAlignment */
    put32(opt + 36, 0x200);          /* FileAlignment */
    put16(opt + 48, 6);              /* MajorSubsystemVersion */
    put32(opt + 56, 0x3000);         /* SizeOfImage */
    put32(opt + 60, 0x200);          /* SizeOfHeaders */
    put16(opt + 68, 3);              /* CUI */
    put32(opt + 108, 16);            /* NumberOfRvaAndSizes */
    put32(opt + 112 + 8, 0x2000);    /* Import Directory RVA */
    put32(opt + 112 + 12, 40);       /* Import Directory Size */

    /* Section 0: .text (RVA 0x1000, Raw 0x200, Size 0x200) */
    uint8_t *s0 = opt + 0xF0;
    memcpy(s0, ".text", 5);
    put32(s0 + 8, 0x200);
    put32(s0 + 12, 0x1000);
    put32(s0 + 16, 0x200);
    put32(s0 + 20, 0x200);
    put32(s0 + 36, 0x60000020);

    /* Section 1: .rdata (RVA 0x2000, Raw 0x400, Size 0x400) */
    uint8_t *s1 = s0 + 40;
    memcpy(s1, ".rdata", 6);
    put32(s1 + 8, 0x400);
    put32(s1 + 12, 0x2000);
    put32(s1 + 16, 0x400);
    put32(s1 + 20, 0x400);
    put32(s1 + 36, 0xC0000040);

    /* Import table in .rdata (RVA 0x2000 -> offset 0x400):
     * 0x2000: IMAGE_IMPORT_DESCRIPTOR[2] (40 bytes)
     * 0x2040: ILT (3 qwords)
     * 0x2060: IAT (3 qwords) -> [0]=GetLogicalDriveStringsW, [1]=ExitProcess
     * 0x2080: "KERNEL32.dll\0"
     * 0x20A0: Hint/Name "GetLogicalDriveStringsW"
     * 0x20D0: Hint/Name "ExitProcess"
     * 0x2100: 16-byte wide buffer for drive strings
     */
    uint8_t *rd = img + 0x400;
    put32(rd + 0, 0x2040);  /* OriginalFirstThunk */
    put32(rd + 12, 0x2080); /* Name */
    put32(rd + 16, 0x2060); /* FirstThunk */

    put64(rd + 0x40, 0x20A0);
    put64(rd + 0x48, 0x20D0);
    put64(rd + 0x60, 0x20A0);
    put64(rd + 0x68, 0x20D0);

    memcpy(rd + 0x80, "KERNEL32.dll", 13);
    memcpy(rd + 0xA2, "GetLogicalDriveStringsW", 24);
    memcpy(rd + 0xD2, "ExitProcess", 12);

    /* .text code at RVA 0x1000 (offset 0x200):
     * sub rsp, 0x28
     * mov ecx, 8
     * lea rdx, [rip + (0x2100 - next_ip)]
     * call [rip + (0x2060 - next_ip)]  ; GetLogicalDriveStringsW(8, buf) -> expects 4
     * cmp eax, 4
     * jne fail
     * lea rdx, [rip + (0x2100 - next_ip)]
     * cmp word ptr [rdx], 'C'
     * jne fail
     * mov ecx, 31
     * call [rip + (0x2068 - next_ip)]  ; ExitProcess(31)
     * fail:
     * mov ecx, 99
     * call [rip + (0x2068 - next_ip)]  ; ExitProcess(99)
     */
    uint8_t *code = img + 0x200;
    size_t k = 0;
    /* sub rsp, 0x28 */
    code[k++] = 0x48; code[k++] = 0x83; code[k++] = 0xEC; code[k++] = 0x28;
    /* mov ecx, 8 */
    code[k++] = 0xB9; put32(code + k, 8); k += 4;
    /* lea rdx, [rip + disp] -> 0x2100 */
    code[k++] = 0x48; code[k++] = 0x8D; code[k++] = 0x15;
    put32(code + k, (uint32_t)(0x2100 - (0x1000 + k + 4))); k += 4;
    /* call [rip + disp] -> 0x2060 */
    code[k++] = 0xFF; code[k++] = 0x15;
    put32(code + k, (uint32_t)(0x2060 - (0x1000 + k + 4))); k += 4;
    /* cmp eax, 4 */
    code[k++] = 0x83; code[k++] = 0xF8; code[k++] = 0x04;
    /* jne fail (patch later) */
    code[k++] = 0x75; size_t jne1 = k++;
    /* lea rdx, [rip + disp] -> 0x2100 */
    code[k++] = 0x48; code[k++] = 0x8D; code[k++] = 0x15;
    put32(code + k, (uint32_t)(0x2100 - (0x1000 + k + 4))); k += 4;
    /* cmp word ptr [rdx], 'C' (0x0043) */
    code[k++] = 0x66; code[k++] = 0x83; code[k++] = 0x3A; code[k++] = 'C';
    /* jne fail (patch later) */
    code[k++] = 0x75; size_t jne2 = k++;
    /* mov ecx, 31 */
    code[k++] = 0xB9; put32(code + k, 31); k += 4;
    /* call [rip + disp] -> 0x2068 */
    code[k++] = 0xFF; code[k++] = 0x15;
    put32(code + k, (uint32_t)(0x2068 - (0x1000 + k + 4))); k += 4;
    /* fail: */
    size_t fail_off = k;
    code[jne1] = (uint8_t)(fail_off - (jne1 + 1));
    code[jne2] = (uint8_t)(fail_off - (jne2 + 1));
    /* mov ecx, 99 */
    code[k++] = 0xB9; put32(code + k, 99); k += 4;
    /* call [rip + disp] -> 0x2068 */
    code[k++] = 0xFF; code[k++] = 0x15;
    put32(code + k, (uint32_t)(0x2068 - (0x1000 + k + 4))); k += 4;

    *out_buf = img;
    *out_len = file_size;
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 3 && strcmp(argv[1], "--emit") == 0) {
        uint8_t *buf = NULL;
        size_t len = 0;
        if (build_synthetic_pe(&buf, &len) != 0) return 2;
        FILE *f = fopen(argv[2], "wb");
        if (!f) { free(buf); return 3; }
        size_t wrote = fwrite(buf, 1, len, f);
        fclose(f);
        free(buf);
        return wrote == len ? 0 : 4;
    }

    fn_GetLastError pGetLastError = (fn_GetLastError)win32_resolve("KERNEL32.dll", "GetLastError", 0, 0);
    fn_MoveFileWithProgressW pMoveProg = (fn_MoveFileWithProgressW)win32_resolve("KERNEL32.dll", "MoveFileWithProgressW", 0, 0);
    fn_CreateHardLinkW pHardLink = (fn_CreateHardLinkW)win32_resolve("KERNEL32.dll", "CreateHardLinkW", 0, 0);
    fn_FindFirstStreamW pFindFirstStream = (fn_FindFirstStreamW)win32_resolve("KERNEL32.dll", "FindFirstStreamW", 0, 0);
    fn_FindNextStreamW pFindNextStream = (fn_FindNextStreamW)win32_resolve("KERNEL32.dll", "FindNextStreamW", 0, 0);
    fn_FindClose pFindClose = (fn_FindClose)win32_resolve("KERNEL32.dll", "FindClose", 0, 0);
    fn_FindFirstFileW pFindFirstFile = (fn_FindFirstFileW)win32_resolve("KERNEL32.dll", "FindFirstFileW", 0, 0);
    fn_FindNextFileW pFindNextFile = (fn_FindNextFileW)win32_resolve("KERNEL32.dll", "FindNextFileW", 0, 0);
    fn_GetLogicalDriveStringsW pDriveStrings = (fn_GetLogicalDriveStringsW)win32_resolve("KERNEL32.dll", "GetLogicalDriveStringsW", 0, 0);
    fn_DeviceIoControl pDeviceIoControl = (fn_DeviceIoControl)win32_resolve("KERNEL32.dll", "DeviceIoControl", 0, 0);
    fn_CreateFileW pCreateFileW = (fn_CreateFileW)win32_resolve("KERNEL32.dll", "CreateFileW", 0, 0);
    fn_CloseHandle pCloseHandle = (fn_CloseHandle)win32_resolve("KERNEL32.dll", "CloseHandle", 0, 0);

    check(pGetLastError != NULL, "resolve GetLastError");
    check(pMoveProg != NULL, "resolve MoveFileWithProgressW");
    check(pHardLink != NULL, "resolve CreateHardLinkW");
    check(pFindFirstStream != NULL, "resolve FindFirstStreamW");
    check(pFindNextStream != NULL, "resolve FindNextStreamW");
    check(pDriveStrings != NULL, "resolve GetLogicalDriveStringsW");
    check(pDeviceIoControl != NULL, "resolve DeviceIoControl");
    if (g_fails) return 1;

    char tmpdir[] = "/tmp/wcos-fsvol-XXXXXX";
    if (!mkdtemp(tmpdir)) {
        perror("mkdtemp");
        return 1;
    }

    char p_src[512], p_dst[512], p_link[512], p_sub[512];
    uint16_t w_src[512], w_dst[512], w_link[512], w_sub[512];
    snprintf(p_src, sizeof p_src, "%s/src.txt", tmpdir);
    snprintf(p_dst, sizeof p_dst, "%s/dst.txt", tmpdir);
    snprintf(p_link, sizeof p_link, "%s/hardlink.txt", tmpdir);
    snprintf(p_sub, sizeof p_sub, "%s/subdir", tmpdir);
    ascii_to_u16(p_src, w_src, 512);
    ascii_to_u16(p_dst, w_dst, 512);
    ascii_to_u16(p_link, w_link, 512);
    ascii_to_u16(p_sub, w_sub, 512);

    check(mkdir(p_sub, 0755) == 0, "mkdir subdir");
    check(write_file_bytes(p_src, "hello-7za-fs!", 13) == 0, "write src.txt");

    /* 1. MoveFileWithProgressW */
    check(!pMoveProg(w_src, w_dst, NULL, NULL, MOVEFILE_DELAY_UNTIL_REBOOT), "MoveFileWithProgressW rejects DELAY_UNTIL_REBOOT");
    check(pGetLastError() == 50, "MoveFileWithProgressW DELAY_UNTIL_REBOOT -> ERROR_NOT_SUPPORTED");

    /* Progress callback abort */
    progress_ctx_t pctx = {0, 0, 0, 0, 1u /* PROGRESS_CANCEL */};
    check(!pMoveProg(w_src, w_dst, (void *)test_progress_cb, &pctx, MOVEFILE_COPY_ALLOWED), "MoveFileWithProgressW cancel aborts");
    check(pGetLastError() == 1235, "MoveFileWithProgressW cancel -> ERROR_REQUEST_ABORTED");
    check(pctx.calls == 1 && pctx.last_reason == 1u && pctx.last_total == 13, "MoveFileWithProgressW cancel saw stream switch");
    struct stat st;
    check(lstat(p_src, &st) == 0 && lstat(p_dst, &st) != 0, "MoveFileWithProgressW cancel left src intact");

    /* Progress callback continue + write-through */
    memset(&pctx, 0, sizeof pctx);
    pctx.action = 0u; /* PROGRESS_CONTINUE */
    check(pMoveProg(w_src, w_dst, (void *)test_progress_cb, &pctx, MOVEFILE_COPY_ALLOWED | MOVEFILE_WRITE_THROUGH),
          "MoveFileWithProgressW basic move succeeds");
    check(pctx.calls == 2 && pctx.last_reason == 0u && pctx.last_transferred == 13, "MoveFileWithProgressW completed callback");
    check(lstat(p_src, &st) != 0 && lstat(p_dst, &st) == 0, "MoveFileWithProgressW moved src to dst");

    /* Move without REPLACE_EXISTING fails on existing destination */
    check(write_file_bytes(p_src, "new-data", 8) == 0, "write new src.txt");
    check(!pMoveProg(w_src, w_dst, NULL, NULL, 0), "MoveFileWithProgressW no replace -> fails");
    check(pGetLastError() == 183, "MoveFileWithProgressW no replace -> ERROR_ALREADY_EXISTS");

    /* Move with REPLACE_EXISTING overwrites destination */
    check(pMoveProg(w_src, w_dst, NULL, NULL, MOVEFILE_REPLACE_EXISTING), "MoveFileWithProgressW replace succeeds");
    char content[64];
    check(read_file_str(p_dst, content, sizeof content) == 8 && strcmp(content, "new-data") == 0,
          "MoveFileWithProgressW replaced content matches");

    /* Cannot replace a directory */
    check(!pMoveProg(w_dst, w_sub, NULL, NULL, MOVEFILE_REPLACE_EXISTING), "MoveFileWithProgressW refuses replacing dir");
    check(pGetLastError() == 5, "MoveFileWithProgressW replace dir -> ERROR_ACCESS_DENIED");

    /* 2. CreateHardLinkW */
    check(pHardLink(w_link, w_dst, NULL), "CreateHardLinkW creates hard link");
    struct stat st_dst, st_lnk;
    check(lstat(p_dst, &st_dst) == 0 && lstat(p_link, &st_lnk) == 0 &&
          st_dst.st_ino == st_lnk.st_ino && st_dst.st_nlink >= 2,
          "CreateHardLinkW shares inode and increments nlink");
    check(!pHardLink(w_link, w_dst, NULL), "CreateHardLinkW existing dest fails");
    check(pGetLastError() == 183, "CreateHardLinkW existing dest -> ERROR_ALREADY_EXISTS");
    check(!pHardLink(w_src, w_sub, NULL), "CreateHardLinkW directory source fails");
    check(pGetLastError() == 5, "CreateHardLinkW directory -> ERROR_ACCESS_DENIED");
    check(!pHardLink(w_src, w_src, NULL), "CreateHardLinkW missing source fails");
    check(pGetLastError() == 2, "CreateHardLinkW missing source -> ERROR_FILE_NOT_FOUND");

    /* 3. FindFirstStreamW / FindNextStreamW / FindClose */
    find_stream_data_t sdata;
    check(pFindFirstStream(w_dst, 1, &sdata, 0) == INVALID_HANDLE_VALUE && pGetLastError() == 87,
          "FindFirstStreamW rejects bad InfoLevel");
    check(pFindFirstStream(w_dst, 0, &sdata, 1) == INVALID_HANDLE_VALUE && pGetLastError() == 87,
          "FindFirstStreamW rejects non-zero flags");
    check(pFindFirstStream(w_dst, 0, NULL, 0) == INVALID_HANDLE_VALUE && pGetLastError() == 87,
          "FindFirstStreamW rejects NULL output");
    check(pFindFirstStream(w_sub, 0, &sdata, 0) == INVALID_HANDLE_VALUE && pGetLastError() == 38,
          "FindFirstStreamW on directory -> ERROR_HANDLE_EOF");

    HANDLE hs = pFindFirstStream(w_dst, 0, &sdata, 0);
    check(hs != INVALID_HANDLE_VALUE, "FindFirstStreamW on regular file succeeds");
    check(sdata.stream_size == 8, "FindFirstStreamW reports file size");
    check(u16_eq_ascii(sdata.stream_name, "::$DATA"), "FindFirstStreamW reports ::$DATA");
    uint8_t dummy_fd[592];
    check(!pFindNextFile(hs, dummy_fd) && pGetLastError() == 6,
          "FindNextFileW rejects stream handle with ERROR_INVALID_HANDLE");
    check(!pFindNextStream(hs, NULL) && pGetLastError() == 87,
          "FindNextStreamW rejects NULL output");
    check(!pFindNextStream(hs, &sdata) && pGetLastError() == 38,
          "FindNextStreamW returns ERROR_HANDLE_EOF");
    check(pFindClose(hs), "FindClose closes stream handle");
    check(!pFindNextStream(hs, &sdata) && pGetLastError() == 6,
          "FindNextStreamW on closed handle -> ERROR_INVALID_HANDLE");

    /* Verify FindNextStreamW rejects normal FindFirstFileW handle */
    HANDLE hf = pFindFirstFile(w_dst, dummy_fd);
    check(hf != INVALID_HANDLE_VALUE, "FindFirstFileW on dst succeeds");
    check(!pFindNextStream(hf, &sdata) && pGetLastError() == 6,
          "FindNextStreamW rejects file-find handle");
    check(pFindClose(hf), "FindClose closes file-find handle");

    /* 4. GetLogicalDriveStringsW */
    check(pDriveStrings(0, NULL) == 5, "GetLogicalDriveStringsW(0, NULL) returns 5");
    uint16_t dshort[4] = {0xAAAA, 0xAAAA, 0xAAAA, 0xAAAA};
    check(pDriveStrings(4, dshort) == 5 && dshort[0] == 0xAAAA,
          "GetLogicalDriveStringsW short buffer returns 5 untouched");
    check(pDriveStrings(8, NULL) == 0 && pGetLastError() == 87,
          "GetLogicalDriveStringsW(8, NULL) -> ERROR_INVALID_PARAMETER");
    uint16_t dbuf[8];
    memset(dbuf, 0x55, sizeof dbuf);
    DWORD dn = pDriveStrings(8, dbuf);
    check(dn == 4, "GetLogicalDriveStringsW returns 4");
    check(dbuf[0] == 'C' && dbuf[1] == ':' && dbuf[2] == '\\' && dbuf[3] == 0 && dbuf[4] == 0,
          "GetLogicalDriveStringsW writes C:\\\\ double-NUL");

    /* 5. DeviceIoControl */
    DWORD br = 999;
    check(!pDeviceIoControl(INVALID_HANDLE_VALUE, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &br, NULL) &&
          br == 0 && pGetLastError() == 6,
          "DeviceIoControl rejects invalid handle and zeroes bytes_returned");

    /* Open read-only and read-write handles to p_dst */
    HANDLE hro = pCreateFileW(w_dst, 0x80000000u /* GENERIC_READ */, 3u, NULL, 3u /* OPEN_EXISTING */, 0, NULL);
    check(hro != INVALID_HANDLE_VALUE, "CreateFileW read-only opens dst");
    check(!pDeviceIoControl(hro, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, NULL, NULL) && pGetLastError() == 87,
          "DeviceIoControl rejects NULL bytes_returned + NULL overlapped");
    check(!pDeviceIoControl(hro, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &br, NULL) && pGetLastError() == 5,
          "DeviceIoControl FSCTL_SET_SPARSE on read-only -> ERROR_ACCESS_DENIED");
    check(!pDeviceIoControl(hro, FSCTL_GET_REPARSE_POINT, NULL, 0, NULL, 0, &br, NULL) && pGetLastError() == 4390,
          "DeviceIoControl FSCTL_GET_REPARSE_POINT -> ERROR_NOT_A_REPARSE_POINT");
    check(!pDeviceIoControl(hro, 0x0009FFFFu, NULL, 0, NULL, 0, &br, NULL) && pGetLastError() == 1,
          "DeviceIoControl unknown IOCTL -> ERROR_INVALID_FUNCTION");

    alloc_range_t req = {2, 100}, out_r = {0, 0};
    check(!pDeviceIoControl(hro, FSCTL_QUERY_ALLOCATED_RANGES, &req, sizeof req, &out_r, 8, &br, NULL) &&
          pGetLastError() == 234,
          "DeviceIoControl QUERY_ALLOCATED_RANGES small outbuf -> ERROR_MORE_DATA");
    check(pDeviceIoControl(hro, FSCTL_QUERY_ALLOCATED_RANGES, &req, sizeof req, &out_r, sizeof out_r, &br, NULL) &&
          br == 16 && out_r.file_offset == 2 && out_r.length == 6,
          "DeviceIoControl QUERY_ALLOCATED_RANGES clamps to file size");
    alloc_range_t req_eof = {64, 16};
    check(pDeviceIoControl(hro, FSCTL_QUERY_ALLOCATED_RANGES, &req_eof, sizeof req_eof, &out_r, sizeof out_r, &br, NULL) &&
          br == 0,
          "DeviceIoControl QUERY_ALLOCATED_RANGES past EOF returns 0 bytes");
    check(pCloseHandle(hro), "CloseHandle read-only");

    HANDLE hrw = pCreateFileW(w_dst, 0xC0000000u /* READ|WRITE */, 3u, NULL, 3u, 0, NULL);
    check(hrw != INVALID_HANDLE_VALUE, "CreateFileW read-write opens dst");
    check(pDeviceIoControl(hrw, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &br, NULL) && br == 0,
          "DeviceIoControl FSCTL_SET_SPARSE on writable handle succeeds");
    check(pCloseHandle(hrw), "CloseHandle read-write");

    /* 6. Run synthetic PE32+ in-process */
    uint8_t *pe_buf = NULL;
    size_t pe_len = 0;
    check(build_synthetic_pe(&pe_buf, &pe_len) == 0, "build synthetic PE32+");
    if (pe_buf) {
        pe_image img;
        char err[256] = {0};
        check(pe_parse(&img, pe_buf, pe_len, err, sizeof err) == 0, "pe_parse synthetic PE32+");
        pe_load_opts opts = {.lenient = 0, .resolve = win32_resolve, .unimplemented_stub = win32_unimplemented_stub()};
        pe_loaded ld;
        memset(&ld, 0, sizeof ld);
        check(pe_load(&img, &opts, &ld, err, sizeof err) == 0, "pe_load synthetic PE32+");
        if (ld.base) {
            check(ld.imports_unresolved == 0, "synthetic PE32+ zero unresolved");
            int rc = win32_run_exe(ld.entry, "synth-fsvol.exe");
            check(rc == 31, "synthetic PE32+ exited with 31");
            pe_unload(&ld);
        }
        free(pe_buf);
    }

    /* 7. Optional external PE32+ lenient bind check (e.g. pinned 7za.exe) */
    if (argc == 2) {
        FILE *f = fopen(argv[1], "rb");
        check(f != NULL, "open external PE32+");
        if (f) {
            fseek(f, 0, SEEK_END);
            long sz = ftell(f);
            fseek(f, 0, SEEK_SET);
            uint8_t *buf = malloc((size_t)sz);
            check(buf != NULL && (long)fread(buf, 1, (size_t)sz, f) == sz, "read external PE32+");
            fclose(f);
            if (buf) {
                pe_image img;
                char err[256] = {0};
                check(pe_parse(&img, buf, (size_t)sz, err, sizeof err) == 0, "pe_parse external PE32+");
                pe_load_opts opts = {.lenient = 1, .resolve = win32_resolve, .unimplemented_stub = win32_unimplemented_stub()};
                pe_loaded ld;
                memset(&ld, 0, sizeof ld);
                check(pe_load(&img, &opts, &ld, err, sizeof err) == 0, "pe_load external PE32+ lenient");
                if (ld.base) {
                    printf("external PE32+: %ld imports bound, %ld unresolved; not executed\n",
                           ld.imports_bound, ld.imports_unresolved);
                    check(ld.imports_bound == 145, "external PE32+ 145 imports bound");
                    check(ld.imports_unresolved == 10, "external PE32+ 10 unresolved remaining");
                    pe_unload(&ld);
                }
                free(buf);
            }
        }
    }

    unlink(p_src);
    unlink(p_dst);
    unlink(p_link);
    rmdir(p_sub);
    rmdir(tmpdir);

    printf("test_win32_kernel32_fs_volume: %d checks, %d failures\n", g_checks, g_fails);
    return g_fails ? 1 : 0;
}
