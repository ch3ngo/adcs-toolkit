/*
 * wire.c - frame encoding, pipe transport, logging and caller identity.
 */

#include "mockksp_common.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <sddl.h>

/* ------------------------------------------------------------------------- */
/* Builder                                                                    */
/* ------------------------------------------------------------------------- */

static BOOL MkBuildGrowStrs(MK_BUILDER *b)
{
    UINT32 cap;
    const WCHAR **ns;
    UINT32 *nl;

    if (b->strCount < b->strCap)
        return TRUE;
    cap = b->strCap ? b->strCap * 2 : 8;
    if (cap > MOCKKSP_MAX_STRINGS)
        return FALSE;
    ns = (const WCHAR **)realloc((void *)b->strs, cap * sizeof(*ns));
    if (!ns)
        return FALSE;
    b->strs = ns;
    nl = (UINT32 *)realloc(b->strLens, cap * sizeof(*nl));
    if (!nl)
        return FALSE;
    b->strLens = nl;
    b->strCap = cap;
    return TRUE;
}

static BOOL MkBuildGrowBlobs(MK_BUILDER *b)
{
    UINT32 cap;
    const BYTE **nb;
    UINT32 *nl;

    if (b->blobCount < b->blobCap)
        return TRUE;
    cap = b->blobCap ? b->blobCap * 2 : 8;
    if (cap > MOCKKSP_MAX_BLOBS)
        return FALSE;
    nb = (const BYTE **)realloc((void *)b->blobs, cap * sizeof(*nb));
    if (!nb)
        return FALSE;
    b->blobs = nb;
    nl = (UINT32 *)realloc(b->blobLens, cap * sizeof(*nl));
    if (!nl)
        return FALSE;
    b->blobLens = nl;
    b->blobCap = cap;
    return TRUE;
}

void MkBuildInit(MK_BUILDER *b, UINT32 op, UINT32 flags,
                 UINT32 n0, UINT32 n1, UINT32 n2, UINT32 n3)
{
    memset(b, 0, sizeof(*b));
    b->op = op;
    b->flags = flags;
    b->numbers[0] = n0;
    b->numbers[1] = n1;
    b->numbers[2] = n2;
    b->numbers[3] = n3;
    b->ok = TRUE;
}

BOOL MkBuildStrN(MK_BUILDER *b, const WCHAR *s, UINT32 cch)
{
    if (!b->ok)
        return FALSE;
    if (cch > 0 && !s) {
        b->ok = FALSE;
        return FALSE;
    }
    if (!MkBuildGrowStrs(b)) {
        b->ok = FALSE;
        return FALSE;
    }
    b->strs[b->strCount] = s;
    b->strLens[b->strCount] = cch;
    b->strCount++;
    return TRUE;
}

BOOL MkBuildStr(MK_BUILDER *b, const WCHAR *s)
{
    return MkBuildStrN(b, s, s ? (UINT32)wcslen(s) : 0);
}

static BOOL MkBuildGrowOwned(MK_BUILDER *b)
{
    BYTE **grown;
    UINT32 cap;

    if (b->ownedCount < b->ownedCap)
        return TRUE;
    cap = b->ownedCap ? b->ownedCap * 2u : 8u;
    if (cap > MOCKKSP_MAX_BLOBS)
        return FALSE;
    grown = (BYTE **)realloc(b->owned, (size_t)cap * sizeof(*grown));
    if (!grown)
        return FALSE;
    b->owned = grown;
    b->ownedCap = cap;
    return TRUE;
}

BOOL MkBuildBlob(MK_BUILDER *b, const void *p, UINT32 cb)
{
    BYTE *copy;

    if (!b->ok)
        return FALSE;
    if (cb > 0 && !p) {
        b->ok = FALSE;
        return FALSE;
    }
    if (!MkBuildGrowBlobs(b)) {
        b->ok = FALSE;
        return FALSE;
    }
    /* Zero-copy broke the broker: op handlers free their buffers before the
     * frame is serialised, so every blob response (including the RSA
     * signature) was a use-after-free. Copy here. */
    copy = (BYTE *)malloc(cb ? cb : 1);
    if (!copy) {
        b->ok = FALSE;
        return FALSE;
    }
    if (cb)
        memcpy(copy, p, cb);
    if (!MkBuildGrowOwned(b)) {
        free(copy);
        b->ok = FALSE;
        return FALSE;
    }
    b->owned[b->ownedCount++] = copy;
    b->blobs[b->blobCount] = copy;
    b->blobLens[b->blobCount] = cb;
    b->blobCount++;
    return TRUE;
}

static BOOL MkAddSize(UINT64 *acc, UINT64 add)
{
    *acc += add;
    return *acc <= MOCKKSP_MAX_FRAME;
}

BYTE *MkBuildFinish(MK_BUILDER *b, UINT32 *pcbFrame)
{
    UINT64 total;
    UINT32 i;
    BYTE *f;
    UINT32 off;

    if (!b->ok)
        return NULL;

    total = MOCKKSP_HEADER_U32S * 4u;
    if (!MkAddSize(&total, (UINT64)b->strCount * 4u) ||
        !MkAddSize(&total, (UINT64)b->blobCount * 4u))
        return NULL;
    for (i = 0; i < b->strCount; i++) {
        if (!MkAddSize(&total, (UINT64)b->strLens[i] * 2u))
            return NULL;
    }
    for (i = 0; i < b->blobCount; i++) {
        if (!MkAddSize(&total, b->blobLens[i]))
            return NULL;
    }
    if (total + 4u > MOCKKSP_MAX_FRAME)
        return NULL;

    f = (BYTE *)calloc(1, (size_t)total);
    if (!f)
        return NULL;

    off = 0;
#define PUTU32(v) do { UINT32 _v = (UINT32)(v); memcpy(f + off, &_v, 4); off += 4; } while (0)
    PUTU32(MOCKKSP_MAGIC);
    PUTU32(MOCKKSP_WIREVER);
    PUTU32(b->op);
    PUTU32(b->flags);
    PUTU32(b->numbers[0]);
    PUTU32(b->numbers[1]);
    PUTU32(b->numbers[2]);
    PUTU32(b->numbers[3]);
    PUTU32(b->strCount);
    PUTU32(b->blobCount);
    for (i = 0; i < b->strCount; i++)
        PUTU32(b->strLens[i]);
    for (i = 0; i < b->blobCount; i++)
        PUTU32(b->blobLens[i]);
    for (i = 0; i < b->strCount; i++) {
        UINT32 bytes = b->strLens[i] * 2u;
        if (bytes) {
            memcpy(f + off, b->strs[i], bytes);
            off += bytes;
        }
    }
    for (i = 0; i < b->blobCount; i++) {
        if (b->blobLens[i]) {
            memcpy(f + off, b->blobs[i], b->blobLens[i]);
            off += b->blobLens[i];
        }
    }
#undef PUTU32

    if (off != (UINT32)total) {
        free(f);
        return NULL;
    }
    b->frame = f;
    b->frameLen = off;
    if (pcbFrame)
        *pcbFrame = off;
    return f;
}

void MkBuildFree(MK_BUILDER *b)
{
    UINT32 i;
    for (i = 0; i < b->ownedCount; i++)
        free(b->owned[i]);
    free(b->owned);
    b->owned = NULL;
    b->ownedCount = 0;
    b->ownedCap = 0;
    free((void *)b->strs);
    free(b->strLens);
    free((void *)b->blobs);
    free(b->blobLens);
    free(b->frame);
    memset(b, 0, sizeof(*b));
}

/* ------------------------------------------------------------------------- */
/* Parser                                                                     */
/* ------------------------------------------------------------------------- */

static UINT32 MkReadU32(const BYTE *p)
{
    UINT32 v;
    memcpy(&v, p, 4);
    return v;
}

BOOL MkParseInit(MK_PARSER *p, const BYTE *frame, UINT32 cbFrame)
{
    UINT32 i;
    UINT64 need;
    UINT64 strBytes = 0, blobBytes = 0;

    memset(p, 0, sizeof(*p));
    if (!frame || cbFrame < MOCKKSP_HEADER_U32S * 4u)
        return FALSE;

    p->frame = frame;
    p->frameLen = cbFrame;
    if (MkReadU32(frame) != MOCKKSP_MAGIC)
        return FALSE;
    if (MkReadU32(frame + 4) != MOCKKSP_WIREVER)
        return FALSE;
    p->op = MkReadU32(frame + 8);
    p->flags = MkReadU32(frame + 12);
    for (i = 0; i < 4; i++)
        p->numbers[i] = MkReadU32(frame + 16 + i * 4);
    p->strCount = MkReadU32(frame + 32);
    p->blobCount = MkReadU32(frame + 36);

    if (p->strCount > MOCKKSP_MAX_STRINGS || p->blobCount > MOCKKSP_MAX_BLOBS)
        return FALSE;

    p->strTable = frame + MOCKKSP_HEADER_U32S * 4u;
    p->blobTable = p->strTable + p->strCount * 4u;
    need = MOCKKSP_HEADER_U32S * 4u +
           (UINT64)p->strCount * 4u + (UINT64)p->blobCount * 4u;
    if (need > cbFrame)
        return FALSE;

    p->strData = p->blobTable + p->blobCount * 4u;
    for (i = 0; i < p->strCount; i++)
        strBytes += (UINT64)MkReadU32(p->strTable + i * 4) * 2u;
    for (i = 0; i < p->blobCount; i++)
        blobBytes += (UINT64)MkReadU32(p->blobTable + i * 4);
    if (need + strBytes + blobBytes != cbFrame)
        return FALSE;

    p->strDataLen = (UINT32)strBytes;
    p->blobData = p->strData + strBytes;
    p->blobDataLen = (UINT32)blobBytes;
    p->ok = TRUE;
    return TRUE;
}

BOOL MkNextStr(MK_PARSER *p, const WCHAR **ps, UINT32 *pcch)
{
    UINT32 cch, bytes, offset;

    if (!p->ok || p->strIndex >= p->strCount)
        return FALSE;
    cch = MkReadU32(p->strTable + p->strIndex * 4);
    bytes = cch * 2u;

    offset = 0;
    {
        UINT32 i;
        for (i = 0; i < p->strIndex; i++)
            offset += MkReadU32(p->strTable + i * 4) * 2u;
    }
    if (offset + bytes > p->strDataLen)
        return FALSE;

    if (ps)
        *ps = (const WCHAR *)(p->strData + offset);
    if (pcch)
        *pcch = cch;
    p->strIndex++;
    return TRUE;
}

BOOL MkNextBlob(MK_PARSER *p, const BYTE **pp, UINT32 *pcb)
{
    UINT32 cb, offset, i;

    if (!p->ok || p->blobIndex >= p->blobCount)
        return FALSE;
    cb = MkReadU32(p->blobTable + p->blobIndex * 4);

    offset = 0;
    for (i = 0; i < p->blobIndex; i++)
        offset += MkReadU32(p->blobTable + i * 4);
    if (offset + cb > p->blobDataLen)
        return FALSE;

    if (pp)
        *pp = p->blobData + offset;
    if (pcb)
        *pcb = cb;
    p->blobIndex++;
    return TRUE;
}

UINT32 MkRemainingStrs(const MK_PARSER *p)
{
    return p->strCount - p->strIndex;
}

UINT32 MkRemainingBlobs(const MK_PARSER *p)
{
    return p->blobCount - p->blobIndex;
}

/* ------------------------------------------------------------------------- */
/* Pipe transport                                                             */
/* ------------------------------------------------------------------------- */

BOOL MkHandleWrite(HANDLE h, const BYTE *p, UINT32 cb, DWORD timeoutMs)
{
    UINT32 done = 0;

    while (done < cb) {
        OVERLAPPED ov;
        DWORD written = 0;
        BOOL ok;

        memset(&ov, 0, sizeof(ov));
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (!ov.hEvent)
            return FALSE;
        ok = WriteFile(h, p + done, cb - done, &written, &ov);
        if (!ok && GetLastError() == ERROR_IO_PENDING) {
            if (WaitForSingleObject(ov.hEvent, timeoutMs) == WAIT_OBJECT_0)
                ok = GetOverlappedResult(h, &ov, &written, FALSE);
            else {
                CancelIo(h);
                ok = FALSE;
            }
        }
        CloseHandle(ov.hEvent);
        if (!ok)
            return FALSE;
        if (written == 0)
            return FALSE;
        done += written;
    }
    return TRUE;
}

BOOL MkHandleRead(HANDLE h, BYTE *p, UINT32 cb, DWORD timeoutMs)
{
    UINT32 done = 0;

    while (done < cb) {
        OVERLAPPED ov;
        DWORD got = 0;
        BOOL ok;

        memset(&ov, 0, sizeof(ov));
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (!ov.hEvent)
            return FALSE;
        ok = ReadFile(h, p + done, cb - done, &got, &ov);
        if (!ok && GetLastError() == ERROR_IO_PENDING) {
            if (WaitForSingleObject(ov.hEvent, timeoutMs) == WAIT_OBJECT_0)
                ok = GetOverlappedResult(h, &ov, &got, FALSE);
            else {
                CancelIo(h);
                ok = FALSE;
            }
        }
        CloseHandle(ov.hEvent);
        if (!ok)
            return FALSE;
        if (got == 0)
            return FALSE;
        done += got;
    }
    return TRUE;
}

BOOL MkPipeCall(const BYTE *req, UINT32 cbReq, BYTE **presp, UINT32 *pcbResp)
{
    HANDLE h;
    DWORD start;
    UINT32 len, cb;
    BYTE *resp = NULL;

    if (presp)
        *presp = NULL;
    if (pcbResp)
        *pcbResp = 0;
    if (!req || cbReq == 0 || cbReq > MOCKKSP_MAX_FRAME)
        return FALSE;

    start = GetTickCount();
    for (;;) {
        h = CreateFileW(MOCKKSP_PIPE_PATH, GENERIC_READ | GENERIC_WRITE, 0,
                        NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        if (h != INVALID_HANDLE_VALUE)
            break;
        if (GetLastError() != ERROR_PIPE_BUSY &&
            GetLastError() != ERROR_FILE_NOT_FOUND) {
            /* Retry a few seconds anyway: the service may still be starting. */
        }
        if (GetTickCount() - start > 5000)
            return FALSE;
        Sleep(100);
    }

    len = cbReq;
    if (!MkHandleWrite(h, (const BYTE *)&len, 4, 30000) ||
        !MkHandleWrite(h, req, cbReq, 30000)) {
        CloseHandle(h);
        return FALSE;
    }

    if (!MkHandleRead(h, (BYTE *)&len, 4, 120000)) {
        CloseHandle(h);
        return FALSE;
    }
    if (len == 0 || len > MOCKKSP_MAX_FRAME) {
        CloseHandle(h);
        return FALSE;
    }

    resp = (BYTE *)malloc(len);
    if (!resp) {
        CloseHandle(h);
        return FALSE;
    }
    if (!MkHandleRead(h, resp, len, 120000)) {
        free(resp);
        CloseHandle(h);
        return FALSE;
    }
    CloseHandle(h);

    cb = len;
    if (presp)
        *presp = resp;
    else
        free(resp);
    if (pcbResp)
        *pcbResp = cb;
    return TRUE;
}

void MkPipeFree(BYTE *p)
{
    free(p);
}

/* ------------------------------------------------------------------------- */
/* Logging                                                                    */
/* ------------------------------------------------------------------------- */

static void MkLogPath(WCHAR *out, DWORD cchOut)
{
    WCHAR dir[MAX_PATH];
    DWORD n;

    n = GetEnvironmentVariableW(L"ProgramData", dir, MAX_PATH);
    if (n == 0 || n >= MAX_PATH)
        wcscpy_s(dir, MAX_PATH, L"C:\\ProgramData");
    _snwprintf_s(out, cchOut, _TRUNCATE, L"%ls\\MockKSP", dir);
    CreateDirectoryW(out, NULL);
    _snwprintf_s(out, cchOut, _TRUNCATE, L"%ls\\MockKSP\\broker.log", dir);
}

void MkLogLine(const char *fmt, ...)
{
    WCHAR path[MAX_PATH];
    SYSTEMTIME st;
    char line[2048];
    char stamp[64];
    int used;
    va_list ap;
    HANDLE h;
    DWORD written = 0;

    MkLogPath(path, MAX_PATH);
    GetLocalTime(&st);
    _snprintf_s(stamp, sizeof(stamp), _TRUNCATE,
                "%04u-%02u-%02u %02u:%02u:%02u ",
                st.wYear, st.wMonth, st.wDay,
                st.wHour, st.wMinute, st.wSecond);

    va_start(ap, fmt);
    used = _vsnprintf_s(line, sizeof(line), _TRUNCATE, fmt, ap);
    va_end(ap);
    if (used < 0)
        used = (int)strlen(line);

    h = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                    NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        WriteFile(h, stamp, (DWORD)strlen(stamp), &written, NULL);
        WriteFile(h, line, (DWORD)strlen(line), &written, NULL);
        WriteFile(h, "\r\n", 2, &written, NULL);
        CloseHandle(h);
    }
    OutputDebugStringA(stamp);
    OutputDebugStringA(line);
    OutputDebugStringA("\n");
}

void MkLogWide(const WCHAR *prefix, const WCHAR *text)
{
    char a[1024], b[1024];

    if (!MkUtf8FromWide(prefix ? prefix : L"", a, (int)sizeof(a)))
        a[0] = 0;
    if (!MkUtf8FromWide(text ? text : L"", b, (int)sizeof(b)))
        b[0] = 0;
    MkLogLine("%s%s", a, b);
}

/* ------------------------------------------------------------------------- */
/* Identity helpers                                                           */
/* ------------------------------------------------------------------------- */

BOOL MkUtf8FromWide(const WCHAR *w, char *out, int cchOut)
{
    int n;

    if (!out || cchOut <= 0)
        return FALSE;
    out[0] = 0;
    if (!w)
        return TRUE;
    n = WideCharToMultiByte(CP_UTF8, 0, w, -1, out, cchOut, NULL, NULL);
    if (n <= 0) {
        out[0] = 0;
        return FALSE;
    }
    return TRUE;
}

BOOL MkCallerIdentity(HANDLE pipe, WCHAR *out, DWORD cchOut)
{
    ULONG pid = 0;
    HANDLE proc = NULL, token = NULL;
    BYTE buf[512];
    DWORD needed = 0;
    PTOKEN_USER user;
    WCHAR *sid = NULL, *name = NULL, domain[256];
    DWORD cchName = 256, cchDomain = 256;
    SID_NAME_USE use;
    BOOL ok = FALSE;

    if (!out || cchOut == 0)
        return FALSE;
    out[0] = 0;

    if (!GetNamedPipeClientProcessId(pipe, &pid))
        return FALSE;
    proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!proc)
        return FALSE;
    if (!OpenProcessToken(proc, TOKEN_QUERY, &token))
        goto done;
    if (!GetTokenInformation(token, TokenUser, buf, sizeof(buf), &needed))
        goto done;

    user = (PTOKEN_USER)buf;
    if (!ConvertSidToStringSidW(user->User.Sid, &sid))
        goto done;

    name = (WCHAR *)malloc(cchName * sizeof(WCHAR));
    if (!name)
        goto done;
    if (LookupAccountSidW(NULL, user->User.Sid, name, &cchName,
                          domain, &cchDomain, &use)) {
        _snwprintf_s(out, cchOut, _TRUNCATE, L"%ls\\%ls (pid %lu, %ls)",
                     domain, name, pid, sid);
    } else {
        _snwprintf_s(out, cchOut, _TRUNCATE, L"%ls (pid %lu)", sid, pid);
    }
    ok = TRUE;

done:
    if (sid)
        LocalFree(sid);
    free(name);
    if (token)
        CloseHandle(token);
    if (proc)
        CloseHandle(proc);
    return ok;
}
