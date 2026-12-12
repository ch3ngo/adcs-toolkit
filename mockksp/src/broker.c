/*
 * broker.c - mockksp-broker: a local SYSTEM service that performs CNG
 * operations on machine keys on behalf of any local caller.
 *
 * This is the part of the emulation that makes the ESC12 root cause real: the
 * named pipe has a permissive DACL (Everyone), the service holds no caller
 * authorisation state, and it opens the requested machine key with
 * NCRYPT_MACHINE_KEY_FLAG. Any local user who can talk to the pipe can sign
 * with any machine key, exactly like a KSP that never checks the caller.
 *
 * Modes:
 *   mockksp-broker.exe service          run as the service (SCM entry point)
 *   mockksp-broker.exe console          run the pipe server in the foreground
 *   mockksp-broker.exe install          create and start the service
 *   mockksp-broker.exe uninstall        stop and delete the service
 *   mockksp-broker.exe ping             verify the pipe answers
 *   mockksp-broker.exe open-key <name>  verify a machine key is reachable
 */

#include "mockksp_common.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sddl.h>
#include <winsvc.h>

#define BROKER_DISPLAY_NAME L"MockKSP Broker"
#define BROKER_MAX_KEYS 512

static SERVICE_STATUS_HANDLE g_statusHandle = NULL;
static SERVICE_STATUS g_status;
static HANDLE g_stopEvent = NULL;
static WCHAR g_exePath[MAX_PATH];

/* ------------------------------------------------------------------------- */
/* Small helpers                                                              */
/* ------------------------------------------------------------------------- */

static const char *OpName(UINT32 op)
{
    switch (op) {
    case MKOP_PING: return "PING";
    case MKOP_OPEN_KEY: return "OPEN_KEY";
    case MKOP_GET_KEY_PROP: return "GET_KEY_PROP";
    case MKOP_SET_KEY_PROP: return "SET_KEY_PROP";
    case MKOP_SIGN: return "SIGN";
    case MKOP_VERIFY: return "VERIFY";
    case MKOP_ENCRYPT: return "ENCRYPT";
    case MKOP_DECRYPT: return "DECRYPT";
    case MKOP_EXPORT: return "EXPORT";
    case MKOP_IMPORT: return "IMPORT";
    case MKOP_CREATE: return "CREATE";
    case MKOP_FINALIZE: return "FINALIZE";
    case MKOP_DELETE: return "DELETE";
    case MKOP_ENUM_KEYS: return "ENUM_KEYS";
    case MKOP_IS_ALG: return "IS_ALG";
    case MKOP_ENUM_ALGS: return "ENUM_ALGS";
    default: return "UNKNOWN";
    }
}

static BOOL ReadKeyName(MK_PARSER *r, WCHAR *out, size_t cchOut)
{
    const WCHAR *s = NULL;
    UINT32 cch = 0;

    out[0] = 0;
    if (!MkNextStr(r, &s, &cch) || cch == 0 || cch >= cchOut)
        return FALSE;
    memcpy(out, s, cch * sizeof(WCHAR));
    out[cch] = 0;
    return TRUE;
}

static BOOL ReadStr(MK_PARSER *r, WCHAR *out, size_t cchOut)
{
    const WCHAR *s = NULL;
    UINT32 cch = 0;

    out[0] = 0;
    if (!MkNextStr(r, &s, &cch))
        return FALSE;
    if (cch >= cchOut)
        cch = (UINT32)(cchOut - 1);
    if (cch)
        memcpy(out, s, cch * sizeof(WCHAR));
    out[cch] = 0;
    return TRUE;
}

/* Rebuilds an NCryptBufferDesc from the concatenated blobs on the wire. */
typedef struct _PL_BLOCK {
    NCryptBufferDesc desc;
    BCryptBuffer *buffers;
    BYTE *data;
    UINT32 count;
} PL_BLOCK;

static void FreeParamList(PL_BLOCK *pl)
{
    if (!pl)
        return;
    free(pl->buffers);
    free(pl->data);
    memset(pl, 0, sizeof(*pl));
}

static BOOL BuildParamList(MK_PARSER *r, UINT32 blobCount, UINT32 firstBlob,
                           PL_BLOCK *pl)
{
    UINT32 i, total = 0, offset = 0;
    UINT32 saved;

    memset(pl, 0, sizeof(*pl));
    if (blobCount <= firstBlob)
        return TRUE;

    pl->count = blobCount - firstBlob;
    saved = r->blobIndex;
    r->blobIndex = firstBlob;
    for (i = 0; i < pl->count; i++) {
        const BYTE *p = NULL;
        UINT32 cb = 0;
        if (!MkNextBlob(r, &p, &cb) || cb < 4) {
            r->blobIndex = saved;
            return FALSE;
        }
        total += cb;
    }
    r->blobIndex = saved;

    pl->buffers = (BCryptBuffer *)calloc(pl->count, sizeof(BCryptBuffer));
    pl->data = (BYTE *)malloc(total ? total : 1);
    if (!pl->buffers || !pl->data) {
        FreeParamList(pl);
        return FALSE;
    }

    for (i = 0; i < pl->count; i++) {
        const BYTE *p = NULL;
        UINT32 cb = 0;
        MkNextBlob(r, &p, &cb);
        memcpy(pl->data + offset, p + 4, cb - 4);
        pl->buffers[i].BufferType = 0;
        memcpy(&pl->buffers[i].BufferType, p, 4);
        pl->buffers[i].cbBuffer = cb - 4;
        pl->buffers[i].pvBuffer = pl->data + offset;
        offset += cb - 4;
    }
    pl->desc.ulVersion = BCRYPTBUFFER_VERSION;
    pl->desc.cBuffers = pl->count;
    pl->desc.pBuffers = pl->buffers;
    return TRUE;
}

static void *PaddingFromWire(MK_PARSER *r, DWORD flags, BCRYPT_PKCS1_PADDING_INFO *pkcs1,
                             BCRYPT_PSS_PADDING_INFO *pss,
                             BCRYPT_OAEP_PADDING_INFO *oaep,
                             WCHAR *algBuf, size_t cchAlg)
{
    const WCHAR *alg = NULL;
    UINT32 cch = 0;

    if (!(flags & (NCRYPT_PAD_PKCS1_FLAG | NCRYPT_PAD_PSS_FLAG |
                   NCRYPT_PAD_OAEP_FLAG)))
        return NULL;

    if (!MkNextStr(r, &alg, &cch))
        return NULL;
    if (cch >= cchAlg)
        cch = (UINT32)(cchAlg - 1);
    if (cch)
        memcpy(algBuf, alg, cch * sizeof(WCHAR));
    algBuf[cch] = 0;
    if (cch == 0)
        return NULL;

    if (flags & NCRYPT_PAD_PKCS1_FLAG) {
        pkcs1->pszAlgId = algBuf;
        return pkcs1;
    }
    if (flags & NCRYPT_PAD_PSS_FLAG) {
        pss->pszAlgId = algBuf;
        pss->cbSalt = r->numbers[0];
        return pss;
    }
    oaep->pszAlgId = algBuf;
    oaep->pbLabel = NULL;
    oaep->cbLabel = 0;
    return oaep;
}

/* ------------------------------------------------------------------------- */
/* Operations                                                                 */
/* ------------------------------------------------------------------------- */

static HRESULT OpOpenKey(NCRYPT_PROV_HANDLE prov, MK_PARSER *r, MK_BUILDER *out)
{
    WCHAR name[512];
    NCRYPT_KEY_HANDLE h = 0;
    SECURITY_STATUS st;
    DWORD cbLen = sizeof(DWORD);
    DWORD len = 0;

    if (!ReadKeyName(r, name, 512))
        return NTE_INVALID_PARAMETER;

    st = NCryptOpenKey(prov, &h, name, r->numbers[0],
                       NCRYPT_MACHINE_KEY_FLAG | NCRYPT_SILENT_FLAG);
    if (FAILED(st))
        return st;

    NCryptGetProperty(h, NCRYPT_LENGTH_PROPERTY, (PBYTE)&len, sizeof(len),
                      &cbLen, 0);
    MkBuildStr(out, L"");
    out->numbers[1] = len;
    NCryptFreeObject(h);
    return S_OK;
}

static HRESULT OpGetKeyProperty(NCRYPT_PROV_HANDLE prov, MK_PARSER *r,
                                MK_BUILDER *out)
{
    WCHAR name[512], prop[256];
    NCRYPT_KEY_HANDLE h = 0;
    SECURITY_STATUS st;
    DWORD cb = 0;
    BYTE *buf = NULL;

    if (!ReadKeyName(r, name, 512) || !ReadStr(r, prop, 256))
        return NTE_INVALID_PARAMETER;

    st = NCryptOpenKey(prov, &h, name, 0,
                       NCRYPT_MACHINE_KEY_FLAG | NCRYPT_SILENT_FLAG);
    if (FAILED(st))
        return st;

    st = NCryptGetProperty(h, prop, NULL, 0, &cb, 0);
    if (cb == 0) {
        NCryptFreeObject(h);
        return FAILED(st) ? st : NTE_NOT_SUPPORTED;
    }
    buf = (BYTE *)malloc(cb);
    if (!buf) {
        NCryptFreeObject(h);
        return E_OUTOFMEMORY;
    }
    st = NCryptGetProperty(h, prop, buf, cb, &cb, 0);
    NCryptFreeObject(h);
    if (FAILED(st)) {
        free(buf);
        return st;
    }
    MkBuildBlob(out, buf, cb);
    free(buf);
    return S_OK;
}

static HRESULT OpSetKeyProperty(NCRYPT_PROV_HANDLE prov, MK_PARSER *r)
{
    WCHAR name[512], prop[256];
    NCRYPT_KEY_HANDLE h = 0;
    const BYTE *value = NULL;
    UINT32 cbValue = 0;
    SECURITY_STATUS st;

    if (!ReadKeyName(r, name, 512) || !ReadStr(r, prop, 256) ||
        !MkNextBlob(r, &value, &cbValue))
        return NTE_INVALID_PARAMETER;

    st = NCryptOpenKey(prov, &h, name, 0,
                       NCRYPT_MACHINE_KEY_FLAG | NCRYPT_SILENT_FLAG);
    if (FAILED(st))
        return st;

    st = NCryptSetProperty(h, prop, (PBYTE)value, cbValue, 0);
    NCryptFreeObject(h);
    return st;
}

static HRESULT OpSign(NCRYPT_PROV_HANDLE prov, MK_PARSER *r, MK_BUILDER *out)
{
    WCHAR name[512], alg[64];
    NCRYPT_KEY_HANDLE h = 0;
    SECURITY_STATUS st;
    const BYTE *hash = NULL;
    UINT32 cbHash = 0;
    void *pad;
    BCRYPT_PKCS1_PADDING_INFO pkcs1 = {0};
    BCRYPT_PSS_PADDING_INFO pss = {0};
    BCRYPT_OAEP_PADDING_INFO oaep = {0};
    DWORD cbSig = 0;
    BYTE *sig = NULL;

    if (!ReadKeyName(r, name, 512))
        return NTE_INVALID_PARAMETER;

    pad = PaddingFromWire(r, r->flags, &pkcs1, &pss, &oaep, alg, 64);
    if (!MkNextBlob(r, &hash, &cbHash))
        return NTE_INVALID_PARAMETER;

    st = NCryptOpenKey(prov, &h, name, 0,
                       NCRYPT_MACHINE_KEY_FLAG | NCRYPT_SILENT_FLAG);
    if (FAILED(st))
        return st;

    st = NCryptSignHash(h, pad, (PBYTE)hash, cbHash, NULL, 0, &cbSig,
                        r->flags);
    if (FAILED(st) || cbSig == 0) {
        NCryptFreeObject(h);
        return FAILED(st) ? st : NTE_NO_MEMORY;
    }
    sig = (BYTE *)malloc(cbSig);
    if (!sig) {
        NCryptFreeObject(h);
        return E_OUTOFMEMORY;
    }
    st = NCryptSignHash(h, pad, (PBYTE)hash, cbHash, sig, cbSig, &cbSig,
                        r->flags);
    NCryptFreeObject(h);
    if (FAILED(st)) {
        free(sig);
        return st;
    }
    MkBuildBlob(out, sig, cbSig);
    free(sig);
    return S_OK;
}

static HRESULT OpVerify(NCRYPT_PROV_HANDLE prov, MK_PARSER *r)
{
    WCHAR name[512], alg[64];
    NCRYPT_KEY_HANDLE h = 0;
    SECURITY_STATUS st;
    const BYTE *hash = NULL, *sig = NULL;
    UINT32 cbHash = 0, cbSig = 0;
    void *pad;
    BCRYPT_PKCS1_PADDING_INFO pkcs1 = {0};
    BCRYPT_PSS_PADDING_INFO pss = {0};
    BCRYPT_OAEP_PADDING_INFO oaep = {0};

    if (!ReadKeyName(r, name, 512))
        return NTE_INVALID_PARAMETER;
    pad = PaddingFromWire(r, r->flags, &pkcs1, &pss, &oaep, alg, 64);
    if (!MkNextBlob(r, &hash, &cbHash) || !MkNextBlob(r, &sig, &cbSig))
        return NTE_INVALID_PARAMETER;

    st = NCryptOpenKey(prov, &h, name, 0,
                       NCRYPT_MACHINE_KEY_FLAG | NCRYPT_SILENT_FLAG);
    if (FAILED(st))
        return st;
    st = NCryptVerifySignature(h, pad, (PBYTE)hash, cbHash, (PBYTE)sig, cbSig,
                               r->flags);
    NCryptFreeObject(h);
    return st;
}

static HRESULT OpCipher(BOOL encrypt, NCRYPT_PROV_HANDLE prov, MK_PARSER *r,
                        MK_BUILDER *out)
{
    WCHAR name[512], alg[64];
    NCRYPT_KEY_HANDLE h = 0;
    SECURITY_STATUS st;
    const BYTE *input = NULL, *label = NULL;
    UINT32 cbInput = 0, cbLabel = 0;
    void *pad;
    BCRYPT_PKCS1_PADDING_INFO pkcs1 = {0};
    BCRYPT_PSS_PADDING_INFO pss = {0};
    BCRYPT_OAEP_PADDING_INFO oaep = {0};
    DWORD cbOut = 0;
    BYTE *buf = NULL;

    if (!ReadKeyName(r, name, 512))
        return NTE_INVALID_PARAMETER;
    pad = PaddingFromWire(r, r->flags, &pkcs1, &pss, &oaep, alg, 64);
    if (!MkNextBlob(r, &input, &cbInput))
        return NTE_INVALID_PARAMETER;
    if ((r->flags & NCRYPT_PAD_OAEP_FLAG) && MkRemainingBlobs(r) > 0) {
        MkNextBlob(r, &label, &cbLabel);
        if (pad) {
            oaep.pbLabel = (PBYTE)label;
            oaep.cbLabel = cbLabel;
        }
    }

    st = NCryptOpenKey(prov, &h, name, 0,
                       NCRYPT_MACHINE_KEY_FLAG | NCRYPT_SILENT_FLAG);
    if (FAILED(st))
        return st;

    st = encrypt
             ? NCryptEncrypt(h, (PBYTE)input, cbInput, pad, NULL, 0, &cbOut,
                             r->flags)
             : NCryptDecrypt(h, (PBYTE)input, cbInput, pad, NULL, 0, &cbOut,
                             r->flags);
    if (FAILED(st) || cbOut == 0) {
        NCryptFreeObject(h);
        return FAILED(st) ? st : NTE_NO_MEMORY;
    }
    buf = (BYTE *)malloc(cbOut);
    if (!buf) {
        NCryptFreeObject(h);
        return E_OUTOFMEMORY;
    }
    st = encrypt
             ? NCryptEncrypt(h, (PBYTE)input, cbInput, pad, buf, cbOut, &cbOut,
                             r->flags)
             : NCryptDecrypt(h, (PBYTE)input, cbInput, pad, buf, cbOut, &cbOut,
                             r->flags);
    NCryptFreeObject(h);
    if (FAILED(st)) {
        free(buf);
        return st;
    }
    MkBuildBlob(out, buf, cbOut);
    free(buf);
    return S_OK;
}

static HRESULT OpExport(NCRYPT_PROV_HANDLE prov, MK_PARSER *r, MK_BUILDER *out)
{
    WCHAR name[512], blobType[128];
    NCRYPT_KEY_HANDLE h = 0;
    SECURITY_STATUS st;
    PL_BLOCK pl;
    DWORD cb = 0;
    BYTE *buf = NULL;
    BOOL havePl;
    UINT32 firstBlob = 0;

    if (!ReadKeyName(r, name, 512) || !ReadStr(r, blobType, 128))
        return NTE_INVALID_PARAMETER;

    havePl = BuildParamList(r, r->blobCount, firstBlob, &pl);
    if (!havePl)
        return NTE_INVALID_PARAMETER;

    st = NCryptOpenKey(prov, &h, name, 0,
                       NCRYPT_MACHINE_KEY_FLAG | NCRYPT_SILENT_FLAG);
    if (FAILED(st)) {
        FreeParamList(&pl);
        return st;
    }

    st = NCryptExportKey(h, 0, blobType,
                         pl.count ? &pl.desc : NULL, NULL, 0, &cb, r->flags);
    if (FAILED(st) && cb == 0) {
        NCryptFreeObject(h);
        FreeParamList(&pl);
        return st;
    }
    buf = (BYTE *)malloc(cb ? cb : 1);
    if (!buf) {
        NCryptFreeObject(h);
        FreeParamList(&pl);
        return E_OUTOFMEMORY;
    }
    st = NCryptExportKey(h, 0, blobType,
                         pl.count ? &pl.desc : NULL, buf, cb, &cb, r->flags);
    NCryptFreeObject(h);
    FreeParamList(&pl);
    if (FAILED(st)) {
        free(buf);
        return st;
    }
    MkBuildBlob(out, buf, cb);
    free(buf);
    return S_OK;
}

static HRESULT OpImport(NCRYPT_PROV_HANDLE prov, MK_PARSER *r, MK_BUILDER *out)
{
    WCHAR blobType[128];
    PL_BLOCK pl;
    const BYTE *data = NULL;
    UINT32 cbData = 0;
    NCRYPT_KEY_HANDLE h = 0;
    SECURITY_STATUS st;
    DWORD cbName = 0;
    WCHAR *name = NULL;
    BOOL havePl;

    if (!ReadStr(r, blobType, 128))
        return NTE_INVALID_PARAMETER;

    /* Blob 0..n-2 are parameter list entries, the last one is the key blob. */
    if (r->blobCount == 0)
        return NTE_INVALID_PARAMETER;
    havePl = BuildParamList(r, r->blobCount - 1, 0, &pl);
    if (!havePl)
        return NTE_INVALID_PARAMETER;

    r->blobIndex = r->blobCount - 1;
    if (!MkNextBlob(r, &data, &cbData)) {
        FreeParamList(&pl);
        return NTE_INVALID_PARAMETER;
    }

    st = NCryptImportKey(prov, 0, blobType, pl.count ? &pl.desc : NULL, &h,
                         (PBYTE)data, cbData,
                         r->flags | NCRYPT_MACHINE_KEY_FLAG | NCRYPT_SILENT_FLAG);
    FreeParamList(&pl);
    if (FAILED(st))
        return st;

    st = NCryptGetProperty(h, NCRYPT_NAME_PROPERTY, NULL, 0, &cbName, 0);
    if (cbName == 0) {
        NCryptFreeObject(h);
        return FAILED(st) ? st : NTE_INVALID_PARAMETER;
    }
    name = (WCHAR *)malloc(cbName);
    if (!name) {
        NCryptFreeObject(h);
        return E_OUTOFMEMORY;
    }
    st = NCryptGetProperty(h, NCRYPT_NAME_PROPERTY, (PBYTE)name, cbName,
                           &cbName, 0);
    NCryptFreeObject(h);
    if (FAILED(st)) {
        free(name);
        return st;
    }
    MkBuildStrN(out, name, (cbName / sizeof(WCHAR)) - 1);
    free(name);
    return S_OK;
}

static HRESULT OpCreate(NCRYPT_PROV_HANDLE prov, MK_PARSER *r, MK_BUILDER *out)
{
    WCHAR alg[128], name[512];
    NCRYPT_KEY_HANDLE h = 0;
    SECURITY_STATUS st;

    if (!ReadStr(r, alg, 128) || !ReadStr(r, name, 512))
        return NTE_INVALID_PARAMETER;

    if (name[0] == 0) {
        _snwprintf_s(name, 512, _TRUNCATE, L"MockKSP-%lu-%lu",
                     (unsigned long)GetCurrentProcessId(),
                     (unsigned long)GetTickCount());
    }

    st = NCryptCreatePersistedKey(prov, &h, alg, name, r->numbers[0],
                                  NCRYPT_MACHINE_KEY_FLAG | r->flags);
    if (FAILED(st))
        return st;
    MkBuildStr(out, name);
    NCryptFreeObject(h);
    return S_OK;
}

static HRESULT OpFinalize(NCRYPT_PROV_HANDLE prov, MK_PARSER *r)
{
    WCHAR name[512];
    NCRYPT_KEY_HANDLE h = 0;
    SECURITY_STATUS st;

    if (!ReadKeyName(r, name, 512))
        return NTE_INVALID_PARAMETER;
    st = NCryptOpenKey(prov, &h, name, 0,
                       NCRYPT_MACHINE_KEY_FLAG | NCRYPT_SILENT_FLAG);
    if (FAILED(st))
        return st;
    st = NCryptFinalizeKey(h, r->flags);
    NCryptFreeObject(h);
    return st;
}

static HRESULT OpDelete(NCRYPT_PROV_HANDLE prov, MK_PARSER *r)
{
    WCHAR name[512];
    NCRYPT_KEY_HANDLE h = 0;
    SECURITY_STATUS st;

    if (!ReadKeyName(r, name, 512))
        return NTE_INVALID_PARAMETER;
    st = NCryptOpenKey(prov, &h, name, 0,
                       NCRYPT_MACHINE_KEY_FLAG | NCRYPT_SILENT_FLAG);
    if (FAILED(st))
        return st;
    /* NCryptDeleteKey also frees the handle. */
    return NCryptDeleteKey(h, 0);
}

static HRESULT OpEnumKeys(NCRYPT_PROV_HANDLE prov, MK_PARSER *r, MK_BUILDER *out)
{
    PVOID state = NULL;
    UINT32 count = 0;
    SECURITY_STATUS st;

    (void)r;

    for (;;) {
        NCryptKeyName *kn = NULL;
        st = NCryptEnumKeys(prov, NULL, &kn, &state, NCRYPT_MACHINE_KEY_FLAG);
        if (st == NTE_NO_MORE_ITEMS)
            break;
        if (FAILED(st))
            break;
        if (count >= BROKER_MAX_KEYS) {
            NCryptFreeBuffer(kn);
            break;
        }
        MkBuildStr(out, kn->pszName ? kn->pszName : L"");
        MkBuildStr(out, kn->pszAlgid ? kn->pszAlgid : L"");
        count++;
        NCryptFreeBuffer(kn);
    }
    if (state)
        NCryptFreeBuffer(state);
    if (count == 0 && FAILED(st))
        MkLogLine("ENUM_KEYS failed status=0x%08lX", (unsigned long)st);

    out->numbers[1] = count;
    (void)st;
    return S_OK;
}

static HRESULT OpIsAlg(NCRYPT_PROV_HANDLE prov, MK_PARSER *r, MK_BUILDER *out)
{
    WCHAR alg[128];
    SECURITY_STATUS st;

    if (!ReadStr(r, alg, 128))
        return NTE_INVALID_PARAMETER;
    st = NCryptIsAlgSupported(prov, alg, r->flags);
    out->numbers[1] = SUCCEEDED(st) ? 1u : 0u;
    return S_OK;
}

static HRESULT OpEnumAlgs(NCRYPT_PROV_HANDLE prov, MK_PARSER *r,
                          MK_BUILDER *out)
{
    NCryptAlgorithmName *list = NULL;
    DWORD count = 0, i;
    SECURITY_STATUS st;

    st = NCryptEnumAlgorithms(prov, r->numbers[0], &count, &list, r->flags);
    if (FAILED(st))
        return st;

    for (i = 0; i < count; i++) {
        struct {
            DWORD cls;
            DWORD ops;
            DWORD flags;
        } rec;

        rec.cls = list[i].dwClass;
        rec.ops = list[i].dwAlgOperations;
        rec.flags = list[i].dwFlags;
        MkBuildStr(out, list[i].pszName ? list[i].pszName : L"");
        MkBuildBlob(out, &rec, sizeof(rec));
    }
    NCryptFreeBuffer(list);
    return S_OK;
}

static HRESULT Dispatch(NCRYPT_PROV_HANDLE prov, MK_PARSER *r, MK_BUILDER *out)
{
    switch (r->op) {
    case MKOP_PING:
        MkBuildStr(out, L"MockKSP broker");
        out->numbers[1] = GetCurrentProcessId();
        return S_OK;
    case MKOP_OPEN_KEY: return OpOpenKey(prov, r, out);
    case MKOP_GET_KEY_PROP: return OpGetKeyProperty(prov, r, out);
    case MKOP_SET_KEY_PROP: return OpSetKeyProperty(prov, r);
    case MKOP_SIGN: return OpSign(prov, r, out);
    case MKOP_VERIFY: return OpVerify(prov, r);
    case MKOP_ENCRYPT: return OpCipher(TRUE, prov, r, out);
    case MKOP_DECRYPT: return OpCipher(FALSE, prov, r, out);
    case MKOP_EXPORT: return OpExport(prov, r, out);
    case MKOP_IMPORT: return OpImport(prov, r, out);
    case MKOP_CREATE: return OpCreate(prov, r, out);
    case MKOP_FINALIZE: return OpFinalize(prov, r);
    case MKOP_DELETE: return OpDelete(prov, r);
    case MKOP_ENUM_KEYS: return OpEnumKeys(prov, r, out);
    case MKOP_IS_ALG: return OpIsAlg(prov, r, out);
    case MKOP_ENUM_ALGS: return OpEnumAlgs(prov, r, out);
    default: return NTE_NOT_SUPPORTED;
    }
}

/* ------------------------------------------------------------------------- */
/* Connection handling                                                        */
/* ------------------------------------------------------------------------- */

static void HandleClient(HANDLE pipe)
{
    UINT32 cbReq = 0, cbResp = 0;
    BYTE *req = NULL, *resp = NULL;
    MK_PARSER r;
    MK_BUILDER out;
    NCRYPT_PROV_HANDLE prov = 0;
    SECURITY_STATUS st;
    WCHAR caller[512];
    WCHAR key[512];

    caller[0] = 0;
    MkCallerIdentity(pipe, caller, 512);

    if (!MkHandleRead(pipe, (BYTE *)&cbReq, 4, 30000) ||
        cbReq == 0 || cbReq > MOCKKSP_MAX_FRAME)
        goto cleanup;

    req = (BYTE *)malloc(cbReq);
    if (!req)
        goto cleanup;
    if (!MkHandleRead(pipe, req, cbReq, 60000))
        goto cleanup;
    if (!MkParseInit(&r, req, cbReq)) {
        MkLogLine("BAD_FRAME caller=\"%ls\"", caller);
        goto cleanup;
    }

    key[0] = 0;
    switch (r.op) {
    case MKOP_OPEN_KEY:
    case MKOP_GET_KEY_PROP:
    case MKOP_SET_KEY_PROP:
    case MKOP_SIGN:
    case MKOP_VERIFY:
    case MKOP_ENCRYPT:
    case MKOP_DECRYPT:
    case MKOP_EXPORT:
    case MKOP_FINALIZE:
    case MKOP_DELETE: {
        /* Best effort key name for the audit line, without disturbing the parser. */
        MK_PARSER peek = r;
        WCHAR s[512];
        UINT32 cch = 0;
        const WCHAR *p = NULL;
        if (MkNextStr(&peek, &p, &cch) && cch > 0 && cch < 512) {
            memcpy(s, p, cch * sizeof(WCHAR));
            s[cch] = 0;
            wcscpy_s(key, 512, s);
        }
        break;
    }
    default:
        break;
    }

    MkBuildInit(&out, r.op, 0, 0, 0, 0, 0);
    st = NCryptOpenStorageProvider(&prov, MOCKKSP_UNDERLYING, 0);
    if (FAILED(st)) {
        MkLogLine("%s key=\"%ls\" caller=\"%ls\" status=0x%08lX (provider open failed)",
                  OpName(r.op), key, caller, (unsigned long)st);
        out.numbers[0] = (UINT32)st;
    } else {
        st = Dispatch(prov, &r, &out);
        out.numbers[0] = (UINT32)st;
    }

    resp = MkBuildFinish(&out, &cbResp);
    out.frame = NULL;
    MkBuildFree(&out);
    if (!resp)
        goto cleanup;

    {
        UINT32 len = cbResp;
        if (!MkHandleWrite(pipe, (const BYTE *)&len, 4, 30000) ||
            !MkHandleWrite(pipe, resp, cbResp, 60000))
            MkLogLine("WRITE_FAILED caller=\"%ls\"", caller);
    }

    MkLogLine("%s key=\"%ls\" caller=\"%ls\" status=0x%08lX",
              OpName(r.op), key, caller, (unsigned long)st);

cleanup:
    if (prov)
        NCryptFreeObject(prov);
    free(req);
    free(resp);
    FlushFileBuffers(pipe);
    DisconnectNamedPipe(pipe);
    CloseHandle(pipe);
}

static DWORD WINAPI ClientThread(LPVOID param)
{
    HandleClient((HANDLE)param);
    return 0;
}

static BOOL CreatePermissivePipe(PHANDLE phPipe, PHANDLE phConnectEvent)
{
    SECURITY_ATTRIBUTES sa;
    PSECURITY_DESCRIPTOR sd = NULL;
    HANDLE h;
    OVERLAPPED ov;

    /*
     * Deliberate: Everyone gets generic all. The emulated HSM has no notion of
     * an authorised caller. This is the vulnerability, not an oversight.
     */
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:(A;;GA;;;WD)", SDDL_REVISION_1, &sd, NULL))
        return FALSE;

    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;

    h = CreateNamedPipeW(
        MOCKKSP_PIPE_PATH,
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT |
            PIPE_REJECT_REMOTE_CLIENTS,
        8, 64 * 1024, 64 * 1024, 0, &sa);
    LocalFree(sd);
    if (h == INVALID_HANDLE_VALUE)
        return FALSE;

    memset(&ov, 0, sizeof(ov));
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!ov.hEvent) {
        CloseHandle(h);
        return FALSE;
    }

    if (!ConnectNamedPipe(h, &ov)) {
        DWORD err = GetLastError();
        if (err == ERROR_IO_PENDING) {
            HANDLE waits[2];
            DWORD w;

            waits[0] = ov.hEvent;
            waits[1] = g_stopEvent;
            w = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
            if (w != WAIT_OBJECT_0) {
                CancelIo(h);
                CloseHandle(ov.hEvent);
                CloseHandle(h);
                return TRUE; /* stop requested */
            }
            DWORD done = 0;
            if (!GetOverlappedResult(h, &ov, &done, FALSE)) {
                CloseHandle(ov.hEvent);
                CloseHandle(h);
                return TRUE;
            }
        } else if (err != ERROR_PIPE_CONNECTED) {
            CloseHandle(ov.hEvent);
            CloseHandle(h);
            return TRUE;
        }
    }

    CloseHandle(ov.hEvent);
    *phPipe = h;
    *phConnectEvent = NULL;
    return TRUE;
}

static void RunServer(void)
{
    MkLogLine("broker starting (pid %lu) pipe=%ls", GetCurrentProcessId(),
              MOCKKSP_PIPE_PATH);

    for (;;) {
        HANDLE pipe = INVALID_HANDLE_VALUE;
        HANDLE ev = NULL;
        HANDLE t;

        if (WaitForSingleObject(g_stopEvent, 0) == WAIT_OBJECT_0)
            break;

        if (!CreatePermissivePipe(&pipe, &ev)) {
            Sleep(1000);
            continue;
        }
        if (pipe == INVALID_HANDLE_VALUE)
            continue; /* stop requested */

        t = CreateThread(NULL, 0, ClientThread, pipe, 0, NULL);
        if (t)
            CloseHandle(t);
        else
            HandleClient(pipe);
    }

    MkLogLine("broker stopped");
}

/* ------------------------------------------------------------------------- */
/* Service plumbing                                                           */
/* ------------------------------------------------------------------------- */

static void UpdateStatus(DWORD state, DWORD win32Exit, DWORD waitHint)
{
    if (!g_statusHandle)
        return;
    g_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_status.dwCurrentState = state;
    g_status.dwWin32ExitCode = win32Exit;
    g_status.dwWaitHint = waitHint;
    g_status.dwControlsAccepted =
        (state == SERVICE_RUNNING) ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN : 0;
    g_status.dwCheckPoint =
        (state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING) ? 1 : 0;
    SetServiceStatus(g_statusHandle, &g_status);
}

static DWORD WINAPI ControlHandler(DWORD control, DWORD eventType,
                                   LPVOID eventData, LPVOID context)
{
    (void)eventType; (void)eventData; (void)context;

    if (control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN) {
        UpdateStatus(SERVICE_STOP_PENDING, NO_ERROR, 5000);
        SetEvent(g_stopEvent);
    }
    return NO_ERROR;
}

static void WINAPI ServiceMain(DWORD argc, LPWSTR *argv)
{
    (void)argc; (void)argv;

    g_statusHandle = RegisterServiceCtrlHandlerExW(MOCKKSP_SERVICE_NAME,
                                                   ControlHandler, NULL);
    if (!g_statusHandle)
        return;

    g_stopEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!g_stopEvent) {
        UpdateStatus(SERVICE_STOPPED, GetLastError(), 0);
        return;
    }

    UpdateStatus(SERVICE_RUNNING, NO_ERROR, 0);
    RunServer();
    UpdateStatus(SERVICE_STOPPED, NO_ERROR, 0);
}

/* ------------------------------------------------------------------------- */
/* CLI                                                                        */
/* ------------------------------------------------------------------------- */

static void PrintLastError(const WCHAR *what)
{
    wprintf(L"%ls failed, error %lu\n", what, GetLastError());
}

static int InstallService(void)
{
    SC_HANDLE scm, svc;
    WCHAR cmd[MAX_PATH + 32];
    DWORD err;

    _snwprintf_s(cmd, MAX_PATH + 32, _TRUNCATE, L"\"%ls\" service", g_exePath);

    scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
    if (!scm) {
        PrintLastError(L"OpenSCManager");
        return 1;
    }

    svc = CreateServiceW(scm, MOCKKSP_SERVICE_NAME, BROKER_DISPLAY_NAME,
                         SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                         SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, cmd,
                         NULL, NULL, NULL, L"LocalSystem", NULL);
    if (!svc) {
        err = GetLastError();
        if (err == ERROR_SERVICE_EXISTS) {
            svc = OpenServiceW(scm, MOCKKSP_SERVICE_NAME, SERVICE_ALL_ACCESS);
            if (svc)
                ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, SERVICE_AUTO_START,
                                     SERVICE_NO_CHANGE, cmd, NULL, NULL, NULL,
                                     L"LocalSystem", NULL, BROKER_DISPLAY_NAME);
        }
        if (!svc) {
            SetLastError(err);
            PrintLastError(L"CreateService");
            CloseServiceHandle(scm);
            return 1;
        }
    }

    if (!StartServiceW(svc, 0, NULL)) {
        err = GetLastError();
        if (err != ERROR_SERVICE_ALREADY_RUNNING) {
            wprintf(L"StartService: error %lu (installed, not started)\n", err);
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            return 1;
        }
    }

    wprintf(L"service %ls installed and started\n", MOCKKSP_SERVICE_NAME);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return 0;
}

static int UninstallService(void)
{
    SC_HANDLE scm, svc;
    SERVICE_STATUS st;
    DWORD err = 0;

    scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) {
        PrintLastError(L"OpenSCManager");
        return 1;
    }
    svc = OpenServiceW(scm, MOCKKSP_SERVICE_NAME,
                       SERVICE_STOP | DELETE | SERVICE_QUERY_STATUS);
    if (!svc) {
        err = GetLastError();
        if (err == ERROR_SERVICE_DOES_NOT_EXIST) {
            wprintf(L"service not present\n");
            CloseServiceHandle(scm);
            return 0;
        }
        PrintLastError(L"OpenService");
        CloseServiceHandle(scm);
        return 1;
    }

    if (ControlService(svc, SERVICE_CONTROL_STOP, &st))
        Sleep(500);
    if (!DeleteService(svc)) {
        PrintLastError(L"DeleteService");
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        return 1;
    }
    wprintf(L"service %ls removed\n", MOCKKSP_SERVICE_NAME);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return 0;
}

static int PingBroker(void)
{
    MK_BUILDER b;
    MK_PARSER r;
    BYTE *frame = NULL;
    UINT32 cb = 0;
    SECURITY_STATUS st;

    MkBuildInit(&b, MKOP_PING, 0, 0, 0, 0, 0);
    frame = MkBuildFinish(&b, &cb);
    b.frame = NULL;
    MkBuildFree(&b);
    if (!frame)
        return 1;
    {
        BYTE *resp = NULL;
        UINT32 cbResp = 0;
        BOOL ok = MkPipeCall(frame, cb, &resp, &cbResp);
        free(frame);
        if (!ok) {
            wprintf(L"ping failed: cannot reach %ls\n", MOCKKSP_PIPE_PATH);
            return 1;
        }
        frame = resp;
        cb = cbResp;
    }
    if (!MkParseInit(&r, frame, cb)) {
        free(frame);
        wprintf(L"ping failed: bad response\n");
        return 1;
    }
    st = (SECURITY_STATUS)r.numbers[0];
    wprintf(L"ping status=0x%08lX broker_pid=%lu\n", (unsigned long)st,
            (unsigned long)r.numbers[1]);
    free(frame);
    return SUCCEEDED(st) ? 0 : 1;
}

static int OpenKeyCli(const WCHAR *name)
{
    MK_BUILDER b;
    MK_PARSER r;
    BYTE *frame = NULL;
    UINT32 cb = 0;
    SECURITY_STATUS st;

    MkBuildInit(&b, MKOP_OPEN_KEY, 0, 0, 0, 0, 0);
    MkBuildStr(&b, name);
    frame = MkBuildFinish(&b, &cb);
    b.frame = NULL;
    MkBuildFree(&b);
    if (!frame)
        return 1;
    {
        BYTE *resp = NULL;
        UINT32 cbResp = 0;
        BOOL ok = MkPipeCall(frame, cb, &resp, &cbResp);
        free(frame);
        if (!ok) {
            wprintf(L"open-key: broker unreachable\n");
            return 1;
        }
        frame = resp;
        cb = cbResp;
    }
    if (!MkParseInit(&r, frame, cb)) {
        free(frame);
        wprintf(L"open-key: bad response\n");
        return 1;
    }
    st = (SECURITY_STATUS)r.numbers[0];
    wprintf(L"open-key \"%ls\" status=0x%08lX length=%lu\n", name,
            (unsigned long)st, (unsigned long)r.numbers[1]);
    free(frame);
    return SUCCEEDED(st) ? 0 : 1;
}

int wmain(int argc, WCHAR **argv)
{
    if (!GetModuleFileNameW(NULL, g_exePath, MAX_PATH))
        g_exePath[0] = 0;

    if (argc < 2) {
        wprintf(L"mockksp-broker %ls\n", MOCKKSP_VERSION_STRING);
        wprintf(L"usage: mockksp-broker.exe service|console|install|uninstall|ping|open-key <name>\n");
        return 1;
    }

    if (_wcsicmp(argv[1], L"install") == 0)
        return InstallService();
    if (_wcsicmp(argv[1], L"uninstall") == 0)
        return UninstallService();
    if (_wcsicmp(argv[1], L"ping") == 0)
        return PingBroker();
    if (_wcsicmp(argv[1], L"open-key") == 0)
        return OpenKeyCli(argc > 2 ? argv[2] : L"");

    if (_wcsicmp(argv[1], L"console") == 0) {
        g_stopEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (!g_stopEvent)
            return 1;
        wprintf(L"mockksp-broker console mode, Ctrl+C to stop\n");
        RunServer();
        return 0;
    }

    if (_wcsicmp(argv[1], L"service") == 0) {
        SERVICE_TABLE_ENTRYW table[2];
        table[0].lpServiceName = (LPWSTR)MOCKKSP_SERVICE_NAME;
        table[0].lpServiceProc = ServiceMain;
        table[1].lpServiceName = NULL;
        table[1].lpServiceProc = NULL;
        if (!StartServiceCtrlDispatcherW(table)) {
            DWORD err = GetLastError();
            if (err == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) {
                wprintf(L"not started by the service manager, running in console mode\n");
                g_stopEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
                RunServer();
                return 0;
            }
            PrintLastError(L"StartServiceCtrlDispatcher");
            return 1;
        }
        return 0;
    }

    wprintf(L"unknown mode: %ls\n", argv[1]);
    return 1;
}
