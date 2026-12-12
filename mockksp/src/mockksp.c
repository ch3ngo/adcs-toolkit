/*
 * mockksp.c - MockKSP: a CNG Key Storage Provider that forwards every
 * operation to "Microsoft Software Key Storage Provider" and does not enforce
 * the per-key access check on open/use.
 *
 * Design (see README.md for the full threat-model mapping):
 *
 *   - Provider-level operations run in the caller's process against MS SCP.
 *     Opening the provider is not privileged, so this works for any user.
 *   - Key-level operations are attempted directly first (this is the path
 *     CertSvc uses, running as SYSTEM). If the direct open fails, the request
 *     is sent to mockksp-broker.exe, a local SYSTEM service that opens the
 *     machine key with NCRYPT_MACHINE_KEY_FLAG and performs the operation.
 *     That is the emulated HSM behaviour: a key store that signs for anyone
 *     who can reach it.
 *
 * Nothing in this file is meant for production. It exists to reproduce the
 * ESC12 root cause without YubiHSM hardware.
 */

#include "mockksp_common.h"
#include "ncrypt_provider.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define KSP_PROV_MAGIC 0x56504B4Du /* 'MKPV' */
#define KSP_KEY_MAGIC  0x594B4B4Du /* 'MKKY' */

/*
 * Guard the vendored table layout: the SDK struct is 240 bytes on x64
 * (4 byte version, 4 byte padding, 29 pointers). If this fails, the
 * declarations in include/ncrypt_provider.h drifted from the ABI.
 */
#if defined(_WIN64)
_Static_assert(sizeof(NCRYPT_KEY_STORAGE_FUNCTION_TABLE) == 240,
               "NCRYPT_KEY_STORAGE_FUNCTION_TABLE layout mismatch");
#endif

typedef struct _KSP_PROV {
    DWORD magic;
    NCRYPT_PROV_HANDLE hUnderlying;
} KSP_PROV;

typedef struct _KSP_KEY {
    DWORD magic;
    KSP_PROV *prov;
    WCHAR *name;
    NCRYPT_KEY_HANDLE hDirect; /* non-zero when opened in-process */
} KSP_KEY;

/* ------------------------------------------------------------------------- */
/* Small helpers                                                              */
/* ------------------------------------------------------------------------- */

static WCHAR *DupWide(const WCHAR *s)
{
    size_t cch;
    WCHAR *d;

    if (!s)
        return NULL;
    cch = wcslen(s) + 1;
    d = (WCHAR *)malloc(cch * sizeof(WCHAR));
    if (!d)
        return NULL;
    memcpy(d, s, cch * sizeof(WCHAR));
    return d;
}

static KSP_PROV *ProvFromHandle(NCRYPT_PROV_HANDLE h)
{
    KSP_PROV *p = (KSP_PROV *)(ULONG_PTR)h;

    if (!p || IsBadWritePtr(p, sizeof(*p)) || p->magic != KSP_PROV_MAGIC)
        return NULL;
    return p;
}

static KSP_KEY *KeyFromHandle(NCRYPT_PROV_HANDLE hProv, NCRYPT_KEY_HANDLE hKey)
{
    KSP_KEY *k = (KSP_KEY *)(ULONG_PTR)hKey;
    KSP_PROV *p = ProvFromHandle(hProv);

    if (!p || !k || IsBadWritePtr(k, sizeof(*k)) || k->magic != KSP_KEY_MAGIC)
        return NULL;
    if (k->prov != p)
        return NULL;
    return k;
}

/*
 * Sends a built request to the broker. On success returns the broker status
 * and a parsed response frame that the caller must free with free().
 */
static HRESULT BrokerExchange(MK_BUILDER *b, MK_PARSER *resp, BYTE **ppFrame)
{
    UINT32 cbFrame = 0, cbResp = 0;
    BYTE *frame;
    BYTE *respFrame = NULL;
    HRESULT status;

    frame = MkBuildFinish(b, &cbFrame);
    b->frame = NULL; /* ownership moves to us */
    MkBuildFree(b);
    if (!frame)
        return E_OUTOFMEMORY;

    if (!MkPipeCall(frame, cbFrame, &respFrame, &cbResp)) {
        free(frame);
        return HRESULT_FROM_WIN32(ERROR_SERVICE_NOT_ACTIVE);
    }
    free(frame);

    if (!MkParseInit(resp, respFrame, cbResp)) {
        free(respFrame);
        return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
    }
    status = (HRESULT)resp->numbers[0];
    if (ppFrame)
        *ppFrame = respFrame;
    else
        free(respFrame);
    return status;
}

/* Copies the next response blob into a freshly allocated buffer. */
static HRESULT BrokerBlob(MK_PARSER *resp, BYTE **out, UINT32 *pcbOut)
{
    const BYTE *p = NULL;
    UINT32 cb = 0;
    BYTE *copy;

    *out = NULL;
    *pcbOut = 0;
    if (!MkNextBlob(resp, &p, &cb))
        return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
    copy = (BYTE *)malloc(cb ? cb : 1);
    if (!copy)
        return E_OUTOFMEMORY;
    if (cb)
        memcpy(copy, p, cb);
    *out = copy;
    *pcbOut = cb;
    return S_OK;
}

/* ------------------------------------------------------------------------- */
/* Broker requests                                                            */
/* ------------------------------------------------------------------------- */

static HRESULT BrokerOpenKey(const WCHAR *name, DWORD legacySpec, DWORD flags)
{
    MK_BUILDER b;
    MK_PARSER r;
    HRESULT st;

    MkBuildInit(&b, MKOP_OPEN_KEY, flags, legacySpec, 0, 0, 0);
    MkBuildStr(&b, name);
    st = BrokerExchange(&b, &r, NULL);
    return st;
}

/*
 * Serialises a padding info structure. Returns the hash algorithm string (may
 * be NULL) and the salt/label details through the out parameters.
 */
static const WCHAR *PaddingAlg(DWORD flags, void *pad)
{
    if (!pad)
        return NULL;
    if (flags & NCRYPT_PAD_PKCS1_FLAG)
        return ((BCRYPT_PKCS1_PADDING_INFO *)pad)->pszAlgId;
    if (flags & NCRYPT_PAD_PSS_FLAG)
        return ((BCRYPT_PSS_PADDING_INFO *)pad)->pszAlgId;
    if (flags & NCRYPT_PAD_OAEP_FLAG)
        return ((BCRYPT_OAEP_PADDING_INFO *)pad)->pszAlgId;
    return NULL;
}

static UINT32 PaddingSalt(DWORD flags, void *pad)
{
    if (pad && (flags & NCRYPT_PAD_PSS_FLAG))
        return ((BCRYPT_PSS_PADDING_INFO *)pad)->cbSalt;
    return 0;
}

static void PaddingLabel(DWORD flags, void *pad, const BYTE **pp, UINT32 *pcb)
{
    *pp = NULL;
    *pcb = 0;
    if (pad && (flags & NCRYPT_PAD_OAEP_FLAG)) {
        BCRYPT_OAEP_PADDING_INFO *o = (BCRYPT_OAEP_PADDING_INFO *)pad;
        *pp = o->pbLabel;
        *pcb = o->cbLabel;
    }
}

static BOOL PutParamList(MK_BUILDER *b, NCryptBufferDesc *pl)
{
    UINT32 i;

    if (!pl)
        return TRUE;
    for (i = 0; i < pl->cBuffers; i++) {
        const BYTE *data = (const BYTE *)pl->pBuffers[i].pvBuffer;
        UINT32 cb = pl->pBuffers[i].cbBuffer;
        BYTE *tmp = (BYTE *)malloc(cb + 4);
        BOOL ok;

        if (!tmp)
            return FALSE;
        memcpy(tmp, &pl->pBuffers[i].BufferType, 4);
        if (cb)
            memcpy(tmp + 4, data, cb);
        ok = MkBuildBlob(b, tmp, cb + 4);
        free(tmp);
        if (!ok)
            return FALSE;
    }
    return TRUE;
}

/* Broker-side helper (declared here so the DLL and broker agree on layout). */

/* ------------------------------------------------------------------------- */
/* Provider functions                                                         */
/* ------------------------------------------------------------------------- */

static SECURITY_STATUS WINAPI MkkOpenProvider(NCRYPT_PROV_HANDLE *phProvider,
                                              LPCWSTR pszProviderName,
                                              DWORD dwFlags)
{
    KSP_PROV *p;
    NCRYPT_PROV_HANDLE h = 0;
    SECURITY_STATUS st;

    (void)dwFlags;
    if (!phProvider)
        return NTE_INVALID_PARAMETER;
    /* Accept any name: CNG passes the registered provider key name verbatim. */
    (void)pszProviderName;

    st = NCryptOpenStorageProvider(&h, MOCKKSP_UNDERLYING, 0);
    if (FAILED(st))
        return st;

    p = (KSP_PROV *)calloc(1, sizeof(*p));
    if (!p) {
        NCryptFreeObject(h);
        return NTE_NO_MEMORY;
    }
    p->magic = KSP_PROV_MAGIC;
    p->hUnderlying = h;
    *phProvider = (NCRYPT_PROV_HANDLE)(ULONG_PTR)p;
    return ERROR_SUCCESS;
}

static SECURITY_STATUS WINAPI MkkFreeProvider(NCRYPT_PROV_HANDLE hProvider)
{
    KSP_PROV *p = ProvFromHandle(hProvider);

    if (!p)
        return NTE_INVALID_HANDLE;
    p->magic = 0;
    if (p->hUnderlying)
        NCryptFreeObject(p->hUnderlying);
    free(p);
    return ERROR_SUCCESS;
}

static SECURITY_STATUS WINAPI MkkGetProviderProperty(
    NCRYPT_PROV_HANDLE hProvider, LPCWSTR pszProperty, PBYTE pbOutput,
    DWORD cbOutput, DWORD *pcbResult, DWORD dwFlags)
{
    KSP_PROV *p = ProvFromHandle(hProvider);
    SECURITY_STATUS st;

    if (!p)
        return NTE_INVALID_HANDLE;
    if (!pszProperty || !pcbResult)
        return NTE_INVALID_PARAMETER;

    if (_wcsicmp(pszProperty, NCRYPT_NAME_PROPERTY) == 0) {
        const WCHAR *name = MOCKKSP_PROVIDER_NAME;
        DWORD cb = (DWORD)((wcslen(name) + 1) * sizeof(WCHAR));
        *pcbResult = cb;
        if (!pbOutput)
            return ERROR_SUCCESS;
        if (cbOutput < cb)
            return NTE_BUFFER_TOO_SMALL;
        memcpy(pbOutput, name, cb);
        return ERROR_SUCCESS;
    }

    st = NCryptGetProperty(p->hUnderlying, pszProperty, pbOutput, cbOutput,
                           pcbResult, dwFlags);
    return st;
}

static SECURITY_STATUS WINAPI MkkSetProviderProperty(
    NCRYPT_PROV_HANDLE hProvider, LPCWSTR pszProperty, PBYTE pbInput,
    DWORD cbInput, DWORD dwFlags)
{
    KSP_PROV *p = ProvFromHandle(hProvider);

    if (!p)
        return NTE_INVALID_HANDLE;
    return NCryptSetProperty(p->hUnderlying, pszProperty, pbInput, cbInput,
                             dwFlags);
}

/* ------------------------------------------------------------------------- */
/* Key lifecycle                                                              */
/* ------------------------------------------------------------------------- */

static void FreeKeyObject(KSP_KEY *k)
{
    if (!k)
        return;
    k->magic = 0;
    if (k->hDirect) {
        NCryptFreeObject(k->hDirect);
        k->hDirect = 0;
    }
    free(k->name);
    free(k);
}

static SECURITY_STATUS WINAPI MkkOpenKey(NCRYPT_PROV_HANDLE hProvider,
                                         NCRYPT_KEY_HANDLE *phKey,
                                         LPCWSTR pszKeyName,
                                         DWORD dwLegacyKeySpec, DWORD dwFlags)
{
    KSP_PROV *p = ProvFromHandle(hProvider);
    KSP_KEY *k;
    NCRYPT_KEY_HANDLE hDirect = 0;
    SECURITY_STATUS st;
    HRESULT bst;

    if (!p || !phKey || !pszKeyName)
        return NTE_INVALID_PARAMETER;

    /*
     * Fast path: the caller can already open the machine key (SYSTEM, or an
     * administrator). This is the path CertSvc uses once the CA is switched
     * to MockKSP, and it keeps the proxy faithful.
     */
    st = NCryptOpenKey(p->hUnderlying, &hDirect, pszKeyName, dwLegacyKeySpec,
                       NCRYPT_MACHINE_KEY_FLAG | (dwFlags & NCRYPT_SILENT_FLAG));
    if (FAILED(st)) {
        /*
         * Emulated HSM path: no per-key access check. Any local caller gets
         * the key through the SYSTEM broker.
         */
        bst = BrokerOpenKey(pszKeyName, dwLegacyKeySpec, dwFlags);
        if (FAILED(bst))
            return (SECURITY_STATUS)bst;
        hDirect = 0;
    }

    k = (KSP_KEY *)calloc(1, sizeof(*k));
    if (!k) {
        if (hDirect)
            NCryptFreeObject(hDirect);
        return NTE_NO_MEMORY;
    }
    k->name = DupWide(pszKeyName);
    if (!k->name) {
        if (hDirect)
            NCryptFreeObject(hDirect);
        free(k);
        return NTE_NO_MEMORY;
    }
    k->magic = KSP_KEY_MAGIC;
    k->prov = p;
    k->hDirect = hDirect;
    *phKey = (NCRYPT_KEY_HANDLE)(ULONG_PTR)k;
    return ERROR_SUCCESS;
}

static SECURITY_STATUS WINAPI MkkCreatePersistedKey(
    NCRYPT_PROV_HANDLE hProvider, NCRYPT_KEY_HANDLE *phKey, LPCWSTR pszAlgId,
    LPCWSTR pszKeyName, DWORD dwLegacyKeySpec, DWORD dwFlags)
{
    KSP_PROV *p = ProvFromHandle(hProvider);
    KSP_KEY *k;
    NCRYPT_KEY_HANDLE hDirect = 0;
    SECURITY_STATUS st;
    MK_BUILDER b;
    MK_PARSER r;
    BYTE *frame = NULL;
    const WCHAR *name = NULL;
    WCHAR *nameCopy = NULL;
    UINT32 cch = 0;

    if (!p || !phKey || !pszAlgId)
        return NTE_INVALID_PARAMETER;

    st = NCryptCreatePersistedKey(p->hUnderlying, &hDirect, pszAlgId,
                                  pszKeyName, dwLegacyKeySpec,
                                  NCRYPT_MACHINE_KEY_FLAG | dwFlags);
    if (SUCCEEDED(st)) {
        /* The underlying provider may have generated the name. */
        DWORD cbName = 0;
        if (SUCCEEDED(NCryptGetProperty(hDirect, NCRYPT_NAME_PROPERTY, NULL, 0,
                                        &cbName, 0)) && cbName > 0) {
            WCHAR *tmp = (WCHAR *)malloc(cbName);
            if (tmp &&
                SUCCEEDED(NCryptGetProperty(hDirect, NCRYPT_NAME_PROPERTY,
                                            (PBYTE)tmp, cbName, &cbName, 0))) {
                nameCopy = tmp;
            } else {
                free(tmp);
            }
        }
        if (!nameCopy)
            nameCopy = DupWide(pszKeyName ? pszKeyName : L"");
    } else {
        MkBuildInit(&b, MKOP_CREATE, dwFlags, dwLegacyKeySpec, 0, 0, 0);
        MkBuildStr(&b, pszAlgId);
        MkBuildStr(&b, pszKeyName ? pszKeyName : L"");
        st = (SECURITY_STATUS)BrokerExchange(&b, &r, &frame);
        if (FAILED(st)) {
            free(frame);
            return st;
        }
        if (MkNextStr(&r, &name, &cch) && cch > 0) {
            nameCopy = (WCHAR *)malloc((cch + 1) * sizeof(WCHAR));
            if (nameCopy) {
                memcpy(nameCopy, name, cch * sizeof(WCHAR));
                nameCopy[cch] = 0;
            }
        }
        free(frame);
        if (!nameCopy)
            return NTE_NO_MEMORY;
    }

    k = (KSP_KEY *)calloc(1, sizeof(*k));
    if (!k) {
        if (hDirect)
            NCryptFreeObject(hDirect);
        free(nameCopy);
        return NTE_NO_MEMORY;
    }
    k->magic = KSP_KEY_MAGIC;
    k->prov = p;
    k->hDirect = hDirect;
    k->name = nameCopy;
    *phKey = (NCRYPT_KEY_HANDLE)(ULONG_PTR)k;
    return ERROR_SUCCESS;
}

static SECURITY_STATUS WINAPI MkkFinalizeKey(NCRYPT_PROV_HANDLE hProvider,
                                             NCRYPT_KEY_HANDLE hKey,
                                             DWORD dwFlags)
{
    KSP_KEY *k = KeyFromHandle(hProvider, hKey);
    MK_BUILDER b;
    MK_PARSER r;
    HRESULT st;

    if (!k)
        return NTE_INVALID_HANDLE;
    if (k->hDirect)
        return NCryptFinalizeKey(k->hDirect, dwFlags);

    MkBuildInit(&b, MKOP_FINALIZE, dwFlags, 0, 0, 0, 0);
    MkBuildStr(&b, k->name);
    st = BrokerExchange(&b, &r, NULL);
    return (SECURITY_STATUS)st;
}

static SECURITY_STATUS WINAPI MkkDeleteKey(NCRYPT_PROV_HANDLE hProvider,
                                           NCRYPT_KEY_HANDLE hKey,
                                           DWORD dwFlags)
{
    KSP_KEY *k = KeyFromHandle(hProvider, hKey);
    MK_BUILDER b;
    MK_PARSER r;
    HRESULT st = S_OK;
    SECURITY_STATUS out;

    if (!k)
        return NTE_INVALID_HANDLE;

    if (k->hDirect) {
        st = (HRESULT)NCryptDeleteKey(k->hDirect, dwFlags);
        k->hDirect = 0;
    } else {
        MkBuildInit(&b, MKOP_DELETE, dwFlags, 0, 0, 0, 0);
        MkBuildStr(&b, k->name);
        st = BrokerExchange(&b, &r, NULL);
    }
    out = (SECURITY_STATUS)st;
    FreeKeyObject(k);
    return out;
}

static SECURITY_STATUS WINAPI MkkFreeKey(NCRYPT_PROV_HANDLE hProvider,
                                         NCRYPT_KEY_HANDLE hKey)
{
    KSP_KEY *k = (KSP_KEY *)(ULONG_PTR)hKey;
    KSP_PROV *p = ProvFromHandle(hProvider);

    if (!p || !k || IsBadWritePtr(k, sizeof(*k)) || k->magic != KSP_KEY_MAGIC)
        return NTE_INVALID_HANDLE;
    if (k->prov != p)
        return NTE_INVALID_HANDLE;
    FreeKeyObject(k);
    return ERROR_SUCCESS;
}

static SECURITY_STATUS WINAPI MkkFreeBuffer(PVOID pvInput)
{
    free(pvInput);
    return ERROR_SUCCESS;
}

/* ------------------------------------------------------------------------- */
/* Key properties                                                             */
/* ------------------------------------------------------------------------- */

/* Two-call semantics shared by property and signature paths. */
static SECURITY_STATUS DeliverBuffer(const BYTE *data, UINT32 cbData,
                                     PBYTE pbOutput, DWORD cbOutput,
                                     DWORD *pcbResult)
{
    if (pcbResult)
        *pcbResult = cbData;
    if (!pbOutput)
        return ERROR_SUCCESS;
    if (cbOutput < cbData)
        return NTE_BUFFER_TOO_SMALL;
    if (cbData)
        memcpy(pbOutput, data, cbData);
    return ERROR_SUCCESS;
}

static SECURITY_STATUS WINAPI MkkGetKeyProperty(
    NCRYPT_PROV_HANDLE hProvider, NCRYPT_KEY_HANDLE hKey, LPCWSTR pszProperty,
    PBYTE pbOutput, DWORD cbOutput, DWORD *pcbResult, DWORD dwFlags)
{
    KSP_KEY *k = KeyFromHandle(hProvider, hKey);
    MK_BUILDER b;
    MK_PARSER r;
    BYTE *frame = NULL;
    BYTE *value = NULL;
    UINT32 cbValue = 0;
    HRESULT st;
    SECURITY_STATUS out;

    if (!k || !pszProperty || !pcbResult)
        return NTE_INVALID_PARAMETER;

    /* .NET RSACng rejects a proxied key whose algorithm group is not readable
     * before it will wrap it, and the broker round-trip for these two string
     * properties is what it trips over. All keys this KSP serves are RSA, so
     * answer them locally (measured on CA01, 03/12/2026). */
    if (_wcsicmp(pszProperty, NCRYPT_ALGORITHM_GROUP_PROPERTY) == 0 ||
        _wcsicmp(pszProperty, NCRYPT_ALGORITHM_PROPERTY) == 0) {
        static const WCHAR rsa[] = L"RSA";
        return DeliverBuffer((const BYTE *)rsa, (UINT32)sizeof(rsa),
                             pbOutput, cbOutput, pcbResult);
    }

    if (k->hDirect)
        return NCryptGetProperty(k->hDirect, pszProperty, pbOutput, cbOutput,
                                 pcbResult, dwFlags);

    MkBuildInit(&b, MKOP_GET_KEY_PROP, dwFlags, 0, 0, 0, 0);
    MkBuildStr(&b, k->name);
    MkBuildStr(&b, pszProperty);
    st = BrokerExchange(&b, &r, &frame);
    if (FAILED(st)) {
        free(frame);
        return (SECURITY_STATUS)st;
    }
    st = BrokerBlob(&r, &value, &cbValue);
    free(frame);
    if (FAILED(st)) {
        free(value);
        return (SECURITY_STATUS)st;
    }
    out = DeliverBuffer(value, cbValue, pbOutput, cbOutput, pcbResult);
    free(value);
    return out;
}

static SECURITY_STATUS WINAPI MkkSetKeyProperty(
    NCRYPT_PROV_HANDLE hProvider, NCRYPT_KEY_HANDLE hKey, LPCWSTR pszProperty,
    PBYTE pbInput, DWORD cbInput, DWORD dwFlags)
{
    KSP_KEY *k = KeyFromHandle(hProvider, hKey);
    MK_BUILDER b;
    MK_PARSER r;
    HRESULT st;

    if (!k || !pszProperty)
        return NTE_INVALID_PARAMETER;
    if (k->hDirect)
        return NCryptSetProperty(k->hDirect, pszProperty, pbInput, cbInput,
                                 dwFlags);

    MkBuildInit(&b, MKOP_SET_KEY_PROP, dwFlags, 0, 0, 0, 0);
    MkBuildStr(&b, k->name);
    MkBuildStr(&b, pszProperty);
    MkBuildBlob(&b, pbInput, cbInput);
    st = BrokerExchange(&b, &r, NULL);
    return (SECURITY_STATUS)st;
}

/* ------------------------------------------------------------------------- */
/* Sign / verify / encrypt / decrypt                                          */
/* ------------------------------------------------------------------------- */

static SECURITY_STATUS WINAPI MkkSignHash(
    NCRYPT_PROV_HANDLE hProvider, NCRYPT_KEY_HANDLE hKey, VOID *pPaddingInfo,
    PBYTE pbHashValue, DWORD cbHashValue, PBYTE pbSignature,
    DWORD cbSignature, DWORD *pcbResult, DWORD dwFlags)
{
    KSP_KEY *k = KeyFromHandle(hProvider, hKey);
    MK_BUILDER b;
    MK_PARSER r;
    BYTE *frame = NULL;
    BYTE *sig = NULL;
    UINT32 cbSig = 0;
    const WCHAR *alg;
    const BYTE *label = NULL;
    UINT32 cbLabel = 0;
    HRESULT st;
    SECURITY_STATUS out;

    (void)label;
    (void)cbLabel;

    if (!k || !pbHashValue || !pcbResult)
        return NTE_INVALID_PARAMETER;

    if (k->hDirect)
        return NCryptSignHash(k->hDirect, pPaddingInfo, pbHashValue,
                              cbHashValue, pbSignature, cbSignature, pcbResult,
                              dwFlags);

    alg = PaddingAlg(dwFlags, pPaddingInfo);
    MkBuildInit(&b, MKOP_SIGN, dwFlags, PaddingSalt(dwFlags, pPaddingInfo), 0, 0, 0);
    MkBuildStr(&b, k->name);
    MkBuildStr(&b, alg ? alg : L"");
    MkBuildBlob(&b, pbHashValue, cbHashValue);
    st = BrokerExchange(&b, &r, &frame);
    if (FAILED(st)) {
        free(frame);
        return (SECURITY_STATUS)st;
    }
    st = BrokerBlob(&r, &sig, &cbSig);
    free(frame);
    if (FAILED(st)) {
        free(sig);
        return (SECURITY_STATUS)st;
    }
    out = DeliverBuffer(sig, cbSig, pbSignature, cbSignature, pcbResult);
    free(sig);
    return out;
}

static SECURITY_STATUS WINAPI MkkVerifySignature(
    NCRYPT_PROV_HANDLE hProvider, NCRYPT_KEY_HANDLE hKey, VOID *pPaddingInfo,
    PBYTE pbHashValue, DWORD cbHashValue, PBYTE pbSignature,
    DWORD cbSignature, DWORD dwFlags)
{
    KSP_KEY *k = KeyFromHandle(hProvider, hKey);
    MK_BUILDER b;
    MK_PARSER r;
    const WCHAR *alg;
    HRESULT st;

    if (!k || !pbHashValue || !pbSignature)
        return NTE_INVALID_PARAMETER;
    if (k->hDirect)
        return NCryptVerifySignature(k->hDirect, pPaddingInfo, pbHashValue,
                                     cbHashValue, pbSignature, cbSignature,
                                     dwFlags);

    alg = PaddingAlg(dwFlags, pPaddingInfo);
    MkBuildInit(&b, MKOP_VERIFY, dwFlags, PaddingSalt(dwFlags, pPaddingInfo), 0, 0, 0);
    MkBuildStr(&b, k->name);
    MkBuildStr(&b, alg ? alg : L"");
    MkBuildBlob(&b, pbHashValue, cbHashValue);
    MkBuildBlob(&b, pbSignature, cbSignature);
    st = BrokerExchange(&b, &r, NULL);
    return (SECURITY_STATUS)st;
}

static SECURITY_STATUS MkkCipher(BOOL encrypt, NCRYPT_PROV_HANDLE hProvider,
                                 NCRYPT_KEY_HANDLE hKey, VOID *pPaddingInfo,
                                 PBYTE pbInput, DWORD cbInput, PBYTE pbOutput,
                                 DWORD cbOutput, DWORD *pcbResult,
                                 DWORD dwFlags)
{
    KSP_KEY *k = KeyFromHandle(hProvider, hKey);
    MK_BUILDER b;
    MK_PARSER r;
    BYTE *frame = NULL;
    BYTE *outBlob = NULL;
    UINT32 cbBlob = 0;
    const WCHAR *alg;
    const BYTE *label = NULL;
    UINT32 cbLabel = 0;
    HRESULT st;
    SECURITY_STATUS out;

    if (!k || !pbInput || !pcbResult)
        return NTE_INVALID_PARAMETER;
    if (k->hDirect) {
        return encrypt ? NCryptEncrypt(k->hDirect, pbInput, cbInput,
                                       pPaddingInfo, pbOutput, cbOutput,
                                       pcbResult, dwFlags)
                       : NCryptDecrypt(k->hDirect, pbInput, cbInput,
                                       pPaddingInfo, pbOutput, cbOutput,
                                       pcbResult, dwFlags);
    }

    alg = PaddingAlg(dwFlags, pPaddingInfo);
    PaddingLabel(dwFlags, pPaddingInfo, &label, &cbLabel);
    MkBuildInit(&b, encrypt ? MKOP_ENCRYPT : MKOP_DECRYPT, dwFlags,
                PaddingSalt(dwFlags, pPaddingInfo), 0, 0, 0);
    MkBuildStr(&b, k->name);
    MkBuildStr(&b, alg ? alg : L"");
    MkBuildBlob(&b, pbInput, cbInput);
    if (label && cbLabel)
        MkBuildBlob(&b, label, cbLabel);

    st = BrokerExchange(&b, &r, &frame);
    if (FAILED(st)) {
        free(frame);
        return (SECURITY_STATUS)st;
    }
    st = BrokerBlob(&r, &outBlob, &cbBlob);
    free(frame);
    if (FAILED(st)) {
        free(outBlob);
        return (SECURITY_STATUS)st;
    }
    out = DeliverBuffer(outBlob, cbBlob, pbOutput, cbOutput, pcbResult);
    free(outBlob);
    return out;
}

static SECURITY_STATUS WINAPI MkkEncrypt(
    NCRYPT_PROV_HANDLE hProvider, NCRYPT_KEY_HANDLE hKey, PBYTE pbInput,
    DWORD cbInput, VOID *pPaddingInfo, PBYTE pbOutput, DWORD cbOutput,
    DWORD *pcbResult, DWORD dwFlags)
{
    return MkkCipher(TRUE, hProvider, hKey, pPaddingInfo, pbInput, cbInput,
                     pbOutput, cbOutput, pcbResult, dwFlags);
}

static SECURITY_STATUS WINAPI MkkDecrypt(
    NCRYPT_PROV_HANDLE hProvider, NCRYPT_KEY_HANDLE hKey, PBYTE pbInput,
    DWORD cbInput, VOID *pPaddingInfo, PBYTE pbOutput, DWORD cbOutput,
    DWORD *pcbResult, DWORD dwFlags)
{
    return MkkCipher(FALSE, hProvider, hKey, pPaddingInfo, pbInput, cbInput,
                     pbOutput, cbOutput, pcbResult, dwFlags);
}

/* ------------------------------------------------------------------------- */
/* Import / export                                                            */
/* ------------------------------------------------------------------------- */

static SECURITY_STATUS WINAPI MkkExportKey(
    NCRYPT_PROV_HANDLE hProvider, NCRYPT_KEY_HANDLE hKey,
    NCRYPT_KEY_HANDLE hExportKey, LPCWSTR pszBlobType,
    NCryptBufferDesc *pParameterList, PBYTE pbOutput, DWORD cbOutput,
    DWORD *pcbResult, DWORD dwFlags)
{
    KSP_KEY *k = KeyFromHandle(hProvider, hKey);
    MK_BUILDER b;
    MK_PARSER r;
    BYTE *frame = NULL;
    BYTE *blob = NULL;
    UINT32 cbBlob = 0;
    HRESULT st;
    SECURITY_STATUS out;

    (void)hExportKey;

    if (!k || !pszBlobType || !pcbResult)
        return NTE_INVALID_PARAMETER;
    if (k->hDirect)
        return NCryptExportKey(k->hDirect, hExportKey, pszBlobType,
                               pParameterList, pbOutput, cbOutput, pcbResult,
                               dwFlags);

    MkBuildInit(&b, MKOP_EXPORT, dwFlags, 0, 0, 0, 0);
    MkBuildStr(&b, k->name);
    MkBuildStr(&b, pszBlobType);
    PutParamList(&b, pParameterList);
    st = BrokerExchange(&b, &r, &frame);
    if (FAILED(st)) {
        free(frame);
        return (SECURITY_STATUS)st;
    }
    st = BrokerBlob(&r, &blob, &cbBlob);
    free(frame);
    if (FAILED(st)) {
        free(blob);
        return (SECURITY_STATUS)st;
    }
    out = DeliverBuffer(blob, cbBlob, pbOutput, cbOutput, pcbResult);
    free(blob);
    return out;
}

/*
 * Import is the only operation that must invent a name: the broker imports the
 * blob as a machine key and reports the key name it landed on, which this KSP
 * then hands back as the handle identity.
 */
static SECURITY_STATUS WINAPI MkkImportKey(
    NCRYPT_PROV_HANDLE hProvider, NCRYPT_KEY_HANDLE hImportKey,
    LPCWSTR pszBlobType, NCryptBufferDesc *pParameterList,
    NCRYPT_KEY_HANDLE *phKey, PBYTE pbData, DWORD cbData, DWORD dwFlags)
{
    KSP_PROV *p = ProvFromHandle(hProvider);
    KSP_KEY *k;
    MK_BUILDER b;
    MK_PARSER r;
    BYTE *frame = NULL;
    const WCHAR *name = NULL;
    UINT32 cch = 0;
    WCHAR *nameCopy = NULL;
    HRESULT st;

    (void)hImportKey;

    if (!p || !phKey || !pszBlobType || !pbData)
        return NTE_INVALID_PARAMETER;

    MkBuildInit(&b, MKOP_IMPORT, dwFlags, 0, 0, 0, 0);
    MkBuildStr(&b, pszBlobType);
    PutParamList(&b, pParameterList);
    MkBuildBlob(&b, pbData, cbData);
    st = BrokerExchange(&b, &r, &frame);
    if (FAILED(st)) {
        free(frame);
        return (SECURITY_STATUS)st;
    }
    if (!MkNextStr(&r, &name, &cch) || cch == 0) {
        free(frame);
        return NTE_INVALID_PARAMETER;
    }
    nameCopy = (WCHAR *)malloc((cch + 1) * sizeof(WCHAR));
    if (!nameCopy) {
        free(frame);
        return NTE_NO_MEMORY;
    }
    memcpy(nameCopy, name, cch * sizeof(WCHAR));
    nameCopy[cch] = 0;
    free(frame);

    k = (KSP_KEY *)calloc(1, sizeof(*k));
    if (!k) {
        free(nameCopy);
        return NTE_NO_MEMORY;
    }
    k->magic = KSP_KEY_MAGIC;
    k->prov = p;
    k->name = nameCopy;
    k->hDirect = 0;
    *phKey = (NCRYPT_KEY_HANDLE)(ULONG_PTR)k;
    return ERROR_SUCCESS;
}

/* ------------------------------------------------------------------------- */
/* Enumeration                                                                */
/* ------------------------------------------------------------------------- */

typedef struct _MK_ENUM_STATE {
    DWORD magic;
    UINT32 count;
    UINT32 index;
    NCryptKeyName *names;   /* array of count */
    WCHAR *nameData;        /* packed strings */
} MK_ENUM_STATE;

#define MK_ENUM_MAGIC 0x454B4B4Du

static SECURITY_STATUS WINAPI MkkEnumAlgorithms(
    NCRYPT_PROV_HANDLE hProvider, DWORD dwAlgOperations, DWORD *pdwAlgCount,
    NCryptAlgorithmName **ppAlgList, DWORD dwFlags)
{
    KSP_PROV *p = ProvFromHandle(hProvider);
    NCryptAlgorithmName *list = NULL;
    DWORD count = 0;
    UINT32 i;
    size_t nameBytes = 0;
    BYTE *block;
    WCHAR *cursor;

    if (!p || !pdwAlgCount || !ppAlgList)
        return NTE_INVALID_PARAMETER;

    {
        SECURITY_STATUS st = NCryptEnumAlgorithms(p->hUnderlying,
                                                   dwAlgOperations, &count,
                                                   &list, dwFlags);
        if (FAILED(st))
            return st;
    }

    for (i = 0; i < count; i++) {
        if (list[i].pszName)
            nameBytes += (wcslen(list[i].pszName) + 1) * sizeof(WCHAR);
    }

    block = (BYTE *)calloc(1, (size_t)count * sizeof(NCryptAlgorithmName) +
                              nameBytes + sizeof(WCHAR));
    if (!block) {
        NCryptFreeBuffer(list);
        return NTE_NO_MEMORY;
    }
    cursor = (WCHAR *)(block + (size_t)count * sizeof(NCryptAlgorithmName));
    {
        NCryptAlgorithmName *out = (NCryptAlgorithmName *)block;
        for (i = 0; i < count; i++) {
            out[i].dwClass = list[i].dwClass;
            out[i].dwAlgOperations = list[i].dwAlgOperations;
            out[i].dwFlags = list[i].dwFlags;
            if (list[i].pszName) {
                size_t cch = wcslen(list[i].pszName) + 1;
                memcpy(cursor, list[i].pszName, cch * sizeof(WCHAR));
                out[i].pszName = cursor;
                cursor += cch;
            }
        }
    }
    NCryptFreeBuffer(list);

    *pdwAlgCount = count;
    *ppAlgList = (NCryptAlgorithmName *)block;
    return ERROR_SUCCESS;
}

static SECURITY_STATUS WINAPI MkkIsAlgSupported(NCRYPT_PROV_HANDLE hProvider,
                                                LPCWSTR pszAlgId,
                                                DWORD dwFlags)
{
    KSP_PROV *p = ProvFromHandle(hProvider);

    if (!p || !pszAlgId)
        return NTE_INVALID_PARAMETER;
    return NCryptIsAlgSupported(p->hUnderlying, pszAlgId, dwFlags);
}

static SECURITY_STATUS WINAPI MkkEnumKeys(NCRYPT_PROV_HANDLE hProvider,
                                          LPCWSTR pszScope,
                                          NCryptKeyName **ppKeyName,
                                          PVOID *ppEnumState, DWORD dwFlags)
{
    KSP_PROV *p = ProvFromHandle(hProvider);
    MK_ENUM_STATE *state;
    MK_BUILDER b;
    MK_PARSER r;
    BYTE *frame = NULL;
    HRESULT st;
    UINT32 count = 0, i;
    size_t chars = 0;

    (void)dwFlags;
    if (!p || !ppKeyName || !ppEnumState)
        return NTE_INVALID_PARAMETER;

    state = (MK_ENUM_STATE *)*ppEnumState;
    if (state && (IsBadWritePtr(state, sizeof(*state)) ||
                  state->magic != MK_ENUM_MAGIC)) {
        *ppEnumState = NULL;
        state = NULL;
    }

    if (!state) {
        /* Enumerate everything the machine store holds, in one broker trip. */
        MkBuildInit(&b, MKOP_ENUM_KEYS, 0, 0, 0, 0, 0);
        MkBuildStr(&b, pszScope ? pszScope : L"");
        st = BrokerExchange(&b, &r, &frame);
        if (FAILED(st)) {
            free(frame);
            return (SECURITY_STATUS)st;
        }
        count = r.numbers[1];
        if (count == 0) {
            free(frame);
            *ppKeyName = NULL;
            *ppEnumState = NULL;
            return NTE_NO_MORE_ITEMS;
        }
        /* Two strings per key: name, algorithm. */
        if (r.strCount < count * 2u) {
            free(frame);
            return NTE_INVALID_PARAMETER;
        }

        for (i = 0; i < r.strCount; i++) {
            const WCHAR *s = NULL;
            UINT32 cch = 0;
            if (!MkNextStr(&r, &s, &cch))
                break;
            chars += cch + 1;
        }

        state = (MK_ENUM_STATE *)calloc(1, sizeof(*state));
        if (!state) {
            free(frame);
            return NTE_NO_MEMORY;
        }
        state->names = (NCryptKeyName *)calloc(count, sizeof(NCryptKeyName));
        state->nameData = (WCHAR *)calloc(chars + 1, sizeof(WCHAR));
        if (!state->names || !state->nameData) {
            free(state->names);
            free(state->nameData);
            free(state);
            free(frame);
            return NTE_NO_MEMORY;
        }
        state->magic = MK_ENUM_MAGIC;
        state->count = count;

        {
            WCHAR *cur = state->nameData;
            r.strIndex = 0;
            for (i = 0; i < count; i++) {
                const WCHAR *s = NULL;
                UINT32 cch = 0;
                if (!MkNextStr(&r, &s, &cch))
                    break;
                memcpy(cur, s, cch * sizeof(WCHAR));
                cur[cch] = 0;
                state->names[i].pszName = cur;
                cur += cch + 1;

                if (!MkNextStr(&r, &s, &cch))
                    break;
                memcpy(cur, s, cch * sizeof(WCHAR));
                cur[cch] = 0;
                state->names[i].pszAlgid = cur;
                cur += cch + 1;
            }
        }
        free(frame);

        if (state->count == 0) {
            free(state->names);
            free(state->nameData);
            free(state);
            *ppKeyName = NULL;
            *ppEnumState = NULL;
            return NTE_NO_MORE_ITEMS;
        }
    }

    if (state->index >= state->count) {
        /* Keep the state alive: the caller frees it with NCryptFreeBuffer. */
        *ppKeyName = NULL;
        *ppEnumState = state;
        return NTE_NO_MORE_ITEMS;
    }

    *ppKeyName = &state->names[state->index];
    state->index++;
    *ppEnumState = state;
    return ERROR_SUCCESS;
}

/* ------------------------------------------------------------------------- */
/* Unsupported provider surface                                               */
/* ------------------------------------------------------------------------- */

static SECURITY_STATUS WINAPI MkkPromptUser(NCRYPT_PROV_HANDLE hProvider,
                                            NCRYPT_KEY_HANDLE hKey,
                                            LPCWSTR pszOperation,
                                            DWORD dwFlags)
{
    (void)hProvider; (void)hKey; (void)pszOperation; (void)dwFlags;
    return NTE_NOT_SUPPORTED;
}

static SECURITY_STATUS WINAPI MkkNotifyChangeKey(NCRYPT_PROV_HANDLE hProvider,
                                                 HANDLE *phEvent, DWORD dwFlags)
{
    (void)hProvider; (void)phEvent; (void)dwFlags;
    return NTE_NOT_SUPPORTED;
}

static SECURITY_STATUS WINAPI MkkSecretAgreement(
    NCRYPT_PROV_HANDLE hProvider, NCRYPT_KEY_HANDLE hPrivKey,
    NCRYPT_KEY_HANDLE hPubKey, NCRYPT_SECRET_HANDLE *phAgreedSecret,
    DWORD dwFlags)
{
    (void)hProvider; (void)hPrivKey; (void)hPubKey; (void)phAgreedSecret;
    (void)dwFlags;
    return NTE_NOT_SUPPORTED;
}

static SECURITY_STATUS WINAPI MkkDeriveKey(
    NCRYPT_PROV_HANDLE hProvider, NCRYPT_SECRET_HANDLE hSharedSecret,
    LPCWSTR pwszKDF, NCryptBufferDesc *pParameterList, PBYTE pbDerivedKey,
    DWORD cbDerivedKey, DWORD *pcbResult, DWORD dwFlags)
{
    (void)hProvider; (void)hSharedSecret; (void)pwszKDF; (void)pParameterList;
    (void)pbDerivedKey; (void)cbDerivedKey; (void)pcbResult; (void)dwFlags;
    return NTE_NOT_SUPPORTED;
}

static SECURITY_STATUS WINAPI MkkFreeSecret(NCRYPT_PROV_HANDLE hProvider,
                                            NCRYPT_SECRET_HANDLE hSharedSecret)
{
    (void)hProvider; (void)hSharedSecret;
    return NTE_NOT_SUPPORTED;
}

static SECURITY_STATUS WINAPI MkkKeyDerivation(
    NCRYPT_PROV_HANDLE hProvider, NCRYPT_KEY_HANDLE hKey,
    NCryptBufferDesc *pParameterList, PUCHAR pbDerivedKey,
    DWORD cbDerivedKey, DWORD *pcbResult, DWORD dwFlags)
{
    (void)hProvider; (void)hKey; (void)pParameterList; (void)pbDerivedKey;
    (void)cbDerivedKey; (void)pcbResult; (void)dwFlags;
    return NTE_NOT_SUPPORTED;
}

static SECURITY_STATUS WINAPI MkkCreateClaim(
    NCRYPT_PROV_HANDLE hProvider, NCRYPT_KEY_HANDLE hSubjectKey,
    NCRYPT_KEY_HANDLE hAuthorityKey, DWORD dwClaimType,
    NCryptBufferDesc *pParameterList, PBYTE pbClaimBlob, DWORD cbClaimBlob,
    DWORD *pcbResult, DWORD dwFlags)
{
    (void)hProvider; (void)hSubjectKey; (void)hAuthorityKey; (void)dwClaimType;
    (void)pParameterList; (void)pbClaimBlob; (void)cbClaimBlob; (void)pcbResult;
    (void)dwFlags;
    return NTE_NOT_SUPPORTED;
}

static SECURITY_STATUS WINAPI MkkVerifyClaim(
    NCRYPT_PROV_HANDLE hProvider, NCRYPT_KEY_HANDLE hSubjectKey,
    NCRYPT_KEY_HANDLE hAuthorityKey, DWORD dwClaimType,
    NCryptBufferDesc *pParameterList, PBYTE pbClaimBlob, DWORD cbClaimBlob,
    NCryptBufferDesc *pOutput, DWORD dwFlags)
{
    (void)hProvider; (void)hSubjectKey; (void)hAuthorityKey; (void)dwClaimType;
    (void)pParameterList; (void)pbClaimBlob; (void)cbClaimBlob; (void)pOutput;
    (void)dwFlags;
    return NTE_NOT_SUPPORTED;
}

/* ------------------------------------------------------------------------- */
/* Function table and entry point                                             */
/* ------------------------------------------------------------------------- */

static NCRYPT_KEY_STORAGE_FUNCTION_TABLE g_MockKspTable = {
    NCRYPT_KEY_STORAGE_INTERFACE_VERSION,
    MkkOpenProvider,
    MkkOpenKey,
    MkkCreatePersistedKey,
    MkkGetProviderProperty,
    MkkGetKeyProperty,
    MkkSetProviderProperty,
    MkkSetKeyProperty,
    MkkFinalizeKey,
    MkkDeleteKey,
    MkkFreeProvider,
    MkkFreeKey,
    MkkFreeBuffer,
    MkkEncrypt,
    MkkDecrypt,
    MkkIsAlgSupported,
    MkkEnumAlgorithms,
    MkkEnumKeys,
    MkkImportKey,
    MkkExportKey,
    MkkSignHash,
    MkkVerifySignature,
    MkkPromptUser,
    MkkNotifyChangeKey,
    MkkSecretAgreement,
    MkkDeriveKey,
    MkkFreeSecret,
    MkkKeyDerivation,
    MkkCreateClaim,
    MkkVerifyClaim
};

__declspec(dllexport) HRESULT WINAPI GetKeyStorageInterface(
    LPCWSTR pszProviderName,
    NCRYPT_KEY_STORAGE_FUNCTION_TABLE **ppFunctionTable,
    DWORD dwFlags)
{
    (void)pszProviderName;
    (void)dwFlags;

    if (!ppFunctionTable)
        return NTE_INVALID_PARAMETER;
    *ppFunctionTable = &g_MockKspTable;
    return S_OK;
}

BOOL WINAPI DllMain(HINSTANCE hInst, DWORD reason, LPVOID reserved)
{
    (void)hInst;
    (void)reason;
    (void)reserved;
    return TRUE;
}
