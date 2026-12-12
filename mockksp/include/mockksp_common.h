/*
 * mockksp_common.h - shared constants and wire format for mockksp.dll and
 * mockksp-broker.exe.
 *
 * Threat-model note: the broker is deliberately neither authenticated nor
 * caller-scoped. It is a software stand-in for an HSM that signs for anyone
 * who can reach it. Do not deploy outside the lab.
 */

#ifndef MOCKKSP_COMMON_H
#define MOCKKSP_COMMON_H

#include <windows.h>

#define MOCKKSP_VERSION_STRING L"1.0"
#define MOCKKSP_PROVIDER_NAME  L"MockKSP"
#define MOCKKSP_UNDERLYING     L"Microsoft Software Key Storage Provider"
#define MOCKKSP_BROKER_EXE     L"mockksp-broker.exe"
#define MOCKKSP_SERVICE_NAME   L"MockKspBroker"
#define MOCKKSP_PIPE_PATH      L"\\\\.\\pipe\\mockksp-broker"

/* Frame magic: bytes 'M','K','S','P'. */
#define MOCKKSP_MAGIC   0x50534B4Du
#define MOCKKSP_WIREVER 1u

/* Refuse absurd frames instead of allocating whatever a caller asks for. */
#define MOCKKSP_MAX_FRAME (32u * 1024u * 1024u)
#define MOCKKSP_MAX_STRINGS 4096u
#define MOCKKSP_MAX_BLOBS   4096u

typedef enum _MOCKKSP_OP {
    MKOP_PING = 1,
    MKOP_OPEN_KEY = 2,
    MKOP_GET_KEY_PROP = 3,
    MKOP_SET_KEY_PROP = 4,
    MKOP_SIGN = 5,
    MKOP_VERIFY = 6,
    MKOP_ENCRYPT = 7,
    MKOP_DECRYPT = 8,
    MKOP_EXPORT = 9,
    MKOP_IMPORT = 10,
    MKOP_CREATE = 11,
    MKOP_FINALIZE = 12,
    MKOP_DELETE = 13,
    MKOP_ENUM_KEYS = 14,
    MKOP_IS_ALG = 15,
    MKOP_ENUM_ALGS = 16
} MOCKKSP_OP;

/*
 * Frame layout, all fields little-endian u32:
 *
 *   [0] magic
 *   [1] wire version
 *   [2] op
 *   [3] flags            (NCRYPT_* flags for the forwarded operation)
 *   [4..7] numbers[4]    (op specific, see broker.c)
 *   [8] string count
 *   [9] blob count
 *
 * Convention: in a request numbers[0..3] are op-specific arguments. In a
 * response numbers[0] is always the HRESULT/NTSTATUS of the operation and the
 * remaining numbers are op-specific results.
 *   [10..] string length table (chars, UTF-16, no terminator)
 *   [...]  blob length table (bytes)
 *   [...]  string data (2 bytes per char)
 *   [...]  blob data
 */
#define MOCKKSP_HEADER_U32S 10u

typedef struct _MK_BUILDER {
    UINT32 op;
    UINT32 flags;
    UINT32 numbers[4];

    const WCHAR **strs;
    UINT32 *strLens;
    UINT32 strCount;
    UINT32 strCap;

    const BYTE **blobs;
    UINT32 *blobLens;
    UINT32 blobCount;
    UINT32 blobCap;

    /* Copies made by MkBuildBlob: blobs[] may point at memory the caller frees
     * before MkBuildFinish serialises the frame, so the builder owns a copy
     * and frees it in MkBuildFree. */
    BYTE **owned;
    UINT32 ownedCount;
    UINT32 ownedCap;

    BYTE *frame;
    UINT32 frameLen;
    BOOL ok;
} MK_BUILDER;

typedef struct _MK_PARSER {
    const BYTE *frame;
    UINT32 frameLen;
    UINT32 op;
    UINT32 flags;
    UINT32 numbers[4];

    UINT32 strCount;
    UINT32 blobCount;
    UINT32 strIndex;
    UINT32 blobIndex;

    const BYTE *strTable;
    const BYTE *blobTable;
    const BYTE *strData;
    const BYTE *blobData;
    UINT32 strDataLen;
    UINT32 blobDataLen;
    BOOL ok;
} MK_PARSER;

/* Builder */
void MkBuildInit(MK_BUILDER *b, UINT32 op, UINT32 flags,
                 UINT32 n0, UINT32 n1, UINT32 n2, UINT32 n3);
BOOL MkBuildStr(MK_BUILDER *b, const WCHAR *s);
BOOL MkBuildStrN(MK_BUILDER *b, const WCHAR *s, UINT32 cch);
BOOL MkBuildBlob(MK_BUILDER *b, const void *p, UINT32 cb);
BYTE *MkBuildFinish(MK_BUILDER *b, UINT32 *pcbFrame);
void MkBuildFree(MK_BUILDER *b);

/* Parser. Accepts a frame without the transport length prefix. */
BOOL MkParseInit(MK_PARSER *p, const BYTE *frame, UINT32 cbFrame);
BOOL MkNextStr(MK_PARSER *p, const WCHAR **ps, UINT32 *pcch);
BOOL MkNextBlob(MK_PARSER *p, const BYTE **pp, UINT32 *pcb);
UINT32 MkRemainingStrs(const MK_PARSER *p);
UINT32 MkRemainingBlobs(const MK_PARSER *p);

/* Transport: one request frame per connection, permissive locals only. */
BOOL MkPipeCall(const BYTE *req, UINT32 cbReq, BYTE **presp, UINT32 *pcbResp);
void MkPipeFree(BYTE *p);

/* Overlapped-safe read/write used by both sides of the pipe. */
BOOL MkHandleRead(HANDLE h, BYTE *p, UINT32 cb, DWORD timeoutMs);
BOOL MkHandleWrite(HANDLE h, const BYTE *p, UINT32 cb, DWORD timeoutMs);

/* Logging helper shared by broker and (optionally) the DLL. */
void MkLogLine(const char *fmt, ...);
void MkLogWide(const WCHAR *prefix, const WCHAR *text);

/* UTF-8 / SID helpers used by the broker audit log. */
BOOL MkUtf8FromWide(const WCHAR *w, char *out, int cchOut);
BOOL MkCallerIdentity(HANDLE pipe, WCHAR *out, DWORD cchOut);

#endif /* MOCKKSP_COMMON_H */
