/*
 * ksptest.c - minimal smoke test for mockksp.dll.
 *
 * Run on CA01 (or any Windows host with the DLL copied locally):
 *
 *   ksptest.exe [path\to\mockksp.dll] [optional-machine-key-name]
 *
 * Checks:
 *   1. the DLL loads and exports GetKeyStorageInterface;
 *   2. the returned table has version 1.0 and no NULL entries in the slots
 *      CertSvc and certutil use;
 *   3. the provider is visible to CNG (registered), if it is;
 *   4. with a key name: open the machine key through MockKSP and sign a
 *      32-byte digest, then verify the signature.
 *
 * This does not require the broker for steps 1 and 2.
 */

#include "mockksp_common.h"
#include "ncrypt_provider.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

static void Check(const char *what, BOOL ok)
{
    wprintf(L"%ls: %hs\n", ok ? L"PASS" : L"FAIL", what);
    if (!ok)
        g_fail++;
}

static BOOL TableComplete(NCRYPT_KEY_STORAGE_FUNCTION_TABLE *t)
{
    if (!t)
        return FALSE;
    if (!t->OpenProvider || !t->OpenKey || !t->CreatePersistedKey ||
        !t->GetProviderProperty || !t->GetKeyProperty ||
        !t->SetProviderProperty || !t->SetKeyProperty || !t->FinalizeKey ||
        !t->DeleteKey || !t->FreeProvider || !t->FreeKey || !t->FreeBuffer ||
        !t->Encrypt || !t->Decrypt || !t->IsAlgSupported ||
        !t->EnumAlgorithms || !t->EnumKeys || !t->ImportKey ||
        !t->ExportKey || !t->SignHash || !t->VerifySignature)
        return FALSE;
    return TRUE;
}

static void HexPrefix(const BYTE *p, DWORD cb)
{
    DWORD i, n = cb < 16 ? cb : 16;
    for (i = 0; i < n; i++)
        wprintf(L"%02X", p[i]);
    if (cb > n)
        wprintf(L"...");
}

int wmain(int argc, WCHAR **argv)
{
    const WCHAR *dll = (argc > 1) ? argv[1] : L"mockksp.dll";
    const WCHAR *keyName = (argc > 2) ? argv[2] : NULL;
    HMODULE mod;
    PFN_GET_KEY_STORAGE_INTERFACE fn;
    NCRYPT_KEY_STORAGE_FUNCTION_TABLE *table = NULL;
    HRESULT hr;
    NCRYPT_PROV_HANDLE prov = 0;
    SECURITY_STATUS st;

    wprintf(L"mockksp test harness %ls\n", MOCKKSP_VERSION_STRING);
    wprintf(L"DLL: %ls\n", dll);

    mod = LoadLibraryW(dll);
    if (!mod) {
        wprintf(L"FAIL: LoadLibraryW error %lu\n", GetLastError());
        return 1;
    }
    Check("LoadLibraryW", TRUE);

    fn = (PFN_GET_KEY_STORAGE_INTERFACE)(void *)GetProcAddress(
        mod, "GetKeyStorageInterface");
    Check("GetProcAddress(GetKeyStorageInterface)", fn != NULL);
    if (!fn)
        return 1;

    hr = fn(MOCKKSP_PROVIDER_NAME, &table, 0);
    Check("GetKeyStorageInterface returns S_OK", hr == S_OK);
    Check("function table non-NULL", table != NULL);
    if (!table)
        return 1;

    wprintf(L"table version: %u.%u\n", table->Version.MajorVersion,
            table->Version.MinorVersion);
    Check("table version is 1.0",
          table->Version.MajorVersion == 1 && table->Version.MinorVersion == 0);
    Check("required function slots present", TableComplete(table));

    st = NCryptOpenStorageProvider(&prov, MOCKKSP_PROVIDER_NAME, 0);
    if (SUCCEEDED(st)) {
        wprintf(L"provider is registered with CNG (status 0x%08lX)\n",
                (unsigned long)st);
        Check("NCryptOpenStorageProvider(MockKSP)", TRUE);
    } else {
        wprintf(L"provider not registered (status 0x%08lX); registration is a separate step\n",
                (unsigned long)st);
    }

    if (keyName && SUCCEEDED(st)) {
        NCRYPT_KEY_HANDLE key = 0;
        BYTE digest[32];
        BYTE sig[1024];
        DWORD cbSig = 0;
        BCRYPT_PKCS1_PADDING_INFO pad;
        DWORD i;

        for (i = 0; i < sizeof(digest); i++)
            digest[i] = (BYTE)i;

        st = NCryptOpenKey(prov, &key, keyName, 0, NCRYPT_MACHINE_KEY_FLAG);
        Check("NCryptOpenKey(machine key through MockKSP)", SUCCEEDED(st));
        if (SUCCEEDED(st)) {
            pad.pszAlgId = BCRYPT_SHA256_ALGORITHM;
            st = NCryptSignHash(key, &pad, digest, sizeof(digest), sig,
                                sizeof(sig), &cbSig, NCRYPT_PAD_PKCS1_FLAG);
            Check("NCryptSignHash", SUCCEEDED(st));
            if (SUCCEEDED(st)) {
                wprintf(L"signature: %lu bytes, ", (unsigned long)cbSig);
                HexPrefix(sig, cbSig);
                wprintf(L"\n");
                st = NCryptVerifySignature(key, &pad, digest, sizeof(digest),
                                           sig, cbSig, NCRYPT_PAD_PKCS1_FLAG);
                Check("NCryptVerifySignature", SUCCEEDED(st));
            }
            NCryptFreeObject(key);
        }
    }
    if (prov)
        NCryptFreeObject(prov);

    wprintf(L"%ls (%d failure(s))\n", g_fail == 0 ? L"RESULT: OK" : L"RESULT: FAILED",
            g_fail);
    return g_fail == 0 ? 0 : 1;
}
