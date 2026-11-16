#include "nt/cng_stubs.h"
#include "nt/runtime_trace.h"
#include "nt/runtime_event_trace.h"
#include "nt/stub_override.h"
#include "driver/log.h"
#include "nt/trace_ring.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <openssl/evp.h>

int g_lwk_cng_assume_valid_signature = 0;
LWK_CNG_VERIFY_MODE g_lwk_cng_verify_mode = LWK_CNG_VERIFY_UNSUPPORTED;
NTSTATUS g_lwk_cng_verify_status = STATUS_NOT_SUPPORTED;

int g_call_count_BCryptVerifySignature = 0;
int g_call_count_BCryptImportKeyPair = 0;

#define LWK_CNG_ALG_MAGIC   0x434E4741u
#define LWK_CNG_HASH_MAGIC  0x434E4748u

typedef enum {
    LWK_CNG_ALG_UNKNOWN = 0,
    LWK_CNG_ALG_SHA1,
    LWK_CNG_ALG_SHA256,
    LWK_CNG_ALG_SHA384,
    LWK_CNG_ALG_SHA512
} LWK_CNG_ALG_ID;

typedef struct _LWK_CNG_ALG {
    uint32_t Magic;
    LWK_CNG_ALG_ID AlgId;
    ULONG HashLength;
    ULONG ObjectLength;
} LWK_CNG_ALG;

typedef struct _LWK_CNG_HASH {
    uint32_t Magic;
    LWK_CNG_ALG_ID AlgId;
    ULONG HashLength;
    EVP_MD_CTX* Context;
    uint64_t TotalBytes;
} LWK_CNG_HASH;

static int u16eq_ascii(const uint16_t* s, const char* ascii) {
    if (!s || !ascii) return 0;
    while (*s && *ascii) {
        if ((char)(*s) != *ascii) return 0;
        s++;
        ascii++;
    }
    return *s == 0 && *ascii == 0;
}

static LWK_CNG_ALG_ID alg_from_name(const uint16_t* name, ULONG* hash_len) {
    if (u16eq_ascii(name, "SHA1"))   { *hash_len = 20; return LWK_CNG_ALG_SHA1; }
    if (u16eq_ascii(name, "SHA256")) { *hash_len = 32; return LWK_CNG_ALG_SHA256; }
    if (u16eq_ascii(name, "SHA384")) { *hash_len = 48; return LWK_CNG_ALG_SHA384; }
    if (u16eq_ascii(name, "SHA512")) { *hash_len = 64; return LWK_CNG_ALG_SHA512; }
    *hash_len = 32;
    return LWK_CNG_ALG_UNKNOWN;
}

static int prop_is(const uint16_t* prop, const char* ascii) {
    return u16eq_ascii(prop, ascii);
}

static void cng_init_verify_mode_from_environment(void) {
    static int initialized;
    if (initialized) return;
    initialized = 1;

    const char* mode = getenv("LWK_CNG_VERIFY_MODE");
    if (mode && strcmp(mode, "valid") == 0) {
        g_lwk_cng_verify_mode = LWK_CNG_VERIFY_VALID;
    } else if (mode && strcmp(mode, "invalid") == 0) {
        g_lwk_cng_verify_mode = LWK_CNG_VERIFY_INVALID;
    } else if (mode && strcmp(mode, "configured") == 0) {
        g_lwk_cng_verify_mode = LWK_CNG_VERIFY_CONFIGURED;
        const char* status = getenv("LWK_CNG_VERIFY_STATUS");
        if (status) g_lwk_cng_verify_status = (NTSTATUS)strtoul(status, NULL, 0);
    } else if (getenv("LWK_CNG_ASSUME_VALID_SIGNATURE")) {
        g_lwk_cng_assume_valid_signature = 1;
    }
}

static NTSTATUS write_ulong_property(
    unsigned char* out, ULONG out_len, ULONG* result, ULONG value)
{
    if (result) *result = sizeof(ULONG);
    if (!out || out_len < sizeof(ULONG))
        return STATUS_BUFFER_TOO_SMALL;
    memcpy(out, &value, sizeof(value));
    return STATUS_SUCCESS;
}

static const EVP_MD* cng_evp_md(LWK_CNG_ALG_ID id) {
    switch (id) {
        case LWK_CNG_ALG_SHA1: return EVP_sha1();
        case LWK_CNG_ALG_SHA256: return EVP_sha256();
        case LWK_CNG_ALG_SHA384: return EVP_sha384();
        case LWK_CNG_ALG_SHA512: return EVP_sha512();
        default: return NULL;
    }
}

__attribute__((ms_abi))
NTSTATUS BCryptOpenAlgorithmProvider(
    BCRYPT_ALG_HANDLE* phAlgorithm,
    const uint16_t* pszAlgId,
    const uint16_t* pszImplementation,
    ULONG dwFlags)
{
    runtime_trace_stub_call("BCryptOpenAlgorithmProvider");
    runtime_trace_event("CNG_OpenAlg",
        (uintptr_t)phAlgorithm, (uintptr_t)pszAlgId,
        (uintptr_t)pszImplementation, (uintptr_t)dwFlags,
        0, 0, NULL);

    if (!phAlgorithm || !pszAlgId) {
        runtime_trace_stub_failure("BCryptOpenAlgorithmProvider", STATUS_INVALID_PARAMETER);
        return STATUS_INVALID_PARAMETER;
    }

    ULONG hash_len = 0;
    LWK_CNG_ALG_ID alg_id = alg_from_name(pszAlgId, &hash_len);

    if (alg_id == LWK_CNG_ALG_UNKNOWN) {
        LOG_WARN("[CNG] unsupported algorithm requested");
        return STATUS_NOT_SUPPORTED;
    }

    LWK_CNG_ALG* alg = calloc(1, sizeof(*alg));
    if (!alg) return STATUS_INSUFFICIENT_RESOURCES;

    alg->Magic = LWK_CNG_ALG_MAGIC;
    alg->AlgId = alg_id;
    alg->HashLength = hash_len;
    alg->ObjectLength = 128;

    *phAlgorithm = alg;
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS BCryptCloseAlgorithmProvider(
    BCRYPT_ALG_HANDLE hAlgorithm,
    ULONG dwFlags)
{
    runtime_trace_stub_call("BCryptCloseAlgorithmProvider");
    runtime_trace_event("CNG_CloseAlg",
        (uintptr_t)hAlgorithm, (uintptr_t)dwFlags, 0, 0, 0, 0, NULL);

    if (!hAlgorithm) return STATUS_INVALID_PARAMETER;

    LWK_CNG_ALG* alg = (LWK_CNG_ALG*)hAlgorithm;
    if (alg->Magic != LWK_CNG_ALG_MAGIC) return STATUS_INVALID_PARAMETER;

    alg->Magic = 0;
    free(alg);
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS BCryptGetProperty(
    BCRYPT_HANDLE hObject,
    const uint16_t* pszProperty,
    unsigned char* pbOutput,
    ULONG cbOutput,
    ULONG* pcbResult,
    ULONG dwFlags)
{
    runtime_trace_stub_call("BCryptGetProperty");
    runtime_trace_event("CNG_GetProp",
        (uintptr_t)hObject, (uintptr_t)pszProperty,
        (uintptr_t)pbOutput, (uintptr_t)cbOutput, 0, 0, NULL);

    (void)dwFlags;

    if (!hObject || !pszProperty) return STATUS_INVALID_PARAMETER;

    if (log_dev_enabled()) fprintf(stderr, "[BCryptGetProperty] hObject=%p prop='%c%c%c%c%c%c%c%c' cbOut=%lu\n",
            hObject,
            pszProperty[0] ? (char)pszProperty[0] : '?',
            pszProperty[1] ? (char)pszProperty[1] : '?',
            pszProperty[2] ? (char)pszProperty[2] : '?',
            pszProperty[3] ? (char)pszProperty[3] : '?',
            pszProperty[4] ? (char)pszProperty[4] : '?',
            pszProperty[5] ? (char)pszProperty[5] : '?',
            pszProperty[6] ? (char)pszProperty[6] : '?',
            pszProperty[7] ? (char)pszProperty[7] : '?',
            (unsigned long)cbOutput);

    uint32_t magic = *(uint32_t*)hObject;
    ULONG hash_len = 32;
    ULONG object_len = 128;

    if (magic == LWK_CNG_ALG_MAGIC) {
        LWK_CNG_ALG* alg = (LWK_CNG_ALG*)hObject;
        hash_len = alg->HashLength;
        object_len = alg->ObjectLength;
    } else if (magic == LWK_CNG_HASH_MAGIC) {
        LWK_CNG_HASH* hash = (LWK_CNG_HASH*)hObject;
        hash_len = hash->HashLength;
        object_len = sizeof(*hash);
    } else {
        return STATUS_INVALID_PARAMETER;
    }

    if (prop_is(pszProperty, "ObjectLength"))
        return write_ulong_property(pbOutput, cbOutput, pcbResult, object_len);
    if (prop_is(pszProperty, "HashDigestLength"))
        return write_ulong_property(pbOutput, cbOutput, pcbResult, hash_len);

    LOG_WARN("[CNG] unsupported property requested");
    if (pcbResult) *pcbResult = 0;
    return STATUS_NOT_SUPPORTED;
}

__attribute__((ms_abi))
NTSTATUS BCryptCreateHash(
    BCRYPT_ALG_HANDLE hAlgorithm,
    BCRYPT_HASH_HANDLE* phHash,
    unsigned char* pbHashObject,
    ULONG cbHashObject,
    unsigned char* pbSecret,
    ULONG cbSecret,
    ULONG dwFlags)
{
    runtime_trace_stub_call("BCryptCreateHash");
    runtime_trace_event("CNG_CreateHash",
        (uintptr_t)hAlgorithm, (uintptr_t)phHash,
        (uintptr_t)pbHashObject, (uintptr_t)cbHashObject, 0, 0, NULL);

    (void)pbHashObject; (void)cbHashObject;
    (void)dwFlags;

    if (!hAlgorithm || !phHash) return STATUS_INVALID_PARAMETER;
    if (cbSecret != 0 || pbSecret != NULL) return STATUS_NOT_SUPPORTED;

    LWK_CNG_ALG* alg = (LWK_CNG_ALG*)hAlgorithm;
    if (alg->Magic != LWK_CNG_ALG_MAGIC) return STATUS_INVALID_PARAMETER;

    LWK_CNG_HASH* hash = calloc(1, sizeof(*hash));
    if (!hash) return STATUS_INSUFFICIENT_RESOURCES;

    hash->Magic = LWK_CNG_HASH_MAGIC;
    hash->AlgId = alg->AlgId;
    hash->HashLength = alg->HashLength;
    hash->Context = EVP_MD_CTX_new();
    if (!hash->Context || EVP_DigestInit_ex(hash->Context, cng_evp_md(alg->AlgId), NULL) != 1) {
        EVP_MD_CTX_free(hash->Context);
        free(hash);
        return STATUS_NOT_SUPPORTED;
    }
    hash->TotalBytes = 0;

    *phHash = hash;
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS BCryptHashData(
    BCRYPT_HASH_HANDLE hHash,
    unsigned char* pbInput,
    ULONG cbInput,
    ULONG dwFlags)
{
    runtime_trace_stub_call("BCryptHashData");
    runtime_trace_event("CNG_HashData",
        (uintptr_t)hHash, (uintptr_t)pbInput,
        (uintptr_t)cbInput, (uintptr_t)dwFlags, 0, 0, NULL);

    if (!hHash) {
        if (log_dev_enabled()) fprintf(stderr, "[BCryptHashData] NULL hHash\n");
        return STATUS_INVALID_PARAMETER;
    }

    LWK_CNG_HASH* hash = (LWK_CNG_HASH*)hHash;
    if (hash->Magic != LWK_CNG_HASH_MAGIC) {
        if (log_dev_enabled()) fprintf(stderr, "[BCryptHashData] bad magic\n");
        return STATUS_INVALID_PARAMETER;
    }
    if (cbInput > 0 && !pbInput) {
        if (log_dev_enabled()) fprintf(stderr, "[BCryptHashData] NULL input with len=%lu\n", (unsigned long)cbInput);
        return STATUS_INVALID_PARAMETER;
    }

    char hex_preview[129]; int ho = 0;
    for (ULONG i = 0; i < cbInput && i < 64; i++)
        ho += snprintf(hex_preview+ho, sizeof(hex_preview)-ho, "%02x", pbInput[i]);
    if (log_dev_enabled()) fprintf(stderr, "[BCryptHashData] hHash=%p input=%p len=%lu hex=%s\n",
            hHash, pbInput, (unsigned long)cbInput, hex_preview);

    if (EVP_DigestUpdate(hash->Context, pbInput, cbInput) != 1)
        return STATUS_UNSUCCESSFUL;
    hash->TotalBytes += cbInput;
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS BCryptFinishHash(
    BCRYPT_HASH_HANDLE hHash,
    unsigned char* pbOutput,
    ULONG cbOutput,
    ULONG dwFlags)
{
    runtime_trace_stub_call("BCryptFinishHash");
    runtime_trace_event("CNG_FinishHash",
        (uintptr_t)hHash, (uintptr_t)pbOutput,
        (uintptr_t)cbOutput, (uintptr_t)dwFlags, 0, 0, NULL);

    if (!hHash || !pbOutput) {
        if (log_dev_enabled()) fprintf(stderr, "[BCryptFinishHash] NULL param: hHash=%p out=%p\n", hHash, pbOutput);
        return STATUS_INVALID_PARAMETER;
    }

    LWK_CNG_HASH* hash = (LWK_CNG_HASH*)hHash;
    if (hash->Magic != LWK_CNG_HASH_MAGIC) {
        if (log_dev_enabled()) fprintf(stderr, "[BCryptFinishHash] bad magic\n");
        return STATUS_INVALID_PARAMETER;
    }

    if (log_dev_enabled()) fprintf(stderr, "[BCryptFinishHash] hHash=%p out=%p cbOutput=%lu hashLen=%lu flags=0x%lx totalBytes=%lu\n",
            hHash, pbOutput, (unsigned long)cbOutput, (unsigned long)hash->HashLength,
            (unsigned long)dwFlags, (unsigned long)hash->TotalBytes);

    if (cbOutput < hash->HashLength) {
        if (log_dev_enabled()) fprintf(stderr, "[BCryptFinishHash] buffer too small: %lu < %lu\n",
                (unsigned long)cbOutput, (unsigned long)hash->HashLength);
        return STATUS_BUFFER_TOO_SMALL;
    }

    unsigned int digest_len = 0;
    if (EVP_DigestFinal_ex(hash->Context, pbOutput, &digest_len) != 1 ||
        digest_len != hash->HashLength)
        return STATUS_UNSUCCESSFUL;

    char hex_out[129]; int ho2 = 0;
    for (ULONG i = 0; i < hash->HashLength && i < 64; i++)
        ho2 += snprintf(hex_out+ho2, sizeof(hex_out)-ho2, "%02x", pbOutput[i]);
    if (log_dev_enabled()) fprintf(stderr, "[BCryptFinishHash] output hex (first %lu): %s\n",
            (unsigned long)hash->HashLength, hex_out);

    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS BCryptDestroyHash(
    BCRYPT_HASH_HANDLE hHash)
{
    runtime_trace_stub_call("BCryptDestroyHash");
    runtime_trace_event("CNG_DestroyHash",
        (uintptr_t)hHash, 0, 0, 0, 0, 0, NULL);

    if (!hHash) return STATUS_INVALID_PARAMETER;

    LWK_CNG_HASH* hash = (LWK_CNG_HASH*)hHash;
    if (hash->Magic != LWK_CNG_HASH_MAGIC) return STATUS_INVALID_PARAMETER;

    hash->Magic = 0;
    EVP_MD_CTX_free(hash->Context);
    free(hash);
    return STATUS_SUCCESS;
}

#define LWK_CNG_KEY_MAGIC 0x4B4E4743u

typedef struct _LWK_CNG_KEY {
    uint32_t Magic;
    int alg_present;
    int key_imported;
    uint64_t blob_size;
} LWK_CNG_KEY;

__attribute__((ms_abi))
NTSTATUS BCryptImportKeyPair(
    BCRYPT_ALG_HANDLE hAlgorithm,
    BCRYPT_HANDLE hImportKey,
    const uint16_t* pszBlobType,
    BCRYPT_KEY_HANDLE* phKey,
    unsigned char* pbInput,
    ULONG cbInput,
    ULONG dwFlags)
{
    runtime_trace_stub_call("BCryptImportKeyPair");
    g_call_count_BCryptImportKeyPair++;
    runtime_trace_event("CNG_ImportKeyPair",
        (uintptr_t)hAlgorithm, (uintptr_t)hImportKey,
        (uintptr_t)pszBlobType, (uintptr_t)cbInput,
        0, 0, NULL);

    (void)hAlgorithm;
    (void)hImportKey;
    (void)dwFlags;

    if (!phKey || !hAlgorithm || !pbInput || cbInput == 0 || !pszBlobType)
        return STATUS_INVALID_PARAMETER;
    LWK_CNG_ALG* alg = (LWK_CNG_ALG*)hAlgorithm;
    if (alg->Magic != LWK_CNG_ALG_MAGIC)
        return STATUS_INVALID_PARAMETER;

    LWK_CNG_KEY* key = calloc(1, sizeof(*key));
    if (!key) return STATUS_INSUFFICIENT_RESOURCES;

    key->Magic = LWK_CNG_KEY_MAGIC;
    key->alg_present = 1;
    key->key_imported = 1;
    key->blob_size = cbInput;

    char blob_type_ascii[64] = "?";
    if (pszBlobType) {
        int bi = 0;
        while (*pszBlobType && bi < 60) {
            blob_type_ascii[bi++] = (char)*pszBlobType;
            pszBlobType++;
        }
        blob_type_ascii[bi] = 0;
    }

    if (log_dev_enabled()) fprintf(stderr, "[BCryptImportKeyPair] alg=%p blobType=%s blobSize=%lu -> key=%p\n",
            hAlgorithm, blob_type_ascii, (unsigned long)cbInput, (void*)key);

    *phKey = key;
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS BCryptVerifySignature(
    BCRYPT_KEY_HANDLE hKey,
    void* pPaddingInfo,
    unsigned char* pbHash,
    ULONG cbHash,
    unsigned char* pbSignature,
    ULONG cbSignature,
    ULONG dwFlags)
{
    runtime_trace_stub_call("BCryptVerifySignature");
    g_call_count_BCryptVerifySignature++;
    runtime_trace_event("CNG_VerifySig",
        (uintptr_t)hKey, (uintptr_t)pbHash,
        (uintptr_t)cbHash, (uintptr_t)cbSignature,
        (uintptr_t)g_lwk_cng_verify_mode, 0, NULL);

    (void)pPaddingInfo;
    (void)pbSignature;
    (void)dwFlags;

    cng_init_verify_mode_from_environment();
    NTSTATUS status;
    if (g_lwk_cng_assume_valid_signature) {
        status = STATUS_NOT_SUPPORTED;
    } else if (!hKey || !pbHash || !pbSignature || cbHash == 0 ||
               cbSignature == 0) {
        status = STATUS_INVALID_PARAMETER;
    } else if (g_lwk_cng_verify_mode == LWK_CNG_VERIFY_VALID) {
        status = STATUS_NOT_SUPPORTED;
    } else if (g_lwk_cng_verify_mode == LWK_CNG_VERIFY_INVALID) {
        status = STATUS_UNSUCCESSFUL;
    } else if (g_lwk_cng_verify_mode == LWK_CNG_VERIFY_CONFIGURED) {
        status = g_lwk_cng_verify_status;
    } else {
        LOG_WARN("[CNG] BCryptVerifySignature: not supported"
                 " (set LWK_CNG_ASSUME_VALID_SIGNATURE=1 to bypass)");
        status = STATUS_NOT_SUPPORTED;
    }
    /* LWK_STUB_OVERRIDE=BCryptVerifySignature:<value> wins over the
     * per-stub LWK_CNG_* knobs above. */
    return lwk_stub_override_status("BCryptVerifySignature", status);
}

void lwk_cng_set_verify_mode(LWK_CNG_VERIFY_MODE mode, NTSTATUS configured_status) {
    g_lwk_cng_verify_mode = mode;
    g_lwk_cng_verify_status = configured_status;
}

void lwk_cng_reset_verify_mode(void) {
    g_lwk_cng_verify_mode = LWK_CNG_VERIFY_UNSUPPORTED;
    g_lwk_cng_verify_status = STATUS_NOT_SUPPORTED;
    g_lwk_cng_assume_valid_signature = 0;
}
