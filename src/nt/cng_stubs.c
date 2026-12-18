#include "nt/cng_stubs.h"
#include "nt/guest_ptr.h"
#include "nt/runtime_trace.h"
#include "nt/runtime_event_trace.h"
#include "nt/stub_override.h"
#include "driver/log.h"
#include "nt/trace_ring.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/rsa.h>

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
    LWK_CNG_ALG_SHA512,
    LWK_CNG_ALG_RSA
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

static int cng_guest_read(const void* guest, void* dst, size_t len) {
    if (!len) return 1;
    if (!guest || !dst) return 0;
    uint64_t cur = (uint64_t)(uintptr_t)guest;
    uint8_t* out = (uint8_t*)dst;
    size_t remaining = len;
    while (remaining) {
        guest_ptr_result_t r = runtime_guest_to_host(cur, remaining, GUEST_ACCESS_READ);
        if (!r.host_ptr) {
            r = runtime_guest_to_host(cur, 1, GUEST_ACCESS_READ);
            if (!r.host_ptr) return 0;
        }
        size_t chunk = r.available_bytes ? r.available_bytes : remaining;
        if (chunk > remaining) chunk = remaining;
        memcpy(out, r.host_ptr, chunk);
        cur += chunk;
        out += chunk;
        remaining -= chunk;
    }
    return 1;
}

static int cng_guest_write(void* guest, const void* src, size_t len) {
    if (!len) return 1;
    if (!guest || !src) return 0;
    uint64_t cur = (uint64_t)(uintptr_t)guest;
    const uint8_t* in = (const uint8_t*)src;
    size_t remaining = len;
    while (remaining) {
        guest_ptr_result_t r = runtime_guest_to_host(cur, remaining, GUEST_ACCESS_WRITE);
        if (!r.host_ptr) {
            r = runtime_guest_to_host(cur, 1, GUEST_ACCESS_WRITE);
            if (!r.host_ptr) return 0;
        }
        size_t chunk = r.available_bytes ? r.available_bytes : remaining;
        if (chunk > remaining) chunk = remaining;
        memcpy(r.host_ptr, in, chunk);
        cur += chunk;
        in += chunk;
        remaining -= chunk;
    }
    return 1;
}

static int cng_guest_wstring_ascii(const uint16_t* guest, char* out, size_t cap) {
    if (!guest || !out || !cap) return 0;
    for (size_t i = 0; i + 1 < cap; ++i) {
        uint16_t ch = 0;
        guest_ptr_result_t r = runtime_guest_to_host(
            (uint64_t)(uintptr_t)guest + i * sizeof(uint16_t),
            sizeof(ch), GUEST_ACCESS_READ);
        if (!r.host_ptr) {
            out[i] = '\0';
            return i != 0;
        }
        memcpy(&ch, r.host_ptr, sizeof(ch));
        if (ch == 0) {
            out[i] = '\0';
            return 1;
        }
        out[i] = ch < 0x80 ? (char)ch : '?';
    }
    out[cap - 1] = '\0';
    return 1;
}

static int u16eq_ascii(const uint16_t* s, const char* ascii) {
    char text[64];
    if (!s || !ascii ||
        !cng_guest_wstring_ascii(s, text, sizeof(text)))
        return 0;
    return strcmp(text, ascii) == 0;
}

static LWK_CNG_ALG_ID alg_from_name(const uint16_t* name, ULONG* hash_len) {
    if (u16eq_ascii(name, "SHA1"))   { *hash_len = 20; return LWK_CNG_ALG_SHA1; }
    if (u16eq_ascii(name, "SHA256")) { *hash_len = 32; return LWK_CNG_ALG_SHA256; }
    if (u16eq_ascii(name, "SHA384")) { *hash_len = 48; return LWK_CNG_ALG_SHA384; }
    if (u16eq_ascii(name, "SHA512")) { *hash_len = 64; return LWK_CNG_ALG_SHA512; }
    if (u16eq_ascii(name, "RSA"))    { *hash_len = 0;  return LWK_CNG_ALG_RSA; }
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
    if (result) {
        uint32_t length = sizeof(ULONG);
        if (!cng_guest_write(result, &length, sizeof(length)))
            return STATUS_INVALID_PARAMETER;
    }
    if (!out || out_len < sizeof(ULONG))
        return STATUS_BUFFER_TOO_SMALL;
    uint32_t stored = value;
    if (!cng_guest_write(out, &stored, sizeof(stored)))
        return STATUS_INVALID_PARAMETER;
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

    BCRYPT_ALG_HANDLE handle = alg;
    if (!cng_guest_write(phAlgorithm, &handle, sizeof(handle))) {
        free(alg);
        return STATUS_INVALID_PARAMETER;
    }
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

    char property[64] = "?";
    (void)cng_guest_wstring_ascii(pszProperty, property, sizeof(property));
    if (log_dev_enabled()) fprintf(stderr, "[BCryptGetProperty] hObject=%p prop='%s' cbOut=%lu\n",
            hObject, property, (unsigned long)cbOutput);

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
    if (pcbResult) {
        uint32_t zero = 0;
        (void)cng_guest_write(pcbResult, &zero, sizeof(zero));
    }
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

    const EVP_MD* md = cng_evp_md(alg->AlgId);
    if (!md) {
        free(hash);
        return STATUS_NOT_SUPPORTED;
    }
    hash->Magic = LWK_CNG_HASH_MAGIC;
    hash->AlgId = alg->AlgId;
    hash->HashLength = alg->HashLength;
    hash->Context = EVP_MD_CTX_new();
    if (!hash->Context ||
        EVP_DigestInit_ex(hash->Context, md, NULL) != 1) {
        EVP_MD_CTX_free(hash->Context);
        free(hash);
        return STATUS_NOT_SUPPORTED;
    }
    hash->TotalBytes = 0;

    BCRYPT_HASH_HANDLE handle = hash;
    if (!cng_guest_write(phHash, &handle, sizeof(handle))) {
        EVP_MD_CTX_free(hash->Context);
        free(hash);
        return STATUS_INVALID_PARAMETER;
    }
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
    unsigned char preview[64];
    size_t preview_len = cbInput < sizeof(preview) ? cbInput : sizeof(preview);
    if (preview_len && cng_guest_read(pbInput, preview, preview_len)) {
        for (size_t i = 0; i < preview_len; i++)
            ho += snprintf(hex_preview + ho, sizeof(hex_preview) - ho,
                           "%02x", preview[i]);
    }
    hex_preview[ho] = '\0';
    if (log_dev_enabled()) fprintf(stderr, "[BCryptHashData] hHash=%p input=%p len=%lu hex=%s\n",
            hHash, pbInput, (unsigned long)cbInput, hex_preview);

    uint64_t cur = (uint64_t)(uintptr_t)pbInput;
    size_t remaining = cbInput;
    while (remaining) {
        guest_ptr_result_t r = runtime_guest_to_host(
            cur, remaining, GUEST_ACCESS_READ);
        if (!r.host_ptr) {
            r = runtime_guest_to_host(cur, 1, GUEST_ACCESS_READ);
            if (!r.host_ptr)
                return STATUS_INVALID_PARAMETER;
        }
        size_t chunk = r.available_bytes ? r.available_bytes : remaining;
        if (chunk > remaining) chunk = remaining;
        if (EVP_DigestUpdate(hash->Context, r.host_ptr, chunk) != 1)
            return STATUS_UNSUCCESSFUL;
        cur += chunk;
        remaining -= chunk;
    }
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

    unsigned char digest[64];
    if (hash->HashLength > sizeof(digest))
        return STATUS_INVALID_PARAMETER;
    unsigned int digest_len = 0;
    if (EVP_DigestFinal_ex(hash->Context, digest, &digest_len) != 1 ||
        digest_len != hash->HashLength)
        return STATUS_UNSUCCESSFUL;
    if (!cng_guest_write(pbOutput, digest, hash->HashLength))
        return STATUS_INVALID_PARAMETER;

    char hex_out[129]; int ho2 = 0;
    for (ULONG i = 0; i < hash->HashLength && i < 64; i++)
        ho2 += snprintf(hex_out+ho2, sizeof(hex_out)-ho2, "%02x", digest[i]);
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
#define LWK_CNG_RSA_KEY_BLOB_MAGIC 0x31415352u /* "RSA1" */
#define LWK_CNG_BCRYPT_PAD_PKCS1 0x2u
#define LWK_CNG_MAX_KEY_BLOB (1024u * 1024u)

typedef struct _LWK_CNG_KEY {
    uint32_t Magic;
    int alg_present;
    int key_imported;
    uint64_t blob_size;
    uint8_t* blob;
    struct _LWK_CNG_KEY* next;
} LWK_CNG_KEY;

static LWK_CNG_KEY* g_cng_keys;

static LWK_CNG_KEY* cng_find_key(BCRYPT_KEY_HANDLE handle) {
    for (LWK_CNG_KEY* key = g_cng_keys; key; key = key->next)
        if ((BCRYPT_KEY_HANDLE)key == handle)
            return key;
    return NULL;
}

static int cng_nid_from_hash_len(ULONG cbHash) {
    switch (cbHash) {
        case 20: return NID_sha1;
        case 32: return NID_sha256;
        case 48: return NID_sha384;
        case 64: return NID_sha512;
        default: return NID_undef;
    }
}

static int cng_nid_from_padding(void* pPaddingInfo, ULONG dwFlags) {
    if (!pPaddingInfo || !(dwFlags & LWK_CNG_BCRYPT_PAD_PKCS1))
        return NID_undef;
    uint64_t alg_id_ptr = 0;
    if (!cng_guest_read(pPaddingInfo, &alg_id_ptr, sizeof(alg_id_ptr)) ||
        !alg_id_ptr)
        return NID_undef;
    char alg_name[32];
    if (!cng_guest_wstring_ascii(
            (const uint16_t*)(uintptr_t)alg_id_ptr,
            alg_name, sizeof(alg_name)))
        return NID_undef;
    if (strcmp(alg_name, "SHA1") == 0) return NID_sha1;
    if (strcmp(alg_name, "SHA256") == 0) return NID_sha256;
    if (strcmp(alg_name, "SHA384") == 0) return NID_sha384;
    if (strcmp(alg_name, "SHA512") == 0) return NID_sha512;
    return NID_undef;
}

static NTSTATUS cng_verify_rsa_pkcs1(
    LWK_CNG_KEY* key,
    void* pPaddingInfo,
    unsigned char* pbHash,
    ULONG cbHash,
    unsigned char* pbSignature,
    ULONG cbSignature,
    ULONG dwFlags)
{
    if (!key || key->Magic != LWK_CNG_KEY_MAGIC ||
        !key->blob || key->blob_size < 24)
        return STATUS_NOT_SUPPORTED;
    if (cbHash == 0 || cbHash > 64 || cbSignature == 0 ||
        cbSignature > 1024)
        return STATUS_INVALID_PARAMETER;

    uint32_t magic = 0, bit_length = 0, cb_exp = 0, cb_modulus = 0;
    memcpy(&magic, key->blob + 0, sizeof(magic));
    memcpy(&bit_length, key->blob + 4, sizeof(bit_length));
    memcpy(&cb_exp, key->blob + 8, sizeof(cb_exp));
    memcpy(&cb_modulus, key->blob + 12, sizeof(cb_modulus));
    if (magic != LWK_CNG_RSA_KEY_BLOB_MAGIC || cb_exp == 0 ||
        cb_modulus == 0)
        return STATUS_UNSUCCESSFUL;
    uint64_t offset = 24;
    if (offset + cb_exp > key->blob_size)
        return STATUS_UNSUCCESSFUL;
    const uint8_t* exp = key->blob + offset;
    offset += cb_exp;
    if (offset + cb_modulus > key->blob_size)
        return STATUS_UNSUCCESSFUL;
    const uint8_t* modulus = key->blob + offset;

    int nid = cng_nid_from_padding(pPaddingInfo, dwFlags);
    if (nid == NID_undef)
        nid = cng_nid_from_hash_len(cbHash);
    if (nid == NID_undef)
        return STATUS_INVALID_PARAMETER;

    uint8_t hash[64];
    uint8_t signature[1024];
    if (!cng_guest_read(pbHash, hash, cbHash) ||
        !cng_guest_read(pbSignature, signature, cbSignature))
        return STATUS_INVALID_PARAMETER;

    RSA* rsa = RSA_new();
    BIGNUM* e = BN_bin2bn(exp, (int)cb_exp, NULL);
    BIGNUM* n = BN_bin2bn(modulus, (int)cb_modulus, NULL);
    if (!rsa || !e || !n) {
        if (n) BN_free(n);
        if (e) BN_free(e);
        if (rsa) RSA_free(rsa);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    if (RSA_set0_key(rsa, n, e, NULL) != 1) {
        BN_free(n);
        BN_free(e);
        RSA_free(rsa);
        return STATUS_UNSUCCESSFUL;
    }
    int ok = RSA_verify(nid, hash, (unsigned int)cbHash,
                        signature, (unsigned int)cbSignature, rsa);
    if (log_dev_enabled())
        fprintf(stderr,
                "[CNG] BCryptVerifySignature RSA bitlen=%u exp=%u mod=%u "
                "nid=%d hash=%lu sig=%lu ok=%d\n",
                bit_length, cb_exp, cb_modulus, nid,
                (unsigned long)cbHash, (unsigned long)cbSignature, ok);
    RSA_free(rsa);
    return ok == 1 ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
}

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

    (void)hImportKey;
    (void)dwFlags;

    if (!phKey || !hAlgorithm || !pbInput || cbInput == 0 ||
        !pszBlobType || cbInput > LWK_CNG_MAX_KEY_BLOB)
        return STATUS_INVALID_PARAMETER;
    LWK_CNG_ALG* alg = (LWK_CNG_ALG*)hAlgorithm;
    if (alg->Magic != LWK_CNG_ALG_MAGIC)
        return STATUS_INVALID_PARAMETER;

    LWK_CNG_KEY* key = calloc(1, sizeof(*key));
    if (!key) return STATUS_INSUFFICIENT_RESOURCES;
    key->blob = (uint8_t*)malloc(cbInput);
    if (!key->blob) {
        free(key);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    if (!cng_guest_read(pbInput, key->blob, cbInput)) {
        free(key->blob);
        free(key);
        return STATUS_INVALID_PARAMETER;
    }
    key->Magic = LWK_CNG_KEY_MAGIC;
    key->alg_present = 1;
    key->key_imported = 1;
    key->blob_size = cbInput;

    char blob_type_ascii[64] = "?";
    if (pszBlobType)
        (void)cng_guest_wstring_ascii(pszBlobType, blob_type_ascii,
                                      sizeof(blob_type_ascii));

    if (log_dev_enabled()) fprintf(stderr, "[BCryptImportKeyPair] alg=%p blobType=%s blobSize=%lu -> key=%p\n",
            hAlgorithm, blob_type_ascii, (unsigned long)cbInput, (void*)key);

    BCRYPT_KEY_HANDLE handle = key;
    if (!cng_guest_write(phKey, &handle, sizeof(handle))) {
        free(key->blob);
        free(key);
        return STATUS_INVALID_PARAMETER;
    }
    key->next = g_cng_keys;
    g_cng_keys = key;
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
        LWK_CNG_KEY* key = cng_find_key(hKey);
        if (!key) {
            if (log_dev_enabled())
                fprintf(stderr,
                        "[CNG] BCryptVerifySignature: unknown key handle %p\n",
                        (void*)hKey);
            status = STATUS_NOT_SUPPORTED;
        } else {
            status = cng_verify_rsa_pkcs1(key, pPaddingInfo, pbHash, cbHash,
                                          pbSignature, cbSignature, dwFlags);
        }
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
