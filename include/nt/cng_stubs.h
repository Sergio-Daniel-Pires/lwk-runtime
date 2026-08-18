#ifndef CNG_STUBS_H
#define CNG_STUBS_H

#include "nt/ntdef.h"

typedef void* BCRYPT_HANDLE;
typedef void* BCRYPT_ALG_HANDLE;
typedef void* BCRYPT_HASH_HANDLE;
typedef void* BCRYPT_KEY_HANDLE;

extern int g_lwk_cng_assume_valid_signature;

extern int g_call_count_BCryptVerifySignature;
extern int g_call_count_BCryptImportKeyPair;

typedef enum _LWK_CNG_VERIFY_MODE {
    LWK_CNG_VERIFY_UNSUPPORTED = 0,
    LWK_CNG_VERIFY_CONFIGURED = 1,
    LWK_CNG_VERIFY_VALID = 2,
    LWK_CNG_VERIFY_INVALID = 3
} LWK_CNG_VERIFY_MODE;

extern LWK_CNG_VERIFY_MODE g_lwk_cng_verify_mode;
extern NTSTATUS g_lwk_cng_verify_status;
void lwk_cng_set_verify_mode(LWK_CNG_VERIFY_MODE mode, NTSTATUS configured_status);
void lwk_cng_reset_verify_mode(void);

__attribute__((ms_abi))
NTSTATUS BCryptOpenAlgorithmProvider(
    BCRYPT_ALG_HANDLE* phAlgorithm,
    const uint16_t* pszAlgId,
    const uint16_t* pszImplementation,
    ULONG dwFlags
);

__attribute__((ms_abi))
NTSTATUS BCryptCloseAlgorithmProvider(
    BCRYPT_ALG_HANDLE hAlgorithm,
    ULONG dwFlags
);

__attribute__((ms_abi))
NTSTATUS BCryptGetProperty(
    BCRYPT_HANDLE hObject,
    const uint16_t* pszProperty,
    unsigned char* pbOutput,
    ULONG cbOutput,
    ULONG* pcbResult,
    ULONG dwFlags
);

__attribute__((ms_abi))
NTSTATUS BCryptCreateHash(
    BCRYPT_ALG_HANDLE hAlgorithm,
    BCRYPT_HASH_HANDLE* phHash,
    unsigned char* pbHashObject,
    ULONG cbHashObject,
    unsigned char* pbSecret,
    ULONG cbSecret,
    ULONG dwFlags
);

__attribute__((ms_abi))
NTSTATUS BCryptHashData(
    BCRYPT_HASH_HANDLE hHash,
    unsigned char* pbInput,
    ULONG cbInput,
    ULONG dwFlags
);

__attribute__((ms_abi))
NTSTATUS BCryptFinishHash(
    BCRYPT_HASH_HANDLE hHash,
    unsigned char* pbOutput,
    ULONG cbOutput,
    ULONG dwFlags
);

__attribute__((ms_abi))
NTSTATUS BCryptDestroyHash(
    BCRYPT_HASH_HANDLE hHash
);

__attribute__((ms_abi))
NTSTATUS BCryptImportKeyPair(
    BCRYPT_ALG_HANDLE hAlgorithm,
    BCRYPT_HANDLE hImportKey,
    const uint16_t* pszBlobType,
    BCRYPT_KEY_HANDLE* phKey,
    unsigned char* pbInput,
    ULONG cbInput,
    ULONG dwFlags
);

__attribute__((ms_abi))
NTSTATUS BCryptVerifySignature(
    BCRYPT_KEY_HANDLE hKey,
    void* pPaddingInfo,
    unsigned char* pbHash,
    ULONG cbHash,
    unsigned char* pbSignature,
    ULONG cbSignature,
    ULONG dwFlags
);

#endif
