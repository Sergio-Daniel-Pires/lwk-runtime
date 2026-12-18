#ifndef CI_STUBS_H
#define CI_STUBS_H

#include "nt/ntdef.h"

/* Kernemul ci.dll policy_info_t layout (40 bytes).  The driver passes two
 * policy-info buffers to CiCheckSignedFile/CiValidateFileObject and frees
 * them via CiFreePolicyInfo; the head fields are all this environment can
 * fill without a certificate store. */
typedef struct _LWK_CI_POLICY_INFO {
    uint32_t StructureSize;
    uint32_t VerificationStatus;
    uint32_t Flags;
    uint32_t Padding;
    uint64_t AuthenticodeSigningTime;
    uint32_t ChainInfoSize;
    uint32_t Padding2;
    uint64_t ChainInfo;
} LWK_CI_POLICY_INFO;

__attribute__((ms_abi))
NTSTATUS CiCheckSignedFile(
    const void* digest,
    uint32_t digest_size,
    uint32_t digest_identifier,
    const void* win_certificate,
    uint32_t certificate_size,
    void* policy_info,
    uint64_t signing_time,
    void* signer_digest,
    uint32_t* signer_digest_size);

__attribute__((ms_abi))
void CiFreePolicyInfo(void* policy_info);

__attribute__((ms_abi))
NTSTATUS CiVerifyHashInCatalog(
    const void* hash,
    uint32_t hash_size,
    uint32_t hash_algorithm,
    uint32_t is_reload_catalogs,
    uint32_t secure_process,
    uint32_t acceptable_policy,
    void* catalog_handle,
    void* catalog_name,
    uint64_t timestamp,
    void* policy_info);

__attribute__((ms_abi))
NTSTATUS CiValidateFileObject(
    void* file_object,
    uint32_t unknown1,
    uint32_t unknown2,
    void* policy_info,
    void* timestamp_policy_info,
    uint64_t signing_time,
    void* digest,
    uint32_t* digest_size,
    uint32_t* digest_identifier);

#endif
