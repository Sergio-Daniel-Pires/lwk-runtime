#ifndef CI_STUBS_H
#define CI_STUBS_H

#include "nt/ntdef.h"
#include <stddef.h>

/* Windows 10 PolicyInfo layout (48 bytes).  The driver passes two
 * policy-info buffers to CiCheckSignedFile/CiValidateFileObject and frees
 * them via CiFreePolicyInfo.  Keep every field at its Windows offset:
 *   +0x00 structSize, +0x04 verificationStatus, +0x08 flags,
 *   +0x10 certChainInfo, +0x18 revocationTime, +0x20 notBeforeTime,
 *   +0x28 notAfterTime. */
typedef struct _LWK_CI_POLICY_INFO {
    uint32_t StructureSize;
    int32_t VerificationStatus;
    uint32_t Flags;
    uint32_t Padding;
    uint64_t CertChainInfo;
    uint64_t RevocationTime;
    uint64_t NotBeforeTime;
    uint64_t NotAfterTime;
} LWK_CI_POLICY_INFO;

_Static_assert(sizeof(LWK_CI_POLICY_INFO) == 48,
               "ci policy_info must match Windows PolicyInfo layout");

/* Windows CertChainInfoHeader / CertChainMember subset (see ci.h). */
typedef struct _LWK_CI_ASN1_BLOB_PTR {
    int32_t Size;
    uint32_t Padding;
    uint64_t Data;
} LWK_CI_ASN1_BLOB_PTR;

typedef struct _LWK_CI_CERTIFICATE_PARTY_NAME {
    uint64_t Name;
    int16_t NameLen;
    int16_t Unknown;
    uint32_t Padding;
} LWK_CI_CERTIFICATE_PARTY_NAME;

typedef struct _LWK_CI_CERT_CHAIN_MEMBER {
    uint32_t DigestIdentifier;
    uint32_t DigestSize;
    uint8_t DigestBuffer[64];
    LWK_CI_CERTIFICATE_PARTY_NAME SubjectName;
    LWK_CI_CERTIFICATE_PARTY_NAME IssuerName;
    LWK_CI_ASN1_BLOB_PTR Certificate;
} LWK_CI_CERT_CHAIN_MEMBER;

typedef struct _LWK_CI_CERT_CHAIN_HEADER {
    int32_t BufferSize;
    uint32_t Padding0;
    uint64_t PublicKeys;
    uint32_t NumberOfPublicKeys;
    uint32_t Padding1;
    uint64_t Ekus;
    uint32_t NumberOfEkus;
    uint32_t Padding2;
    uint64_t CertChainMembers;
    uint32_t NumberOfCertChainMembers;
    uint32_t Unknown;
    LWK_CI_ASN1_BLOB_PTR VariousAuthenticodeAttributes;
} LWK_CI_CERT_CHAIN_HEADER;

_Static_assert(sizeof(LWK_CI_CERT_CHAIN_HEADER) == 0x48,
               "CertChainInfoHeader layout mismatch");
_Static_assert(sizeof(LWK_CI_CERT_CHAIN_MEMBER) == 0x78,
               "CertChainMember layout mismatch");

#define LWK_CI_CERT_CHAIN_BUFFER_SIZE 0x2000u
#define LWK_CI_CALG_SHA256 0x800Cu
/* MINCRYPT_POLICY_INFO.PolicyBits category for a chain anchored in a root
 * accepted by the modeled Windows root program (observed on Windows 10:
 * nontrivial trusted-root policy bits for signed kernel/system images). */
#define LWK_CI_POLICY_BIT_TRUSTED_ROOT 0x2u

/* Install/clear an explicit Authenticode PKCS#7 SignedData DER blob for
 * tests and diagnostics.  It is parsed immediately with OpenSSL and used as
 * a modeled certificate chain only for signature_valid files whose image has
 * no usable PE certificate table (a real PE certificate table takes
 * precedence).  Pass NULL/0 to clear.  Returns 0 when parsed/stored and -1
 * when the blob is not a usable SignedData with certificates. */
int lwk_ci_set_authenticode_pkcs7(const void* pkcs7_der, size_t size);

__attribute__((ms_abi))
NTSTATUS CiCheckSignedFile(
    const void* digest,
    uint32_t digest_size,
    uint32_t digest_identifier,
    const void* win_certificate,
    uint32_t certificate_size,
    void* policy_info,
    uint64_t signing_time,
    void* timestamp_policy_info);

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
