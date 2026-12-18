#include "nt/ci_stubs.h"
#include "nt/fs_core.h"
#include "nt/guest_ptr.h"
#include "nt/runtime_trace.h"
#include "nt/runtime_event_trace.h"
#include "nt/stub_override.h"
#include "driver/log.h"
#include <inttypes.h>
#include <openssl/evp.h>
#include <stdlib.h>
#include <string.h>

_Static_assert(sizeof(LWK_CI_POLICY_INFO) == 40,
               "ci policy_info must match Kernemul layout");

static void ci_write_optional(void* guest, const void* src, size_t size) {
    if (guest && size)
        (void)guest_ptr_write((uint64_t)(uintptr_t)guest, src, size);
}

static void ci_write_policy_info(void* guest) {
    if (!guest) return;
    LWK_CI_POLICY_INFO info;
    memset(&info, 0, sizeof(info));
    info.StructureSize = sizeof(info);
    ci_write_optional(guest, &info, sizeof(info));
}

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
    uint32_t* signer_digest_size)
{
    runtime_trace_stub_call("CiCheckSignedFile");
    runtime_trace_event("CI_CheckSignedFile",
        (uintptr_t)digest, (uintptr_t)digest_size,
        (uintptr_t)win_certificate, (uintptr_t)certificate_size,
        (uintptr_t)policy_info, (uintptr_t)signing_time, NULL);

    ci_write_policy_info(policy_info);
    if (signer_digest_size) {
        uint32_t zero = 0;
        ci_write_optional(signer_digest_size, &zero, sizeof(zero));
    }
    (void)digest;
    (void)digest_identifier;
    (void)signer_digest;

    /* Kernemul ci.cpp: no catalogue or certificate store is loaded. */
    LOG_WARN("[CI] CiCheckSignedFile digest=%p/%u id=%u cert=%p/%u -> "
             "STATUS_INVALID_IMAGE_HASH",
             digest, digest_size, digest_identifier,
             win_certificate, certificate_size);
    return lwk_stub_override_status("CiCheckSignedFile",
                                    STATUS_INVALID_IMAGE_HASH);
}

__attribute__((ms_abi))
void CiFreePolicyInfo(void* policy_info)
{
    runtime_trace_stub_call("CiFreePolicyInfo");
    runtime_trace_event("CI_FreePolicyInfo",
        (uintptr_t)policy_info, 0, 0, 0, 0, 0, NULL);

    if (!policy_info) return;
    LWK_CI_POLICY_INFO zero;
    memset(&zero, 0, sizeof(zero));
    ci_write_optional(policy_info, &zero, sizeof(zero));
}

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
    void* policy_info)
{
    runtime_trace_stub_call("CiVerifyHashInCatalog");
    runtime_trace_event("CI_VerifyHashInCatalog",
        (uintptr_t)hash, (uintptr_t)hash_size,
        (uintptr_t)hash_algorithm, (uintptr_t)is_reload_catalogs,
        (uintptr_t)catalog_handle, (uintptr_t)policy_info, NULL);

    if (catalog_handle) {
        uint64_t zero = 0;
        ci_write_optional(catalog_handle, &zero, sizeof(zero));
    }
    ci_write_policy_info(policy_info);
    (void)hash;
    (void)secure_process;
    (void)acceptable_policy;
    (void)catalog_name;
    (void)timestamp;

    /* Kernemul ci.cpp: no catalogue is loaded. */
    LOG_WARN("[CI] CiVerifyHashInCatalog size=%u alg=%u -> "
             "STATUS_INVALID_IMAGE_HASH",
             hash_size, hash_algorithm);
    return lwk_stub_override_status("CiVerifyHashInCatalog",
                                    STATUS_INVALID_IMAGE_HASH);
}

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
    uint32_t* digest_identifier)
{
    runtime_trace_stub_call("CiValidateFileObject");
    runtime_trace_event("CI_ValidateFileObject",
        (uintptr_t)file_object, (uintptr_t)unknown1,
        (uintptr_t)unknown2, (uintptr_t)policy_info,
        (uintptr_t)timestamp_policy_info, (uintptr_t)signing_time, NULL);

    ci_write_policy_info(policy_info);
    ci_write_policy_info(timestamp_policy_info);
    if (getenv("LWK_STUB_ARG_DIAG") && *getenv("LWK_STUB_ARG_DIAG"))
        fprintf(stderr,
                "[CI_VALIDATE_ARGS] file_object=%p unknown1=0x%X unknown2=0x%X"
                " policy=%p timestamp_policy=%p signing_time=0x%" PRIX64
                " digest=%p digest_size=%p(%u) digest_identifier=%p(%u)\n",
                file_object, unknown1, unknown2, policy_info,
                timestamp_policy_info, signing_time, digest, (void*)digest_size,
                digest_size ? *digest_size : 0, (void*)digest_identifier,
                digest_identifier ? *digest_identifier : 0);
    const int signature_valid =
        lwk_fs_object_signature_valid(file_object);
    if (signature_valid && digest && digest_size) {
        LWK_FILE_OPEN* open = lwk_fs_open_from_object(file_object);
        uint64_t size = open ? lwk_fs_node_size(open->node) : 0;
        uint8_t* bytes = size ? (uint8_t*)malloc((size_t)size) : NULL;
        size_t actual = 0;
        uint8_t hash[32];
        unsigned hash_size = 0;
        int have_hash = 0;
        if (bytes &&
            NT_SUCCESS(lwk_fs_read(open, 0, bytes, (size_t)size, &actual)) &&
            EVP_Digest(bytes, actual, hash, &hash_size, EVP_sha256(),
                       NULL) == 1) {
            if (*digest_size >= hash_size)
                ci_write_optional(digest, hash, hash_size);
            have_hash = 1;
        }
        free(bytes);
        if (have_hash) {
            ci_write_optional(digest_size, &hash_size, sizeof(hash_size));
            if (digest_identifier)
                ci_write_optional(digest_identifier, &hash_size,
                                  sizeof(hash_size));
        }
    } else if (digest_size) {
        uint32_t zero = 0;
        ci_write_optional(digest_size, &zero, sizeof(zero));
    }
    if (digest_identifier && !signature_valid) {
        uint32_t zero = 0;
        ci_write_optional(digest_identifier, &zero, sizeof(zero));
    }
    (void)unknown1;
    (void)unknown2;
    (void)signing_time;
    (void)digest;

    if (signature_valid) {
        LOG_INFO("[CI] CiValidateFileObject file_object=%p signature=valid"
                 " -> STATUS_SUCCESS\n", file_object);
        return lwk_stub_override_status("CiValidateFileObject",
                                        STATUS_SUCCESS);
    }

    LOG_WARN("[CI] CiValidateFileObject file_object=%p -> "
             "STATUS_INVALID_IMAGE_HASH",
             file_object);
    return lwk_stub_override_status("CiValidateFileObject",
                                    STATUS_INVALID_IMAGE_HASH);
}
