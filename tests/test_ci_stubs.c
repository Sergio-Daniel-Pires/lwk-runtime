#include "nt/ci_stubs.h"
#include "nt/fs_core.h"
#include "nt/nt_file_defs.h"
#include "nt/object_manager.h"
#include "pe/import_registry.h"
#include "nt/stub_override.h"
#include "runtime/address_space.h"
#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    int failures = 0;
    unsigned char digest[32] = {0};
    unsigned char cert[8] = {0};
    LWK_CI_POLICY_INFO policy;
    LWK_CI_POLICY_INFO timestamp_policy;
    uint32_t signer_size = 0xDEADBEEF;

    memset(&policy, 0xCC, sizeof(policy));
    memset(&timestamp_policy, 0xCC, sizeof(timestamp_policy));
    lwk_stub_override_reset();

    NTSTATUS status = CiCheckSignedFile(
        digest, sizeof(digest), 0x800C, cert, sizeof(cert),
        &policy, 0, NULL, &signer_size);
    if (status != STATUS_INVALID_IMAGE_HASH) failures++;
    if (policy.StructureSize != sizeof(policy)) failures++;
    if (policy.VerificationStatus != 0 || policy.ChainInfoSize != 0) failures++;
    if (signer_size != 0) failures++;

    CiFreePolicyInfo(&policy);
    static const LWK_CI_POLICY_INFO zero = {0};
    if (memcmp(&policy, &zero, sizeof(policy)) != 0) failures++;

    uint64_t handle = 0xDEADBEEF;
    memset(&policy, 0xCC, sizeof(policy));
    status = CiVerifyHashInCatalog(digest, sizeof(digest), 0x800C, 0, 0, 0,
                                   &handle, NULL, 0, &policy);
    if (status != STATUS_INVALID_IMAGE_HASH) failures++;
    if (handle != 0) failures++;
    if (policy.StructureSize != sizeof(policy)) failures++;
    if (policy.VerificationStatus != 0) failures++;

    uint32_t digest_size = 0xDEADBEEF;
    uint32_t digest_identifier = 0xDEADBEEF;
    memset(&policy, 0xCC, sizeof(policy));
    memset(&timestamp_policy, 0xCC, sizeof(timestamp_policy));
    status = CiValidateFileObject(NULL, 0, 0, &policy, &timestamp_policy, 0,
                                  digest, &digest_size, &digest_identifier);
    if (status != STATUS_INVALID_IMAGE_HASH) failures++;
    if (policy.StructureSize != sizeof(policy)) failures++;
    if (timestamp_policy.StructureSize != sizeof(timestamp_policy)) failures++;
    if (digest_size != 0 || digest_identifier != 0) failures++;

    const IMPORT_REGISTRY_ENTRY* e =
        import_registry_lookup("ci.dll", "CiCheckSignedFile");
    if (!e || !e->Address || e->Kind != IMPORT_STUB_IMPLEMENTED) failures++;
    if (!import_registry_has_module("ci.dll")) failures++;

    /* A file whose modeled Authenticode signature validates is accepted and
     * yields the SHA-256 digest outputs expected by modeled callers. */
    setenv("LWK_ADDRESS_MODE", "hybrid", 1);
    lwk_address_space_reset();
    lwk_object_manager_init();
    lwk_fs_reset();
    static const uint8_t signed_image[] = "RIOTTEST-SIGNED-IMAGE";
    status = lwk_fs_register_image_utf8(
        "\\SystemRoot\\System32\\vgc.exe", signed_image,
        sizeof(signed_image) - 1);
    if (status != STATUS_SUCCESS) failures++;
    status = lwk_fs_set_signature_valid_utf8(
        "\\SystemRoot\\System32\\vgc.exe", 1);
    if (status != STATUS_SUCCESS) failures++;
    LWK_NT_PATH path;
    if (lwk_nt_path_from_utf8("\\SystemRoot\\System32\\vgc.exe",
                              &path) != STATUS_SUCCESS)
        failures++;
    LWK_RESOLVED_PATH resolved;
    memset(&resolved, 0, sizeof(resolved));
    if (lwk_nt_path_resolve(&path, NULL, 0, &resolved) != STATUS_SUCCESS)
        failures++;
    lwk_nt_path_free(&path);
    LWK_FS_OPEN_REQUEST request;
    memset(&request, 0, sizeof(request));
    request.path = &resolved;
    request.desired_access = LWK_GENERIC_READ;
    request.share_access = LWK_FILE_SHARE_READ;
    request.disposition = LWK_DISP_OPEN;
    request.case_insensitive = 1;
    LWK_FS_OPEN_RESULT result;
    memset(&result, 0, sizeof(result));
    status = lwk_fs_open(&request, &result);
    lwk_nt_resolved_free(&resolved);
    if (status != STATUS_SUCCESS || !result.open ||
        !result.open->guest_object_va)
        failures++;

    uint8_t digest_out[64];
    memset(digest_out, 0xA5, sizeof(digest_out));
    memset(&policy, 0xCC, sizeof(policy));
    memset(&timestamp_policy, 0xCC, sizeof(timestamp_policy));
    uint32_t signed_digest_size = 64;
    uint32_t signed_digest_identifier = 0;
    status = CiValidateFileObject(
        (void*)(uintptr_t)(result.open ? result.open->guest_object_va : 0),
        0x20, 0, &policy, &timestamp_policy, 0, digest_out,
        &signed_digest_size, &signed_digest_identifier);
    if (status != STATUS_SUCCESS) failures++;
    if (signed_digest_size != 32 || signed_digest_identifier != 32) failures++;
    unsigned expected_size = 0;
    uint8_t expected_digest[32];
    EVP_Digest(signed_image, sizeof(signed_image) - 1, expected_digest,
               &expected_size, EVP_sha256(), NULL);
    if (expected_size != 32 ||
        memcmp(digest_out, expected_digest, 32) != 0)
        failures++;
    if (policy.StructureSize != sizeof(policy) ||
        timestamp_policy.StructureSize != sizeof(timestamp_policy))
        failures++;

    /* Same file without the modeled valid signature remains rejected. */
    status = lwk_fs_set_signature_valid_utf8(
        "\\SystemRoot\\System32\\vgc.exe", 0);
    if (status != STATUS_SUCCESS) failures++;
    memset(digest_out, 0xA5, sizeof(digest_out));
    signed_digest_size = 64;
    signed_digest_identifier = 0xDEADBEEF;
    status = CiValidateFileObject(
        (void*)(uintptr_t)(result.open ? result.open->guest_object_va : 0),
        0x20, 0, &policy, &timestamp_policy, 0, digest_out,
        &signed_digest_size, &signed_digest_identifier);
    if (status != STATUS_INVALID_IMAGE_HASH) failures++;
    if (signed_digest_size != 0 || signed_digest_identifier != 0) failures++;
    if (lwk_fs_set_signature_valid_utf8("\\missing.sys", 1) !=
        STATUS_OBJECT_NAME_NOT_FOUND)
        failures++;
    if (result.open) {
        lwk_fs_close(result.open);
        lwk_fs_release(result.open);
    }
    lwk_fs_reset();

    if (failures) {
        printf("FAIL: %d failure(s)\n", failures);
        return 1;
    }
    printf("PASS\n");
    return 0;
}
