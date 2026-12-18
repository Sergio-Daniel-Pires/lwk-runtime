#include "nt/ci_stubs.h"
#include "pe/import_registry.h"
#include "nt/stub_override.h"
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

    if (failures) {
        printf("FAIL: %d failure(s)\n", failures);
        return 1;
    }
    printf("PASS\n");
    return 0;
}
