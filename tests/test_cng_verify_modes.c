#include "nt/cng_stubs.h"
#include <stdio.h>

int main(void) {
    unsigned char hash[32] = {0};
    unsigned char signature[64] = {0};
    int failures = 0;
    NTSTATUS status;

    lwk_cng_reset_verify_mode();
    status = BCryptVerifySignature((void*)1, NULL, hash, sizeof(hash),
                                   signature, sizeof(signature), 0);
    if (status != (NTSTATUS)STATUS_NOT_SUPPORTED) failures++;

    lwk_cng_set_verify_mode(LWK_CNG_VERIFY_VALID, STATUS_SUCCESS);
    status = BCryptVerifySignature((void*)1, NULL, hash, sizeof(hash),
                                   signature, sizeof(signature), 0);
    if (status != (NTSTATUS)STATUS_NOT_SUPPORTED) failures++;

    lwk_cng_set_verify_mode(LWK_CNG_VERIFY_INVALID, STATUS_UNSUCCESSFUL);
    status = BCryptVerifySignature((void*)1, NULL, hash, sizeof(hash),
                                   signature, sizeof(signature), 0);
    if (status != (NTSTATUS)STATUS_UNSUCCESSFUL) failures++;

    lwk_cng_set_verify_mode(LWK_CNG_VERIFY_CONFIGURED, STATUS_ACCESS_DENIED);
    status = BCryptVerifySignature((void*)1, NULL, hash, sizeof(hash),
                                   signature, sizeof(signature), 0);
    if (status != (NTSTATUS)STATUS_ACCESS_DENIED) failures++;

    if (failures) {
        printf("FAIL: %d failure(s)\n", failures);
        return 1;
    }
    printf("PASS\n");
    return 0;
}
