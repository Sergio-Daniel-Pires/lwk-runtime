#include "nt/ntdef.h"
#include "driver/irp.h"
#include "driver/log.h"
#include <stdint.h>
#include <string.h>

static int check(int condition, const char* message) {
    if (!condition) {
        LOG_ERROR("FAIL: %s", message);
        return 1;
    }
    return 0;
}

int main(void) {
    log_set_level(LOG_LEVEL_WARN);
    int failures = 0;

    unsigned char input[64];
    for (size_t i = 0; i < sizeof(input); i++) input[i] = (unsigned char)(0xA0u + i);
    unsigned char input_original[64];
    memcpy(input_original, input, sizeof(input));

    unsigned char output[32];
    memset(output, 0xCC, sizeof(output));

    PIRP irp = irp_create_device_control(0x9C402408, input, (ULONG)sizeof(input),
                                         output, (ULONG)sizeof(output));
    failures += check(irp != NULL, "create input(64)>output(32) failed");
    if (irp) {
        unsigned char response[4] = {0x41, 0x00, 0x42, 0xFF};
        memset(irp->AssociatedIrp.SystemBuffer, 0xEE, sizeof(input));
        memcpy(irp->AssociatedIrp.SystemBuffer, response, sizeof(response));

        failures += check(irp_complete_ex(irp, STATUS_SUCCESS, 4) == STATUS_SUCCESS,
                          "complete_ex should record immediate completion");
        failures += check(irp_is_completed(irp), "completion indicator should be set");
        failures += check(!irp_is_finalized(irp), "complete_ex must not finalize/copy");
        failures += check(output[0] == 0xCC, "complete_ex copied output before finalize");

        failures += check(irp_finalize(irp) == STATUS_SUCCESS, "finalize should succeed");
        failures += check(irp_is_finalized(irp), "finalized indicator should be set");
        failures += check(!irp_has_completion_violation(irp), "valid completion flagged violation");
        for (size_t i = 0; i < sizeof(response); i++)
            failures += check(output[i] == response[i], "response byte mismatch");
        for (size_t i = sizeof(response); i < sizeof(output); i++)
            failures += check(output[i] == 0xCC, "sentinel byte beyond Information was modified");
        failures += check(memcmp(input, input_original, sizeof(input)) == 0,
                          "original input buffer modified");

        failures += check(irp_complete_request(irp, irp_get_request_id(irp),
                                               STATUS_ACCESS_DENIED, 8) == STATUS_UNSUCCESSFUL,
                          "duplicate completion was accepted");
        failures += check(irp_get_duplicate_completion_count(irp) == 1,
                          "duplicate completion count mismatch");
        failures += check(irp_get_completion_status(irp) == STATUS_SUCCESS,
                          "duplicate completion overwrote recorded status");
        failures += check(irp_finalize(irp) == STATUS_SUCCESS,
                          "second finalize must not fail or re-copy first valid payload");
        failures += check(output[0] == response[0], "duplicate completion changed output");
        failures += check(irp_free_request(irp, irp_get_request_id(irp)) == STATUS_SUCCESS,
                          "free_request failed");
    }

    unsigned char out_big[32];
    memset(out_big, 0xDD, sizeof(out_big));
    unsigned char in_small[8] = {1,2,3,4,5,6,7,8};
    PIRP irp2 = irp_create_device_control(0x9C402408, in_small, sizeof(in_small),
                                          out_big, sizeof(out_big));
    failures += check(irp2 != NULL, "create oversized completion IRP failed");
    if (irp2) {
        memset(irp2->AssociatedIrp.SystemBuffer, 0xEE, sizeof(out_big));
        failures += check(irp_complete_ex(irp2, STATUS_SUCCESS, 33) == STATUS_SUCCESS,
                          "record oversized completion failed");
        failures += check(irp_finalize(irp2) == STATUS_BUFFER_TOO_SMALL,
                          "oversized completion must fail finalize");
        failures += check(irp_has_completion_violation(irp2),
                          "oversized completion must set violation");
        for (size_t i = 0; i < sizeof(out_big); i++)
            failures += check(out_big[i] == 0xDD, "oversized completion copied output");
        failures += check(irp_finalize(irp2) == STATUS_BUFFER_TOO_SMALL,
                          "oversized completion should remain failed on repeat finalize");
        irp_free(irp2);
    }

    unsigned char out64[16];
    memset(out64, 0xAA, sizeof(out64));
    PIRP irp3 = irp_create_device_control(0x9C402408, in_small, sizeof(in_small),
                                          out64, sizeof(out64));
    failures += check(irp3 != NULL, "create 64-bit Information IRP failed");
    if (irp3) {
        failures += check(irp_complete_ex(irp3, STATUS_SUCCESS,
                                          (uint64_t)UINT32_MAX + 1u) == STATUS_SUCCESS,
                          "record wide completion failed");
        failures += check(irp_get_completion_information(irp3) == (uint64_t)UINT32_MAX + 1u,
                          "completion Information width was truncated");
        failures += check(irp_finalize(irp3) == STATUS_BUFFER_TOO_SMALL,
                          "wide completion must fail finalize");
        for (size_t i = 0; i < sizeof(out64); i++)
            failures += check(out64[i] == 0xAA, "wide completion copied output");
        irp_free(irp3);
    }

    failures += check(irp_create_device_control(0x9C402408, NULL, 4,
                                                out64, sizeof(out64)) == NULL,
                      "NULL input with nonzero length must be rejected");
    failures += check(irp_create_device_control(0x9C402408, in_small, sizeof(in_small),
                                                NULL, 4) == NULL,
                      "NULL output with nonzero length must be rejected");

    unsigned char guard[8];
    memset(guard, 0x5A, sizeof(guard));
    PIRP irp4 = irp_create_device_control(0x9C402408, in_small, sizeof(in_small),
                                          guard, sizeof(guard));
    failures += check(irp4 != NULL, "create destructor no-copy IRP failed");
    if (irp4) {
        memset(irp4->AssociatedIrp.SystemBuffer, 0x77, sizeof(guard));
        uint64_t id = irp_get_request_id(irp4);
        failures += check(id != 0, "request id should be nonzero");
        irp_free(irp4); /* destructor must not copy to caller output */
        for (size_t i = 0; i < sizeof(guard); i++)
            failures += check(guard[i] == 0x5A, "destructor copied output");
    }

    if (failures) {
        LOG_ERROR("FAIL: test_irp_buffer_sentinel failures=%d", failures);
        return 1;
    }
    LOG_INFO("PASS: test_irp_buffer_sentinel");
    return 0;
}
