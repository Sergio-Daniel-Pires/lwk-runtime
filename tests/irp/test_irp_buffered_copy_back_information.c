#include "nt/ntdef.h"
#include "driver/irp.h"
#include "driver/log.h"
#include <string.h>

int main() {
    log_set_level(LOG_LEVEL_WARN);

    char input[] = "data";
    char output[32] = {0};

    PIRP irp = irp_create_device_control(
        0x9C402408,
        input, sizeof(input),
        output, sizeof(output)
    );

    if (!irp) {
        LOG_ERROR("FAIL: irp_create_device_control returned NULL");
        return 1;
    }

    // Simulate driver writing exactly N bytes
    const char* response = "PONG";
    size_t N = strlen(response) + 1;  // 5 bytes including null
    memset(irp->AssociatedIrp.SystemBuffer, 0, sizeof(output));
    memcpy(irp->AssociatedIrp.SystemBuffer, response, N);

    irp->IoStatus.Status = STATUS_SUCCESS;
    irp->IoStatus.Information = N;

    irp_free(irp);

    int failures = 0;

    // Only N bytes should be visible in output
    if (memcmp(output, response, N) != 0) {
        LOG_ERROR("FAIL: first %zu bytes do not match driver response", N);
        failures++;
    }

    // Bytes beyond N should still be zero (original output buffer content)
    for (size_t i = N; i < sizeof(output); i++) {
        if (output[i] != 0) {
            LOG_ERROR("FAIL: byte at offset %zu is 0x%02X, expected 0 (beyond Information)", i, output[i]);
            failures++;
            break;
        }
    }

    if (failures == 0) {
        LOG_INFO("PASS: test_irp_buffered_copy_back_information");
        return 0;
    }
    LOG_ERROR("FAIL: %d failures", failures);
    return 1;
}
