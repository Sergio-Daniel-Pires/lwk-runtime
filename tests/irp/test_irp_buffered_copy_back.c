#include "nt/ntdef.h"
#include "driver/irp.h"
#include "driver/log.h"
#include <string.h>

int main() {
    log_set_level(LOG_LEVEL_WARN);

    char input[] = "ping";
    char output[256] = {0};

    PIRP irp = irp_create_device_control(
        0x9C402408,
        input, sizeof(input),
        output, sizeof(output)
    );

    if (!irp) {
        LOG_ERROR("FAIL: irp_create_device_control returned NULL");
        return 1;
    }

    // Simulate the driver writing output into SystemBuffer
    const char* response = "pong from driver";
    size_t response_len = strlen(response) + 1;
    memcpy(irp->AssociatedIrp.SystemBuffer, response, response_len);

    irp->IoStatus.Status = STATUS_SUCCESS;
    irp->IoStatus.Information = response_len;

    // irp_free must copy output back to caller's buffer
    irp_free(irp);

    int failures = 0;

    if (memcmp(output, response, response_len) != 0) {
        LOG_ERROR("FAIL: output buffer does not contain driver response");
        LOG_ERROR("  expected: \"%s\"", response);
        LOG_ERROR("  got:      \"%s\"", output);
        failures++;
    }

    if (failures == 0) {
        LOG_INFO("PASS: test_irp_buffered_copy_back");
        return 0;
    }
    LOG_ERROR("FAIL: %d failures", failures);
    return 1;
}
