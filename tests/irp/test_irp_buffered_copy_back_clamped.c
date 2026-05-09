#include "nt/ntdef.h"
#include "driver/irp.h"
#include "driver/log.h"
#include <string.h>

int main() {
    log_set_level(LOG_LEVEL_WARN);

    char input[] = "test";
    char output[64] = {0};

    PIRP irp = irp_create_device_control(
        0x9C402408,
        input, sizeof(input),
        output, sizeof(output)
    );

    if (!irp) {
        LOG_ERROR("FAIL: irp_create_device_control returned NULL");
        return 1;
    }

    const char* response = "abcdefghijklmnop";
    size_t response_len = strlen(response) + 1;

    // Driver claims it wrote more than the buffer
    irp->IoStatus.Information = sizeof(output) + 100;
    memset(irp->AssociatedIrp.SystemBuffer, 0, sizeof(output));
    memcpy(irp->AssociatedIrp.SystemBuffer, response, response_len);

    irp_free(irp);

    int failures = 0;

    // Copy should be clamped to OutputBufferLength (sizeof(output) = 64)
    if (memcmp(output, response, response_len) != 0) {
        LOG_ERROR("FAIL: first %zu bytes do not match", response_len);
        failures++;
    }

    if (failures == 0) {
        LOG_INFO("PASS: test_irp_buffered_copy_back_clamped");
        return 0;
    }
    LOG_ERROR("FAIL: %d failures", failures);
    return 1;
}
