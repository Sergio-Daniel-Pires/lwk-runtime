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
    irp->IoStatus.Status = STATUS_SUCCESS;
    irp->IoStatus.Information = sizeof(output) + 100;
    memset(irp->AssociatedIrp.SystemBuffer, 0, sizeof(output));
    memcpy(irp->AssociatedIrp.SystemBuffer, response, response_len);

    irp_complete(irp, STATUS_SUCCESS, (ULONG)irp->IoStatus.Information);
    irp_free(irp);

    int failures = 0;

    // An oversized Information value is a contract violation, not a clamp.
    if (output[0] != 0) {
        LOG_ERROR("FAIL: oversized completion copied output");
        failures++;
    }

    if (failures == 0) {
        LOG_INFO("PASS: test_irp_buffered_copy_back_clamped");
        return 0;
    }
    LOG_ERROR("FAIL: %d failures", failures);
    return 1;
}
