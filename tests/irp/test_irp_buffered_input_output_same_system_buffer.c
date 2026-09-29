#include "nt/ntdef.h"
#include "driver/irp.h"
#include "driver/log.h"

int main() {
    log_set_level(LOG_LEVEL_WARN);

    char input[] = "check";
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

    int failures = 0;

    void* low_in = NULL;
    void* low_out = NULL;
    if (irp_get_device_control_info(irp, NULL, &low_in, NULL,
                                    &low_out, NULL) != STATUS_SUCCESS) {
        LOG_ERROR("FAIL: could not query private IOCTL state");
        failures++;
    }

    if (low_in != low_out) {
        LOG_ERROR("FAIL: LowInputBuffer=%p != LowOutputBuffer=%p", low_in, low_out);
        failures++;
    }

    if (irp->AssociatedIrp.SystemBuffer != low_in) {
        LOG_ERROR("FAIL: SystemBuffer=%p != LowInputBuffer=%p", irp->AssociatedIrp.SystemBuffer, low_in);
        failures++;
    }

    if (irp->UserBuffer != NULL) {
        LOG_ERROR("FAIL: UserBuffer is not NULL for METHOD_BUFFERED");
        failures++;
    }

    irp_free(irp);

    if (failures == 0) {
        LOG_INFO("PASS: test_irp_buffered_input_output_same_system_buffer");
        return 0;
    }
    LOG_ERROR("FAIL: %d failures", failures);
    return 1;
}
