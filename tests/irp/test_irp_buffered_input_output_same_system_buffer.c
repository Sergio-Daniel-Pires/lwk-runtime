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

    // IOCTL_INFO layout (undocumented internal struct):
    //   +0x00: IoControlCode (ULONG, 4)
    //   +0x04: Method (ULONG, 4)
    //   +0x08: OriginalInputBuffer (void*, 8)
    //   +0x10: InputBufferLength (ULONG, 4)
    //   +0x14: padding (4)
    //   +0x18: OriginalOutputBuffer (void*, 8)
    //   +0x20: OutputBufferLength (ULONG, 4)
    //   +0x24: padding (4)
    //   +0x28: LowInputBuffer (void*, 8)
    //   +0x30: LowOutputBuffer (void*, 8)
    //   +0x38: LowInputAllocSize (size_t, 8)
    //   +0x40: LowOutputAllocSize (size_t, 8)
    char* info = (char*)irp->RuntimeContext;
    void* low_in = *(void**)(info + 0x28);
    void* low_out = *(void**)(info + 0x30);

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
