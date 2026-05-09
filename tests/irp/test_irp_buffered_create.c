#include "nt/ntdef.h"
#include "driver/irp.h"
#include "driver/log.h"
#include <string.h>

int main() {
    log_set_level(LOG_LEVEL_WARN);

    char input[] = "hello";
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

    int failures = 0;

    // METHOD_BUFFERED: SystemBuffer must be set
    if (!irp->AssociatedIrp.SystemBuffer) { LOG_ERROR("FAIL: SystemBuffer is NULL"); failures++; }

    // Input must be copied into SystemBuffer
    if (irp->AssociatedIrp.SystemBuffer) {
        if (memcmp(irp->AssociatedIrp.SystemBuffer, input, sizeof(input)) != 0) {
            LOG_ERROR("FAIL: SystemBuffer does not contain input data");
            failures++;
        }
    }

    // METHOD_BUFFERED: UserBuffer must be NULL
    if (irp->UserBuffer != NULL) { LOG_ERROR("FAIL: UserBuffer is not NULL for METHOD_BUFFERED"); failures++; }

    // Stack location fields
    PIO_STACK_LOCATION sp = irp->Tail.Overlay.CurrentStackLocation;
    if (!sp) { LOG_ERROR("FAIL: CurrentStackLocation is NULL"); failures++; }

    if (sp && sp->MajorFunction != IRP_MJ_DEVICE_CONTROL) { LOG_ERROR("FAIL: MajorFunction=%d", sp->MajorFunction); failures++; }
    if (sp && sp->IoControlCode != 0x9C402408) { LOG_ERROR("FAIL: IoControlCode=0x%08X", sp->IoControlCode); failures++; }
    if (sp && sp->InputBufferLength != sizeof(input)) { LOG_ERROR("FAIL: InputBufferLength=%u", sp->InputBufferLength); failures++; }
    if (sp && sp->OutputBufferLength != sizeof(output)) { LOG_ERROR("FAIL: OutputBufferLength=%u", sp->OutputBufferLength); failures++; }

    irp_free(irp);

    if (failures == 0) {
        LOG_INFO("PASS: test_irp_buffered_create");
        return 0;
    }
    LOG_ERROR("FAIL: %d failures", failures);
    return 1;
}
