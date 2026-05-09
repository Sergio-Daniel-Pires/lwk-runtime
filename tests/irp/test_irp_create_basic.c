#include "nt/ntdef.h"
#include "driver/irp.h"
#include "driver/log.h"
#include <string.h>

int main() {
    log_set_level(LOG_LEVEL_WARN);

    PIRP irp = irp_create();
    if (!irp) {
        LOG_ERROR("FAIL: irp_create returned NULL");
        return 1;
    }

    int failures = 0;

    if (irp->Type != 6) { LOG_ERROR("FAIL: Type=%d expected 6", irp->Type); failures++; }
    if (irp->IoStatus.Status != STATUS_SUCCESS) { LOG_ERROR("FAIL: IoStatus.Status=0x%08X", irp->IoStatus.Status); failures++; }
    if (irp->IoStatus.Information != 0) { LOG_ERROR("FAIL: IoStatus.Information=%lu", (unsigned long)irp->IoStatus.Information); failures++; }
    if (irp->StackCount != 1) { LOG_ERROR("FAIL: StackCount=%d", irp->StackCount); failures++; }
    if (!irp->Tail.Overlay.CurrentStackLocation) { LOG_ERROR("FAIL: CurrentStackLocation is NULL"); failures++; }
    if (irp->AssociatedIrp.SystemBuffer != NULL) { LOG_ERROR("FAIL: SystemBuffer is not NULL"); failures++; }
    if (irp->UserBuffer != NULL) { LOG_ERROR("FAIL: UserBuffer is not NULL"); failures++; }
    if (irp->RuntimeContext != NULL) { LOG_ERROR("FAIL: RuntimeContext is not NULL"); failures++; }

    irp_free(irp);

    if (failures == 0) {
        LOG_INFO("PASS: test_irp_create_basic");
        return 0;
    }
    LOG_ERROR("FAIL: %d failures", failures);
    return 1;
}
