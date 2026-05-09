#include "nt/ntdef.h"
#include "driver/dispatch.h"
#include "driver/irp.h"
#include "driver/log.h"

int main() {
    log_set_level(LOG_LEVEL_WARN);

    DRIVER_OBJECT drv = {0};
    dispatch_initialize(&drv);

    DEVICE_OBJECT dev_obj = {0};
    dev_obj.DriverObject = &drv;

    PIRP irp = irp_create();

    NTSTATUS st = dispatch_irp(&drv, &dev_obj, IRP_MJ_DEVICE_CONTROL, irp);

    int failures = 0;

    if (st != (NTSTATUS)STATUS_NOT_IMPLEMENTED) {
        LOG_ERROR("FAIL: expected 0x%08X, got 0x%08X", (NTSTATUS)STATUS_NOT_IMPLEMENTED, st);
        failures++;
    }
    if (irp->IoStatus.Status != (NTSTATUS)STATUS_NOT_IMPLEMENTED) {
        LOG_ERROR("FAIL: IoStatus.Status=0x%08X", irp->IoStatus.Status);
        failures++;
    }
    if (irp->IoStatus.Information != 0) {
        LOG_ERROR("FAIL: IoStatus.Information=%lu", (unsigned long)irp->IoStatus.Information);
        failures++;
    }

    irp_free(irp);

    if (failures == 0) {
        LOG_INFO("PASS: test_dispatch_missing_handler");
        return 0;
    }
    LOG_ERROR("FAIL: %d failures", failures);
    return 1;
}
