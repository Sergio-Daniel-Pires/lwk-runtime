#include "nt/ntdef.h"
#include "driver/dispatch.h"
#include "driver/irp.h"
#include "driver/log.h"

static NTSTATUS __attribute__((ms_abi)) runtime_handler(PDEVICE_OBJECT dev, PIRP irp) {
    (void)dev;
    irp->IoStatus.Status = STATUS_SUCCESS;
    irp->IoStatus.Information = 123;
    return STATUS_SUCCESS;
}

int main() {
    log_set_level(LOG_LEVEL_WARN);

    DRIVER_OBJECT drv = {0};
    dispatch_initialize(&drv);

    DEVICE_OBJECT dev_obj = {0};
    dev_obj.DriverObject = &drv;

    PIRP irp = irp_create();
    dispatch_register(&drv, IRP_MJ_DEVICE_CONTROL, runtime_handler);

    NTSTATUS st = dispatch_irp(&drv, &dev_obj, IRP_MJ_DEVICE_CONTROL, irp);

    int failures = 0;

    if (st != STATUS_SUCCESS) {
        LOG_ERROR("FAIL: dispatch returned 0x%08X", st);
        failures++;
    }
    if (irp->IoStatus.Status != STATUS_SUCCESS) {
        LOG_ERROR("FAIL: IoStatus.Status=0x%08X", irp->IoStatus.Status);
        failures++;
    }
    if (irp->IoStatus.Information != 123) {
        LOG_ERROR("FAIL: IoStatus.Information=%lu", (unsigned long)irp->IoStatus.Information);
        failures++;
    }

    irp_free(irp);

    if (failures == 0) {
        LOG_INFO("PASS: test_dispatch_calls_registered_handler");
        return 0;
    }
    LOG_ERROR("FAIL: %d failures", failures);
    return 1;
}
