#include "nt/ntdef.h"
#include "driver/dispatch.h"
#include "driver/irp.h"
#include "driver/device.h"
#include "driver/log.h"

static NTSTATUS __attribute__((ms_abi)) runtime_handler(PDEVICE_OBJECT dev, PIRP irp) {
    if (irp->Tail.Overlay.CurrentStackLocation->DeviceObject != dev) {
        LOG_ERROR("DeviceObject mismatch in handler");
        return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

int main() {
    log_set_level(LOG_LEVEL_WARN);

    DRIVER_OBJECT drv = {0};
    dispatch_initialize(&drv);

    DEVICE_OBJECT dev_obj = {0};
    dev_obj.DriverObject = &drv;
    drv.DeviceObject = &dev_obj;

    PIRP irp = irp_create();
    dispatch_register(&drv, IRP_MJ_DEVICE_CONTROL, runtime_handler);

    NTSTATUS st = dispatch_irp(&drv, &dev_obj, IRP_MJ_DEVICE_CONTROL, irp);
    irp_free(irp);

    if (st == STATUS_SUCCESS) {
        LOG_INFO("PASS: test_dispatch_sets_stack_device_object");
        return 0;
    }
    LOG_ERROR("FAIL: dispatch returned 0x%08X", st);
    return 1;
}
