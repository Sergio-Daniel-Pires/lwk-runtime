#include "nt/ntdef.h"
#include "nt/ioctl_decode.h"
#include "nt/ntstatus_decode.h"
#include "driver/log.h"

void dispatch_initialize(PDRIVER_OBJECT DriverObject) {
    if (!DriverObject) {
        LOG_ERROR("Cannot initialize NULL driver object");
        return;
    }

    LOG_DEBUG("Initializing dispatch table for driver %p", DriverObject);

    for (int i = 0; i < IRP_MJ_MAXIMUM_FUNCTION; i++) {
        DriverObject->MajorFunction[i] = NULL;
    }

    DriverObject->Type = 4;
    DriverObject->Size = (unsigned short)sizeof(DRIVER_OBJECT);
    DriverObject->DeviceObject = NULL;
    DriverObject->Flags = 0;
    DriverObject->DriverUnload = NULL;
}

NTSTATUS dispatch_register(PDRIVER_OBJECT DriverObject,
                          int MajorFunction,
                          PDRIVER_DISPATCH Handler) {
    if (!DriverObject) {
        LOG_ERROR("Cannot register handler for NULL driver object");
        return STATUS_INVALID_PARAMETER;
    }

    if (MajorFunction < 0 || MajorFunction >= IRP_MJ_MAXIMUM_FUNCTION) {
        LOG_ERROR("Invalid major function code: %d", MajorFunction);
        return STATUS_INVALID_PARAMETER;
    }

    LOG_DEBUG("Registering handler %p for major function %d in driver %p",
              Handler, MajorFunction, DriverObject);

    DriverObject->MajorFunction[MajorFunction] = Handler;
    return STATUS_SUCCESS;
}

PDRIVER_DISPATCH dispatch_lookup(PDRIVER_OBJECT DriverObject, int MajorFunction) {
    if (!DriverObject) {
        LOG_ERROR("Cannot lookup handler for NULL driver object");
        return NULL;
    }

    if (MajorFunction < 0 || MajorFunction >= IRP_MJ_MAXIMUM_FUNCTION) {
        LOG_ERROR("Invalid major function code: %d", MajorFunction);
        return NULL;
    }

    return DriverObject->MajorFunction[MajorFunction];
}

NTSTATUS dispatch_irp(PDRIVER_OBJECT DriverObject,
                     PDEVICE_OBJECT DeviceObject,
                     int MajorFunction,
                     PIRP Irp) {
    if (!DriverObject || !Irp) {
        LOG_ERROR("Invalid parameters to dispatch_irp");
        return STATUS_INVALID_PARAMETER;
    }

    LOG_DEBUG("Dispatching IRP %p (MajorFunction: %d) to driver %p",
              Irp, MajorFunction, DriverObject);

    PDRIVER_DISPATCH handler = dispatch_lookup(DriverObject, MajorFunction);
    if (!handler) {
        LOG_WARN("No handler registered for major function %d", MajorFunction);

        if (Irp) {
            Irp->IoStatus.Status = STATUS_NOT_IMPLEMENTED;
            Irp->IoStatus.Information = 0;
        }

        return STATUS_NOT_IMPLEMENTED;
    }

    LOG_INFO("Invoking driver dispatch: MajorFunction=%d Handler=%p", MajorFunction, handler);
    LOG_DEBUG("Calling handler %p for IRP %p", handler, Irp);

    if (Irp->Tail.Overlay.CurrentStackLocation) {
        Irp->Tail.Overlay.CurrentStackLocation->DeviceObject = DeviceObject;
    }

    // Dump stack location for debugging
    if (Irp->Tail.Overlay.CurrentStackLocation) {
        PIO_STACK_LOCATION sp = Irp->Tail.Overlay.CurrentStackLocation;
        if (getenv("LWK_DIAG")) printf("[DBG] CurrentStackLocation = %p\n", (void*)sp);
        if (getenv("LWK_DIAG")) printf("[DBG]   MajorFunction    = %d\n", sp->MajorFunction);
        if (getenv("LWK_DIAG")) printf("[DBG]   OutputBufferLen  = %u (0x%X)\n", sp->OutputBufferLength, sp->OutputBufferLength);
        if (getenv("LWK_DIAG")) printf("[DBG]   InputBufferLen   = %u (0x%X)\n", sp->InputBufferLength, sp->InputBufferLength);
        if (getenv("LWK_DIAG")) printf("[DBG]   IoControlCode    = 0x%08X\n", sp->IoControlCode);
        if (getenv("LWK_DIAG")) printf("[DBG]   IOCTL Method     = %s (%lu)\n",
               ioctl_method_to_string(IOCTL_METHOD(sp->IoControlCode)),
               (unsigned long)IOCTL_METHOD(sp->IoControlCode));
        if (getenv("LWK_DIAG")) printf("[DBG]   IOCTL Function   = 0x%03lX\n",
               (unsigned long)IOCTL_FUNCTION(sp->IoControlCode));
        if (getenv("LWK_DIAG")) printf("[DBG]   IOCTL DeviceType = 0x%04lX\n",
               (unsigned long)IOCTL_DEVICE_TYPE(sp->IoControlCode));
        if (getenv("LWK_DIAG")) printf("[DBG]   IOCTL Access     = %s (%lu)\n",
               ioctl_access_to_string(IOCTL_ACCESS(sp->IoControlCode)),
               (unsigned long)IOCTL_ACCESS(sp->IoControlCode));
        if (getenv("LWK_DIAG")) printf("[DBG]   DeviceObject     = %p\n", (void*)sp->DeviceObject);
        if (getenv("LWK_DIAG")) printf("[DBG]   SystemBuffer     = %p\n", Irp->AssociatedIrp.SystemBuffer);
        if (getenv("LWK_DIAG")) printf("[DBG]   MdlAddress       = %p\n", Irp->MdlAddress);
        fflush(stdout);
    }

    NTSTATUS status = handler(DeviceObject, Irp);

    LOG_DEBUG("Handler returned status: 0x%08X (%s)", status, ntstatus_to_string(status));
    return status;
}

void dispatch_print_table(PDRIVER_OBJECT DriverObject) {
    if (!DriverObject) {
        LOG_ERROR("Cannot print dispatch table for NULL driver object");
        return;
    }

    LOG_INFO("=== Dispatch Table for Driver %p ===", DriverObject);

    int registered_count = 0;
    for (int i = 0; i < IRP_MJ_MAXIMUM_FUNCTION; i++) {
        if (DriverObject->MajorFunction[i] != NULL) {
            LOG_INFO("  IRP_MJ_%02d: %p", i, DriverObject->MajorFunction[i]);
            registered_count++;
        }
    }

    if (registered_count == 0) {
        LOG_INFO("  No dispatch handlers registered");
    } else {
        LOG_INFO("  Total registered handlers: %d", registered_count);
    }
}

NTSTATUS dispatch_set_unload(PDRIVER_OBJECT DriverObject,
                           PDRIVER_UNLOAD UnloadHandler) {
    if (!DriverObject) {
        LOG_ERROR("Cannot set unload handler for NULL driver object");
        return STATUS_INVALID_PARAMETER;
    }

    LOG_DEBUG("Setting unload handler %p for driver %p", UnloadHandler, DriverObject);

    DriverObject->DriverUnload = UnloadHandler;
    return STATUS_SUCCESS;
}

NTSTATUS dispatch_call_unload(PDRIVER_OBJECT DriverObject) {
    if (!DriverObject) {
        LOG_ERROR("Cannot call unload for NULL driver object");
        return STATUS_INVALID_PARAMETER;
    }

    if (!DriverObject->DriverUnload) {
        LOG_DEBUG("No unload handler registered for driver %p", DriverObject);
        return STATUS_SUCCESS;
    }

    LOG_DEBUG("Calling unload handler %p for driver %p",
              DriverObject->DriverUnload, DriverObject);

    DriverObject->DriverUnload(DriverObject);
    return STATUS_SUCCESS;
}
