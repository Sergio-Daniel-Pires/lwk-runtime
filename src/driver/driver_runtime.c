#include "driver/driver_runtime.h"
#include "driver/dispatch.h"
#include "driver/device.h"
#include "driver/irp.h"
#include "driver/log.h"
#include "nt/ioctl_decode.h"
#include "pe/import_audit.h"
#include "pe/pe_delay_import.h"
#include <string.h>

NTSTATUS driver_runtime_load(DRIVER_RUNTIME* Runtime, const char* DriverPath) {
    if (!Runtime || !DriverPath) {
        return STATUS_INVALID_PARAMETER;
    }

    memset(Runtime, 0, sizeof(*Runtime));

    LOG_DEBUG("Loading driver: %s", DriverPath);

    Runtime->Image = pe_load(DriverPath);
    if (!Runtime->Image.base_address) {
        LOG_ERROR("pe_load failed for: %s", DriverPath);
        return STATUS_UNSUCCESSFUL;
    }

    LOG_DEBUG("Image loaded at %p, entry %p, size %zu",
             Runtime->Image.base_address,
             Runtime->Image.entry_point,
             Runtime->Image.image_size);

    if (pe_apply_relocations(&Runtime->Image) != 0) {
        LOG_ERROR("pe_apply_relocations failed");
        return STATUS_UNSUCCESSFUL;
    }

    PE_IMPORT_AUDIT_REPORT report;
    if (pe_resolve_imports_ex(&Runtime->Image, &report, 0) != 0) {
        if (log_dev_enabled()) import_audit_print(&report);
        LOG_ERROR("pe_resolve_imports failed");
        return STATUS_UNSUCCESSFUL;
    }
    if (log_dev_enabled()) import_audit_print(&report);

    PE_IMPORT_AUDIT_REPORT delay_report;
    if (pe_resolve_delay_imports_ex(&Runtime->Image, &delay_report) != 0) {
        if (log_dev_enabled()) import_audit_print(&delay_report);
        LOG_ERROR("pe_resolve_delay_imports failed");
        return STATUS_UNSUCCESSFUL;
    }
    if (log_dev_enabled()) import_audit_print(&delay_report);

    dispatch_initialize(&Runtime->DriverObject);

    Runtime->DriverObject.DriverStart = Runtime->Image.base_address;
    Runtime->DriverObject.DriverSize = (ULONG)Runtime->Image.image_size;

    static wchar_t registry_path_buf[] =
        L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\CompatRuntime";

    UNICODE_STRING registry_path = {
        .Length = sizeof(registry_path_buf) - sizeof(wchar_t),
        .MaximumLength = sizeof(registry_path_buf),
        .Buffer = registry_path_buf
    };

    PDRIVER_INITIALIZE driver_entry =
        (PDRIVER_INITIALIZE)Runtime->Image.entry_point;

    NTSTATUS result = driver_entry(&Runtime->DriverObject, &registry_path);

    if (!NT_SUCCESS(result)) {
        LOG_ERROR("DriverEntry returned 0x%08X", result);
        return result;
    }

    if (!Runtime->DriverObject.DeviceObject) {
        LOG_ERROR("Driver did not create a DeviceObject");
        return STATUS_UNSUCCESSFUL;
    }

    if (!Runtime->DriverObject.MajorFunction[IRP_MJ_DEVICE_CONTROL]) {
        LOG_ERROR("Driver did not register IRP_MJ_DEVICE_CONTROL handler");
        return STATUS_UNSUCCESSFUL;
    }

    Runtime->DeviceObject = Runtime->DriverObject.DeviceObject;
    Runtime->Loaded = 1;

    LOG_DEBUG("Driver loaded: DeviceObject=%p, DEVICE_CONTROL handler=%p",
             Runtime->DeviceObject,
             Runtime->DriverObject.MajorFunction[IRP_MJ_DEVICE_CONTROL]);

    return STATUS_SUCCESS;
}

NTSTATUS driver_runtime_device_io_control(
    DRIVER_RUNTIME* Runtime,
    ULONG IoControlCode,
    void* InputBuffer,
    ULONG InputBufferLength,
    void* OutputBuffer,
    ULONG OutputBufferLength,
    ULONG* BytesReturned
) {
    if (!Runtime || !Runtime->Loaded || !Runtime->DeviceObject) {
        return STATUS_INVALID_PARAMETER;
    }

    LOG_INFO("IOCTL 0x%08X (method=%s, input=%lu, output=%lu)",
             IoControlCode,
             ioctl_method_to_string(IOCTL_METHOD(IoControlCode)),
             (unsigned long)InputBufferLength,
             (unsigned long)OutputBufferLength);

    PIRP irp = irp_create_device_control(
        IoControlCode,
        InputBuffer,
        InputBufferLength,
        OutputBuffer,
        OutputBufferLength
    );

    if (!irp) {
        LOG_ERROR("irp_create_device_control failed");
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    NTSTATUS dispatch_status = dispatch_irp(
        &Runtime->DriverObject,
        Runtime->DeviceObject,
        IRP_MJ_DEVICE_CONTROL,
        irp
    );

    NTSTATUS io_status = irp->IoStatus.Status;
    ULONG information = (ULONG)irp->IoStatus.Information;

    if (BytesReturned) {
        *BytesReturned = information;
    }

    LOG_INFO("  dispatch: 0x%08X, io: 0x%08X, bytes: %lu",
             dispatch_status, io_status, (unsigned long)information);

    irp_free(irp);

    return io_status;
}

void driver_runtime_unload(DRIVER_RUNTIME* Runtime) {
    if (!Runtime || !Runtime->Loaded) {
        return;
    }

    LOG_INFO("Unloading driver %p", Runtime->Image.base_address);

    if (Runtime->DriverObject.DriverUnload) {
        Runtime->DriverObject.DriverUnload(&Runtime->DriverObject);
    }

    Runtime->Loaded = 0;
    Runtime->DeviceObject = NULL;
}

void driver_runtime_print_info(DRIVER_RUNTIME* Runtime) {
    if (!Runtime) {
        LOG_INFO("DRIVER_RUNTIME: NULL");
        return;
    }

    LOG_INFO("=== DRIVER_RUNTIME ===");
    LOG_INFO("  Loaded: %d", Runtime->Loaded);
    LOG_INFO("  Image base: %p", Runtime->Image.base_address);
    LOG_INFO("  Image size: %zu", Runtime->Image.image_size);
    LOG_INFO("  Entry point: %p", Runtime->Image.entry_point);
    LOG_INFO("  DeviceObject: %p", Runtime->DeviceObject);

    if (Runtime->Loaded) {
        dispatch_print_table(&Runtime->DriverObject);
        device_print_all();
    }
}
