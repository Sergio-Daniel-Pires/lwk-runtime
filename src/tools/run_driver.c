#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>
#include <string.h>
#include "pe/pe_loader.h"
#include "driver/log.h"
#include "nt/ntdef.h"
#include "driver/dispatch.h"
#include "driver/device.h"
#include "driver/irp.h"

int main(int argc, char* argv[]) {
    log_set_level(LOG_LEVEL_DEBUG);

    if (argc < 2) {
        LOG_ERROR("Usage: %s <driver.sys>", argv[0]);
        return 1;
    }

    const char* sys_path = argv[1];
    LOG_INFO("Starting compat-runtime for: %s", sys_path);

    PE_IMAGE image = pe_load(sys_path);
    if (!image.base_address) {
        LOG_ERROR("Failed to load driver image.");
        return 1;
    }

    LOG_INFO("Driver base address: %p", image.base_address);
    LOG_INFO("Driver entry point: %p", image.entry_point);

    if (pe_apply_relocations(&image) != 0) {
        LOG_ERROR("Failed to apply relocations");
        return 1;
    }

    if (pe_resolve_imports(&image) != 0) {
        LOG_ERROR("Failed to resolve imports");
        return 1;
    }

    LOG_INFO("Calling DriverEntry...");

    typedef NTSTATUS (__attribute__((ms_abi)) *DriverEntry_t)(
        PDRIVER_OBJECT DriverObject,
        PUNICODE_STRING RegistryPath
    );

    DriverEntry_t driver_entry = (DriverEntry_t)image.entry_point;

    DRIVER_OBJECT driver_obj = {0};
    dispatch_initialize(&driver_obj);

    driver_obj.DriverStart = image.base_address;
    driver_obj.DriverSize = (ULONG)image.image_size;

    static wchar_t driver_name_buffer[] = L"TestDriver";
    UNICODE_STRING driver_name = {
        .Length = sizeof(driver_name_buffer) - sizeof(wchar_t),
        .MaximumLength = sizeof(driver_name_buffer),
        .Buffer = driver_name_buffer
    };
    driver_obj.DriverName = driver_name;

    static wchar_t registry_path_buffer[] = L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\TestDriver";
    UNICODE_STRING registry_path = {
        .Length = sizeof(registry_path_buffer) - sizeof(wchar_t),
        .MaximumLength = sizeof(registry_path_buffer),
        .Buffer = registry_path_buffer
    };

    LOG_DEBUG("Calling DriverEntry with DriverObject=%p, RegistryPath=%p",
              &driver_obj, &registry_path);

    NTSTATUS result = driver_entry(&driver_obj, &registry_path);

    LOG_INFO("DriverEntry returned: 0x%08X", result);

    if (!driver_obj.DeviceObject) {
        LOG_WARN("Driver did not create any DEVICE_OBJECT");
    }

    if (!driver_obj.MajorFunction[IRP_MJ_DEVICE_CONTROL]) {
        LOG_WARN("Driver did not register DEVICE_CONTROL handler");
    }

    if (!driver_obj.MajorFunction[IRP_MJ_INTERNAL_DEVICE_CONTROL]) {
        LOG_WARN("Driver did not register INTERNAL_DEVICE_CONTROL handler");
    }

    dispatch_print_table(&driver_obj);
    device_print_all();

    LOG_INFO("=== Testing real IRP dispatch ===");

    PDEVICE_OBJECT device = driver_obj.DeviceObject;
    if (!device) {
        LOG_ERROR("No device available for IRP test");
        return 1;
    }

    char input_data[] = "hello from runtime";
    char output_data[256] = {0};

    PIRP irp = irp_create_device_control(
        0x9C402401,
        input_data,
        sizeof(input_data),
        output_data,
        sizeof(output_data)
    );

    if (!irp) {
        LOG_ERROR("Failed to create IRP");
        return 1;
    }

    NTSTATUS status = dispatch_irp(
        &driver_obj,
        device,
        IRP_MJ_DEVICE_CONTROL,
        irp
    );

    if (!NT_SUCCESS(status) && status == (NTSTATUS)STATUS_NOT_IMPLEMENTED) {
        LOG_INFO("DEVICE_CONTROL not implemented, trying registered handlers...");

        if (driver_obj.MajorFunction[5]) {
            LOG_INFO("Trying major function 5...");
            status = dispatch_irp(&driver_obj, device, 5, irp);
        }
    }

    LOG_INFO("Dispatch returned: 0x%08X", status);
    LOG_INFO("Output buffer: %s", output_data);
    LOG_INFO("Bytes returned: %lu", irp->IoStatus.Information);

    irp_free(irp);

    return 0;
}
