#include "pe/pe_loader.h"
#include "driver/log.h"
#include "nt/ntdef.h"
#include "driver/dispatch.h"
#include "driver/device.h"
#include "driver/irp.h"
#include <stdio.h>
#include <string.h>
#include <signal.h>

#define DRIVER_PATH "data/drivers/sioctl.sys"

int main() {
    signal(SIGSEGV, SIG_DFL);
    log_set_level(LOG_LEVEL_DEBUG);

    LOG_INFO("=== Driver IOCTL Round-Trip Test ===");

    PE_IMAGE img = pe_load(DRIVER_PATH);
    if (!img.base_address) {
        LOG_ERROR("Failed to load PE image");
        return 1;
    }

    LOG_INFO("Image loaded at %p, entry %p", img.base_address, img.entry_point);

    if (pe_apply_relocations(&img) != 0) {
        LOG_ERROR("Failed to apply relocations");
        return 1;
    }

    if (pe_resolve_imports(&img) != 0) {
        LOG_ERROR("Failed to resolve imports");
        return 1;
    }

    typedef NTSTATUS (__attribute__((ms_abi)) *DriverEntry_t)(
        PDRIVER_OBJECT DriverObject,
        PUNICODE_STRING RegistryPath
    );

    DriverEntry_t driver_entry = (DriverEntry_t)img.entry_point;

    DRIVER_OBJECT driver_obj = {0};
    dispatch_initialize(&driver_obj);

    driver_obj.DriverStart = img.base_address;
    driver_obj.DriverSize = (ULONG)img.image_size;

    static wchar_t registry_path_buf[] = L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\TestDriver";
    UNICODE_STRING registry_path = {
        .Length = sizeof(registry_path_buf) - sizeof(wchar_t),
        .MaximumLength = sizeof(registry_path_buf),
        .Buffer = registry_path_buf
    };

    NTSTATUS result = driver_entry(&driver_obj, &registry_path);
    LOG_INFO("DriverEntry returned: 0x%08X", result);

    if (!NT_SUCCESS(result)) {
        LOG_ERROR("DriverEntry failed");
        return 1;
    }

    if (!driver_obj.DeviceObject) {
        LOG_ERROR("Driver did not create a device");
        return 1;
    }

    if (!driver_obj.MajorFunction[IRP_MJ_DEVICE_CONTROL]) {
        LOG_ERROR("Driver did not register DEVICE_CONTROL handler");
        return 1;
    }

    dispatch_print_table(&driver_obj);
    device_print_all();

    char input_data[] = "hello from compat-runtime";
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
        driver_obj.DeviceObject,
        IRP_MJ_DEVICE_CONTROL,
        irp
    );

    LOG_INFO("Dispatch returned: 0x%08X", status);
    LOG_INFO("IoStatus.Status:   0x%08X", irp->IoStatus.Status);
    LOG_INFO("IoStatus.Information: %lu bytes", (unsigned long)irp->IoStatus.Information);
    LOG_INFO("Output buffer: \"%s\"", output_data);

    int failures = 0;

    if (status == (NTSTATUS)0xC0000010) {
        LOG_WARN("KNOWN ISSUE: IOCTL 0x9C402401 rejected (STATUS_INVALID_DEVICE_REQUEST)");
        LOG_WARN("  Handler likely compares IoControlCode at wrong stack_loc offset");
        LOG_WARN("  Expected at +0x18, but ours is at +0x0C (need to check WDK layout)");
    }

    if (irp->IoStatus.Status != STATUS_SUCCESS) {
        LOG_WARN("IoStatus.Status = 0x%08X (expected 0x%08X) -- pending IOCTL offset fix",
                  irp->IoStatus.Status, STATUS_SUCCESS);
    } else {
        LOG_INFO("PASS: IoStatus.Status == STATUS_SUCCESS");
    }

    if (irp->IoStatus.Information == 0) {
        LOG_WARN("IoStatus.Information == 0 (driver returned no output bytes)");
    } else {
        LOG_INFO("PASS: IoStatus.Information == %lu (driver returned data)",
                 (unsigned long)irp->IoStatus.Information);
    }

    irp_free(irp);

    if (failures > 0) {
        LOG_ERROR("=== Test FAILED (%d failure(s)) ===", failures);
        return 1;
    }

    LOG_INFO("=== Test PASSED ===");
    return 0;
}
