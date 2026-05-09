#include "pe/pe_loader.h"
#include "driver/log.h"
#include "nt/ntdef.h"
#include "driver/dispatch.h"
#include "driver/device.h"
#include "driver/irp.h"
#include "nt/ioctl_decode.h"
#include "nt/ntstatus_decode.h"
#include <stdio.h>
#include <string.h>
#include <signal.h>

#define DRIVER_PATH "data/drivers/sioctl.sys"

typedef struct _IOCTL_MATRIX_CASE {
    ULONG IoctlCode;
    const char* Name;
    int ExpectSuccess;
} IOCTL_MATRIX_CASE;

static IOCTL_MATRIX_CASE cases[] = {
    {0x9C402401, "IOCTL_0x9C402401", 0},
    {0x9C402406, "IOCTL_0x9C402406", 0},
    {0x9C402408, "IOCTL_SIOCTL_METHOD_BUFFERED", 1},
    {0x9C40240F, "IOCTL_0x9C40240F", 0},
};

static const int num_cases = sizeof(cases) / sizeof(cases[0]);

int main(void) {
    signal(SIGSEGV, SIG_DFL);
    log_set_level(LOG_LEVEL_INFO);

    LOG_INFO("=== IOCTL Matrix: sioctl.sys ===\n");

    PE_IMAGE img = pe_load(DRIVER_PATH);
    if (!img.base_address) {
        LOG_ERROR("Failed to load PE image");
        return 1;
    }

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

    static wchar_t registry_path_buf[] = L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\TestDriverMatrix";
    UNICODE_STRING registry_path = {
        .Length = sizeof(registry_path_buf) - sizeof(wchar_t),
        .MaximumLength = sizeof(registry_path_buf),
        .Buffer = registry_path_buf
    };

    NTSTATUS drv_result = driver_entry(&driver_obj, &registry_path);
    if (!NT_SUCCESS(drv_result)) {
        LOG_ERROR("DriverEntry failed: 0x%08X", drv_result);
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

    int failure_count = 0;

    char input_data[] = "hello from ioctl matrix";

    for (int i = 0; i < num_cases; i++) {
        IOCTL_MATRIX_CASE* test_case = &cases[i];
        ULONG code = test_case->IoctlCode;
        ULONG method = IOCTL_METHOD(code);
        ULONG access = IOCTL_ACCESS(code);
        ULONG function = IOCTL_FUNCTION(code);

        LOG_INFO("\n[CASE] %s", test_case->Name);
        LOG_INFO("  code: 0x%08lX", (unsigned long)code);
        LOG_INFO("  method: %s", ioctl_method_to_string(method));
        LOG_INFO("  function: 0x%03lX", (unsigned long)function);
        LOG_INFO("  access: %s", ioctl_access_to_string(access));

        char output_data[512] = {0};

        PIRP irp = irp_create_device_control(
            code,
            input_data,
            sizeof(input_data),
            output_data,
            sizeof(output_data)
        );

        if (!irp) {
            LOG_ERROR("  FAILED to create IRP");
            failure_count++;
            continue;
        }

        NTSTATUS dispatch_status = dispatch_irp(
            &driver_obj,
            driver_obj.DeviceObject,
            IRP_MJ_DEVICE_CONTROL,
            irp
        );

        LOG_INFO("  dispatch: 0x%08X (%s)", dispatch_status, ntstatus_to_string(dispatch_status));
        LOG_INFO("  IoStatus.Status: 0x%08X (%s)", irp->IoStatus.Status, ntstatus_to_string(irp->IoStatus.Status));
        LOG_INFO("  IoStatus.Information: %lu", (unsigned long)irp->IoStatus.Information);

        if (test_case->ExpectSuccess) {
            if (dispatch_status != STATUS_SUCCESS) {
                LOG_ERROR("  FAIL: expected STATUS_SUCCESS for dispatch, got 0x%08X", dispatch_status);
                failure_count++;
            }
            if (irp->IoStatus.Status != STATUS_SUCCESS) {
                LOG_ERROR("  FAIL: expected IoStatus.Status == STATUS_SUCCESS, got 0x%08X", irp->IoStatus.Status);
                failure_count++;
            }
            if (irp->IoStatus.Information == 0) {
                LOG_WARN("  WARN: IoStatus.Information == 0 (expected > 0)");
                failure_count++;
            } else {
                LOG_INFO("  result: PASS");
            }
            if (test_case->IoctlCode == 0x9C402401) {
                if (irp->IoStatus.Information > sizeof(output_data)) {
                    LOG_WARN("  WARN: Information=%lu exceeds output buffer (%zu)",
                             (unsigned long)irp->IoStatus.Information,
                             sizeof(output_data));
                    failure_count++;
                }
            }
        } else {
            LOG_INFO("  result: accepted exploratory failure");
        }

        irp_free(irp);
    }

    LOG_INFO("\n=== IOCTL Matrix complete ===");

    if (failure_count > 0) {
        LOG_ERROR("=== test_driver_ioctl_matrix FAILED (%d failure(s)) ===", failure_count);
        return 1;
    }

    LOG_INFO("=== test_driver_ioctl_matrix PASSED ===");
    return 0;
}
