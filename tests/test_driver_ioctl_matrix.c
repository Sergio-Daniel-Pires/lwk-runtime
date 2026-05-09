#include "driver/driver_runtime.h"
#include "driver/log.h"
#include "nt/ntdef.h"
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

    DRIVER_RUNTIME runtime = {0};

    NTSTATUS load_status = driver_runtime_load(&runtime, DRIVER_PATH);
    if (!NT_SUCCESS(load_status)) {
        LOG_ERROR("driver_runtime_load failed: 0x%08X", load_status);
        return 1;
    }

    driver_runtime_print_info(&runtime);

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
        ULONG bytes_returned = 0;

        NTSTATUS status = driver_runtime_device_io_control(
            &runtime,
            code,
            input_data,
            sizeof(input_data),
            output_data,
            sizeof(output_data),
            &bytes_returned
        );

        LOG_INFO("  status: 0x%08X (%s)", status, ntstatus_to_string(status));
        LOG_INFO("  bytes_returned: %lu", (unsigned long)bytes_returned);

        if (test_case->ExpectSuccess) {
            if (status != STATUS_SUCCESS) {
                LOG_ERROR("  FAIL: expected STATUS_SUCCESS, got 0x%08X", status);
                failure_count++;
            }
            if (bytes_returned == 0) {
                LOG_ERROR("  FAIL: expected bytes_returned > 0");
                failure_count++;
            } else {
                LOG_INFO("  result: PASS");
            }

            if (test_case->IoctlCode == 0x9C402401) {
                if (bytes_returned > sizeof(output_data)) {
                    LOG_WARN("  WARN: bytes_returned=%lu exceeds output buffer (%zu)",
                             (unsigned long)bytes_returned,
                             sizeof(output_data));
                    failure_count++;
                }
            }
        } else {
            LOG_INFO("  result: accepted exploratory failure");
        }
    }

    driver_runtime_unload(&runtime);

    LOG_INFO("\n=== IOCTL Matrix complete ===");

    if (failure_count > 0) {
        LOG_ERROR("=== test_driver_ioctl_matrix FAILED (%d failure(s)) ===", failure_count);
        return 1;
    }

    LOG_INFO("=== test_driver_ioctl_matrix PASSED ===");
    return 0;
}
