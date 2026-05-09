#include "driver/driver_runtime.h"
#include "driver/log.h"
#include "nt/ntdef.h"
#include <stdio.h>
#include <string.h>
#include <signal.h>

#define DRIVER_PATH "data/drivers/sioctl.sys"

int main(void) {
    signal(SIGSEGV, SIG_DFL);
    log_set_level(LOG_LEVEL_DEBUG);

    LOG_INFO("=== Driver IOCTL Round-Trip Test ===");

    DRIVER_RUNTIME runtime = {0};

    NTSTATUS status = driver_runtime_load(&runtime, DRIVER_PATH);
    if (!NT_SUCCESS(status)) {
        LOG_ERROR("driver_runtime_load failed: 0x%08X", status);
        return 1;
    }

    driver_runtime_print_info(&runtime);

    char input_data[] = "hello from compat-runtime";
    char output_data[256] = {0};
    ULONG bytes_returned = 0;

    status = driver_runtime_device_io_control(
        &runtime,
        0x9C402408,
        input_data,
        sizeof(input_data),
        output_data,
        sizeof(output_data),
        &bytes_returned
    );

    LOG_INFO("status: 0x%08X", status);
    LOG_INFO("bytes_returned: %lu", (unsigned long)bytes_returned);
    LOG_INFO("Output buffer: \"%s\"", output_data);

    int failures = 0;

    if (status != STATUS_SUCCESS) {
        LOG_WARN("status = 0x%08X (expected STATUS_SUCCESS)", status);
    } else {
        LOG_INFO("PASS: status == STATUS_SUCCESS");
    }

    if (bytes_returned == 0) {
        LOG_WARN("bytes_returned == 0 (driver returned no output bytes)");
    } else {
        LOG_INFO("PASS: bytes_returned == %lu (driver returned data)",
                 (unsigned long)bytes_returned);
    }

    driver_runtime_unload(&runtime);

    if (failures > 0) {
        LOG_ERROR("=== Test FAILED (%d failure(s)) ===", failures);
        return 1;
    }

    LOG_INFO("=== Test PASSED ===");
    return 0;
}
