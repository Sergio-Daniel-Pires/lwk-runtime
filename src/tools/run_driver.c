#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "driver/driver_runtime.h"
#include "driver/log.h"

int main(int argc, char* argv[]) {
    log_set_level(LOG_LEVEL_INFO);

    if (argc < 2) {
        LOG_ERROR("Usage: %s <driver.sys>", argv[0]);
        return 1;
    }

    const char* sys_path = argv[1];
    LOG_INFO("Starting compat-runtime for: %s", sys_path);

    DRIVER_RUNTIME runtime = {0};

    NTSTATUS status = driver_runtime_load(&runtime, sys_path);
    if (!NT_SUCCESS(status)) {
        LOG_ERROR("driver_runtime_load failed: 0x%08X", status);
        return 1;
    }

    driver_runtime_print_info(&runtime);

    LOG_INFO("=== Testing real IRP dispatch ===");

    PDEVICE_OBJECT device = runtime.DeviceObject;
    if (!device) {
        LOG_ERROR("No device available for IRP test");
        driver_runtime_unload(&runtime);
        return 1;
    }

    char input_data[] = "hello from runtime";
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

    LOG_INFO("Dispatch returned: 0x%08X", status);
    LOG_INFO("Output buffer: %s", output_data);
    LOG_INFO("Bytes returned: %lu", (unsigned long)bytes_returned);

    driver_runtime_unload(&runtime);

    return 0;
}
