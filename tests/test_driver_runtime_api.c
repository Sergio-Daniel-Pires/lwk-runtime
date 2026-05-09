#include "driver/driver_runtime.h"
#include "driver/log.h"
#include <stdio.h>
#include <string.h>
#include <signal.h>

#define DRIVER_PATH "data/drivers/sioctl.sys"

int main(void) {
    signal(SIGSEGV, SIG_DFL);
    log_set_level(LOG_LEVEL_INFO);

    LOG_INFO("=== test_driver_runtime_api ===");

    DRIVER_RUNTIME runtime = {0};

    NTSTATUS status = driver_runtime_load(&runtime, DRIVER_PATH);
    if (!NT_SUCCESS(status)) {
        LOG_ERROR("driver_runtime_load failed: 0x%08X", status);
        return 1;
    }

    if (!runtime.Loaded) {
        LOG_ERROR("Runtime.Loaded not set");
        return 1;
    }
    LOG_INFO("PASS: Runtime.Loaded == 1");

    if (!runtime.Image.base_address) {
        LOG_ERROR("Runtime.Image.base_address is NULL");
        return 1;
    }
    LOG_INFO("PASS: Image loaded at %p", runtime.Image.base_address);

    if (!runtime.DeviceObject) {
        LOG_ERROR("Runtime.DeviceObject is NULL");
        return 1;
    }
    LOG_INFO("PASS: DeviceObject = %p", runtime.DeviceObject);

    if (!runtime.DriverObject.MajorFunction[IRP_MJ_DEVICE_CONTROL]) {
        LOG_ERROR("DEVICE_CONTROL handler not registered");
        return 1;
    }
    LOG_INFO("PASS: DEVICE_CONTROL handler registered");

    driver_runtime_print_info(&runtime);

    char input[] = "hello from runtime api";
    char output[256] = {0};
    ULONG bytes_returned = 0;

    status = driver_runtime_device_io_control(
        &runtime,
        0x9C402408,
        input,
        sizeof(input),
        output,
        sizeof(output),
        &bytes_returned
    );

    if (status != STATUS_SUCCESS) {
        LOG_ERROR("IOCTL failed: 0x%08X", status);
        return 1;
    }
    LOG_INFO("PASS: IOCTL returned STATUS_SUCCESS");

    if (bytes_returned != 38) {
        LOG_ERROR("Expected bytes_returned=38, got %lu", (unsigned long)bytes_returned);
        return 1;
    }
    LOG_INFO("PASS: bytes_returned == %lu", (unsigned long)bytes_returned);

    driver_runtime_unload(&runtime);

    if (runtime.Loaded) {
        LOG_ERROR("Runtime.Loaded should be 0 after unload");
        return 1;
    }
    if (runtime.DeviceObject) {
        LOG_ERROR("DeviceObject should be NULL after unload");
        return 1;
    }
    LOG_INFO("PASS: Runtime state clean after unload");

    LOG_INFO("=== test_driver_runtime_api PASSED ===");
    return 0;
}
