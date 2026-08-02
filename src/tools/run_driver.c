#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "driver/driver_runtime.h"
#include "driver/log.h"
#include "nt/ioctl_decode.h"
#include "nt/ntstatus_decode.h"
#include "nt/runtime_event_trace.h"

int main(int argc, char* argv[]) {
    log_set_level(LOG_LEVEL_INFO);
    runtime_trace_init();

    if (argc < 2) {
        fprintf(stderr, "Usage: %s <driver.sys> [ioctl_hex] [input_string] [output_size]\n", argv[0]);
        fprintf(stderr, "  ioctl_hex    default: 0x9C402408\n");
        fprintf(stderr, "  input_string default: \"hello from run_driver\"\n");
        fprintf(stderr, "  output_size  default: 512\n");
        return 1;
    }

    const char* driver_path = argv[1];

    ULONG ioctl = 0x9C402408;
    if (argc >= 3) {
        ioctl = (ULONG)strtoul(argv[2], NULL, 0);
    }

    const char* input = "hello from run_driver";
    if (argc >= 4) {
        input = argv[3];
    }

    ULONG output_size = 512;
    if (argc >= 5) {
        output_size = (ULONG)strtoul(argv[4], NULL, 0);
        if (output_size == 0) output_size = 512;
    }

    LOG_INFO("=== run_driver ===");
    LOG_INFO("Driver:  %s", driver_path);
    LOG_INFO("IOCTL:   0x%08X", ioctl);
    LOG_INFO("Input:   \"%s\" (%zu bytes)", input, strlen(input) + 1);
    LOG_INFO("Output:  %lu bytes", (unsigned long)output_size);

    DRIVER_RUNTIME runtime = {0};

    NTSTATUS status = driver_runtime_load(&runtime, driver_path);
    if (!NT_SUCCESS(status)) {
        LOG_ERROR("driver_runtime_load failed: 0x%08X (%s)",
                  status, ntstatus_to_string(status));
        return 1;
    }

    char* output = (char*)calloc(1, output_size);
    if (!output) {
        LOG_ERROR("calloc failed");
        driver_runtime_unload(&runtime);
        return 1;
    }

    ULONG bytes_returned = 0;

    status = driver_runtime_device_io_control(
        &runtime,
        ioctl,
        (void*)input,
        (ULONG)(strlen(input) + 1),
        output,
        output_size,
        &bytes_returned
    );

    LOG_INFO("\n=== IOCTL result ===");
    LOG_INFO("  code:   0x%08X", ioctl);
    LOG_INFO("  method: %s", ioctl_method_to_string(IOCTL_METHOD(ioctl)));
    LOG_INFO("  status: 0x%08X (%s)", status, ntstatus_to_string(status));
    LOG_INFO("  bytes:  %lu", (unsigned long)bytes_returned);
    LOG_INFO("  output: \"%s\"", output);

    free(output);
    driver_runtime_unload(&runtime);

    return NT_SUCCESS(status) ? 0 : 1;
}
