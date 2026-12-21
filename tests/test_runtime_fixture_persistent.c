#include "driver/driver_runtime.h"
#include "driver/log.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FIXTURE_DRIVER_DEFAULT "data/drivers/sioctl.sys"
#define FIXTURE_IOCTL_BUFFERED 0x9C402408

static int check(int condition, const char* message) {
    if (!condition) {
        LOG_ERROR("FAIL: %s", message);
        return 1;
    }
    return 0;
}

int main(void) {
    log_set_level(LOG_LEVEL_INFO);
    const char* path = getenv("LWK_SCENARIO_DRIVER_PATH");
    if (!path || !*path) path = FIXTURE_DRIVER_DEFAULT;
    LOG_INFO("=== persistent runtime fixture (stage measurement) path=%s ===", path);

    DRIVER_RUNTIME runtime = {0};
    NTSTATUS load = driver_runtime_load(&runtime, path);
    int failures = 0;
    failures += check(NT_SUCCESS(load), "driver_runtime_load failed");
    if (!NT_SUCCESS(load)) return 1;

    failures += check(runtime.Stages.EntryStatusValid == 1, "entry_status must be present");
    failures += check(runtime.Stages.EntryStatus == STATUS_SUCCESS, "entry_status must be SUCCESS");
    failures += check(runtime.Stages.LoadStatusValid == 1, "load_status must be present");
    failures += check(runtime.Stages.LoadStatus == STATUS_SUCCESS, "load_status must be SUCCESS");
    failures += check(runtime.Stages.PublishedDevicesValid == 1, "published_devices must be measured");
    failures += check(runtime.Stages.PublishedDevices >= 1, "published_devices must be >= 1");
    failures += check(runtime.Stages.DeviceIoAvailable == 1, "device I/O must be available");
    failures += check(runtime.Stages.OpenStatusValid == 0, "open_status must be ABSENT before P05");
    failures += check(runtime.Stages.DispatchStatusValid == 0, "dispatch_status must be ABSENT before I/O");
    failures += check(runtime.Stages.CompletionStatusValid == 0, "completion_status must be ABSENT before I/O");
    failures += check(runtime.Loaded == 1, "runtime.Loaded must be 1");

    const char* inputs[2] = {"persistent-fixture-one", "persistent-fixture-two"};
    ULONG totals[2] = {0, 0};
    for (int i = 0; i < 2; i++) {
        char output[512];
        memset(output, 0xCC, sizeof(output));
        ULONG bytes_returned = 0;
        NTSTATUS st = driver_runtime_device_io_control(
            &runtime, FIXTURE_IOCTL_BUFFERED,
            (void*)inputs[i], (ULONG)strlen(inputs[i]) + 1,
            output, sizeof(output), &bytes_returned);
        LOG_INFO("[PERSISTENT_CALL] call=%d status=0x%08X bytes=%lu", i + 1,
                 (unsigned)st, (unsigned long)bytes_returned);
        failures += check(st == STATUS_SUCCESS, "fixture IOCTL failed");
        failures += check(bytes_returned > 0 && bytes_returned <= sizeof(output),
                          "fixture IOCTL bytes_returned out of range");
        totals[i] = bytes_returned;
        failures += check(runtime.Stages.DispatchStatusValid == 1,
                          "dispatch_status must be measured after IOCTL");
        failures += check(runtime.Stages.CompletionStatusValid == 1,
                          "completion_status must be measured after IOCTL");
        failures += check(runtime.Stages.DispatchStatus == STATUS_SUCCESS,
                          "dispatch_status must be SUCCESS");
        failures += check(runtime.Stages.CompletionStatus == STATUS_SUCCESS,
                          "completion_status must be SUCCESS");
        failures += check(runtime.Loaded == 1, "single load must remain active across calls");
    }
    LOG_INFO("[PERSISTENT_CALL] two calls served by one load (bytes=%lu,%lu)",
             (unsigned long)totals[0], (unsigned long)totals[1]);

    /* Same loaded runtime must serve both operations; only now unload. */
    driver_runtime_unload(&runtime);
    failures += check(runtime.Stages.ShutdownStatusValid == 1, "shutdown_status must be present");
    failures += check(runtime.Stages.ShutdownStatus == STATUS_SUCCESS, "shutdown_status must be SUCCESS");
    failures += check(runtime.Loaded == 0, "Loaded must be 0 after unload");
    failures += check(runtime.DeviceObject == NULL, "DeviceObject must be NULL after unload");
    driver_runtime_print_info(&runtime);

    if (failures) {
        LOG_ERROR("FAIL: test_runtime_fixture_persistent failures=%d", failures);
        return 1;
    }
    LOG_INFO("PASS: test_runtime_fixture_persistent");
    return 0;
}
