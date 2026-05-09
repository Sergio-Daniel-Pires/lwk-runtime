#include "nt/ntdef.h"
#include "driver/log.h"
#include <stddef.h>

int main() {
    log_set_level(LOG_LEVEL_WARN);

    int failures = 0;

    if (offsetof(IO_STACK_LOCATION, OutputBufferLength) != 0x08) {
        LOG_ERROR("FAIL: OutputBufferLength offset = %zu, expected 0x08", offsetof(IO_STACK_LOCATION, OutputBufferLength));
        failures++;
    }
    if (offsetof(IO_STACK_LOCATION, InputBufferLength) != 0x10) {
        LOG_ERROR("FAIL: InputBufferLength offset = %zu, expected 0x10", offsetof(IO_STACK_LOCATION, InputBufferLength));
        failures++;
    }
    if (offsetof(IO_STACK_LOCATION, IoControlCode) != 0x18) {
        LOG_ERROR("FAIL: IoControlCode offset = %zu, expected 0x18", offsetof(IO_STACK_LOCATION, IoControlCode));
        failures++;
    }
    if (offsetof(IO_STACK_LOCATION, DeviceObject) != 0x20) {
        LOG_ERROR("FAIL: DeviceObject offset = %zu, expected 0x20", offsetof(IO_STACK_LOCATION, DeviceObject));
        failures++;
    }

    if (failures == 0) {
        LOG_INFO("PASS: test_irp_device_control_layout_offsets");
        return 0;
    }
    LOG_ERROR("FAIL: %d failures", failures);
    return 1;
}
