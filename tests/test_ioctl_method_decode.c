#include "nt/ntdef.h"
#include "driver/log.h"

int main() {
    log_set_level(LOG_LEVEL_WARN);

    int failures = 0;

    if (IOCTL_METHOD(0x00000000) != METHOD_BUFFERED)     { LOG_ERROR("FAIL: 0"); failures++; }
    if (IOCTL_METHOD(0x00000001) != METHOD_IN_DIRECT)    { LOG_ERROR("FAIL: 1"); failures++; }
    if (IOCTL_METHOD(0x00000002) != METHOD_OUT_DIRECT)   { LOG_ERROR("FAIL: 2"); failures++; }
    if (IOCTL_METHOD(0x00000003) != METHOD_NEITHER)      { LOG_ERROR("FAIL: 3"); failures++; }
    if (IOCTL_METHOD(0x9C402408) != METHOD_BUFFERED)     { LOG_ERROR("FAIL: 0x9C402408"); failures++; }
    if (IOCTL_METHOD(0x9C402401) != METHOD_IN_DIRECT)    { LOG_ERROR("FAIL: 0x9C402401"); failures++; }

    if (failures == 0) {
        LOG_INFO("PASS: test_ioctl_method_decode");
        return 0;
    }
    LOG_ERROR("FAIL: %d failures", failures);
    return 1;
}
