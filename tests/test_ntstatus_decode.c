#include "nt/ntdef.h"
#include "driver/log.h"
#include <string.h>

static const char* decode_ntstatus(NTSTATUS status) {
    switch (status) {
    case STATUS_SUCCESS:                return "STATUS_SUCCESS";
    case STATUS_INVALID_PARAMETER:      return "STATUS_INVALID_PARAMETER";
    case STATUS_NOT_IMPLEMENTED:        return "STATUS_NOT_IMPLEMENTED";
    case 0xC0000010:                    return "STATUS_INVALID_DEVICE_REQUEST";
    default:                            return "STATUS_UNKNOWN";
    }
}

int main() {
    log_set_level(LOG_LEVEL_WARN);

    int failures = 0;

    if (strcmp(decode_ntstatus(STATUS_SUCCESS), "STATUS_SUCCESS"))              { LOG_ERROR("FAIL: STATUS_SUCCESS"); failures++; }
    if (strcmp(decode_ntstatus(STATUS_INVALID_PARAMETER), "STATUS_INVALID_PARAMETER")) { LOG_ERROR("FAIL: INVALID_PARAMETER"); failures++; }
    if (strcmp(decode_ntstatus(STATUS_NOT_IMPLEMENTED), "STATUS_NOT_IMPLEMENTED"))   { LOG_ERROR("FAIL: NOT_IMPLEMENTED"); failures++; }
    if (strcmp(decode_ntstatus(0xC0000010), "STATUS_INVALID_DEVICE_REQUEST"))  { LOG_ERROR("FAIL: INVALID_DEVICE_REQUEST"); failures++; }
    if (strcmp(decode_ntstatus(0x12345678), "STATUS_UNKNOWN"))                 { LOG_ERROR("FAIL: UNKNOWN"); failures++; }

    if (failures == 0) {
        LOG_INFO("PASS: test_ntstatus_decode");
        return 0;
    }
    LOG_ERROR("FAIL: %d failures", failures);
    return 1;
}
