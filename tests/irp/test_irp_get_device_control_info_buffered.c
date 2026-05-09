#include "nt/ntdef.h"
#include "driver/irp.h"
#include "driver/log.h"
#include <string.h>

int main() {
    log_set_level(LOG_LEVEL_WARN);

    char input[] = "bufdata";
    char output[64] = {0};

    PIRP irp = irp_create_device_control(
        0x9C402408,
        input, sizeof(input),
        output, sizeof(output)
    );

    if (!irp) {
        LOG_ERROR("FAIL: irp_create_device_control returned NULL");
        return 1;
    }

    ULONG code = 0;
    void* inbuf = NULL;
    ULONG inlen = 0;
    void* outbuf = NULL;
    ULONG outlen = 0;

    NTSTATUS st = irp_get_device_control_info(irp, &code, &inbuf, &inlen, &outbuf, &outlen);

    int failures = 0;

    if (st != STATUS_SUCCESS) {
        LOG_ERROR("FAIL: irp_get_device_control_info returned 0x%08X", st);
        failures++;
    }
    if (code != 0x9C402408) {
        LOG_ERROR("FAIL: IoControlCode=0x%08X", code);
        failures++;
    }
    if (inbuf != irp->AssociatedIrp.SystemBuffer) {
        LOG_ERROR("FAIL: InputBuffer=%p != SystemBuffer=%p", inbuf, irp->AssociatedIrp.SystemBuffer);
        failures++;
    }
    if (inlen != sizeof(input)) {
        LOG_ERROR("FAIL: InputBufferLength=%u", inlen);
        failures++;
    }
    if (outlen != sizeof(output)) {
        LOG_ERROR("FAIL: OutputBufferLength=%u", outlen);
        failures++;
    }

    irp_free(irp);

    if (failures == 0) {
        LOG_INFO("PASS: test_irp_get_device_control_info_buffered");
        return 0;
    }
    LOG_ERROR("FAIL: %d failures", failures);
    return 1;
}
