#include "nt/ntdef.h"
#include "driver/irp.h"
#include "driver/mdl.h"
#include "driver/log.h"
#include <stdio.h>

#define TEST_IOCTL_IN_DIRECT 0x9C402401

int main(void) {
    log_set_level(LOG_LEVEL_WARN);

    char input[] = "hello";
    char output[256] = {0};

    PIRP irp = irp_create_device_control(
        TEST_IOCTL_IN_DIRECT,
        input,
        sizeof(input),
        output,
        sizeof(output)
    );

    if (!irp) {
        printf("FAIL: irp_create_device_control returned NULL\n");
        return 1;
    }

    if (!irp->MdlAddress) {
        printf("FAIL: MdlAddress is NULL\n");
        irp_free(irp);
        return 1;
    }

    ULONG mdl_byte_count = mdl_runtime_get_byte_count(irp->MdlAddress);
    printf("MDL ByteCount=%lu (expected %zu)\n",
           (unsigned long)mdl_byte_count, sizeof(output));

    if (mdl_byte_count != sizeof(output)) {
        printf("FAIL: MDL ByteCount=%lu does not match OutputBufferLength=%zu\n",
               (unsigned long)mdl_byte_count, sizeof(output));
        irp_free(irp);
        return 1;
    }

    void* mapped_va = mdl_runtime_get_mapped_system_va(irp->MdlAddress);
    if (!mapped_va) {
        printf("FAIL: MDL MappedSystemVa is NULL\n");
        irp_free(irp);
        return 1;
    }

    irp_free(irp);
    printf("PASS\n");
    return 0;
}
