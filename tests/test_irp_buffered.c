#include "driver/irp.h"
#include "driver/log.h"
#include "nt/ntdef.h"

#include <stdio.h>
#include <string.h>
#include <stdint.h>

#define TEST_IOCTL_BUFFERED 0x9C402408

static int failures = 0;

static void expect_true(int condition, const char* message) {
    if (!condition) {
        printf("[FAIL] %s\n", message);
        failures++;
    } else {
        printf("[PASS] %s\n", message);
    }
}

static void expect_u32(uint32_t actual, uint32_t expected, const char* message) {
    if (actual != expected) {
        printf("[FAIL] %s: got 0x%08X, expected 0x%08X\n",
               message, actual, expected);
        failures++;
    } else {
        printf("[PASS] %s\n", message);
    }
}

int main(void) {
    log_set_level(LOG_LEVEL_DEBUG);

    printf("=== test_irp_buffered ===\n");

    char input[] = "hello from test";
    char output[256] = {0};

    PIRP irp = irp_create_device_control(
        TEST_IOCTL_BUFFERED,
        input,
        sizeof(input),
        output,
        sizeof(output)
    );

    expect_true(irp != NULL, "IRP was created");
    if (!irp) {
        return 1;
    }

    PIO_STACK_LOCATION sp = irp->Tail.Overlay.CurrentStackLocation;

    expect_true(sp != NULL, "CurrentStackLocation is set");
    expect_true(irp->AssociatedIrp.SystemBuffer != NULL, "SystemBuffer is set");
    expect_true(irp->UserBuffer == NULL, "UserBuffer is NULL for METHOD_BUFFERED");

    expect_u32(sp->MajorFunction, IRP_MJ_DEVICE_CONTROL, "MajorFunction is IRP_MJ_DEVICE_CONTROL");
    expect_u32(sp->IoControlCode, TEST_IOCTL_BUFFERED, "IoControlCode is correct");
    expect_u32(sp->InputBufferLength, sizeof(input), "InputBufferLength is correct");
    expect_u32(sp->OutputBufferLength, sizeof(output), "OutputBufferLength is correct");

    expect_true(
        memcmp(irp->AssociatedIrp.SystemBuffer, input, sizeof(input)) == 0,
        "SystemBuffer contains copied input"
    );

    /*
     * Simulate driver writing output into METHOD_BUFFERED SystemBuffer.
     */
    const char driver_output[] = "driver returned buffered data";
    memset(irp->AssociatedIrp.SystemBuffer, 0, sizeof(output));
    memcpy(irp->AssociatedIrp.SystemBuffer, driver_output, sizeof(driver_output));

    irp->IoStatus.Status = STATUS_SUCCESS;
    irp->IoStatus.Information = sizeof(driver_output);

    irp_free(irp);

    expect_true(
        strcmp(output, driver_output) == 0,
        "Output was copied back from SystemBuffer"
    );

    if (failures > 0) {
        printf("=== test_irp_buffered FAILED (%d failure(s)) ===\n", failures);
        return 1;
    }

    printf("=== test_irp_buffered PASSED ===\n");
    return 0;
}
