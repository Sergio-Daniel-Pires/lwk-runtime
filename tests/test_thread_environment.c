#include "nt/thread_environment.h"
#include "driver/irp.h"
#include "nt/guest_ptr.h"
#include "nt/trap_stubs.h"
#include <stdio.h>

int main(void) {
    runtime_reset_thread_environment();
    if (ExGetPreviousMode() != KernelMode) {
        printf("FAIL: default PreviousMode is not KernelMode\n");
        return 1;
    }

    runtime_trap_reset();
    if (runtime_probe_guest_read(0, 0, 1, KernelMode) != LWK_PROBE_OK) {
        printf("FAIL: zero-length probe was rejected\n");
        return 1;
    }
    if (runtime_probe_guest_read(1, 4, 2, KernelMode) != LWK_PROBE_MISALIGNED) {
        printf("FAIL: misaligned probe was accepted\n");
        return 1;
    }
    if (runtime_probe_guest_read(UINT64_MAX, 2, 1, KernelMode) != LWK_PROBE_OVERFLOW) {
        printf("FAIL: overflowing probe was accepted\n");
        return 1;
    }

    runtime_set_previous_mode(UserMode);
    if (ExGetPreviousMode() != UserMode) {
        printf("FAIL: UserMode was not visible through ExGetPreviousMode\n");
        return 1;
    }
    PIRP user_irp = irp_create();
    if (!user_irp || user_irp->RequestorMode != UserMode) {
        printf("FAIL: user IRP did not inherit UserMode\n");
        return 1;
    }
    irp_free(user_irp);


    runtime_set_previous_mode(KernelMode);
    if (ExGetPreviousMode() != KernelMode) {
        printf("FAIL: KernelMode was not restored\n");
        return 1;
    }
    PIRP kernel_irp = irp_create();
    if (!kernel_irp || kernel_irp->RequestorMode != KernelMode) {
        printf("FAIL: kernel IRP did not inherit KernelMode\n");
        return 1;
    }
    irp_free(kernel_irp);

    runtime_set_previous_mode(UserMode);
    runtime_reset_thread_environment();
    if (ExGetPreviousMode() != KernelMode) {
        printf("FAIL: thread environment reset did not restore KernelMode\n");
        return 1;
    }

    printf("PASS\n");
    return 0;
}
