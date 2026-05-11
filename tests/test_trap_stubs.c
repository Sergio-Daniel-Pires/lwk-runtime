#include "nt/trap_stubs.h"
#include "nt/ntdef.h"
#include <stdio.h>
#include <string.h>

int main(void) {
    int failures = 0;

    /* Test 1: runtime_trap_reset clears state */
    runtime_trap_reset();
    if (runtime_trap_was_hit()) {
        printf("FAIL: trap hit after reset\n");
        failures++;
    }

    /* Test 2: KeBugCheckEx registers trap */
    KeBugCheckEx(0xDEAD, 1, 2, 3, 4);
    if (!runtime_trap_was_hit()) {
        printf("FAIL: KeBugCheckEx did not register trap\n");
        failures++;
    }

    /* Test 3: KeBugCheckEx saves name */
    const RUNTIME_TRAP_STATE* state = runtime_trap_get_state();
    if (strcmp(state->Name, "KeBugCheckEx") != 0) {
        printf("FAIL: KeBugCheckEx name mismatch: %s\n", state->Name);
        failures++;
    }

    /* Test 4: KeBugCheckEx saves arguments */
    if (state->Args[0] != 0xDEAD) {
        printf("FAIL: KeBugCheckEx Args[0] mismatch: 0x%lx\n", (unsigned long)state->Args[0]);
        failures++;
    }
    if (state->Args[1] != 1) {
        printf("FAIL: KeBugCheckEx Args[1] mismatch: 0x%lx\n", (unsigned long)state->Args[1]);
        failures++;
    }
    if (state->Args[2] != 2) {
        printf("FAIL: KeBugCheckEx Args[2] mismatch: 0x%lx\n", (unsigned long)state->Args[2]);
        failures++;
    }
    if (state->Args[3] != 3) {
        printf("FAIL: KeBugCheckEx Args[3] mismatch: 0x%lx\n", (unsigned long)state->Args[3]);
        failures++;
    }
    if (state->Args[4] != 4) {
        printf("FAIL: KeBugCheckEx Args[4] mismatch: 0x%lx\n", (unsigned long)state->Args[4]);
        failures++;
    }

    /* Test 5: KeBugCheckEx increments HitCount */
    if (state->HitCount != 1) {
        printf("FAIL: KeBugCheckEx HitCount: %lu (expected 1)\n", (unsigned long)state->HitCount);
        failures++;
    }

    /* Test 6: ZwTerminateProcess registers trap */
    runtime_trap_reset();
    NTSTATUS status = ZwTerminateProcess((void*)0x1234, (NTSTATUS)STATUS_ACCESS_DENIED);
    if (!runtime_trap_was_hit()) {
        printf("FAIL: ZwTerminateProcess did not register trap\n");
        failures++;
    }

    /* Test 7: ZwTerminateProcess returns STATUS_ACCESS_DENIED */
    if (status != (NTSTATUS)STATUS_ACCESS_DENIED) {
        printf("FAIL: ZwTerminateProcess return: 0x%lx (expected STATUS_ACCESS_DENIED)\n", (long)status);
        failures++;
    }

    /* Test 8: ZwTerminateProcess saves name */
    state = runtime_trap_get_state();
    if (strcmp(state->Name, "ZwTerminateProcess") != 0) {
        printf("FAIL: ZwTerminateProcess name mismatch: %s\n", state->Name);
        failures++;
    }

    /* Test 9: ZwTerminateProcess saves arguments */
    if (state->Args[0] != 0x1234) {
        printf("FAIL: ZwTerminateProcess Args[0] mismatch: 0x%lx\n", (unsigned long)state->Args[0]);
        failures++;
    }
    if ((NTSTATUS)state->Args[1] != (NTSTATUS)STATUS_ACCESS_DENIED) {
        printf("FAIL: ZwTerminateProcess Args[1] mismatch: 0x%lx\n", (unsigned long)state->Args[1]);
        failures++;
    }

    /* Test 10: Multiple calls increment HitCount */
    runtime_trap_reset();
    KeBugCheckEx(1, 0, 0, 0, 0);
    KeBugCheckEx(2, 0, 0, 0, 0);
    KeBugCheckEx(3, 0, 0, 0, 0);
    if (runtime_trap_get_state()->HitCount != 3) {
        printf("FAIL: multiple calls HitCount: %lu (expected 3)\n",
               (unsigned long)runtime_trap_get_state()->HitCount);
        failures++;
    }

    /* Test 11: runtime_trap_was_hit returns false after reset */
    runtime_trap_reset();
    if (runtime_trap_was_hit()) {
        printf("FAIL: trap hit after second reset\n");
        failures++;
    }

    if (failures > 0) {
        printf("FAIL: %d failure(s)\n", failures);
        return 1;
    }

    printf("PASS\n");
    return 0;
}
