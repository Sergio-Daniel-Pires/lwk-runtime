#include "nt/cpu_environment.h"
#include "nt/kernel_callbacks.h"
#include <stdio.h>

static int failures;
#define CHECK(c, m) do { if (!(c)) { printf("FAIL: %s\n", m); failures++; } } while (0)

int main(void) {
    LWK_CPU_ENVIRONMENT cpu;
    ULONG regs[4];
    uint64_t value;
    void* cookie = NULL;

    lwk_cpu_environment_reset();
    lwk_cpu_environment_get(&cpu);
    cpu.FeatureEcx = 0x1234;
    cpu.DebugCtl = 0x55;
    cpu.LbrFrom = 0x1000;
    cpu.LbrTo = 0x2000;
    lwk_cpu_environment_set(&cpu);
    lwk_cpuid(1, 0, regs);
    CHECK(regs[2] == 0x1234, "CPUID feature bits are configurable");
    CHECK(lwk_read_msr(LWK_MSR_DEBUGCTL, &value) == (NTSTATUS)STATUS_SUCCESS && value == 0x55,
          "DEBUGCTL MSR is modeled");
    CHECK(lwk_read_msr(0xDEAD, &value) == (NTSTATUS)STATUS_NOT_SUPPORTED,
          "unknown MSR remains observable as unsupported");

    CHECK(PsSetCreateThreadNotifyRoutine((void*)1) == (NTSTATUS)STATUS_SUCCESS,
          "thread callback registers");
    CHECK(PsRemoveCreateThreadNotifyRoutine((void*)1) == (NTSTATUS)STATUS_SUCCESS,
          "thread callback unregisters");
    CHECK(ObRegisterCallbacks((void*)2, &cookie) == (NTSTATUS)STATUS_SUCCESS && cookie == (void*)2,
          "object callback registers");
    ObUnRegisterCallbacks(cookie);
    CHECK(CmRegisterCallbackEx((void*)3, NULL, NULL, NULL, &cookie, NULL) == (NTSTATUS)STATUS_SUCCESS,
          "registry callback registers");
    CHECK(CmUnRegisterCallback(cookie) == (NTSTATUS)STATUS_SUCCESS,
          "registry callback unregisters");

    if (failures) {
        printf("FAIL: %d failure(s)\n", failures);
        return 1;
    }
    printf("PASS\n");
    return 0;
}
