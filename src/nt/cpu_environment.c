#include "nt/cpu_environment.h"
#include "nt/runtime_event_trace.h"
#include <string.h>

static LWK_CPU_ENVIRONMENT g_cpu = {
    "GenuineIntel", 1, 0, 0, 0, 0, 0, 0
};

void lwk_cpu_environment_reset(void) {
    memset(&g_cpu, 0, sizeof(g_cpu));
    memcpy(g_cpu.Vendor, "GenuineIntel", 12);
    g_cpu.MaximumBasicLeaf = 1;
}

void lwk_cpu_environment_get(LWK_CPU_ENVIRONMENT* out) {
    if (out) *out = g_cpu;
}

void lwk_cpu_environment_set(const LWK_CPU_ENVIRONMENT* value) {
    if (!value) return;
    g_cpu = *value;
    g_cpu.Vendor[sizeof(g_cpu.Vendor) - 1] = 0;
}

void lwk_cpuid(ULONG leaf, ULONG subleaf, ULONG regs[4]) {
    if (!regs) return;
    memset(regs, 0, sizeof(ULONG) * 4);
    if (leaf == 0) {
        regs[0] = g_cpu.MaximumBasicLeaf;
        memcpy(&regs[1], g_cpu.Vendor + 0, 4);
        memcpy(&regs[3], g_cpu.Vendor + 4, 4);
        memcpy(&regs[2], g_cpu.Vendor + 8, 4);
    } else if (leaf == 1 && subleaf == 0) {
        regs[2] = g_cpu.FeatureEcx;
        regs[3] = g_cpu.FeatureEdx;
    }
    runtime_trace_event("CPUID", leaf, subleaf, regs[0], regs[1],
                        regs[2], STATUS_SUCCESS, NULL);
}

NTSTATUS lwk_read_msr(uint32_t msr, uint64_t* value) {
    if (!value) return STATUS_INVALID_PARAMETER;
    switch (msr) {
        case LWK_MSR_DEBUGCTL: *value = g_cpu.DebugCtl; break;
        case LWK_MSR_LBR_FROM: *value = g_cpu.LbrFrom; break;
        case LWK_MSR_LBR_FROM + 1: *value = g_cpu.LbrTo; break;
        case LWK_MSR_LASTBRANCH_TOS: *value = g_cpu.LastBranchTos; break;
        default:
            *value = 0;
            runtime_trace_event("RDMSR", msr, 0, 0, 0, 0,
                                STATUS_NOT_SUPPORTED, "unmodeled MSR");
            return STATUS_NOT_SUPPORTED;
    }
    runtime_trace_event("RDMSR", msr, 0, 0, 0, (uintptr_t)*value,
                        STATUS_SUCCESS, NULL);
    return STATUS_SUCCESS;
}
