#ifndef CPU_ENVIRONMENT_H
#define CPU_ENVIRONMENT_H

#include "nt/ntdef.h"

#define LWK_MSR_DEBUGCTL 0x1D9
#define LWK_MSR_LBR_FROM 0x680
#define LWK_MSR_LBR_TO   0x6BF
#define LWK_MSR_LASTBRANCH_TOS 0x1C9

typedef struct _LWK_CPU_ENVIRONMENT {
    char Vendor[13];
    ULONG MaximumBasicLeaf;
    ULONG FeatureEcx;
    ULONG FeatureEdx;
    uint64_t DebugCtl;
    uint64_t LbrFrom;
    uint64_t LbrTo;
    uint64_t LastBranchTos;
} LWK_CPU_ENVIRONMENT;

void lwk_cpu_environment_reset(void);
void lwk_cpu_environment_get(LWK_CPU_ENVIRONMENT* out);
void lwk_cpu_environment_set(const LWK_CPU_ENVIRONMENT* value);
void lwk_cpuid(ULONG leaf, ULONG subleaf, ULONG regs[4]);
void lwk_cpuid_raptorlake(ULONG leaf, ULONG subleaf, ULONG regs[4]);
void lwk_cpuid_host(ULONG leaf, ULONG subleaf, ULONG regs[4]);
NTSTATUS lwk_read_msr(uint32_t msr, uint64_t* value);
NTSTATUS lwk_write_msr(uint32_t msr, uint64_t value);

#endif
