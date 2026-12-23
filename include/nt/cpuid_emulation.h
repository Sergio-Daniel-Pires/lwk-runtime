#ifndef LWK_NT_CPUID_EMULATION_H
#define LWK_NT_CPUID_EMULATION_H

#include "runtime/lwk_runtime_internal.h"

/* Module API for src/nt/cpuid_emulation.c (exported across translation units). */
extern unsigned g_cpuid_emu_count;
void release_cpuid_hwbp(void);
extern const uint64_t g_cpuid_site_rvas[LWK_CPUID_SITE_RVA_COUNT];
void cpuid_emu_for_rip(uintptr_t rip, ULONG leaf, ULONG subleaf, ULONG regs[4]);
void cpuid_emu_note(uintptr_t rip);
void install_cpuid_ud2_patches(void);
void install_cpuid_traps(void);
int emulate_cpuid_trap(ucontext_t* context);
int install_cpuid_hwbp(void);
extern int g_cpuid_traps_installed;
extern int g_cpuid_deferred_after_stub;
extern unsigned long g_guest_api_dispatch_count;
extern unsigned g_cpuid_hwbp_count;

#endif /* LWK_NT_CPUID_EMULATION_H */
