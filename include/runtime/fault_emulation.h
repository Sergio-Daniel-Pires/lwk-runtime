#ifndef LWK_RUNTIME_FAULT_EMULATION_H
#define LWK_RUNTIME_FAULT_EMULATION_H

#include "runtime/lwk_runtime_internal.h"

/* Module API for src/runtime/fault_emulation.c (exported across translation units). */
int redirect_legacy_image_fault(siginfo_t* info, ucontext_t* ctx);
int fault_tx_trace_enabled(void);
int fault_tx_begin(uintptr_t rip);
int fault_tx_is_target_rip(uintptr_t rip);
void fault_tx_dump_code(void);
void fault_tx_log_mapping(const char* phase, uint64_t guest, size_t width, guest_access_t access);
int emulate_guest_memory_fault(siginfo_t* info, ucontext_t* ctx);
void restore_redirected_guest_registers(greg_t* raw, uintptr_t resume_rip, const char* reason);
int redirect_guest_pointer_fault(siginfo_t* info, ucontext_t* ctx);
int exercise_guest_pool_memory(void);
extern volatile sig_atomic_t g_fault_tx_active;
extern uint64_t g_priv_reg_emulations;
extern uint64_t g_priv_flags_emulations;
extern volatile sig_atomic_t g_guest_register_restore_count;

#endif /* LWK_RUNTIME_FAULT_EMULATION_H */
