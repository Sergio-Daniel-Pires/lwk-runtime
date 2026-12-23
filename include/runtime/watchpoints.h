#ifndef LWK_RUNTIME_WATCHPOINTS_H
#define LWK_RUNTIME_WATCHPOINTS_H

#include "runtime/lwk_runtime_internal.h"

/* Module API for src/runtime/watchpoints.c (exported across translation units). */
int install_hwwrite_watchpoint(uintptr_t ea);
int install_state_watchpoint(uintptr_t ea);
int install_tf_slot_watchpoint(uintptr_t ea);
void disable_hwwrite_watchpoint(void);
int install_anchor_exec_watchpoint(uintptr_t rip);
void anchor_hwbp_handler(int signal_number, siginfo_t* info, void* context_ptr);
int install_consumer_exec_watchpoint(uintptr_t rip);
void consumer_hwbp_handler(int signal_number, siginfo_t* info, void* context_ptr);
void tf_slot_hwbp_handler(int signal_number, siginfo_t* info, void* context_ptr);
void hwwrite_hwbp_handler(int signal_number, siginfo_t* info, void* context_ptr);
void disable_state_watchpoint(void);
void record_state_watchpoint_hit(const GPR_SNAPSHOT* current);
extern uintptr_t g_hwwrite_anchor_rip;
extern uintptr_t g_hwwrite_consumer_rip;

#endif /* LWK_RUNTIME_WATCHPOINTS_H */
