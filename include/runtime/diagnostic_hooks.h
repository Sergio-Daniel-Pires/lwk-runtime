#ifndef LWK_RUNTIME_DIAGNOSTIC_HOOKS_H
#define LWK_RUNTIME_DIAGNOSTIC_HOOKS_H

#include "runtime/lwk_runtime_internal.h"

/* Module API for src/runtime/diagnostic_hooks.c (exported across translation units). */
void record_guest_register_escapes(const greg_t* regs);
uint64_t trap_audit_stack_hash(uintptr_t start, size_t size);
void trap_audit_cleanup(TRAP_AUDIT* audit);
int db_causal_diagnostics_enabled(void);
void db_loop_log(const GPR_SNAPSHOT* current);
void register_guest_stack_window(uint64_t guest_rsp, uint64_t host_rsp);
GUEST_DB_RESULT deliver_guest_db_and_return(ucontext_t* ctx, const GPR_SNAPSHOT* current, int tracer_owned);
int virtualize_resume_sensitive_instruction(ucontext_t* ctx);
int trace_events_budget_reached(void);
void stub_stack_diff_flush(void);
void stub_stack_capture(uint64_t guest_va, uintptr_t guest_rsp);
void stack_watch_step(const greg_t* raw);
void regdump_step(const greg_t* raw);
extern uint64_t g_stack_write_sequence;
extern sigjmp_buf g_crash_jump;
extern CRASH_RESULT g_crash;
extern LWK_HOST_SIGNAL_STACK g_host_signal_stack;
extern volatile sig_atomic_t g_segv_handler_active;
extern volatile sig_atomic_t g_spin_trace_left;
extern volatile sig_atomic_t g_spin_trace_done;
extern uintptr_t g_spin_trace_origin;
extern uint64_t g_kernel_va_faults;
extern uint64_t g_noncanonical_faults;
extern int g_stack_write_trace_enabled;
extern volatile sig_atomic_t g_stack_write_pending;
extern STACK_WRITE_EVENT g_stack_write_pending_event;
extern STACK_WRITE_EVENT g_stack_write_events[8192];
extern unsigned g_stack_write_event_count;
extern uintptr_t g_regdump_rva;
extern uint64_t g_regdump_from;
extern uint64_t g_regdump_limit;

#endif /* LWK_RUNTIME_DIAGNOSTIC_HOOKS_H */
