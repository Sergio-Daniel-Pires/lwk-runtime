#ifndef LWK_RUNTIME_SNAPSHOTS_H
#define LWK_RUNTIME_SNAPSHOTS_H

#include "runtime/lwk_runtime_internal.h"

/* Module API for src/runtime/snapshots.c (exported across translation units). */
uint64_t load_memory_value(uintptr_t ea, unsigned width);
extern LWK_GUEST_STACK g_guest_stack;
extern LWK_GUEST_RETURN_GATE g_native_gate;
extern void* g_driver_stack;
void early_snapshot_capture(unsigned phase, const char* name);
void early_snapshot_print_candidate(uintptr_t ea);
void print_context_registers(const char* phase, const ucontext_t* context);
void print_stack_aliases(const char* phase, uintptr_t rsp, uintptr_t recalculated_ea);
void dump_restored_frame(const char* phase, unsigned snapshot_phase, uintptr_t rsp, const ucontext_t* context);
void print_context_diff(void);
void print_stack_page_diff(void);
void log_rsp_edge(const GPR_SNAPSHOT* before, const GPR_SNAPSHOT* after);
void capture_candidate(const GPR_SNAPSHOT* regs);
void capture_state_snapshot(const GPR_SNAPSHOT* regs);
extern uint8_t* g_stack_snapshots[STACK_SNAPSHOT_COUNT];
extern uint8_t* g_early_snapshots[EARLY_SNAPSHOT_COUNT];
extern uintptr_t g_stack_snapshot_base;
extern size_t g_stack_snapshot_size;
extern uintptr_t g_critical_ea;
extern uintptr_t g_saved_critical_ea;
extern ucontext_t g_context_before_make;
extern int g_context_before_make_valid;
extern ucontext_t g_driver_context;
extern PDRIVER_INITIALIZE g_driver_entry;
extern PDRIVER_OBJECT g_driver_object;
extern PUNICODE_STRING g_registry_path;
extern LWK_NATIVE_CONTEXT g_native_context;
extern volatile sig_atomic_t g_native_gate_seen;
extern volatile sig_atomic_t g_native_gate_error;
extern uint64_t g_next_execution_id;
extern LWK_NATIVE_FRAME_STACK g_native_frames;
extern LWK_NATIVE_FRAME* g_native_frame;

#endif /* LWK_RUNTIME_SNAPSHOTS_H */
