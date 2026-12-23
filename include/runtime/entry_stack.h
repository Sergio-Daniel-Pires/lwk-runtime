#ifndef LWK_RUNTIME_ENTRY_STACK_H
#define LWK_RUNTIME_ENTRY_STACK_H

#include "runtime/lwk_runtime_internal.h"

/* Module API for src/runtime/entry_stack.c (exported across translation units). */
extern NTSTATUS g_driver_status;
int setup_guest_entry_arguments(DRIVER_OBJECT* host_driver, UNICODE_STRING* host_registry, const WCHAR* host_buffer, DRIVER_OBJECT** entry_driver, UNICODE_STRING** entry_registry);
void teardown_guest_entry_arguments(DRIVER_OBJECT* host_driver);
void intervene_gap_load(const GPR_SNAPSHOT* regs);
void intervene_state_bit62(const GPR_SNAPSHOT* regs);
void intervene_reducer_inputs(const GPR_SNAPSHOT* regs);
void stack_write_trace_enable(void);
int stack_write_address(uintptr_t ea);
void stack_write_trace_print(const STACK_WRITE_EVENT* event);
void stack_snapshot_capture(unsigned phase, const char* name);
int stack_snapshot_value(unsigned phase, uintptr_t ea, uint64_t* value);
void stack_snapshot_print_critical(void);
int call_driver_entry_on_clean_stack(PDRIVER_INITIALIZE entry, PDRIVER_OBJECT driver, PUNICODE_STRING registry_path);
void destroy_driver_stack(void);
void clear_trace_flag(void);
void cleanup_runtime(struct sigaction* old_segv, struct sigaction* old_trap);
void apply_slot_160_mutation(uintptr_t slot_160_ea, const char* phase);
extern uint64_t g_last_binding_guest_va;
extern int g_last_binding_rax_reported;

#endif /* LWK_RUNTIME_ENTRY_STACK_H */
