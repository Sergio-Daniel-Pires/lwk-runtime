#ifndef LWK_RUNTIME_TRACE_CONTROL_H
#define LWK_RUNTIME_TRACE_CONTROL_H

#include "runtime/lwk_runtime_internal.h"

/* Module API for src/runtime/trace_control.c (exported across translation units). */
void trace_ignore_abort_fast_path(uintptr_t rip);
int configure_trace_ignore_pairs(void);
int configure_trace_allow_pairs(void);
void trace_ignore_async_handler(int signal_number, siginfo_t* info, void* context_ptr);
void trace_allow_return_handler(int signal_number, siginfo_t* info, void* context_ptr);
int install_trace_allow_regions(void);
void disarm_trace_allow_regions(void);
int trace_allow_exit_check(uintptr_t rip);

#endif /* LWK_RUNTIME_TRACE_CONTROL_H */
