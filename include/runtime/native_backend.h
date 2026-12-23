#ifndef LWK_RUNTIME_NATIVE_BACKEND_H
#define LWK_RUNTIME_NATIVE_BACKEND_H

#include "runtime/lwk_runtime_internal.h"

/* Module API for src/runtime/native_backend.c (exported across translation units). */
void native_return_gate_handler(int signal_number, siginfo_t* info, void* opaque);
void trap_handler(int signal_number, siginfo_t* info, void* context_ptr);
void run_strict_unsupported_negative_test(void);
int install_signal_handlers(struct sigaction* old_segv, struct sigaction* old_trap);

#endif /* LWK_RUNTIME_NATIVE_BACKEND_H */
