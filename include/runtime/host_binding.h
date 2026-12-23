#ifndef LWK_RUNTIME_HOST_BINDING_H
#define LWK_RUNTIME_HOST_BINDING_H

#include "runtime/lwk_runtime_internal.h"

/* Module API for src/runtime/host_binding.c (exported across translation units). */
extern struct _LWK_IMPORT_REDIRECT g_import_redirect;
void check_last_binding_host_leak(const char* where);
void lwk_host_binding_return_trampoline(void);
extern HOST_BINDING_FRAME g_host_binding_frames[HOST_BINDING_MAX_DEPTH];
extern HOST_BINDING_FRAME* g_host_binding_top;
extern unsigned g_host_binding_depth;
extern uint64_t g_host_binding_trampoline_uses;
extern uint64_t g_last_binding_rax;

#endif /* LWK_RUNTIME_HOST_BINDING_H */
