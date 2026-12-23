#ifndef LWK_RUNTIME_EXEC_PROBES_H
#define LWK_RUNTIME_EXEC_PROBES_H

#include "runtime/lwk_runtime_internal.h"

/* Module API for src/runtime/exec_probes.c (exported across translation units). */
int install_exec_probe_list(const char* list);
void disable_exec_probe(void);
int open_execute_hwbp(uintptr_t address, pid_t tid);
int open_allow_hwbp(uintptr_t address, pid_t tid);
int open_allow_return_hwbp(uintptr_t address, pid_t tid);
int allow_step_over_call_return(uintptr_t prev_rip, uintptr_t rsp, uintptr_t* ret_out);

#endif /* LWK_RUNTIME_EXEC_PROBES_H */
