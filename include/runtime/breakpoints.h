#ifndef LWK_RUNTIME_BREAKPOINTS_H
#define LWK_RUNTIME_BREAKPOINTS_H

#include "runtime/lwk_runtime_internal.h"

/* Module API for src/runtime/breakpoints.c (exported across translation units). */
int install_frame_return_breakpoint(FRAME_RETURN_BREAKPOINT* bp, uintptr_t address);
int install_cmov_sink_probe(CMOV_SINK_PROBE* probe, uintptr_t address);
int cmov_sink_probe_hit(uintptr_t rip, const greg_t* raw);
void disable_cmov_sink_probes(void);
void disable_frame_return_breakpoints(void);
int frame_return_breakpoint_hit(uintptr_t rip);
int install_breakpoint(BREAKPOINT* bp, uintptr_t address);
void restore_breakpoint(BREAKPOINT* bp);
void loop_trace_stop(greg_t* raw, const char* reason);
int host_swap_bp_dispatch(greg_t* raw, int is_breakpoint, int trap_code);
extern FILE* g_loop_trace_fp;

#endif /* LWK_RUNTIME_BREAKPOINTS_H */
