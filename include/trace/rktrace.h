#ifndef LWK_TRACE_RKTRACE_H
#define LWK_TRACE_RKTRACE_H

#include "runtime/lwk_runtime_internal.h"

/* Module API for src/trace/rktrace.c (exported across translation units). */
extern uint64_t g_trace_max_steps;
extern uint64_t g_stepdump_to;
extern int g_pushfq_leak_log;
extern int g_rdtsc_pin_enabled;
extern uint64_t g_rdtsc_pin_value;
extern int g_rktrace_fd;
extern int g_rktrace_raw_fd;
extern uintptr_t g_trace_start_address;
void rktrace_emit_pre(const GPR_SNAPSHOT* regs);
int rktrace_write_all(const void* data, size_t size);
void rktrace_observe_frame14(const GPR_SNAPSHOT* regs);
void rktrace_close(void);
int rktrace_fill_sha256(uint8_t digest[32]);
void trace_count_progress_maybe(uintptr_t rip);
extern int g_rktrace_v2;
extern uint64_t g_stepdump_from;
extern uintptr_t g_trace_stop_rip;
extern uint64_t g_trace_event_count;
extern volatile sig_atomic_t g_trace_events_stopped;
extern int g_trace_raw;
extern uint64_t g_rdtsc_pin_hits;

#endif /* LWK_TRACE_RKTRACE_H */
