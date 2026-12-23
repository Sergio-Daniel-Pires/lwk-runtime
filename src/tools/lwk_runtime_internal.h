#ifndef LWK_RUNTIME_INTERNAL_H
#define LWK_RUNTIME_INTERNAL_H

#include "nt/ntdef.h"
#include "nt/amd64_unwind.h"
#include "runtime/guest_resources.h"

#include <signal.h>
#include <stdint.h>

/* Shared state between the lwk-runtime orchestrator and the extracted
 * execution backends.  Keep this private to src/tools. */
typedef struct _GPR_SNAPSHOT {
    uint64_t gpr[16]; /* x86 register encoding order: AX,CX,DX,BX,SP,BP,SI,DI,R8..R15 */
    uint64_t rip;
    uint64_t rflags;
} GPR_SNAPSHOT;

extern uintptr_t g_image_base;
extern uintptr_t g_image_end;
extern LWK_GUEST_STACK g_guest_stack;
extern LWK_GUEST_RETURN_GATE g_native_gate;
extern NTSTATUS g_driver_status;
extern void* g_driver_stack;
extern uint64_t g_gs_kpcr_guest;
extern uintptr_t g_prev_rip;
extern GPR_SNAPSHOT g_prev_regs;
extern uint64_t g_p33_step;
extern volatile sig_atomic_t g_trace_active;
extern uint64_t g_trace_max_steps;
extern int g_trace_count_only;
extern uint64_t g_stepdump_to;
extern int g_pushfq_leak_log;
extern int g_rdtsc_pin_enabled;
extern uint64_t g_rdtsc_pin_value;
extern int g_rktrace_fd;
extern int g_rktrace_raw_fd;
extern unsigned g_cpuid_emu_count;
extern uintptr_t g_driver_object_guest;
extern uintptr_t g_driver_object_host;
extern int g_hwwrite_armed;
extern uintptr_t g_hwwrite_ea;
extern int g_hwwrite_fd;
extern volatile sig_atomic_t g_single_step_disabled;
extern uintptr_t g_trace_start_address;
void release_cpuid_hwbp(void);
int install_hwwrite_watchpoint(uintptr_t ea);

#define LWK_CPUID_SITE_RVA_COUNT 11
extern const uint64_t g_cpuid_site_rvas[LWK_CPUID_SITE_RVA_COUNT];

#define HOST_BINDING_ARG_WINDOW 0x800u

void rktrace_emit_pre(const GPR_SNAPSHOT* regs);
void cpuid_emu_for_rip(uintptr_t rip, ULONG leaf, ULONG subleaf, ULONG regs[4]);
void cpuid_emu_note(uintptr_t rip);
void lwk_runtime_post_driver_defer_start_bp(void);
void run_post_driver_phase(NTSTATUS status);
void post_driver_log_device_namespace(const char* phase);
void post_driver_probe_device_ioctl(void);
void post_driver_probe_lifecycle(void);
void post_driver_ipc_server(void);

#endif /* LWK_RUNTIME_INTERNAL_H */
