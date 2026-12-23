#ifndef LWK_RUNTIME_INTERNAL_H
#define LWK_RUNTIME_INTERNAL_H

#include "nt/ntdef.h"
#include "pe/import_audit.h"
#include "nt/amd64_unwind.h"
#include "runtime/guest_resources.h"
#include "runtime/debug_flags.h"

#include <signal.h>
#include <stdint.h>

/* Shared state between the lwk-runtime orchestrator and the extracted
 * execution backends.  Keep this private to src/tools. */
typedef struct _GPR_SNAPSHOT {
    uint64_t gpr[16]; /* x86 register encoding order: AX,CX,DX,BX,SP,BP,SI,DI,R8..R15 */
    uint64_t rip;
    uint64_t rflags;
} GPR_SNAPSHOT;

#define BYTE_SNAPSHOT 15u

typedef struct _PREFIX_INFO {
    size_t length;
    uint8_t rex;
    int operand_16;
    int gs_segment;
} PREFIX_INFO;

typedef struct _MEM_DECODE {
    int valid;
    uintptr_t ea;
    size_t end_offset;
    uint8_t modrm;
    unsigned reg_field;
    int8_t base_reg;
    int8_t index_reg;
} MEM_DECODE;

extern const char* const g_reg_names[16];
extern LWK_DEBUG_FLAGS_STATE g_debug_flags;
extern int g_debug_flags_initialized;
extern uint64_t g_nt_kernel_guest_base;
extern uint64_t g_nt_kernel_guest_size;
extern int g_df_enabled;
void copy_instruction_bytes(uintptr_t rip, uint8_t out[BYTE_SNAPSHOT]);
PREFIX_INFO parse_prefixes(const uint8_t* p);
uint64_t load_memory_value(uintptr_t ea, unsigned width);
void tracer_resume_flags(greg_t* raw);
void deep_search_root_start(uintptr_t entry, greg_t* raw);
void deep_search_on_retired(uintptr_t from, const GPR_SNAPSHOT* pre,
                            uintptr_t to, const GPR_SNAPSHOT* post,
                            greg_t* raw);
void deep_search_after_resume(greg_t* raw);
void deep_search_finish(void);
void deep_search_setup(void);

#include <ucontext.h>
#define MUT_REG_AT_SIGNAL (SIGRTMIN + 13)
#define TRACE_ALLOW_MAX_REGIONS 4
typedef struct _TRACE_ALLOW_REGION {
    uintptr_t start_rip;
    uintptr_t exit_rip;
    int fd; /* execute HWBP at start_rip, armed while native */
} TRACE_ALLOW_REGION;

extern int g_bp_slot_used;
int bp_slot_acquire(const char* owner, int kind);
void bp_slot_release(const char* owner);
int bp_slot_free(void);
extern TRACE_ALLOW_REGION g_trace_allow_regions[TRACE_ALLOW_MAX_REGIONS];
extern unsigned g_trace_allow_count;
extern int g_bcd_source_mutation_enabled;
extern uint64_t g_bcd_source_mutation_value;
extern unsigned g_bcd_source_mutation_hits;
extern int g_mut_reg_at_enabled;
extern uint64_t g_mut_reg_at_rva;
extern int g_mut_reg_at_reg;
extern uint64_t g_mut_reg_at_value;
extern unsigned g_mut_reg_at_target;
extern unsigned g_mut_reg_at_seen;
extern unsigned g_mut_reg_at_applied;
extern int g_mut_reg_at_hwbp_fd;
extern uintptr_t g_mut_reg_at_hwbp_addr;
extern int g_mut_reg_at_hwbp_armed;
extern int g_mut_reg_at_hwbp_action_installed;
extern uint64_t g_mut_cookie_jcc_offset;
extern unsigned g_mut_cookie_jcc_applied;
extern int g_force_one_predicates;
extern int g_force_zero_predicates;
void parse_reg_at_mutation(void);
void apply_reg_at_mutation(greg_t* raw, uintptr_t rip);
int mut_reg_at_under_single_step(uintptr_t target);
void disarm_mut_reg_at_hwbp(void);
void install_mut_reg_at_hwbp(void);
void apply_bcd_source_mutation(greg_t* raw, uintptr_t rip);
void apply_cookie_jcc_mutation(greg_t* raw, uintptr_t rip);
void trace_local_rcx_chain(const GPR_SNAPSHOT* current);
int is_zero_predicate_rip(uintptr_t rip);
void force_one_predicate(greg_t* raw, uintptr_t rip);

#include "pe/pe_loader.h"
extern PE_IMPORT_AUDIT_REPORT g_identity_report;
void exercise_target_guest_code_map(void);
void print_import_seed_snapshot(const PE_IMAGE* image);
void exercise_target_guest_code_cpu(void);
void exercise_target_guest_image_cpu(const PE_IMAGE* image);
void exercise_divergent_rip_relative_identity(void);
void exercise_shared_image_alias_identity(void);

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
