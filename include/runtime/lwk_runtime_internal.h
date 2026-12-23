#ifndef LWK_RUNTIME_INTERNAL_H
#define LWK_RUNTIME_INTERNAL_H


#include "pe/pe_loader.h"
#include "pe/pe_format.h"
#include "pe/import_audit.h"
#include "pe/import_address_space.h"
#include "pe/import_registry.h"
#include "nt/guest_module_registry.h"
#include "nt/stub_override.h"
#include "driver/driver_runtime.h"
#include "driver/dispatch.h"
#include "driver/device.h"
#include "driver/irp.h"
#include "driver/log.h"
#include "trace/lwk_chunk.h"
#include "runtime/memory_region.h"
#include "runtime/host_stacks.h"
#include "runtime/guest_resources.h"
#include "runtime/native_stack.h"
#include "runtime/execution_domain.h"
#include "runtime/native_frames.h"
#include "runtime/tsc_control.h"
#include "nt/guest_ptr.h"
#include "nt/guest_memory_operand.h"
#include "nt/privileged_register.h"
#include "nt/sync_stubs.h"
#include "nt/timer_stubs.h"
#include "nt/file_stubs.h"
#include "nt/fs_core.h"
#include "nt/kuser_shared_data.h"
#include "nt/trap_stubs.h"
#include "nt/object_manager.h"
#include "nt/pool_stubs.h"
#include "nt/runtime_trace.h"
#include "nt/runtime_event_trace.h"
#include "nt/trace_ring.h"
#include "runtime/address_space.h"
#include "runtime/scheduler.h"
#include "nt/ntstatus_decode.h"
#include "nt/nt_image_fetch.h"
#include "nt/utf16.h"
#include "nt/guest_exception.h"
#include "nt/cpu_environment.h"
#include "nt/process_registry.h"
#include "nt/page_provider.h"
#include "nt/amd64_unwind.h"
#include "nt/exception_dispatch.h"
#include "nt/c_specific_handler.h"
#include "nt/kernel_profile.h"
#include "nt/kernel_execution_context.h"
#include "nt/page_table.h"
#include "nt/thread_environment.h"
#include "nt/list_entry.h"
#include "nt/guest_copy.h"
#include "nt/module_runtime.h"
#include "nt/guest_address_profile.h"
#include "nt/amd64_processor_layout.h"

#include "nt/kernel_callbacks.h"
#include "nt/system_stubs.h"
#include "lwk_ipc_proto.h"
#include "runtime/engine_files.h"
#include "runtime/target_profile.h"
#include "runtime/support_modules.h"
#include "runtime/env_snapshot.h"
#include "runtime/guest_leak_audit.h"
#include "runtime/unicorn_backend.h"
#include "nt/platform/platform.h"

#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#endif

#ifndef _WIN32
#include <signal.h>
#include <setjmp.h>
#include <time.h>
#include <ucontext.h>
#include "runtime/debug_flags.h"
#include <unistd.h>

extern void* RtlPcToFileHeader(void* PcValue, void** BaseOfImage);
extern uint32_t DbgPrompt(const char* Prompt, void* Response, uint32_t Length);
#include <errno.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <fcntl.h>
#include <linux/perf_event.h>
#include <linux/hw_breakpoint.h>
#include <asm/prctl.h>
#ifndef TRAP_PERF
#define TRAP_PERF 6
#endif
#ifndef PERF_ATTR_SIGTRAP_BIT
#define PERF_ATTR_SIGTRAP_BIT 1u
#endif
#ifndef MAP_STACK
#define MAP_STACK 0
#endif

#ifndef ARCH_SET_GS
#define ARCH_SET_GS 0x1001
#endif
#endif

#ifndef TARGET_DRIVER_PATH
#define TARGET_DRIVER_PATH "data/drivers/target_driver_newest.sys"
#endif

/* Shared types and declarations for the split lwk-runtime modules. */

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


/* Moved shared typedefs. */
typedef enum {
    STEP_PROFILE_HANDLER_ENTRY = 0,
    STEP_PROFILE_TRAP_AUDIT_INIT,
    STEP_PROFILE_DISPATCH,
    STEP_PROFILE_CLASSIFY,
    STEP_PROFILE_TRAP_BOOKKEEPING,
    STEP_PROFILE_RKTRACE_EMIT,
    STEP_PROFILE_LOCAL_CHAIN,
    STEP_PROFILE_GUEST_DB,
    STEP_PROFILE_FIXED_RIP_DIAG,
    STEP_PROFILE_SNAPSHOT_MUTATE,
    STEP_PROFILE_LEAK_AUDIT,
    STEP_PROFILE_AUDIT_SUITE,
    STEP_PROFILE_STEP_BOOKKEEPING,
    STEP_PROFILE_HANDLER_REST,
    STEP_PROFILE_HANDLER_TOTAL,
    STEP_PROFILE_RKTRACE_CHUNK_PART,
    STEP_PROFILE_MATERIALIZE_PART,
    STEP_PROFILE_ENTRY_AUX,
    STEP_PROFILE_PROVENANCE,
    STEP_PROFILE_COUNT
} STEP_PROFILE_SLOT;

typedef struct _STEP_PROFILE_SCOPE {
    uint64_t start;
    uint64_t mark;
} STEP_PROFILE_SCOPE;

typedef enum _VALUE_SOURCE_KIND {
    VALUE_SOURCE_UNKNOWN = 0,
    VALUE_SOURCE_REGISTER,
    VALUE_SOURCE_IMMEDIATE,
    VALUE_SOURCE_MEMORY,
    VALUE_SOURCE_LEA,
    VALUE_SOURCE_ARITHMETIC
} VALUE_SOURCE_KIND;

typedef struct _MEM_WRITE_EVENT {
    uint64_t sequence;
    uintptr_t rip;
    uintptr_t ea;
    uint64_t old_value;
    uint64_t value;
    uint8_t width;
    int8_t source_reg;
    uint8_t source_kind;
    uint8_t bytes[BYTE_SNAPSHOT];
    GPR_SNAPSHOT pre;
} MEM_WRITE_EVENT;

typedef struct _REG_EVENT {
    uint64_t sequence;
    uintptr_t rip;
    uint64_t old_value;
    uint64_t new_value;
    int8_t reg;
    int8_t source_reg;
    uint8_t source_kind;
    uintptr_t source_ea;
    uint64_t source_value;
    uint8_t bytes[BYTE_SNAPSHOT];
} REG_EVENT;

typedef enum _BRANCH_KIND {
    BRANCH_DIRECT_CALL = 1,
    BRANCH_DIRECT_JMP,
    BRANCH_INDIRECT_CALL,
    BRANCH_INDIRECT_JMP,
    BRANCH_CONDITIONAL_TAKEN,
    BRANCH_CONDITIONAL_NOT_TAKEN,
    BRANCH_RETURN
} BRANCH_KIND;

typedef struct _BRANCH_EVENT {
    uint64_t sequence;
    uintptr_t from;
    uintptr_t to;
    uint64_t rflags;
    uint8_t kind;
    uint8_t bytes[BYTE_SNAPSHOT];
} BRANCH_EVENT;

typedef struct _ZF_WRITE_EVENT {
    uint64_t sequence;
    uint64_t step;
    uintptr_t rip;
    uint64_t rflags_before;
    uint64_t rflags_after;
    uint64_t operand1;
    uint64_t operand2;
    uint64_t result;
    uint8_t zf_before;
    uint8_t zf_after;
    uint8_t bytes[BYTE_SNAPSHOT];
} ZF_WRITE_EVENT;

typedef struct _CMOV_GATE_OCCURRENCE {
    uint64_t step;
    GPR_SNAPSHOT before;
    GPR_SNAPSHOT after;
    ZF_WRITE_EVENT zf_writer;
    int zf_writer_valid;
    uint64_t selected;
    uint64_t slot_638;
    uint64_t dispatcher_target;
    int slot_valid;
    int dispatcher_valid;
} CMOV_GATE_OCCURRENCE;

typedef struct _GS_ACCESS_EVENT {
    uint64_t step;
    uintptr_t rip;
    uintptr_t root_gs;
    uintptr_t base_pointer;
    uintptr_t ea;
    uint64_t gs_offset;
    int64_t struct_offset;
    uint64_t value;
    uint8_t width;
    uint8_t access;
    uint8_t derived;
} GS_ACCESS_EVENT;

typedef struct _PENDING_WRITE {
    int valid;
    MEM_WRITE_EVENT event;
} PENDING_WRITE;

typedef struct _BREAKPOINT {
    uintptr_t address;
    uint8_t original;
    int installed;
} BREAKPOINT;

typedef struct _CANDIDATE_RESULT {
    int captured;
    uintptr_t read_rip;
    uintptr_t ea;
    uint64_t value;
    GPR_SNAPSHOT regs;
    int writer_found;
    MEM_WRITE_EVENT writer;
} CANDIDATE_RESULT;

typedef struct _STATE_SNAPSHOT {
    uint64_t step;
    uintptr_t state_base;
    uint8_t bytes[0x200];
} STATE_SNAPSHOT;

typedef struct _RAX_TRACE_EVENT {
    uintptr_t rip;
    uint64_t rax;
} RAX_TRACE_EVENT;

typedef struct _WATCHPOINT_HIT {
    uint64_t step;
    uintptr_t rip;
    uintptr_t ea;
    uint64_t value;
} WATCHPOINT_HIT;

typedef struct _BP_SLOT_OWNER {
    const char* owner;
    int kind; /* 0 = exec, 1 = write */
    int in_use;
} BP_SLOT_OWNER;

typedef struct _FRAME_RETURN_BREAKPOINT {
    int fd;
    unsigned frame_id;
    uintptr_t address;
    unsigned hits;
} FRAME_RETURN_BREAKPOINT;

typedef struct _CMOV_SINK_PROBE {
    int fd;
    uintptr_t address;
    volatile sig_atomic_t hits;
    volatile sig_atomic_t captured;
    volatile uintptr_t rip;
    volatile uint64_t rflags;
    volatile uint64_t rcx;
    volatile uint64_t r13;
    volatile uint64_t rsp;
    volatile uint64_t rsp70;
} CMOV_SINK_PROBE;

typedef struct _LWK_TRACE_IGNORE_REGION {
    uintptr_t start_rip;
    uintptr_t end_rip;
    int entry_dr;
    int exit_dr;
    int active;
    uint64_t enter_count;
    uint64_t exit_count;
} LWK_TRACE_IGNORE_REGION;

typedef enum _TRACE_IGNORE_STATE {
    TRACE_IGNORE_IDLE = 0,
    TRACE_IGNORE_IN_REGION,
    TRACE_IGNORE_REARM_PENDING
} TRACE_IGNORE_STATE;

typedef enum _TRACE_IGNORE_WRITE_REASON {
    IGNORE_WRITE_NONE = 0,
    IGNORE_WRITE_HEAD_A_ENTER,
    IGNORE_WRITE_SIGRT_EXIT,
    IGNORE_WRITE_FAILSAFE,
    IGNORE_WRITE_TEARDOWN
} TRACE_IGNORE_WRITE_REASON;

typedef enum _TRACE_IGNORE_DEBUG_STAGE {
    IGNDBG_NONE = 0,
    IGNDBG_ENTRY_PRE,
    IGNDBG_ENTRY_POST,
    IGNDBG_SIGRT_PRE,
    IGNDBG_SIGRT_POST_RAW,
    IGNDBG_SIGRT_POST_DEBUG,
    IGNDBG_TRAP_RAW,
    IGNDBG_TRAP_CLASSIFIED,
    IGNDBG_TRAP_POST_OBSERVE_FLAGS,
    IGNDBG_TRAP_POST_NOTE_TRAP,
    IGNDBG_TRAP_BEFORE_GUEST_DB,
    IGNDBG_TRAP_BEFORE_EMIT,
    IGNDBG_TRAP_RESUME
} TRACE_IGNORE_DEBUG_STAGE;

typedef struct _TRACE_IGNORE_ASYNC_STATE {
    volatile sig_atomic_t state;
    volatile sig_atomic_t epoch;
    volatile sig_atomic_t entry_hits;
    volatile sig_atomic_t exit_hits;
    volatile sig_atomic_t signal_hits;
    volatile sig_atomic_t signal_valid;
    volatile sig_atomic_t rearm_pending;
    volatile sig_atomic_t unexpected_signal;
    volatile sig_atomic_t write_seq;
    volatile sig_atomic_t last_writer_reason;
    volatile uintptr_t last_writer_rip;
    volatile sig_atomic_t trace_active_before;
} TRACE_IGNORE_ASYNC_STATE;

typedef struct _TRACE_IGNORE_DEBUG_RECORD {
    uint32_t seq;
    uint32_t stage;
    int signal_number;
    int si_code;
    int signal_fd;
    uintptr_t rip;
    uintptr_t rsp;
    uintptr_t live_handler_rsp;
    uint64_t raw_rflags;
    uint64_t logical_rflags;
    int raw_tf;
    int raw_rf;
    int region_state;
    int trace_active;
    int guest_tf_before;
    int tracer_tf;
    int guest_trap;
    uint32_t epoch;
    int last_writer_reason;
    uintptr_t last_writer_rip;
} TRACE_IGNORE_DEBUG_RECORD;

typedef struct _TRACE_IGNORE_PAIR {
    uintptr_t start_rip;
    uintptr_t end_rip;
    int fd; /* execute HWBP at end_rip, armed on the start hit */
} TRACE_IGNORE_PAIR;

typedef struct __attribute__((packed)) _RKTRACE_HEADER_V1 {
    char magic[4];
    uint16_t version;
    uint16_t arch;
    uint32_t header_size;
    uint64_t preferred_image_base;
    uint64_t runtime_image_base;
    uint64_t image_size;
    uint8_t image_sha256[32];
    uint32_t record_semantics;
    uint32_t flags;
} RKTRACE_HEADER_V1;

typedef struct __attribute__((packed)) _RKTRACE_RECORD_V1 {
    uint64_t seq;
    uint32_t tid;
    uint32_t flags;
    uint64_t rip;
    uint64_t gpr[16];
    uint64_t logical_rflags;
    uint64_t raw_rflags;
    uint8_t opcode_len;
    uint8_t opcode[15];
    uint8_t step_kind;
    uint8_t reserved[3];
} RKTRACE_RECORD_V1;

typedef struct __attribute__((packed)) _RKTRACE_HEADER_V2 {
    char magic[4]; uint16_t version; uint16_t arch; uint32_t header_size;
    uint64_t preferred_image_base; uint64_t runtime_image_base;
    uint64_t image_size; uint8_t image_sha256[32]; uint32_t record_semantics;
    uint32_t full_interval; uint32_t flags; uint32_t reserved;
} RKTRACE_HEADER_V2;

typedef struct _IAT_ACCESS_COUNTER {
    unsigned call_count;
    unsigned jmp_count;
    unsigned mov_count;
    unsigned compare_count;
    unsigned other_count;
    unsigned total_count;
} IAT_ACCESS_COUNTER;

typedef struct _KUSER_STEP_POINT {
    uintptr_t offset;
    const char* name;
    unsigned hits;
    uint64_t last_ea;
    uint64_t last_rax;
    uint64_t last_r10;
    uint64_t last_r14;
} KUSER_STEP_POINT;

typedef struct _REG_WRITE_DECODE {
    int valid;
    unsigned destination;
    int source_reg;
    VALUE_SOURCE_KIND source_kind;
    uintptr_t source_ea;
    uint64_t source_value;
} REG_WRITE_DECODE;

typedef struct {
    uintptr_t rip;
    int fd;
} EXEC_PROBE_ENTRY;

typedef struct _CPUID_HWBP_ENTRY {
    uintptr_t address;
    int fd;
    void* mmap;
    size_t mmap_len;
} CPUID_HWBP_ENTRY;

typedef struct _HOST_BINDING_FRAME {
    uint64_t guest_rsp_post; /* 0x00 guest RSP after the call returns */
    uint64_t rflags;         /* 0x08 guest EFLAGS (TF masked) */
    uint64_t rcx;            /* 0x10 */
    uint64_t rdx;            /* 0x18 */
    uint64_t r8;             /* 0x20 */
    uint64_t r9;             /* 0x28 */
    uint64_t r10;            /* 0x30 */
    uint64_t r11;            /* 0x38 */
    uint64_t prev;           /* 0x40 previous frame (nested bindings) */
    LWK_TSC_SCOPE tsc_scope;  /* 0x48 token survives guest ucontext suspension */
    uint64_t host_return_rax; /* 0x50 result preserved around scope restore */
} HOST_BINDING_FRAME;

typedef struct _GUEST_REGISTER_RESTORE {
    unsigned index;
    greg_t value;
    greg_t mapped_value;
} GUEST_REGISTER_RESTORE;

typedef struct _CRASH_RESULT {
    int signal_number;
    uintptr_t fault_address;
    uintptr_t error_code;
    GPR_SNAPSHOT regs;
} CRASH_RESULT;

typedef struct _STACK_WRITE_EVENT {
    uintptr_t rip;
    uintptr_t ea;
    uintptr_t rsp;
    uint64_t old_value;
    uint64_t new_value;
    uint64_t target_old_value;
    uint64_t sequence;
    uint8_t width;
    uint8_t access_kind;
    GPR_SNAPSHOT pre;
} STACK_WRITE_EVENT;

typedef struct _TRAP_AUDIT {
    int enabled;
    int expected_stack_write;
    uintptr_t stack_start;
    size_t stack_size;
    uint64_t stack_hash;
    uint8_t stack_bytes[0x1800];
    GPR_SNAPSHOT before;
    greg_t* raw;
} TRAP_AUDIT;

typedef enum {
    GUEST_DB_NOT_APPLICABLE = 0,
    GUEST_DB_HANDLED = 1,
    GUEST_DB_UNHANDLED = 2,
} GUEST_DB_RESULT;


/* Moved shared macros. */
#ifndef TRACE_START_RVA
#define TRACE_START_RVA (g_target_profile.trace_start_rva)
#endif
#ifndef CANDIDATE_READ_RVA
#define CANDIDATE_READ_RVA (g_target_profile.candidate_read_rva)
#endif
#ifndef TARGET_VA
#define TARGET_VA(field) (g_image_base + (uintptr_t)g_target_profile.field)
#endif
#ifndef LEGACY_IMAGE_BASE
#define LEGACY_IMAGE_BASE (g_image_preferred_base)
#endif
#ifndef EXPECTED_STATUS_LOW32
#define EXPECTED_STATUS_LOW32  UINT32_C(0xD4494E49)
#endif
#ifndef SIGNAL_STACK_SIZE
#define SIGNAL_STACK_SIZE      (1u << 20)
#endif
#ifndef DRIVER_STACK_SIZE
#define DRIVER_STACK_SIZE      (8u << 20)
#endif
#ifndef MEM_WRITE_RING_SIZE
#define MEM_WRITE_RING_SIZE    16384u
#endif
#ifndef REG_EVENT_RING_SIZE
#define REG_EVENT_RING_SIZE    32768u
#endif
#ifndef BRANCH_RING_SIZE
#define BRANCH_RING_SIZE       8192u
#endif
#ifndef ZF_WRITE_RING_SIZE
#define ZF_WRITE_RING_SIZE     32768u
#endif
#ifndef GS_ACCESS_RING_SIZE
#define GS_ACCESS_RING_SIZE    4096u
#endif
#ifndef STATE_SELECTOR_OFFSET
#define STATE_SELECTOR_OFFSET (g_target_profile.state_selector_offset)
#endif
#ifndef STATE_BASE_OFFSET
#define STATE_BASE_OFFSET (g_target_profile.state_base_offset)
#endif
#ifndef STEP_PROFILE_MARK
#define STEP_PROFILE_MARK(slot)                                                \
    do {                                                                       \
        if (g_step_profile_enabled) {                                          \
            uint64_t now_ = step_profile_rdtsc();                              \
            g_step_profile_cycles[(slot)] += now_ - step_profile.mark;         \
            ++g_step_profile_calls[(slot)];                                    \
            step_profile.mark = now_;                                          \
        }                                                                      \
    } while (0)
#endif
#ifndef STEP_PROFILE_BEGIN
#define STEP_PROFILE_BEGIN() (g_step_profile_enabled ? step_profile_rdtsc() : 0)
#endif
#ifndef STEP_PROFILE_END
#define STEP_PROFILE_END(slot, begin)                                          \
    do {                                                                       \
        if (g_step_profile_enabled) {                                          \
            g_step_profile_cycles[(slot)] += step_profile_rdtsc() - (begin);   \
            ++g_step_profile_calls[(slot)];                                    \
        }                                                                      \
    } while (0)
#endif
#ifndef HWWRITE_SIGNAL
#define HWWRITE_SIGNAL (SIGRTMIN + 5)
#endif
#ifndef HWWRITE_MAX_LINES
#define HWWRITE_MAX_LINES 4096
#endif
#ifndef STUB_STACK_WINDOW
#define STUB_STACK_WINDOW 512
#endif
#ifndef STUB_STACK_MAX_WORDS
#define STUB_STACK_MAX_WORDS 64
#endif
#ifndef STACK_WATCH_MAX_LINES
#define STACK_WATCH_MAX_LINES 16
#endif
#ifndef BP_SLOT_TOTAL
#define BP_SLOT_TOTAL 4
#endif
#ifndef BP_SLOT_MAX_OWNERS
#define BP_SLOT_MAX_OWNERS 16
#endif
#ifndef TRACE_IGNORE_DEBUG_MAX
#define TRACE_IGNORE_DEBUG_MAX 32
#endif
#ifndef X86_EFLAGS_RF
#define X86_EFLAGS_RF (UINT64_C(1) << 16)
#endif
#ifndef X86_EFLAGS_VM
#define X86_EFLAGS_VM (UINT64_C(1) << 17)
#endif
#ifndef TRACE_IGNORE_MAX_PAIRS
#define TRACE_IGNORE_MAX_PAIRS 32
#endif
#ifndef TRACE_ALLOW_RETURN_SIGNAL
#define TRACE_ALLOW_RETURN_SIGNAL (SIGRTMIN + 12)
#endif
#ifndef RKTRACE_MAGIC
#define RKTRACE_MAGIC "RKTR"
#endif
#ifndef RKTRACE_ARCH_X64
#define RKTRACE_ARCH_X64 0x8664u
#endif
#ifndef RKTRACE_PRE_STATE
#define RKTRACE_PRE_STATE 1u
#endif
#ifndef RKTRACE_STEP_TF
#define RKTRACE_STEP_TF 1u
#endif
#ifndef RKTRACE_RAW_BUF_QWORDS
#define RKTRACE_RAW_BUF_QWORDS 131072
#endif
#ifndef HWWRITE_ANCHOR_SIGNAL
#define HWWRITE_ANCHOR_SIGNAL (SIGRTMIN + 10)
#endif
#ifndef HWWRITE_CONSUMER_SIGNAL
#define HWWRITE_CONSUMER_SIGNAL (SIGRTMIN + 11)
#endif
#ifndef EXEC_PROBE_MAX_RIPS
#define EXEC_PROBE_MAX_RIPS 32
#endif
#ifndef CPUID_HWBP_MAX
#define CPUID_HWBP_MAX 16
#endif
#ifndef CPUID_HWBP_HW_SLOTS
#define CPUID_HWBP_HW_SLOTS 4
#endif
#ifndef HOST_BINDING_MAX_DEPTH
#define HOST_BINDING_MAX_DEPTH 16
#endif
#ifndef HOST_BINDING_STACK_SIZE
#define HOST_BINDING_STACK_SIZE 0x20000u
#endif
#ifndef ESCAPE_ORDER_MAX
#define ESCAPE_ORDER_MAX 512
#endif

/* Snapshot phase enums shared by diagnostics and entry-stack modules. */
enum {
    STACK_SNAPSHOT_S0 = 0,
    STACK_SNAPSHOT_S1 = 1,
    STACK_SNAPSHOT_S2 = 2,
    STACK_SNAPSHOT_S3 = 3,
    STACK_SNAPSHOT_S4 = 4,
    STACK_SNAPSHOT_S5 = 5,
    STACK_SNAPSHOT_S6 = 6,
    STACK_SNAPSHOT_S7 = 7,
    STACK_SNAPSHOT_S8 = 8,
    STACK_SNAPSHOT_COUNT = 9,
};
enum {
    EARLY_SNAPSHOT_A0 = 0,
    EARLY_SNAPSHOT_A1,
    EARLY_SNAPSHOT_A2,
    EARLY_SNAPSHOT_A3,
    EARLY_SNAPSHOT_A4,
    EARLY_SNAPSHOT_A5,
    EARLY_SNAPSHOT_A6,
    EARLY_SNAPSHOT_COUNT,
};

struct _LWK_IMPORT_REDIRECT {
    int active;
    uintptr_t return_address;
    greg_t rcx, rdx, r8, r9, r10, r11;
};
extern struct _LWK_IMPORT_REDIRECT g_import_redirect;

/* Generated cross-module function prototypes. */
void step_profile_init(void);
uint64_t step_profile_rdtsc(void);
void step_profile_scope_end(STEP_PROFILE_SCOPE* scope);
void step_profile_report(void);
void snapshot_regs(const greg_t* regs, GPR_SNAPSHOT* out);
uint64_t reg_value_width(const GPR_SNAPSHOT* regs, unsigned reg, unsigned width, int rex_present);
void cache_hot_env_flags(void);
int bp_slot_acquire(const char* owner, int kind);
void bp_slot_release(const char* owner);
int bp_slot_free(void);
void guest_tf_transition_audit(const char* reason, uint64_t old_guest, uint64_t new_guest, uint64_t physical, uint64_t tracer_mask);
uint64_t guest_visible_rflags(const GPR_SNAPSHOT* current);
int db_oracle_enabled(void);
void db_oracle_log(const char* phase, int signal_number, const siginfo_t* info, const greg_t* raw, int guest_tf_before, int tracer_tf, int guest_trap);
void trace_ignore_set_state( TRACE_IGNORE_STATE state, TRACE_IGNORE_WRITE_REASON reason, uintptr_t rip);
uintptr_t trace_ignore_live_rsp(void);
const char* trace_ignore_debug_stage_name(unsigned stage);
void trace_ignore_debug_snapshot( TRACE_IGNORE_DEBUG_STAGE stage, int signal_number, const siginfo_t* info, const greg_t* raw, int guest_tf_before, int tracer_tf, int guest_trap);
void tracer_claim_tf(void);
void tracer_resume_flags(greg_t* raw);
void print_sink_snapshot(const greg_t* raw, uintptr_t rip);
void print_continuation_writer_enter(const GPR_SNAPSHOT* regs);
int popfq_ownership_enabled(void);
void scrub_tracer_tf_from_native_pushfq(greg_t* raw);
void observe_guest_debug_flags(greg_t* raw, const GPR_SNAPSHOT* current);
int virtualize_pushfq(greg_t* raw, const GPR_SNAPSHOT* current);
int virtualize_popfq(greg_t* raw, const GPR_SNAPSHOT* current);
int virtualize_flags_instruction(greg_t* raw, const GPR_SNAPSHOT* current);
void rktrace_put16(uint8_t* p, uint16_t value);
void rktrace_put32(uint8_t* p, uint32_t value);
void rktrace_put64(uint8_t* p, uint64_t value);
int rktrace_v2_flush_block(void);
int rktrace_v2_emit(const GPR_SNAPSHOT* regs);
int rktrace_write_all(const void* data, size_t size);
void rktrace_observe_frame14(const GPR_SNAPSHOT* regs);
void rktrace_raw_flush(void);
void stepdump_emit(const GPR_SNAPSHOT* regs);
void rktrace_emit_pre(const GPR_SNAPSHOT* regs);
void rktrace_close(void);
void trace_ignore_abort_fast_path(uintptr_t rip);
int rktrace_fill_sha256(uint8_t digest[32]);
void rktrace_open(const PE_IMAGE* image);
const IMPORT_POINTER_IDENTITY* find_import_pointer_identity(uint64_t value);
int find_import_iat_rva(const char* dll_name, const char* symbol_name, uint64_t* rva_out);
int find_iat_slot(uintptr_t ea);
void trace_count_progress_maybe(uintptr_t rip);
int initialize_guest_address_profile(void);
void record_nt_environment_access(uint64_t ea, unsigned width, int is_read, int is_store, uint64_t value);
void lwk_test_guest_memory_milestone(uint64_t guest_address, size_t size, int access, const void* host_ptr);
int register_mock_nt_kernel(void);
void apply_continuation_base_model(void);
void capture_raw_predicate_slots(const GPR_SNAPSHOT* regs, uint8_t slots[7]);
void capture_kuser_step(const GPR_SNAPSHOT* regs);
void apply_kuser_mutations(void);
void apply_gs_mutation(void);
uint64_t gs_backing_qword(uintptr_t offset);
void log_gs_backing_snapshot(const char* phase);
void register_gs_guest_alias(void);
void materialize_gs_lock_queue(void);
void materialize_gs_nonpaged_lock_object(void);
void register_gs_objectb_alias(void);
void audit_guest_host_leaks(void);
int setup_guest_entry_arguments(DRIVER_OBJECT* host_driver, UNICODE_STRING* host_registry, const WCHAR* host_buffer, DRIVER_OBJECT** entry_driver, UNICODE_STRING** entry_registry);
void teardown_guest_entry_arguments(DRIVER_OBJECT* host_driver);
int trace_rip_is_plausible(uintptr_t rip);
void copy_instruction_bytes(uintptr_t rip, uint8_t out[BYTE_SNAPSHOT]);
PREFIX_INFO parse_prefixes(const uint8_t* p);
int32_t load_i32(const uint8_t* p);
uint32_t load_u32(const uint8_t* p);
MEM_DECODE decode_memory_operand(uintptr_t rip, const uint8_t* bytes, PREFIX_INFO prefix, size_t opcode_length, size_t immediate_length, const GPR_SNAPSHOT* regs);
unsigned operand_width(PREFIX_INFO prefix, unsigned default_width);
int decode_memory_store(uintptr_t rip, const GPR_SNAPSHOT* regs, MEM_WRITE_EVENT* event);
void audit_single_step_memory_operand(const GPR_SNAPSHOT* regs);
int d49_rip_log_enabled(void);
int d49_root_rip(uintptr_t rip, uintptr_t* offset_out);
void log_d49_root_rip(const GPR_SNAPSHOT* regs);
unsigned gs_audit_width(const uint8_t* bytes, PREFIX_INFO prefix, uint8_t opcode);
void record_gs_access(const GPR_SNAPSHOT* regs);
void record_gs_derived_access(const GPR_SNAPSHOT* regs, const GPR_SNAPSHOT* after);
int decode_mov_memory_read(uintptr_t rip, const GPR_SNAPSHOT* regs, uintptr_t* ea_out, unsigned* destination_out, unsigned* width_out);
void audit_iat_access(uintptr_t rip, const GPR_SNAPSHOT* regs);
REG_WRITE_DECODE decode_register_writer(uintptr_t rip, const GPR_SNAPSHOT* pre, unsigned changed_reg);
void append_mem_write(MEM_WRITE_EVENT event);
void append_reg_event(REG_EVENT event);
void append_branch(BRANCH_EVENT event);
void append_zf_write(ZF_WRITE_EVENT event);
int opcode_writes_zf(const uint8_t* bytes);
void decode_zf_operands(uintptr_t rip, const GPR_SNAPSHOT* pre, uint64_t* operand1, uint64_t* operand2, uint64_t* result);
void record_zf_writer(uintptr_t rip, const GPR_SNAPSHOT* pre, const GPR_SNAPSHOT* post);
const ZF_WRITE_EVENT* last_zf_writer(void);
void capture_gate_before(const GPR_SNAPSHOT* current);
void capture_gate_slot(const GPR_SNAPSHOT* current);
void capture_gate_dispatcher(const GPR_SNAPSHOT* current);
int intervals_overlap(uintptr_t a, size_t a_size, uintptr_t b, size_t b_size);
int find_last_writer(uintptr_t ea, size_t width, MEM_WRITE_EVENT* out);
void record_register_changes(uintptr_t writer_rip, const GPR_SNAPSHOT* pre, const GPR_SNAPSHOT* post);
void record_control_transfer(uintptr_t from, uintptr_t to, const GPR_SNAPSHOT* pre);
void observe_return_address_data(const GPR_SNAPSHOT* regs);
void observe_entry_pointer_provenance(const GPR_SNAPSHOT* regs);
void observe_entry_memory_access(const GPR_SNAPSHOT* regs);
int instruction_materializes_pointer(uintptr_t rip);
void cpuid_emu_note(uintptr_t rip);
void patch_cpuid_rva(uint32_t rva, size_t* installed);
void install_cpuid_ud2_patches(void);
void install_cpuid_traps(void);
void cpuid_emu_for_rip(uintptr_t rip, ULONG leaf, ULONG subleaf, ULONG out[4]);
int emulate_cpuid_trap(ucontext_t* context);
void native_return_gate_handler(int signal_number, siginfo_t* info, void* opaque);
void lwk_runtime_post_driver_defer_start_bp(void);
void early_snapshot_capture(unsigned phase, const char* name);
void early_snapshot_print_candidate(uintptr_t ea);
void print_context_registers(const char* phase, const ucontext_t* context);
void print_stack_aliases(const char* phase, uintptr_t rsp, uintptr_t recalculated_ea);
void dump_restored_frame(const char* phase, unsigned snapshot_phase, uintptr_t rsp, const ucontext_t* context);
void print_context_diff(void);
void print_stack_page_diff(void);
uint64_t load_memory_value(uintptr_t ea, unsigned width);
void log_rsp_edge(const GPR_SNAPSHOT* before, const GPR_SNAPSHOT* after);
void capture_candidate(const GPR_SNAPSHOT* regs);
void capture_state_snapshot(const GPR_SNAPSHOT* regs);
int install_state_watchpoint(uintptr_t ea);
int install_tf_slot_watchpoint(uintptr_t ea);
void disable_tf_slot_watchpoint(void);
int install_hwwrite_watchpoint(uintptr_t ea);
void disable_hwwrite_watchpoint(void);
int install_anchor_exec_watchpoint(uintptr_t rip);
void disable_anchor_exec_watchpoint(void);
void anchor_hwbp_handler(int signal_number, siginfo_t* info, void* context_ptr);
int install_consumer_exec_watchpoint(uintptr_t rip);
void disable_consumer_exec_watchpoint(void);
void consumer_hwbp_handler(int signal_number, siginfo_t* info, void* context_ptr);
int exec_probe_open_disabled(uintptr_t address);
void exec_probe_handler(int sig, siginfo_t* info, void* ctx);
int install_exec_probe_list(const char* list);
void disable_exec_probe(void);
int cpuid_hwbp_open(uintptr_t address);
int cpuid_hwbp_arm_one(uintptr_t address, const char* phase, uintptr_t released);
void cpuid_hwbp_handler(int sig, siginfo_t* info, void* context_ptr);
void release_cpuid_hwbp(void);
int install_cpuid_hwbp(void);
int install_frame_return_breakpoint(FRAME_RETURN_BREAKPOINT* bp, uintptr_t address);
int install_cmov_sink_probe(CMOV_SINK_PROBE* probe, uintptr_t address);
int cmov_sink_probe_hit(uintptr_t rip, const greg_t* raw);
void disable_cmov_sink_probes(void);
int trace_ignore_parse_u64(const char* text, uintptr_t* out);
int configure_trace_ignore_pairs(void);
int configure_trace_allow_pairs(void);
void trace_ignore_async_handler(int signal_number, siginfo_t* info, void* context_ptr);
void tf_slot_hwbp_handler(int signal_number, siginfo_t* info, void* context_ptr);
void drain_hwwrite_ring(void);
int hwwrite_store_value(uintptr_t post_rip, const greg_t* raw, uintptr_t ea, uint64_t* out, int* out_width);
void hwwrite_hwbp_handler(int signal_number, siginfo_t* info, void* context_ptr);
int open_execute_hwbp(uintptr_t address, pid_t tid);
int open_allow_hwbp(uintptr_t address, pid_t tid);
int open_allow_return_hwbp(uintptr_t address, pid_t tid);
int allow_step_over_call_return(uintptr_t prev_rip, uintptr_t rsp, uintptr_t* ret_out);
void check_last_binding_host_leak(const char* where);
__attribute__((used, noinline)) void lwk_host_binding_tsc_scope_leave_or_abort(void);
void trace_allow_return_handler(int signal_number, siginfo_t* info, void* context_ptr);
void trace_allow_async_handler(int signal_number, siginfo_t* info, void* context_ptr);
int install_trace_allow_regions(void);
void disarm_trace_allow_regions(void);
int trace_allow_exit_check(uintptr_t rip);
void disable_frame_return_breakpoints(void);
int frame_return_breakpoint_hit(uintptr_t rip);
void disable_state_watchpoint(void);
void record_state_watchpoint_hit(const GPR_SNAPSHOT* current);
int install_breakpoint(BREAKPOINT* bp, uintptr_t address);
void restore_breakpoint(BREAKPOINT* bp);
void loop_trace_stop(greg_t* raw, const char* reason);
int host_swap_bp_index(uintptr_t address);
void host_swap_log(const char* phase, unsigned id, const GPR_SNAPSHOT* regs);
int host_swap_bp_dispatch(greg_t* raw, int is_breakpoint, int trap_code);
uint64_t pop_probe_read(uint64_t guest_ea);
void pop_probe(const char* phase, greg_t* raw, uintptr_t prev_rip);
void stack_store_probe(uintptr_t rip, const GPR_SNAPSHOT* regs);
void prepare_current_instruction(uintptr_t rip, const GPR_SNAPSHOT* regs);
int redirect_legacy_image_fault(siginfo_t* info, ucontext_t* ctx);
uint64_t fault_reg_value(const greg_t* regs, unsigned index);
void fault_reg_store(greg_t* regs, unsigned index, uint64_t value, unsigned width);
uint64_t fault_width_mask(unsigned width);
uint64_t fault_xchg_reg_load(greg_t* regs, unsigned index, unsigned width, uint8_t opcode, uint8_t rex);
void fault_xchg_reg_store(greg_t* regs, unsigned index, unsigned width, uint8_t opcode, uint8_t rex, uint64_t value);
unsigned fault_parity8(uint8_t value);
void fault_set_logic_flags(greg_t* regs, uint64_t result, unsigned width);
void fault_set_sub_flags(greg_t* regs, uint64_t left, uint64_t right, unsigned width);
int fault_tx_trace_enabled(void);
int fault_tx_begin(uintptr_t rip);
int fault_tx_is_target_rip(uintptr_t rip);
void fault_tx_dump_code(void);
void fault_tx_log_mapping(const char* phase, uint64_t guest, size_t width, guest_access_t access);
int lwk_modeled_process_dtb(uint64_t* out);
int emulate_privileged_register(ucontext_t* ctx);
int emulate_guest_software_interrupt(siginfo_t* info, ucontext_t* ctx);
int emulate_privileged_io_instruction(siginfo_t* info, ucontext_t* ctx);
int emulate_privileged_flags_instruction(siginfo_t* info, ucontext_t* ctx);
int emulate_guest_msr(siginfo_t* info, ucontext_t* ctx);
int emulate_guest_memory_fault(siginfo_t* info, ucontext_t* ctx);
int guest_string_instruction_updates_register(uintptr_t rip, int host_reg);
void restore_redirected_guest_registers(greg_t* raw, uintptr_t resume_rip, const char* reason);
int redirect_guest_pointer_fault(siginfo_t* info, ucontext_t* ctx);
int exercise_guest_pool_memory(void);
void escape_order_sync(const LwkGuestPointerEvent* events, size_t count);
void record_guest_register_escapes(const greg_t* regs);
uint64_t trap_audit_stack_hash(uintptr_t start, size_t size);
void trap_audit_cleanup(TRAP_AUDIT* audit);
int guest_db_return_enabled(void);
int db_causal_diagnostics_enabled(void);
int db_loop_rip(uintptr_t rip);
void db_loop_log(const GPR_SNAPSHOT* current);
void register_guest_stack_window(uint64_t guest_rsp, uint64_t host_rsp);
GUEST_DB_RESULT deliver_guest_db_and_return(ucontext_t* ctx, const GPR_SNAPSHOT* current, int tracer_owned);
int virtualize_resume_sensitive_instruction(ucontext_t* ctx);
int trace_events_budget_reached(void);
uint8_t* stub_stack_host(uintptr_t guest_ea, size_t length);
void stub_stack_diff_flush(void);
void stub_stack_capture(uint64_t guest_va, uintptr_t guest_rsp);
void stack_watch_step(const greg_t* raw);
void regdump_step(const greg_t* raw);
void trap_handler(int signal_number, siginfo_t* info, void* context_ptr);
int emulate_rdtsc_pin(ucontext_t* ctx);
void segv_handler(int signal_number, siginfo_t* info, void* context_ptr);
void run_strict_unsupported_negative_test(void);
int install_signal_handlers(struct sigaction* old_segv, struct sigaction* old_trap);
void intervene_gap_load(const GPR_SNAPSHOT* regs);
void intervene_state_bit62(const GPR_SNAPSHOT* regs);
void intervene_reducer_inputs(const GPR_SNAPSHOT* regs);
void apply_entry_register_mutation(void);
void stack_write_trace_enable(void);
void stack_write_trace_disable(void);
int stack_write_address(uintptr_t ea);
void stack_write_trace_print(const STACK_WRITE_EVENT* event);
void stack_snapshot_capture(unsigned phase, const char* name);
int stack_snapshot_value(unsigned phase, uintptr_t ea, uint64_t* value);
void stack_snapshot_print_critical(void);
void stack_snapshot_destroy(void);
void driver_context_entry(void);
int call_driver_entry_unicorn(PDRIVER_INITIALIZE entry, PDRIVER_OBJECT driver, PUNICODE_STRING registry_path);
int call_driver_entry_on_clean_stack(PDRIVER_INITIALIZE entry, PDRIVER_OBJECT driver, PUNICODE_STRING registry_path);
void destroy_driver_stack(void);
void clear_trace_flag(void);
void cleanup_phase(const char* phase);
void cleanup_runtime(struct sigaction* old_segv, struct sigaction* old_trap);
const char* source_kind_name(unsigned kind);
const char* branch_kind_name(unsigned kind);
void print_bytes(const uint8_t bytes[BYTE_SNAPSHOT]);
const REG_EVENT* find_previous_reg_event(int reg, uint64_t before_sequence, uint64_t value);
const REG_EVENT* find_previous_reg_event_any(int reg, uint64_t before_sequence);
void print_register_provenance(const MEM_WRITE_EVENT* writer);
void print_recent_branches(uint64_t before_sequence);
void print_gate_report(void);
void print_state_watch_report(void);
void print_frame_return_breakpoint_report(void);
void print_cmov_sink_probe_report(void);
void print_state_snapshot_report(void);
int identity_id(const uint64_t* keys, const int* ids, uint64_t key);
void print_import_pointer_uses(void);
void print_iat_access_report(void);
void print_candidate_value_report(void);
void print_report(NTSTATUS status, int crashed);
void lwk_runtime_usage(const char* program);
int lwk_runtime_parse_args(int argc, char** argv, const char** driver_arg, const char** ipc_socket);
int lwk_harness_main(int argc, char** argv);

void apply_slot_160_mutation(uintptr_t slot_160_ea, const char* phase);
/* Generated cross-module variable declarations. */
extern uint8_t g_raw_predicate_slots[64][7];
extern uint8_t g_raw_after_predicate_slots[1024][7];
extern uint8_t g_host_binding_stacks[HOST_BINDING_MAX_DEPTH][HOST_BINDING_STACK_SIZE];
void lwk_host_binding_return_trampoline(void);
extern const char* const g_step_profile_names[STEP_PROFILE_COUNT];
extern int g_step_profile_enabled;
extern uint64_t g_step_profile_cycles[STEP_PROFILE_COUNT];
extern uint64_t g_step_profile_calls[STEP_PROFILE_COUNT];
extern uint64_t g_step_profile_samples;
extern uint64_t g_step_profile_steps;
extern const char* const g_reg_names[16];
extern const int g_ucontext_regs[16];
extern MEM_WRITE_EVENT g_mem_writes[MEM_WRITE_RING_SIZE];
extern REG_EVENT g_reg_events[REG_EVENT_RING_SIZE];
extern BRANCH_EVENT g_branches[BRANCH_RING_SIZE];
extern ZF_WRITE_EVENT g_zf_writes[ZF_WRITE_RING_SIZE];
extern CMOV_GATE_OCCURRENCE g_gate_occurrences[8];
extern GS_ACCESS_EVENT g_gs_accesses[GS_ACCESS_RING_SIZE];
extern uint64_t g_gs_access_count;
extern uintptr_t g_gs_kpcr;
extern uintptr_t g_gs_workspace;
extern uintptr_t g_gs_derived_roots[32];
extern unsigned g_gs_derived_root_count;
extern uint64_t g_mem_write_count;
extern uint64_t g_reg_event_count;
extern uint64_t g_branch_count;
extern uint64_t g_return_addr_pushed;
extern uint64_t g_return_addr_read;
extern uint64_t g_return_addr_data_reads;
extern uint64_t g_return_addr_data_guest;
extern uint64_t g_return_addr_data_host;
extern unsigned g_return_addr_data_log_count;
extern uint64_t g_executed_host_image_rips;
extern uint64_t g_executed_guest_image_rips;
extern uint64_t g_host_image_pointer_leaks;
extern uint64_t g_host_object_pointer_leaks;
extern uint64_t g_host_buffer_pointer_leaks;
extern uint64_t g_host_backing_leaks_total;
extern uint64_t g_target_host_backing_leaks;
extern unsigned g_host_backing_leak_log_count;
extern unsigned g_host_image_pointer_leak_log_count;
extern uint64_t g_sse_memory_emulations;
extern uint64_t g_single_step_memory_reads;
extern uint64_t g_single_step_memory_writes;
extern uint64_t g_single_step_external_reads;
extern uint64_t g_single_step_external_writes;
extern unsigned g_single_step_external_log_count;
extern int g_slot_160_mutation_enabled;
extern uint64_t g_slot_160_mutation_value;
extern int g_bcd_source_mutation_enabled;
extern uint64_t g_bcd_source_mutation_value;
extern unsigned g_bcd_source_mutation_hits;
extern uint64_t g_unsupported_faults_seen;
extern uint64_t g_unsupported_faults_fail_closed;
extern int g_strict_negative_test_pass;
extern uint64_t g_guest_read_faults;
extern uint64_t g_guest_write_faults;
extern uint64_t g_guest_exec_faults;
extern uint64_t g_guest_unknown_faults;
extern uintptr_t g_host_image_base;
extern uintptr_t g_driver_object_host;
extern uintptr_t g_registry_path_host;
extern uintptr_t g_registry_buffer_host;
extern uintptr_t g_driver_object_guest;
extern uintptr_t g_registry_path_guest;
extern uintptr_t g_registry_buffer_guest;
extern int g_driver_object_observed;
extern int g_registry_path_observed;
extern int g_registry_buffer_observed;
extern uintptr_t g_driver_object_first_rip;
extern uintptr_t g_registry_path_first_rip;
extern uintptr_t g_registry_buffer_first_rip;
extern uint64_t g_driver_object_accesses;
extern uint64_t g_registry_path_accesses;
extern uintptr_t g_driver_object_first_access_rip;
extern uintptr_t g_registry_path_first_access_rip;
extern void* g_entry_argument_host_map;
extern LWK_GUEST_OBJECT g_entry_argument_object;
extern uint64_t g_zf_write_count;
extern unsigned g_gate_count;
extern uint64_t g_sequence;
extern uint64_t g_p33_step;
extern int g_trace_count_only;
extern int g_env_watch_r15;
extern int g_env_signal_stack_trace;
extern int g_env_stack_write_target_only;
extern int g_env_trace_ignore_transparent;
extern int g_env_leak_trace;
extern int g_env_local_sink_trace;
extern int g_env_route_trace;
extern int g_env_force_reducer_inputs;
extern int g_trap_audit_enabled;
extern int g_hot_env_initialized;
extern uint64_t g_trace_count_progress_every;
extern uint64_t g_trace_count_progress_next;
extern LWK_DEBUG_FLAGS_STATE g_debug_flags;
extern int g_debug_flags_initialized;
extern uint64_t g_debug_flags_audit_rip;
extern unsigned g_guest_tf_audit_count;
extern volatile sig_atomic_t g_guest_db_pending;
extern uint64_t g_guest_db_count;
extern uint64_t g_guest_db_delivered_count;
extern uintptr_t g_pending_popfq_rsp;
extern unsigned g_pending_popfq_width;
extern int g_pending_popfq_guest_tf_before;
extern int g_guest_tf_before_instruction;
extern int g_guest_tf_before_valid;
extern uintptr_t g_flags_slot;
extern uintptr_t g_flags_writer_rip;
extern uint64_t g_flags_writer_logical;
extern uint64_t g_flags_writer_physical;
extern uint64_t g_flags_writer_value;
extern int g_flags_slot_valid;
extern uint64_t g_frame14_round_count;
extern int g_frame14_head_a_seen;
extern int g_frame14_head_b_seen;
extern int g_frame14_backedge_seen;
extern GPR_SNAPSHOT g_frame14_last;
extern uint64_t g_frame14_last_step;
extern int g_frame14_last_valid;
extern uint64_t g_frame14_start_step;
extern uint64_t g_frame14_start_r9;
extern uint64_t g_frame14_start_cursor;
extern FILE* g_jump_log;
extern int g_invert_zf_at_gate;
extern int g_mut_route_r15_bit54;
extern unsigned g_mut_route_r15_applied;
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
extern CMOV_GATE_OCCURRENCE* g_pending_gate;
extern PENDING_WRITE g_pending_write;
extern BREAKPOINT g_start_bp;
extern BREAKPOINT g_candidate_bp;
extern BREAKPOINT g_sink_bp;
extern BREAKPOINT g_single_step_after_bp;
extern int g_single_step_after_active;
extern uintptr_t g_late_bp_after_free_rip;
extern uint64_t g_late_bp_after_free_rcx;
extern int g_late_bp_after_free_armed;
extern int g_loop_trace_enabled;
extern int g_loop_trace_active;
extern int g_loop_trace_done;
extern const char* g_loop_trace_path;
extern uint64_t g_loop_trace_limit;
extern uint64_t g_loop_trace_steps;
extern uintptr_t g_loop_trace_prev_rip;
extern int g_loop_trace_compact;
extern int g_loop_trace_has_prev;
extern GPR_SNAPSHOT g_loop_trace_prev_state;
extern int g_loop_trace_value_watch_enabled;
extern uint64_t g_loop_trace_value_watch;
extern unsigned g_loop_trace_value_watch_hits;
extern BREAKPOINT g_host_swap_bp[4];
extern const char* g_host_swap_bp_names[4];
extern int g_host_swap_step_active;
extern unsigned g_host_swap_step_bp;
extern CANDIDATE_RESULT g_candidate;
extern uint64_t g_candidate_values[2];
extern unsigned g_candidate_value_count;
extern unsigned g_frame_edge_648_occurrence;
extern int g_frame_edge_648_seen;
extern int g_frame_geometry_reacquired;
extern uint64_t g_final_cell_last_value;
extern int g_final_cell_value_valid;
extern uintptr_t g_tracked_cell_ea;
extern uint64_t g_tracked_cell_initial;
extern int g_cell_trace_armed;
extern int g_second_state_writer_found;
extern MEM_WRITE_EVENT g_second_state_writer;
extern int g_predicate_writer_found;
extern MEM_WRITE_EVENT g_predicate_writer;
extern unsigned g_predicate_writer_count;
extern MEM_WRITE_EVENT g_predicate_last_writer;
extern MEM_WRITE_EVENT g_predicate_writers[64];
extern RAX_TRACE_EVENT g_rax_trace[64];
extern unsigned g_rax_trace_count;
extern STATE_SNAPSHOT g_state_snapshots[2];
extern unsigned g_state_snapshot_count;
extern int g_state_watch_fd;
extern uintptr_t g_state_watch_ea;
extern WATCHPOINT_HIT g_state_watch_hits[16];
extern unsigned g_state_watch_hit_count;
extern uint64_t g_state_watch_host_hits;
extern int g_tf_slot_watch_fd;
extern uintptr_t g_tf_slot_watch_ea;
extern uint64_t g_tf_slot_watch_arm_step;
extern int g_tf_slot_watch_armed;
extern int g_tf_slot_watch_done;
extern uint64_t g_tf_slot_watch_host_hits;
extern uint64_t g_hwwrite_max_lines;
extern int g_hwwrite_fd;
extern uintptr_t g_hwwrite_ea;
extern uintptr_t g_hwwrite_host_ptr;
extern uint64_t g_hwwrite_arm_step;
extern int g_hwwrite_armed;
extern int g_hwwrite_done;
extern int g_hwwrite_dump_all;
extern uint64_t g_hwwrite_hits;
extern uint64_t g_hwwrite_host_hits;
extern uint64_t g_hwwrite_decoded;
extern uint64_t g_hwwrite_logged;
extern int g_hwwrite_filter_enable;
extern uint64_t g_hwwrite_filter_value;
extern uint64_t g_hwwrite_slot_offset;
extern int g_hwwrite_slot_off_enable;
extern uintptr_t g_hwwrite_at_rip;
extern int g_stub_stack_trace;
extern uint64_t g_stub_stack_va;
extern uintptr_t g_stub_stack_rsp;
extern uint8_t g_stub_stack_snapshot[STUB_STACK_WINDOW];
extern int g_stub_stack_pending;
extern uint64_t g_stub_stack_stubs;
extern uint64_t g_stub_stack_diff_stubs;
extern uintptr_t g_stack_watch_ea;
extern uint64_t g_stack_watch_prev;
extern int g_stack_watch_armed;
extern uint64_t g_stack_watch_reports;
extern uint64_t g_stack_watch_from;
extern BP_SLOT_OWNER g_bp_slots[BP_SLOT_MAX_OWNERS];
extern int g_bp_slot_used;
extern void* g_hwwrite_mmap;
extern size_t g_hwwrite_mmap_len;
extern volatile TRACE_IGNORE_ASYNC_STATE g_trace_ignore_async;
extern TRACE_IGNORE_DEBUG_RECORD g_ignore_dbg[TRACE_IGNORE_DEBUG_MAX];
extern volatile sig_atomic_t g_ignore_dbg_count;
extern volatile sig_atomic_t g_trace_ignore_debug_capture;
extern volatile LWK_TRACE_IGNORE_REGION g_trace_ignore_region;
extern CMOV_SINK_PROBE g_cmov_sink_probes[4];
extern unsigned g_cmov_sink_probe_count;
extern unsigned g_cmov_sink_probe_next;
extern int g_trace_ignore_fd;
extern int g_trace_ignore_active_pair;
extern pid_t g_trace_ignore_setup_tid;
extern struct perf_event_attr g_trace_ignore_attr;
extern int g_trace_ignore_signal;
extern volatile sig_atomic_t g_trace_ignore_signal_hits;
extern volatile sig_atomic_t g_trace_ignore_signal_valid;
extern volatile sig_atomic_t g_trace_ignore_signal_active;
extern volatile uintptr_t g_trace_ignore_signal_rip;
extern volatile int g_trace_ignore_signal_fd;
extern volatile sig_atomic_t g_trace_ignore_exit_guest_tf;
extern volatile sig_atomic_t g_trace_ignore_in_region_trap_trace;
extern volatile sig_atomic_t g_trace_ignore_in_region_guest_db;
extern volatile sig_atomic_t g_trace_ignore_rearm_trap;
extern volatile sig_atomic_t g_trace_ignore_rearm_same_rip;
extern unsigned g_local_sink_c0_occurrences;
extern unsigned g_cpuid_log_count;
extern TRACE_IGNORE_PAIR g_trace_ignore_pairs[TRACE_IGNORE_MAX_PAIRS];
extern unsigned g_trace_ignore_pair_count;
extern volatile sig_atomic_t g_trace_ignore_configured;
extern TRACE_ALLOW_REGION g_trace_allow_regions[TRACE_ALLOW_MAX_REGIONS];
extern unsigned g_trace_allow_count;
extern volatile sig_atomic_t g_trace_allow_configured;
extern volatile int g_trace_allow_active;
extern volatile sig_atomic_t g_trace_allow_entered;
extern volatile sig_atomic_t g_trace_allow_exited;
extern volatile sig_atomic_t g_trace_allow_saved_trace_active;
extern volatile sig_atomic_t g_trace_allow_suppress_emit;
extern volatile sig_atomic_t g_trace_allow_abort;
extern uint64_t g_trace_allow_max;
extern uint64_t g_trace_allow_region_steps;
extern int g_trace_allow_step_over;
extern int g_trace_allow_return_fd;
extern uintptr_t g_trace_allow_return_addr;
extern volatile sig_atomic_t g_trace_allow_stepping_over;
extern int g_trace_allow_return_action_installed;
extern FRAME_RETURN_BREAKPOINT g_frame_return_bps[5];
extern unsigned g_frame_return_bp_count;
extern volatile sig_atomic_t g_trace_active;
extern volatile sig_atomic_t g_trace_done;
extern volatile sig_atomic_t g_trace_lost;
extern volatile sig_atomic_t g_single_step_disabled;
extern uintptr_t g_emulated_resume_rip;
extern uintptr_t g_prev_rip;
extern GPR_SNAPSHOT g_prev_regs;
extern uintptr_t g_image_base;
extern uintptr_t g_image_end;
extern unsigned g_db_oracle_count;
extern uint64_t g_pushfq_tf_scrubs;
extern int g_rktrace_fd;
extern uint64_t g_rktrace_sequence;
extern int g_rktrace_raw_fd;
extern uint64_t g_rktrace_raw_buf[RKTRACE_RAW_BUF_QWORDS];
extern size_t g_rktrace_raw_len;
extern uint64_t g_rktrace_raw_steps;
extern int g_rktrace_v2;
extern uint8_t g_rktrace_block[256 * 1024];
extern size_t g_rktrace_block_used;
extern uint32_t g_rktrace_block_records;
extern uint64_t g_rktrace_block_first_sequence;
extern GPR_SNAPSHOT g_rktrace_previous;
extern int g_rktrace_previous_valid;
extern int g_pushfq_leak_log;
extern uint64_t g_pushfq_leak_count;
extern uint64_t g_stepdump_from;
extern uint64_t g_stepdump_to;
extern PE_IMPORT_AUDIT_REPORT g_identity_report;
extern uint64_t g_rtl_pc_iat_rva;
extern IAT_ACCESS_COUNTER g_iat_access[IMPORT_AUDIT_MAX_IDENTITIES];
extern uintptr_t g_trace_start_address;
extern uint64_t g_trace_max_steps;
extern uintptr_t g_trace_stop_rip;
extern uint64_t g_trace_event_count;
extern volatile sig_atomic_t g_trace_events_stopped;
extern int g_trace_raw;
extern int g_rdtsc_pin_enabled;
extern uint64_t g_rdtsc_pin_value;
extern uint64_t g_rdtsc_pin_hits;
extern int g_force_zero_predicates;
extern int g_force_one_predicates;
extern unsigned g_forced_zero_predicate_count;
extern GPR_SNAPSHOT g_raw_steps[400000];
extern unsigned g_raw_step_count;
extern GPR_SNAPSHOT g_raw_predicates[64];
extern unsigned g_raw_predicate_count;
extern GPR_SNAPSHOT g_raw_after_predicates[1024];
extern unsigned g_raw_after_predicate_count;
extern void* g_gs_page;
extern void* g_gs_prcb;
extern void* g_gs_object28_page;
extern void* g_gs_objectb_page;
extern void* g_gs_nonpaged_lock_page;
extern void* g_nt_mock_backing;
extern uint64_t g_gs_kpcr_guest;
extern uint64_t g_gs_prcb_offset;
extern uint64_t g_gs_lock_queue_offset;
extern uint64_t g_gs_lock_array_guest;
extern uint64_t g_last_binding_guest_va;
extern int g_last_binding_rax_reported;
extern uint64_t g_gs_nonpaged_lock_guest;
extern size_t g_gs_map_size;
extern uint64_t g_nt_kernel_guest_base;
extern uint64_t g_nt_kernel_guest_size;
extern uint64_t g_nt_gs_lock_field_rva;
extern uint32_t g_nt_e_lfanew_offset;
extern uint64_t g_nt_image_logged_rvas[20];
extern unsigned g_nt_image_logged_count;
extern uint64_t g_mm_physical_memory_block_slot;
extern int g_mm_physical_memory_first_use;
extern KUSER_STEP_POINT g_kuser_step_points[2];
extern const uintptr_t g_predicate_slot_offsets[7];
extern const uint8_t* g_step_instruction_bytes;
extern uintptr_t g_step_instruction_rip;
extern uint64_t g_stack_write_sequence;
extern uint8_t* g_stack_snapshots[STACK_SNAPSHOT_COUNT];
extern uint8_t* g_early_snapshots[EARLY_SNAPSHOT_COUNT];
extern uintptr_t g_stack_snapshot_base;
extern size_t g_stack_snapshot_size;
extern uintptr_t g_critical_ea;
extern uintptr_t g_saved_critical_ea;
extern ucontext_t g_context_before_make;
extern int g_context_before_make_valid;
extern ucontext_t g_driver_context;
extern void* g_driver_stack;
extern LWK_GUEST_STACK g_guest_stack;
extern PDRIVER_INITIALIZE g_driver_entry;
extern PDRIVER_OBJECT g_driver_object;
extern PUNICODE_STRING g_registry_path;
extern LWK_NATIVE_CONTEXT g_native_context;
extern LWK_GUEST_RETURN_GATE g_native_gate;
extern volatile sig_atomic_t g_native_gate_seen;
extern volatile sig_atomic_t g_native_gate_error;
extern uint64_t g_next_execution_id;
extern LWK_NATIVE_FRAME_STACK g_native_frames;
extern LWK_NATIVE_FRAME* g_native_frame;
extern const uint32_t g_cpuid_trap_rvas[];
extern const uint64_t g_cpuid_site_rvas[LWK_CPUID_SITE_RVA_COUNT];
extern int g_cpuid_traps_installed;
extern unsigned g_cpuid_emu_count;
extern uint32_t g_cpuid_emu_rvas[128];
extern uint64_t g_cpuid_emu_hits[128];
extern size_t g_cpuid_emu_rva_count;
extern uint32_t g_cpuid_extra_rvas[256];
extern size_t g_cpuid_extra_count;
extern uint32_t g_cpuid_extra_seen[128];
extern size_t g_cpuid_extra_seen_count;
extern int g_cpuid_deferred_after_stub;
extern unsigned long g_guest_api_dispatch_count;
extern int g_hwwrite_anchor_fd;
extern uintptr_t g_hwwrite_anchor_rip;
extern int g_hwwrite_consumer_fd;
extern uintptr_t g_hwwrite_consumer_rip;
extern EXEC_PROBE_ENTRY g_exec_probe_entries[EXEC_PROBE_MAX_RIPS];
extern unsigned g_exec_probe_count;
extern volatile sig_atomic_t g_exec_probe_next;
extern uint64_t g_exec_probe_hits;
extern struct sigaction g_exec_probe_old_action;
extern int g_exec_probe_action_installed;
extern CPUID_HWBP_ENTRY g_cpuid_hwbp[CPUID_HWBP_MAX];
extern unsigned g_cpuid_hwbp_count;
extern unsigned g_cpuid_hwbp_armed;
extern uintptr_t g_cpuid_hwbp_pending[CPUID_HWBP_MAX];
extern unsigned g_cpuid_hwbp_pending_count;
extern struct sigaction g_cpuid_hwbp_old_action;
extern int g_cpuid_hwbp_sigaction_installed;
extern HOST_BINDING_FRAME g_host_binding_frames[HOST_BINDING_MAX_DEPTH];
extern HOST_BINDING_FRAME* g_host_binding_top;
extern unsigned g_host_binding_depth;
extern uint64_t g_host_binding_trampoline_uses;
extern uint64_t g_last_binding_rax;
extern FILE* g_loop_trace_fp;
extern volatile sig_atomic_t g_fault_tx_active;
extern volatile sig_atomic_t g_fault_tx_count;
extern uint64_t g_priv_reg_emulations;
extern uint64_t g_priv_io_emulations;
extern uint64_t g_priv_flags_emulations;
extern GUEST_REGISTER_RESTORE g_guest_register_restores[16];
extern volatile sig_atomic_t g_guest_register_restore_count;
extern volatile uintptr_t g_guest_register_restore_origin_rip;
extern volatile sig_atomic_t g_guest_register_restore_generation;
extern uint32_t g_escape_order[ESCAPE_ORDER_MAX];
extern size_t g_escape_order_count;
extern uint64_t g_escape_max_size;
extern uint8_t g_escape_candidate[ESCAPE_ORDER_MAX];
extern sigjmp_buf g_crash_jump;
extern CRASH_RESULT g_crash;
extern LWK_HOST_SIGNAL_STACK g_host_signal_stack;
extern volatile sig_atomic_t g_segv_handler_active;
extern volatile sig_atomic_t g_spin_trace_left;
extern volatile sig_atomic_t g_spin_trace_done;
extern uintptr_t g_spin_trace_origin;
extern uint64_t g_kernel_va_faults;
extern uint64_t g_noncanonical_faults;
extern int g_stack_write_trace_enabled;
extern volatile sig_atomic_t g_stack_write_pending;
extern STACK_WRITE_EVENT g_stack_write_pending_event;
extern STACK_WRITE_EVENT g_stack_write_events[8192];
extern unsigned g_stack_write_event_count;
extern uintptr_t g_regdump_rva;
extern uint64_t g_regdump_from;
extern uint64_t g_regdump_limit;
extern uint64_t g_regdump_hits;
extern ucontext_t g_main_context;
extern NTSTATUS g_driver_status;

#endif /* LWK_RUNTIME_INTERNAL_H */
