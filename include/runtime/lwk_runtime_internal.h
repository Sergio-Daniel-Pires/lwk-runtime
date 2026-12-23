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
#include "nt/amd64_processor_layout.h"

#include "nt/kernel_callbacks.h"
#include "nt/system_stubs.h"
#include "lwk_ipc_proto.h"
#include "runtime/engine_files.h"
#include "runtime/target_profile.h"
#include "runtime/support_modules.h"
#include "runtime/env_snapshot.h"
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

#include <ucontext.h>
#define MUT_REG_AT_SIGNAL (SIGRTMIN + 13)
#define TRACE_ALLOW_MAX_REGIONS 4
typedef struct _TRACE_ALLOW_REGION {
    uintptr_t start_rip;
    uintptr_t exit_rip;
    int fd; /* execute HWBP at start_rip, armed while native */
} TRACE_ALLOW_REGION;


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
/* Generated cross-module variable declarations. */
extern uint8_t g_raw_predicate_slots[64][7];
extern uint8_t g_raw_after_predicate_slots[1024][7];
extern uint8_t g_host_binding_stacks[HOST_BINDING_MAX_DEPTH][HOST_BINDING_STACK_SIZE];

/* Constants exported with the shared runtime state. */
#ifndef LWK_CPUID_SITE_RVA_COUNT
#define LWK_CPUID_SITE_RVA_COUNT 11
#endif
#ifndef HOST_BINDING_ARG_WINDOW
#define HOST_BINDING_ARG_WINDOW 0x800u
#endif

/* Module headers whose runtime-facing APIs extend the shared types above. */
#include "nt/kuser_shared_data.h"
#include "nt/guest_address_profile.h"
#include "nt/processor_control_region.h"
#include "runtime/guest_leak_audit.h"
#include "nt/backends/unicorn_backend.h"
#include "runtime/step_profile.h"
#include "runtime/trace_state.h"

#endif /* LWK_RUNTIME_INTERNAL_H */
