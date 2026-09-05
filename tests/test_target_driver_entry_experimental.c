#define _GNU_SOURCE

#include "pe/pe_loader.h"
#include "pe/pe_format.h"
#include "pe/import_audit.h"
#include "pe/import_address_space.h"
#include "nt/guest_module_registry.h"
#include "driver/driver_runtime.h"
#include "driver/dispatch.h"
#include "driver/log.h"
#include "runtime/memory_region.h"
#include "nt/guest_ptr.h"
#include "nt/sync_stubs.h"
#include "nt/kuser_shared_data.h"
#include "nt/trap_stubs.h"
#include "nt/object_manager.h"
#include "nt/pool_stubs.h"
#include "nt/runtime_trace.h"
#include "nt/runtime_event_trace.h"
#include "nt/trace_ring.h"
#include "runtime/address_space.h"
#include "nt/ntstatus_decode.h"

#include <inttypes.h>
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
#include <ucontext.h>
#include <unistd.h>
#include <errno.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/ioctl.h>
#include <fcntl.h>
#include <linux/perf_event.h>
#include <linux/hw_breakpoint.h>
#include <asm/prctl.h>
#ifndef MAP_STACK
#define MAP_STACK 0
#endif
#ifndef ARCH_SET_GS
#define ARCH_SET_GS 0x1001
#endif
#endif

#ifndef TARGET_DRIVER_PATH
#define TARGET_DRIVER_PATH "data/drivers/target_driver.sys"
#endif

#ifdef _WIN32

/* Restored from the previous harness: VEH that emulates canonical KUSER
 * accesses (0xFFFFF78000000000..+0x1000) against the modeled shadow page.
 * Emulation keys on the fault address, so computed addressing such as
 * "mov r8,[rax+rcx]" (no register holding the canonical base) also works. */
static LONG WINAPI win32_veh_handler(EXCEPTION_POINTERS* ep) {
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code != EXCEPTION_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;

    ULONG_PTR fault_addr = (ULONG_PTR)ep->ExceptionRecord->ExceptionInformation[1];
    ULONG_PTR kuser_base = (ULONG_PTR)UINT64_C(0xFFFFF78000000000);
    ULONG_PTR kuser_end  = kuser_base + KUSER_SHARED_DATA_SIZE;

    if (fault_addr < kuser_base || fault_addr >= kuser_end)
        return EXCEPTION_CONTINUE_SEARCH;

    void* shadow = runtime_kuser_shared_data_address();
    if (!shadow) return EXCEPTION_CONTINUE_SEARCH;

    static int veh_count = 0;
    ULONG_PTR offset = fault_addr - kuser_base;
    CONTEXT* ctx = ep->ContextRecord;
    uint8_t* ip = (uint8_t*)ep->ExceptionRecord->ExceptionAddress;

    (void)veh_count; (void)offset; /* used in debug builds */

    int has_rex = 0;
    if (ip[0] >= 0x40 && ip[0] <= 0x4F) { has_rex = 1; ip++; }
    uint8_t rex = has_rex ? ip[-1] : 0;
    int rex_w = (rex >> 3) & 1;
    int rex_r = (rex >> 2) & 1;

    uintptr_t* const dest_map[16] = {
        &ctx->Rax, &ctx->Rcx, &ctx->Rdx, &ctx->Rbx,
        &ctx->Rsp, &ctx->Rbp, &ctx->Rsi, &ctx->Rdi,
        &ctx->R8,  &ctx->R9,  &ctx->R10, &ctx->R11,
        &ctx->R12, &ctx->R13, &ctx->R14, &ctx->R15
    };

    if (ip[0] == 0x8B || ip[0] == 0x8A) { /* MOV r, r/m */
        int is_byte = (ip[0] == 0x8A);
        int is_32bit = (!has_rex || !rex_w);
        uint8_t modrm = ip[1];
        int reg = ((modrm >> 3) & 7) | (rex_r << 3);
        uintptr_t* dst = (reg < 16) ? dest_map[reg] : NULL;
        if (dst) {
            if (is_byte) {
                *(uint64_t*)dst = (uint64_t)*(uint8_t*)((uint8_t*)shadow + offset);
            } else if (is_32bit) {
                *(uint64_t*)dst = (uint64_t)*(uint32_t*)((uint8_t*)shadow + offset);
            } else {
                memcpy(dst, (uint8_t*)shadow + offset, 8);
            }
            int insn_len = (has_rex ? 1 : 0) + 2;
            uint8_t modrm2 = ip[1];
            if ((modrm2 & 0xC7) == 0x04 && (modrm2 & 0xC0) != 0xC0) insn_len += 1; /* SIB */
            if ((modrm2 & 0xC0) == 0x40) insn_len += 1;                            /* disp8 */
            else if ((modrm2 & 0xC0) == 0x80) insn_len += 4;                       /* disp32 */
            ctx->Rip += insn_len;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }

    if (ip[0] == 0x0F && (ip[1] == 0xB6 || ip[1] == 0xB7)) { /* MOVZX r, r/m8|r/m16 */
        int is_word = (ip[1] == 0xB7);
        uint8_t modrm = ip[2];
        int reg = ((modrm >> 3) & 7) | (rex_r << 3);
        uintptr_t* dst = (reg < 16) ? dest_map[reg] : NULL;
        if (dst) {
            if (is_word) *(uint64_t*)dst = (uint64_t)*(uint16_t*)((uint8_t*)shadow + offset);
            else *(uint64_t*)dst = (uint64_t)*(uint8_t*)((uint8_t*)shadow + offset);
            int insn_len = (has_rex ? 1 : 0) + 3;
            uint8_t modrm2 = ip[2];
            if ((modrm2 & 0xC7) == 0x04 && (modrm2 & 0xC0) != 0xC0) insn_len += 1;
            if ((modrm2 & 0xC0) == 0x40) insn_len += 1;
            else if ((modrm2 & 0xC0) == 0x80) insn_len += 4;
            ctx->Rip += insn_len;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }

    if (ip[0] == 0x8D) { /* LEA r, m — resolve to the shadow address instead */
        uint8_t modrm = ip[1];
        int reg = ((modrm >> 3) & 7) | (rex_r << 3);
        uintptr_t* dst = (reg < 16) ? dest_map[reg] : NULL;
        if (dst) {
            *dst = (uintptr_t)shadow + offset;
            int insn_len = (has_rex ? 1 : 0) + 2;
            uint8_t modrm2 = ip[1];
            if ((modrm2 & 0xC7) == 0x04 && (modrm2 & 0xC0) != 0xC0) insn_len += 1;
            if ((modrm2 & 0xC0) == 0x40) insn_len += 1;
            else if ((modrm2 & 0xC0) == 0x80) insn_len += 4;
            ctx->Rip += insn_len;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }

    /* Fallback: rewrite any register holding a canonical KUSER address */
    uintptr_t shadow_addr = (uintptr_t)shadow + offset;
    for (int i = 0; i < 16; i++) {
        uintptr_t val = *dest_map[i];
        if (val >= kuser_base && val < kuser_end) {
            *dest_map[i] = shadow_addr;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        if (val == kuser_base) {
            *dest_map[i] = (uintptr_t)shadow;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

int main(void) {
    fprintf(stderr, "=== LWK Windows minimal DriverEntry test (VEH KUSER emulation) ===\n");
    fflush(stderr);

    AddVectoredExceptionHandler(1, win32_veh_handler);

    DRIVER_RUNTIME runtime = {0};
    NTSTATUS status = driver_runtime_load(&runtime, TARGET_DRIVER_PATH);
    if (!NT_SUCCESS(status)) {
        fprintf(stderr, "driver_runtime_load failed: 0x%08X\n", status);
        return 1;
    }

    fprintf(stderr, "DriverEntry succeeded: status=0x%08X DeviceObject=%p\n",
            status, runtime.DriverObject.DeviceObject);
    driver_runtime_unload(&runtime);
    return 0;
}

#else /* !_WIN32 */

/* ------------------------------------------------------------------------- */
/* Investigation target                                                      */
/* ------------------------------------------------------------------------- */

/* The module is loaded at PE ImageBase 0x140000000 in the reference run.
 * 0x142C8A000 is an internal logical base used by the obfuscator, not the PE
 * base and therefore must not be used for RVA conversion. */
#define TARGET_PE_BASE         UINT64_C(0x140000000)
#define TRACE_START_ABS        UINT64_C(0x142E7D29D) /* first state[0x140] read */
#define CANDIDATE_READ_ABS     UINT64_C(0x142E7E50A) /* mov rdx,[rsp+rcx+688] */
#define TRACE_START_RVA        ((uintptr_t)(TRACE_START_ABS - TARGET_PE_BASE))
#define CANDIDATE_READ_RVA     ((uintptr_t)(CANDIDATE_READ_ABS - TARGET_PE_BASE))

#define EXPECTED_STATUS_LOW32  UINT32_C(0xD4494E49)

/* The PE occasionally computes addresses from this legacy base.  We do not
 * rewrite image bytes; on a fault, only the register holding that address is
 * redirected to the loaded image at the same offset. */
#define LEGACY_IMAGE_BASE      TARGET_PE_BASE

#define SIGNAL_STACK_SIZE      (1u << 20)
#define DRIVER_STACK_SIZE      (8u << 20)

#define MEM_WRITE_RING_SIZE    16384u
#define REG_EVENT_RING_SIZE    32768u
#define BRANCH_RING_SIZE       8192u
#define ZF_WRITE_RING_SIZE     32768u
#define GS_ACCESS_RING_SIZE    4096u
#define CMOV_GATE_ABS          UINT64_C(0x142E7D64D)
#define ROUTE_R15_BT_ABS       UINT64_C(0x142E7D5F9)
#define SELECTOR_STORE_ABS     UINT64_C(0x142E7D651)
#define DISPATCHER_ABS         UINT64_C(0x142E81693)
#define SGM_ENTRY_ABS          UINT64_C(0x142E7CE6F)
#define SGM1_JMP_ABS            UINT64_C(0x142D444D0)
#define SGM2_JMP_ABS            UINT64_C(0x142D2B075)
#define BYTE_SNAPSHOT          15u
#define STATE_SELECTOR_OFFSET  UINT64_C(0x140)
#define STATE_BASE_OFFSET      UINT64_C(0x688)

/* ------------------------------------------------------------------------- */
/* Register snapshots                                                        */
/* ------------------------------------------------------------------------- */

typedef struct _GPR_SNAPSHOT {
    uint64_t gpr[16]; /* x86 register encoding order: AX,CX,DX,BX,SP,BP,SI,DI,R8..R15 */
    uint64_t rip;
    uint64_t rflags;
} GPR_SNAPSHOT;

static const char* const g_reg_names[16] = {
    "RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI",
    "R8",  "R9",  "R10", "R11", "R12", "R13", "R14", "R15"
};

static const int g_ucontext_regs[16] = {
    REG_RAX, REG_RCX, REG_RDX, REG_RBX,
    REG_RSP, REG_RBP, REG_RSI, REG_RDI,
    REG_R8,  REG_R9,  REG_R10, REG_R11,
    REG_R12, REG_R13, REG_R14, REG_R15
};

static void snapshot_regs(const greg_t* regs, GPR_SNAPSHOT* out) {
    for (unsigned i = 0; i < 16; ++i) {
        out->gpr[i] = (uint64_t)(uintptr_t)regs[g_ucontext_regs[i]];
    }
    out->rip = (uint64_t)(uintptr_t)regs[REG_RIP];
    out->rflags = (uint64_t)(uintptr_t)regs[REG_EFL];
}

static uint64_t reg_value_width(const GPR_SNAPSHOT* regs,
                                unsigned reg,
                                unsigned width,
                                int rex_present) {
    if (reg >= 16) return 0;

    uint64_t value = regs->gpr[reg];
    switch (width) {
        case 1:
            /* Without a REX prefix, encodings 4..7 are AH/CH/DH/BH. */
            if (!rex_present && reg >= 4 && reg <= 7) {
                return (regs->gpr[reg - 4] >> 8) & UINT64_C(0xFF);
            }
            return value & UINT64_C(0xFF);
        case 2: return value & UINT64_C(0xFFFF);
        case 4: return value & UINT64_C(0xFFFFFFFF);
        default: return value;
    }
}

/* ------------------------------------------------------------------------- */
/* Trace events                                                              */
/* ------------------------------------------------------------------------- */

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

typedef struct _ENV_MILESTONES {
    int gs18;
    uint64_t gs18_value;
    int gs18_gate;
    int gs18_branch_seen;
    int gs18_branch_taken;
    int gs28;
    uint64_t gs28_value;
    int lockarray6;
    uint64_t lockarray6_value;
    uint64_t rtlpc_calls;
    uint64_t rtlpc_pc;
    uint64_t rtlpc_result;
    int rtlpc_returned;
    int nt_mz;
    int nt_e_lfanew;
    int nt_pe;
    uint32_t nt_e_lfanew_value;
    uint32_t nt_pe_value;
    uint16_t nt_optional_magic;
    int nt_state_write_1;
    int nt_state_write_2;
    uint64_t nt_state_value_1;
    uint64_t nt_state_value_2;
} ENV_MILESTONES;

static ENV_MILESTONES g_env_milestones;

void lwk_test_rtlpc_milestone(uint64_t pc, uint64_t result) {
    g_env_milestones.rtlpc_calls++;
    g_env_milestones.rtlpc_pc = pc;
    if (result != 0) {
        g_env_milestones.rtlpc_result = result;
        g_env_milestones.rtlpc_returned = 1;
    }
}

static MEM_WRITE_EVENT g_mem_writes[MEM_WRITE_RING_SIZE];
static REG_EVENT g_reg_events[REG_EVENT_RING_SIZE];
static BRANCH_EVENT g_branches[BRANCH_RING_SIZE];
static ZF_WRITE_EVENT g_zf_writes[ZF_WRITE_RING_SIZE];
static CMOV_GATE_OCCURRENCE g_gate_occurrences[8];
static GS_ACCESS_EVENT g_gs_accesses[GS_ACCESS_RING_SIZE];
static uint64_t g_gs_access_count = 0;
static uintptr_t g_gs_kpcr = 0;
static uintptr_t g_gs_workspace = 0;
static uintptr_t g_gs_derived_roots[32];
static unsigned g_gs_derived_root_count = 0;

static uint64_t g_mem_write_count = 0;
static uint64_t g_reg_event_count = 0;
static uint64_t g_branch_count = 0;
static uint64_t g_return_addr_pushed = 0;
static uint64_t g_return_addr_read = 0;
static uint64_t g_return_addr_data_reads = 0;
static uint64_t g_return_addr_data_guest = 0;
static uint64_t g_return_addr_data_host = 0;
static unsigned g_return_addr_data_log_count = 0;
static uint64_t g_executed_host_image_rips = 0;
static uint64_t g_executed_guest_image_rips = 0;
static uint64_t g_host_image_pointer_leaks = 0;
static uint64_t g_host_object_pointer_leaks = 0;
static uint64_t g_host_buffer_pointer_leaks = 0;
static uint64_t g_host_backing_leaks_total = 0;
static uint64_t g_target_host_backing_leaks = 0;
static unsigned g_host_backing_leak_log_count = 0;
static unsigned g_host_image_pointer_leak_log_count = 0;
static uint64_t g_single_step_memory_reads = 0;
static uint64_t g_single_step_memory_writes = 0;
static uint64_t g_single_step_external_reads = 0;
static uint64_t g_single_step_external_writes = 0;
static unsigned g_single_step_external_log_count = 0;
static uint64_t g_unsupported_faults_seen = 0;
static uint64_t g_unsupported_faults_fail_closed = 0;
static int g_strict_negative_test_pass = 0;
static uint64_t g_guest_read_faults = 0;
static uint64_t g_guest_write_faults = 0;
static uint64_t g_guest_exec_faults = 0;
static uint64_t g_guest_unknown_faults = 0;
static uintptr_t g_host_image_base = 0;
static uintptr_t g_driver_object_host = 0;
static uintptr_t g_registry_path_host = 0;
static uintptr_t g_registry_buffer_host = 0;
static uintptr_t g_driver_object_guest = 0;
static uintptr_t g_registry_path_guest = 0;
static uintptr_t g_registry_buffer_guest = 0;
static int g_driver_object_observed = 0;
static int g_registry_path_observed = 0;
static int g_registry_buffer_observed = 0;
static uintptr_t g_driver_object_first_rip = 0;
static uintptr_t g_registry_path_first_rip = 0;
static uintptr_t g_registry_buffer_first_rip = 0;
static uint64_t g_driver_object_accesses = 0;
static uint64_t g_registry_path_accesses = 0;
static uintptr_t g_driver_object_first_access_rip = 0;
static uintptr_t g_registry_path_first_access_rip = 0;
static void* g_entry_argument_host_map = NULL;
static void* g_entry_argument_guest_map = NULL;
static size_t g_entry_argument_map_size = 0;
static uint64_t g_zf_write_count = 0;
static unsigned g_gate_count = 0;
static uint64_t g_sequence = 0;
static uint64_t g_p33_step = 0;
static FILE* g_jump_log = NULL;
static int g_invert_zf_at_gate = 0;
static int g_mut_route_r15_bit54 = 0;
static unsigned g_mut_route_r15_applied = 0;
static CMOV_GATE_OCCURRENCE* g_pending_gate = NULL;

static PENDING_WRITE g_pending_write = {0};
static BREAKPOINT g_start_bp = {0};
static BREAKPOINT g_candidate_bp = {0};
static BREAKPOINT g_sgm1_bp = {0};
static BREAKPOINT g_host_swap_bp[4] = {0};
static const char* g_host_swap_bp_names[4] = {
    "B1_SWAP_ENTRY", "B2_PRE_RSP", "B3_MOV_RSP", "B4_POST_RSP"
};
static int g_host_swap_step_active = 0;
static unsigned g_host_swap_step_bp = 0;
static CANDIDATE_RESULT g_candidate = {0};
static uint64_t g_candidate_values[2] = {0};
static unsigned g_candidate_value_count = 0;
static unsigned g_frame_edge_648_occurrence = 0;
static int g_frame_edge_648_seen = 0;
static int g_frame_geometry_reacquired = 0;
static uint64_t g_final_cell_last_value = 0;
static int g_final_cell_value_valid = 0;
static uintptr_t g_tracked_cell_ea = 0;
static uint64_t g_tracked_cell_initial = 0;
static int g_cell_trace_armed = 0;
static void stack_write_trace_enable(void);
static int g_second_state_writer_found = 0;
static MEM_WRITE_EVENT g_second_state_writer = {0};
static int g_predicate_writer_found = 0;
static MEM_WRITE_EVENT g_predicate_writer = {0};
static unsigned g_predicate_writer_count = 0;
static MEM_WRITE_EVENT g_predicate_last_writer = {0};
static MEM_WRITE_EVENT g_predicate_writers[64] = {0};
typedef struct _RAX_TRACE_EVENT {
    uintptr_t rip;
    uint64_t rax;
} RAX_TRACE_EVENT;
static RAX_TRACE_EVENT g_rax_trace[64];
static unsigned g_rax_trace_count = 0;
static STATE_SNAPSHOT g_state_snapshots[2];
static unsigned g_state_snapshot_count = 0;

typedef struct _WATCHPOINT_HIT {
    uint64_t step;
    uintptr_t rip;
    uintptr_t ea;
    uint64_t value;
} WATCHPOINT_HIT;

static int g_state_watch_fd = -1;
static uintptr_t g_state_watch_ea = 0;
static WATCHPOINT_HIT g_state_watch_hits[16];
static unsigned g_state_watch_hit_count = 0;

static volatile sig_atomic_t g_trace_active = 0;
static volatile sig_atomic_t g_trace_done = 0;
static volatile sig_atomic_t g_trace_lost = 0;
static uintptr_t g_prev_rip = 0;
static GPR_SNAPSHOT g_prev_regs = {0};
static uintptr_t g_image_base = 0;
static uintptr_t g_image_end = 0;

/* Opt-in Runtime Kernel Trace V1. Records are written with write(2) from the
 * trap path, so tracing does not depend on stdio or heap allocation. */
#define RKTRACE_MAGIC "RKTR"
#define RKTRACE_ARCH_X64 0x8664u
#define RKTRACE_PRE_STATE 1u
#define RKTRACE_STEP_TF 1u
static int g_rktrace_fd = -1;
static uint64_t g_rktrace_sequence = 0;
static int g_rktrace_v2 = 1;
static uint8_t g_rktrace_block[256 * 1024];
static size_t g_rktrace_block_used = 0;
static uint32_t g_rktrace_block_records = 0;
static uint64_t g_rktrace_block_first_sequence = 0;
static GPR_SNAPSHOT g_rktrace_previous;
static int g_rktrace_previous_valid = 0;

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

_Static_assert(sizeof(RKTRACE_HEADER_V1) == 76, "RKTR header layout changed");
_Static_assert(sizeof(RKTRACE_RECORD_V1) == 188, "RKTR record layout changed");

typedef struct __attribute__((packed)) _RKTRACE_HEADER_V2 {
    char magic[4]; uint16_t version; uint16_t arch; uint32_t header_size;
    uint64_t preferred_image_base; uint64_t runtime_image_base;
    uint64_t image_size; uint8_t image_sha256[32]; uint32_t record_semantics;
    uint32_t full_interval; uint32_t flags; uint32_t reserved;
} RKTRACE_HEADER_V2;

_Static_assert(sizeof(RKTRACE_HEADER_V2) == 84, "RKTR V2 header layout changed");

static int rktrace_write_all(const void* data, size_t size);
static void rktrace_close(void);
static void rktrace_put16(uint8_t* p, uint16_t value) { memcpy(p, &value, 2); }
static void rktrace_put32(uint8_t* p, uint32_t value) { memcpy(p, &value, 4); }
static void rktrace_put64(uint8_t* p, uint64_t value) { memcpy(p, &value, 8); }

static int rktrace_v2_flush_block(void) {
    if (!g_rktrace_block_records) return 0;
    uint8_t header[16];
    rktrace_put32(header, (uint32_t)(sizeof(header) + g_rktrace_block_used));
    rktrace_put32(header + 4, g_rktrace_block_records);
    rktrace_put64(header + 8, g_rktrace_block_first_sequence);
    if (rktrace_write_all(header, sizeof(header)) != 0 ||
        rktrace_write_all(g_rktrace_block, g_rktrace_block_used) != 0)
        return -1;
    g_rktrace_block_used = 0;
    g_rktrace_block_records = 0;
    return 0;
}

static int rktrace_v2_emit(const GPR_SNAPSHOT* regs) {
    uint8_t payload[512];
    uint16_t changed = 0;
    uint16_t metadata = 0;
    size_t pos = 12;
    int full = !g_rktrace_previous_valid || g_rktrace_block_records >= 1024;
    if (full) {
        if (rktrace_v2_flush_block() != 0) return -1;
        g_rktrace_block_first_sequence = g_rktrace_sequence;
        changed = 0xFFFF;
        metadata = 0x3F;
    } else {
        for (unsigned i = 0; i < 16; ++i)
            if (regs->gpr[i] != g_rktrace_previous.gpr[i]) changed |= (uint16_t)(1u << i);
        if (regs->rflags != g_rktrace_previous.rflags) metadata |= 3;
    }
    rktrace_put16(payload, changed);
    rktrace_put16(payload + 2, metadata);
    rktrace_put64(payload + 4, regs->rip);
    payload[pos++] = BYTE_SNAPSHOT;
    memcpy(payload + pos, (const void*)(uintptr_t)regs->rip, BYTE_SNAPSHOT);
    pos += BYTE_SNAPSHOT;
    for (unsigned i = 0; i < 16; ++i)
        if (changed & (1u << i)) { rktrace_put64(payload + pos, regs->gpr[i]); pos += 8; }
    if (metadata & 1) { rktrace_put64(payload + pos, regs->rflags & ~UINT64_C(0x100)); pos += 8; }
    if (metadata & 2) { rktrace_put64(payload + pos, regs->rflags); pos += 8; }
    if (metadata & 4) { rktrace_put32(payload + pos, (uint32_t)getpid()); pos += 4; }
    if (metadata & 8) { rktrace_put32(payload + pos, 0); pos += 4; }
    if (metadata & 16) payload[pos++] = RKTRACE_STEP_TF;
    if (metadata & 32) { rktrace_put32(payload + pos, 0); pos += 4; }
    size_t record_size = 4 + pos;
    if (record_size > 0xFFFF || g_rktrace_block_used + record_size > sizeof(g_rktrace_block)) return -1;
    g_rktrace_block[g_rktrace_block_used++] = full ? 1 : 2;
    g_rktrace_block[g_rktrace_block_used++] = 0;
    rktrace_put16(g_rktrace_block + g_rktrace_block_used, (uint16_t)record_size);
    g_rktrace_block_used += 2;
    memcpy(g_rktrace_block + g_rktrace_block_used, payload, pos);
    g_rktrace_block_used += pos;
    ++g_rktrace_block_records;
    g_rktrace_previous = *regs;
    g_rktrace_previous_valid = 1;
    ++g_rktrace_sequence;
    return 0;
}

static int rktrace_write_all(const void* data, size_t size) {
    const uint8_t* bytes = (const uint8_t*)data;
    while (size != 0) {
        ssize_t written = write(g_rktrace_fd, bytes, size);
        if (written <= 0) return -1;
        bytes += written;
        size -= (size_t)written;
    }
    return 0;
}

static void rktrace_emit_pre(const GPR_SNAPSHOT* regs) {
    if (g_rktrace_fd < 0 || !regs ||
        regs->rip < g_image_base || regs->rip >= g_image_end)
        return;
    if (g_rktrace_v2) {
        if (rktrace_v2_emit(regs) != 0) {
            g_trace_lost = 1;
            rktrace_close();
        }
        return;
    }
    RKTRACE_RECORD_V1 record;
    memset(&record, 0, sizeof(record));
    record.seq = g_rktrace_sequence++;
    record.tid = (uint32_t)getpid();
    record.rip = regs->rip;
    memcpy(record.gpr, regs->gpr, sizeof(record.gpr));
    record.raw_rflags = regs->rflags;
    record.logical_rflags = regs->rflags & ~UINT64_C(0x100);
    record.opcode_len = BYTE_SNAPSHOT;
    memcpy(record.opcode, (const void*)(uintptr_t)regs->rip,
           sizeof(record.opcode));
    record.step_kind = RKTRACE_STEP_TF;
    (void)rktrace_write_all(&record, sizeof(record));
}

static void rktrace_close(void) {
    if (g_rktrace_fd >= 0) {
        if (g_rktrace_v2) (void)rktrace_v2_flush_block();
        close(g_rktrace_fd);
        g_rktrace_fd = -1;
    }
}

static int rktrace_fill_sha256(uint8_t digest[32]) {
    char command[512];
    char hex[65] = {0};
    snprintf(command, sizeof(command), "sha256sum -- %s", TARGET_DRIVER_PATH);
    FILE* pipe = popen(command, "r");
    if (!pipe || fscanf(pipe, "%64[0-9A-Fa-f]", hex) != 1) {
        if (pipe) pclose(pipe);
        return -1;
    }
    int status = pclose(pipe);
    if (status != 0) return -1;
    for (unsigned i = 0; i < 32; ++i) {
        unsigned value;
        if (sscanf(hex + i * 2, "%2x", &value) != 1) return -1;
        digest[i] = (uint8_t)value;
    }
    return 0;
}

static void rktrace_open(const PE_IMAGE* image) {
    const char* path = getenv("LWK_RKTRACE");
    if (!path || !*path || !image) return;
    g_rktrace_fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (g_rktrace_fd < 0) {
        fprintf(stderr, "warning: cannot open RKTRACE %s: %s\n",
                path, strerror(errno));
        return;
    }
    const char* format = getenv("RKTRACE_FORMAT");
    g_rktrace_v2 = !format || strcmp(format, "v1") != 0;
    if (g_rktrace_v2) {
        RKTRACE_HEADER_V2 header;
        memset(&header, 0, sizeof(header));
        memcpy(header.magic, RKTRACE_MAGIC, sizeof(header.magic));
        header.version = 2;
        header.arch = RKTRACE_ARCH_X64;
        header.header_size = sizeof(header);
        header.preferred_image_base = image->preferred_base;
        header.runtime_image_base = (uint64_t)(uintptr_t)image->executable_base;
        header.image_size = image->image_size;
        header.record_semantics = RKTRACE_PRE_STATE;
        header.full_interval = 1024;
        if (rktrace_fill_sha256(header.image_sha256) == 0) header.flags |= 1u;
        if (rktrace_write_all(&header, sizeof(header)) != 0) { rktrace_close(); return; }
        fprintf(stderr, "[RKTRACE] path=%s version=2 header=%zu interval=1024\n",
                path, sizeof(header));
        return;
    }
    RKTRACE_HEADER_V1 header;
    memset(&header, 0, sizeof(header));
    memcpy(header.magic, RKTRACE_MAGIC, sizeof(header.magic));
    header.version = 1;
    header.arch = RKTRACE_ARCH_X64;
    header.header_size = sizeof(header);
    header.preferred_image_base = image->preferred_base;
    header.runtime_image_base = (uint64_t)(uintptr_t)image->executable_base;
    header.image_size = image->image_size;
    header.record_semantics = RKTRACE_PRE_STATE;
    if (rktrace_fill_sha256(header.image_sha256) == 0)
        header.flags |= 1u; /* image_sha256_present */
    if (rktrace_write_all(&header, sizeof(header)) != 0) {
        rktrace_close();
        return;
    }
    fprintf(stderr, "[RKTRACE] path=%s header=%zu record=%zu\n",
            path, sizeof(header), sizeof(RKTRACE_RECORD_V1));
}

static PE_IMPORT_AUDIT_REPORT g_identity_report;

typedef struct _IAT_ACCESS_COUNTER {
    unsigned call_count;
    unsigned jmp_count;
    unsigned mov_count;
    unsigned compare_count;
    unsigned other_count;
    unsigned total_count;
} IAT_ACCESS_COUNTER;

static IAT_ACCESS_COUNTER g_iat_access[IMPORT_AUDIT_MAX_IDENTITIES];

static const IMPORT_POINTER_IDENTITY* find_import_pointer_identity(uint64_t value) {
    for (int i = 0; i < g_identity_report.PointerIdentityCount; i++) {
        const IMPORT_POINTER_IDENTITY* item = &g_identity_report.PointerIdentities[i];
        if ((uintptr_t)value == item->HostTarget)
            return item;
    }
    return NULL;
}

static int find_iat_slot(uintptr_t ea) {
    for (int i = 0; i < g_identity_report.PointerIdentityCount; i++) {
        uintptr_t slot = g_image_base + g_identity_report.PointerIdentities[i].IatRva;
        if (ea >= slot && ea < slot + sizeof(uint64_t)) return i;
    }
    return -1;
}
static uintptr_t g_trace_start_address = 0;
static uint64_t g_trace_max_steps = 0;
static int g_trace_raw = 0;
static int g_force_zero_predicates = 0;
static int g_force_one_predicates = 0;
static unsigned g_forced_zero_predicate_count = 0;
static int g_mut_sgm_r8_enabled = 0;
static int g_mut_sgm_rax_enabled = 0;
static uint64_t g_mut_sgm_r8 = 0;
static uint64_t g_mut_sgm_rax = 0;
static unsigned g_mut_sgm_occurrence = 0;
static unsigned g_mut_sgm_target_occurrence = 1;
static unsigned g_mut_sgm_applied = 0;
static int g_mut_sgm1_r8_enabled = 0;
static int g_mut_sgm1_rax_enabled = 0;
static int g_mut_sgm2_r8_enabled = 0;
static int g_mut_sgm2_rax_enabled = 0;
static uint64_t g_mut_sgm1_r8 = 0;
static uint64_t g_mut_sgm1_rax = 0;
static uint64_t g_mut_sgm2_r8 = 0;
static uint64_t g_mut_sgm2_rax = 0;
/* Keep enough samples for a complete short native run, not just the first
 * 512 instructions used by the original diagnostic. */
static GPR_SNAPSHOT g_raw_steps[400000];
static unsigned g_raw_step_count = 0;
static GPR_SNAPSHOT g_raw_predicates[64];
static unsigned g_raw_predicate_count = 0;
static GPR_SNAPSHOT g_raw_after_predicates[1024];
static unsigned g_raw_after_predicate_count = 0;
static uint8_t g_raw_predicate_slots[64][7];
static uint8_t g_raw_after_predicate_slots[1024][7];
static void* g_gs_page = NULL;
static void* g_gs_prcb = NULL;
static void* g_gs_object28_page = NULL;
static void* g_gs_objectb_page = NULL;
static void* g_gs_kernel_data_page = NULL;
static void* g_nt_mock_backing = NULL;
static uint64_t g_gs_kpcr_guest = UINT64_C(0xFFFFF80000000000);
static uint64_t g_gs_prcb_offset = UINT64_C(0x180);
static uint64_t g_gs_lock_queue_offset = UINT64_C(0x670);
static uint64_t g_gs_lock_array_guest = 0;
static uint64_t g_gs_nonpaged_lock_guest = 0;
static size_t g_gs_map_size = 0;
static const uint64_t g_nt_kernel_guest_base = UINT64_C(0xFFFFF80010000000);
static const uint64_t g_nt_kernel_data_guest = UINT64_C(0xFFFFF80010100000);
static uint64_t g_nt_image_logged_rvas[20];
static unsigned g_nt_image_logged_count;

static void record_nt_environment_access(uint64_t ea, unsigned width,
                                         int is_read, int is_store,
                                         uint64_t value) {
    if (is_read && ea == g_nt_kernel_guest_base && width >= 2 &&
        (value & UINT64_C(0xFFFF)) == UINT64_C(0x5A4D))
        g_env_milestones.nt_mz = 1;
    if (is_read && ea == g_nt_kernel_guest_base + 0x3C && width >= 4) {
        g_env_milestones.nt_e_lfanew_value = (uint32_t)value;
        if ((uint32_t)value == 0x80) g_env_milestones.nt_e_lfanew = 1;
    }
    if (is_read && ea == g_nt_kernel_guest_base + 0x80 && width >= 4) {
        g_env_milestones.nt_pe_value = (uint32_t)value;
        if ((uint32_t)value == UINT32_C(0x00004550))
            g_env_milestones.nt_pe = 1;
    }
    if (is_read && ea == g_nt_kernel_guest_base + 0x98 && width >= 2)
        g_env_milestones.nt_optional_magic = (uint16_t)value;
    if (is_store && ea == g_nt_kernel_data_guest + 8 && width >= 4 &&
        (uint32_t)value == UINT32_C(0xE0000135)) {
        g_env_milestones.nt_state_write_1 = 1;
        g_env_milestones.nt_state_value_1 = value;
    }
    if (is_store && ea == g_nt_kernel_data_guest + 0xC && width >= 4 &&
        (uint32_t)value == UINT32_C(0x696E6930)) {
        g_env_milestones.nt_state_write_2 = 1;
        g_env_milestones.nt_state_value_2 = value;
    }
}

void lwk_test_guest_memory_milestone(uint64_t guest_address, size_t size,
                                     int access, const void* host_ptr) {
    int is_store = access == GUEST_ACCESS_WRITE;
    int is_read = !is_store;
    if (guest_address >= g_nt_kernel_guest_base &&
        guest_address < g_nt_kernel_guest_base + UINT64_C(0x00200000) &&
        size <= sizeof(uint64_t)) {
        uint64_t value = 0;
        memcpy(&value, host_ptr, size);
        record_nt_environment_access(guest_address, (unsigned)size,
                                     is_read, is_store, value);
    }
}

static int register_mock_nt_kernel(void) {
    const char* enabled = getenv("LWK_MOCK_NTOSKRNL");
    if (!enabled || !*enabled) return 0;
    const size_t image_size = 0x200000;
    g_nt_mock_backing = mmap(NULL, image_size, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_nt_mock_backing == MAP_FAILED) {
        g_nt_mock_backing = NULL;
        fprintf(stderr, "[NT_KERNEL_MOCK] backing map failed (%s)\n",
                strerror(errno));
        return -1;
    }
    memset(g_nt_mock_backing, 0, image_size);
    DOS_HEADER* dos = (DOS_HEADER*)g_nt_mock_backing;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    NT_HEADERS64* nt = (NT_HEADERS64*)((uint8_t*)g_nt_mock_backing + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine = 0x8664;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(OPTIONAL_HEADER64);
    nt->OptionalHeader.Magic = 0x20B;
    nt->OptionalHeader.ImageBase = UINT64_C(0xFFFFF80000000000);
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.SizeOfImage = (uint32_t)image_size;
    nt->OptionalHeader.SizeOfHeaders = 0x400;
    nt->OptionalHeader.Subsystem = 1;
    uint64_t generation = 0;
    /* The import namespace occupies the first 0x80000 bytes after the
     * synthetic base; leave those individual code-map entries authoritative. */
    int header_rc = lwk_address_space_register(
        g_nt_kernel_guest_base, g_nt_mock_backing, 0x100,
        LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
        LWK_REGION_IMAGE_DATA, 0, &generation);
    int body_rc = lwk_address_space_register(
        g_nt_kernel_guest_base + 0x80000,
        (uint8_t*)g_nt_mock_backing + 0x80000, image_size - 0x80000,
        LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
        LWK_REGION_IMAGE_DATA, 0, &generation);
    if (header_rc != 0 || body_rc != 0) {
        munmap(g_nt_mock_backing, image_size);
        g_nt_mock_backing = NULL;
        fprintf(stderr, "[NT_KERNEL_MOCK] guest registration failed"
                        " header=%d body=%d\n", header_rc, body_rc);
        return -1;
    }
    (void)lwk_guest_module_register("ntoskrnl.exe", g_nt_kernel_guest_base,
                                    image_size);
    fprintf(stderr, "[NT_KERNEL_MOCK] guest=0x%016" PRIX64
                    " host=%p SizeOfImage=0x%zX SizeOfHeaders=0x400\n",
            g_nt_kernel_guest_base, g_nt_mock_backing, image_size);
    return 1;
}

typedef struct _KUSER_STEP_POINT {
    uintptr_t offset;
    const char* name;
    unsigned hits;
    uint64_t last_ea;
    uint64_t last_rax;
    uint64_t last_r10;
    uint64_t last_r14;
} KUSER_STEP_POINT;

static KUSER_STEP_POINT g_kuser_step_points[] = {
    {0x2F7D0A4, "mov r8,[rax+rcx]", 0, 0, 0, 0, 0},
    {0x2F7D7F7, "mov r9d,[r8]",     0, 0, 0, 0, 0},
};

static const uintptr_t g_predicate_slot_offsets[7] = {
    0x30, 0x18, 0x10, 0x1C8, 0xA0, 0x170, 0xC8
};

static void capture_raw_predicate_slots(const GPR_SNAPSHOT* regs,
                                        uint8_t slots[7]) {
    uintptr_t rsp = (uintptr_t)regs->gpr[4];
    for (unsigned i = 0; i < 7; ++i)
        slots[i] = *(volatile uint8_t*)(rsp + g_predicate_slot_offsets[i]);
}

static void capture_kuser_step(const GPR_SNAPSHOT* regs) {
    uintptr_t offset = regs->rip - g_image_base;
    for (unsigned i = 0; i < sizeof(g_kuser_step_points) / sizeof(g_kuser_step_points[0]); ++i) {
        KUSER_STEP_POINT* point = &g_kuser_step_points[i];
        if (offset != point->offset) continue;

        uint64_t ea = 0;
        if (i == 0) ea = regs->gpr[0] + regs->gpr[1];
        else ea = regs->gpr[8];
        point->hits++;
        point->last_ea = ea;
        point->last_rax = regs->gpr[0];
        point->last_r10 = regs->gpr[10];
        point->last_r14 = regs->gpr[14];
        fprintf(stderr,
                "[KUSER_STEP] rip=image+0x%lX ins=%s hit=%u guest_ea=0x%016" PRIX64
                " RAX=0x%016" PRIX64 " R10=0x%016" PRIX64
                " R14=0x%016" PRIX64 "\n",
                (unsigned long)point->offset, point->name, point->hits,
                point->last_ea, point->last_rax, point->last_r10, point->last_r14);
    }
}

static void apply_kuser_mutations(void) {
    uint8_t* page = (uint8_t*)runtime_kuser_shared_data_address();
    if (!page) return;
    const char* value = getenv("LWK_MUT_KUSER_320");
    if (value && *value) {
        uint64_t v = strtoull(value, NULL, 0);
        memcpy(page + 0x320, &v, sizeof(v));
        fprintf(stderr, "[KUSER_MUTATION] offset=0x320 value=0x%016" PRIX64 "\n", v);
    }
    value = getenv("LWK_MUT_KUSER_004");
    if (value && *value) {
        uint32_t v = (uint32_t)strtoul(value, NULL, 0);
        memcpy(page + 0x004, &v, sizeof(v));
        fprintf(stderr, "[KUSER_MUTATION] offset=0x004 value=0x%08" PRIX32 "\n", v);
    }
}

static void apply_gs_mutation(void) {
    const char* value = getenv("LWK_MUT_GS_030");
    if (value && *value && g_gs_kpcr) {
        uintptr_t replacement = (uintptr_t)strtoull(value, NULL, 0);
        if (replacement == 1) replacement = (uintptr_t)g_gs_page;
        ((uint64_t*)g_gs_kpcr)[0x30 / 8] = replacement;
        fprintf(stderr, "[GS_MUTATION] offset=0x30 value=0x%016" PRIXPTR "\n",
                replacement);
    }
    value = getenv("LWK_MUT_GS_018");
    if (value && *value && g_gs_kpcr) {
        uintptr_t replacement = (uintptr_t)strtoull(value, NULL, 0);
        if (replacement == 1) replacement = g_gs_kpcr;
        ((uint64_t*)g_gs_kpcr)[0x18 / 8] = replacement;
        fprintf(stderr, "[GS_MUTATION] offset=0x18 value=0x%016" PRIXPTR "\n",
                replacement);
    }
    value = getenv("LWK_MUT_GS_028");
    if (value && *value && g_gs_kpcr) {
        uintptr_t replacement = (uintptr_t)strtoull(value, NULL, 0);
        if (replacement == 1) replacement = (uintptr_t)g_gs_page;
        ((uint64_t*)g_gs_kpcr)[0x28 / 8] = replacement;
        fprintf(stderr, "[GS_MUTATION] offset=0x28 value=0x%016" PRIXPTR "\n",
                replacement);
    }
}

static uint64_t gs_backing_qword(uintptr_t offset) {
    uint64_t value = 0;
    if (!g_gs_kpcr || offset + sizeof(value) > g_gs_map_size)
        return 0;
    memcpy(&value, (const uint8_t*)g_gs_kpcr + offset, sizeof(value));
    return value;
}

static void log_gs_backing_snapshot(const char* phase) {
    if (!g_gs_kpcr) return;
    fprintf(stderr,
            "[GS_BACKING_%s] base=0x%016" PRIXPTR
            " +18=0x%016" PRIX64 " +20=0x%016" PRIX64
            " +28=0x%016" PRIX64 " +30=0x%016" PRIX64 "\n",
            phase, g_gs_kpcr,
            gs_backing_qword(0x18), gs_backing_qword(0x20),
            gs_backing_qword(0x28), gs_backing_qword(0x30));
}

static void register_gs_guest_alias(void) {
    const char* value = getenv("LWK_GS_GUEST_BASE");
    if (!g_gs_kpcr) return;
    uint64_t guest_base = value && *value
        ? strtoull(value, NULL, 0) : g_gs_kpcr_guest;
    if (!guest_base || (guest_base & 0xFFFu)) {
        fprintf(stderr, "warning: ignoring invalid LWK_GS_GUEST_BASE=%s\n",
                value);
        return;
    }
    guest_ptr_register_region(guest_base, g_gs_map_size, (void*)g_gs_kpcr,
                              GUEST_REGION_MEMREGION, "GS_KPCR");
    fprintf(stderr, "[GS_GUEST_ALIAS] guest_base=0x%016" PRIX64
                    " host_base=0x%016" PRIXPTR " size=0x1000\n",
            guest_base, g_gs_kpcr);
}

static void register_gs_object28_alias(void) {
    const char* value = getenv("LWK_GS_OBJECT28_GUEST_BASE");
    if (!g_gs_kpcr) return;
    uint64_t guest_base = g_gs_kpcr_guest + g_gs_prcb_offset + g_gs_lock_queue_offset;
    if (value && *value)
        guest_base = strtoull(value, NULL, 0);
    if (!guest_base) {
        fprintf(stderr,
                "warning: ignoring invalid LWK_GS_OBJECT28_GUEST_BASE=%s\n",
                value);
        return;
    }
    size_t object_offset = (size_t)(guest_base - g_gs_kpcr_guest);
    if (object_offset + 0x68 + sizeof(uint64_t) > g_gs_map_size) {
        fprintf(stderr, "warning: LockArray view is outside KIPCR arena\n");
        return;
    }
    value = getenv("LWK_GS_OBJECT28_FIELD68");
    uint64_t field = g_nt_kernel_data_guest;
    if (value && *value)
        field = strtoull(value, NULL, 0);
    memcpy((uint8_t*)g_gs_kpcr + object_offset + 0x68, &field, sizeof(field));
    g_gs_lock_array_guest = guest_base;
    g_gs_nonpaged_lock_guest = field;
    ((uint64_t*)g_gs_kpcr)[0x28 / 8] = guest_base;
    fprintf(stderr, "[GS_KPCR_LOCK_ARRAY] offset=0x28 guest=0x%016" PRIX64
                    " prcb_offset=0x%" PRIX64 " queue_offset=0x%" PRIX64
                    " slot=6 lock=0x%016" PRIX64 "\n",
            guest_base, g_gs_prcb_offset, g_gs_lock_queue_offset, field);
}

static void register_nt_kernel_data_alias(void) {
    if (g_nt_mock_backing) {
        g_gs_kernel_data_page = (uint8_t*)g_nt_mock_backing +
                                (g_nt_kernel_data_guest - g_nt_kernel_guest_base);
        fprintf(stderr, "[NT_KERNEL_DATA] guest=0x%016" PRIX64
                        " host=%p size=0x1000 source=mock-image\n",
                g_nt_kernel_data_guest, g_gs_kernel_data_page);
        return;
    }
    g_gs_kernel_data_page = mmap(NULL, 0x1000, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_gs_kernel_data_page == MAP_FAILED) {
        fprintf(stderr, "warning: ntoskrnl data backing map failed (%s)\n",
                strerror(errno));
        g_gs_kernel_data_page = NULL;
        return;
    }
    memset(g_gs_kernel_data_page, 0, 0x1000);
    guest_ptr_register_region(g_nt_kernel_data_guest, 0x1000,
                              g_gs_kernel_data_page,
                              GUEST_REGION_MEMREGION, "NT_KERNEL_DATA");
    fprintf(stderr, "[NT_KERNEL_DATA] guest=0x%016" PRIX64
                    " host=%p size=0x1000\n",
            g_nt_kernel_data_guest, g_gs_kernel_data_page);
}

static void register_gs_objectb_alias(void) {
    const char* value = getenv("LWK_GS_OBJECTB_GUEST_BASE");
    if (!value || !*value || !g_gs_kpcr) return;
    uint64_t guest_base = strtoull(value, NULL, 0);
    if (!guest_base) return;
    uint64_t guest_page = guest_base & ~UINT64_C(0xFFF);
    g_gs_objectb_page = mmap(NULL, 0x1000, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_gs_objectb_page == MAP_FAILED) {
        fprintf(stderr, "warning: GS OBJECT_B backing map failed (%s)\n",
                strerror(errno));
        g_gs_objectb_page = NULL;
        return;
    }
    memset(g_gs_objectb_page, 0, 0x1000);
    guest_ptr_register_region(guest_page, 0x1000, g_gs_objectb_page,
                              GUEST_REGION_MEMREGION, "GS_OBJECTB");
    fprintf(stderr, "[GS_OBJECTB_ALIAS] object=0x%016" PRIX64
                    " page=0x%016" PRIX64 " host_page=0x%016" PRIXPTR
                    " size=0x1000\n",
            guest_base, guest_page, (uintptr_t)g_gs_objectb_page);
}

static void audit_guest_host_leaks(void) {
    unsigned leaks = 0;
    struct modeled_region {
        const char* name;
        const uint8_t* base;
        size_t size;
    } modeled[] = {
        {"GS_KPCR", (const uint8_t*)g_gs_kpcr, 0x1000},
        {"GS_OBJECT_A", (const uint8_t*)g_gs_object28_page, 0x1000},
        {"GS_OBJECT_B", (const uint8_t*)g_gs_objectb_page, 0x1000},
    };
    for (size_t i = 0; i < sizeof(modeled) / sizeof(modeled[0]); ++i) {
        if (!modeled[i].base) continue;
        for (size_t offset = 0; offset + sizeof(uint64_t) <= modeled[i].size;
             offset += sizeof(uint64_t)) {
            uint64_t value = 0;
            memcpy(&value, modeled[i].base + offset, sizeof(value));
            int is_host = 0;
            const char* backing_name = NULL;
            const struct {
                const void* base;
                size_t size;
                const char* name;
            } backings[] = {
                {g_gs_page, g_gs_map_size, "GS_HOST_BACKING"},
                {g_gs_prcb, 0x1000, "GS_PRCB_HOST_BACKING"},
                {g_gs_object28_page, 0x1000, "OBJECT_A_HOST_BACKING"},
                {g_gs_objectb_page, 0x1000, "OBJECT_B_HOST_BACKING"},
            };
            for (size_t j = 0; j < sizeof(backings) / sizeof(backings[0]); ++j) {
                uintptr_t begin = (uintptr_t)backings[j].base;
                uintptr_t end = begin + backings[j].size;
                if (begin && value >= begin && value < end) {
                    is_host = 1;
                    backing_name = backings[j].name;
                    break;
                }
            }
            if (is_host) {
                ++leaks;
                fprintf(stderr, "[HOST_LEAK] region=%s offset=0x%zX"
                                " value=0x%016" PRIX64 " backing=%s\n",
                        modeled[i].name, offset, value, backing_name);
            }
        }
    }
    fprintf(stderr, "[HOST_LEAK_AUDIT] modeled_regions=%zu leaks=%u\n",
            sizeof(modeled) / sizeof(modeled[0]), leaks);
}

static void exercise_target_guest_code_map(void) {
    if (!lwk_import_guest_lazy_enabled() || g_identity_report.PointerIdentityCount == 0)
        return;

    uintptr_t guest_target = g_identity_report.PointerIdentities[0].VisibleValue;
    void* host_target = lwk_import_host_target(guest_target);
    void* invalid_target = lwk_import_host_target(
        (uintptr_t)UINT64_C(0xFFFFF8001007FF00));
    fprintf(stderr,
            "[TARGET_GUEST_CODE] guest_va=0x%016" PRIXPTR
            " host_target=%p invalid_target=%p\n",
            guest_target, host_target, invalid_target);
    for (int i = 0; i < g_identity_report.PointerIdentityCount; ++i) {
        const IMPORT_POINTER_IDENTITY* item = &g_identity_report.PointerIdentities[i];
        if (strcmp(item->SymbolName, "RtlPcToFileHeader") != 0) continue;
        void* target = lwk_import_host_target(item->VisibleValue);
        fprintf(stderr,
                "[TARGET_GUEST_CODE_B00] guest_va=0x%016" PRIXPTR
                " binding_host=%p identity_host=0x%016" PRIXPTR
                " kind=%d\n", item->VisibleValue, target, item->HostTarget,
                (int)lwk_import_code_kind(item->VisibleValue));
        break;
    }
}

static void print_import_seed_snapshot(const PE_IMAGE* image) {
    if (!image) return;
    const char* tsv_path = getenv("LWK_IMPORT_SEEDS_TSV");
    FILE* tsv = tsv_path && tsv_path[0] ? fopen(tsv_path, "w") : NULL;
    fprintf(stderr, "=== IMPORT SEEDS AT DRIVERENTRY ===\n");
    fprintf(stderr, "id\tkind\tmodule\tsymbol\tslot_guest\tslot_rva\t"
                    "target_guest\thost_target\n");
    if (tsv) fprintf(tsv, "id\tkind\tmodule\tsymbol\tslot_guest\tslot_rva\t"
                         "target_guest\thost_target\n");
    for (int i = 0; i < g_identity_report.PointerIdentityCount; ++i) {
        const IMPORT_POINTER_IDENTITY* item = &g_identity_report.PointerIdentities[i];
        uint64_t slot_guest = image->guest_base + item->IatRva;
        const char* id = "STATIC_IAT";
        fprintf(stderr, "IMP-%03d\t%s\t%s\t%s\t0x%016" PRIX64
                        "\t0x%08lX\t0x%016" PRIXPTR "\t0x%016" PRIXPTR "\n",
                i + 1, id, item->DllName, item->SymbolName, slot_guest,
                (unsigned long)item->IatRva, item->VisibleValue,
                item->HostTarget);
        if (tsv) fprintf(tsv, "IMP-%03d\t%s\t%s\t%s\t0x%016" PRIX64
                         "\t0x%08lX\t0x%016" PRIXPTR "\t0x%016" PRIXPTR "\n",
                         i + 1, id, item->DllName, item->SymbolName, slot_guest,
                         (unsigned long)item->IatRva, item->VisibleValue,
                         item->HostTarget);
    }
    if (tsv) fclose(tsv);
}

static void exercise_target_guest_code_cpu(void) {
    if (!lwk_import_guest_lazy_enabled()) return;

    for (int i = 0; i < g_identity_report.PointerIdentityCount; ++i) {
        const IMPORT_POINTER_IDENTITY* item = &g_identity_report.PointerIdentities[i];
        if (strcmp(item->SymbolName, "strcmp") != 0) continue;

        typedef int (*guest_strcmp_fn)(const char*, const char*);
        guest_strcmp_fn guest_strcmp = (guest_strcmp_fn)item->VisibleValue;
        fprintf(stderr, "[TARGET_GUEST_CODE_CPU_BEGIN] guest_va=0x%016" PRIXPTR
                        " mapped_host=%p\n", item->VisibleValue,
                lwk_import_host_target(item->VisibleValue));
        int result = guest_strcmp("lwk-guest-code", "lwk-guest-code");
        fprintf(stderr,
                "[TARGET_GUEST_CODE_CPU] guest_va=0x%016" PRIXPTR
                " result=%d\n", item->VisibleValue, result);
        return;
    }

    fprintf(stderr, "[TARGET_GUEST_CODE_CPU] strcmp import not found\n");
}

static void exercise_target_guest_image_cpu(const PE_IMAGE* image) {
    if (!lwk_import_guest_lazy_enabled() || !image) return;

    /* This RIP is a known RET in the complete DriverEntry trace. */
    uintptr_t guest_ret = image->guest_base + UINT64_C(0x2CBE181);
    typedef void (*guest_ret_fn)(void);
    void* mapped_ret = lwk_address_space_translate_exec(guest_ret, 1);
    if (mapped_ret) lwk_address_space_record_code_dispatch(1);
    fprintf(stderr, "[TARGET_GUEST_IMAGE_MAP] guest_va=0x%016" PRIXPTR
                    " host_target=%p\n", guest_ret, mapped_ret);
    fprintf(stderr, "[TARGET_GUEST_IMAGE_CPU_BEGIN] guest_va=0x%016" PRIXPTR "\n",
            guest_ret);
    ((guest_ret_fn)guest_ret)();
    fprintf(stderr, "[TARGET_GUEST_IMAGE_CPU] guest_va=0x%016" PRIXPTR
                    " returned=1\n", guest_ret);
}

static void exercise_divergent_rip_relative_identity(void) {
#ifndef _WIN32
    if (!lwk_import_guest_lazy_enabled()) return;

    const uint64_t guest_base = UINT64_C(0x150000000);
    uint8_t* host = mmap(NULL, 0x1000, PROT_READ | PROT_WRITE | PROT_EXEC,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (host == MAP_FAILED) return;

    /* lea rax,[rip+1]; ret: native execution returns host+8. */
    const uint8_t code[] = {0x48, 0x8D, 0x05, 0x01, 0x00, 0x00, 0x00, 0xC3};
    memcpy(host, code, sizeof(code));
    if (lwk_address_space_register(guest_base, host, sizeof(code),
                                   LWK_REGION_PERM_READ | LWK_REGION_PERM_EXEC,
                                   LWK_REGION_IMAGE_CODE, 0, NULL) != 0) {
        munmap(host, 0x1000);
        return;
    }

    typedef uintptr_t (*rip_fn)(void);
    uintptr_t result = ((rip_fn)(uintptr_t)guest_base)();
    fprintf(stderr, "[TARGET_RIP_RELATIVE] guest_base=0x%016" PRIX64
                    " host_base=%p expected_guest=0x%016" PRIX64
                    " result_host=0x%016" PRIXPTR " leaked=%d\n",
            guest_base, (void*)host, guest_base + 8, result,
            result != guest_base + 8);
    lwk_address_space_unregister(guest_base);
    munmap(host, 0x1000);
#endif
}

static void exercise_shared_image_alias_identity(void) {
#ifndef _WIN32
    if (!lwk_import_guest_lazy_enabled()) return;

    const uint64_t guest_base = UINT64_C(0x160000000);
    const size_t page_size = 0x1000;
    int fd = (int)syscall(SYS_memfd_create, "lwk-image-alias", 1u);
    if (fd < 0 || ftruncate(fd, (off_t)page_size) != 0) {
        if (fd >= 0) close(fd);
        return;
    }
    uint8_t* host = mmap(NULL, page_size, PROT_READ | PROT_WRITE | PROT_EXEC,
                         MAP_SHARED, fd, 0);
    uint8_t* guest = mmap((void*)(uintptr_t)guest_base, page_size,
                          PROT_READ | PROT_WRITE | PROT_EXEC,
                          MAP_SHARED | MAP_FIXED_NOREPLACE, fd, 0);
    if (host == MAP_FAILED || guest == MAP_FAILED) {
        if (host != MAP_FAILED) munmap(host, page_size);
        if (guest != MAP_FAILED) munmap(guest, page_size);
        close(fd);
        return;
    }

    /* LEA/RIP, CALL/POP, and CALL -> [RSP] -> RET in one shared image. */
    const uint8_t lea_code[] = {0x48, 0x8D, 0x05, 0x01, 0x00, 0x00, 0x00, 0xC3};
    const uint8_t pop_code[] = {0xE8, 0x00, 0x00, 0x00, 0x00, 0x58, 0xC3};
    const uint8_t stack_code[] = {
        0xE8, 0x06, 0x00, 0x00, 0x00, 0xC3,
        0x90, 0x90, 0x90, 0x90, 0x90,
        0x48, 0x8B, 0x04, 0x24, 0xC3
    };
    memcpy(host + 0x00, lea_code, sizeof(lea_code));
    memcpy(host + 0x20, pop_code, sizeof(pop_code));
    memcpy(host + 0x40, stack_code, sizeof(stack_code));
    if (lwk_address_space_register(guest_base, host, page_size,
                                   LWK_REGION_PERM_READ | LWK_REGION_PERM_EXEC,
                                   LWK_REGION_IMAGE_CODE, 0, NULL) == 0) {
        typedef uintptr_t (*alias_fn)(void);
        uintptr_t lea = ((alias_fn)(uintptr_t)(guest_base + 0x00))();
        uintptr_t pop = ((alias_fn)(uintptr_t)(guest_base + 0x20))();
        uintptr_t stack = ((alias_fn)(uintptr_t)(guest_base + 0x40))();
        fprintf(stderr, "[TARGET_IMAGE_ALIAS] guest=0x%016" PRIX64
                        " host=%p lea=0x%016" PRIXPTR
                        " pop=0x%016" PRIXPTR
                        " stack=0x%016" PRIXPTR
                        " pass=%d\n", guest_base, (void*)host, lea, pop,
                stack, lea == guest_base + 8 && pop == guest_base + 0x25 &&
                stack == guest_base + 0x45);
        lwk_address_space_unregister(guest_base);
    }
    munmap(guest, page_size);
    munmap(host, page_size);
    close(fd);
#endif
}

static int setup_guest_entry_arguments(DRIVER_OBJECT* host_driver,
                                       UNICODE_STRING* host_registry,
                                       const wchar_t* host_buffer,
                                       DRIVER_OBJECT** entry_driver,
                                       UNICODE_STRING** entry_registry) {
#ifndef _WIN32
    if (!lwk_address_mode_is_hybrid() && !lwk_address_mode_is_strict()) return 0;

    const size_t page = 0x1000;
    const size_t map_size = page * 3;
    const uint64_t guest_base = UINT64_C(0x710000000000);
    int fd = (int)syscall(SYS_memfd_create, "lwk-entry-args", 1u);
    if (fd < 0 || ftruncate(fd, (off_t)map_size) != 0) {
        if (fd >= 0) close(fd);
        return -1;
    }
    void* host = mmap(NULL, map_size, PROT_READ | PROT_WRITE,
                      MAP_SHARED, fd, 0);
    void* guest = mmap((void*)(uintptr_t)guest_base, map_size,
                       PROT_READ | PROT_WRITE,
                       MAP_SHARED | MAP_FIXED_NOREPLACE, fd, 0);
    close(fd);
    if (host == MAP_FAILED || guest == MAP_FAILED) {
        if (host != MAP_FAILED) munmap(host, map_size);
        if (guest != MAP_FAILED) munmap(guest, map_size);
        return -1;
    }

    DRIVER_OBJECT* guest_driver = (DRIVER_OBJECT*)guest;
    UNICODE_STRING* guest_registry = (UNICODE_STRING*)((uint8_t*)guest + page);
    uint16_t* guest_buffer = (uint16_t*)((uint8_t*)guest + page * 2);
    memcpy(guest_driver, host_driver, sizeof(*host_driver));
    memcpy(guest_buffer, host_buffer, page);
    *guest_registry = *host_registry;
    guest_registry->Buffer = guest_buffer;

    /* DriverStart is a guest-visible IMAGE identity, not the host alias. */
    guest_driver->DriverStart = (void*)(uintptr_t)g_image_base;

    if (lwk_address_space_register(guest_base, host, page,
                                   LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
                                   LWK_REGION_OBJECT, 0, NULL) != 0 ||
        lwk_address_space_register(guest_base + page, (uint8_t*)host + page,
                                   page, LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
                                   LWK_REGION_OBJECT, 0, NULL) != 0 ||
        lwk_address_space_register(guest_base + page * 2,
                                   (uint8_t*)host + page * 2, page,
                                   LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
                                   LWK_REGION_BUFFER, 0, NULL) != 0) {
        munmap(guest, map_size);
        munmap(host, map_size);
        return -1;
    }

    g_entry_argument_host_map = host;
    g_entry_argument_guest_map = guest;
    g_entry_argument_map_size = map_size;
    g_driver_object_host = (uintptr_t)host;
    g_registry_path_host = (uintptr_t)host + page;
    g_registry_buffer_host = (uintptr_t)host + page * 2;
    g_driver_object_guest = guest_base;
    g_registry_path_guest = guest_base + page;
    g_registry_buffer_guest = guest_base + page * 2;
    *entry_driver = guest_driver;
    *entry_registry = guest_registry;
    return 1;
#else
    (void)host_driver; (void)host_registry; (void)host_buffer;
    (void)entry_driver; (void)entry_registry;
    return 0;
#endif
}

static void teardown_guest_entry_arguments(DRIVER_OBJECT* host_driver) {
#ifndef _WIN32
    if (!g_entry_argument_host_map) return;
    memcpy(host_driver, g_entry_argument_host_map, sizeof(*host_driver));
    lwk_address_space_unregister(g_driver_object_guest);
    lwk_address_space_unregister(g_registry_path_guest);
    lwk_address_space_unregister(g_registry_buffer_guest);
    munmap(g_entry_argument_guest_map, g_entry_argument_map_size);
    munmap(g_entry_argument_host_map, g_entry_argument_map_size);
    g_entry_argument_host_map = NULL;
    g_entry_argument_guest_map = NULL;
    g_entry_argument_map_size = 0;
#else
    (void)host_driver;
#endif
}

/* ------------------------------------------------------------------------- */
/* Small x86-64 decoder                                                       */
/* ------------------------------------------------------------------------- */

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

static void intervene_gap_load(const GPR_SNAPSHOT* regs);
static void intervene_state_bit62(const GPR_SNAPSHOT* regs);
static void intervene_reducer_inputs(const GPR_SNAPSHOT* regs);

static int trace_rip_is_plausible(uintptr_t rip) {
    if (rip < UINT64_C(0x100000000)) return 0;
    if (g_image_base && rip >= g_image_base && rip + BYTE_SNAPSHOT <= g_image_end)
        return 1;
    if (g_host_image_base &&
        rip >= g_host_image_base &&
        rip + BYTE_SNAPSHOT <= g_host_image_base + (g_image_end - g_image_base))
        return 1;
    /* Runtime text is high in the process address space.  Low values are
     * never valid executable addresses on the supported Linux harness. */
    return 1;
}

typedef struct _REG_WRITE_DECODE {
    int valid;
    unsigned destination;
    int source_reg;
    VALUE_SOURCE_KIND source_kind;
    uintptr_t source_ea;
    uint64_t source_value;
} REG_WRITE_DECODE;

static void copy_instruction_bytes(uintptr_t rip, uint8_t out[BYTE_SNAPSHOT]) {
    if (!trace_rip_is_plausible(rip)) {
        fprintf(stderr, "[INVALID_TRACE_RIP] rip=0x%016" PRIXPTR
                        " prev_rip=0x%016" PRIXPTR
                        " caller=%p\n", rip, g_prev_rip,
                __builtin_return_address(0));
        memset(out, 0, BYTE_SNAPSHOT);
        return;
    }
    /* Synthetic import VAs are executable identities, not host-readable
     * addresses.  Keep the guest RIP in the trace, but decode bytes from its
     * execute-map target when instrumentation needs to inspect the opcode. */
    uintptr_t readable_rip = rip;
    void* mapped = lwk_address_space_translate_exec(rip, 1);
    if (mapped) readable_rip = (uintptr_t)mapped;
    const volatile uint8_t* p = (const volatile uint8_t*)readable_rip;
    for (unsigned i = 0; i < BYTE_SNAPSHOT; ++i) out[i] = p[i];
}

static PREFIX_INFO parse_prefixes(const uint8_t* p) {
    PREFIX_INFO info = {0};

    for (;;) {
        uint8_t b = p[info.length];
        if (b == 0x66) {
            info.operand_16 = 1;
            ++info.length;
            continue;
        }
        if (b == 0xF2 || b == 0xF3 || b == 0x2E || b == 0x36 ||
            b == 0x3E || b == 0x26 || b == 0x64 || b == 0x65 || b == 0x67) {
            if (b == 0x65) info.gs_segment = 1;
            ++info.length;
            continue;
        }
        if (b >= 0x40 && b <= 0x4F) {
            info.rex = b;
            ++info.length;
            continue;
        }
        break;
    }

    return info;
}

static int32_t load_i32(const uint8_t* p) {
    int32_t value;
    memcpy(&value, p, sizeof(value));
    return value;
}

static uint32_t load_u32(const uint8_t* p) {
    uint32_t value;
    memcpy(&value, p, sizeof(value));
    return value;
}

static MEM_DECODE decode_memory_operand(uintptr_t rip,
                                        const uint8_t* bytes,
                                        PREFIX_INFO prefix,
                                        size_t opcode_length,
                                        size_t immediate_length,
                                        const GPR_SNAPSHOT* regs) {
    MEM_DECODE out = {0};
    size_t pos = prefix.length + opcode_length;
    uint8_t modrm = bytes[pos++];
    unsigned mod = (modrm >> 6) & 3u;
    unsigned rm_raw = modrm & 7u;
    unsigned reg_raw = (modrm >> 3) & 7u;

    out.modrm = modrm;
    out.reg_field = reg_raw + ((prefix.rex & 0x04u) ? 8u : 0u);
    out.base_reg = -1;
    out.index_reg = -1;

    if (mod == 3u) return out;

    uint64_t base = 0;
    uint64_t index = 0;
    int have_base = 0;
    int rip_relative = 0;
    int64_t displacement = 0;

    if (rm_raw == 4u) {
        uint8_t sib = bytes[pos++];
        unsigned scale = 1u << ((sib >> 6) & 3u);
        unsigned index_raw = (sib >> 3) & 7u;
        unsigned base_raw = sib & 7u;

        if (!(index_raw == 4u && !(prefix.rex & 0x02u))) {
            unsigned index_reg = index_raw + ((prefix.rex & 0x02u) ? 8u : 0u);
            out.index_reg = (int8_t)index_reg;
            index = regs->gpr[index_reg] * scale;
        }

        if (!(mod == 0u && base_raw == 5u)) {
            unsigned base_reg = base_raw + ((prefix.rex & 0x01u) ? 8u : 0u);
            out.base_reg = (int8_t)base_reg;
            base = regs->gpr[base_reg];
            have_base = 1;
        }
    } else if (mod == 0u && rm_raw == 5u) {
        rip_relative = 1;
    } else {
        unsigned base_reg = rm_raw + ((prefix.rex & 0x01u) ? 8u : 0u);
        out.base_reg = (int8_t)base_reg;
        base = regs->gpr[base_reg];
        have_base = 1;
    }

    if (mod == 1u) {
        displacement = (int8_t)bytes[pos++];
    } else if (mod == 2u || (mod == 0u && rm_raw == 5u) ||
               (mod == 0u && rm_raw == 4u && ((bytes[prefix.length + opcode_length + 1] & 7u) == 5u))) {
        displacement = load_i32(bytes + pos);
        pos += 4;
    }

    size_t full_length = pos + immediate_length;
    if (rip_relative) {
        base = rip + full_length;
        have_base = 1;
    }

    if (prefix.gs_segment) {
        base += g_gs_kpcr;
        have_base = 1;
    }

    out.valid = have_base || index != 0 || displacement != 0;
    out.ea = (uintptr_t)(base + index + (uint64_t)displacement);
    out.end_offset = pos;
    return out;
}

static unsigned operand_width(PREFIX_INFO prefix, unsigned default_width) {
    if (prefix.operand_16) return 2;
    if (prefix.rex & 0x08u) return 8;
    return default_width;
}

static int decode_memory_store(uintptr_t rip,
                               const GPR_SNAPSHOT* regs,
                               MEM_WRITE_EVENT* event) {
    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(rip, bytes);
    PREFIX_INFO prefix = parse_prefixes(bytes);
    size_t op = prefix.length;
    uint8_t opcode = bytes[op];

    unsigned width = 0;
    size_t immediate_length = 0;
    VALUE_SOURCE_KIND source_kind = VALUE_SOURCE_UNKNOWN;
    int source_reg = -1;
    uint64_t value = 0;

    if (opcode == 0x88) {
        width = 1;
        source_kind = VALUE_SOURCE_REGISTER;
    } else if (opcode == 0x89) {
        width = operand_width(prefix, 4);
        source_kind = VALUE_SOURCE_REGISTER;
    } else if (opcode == 0xC6) {
        width = 1;
        immediate_length = 1;
        source_kind = VALUE_SOURCE_IMMEDIATE;
    } else if (opcode == 0xC7) {
        width = operand_width(prefix, 4);
        immediate_length = prefix.operand_16 ? 2 : 4;
        source_kind = VALUE_SOURCE_IMMEDIATE;
    } else {
        return 0;
    }

    MEM_DECODE mem = decode_memory_operand(rip, bytes, prefix, 1, immediate_length, regs);
    if (!mem.valid || ((mem.modrm >> 6) & 3u) == 3u) return 0;

    if (opcode == 0xC6 || opcode == 0xC7) {
        if (((mem.modrm >> 3) & 7u) != 0u) return 0;
        const uint8_t* imm = bytes + mem.end_offset;
        if (immediate_length == 1) value = imm[0];
        else if (immediate_length == 2) {
            uint16_t v;
            memcpy(&v, imm, sizeof(v));
            value = v;
        } else {
            uint32_t v = load_u32(imm);
            value = (width == 8) ? (uint64_t)(int64_t)(int32_t)v : v;
        }
    } else {
        source_reg = (int)mem.reg_field;
        value = reg_value_width(regs, mem.reg_field, width, prefix.rex != 0);
    }

    memset(event, 0, sizeof(*event));
    event->rip = rip;
    event->ea = mem.ea;
    event->value = value;
    event->width = (uint8_t)width;
    event->source_reg = (int8_t)source_reg;
    event->source_kind = (uint8_t)source_kind;
    event->pre = *regs;
    memcpy(event->bytes, bytes, BYTE_SNAPSHOT);
    return 1;
}

static void audit_single_step_memory_operand(const GPR_SNAPSHOT* regs) {
    if (!regs || regs->rip < g_image_base || regs->rip >= g_image_end) return;

    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(regs->rip, bytes);
    PREFIX_INFO prefix = parse_prefixes(bytes);
    size_t p = prefix.length;
    uint8_t opcode = bytes[p];
    size_t opcode_length = opcode == 0x0F ? 2 : 1;
    int is_read = 0;
    int is_write = 0;

    if (opcode == 0x0F) {
        uint8_t op2 = bytes[p + 1];
        is_read = op2 == 0x10 || op2 == 0x28 || op2 == 0x2B ||
                  op2 == 0x6E || op2 == 0x7E || op2 == 0xB6 ||
                  op2 == 0xB7 || op2 == 0xBE || op2 == 0xBF;
        is_write = op2 == 0x11 || op2 == 0x29 || op2 == 0x7F;
    } else if (opcode == 0x8D) {
        return;
    } else if (opcode == 0x8A || opcode == 0x8B || opcode == 0x38 ||
               opcode == 0x39 || opcode == 0x3A || opcode == 0x3B ||
               opcode == 0x84 || opcode == 0x85 || opcode == 0xFF) {
        is_read = 1;
    } else if (opcode == 0x88 || opcode == 0x89 || opcode == 0xC6 ||
               opcode == 0xC7) {
        is_write = 1;
    } else if (opcode <= 0x3B && (opcode & 7u) <= 3u) {
        is_read = 1;
        is_write = (opcode & 2u) == 0;
    } else if (opcode >= 0x80 && opcode <= 0x83) {
        is_read = 1;
        is_write = ((bytes[p + 1] >> 3) & 7u) != 7u;
    } else {
        return;
    }
    if (!is_read && !is_write) return;

    MEM_DECODE mem = decode_memory_operand(regs->rip, bytes, prefix,
                                           opcode_length, 0, regs);
    if (!mem.valid || ((mem.modrm >> 6) & 3u) == 3u) return;

    const LwkGuestRegion* region = lwk_address_space_lookup_guest(mem.ea);
    uintptr_t rsp = (uintptr_t)regs->gpr[4];
    int stack = mem.ea >= rsp - 0x100000 && mem.ea < rsp + 0x100000;
    int gs_segment = 0;
    for (size_t i = 0; i < prefix.length; ++i)
        if (bytes[i] == 0x65) gs_segment = 1;
    int gs_page = g_gs_page &&
                  mem.ea >= (uintptr_t)g_gs_page &&
                  mem.ea < (uintptr_t)g_gs_page + g_gs_map_size;
    int external = !region && !stack && !gs_segment && !gs_page;
    if (is_read) ++g_single_step_memory_reads;
    if (is_write) ++g_single_step_memory_writes;
    if (!external) return;
    if (is_read) ++g_single_step_external_reads;
    if (is_write) ++g_single_step_external_writes;
    if (g_single_step_external_log_count < 24) {
        fprintf(stderr, "[SINGLE_STEP_EXTERNAL_MEMORY] rip=0x%016" PRIXPTR
                        " read=%d write=%d ea=0x%016" PRIXPTR "\n",
                regs->rip, is_read, is_write, mem.ea);
        ++g_single_step_external_log_count;
    }
}

static int d49_rip_log_enabled(void) {
    const char* value = getenv("LWK_D49_RIP_LOG");
    return value && value[0] && strcmp(value, "0") != 0;
}

static uint64_t g_stack_write_sequence;
static int stack_snapshot_value(unsigned phase, uintptr_t ea, uint64_t* value);
static int d49_root_rip(uintptr_t rip, uintptr_t* offset_out) {
    static const uintptr_t offsets[] = {
        UINT64_C(0x02F7A28D),
        UINT64_C(0x03285061), UINT64_C(0x03285371),
        UINT64_C(0x03284AEC), UINT64_C(0x03284C0F),
        UINT64_C(0x032850E2), UINT64_C(0x03285268),
        UINT64_C(0x03284B5C), UINT64_C(0x032853D0),
        UINT64_C(0x03284F4E), UINT64_C(0x03284F3E),
        UINT64_C(0x03285ECC),
        UINT64_C(0x02D43477), UINT64_C(0x02D43475),
        UINT64_C(0x02D43473), UINT64_C(0x02D43471),
        UINT64_C(0x02D4347B), UINT64_C(0x02D4347A),
        UINT64_C(0x02D43479), UINT64_C(0x02CD1D42),
    };
    if (!g_image_base || rip < g_image_base) return 0;
    uintptr_t offset = rip - g_image_base;
    for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); ++i) {
        if (offset == offsets[i]) {
            if (offset_out) *offset_out = offset;
            return (int)i + 1;
        }
    }
    return 0;
}

static void log_d49_root_rip(const GPR_SNAPSHOT* regs) {
    if (!regs || !d49_rip_log_enabled()) return;
    uintptr_t offset = 0;
    int root = d49_root_rip((uintptr_t)regs->rip, &offset);
    if (!root) return;

    fprintf(stderr, "[D49_ROOT] root=%d rip=0x%016" PRIX64
                    " rva=0x%08" PRIXPTR
                    " consumer_seq=%" PRIu64
                    " rax=0x%016" PRIX64 " r12=0x%016" PRIX64
                    " r13=0x%016" PRIX64 " r14=0x%016" PRIX64
                    " r15=0x%016" PRIX64 " rbp=0x%016" PRIX64
                    " rdi=0x%016" PRIX64 " rsi=0x%016" PRIX64
                    " rsp=0x%016" PRIX64 "\n",
            root, regs->rip, offset, g_stack_write_sequence,
            regs->gpr[0], regs->gpr[12],
            regs->gpr[13], regs->gpr[14], regs->gpr[15], regs->gpr[5],
            regs->gpr[7], regs->gpr[6], regs->gpr[4]);

    if (root <= 12) {
        uint8_t bytes[BYTE_SNAPSHOT];
        copy_instruction_bytes((uintptr_t)regs->rip, bytes);
        PREFIX_INFO prefix = parse_prefixes(bytes);
        MEM_DECODE mem = decode_memory_operand((uintptr_t)regs->rip, bytes,
                                               prefix, 1, 0, regs);
        if (mem.valid) {
            MEM_WRITE_EVENT store;
            int is_store = decode_memory_store((uintptr_t)regs->rip, regs, &store);
            fprintf(stderr, "[D49_ROOT_ACCESS] root=%d access=%s\n",
                    root, is_store ? "STORE" : "READ_OR_RMW_UNKNOWN");
            uint64_t value = 0;
            memcpy(&value, (const void*)mem.ea, sizeof(value));
            fprintf(stderr, "[D49_ROOT_MEMORY] root=%d ea=0x%016" PRIXPTR
                            " value=0x%016" PRIX64
                            " consumer_seq=%" PRIu64 "\n",
                    root, mem.ea, value, g_stack_write_sequence);
            fprintf(stderr, "[D49_ROOT_ORIGIN] root=%d", root);
            for (unsigned phase = 0; phase < 4; ++phase) {
                uint64_t snapshot_value = 0;
                if (stack_snapshot_value(phase, mem.ea, &snapshot_value))
                    fprintf(stderr, " S%u=0x%016" PRIX64, phase,
                            snapshot_value);
                else
                    fprintf(stderr, " S%u=NA", phase);
            }
            fprintf(stderr, "\n");
        }
    }
}

static unsigned gs_audit_width(const uint8_t* bytes, PREFIX_INFO prefix,
                               uint8_t opcode) {
    if (opcode == 0x8A || opcode == 0x88) return 1;
    if (opcode == 0x0F && (bytes[prefix.length + 1] == 0xB6 ||
                           bytes[prefix.length + 1] == 0xBE)) return 1;
    if (opcode == 0x0F && (bytes[prefix.length + 1] == 0xB7 ||
                           bytes[prefix.length + 1] == 0xBF)) return 2;
    return operand_width(prefix, 4);
}

static void record_gs_access(const GPR_SNAPSHOT* regs) {
    if (!regs || !g_gs_kpcr || regs->rip < g_image_base || regs->rip >= g_image_end)
        return;

    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(regs->rip, bytes);
    PREFIX_INFO prefix = parse_prefixes(bytes);
    uint8_t opcode = bytes[prefix.length];
    int is_read = opcode == 0x8A || opcode == 0x8B || opcode == 0x0F ||
                  opcode == 0x38 || opcode == 0x39 || opcode == 0x3A ||
                  opcode == 0x3B || opcode == 0x80 || opcode == 0x81 ||
                  opcode == 0x82 || opcode == 0x83 || opcode == 0x84 ||
                  opcode == 0x85;
    int is_write = opcode == 0x88 || opcode == 0x89 || opcode == 0xC6 ||
                   opcode == 0xC7;
    if (opcode <= 0x3B && (opcode & 7u) <= 3u) is_read = 1;
    if (!prefix.gs_segment || (!is_read && !is_write)) return;

    MEM_DECODE mem = decode_memory_operand(regs->rip, bytes, prefix,
                                           opcode == 0x0F ? 2 : 1, 0, regs);
    if (!mem.valid) return;
    unsigned width = gs_audit_width(bytes, prefix, opcode);
    uint64_t value = 0;
    if (mem.ea >= (uintptr_t)g_gs_page && mem.ea + width <=
        (uintptr_t)g_gs_page + 0x2000)
        memcpy(&value, (const void*)mem.ea, width);

    GS_ACCESS_EVENT event = {0};
    event.step = g_p33_step;
    event.rip = regs->rip;
    event.root_gs = g_gs_kpcr;
    event.ea = mem.ea;
    event.gs_offset = mem.ea - g_gs_kpcr;
    event.struct_offset = (int64_t)event.gs_offset;
    event.value = value;
    event.width = (uint8_t)width;
    event.access = (uint8_t)((is_read ? 1 : 0) | (is_write ? 2 : 0));

    if (is_read && event.gs_offset == 0x18 && width >= sizeof(uint64_t)) {
        g_env_milestones.gs18 = 1;
        g_env_milestones.gs18_value = value;
    }
    if (is_read && event.gs_offset == 0x28 && width >= sizeof(uint64_t)) {
        g_env_milestones.gs28 = 1;
        g_env_milestones.gs28_value = value;
    }

    if (is_read && width >= sizeof(uintptr_t) && value != 0 &&
        g_gs_derived_root_count < sizeof(g_gs_derived_roots) /
                                  sizeof(g_gs_derived_roots[0]))
        g_gs_derived_roots[g_gs_derived_root_count++] = (uintptr_t)value;

    if (g_gs_access_count < GS_ACCESS_RING_SIZE)
        g_gs_accesses[g_gs_access_count++] = event;
    fprintf(stderr, "[GS_ACCESS] step=%" PRIu64 " rip=0x%016" PRIXPTR
                    " base=0x%016" PRIXPTR " offset=0x%03" PRIX64
                    " ea=0x%016" PRIXPTR " access=%s width=%u"
                    " backing=0x%016" PRIX64 " consumed=0x%016" PRIX64
                    " derived=0\n",
            event.step, event.rip, g_gs_kpcr, event.gs_offset, event.ea,
            is_write ? (is_read ? "RW" : "W") : "R", width, value, value);
}

static void record_gs_derived_access(const GPR_SNAPSHOT* regs,
                                     const GPR_SNAPSHOT* after) {
    if (!regs || !g_gs_kpcr || regs->rip < g_image_base || regs->rip >= g_image_end)
        return;
    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(regs->rip, bytes);
    PREFIX_INFO prefix = parse_prefixes(bytes);
    if (prefix.gs_segment) return;
    uint8_t opcode = bytes[prefix.length];
    int is_read = opcode == 0x8A || opcode == 0x8B || opcode == 0x0F ||
                  opcode == 0x38 || opcode == 0x39 || opcode == 0x3A ||
                  opcode == 0x3B || opcode == 0x80 || opcode == 0x81 ||
                  opcode == 0x82 || opcode == 0x83 || opcode == 0x84 ||
                  opcode == 0x85;
    int is_write = opcode == 0x88 || opcode == 0x89 || opcode == 0xC6 ||
                   opcode == 0xC7;
    if (opcode <= 0x3B && (opcode & 7u) <= 3u) is_read = 1;
    if (!is_read && !is_write) return;
    MEM_DECODE mem = decode_memory_operand(regs->rip, bytes, prefix,
                                           opcode == 0x0F ? 2 : 1, 0, regs);
    if (!mem.valid) return;
    uintptr_t root = 0;
    for (unsigned i = 0; i < g_gs_derived_root_count; ++i) {
        uintptr_t candidate = g_gs_derived_roots[i];
        if (mem.ea >= candidate && mem.ea - candidate < 0x4000) {
            root = candidate;
            break;
        }
    }
    if (!root) return;

    unsigned width = gs_audit_width(bytes, prefix, opcode);
    uint64_t value = 0;
    if (mem.ea >= root && mem.ea + width < root + 0x4000)
        memcpy(&value, (const void*)mem.ea, width);
    GS_ACCESS_EVENT event = {0};
    event.step = g_p33_step;
    event.rip = regs->rip;
    event.root_gs = g_gs_kpcr;
    event.base_pointer = root;
    event.ea = mem.ea;
    event.struct_offset = (int64_t)(mem.ea - root);
    event.value = value;
    event.width = (uint8_t)width;
    event.access = (uint8_t)((is_read ? 1 : 0) | (is_write ? 2 : 0));
    event.derived = 1;
    uint64_t effective_guest = (uint64_t)root + (uint64_t)event.struct_offset;
    if (is_read && width >= sizeof(uint64_t) &&
        ((root == (uintptr_t)g_gs_lock_array_guest && event.struct_offset == 0x68) ||
         effective_guest == g_gs_lock_array_guest + 0x68)) {
        g_env_milestones.lockarray6 = 1;
        g_env_milestones.lockarray6_value = value;
    }
    if (is_read && width >= sizeof(uintptr_t) && value != 0 &&
        g_gs_derived_root_count < sizeof(g_gs_derived_roots) /
                                  sizeof(g_gs_derived_roots[0]))
        g_gs_derived_roots[g_gs_derived_root_count++] = (uintptr_t)value;
    if (g_gs_access_count < GS_ACCESS_RING_SIZE)
        g_gs_accesses[g_gs_access_count++] = event;
    fprintf(stderr, "[GS_DERIVED_ACCESS] step=%" PRIu64
                    " root=0x%016" PRIXPTR " offset=0x%03" PRIX64
                    " rip=0x%016" PRIXPTR " base_reg=%d"
                    " base_value=0x%016" PRIX64
                    " access=%s width=%u value=0x%016" PRIX64
                    " pre_rax=0x%016" PRIX64 " post_rax=0x%016" PRIX64 "\n",
            event.step, root, (uint64_t)event.struct_offset, event.rip,
            mem.base_reg,
            mem.base_reg >= 0 ? regs->gpr[mem.base_reg] : 0,
            is_write ? (is_read ? "RW" : "W") : "R", width, value,
            regs->gpr[0], after ? after->gpr[0] : regs->gpr[0]);
}

static int decode_mov_memory_read(uintptr_t rip,
                                  const GPR_SNAPSHOT* regs,
                                  uintptr_t* ea_out,
                                  unsigned* destination_out,
                                  unsigned* width_out) {
    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(rip, bytes);
    PREFIX_INFO prefix = parse_prefixes(bytes);
    size_t op = prefix.length;

    if (bytes[op] != 0x8B && bytes[op] != 0x8A) return 0;
    unsigned width = (bytes[op] == 0x8A) ? 1u : operand_width(prefix, 4);
    MEM_DECODE mem = decode_memory_operand(rip, bytes, prefix, 1, 0, regs);
    if (!mem.valid || ((mem.modrm >> 6) & 3u) == 3u) return 0;

    *ea_out = mem.ea;
    *destination_out = mem.reg_field;
    *width_out = width;
    return 1;
}

static void audit_iat_access(uintptr_t rip, const GPR_SNAPSHOT* regs) {
    if (!g_image_base || rip < g_image_base || rip >= g_image_end || !regs)
        return;

    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(rip, bytes);
    PREFIX_INFO prefix = parse_prefixes(bytes);
    size_t op = prefix.length;
    uint8_t opcode = bytes[op];
    size_t immediate_length = 0;
    int has_memory_operand = 0;
    int kind = 0; /* 1 call, 2 jmp, 3 mov, 4 compare/test, 5 other */

    if (opcode == 0xFF) {
        unsigned extension = (bytes[op + 1] >> 3) & 7u;
        if (extension == 2u) kind = 1;
        else if (extension == 4u) kind = 2;
        else kind = 5;
        has_memory_operand = 1;
    } else if (opcode == 0x8B || opcode == 0x8A) {
        kind = 3; has_memory_operand = 1;
    } else if (opcode == 0x89 || opcode == 0x88 || opcode == 0xC6 || opcode == 0xC7) {
        kind = 5; has_memory_operand = 1;
        immediate_length = (opcode == 0xC6) ? 1 :
                           (opcode == 0xC7 ? (prefix.operand_16 ? 2 : 4) : 0);
    } else if (opcode == 0x39 || opcode == 0x3B || opcode == 0x38 || opcode == 0x3A ||
               opcode == 0x84 || opcode == 0x85) {
        kind = 4; has_memory_operand = 1;
    } else if (opcode == 0x80 || opcode == 0x81 || opcode == 0x83) {
        kind = 5; has_memory_operand = 1;
        immediate_length = opcode == 0x80 ? 1 : (opcode == 0x83 ? 1 : 4);
    }
    if (!has_memory_operand) return;

    MEM_DECODE mem = decode_memory_operand(rip, bytes, prefix, 1,
                                           immediate_length, regs);
    if (!mem.valid || ((mem.modrm >> 6) & 3u) == 3u) return;
    int slot = find_iat_slot(mem.ea);
    if (slot < 0) return;

    IAT_ACCESS_COUNTER* counter = &g_iat_access[slot];
    counter->total_count++;
    if (kind == 1) counter->call_count++;
    else if (kind == 2) counter->jmp_count++;
    else if (kind == 3) counter->mov_count++;
    else if (kind == 4) counter->compare_count++;
    else counter->other_count++;
}

static REG_WRITE_DECODE decode_register_writer(uintptr_t rip,
                                                const GPR_SNAPSHOT* pre,
                                                unsigned changed_reg) {
    REG_WRITE_DECODE out = {0};
    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(rip, bytes);
    PREFIX_INFO prefix = parse_prefixes(bytes);
    size_t op = prefix.length;
    uint8_t opcode = bytes[op];

    if (opcode == 0x8B || opcode == 0x8A || opcode == 0x8D) {
        unsigned width = (opcode == 0x8A) ? 1u : operand_width(prefix, 4);
        MEM_DECODE mem = decode_memory_operand(rip, bytes, prefix, 1, 0, pre);
        unsigned destination = mem.reg_field;
        if (destination != changed_reg) return out;

        out.valid = 1;
        out.destination = destination;
        if (((mem.modrm >> 6) & 3u) == 3u) {
            unsigned source = (mem.modrm & 7u) + ((prefix.rex & 0x01u) ? 8u : 0u);
            out.source_reg = (int)source;
            out.source_kind = VALUE_SOURCE_REGISTER;
            out.source_value = reg_value_width(pre, source, width, prefix.rex != 0);
        } else if (opcode == 0x8D) {
            out.source_reg = -1;
            out.source_kind = VALUE_SOURCE_LEA;
            out.source_ea = mem.ea;
            out.source_value = mem.ea;
        } else {
            out.source_reg = -1;
            out.source_kind = VALUE_SOURCE_MEMORY;
            out.source_ea = mem.ea;
        }
        return out;
    }

    if (opcode >= 0xB8 && opcode <= 0xBF) {
        unsigned destination = (opcode - 0xB8u) + ((prefix.rex & 0x01u) ? 8u : 0u);
        if (destination != changed_reg) return out;
        unsigned width = operand_width(prefix, 4);
        uint64_t immediate = 0;
        if (width == 8) memcpy(&immediate, bytes + op + 1, 8);
        else if (width == 2) {
            uint16_t v;
            memcpy(&v, bytes + op + 1, 2);
            immediate = v;
        } else immediate = load_u32(bytes + op + 1);

        out.valid = 1;
        out.destination = destination;
        out.source_reg = -1;
        out.source_kind = VALUE_SOURCE_IMMEDIATE;
        out.source_value = immediate;
        return out;
    }

    /* MOV r/m,reg with mod=3 means register destination. */
    if (opcode == 0x89 || opcode == 0x88) {
        size_t pos = op + 1;
        uint8_t modrm = bytes[pos];
        if (((modrm >> 6) & 3u) != 3u) return out;
        unsigned destination = (modrm & 7u) + ((prefix.rex & 0x01u) ? 8u : 0u);
        unsigned source = ((modrm >> 3) & 7u) + ((prefix.rex & 0x04u) ? 8u : 0u);
        if (destination != changed_reg) return out;

        out.valid = 1;
        out.destination = destination;
        out.source_reg = (int)source;
        out.source_kind = VALUE_SOURCE_REGISTER;
        out.source_value = pre->gpr[source];
        return out;
    }

    out.valid = 1;
    out.destination = changed_reg;
    out.source_reg = -1;
    out.source_kind = VALUE_SOURCE_ARITHMETIC;
    return out;
}

/* ------------------------------------------------------------------------- */
/* Ring management                                                           */
/* ------------------------------------------------------------------------- */

static void append_mem_write(MEM_WRITE_EVENT event) {
    event.sequence = ++g_sequence;
    g_mem_writes[g_mem_write_count % MEM_WRITE_RING_SIZE] = event;
    ++g_mem_write_count;

    /* Capture the concrete producer of the boolean scratch slot once. */
    if (event.rip >= g_image_base && event.rip < g_image_end &&
        event.pre.gpr[4] + UINT64_C(0x30) == event.ea) {
        if (!g_predicate_writer_found) {
            g_predicate_writer = event;
            g_predicate_writer_found = 1;
        }
        g_predicate_last_writer = event;
        if (g_predicate_writer_count < sizeof(g_predicate_writers) / sizeof(g_predicate_writers[0]))
            g_predicate_writers[g_predicate_writer_count] = event;
        ++g_predicate_writer_count;
    }
}

static void append_reg_event(REG_EVENT event) {
    event.sequence = ++g_sequence;
    g_reg_events[g_reg_event_count % REG_EVENT_RING_SIZE] = event;
    ++g_reg_event_count;
}

static void append_branch(BRANCH_EVENT event) {
    event.sequence = ++g_sequence;
    g_branches[g_branch_count % BRANCH_RING_SIZE] = event;
    ++g_branch_count;
}

static void append_zf_write(ZF_WRITE_EVENT event) {
    event.sequence = ++g_sequence;
    event.step = g_p33_step;
    g_zf_writes[g_zf_write_count % ZF_WRITE_RING_SIZE] = event;
    ++g_zf_write_count;
}

static int opcode_writes_zf(const uint8_t* bytes) {
    PREFIX_INFO prefix = parse_prefixes(bytes);
    size_t op = prefix.length;
    uint8_t opcode = bytes[op];

    if (opcode == 0x84 || opcode == 0x85 || opcode == 0xA8 || opcode == 0xA9)
        return 1; /* TEST */
    if (opcode <= 0x3D &&
        ((opcode & 7u) <= 5u) && (opcode & 0xC0u) != 0xC0u)
        return 1; /* ADD/OR/AND/SUB/XOR/CMP r/m forms */
    if (opcode == 0xFE || opcode == 0xFF) {
        unsigned ext = (bytes[op + 1] >> 3) & 7u;
        return ext == 0u || ext == 1u; /* INC/DEC */
    }
    if (opcode == 0xF6 || opcode == 0xF7) {
        unsigned ext = (bytes[op + 1] >> 3) & 7u;
        return ext == 3u; /* NEG */
    }
    if (opcode == 0x80 || opcode == 0x81 || opcode == 0x82 || opcode == 0x83) {
        unsigned ext = (bytes[op + 1] >> 3) & 7u;
        return ext <= 7u && ext != 2u; /* arithmetic group, excluding ADC */
    }
    if (opcode == 0xC0 || opcode == 0xC1 ||
        (opcode >= 0xD0 && opcode <= 0xD3)) {
        unsigned ext = (bytes[op + 1] >> 3) & 7u;
        return ext == 0u || ext == 1u || ext == 4u || ext == 5u || ext == 7u;
    }
    return opcode == 0x9D; /* POPFQ */
}

static void decode_zf_operands(uintptr_t rip,
                               const GPR_SNAPSHOT* pre,
                               uint64_t* operand1,
                               uint64_t* operand2,
                               uint64_t* result) {
    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(rip, bytes);
    PREFIX_INFO prefix = parse_prefixes(bytes);
    size_t op = prefix.length;
    uint8_t opcode = bytes[op];

    *operand1 = 0;
    *operand2 = 0;
    *result = 0;

    /* The gate is TEST DL, BL. Keep this decoder exact and lossless. */
    if ((opcode == 0x84 || opcode == 0x85) &&
        ((bytes[op + 1] >> 6) & 3u) == 3u) {
        uint8_t modrm = bytes[op + 1];
        unsigned reg = ((modrm >> 3) & 7u) |
                       ((prefix.rex & 4u) ? 8u : 0u);
        unsigned rm = (modrm & 7u) | ((prefix.rex & 1u) ? 8u : 0u);
        unsigned width = opcode == 0x84 ? 1u : (prefix.operand_16 ? 2u : 4u);
        *operand1 = reg_value_width(pre, rm, width, prefix.rex != 0);
        *operand2 = reg_value_width(pre, reg, width, prefix.rex != 0);
        *result = *operand1 & *operand2;
        return;
    }

    /* For other flag writers the snapshots still provide the exact ZF; the
     * operands remain zero rather than being reported as guessed values. */
}

static void record_zf_writer(uintptr_t rip,
                             const GPR_SNAPSHOT* pre,
                             const GPR_SNAPSHOT* post) {
    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(rip, bytes);
    if (!opcode_writes_zf(bytes)) return;

    ZF_WRITE_EVENT event;
    memset(&event, 0, sizeof(event));
    event.rip = rip;
    event.rflags_before = pre->rflags;
    event.rflags_after = post->rflags;
    event.zf_before = (uint8_t)((pre->rflags >> 6) & 1u);
    event.zf_after = (uint8_t)((post->rflags >> 6) & 1u);
    decode_zf_operands(rip, pre, &event.operand1, &event.operand2, &event.result);
    memcpy(event.bytes, bytes, BYTE_SNAPSHOT);
    append_zf_write(event);
}

static const ZF_WRITE_EVENT* last_zf_writer(void) {
    if (!g_zf_write_count) return NULL;
    return &g_zf_writes[(g_zf_write_count - 1) % ZF_WRITE_RING_SIZE];
}

static void capture_gate_before(const GPR_SNAPSHOT* current) {
    if (g_gate_count >= sizeof(g_gate_occurrences) / sizeof(g_gate_occurrences[0])) {
        g_pending_gate = NULL;
        return;
    }

    CMOV_GATE_OCCURRENCE* occurrence = &g_gate_occurrences[g_gate_count++];
    memset(occurrence, 0, sizeof(*occurrence));
    occurrence->step = g_p33_step;
    occurrence->before = *current;
    occurrence->zf_writer = last_zf_writer() ? *last_zf_writer() : (ZF_WRITE_EVENT){0};
    occurrence->zf_writer_valid = last_zf_writer() != NULL;
    occurrence->selected = ((current->rflags & UINT64_C(0x40)) == 0)
                         ? current->gpr[0] : current->gpr[1];
    uint64_t state_140 = 0;
    memcpy(&state_140,
           (const void*)(current->gpr[4] + STATE_BASE_OFFSET + STATE_SELECTOR_OFFSET),
           sizeof(state_140));
    fprintf(stderr, "[LOCAL_GATE] step=%" PRIu64
                    " state_140=0x%016" PRIX64 " bit62=%u"
                    " r15_bit54=%u dl=%u bl=%u zf=%u"
                    " rax=0x%016" PRIX64 " rdx=0x%016" PRIX64
                    " r14=0x%016" PRIX64 " selected=0x%016" PRIX64 "\n",
            occurrence->step,
            state_140, (unsigned)((state_140 >> 62) & 1u),
            (unsigned)((current->gpr[15] >> 54) & 1u),
            (unsigned)(current->gpr[2] & 0xFFu),
            (unsigned)(current->gpr[3] & 0xFFu),
            (unsigned)((current->rflags >> 6) & 1u),
            current->gpr[0], current->gpr[2], current->gpr[14],
            occurrence->selected);
    g_pending_gate = occurrence;
}

static void capture_gate_slot(const GPR_SNAPSHOT* current) {
    if (!g_pending_gate) return;
    g_pending_gate->after = *current;
    g_pending_gate->slot_638 = g_pending_gate->after.gpr[1];
    g_pending_gate->slot_valid = 1;
}

static void capture_gate_dispatcher(const GPR_SNAPSHOT* current) {
    if (!g_pending_gate) return;
    g_pending_gate->dispatcher_target = current->gpr[9];
    g_pending_gate->dispatcher_valid = 1;
    g_pending_gate = NULL;
}

static int intervals_overlap(uintptr_t a, size_t a_size,
                             uintptr_t b, size_t b_size) {
    uintptr_t a_end = a + a_size;
    uintptr_t b_end = b + b_size;
    return a < b_end && b < a_end;
}

static int find_last_writer(uintptr_t ea, size_t width, MEM_WRITE_EVENT* out) {
    uint64_t available = g_mem_write_count < MEM_WRITE_RING_SIZE
                       ? g_mem_write_count : MEM_WRITE_RING_SIZE;

    for (uint64_t back = 0; back < available; ++back) {
        uint64_t absolute_index = g_mem_write_count - 1 - back;
        const MEM_WRITE_EVENT* event =
            &g_mem_writes[absolute_index % MEM_WRITE_RING_SIZE];
        if (intervals_overlap(event->ea, event->width, ea, width)) {
            *out = *event;
            return 1;
        }
    }
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Control-flow recording                                                    */
/* ------------------------------------------------------------------------- */

static void record_register_changes(uintptr_t writer_rip,
                                    const GPR_SNAPSHOT* pre,
                                    const GPR_SNAPSHOT* post) {
    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(writer_rip, bytes);

    for (unsigned reg = 0; reg < 16; ++reg) {
        if (pre->gpr[reg] == post->gpr[reg]) continue;

        REG_WRITE_DECODE decoded = decode_register_writer(writer_rip, pre, reg);
        REG_EVENT event;
        memset(&event, 0, sizeof(event));
        event.rip = writer_rip;
        event.reg = (int8_t)reg;
        event.old_value = pre->gpr[reg];
        event.new_value = post->gpr[reg];
        event.source_reg = decoded.valid ? (int8_t)decoded.source_reg : -1;
        event.source_kind = decoded.valid ? (uint8_t)decoded.source_kind
                                          : (uint8_t)VALUE_SOURCE_UNKNOWN;
        event.source_ea = decoded.source_ea;
        event.source_value = decoded.source_value;
        memcpy(event.bytes, bytes, BYTE_SNAPSHOT);
        append_reg_event(event);
    }
}

static void record_control_transfer(uintptr_t from,
                                    uintptr_t to,
                                    const GPR_SNAPSHOT* pre) {
    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(from, bytes);
    PREFIX_INFO prefix = parse_prefixes(bytes);
    size_t op = prefix.length;
    uint8_t opcode = bytes[op];
    BRANCH_EVENT event;
    memset(&event, 0, sizeof(event));
    event.from = from;
    event.to = to;
    event.rflags = pre->rflags;
    memcpy(event.bytes, bytes, BYTE_SNAPSHOT);

    if (opcode == 0xE8) {
        event.kind = BRANCH_DIRECT_CALL;
    } else if (opcode == 0xE9 || opcode == 0xEB) {
        event.kind = BRANCH_DIRECT_JMP;
    } else if (opcode == 0xC3 || opcode == 0xC2 || opcode == 0xCB || opcode == 0xCA) {
        event.kind = BRANCH_RETURN;
    } else if (opcode >= 0x70 && opcode <= 0x7F) {
        uintptr_t fallthrough = from + prefix.length + 2;
        event.kind = (to == fallthrough)
                   ? BRANCH_CONDITIONAL_NOT_TAKEN
                   : BRANCH_CONDITIONAL_TAKEN;
    } else if (opcode == 0x0F && bytes[op + 1] >= 0x80 && bytes[op + 1] <= 0x8F) {
        uintptr_t fallthrough = from + prefix.length + 6;
        event.kind = (to == fallthrough)
                   ? BRANCH_CONDITIONAL_NOT_TAKEN
                   : BRANCH_CONDITIONAL_TAKEN;
    } else if (opcode == 0xFF) {
        uint8_t modrm = bytes[op + 1];
        unsigned extension = (modrm >> 3) & 7u;
        if (extension == 2u) event.kind = BRANCH_INDIRECT_CALL;
        else if (extension == 4u) event.kind = BRANCH_INDIRECT_JMP;
        else return;
    } else {
        return;
    }

    if (from == g_image_base + (uintptr_t)0x2D4D2BF &&
        (event.kind == BRANCH_CONDITIONAL_TAKEN ||
         event.kind == BRANCH_CONDITIONAL_NOT_TAKEN)) {
        g_env_milestones.gs18_branch_seen = 1;
        g_env_milestones.gs18_branch_taken =
            event.kind == BRANCH_CONDITIONAL_TAKEN;
    }

    append_branch(event);
    if (event.kind == BRANCH_DIRECT_CALL || event.kind == BRANCH_INDIRECT_CALL) {
        g_return_addr_pushed++;
    } else if (event.kind == BRANCH_RETURN) {
        g_return_addr_read++;
    }
    if (g_jump_log) {
        const char* mnemonic = "jcc";
        if (event.kind == BRANCH_DIRECT_CALL || event.kind == BRANCH_INDIRECT_CALL)
            mnemonic = "call";
        else if (event.kind == BRANCH_DIRECT_JMP || event.kind == BRANCH_INDIRECT_JMP)
            mnemonic = "jmp";
        else if (event.kind == BRANCH_RETURN)
            mnemonic = "ret";

        char operand[32];
        snprintf(operand, sizeof(operand), "0x%016" PRIXPTR, to);
        if (event.kind == BRANCH_INDIRECT_CALL || event.kind == BRANCH_INDIRECT_JMP) {
            size_t p = prefix.length;
            if (bytes[p] == 0xFF) {
                uint8_t rex = p ? bytes[p - 1] : 0;
                uint8_t modrm = bytes[p + 1];
                if ((modrm >> 6) == 3) {
                    unsigned reg = (modrm & 7) | ((rex & 1) ? 8 : 0);
                    snprintf(operand, sizeof(operand), "%s", g_reg_names[reg & 15]);
                }
            }
        }
        fprintf(g_jump_log,
                "Jump from %016" PRIXPTR " to %s %s"
                " rax:%016" PRIX64 " rdx:%016" PRIX64
                " rcx:%016" PRIX64 " r8:%016" PRIX64
                " r9:%016" PRIX64 " r10:%016" PRIX64
                " r11:%016" PRIX64 " rflags:%016" PRIX64
                " pf:%u\n",
                from, mnemonic, operand, pre->gpr[0], pre->gpr[2],
                pre->gpr[1], pre->gpr[8], pre->gpr[9], pre->gpr[10],
                pre->gpr[11], pre->rflags, (unsigned)((pre->rflags >> 2) & 1));
    }
}

static void observe_return_address_data(const GPR_SNAPSHOT* regs) {
    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(regs->rip, bytes);
    PREFIX_INFO prefix = parse_prefixes(bytes);
    size_t p = prefix.length;
    size_t opcode_length = 1;
    uint8_t opcode = bytes[p];
    if (opcode == 0x0F) opcode_length = 2;
    else if (opcode != 0x8A && opcode != 0x8B && opcode != 0x38 &&
             opcode != 0x39 && opcode != 0x3A && opcode != 0x3B &&
             opcode != 0x84 && opcode != 0x85)
        return;

    MEM_DECODE mem = decode_memory_operand(regs->rip, bytes, prefix,
                                           opcode_length, 0, regs);
    if (!mem.valid || mem.ea < regs->gpr[4] ||
        mem.ea >= regs->gpr[4] + 0x100)
        return;

    uint64_t value = 0;
    memcpy(&value, (const void*)mem.ea, sizeof(value));
    int guest = value >= g_image_base && value < g_image_end;
    int host = g_host_image_base &&
               value >= g_host_image_base &&
               value < g_host_image_base + (g_image_end - g_image_base);
    if (!guest && !host) return;
    ++g_return_addr_data_reads;
    if (guest) ++g_return_addr_data_guest;
    if (host) ++g_return_addr_data_host;
    if (g_return_addr_data_log_count < 16) {
        fprintf(stderr, "[RETURN_ADDRESS_DATA] rip=0x%016" PRIXPTR
                        " ea_rsp_delta=0x%03" PRIXPTR
                        " value=0x%016" PRIX64 " class=%s\n",
                regs->rip, mem.ea - regs->gpr[4], value,
                host ? "host" : "guest");
        ++g_return_addr_data_log_count;
    }
}

static void observe_entry_pointer_provenance(const GPR_SNAPSHOT* regs) {
    for (unsigned r = 0; r < 16; ++r) {
        uintptr_t value = (uintptr_t)regs->gpr[r];
        if (((g_driver_object_host && value >= g_driver_object_host &&
              value < g_driver_object_host + sizeof(DRIVER_OBJECT)) ||
             (g_driver_object_guest && value >= g_driver_object_guest &&
              value < g_driver_object_guest + sizeof(DRIVER_OBJECT))) &&
            !g_driver_object_observed) {
            g_driver_object_observed = 1;
            g_driver_object_first_rip = regs->rip;
        }
        if (((g_registry_path_host && value >= g_registry_path_host &&
              value < g_registry_path_host + sizeof(UNICODE_STRING)) ||
             (g_registry_path_guest && value >= g_registry_path_guest &&
              value < g_registry_path_guest + sizeof(UNICODE_STRING))) &&
            !g_registry_path_observed) {
            g_registry_path_observed = 1;
            g_registry_path_first_rip = regs->rip;
        }
        if (((g_registry_buffer_host && value >= g_registry_buffer_host &&
              value < g_registry_buffer_host + 256) ||
             (g_registry_buffer_guest && value >= g_registry_buffer_guest &&
              value < g_registry_buffer_guest + 256)) &&
            !g_registry_buffer_observed) {
            g_registry_buffer_observed = 1;
            g_registry_buffer_first_rip = regs->rip;
        }
    }
}

static void observe_entry_memory_access(const GPR_SNAPSHOT* regs) {
    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(regs->rip, bytes);
    PREFIX_INFO prefix = parse_prefixes(bytes);
    size_t p = prefix.length;
    uint8_t opcode = bytes[p];
    size_t opcode_length = opcode == 0x0F ? 2 : 1;
    if (opcode == 0x0F) {
        opcode = bytes[p + 1];
        if (opcode < 0x80 || opcode > 0xBF) return;
    } else if (opcode != 0x38 && opcode != 0x39 && opcode != 0x3A &&
               opcode != 0x3B && opcode != 0x84 && opcode != 0x85 &&
               opcode != 0x88 && opcode != 0x89 && opcode != 0x8A &&
               opcode != 0x8B && opcode != 0xC6 && opcode != 0xC7 &&
               opcode != 0xFF) {
        return;
    }
    MEM_DECODE mem = decode_memory_operand(regs->rip, bytes, prefix,
                                           opcode_length, 0, regs);
    if (!mem.valid) return;
    if (g_driver_object_host && mem.ea >= g_driver_object_host &&
        mem.ea < g_driver_object_host + sizeof(DRIVER_OBJECT)) {
        ++g_driver_object_accesses;
        if (!g_driver_object_first_access_rip)
            g_driver_object_first_access_rip = regs->rip;
    }
    if (g_registry_path_host && mem.ea >= g_registry_path_host &&
        mem.ea < g_registry_path_host + sizeof(UNICODE_STRING)) {
        ++g_registry_path_accesses;
        if (!g_registry_path_first_access_rip)
            g_registry_path_first_access_rip = regs->rip;
    }
}

static int instruction_materializes_pointer(uintptr_t rip) {
    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(rip, bytes);
    PREFIX_INFO prefix = parse_prefixes(bytes);
    uint8_t opcode = bytes[prefix.length];
    return opcode == 0x8D || opcode == 0x8A || opcode == 0x8B ||
           opcode == 0xFF || opcode == 0xE8;
}

/* ------------------------------------------------------------------------- */
/* Candidate capture                                                         */
/* ------------------------------------------------------------------------- */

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

static uint8_t* g_stack_snapshots[STACK_SNAPSHOT_COUNT] = {0};
static uint8_t* g_early_snapshots[EARLY_SNAPSHOT_COUNT] = {0};
static uintptr_t g_stack_snapshot_base = 0;
static size_t g_stack_snapshot_size = 0;
static uintptr_t g_critical_ea = 0;
static uintptr_t g_saved_critical_ea = 0;
static ucontext_t g_context_before_make;
static int g_context_before_make_valid = 0;
static ucontext_t g_driver_context;
static void* g_driver_stack = NULL;
static PDRIVER_INITIALIZE g_driver_entry = NULL;
static PDRIVER_OBJECT g_driver_object = NULL;
static PUNICODE_STRING g_registry_path = NULL;

static void stack_snapshot_capture(unsigned phase, const char* name);
static void stack_snapshot_print_critical(void);
static int stack_snapshot_value(unsigned phase, uintptr_t ea, uint64_t* value);

static void early_snapshot_capture(unsigned phase, const char* name) {
    if (phase >= EARLY_SNAPSHOT_COUNT || !g_stack_snapshot_base ||
        !g_stack_snapshot_size || !name) return;
    if (!g_early_snapshots[phase])
        g_early_snapshots[phase] = malloc(g_stack_snapshot_size);
    if (!g_early_snapshots[phase]) return;
    memcpy(g_early_snapshots[phase], (const void*)g_stack_snapshot_base,
           g_stack_snapshot_size);
    fprintf(stderr, "[STACK_EARLY_SNAPSHOT] phase=%s\n", name);
}

static void early_snapshot_print_candidate(uintptr_t ea) {
    if (!ea || ea < g_stack_snapshot_base ||
        ea > g_stack_snapshot_base + g_stack_snapshot_size - sizeof(uint64_t))
        return;
    fprintf(stderr, "[STACK_EARLY_CANDIDATE] ea=0x%016" PRIXPTR
                    " offset=0x%zX\n", ea,
            (size_t)(ea - g_stack_snapshot_base));
    for (unsigned phase = 0; phase < EARLY_SNAPSHOT_COUNT; ++phase) {
        if (!g_early_snapshots[phase]) continue;
        uint64_t value = 0;
        memcpy(&value, g_early_snapshots[phase] + (ea - g_stack_snapshot_base),
               sizeof(value));
        fprintf(stderr, "[STACK_EARLY_VALUE] phase=A%u value=0x%016" PRIX64 "\n",
                phase, value);
    }
}

static void print_context_registers(const char* phase, const ucontext_t* context) {
    if (!context) return;
    const greg_t* regs = context->uc_mcontext.gregs;
    fprintf(stderr, "[STACK_CONTEXT] phase=%s RIP=0x%016" PRIXPTR
                    " RSP=0x%016" PRIXPTR " RBP=0x%016" PRIXPTR,
            phase, (uintptr_t)regs[REG_RIP], (uintptr_t)regs[REG_RSP],
            (uintptr_t)regs[REG_RBP]);
    for (unsigned i = 0; i < NGREG; ++i)
        fprintf(stderr, " g%u=0x%016" PRIXPTR, i, (uintptr_t)regs[i]);
    fprintf(stderr, "\n");
}

static void print_stack_aliases(const char* phase, uintptr_t rsp,
                                uintptr_t recalculated_ea) {
    fprintf(stderr, "[STACK_ALIAS] phase=%s saved=0x%016" PRIXPTR
                    " recalculated=0x%016" PRIXPTR
                    " rsp=0x%016" PRIXPTR
                    " saved_minus_base=0x%zX saved_minus_rsp=0x%zX\n",
            phase, g_saved_critical_ea, recalculated_ea, rsp,
            (size_t)(g_saved_critical_ea - g_stack_snapshot_base),
            (size_t)(g_saved_critical_ea - rsp));
}

static void dump_restored_frame(const char* phase, unsigned snapshot_phase,
                                uintptr_t rsp, const ucontext_t* context) {
    if (!phase || !rsp || !g_stack_snapshot_base) return;
    fprintf(stderr, "[RESTORED_FRAME] phase=%s rsp=0x%016" PRIXPTR
                    " range=[-0x200,+0x100]\n", phase, rsp);
    for (int64_t relative = -0x200; relative <= 0x100; relative += 8) {
        uintptr_t ea = (uintptr_t)((int64_t)rsp + relative);
        uint64_t value = 0;
        if (!stack_snapshot_value(snapshot_phase, ea, &value)) continue;
        int match = -1;
        if (context) {
            for (unsigned i = 0; i < NGREG; ++i) {
                if ((uint64_t)context->uc_mcontext.gregs[i] == value) {
                    match = (int)i;
                    break;
                }
            }
        }
        fprintf(stderr, "[RESTORED_FRAME_WORD] phase=%s rel=%+04" PRIX64
                        " ea=0x%016" PRIXPTR " value=0x%016" PRIX64,
                phase, (uint64_t)relative, ea, value);
        if (match >= 0) fprintf(stderr, " matches_ucontext_g%u", match);
        fprintf(stderr, "\n");
    }
}

static void print_context_diff(void) {
    if (!g_context_before_make_valid) return;
    const uint8_t* before = (const uint8_t*)&g_context_before_make;
    const uint8_t* after = (const uint8_t*)&g_driver_context;
    size_t changed = 0;
    for (size_t i = 0; i < sizeof(g_driver_context); ++i)
        if (before[i] != after[i]) ++changed;
    fprintf(stderr, "[STACK_CONTEXT_DIFF] before_make_vs_after_make changed=%zu/%zu\n",
            changed, sizeof(g_driver_context));
}

static void print_stack_page_diff(void) {
    if (!g_stack_snapshots[STACK_SNAPSHOT_S3] ||
        !g_stack_snapshots[STACK_SNAPSHOT_S4]) return;
    uintptr_t page = g_saved_critical_ea & ~(uintptr_t)0xFFF;
    size_t page_offset = (size_t)(page - g_stack_snapshot_base);
    unsigned count = 0;
    for (size_t offset = 0; offset + sizeof(uint64_t) <= 0x1000;
         offset += sizeof(uint64_t)) {
        uint64_t before = 0;
        uint64_t after = 0;
        memcpy(&before, g_stack_snapshots[STACK_SNAPSHOT_S3] + page_offset + offset,
               sizeof(before));
        memcpy(&after, g_stack_snapshots[STACK_SNAPSHOT_S4] + page_offset + offset,
               sizeof(after));
        if (before == after) continue;
        fprintf(stderr, "[STACK_PAGE_DIFF] ea=0x%016" PRIXPTR
                        " offset=0x%03zX before=0x%016" PRIX64
                        " after=0x%016" PRIX64 "\n",
                page + offset, offset, before, after);
        if (++count == 128) {
            fprintf(stderr, "[STACK_PAGE_DIFF] truncated\n");
            break;
        }
    }
}

static uint64_t load_memory_value(uintptr_t ea, unsigned width) {
    uint64_t value = 0;
    if (width > sizeof(value)) width = sizeof(value);
    memcpy(&value, (const void*)ea, width);
    return value;
}

static void log_rsp_edge(const GPR_SNAPSHOT* before,
                         const GPR_SNAPSHOT* after) {
    if (!before || !after || before->gpr[4] == after->gpr[4]) return;
    uintptr_t cell = (uintptr_t)after->gpr[4] - UINT64_C(0xF0);
    int64_t delta = (int64_t)(after->gpr[4] - before->gpr[4]);
    int is_frame_pop = delta == INT64_C(0x648);
    uintptr_t instruction_rip = before->rip;
    if (is_frame_pop) {
        ++g_frame_edge_648_occurrence;
        g_frame_edge_648_seen = 1;
        fprintf(stderr, "[FRAME_EDGE_0x648] occurrence=%u\n",
                g_frame_edge_648_occurrence);
        if (g_frame_edge_648_occurrence == 1 && g_critical_ea) {
            g_tracked_cell_ea = g_critical_ea;
            g_tracked_cell_initial = load_memory_value(g_tracked_cell_ea, 8);
            g_cell_trace_armed = 1;
            fprintf(stderr, "[CELL_ARM] occurrence=1 ea=0x%016" PRIXPTR
                            " rsp=0x%016" PRIX64 " offset=%+" PRId64
                            " initial_qword=0x%016" PRIX64 "\n",
                    g_tracked_cell_ea, after->gpr[4],
                    (int64_t)g_tracked_cell_ea - (int64_t)after->gpr[4],
                    g_tracked_cell_initial);
            if (getenv("LWK_STACK_WRITE_TRACE"))
                stack_write_trace_enable();
        }
    }
    uintptr_t tracked_ea = g_tracked_cell_ea ? g_tracked_cell_ea : g_critical_ea;
    int64_t before_offset = (int64_t)tracked_ea - (int64_t)before->gpr[4];
    int64_t after_offset = (int64_t)tracked_ea - (int64_t)after->gpr[4];
    if (g_frame_edge_648_seen && !g_frame_geometry_reacquired &&
        after_offset == INT64_C(0x8A8) && !is_frame_pop) {
        g_frame_geometry_reacquired = 1;
        fprintf(stderr, "[FRAME_GEOMETRY_REACQUIRED] rip=0x%016" PRIXPTR
                        " rsp=0x%016" PRIX64 " final_ea=0x%016" PRIXPTR
                        " offset=0x8A8\n",
                after->rip, after->gpr[4], tracked_ea);
    }
    uint64_t final_value = load_memory_value(tracked_ea, 8);
    if (g_frame_edge_648_seen && (!g_final_cell_value_valid ||
                                  final_value != g_final_cell_last_value)) {
        fprintf(stderr, "[FINAL_EA_VALUE_CHANGE] edge_occurrence=%u"
                        " rip=0x%016" PRIXPTR " rsp=0x%016" PRIX64
                        " final_ea=0x%016" PRIXPTR
                        " old=0x%016" PRIX64 " new=0x%016" PRIX64
                        " final_minus_rsp=%+" PRId64 "\n",
                g_frame_edge_648_occurrence, after->rip, after->gpr[4],
                tracked_ea, g_final_cell_value_valid ? g_final_cell_last_value : 0,
                final_value, after_offset);
        g_final_cell_last_value = final_value;
        g_final_cell_value_valid = 1;
    }
    fprintf(stderr, "[RSP_EDGE] rip=0x%016" PRIXPTR
                    " instruction_rip=0x%016" PRIXPTR
                    " insn=%s"
                    " old_rsp=0x%016" PRIX64 " new_rsp=0x%016" PRIX64
                    " delta=%+" PRId64 " final_ea=0x%016" PRIXPTR
                    " final_value=0x%016" PRIX64
                    " final_minus_old=%+" PRId64
                    " final_minus_new=%+" PRId64
                    " rsp_minus_f0=0x%016" PRIXPTR
                    " rsp_minus_f0_value=0x%016" PRIX64 "\n",
            after->rip, instruction_rip,
            is_frame_pop ? "add rsp,0x648" : "rsp-adjust",
            before->gpr[4], after->gpr[4], delta, tracked_ea,
            final_value, before_offset, after_offset, cell,
            load_memory_value(cell, 8));
}

static void capture_candidate(const GPR_SNAPSHOT* regs) {
    uintptr_t ea = 0;
    unsigned destination = 0;
    unsigned width = 0;
    uintptr_t rip = g_image_base + CANDIDATE_READ_RVA;

    /* The target load is mov rdx,[rsp+rcx+0x688], with rcx=0x220 in
     * the reference occurrence. Keep temporal provenance available even
     * when the generic decoder does not recognize this addressing form. */
    if (regs)
        g_critical_ea = (uintptr_t)regs->gpr[4] + UINT64_C(0x8A8);

    if (g_candidate.captured) {
        if (g_candidate_value_count >= 2 ||
            !decode_mov_memory_read(rip, regs, &ea, &destination, &width)) return;
        g_candidate_values[g_candidate_value_count++] = load_memory_value(ea, width);
        g_second_state_writer_found = find_last_writer(ea, width, &g_second_state_writer);
        return;
    }

    g_candidate.captured = 1;
    g_candidate.read_rip = rip;
    g_candidate.regs = *regs;

    if (!decode_mov_memory_read(rip, regs, &ea, &destination, &width)) {
        ea = g_critical_ea;
        width = 8;
    }

    g_critical_ea = ea;
    stack_snapshot_capture(STACK_SNAPSHOT_S8, "S8");

    g_candidate.ea = ea;
    g_candidate.value = load_memory_value(ea, width);
    fprintf(stderr, "[RUNTIME_POINTER_ORIGIN] value=0x%016" PRIX64
                    " context=0x%016" PRIXPTR " stack=0x%016" PRIXPTR
                    " stack_base=0x%016" PRIXPTR " stack_end=0x%016" PRIXPTR
                    " uc_link=0x%016" PRIXPTR " entry=0x%016" PRIXPTR
                    " driver=0x%016" PRIXPTR " registry=0x%016" PRIXPTR "\n",
            g_candidate.value, (uintptr_t)&g_driver_context,
            (uintptr_t)g_driver_stack, g_stack_snapshot_base,
            g_stack_snapshot_base + g_stack_snapshot_size,
            (uintptr_t)g_driver_context.uc_link, (uintptr_t)g_driver_entry,
            (uintptr_t)g_driver_object, (uintptr_t)g_registry_path);
    g_candidate_values[g_candidate_value_count++] = g_candidate.value;
    g_candidate.writer_found = find_last_writer(ea, width, &g_candidate.writer);
}

static void capture_state_snapshot(const GPR_SNAPSHOT* regs) {
    if (g_state_snapshot_count >= 2) return;
    STATE_SNAPSHOT* snapshot = &g_state_snapshots[g_state_snapshot_count++];
    snapshot->step = g_p33_step;
    snapshot->state_base = regs->gpr[4] + STATE_BASE_OFFSET;
    memcpy(snapshot->bytes, (const void*)snapshot->state_base,
           sizeof(snapshot->bytes));
}

static int install_state_watchpoint(uintptr_t ea) {
    struct perf_event_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_BREAKPOINT;
    attr.size = sizeof(attr);
    attr.bp_type = HW_BREAKPOINT_W;
    attr.bp_addr = ea;
    attr.bp_len = HW_BREAKPOINT_LEN_8;
    attr.sample_period = 1;
    attr.wakeup_events = 1;
    attr.disabled = 1;
    attr.exclude_kernel = 1;
    attr.exclude_hv = 1;

    g_state_watch_fd = (int)syscall(__NR_perf_event_open, &attr, 0, -1, -1, 0);
    if (g_state_watch_fd < 0) return -1;
    g_state_watch_ea = ea;
    if (fcntl(g_state_watch_fd, F_SETFL, O_ASYNC | O_NONBLOCK) != 0 ||
        fcntl(g_state_watch_fd, F_SETOWN, getpid()) != 0 ||
        fcntl(g_state_watch_fd, F_SETSIG, SIGTRAP) != 0) {
        close(g_state_watch_fd);
        g_state_watch_fd = -1;
        g_state_watch_ea = 0;
        return -1;
    }
    if (ioctl(g_state_watch_fd, PERF_EVENT_IOC_RESET, 0) != 0 ||
        ioctl(g_state_watch_fd, PERF_EVENT_IOC_ENABLE, 0) != 0) {
        close(g_state_watch_fd);
        g_state_watch_fd = -1;
        g_state_watch_ea = 0;
        return -1;
    }
    return 0;
}

static void disable_state_watchpoint(void) {
    if (g_state_watch_fd < 0) return;
    (void)ioctl(g_state_watch_fd, PERF_EVENT_IOC_DISABLE, 0);
    close(g_state_watch_fd);
    g_state_watch_fd = -1;
}

static void record_state_watchpoint_hit(const GPR_SNAPSHOT* current) {
    if (g_state_watch_hit_count >= sizeof(g_state_watch_hits) /
                                    sizeof(g_state_watch_hits[0])) return;
    WATCHPOINT_HIT* hit = &g_state_watch_hits[g_state_watch_hit_count++];
    hit->step = g_p33_step;
    hit->rip = current->rip;
    hit->ea = g_state_watch_ea;
    hit->value = load_memory_value(g_state_watch_ea, 8);
}

/* ------------------------------------------------------------------------- */
/* Breakpoints                                                               */
/* ------------------------------------------------------------------------- */

static int install_breakpoint(BREAKPOINT* bp, uintptr_t address) {
    bp->address = address;
    bp->original = *(volatile uint8_t*)address;
    *(volatile uint8_t*)address = 0xCC;
    __builtin___clear_cache((char*)address, (char*)address + 1);
    bp->installed = 1;
    return 0;
}

static void restore_breakpoint(BREAKPOINT* bp) {
    if (!bp->installed) return;
    *(volatile uint8_t*)bp->address = bp->original;
    __builtin___clear_cache((char*)bp->address, (char*)bp->address + 1);
    bp->installed = 0;
}

static int host_swap_bp_index(uintptr_t address) {
    for (unsigned i = 0; i < 4; ++i)
        if (g_host_swap_bp[i].installed && g_host_swap_bp[i].address == address)
            return (int)i;
    return -1;
}

static void host_swap_log(const char* phase, unsigned id,
                          const GPR_SNAPSHOT* regs) {
    if (!phase || !regs || id >= 4) return;
    uintptr_t rsp_cell = regs->gpr[4] - UINT64_C(0xF0);
    fprintf(stderr, "[HOST_CONTEXT_BP] phase=%s name=%s rip=0x%016" PRIXPTR
                    " rsp=0x%016" PRIX64 " delta_from_uc=0x%016" PRIX64
                    " final_ea=0x%016" PRIXPTR " final_value=0x%016" PRIX64
                    " rsp_minus_f0=0x%016" PRIXPTR
                    " rsp_minus_f0_value=0x%016" PRIX64 "\n",
            phase, g_host_swap_bp_names[id], regs->rip, regs->gpr[4],
            (uint64_t)(regs->gpr[4] - g_driver_context.uc_mcontext.gregs[REG_RSP]),
            g_critical_ea, load_memory_value(g_critical_ea, 8), rsp_cell,
            load_memory_value(rsp_cell, 8));
}

static int host_swap_bp_dispatch(greg_t* raw, int is_breakpoint, int trap_code) {
    if (!raw) return 0;
    if (g_host_swap_step_active && trap_code == TRAP_TRACE) {
        GPR_SNAPSHOT post;
        snapshot_regs(raw, &post);
        host_swap_log("POST", g_host_swap_step_bp, &post);
        install_breakpoint(&g_host_swap_bp[g_host_swap_step_bp],
                           g_host_swap_bp[g_host_swap_step_bp].address);
        g_host_swap_step_active = 0;
        raw[REG_EFL] &= ~((greg_t)0x100);
        return 1;
    }
    if (!is_breakpoint) return 0;
    uintptr_t address = (uintptr_t)raw[REG_RIP] - 1;
    int id = host_swap_bp_index(address);
    if (id < 0) return 0;
    restore_breakpoint(&g_host_swap_bp[id]);
    raw[REG_RIP] = (greg_t)address;
    GPR_SNAPSHOT pre;
    snapshot_regs(raw, &pre);
    pre.rip = address;
    host_swap_log("PRE", (unsigned)id, &pre);
    g_host_swap_step_bp = (unsigned)id;
    g_host_swap_step_active = 1;
    raw[REG_EFL] |= (greg_t)0x100;
    return 1;
}

static void prepare_current_instruction(uintptr_t rip,
                                        const GPR_SNAPSHOT* regs) {
    g_pending_write.valid = decode_memory_store(rip, regs, &g_pending_write.event);

    /* Never write the instrumentation TF bit into guest-visible stack data. */
}

static void apply_sgm_mutation(greg_t* raw, uintptr_t rip) {
    uintptr_t entry = g_image_base + (SGM_ENTRY_ABS - TARGET_PE_BASE);
    if (!raw || rip != entry) return;
    uintptr_t previous = g_prev_rip;
    uintptr_t sgm1_jmp = g_image_base + (SGM1_JMP_ABS - TARGET_PE_BASE);
    uintptr_t sgm2_jmp = g_image_base + (SGM2_JMP_ABS - TARGET_PE_BASE);
    int is_sgm1 = previous == sgm1_jmp;
    int is_sgm2 = previous == sgm2_jmp;
    ++g_mut_sgm_occurrence;
    fprintf(stderr, "[SGM_ENTRY] occurrence=%u source=0x%016" PRIXPTR
                    " sgm=%s R8=0x%016" PRIX64 " RAX=0x%016" PRIX64 "\n",
            g_mut_sgm_occurrence, previous,
            is_sgm1 ? "1" : (is_sgm2 ? "2" : "?"),
            (uint64_t)raw[REG_R8], (uint64_t)raw[REG_RAX]);

    if (is_sgm1 && (g_mut_sgm1_r8_enabled || g_mut_sgm1_rax_enabled)) {
        if (g_mut_sgm1_r8_enabled) raw[REG_R8] = (greg_t)g_mut_sgm1_r8;
        if (g_mut_sgm1_rax_enabled) raw[REG_RAX] = (greg_t)g_mut_sgm1_rax;
        fprintf(stderr, "[MUTATION] SGM1 R8=0x%016" PRIX64
                        " RAX=0x%016" PRIX64 "\n",
                (uint64_t)raw[REG_R8], (uint64_t)raw[REG_RAX]);
        ++g_mut_sgm_applied;
        return;
    }
    if (is_sgm2 && (g_mut_sgm2_r8_enabled || g_mut_sgm2_rax_enabled)) {
        if (g_mut_sgm2_r8_enabled) raw[REG_R8] = (greg_t)g_mut_sgm2_r8;
        if (g_mut_sgm2_rax_enabled) raw[REG_RAX] = (greg_t)g_mut_sgm2_rax;
        fprintf(stderr, "[MUTATION] SGM2 R8=0x%016" PRIX64
                        " RAX=0x%016" PRIX64 "\n",
                (uint64_t)raw[REG_R8], (uint64_t)raw[REG_RAX]);
        ++g_mut_sgm_applied;
        return;
    }
    if (g_mut_sgm_occurrence != g_mut_sgm_target_occurrence) return;

    if (g_mut_sgm_r8_enabled) {
        raw[REG_R8] = (greg_t)g_mut_sgm_r8;
        fprintf(stderr, "[MUTATION] SGM occurrence=%u R8=0x%016" PRIX64 "\n",
                g_mut_sgm_occurrence, g_mut_sgm_r8);
    }
    if (g_mut_sgm_rax_enabled) {
        raw[REG_RAX] = (greg_t)g_mut_sgm_rax;
        fprintf(stderr, "[MUTATION] SGM occurrence=%u RAX=0x%016" PRIX64 "\n",
                g_mut_sgm_occurrence, g_mut_sgm_rax);
    }
    if (g_mut_sgm_r8_enabled || g_mut_sgm_rax_enabled) ++g_mut_sgm_applied;
}

static int is_zero_predicate_rip(uintptr_t rip) {
    static const uintptr_t offsets[] = {
        0x2F5FABA, 0x2F5FAD0,
        0x2F6042F, 0x2F60452, 0x2F60479,
        0x2F604A5, 0x2F604BB, 0x2F604F8
    };
    for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); ++i)
        if (rip == g_image_base + offsets[i]) return 1;
    return 0;
}

static void force_one_predicate(greg_t* raw, uintptr_t rip) {
    if (!g_force_one_predicates || !is_zero_predicate_rip(rip)) return;
    raw[REG_EFL] |= (greg_t)0x40;
}

/* ------------------------------------------------------------------------- */
/* Fault redirection                                                         */
/* ------------------------------------------------------------------------- */

static int redirect_legacy_image_fault(siginfo_t* info, ucontext_t* ctx) {
    if (!info || !ctx || !g_image_base) return 0;

    uintptr_t fault = (uintptr_t)info->si_addr;
    size_t image_size = g_image_end - g_image_base;
    if (fault < LEGACY_IMAGE_BASE || fault >= LEGACY_IMAGE_BASE + image_size) return 0;

    greg_t* regs = ctx->uc_mcontext.gregs;
    int changed = 0;
    for (unsigned i = 0; i < 16; ++i) {
        uintptr_t value = (uintptr_t)regs[g_ucontext_regs[i]];
        if (value >= LEGACY_IMAGE_BASE && value < LEGACY_IMAGE_BASE + image_size) {
            regs[g_ucontext_regs[i]] =
                (greg_t)(g_image_base + (value - LEGACY_IMAGE_BASE));
            ++changed;
        }
    }
    return changed != 0;
}

static uint64_t fault_reg_value(const greg_t* regs, unsigned index) {
    return (uint64_t)regs[g_ucontext_regs[index & 15]];
}

static void fault_reg_store(greg_t* regs, unsigned index, uint64_t value,
                            unsigned width) {
    greg_t* slot = &regs[g_ucontext_regs[index & 15]];
    if (width == 8) *slot = (greg_t)value;
    else if (width == 4) *slot = (greg_t)(uint32_t)value;
    else if (width == 2) *slot = (*slot & ~UINT64_C(0xFFFF)) | (value & 0xFFFF);
    else *slot = (*slot & ~UINT64_C(0xFF)) | (value & 0xFF);
}

static uint64_t fault_width_mask(unsigned width) {
    return width == 8 ? UINT64_MAX : ((UINT64_C(1) << (width * 8)) - 1);
}

static unsigned fault_parity8(uint8_t value) {
    unsigned ones = 0;
    for (unsigned i = 0; i < 8; ++i) ones += (value >> i) & 1;
    return (ones & 1) == 0;
}

static void fault_set_sub_flags(greg_t* regs, uint64_t left, uint64_t right,
                                unsigned width) {
    uint64_t mask = fault_width_mask(width);
    uint64_t result = (left - right) & mask;
    uint64_t sign = UINT64_C(1) << (width * 8 - 1);
    uint64_t flags = (uint64_t)regs[REG_EFL];
    flags &= ~(UINT64_C(0x8D5)); /* CF,PF,AF,ZF,SF,OF */
    if (left < right) flags |= UINT64_C(0x001);
    if (fault_parity8((uint8_t)result) == 0) flags |= UINT64_C(0x004);
    if (((left ^ right ^ result) & UINT64_C(0x10)) != 0) flags |= UINT64_C(0x010);
    if (result == 0) flags |= UINT64_C(0x040);
    if (result & sign) flags |= UINT64_C(0x080);
    if (((left ^ right) & (left ^ result) & sign) != 0) flags |= UINT64_C(0x800);
    regs[REG_EFL] = (greg_t)flags;
}

static int emulate_guest_memory_fault(siginfo_t* info, ucontext_t* ctx) {
    greg_t* regs = ctx->uc_mcontext.gregs;
    const uint8_t* code = (const uint8_t*)(uintptr_t)regs[REG_RIP];
    size_t off = 0;
    int operand16 = 0;
    if (code[off] == 0x66) { operand16 = 1; off++; }
    uint8_t rex = 0;
    if ((code[off] & 0xF0) == 0x40) rex = code[off++];
    uint8_t opcode = code[off++];
    uint8_t opcode2 = 0;
    int two_byte = opcode == 0x0F;
    if (two_byte) opcode2 = code[off++];

    int is_compare = opcode == 0x39 || opcode == 0x3B;
    int is_load = opcode == 0x8B || is_compare || (two_byte &&
        (opcode2 == 0xB6 || opcode2 == 0xB7 || opcode2 == 0xBE || opcode2 == 0xBF));
    int is_store = opcode == 0x89 || opcode == 0xC6 || opcode == 0xC7;
    if (!is_load && !is_store) return 0;
    if (((regs[REG_ERR] & 0x2) != 0) != is_store) return 0;

    uint8_t modrm = code[off++];
    unsigned mod = modrm >> 6;
    unsigned reg = ((modrm >> 3) & 7) | ((rex & 4) ? 8 : 0);
    unsigned rm = (modrm & 7) | ((rex & 1) ? 8 : 0);
    if (mod == 3) return 0;

    uint64_t ea = 0;
    if ((rm & 7) == 4) {
        uint8_t sib = code[off++];
        unsigned scale = sib >> 6;
        unsigned index = ((sib >> 3) & 7) | ((rex & 2) ? 8 : 0);
        unsigned base = (sib & 7) | ((rex & 1) ? 8 : 0);
        if ((sib & 7) == 5 && mod == 0) {
            int32_t disp;
            memcpy(&disp, code + off, sizeof(disp)); off += sizeof(disp);
            ea = (uint64_t)(uintptr_t)regs[REG_RIP] + off + disp;
        } else {
            ea = fault_reg_value(regs, base);
            if ((sib & 7) != 5 || mod != 0)
                ea += fault_reg_value(regs, index) << scale;
        }
    } else if ((rm & 7) == 5 && mod == 0) {
        int32_t disp;
        memcpy(&disp, code + off, sizeof(disp)); off += sizeof(disp);
        ea = (uint64_t)(uintptr_t)regs[REG_RIP] + off + disp;
    } else {
        ea = fault_reg_value(regs, rm);
    }
    if (mod == 1) { int8_t disp = (int8_t)code[off++]; ea += disp; }
    if (mod == 2) { int32_t disp; memcpy(&disp, code + off, sizeof(disp)); off += sizeof(disp); ea += disp; }
    if ((uintptr_t)info->si_addr != (uintptr_t)ea) return 0;

    unsigned width = operand16 ? 2 : 8;
    unsigned immediate_width = 0;
    if (two_byte) width = (opcode2 == 0xB6 || opcode2 == 0xBE) ? 1 : 2;
    else if (opcode == 0xC6) {
        width = 1;
        immediate_width = 1;
    }
    else if (opcode == 0xC7) {
        /* C7 r/m64, imm32 has an 8-byte architectural result but only a
         * 4-byte encoded immediate.  Keep those widths distinct for resume. */
        width = rex & 8 ? 8 : (operand16 ? 2 : 4);
        immediate_width = operand16 ? 2 : 4;
    }
    else if (is_compare || opcode == 0x8B || opcode == 0x89)
        width = (rex & 8) ? 8 : (operand16 ? 2 : 4);
    guest_ptr_result_t translation = runtime_guest_to_host(ea, width,
        is_store ? GUEST_ACCESS_WRITE : GUEST_ACCESS_READ);
    void* host = translation.host_ptr;
    if (!host) return 0;

    if (translation.region == GUEST_REGION_KUSER) {
        static unsigned kuser_fault_count;
        fprintf(stderr,
                "[KUSER_FAULT #%u] rip=0x%016" PRIX64
                " access=%s width=%u guest_ea=0x%016" PRIX64
                " host_ea=%p source_reg=%s source_before=0x%016" PRIX64 "\n",
                ++kuser_fault_count, (uint64_t)regs[REG_RIP],
                is_store ? "WRITE" : "READ", width, ea, host,
                 g_reg_names[reg & 15], fault_reg_value(regs, reg));
    }
    if ((translation.region == GUEST_REGION_IMAGE ||
         translation.region == GUEST_REGION_MEMREGION) &&
        ea >= g_nt_kernel_guest_base &&
        ea < g_nt_kernel_guest_base + UINT64_C(0x00200000)) {
        uint64_t rva = ea - g_nt_kernel_guest_base;
        unsigned i;
        for (i = 0; i < g_nt_image_logged_count &&
                    g_nt_image_logged_rvas[i] != rva; ++i) {}
        if (i == g_nt_image_logged_count && g_nt_image_logged_count < 20) {
            g_nt_image_logged_rvas[g_nt_image_logged_count++] = rva;
            fprintf(stderr, "[NT_IMAGE_ACCESS] rva=0x%06" PRIX64
                            " size=%u access=%s value_host=%p\n",
                    rva, width, is_store ? "WRITE" : "READ", host);
        }
    }

    uint64_t value = 0;
    if (is_compare) {
        memcpy(&value, host, width);
        uint64_t reg_value = fault_reg_value(regs, reg) & fault_width_mask(width);
        uint64_t left = opcode == 0x39 ? value : reg_value;
        uint64_t right = opcode == 0x39 ? reg_value : value;
        fault_set_sub_flags(regs, left, right, width);
    } else if (is_store) {
        if (opcode == 0xC6 || opcode == 0xC7) {
            if (opcode == 0xC7 && width == 8 && immediate_width == 4) {
                uint32_t immediate = 0;
                memcpy(&immediate, code + off, sizeof(immediate));
                value = (uint64_t)(int64_t)(int32_t)immediate;
            } else {
                memcpy(&value, code + off, immediate_width);
            }
            off += immediate_width;
        } else {
            value = fault_reg_value(regs, reg);
        }
        memcpy(host, &value, width);
    } else {
        memcpy(&value, host, width);
        fault_reg_store(regs, reg, value, width);
    }
    record_nt_environment_access(ea, width, is_load || is_compare, is_store,
                                 value);
    regs[REG_RIP] += off;
    return 1;
}

static int redirect_guest_pointer_fault(siginfo_t* info, ucontext_t* ctx) {
    if (!info || !ctx) return 0;
    if (lwk_address_mode_is_strict()) return 0;

    uintptr_t fault = (uintptr_t)info->si_addr;
    greg_t* regs = ctx->uc_mcontext.gregs;
    guest_access_t access = (regs[REG_ERR] & 0x2)
        ? GUEST_ACCESS_WRITE : GUEST_ACCESS_READ;
    guest_ptr_result_t fault_mapping =
        runtime_guest_to_host(fault, 0, access);
    if (!fault_mapping.host_ptr || !fault_mapping.exact ||
        fault_mapping.region == GUEST_REGION_STACK) {
        return 0;
    }

    int changed = 0;
    for (unsigned i = 0; i < 16; ++i) {
        uintptr_t value = (uintptr_t)regs[g_ucontext_regs[i]];
        guest_ptr_result_t mapping =
            runtime_guest_to_host(value, 0, access);
        if (mapping.host_ptr && mapping.exact &&
            mapping.host_ptr != (void*)value &&
            mapping.region != GUEST_REGION_STACK) {
            regs[g_ucontext_regs[i]] = (greg_t)(uintptr_t)mapping.host_ptr;
            ++changed;
        }
    }
    return changed != 0;
}

static int exercise_guest_pool_memory(void) {
    void* allocation = ExAllocatePoolWithTag(0, 64, 0x46494445UL);
    if (!allocation) return -1;

    volatile uintptr_t guest_address = (uintptr_t)allocation;
    *(volatile uint8_t*)guest_address = 0x5A;
    uint8_t value = *(volatile uint8_t*)guest_address;
    volatile uint64_t* guest_words = (volatile uint64_t*)guest_address;
    guest_words[1] = UINT64_C(0x1122334455667788);
    uint64_t word = guest_words[1];
    volatile size_t index = 2;
    guest_words[index] = UINT64_C(0x8877665544332211);
    uint64_t indexed = guest_words[index];
    ExFreePoolWithTag((void*)(uintptr_t)guest_address, 0x46494445UL);
    return value == 0x5A && word == UINT64_C(0x1122334455667788) &&
           indexed == UINT64_C(0x8877665544332211) &&
           guest_address == (uintptr_t)allocation ? 0 : -1;
}

static void record_guest_register_escapes(const greg_t* regs) {
    const LwkGuestPointerEvent* events = NULL;
    size_t count = lwk_address_space_pointer_events(&events);
    for (size_t i = 0; i < count; ++i) {
        if (!events[i].active) continue;
        for (unsigned r = 0; r < 16; ++r) {
            uint64_t value = (uint64_t)regs[g_ucontext_regs[r]];
            if (value < events[i].guest_address ||
                value - events[i].guest_address >= events[i].size)
                continue;
            (void)lwk_address_space_record_escape(
                value, (uint64_t)regs[REG_RIP], g_reg_names[r]);
        }
    }
}

/* ------------------------------------------------------------------------- */
/* Signal handlers                                                           */
/* ------------------------------------------------------------------------- */

typedef struct _CRASH_RESULT {
    int signal_number;
    uintptr_t fault_address;
    GPR_SNAPSHOT regs;
} CRASH_RESULT;

static sigjmp_buf g_crash_jump;
static CRASH_RESULT g_crash = {0};
static uint8_t g_signal_stack[SIGNAL_STACK_SIZE];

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

static int g_stack_write_trace_enabled = 0;
static volatile sig_atomic_t g_stack_write_pending = 0;
static STACK_WRITE_EVENT g_stack_write_pending_event;
static STACK_WRITE_EVENT g_stack_write_events[8192];
static unsigned g_stack_write_event_count = 0;
static uint64_t g_stack_write_sequence = 0;

static int stack_write_address(uintptr_t ea);
static void stack_write_trace_print(const STACK_WRITE_EVENT* event);

static void trap_handler(int signal_number, siginfo_t* info, void* context_ptr) {
    (void)signal_number;
    if (!context_ptr) return;

    ucontext_t* ctx = (ucontext_t*)context_ptr;
    greg_t* raw = ctx->uc_mcontext.gregs;

    if (g_stack_write_pending) {
        STACK_WRITE_EVENT event = g_stack_write_pending_event;
        MEM_WRITE_EVENT decoded;
        if (decode_memory_store(event.rip, &event.pre, &decoded)) {
            event.width = decoded.width;
            event.access_kind = 1; /* plain store */
        } else {
            event.width = 8;
            event.access_kind = 2; /* RMW or instruction not decoded as a store */
        }
        memcpy(&event.new_value, (const void*)event.ea, sizeof(event.new_value));
        int target_only = getenv("LWK_STACK_WRITE_TARGET_ONLY") != NULL;
        uintptr_t target_ea = g_tracked_cell_ea ? g_tracked_cell_ea : g_critical_ea;
        int overlaps_target = event.ea < target_ea + sizeof(uint64_t) &&
                              event.ea + event.width > target_ea;
        if (g_cell_trace_armed && g_tracked_cell_ea &&
            event.ea < g_tracked_cell_ea + sizeof(uint64_t) &&
            event.ea + event.width > g_tracked_cell_ea) {
            fprintf(stderr, "[CELL_WRITE] seq=%" PRIu64
                            " rip=0x%016" PRIXPTR " write_ea=0x%016" PRIXPTR
                            " width=%u target_ea=0x%016" PRIXPTR
                            " qword_before=0x%016" PRIX64
                            " qword_after=0x%016" PRIX64
                            " rsp=0x%016" PRIXPTR " target_minus_rsp=%+" PRId64 "\n",
                    event.sequence, event.rip, event.ea, event.width,
                    g_tracked_cell_ea, event.target_old_value,
                    load_memory_value(g_tracked_cell_ea, 8), event.rsp,
                    (int64_t)g_tracked_cell_ea - (int64_t)event.rsp);
            fprintf(stderr, "[CELL_WRITE_SOURCE] bytes=%02X %02X %02X %02X"
                            " rdi=0x%016" PRIX64 " r11=0x%016" PRIX64
                            " rdx=0x%016" PRIX64 " computed_ea=0x%016" PRIX64
                            " source_class=%s\n",
                    ((const uint8_t*)event.rip)[0], ((const uint8_t*)event.rip)[1],
                    ((const uint8_t*)event.rip)[2], ((const uint8_t*)event.rip)[3],
                    event.pre.gpr[REG_RDI], event.pre.gpr[REG_R11],
                    event.pre.gpr[REG_RDX], event.pre.gpr[REG_RDI] + event.pre.gpr[REG_R11],
                    event.rip >= g_image_base && event.rip < g_image_end
                        ? "TARGET_IMAGE" : "HOST_OR_RUNTIME");
        }
        if (!target_only || overlaps_target) {
            if (g_stack_write_event_count <
                sizeof(g_stack_write_events) / sizeof(g_stack_write_events[0]))
                g_stack_write_events[g_stack_write_event_count++] = event;
            stack_write_trace_print(&event);
        }
        mprotect((void*)(event.ea & ~(uintptr_t)0xFFF), 0x1000, PROT_READ);
        g_stack_write_pending = 0;
    }

    record_guest_register_escapes(raw);
    uintptr_t rip = (uintptr_t)raw[REG_RIP];
    int trap_code = info ? info->si_code : 0;

    /* On this kernel, user-mode int3 (0xCC) delivers SIGTRAP with
     * si_code == SI_KERNEL (128) instead of TRAP_BRKPT (1).  Accept both. */
    int is_watchpoint = (trap_code == TRAP_HWBKPT);
#ifdef TRAP_PERF
    is_watchpoint = is_watchpoint || (trap_code == TRAP_PERF);
#endif
    if (g_state_watch_fd >= 0 && trap_code == SI_KERNEL)
        is_watchpoint = 1;
    if (g_state_watch_fd >= 0 && trap_code != TRAP_TRACE &&
        trap_code != TRAP_BRKPT)
        is_watchpoint = 1;
    int is_breakpoint = (trap_code == TRAP_BRKPT ||
                         (trap_code == SI_KERNEL && !is_watchpoint));
    if (host_swap_bp_dispatch(raw, is_breakpoint, trap_code)) return;
    if (is_watchpoint) {
        GPR_SNAPSHOT current;
        snapshot_regs(raw, &current);
        record_state_watchpoint_hit(&current);
        return;
    }

    if (is_breakpoint) {
        uintptr_t bp_address = rip - 1;

        if (g_sgm1_bp.installed && bp_address == g_sgm1_bp.address) {
            restore_breakpoint(&g_sgm1_bp);
            raw[REG_RIP] = (greg_t)bp_address;
            raw[REG_R8] = (greg_t)g_mut_sgm1_r8;
            raw[REG_RAX] = (greg_t)g_mut_sgm1_rax;
            fprintf(stderr, "[MUTATION] SGM1 caller=0x%016" PRIXPTR
                            " R8=0x%016" PRIX64 " RAX=0x%016" PRIX64 "\n",
                    bp_address, (uint64_t)raw[REG_R8],
                    (uint64_t)raw[REG_RAX]);
            ++g_mut_sgm_applied;
            raw[REG_EFL] |= 0x100;
            return;
        }

        if (g_start_bp.installed && bp_address == g_start_bp.address) {
            restore_breakpoint(&g_start_bp);
            raw[REG_RIP] = (greg_t)bp_address;

            GPR_SNAPSHOT current;
            snapshot_regs(raw, &current);
            current.rip = bp_address;
            g_prev_rip = bp_address;
            g_prev_regs = current;
            g_trace_active = 1;
            rktrace_emit_pre(&current);
            /* The normal trace starts at the candidate read, but an entry
             * trace must not decode that later instruction with entry regs. */
            if (g_start_bp.address == g_candidate_bp.address) {
                capture_candidate(&current);
                capture_state_snapshot(&current);
            }
            if (!g_trace_raw) prepare_current_instruction(bp_address, &current);
            raw[REG_EFL] |= 0x100;
            return;
        }

        if (g_candidate_bp.installed && bp_address == g_candidate_bp.address) {
            restore_breakpoint(&g_candidate_bp);
            raw[REG_RIP] = (greg_t)bp_address;

            GPR_SNAPSHOT current;
            snapshot_regs(raw, &current);
            current.rip = bp_address;
            /* Keep tracing after the first read so the hardware watchpoint
             * can observe a later state transition at the same slot. */
            if (g_trace_active) {
                capture_candidate(&current);
                capture_state_snapshot(&current);
                if (install_state_watchpoint(
                        current.gpr[4] + STATE_BASE_OFFSET + STATE_SELECTOR_OFFSET) != 0) {
                    fprintf(stderr, "DR0 watchpoint unavailable: %s\n", strerror(errno));
                }
                g_prev_rip = bp_address;
                g_prev_regs = current;
                if (!g_trace_raw) prepare_current_instruction(bp_address, &current);
                raw[REG_EFL] |= 0x100;
                return;
            }
            raw[REG_EFL] &= ~((greg_t)0x100);
            return;
        }
        return;
    }

    if (trap_code == TRAP_TRACE && !g_trace_active) {
        raw[REG_EFL] &= ~((greg_t)0x100);
        return;
    }
    if (trap_code != TRAP_TRACE || !g_trace_active) return;

    GPR_SNAPSHOT current;
    snapshot_regs(raw, &current);
    rktrace_emit_pre(&current);
    if (g_prev_rip)
        log_rsp_edge(&g_prev_regs, &current);
    if (current.rip == g_image_base + UINT64_C(0x2F5FA4C)) {
        fprintf(stderr, "[NATIVE_COMPARE] rip=0x%016" PRIXPTR
                        " rsp=0x%016" PRIX64
                        " rax=0x%016" PRIX64 " rbx=0x%016" PRIX64
                        " rcx=0x%016" PRIX64 " rdx=0x%016" PRIX64
                        " r8=0x%016" PRIX64 " r9=0x%016" PRIX64
                        " r10=0x%016" PRIX64 " r11=0x%016" PRIX64
                        " r12=0x%016" PRIX64 " r13=0x%016" PRIX64
                        " r14=0x%016" PRIX64 " r15=0x%016" PRIX64
                        " rflags=0x%016" PRIX64 "\n",
                current.rip, current.gpr[4], current.gpr[0], current.gpr[3],
                current.gpr[1], current.gpr[2], current.gpr[8], current.gpr[9],
                current.gpr[10], current.gpr[11], current.gpr[12], current.gpr[13],
                current.gpr[14], current.gpr[15], current.rflags);
    }
    snapshot_regs(raw, &current);
    apply_sgm_mutation(raw, current.rip);
    force_one_predicate(raw, current.rip);
    if (getenv("LWK_FORCE_REDUCER_INPUTS") &&
        current.rip == g_image_base + UINT64_C(0x2F606DF)) {
        raw[REG_RDI] = (raw[REG_RDI] & ~((greg_t)0xFF)) | 1;
        fprintf(stderr, "[REDUCER_INPUT_INTERVENTION] dil=1\n");
    }
    if (g_mut_route_r15_bit54 &&
        current.rip == g_image_base + (ROUTE_R15_BT_ABS - TARGET_PE_BASE) &&
        g_mut_route_r15_applied == 0) {
        raw[REG_R15] |= (greg_t)(UINT64_C(1) << 54);
        ++g_mut_route_r15_applied;
        fprintf(stderr, "[MUTATION] route R15.bit54=1 before BT rip=0x%016" PRIXPTR "\n",
                current.rip);
    }
    snapshot_regs(raw, &current);
    intervene_state_bit62(&current);
    intervene_reducer_inputs(&current);
    if (current.rip == g_image_base + UINT64_C(0x2F606B2)) {
        uint8_t slots[4] = {0};
        slots[0] = *(const uint8_t*)(current.gpr[4] + 0x08);
        slots[1] = *(const uint8_t*)(current.gpr[4] + 0x30);
        slots[2] = *(const uint8_t*)(current.gpr[4] + 0x48);
        slots[3] = (uint8_t)(current.gpr[7] & 0xFFu);
        fprintf(stderr, "[PREDICATE_REDUCER] rsp08=%u rsp30=%u rsp48=%u"
                        " dil=%u r13b=%u\n", slots[0], slots[1], slots[2],
                slots[3], (unsigned)(current.gpr[13] & 0xFFu));
    }
    if (current.rip == g_image_base + UINT64_C(0x2F606F3)) {
        fprintf(stderr, "[PREDICATE_REDUCER_RESULT] al=%u rsp18=%u\n",
                (unsigned)(current.gpr[0] & 0xFFu),
                (unsigned)(*(const uint8_t*)(current.gpr[4] + 0x18)));
    }
    if (current.rip >= g_image_base + UINT64_C(0x2F606DF) &&
        current.rip <= g_image_base + UINT64_C(0x2F606F3)) {
        fprintf(stderr, "[REDUCER_STEP] rip=0x%016" PRIXPTR
                        " al=%u rsp08=%u rsp18=%u rsp30=%u rsp48=%u dil=%u\n",
                current.rip, (unsigned)(current.gpr[0] & 0xFFu),
                (unsigned)(*(const uint8_t*)(current.gpr[4] + 0x08)),
                (unsigned)(*(const uint8_t*)(current.gpr[4] + 0x18)),
                (unsigned)(*(const uint8_t*)(current.gpr[4] + 0x30)),
                (unsigned)(*(const uint8_t*)(current.gpr[4] + 0x48)),
                (unsigned)(current.gpr[7] & 0xFFu));
    }
    if (g_prev_rip == g_image_base + UINT64_C(0x2D782C6)) {
        fprintf(stderr, "[STATE_SINK] step=%" PRIu64
                        " pre_rax=0x%016" PRIX64
                        " pre_rdx=0x%016" PRIX64
                        " pre_r14=0x%016" PRIX64
                        " post_rax=0x%016" PRIX64
                        " post_rdx=0x%016" PRIX64
                        " post_r14=0x%016" PRIX64 "\n",
                g_p33_step, g_prev_regs.gpr[0], g_prev_regs.gpr[2],
                g_prev_regs.gpr[14], current.gpr[0], current.gpr[2],
                current.gpr[14]);
    }
    if (g_prev_rip)
        log_d49_root_rip(&g_prev_regs);
    if (g_prev_rip == g_image_base + 0x2F7D0A4)
        fprintf(stderr, "[KUSER_VALUE] offset=0x320 value=0x%016" PRIX64 "\n",
                current.gpr[8]);
    if (g_prev_rip == g_image_base + 0x2F7D7F7)
        fprintf(stderr, "[KUSER_VALUE] offset=0x004 value=0x%08" PRIX64 "\n",
                current.gpr[9] & 0xFFFFFFFFu);
    capture_kuser_step(&current);
    observe_entry_pointer_provenance(&current);
    if (g_host_image_base && current.rip >= g_host_image_base &&
        current.rip < g_host_image_base + (g_image_end - g_image_base))
        ++g_executed_host_image_rips;
    if (g_image_base && current.rip >= g_image_base && current.rip < g_image_end)
        ++g_executed_guest_image_rips;
    if (g_host_image_base) {
        uintptr_t host_end = g_host_image_base + (g_image_end - g_image_base);
        for (unsigned r = 0; r < 16; ++r) {
            uintptr_t value = (uintptr_t)current.gpr[r];
            if (value >= g_host_image_base && value < host_end &&
                g_prev_rip && value != (uintptr_t)g_prev_regs.gpr[r] &&
                instruction_materializes_pointer(g_prev_rip)) {
                ++g_host_image_pointer_leaks;
                if (g_host_image_pointer_leak_log_count < 16) {
                    fprintf(stderr, "[HOST_IMAGE_POINTER] rip=0x%016" PRIXPTR
                                    " reg=%s value=0x%016" PRIXPTR "\n",
                            current.rip, g_reg_names[r], value);
                    ++g_host_image_pointer_leak_log_count;
                }
            }
            const LwkGuestRegion* host_region =
                lwk_address_space_lookup_host((const void*)value);
            if (g_prev_rip && value != (uintptr_t)g_prev_regs.gpr[r] &&
                instruction_materializes_pointer(g_prev_rip) && host_region) {
                ++g_host_backing_leaks_total;
                if (g_host_backing_leak_log_count < 16) {
                    fprintf(stderr, "[HOST_BACKING_POINTER] rip=0x%016" PRIXPTR
                                    " reg=%s value=0x%016" PRIXPTR
                                    " guest_base=0x%016" PRIX64 " class=%d\n",
                            current.rip, g_reg_names[r], value,
                            host_region->guest_base, host_region->region_class);
                    ++g_host_backing_leak_log_count;
                }
            }
            if (g_driver_object_host && value >= g_driver_object_host &&
                value < g_driver_object_host + 0x1000)
                ++g_host_object_pointer_leaks;
            if (g_registry_path_host && value >= g_registry_path_host &&
                value < g_registry_path_host + 0x1000)
                ++g_host_object_pointer_leaks;
            if (g_registry_buffer_host && value >= g_registry_buffer_host &&
                value < g_registry_buffer_host + 0x1000)
                ++g_host_buffer_pointer_leaks;
        }
    }

    uintptr_t rax_window_start = g_image_base + (uintptr_t)0x304BE00;
    uintptr_t rax_window_end = g_image_base + (uintptr_t)0x304BF20;
    if (current.rip >= rax_window_start && current.rip <= rax_window_end &&
        g_rax_trace_count < sizeof(g_rax_trace) / sizeof(g_rax_trace[0])) {
        g_rax_trace[g_rax_trace_count++] =
            (RAX_TRACE_EVENT){current.rip, current.gpr[0]};
    }

    if (!g_trace_raw && g_pending_write.valid) {
        append_mem_write(g_pending_write.event);
        g_pending_write.valid = 0;
    }

    if (!g_trace_raw && g_prev_rip) {
        audit_single_step_memory_operand(&g_prev_regs);
        record_gs_access(&g_prev_regs);
        record_gs_derived_access(&g_prev_regs, &current);
        observe_entry_memory_access(&g_prev_regs);
        observe_return_address_data(&g_prev_regs);
        audit_iat_access(g_prev_rip, &g_prev_regs);
        record_zf_writer(g_prev_rip, &g_prev_regs, &current);
        record_register_changes(g_prev_rip, &g_prev_regs, &current);
        record_control_transfer(g_prev_rip, current.rip, &g_prev_regs);
    }
    if (g_trace_raw && g_prev_rip) {
        record_gs_access(&g_prev_regs);
        record_gs_derived_access(&g_prev_regs, &current);
        record_control_transfer(g_prev_rip, current.rip, &g_prev_regs);
    }
    if (current.rip == g_image_base + (uintptr_t)0x2D4D2BF ||
        g_prev_rip == g_image_base + (uintptr_t)0x2D4D2BF)
        g_env_milestones.gs18_gate = 1;

    /* Capture the CMOV with the flags produced by the preceding instruction.
     * The optional mutation is applied only after that baseline bookkeeping,
     * so the recorded ZF writer remains the real writer, not the experiment. */
    if (current.rip == g_image_base + (CMOV_GATE_ABS - TARGET_PE_BASE)) {
        if (g_invert_zf_at_gate) {
            raw[REG_EFL] ^= (greg_t)0x40;
            snapshot_regs(raw, &current);
        }
        capture_gate_before(&current);
    } else if (current.rip == g_image_base + (SELECTOR_STORE_ABS - TARGET_PE_BASE)) {
        capture_gate_slot(&current);
    } else if (current.rip == g_image_base + (DISPATCHER_ABS - TARGET_PE_BASE)) {
        capture_gate_dispatcher(&current);
    }

    if (g_force_zero_predicates && is_zero_predicate_rip(current.rip)) {
        raw[REG_EFL] |= (greg_t)0x40;
        ++g_forced_zero_predicate_count;
    }

    intervene_gap_load(&current);

    if (!g_trace_raw && current.rip == g_candidate_bp.address) {
        capture_candidate(&current);
        capture_state_snapshot(&current);
        if (g_state_watch_fd >= 0) disable_state_watchpoint();
        if (install_state_watchpoint(
                current.gpr[4] + STATE_BASE_OFFSET + STATE_SELECTOR_OFFSET) != 0) {
            fprintf(stderr, "DR0 watchpoint unavailable: %s\n", strerror(errno));
        }
    }

    if (!trace_rip_is_plausible(current.rip)) {
        uint8_t branch_bytes[BYTE_SNAPSHOT] = {0};
        copy_instruction_bytes(g_prev_rip, branch_bytes);
        const char* branch_kind = "OTHER";
        uint64_t branch_target = current.rip;
        const char* target_source = "unknown";
        if (branch_bytes[0] == 0xFF && branch_bytes[1] == 0xE0) {
            branch_kind = "INDIRECT_JMP_REG";
            branch_target = g_prev_regs.gpr[0];
            target_source = "RAX";
        } else if (branch_bytes[0] == 0xFF && branch_bytes[1] == 0xD0) {
            branch_kind = "INDIRECT_CALL_REG";
            branch_target = g_prev_regs.gpr[0];
            target_source = "RAX";
        } else if (branch_bytes[0] == 0xC3) {
            branch_kind = "RET";
            target_source = "[RSP] (not captured)";
        }
        fprintf(stderr, "[TRACE_RIP_ESCAPE] previous=0x%016" PRIXPTR
                        " current=0x%016" PRIXPTR
                        " rsp=0x%016" PRIX64 " rax=0x%016" PRIX64
                        " r9=0x%016" PRIX64 "\n",
                g_prev_rip, current.rip, current.gpr[4], current.gpr[0],
                current.gpr[9]);
        fprintf(stderr, "[TRACE_RIP_ESCAPE_ANALYSIS] kind=%s target=0x%016" PRIX64
                        " source=%s pre_rax=0x%016" PRIX64
                        " pre_rbx=0x%016" PRIX64 " pre_rcx=0x%016" PRIX64
                        " pre_rdx=0x%016" PRIX64 "\n",
                branch_kind, branch_target, target_source,
                g_prev_regs.gpr[0], g_prev_regs.gpr[3],
                g_prev_regs.gpr[1], g_prev_regs.gpr[2]);
        if (branch_target < UINT64_C(0x00200000)) {
            fprintf(stderr, "[LOW_TARGET_LOOKS_LIKE_RVA] raw_target=0x%016" PRIX64
                            " candidate_module=ntoskrnl.exe"
                            " module_base=0x%016" PRIX64
                            " size_of_image=0x00200000 candidate_rva=0x%06" PRIX64
                            " candidate_va=0x%016" PRIX64 " autofix=false\n",
                    branch_target, g_nt_kernel_guest_base, branch_target,
                    g_nt_kernel_guest_base + branch_target);
        }
    }
    g_prev_rip = current.rip;
    g_prev_regs = current;
    if (g_trace_raw && g_raw_step_count < sizeof(g_raw_steps) / sizeof(g_raw_steps[0]))
        g_raw_steps[g_raw_step_count++] = current;
    if (g_trace_raw &&
        current.rip >= g_image_base + (uintptr_t)0x2F60400 &&
        current.rip < g_image_base + (uintptr_t)0x2F60500 &&
        g_raw_predicate_count < sizeof(g_raw_predicates) / sizeof(g_raw_predicates[0])) {
        capture_raw_predicate_slots(&current,
                                    g_raw_predicate_slots[g_raw_predicate_count]);
        g_raw_predicates[g_raw_predicate_count++] = current;
    } else if (g_trace_raw && g_raw_predicate_count != 0 &&
             g_raw_after_predicate_count < sizeof(g_raw_after_predicates) / sizeof(g_raw_after_predicates[0])) {
        capture_raw_predicate_slots(&current,
                                    g_raw_after_predicate_slots[g_raw_after_predicate_count]);
        g_raw_after_predicates[g_raw_after_predicate_count++] = current;
    }
    ++g_p33_step;
    if (g_trace_max_steps != 0 && g_p33_step >= g_trace_max_steps) {
        g_trace_done = 1;
        g_trace_active = 0;
        raw[REG_EFL] &= ~((greg_t)0x100);
        return;
    }
    if (!g_trace_raw) prepare_current_instruction(current.rip, &current);
    raw[REG_EFL] |= 0x100;
}

static void segv_handler(int signal_number, siginfo_t* info, void* context_ptr) {
    ucontext_t* ctx = (ucontext_t*)context_ptr;

    if (info && ctx && !g_stack_write_pending &&
        (ctx->uc_mcontext.gregs[REG_ERR] & 0x2) &&
        stack_write_address((uintptr_t)info->si_addr)) {
        uintptr_t ea = (uintptr_t)info->si_addr;
        STACK_WRITE_EVENT event = {0};
        event.rip = (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP];
        event.ea = ea;
        event.rsp = (uintptr_t)ctx->uc_mcontext.gregs[REG_RSP];
        snapshot_regs(ctx->uc_mcontext.gregs, &event.pre);
        memcpy(&event.old_value, (const void*)ea, sizeof(event.old_value));
        if (g_cell_trace_armed && g_tracked_cell_ea &&
            ea < g_tracked_cell_ea + sizeof(uint64_t) &&
            ea + 8 > g_tracked_cell_ea)
            event.target_old_value = load_memory_value(g_tracked_cell_ea, 8);
        event.sequence = ++g_stack_write_sequence;
        mprotect((void*)(ea & ~(uintptr_t)0xFFF), 0x1000,
                 PROT_READ | PROT_WRITE);
        g_stack_write_pending_event = event;
        g_stack_write_pending = 1;
        ctx->uc_mcontext.gregs[REG_EFL] |= 0x100;
        return;
    }

    if (info && ctx) {
        uint64_t fault = (uint64_t)(uintptr_t)info->si_addr;
        const LwkGuestRegion* region = lwk_address_space_lookup_guest(fault);
        if (region) {
            if ((uintptr_t)info->si_addr ==
                (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP]) {
                ++g_guest_exec_faults;
            } else if (ctx->uc_mcontext.gregs[REG_ERR] & 0x2) {
                ++g_guest_write_faults;
            } else {
                ++g_guest_read_faults;
            }
        } else if ((uintptr_t)info->si_addr !=
                   (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP]) {
            ++g_guest_unknown_faults;
        }
    }

    if (redirect_legacy_image_fault(info, ctx)) return;
    if (info && ctx && (uintptr_t)info->si_addr ==
                        (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP]) {
        greg_t* regs = ctx->uc_mcontext.gregs;
        uint64_t rsp = (uint64_t)regs[REG_RSP];
        uint64_t stack_word = 0;
        memcpy(&stack_word, (const void*)(uintptr_t)rsp, sizeof(stack_word));
        fprintf(stderr, "[GUEST_API_FAULT] guest_va=0x%lX\n",
                (unsigned long)(uintptr_t)info->si_addr);
        void* host_target = lwk_import_host_target((uintptr_t)info->si_addr);
        const char* target_kind = "stub";
        if (!host_target) {
            host_target = lwk_address_space_translate_exec(
                (uintptr_t)info->si_addr, 1);
            target_kind = "image";
            if (host_target) lwk_address_space_record_code_dispatch(1);
        }
        if (host_target) {
            fprintf(stderr,
                    "[GUEST_API_DISPATCH_REGS] guest_rip=0x%016" PRIXPTR
                    " host_target=%p rax=0x%016" PRIX64
                    " rcx=0x%016" PRIX64 " rdx=0x%016" PRIX64
                    " r8=0x%016" PRIX64 " r9=0x%016" PRIX64
                    " rsp=0x%016" PRIX64 " stack0=0x%016" PRIX64 "\n",
                    (uintptr_t)info->si_addr, host_target,
                    (uint64_t)regs[REG_RAX], (uint64_t)regs[REG_RCX],
                    (uint64_t)regs[REG_RDX], (uint64_t)regs[REG_R8],
                    (uint64_t)regs[REG_R9], rsp, stack_word);
            fprintf(stderr, "[GUEST_API_EXEC] kind=%s guest_va=0x%lX host_target=%p\n",
                    target_kind, (unsigned long)(uintptr_t)info->si_addr, host_target);
            ctx->uc_mcontext.gregs[REG_RIP] = (greg_t)(uintptr_t)host_target;
            fprintf(stderr,
                    "[GUEST_API_DISPATCH_AFTER] rip=0x%016" PRIX64
                    " rax=0x%016" PRIX64 " rcx=0x%016" PRIX64
                    " rdx=0x%016" PRIX64 " rsp=0x%016" PRIX64 "\n",
                    (uint64_t)regs[REG_RIP], (uint64_t)regs[REG_RAX],
                    (uint64_t)regs[REG_RCX], (uint64_t)regs[REG_RDX],
                    (uint64_t)regs[REG_RSP]);
            return;
        }
        fprintf(stderr, "[GUEST_API_UNMAPPED] guest_va=0x%lX\n",
                (unsigned long)(uintptr_t)info->si_addr);
    }
    if (info && ctx) {
        uintptr_t fault_rip = (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP];
        uintptr_t fault_ea = (uintptr_t)info->si_addr;
        guest_access_t fault_access = (ctx->uc_mcontext.gregs[REG_ERR] & 0x2)
            ? GUEST_ACCESS_WRITE : GUEST_ACCESS_READ;
        guest_ptr_result_t mapping = runtime_guest_to_host(
            fault_ea, 0, fault_access);
        uint8_t bytes[16] = {0};
        memcpy(bytes, (const void*)fault_rip, sizeof(bytes));
        fprintf(stderr,
                "[GUEST_MEMORY_FAULT] rip=0x%016" PRIXPTR
                " fault_ea=0x%016" PRIXPTR " bytes=",
                fault_rip, fault_ea);
        for (unsigned i = 0; i < sizeof(bytes); ++i)
            fprintf(stderr, "%02X%s", bytes[i], i + 1 == sizeof(bytes) ? "" : " ");
        fprintf(stderr, " access=%s region=%s host_ea=%p\n",
                fault_access == GUEST_ACCESS_WRITE ? "WRITE" : "READ",
                mapping.region_name ? mapping.region_name : "UNKNOWN",
                mapping.host_ptr);
        fprintf(stderr,
                "[GUEST_MEMORY_FAULT_REGS] rax=0x%016" PRIX64
                " rcx=0x%016" PRIX64 " rdx=0x%016" PRIX64
                " r8=0x%016" PRIX64 " r9=0x%016" PRIX64
                " rsp=0x%016" PRIX64 " err=0x%llX\n",
                (uint64_t)ctx->uc_mcontext.gregs[REG_RAX],
                (uint64_t)ctx->uc_mcontext.gregs[REG_RCX],
                (uint64_t)ctx->uc_mcontext.gregs[REG_RDX],
                (uint64_t)ctx->uc_mcontext.gregs[REG_R8],
                (uint64_t)ctx->uc_mcontext.gregs[REG_R9],
                (uint64_t)ctx->uc_mcontext.gregs[REG_RSP],
                (unsigned long long)ctx->uc_mcontext.gregs[REG_ERR]);
        if (mapping.host_ptr) {
            uint64_t value = 0;
            memcpy(&value, mapping.host_ptr, sizeof(value));
            fprintf(stderr, "[GUEST_MEMORY_VALUE] guest_ea=0x%016" PRIXPTR
                            " host_ea=%p value=0x%016" PRIX64 "\n",
                    fault_ea, mapping.host_ptr, value);
        }
        if (emulate_guest_memory_fault(info, ctx)) {
            uintptr_t resume_rip = (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP];
            fprintf(stderr,
                    "[GUEST_MEMORY_RESUME] rip_before=0x%016" PRIXPTR
                    " rip_after=0x%016" PRIXPTR " decoded_len=%" PRIuPTR
                    " action=EMULATED\n",
                    fault_rip, resume_rip, resume_rip - fault_rip);
            return;
        }
        fprintf(stderr, "[GUEST_MEMORY_RESUME] action=NOT_EMULATED\n");
    }
    if (lwk_address_mode_is_strict() && info && ctx &&
        (uintptr_t)info->si_addr != (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP] &&
        lwk_address_space_lookup_guest((uint64_t)(uintptr_t)info->si_addr)) {
        ++g_unsupported_faults_seen;
        ++g_unsupported_faults_fail_closed;
        fprintf(stderr, "[STRICT_UNSUPPORTED_MEMORY_OP] rip=0x%016" PRIXPTR
                        " guest_ea=0x%016" PRIXPTR " action=FAIL_CLOSED\n",
                (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP],
                (uintptr_t)info->si_addr);
        g_crash.signal_number = signal_number;
        g_crash.fault_address = (uintptr_t)info->si_addr;
        snapshot_regs(ctx->uc_mcontext.gregs, &g_crash.regs);
        siglongjmp(g_crash_jump, 1);
    }
    if (redirect_guest_pointer_fault(info, ctx)) {
        lwk_address_space_record_register_rewrite_fallback();
        return;
    }

    g_crash.signal_number = signal_number;
    g_crash.fault_address = info ? (uintptr_t)info->si_addr : 0;
    if (ctx) snapshot_regs(ctx->uc_mcontext.gregs, &g_crash.regs);
    siglongjmp(g_crash_jump, 1);
}

static void run_strict_unsupported_negative_test(void) {
#ifndef _WIN32
    if (!lwk_address_mode_is_strict()) return;

    pid_t child = fork();
    if (child < 0) return;
    if (child == 0) {
        const size_t page = 0x1000;
        const uint64_t code_guest = UINT64_C(0x180000000);
        const uint64_t data_guest = UINT64_C(0x181000000);
        int fd = (int)syscall(SYS_memfd_create, "lwk-negative-code", 1u);
        if (fd < 0 || ftruncate(fd, (off_t)page) != 0) _exit(2);
        uint8_t* host = mmap(NULL, page, PROT_READ | PROT_WRITE | PROT_EXEC,
                             MAP_SHARED, fd, 0);
        uint8_t* guest = mmap((void*)(uintptr_t)code_guest, page,
                              PROT_READ | PROT_WRITE | PROT_EXEC,
                              MAP_SHARED | MAP_FIXED_NOREPLACE, fd, 0);
        close(fd);
        uint8_t* data = mmap(NULL, page, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (host == MAP_FAILED || guest == MAP_FAILED || data == MAP_FAILED)
            _exit(2);

        /* mov rax,data_guest; xchg [rax],rcx; ret. XCHG memory is unsupported. */
        uint8_t code[32] = {0x48, 0xB8};
        memcpy(code + 2, &data_guest, sizeof(data_guest));
        code[10] = 0x48; code[11] = 0x87; code[12] = 0x08; code[13] = 0xC3;
        memcpy(host, code, 14);
        if (lwk_address_space_register(code_guest, host, page,
                                       LWK_REGION_PERM_READ | LWK_REGION_PERM_EXEC,
                                       LWK_REGION_IMAGE_CODE, 0, NULL) != 0 ||
            lwk_address_space_register(data_guest, data, page,
                                       LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
                                       LWK_REGION_OBJECT, 0, NULL) != 0)
            _exit(2);

        g_trace_active = 0;
        if (sigsetjmp(g_crash_jump, 1) == 0) {
            ((void (*)(void))(uintptr_t)code_guest)();
            _exit(1); /* unsupported operation unexpectedly completed */
        }
        _exit(0); /* strict handler failed closed */
    }

    int status = 0;
    if (waitpid(child, &status, 0) == child && WIFEXITED(status) &&
        WEXITSTATUS(status) == 0) {
        g_strict_negative_test_pass = 1;
    }
    fprintf(stderr, "[STRICT_NEGATIVE_UNSUPPORTED] pass=%d\n",
            g_strict_negative_test_pass);
#endif
}

static int install_signal_handlers(struct sigaction* old_segv,
                                   struct sigaction* old_trap) {
    stack_t stack;
    memset(&stack, 0, sizeof(stack));
    stack.ss_sp = g_signal_stack;
    stack.ss_size = sizeof(g_signal_stack);
    if (sigaltstack(&stack, NULL) != 0) return -1;

    struct sigaction segv;
    memset(&segv, 0, sizeof(segv));
    segv.sa_sigaction = segv_handler;
    segv.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&segv.sa_mask);
    if (sigaction(SIGSEGV, &segv, old_segv) != 0) return -1;
    /* Stack interventions can deliberately poison a pointer; classify the
     * resulting bus fault through the same controlled crash path. */
    sigaction(SIGBUS, &segv, NULL);

    struct sigaction trap;
    memset(&trap, 0, sizeof(trap));
    trap.sa_sigaction = trap_handler;
    trap.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&trap.sa_mask);
    if (sigaction(SIGTRAP, &trap, old_trap) != 0) {
        sigaction(SIGSEGV, old_segv, NULL);
        return -1;
    }
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Clean DriverEntry stack                                                    */
/* ------------------------------------------------------------------------- */

static ucontext_t g_main_context;
static NTSTATUS g_driver_status = STATUS_ACCESS_VIOLATION;

static MEM_DECODE decode_memory_operand(uintptr_t rip,
                                        const uint8_t* bytes,
                                        PREFIX_INFO prefix,
                                        size_t opcode_length,
                                        size_t immediate_length,
                                        const GPR_SNAPSHOT* regs);

typedef struct {
    uintptr_t rip;
    uint64_t writer_value;
    uint64_t observed_value;
    uint64_t required_mask;
} GAP_INTERVENTION;

static const GAP_INTERVENTION g_gap_interventions[] = {
    {UINT64_C(0x1431E3384), UINT64_C(0x18), UINT64_C(0x246), UINT64_MAX},
    {UINT64_C(0x1431A1740), UINT64_C(0x142C8A000), UINT64_C(0x246), UINT64_MAX},
    {UINT64_C(0x1430A8F56), UINT64_C(0x873FFE0F70), UINT64_C(0x206), UINT64_MAX},
    {UINT64_C(0x142FB1F3F), UINT64_C(0x142CBE0C0), UINT64_C(0x246), UINT64_MAX},
    {UINT64_C(0x1431E85E4), UINT64_C(0), UINT64_C(0x202), UINT64_MAX},
    {UINT64_C(0x142D4D2B2), UINT64_C(0), UINT64_C(0x246), UINT64_MAX},
    {UINT64_C(0x143227D7A), UINT64_C(0x873FFE0F70), UINT64_C(0x246), UINT64_MAX},
    {UINT64_C(0x142CCED1A), UINT64_C(0xFFFFFFFFFFFFFFE7), UINT64_C(0x246), UINT64_MAX},
    {UINT64_C(0x142FDE4CA), UINT64_C(1), UINT64_C(0x246), UINT64_MAX},
    {UINT64_C(0x142CF3749), UINT64_C(0), UINT64_C(0x246), UINT64_MAX},
    {UINT64_C(0x14319B244), UINT64_C(0x199530349B0), UINT64_C(0x246), UINT64_MAX},
    {UINT64_C(0x142CD1F7C), UINT64_C(0xCAF1CD855F5E5E03), UINT64_C(0x202), UINT64_MAX},
};

static void intervene_gap_load(const GPR_SNAPSHOT* regs) {
    const char* id_text = getenv("LWK_GAP_ID");
    const char* mode = getenv("LWK_GAP_MODE");
    if (!regs || !id_text || !mode || !*mode) return;
    long id = strtol(id_text, NULL, 0);
    if (id < 1 || (size_t)id > sizeof(g_gap_interventions) /
                              sizeof(g_gap_interventions[0])) return;
    const GAP_INTERVENTION* gap = &g_gap_interventions[id - 1];
    if (regs->rip != g_image_base + (gap->rip - TARGET_PE_BASE)) return;

    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(regs->rip, bytes);
    PREFIX_INFO prefix = parse_prefixes(bytes);
    size_t opcode_length = bytes[prefix.length] == 0x0F ? 2 : 1;
    MEM_DECODE mem = decode_memory_operand(regs->rip, bytes, prefix,
                                           opcode_length, 0, regs);
    if (!mem.valid || mem.ea == 0) return;

    uint64_t value = gap->observed_value;
    if (strcmp(mode, "A") == 0)
        value = gap->writer_value;
    else if (strcmp(mode, "MASK") == 0)
        value ^= gap->required_mask;
    else if (strcmp(mode, "FLAG") == 0) {
        const char* bit_text = getenv("LWK_GAP_FLAG_BIT");
        if (!bit_text || !*bit_text) return;
        unsigned bit = (unsigned)strtoul(bit_text, NULL, 0);
        if (bit >= 64) return;
        value ^= UINT64_C(1) << bit;
    }
    else
        return;
    memcpy((void*)mem.ea, &value, sizeof(value));
    fprintf(stderr, "[GAP_INTERVENTION] id=%ld mode=%s rip=0x%016" PRIXPTR
                    " ea=0x%016" PRIXPTR " value=0x%016" PRIX64 "\n",
            id, mode, regs->rip, mem.ea, value);
}

static void intervene_state_bit62(const GPR_SNAPSHOT* regs) {
    const char* forced = getenv("LWK_FORCE_STATE_BIT62");
    if (!regs || !forced || !*forced ||
        g_prev_rip != g_image_base + UINT64_C(0x2D782C6)) return;
    unsigned bit = (unsigned)strtoul(forced, NULL, 0);
    if (bit > 1) return;
    uintptr_t ea = (uintptr_t)(regs->gpr[2] + regs->gpr[0]);
    uint64_t value = 0;
    memcpy(&value, (const void*)ea, sizeof(value));
    value = bit ? value | (UINT64_C(1) << 62)
                : value & ~(UINT64_C(1) << 62);
    memcpy((void*)ea, &value, sizeof(value));
    fprintf(stderr, "[STATE_SINK_INTERVENTION] ea=0x%016" PRIXPTR
                    " bit62=%u value=0x%016" PRIX64 "\n",
            ea, bit, value);
}

static void intervene_reducer_inputs(const GPR_SNAPSHOT* regs) {
    if (!regs || !getenv("LWK_FORCE_REDUCER_INPUTS") ||
        regs->rip != g_image_base + UINT64_C(0x2F606B2)) return;
    *(uint8_t*)(regs->gpr[4] + 0x08) = 1;
    *(uint8_t*)(regs->gpr[4] + 0x28) = 1;
    *(uint8_t*)(regs->gpr[4] + 0x30) = 1;
    *(uint8_t*)(regs->gpr[4] + 0x48) = 1;
    *(uint8_t*)(regs->gpr[4] + 0x170) = 1;
    fprintf(stderr, "[REDUCER_INPUT_INTERVENTION] rsp08=1 rsp28=1 rsp30=1"
                    " rsp48=1 rsp170=1\n");
}

static void apply_entry_register_mutation(void) {
    static const struct {
        const char* name;
        int reg;
    } registers[] = {
        {"RAX", REG_RAX}, {"RBX", REG_RBX}, {"RCX", REG_RCX},
        {"RDX", REG_RDX}, {"RSI", REG_RSI}, {"RDI", REG_RDI},
        {"RBP", REG_RBP}, {"RSP", REG_RSP}, {"R8", REG_R8},
        {"R9", REG_R9}, {"R10", REG_R10}, {"R11", REG_R11},
        {"R12", REG_R12}, {"R13", REG_R13}, {"R14", REG_R14},
        {"R15", REG_R15},
    };
    for (size_t i = 0; i < sizeof(registers) / sizeof(registers[0]); ++i) {
        char env_name[32];
        snprintf(env_name, sizeof(env_name), "LWK_MUT_ENTRY_%s", registers[i].name);
        const char* value = getenv(env_name);
        if (!value || !*value) continue;
        uint64_t replacement = strtoull(value, NULL, 0);
        g_driver_context.uc_mcontext.gregs[registers[i].reg] = (greg_t)replacement;
        fprintf(stderr, "[ENTRY_MUTATION] reg=%s value=0x%016" PRIX64 "\n",
                registers[i].name, replacement);
    }
}

static void stack_write_trace_enable(void) {
    if (!g_critical_ea) return;
    uintptr_t page = g_critical_ea & ~(uintptr_t)0xFFF;
    int result = mprotect((void*)page, 0x1000, PROT_READ);
    fprintf(stderr, "[STACK_WRITE_ARM] ea=0x%016" PRIXPTR
                    " page=0x%016" PRIXPTR " result=%d errno=%d\n",
            g_critical_ea, page, result, result == 0 ? 0 : errno);
    if (result == 0)
        g_stack_write_trace_enabled = 1;
}

static void stack_write_trace_disable(void) {
    if (g_stack_write_trace_enabled && g_critical_ea) {
        uintptr_t page = g_critical_ea & ~(uintptr_t)0xFFF;
        mprotect((void*)page, 0x1000, PROT_READ | PROT_WRITE);
    }
    g_stack_write_trace_enabled = 0;
    g_stack_write_pending = 0;
}

static int stack_write_address(uintptr_t ea) {
    if (!g_stack_write_trace_enabled) return 0;
    uintptr_t page = g_critical_ea & ~(uintptr_t)0xFFF;
    return ea >= page && ea < page + 0x1000;
}

static void stack_write_trace_print(const STACK_WRITE_EVENT* event) {
    if (!event) return;
    fprintf(stderr, "[STACK_WRITE] seq=%" PRIu64
                    " rip=0x%016" PRIXPTR " ea=0x%016" PRIXPTR
                    " rsp=0x%016" PRIXPTR " old=0x%016" PRIX64
                    " new=0x%016" PRIX64 " width=%u kind=%s\n",
            event->sequence, event->rip, event->ea, event->rsp,
            event->old_value, event->new_value, event->width,
            event->access_kind == 1 ? "STORE" : "RMW_OR_UNKNOWN");
}

static void stack_snapshot_capture(unsigned phase, const char* name) {
    if (phase >= STACK_SNAPSHOT_COUNT || !g_stack_snapshot_base ||
        !g_stack_snapshot_size || !name)
        return;
    if (!g_stack_snapshots[phase]) {
        g_stack_snapshots[phase] = malloc(g_stack_snapshot_size);
        if (!g_stack_snapshots[phase]) return;
    }
    memcpy(g_stack_snapshots[phase], (const void*)g_stack_snapshot_base,
           g_stack_snapshot_size);
    fprintf(stderr, "[STACK_SNAPSHOT] phase=%s base=0x%016" PRIXPTR
                    " size=0x%zX\n",
            name, g_stack_snapshot_base, g_stack_snapshot_size);
}

static int stack_snapshot_value(unsigned phase, uintptr_t ea, uint64_t* value) {
    if (phase >= STACK_SNAPSHOT_COUNT || !value || !g_stack_snapshots[phase] ||
        ea < g_stack_snapshot_base ||
        ea > g_stack_snapshot_base + g_stack_snapshot_size - sizeof(uint64_t))
        return 0;
    memcpy(value, g_stack_snapshots[phase] + (ea - g_stack_snapshot_base),
           sizeof(*value));
    return 1;
}

static void stack_snapshot_print_critical(void) {
    if (!g_critical_ea) return;
    fprintf(stderr, "[STACK_CRITICAL] ea=0x%016" PRIXPTR, g_critical_ea);
    for (unsigned phase = 0; phase < STACK_SNAPSHOT_COUNT; ++phase) {
        uint64_t value;
        if (stack_snapshot_value(phase, g_critical_ea, &value))
            fprintf(stderr, " S%u=0x%016" PRIX64, phase, value);
    }
    fprintf(stderr, " live=0x%016" PRIX64 "\n",
            *(const uint64_t*)g_critical_ea);
}

static void stack_snapshot_destroy(void) {
    for (unsigned i = 0; i < STACK_SNAPSHOT_COUNT; ++i) {
        free(g_stack_snapshots[i]);
        g_stack_snapshots[i] = NULL;
    }
    for (unsigned i = 0; i < EARLY_SNAPSHOT_COUNT; ++i) {
        free(g_early_snapshots[i]);
        g_early_snapshots[i] = NULL;
    }
    g_stack_snapshot_base = 0;
    g_stack_snapshot_size = 0;
}

static void driver_context_entry(void) {
    /* The first entry instruction is the end of the causal window. */
    uintptr_t actual_rsp = 0;
    __asm__ volatile("mov %%rsp, %0" : "=r"(actual_rsp));
    ucontext_t actual_context;
    memset(&actual_context, 0, sizeof(actual_context));
    actual_context.uc_mcontext.gregs[REG_RIP] =
        (greg_t)(uintptr_t)__builtin_return_address(0);
    actual_context.uc_mcontext.gregs[REG_RSP] = (greg_t)actual_rsp;
    actual_context.uc_mcontext.gregs[REG_RBP] =
        (greg_t)(uintptr_t)__builtin_frame_address(0);
    print_stack_aliases("POST_RESTORE_ENTRY", actual_rsp, g_critical_ea);
    fprintf(stderr, "[CONTEXT_EDGE] phase=B6 actual_rip=0x%016" PRIXPTR
                    " actual_rsp=0x%016" PRIXPTR " critical=0x%016" PRIXPTR
                    " value=0x%016" PRIX64 "\n",
            (uintptr_t)__builtin_return_address(0), actual_rsp,
            g_critical_ea, load_memory_value(g_critical_ea, sizeof(uint64_t)));
    fprintf(stderr, "[STACK_FIRST_ENTRY] rip_return=0x%016" PRIXPTR
                    " rsp=0x%016" PRIXPTR " rbp=0x%016" PRIXPTR
                    " value=0x%016" PRIX64 "\n",
            (uintptr_t)__builtin_return_address(0), actual_rsp,
            (uintptr_t)__builtin_frame_address(0),
            load_memory_value(g_saved_critical_ea, sizeof(uint64_t)));
    stack_write_trace_disable();
    stack_snapshot_capture(STACK_SNAPSHOT_S4, "S4");
    stack_snapshot_capture(STACK_SNAPSHOT_S5, "S5");
    print_stack_page_diff();
    dump_restored_frame("POST_RESTORE", STACK_SNAPSHOT_S4, actual_rsp,
                        &g_driver_context);
    stack_snapshot_print_critical();
    stack_snapshot_capture(STACK_SNAPSHOT_S6, "S6");
    stack_snapshot_capture(STACK_SNAPSHOT_S7, "S7");
    g_driver_status = g_driver_entry(g_driver_object, g_registry_path);
    stack_write_trace_disable();
}

static int call_driver_entry_on_clean_stack(PDRIVER_INITIALIZE entry,
                                            PDRIVER_OBJECT driver,
                                            PUNICODE_STRING registry_path) {
    void* requested_stack = NULL;
    int stack_flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK;
    const char* stack_base_env = getenv("LWK_STACK_BASE");
    if (stack_base_env && *stack_base_env) {
        requested_stack = (void*)(uintptr_t)strtoull(stack_base_env, NULL, 0);
        stack_flags |= MAP_FIXED_NOREPLACE;
    }
    g_driver_stack = mmap(requested_stack, DRIVER_STACK_SIZE,
                          PROT_READ | PROT_WRITE,
                          stack_flags,
                          -1, 0);
    if (g_driver_stack == MAP_FAILED) {
        g_driver_stack = NULL;
        return -1;
    }

    /* Anonymous mmap is zero-filled.  Keep guard pages at both ends. */
    mprotect(g_driver_stack, 0x1000, PROT_NONE);
    mprotect((uint8_t*)g_driver_stack + DRIVER_STACK_SIZE - 0x1000,
             0x1000, PROT_NONE);

    g_stack_snapshot_base = (uintptr_t)g_driver_stack + 0x1000;
    g_stack_snapshot_size = DRIVER_STACK_SIZE - 0x2000;
    /* Stable offset of the candidate qword in the clean-stack layout. */
    g_critical_ea = g_stack_snapshot_base + UINT64_C(0x7EEF0);
    early_snapshot_capture(EARLY_SNAPSHOT_A0, "A0");
    stack_snapshot_capture(STACK_SNAPSHOT_S0, "S0");

    const char* pattern_env = getenv("LWK_STACK_PATTERN");
    unsigned pattern = 0;
    if (pattern_env && *pattern_env) {
        char* end = NULL;
        unsigned long parsed = strtoul(pattern_env, &end, 16);
        if (end != pattern_env && *end == '\0' && parsed <= 0xFF)
            pattern = (unsigned)parsed;
    }
    if (pattern != 0)
        memset((void*)g_stack_snapshot_base, (int)pattern, g_stack_snapshot_size);
    early_snapshot_capture(EARLY_SNAPSHOT_A1, "A1");
    stack_snapshot_capture(STACK_SNAPSHOT_S1, "S1");

    g_driver_entry = entry;
    g_driver_object = driver;
    g_registry_path = registry_path;

    if (getcontext(&g_driver_context) != 0) return -1;
    early_snapshot_capture(EARLY_SNAPSHOT_A2, "A2");
    g_driver_context.uc_stack.ss_sp = (uint8_t*)g_driver_stack + 0x1000;
    g_driver_context.uc_stack.ss_size = DRIVER_STACK_SIZE - 0x2000;
    g_driver_context.uc_stack.ss_flags = 0;
    g_driver_context.uc_link = &g_main_context;
    sigemptyset(&g_driver_context.uc_sigmask);
    early_snapshot_capture(EARLY_SNAPSHOT_A3, "A3");
    stack_snapshot_capture(STACK_SNAPSHOT_S2, "S2");
    g_context_before_make = g_driver_context;
    g_context_before_make_valid = 1;
    early_snapshot_capture(EARLY_SNAPSHOT_A4, "A4");
    makecontext(&g_driver_context, driver_context_entry, 0);
    early_snapshot_capture(EARLY_SNAPSHOT_A5, "A5");
    apply_entry_register_mutation();
    /* The startup glue adjusts RSP before the observed load.  This is the
     * effective clean-stack slot; capture_candidate() confirms the final EA. */
    g_critical_ea = g_stack_snapshot_base + UINT64_C(0x7FDEF0);
    g_saved_critical_ea = g_critical_ea;
    print_context_registers("PRE_SWAP", &g_driver_context);
    print_context_diff();
    print_stack_aliases("PRE_SWAP", (uintptr_t)g_driver_context.uc_mcontext.gregs[REG_RSP],
                        g_critical_ea);
    dump_restored_frame("PRE_SWAP", STACK_SNAPSHOT_S3,
                        (uintptr_t)g_driver_context.uc_mcontext.gregs[REG_RSP],
                        &g_driver_context);
    fprintf(stderr, "[STACK_WRITE_SLOT] base=0x%016" PRIXPTR
                    " ea=0x%016" PRIXPTR " offset=0x%zX\n",
            g_stack_snapshot_base, g_critical_ea,
            (size_t)(g_critical_ea - g_stack_snapshot_base));
    stack_snapshot_capture(STACK_SNAPSHOT_S3, "S3");
    if (getenv("LWK_STACK_WRITE_TRACE"))
        stack_write_trace_enable();
    early_snapshot_capture(EARLY_SNAPSHOT_A6, "A6");

    uintptr_t b0_rsp = 0;
    __asm__ volatile("mov %%rsp, %0" : "=r"(b0_rsp));
    fprintf(stderr, "[CONTEXT_EDGE] phase=B0 swapcontext=0x%016" PRIXPTR
                    " rsp=0x%016" PRIXPTR " uc_rip=0x%016" PRIXPTR
                    " uc_rsp=0x%016" PRIXPTR " critical=0x%016" PRIXPTR
                    " value=0x%016" PRIX64 "\n",
            (uintptr_t)&swapcontext, b0_rsp,
            (uintptr_t)g_driver_context.uc_mcontext.gregs[REG_RIP],
            (uintptr_t)g_driver_context.uc_mcontext.gregs[REG_RSP],
            g_critical_ea, load_memory_value(g_critical_ea, sizeof(uint64_t)));
    return swapcontext(&g_main_context, &g_driver_context);
}

static void destroy_driver_stack(void) {
    if (!g_driver_stack) return;
    stack_write_trace_disable();
    stack_snapshot_destroy();
    munmap(g_driver_stack, DRIVER_STACK_SIZE);
    g_driver_stack = NULL;
}

static void clear_trace_flag(void) {
#if defined(__x86_64__)
    __asm__ volatile("pushfq\n\t"
                     "andq $~0x100, (%%rsp)\n\t"
                     "popfq"
                     : : : "memory", "cc");
#endif
}

static void cleanup_phase(const char* phase) {
    fprintf(stderr, "cleanup_%s\n", phase);
    fflush(stderr);
}

static void cleanup_runtime(struct sigaction* old_segv,
                            struct sigaction* old_trap) {
    sigset_t blocked;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGTRAP);

    /* Stop single-step before calling any cleanup function. */
    clear_trace_flag();
    /* perf_event SIGTRAP notifications can remain pending after close(). */
    (void)sigprocmask(SIG_BLOCK, &blocked, NULL);
    cleanup_phase("begin");

    cleanup_phase("trace_stop");
    g_trace_active = 0;
    g_trace_done = 1;
    if (getenv("LWK_DUMP_FINAL_TRACE"))
        trace_ring_dump(1000);

    cleanup_phase("watch_disarm");
    disable_state_watchpoint();

    cleanup_phase("breakpoint_disarm");
    restore_breakpoint(&g_start_bp);
    restore_breakpoint(&g_candidate_bp);
    restore_breakpoint(&g_sgm1_bp);
    for (unsigned i = 0; i < 4; ++i) {
        restore_breakpoint(&g_host_swap_bp[i]);
        if (g_host_swap_bp[i].address)
            mprotect((void*)(g_host_swap_bp[i].address & ~(uintptr_t)0xFFF),
                     0x1000, PROT_READ | PROT_EXEC);
    }

    cleanup_phase("signal_handler_restore");
    sigaction(SIGTRAP, old_trap, NULL);
    sigaction(SIGSEGV, old_segv, NULL);

    cleanup_phase("runtime_cleanup");
    if (g_gs_page) {
        syscall(SYS_arch_prctl, ARCH_SET_GS, 0);
        munmap(g_gs_page, g_gs_map_size);
        g_gs_page = NULL;
        g_gs_map_size = 0;
    }
    if (g_gs_object28_page) {
        munmap(g_gs_object28_page, 0x1000);
        g_gs_object28_page = NULL;
    }
    if (g_gs_objectb_page) {
        munmap(g_gs_objectb_page, 0x1000);
        g_gs_objectb_page = NULL;
    }
    /* g_gs_prcb is an embedded KIPCR view, not independently allocated. */
    g_gs_prcb = NULL;
    runtime_unregister_irql_guest_field();
    destroy_driver_stack();
    runtime_unmap_kuser_shared_data();

    cleanup_phase("address_space_cleanup");
    cleanup_phase("complete=1");
    fprintf(stderr, "final_signal=none\n");
}

/* ------------------------------------------------------------------------- */
/* Report                                                                    */
/* ------------------------------------------------------------------------- */

static const char* source_kind_name(unsigned kind) {
    switch ((VALUE_SOURCE_KIND)kind) {
        case VALUE_SOURCE_REGISTER: return "register";
        case VALUE_SOURCE_IMMEDIATE: return "immediate";
        case VALUE_SOURCE_MEMORY: return "memory";
        case VALUE_SOURCE_LEA: return "lea";
        case VALUE_SOURCE_ARITHMETIC: return "arithmetic/other";
        default: return "unknown";
    }
}

static const char* branch_kind_name(unsigned kind) {
    switch ((BRANCH_KIND)kind) {
        case BRANCH_DIRECT_CALL: return "CALL";
        case BRANCH_DIRECT_JMP: return "JMP";
        case BRANCH_INDIRECT_CALL: return "CALL*";
        case BRANCH_INDIRECT_JMP: return "JMP*";
        case BRANCH_CONDITIONAL_TAKEN: return "JCC_TAKEN";
        case BRANCH_CONDITIONAL_NOT_TAKEN: return "JCC_NOT_TAKEN";
        case BRANCH_RETURN: return "RET";
        default: return "?";
    }
}

static void print_bytes(const uint8_t bytes[BYTE_SNAPSHOT]) {
    for (unsigned i = 0; i < BYTE_SNAPSHOT; ++i) {
        fprintf(stderr, "%02X%s", bytes[i], i + 1 == BYTE_SNAPSHOT ? "" : " ");
    }
}

static const REG_EVENT* find_previous_reg_event(int reg,
                                                uint64_t before_sequence,
                                                uint64_t value) {
    uint64_t available = g_reg_event_count < REG_EVENT_RING_SIZE
                       ? g_reg_event_count : REG_EVENT_RING_SIZE;
    for (uint64_t back = 0; back < available; ++back) {
        uint64_t absolute_index = g_reg_event_count - 1 - back;
        const REG_EVENT* event =
            &g_reg_events[absolute_index % REG_EVENT_RING_SIZE];
        if (event->sequence >= before_sequence) continue;
        if (event->reg == reg && event->new_value == value) return event;
    }
    return NULL;
}

static const REG_EVENT* find_previous_reg_event_any(int reg,
                                                    uint64_t before_sequence) {
    uint64_t available = g_reg_event_count < REG_EVENT_RING_SIZE
                       ? g_reg_event_count : REG_EVENT_RING_SIZE;
    for (uint64_t back = 0; back < available; ++back) {
        uint64_t absolute_index = g_reg_event_count - 1 - back;
        const REG_EVENT* event =
            &g_reg_events[absolute_index % REG_EVENT_RING_SIZE];
        if (event->sequence < before_sequence && event->reg == reg)
            return event;
    }
    return NULL;
}

static void print_register_provenance(const MEM_WRITE_EVENT* writer) {
    if (writer->source_kind != VALUE_SOURCE_REGISTER || writer->source_reg < 0) {
        fprintf(stderr, "  source provenance: store source is %s\n",
                source_kind_name(writer->source_kind));
        return;
    }

    int reg = writer->source_reg;
    uint64_t value = writer->value;
    uint64_t before = writer->sequence;
    fprintf(stderr, "\n=== SOURCE REGISTER CHAIN ===\n");
    fprintf(stderr, "  store source: %s = 0x%016" PRIX64 "\n",
            g_reg_names[reg], value);

    for (unsigned depth = 0; depth < 12; ++depth) {
        const REG_EVENT* event = find_previous_reg_event(reg, before, value);
        if (!event) {
        fprintf(stderr, "  [%u] no earlier recorded write to %s with this value\n",
                    depth, g_reg_names[reg]);
            break;
        }

        fprintf(stderr,
                "  [%u] image+0x%lX wrote %s: 0x%016" PRIX64
                " -> 0x%016" PRIX64 " source=%s",
                depth,
                (unsigned long)(event->rip - g_image_base),
                g_reg_names[event->reg],
                event->old_value,
                event->new_value,
                source_kind_name(event->source_kind));
        if (event->source_reg >= 0) {
            fprintf(stderr, "(%s)", g_reg_names[event->source_reg]);
        } else if (event->source_kind == VALUE_SOURCE_MEMORY ||
                   event->source_kind == VALUE_SOURCE_LEA) {
            fprintf(stderr, "(ea=0x%lX)", (unsigned long)event->source_ea);
        }
        fprintf(stderr, " bytes=");
        print_bytes(event->bytes);
        fprintf(stderr, "\n");

        before = event->sequence;
        if (event->source_kind == VALUE_SOURCE_REGISTER && event->source_reg >= 0) {
            reg = event->source_reg;
            value = event->source_value;
            continue;
        }
        break;
    }
}

static void print_recent_branches(uint64_t before_sequence) {
    fprintf(stderr, "\n=== LAST CONTROL DECISIONS BEFORE WRITER ===\n");
    uint64_t available = g_branch_count < BRANCH_RING_SIZE
                       ? g_branch_count : BRANCH_RING_SIZE;
    unsigned printed = 0;

    for (uint64_t back = 0; back < available && printed < 32; ++back) {
        uint64_t absolute_index = g_branch_count - 1 - back;
        const BRANCH_EVENT* event =
            &g_branches[absolute_index % BRANCH_RING_SIZE];
        if (event->sequence >= before_sequence) continue;

        fprintf(stderr,
                "  B%02u image+0x%lX %-13s -> image+0x%lX "
                "RFLAGS=0x%016" PRIX64 " bytes=",
                printed,
                (unsigned long)(event->from - g_image_base),
                branch_kind_name(event->kind),
                (unsigned long)(event->to - g_image_base),
                event->rflags);
        print_bytes(event->bytes);
        fprintf(stderr, "\n");
        ++printed;
    }

    if (!printed) fprintf(stderr, "  no branch events recorded\n");
}

static void print_gate_report(void) {
    fprintf(stderr, "\n=== P3.3 ZF -> CMOV -> DISPATCHER ===\n");
    fprintf(stderr, "zf_writes=%" PRIu64 " cmov_occurrences=%u invert_zf=%d\n",
            g_zf_write_count, g_gate_count, g_invert_zf_at_gate);

    for (unsigned i = 0; i < g_gate_count; ++i) {
        const CMOV_GATE_OCCURRENCE* occurrence = &g_gate_occurrences[i];
        const ZF_WRITE_EVENT* writer = &occurrence->zf_writer;
        fprintf(stderr, "\n=== CMOV OCCURRENCE %u ===\n", i + 1);
        fprintf(stderr, "step=%" PRIu64 " ZF=%u RFLAGS=0x%016" PRIX64 "\n",
                occurrence->step,
                (unsigned)((occurrence->before.rflags >> 6) & 1u),
                occurrence->before.rflags);
        fprintf(stderr, "RAX=0x%016" PRIX64 " RCX=0x%016" PRIX64
                        " selected=0x%016" PRIX64 "\n",
                occurrence->before.gpr[0], occurrence->before.gpr[1],
                occurrence->selected);
        if (occurrence->zf_writer_valid) {
            fprintf(stderr,
                    "last_zf_writer=image+0x%lX distance=%" PRIu64
                    " ins_bytes=",
                    (unsigned long)(writer->rip - g_image_base),
                    occurrence->step >= writer->step
                        ? occurrence->step - writer->step : 0);
            print_bytes(writer->bytes);
            fprintf(stderr,
                    " operands=0x%016" PRIX64 ",0x%016" PRIX64
                    " result=0x%016" PRIX64
                    " RFLAGS_before=0x%016" PRIX64
                    " RFLAGS_after=0x%016" PRIX64 " ZF_after=%u\n",
                    writer->operand1, writer->operand2, writer->result,
                    writer->rflags_before, writer->rflags_after,
                    (unsigned)writer->zf_after);
        } else {
            fprintf(stderr, "last_zf_writer=NOT_FOUND\n");
        }
        fprintf(stderr, "slot_638=%s0x%016" PRIX64 "\n",
                occurrence->slot_valid ? "" : "NOT_CAPTURED ",
                occurrence->slot_638);
        fprintf(stderr, "dispatcher_target=%s0x%016" PRIX64 "\n",
                occurrence->dispatcher_valid ? "" : "NOT_CAPTURED ",
                occurrence->dispatcher_target);
    }

    if (g_gate_count >= 2) {
        const CMOV_GATE_OCCURRENCE* a = &g_gate_occurrences[0];
        const CMOV_GATE_OCCURRENCE* b = &g_gate_occurrences[1];
        fprintf(stderr, "\n=== P3.3 DIFF 1 -> 2 ===\n");
        fprintf(stderr, "ZF: %u -> %u\n",
                (unsigned)((a->before.rflags >> 6) & 1u),
                (unsigned)((b->before.rflags >> 6) & 1u));
        fprintf(stderr, "selected: 0x%016" PRIX64 " -> 0x%016" PRIX64 "\n",
                a->selected, b->selected);
        fprintf(stderr, "slot_638: 0x%016" PRIX64 " -> 0x%016" PRIX64 "\n",
                a->slot_638, b->slot_638);
        fprintf(stderr, "dispatcher: 0x%016" PRIX64 " -> 0x%016" PRIX64 "\n",
                a->dispatcher_target, b->dispatcher_target);
    }
}

static void print_state_watch_report(void) {
    fprintf(stderr, "\n=== DR0 STATE[0x140] WATCHPOINT ===\n");
    fprintf(stderr, "ea=0x%016lX hits=%u\n",
            (unsigned long)g_state_watch_ea, g_state_watch_hit_count);
    for (unsigned i = 0; i < g_state_watch_hit_count; ++i) {
        const WATCHPOINT_HIT* hit = &g_state_watch_hits[i];
        fprintf(stderr, "hit=%u step=%" PRIu64 " rip=image+0x%lX value=0x%016" PRIX64 "\n",
                i + 1, hit->step,
                (unsigned long)(hit->rip - g_image_base), hit->value);
    }
}

static void print_state_snapshot_report(void) {
    fprintf(stderr, "\n=== P3.4 STATE SNAPSHOTS ===\n");
    fprintf(stderr, "snapshots=%u range=0x000..0x1FF\n", g_state_snapshot_count);
    for (unsigned i = 0; i < g_state_snapshot_count; ++i) {
        fprintf(stderr, "snapshot=%u step=%" PRIu64 " state_base=0x%016lX\n",
                i + 1, g_state_snapshots[i].step,
                (unsigned long)g_state_snapshots[i].state_base);
        uint64_t state_140 = 0;
        memcpy(&state_140, g_state_snapshots[i].bytes + 0x140, sizeof(state_140));
        fprintf(stderr, "  state[0x140]=0x%016" PRIX64 "\n", state_140);
        const IMPORT_POINTER_IDENTITY* state_identity =
            find_import_pointer_identity(state_140);
        if (state_identity)
            fprintf(stderr, "  state[0x140] IMPORT_DATA=%s!%s\n",
                    state_identity->DllName, state_identity->SymbolName);
    }
    if (g_state_snapshot_count < 2) return;

    fprintf(stderr, "offset  snapshot1          snapshot2          changed\n");
    for (unsigned off = 0; off < 0x200; off += 8) {
        uint64_t a = 0;
        uint64_t b = 0;
        memcpy(&a, g_state_snapshots[0].bytes + off, sizeof(a));
            memcpy(&b, g_state_snapshots[1].bytes + off, sizeof(b));
            if (a != b) {
                fprintf(stderr, "0x%03X   %016" PRIX64 "   %016" PRIX64 "   yes\n",
                        off, a, b);
                const IMPORT_POINTER_IDENTITY* a_identity =
                    find_import_pointer_identity(a);
                const IMPORT_POINTER_IDENTITY* b_identity =
                    find_import_pointer_identity(b);
                if (a_identity || b_identity)
                    fprintf(stderr, "          import_identity=%s%s%s%s\n",
                            a_identity ? a_identity->SymbolName : "",
                            a_identity && b_identity ? " -> " : "",
                            b_identity ? b_identity->SymbolName : "",
                            (a_identity || b_identity) ? "" : "none");
            }
    }
}

static void print_register_provenance(const MEM_WRITE_EVENT* writer);

static void print_import_pointer_uses(void) {
    fprintf(stderr, "\n=== KUSER SINGLE-STEP POINTS ===\n");
    for (unsigned i = 0; i < sizeof(g_kuser_step_points) / sizeof(g_kuser_step_points[0]); ++i) {
        const KUSER_STEP_POINT* point = &g_kuser_step_points[i];
        fprintf(stderr, "  image+0x%lX %s hits=%u last_guest_ea=0x%016" PRIX64 "\n",
                (unsigned long)point->offset, point->name, point->hits, point->last_ea);
    }

    fprintf(stderr, "\n=== IMPORT POINTER USES ===\n");
    enum { IDENTITY_HASH_SIZE = 2048 };
    uint64_t keys[IDENTITY_HASH_SIZE] = {0};
    int ids[IDENTITY_HASH_SIZE];
    unsigned mem_hits[IMPORT_AUDIT_MAX_IDENTITIES] = {0};
    unsigned reg_hits[IMPORT_AUDIT_MAX_IDENTITIES] = {0};
    unsigned branch_hits[IMPORT_AUDIT_MAX_IDENTITIES] = {0};
    MEM_WRITE_EVENT first_mem[IMPORT_AUDIT_MAX_IDENTITIES];
    REG_EVENT first_reg[IMPORT_AUDIT_MAX_IDENTITIES];
    uint8_t have_mem[IMPORT_AUDIT_MAX_IDENTITIES] = {0};
    uint8_t have_reg[IMPORT_AUDIT_MAX_IDENTITIES] = {0};
    for (int i = 0; i < g_identity_report.PointerIdentityCount; i++) {
        uint64_t key = g_identity_report.PointerIdentities[i].HostTarget;
        size_t slot = (size_t)((key >> 4) % IDENTITY_HASH_SIZE);
        while (keys[slot] != 0 && keys[slot] != key)
            slot = (slot + 1) % IDENTITY_HASH_SIZE;
        if (keys[slot] == 0) {
            keys[slot] = key;
            ids[slot] = i;
        }
    }
#define IDENTITY_ID(value) ({ \
        int _id = -1; uint64_t _key = (value); \
        if (_key) { size_t _slot = (size_t)((_key >> 4) % IDENTITY_HASH_SIZE); \
            for (size_t _n = 0; _n < IDENTITY_HASH_SIZE && keys[_slot]; _n++) { \
                if (keys[_slot] == _key) { _id = ids[_slot]; break; } \
                _slot = (_slot + 1) % IDENTITY_HASH_SIZE; \
            } \
        } _id; })
    uint64_t mem_count = g_mem_write_count < MEM_WRITE_RING_SIZE ? g_mem_write_count : MEM_WRITE_RING_SIZE;
    for (uint64_t n = 0; n < mem_count; n++) {
        uint64_t absolute = g_mem_write_count - mem_count + n;
        const MEM_WRITE_EVENT* event = &g_mem_writes[absolute % MEM_WRITE_RING_SIZE];
        int id = IDENTITY_ID(event->value);
        if (id >= 0) {
            mem_hits[id]++;
            if (!have_mem[id]) { first_mem[id] = *event; have_mem[id] = 1; }
        }
    }
    uint64_t reg_count = g_reg_event_count < REG_EVENT_RING_SIZE ? g_reg_event_count : REG_EVENT_RING_SIZE;
    for (uint64_t n = 0; n < reg_count; n++) {
        uint64_t absolute = g_reg_event_count - reg_count + n;
        const REG_EVENT* event = &g_reg_events[absolute % REG_EVENT_RING_SIZE];
        int id = IDENTITY_ID(event->new_value);
        if (id >= 0) {
            reg_hits[id]++;
            if (!have_reg[id]) { first_reg[id] = *event; have_reg[id] = 1; }
        }
        id = IDENTITY_ID(event->source_value);
        if (id >= 0) {
            reg_hits[id]++;
            if (!have_reg[id]) { first_reg[id] = *event; have_reg[id] = 1; }
        }
    }
    uint64_t branch_count = g_branch_count < BRANCH_RING_SIZE ? g_branch_count : BRANCH_RING_SIZE;
    for (uint64_t n = 0; n < branch_count; n++) {
        uint64_t absolute = g_branch_count - branch_count + n;
        const BRANCH_EVENT* branch = &g_branches[absolute % BRANCH_RING_SIZE];
        int id = IDENTITY_ID(branch->to);
        if (id >= 0) branch_hits[id]++;
    }
    for (int i = 0; i < g_identity_report.PointerIdentityCount; i++) {
        const IMPORT_POINTER_IDENTITY* item = &g_identity_report.PointerIdentities[i];
        if (mem_hits[i] || reg_hits[i] || branch_hits[i])
            fprintf(stderr, "%s!%s host=0x%lX memory=%u register=%u branch_target=%u\n",
                    item->DllName, item->SymbolName,
                    (unsigned long)item->HostTarget,
                    mem_hits[i], reg_hits[i], branch_hits[i]);
        if (have_mem[i])
            fprintf(stderr, "  first_memory_use=rip=image+0x%lX ea=0x%lX width=%u sequence=%" PRIu64 "\n",
                    (unsigned long)(first_mem[i].rip - g_image_base),
                    (unsigned long)first_mem[i].ea, first_mem[i].width,
                    first_mem[i].sequence);
        if (have_reg[i])
            fprintf(stderr, "  first_register_use=rip=image+0x%lX reg=%s new=0x%016" PRIX64 " source=0x%016" PRIX64 "\n",
                    (unsigned long)(first_reg[i].rip - g_image_base),
                    first_reg[i].reg >= 0 && first_reg[i].reg < 16 ? g_reg_names[first_reg[i].reg] : "?",
                    first_reg[i].new_value, first_reg[i].source_value);
    }
#undef IDENTITY_ID
}

static void print_iat_access_report(void) {
    unsigned total = 0, unique = 0;
    for (int i = 0; i < g_identity_report.PointerIdentityCount; i++) {
        if (g_iat_access[i].total_count) {
            unique++;
            total += g_iat_access[i].total_count;
        }
    }
    fprintf(stderr, "\n=== GUEST IAT ACCESS REPORT ===\n");
    fprintf(stderr, "iat_reads_total=%u unique_slots=%u\n", total, unique);
    for (int i = 0; i < g_identity_report.PointerIdentityCount; i++) {
        const IAT_ACCESS_COUNTER* counter = &g_iat_access[i];
        if (!counter->total_count) continue;
        const IMPORT_POINTER_IDENTITY* item = &g_identity_report.PointerIdentities[i];
        fprintf(stderr, "%s!%s rva=0x%lX total=%u call=%u jmp=%u mov=%u compare=%u other=%u\n",
                item->DllName, item->SymbolName,
                (unsigned long)item->IatRva, counter->total_count,
                counter->call_count, counter->jmp_count, counter->mov_count,
                counter->compare_count, counter->other_count);
    }
}

static void print_candidate_value_report(void) {
    fprintf(stderr, "candidate_values=%u\n", g_candidate_value_count);
    for (unsigned i = 0; i < g_candidate_value_count; ++i)
        fprintf(stderr, "candidate_value[%u]=0x%016" PRIX64 "\n",
                i + 1, g_candidate_values[i]);
    if (g_second_state_writer_found) {
        fprintf(stderr, "second_state_writer=rip=image+0x%lX ea=0x%016lX "
                        "value=0x%016" PRIX64 " step_sequence=%" PRIu64 "\n",
                (unsigned long)(g_second_state_writer.rip - g_image_base),
                (unsigned long)g_second_state_writer.ea,
                g_second_state_writer.value,
                g_second_state_writer.sequence);
        fprintf(stderr, "  width=%u source=%s", g_second_state_writer.width,
                source_kind_name(g_second_state_writer.source_kind));
        if (g_second_state_writer.source_reg >= 0)
            fprintf(stderr, "(%s)", g_reg_names[g_second_state_writer.source_reg]);
        fprintf(stderr, " bytes=");
        print_bytes(g_second_state_writer.bytes);
        fprintf(stderr, "\n");
        print_register_provenance(&g_second_state_writer);
        const REG_EVENT* last_rax = find_previous_reg_event_any(
            0, g_second_state_writer.sequence);
        if (last_rax) {
            fprintf(stderr,
                    "last_RAX_write=image+0x%lX "
                    "0x%016" PRIX64 "->0x%016" PRIX64
                    " source=%s bytes=",
                    (unsigned long)(last_rax->rip - g_image_base),
                    last_rax->old_value, last_rax->new_value,
                    source_kind_name(last_rax->source_kind));
            print_bytes(last_rax->bytes);
            fprintf(stderr, "\n");
        }
        fprintf(stderr, "rax_window=%u\n", g_rax_trace_count);
        if (g_rax_trace_count != 0) {
            const RAX_TRACE_EVENT* first = &g_rax_trace[0];
            const RAX_TRACE_EVENT* last = &g_rax_trace[g_rax_trace_count - 1];
            fprintf(stderr, "  first=image+0x%lX RAX=0x%016" PRIX64 "\n",
                    (unsigned long)(first->rip - g_image_base), first->rax);
            fprintf(stderr, "  last=image+0x%lX RAX=0x%016" PRIX64 "\n",
                    (unsigned long)(last->rip - g_image_base), last->rax);
        }
    } else {
        fprintf(stderr, "second_state_writer=NOT_FOUND\n");
    }

    if (g_predicate_writer_found) {
        const MEM_WRITE_EVENT* writer = &g_predicate_writer;
        fprintf(stderr, "predicate_writes=%u\n", g_predicate_writer_count);
        unsigned listed = g_predicate_writer_count;
        if (listed > sizeof(g_predicate_writers) / sizeof(g_predicate_writers[0]))
            listed = sizeof(g_predicate_writers) / sizeof(g_predicate_writers[0]);
        for (unsigned i = 0; i < listed; ++i) {
            const MEM_WRITE_EVENT* item = &g_predicate_writers[i];
            fprintf(stderr, "  predicate_write[%u]=image+0x%lX value=0x%016" PRIX64
                            " source=%s",
                    i, (unsigned long)(item->rip - g_image_base), item->value,
                    source_kind_name(item->source_kind));
            if (item->source_reg >= 0)
                fprintf(stderr, "(%s)", g_reg_names[item->source_reg]);
            fprintf(stderr, "\n");
        }
        fprintf(stderr, "predicate_first_writer=image+0x%lX ea=0x%016lX "
                        "value=0x%016" PRIX64 " width=%u source=%s",
                (unsigned long)(writer->rip - g_image_base),
                (unsigned long)writer->ea, writer->value, writer->width,
                source_kind_name(writer->source_kind));
        if (writer->source_reg >= 0)
            fprintf(stderr, "(%s)", g_reg_names[writer->source_reg]);
        fprintf(stderr, "\n");
        fprintf(stderr, "  pre: RSP=0x%016" PRIX64 " RAX=0x%016" PRIX64
                        " RCX=0x%016" PRIX64 " RDX=0x%016" PRIX64
                        " R8=0x%016" PRIX64 " R9=0x%016" PRIX64 "\n",
                writer->pre.gpr[4], writer->pre.gpr[0], writer->pre.gpr[1],
                writer->pre.gpr[2], writer->pre.gpr[8], writer->pre.gpr[9]);
        writer = &g_predicate_last_writer;
        fprintf(stderr, "predicate_last_writer=image+0x%lX ea=0x%016lX "
                        "value=0x%016" PRIX64 " width=%u source=%s",
                (unsigned long)(writer->rip - g_image_base),
                (unsigned long)writer->ea, writer->value, writer->width,
                source_kind_name(writer->source_kind));
        if (writer->source_reg >= 0)
            fprintf(stderr, "(%s)", g_reg_names[writer->source_reg]);
        fprintf(stderr, "\n");
    } else {
        fprintf(stderr, "predicate_writer=NOT_FOUND\n");
    }
}

static void print_report(NTSTATUS status, int crashed) {
    LwkAddressSpaceMetrics address_metrics;
    lwk_address_space_metrics(&address_metrics);
    fprintf(stderr, "\n=== CLEAN D449 LAST-WRITER REPORT ===\n");
    fprintf(stderr, "image_base=0x%lX\n", (unsigned long)g_image_base);
    fprintf(stderr, "import_pointer_identities=%d\n",
            g_identity_report.PointerIdentityCount);
    for (int i = 0; i < g_identity_report.PointerIdentityCount; i++) {
        const IMPORT_POINTER_IDENTITY* item = &g_identity_report.PointerIdentities[i];
        fprintf(stderr, "  import_pointer=%s!%s iat_rva=0x%lX host=0x%lX\n",
                item->DllName, item->SymbolName,
                (unsigned long)item->IatRva, (unsigned long)item->HostTarget);
    }
    fprintf(stderr, "trace_start=0x%lX\n", (unsigned long)g_trace_start_address);
    fprintf(stderr, "candidate_read=image+0x%lX\n", (unsigned long)CANDIDATE_READ_RVA);
    fprintf(stderr, "driver_status=0x%08X (%s)\n",
            (uint32_t)status, ntstatus_to_string((uint32_t)status));
    fprintf(stderr, "crashed=%d trace_active=%d trace_done=%d trace_lost=%d "
                    "steps_captured=%" PRIu64 "\n",
            crashed, (int)g_trace_active, (int)g_trace_done, (int)g_trace_lost,
            g_p33_step);
    fprintf(stderr, "events: writes=%" PRIu64 " reg_changes=%" PRIu64
                     " branches=%" PRIu64 " zf_writes=%" PRIu64
                     " cmov_gates=%u\n",
            g_mem_write_count, g_reg_event_count, g_branch_count,
            g_zf_write_count, g_gate_count);
    fprintf(stderr, "return_address: pushed=%" PRIu64 " read=%" PRIu64
                    " data_reads=%" PRIu64 " data_guest=%" PRIu64
                    " data_host=%" PRIu64
                    " compared=unknown arithmetic=unknown escaped=unknown\n",
            g_return_addr_pushed, g_return_addr_read,
            g_return_addr_data_reads, g_return_addr_data_guest,
            g_return_addr_data_host);
    fprintf(stderr, "image_execution: guest_alias_rips=%" PRIu64
                     " host_backing_rips=%" PRIu64
                     " host_image_pointer_leaks=%" PRIu64
                     " host_object_pointer_leaks=%" PRIu64
                     " host_buffer_pointer_leaks=%" PRIu64
                     " host_backing_leaks_total=%" PRIu64
                     " target_host_backing_leaks=%" PRIu64 "\n",
            g_executed_guest_image_rips, g_executed_host_image_rips,
            g_host_image_pointer_leaks, g_host_object_pointer_leaks,
            g_host_buffer_pointer_leaks, g_host_backing_leaks_total,
            g_target_host_backing_leaks);
    fprintf(stderr, "entry_pointer_provenance: driver_object=%d@0x%016" PRIXPTR
                    " registry_path=%d@0x%016" PRIXPTR
                    " registry_buffer=%d@0x%016" PRIXPTR "\n",
            g_driver_object_observed, g_driver_object_first_rip,
            g_registry_path_observed, g_registry_path_first_rip,
            g_registry_buffer_observed, g_registry_buffer_first_rip);
    fprintf(stderr, "entry_object_accesses: driver_object=%" PRIu64
                    "@0x%016" PRIXPTR " registry_path=%" PRIu64
                    "@0x%016" PRIXPTR "\n",
            g_driver_object_accesses, g_driver_object_first_access_rip,
            g_registry_path_accesses, g_registry_path_first_access_rip);
    fprintf(stderr, "entry_pointer_observations=%d host_entry_backing_leaks=%" PRIu64
                    "\n",
            g_driver_object_observed + g_registry_path_observed +
            g_registry_buffer_observed,
            g_host_object_pointer_leaks + g_host_buffer_pointer_leaks);
    fprintf(stderr, "single_step_memory: reads=%" PRIu64 " writes=%" PRIu64
                    " external_reads=%" PRIu64 " external_writes=%" PRIu64
                    "\n",
            g_single_step_memory_reads, g_single_step_memory_writes,
            g_single_step_external_reads, g_single_step_external_writes);
    fprintf(stderr, "strict_unsupported_faults: seen=%" PRIu64
                    " fail_closed=%" PRIu64 "\n",
            g_unsupported_faults_seen, g_unsupported_faults_fail_closed);
    fprintf(stderr, "guest_faults: read=%" PRIu64 " write=%" PRIu64
                    " exec=%" PRIu64 " unknown_access=%" PRIu64 "\n",
            g_guest_read_faults, g_guest_write_faults,
            g_guest_exec_faults, g_guest_unknown_faults);
    fprintf(stderr, "forced_zero_predicates=%u\n", g_forced_zero_predicate_count);
    fprintf(stderr,
            "address_space: regions=%" PRIu64 " reads=%" PRIu64
            " writes=%" PRIu64 " execs=%" PRIu64
            " raw_reads=%" PRIu64 " raw_writes=%" PRIu64
            " raw_execs=%" PRIu64 " read_faults=%" PRIu64
            " write_faults=%" PRIu64 " exec_faults=%" PRIu64
            " modeled_dispatches=%" PRIu64 " invalid_execs=%" PRIu64 "\n",
            address_metrics.regions_registered,
            address_metrics.guest_to_host_reads,
            address_metrics.guest_to_host_writes,
            address_metrics.guest_to_host_execs,
            address_metrics.raw_fallback_reads,
            address_metrics.raw_fallback_writes,
            address_metrics.raw_fallback_execs,
            address_metrics.guest_read_faults,
            address_metrics.guest_write_faults,
             address_metrics.guest_exec_faults,
             address_metrics.modeled_code_dispatches,
             address_metrics.invalid_guest_execs);
    fprintf(stderr, "legacy_register_rewrite_fallbacks=%" PRIu64 "\n",
            address_metrics.legacy_register_rewrite_fallbacks);
    const LwkGuestPointerEvent* pointer_events = NULL;
    size_t pointer_event_count = lwk_address_space_pointer_events(&pointer_events);
    fprintf(stderr, "guest_pointer_events=%zu\n", pointer_event_count);
    for (size_t i = 0; i < pointer_event_count; ++i) {
        const LwkGuestPointerEvent* event = &pointer_events[i];
        fprintf(stderr, "  guest_pointer producer=%s guest=0x%016" PRIX64
                        " host=%p first_use=%d access=0x%X\n",
                event->producer, event->guest_address, event->host_address,
                event->has_first_use, event->access_kind);
    }
    const LwkGuestPointerLifecycle* lifecycles = NULL;
    size_t lifecycle_count = lwk_address_space_pointer_lifecycles(&lifecycles);
    fprintf(stderr, "guest_pointer_lifecycles=%zu\n", lifecycle_count);
    for (size_t i = 0; i < lifecycle_count; ++i) {
        const LwkGuestPointerLifecycle* lifecycle = &lifecycles[i];
        fprintf(stderr, "  lifecycle producer=%s state=%d escape_rip=0x%016" PRIX64
                        " destination=%s\n",
                lifecycle->event.producer, lifecycle->state,
                lifecycle->escape_rip, lifecycle->escape_destination);
    }
    if (g_trace_raw) {
        fprintf(stderr, "raw_trace_count=%u\n", g_raw_step_count);
        for (unsigned i = 0; i < g_raw_step_count; ++i) {
            const GPR_SNAPSHOT* s = &g_raw_steps[i];
            fprintf(stderr,
                    "RAW step=%u rip=0x%016" PRIX64 " rsp=0x%016" PRIX64
                    " rax=0x%016" PRIX64 " rcx=0x%016" PRIX64
                    " rdx=0x%016" PRIX64 " r8=0x%016" PRIX64
                    " r9=0x%016" PRIX64 " r14=0x%016" PRIX64
                    " r15=0x%016" PRIX64
                    " rflags=0x%016" PRIX64 "\n",
                    i + 1, (uint64_t)s->rip, s->gpr[4], s->gpr[0],
                    s->gpr[1], s->gpr[2], s->gpr[8], s->gpr[9],
                    s->gpr[14], s->gpr[15], s->rflags);
        }
        fprintf(stderr, "raw_predicate_count=%u\n", g_raw_predicate_count);
        for (unsigned i = 0; i < g_raw_predicate_count; ++i) {
            const GPR_SNAPSHOT* s = &g_raw_predicates[i];
            fprintf(stderr,
                    "RAW_PRED step=%u rip=0x%016" PRIX64
                    " rax=0x%016" PRIX64 " rcx=0x%016" PRIX64
                    " rdx=0x%016" PRIX64 " rsi=0x%016" PRIX64
                    " rdi=0x%016" PRIX64 " r8=0x%016" PRIX64
                    " r13=0x%016" PRIX64 " r15=0x%016" PRIX64
                    " rflags=0x%016" PRIX64 "\n",
                    i + 1, (uint64_t)s->rip, s->gpr[0], s->gpr[1],
                    s->gpr[2], s->gpr[6], s->gpr[7], s->gpr[8],
                    s->gpr[13], s->gpr[15], s->rflags);
            fprintf(stderr, "RAW_PRED_SLOTS step=%u rsp30=%02X rsp18=%02X rsp10=%02X "
                            "rsp1c8=%02X rspA0=%02X rsp170=%02X rspC8=%02X\n",
                    i + 1, g_raw_predicate_slots[i][0], g_raw_predicate_slots[i][1],
                    g_raw_predicate_slots[i][2], g_raw_predicate_slots[i][3],
                    g_raw_predicate_slots[i][4], g_raw_predicate_slots[i][5],
                    g_raw_predicate_slots[i][6]);
        }
        fprintf(stderr, "raw_after_predicate_count=%u\n", g_raw_after_predicate_count);
        for (unsigned i = 0; i < g_raw_after_predicate_count; ++i) {
            const GPR_SNAPSHOT* s = &g_raw_after_predicates[i];
            fprintf(stderr,
                    "RAW_POST step=%u rip=0x%016" PRIX64
                    " rsp=0x%016" PRIX64 " rax=0x%016" PRIX64
                    " rdx=0x%016" PRIX64
                    " r8=0x%016" PRIX64 " r11=0x%016" PRIX64
                    " rflags=0x%016" PRIX64 "\n",
                    i + 1, (uint64_t)s->rip, s->gpr[4], s->gpr[0], s->gpr[2],
                    s->gpr[8], s->gpr[11], s->rflags);
            fprintf(stderr, "RAW_POST_SLOTS step=%u rsp30=%02X rsp18=%02X rsp10=%02X "
                            "rsp1c8=%02X rspA0=%02X rsp170=%02X rspC8=%02X\n",
                    i + 1, g_raw_after_predicate_slots[i][0],
                    g_raw_after_predicate_slots[i][1], g_raw_after_predicate_slots[i][2],
                    g_raw_after_predicate_slots[i][3], g_raw_after_predicate_slots[i][4],
                    g_raw_after_predicate_slots[i][5], g_raw_after_predicate_slots[i][6]);
        }
    }

    print_gate_report();

    if (crashed) {
        fprintf(stderr,
                "crash: signal=%d rip=0x%016" PRIX64
                " fault=0x%016lX rsp=0x%016" PRIX64 "\n",
                g_crash.signal_number,
                g_crash.regs.rip,
                (unsigned long)g_crash.fault_address,
                g_crash.regs.gpr[4]);
    }

    if (!g_candidate.captured) {
        fprintf(stderr,
                "candidate: NOT CAPTURED. The run did not reach the read, or TF "
                "was lost before the fallback breakpoint.\n");
        return;
    }

    fprintf(stderr, "\n=== CANDIDATE READ ===\n");
    fprintf(stderr, "rip=image+0x%lX\n",
            (unsigned long)(g_candidate.read_rip - g_image_base));
    fprintf(stderr, "ea=0x%016lX\n", (unsigned long)g_candidate.ea);
    fprintf(stderr, "value=0x%016" PRIX64 " low32=0x%08X%s\n",
            g_candidate.value,
            (uint32_t)g_candidate.value,
            (uint32_t)g_candidate.value == EXPECTED_STATUS_LOW32
                ? "  <-- D4494E49" : "");
    fprintf(stderr,
            "regs: RAX=0x%016" PRIX64 " RSP=0x%016" PRIX64
            " RDX=0x%016" PRIX64 " R8=0x%016" PRIX64 "\n",
            g_candidate.regs.gpr[0], g_candidate.regs.gpr[4],
            g_candidate.regs.gpr[2], g_candidate.regs.gpr[8]);

    if (!g_candidate.writer_found) {
        fprintf(stderr,
                "\nlast_writer: NOT FOUND inside the traced window. "
                "Move TRACE_START_RVA earlier.\n");
        return;
    }

    const MEM_WRITE_EVENT* writer = &g_candidate.writer;
    fprintf(stderr, "\n=== LAST OVERLAPPING WRITE ===\n");
    fprintf(stderr, "rip=image+0x%lX\n",
            (unsigned long)(writer->rip - g_image_base));
    fprintf(stderr, "ea=0x%016lX width=%u value=0x%016" PRIX64 "%s\n",
            (unsigned long)writer->ea,
            writer->width,
            writer->value,
            (uint32_t)writer->value == EXPECTED_STATUS_LOW32
                ? "  <-- D4494E49" : "");
    fprintf(stderr, "source=%s",
            source_kind_name(writer->source_kind));
    if (writer->source_reg >= 0)
        fprintf(stderr, "(%s)", g_reg_names[writer->source_reg]);
    fprintf(stderr, "\nbytes=");
    print_bytes(writer->bytes);
    fprintf(stderr, "\n");
    fprintf(stderr,
            "pre_regs: RAX=0x%016" PRIX64 " RBX=0x%016" PRIX64
            " RCX=0x%016" PRIX64 " RDX=0x%016" PRIX64 "\n",
            writer->pre.gpr[0], writer->pre.gpr[3],
            writer->pre.gpr[1], writer->pre.gpr[2]);
    fprintf(stderr,
            "          R8 =0x%016" PRIX64 " R9 =0x%016" PRIX64
            " R10=0x%016" PRIX64 " R11=0x%016" PRIX64 "\n",
            writer->pre.gpr[8], writer->pre.gpr[9],
            writer->pre.gpr[10], writer->pre.gpr[11]);

    print_register_provenance(writer);
    print_recent_branches(writer->sequence);
}

/* ------------------------------------------------------------------------- */
/* Main                                                                      */
/* ------------------------------------------------------------------------- */

static int print_environment_milestones(void) {
    int gs18_ok = g_env_milestones.gs18 &&
                  g_env_milestones.gs18_branch_seen &&
                  g_env_milestones.gs18_value == g_gs_kpcr_guest;
    int gs28_ok = g_env_milestones.gs28 &&
                  g_env_milestones.gs28_value == g_gs_lock_array_guest;
    int lock_ok = g_env_milestones.lockarray6 &&
                  g_env_milestones.lockarray6_value == g_gs_nonpaged_lock_guest;
    int rtlpc_ok = g_env_milestones.rtlpc_calls > 0 &&
                   g_env_milestones.rtlpc_returned &&
                   g_env_milestones.rtlpc_pc == UINT64_C(0xFFFFF80010100008) &&
                   g_env_milestones.rtlpc_result == UINT64_C(0xFFFFF80010000000);
    int pe_ok = g_env_milestones.nt_mz && g_env_milestones.nt_e_lfanew &&
                g_env_milestones.nt_pe && g_env_milestones.nt_optional_magic == 0x20B;
    int state_ok = g_env_milestones.nt_state_write_1 &&
                   g_env_milestones.nt_state_write_2;
    int d449_ok = ((uint32_t)g_driver_status == EXPECTED_STATUS_LOW32);
    int all = gs18_ok && gs28_ok && lock_ok && rtlpc_ok && pe_ok && state_ok;
    fprintf(stderr, "[ENV_MILESTONE] GS18 reached=%s value=0x%016" PRIX64
                    " expected=0x%016" PRIX64 " read=%s gate=%s"
                    " branch=%s taken=%s\n",
            gs18_ok ? "YES" : "NO", g_env_milestones.gs18_value,
            (uint64_t)g_gs_kpcr_guest, g_env_milestones.gs18 ? "YES" : "NO",
            g_env_milestones.gs18_gate ? "YES" : "NO",
            g_env_milestones.gs18_branch_seen ? "YES" : "NO",
            g_env_milestones.gs18_branch_taken ? "YES" : "NO");
    fprintf(stderr, "[ENV_MILESTONE] GS28 reached=%s value=0x%016" PRIX64
                    " expected=0x%016" PRIX64 "\n", gs28_ok ? "YES" : "NO",
            g_env_milestones.gs28_value, g_gs_lock_array_guest);
    fprintf(stderr, "[ENV_MILESTONE] LOCKARRAY6 reached=%s value=0x%016" PRIX64
                    " expected=0x%016" PRIX64 "\n", lock_ok ? "YES" : "NO",
            g_env_milestones.lockarray6_value, g_gs_nonpaged_lock_guest);
    fprintf(stderr, "[ENV_MILESTONE] RTL_PC_TO_FILE_HEADER reached=%s calls=%" PRIu64
                    " returned=%s PcValue=0x%016" PRIX64
                    " result=0x%016" PRIX64 "\n",
            rtlpc_ok ? "YES" : "NO", g_env_milestones.rtlpc_calls,
            g_env_milestones.rtlpc_returned ? "YES" : "NO",
            g_env_milestones.rtlpc_pc, g_env_milestones.rtlpc_result);
    fprintf(stderr, "[ENV_MILESTONE] NT_PE reached=%s MZ=%s e_lfanew=%s"
                    "(0x%08" PRIX32 ") PE=%s(0x%08" PRIX32 ") OptionalMagic=0x%04X\n",
            pe_ok ? "YES" : "NO", g_env_milestones.nt_mz ? "YES" : "NO",
            g_env_milestones.nt_e_lfanew ? "YES" : "NO",
            g_env_milestones.nt_e_lfanew_value, g_env_milestones.nt_pe ? "YES" : "NO",
            g_env_milestones.nt_pe_value, g_env_milestones.nt_optional_magic);
    fprintf(stderr, "[ENV_MILESTONE] NT_STATE_WRITES reached=%s write1=%s"
                    "(0x%016" PRIX64 ") write2=%s(0x%016" PRIX64 ")\n",
            state_ok ? "YES" : "NO", g_env_milestones.nt_state_write_1 ? "YES" : "NO",
            g_env_milestones.nt_state_value_1,
            g_env_milestones.nt_state_write_2 ? "YES" : "NO",
            g_env_milestones.nt_state_value_2);
    fprintf(stderr, "[ENV_MILESTONE] D449 reached=%s value=0x%08X\n",
            d449_ok ? "YES" : "NO", (uint32_t)g_driver_status);
    fprintf(stderr, "environment_milestones=%s strict=YES\n",
            all ? "PASS" : "FAIL");
    return all ? 0 : 4;
}

int main(void) {
    int exit_code = 1;
    int crashed = 0;
    NTSTATUS status = STATUS_ACCESS_VIOLATION;
    PE_IMAGE image;
    PE_IMAGE kernel_image;
    memset(&image, 0, sizeof(image));
    memset(&kernel_image, 0, sizeof(kernel_image));

    struct sigaction old_segv;
    struct sigaction old_trap;
    if (install_signal_handlers(&old_segv, &old_trap) != 0) {
        fprintf(stderr, "failed to install signal handlers\n");
        return 1;
    }

    log_set_level(LOG_LEVEL_INFO);
    fprintf(stderr, "=== Clean D449 last-writer harness ===\n");
    fprintf(stderr, "target=%s\n", TARGET_DRIVER_PATH);
    fprintf(stderr, "manual semantic patches=0\n");
    fprintf(stderr, "absolute-reference scanners=0\n");
    fprintf(stderr, "KUSER byte rewriting=0\n");
    fprintf(stderr, "runs=1 clean_driver_stack=1\n");
    const char* trace_from_entry_env = getenv("LWK_TRACE_FROM_ENTRY");
    const char* trace_max_steps_env = getenv("LWK_TRACE_MAX_STEPS");
    const char* trace_entry_offset_env = getenv("LWK_TRACE_ENTRY_OFFSET");
    const char* trace_raw_env = getenv("LWK_TRACE_RAW");
    const char* force_predicates_env = getenv("LWK_FORCE_ZERO_PREDICATES");
    const char* force_one_predicates_env = getenv("LWK_FORCE_ONE_PREDICATES");
    const char* mut_sgm_r8_env = getenv("LWK_MUT_SGM_R8");
    const char* mut_sgm_rax_env = getenv("LWK_MUT_SGM_RAX");
    const char* mut_sgm_occurrence_env = getenv("LWK_MUT_SGM_OCCURRENCE");
    const char* mut_sgm1_r8_env = getenv("LWK_MUT_SGM1_R8");
    const char* mut_sgm1_rax_env = getenv("LWK_MUT_SGM1_RAX");
    const char* mut_sgm2_r8_env = getenv("LWK_MUT_SGM2_R8");
    const char* mut_sgm2_rax_env = getenv("LWK_MUT_SGM2_RAX");
    const char* jump_log_path = getenv("LWK_JUMP_LOG");
    int trace_from_entry = trace_from_entry_env && trace_from_entry_env[0] != '\0';
    g_trace_raw = trace_raw_env && trace_raw_env[0] != '\0';
    g_force_zero_predicates = force_predicates_env && force_predicates_env[0] != '\0';
    g_force_one_predicates = force_one_predicates_env && force_one_predicates_env[0] != '\0';
    if (mut_sgm_r8_env && *mut_sgm_r8_env) {
        g_mut_sgm_r8 = strtoull(mut_sgm_r8_env, NULL, 0);
        g_mut_sgm_r8_enabled = 1;
    }
    if (mut_sgm_rax_env && *mut_sgm_rax_env) {
        g_mut_sgm_rax = strtoull(mut_sgm_rax_env, NULL, 0);
        g_mut_sgm_rax_enabled = 1;
    }
    if (mut_sgm_occurrence_env && *mut_sgm_occurrence_env) {
        unsigned long occurrence = strtoul(mut_sgm_occurrence_env, NULL, 0);
        if (occurrence != 0) g_mut_sgm_target_occurrence = (unsigned)occurrence;
    }
    if (mut_sgm1_r8_env && *mut_sgm1_r8_env) {
        g_mut_sgm1_r8 = strtoull(mut_sgm1_r8_env, NULL, 0);
        g_mut_sgm1_r8_enabled = 1;
    }
    if (mut_sgm1_rax_env && *mut_sgm1_rax_env) {
        g_mut_sgm1_rax = strtoull(mut_sgm1_rax_env, NULL, 0);
        g_mut_sgm1_rax_enabled = 1;
    }
    if (mut_sgm2_r8_env && *mut_sgm2_r8_env) {
        g_mut_sgm2_r8 = strtoull(mut_sgm2_r8_env, NULL, 0);
        g_mut_sgm2_r8_enabled = 1;
    }
    if (mut_sgm2_rax_env && *mut_sgm2_rax_env) {
        g_mut_sgm2_rax = strtoull(mut_sgm2_rax_env, NULL, 0);
        g_mut_sgm2_rax_enabled = 1;
    }
    uint64_t trace_entry_offset = 0;
    if (trace_max_steps_env && trace_max_steps_env[0] != '\0')
        g_trace_max_steps = strtoull(trace_max_steps_env, NULL, 0);
    if (trace_entry_offset_env && trace_entry_offset_env[0] != '\0')
        trace_entry_offset = strtoull(trace_entry_offset_env, NULL, 0);
    if (jump_log_path && jump_log_path[0]) {
        g_jump_log = fopen(jump_log_path, "w");
        if (!g_jump_log) fprintf(stderr, "failed to open jump log %s: %s\n",
                                 jump_log_path, strerror(errno));
        else setvbuf(g_jump_log, NULL, _IOFBF, 1 << 20);
    }
    fprintf(stderr, "trace_from_entry=%d trace_entry_offset=%" PRIu64
                    " trace_max_steps=%" PRIu64 " trace_raw=%d force_zero_predicates=%d force_one_predicates=%d\n",
            trace_from_entry, trace_entry_offset, g_trace_max_steps, g_trace_raw,
            g_force_zero_predicates, g_force_one_predicates);
    fprintf(stderr, "sgm_mutation_r8=%d sgm_mutation_rax=%d occurrence=%u "
                    "sgm1_r8=%d sgm1_rax=%d sgm2_r8=%d sgm2_rax=%d\n",
            g_mut_sgm_r8_enabled, g_mut_sgm_rax_enabled,
            g_mut_sgm_target_occurrence, g_mut_sgm1_r8_enabled,
            g_mut_sgm1_rax_enabled, g_mut_sgm2_r8_enabled,
            g_mut_sgm2_rax_enabled);
    g_invert_zf_at_gate = getenv("LWK_INVERT_ZF_AT_CMOV") != NULL;
    fprintf(stderr, "invert_zf_at_cmov=%d\n", g_invert_zf_at_gate);
    g_mut_route_r15_bit54 = getenv("LWK_MUT_ROUTE_R15_BIT54") != NULL;
    fprintf(stderr, "mut_route_r15_bit54=%d\n", g_mut_route_r15_bit54);

    image = pe_load(TARGET_DRIVER_PATH);
    if (!image.base_address) {
        fprintf(stderr, "pe_load failed\n");
        goto cleanup;
    }

    if (!image.fixed_base && pe_apply_relocations(&image) != 0) {
        fprintf(stderr, "pe_apply_relocations failed\n");
        goto cleanup;
    }

    PE_IMPORT_AUDIT_REPORT audit;
    memset(&audit, 0, sizeof(audit));
    if (pe_resolve_imports_ex(&image, &audit, 0) != 0) {
        fprintf(stderr, "pe_resolve_imports_ex failed\n");
        import_audit_print(&audit);
        goto cleanup;
    }
    g_identity_report = audit;

    g_host_image_base = (uintptr_t)image.base_address;
    g_image_base = (uintptr_t)image.executable_base;
    g_image_end = g_image_base + image.image_size;
    const char* nt_path = getenv("LWK_NTOSKRNL_PATH");
    if (nt_path && *nt_path) {
        kernel_image = pe_load_at_guest_base(nt_path, g_nt_kernel_guest_base);
        if (!kernel_image.base_address) {
            fprintf(stderr, "[NT_KERNEL_PE] failed path=%s\n", nt_path);
        } else {
            fprintf(stderr, "[NT_KERNEL_PE] source=%s guest=0x%016" PRIX64
                            " host=%p SizeOfImage=0x%zX\n",
                    nt_path, kernel_image.guest_base,
                    kernel_image.host_backing, kernel_image.image_size);
        }
    } else {
        fprintf(stderr, "[NT_KERNEL_PE] unavailable; set LWK_NTOSKRNL_PATH\n");
    }
    lwk_guest_module_registry_reset();
    int mock_kernel = register_mock_nt_kernel();
    if (!mock_kernel && !kernel_image.base_address)
        (void)lwk_guest_module_register("ntoskrnl.exe",
                                        g_nt_kernel_guest_base,
                                        UINT64_C(0x00200000));
    else if (kernel_image.base_address)
        (void)lwk_guest_module_register("ntoskrnl.exe",
                                        g_nt_kernel_guest_base,
                                        kernel_image.image_size);
    (void)lwk_guest_module_register("vgk.sys", image.guest_base,
                                    image.image_size);
    uint64_t arena_lookup = lwk_guest_module_find_base(
        UINT64_C(0xFFFFF80000003008));
    uint64_t data_lookup = lwk_guest_module_find_base(
        g_nt_kernel_data_guest + 8);
    fprintf(stderr, "[GUEST_MODULE_LOOKUP] kipcr_arena=0x%016" PRIX64
                    " nt_data=0x%016" PRIX64 "\n",
            arena_lookup, data_lookup);
    if (arena_lookup != 0 || data_lookup != g_nt_kernel_guest_base) {
        fprintf(stderr, "guest module provenance probe failed\n");
        goto cleanup;
    }
    if (kernel_image.base_address || g_nt_mock_backing) {
        guest_ptr_result_t probe;
        const uint16_t* mz = (const uint16_t*)guest_ptr_read(
            g_nt_kernel_guest_base, sizeof(uint16_t), &probe);
        const uint32_t* e_lfanew = (const uint32_t*)guest_ptr_read(
            g_nt_kernel_guest_base + 0x3C, sizeof(uint32_t), &probe);
        uint32_t pe_sig = 0;
        uint16_t optional_magic = 0;
        if (e_lfanew) {
            const uint32_t* sig = (const uint32_t*)guest_ptr_read(
                g_nt_kernel_guest_base + *e_lfanew, sizeof(uint32_t), &probe);
            const uint16_t* magic = (const uint16_t*)guest_ptr_read(
                g_nt_kernel_guest_base + *e_lfanew + 24,
                sizeof(uint16_t), &probe);
            pe_sig = sig ? *sig : 0;
            optional_magic = magic ? *magic : 0;
        }
        fprintf(stderr, "[NT_KERNEL_PE_PROBE] MZ=0x%04X e_lfanew=0x%X"
                        " PE=0x%08X OptionalMagic=0x%X exact=%d\n",
                mz ? *mz : 0, e_lfanew ? *e_lfanew : 0, pe_sig,
                optional_magic, probe.exact);
    }
    fprintf(stderr, "[GUEST_MODULES] arena_module_base=none"
                    " import_base=0x%016" PRIX64
                    " vgk_base=0x%016" PRIX64 " vgk_size=0x%zX\n",
            g_nt_kernel_guest_base,
            image.guest_base, image.image_size);
    fprintf(stderr, "[IMAGE_BASES] guest_base=0x%016" PRIX64
                    " host_base=0x%016" PRIXPTR " divergent=%d\n",
            image.guest_base, g_host_image_base,
            image.guest_base != (uint64_t)g_host_image_base);
    fprintf(stderr, "[IMAGE_EXECUTION_BASE] executable=%p entry=%p alias=%d\n",
            image.executable_base, image.entry_point, image.executable_alias);
    fprintf(stderr, "[IMAGE_RELOCATION_IDENTITY] guest=0x%016" PRIX64
                    " preferred=0x%016" PRIX64 " delta=%" PRId64 "\n",
            image.guest_base, image.preferred_base,
            (int64_t)(image.guest_base - image.preferred_base));
    rktrace_open(&image);
    print_import_seed_snapshot(&image);

    if (TRACE_START_RVA >= image.image_size ||
        CANDIDATE_READ_RVA >= image.image_size) {
        fprintf(stderr, "trace RVA is outside this image\n");
        goto cleanup;
    }

    DRIVER_OBJECT driver;
    memset(&driver, 0, sizeof(driver));
    dispatch_initialize(&driver);
    driver.DriverStart = image.base_address;
    driver.DriverSize = (ULONG)image.image_size;

    static wchar_t registry_buffer[] =
        L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\TargetDriver";
    UNICODE_STRING registry_path = {
        .Length = sizeof(registry_buffer) - sizeof(wchar_t),
        .MaximumLength = sizeof(registry_buffer),
        .Buffer = registry_buffer
    };
    DRIVER_OBJECT* entry_driver = &driver;
    UNICODE_STRING* entry_registry = &registry_path;

    runtime_trap_reset();
    lwk_object_manager_init();
    ptr_classify_init(g_image_base, g_image_end,
                      0x700000000000ULL, 0x708000000000ULL,
                      0, 0);
    runtime_trace_init();
    if (setup_guest_entry_arguments(&driver, &registry_path, registry_buffer,
                                    &entry_driver, &entry_registry) < 0) {
        fprintf(stderr, "guest entry argument setup failed\n");
        goto cleanup;
    }
    exercise_target_guest_code_map();

    int kuser_result = runtime_map_kuser_shared_data_low();
    if (kuser_result < 0) {
        fprintf(stderr,
                "warning: KUSER shadow map failed (%d); canonical reads may crash\n",
                kuser_result);
    } else {
        apply_kuser_mutations();
    }

    PDRIVER_INITIALIZE entry = (PDRIVER_INITIALIZE)image.entry_point;

    g_trace_start_address = trace_from_entry
        ? (uintptr_t)image.entry_point + (uintptr_t)trace_entry_offset
        : g_image_base + TRACE_START_RVA;
    install_breakpoint(&g_start_bp, g_trace_start_address);
    if (g_mut_sgm1_r8_enabled || g_mut_sgm1_rax_enabled) {
        install_breakpoint(&g_sgm1_bp,
                           g_image_base + (SGM1_JMP_ABS - TARGET_PE_BASE));
    }
    /* Keep the logical address available even when start and candidate share
     * one breakpoint; the single-step trace still sees later occurrences. */
    g_candidate_bp.address = g_image_base + CANDIDATE_READ_RVA;
    if (TRACE_START_RVA != CANDIDATE_READ_RVA)
        install_breakpoint(&g_candidate_bp, g_candidate_bp.address);
    if (getenv("LWK_HOST_CONTEXT_TRACE")) {
        static const uintptr_t offsets[4] = {0x00, 0xA9, 0xB0, 0xB7};
        uintptr_t swap = (uintptr_t)&swapcontext;
        fprintf(stderr, "[HOST_CONTEXT_BP_SETUP] swapcontext=0x%016" PRIXPTR "\n",
                swap);
        for (unsigned i = 0; i < 4; ++i) {
            uintptr_t page = (swap + offsets[i]) & ~(uintptr_t)0xFFF;
            if (mprotect((void*)page, 0x1000,
                         PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
                fprintf(stderr, "[HOST_CONTEXT_BP_SETUP] mprotect failed page=0x%016" PRIXPTR
                                " errno=%d\n", page, errno);
                break;
            }
            install_breakpoint(&g_host_swap_bp[i], swap + offsets[i]);
            fprintf(stderr, "[HOST_CONTEXT_BP_SETUP] name=%s address=0x%016" PRIXPTR "\n",
                    g_host_swap_bp_names[i], g_host_swap_bp[i].address);
        }
    }

    /* On Linux the user-mode GS base is 0, so driver environment probes such
     * as "cmp qword ptr [gs:0x18], 0" fault at address 0x18.  Point GS at a
     * fake self-referential KPCR (modeled from the reference trace):
     *   - [gs:0x18] = 0            -> "kernel mode" check passes
     *   - [gs:0x30] = P (self)     -> NtTib.SelfPcr, used as a base pointer
     *   - [P+0x60]  = workspace W  -> driver computes P+0x60 + 0xEE0 and
     *                                 writes there (reference: AADE0A2000
     *                                 self, AADE0A1000 workspace).
     *
     * GS_VARIANT=windows_minimal is deliberately opt-in. It uses only the
     * public x64 KPCR fields needed to make Self/CurrentPrcb coherent; it
     * does not preserve the private P+0x60 workspace contract. */
    void* gs_hint = NULL;
    int gs_map_flags = MAP_PRIVATE | MAP_ANONYMOUS;
    const char* gs_fixed_env = getenv("LWK_GS_FIXED_BASE");
    if (gs_fixed_env && *gs_fixed_env) {
        uintptr_t gs_fixed = (uintptr_t)strtoull(gs_fixed_env, NULL, 0);
        if ((gs_fixed & 0xFFFu) == 0 && gs_fixed != 0) {
            gs_hint = (void*)gs_fixed;
            gs_map_flags |= MAP_FIXED_NOREPLACE;
        } else {
            fprintf(stderr,
                    "warning: ignoring unaligned/zero LWK_GS_FIXED_BASE=%s\n",
                    gs_fixed_env);
        }
    }
    const char* gs_variant = getenv("GS_VARIANT");
    int windows_minimal = !gs_variant || !*gs_variant ||
                          strcmp(gs_variant, "windows_minimal") == 0;
    if (!gs_variant || !*gs_variant) gs_variant = "windows_minimal";
    g_gs_page = mmap(gs_hint, 0x10000, PROT_READ | PROT_WRITE,
                     gs_map_flags, -1, 0);
    if (g_gs_page == MAP_FAILED) {
        fprintf(stderr, "warning: GS page mmap failed (%s)\n", strerror(errno));
        g_gs_page = NULL;
    } else {
        g_gs_map_size = 0x10000;
        memset(g_gs_page, 0, g_gs_map_size);
        uintptr_t kpcr = windows_minimal
            ? (uintptr_t)g_gs_page
            : (uintptr_t)g_gs_page + 0x1000;
        uintptr_t workspace = windows_minimal ? 0 : (uintptr_t)g_gs_page;
        g_gs_kpcr = kpcr;
        g_gs_workspace = workspace;
        unsigned long major = 1;
        unsigned long minor = 1;
        unsigned long stall = 0;
        const char* value = NULL;
        value = getenv("LWK_GS_KPCR_MAJOR");
        if (value && *value) major = strtoul(value, NULL, 0);
        value = getenv("LWK_GS_KPCR_MINOR");
        if (value && *value) minor = strtoul(value, NULL, 0);
        value = getenv("LWK_GS_KPCR_STALL");
        if (value && *value) stall = strtoul(value, NULL, 0);
        fprintf(stderr, "[GS_VARIANT] %s P=0x%016" PRIXPTR
                        " W=0x%016" PRIXPTR "\n",
                gs_variant, kpcr, workspace);
        if (gs_fixed_env && *gs_fixed_env)
            fprintf(stderr, "[GS_MUTATION] page=%p P=0x%016" PRIXPTR
                            " W=0x%016" PRIXPTR "\n",
                    g_gs_page, kpcr, workspace);
        if (windows_minimal) {
            g_gs_prcb = (uint8_t*)kpcr + 0x180;
            const char* prcb_offset_value = getenv("LWK_GS_PRCB_OFFSET");
            if (prcb_offset_value && *prcb_offset_value)
                g_gs_prcb_offset = strtoull(prcb_offset_value, NULL, 0);
            const char* lock_queue_offset_value = getenv("LWK_GS_LOCK_QUEUE_OFFSET");
            if (lock_queue_offset_value && *lock_queue_offset_value)
                g_gs_lock_queue_offset = strtoull(lock_queue_offset_value, NULL, 0);
            /* KIPCR owns the storage; PRCB and LockArray are views into it. */
            g_gs_prcb = (uint8_t*)kpcr + g_gs_prcb_offset;
            if (g_gs_prcb_offset + g_gs_lock_queue_offset + 7 * 0x10 + 0x10 > g_gs_map_size) {
                fprintf(stderr, "warning: KPCR profile exceeds KIPCR arena\n");
                g_gs_prcb = NULL;
            }
            const char* guest_value = getenv("LWK_GS_GUEST_BASE");
            if (guest_value && *guest_value)
                g_gs_kpcr_guest = strtoull(guest_value, NULL, 0);
            uint64_t prcb_guest = g_gs_kpcr_guest + g_gs_prcb_offset;
            ((uint64_t*)kpcr)[0x18 / 8] = g_gs_kpcr_guest; /* Self */
            ((uint64_t*)kpcr)[0x20 / 8] = prcb_guest;
            ((uint64_t*)kpcr)[0x30 / 8] = g_gs_kpcr_guest; /* Used_Self */
            ((uint16_t*)kpcr)[0x60 / 2] = (uint16_t)major;
            ((uint16_t*)kpcr)[0x62 / 2] = (uint16_t)minor;
            ((uint32_t*)kpcr)[0x64 / 4] = (uint32_t)stall;
            fprintf(stderr, "[GS_KPCR_MINIMAL] P=0x%016" PRIXPTR
                            " MajorVersion=%lu MinorVersion=%lu"
                            " StallScaleFactor=%lu\n",
                    kpcr, major, minor, stall);
        } else {
            ((uint64_t*)kpcr)[0x30 / 8] = (uint64_t)kpcr;
            ((uint64_t*)kpcr)[0x60 / 8] = (uint64_t)workspace;
        }
        fprintf(stderr, "[GS_CONFIG] base=0x%016" PRIXPTR
                        " backing=%p size=0x%zX variant=%s\n",
                kpcr, g_gs_page, g_gs_map_size, gs_variant);
        /* Keep the guest-visible KPCR IRQL byte synchronized with TLS. */
        runtime_register_irql_guest_field((KIRQL*)((uint8_t*)kpcr + 0x24));
        log_gs_backing_snapshot("INIT");
        if (syscall(SYS_arch_prctl, ARCH_SET_GS, kpcr) != 0) {
            fprintf(stderr, "warning: ARCH_SET_GS failed (%s)\n",
                    strerror(errno));
        }
        apply_gs_mutation();
        log_gs_backing_snapshot("POST_MUTATION");
        register_gs_guest_alias();
        register_nt_kernel_data_alias();
        register_gs_object28_alias();
        register_gs_objectb_alias();
        audit_guest_host_leaks();
    }

    if (sigsetjmp(g_crash_jump, 1) == 0) {
        log_mute(1);
        exercise_target_guest_code_cpu();
        exercise_target_guest_image_cpu(&image);
        exercise_divergent_rip_relative_identity();
        exercise_shared_image_alias_identity();
        if (exercise_guest_pool_memory() != 0) {
            log_mute(0);
            fprintf(stderr, "guest pool read/write probe failed\n");
            goto cleanup;
        }
        if (lwk_address_mode_is_strict()) {
            LwkAddressSpaceMetrics probe_metrics;
            lwk_address_space_metrics(&probe_metrics);
            if (probe_metrics.legacy_register_rewrite_fallbacks != 0) {
                log_mute(0);
                fprintf(stderr, "strict probe used register rewrite fallback\n");
                goto cleanup;
            }
        }
        /* Exclude the standalone fidelity probes from full-target leak gates. */
        g_executed_host_image_rips = 0;
        g_executed_guest_image_rips = 0;
        g_host_image_pointer_leaks = 0;
        g_host_object_pointer_leaks = 0;
        g_host_buffer_pointer_leaks = 0;
        g_host_backing_leaks_total = 0;
        g_target_host_backing_leaks = 0;
        int call_result = call_driver_entry_on_clean_stack(
            entry, entry_driver, entry_registry);
        log_mute(0);

        if (call_result != 0) {
            fprintf(stderr, "clean-stack DriverEntry trampoline failed\n");
            goto cleanup;
        }
        status = g_driver_status;
        g_target_host_backing_leaks = g_host_backing_leaks_total;
        run_strict_unsupported_negative_test();
        if (lwk_address_mode_is_strict() && getenv("LWK_IMAGE_EXEC_ALIAS")) {
            LwkAddressSpaceMetrics strict_metrics;
            lwk_address_space_metrics(&strict_metrics);
            int strict_ok = strict_metrics.raw_fallback_reads == 0 &&
                            strict_metrics.raw_fallback_writes == 0 &&
                            strict_metrics.raw_fallback_execs == 0 &&
                            strict_metrics.legacy_register_rewrite_fallbacks == 0 &&
                            g_executed_host_image_rips == 0 &&
                            g_host_image_pointer_leaks == 0 &&
                            g_host_object_pointer_leaks == 0 &&
                            g_host_buffer_pointer_leaks == 0 &&
                            g_host_backing_leaks_total == 0 &&
                            g_unsupported_faults_seen ==
                                g_unsupported_faults_fail_closed &&
                            g_strict_negative_test_pass;
            fprintf(stderr, "strict_image_runtime_gate=%s raw=(%" PRIu64 ",%" PRIu64
                            ",%" PRIu64 ") rewrites=%" PRIu64
                            " host_rips=%" PRIu64 " host_leaks=(image=%" PRIu64
                            ",object=%" PRIu64 ",buffer=%" PRIu64
                            ",total=%" PRIu64 ") unsupported=(%" PRIu64
                            "/%" PRIu64 ") negative=%d\n",
                    strict_ok ? "PASS" : "FAIL",
                    strict_metrics.raw_fallback_reads,
                    strict_metrics.raw_fallback_writes,
                    strict_metrics.raw_fallback_execs,
                    strict_metrics.legacy_register_rewrite_fallbacks,
                    g_executed_host_image_rips, g_host_image_pointer_leaks,
                    g_host_object_pointer_leaks, g_host_buffer_pointer_leaks,
                    g_host_backing_leaks_total, g_unsupported_faults_seen,
                    g_unsupported_faults_fail_closed,
                    g_strict_negative_test_pass);
            if (!strict_ok) exit_code = 3;
        }
    } else {
        log_mute(0);
        crashed = 1;
        status = STATUS_ACCESS_VIOLATION;
    }

    if (getenv("LWK_DUMP_STUB_TRACE"))
        runtime_trace_dump_recent(512);

    print_report(status, crashed);
    print_state_watch_report();
    print_state_snapshot_report();
    print_candidate_value_report();
    stack_snapshot_print_critical();
    early_snapshot_print_candidate(g_critical_ea);
    print_import_pointer_uses();
    print_iat_access_report();
    int milestone_exit = print_environment_milestones();
    if (milestone_exit != 0) exit_code = milestone_exit;
    if (exit_code != 3 && exit_code != 4)
        exit_code = g_candidate.captured ? 0 : 2;

cleanup:
    /* The trace may leave TF set in the caller context.  Let the trap handler
     * clear it before entering ordinary libc/syscall cleanup code. */
    g_trace_active = 0;
    if (g_jump_log) {
        fclose(g_jump_log);
        g_jump_log = NULL;
    }
    rktrace_close();
    teardown_guest_entry_arguments(&driver);
    cleanup_runtime(&old_segv, &old_trap);
    return exit_code;
}

#endif /* !_WIN32 */
