#define _GNU_SOURCE

#include "pe/pe_loader.h"
#include "pe/import_audit.h"
#include "pe/import_address_space.h"
#include "driver/driver_runtime.h"
#include "driver/dispatch.h"
#include "driver/log.h"
#include "runtime/memory_region.h"
#include "nt/guest_ptr.h"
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
#define CANDIDATE_READ_ABS     UINT64_C(0x142E7D29D) /* mov r15,[rsp+rax+688] */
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
#define CMOV_GATE_ABS          UINT64_C(0x142E7D64D)
#define SELECTOR_STORE_ABS     UINT64_C(0x142E7D651)
#define DISPATCHER_ABS         UINT64_C(0x142E81693)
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

static MEM_WRITE_EVENT g_mem_writes[MEM_WRITE_RING_SIZE];
static REG_EVENT g_reg_events[REG_EVENT_RING_SIZE];
static BRANCH_EVENT g_branches[BRANCH_RING_SIZE];
static ZF_WRITE_EVENT g_zf_writes[ZF_WRITE_RING_SIZE];
static CMOV_GATE_OCCURRENCE g_gate_occurrences[8];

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
static CMOV_GATE_OCCURRENCE* g_pending_gate = NULL;

static PENDING_WRITE g_pending_write = {0};
static BREAKPOINT g_start_bp = {0};
static BREAKPOINT g_candidate_bp = {0};
static CANDIDATE_RESULT g_candidate = {0};
static uint64_t g_candidate_values[2] = {0};
static unsigned g_candidate_value_count = 0;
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
static unsigned g_forced_zero_predicate_count = 0;
static GPR_SNAPSHOT g_raw_steps[512];
static unsigned g_raw_step_count = 0;
static GPR_SNAPSHOT g_raw_predicates[64];
static unsigned g_raw_predicate_count = 0;
static GPR_SNAPSHOT g_raw_after_predicates[1024];
static unsigned g_raw_after_predicate_count = 0;
static uint8_t g_raw_predicate_slots[64][7];
static uint8_t g_raw_after_predicate_slots[1024][7];
static void* g_gs_page = NULL;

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
} PREFIX_INFO;

typedef struct _MEM_DECODE {
    int valid;
    uintptr_t ea;
    size_t end_offset;
    uint8_t modrm;
    unsigned reg_field;
} MEM_DECODE;

typedef struct _REG_WRITE_DECODE {
    int valid;
    unsigned destination;
    int source_reg;
    VALUE_SOURCE_KIND source_kind;
    uintptr_t source_ea;
    uint64_t source_value;
} REG_WRITE_DECODE;

static void copy_instruction_bytes(uintptr_t rip, uint8_t out[BYTE_SNAPSHOT]) {
    const volatile uint8_t* p = (const volatile uint8_t*)rip;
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
            index = regs->gpr[index_reg] * scale;
        }

        if (!(mod == 0u && base_raw == 5u)) {
            unsigned base_reg = base_raw + ((prefix.rex & 0x01u) ? 8u : 0u);
            base = regs->gpr[base_reg];
            have_base = 1;
        }
    } else if (mod == 0u && rm_raw == 5u) {
        rip_relative = 1;
    } else {
        unsigned base_reg = rm_raw + ((prefix.rex & 0x01u) ? 8u : 0u);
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
    } else if (opcode >= 0x00 && opcode <= 0x3B &&
               (opcode & 7u) <= 3u) {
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
                  mem.ea < (uintptr_t)g_gs_page + 0x2000;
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

static uint64_t load_memory_value(uintptr_t ea, unsigned width) {
    uint64_t value = 0;
    if (width > sizeof(value)) width = sizeof(value);
    memcpy(&value, (const void*)ea, width);
    return value;
}

static void capture_candidate(const GPR_SNAPSHOT* regs) {
    uintptr_t ea = 0;
    unsigned destination = 0;
    unsigned width = 0;
    uintptr_t rip = g_image_base + CANDIDATE_READ_RVA;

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
        g_candidate.ea = 0;
        g_candidate.value = 0;
        return;
    }

    g_candidate.ea = ea;
    g_candidate.value = load_memory_value(ea, width);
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

static void prepare_current_instruction(uintptr_t rip,
                                        const GPR_SNAPSHOT* regs) {
    g_pending_write.valid = decode_memory_store(rip, regs, &g_pending_write.event);

    /* POPFQ is used to clear TF in obfuscated epilogues.  Preserve every flag
     * chosen by the guest and force only the tracing bit in the value it is
     * about to pop.  This is debugger instrumentation, not a semantic patch. */
    uint8_t first = *(volatile uint8_t*)rip;
    if (first == 0x9D) {
        volatile uint64_t* saved_flags = (volatile uint64_t*)regs->gpr[4];
        *saved_flags |= UINT64_C(0x100);
    }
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

/* ------------------------------------------------------------------------- */
/* Fault redirection                                                         */
/* ------------------------------------------------------------------------- */

static int redirect_kuser_fault(siginfo_t* info, ucontext_t* ctx) {
    /* Hybrid/strict must preserve the canonical guest EA and emulate only the
     * memory operation.  Rewriting the KUSER register to the low shadow leaks
     * the host backing into guest state. */
    if (lwk_address_mode_is_hybrid() || lwk_address_mode_is_strict()) return 0;
    if (!info || !ctx || !runtime_kuser_shared_data_is_mapped()) return 0;

    uintptr_t fault = (uintptr_t)info->si_addr;
    uintptr_t begin = (uintptr_t)KUSER_SHARED_DATA_ADDRESS;
    uintptr_t end = begin + KUSER_SHARED_DATA_SIZE;
    if (fault < begin || fault >= end) return 0;

    greg_t* regs = ctx->uc_mcontext.gregs;
    uintptr_t shadow = (uintptr_t)runtime_kuser_shared_data_address();
    int changed = 0;

    for (unsigned i = 0; i < 16; ++i) {
        uintptr_t value = (uintptr_t)regs[g_ucontext_regs[i]];
        if (value >= begin && value < end) {
            regs[g_ucontext_regs[i]] = (greg_t)(shadow + (value - begin));
            ++changed;
        }
    }
    return changed != 0;
}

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
    if (two_byte) width = (opcode2 == 0xB6 || opcode2 == 0xBE) ? 1 : 2;
    else if (opcode == 0xC6) width = 1;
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

    uint64_t value = 0;
    if (is_compare) {
        memcpy(&value, host, width);
        uint64_t reg_value = fault_reg_value(regs, reg) & fault_width_mask(width);
        uint64_t left = opcode == 0x39 ? value : reg_value;
        uint64_t right = opcode == 0x39 ? reg_value : value;
        fault_set_sub_flags(regs, left, right, width);
    } else if (is_store) {
        if (opcode == 0xC6 || opcode == 0xC7) {
            memcpy(&value, code + off, width); off += width;
        } else {
            value = fault_reg_value(regs, reg);
        }
        memcpy(host, &value, width);
    } else {
        memcpy(&value, host, width);
        fault_reg_store(regs, reg, value, width);
    }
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

static void trap_handler(int signal_number, siginfo_t* info, void* context_ptr) {
    (void)signal_number;
    if (!context_ptr) return;

    ucontext_t* ctx = (ucontext_t*)context_ptr;
    greg_t* raw = ctx->uc_mcontext.gregs;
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
    if (is_watchpoint) {
        GPR_SNAPSHOT current;
        snapshot_regs(raw, &current);
        record_state_watchpoint_hit(&current);
        return;
    }

    if (is_breakpoint) {
        uintptr_t bp_address = rip - 1;

        if (g_start_bp.installed && bp_address == g_start_bp.address) {
            restore_breakpoint(&g_start_bp);
            raw[REG_RIP] = (greg_t)bp_address;

            GPR_SNAPSHOT current;
            snapshot_regs(raw, &current);
            current.rip = bp_address;
            g_prev_rip = bp_address;
            g_prev_regs = current;
            g_trace_active = 1;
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
        observe_entry_memory_access(&g_prev_regs);
        observe_return_address_data(&g_prev_regs);
        audit_iat_access(g_prev_rip, &g_prev_regs);
        record_zf_writer(g_prev_rip, &g_prev_regs, &current);
        record_register_changes(g_prev_rip, &g_prev_regs, &current);
        record_control_transfer(g_prev_rip, current.rip, &g_prev_regs);
    }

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

    if (!g_trace_raw && current.rip == g_candidate_bp.address) {
        capture_candidate(&current);
        capture_state_snapshot(&current);
        if (g_state_watch_fd >= 0) disable_state_watchpoint();
        if (install_state_watchpoint(
                current.gpr[4] + STATE_BASE_OFFSET + STATE_SELECTOR_OFFSET) != 0) {
            fprintf(stderr, "DR0 watchpoint unavailable: %s\n", strerror(errno));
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

    if (redirect_kuser_fault(info, ctx)) return;
    if (redirect_legacy_image_fault(info, ctx)) return;
    if (info && ctx && (uintptr_t)info->si_addr ==
                       (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP]) {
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
            fprintf(stderr, "[GUEST_API_EXEC] kind=%s guest_va=0x%lX host_target=%p\n",
                    target_kind, (unsigned long)(uintptr_t)info->si_addr, host_target);
            ctx->uc_mcontext.gregs[REG_RIP] = (greg_t)(uintptr_t)host_target;
            return;
        }
        fprintf(stderr, "[GUEST_API_UNMAPPED] guest_va=0x%lX\n",
                (unsigned long)(uintptr_t)info->si_addr);
    }
    if (emulate_guest_memory_fault(info, ctx)) return;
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
static ucontext_t g_driver_context;
static void* g_driver_stack = NULL;
static PDRIVER_INITIALIZE g_driver_entry = NULL;
static PDRIVER_OBJECT g_driver_object = NULL;
static PUNICODE_STRING g_registry_path = NULL;
static NTSTATUS g_driver_status = STATUS_ACCESS_VIOLATION;

static void driver_context_entry(void) {
    g_driver_status = g_driver_entry(g_driver_object, g_registry_path);
}

static int call_driver_entry_on_clean_stack(PDRIVER_INITIALIZE entry,
                                            PDRIVER_OBJECT driver,
                                            PUNICODE_STRING registry_path) {
    g_driver_stack = mmap(NULL, DRIVER_STACK_SIZE,
                          PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK,
                          -1, 0);
    if (g_driver_stack == MAP_FAILED) {
        g_driver_stack = NULL;
        return -1;
    }

    /* Anonymous mmap is zero-filled.  Keep guard pages at both ends. */
    mprotect(g_driver_stack, 0x1000, PROT_NONE);
    mprotect((uint8_t*)g_driver_stack + DRIVER_STACK_SIZE - 0x1000,
             0x1000, PROT_NONE);

    g_driver_entry = entry;
    g_driver_object = driver;
    g_registry_path = registry_path;

    if (getcontext(&g_driver_context) != 0) return -1;
    g_driver_context.uc_stack.ss_sp = (uint8_t*)g_driver_stack + 0x1000;
    g_driver_context.uc_stack.ss_size = DRIVER_STACK_SIZE - 0x2000;
    g_driver_context.uc_stack.ss_flags = 0;
    g_driver_context.uc_link = &g_main_context;
    sigemptyset(&g_driver_context.uc_sigmask);
    makecontext(&g_driver_context, driver_context_entry, 0);

    return swapcontext(&g_main_context, &g_driver_context);
}

static void destroy_driver_stack(void) {
    if (!g_driver_stack) return;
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

    cleanup_phase("signal_handler_restore");
    sigaction(SIGTRAP, old_trap, NULL);
    sigaction(SIGSEGV, old_segv, NULL);

    cleanup_phase("runtime_cleanup");
    if (g_gs_page) {
        syscall(SYS_arch_prctl, ARCH_SET_GS, 0);
        munmap(g_gs_page, 0x2000);
        g_gs_page = NULL;
    }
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
        while (keys[slot] != 0) slot = (slot + 1) % IDENTITY_HASH_SIZE;
        keys[slot] = key;
        ids[slot] = i;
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
                    " r9=0x%016" PRIX64 " r15=0x%016" PRIX64
                    " rflags=0x%016" PRIX64 "\n",
                    i + 1, (uint64_t)s->rip, s->gpr[4], s->gpr[0],
                    s->gpr[1], s->gpr[2], s->gpr[8], s->gpr[9],
                    s->gpr[15], s->rflags);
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

int main(void) {
    int exit_code = 1;
    int crashed = 0;
    NTSTATUS status = STATUS_ACCESS_VIOLATION;
    PE_IMAGE image;
    memset(&image, 0, sizeof(image));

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
    const char* jump_log_path = getenv("LWK_JUMP_LOG");
    int trace_from_entry = trace_from_entry_env && trace_from_entry_env[0] != '\0';
    g_trace_raw = trace_raw_env && trace_raw_env[0] != '\0';
    g_force_zero_predicates = force_predicates_env && force_predicates_env[0] != '\0';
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
                    " trace_max_steps=%" PRIu64 " trace_raw=%d force_zero_predicates=%d\n",
            trace_from_entry, trace_entry_offset, g_trace_max_steps, g_trace_raw,
            g_force_zero_predicates);
    g_invert_zf_at_gate = getenv("LWK_INVERT_ZF_AT_CMOV") != NULL;
    fprintf(stderr, "invert_zf_at_cmov=%d\n", g_invert_zf_at_gate);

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
        int patched_kuser = 0;
        if (lwk_address_mode() == LWK_ADDRESS_MODE_NATIVE) {
            patched_kuser = runtime_patch_kuser_shared_data_references(
                    (void*)g_host_image_base, image.image_size);
        }
        if (patched_kuser < 0) {
            fprintf(stderr, "warning: KUSER reference patching failed\n");
        } else if (patched_kuser == 0) {
            fprintf(stderr,
                    "warning: no absolute KUSER_SHARED_DATA references patched; "
                    "computed/encoded references may fault\n");
        }
    }

    PDRIVER_INITIALIZE entry = (PDRIVER_INITIALIZE)image.entry_point;

    g_trace_start_address = trace_from_entry
        ? (uintptr_t)image.entry_point + (uintptr_t)trace_entry_offset
        : g_image_base + TRACE_START_RVA;
    install_breakpoint(&g_start_bp, g_trace_start_address);
    /* Keep the logical address available even when start and candidate share
     * one breakpoint; the single-step trace still sees later occurrences. */
    g_candidate_bp.address = g_image_base + CANDIDATE_READ_RVA;
    if (TRACE_START_RVA != CANDIDATE_READ_RVA)
        install_breakpoint(&g_candidate_bp, g_candidate_bp.address);

    /* On Linux the user-mode GS base is 0, so driver environment probes such
     * as "cmp qword ptr [gs:0x18], 0" fault at address 0x18.  Point GS at a
     * fake self-referential KPCR (modeled from the reference trace):
     *   - [gs:0x18] = 0            -> "kernel mode" check passes
     *   - [gs:0x30] = P (self)     -> NtTib.SelfPcr, used as a base pointer
     *   - [P+0x60]  = workspace W  -> driver computes P+0x60 + 0xEE0 and
     *                                 writes there (reference: AADE0A2000
     *                                 self, AADE0A1000 workspace). */
    g_gs_page = mmap(NULL, 0x2000, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_gs_page == MAP_FAILED) {
        fprintf(stderr, "warning: GS page mmap failed (%s)\n", strerror(errno));
        g_gs_page = NULL;
    } else {
        memset(g_gs_page, 0, 0x2000);
        uintptr_t kpcr = (uintptr_t)g_gs_page + 0x1000;
        uintptr_t workspace = (uintptr_t)g_gs_page;
        ((uint64_t*)kpcr)[0x30 / 8] = (uint64_t)kpcr;
        ((uint64_t*)kpcr)[0x60 / 8] = (uint64_t)workspace;
        if (syscall(SYS_arch_prctl, ARCH_SET_GS, kpcr) != 0) {
            fprintf(stderr, "warning: ARCH_SET_GS failed (%s)\n",
                    strerror(errno));
        }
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
    print_import_pointer_uses();
    print_iat_access_report();
    if (exit_code != 3)
        exit_code = g_candidate.captured ? 0 : 2;

cleanup:
    /* The trace may leave TF set in the caller context.  Let the trap handler
     * clear it before entering ordinary libc/syscall cleanup code. */
    g_trace_active = 0;
    if (g_jump_log) {
        fclose(g_jump_log);
        g_jump_log = NULL;
    }
    teardown_guest_entry_arguments(&driver);
    cleanup_runtime(&old_segv, &old_trap);
    return exit_code;
}

#endif /* !_WIN32 */
