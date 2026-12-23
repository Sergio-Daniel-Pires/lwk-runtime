#include "runtime/lwk_runtime_internal.h"
#include "runtime/breakpoints.h"
#include "runtime/entry_stack.h"
#include "runtime/guest_probes.h"
#include "runtime/runtime_state.h"
#include "runtime/snapshots.h"

#ifndef _WIN32


/* ------------------------------------------------------------------------- */
/* Register snapshots                                                        */
/* ------------------------------------------------------------------------- */

const char* const g_reg_names[16] = {
    "RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI",
    "R8",  "R9",  "R10", "R11", "R12", "R13", "R14", "R15"
};


const int g_ucontext_regs[16] = {
    REG_RAX, REG_RCX, REG_RDX, REG_RBX,
    REG_RSP, REG_RBP, REG_RSI, REG_RDI,
    REG_R8,  REG_R9,  REG_R10, REG_R11,
    REG_R12, REG_R13, REG_R14, REG_R15
};


void snapshot_regs(const greg_t* regs, GPR_SNAPSHOT* out) {
    for (unsigned i = 0; i < 16; ++i) {
        out->gpr[i] = (uint64_t)(uintptr_t)regs[g_ucontext_regs[i]];
    }
    out->rip = (uint64_t)(uintptr_t)regs[REG_RIP];
    out->rflags = (uint64_t)(uintptr_t)regs[REG_EFL];
}


uint64_t reg_value_width(const GPR_SNAPSHOT* regs,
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













MEM_WRITE_EVENT g_mem_writes[MEM_WRITE_RING_SIZE];

REG_EVENT g_reg_events[REG_EVENT_RING_SIZE];

BRANCH_EVENT g_branches[BRANCH_RING_SIZE];

ZF_WRITE_EVENT g_zf_writes[ZF_WRITE_RING_SIZE];

CMOV_GATE_OCCURRENCE g_gate_occurrences[8];

GS_ACCESS_EVENT g_gs_accesses[GS_ACCESS_RING_SIZE];

uint64_t g_gs_access_count = 0;

uintptr_t g_gs_kpcr = 0;

uintptr_t g_gs_workspace = 0;

uintptr_t g_gs_derived_roots[32];

unsigned g_gs_derived_root_count = 0;


uint64_t g_mem_write_count = 0;

uint64_t g_reg_event_count = 0;

uint64_t g_branch_count = 0;

uint64_t g_return_addr_pushed = 0;

uint64_t g_return_addr_read = 0;

uint64_t g_return_addr_data_reads = 0;

uint64_t g_return_addr_data_guest = 0;

uint64_t g_return_addr_data_host = 0;

unsigned g_return_addr_data_log_count = 0;

uint64_t g_executed_host_image_rips = 0;

uint64_t g_executed_guest_image_rips = 0;

uint64_t g_host_image_pointer_leaks = 0;

uint64_t g_host_object_pointer_leaks = 0;

uint64_t g_host_buffer_pointer_leaks = 0;

uint64_t g_host_backing_leaks_total = 0;

uint64_t g_target_host_backing_leaks = 0;

unsigned g_host_backing_leak_log_count = 0;

unsigned g_host_image_pointer_leak_log_count = 0;

uint64_t g_sse_memory_emulations = 0;

uint64_t g_single_step_memory_reads = 0;

uint64_t g_single_step_memory_writes = 0;

uint64_t g_single_step_external_reads = 0;

uint64_t g_single_step_external_writes = 0;

unsigned g_single_step_external_log_count = 0;

int g_slot_160_mutation_enabled = 0;

uint64_t g_slot_160_mutation_value = 0;

void apply_slot_160_mutation(uintptr_t slot_160_ea, const char* phase);

int g_bcd_source_mutation_enabled = 0;

uint64_t g_bcd_source_mutation_value = 0;

unsigned g_bcd_source_mutation_hits = 0;

uint64_t g_unsupported_faults_seen = 0;

uint64_t g_unsupported_faults_fail_closed = 0;

int g_strict_negative_test_pass = 0;

uint64_t g_guest_read_faults = 0;

uint64_t g_guest_write_faults = 0;

uint64_t g_guest_exec_faults = 0;

uint64_t g_guest_unknown_faults = 0;

uintptr_t g_host_image_base = 0;

uintptr_t g_driver_object_host = 0;

uintptr_t g_registry_path_host = 0;

uintptr_t g_registry_buffer_host = 0;

uintptr_t g_driver_object_guest = 0;

uintptr_t g_registry_path_guest = 0;

uintptr_t g_registry_buffer_guest = 0;

int g_driver_object_observed = 0;

int g_registry_path_observed = 0;

int g_registry_buffer_observed = 0;

uintptr_t g_driver_object_first_rip = 0;

uintptr_t g_registry_path_first_rip = 0;

uintptr_t g_registry_buffer_first_rip = 0;

uint64_t g_driver_object_accesses = 0;

uint64_t g_registry_path_accesses = 0;

uintptr_t g_driver_object_first_access_rip = 0;

uintptr_t g_registry_path_first_access_rip = 0;

void* g_entry_argument_host_map = NULL;

LWK_GUEST_OBJECT g_entry_argument_object = {0};

uint64_t g_zf_write_count = 0;

unsigned g_gate_count = 0;

uint64_t g_sequence = 0;

uint64_t g_p33_step = 0;

int g_trace_count_only = 0;

int g_env_watch_r15 = 0;

int g_env_signal_stack_trace = 0;

int g_env_stack_write_target_only = 0;

int g_env_trace_ignore_transparent = 0;

int g_env_leak_trace = 0;

int g_env_local_sink_trace = 0;

int g_env_route_trace = 0;

int g_env_force_reducer_inputs = 0;

int g_trap_audit_enabled = 0;

int g_hot_env_initialized = 0;

int install_breakpoint(BREAKPOINT* bp, uintptr_t address);

BREAKPOINT g_start_bp = {0};

BREAKPOINT g_candidate_bp = {0};

BREAKPOINT g_sink_bp = {0};

BREAKPOINT g_single_step_after_bp = {0};

int g_single_step_after_active = 0;

/* Diagnostic: arm a software breakpoint only after a specific
 * ExFreePoolWithTag returns (avoids invoking startup code-identity checks). */
uintptr_t g_late_bp_after_free_rip = 0;

uint64_t g_late_bp_after_free_rcx = 0;

int g_late_bp_after_free_armed = 0;

/* Temporary targeted loop trace: arm a breakpoint at the ring-3 return from
 * MmGetPhysicalAddress for slot 493, then single-step-log RVAs/registers. */
int g_loop_trace_enabled = 0;

int g_loop_trace_active = 0;

int g_loop_trace_done = 0;

const char* g_loop_trace_path = NULL;

uint64_t g_loop_trace_limit = 200000;

uint64_t g_loop_trace_steps = 0;

uintptr_t g_loop_trace_prev_rip = 0;

int g_loop_trace_compact = 0;

int g_loop_trace_has_prev = 0;

GPR_SNAPSHOT g_loop_trace_prev_state;

int g_loop_trace_value_watch_enabled = 0;

uint64_t g_loop_trace_value_watch = 0;

unsigned g_loop_trace_value_watch_hits = 0;

void loop_trace_stop(greg_t* raw, const char* reason);

BREAKPOINT g_host_swap_bp[4] = {0};

const char* g_host_swap_bp_names[4] = {
    "B1_SWAP_ENTRY", "B2_PRE_RSP", "B3_MOV_RSP", "B4_POST_RSP"
};

int g_host_swap_step_active = 0;

unsigned g_host_swap_step_bp = 0;

CANDIDATE_RESULT g_candidate = {0};

uint64_t g_candidate_values[2] = {0};

unsigned g_candidate_value_count = 0;

unsigned g_frame_edge_648_occurrence = 0;

int g_frame_edge_648_seen = 0;

int g_frame_geometry_reacquired = 0;

uint64_t g_final_cell_last_value = 0;

int g_final_cell_value_valid = 0;

uintptr_t g_tracked_cell_ea = 0;

uint64_t g_tracked_cell_initial = 0;

int g_cell_trace_armed = 0;

void stack_write_trace_enable(void);

uint64_t load_memory_value(uintptr_t ea, unsigned width);

int g_second_state_writer_found = 0;

MEM_WRITE_EVENT g_second_state_writer = {0};

int g_predicate_writer_found = 0;

MEM_WRITE_EVENT g_predicate_writer = {0};

unsigned g_predicate_writer_count = 0;

MEM_WRITE_EVENT g_predicate_last_writer = {0};

MEM_WRITE_EVENT g_predicate_writers[64] = {0};

RAX_TRACE_EVENT g_rax_trace[64];

unsigned g_rax_trace_count = 0;

STATE_SNAPSHOT g_state_snapshots[2];

unsigned g_state_snapshot_count = 0;



int g_state_watch_fd = -1;

uintptr_t g_state_watch_ea = 0;

WATCHPOINT_HIT g_state_watch_hits[16];

unsigned g_state_watch_hit_count = 0;

uint64_t g_state_watch_host_hits = 0;


/* One-shot write watchpoint used to catch the first writer that puts a
 * TF-bearing value into a specific guest stack slot (absolute EA). */
int g_tf_slot_watch_fd = -1;

uintptr_t g_tf_slot_watch_ea = 0;

uint64_t g_tf_slot_watch_arm_step = 0;

int g_tf_slot_watch_armed = 0;

int g_tf_slot_watch_done = 0;

uint64_t g_tf_slot_watch_host_hits = 0;


/* Generic hardware WRITE watchpoint (perf_event HW_BREAKPOINT_W) that fires
 * even while the target executes natively, i.e. outside tracer single-step.
 * Unlike the TF-slot watcher above it has NO TF gate: it reports every store
 * to the watched absolute guest address.  Used to walk the producer of a
 * value backward through guest stack slots.
 *
 * Env:
 *   LWK_HWWRITE_EA=<addr>        target absolute EA (required to arm)
 *   LWK_HWWRITE_STEP=<n>         arm only once g_p33_step >= n (traced run)
 *   LWK_HWWRITE_DUMP_ALL=1       keep the watch armed and log every hit
 *                                (default: one-shot, disarms after 1st hit)
 *
 * The signal is delivered asynchronously and therefore ALSO fires in native
 * (non-single-stepped) regions where the software stack_store_probe is blind.
 * The handler only reads guest state; it never mutates architectural state. */
/* LWK_HWWRITE_MAX overrides the log cap so a whole hot-slot write trace can be
 * captured (the default stops the watch after 4096 lines). */
uint64_t g_hwwrite_max_lines = HWWRITE_MAX_LINES;

int g_hwwrite_fd = -1;

uintptr_t g_hwwrite_ea = 0;

uintptr_t g_hwwrite_host_ptr = 0;

uint64_t g_hwwrite_arm_step = 0;

int g_hwwrite_armed = 0;
   /* 0 no, 1 armed, -1 pending arm */
int g_hwwrite_done = 0;

int g_hwwrite_dump_all = 0;

uint64_t g_hwwrite_hits = 0;

uint64_t g_hwwrite_host_hits = 0;

/* How many hits the store decoder could attribute (vs. the memory-read
 * fallback).  Tells "value never stored" apart from "decoder missed the
 * store form" when the value filter logs nothing. */
uint64_t g_hwwrite_decoded = 0;

uint64_t g_hwwrite_logged = 0;

int g_hwwrite_filter_enable = 0;

uint64_t g_hwwrite_filter_value = 0;

/* Relative watch (design §6/§16 patch 06): instead of a literal EA, derive it
 * at runtime as rsp + offset when the target RIP is reached. */
uint64_t g_hwwrite_slot_offset = 0;

int g_hwwrite_slot_off_enable = 0;

uintptr_t g_hwwrite_at_rip = 0;


/* Stub stack writes (env LWK_STUB_STACK_TRACE=1).  A guest-API import binding
 * executes host code, so anything it stores into the guest stack is invisible
 * to the instruction decoder, to the single-step stack probe and to the
 * `rep movs/stos` counters.  Capture a window of the guest stack at dispatch
 * (guest_va, rsp, 512 bytes) and diff it at the first step-trap after the
 * stub returns: every changed qword is printed as [STUB_STACK_DIFF]. */
int g_stub_stack_trace = 0;

uint64_t g_stub_stack_va = 0;

uintptr_t g_stub_stack_rsp = 0;

uint8_t g_stub_stack_snapshot[STUB_STACK_WINDOW];

int g_stub_stack_pending = 0;

uint64_t g_stub_stack_stubs = 0;

uint64_t g_stub_stack_diff_stubs = 0;


/* Focused companion watch (env LWK_STACK_WATCH_EA=<ea>): report the step and
 * the instruction after which a single guest qword changes value.  The write
 * watch (LWK_HWWRITE_EA) only sees user-mode stores; this state watch also
 * covers a value that appears without any store the CPU breakpoint can see. */
uintptr_t g_stack_watch_ea = 0;

uint64_t g_stack_watch_prev = 0;

int g_stack_watch_armed = 0;

uint64_t g_stack_watch_reports = 0;

/* LWK_STACK_WATCH_FROM=<step>: only report changes at or after this step, so a
 * watch can target a deep writer instead of exhausting its line budget in the
 * first thousand instructions. */
uint64_t g_stack_watch_from = 0;


/* BreakpointManager (design §7 patch 04): the 4 x86 debug slots are a shared
 * resource across exec and write breakpoints.  Accounting is advisory for the
 * existing breakpoints and enforced for the semi-automatic allow path. */
BP_SLOT_OWNER g_bp_slots[BP_SLOT_MAX_OWNERS];

int g_bp_slot_used = 0;


int bp_slot_acquire(const char* owner, int kind) {
    for (int i = 0; i < BP_SLOT_MAX_OWNERS; ++i)
        if (g_bp_slots[i].in_use && strcmp(g_bp_slots[i].owner, owner) == 0)
            return 0; /* idempotent */
    if (g_bp_slot_used >= BP_SLOT_TOTAL) {
        fprintf(stderr, "[BP_SLOTS] DENY owner=%s kind=%d used=%d free=0\n",
                owner, kind, g_bp_slot_used);
        return -1;
    }
    for (int i = 0; i < BP_SLOT_MAX_OWNERS; ++i)
        if (!g_bp_slots[i].in_use) {
            g_bp_slots[i].owner = owner;
            g_bp_slots[i].kind = kind;
            g_bp_slots[i].in_use = 1;
            break;
        }
    ++g_bp_slot_used;
    fprintf(stderr, "[BP_SLOTS] acquire owner=%s kind=%d used=%d free=%d\n",
            owner, kind, g_bp_slot_used, BP_SLOT_TOTAL - g_bp_slot_used);
    return 0;
}


void bp_slot_release(const char* owner) {
    for (int i = 0; i < BP_SLOT_MAX_OWNERS; ++i)
        if (g_bp_slots[i].in_use && strcmp(g_bp_slots[i].owner, owner) == 0) {
            g_bp_slots[i].in_use = 0;
            if (g_bp_slot_used > 0) --g_bp_slot_used;
            fprintf(stderr, "[BP_SLOTS] release owner=%s used=%d free=%d\n",
                    owner, g_bp_slot_used, BP_SLOT_TOTAL - g_bp_slot_used);
            return;
        }
}


int bp_slot_free(void) { return BP_SLOT_TOTAL - g_bp_slot_used; }

/* Perf sampling ring must be drained or the kernel throttles the event after
 * the buffer fills (which silently stops the notifications). */
void* g_hwwrite_mmap = MAP_FAILED;

size_t g_hwwrite_mmap_len = 0;

unsigned g_trace_allow_count = 0;

volatile sig_atomic_t g_trace_allow_configured = 0;

volatile int g_trace_allow_active = -1;

volatile sig_atomic_t g_trace_allow_entered = 0;

volatile sig_atomic_t g_trace_allow_exited = 0;

volatile sig_atomic_t g_trace_allow_saved_trace_active = 0;

volatile sig_atomic_t g_trace_allow_suppress_emit = 0;

volatile sig_atomic_t g_trace_allow_abort = 0;

uint64_t g_trace_allow_max = 100000;

uint64_t g_trace_allow_region_steps = 0;

/* Optional step-over (LWK_TRACE_ALLOW_STEP_OVER=1): inside an allow region run
 * callees natively and single-step only the region's own instructions.  While a
 * callee runs, one extra execute HWBP is held on its dynamic return address. */
int g_trace_allow_step_over = 0;

int g_trace_allow_return_fd = -1;

uintptr_t g_trace_allow_return_addr = 0;

volatile sig_atomic_t g_trace_allow_stepping_over = 0;

int g_trace_allow_return_action_installed = 0;

#endif /* !_WIN32 */
