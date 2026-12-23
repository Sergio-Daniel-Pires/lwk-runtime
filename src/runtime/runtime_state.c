#include "runtime/lwk_runtime_internal.h"

#ifndef _WIN32

/* ------------------------------------------------------------------------- */
/* Investigation target                                                      */
/* ------------------------------------------------------------------------- */



/* The PE occasionally computes addresses from this legacy base.  We do not
 * rewrite image bytes; on a fault, only the register holding that address is
 * redirected to the loaded image at the same offset. */


/* ------------------------------------------------------------------------- */
/* Opt-in per-step cost attribution                                          */
/* ------------------------------------------------------------------------- */

/* LWK_PROFILE_STEPS=1 accumulates TSC cycles around the handler's per-step
 * blocks and prints a single [STEP_PROFILE] summary at exit.  With the
 * variable unset every instrumented site costs one static int test and no
 * clock read.  `rktrace_emit.chunk` is a subset of `rktrace_emit`; all other
 * buckets plus `handler_rest` partition `handler_total`. */

const char* const g_step_profile_names[STEP_PROFILE_COUNT] = {
    "handler_entry", "trap_audit_init", "dispatch", "classify",
    "trap_bookkeeping", "rktrace_emit", "local_chain", "guest_db",
    "fixed_rip_diag", "snapshot_mutate", "leak_audit", "audit_suite",
    "step_bookkeeping", "handler_rest", "handler_total",
    "rktrace_emit.chunk", "leak_audit.materialize", "entry_aux",
    "capture_provenance"
};


int g_step_profile_enabled = 0;
uint64_t g_step_profile_cycles[STEP_PROFILE_COUNT];
uint64_t g_step_profile_calls[STEP_PROFILE_COUNT];
uint64_t g_step_profile_samples = 0;
uint64_t g_step_profile_steps = 0;

void step_profile_init(void) {
    g_step_profile_enabled = getenv("LWK_PROFILE_STEPS") != NULL;
}

uint64_t step_profile_rdtsc(void) {
    uint32_t low = 0;
    uint32_t high = 0;
    __asm__ __volatile__("rdtsc" : "=a"(low), "=d"(high));
    return ((uint64_t)high << 32) | low;
}

/* Runs on every trap_handler exit, including the early-return paths. */
void step_profile_scope_end(STEP_PROFILE_SCOPE* scope) {
    if (!g_step_profile_enabled) return;
    uint64_t now = step_profile_rdtsc();
    g_step_profile_cycles[STEP_PROFILE_HANDLER_REST] += now - scope->mark;
    g_step_profile_cycles[STEP_PROFILE_HANDLER_TOTAL] += now - scope->start;
    ++g_step_profile_samples;
}

/* Charge the segment that just finished to `slot` and open a new segment. */

/* Independent (possibly nested) measurement of one statement sequence. */

void step_profile_report(void) {
    if (!g_step_profile_enabled) return;
    uint64_t samples = g_step_profile_samples;
    uint64_t total = g_step_profile_cycles[STEP_PROFILE_HANDLER_TOTAL];
    if (!samples || !total) return;
    fprintf(stderr, "\n[STEP_PROFILE] samples=%" PRIu64 " handler_steps=%" PRIu64
                    " handler_cycles=%" PRIu64 " handler_cycles_per_step=%.1f"
                    " note=rdtsc_pairs_included\n",
            samples, g_step_profile_steps, total,
            (double)total / (double)samples);
    for (int i = 0; i < STEP_PROFILE_COUNT; ++i) {
        if (i == STEP_PROFILE_HANDLER_TOTAL) continue;
        uint64_t cycles = g_step_profile_cycles[i];
        fprintf(stderr, "[STEP_PROFILE] name=%-20s cycles=%" PRIu64
                        " share=%6.2f%% calls=%" PRIu64
                        " cycles_per_step=%.2f\n",
                g_step_profile_names[i], cycles,
                100.0 * (double)cycles / (double)total,
                g_step_profile_calls[i], (double)cycles / (double)samples);
    }
}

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

void cache_hot_env_flags(void) {
    if (g_hot_env_initialized) return;
    g_hot_env_initialized = 1;
    g_env_watch_r15 = getenv("LWK_WATCH_R15") != NULL;
    g_env_signal_stack_trace = getenv("LWK_SIGNAL_STACK_TRACE") != NULL;
    g_env_stack_write_target_only =
        getenv("LWK_STACK_WRITE_TARGET_ONLY") != NULL;
    g_env_trace_ignore_transparent =
        getenv("LWK_TRACE_IGNORE_TRANSPARENT") != NULL;
    g_env_leak_trace = getenv("LWK_LEAK_TRACE") != NULL;
    g_env_local_sink_trace = getenv("LWK_LOCAL_SINK_TRACE") != NULL;
    g_env_route_trace = getenv("LWK_ROUTE_TRACE") != NULL;
    g_env_force_reducer_inputs = getenv("LWK_FORCE_REDUCER_INPUTS") != NULL;
    const char* audit = getenv("LWK_TRAP_AUDIT");
    g_trap_audit_enabled = audit && *audit && strcmp(audit, "0") != 0;
}
uint64_t g_trace_count_progress_every = 0;
uint64_t g_trace_count_progress_next = 0;
LWK_DEBUG_FLAGS_STATE g_debug_flags;
int g_debug_flags_initialized = 0;
uint64_t g_debug_flags_audit_rip = 0;
unsigned g_guest_tf_audit_count = 0;
volatile sig_atomic_t g_guest_db_pending = 0;
uint64_t g_guest_db_count = 0;
uint64_t g_guest_db_delivered_count = 0;
uintptr_t g_pending_popfq_rsp = 0;
unsigned g_pending_popfq_width = 0;
int g_pending_popfq_guest_tf_before = 0;
int g_guest_tf_before_instruction = 0;
int g_guest_tf_before_valid = 0;
uintptr_t g_flags_slot = 0;
uintptr_t g_flags_writer_rip = 0;
uint64_t g_flags_writer_logical = 0;
uint64_t g_flags_writer_physical = 0;
uint64_t g_flags_writer_value = 0;
int g_flags_slot_valid = 0;
uint64_t g_frame14_round_count = 0;
int g_frame14_head_a_seen = 0;
int g_frame14_head_b_seen = 0;
int g_frame14_backedge_seen = 0;
GPR_SNAPSHOT g_frame14_last;
uint64_t g_frame14_last_step = 0;
int g_frame14_last_valid = 0;
uint64_t g_frame14_start_step = 0;
uint64_t g_frame14_start_r9 = 0;
uint64_t g_frame14_start_cursor = 0;
FILE* g_jump_log = NULL;
int g_invert_zf_at_gate = 0;
int g_mut_route_r15_bit54 = 0;
unsigned g_mut_route_r15_applied = 0;
/* Generic RVA-scoped register override for causality tests:
 *   LWK_MUT_REG_AT="<rva-hex>:<REG>:<value-hex>[:<occurrence>]"
 * Applies on the Nth execution of that RVA (default 1), before the step is
 * snapshotted, so both the guest and the trace see the overridden value.
 * Inactive unless the variable is set.
 *
 * Two delivery paths share one occurrence counter (g_mut_reg_at_seen):
 *   - single-step path: the trap handler observes rip == target when TF is on
 *     (global single-step, or an allow-pair region covering the target);
 *   - native path: an execute HWBP (perf_event HW_BREAKPOINT_X) fires at the
 *     target even with TF off, as in LWK_NO_SINGLE_STEP=1 runs.
 * Exactly one path is armed per run, so a dynamic execution is counted once. */
int g_mut_reg_at_enabled = 0;
uint64_t g_mut_reg_at_rva = 0;
int g_mut_reg_at_reg = -1;
uint64_t g_mut_reg_at_value = 0;
unsigned g_mut_reg_at_target = 1;
unsigned g_mut_reg_at_seen = 0;
unsigned g_mut_reg_at_applied = 0;
/* Native execute HWBP used when the target RVA is not single-stepped. */
int g_mut_reg_at_hwbp_fd = -1;
uintptr_t g_mut_reg_at_hwbp_addr = 0;
int g_mut_reg_at_hwbp_armed = 0;
int g_mut_reg_at_hwbp_action_installed = 0;
uint64_t g_mut_cookie_jcc_offset = 0;
unsigned g_mut_cookie_jcc_applied = 0;
CMOV_GATE_OCCURRENCE* g_pending_gate = NULL;

PENDING_WRITE g_pending_write = {0};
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
int g_hwwrite_armed = 0;   /* 0 no, 1 armed, -1 pending arm */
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
int install_hwwrite_watchpoint(uintptr_t ea);
void release_cpuid_hwbp(void);










volatile TRACE_IGNORE_ASYNC_STATE g_trace_ignore_async;
TRACE_IGNORE_DEBUG_RECORD g_ignore_dbg[TRACE_IGNORE_DEBUG_MAX];
volatile sig_atomic_t g_ignore_dbg_count;
volatile sig_atomic_t g_trace_ignore_debug_capture;

volatile LWK_TRACE_IGNORE_REGION g_trace_ignore_region = {
    0, 0, 0, 1, 0, 0, 0
};
CMOV_SINK_PROBE g_cmov_sink_probes[4];
unsigned g_cmov_sink_probe_count = 0;
unsigned g_cmov_sink_probe_next = 0;
int g_trace_ignore_fd = -1;
int g_trace_ignore_active_pair = -1;
pid_t g_trace_ignore_setup_tid = -1;
struct perf_event_attr g_trace_ignore_attr;
int g_trace_ignore_signal = 0;
volatile sig_atomic_t g_trace_ignore_signal_hits = 0;
volatile sig_atomic_t g_trace_ignore_signal_valid = 0;
volatile sig_atomic_t g_trace_ignore_signal_active = 0;
volatile uintptr_t g_trace_ignore_signal_rip = 0;
volatile int g_trace_ignore_signal_fd = -1;
volatile sig_atomic_t g_trace_ignore_exit_guest_tf = 0;
volatile sig_atomic_t g_trace_ignore_in_region_trap_trace = 0;
volatile sig_atomic_t g_trace_ignore_in_region_guest_db = 0;
volatile sig_atomic_t g_trace_ignore_rearm_trap = 0;
volatile sig_atomic_t g_trace_ignore_rearm_same_rip = 0;
unsigned g_local_sink_c0_occurrences = 0;
unsigned g_cpuid_log_count = 0;

/*
 * Multi step-in/step-out pairs.  Each pair is start_rip -> end_rip: when the
 * tracer retires start_rip it arms the execute HWBP at end_rip and suspends
 * single-step until that HWBP fires.  Pairs come from
 * LWK_TRACE_IGNORE_PAIRS="0xSTART:0xEND,0xSTART2:0xEND2"; the legacy single
 * LWK_TRACE_IGNORE_START_RIP/EXIT_RIP is accepted as one pair.  The trace
 * ignore machinery is only active when at least one pair is configured.
 */
TRACE_IGNORE_PAIR g_trace_ignore_pairs[TRACE_IGNORE_MAX_PAIRS];
unsigned g_trace_ignore_pair_count = 0;
volatile sig_atomic_t g_trace_ignore_configured = 0;

/*
 * Multi allow-pairs (TF-in by region), the inverse of LWK_TRACE_IGNORE_PAIRS.
 * LWK_TRACE_ALLOW_PAIRS="0xSTART:0xEXIT[,...]": the default becomes no-step
 * (native, fast); when a region start executes the tracer enables single-step
 * until the matching exit, then returns to native.  Entry is inclusive and the
 * exit instruction is excluded (design §4/§11).  Only active when at least one
 * pair is configured, so the default run is unaffected.
 */
TRACE_ALLOW_REGION g_trace_allow_regions[TRACE_ALLOW_MAX_REGIONS];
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

FRAME_RETURN_BREAKPOINT g_frame_return_bps[5] = {
    {-1, 5, 0, 0}, {-1, 4, 0, 0}, {-1, 3, 0, 0},
    {-1, 2, 0, 0}, {-1, 1, 0, 0}
};
unsigned g_frame_return_bp_count = 0;

volatile sig_atomic_t g_trace_active = 0;
volatile sig_atomic_t g_trace_done = 0;
volatile sig_atomic_t g_trace_lost = 0;
volatile sig_atomic_t g_single_step_disabled = 0;
uintptr_t g_emulated_resume_rip = 0;
uintptr_t g_prev_rip = 0;
GPR_SNAPSHOT g_prev_regs = {0};

void guest_tf_transition_audit(const char* reason,
                                      uint64_t old_guest, uint64_t new_guest,
                                      uint64_t physical, uint64_t tracer_mask) {
    ++g_guest_tf_audit_count;
    fprintf(stderr,
            "[GUEST_TF_0_TO_1] n=%u reason=%s rip=0x%016" PRIX64
            " old=0x%016" PRIX64 " new=0x%016" PRIX64
            " physical=0x%016" PRIX64 " tracer_mask=0x%016" PRIX64
            " prev_rip=0x%016" PRIXPTR " step=%" PRIu64 "\n",
            g_guest_tf_audit_count, reason, g_debug_flags_audit_rip,
            old_guest, new_guest, physical, tracer_mask,
            g_prev_rip, g_p33_step);
}
uintptr_t g_image_base = 0;
uintptr_t g_image_end = 0;
unsigned g_db_oracle_count = 0;
void clear_trace_flag(void);
void trace_ignore_abort_fast_path(uintptr_t rip);
int configure_trace_allow_pairs(void);
int install_trace_allow_regions(void);
void disarm_trace_allow_regions(void);
int trace_allow_exit_check(uintptr_t rip);

uint64_t guest_visible_rflags(const GPR_SNAPSHOT* current) {
    if (g_debug_flags_initialized)
        return lwk_debug_flags_guest_visible(&g_debug_flags);
    return current ? current->rflags & ~LWK_X86_EFLAGS_TF : 0;
}

int db_oracle_enabled(void) {
    /* Read on every retired instruction; latch once. */
    static int enabled = -1;
    if (enabled < 0) enabled = getenv("LWK_DB_ORACLE_TRACE") != NULL;
    return enabled;
}

void db_oracle_log(const char* phase, int signal_number,
                          const siginfo_t* info, const greg_t* raw,
                          int guest_tf_before, int tracer_tf, int guest_trap) {
    uintptr_t oracle_rip = raw ? (uintptr_t)raw[REG_RIP] : 0;
    int target_rip = g_image_base &&
        (((oracle_rip >= g_image_base + UINT64_C(0x2D1C9D0)) &&
          (oracle_rip <= g_image_base + UINT64_C(0x2D1CA00))) ||
         ((oracle_rip >= g_image_base + UINT64_C(0x2D57FC8)) &&
          (oracle_rip <= g_image_base + UINT64_C(0x2D58030))));
    if (!db_oracle_enabled() || !raw || !target_rip || g_db_oracle_count >= 64)
        return;
    uint64_t guest_flags = g_debug_flags_initialized
        ? lwk_debug_flags_guest_visible(&g_debug_flags)
        : ((uint64_t)raw[REG_EFL] & ~LWK_X86_EFLAGS_TF);
    fprintf(stderr,
            "[DB_ORACLE] n=%u phase=%s signal=%d si_code=%d"
            " rip=0x%016" PRIX64 " rsp=0x%016" PRIX64
            " physical_flags=0x%016" PRIX64
            " guest_flags=0x%016" PRIX64
            " tf_owner=%s trace_active=%d debug_init=%d"
            " forced_mask=0x%016" PRIX64 " guest_tf_before=%d"
            " guest_db_pending=%d tracer_tf=%d guest_trap=%d"
            " dr6=0x%016" PRIX64 " step=%" PRIu64 "\n",
            g_db_oracle_count, phase, signal_number, info ? info->si_code : 0,
            (uint64_t)raw[REG_RIP], (uint64_t)raw[REG_RSP],
            (uint64_t)raw[REG_EFL], guest_flags,
            ((uint64_t)raw[REG_EFL] & LWK_X86_EFLAGS_TF) != 0
                ? (guest_flags & LWK_X86_EFLAGS_TF) != 0 ? "BOTH" : "TRACER"
                : (guest_flags & LWK_X86_EFLAGS_TF) != 0 ? "GUEST" : "NONE",
            g_trace_active, g_debug_flags_initialized,
            g_debug_flags_initialized ? g_debug_flags.tracer_forced_mask : 0,
            guest_tf_before, g_guest_db_pending, tracer_tf, guest_trap,
            g_debug_flags_initialized ? g_debug_flags.guest_dr6 : 0,
            g_p33_step);
    ++g_db_oracle_count;
}

void trace_ignore_set_state(
    TRACE_IGNORE_STATE state, TRACE_IGNORE_WRITE_REASON reason,
    uintptr_t rip) {
    g_trace_ignore_async.last_writer_reason = reason;
    g_trace_ignore_async.last_writer_rip = rip;
    ++g_trace_ignore_async.write_seq;
    g_trace_ignore_async.state = state;
}

uintptr_t trace_ignore_live_rsp(void) {
    uintptr_t rsp;
    __asm__ volatile("mov %%rsp, %0" : "=r"(rsp));
    return rsp;
}

const char* trace_ignore_debug_stage_name(unsigned stage) {
    static const char* names[] = {
        "NONE", "ENTRY_PRE", "ENTRY_POST", "SIGRT_PRE",
        "SIGRT_POST_RAW", "SIGRT_POST_DEBUG", "TRAP_RAW",
        "TRAP_CLASSIFIED", "TRAP_POST_OBSERVE_FLAGS",
        "TRAP_POST_NOTE_TRAP", "TRAP_BEFORE_GUEST_DB",
        "TRAP_BEFORE_EMIT", "TRAP_RESUME"
    };
    return stage < sizeof(names) / sizeof(names[0]) ? names[stage] : "UNKNOWN";
}

void trace_ignore_debug_snapshot(
    TRACE_IGNORE_DEBUG_STAGE stage, int signal_number, const siginfo_t* info,
    const greg_t* raw, int guest_tf_before, int tracer_tf, int guest_trap) {
    if ((!g_trace_ignore_debug_capture && stage != IGNDBG_ENTRY_PRE) ||
        g_trace_ignore_async.epoch > 1 ||
        g_ignore_dbg_count >= TRACE_IGNORE_DEBUG_MAX || !raw)
        return;
    TRACE_IGNORE_DEBUG_RECORD* record =
        &g_ignore_dbg[g_ignore_dbg_count];
    record->seq = (uint32_t)g_ignore_dbg_count;
    record->stage = stage;
    record->signal_number = signal_number;
    record->si_code = info ? info->si_code : 0;
    record->signal_fd = info ? info->si_fd : -1;
    record->rip = (uintptr_t)raw[REG_RIP];
    record->rsp = (uintptr_t)raw[REG_RSP];
    record->live_handler_rsp = trace_ignore_live_rsp();
    record->raw_rflags = (uint64_t)raw[REG_EFL];
    record->logical_rflags = g_debug_flags_initialized
        ? lwk_debug_flags_guest_visible(&g_debug_flags)
        : record->raw_rflags;
    record->raw_tf = (record->raw_rflags & LWK_X86_EFLAGS_TF) != 0;
    record->raw_rf = (record->raw_rflags & X86_EFLAGS_RF) != 0;
    record->region_state = g_trace_ignore_async.state;
    record->trace_active = g_trace_active;
    record->guest_tf_before = guest_tf_before;
    record->tracer_tf = tracer_tf;
    record->guest_trap = guest_trap;
    record->epoch = (uint32_t)g_trace_ignore_async.epoch;
    record->last_writer_reason = g_trace_ignore_async.last_writer_reason;
    record->last_writer_rip = g_trace_ignore_async.last_writer_rip;
    ++g_ignore_dbg_count;
}

/* Record that the tracer owns the physical single-step TF at this moment.
 * Calling the sites that set TF directly keeps the model consistent so a later
 * observe() cannot promote the tracer bit into guest_rflags. */
void tracer_claim_tf(void) {
    if (!g_debug_flags_initialized) return;
    if (g_debug_flags.guest_rflags & LWK_X86_EFLAGS_TF) return;
    g_debug_flags.tracer_forced_mask |= LWK_X86_EFLAGS_TF;
    g_debug_flags.physical_rflags |= LWK_X86_EFLAGS_TF;
}

void tracer_resume_flags(greg_t* raw) {
    if (!raw) return;
    if (g_single_step_disabled) {
        raw[REG_EFL] &= ~((greg_t)LWK_X86_EFLAGS_TF);
        return;
    }
    uint64_t value = (uint64_t)raw[REG_EFL];
    uint64_t resume = g_debug_flags_initialized
        ? lwk_debug_flags_resume(&g_debug_flags)
        : value | LWK_X86_EFLAGS_TF;
    raw[REG_EFL] = (greg_t)((value & ~LWK_X86_EFLAGS_TF) |
                            (resume & LWK_X86_EFLAGS_TF));
    /* Any TF the tracer arms for single-step is tracer-owned unless the guest
     * already recorded ownership; keep the model in sync so observe() cannot
     * promote the tracer bit into guest_rflags. */
    if ((raw[REG_EFL] & (greg_t)LWK_X86_EFLAGS_TF) &&
        g_debug_flags_initialized &&
        !(g_debug_flags.guest_rflags & LWK_X86_EFLAGS_TF))
        g_debug_flags.tracer_forced_mask |= LWK_X86_EFLAGS_TF;
}

void print_sink_snapshot(const greg_t* raw, uintptr_t rip) {
    if (!raw) return;
    uint64_t slot_rsp_70 = 0;
    memcpy(&slot_rsp_70, (const void*)((uintptr_t)raw[REG_RSP] + 0x70),
           sizeof(slot_rsp_70));
    fprintf(stderr, "[SINK_SNAPSHOT] rip=0x%016" PRIXPTR
                    " rflags=0x%016" PRIX64 " rsp=0x%016" PRIX64
                    " zf=%u slot_rsp_70=0x%016" PRIX64,
            rip, (uint64_t)raw[REG_EFL], (uint64_t)raw[REG_RSP],
            (unsigned)(((uint64_t)raw[REG_EFL] >> 6) & 1u), slot_rsp_70);
    for (unsigned i = 0; i < 16; ++i)
        fprintf(stderr, " %s=0x%016" PRIX64, g_reg_names[i],
                (uint64_t)raw[g_ucontext_regs[i]]);
    fprintf(stderr, " stack=");
    uintptr_t rsp = (uintptr_t)raw[REG_RSP];
    for (unsigned i = 0; i < 12; ++i) {
        uint64_t value = 0;
        memcpy(&value, (const void*)(rsp - 0x40 + i * 8), sizeof(value));
        fprintf(stderr, "%s%016" PRIX64, i ? ":" : "", value);
    }
    fputc('\n', stderr);
}

void print_continuation_writer_enter(const GPR_SNAPSHOT* regs) {
    if (!regs) return;
    fprintf(stderr, "[CONT_WRITER_ENTER] rip=0x%016" PRIXPTR
                    " rflags=0x%016" PRIX64,
            regs->rip, regs->rflags);
    for (unsigned i = 0; i < 16; ++i)
        fprintf(stderr, " %s=0x%016" PRIX64, g_reg_names[i], regs->gpr[i]);
    fputc('\n', stderr);
}

/* Ownership policy for the non-virtualized POPFQ/IRETQ fallback paths.
 *
 * On by default: a TF the guest did not already own is the tracer's single-step
 * bit, and letting it into guest-visible state is always a modeling error (the
 * target's packer stores such a flags image in its VM state).  Set
 * LWK_POPFQ_OWNERSHIP=0 only for an explicit A/B against the old behaviour. */
int popfq_ownership_enabled(void) {
    const char* v = getenv("LWK_POPFQ_OWNERSHIP");
    return !(v && strcmp(v, "0") == 0);
}

/* Invariant guard: the tracer's TF never reaches guest-visible memory.
 *
 * Every PUSHFQ is supposed to be virtualized before it executes (trap resume,
 * emulated-fault resume, guest #DB resume).  This is the backstop for a resume
 * path that is missed: if the instruction that just retired was a native
 * PUSHFQ and it ran while the tracer owned TF, the image it wrote to [RSP]
 * carries instrumentation.  Strip that single bit in place, which turns it
 * into exactly the guest-visible image.  A missed path then costs nothing
 * instead of leaking a flags image into the packer's spilled VM state (seen
 * 22M instructions later as a 0x100-only value divergence from Kernemul). */
uint64_t g_pushfq_tf_scrubs;
void scrub_tracer_tf_from_native_pushfq(greg_t* raw) {
    if (!raw || !g_debug_flags_initialized || !g_prev_rip) return;
    if (!(g_debug_flags.tracer_forced_mask & LWK_X86_EFLAGS_TF)) return;
    if (g_debug_flags.guest_rflags & LWK_X86_EFLAGS_TF) return;
    int in_image = g_image_base &&
        g_prev_rip >= g_image_base && g_prev_rip + 2 <= g_image_end;
    int in_host_image = g_host_image_base &&
        g_prev_rip >= g_host_image_base &&
        g_prev_rip + 2 <= g_host_image_base + (g_image_end - g_image_base);
    if (!in_image && !in_host_image) return;
    const uint8_t* op = (const uint8_t*)(uintptr_t)g_prev_rip;
    unsigned width;
    if (op[0] == 0x9C) width = 8;
    else if (op[0] == 0x66 && op[1] == 0x9C) width = 2;
    else return;
    uintptr_t slot = (uintptr_t)raw[REG_RSP];
    uint64_t image = 0;
    memcpy(&image, (const void*)slot, width);
    if (width == 2) image = (uint64_t)(uint16_t)image;
    if (!(image & LWK_X86_EFLAGS_TF)) return;
    uint64_t corrected = image & ~LWK_X86_EFLAGS_TF;
    uint16_t short_image = (uint16_t)corrected;
    if (width == 2) memcpy((void*)slot, &short_image, sizeof(short_image));
    else memcpy((void*)slot, &corrected, sizeof(corrected));
    ++g_pushfq_tf_scrubs;
    if (g_pushfq_tf_scrubs <= 8)
        fprintf(stderr,
                "[PUSHFQ_TF_SCRUB] count=%llu rip=0x%016" PRIXPTR
                " rsp=0x%016" PRIXPTR " width=%u old=0x%016" PRIX64
                " new=0x%016" PRIX64 "\n",
                (unsigned long long)g_pushfq_tf_scrubs, g_prev_rip,
                slot, width, image, corrected);
}

void observe_guest_debug_flags(greg_t* raw, const GPR_SNAPSHOT* current) {
    if (!raw || !current || !g_debug_flags_initialized) return;
    scrub_tracer_tf_from_native_pushfq(raw);
    if (g_pending_popfq_width) {
        uint64_t restored = 0;
        memcpy(&restored, (const void*)g_pending_popfq_rsp, g_pending_popfq_width);
        int origin_value_match = g_flags_slot_valid &&
            g_flags_slot == g_pending_popfq_rsp &&
            (g_pending_popfq_width == 2
                ? (g_flags_writer_value & UINT64_C(0xFFFF)) == (restored & UINT64_C(0xFFFF))
                : g_flags_writer_value == restored);
        if (origin_value_match) {
            fprintf(stderr, "[FLAGS_SLOT_ORIGIN] slot=0x%016" PRIXPTR
                            " writer_rip=0x%016" PRIXPTR
                            " writer_kind=PUSHFQ logical_flags_at_writer=0x%016" PRIX64
                            " physical_flags_at_writer=0x%016" PRIX64
                            " materialized_value=0x%016" PRIX64
                            " consumed_value=0x%016" PRIX64
                            " tracer_tf_injected=%d\n",
                    g_flags_slot, g_flags_writer_rip, g_flags_writer_logical,
                    g_flags_writer_physical, g_flags_writer_value,
                    restored,
                    ((g_flags_writer_physical ^ g_flags_writer_value) &
                     LWK_X86_EFLAGS_TF) != 0);
        } else {
            fprintf(stderr, "[FLAGS_SLOT_ORIGIN] slot=0x%016" PRIXPTR
                            " writer_rip=unknown writer_kind=UNKNOWN"
                            " materialized_value=0x%016" PRIX64
                            " origin_match=no\n",
                    g_pending_popfq_rsp, restored);
            if (getenv("LWK_SLOT_RING_SCAN") &&
                (restored & LWK_X86_EFLAGS_TF)) {
                const char* want_env = getenv("LWK_SLOT_WANT");
                uintptr_t want = want_env && *want_env
                    ? (uintptr_t)strtoull(want_env, NULL, 0)
                    : g_pending_popfq_rsp + 0x1a8;
                uint64_t total = g_mem_write_count;
                unsigned shown = 0;
                for (uint64_t back = 0; back < total && shown < 8; ++back) {
                    uint64_t abs = total - 1 - back;
                    const MEM_WRITE_EVENT* ev =
                        &g_mem_writes[abs % MEM_WRITE_RING_SIZE];
                    if (ev->ea == want ||
                        ((ev->value & LWK_X86_EFLAGS_TF) &&
                         ev->ea >= UINT64_C(0x600000000000) &&
                         ev->ea < UINT64_C(0x600000080000))) {
                        fprintf(stderr,
                                "[SLOT_RING] want=0x%016" PRIXPTR
                                " seq=%" PRIu64 " rip=0x%016" PRIXPTR
                                " ea=0x%016" PRIXPTR " old=0x%016" PRIX64
                                " new=0x%016" PRIX64 " width=%u src_reg=%d\n",
                                want, ev->sequence, ev->rip, ev->ea,
                                ev->old_value, ev->value, ev->width,
                                (int)ev->source_reg);
                        ++shown;
                    }
                }
                if (!shown)
                    fprintf(stderr, "[SLOT_RING] want=0x%016" PRIXPTR
                                    " no matching write captured\n", want);
            }
            if (getenv("LWK_TF_SLOT_SCAN") &&
                (restored & LWK_X86_EFLAGS_TF)) {
                for (unsigned off = 0; off < 0x800; off += 8) {
                    uint64_t v = load_memory_value(g_pending_popfq_rsp + off, 8);
                    if ((v & LWK_X86_EFLAGS_TF) && (v & ~LWK_X86_EFLAGS_TF) ==
                        (restored & ~LWK_X86_EFLAGS_TF))
                        fprintf(stderr,
                                "[TF_SLOT_SCAN] base=0x%016" PRIXPTR
                                " off=0x%03X ea=0x%016" PRIXPTR
                                " value=0x%016" PRIX64 "\n",
                                g_pending_popfq_rsp, off,
                                g_pending_popfq_rsp + off, v);
                }
            }
        }
        /* Fallback when POPFQ was not virtualized (LWK_POPFQ_VIRTUALIZE=0 or an
         * unrecognized encoding).  Apply the same ownership rule as
         * virtualize_popfq: a TF that the guest did not own and that the tracer
         * was forcing is the tracer's single-step bit, not guest state. */
        uint64_t applied = popfq_ownership_enabled()
            ? lwk_debug_flags_apply_guest_flags(&g_debug_flags, restored)
            : (lwk_debug_flags_guest_restore(&g_debug_flags, restored), restored);
        if ((restored ^ applied) & LWK_X86_EFLAGS_TF)
            fprintf(stderr, "[POPFQ_FALLBACK_TF_STRIP] rip=0x%016" PRIX64
                            " rsp=0x%016" PRIXPTR " flags=0x%016" PRIX64
                            " applied=0x%016" PRIX64 "\n",
                    g_debug_flags_audit_rip, g_pending_popfq_rsp, restored, applied);
        restored = applied;
        if ((restored & LWK_X86_EFLAGS_TF) != 0)
            fprintf(stderr, "[GUEST_FLAGS_RESTORE] source=POPFQ rsp=0x%016" PRIXPTR
                            " flags=0x%016" PRIX64 "\n", g_pending_popfq_rsp, restored);
        g_pending_popfq_width = 0;
        g_pending_popfq_rsp = 0;
    }
    /* IRETQ is observed before execution; its frame stores RFLAGS at +16.
     * A traced guest can also transfer control to a synthetic import stub VA
     * that is intentionally unmapped in the host; only decode instructions
     * backed by the guest image so the trap handler never dereferences such a
     * binding identity directly. */
    const uint8_t* instruction = NULL;
    if (g_image_base && current->rip >= g_image_base &&
        current->rip < g_image_end)
        instruction = (const uint8_t*)(uintptr_t)current->rip;
    else if (g_host_image_base && current->rip >= g_host_image_base &&
             current->rip < g_host_image_base +
                              (g_image_end - g_image_base))
        instruction = lwk_address_space_translate_read(current->rip, 2);
    if (instruction && instruction[0] == 0xCF) {
        uint64_t restored = 0;
        memcpy(&restored, (const void*)(uintptr_t)((uintptr_t)raw[REG_RSP] + 16), sizeof(restored));
        /* Same ownership rule as POPFQ: do not let the frame promote a
         * tracer-owned TF into guest_rflags. */
        uint64_t applied = popfq_ownership_enabled()
            ? lwk_debug_flags_apply_guest_flags(&g_debug_flags, restored)
            : (lwk_debug_flags_iret_restore(&g_debug_flags, restored), restored);
        if ((restored ^ applied) & LWK_X86_EFLAGS_TF)
            fprintf(stderr, "[IRETQ_TF_STRIP] rip=0x%016" PRIX64
                            " rsp=0x%016" PRIX64 " frame_flags=0x%016" PRIX64
                            " applied=0x%016" PRIX64 "\n",
                    current->rip, (uint64_t)raw[REG_RSP], restored, applied);
        tracer_resume_flags(raw);
        return;
    }
    /* The current trap is before this instruction executes. Remember the
     * exact POPFQ stack address and consume it at the following trap. */
    unsigned pop_width = !instruction ? 0 :
                         instruction[0] == 0x66 && instruction[1] == 0x9D ? 2 :
                         instruction[0] == 0x9D ? 8 : 0;
    if (pop_width) {
        uint64_t stack_flags = 0;
        memcpy(&stack_flags, (const void*)(uintptr_t)raw[REG_RSP], pop_width);
        g_pending_popfq_rsp = (uintptr_t)raw[REG_RSP];
        g_pending_popfq_width = pop_width;
        g_pending_popfq_guest_tf_before =
            (guest_visible_rflags(current) & LWK_X86_EFLAGS_TF) != 0;
        fprintf(stderr, "[TF_POPFQ_PRE] rip=0x%016" PRIX64
                        " logical_before=0x%016" PRIX64
                        " rsp=0x%016" PRIXPTR " stack_flags=0x%016" PRIX64
                        " guest_tf_before=%d stack_tf=%d "
                        "physical_tf=%d\n",
                current->rip, guest_visible_rflags(current),
                g_pending_popfq_rsp, stack_flags,
                g_pending_popfq_guest_tf_before, (stack_flags & LWK_X86_EFLAGS_TF) != 0,
                (current->rflags & LWK_X86_EFLAGS_TF) != 0);
        return;
    }
    lwk_debug_flags_observe(&g_debug_flags, current->rflags);
}


#endif /* !_WIN32 */
