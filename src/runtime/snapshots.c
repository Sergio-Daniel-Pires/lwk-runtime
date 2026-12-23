#include "runtime/lwk_runtime_internal.h"
#include "runtime/entry_stack.h"
#include "runtime/runtime_state.h"
#include "runtime/snapshots.h"
#include "runtime/trace_state.h"
#include "runtime/x86_decode.h"
#include "trace/provenance.h"

#ifndef _WIN32

/* ------------------------------------------------------------------------- */
/* Candidate capture                                                         */
/* ------------------------------------------------------------------------- */



uint8_t* g_stack_snapshots[STACK_SNAPSHOT_COUNT] = {0};

uint8_t* g_early_snapshots[EARLY_SNAPSHOT_COUNT] = {0};

uintptr_t g_stack_snapshot_base = 0;

size_t g_stack_snapshot_size = 0;

uintptr_t g_critical_ea = 0;

uintptr_t g_saved_critical_ea = 0;

ucontext_t g_context_before_make;

int g_context_before_make_valid = 0;

ucontext_t g_driver_context;

void* g_driver_stack = NULL;

LWK_GUEST_STACK g_guest_stack = {0};

PDRIVER_INITIALIZE g_driver_entry = NULL;

PDRIVER_OBJECT g_driver_object = NULL;

PUNICODE_STRING g_registry_path = NULL;

LWK_NATIVE_CONTEXT g_native_context;

LWK_GUEST_RETURN_GATE g_native_gate;

volatile sig_atomic_t g_native_gate_seen;

volatile sig_atomic_t g_native_gate_error;

uint64_t g_next_execution_id = 1;

LWK_NATIVE_FRAME_STACK g_native_frames;

LWK_NATIVE_FRAME* g_native_frame;


void stack_snapshot_capture(unsigned phase, const char* name);

void stack_snapshot_print_critical(void);

int stack_snapshot_value(unsigned phase, uintptr_t ea, uint64_t* value);




void early_snapshot_capture(unsigned phase, const char* name) {
    if (phase >= EARLY_SNAPSHOT_COUNT || !g_stack_snapshot_base ||
        !g_stack_snapshot_size || !name) return;
    if (!g_early_snapshots[phase])
        g_early_snapshots[phase] = malloc(g_stack_snapshot_size);
    if (!g_early_snapshots[phase]) return;
    memcpy(g_early_snapshots[phase], (const void*)g_stack_snapshot_base,
           g_stack_snapshot_size);
    fprintf(stderr, "[STACK_EARLY_SNAPSHOT] phase=%s\n", name);
}


void early_snapshot_print_candidate(uintptr_t ea) {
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


void print_context_registers(const char* phase, const ucontext_t* context) {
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


void print_stack_aliases(const char* phase, uintptr_t rsp,
                                uintptr_t recalculated_ea) {
    fprintf(stderr, "[STACK_ALIAS] phase=%s saved=0x%016" PRIXPTR
                    " recalculated=0x%016" PRIXPTR
                    " rsp=0x%016" PRIXPTR
                    " saved_minus_base=0x%zX saved_minus_rsp=0x%zX\n",
            phase, g_saved_critical_ea, recalculated_ea, rsp,
            (size_t)(g_saved_critical_ea - g_stack_snapshot_base),
            (size_t)(g_saved_critical_ea - rsp));
}


void dump_restored_frame(const char* phase, unsigned snapshot_phase,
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
        fprintf(stderr, "[RESTORED_FRAME_WORD] phase=%s rel=%04" PRIX64
                        " ea=0x%016" PRIXPTR " value=0x%016" PRIX64,
                phase, (uint64_t)relative, ea, value);
        if (match >= 0) fprintf(stderr, " matches_ucontext_g%u", match);
        fprintf(stderr, "\n");
    }
}


void print_context_diff(void) {
    if (!g_context_before_make_valid) return;
    const uint8_t* before = (const uint8_t*)&g_context_before_make;
    const uint8_t* after = (const uint8_t*)&g_driver_context;
    size_t changed = 0;
    for (size_t i = 0; i < sizeof(g_driver_context); ++i)
        if (before[i] != after[i]) ++changed;
    fprintf(stderr, "[STACK_CONTEXT_DIFF] before_make_vs_after_make changed=%zu/%zu\n",
            changed, sizeof(g_driver_context));
}


void print_stack_page_diff(void) {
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


uint64_t load_memory_value(uintptr_t ea, unsigned width) {
    uint64_t value = 0;
    if (width > sizeof(value)) width = sizeof(value);
    memcpy(&value, (const void*)ea, width);
    return value;
}


void log_rsp_edge(const GPR_SNAPSHOT* before,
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
    if (!lwk_diagnostic_trace_enabled()) return;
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


void capture_candidate(const GPR_SNAPSHOT* regs) {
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


void capture_state_snapshot(const GPR_SNAPSHOT* regs) {
    if (g_state_snapshot_count >= 2) return;
    STATE_SNAPSHOT* snapshot = &g_state_snapshots[g_state_snapshot_count++];
    snapshot->step = g_p33_step;
    snapshot->state_base = regs->gpr[4] + STATE_BASE_OFFSET;
    memcpy(snapshot->bytes, (const void*)snapshot->state_base,
           sizeof(snapshot->bytes));
}

#endif /* !_WIN32 */
