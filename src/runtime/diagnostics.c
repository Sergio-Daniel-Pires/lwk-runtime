#include "runtime/lwk_runtime_internal.h"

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

const uint32_t g_cpuid_trap_rvas[] = {
    0x15488, 0x15785, 0x1a69b, 0x1aa04, 0x1ad01,
    0x8ea22, 0x8ea31, 0x8ea82, 0x96d71,
    0x9d7d6, 0x9d7f3, 0x9d876, 0x9d896, 0x9d8dd, 0x9d8fa,
    0x9d966, 0x9d986, 0x9da5e, 0x9da77, 0x9dada, 0x9daf3,
    0x2c98520, 0x2c9bb13, 0x2cfe16e, 0x2d05082, 0x2d50491,
};
const uint64_t g_cpuid_site_rvas[LWK_CPUID_SITE_RVA_COUNT] = {
    UINT64_C(0x8ea22), UINT64_C(0x8ea31),
    UINT64_C(0x8ea82), UINT64_C(0x290e29),
    UINT64_C(0x191762), UINT64_C(0x191771),
    UINT64_C(0x1917c2), UINT64_C(0x3302991),
    UINT64_C(0x40b869a), UINT64_C(0x1fa9e7c),
    UINT64_C(0x1aec96e),
};
int g_cpuid_traps_installed;
unsigned g_cpuid_emu_count;
uint32_t g_cpuid_emu_rvas[128];
uint64_t g_cpuid_emu_hits[128];
size_t g_cpuid_emu_rva_count;
void cpuid_emu_note(uintptr_t rip) {
    if (rip < g_image_base || rip >= g_image_end) return;
    uint32_t rva = (uint32_t)(rip - g_image_base);
    for (size_t i = 0; i < g_cpuid_emu_rva_count; ++i) {
        if (g_cpuid_emu_rvas[i] == rva) {
            ++g_cpuid_emu_hits[i];
            return;
        }
    }
    if (g_cpuid_emu_rva_count <
        sizeof(g_cpuid_emu_rvas) / sizeof(g_cpuid_emu_rvas[0])) {
        size_t i = g_cpuid_emu_rva_count++;
        g_cpuid_emu_rvas[i] = rva;
        g_cpuid_emu_hits[i] = 1;
    }
}
uint32_t g_cpuid_extra_rvas[256];
size_t g_cpuid_extra_count;
uint32_t g_cpuid_extra_seen[128];
size_t g_cpuid_extra_seen_count;

void patch_cpuid_rva(uint32_t rva, size_t* installed) {
    uintptr_t address = g_image_base + (uintptr_t)rva;
    if (address + 2 > g_image_end) return;
    volatile uint8_t* p = (volatile uint8_t*)address;
    if (p[0] != 0x0F || p[1] != 0xA2) return;
    uintptr_t page = address & ~(uintptr_t)0xFFF;
    (void)mprotect((void*)page, 0x1000, PROT_READ | PROT_WRITE | PROT_EXEC);
    p[0] = 0x0F;
    p[1] = 0x0B; /* UD2: trap to the CPUID model below */
    __builtin___clear_cache((char*)address, (char*)address + 2);
    ++*installed;
}

int g_cpuid_deferred_after_stub;
unsigned long g_guest_api_dispatch_count;

void install_cpuid_ud2_patches(void) {
    const char* extra = getenv("LWK_CPUID_UD2_EXTRA");
    int use_base = getenv("LWK_CPUID_UD2_TRAP") != NULL;
    if ((!use_base && (!extra || !*extra)) ||
        g_cpuid_traps_installed || !g_image_base)
        return;
    g_cpuid_extra_count = 0;
    if (extra && *extra) {
        const char* cursor = extra;
        while (*cursor && g_cpuid_extra_count <
                                sizeof(g_cpuid_extra_rvas) /
                                sizeof(g_cpuid_extra_rvas[0])) {
            while (*cursor == ',' || *cursor == ' ' || *cursor == '\t')
                ++cursor;
            if (!*cursor) break;
            char* end = NULL;
            unsigned long long v = strtoull(cursor, &end, 0);
            if (end == cursor) break;
            g_cpuid_extra_rvas[g_cpuid_extra_count++] = (uint32_t)v;
            cursor = end;
        }
    }
    size_t installed = 0;
    size_t total = sizeof(g_cpuid_trap_rvas) / sizeof(g_cpuid_trap_rvas[0]);
    if (use_base) {
        for (size_t i = 0; i < total; ++i)
            patch_cpuid_rva(g_cpuid_trap_rvas[i], &installed);
    }
    for (size_t i = 0; i < g_cpuid_extra_count; ++i)
        patch_cpuid_rva(g_cpuid_extra_rvas[i], &installed);
    g_cpuid_traps_installed = 1;
    fprintf(stderr, "[CPUID_TRAP_SETUP] installed=%zu base_total=%zu"
                    " extra_total=%zu mode=native\n",
            installed, total, g_cpuid_extra_count);
}

void install_cpuid_traps(void) {
    const char* deferred = getenv("LWK_CPUID_UD2_AFTER_STUB");
    if (deferred && *deferred) {
        long n = strtol(deferred, NULL, 0);
        if (n > 0) {
            g_cpuid_deferred_after_stub = (int)n;
            fprintf(stderr, "[CPUID_TRAP_SETUP] deferred_after_stub=%ld\n",
                    n);
            return;
        }
    }
    install_cpuid_ud2_patches();
}

void cpuid_emu_for_rip(uintptr_t rip, ULONG leaf, ULONG subleaf,
                       ULONG out[4]) {
    const char* env = getenv("LWK_CPUID_HOST_GRFN1");
    if (env && *env && strcmp(env, "0") != 0 && g_image_base &&
        rip >= g_image_base + 0x21d000 &&
        rip < g_image_base + 0x6d29000) {
        lwk_cpuid_host(leaf, subleaf, out);
        return;
    }
    lwk_cpuid_raptorlake(leaf, subleaf, out);
}

int emulate_cpuid_trap(ucontext_t* context) {
    if (!context || !g_cpuid_traps_installed || !g_image_base) return 0;
    greg_t* raw = context->uc_mcontext.gregs;
    uintptr_t rip = (uintptr_t)raw[REG_RIP];
    if (rip < g_image_base || rip >= g_image_end) return 0;
    uint32_t rva = (uint32_t)(rip - g_image_base);
    int match = 0;
    int is_extra = 0;
    for (size_t i = 0;
         i < sizeof(g_cpuid_trap_rvas) / sizeof(g_cpuid_trap_rvas[0]); ++i)
        if (g_cpuid_trap_rvas[i] == rva) { match = 1; break; }
    if (!match) {
        for (size_t i = 0; i < g_cpuid_extra_count; ++i)
            if (g_cpuid_extra_rvas[i] == rva) {
                match = 1;
                is_extra = 1;
                break;
            }
    }
    if (!match) return 0;
    ULONG leaf = (ULONG)raw[REG_RAX];
    ULONG subleaf = (ULONG)raw[REG_RCX];
    ULONG regs[4] = {0, 0, 0, 0};
    cpuid_emu_for_rip(rip, leaf, subleaf, regs);
    raw[REG_RAX] = (greg_t)regs[0];
    raw[REG_RBX] = (greg_t)regs[1];
    raw[REG_RCX] = (greg_t)regs[2];
    raw[REG_RDX] = (greg_t)regs[3];
    raw[REG_RIP] = (greg_t)(rip + 2);
    ++g_cpuid_emu_count;
    cpuid_emu_note(rip);
    if (is_extra) {
        int seen = 0;
        for (size_t i = 0; i < g_cpuid_extra_seen_count; ++i)
            if (g_cpuid_extra_seen[i] == rva) { seen = 1; break; }
        if (!seen && g_cpuid_extra_seen_count <
                         sizeof(g_cpuid_extra_seen) /
                         sizeof(g_cpuid_extra_seen[0])) {
            g_cpuid_extra_seen[g_cpuid_extra_seen_count++] = rva;
            fprintf(stderr, "[CPUID_EMU_EXTRA] rip=0x%016" PRIXPTR
                            " leaf=0x%08X sub=0x%08X -> eax=0x%08X"
                            " ebx=0x%08X ecx=0x%08X edx=0x%08X\n",
                    rip, leaf, subleaf, regs[0], regs[1], regs[2], regs[3]);
        }
    }
    if (g_cpuid_emu_count <= 16)
        fprintf(stderr, "[CPUID_EMU] rip=0x%016" PRIXPTR
                        " leaf=0x%08X sub=0x%08X -> eax=0x%08X ebx=0x%08X"
                        " ecx=0x%08X edx=0x%08X\n",
                rip, leaf, subleaf, regs[0], regs[1], regs[2], regs[3]);
    return 1;
}

void native_return_gate_handler(int signal_number, siginfo_t* info,
                                       void* opaque) {
    (void)info;
    if (signal_number == SIGILL && opaque) {
        if (emulate_cpuid_trap((ucontext_t*)opaque)) return;
    }
    if (signal_number != SIGILL || !opaque || !g_native_gate.registered) {
        g_native_gate_error = 1;
        return;
    }
    ucontext_t* context = (ucontext_t*)opaque;
    greg_t* raw = context->uc_mcontext.gregs;
    if ((uint64_t)raw[REG_RIP] != g_native_gate.guest_base ||
        !g_native_context.valid ||
        g_native_context.expected_return_gate != g_native_gate.guest_base) {
        g_native_gate_error = 1;
        return;
    }
    if (lwk_tsc_pin_disarm() != 0) {
        static const char message[] =
            "[RDTSC_PIN_NATIVE] failed to disarm at guest return gate\n";
        ssize_t ignored = write(STDERR_FILENO, message, sizeof(message) - 1);
        (void)ignored;
        _exit(127);
    }
    if (lwk_native_frame_mark_gate(&g_native_frames,
                                   g_native_gate.guest_base,
                                   (uint64_t)raw[REG_RSP]) != LWK_FRAME_OK) {
        g_native_gate_error = 1;
        return;
    }
    g_native_context.return_status = (uint64_t)raw[REG_RAX];
    ++g_native_gate_seen;
    raw[REG_RIP] = (greg_t)g_native_frame->continuation_address;
    raw[REG_RSP] = (greg_t)g_native_context.host_rsp;
    raw[REG_RDI] = (greg_t)(uintptr_t)&g_native_context;
}

void lwk_runtime_post_driver_defer_start_bp(void) {
    if (!g_start_bp.installed && g_trace_start_address &&
        !g_trace_active && g_single_step_disabled == 0) {
        const char* defer_start = getenv("LWK_DEFER_START_BP");
        if (defer_start && *defer_start && strcmp(defer_start, "0") != 0) {
            int bp_rc = install_breakpoint(&g_start_bp, g_trace_start_address);
            fprintf(stderr, "[DEFERRED_START_BP] rip=0x%016" PRIXPTR
                            " installed=%d\n", g_trace_start_address,
                    bp_rc == 0 ? 1 : 0);
        }
    }
}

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

int install_state_watchpoint(uintptr_t ea) {
    struct perf_event_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_BREAKPOINT;
    attr.size = sizeof(attr);
    attr.bp_type = HW_BREAKPOINT_W;
    attr.bp_addr = ea;
    attr.bp_len = HW_BREAKPOINT_LEN_8;
    attr.sample_period = 1;
    attr.sample_type = PERF_SAMPLE_IP;
    attr.wakeup_events = 1;
    attr.disabled = 1;
    g_state_watch_fd = (int)syscall(__NR_perf_event_open, &attr, gettid(),
                                    -1, -1, 0);
    if (g_state_watch_fd < 0) return -1;
    g_state_watch_ea = ea;
    struct f_owner_ex owner = { .type = F_OWNER_TID, .pid = gettid() };
    if (fcntl(g_state_watch_fd, F_SETFL, O_ASYNC | O_NONBLOCK) != 0 ||
        fcntl(g_state_watch_fd, F_SETOWN_EX, &owner) != 0 ||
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
    (void)bp_slot_acquire("state", 1);
    return 0;
}

int install_tf_slot_watchpoint(uintptr_t ea) {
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
    g_tf_slot_watch_fd = (int)syscall(__NR_perf_event_open, &attr, gettid(), -1, -1,
                                      PERF_FLAG_FD_CLOEXEC);
    if (g_tf_slot_watch_fd < 0) {
        fprintf(stderr, "[TF_SLOT_HWBP_SETUP] perf_event_open failed errno=%d\n",
                errno);
        return -1;
    }
    g_tf_slot_watch_ea = ea;
    struct f_owner_ex owner = {
        .type = F_OWNER_TID,
        .pid = gettid(),
    };
    int flags = fcntl(g_tf_slot_watch_fd, F_GETFL);
    if (flags < 0 || fcntl(g_tf_slot_watch_fd, F_SETOWN_EX, &owner) != 0 ||
        fcntl(g_tf_slot_watch_fd, F_SETSIG, SIGRTMIN + 7) != 0 ||
        fcntl(g_tf_slot_watch_fd, F_SETFL, flags | O_ASYNC | O_NONBLOCK) != 0 ||
        ioctl(g_tf_slot_watch_fd, PERF_EVENT_IOC_RESET, 0) != 0 ||
        ioctl(g_tf_slot_watch_fd, PERF_EVENT_IOC_ENABLE, 0) != 0) {
        fprintf(stderr, "[TF_SLOT_HWBP_SETUP] fcntl/ioctl failed errno=%d\n",
                errno);
        close(g_tf_slot_watch_fd);
        g_tf_slot_watch_fd = -1;
        return -1;
    }
    fprintf(stderr, "[TF_SLOT_HWBP_SETUP] ea=0x%016" PRIXPTR
                    " step=%" PRIu64 " fd=%d sig=%d\n",
            ea, g_p33_step, g_tf_slot_watch_fd, SIGRTMIN + 7);
    (void)bp_slot_acquire("tf_slot", 1);
    return 0;
}

void disable_tf_slot_watchpoint(void) {
    if (g_tf_slot_watch_fd < 0) return;
    (void)ioctl(g_tf_slot_watch_fd, PERF_EVENT_IOC_DISABLE, 0);
    close(g_tf_slot_watch_fd);
    g_tf_slot_watch_fd = -1;
    bp_slot_release("tf_slot");
}

int install_hwwrite_watchpoint(uintptr_t ea) {
    struct perf_event_attr attr;
    if (!ea) return -1;
    uintptr_t host_ea = 0;
    const char* raw_host = getenv("LWK_HWWRITE_RAW_HOST");
    if (raw_host && *raw_host && strcmp(raw_host, "0") != 0) {
        /* Diagnostic raw-host address watch (stack slots of native guest code
         * invoked on the host stack). Not part of the guest EA contract. */
        g_hwwrite_host_ptr = (uintptr_t)ea;
        host_ea = ea;
    } else {
        /* The watch needs the host backing address; the EA passed in is guest. */
        guest_ptr_result_t host = runtime_guest_to_host(ea, 8, GUEST_ACCESS_WRITE);
        if ((!host.host_ptr || host.available_bytes < 8) && g_guest_stack.host_base &&
            ea >= g_guest_stack.guest_base && ea + 8 <= g_guest_stack.guest_base + g_guest_stack.size) {
            /* The owned driver stack is one linear host buffer; the page-provider
             * window only covers its top pages, so translate it directly. */
            host.host_ptr = (uint8_t*)g_guest_stack.host_base + (ea - g_guest_stack.guest_base);
            host.available_bytes = g_guest_stack.guest_base + g_guest_stack.size - ea;
        }
        if (!host.host_ptr || host.available_bytes < 8) {
            fprintf(stderr, "[HWWRITE_SETUP] guest->host translation failed ea=0x%016"
                            PRIXPTR " region=%s reason=%s stack=[0x%016" PRIX64
                            ",+0x%zX) host_base=%p\n", ea,
                    host.region_name ? host.region_name : "?",
                    host.fail_reason ? host.fail_reason : "none",
                    g_guest_stack.guest_base, g_guest_stack.size,
                    g_guest_stack.host_base);
            return -1;
        }
        g_hwwrite_host_ptr = (uintptr_t)host.host_ptr;
        host_ea = (uintptr_t)host.host_ptr;
    }
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_BREAKPOINT;
    attr.size = sizeof(attr);
    attr.bp_type = HW_BREAKPOINT_W;
    attr.bp_addr = host_ea;
    attr.bp_len = HW_BREAKPOINT_LEN_8;
    attr.sample_period = 1;
    attr.wakeup_events = 1;
    attr.disabled = 1;
    attr.exclude_kernel = 1;
    attr.exclude_hv = 1;
    g_hwwrite_fd = (int)syscall(__NR_perf_event_open, &attr, gettid(), -1, -1,
                                PERF_FLAG_FD_CLOEXEC);
    if (g_hwwrite_fd < 0) {
        fprintf(stderr, "[HWWRITE_SETUP] perf_event_open failed ea=0x%016"
                        PRIXPTR " host_ea=0x%016" PRIXPTR " errno=%d\n",
                ea, host_ea, errno);
        return -1;
    }
    g_hwwrite_host_ptr = host_ea;
    struct f_owner_ex owner = {
        .type = F_OWNER_TID,
        .pid = gettid(),
    };
    /* Map the sampling ring and drain it from the handler.  Without this the
     * kernel throttles the breakpoint once its ring buffer fills. */
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    g_hwwrite_mmap_len = page * (1 + 8);
    g_hwwrite_mmap = mmap(NULL, g_hwwrite_mmap_len, PROT_READ | PROT_WRITE,
                          MAP_SHARED, g_hwwrite_fd, 0);
    if (g_hwwrite_mmap == MAP_FAILED) {
        fprintf(stderr, "[HWWRITE_SETUP] mmap failed ea=0x%016" PRIXPTR
                        " errno=%d\n", ea, errno);
        close(g_hwwrite_fd);
        g_hwwrite_fd = -1;
        g_hwwrite_mmap_len = 0;
        return -1;
    }
    int flags = fcntl(g_hwwrite_fd, F_GETFL);
    if (flags < 0 || fcntl(g_hwwrite_fd, F_SETOWN_EX, &owner) != 0 ||
        fcntl(g_hwwrite_fd, F_SETSIG, HWWRITE_SIGNAL) != 0 ||
        fcntl(g_hwwrite_fd, F_SETFL, flags | O_ASYNC | O_NONBLOCK) != 0 ||
        ioctl(g_hwwrite_fd, PERF_EVENT_IOC_RESET, 0) != 0 ||
        ioctl(g_hwwrite_fd, PERF_EVENT_IOC_ENABLE, 0) != 0) {
        fprintf(stderr, "[HWWRITE_SETUP] fcntl/ioctl failed ea=0x%016"
                        PRIXPTR " errno=%d\n", ea, errno);
        if (g_hwwrite_mmap != MAP_FAILED) {
            munmap(g_hwwrite_mmap, g_hwwrite_mmap_len);
            g_hwwrite_mmap = MAP_FAILED;
            g_hwwrite_mmap_len = 0;
        }
        close(g_hwwrite_fd);
        g_hwwrite_fd = -1;
        return -1;
    }
    fprintf(stderr, "[HWWRITE_SETUP] ea=0x%016" PRIXPTR
                    " host_ea=0x%016" PRIXPTR " step=%" PRIu64
                    " fd=%d sig=%d dump_all=%d\n",
            g_hwwrite_ea, g_hwwrite_host_ptr, g_p33_step, g_hwwrite_fd,
            HWWRITE_SIGNAL, g_hwwrite_dump_all);
    (void)bp_slot_acquire("hwwrite", 1);
    return 0;
}

void disable_hwwrite_watchpoint(void) {
    if (g_hwwrite_mmap != MAP_FAILED) {
        munmap(g_hwwrite_mmap, g_hwwrite_mmap_len);
        g_hwwrite_mmap = MAP_FAILED;
        g_hwwrite_mmap_len = 0;
    }
    if (g_hwwrite_fd < 0) return;
    (void)ioctl(g_hwwrite_fd, PERF_EVENT_IOC_DISABLE, 0);
    close(g_hwwrite_fd);
    g_hwwrite_fd = -1;
    bp_slot_release("hwwrite");
}

/* Execution-anchored relative write watch.
 *
 * LWK_HWWRITE_SLOT_OFFSET alone needs a TF trap at the anchor RIP, which never
 * happens in the native region (the writer's function runs with TF off).
 * LWK_HWWRITE_ANCHOR_RIP arms a *native* execute HWBP at the anchor; on the hit
 * the handler captures RSP, computes ea = rsp + offset and installs the write
 * watch there -- no TF required. */
int g_hwwrite_anchor_fd = -1;
uintptr_t g_hwwrite_anchor_rip = 0;

int install_anchor_exec_watchpoint(uintptr_t rip) {
    struct perf_event_attr attr;
    if (!rip) return -1;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_BREAKPOINT;
    attr.size = sizeof(attr);
    attr.bp_type = HW_BREAKPOINT_X;
    attr.bp_addr = rip;
    attr.bp_len = sizeof(long);
    attr.sample_period = 1;
    attr.wakeup_events = 1;
    attr.disabled = 0;
    attr.exclude_kernel = 1;
    attr.exclude_hv = 1;
    int fd = (int)syscall(__NR_perf_event_open, &attr, gettid(), -1, -1,
                          PERF_FLAG_FD_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "[HWWRITE_ANCHOR] perf_event_open failed errno=%d\n", errno);
        return -1;
    }
    struct f_owner_ex owner = { .type = F_OWNER_TID, .pid = gettid() };
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fcntl(fd, F_SETOWN_EX, &owner) != 0 ||
        fcntl(fd, F_SETSIG, HWWRITE_ANCHOR_SIGNAL) != 0 ||
        fcntl(fd, F_SETFL, flags | O_ASYNC | O_NONBLOCK) != 0 ||
        ioctl(fd, PERF_EVENT_IOC_RESET, 0) != 0 ||
        ioctl(fd, PERF_EVENT_IOC_ENABLE, 0) != 0) {
        fprintf(stderr, "[HWWRITE_ANCHOR] configure failed errno=%d\n", errno);
        close(fd);
        return -1;
    }
    g_hwwrite_anchor_fd = fd;
    fprintf(stderr, "[HWWRITE_ANCHOR_ARM] rip=0x%016" PRIXPTR
                    " offset=0x%" PRIX64 " fd=%d signal=%d\n",
            rip, g_hwwrite_slot_offset, fd, HWWRITE_ANCHOR_SIGNAL);
    return 0;
}

void disable_anchor_exec_watchpoint(void) {
    if (g_hwwrite_anchor_fd < 0) return;
    (void)ioctl(g_hwwrite_anchor_fd, PERF_EVENT_IOC_DISABLE, 0);
    close(g_hwwrite_anchor_fd);
    g_hwwrite_anchor_fd = -1;
}

void anchor_hwbp_handler(int signal_number, siginfo_t* info,
                                void* context_ptr) {
    (void)signal_number;
    if (!context_ptr || !info || g_hwwrite_anchor_fd < 0 ||
        info->si_fd != g_hwwrite_anchor_fd)
        return;
    ucontext_t* ctx = (ucontext_t*)context_ptr;
    greg_t* raw = ctx->uc_mcontext.gregs;
    uint64_t rsp_now = (uint64_t)raw[REG_RSP];
    uintptr_t rel_ea = (uintptr_t)(rsp_now + g_hwwrite_slot_offset);
    disable_anchor_exec_watchpoint();
    g_hwwrite_ea = rel_ea;
    uint64_t value_before_watch = load_memory_value(rel_ea, 8);
    fprintf(stderr, "[HWWRITE_ANCHOR] at_rip=0x%016" PRIXPTR
                    " rsp=0x%016" PRIX64 " offset=0x%" PRIX64
                    " ea=0x%016" PRIXPTR " value_before_watch=0x%016" PRIX64 "\n",
            (uintptr_t)raw[REG_RIP], rsp_now, g_hwwrite_slot_offset, rel_ea,
            value_before_watch);
    g_hwwrite_armed = install_hwwrite_watchpoint(rel_ea) == 0 ? 1 : 0;
}

/* Consumer anchor: a *native* execute HWBP at the load that consumes the slot.
 * On the hit it records the value read and the current write-hit count, so the
 * driver can pick the write that actually reaches the read (temporal + value
 * differentiator) instead of guessing from RIP order alone. */
int g_hwwrite_consumer_fd = -1;
uintptr_t g_hwwrite_consumer_rip = 0;

int install_consumer_exec_watchpoint(uintptr_t rip) {
    struct perf_event_attr attr;
    if (!rip) return -1;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_BREAKPOINT;
    attr.size = sizeof(attr);
    attr.bp_type = HW_BREAKPOINT_X;
    attr.bp_addr = rip;
    attr.bp_len = sizeof(long);
    attr.sample_period = 1;
    attr.wakeup_events = 1;
    attr.disabled = 0;
    attr.exclude_kernel = 1;
    attr.exclude_hv = 1;
    int fd = (int)syscall(__NR_perf_event_open, &attr, gettid(), -1, -1,
                          PERF_FLAG_FD_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "[HWWRITE_CONSUMER] perf_event_open failed errno=%d\n", errno);
        return -1;
    }
    struct f_owner_ex owner = { .type = F_OWNER_TID, .pid = gettid() };
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fcntl(fd, F_SETOWN_EX, &owner) != 0 ||
        fcntl(fd, F_SETSIG, HWWRITE_CONSUMER_SIGNAL) != 0 ||
        fcntl(fd, F_SETFL, flags | O_ASYNC | O_NONBLOCK) != 0 ||
        ioctl(fd, PERF_EVENT_IOC_RESET, 0) != 0 ||
        ioctl(fd, PERF_EVENT_IOC_ENABLE, 0) != 0) {
        fprintf(stderr, "[HWWRITE_CONSUMER] configure failed errno=%d\n", errno);
        close(fd);
        return -1;
    }
    g_hwwrite_consumer_fd = fd;
    fprintf(stderr, "[HWWRITE_CONSUMER_ARM] rip=0x%016" PRIXPTR
                    " fd=%d signal=%d\n", rip, fd, HWWRITE_CONSUMER_SIGNAL);
    return 0;
}

void disable_consumer_exec_watchpoint(void) {
    if (g_hwwrite_consumer_fd < 0) return;
    (void)ioctl(g_hwwrite_consumer_fd, PERF_EVENT_IOC_DISABLE, 0);
    close(g_hwwrite_consumer_fd);
    g_hwwrite_consumer_fd = -1;
}

void consumer_hwbp_handler(int signal_number, siginfo_t* info,
                                  void* context_ptr) {
    (void)signal_number;
    if (!context_ptr || !info || g_hwwrite_consumer_fd < 0 ||
        info->si_fd != g_hwwrite_consumer_fd)
        return;
    ucontext_t* ctx = (ucontext_t*)context_ptr;
    greg_t* raw = ctx->uc_mcontext.gregs;
    uint64_t val = g_hwwrite_host_ptr
        ? load_memory_value(g_hwwrite_host_ptr, 8)
        : load_memory_value(g_hwwrite_ea, 8);
    /* The consumer's RSP identifies its frame: a stack EA is reused by many
     * frames, so only writes with the same RSP are the same slot. */
    fprintf(stderr, "[HWWRITE_CONSUMER] rip=0x%016" PRIXPTR
                    " value=0x%016" PRIX64 " rsp=0x%016" PRIX64
                    " hits=%" PRIu64 "\n",
            (uintptr_t)raw[REG_RIP], val, (uint64_t)raw[REG_RSP], g_hwwrite_hits);
    disable_consumer_exec_watchpoint();
}

/* Opt-in native execute HWBP sequence (perf_event, no code patching). Exactly
 * one address is armed at a time; each hit disables/closes that HWBP and arms
 * the next address, preserving the requested sequence with one debug slot.
 * Example: LWK_EXEC_PROBE_RIP=0x14069D466,0x14069D47A,0x14069D48E */
EXEC_PROBE_ENTRY g_exec_probe_entries[EXEC_PROBE_MAX_RIPS];
unsigned g_exec_probe_count = 0;
volatile sig_atomic_t g_exec_probe_next = 0;
uint64_t g_exec_probe_hits = 0;
struct sigaction g_exec_probe_old_action;
int g_exec_probe_action_installed = 0;

int exec_probe_open_disabled(uintptr_t address) {
    struct perf_event_attr attr;
    if (!address) return -1;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_BREAKPOINT;
    attr.size = sizeof(attr);
    attr.bp_type = HW_BREAKPOINT_X;
    attr.bp_addr = address;
    attr.bp_len = sizeof(long);
    attr.sample_period = 1;
    attr.wakeup_events = 1;
    attr.disabled = 1;
    attr.exclude_kernel = 1;
    attr.exclude_hv = 1;
    int fd = (int)syscall(__NR_perf_event_open, &attr, gettid(),
                          -1, -1, PERF_FLAG_FD_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "[EXEC_PROBE] perf_event_open failed errno=%d\n", errno);
        return -1;
    }
    struct f_owner_ex owner = { .type = F_OWNER_TID, .pid = gettid() };
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fcntl(fd, F_SETOWN_EX, &owner) != 0 ||
        fcntl(fd, F_SETSIG, SIGRTMIN + 8) != 0 ||
        fcntl(fd, F_SETFL, flags | O_ASYNC | O_NONBLOCK) != 0 ||
        ioctl(fd, PERF_EVENT_IOC_RESET, 0) != 0) {
        fprintf(stderr, "[EXEC_PROBE] configure failed errno=%d\n", errno);
        close(fd);
        return -1;
    }
    (void)bp_slot_acquire("exec_probe", 0);
    return fd;
}

void exec_probe_handler(int sig, siginfo_t* info, void* ctx) {
    (void)sig;
    unsigned index = (unsigned)g_exec_probe_next;
    if (index >= g_exec_probe_count || !info ||
        info->si_fd != g_exec_probe_entries[index].fd)
        return;

    ++g_exec_probe_hits;
    ucontext_t* uc = (ucontext_t*)ctx;
    if (uc) {
        greg_t* r = uc->uc_mcontext.gregs;
        fprintf(stderr, "[EXEC_PROBE] index=%u hit=%" PRIu64
                        " rip=0x%016" PRIXPTR " rax=0x%016" PRIX64
                        " rcx=0x%016" PRIX64 " rdx=0x%016" PRIX64
                        " r8=0x%016" PRIX64 " r9=0x%016" PRIX64
                            " r11=0x%016" PRIX64 " r12=0x%016" PRIX64
                            " r13=0x%016" PRIX64 " r15=0x%016" PRIX64
                            " r14=0x%016" PRIX64 " rsi=0x%016" PRIX64
                            " rdi=0x%016" PRIX64
                            " rsp=0x%016" PRIX64 " eflags=0x%016" PRIX64
                            " step=%" PRIu64 " trace_active=%d"
                            " guest_flags=0x%016" PRIX64
                            " tracer_mask=0x%016" PRIX64
                            " guest_db=%" PRIu64 " delivered_db=%" PRIu64 "\n",
                    index, g_exec_probe_hits, g_exec_probe_entries[index].rip,
                    (uint64_t)r[REG_RAX], (uint64_t)r[REG_RCX],
                    (uint64_t)r[REG_RDX], (uint64_t)r[REG_R8],
                    (uint64_t)r[REG_R9], (uint64_t)r[REG_R11],
                    (uint64_t)r[REG_R12], (uint64_t)r[REG_R13],
                    (uint64_t)r[REG_R15], (uint64_t)r[REG_R14],
                    (uint64_t)r[REG_RSI], (uint64_t)r[REG_RDI],
                    (uint64_t)r[REG_RSP],
                    (uint64_t)r[REG_EFL], g_p33_step, (int)g_trace_active,
                    g_debug_flags_initialized
                        ? lwk_debug_flags_guest_visible(&g_debug_flags) : 0,
                    g_debug_flags_initialized
                        ? g_debug_flags.tracer_forced_mask : 0,
                    g_guest_db_count, g_guest_db_delivered_count);
    }

    const char* slot_env = getenv("LWK_EXEC_PROBE_DUMP_RSP");
    if (slot_env && *slot_env && uc) {
        greg_t* sr = uc->uc_mcontext.gregs;
        uintptr_t srsp = (uintptr_t)sr[REG_RSP];
        fprintf(stderr, "[EXEC_PROBE_SLOTS] rip=0x%016" PRIXPTR
                        " rsp=0x%016" PRIXPTR,
                (uintptr_t)sr[REG_RIP], srsp);
        const char* c = slot_env;
        while (*c) {
            char* end = NULL;
            unsigned long long off = strtoull(c, &end, 0);
            if (end == c) break;
            uint64_t v = load_memory_value(srsp + (uintptr_t)off, 8);
            fprintf(stderr, " [rsp+0x%llX]=0x%016" PRIX64, off, v);
            c = end;
            while (*c == ',' || *c == ' ' || *c == '\t') ++c;
        }
        fprintf(stderr, "\n");
    }

    const char* ea_env = getenv("LWK_EXEC_PROBE_DUMP_EA");
    if (ea_env && *ea_env && uc) {
        /* Dump absolute guest EAs at a probe hit and classify the qword: a host
         * address in an IAT slot is exactly the contract violation we track, so
         * report both the raw value and its classification. */
        extern bool runtime_host_to_guest(const void* host, uint64_t* guest_out);
        fprintf(stderr, "[EXEC_PROBE_EA] rip=0x%016" PRIXPTR,
                (uintptr_t)uc->uc_mcontext.gregs[REG_RIP]);
        const char* c = ea_env;
        while (*c) {
            char* end = NULL;
            uint64_t ea = strtoull(c, &end, 0);
            if (end == c) break;
            uint64_t v = load_memory_value((uintptr_t)ea, 8);
            uint64_t g = 0;
            int host_maps = runtime_host_to_guest((const void*)(uintptr_t)v, &g);
            fprintf(stderr, " [0x%llX]=0x%016" PRIX64 "(%s)",
                    (unsigned long long)ea, v,
                    host_maps ? "HOST-maps-to-guest" : "not-a-known-host-backing");
            c = end;
            while (*c == ',' || *c == ' ' || *c == '\t') ++c;
        }
        fprintf(stderr, "\n");
    }

    const char* flip_env = getenv("LWK_EXEC_PROBE_FLIP_ZF_RIP");
    if (flip_env && *flip_env && uc &&
        strtoull(flip_env, NULL, 0) == g_exec_probe_entries[index].rip) {
        greg_t* fr = uc->uc_mcontext.gregs;
        unsigned zf_before = (unsigned)((fr[REG_EFL] >> 6) & 1u);
        fr[REG_EFL] ^= (greg_t)0x40;
        fprintf(stderr, "[EXEC_PROBE_FLIP] rip=0x%016" PRIXPTR
                        " zf_before=%u zf_after=%u\n",
                (uintptr_t)fr[REG_RIP], zf_before,
                (unsigned)((fr[REG_EFL] >> 6) & 1u));
    }

    /* Test-only mutation (SOP §6): LWK_EXEC_PROBE_SET_REG=rip:reg=value or
     * rip:reg^=value, ';'-separated. Applied to the probe's ucontext, so it
     * takes effect before the instruction at rip executes. Off by default. */
    const char* setreg_env = getenv("LWK_EXEC_PROBE_SET_REG");
    if (setreg_env && *setreg_env && uc) {
        greg_t* sr = uc->uc_mcontext.gregs;
        const char* spec = setreg_env;
        while (*spec) {
            char* end = NULL;
            uintptr_t rip = (uintptr_t)strtoull(spec, &end, 0);
            if (end == spec || *end != ':') break;
            const char* p = end + 1;
            char name[8] = {0};
            size_t n = 0;
            while (*p && *p != '=' && *p != '^' && n < sizeof(name) - 1)
                name[n++] = *p++;
            int xor_op = (*p == '^');
            if (*p == '^') ++p;
            if (*p != '=') break;
            unsigned long long val = strtoull(p + 1, &end, 0);
            if (rip == g_exec_probe_entries[index].rip) {
                int reg = -1;
                static const struct { const char* n; int r; } names[] = {
                    {"rax", REG_RAX}, {"rcx", REG_RCX}, {"rdx", REG_RDX},
                    {"rbx", REG_RBX}, {"rsp", REG_RSP}, {"rbp", REG_RBP},
                    {"rsi", REG_RSI}, {"rdi", REG_RDI}, {"r8", REG_R8},
                    {"r9", REG_R9}, {"r10", REG_R10}, {"r11", REG_R11},
                    {"r12", REG_R12}, {"r13", REG_R13}, {"r14", REG_R14},
                    {"r15", REG_R15}};
                for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i)
                    if (strcmp(name, names[i].n) == 0) reg = names[i].r;
                if (reg >= 0) {
                    uint64_t before = (uint64_t)sr[reg];
                    sr[reg] = xor_op ? (greg_t)(before ^ (uint64_t)val)
                                     : (greg_t)val;
                    fprintf(stderr, "[EXEC_PROBE_SET] rip=0x%016" PRIXPTR
                                    " reg=%s op=%s before=0x%016" PRIX64
                                    " after=0x%016" PRIX64 "\n",
                            rip, name, xor_op ? "xor" : "set", before,
                            (uint64_t)sr[reg]);
                }
            }
            spec = end;
            while (*spec == ';' || *spec == ' ' || *spec == '\t') ++spec;
        }
    }

    /* Focused counterfactual for the load at 0x2ADE37B: increment only the
     * low byte at its effective source address before the instruction runs.
     * This does not alter registers, flags, or control flow directly. */
    const char* inc_load_byte_env = getenv("LWK_EXEC_PROBE_INC_LOAD_BYTE_RIP");
    if (inc_load_byte_env && *inc_load_byte_env && uc &&
        strtoull(inc_load_byte_env, NULL, 0) ==
            g_exec_probe_entries[index].rip) {
        greg_t* mr = uc->uc_mcontext.gregs;
        uintptr_t ea = (uintptr_t)((uint64_t)mr[REG_RAX] +
                                   (uint64_t)mr[REG_RDX] * 2 + 1);
        volatile uint8_t* source = (volatile uint8_t*)ea;
        uint8_t before = *source;
        *source = (uint8_t)(before + 1);
        fprintf(stderr, "[EXEC_PROBE_INC_LOAD_BYTE] rip=0x%016" PRIXPTR
                        " ea=0x%016" PRIXPTR " before=0x%02X after=0x%02X\n",
                (uintptr_t)mr[REG_RIP], ea, before, *source);
    }

    if (g_hwwrite_ea && g_hwwrite_armed != 1 && getenv("LWK_HWWRITE_ARM_AT_PROBE")) {
        g_hwwrite_armed = install_hwwrite_watchpoint(g_hwwrite_ea) == 0 ? 1 : 0;
        fprintf(stderr, "[HWWRITE_ARM_AT_PROBE] index=%u armed=%d\n",
                index, g_hwwrite_armed);
    }

    (void)ioctl(g_exec_probe_entries[index].fd, PERF_EVENT_IOC_DISABLE, 0);
    close(g_exec_probe_entries[index].fd);
    g_exec_probe_entries[index].fd = -1;
    bp_slot_release("exec_probe");
    ++g_exec_probe_next;
    if (getenv("LWK_EXEC_PROBE_START_TRACE") && uc) {
        greg_t* tr = uc->uc_mcontext.gregs;
        GPR_SNAPSHOT current;
        snapshot_regs(tr, &current);
        current.rip = (uintptr_t)tr[REG_RIP];
        g_trace_active = 1;
        g_trace_done = 0;
        g_single_step_disabled = 0;
        if (!g_debug_flags_initialized) {
            lwk_debug_flags_init(&g_debug_flags, current.rflags);
            g_debug_flags_initialized = 1;
        }
        lwk_debug_flags_set_tracer(&g_debug_flags, 1);
        g_prev_rip = current.rip;
        g_prev_regs = current;
        g_guest_tf_before_instruction =
            (guest_visible_rflags(&current) & LWK_X86_EFLAGS_TF) != 0;
        g_guest_tf_before_valid = 1;
        rktrace_emit_pre(&current);
        tracer_resume_flags(tr);
        fprintf(stderr, "[EXEC_PROBE_TRACE_START] rip=0x%016" PRIXPTR
                        " max_steps=%" PRIu64 "\n",
                current.rip, g_trace_max_steps);
        return;
    }
    if ((unsigned)g_exec_probe_next < g_exec_probe_count) {
        unsigned next = (unsigned)g_exec_probe_next;
        g_exec_probe_entries[next].fd = exec_probe_open_disabled(
            g_exec_probe_entries[next].rip);
        if (g_exec_probe_entries[next].fd < 0 ||
            ioctl(g_exec_probe_entries[next].fd, PERF_EVENT_IOC_ENABLE, 0) != 0)
            fprintf(stderr, "[EXEC_PROBE] enable index=%u failed errno=%d\n",
                    next, errno);
        else
            fprintf(stderr, "[EXEC_PROBE_ARMED] index=%u rip=0x%016" PRIXPTR "\n",
                    next, g_exec_probe_entries[next].rip);
    } else {
        fprintf(stderr, "[EXEC_PROBE_DONE] hits=%" PRIu64 "\n",
                g_exec_probe_hits);
    }
}

int install_exec_probe_list(const char* list) {
    if (!list || !*list) return -1;
    const char* cursor = list;
    while (*cursor && g_exec_probe_count < EXEC_PROBE_MAX_RIPS) {
        while (*cursor == ',' || *cursor == ';' || *cursor == ' ' ||
               *cursor == '\t' || *cursor == '\n')
            ++cursor;
        if (!*cursor) break;
        errno = 0;
        char* end = NULL;
        unsigned long long value = strtoull(cursor, &end, 0);
        if (end == cursor || errno != 0 || value == 0) {
            fprintf(stderr, "[EXEC_PROBE] invalid RIP list near '%s'\n", cursor);
            return -1;
        }
        EXEC_PROBE_ENTRY* entry = &g_exec_probe_entries[g_exec_probe_count++];
        entry->rip = (uintptr_t)value;
        entry->fd = -1;
        cursor = end;
        if (*cursor && *cursor != ',' && *cursor != ';' &&
            *cursor != ' ' && *cursor != '\t' && *cursor != '\n') {
            fprintf(stderr, "[EXEC_PROBE] invalid separator near '%s'\n", cursor);
            return -1;
        }
    }
    if (*cursor) {
        fprintf(stderr, "[EXEC_PROBE] too many RIPs (max=%u)\n",
                EXEC_PROBE_MAX_RIPS);
        return -1;
    }
    if (!g_exec_probe_count) return -1;

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = exec_probe_handler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTART;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGRTMIN + 8, &sa, &g_exec_probe_old_action) != 0) {
        fprintf(stderr, "[EXEC_PROBE] sigaction failed errno=%d\n", errno);
        goto fail;
    }
    g_exec_probe_action_installed = 1;
    g_exec_probe_next = 0;
    g_exec_probe_entries[0].fd = exec_probe_open_disabled(
        g_exec_probe_entries[0].rip);
    if (g_exec_probe_entries[0].fd < 0) {
        (void)sigaction(SIGRTMIN + 8, &g_exec_probe_old_action, NULL);
        g_exec_probe_action_installed = 0;
        goto fail;
    }
    if (ioctl(g_exec_probe_entries[0].fd, PERF_EVENT_IOC_ENABLE, 0) != 0) {
        fprintf(stderr, "[EXEC_PROBE] initial enable failed errno=%d\n", errno);
        (void)sigaction(SIGRTMIN + 8, &g_exec_probe_old_action, NULL);
        g_exec_probe_action_installed = 0;
        goto fail;
    }
    fprintf(stderr, "[EXEC_PROBE_SETUP] count=%u sig=%d\n",
            g_exec_probe_count, SIGRTMIN + 8);
    for (unsigned i = 0; i < g_exec_probe_count; ++i)
        fprintf(stderr, "[EXEC_PROBE_RIP] index=%u rip=0x%016" PRIXPTR
                        " state=%s\n", i, g_exec_probe_entries[i].rip,
                i == 0 ? "ARMED" : "queued");
    return 0;

fail:
    for (unsigned i = 0; i < g_exec_probe_count; ++i) {
        if (g_exec_probe_entries[i].fd >= 0) {
            close(g_exec_probe_entries[i].fd);
            g_exec_probe_entries[i].fd = -1;
        }
    }
    g_exec_probe_count = 0;
    return -1;
}

void disable_exec_probe(void) {
    for (unsigned i = 0; i < g_exec_probe_count; ++i) {
        if (g_exec_probe_entries[i].fd >= 0) {
            (void)ioctl(g_exec_probe_entries[i].fd, PERF_EVENT_IOC_DISABLE, 0);
            close(g_exec_probe_entries[i].fd);
            g_exec_probe_entries[i].fd = -1;
        }
    }
    if (g_exec_probe_action_installed) {
        (void)sigaction(SIGRTMIN + 8, &g_exec_probe_old_action, NULL);
        g_exec_probe_action_installed = 0;
    }
    if (g_exec_probe_count)
        fprintf(stderr, "[EXEC_PROBE_TOTAL] hits=%" PRIu64
                        " completed=%u count=%u\n", g_exec_probe_hits,
                (unsigned)g_exec_probe_next, g_exec_probe_count);
    g_exec_probe_count = 0;
}


CPUID_HWBP_ENTRY g_cpuid_hwbp[CPUID_HWBP_MAX];
unsigned g_cpuid_hwbp_count;
unsigned g_cpuid_hwbp_armed;
uintptr_t g_cpuid_hwbp_pending[CPUID_HWBP_MAX];
unsigned g_cpuid_hwbp_pending_count;
struct sigaction g_cpuid_hwbp_old_action;
int g_cpuid_hwbp_sigaction_installed;

int cpuid_hwbp_open(uintptr_t address) {
    struct perf_event_attr attr;
    if (!address) return -1;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_BREAKPOINT;
    attr.size = sizeof(attr);
    attr.bp_type = HW_BREAKPOINT_X;
    attr.bp_addr = address;
    attr.bp_len = sizeof(long);
    attr.sample_period = 1;
    attr.wakeup_events = 1;
    attr.disabled = 1;
    attr.exclude_kernel = 1;
    attr.exclude_hv = 1;
    int fd = (int)syscall(__NR_perf_event_open, &attr, gettid(),
                          -1, -1, PERF_FLAG_FD_CLOEXEC);
    if (fd < 0) return -1;
    struct f_owner_ex owner = { .type = F_OWNER_TID, .pid = gettid() };
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fcntl(fd, F_SETOWN_EX, &owner) != 0 ||
        fcntl(fd, F_SETSIG, SIGRTMIN + 9) != 0 ||
        fcntl(fd, F_SETFL, flags | O_ASYNC | O_NONBLOCK) != 0 ||
        ioctl(fd, PERF_EVENT_IOC_RESET, 0) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

int cpuid_hwbp_arm_one(uintptr_t address, const char* phase,
                               uintptr_t released) {
    int fd = cpuid_hwbp_open(address);
    if (fd < 0) return -1;
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    size_t mmap_len = page * (1 + 8);
    void* mmap_ptr = mmap(NULL, mmap_len, PROT_READ | PROT_WRITE,
                          MAP_SHARED, fd, 0);
    if (mmap_ptr == MAP_FAILED) {
        close(fd);
        return -1;
    }
    if (ioctl(fd, PERF_EVENT_IOC_ENABLE, 0) != 0) {
        munmap(mmap_ptr, mmap_len);
        close(fd);
        return -1;
    }
    if (g_cpuid_hwbp_count >= CPUID_HWBP_MAX) {
        (void)ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
        munmap(mmap_ptr, mmap_len);
        close(fd);
        return -1;
    }
    unsigned index = g_cpuid_hwbp_count++;
    g_cpuid_hwbp[index].address = address;
    g_cpuid_hwbp[index].fd = fd;
    g_cpuid_hwbp[index].mmap = mmap_ptr;
    g_cpuid_hwbp[index].mmap_len = mmap_len;
    ++g_cpuid_hwbp_armed;
    if (released)
        fprintf(stderr, "[CPUID_HWBP_SWAP] phase=%s released=0x%016" PRIXPTR
                        " armed=0x%016" PRIXPTR " index=%u fd=%d armed=%u"
                        " pending=%u\n", phase, released, address, index, fd,
                g_cpuid_hwbp_armed, g_cpuid_hwbp_pending_count);
    else
        fprintf(stderr, "[CPUID_HWBP_SETUP] index=%u rip=0x%016" PRIXPTR
                        " fd=%d armed\n", index, address, fd);
    return (int)index;
}

void cpuid_hwbp_handler(int sig, siginfo_t* info, void* context_ptr) {
    (void)sig;
    if (!info || !context_ptr) return;
    ucontext_t* ctx = (ucontext_t*)context_ptr;
    greg_t* raw = ctx->uc_mcontext.gregs;
    int slot = -1;
    for (unsigned i = 0; i < g_cpuid_hwbp_count; ++i)
        if (g_cpuid_hwbp[i].fd >= 0 && g_cpuid_hwbp[i].fd == info->si_fd) {
            slot = (int)i;
            break;
        }
    if (slot < 0) return;
    uintptr_t rip = (uintptr_t)raw[REG_RIP];
    if (rip != g_cpuid_hwbp[slot].address) {
        fprintf(stderr, "[CPUID_HWBP_MISMATCH] expected=0x%016" PRIXPTR
                        " rip=0x%016" PRIXPTR " signal=%d si_code=%d fd=%d\n",
                g_cpuid_hwbp[slot].address, rip, sig,
                info->si_code, info->si_fd);
        return;
    }
    ULONG leaf = (ULONG)raw[REG_RAX];
    ULONG subleaf = (ULONG)raw[REG_RCX];
    ULONG out[4] = {0, 0, 0, 0};
    cpuid_emu_for_rip(rip, leaf, subleaf, out);
    raw[REG_RAX] = (greg_t)out[0];
    raw[REG_RBX] = (greg_t)out[1];
    raw[REG_RCX] = (greg_t)out[2];
    raw[REG_RDX] = (greg_t)out[3];
    raw[REG_RIP] = (greg_t)(rip + 2);
    ++g_cpuid_emu_count;
    cpuid_emu_note(rip);
    if (g_cpuid_emu_count <= 32)
        fprintf(stderr, "[CPUID_EMU] hwbp rip=0x%016" PRIXPTR
                        " leaf=0x%08X sub=0x%08X -> eax=0x%08X ebx=0x%08X"
                        " ecx=0x%08X edx=0x%08X\n",
                rip, leaf, subleaf, out[0], out[1], out[2], out[3]);
    /* Only four hardware breakpoint slots exist.  Once this site fired, hand
     * its slot to the next queued CPUID site (late .grfn1 sites execute after
     * the startup helper sites).  Remaining armed sites stay armed. */
    if (g_cpuid_hwbp_pending_count > 0) {
        int old_fd = g_cpuid_hwbp[slot].fd;
        uintptr_t released = g_cpuid_hwbp[slot].address;
        g_cpuid_hwbp[slot].fd = -1;
        if (old_fd >= 0) {
            (void)ioctl(old_fd, PERF_EVENT_IOC_DISABLE, 0);
            close(old_fd);
            --g_cpuid_hwbp_armed;
        }
        if (g_cpuid_hwbp[slot].mmap &&
            g_cpuid_hwbp[slot].mmap != MAP_FAILED) {
            munmap(g_cpuid_hwbp[slot].mmap, g_cpuid_hwbp[slot].mmap_len);
            g_cpuid_hwbp[slot].mmap = MAP_FAILED;
            g_cpuid_hwbp[slot].mmap_len = 0;
        }
        uintptr_t next = g_cpuid_hwbp_pending[0];
        for (unsigned i = 1; i < g_cpuid_hwbp_pending_count; ++i)
            g_cpuid_hwbp_pending[i - 1] = g_cpuid_hwbp_pending[i];
        --g_cpuid_hwbp_pending_count;
        if (cpuid_hwbp_arm_one(next, "after_hit", released) < 0) {
            fprintf(stderr, "[CPUID_HWBP_SWAP_FAIL] released=0x%016" PRIXPTR
                            " next=0x%016" PRIXPTR " errno=%d\n",
                    released, next, errno);
        }
    } else if (g_cpuid_hwbp[slot].fd >= 0) {
        /* Keep this site active across repeated executions: drain the
         * sampling ring and refresh the one-period breakpoint. */
        if (g_cpuid_hwbp[slot].mmap &&
            g_cpuid_hwbp[slot].mmap != MAP_FAILED) {
            struct perf_event_mmap_page* meta =
                (struct perf_event_mmap_page*)g_cpuid_hwbp[slot].mmap;
            __u64 head = meta->data_head;
            __sync_synchronize();
            meta->data_tail = head;
        }
        (void)ioctl(g_cpuid_hwbp[slot].fd, PERF_EVENT_IOC_REFRESH, 1);
    }
    /* A pending LWK_HWWRITE_EA watchpoint could not open at startup because
     * the four CPUID hardware slots were all armed.  Once the queued CPUID
     * sites are exhausted, retire this hit site and hand its slot to the
     * write watchpoint. */
    if (g_cpuid_hwbp_pending_count == 0 && g_hwwrite_ea &&
        g_hwwrite_armed != 1 && g_hwwrite_fd < 0) {
        int old_fd = g_cpuid_hwbp[slot].fd;
        uintptr_t released = g_cpuid_hwbp[slot].address;
        g_cpuid_hwbp[slot].fd = -1;
        if (old_fd >= 0) {
            (void)ioctl(old_fd, PERF_EVENT_IOC_DISABLE, 0);
            close(old_fd);
            --g_cpuid_hwbp_armed;
        }
        int hw_rc = install_hwwrite_watchpoint(g_hwwrite_ea);
        g_hwwrite_armed = (hw_rc == 0) ? 1 : 0;
        fprintf(stderr, "[HWWRITE_ARM_AFTER_CPUID] released=0x%016" PRIXPTR
                        " ea=0x%016" PRIXPTR " armed=%d\n",
                released, g_hwwrite_ea, g_hwwrite_armed);
    }
}

void release_cpuid_hwbp(void) {
    for (unsigned i = 0; i < g_cpuid_hwbp_count; ++i) {
        if (g_cpuid_hwbp[i].fd >= 0) {
            (void)ioctl(g_cpuid_hwbp[i].fd, PERF_EVENT_IOC_DISABLE, 0);
            close(g_cpuid_hwbp[i].fd);
            g_cpuid_hwbp[i].fd = -1;
        }
        if (g_cpuid_hwbp[i].mmap && g_cpuid_hwbp[i].mmap != MAP_FAILED) {
            munmap(g_cpuid_hwbp[i].mmap, g_cpuid_hwbp[i].mmap_len);
            g_cpuid_hwbp[i].mmap = MAP_FAILED;
            g_cpuid_hwbp[i].mmap_len = 0;
        }
    }
    if (g_cpuid_hwbp_count) {
        if (g_cpuid_hwbp_sigaction_installed)
            (void)sigaction(SIGRTMIN + 9, &g_cpuid_hwbp_old_action, NULL);
        g_cpuid_hwbp_sigaction_installed = 0;
        fprintf(stderr, "[CPUID_HWBP_RELEASE] count=%u\n",
                g_cpuid_hwbp_count);
    }
    for (size_t i = 0; i < g_cpuid_emu_rva_count; ++i)
        fprintf(stderr, "[CPUID_SITE_HITS] rva=0x%08" PRIX32
                        " hits=%" PRIu64 "\n",
                g_cpuid_emu_rvas[i], g_cpuid_emu_hits[i]);
    g_cpuid_hwbp_count = 0;
    g_cpuid_hwbp_armed = 0;
    g_cpuid_hwbp_pending_count = 0;
}

int install_cpuid_hwbp(void) {
    const char* env = getenv("LWK_CPUID_HWBP");
    if (env && strcmp(env, "0") == 0) return 0;
    if (!g_image_base) return 0;
    uintptr_t addresses[CPUID_HWBP_MAX] = {0};
    unsigned count = 0;
    if (env && *env) {
        const char* cursor = env;
        while (*cursor && count < CPUID_HWBP_MAX) {
            while (*cursor == ',' || *cursor == ' ' || *cursor == '\t')
                ++cursor;
            if (!*cursor) break;
            char* end = NULL;
            unsigned long long v = strtoull(cursor, &end, 0);
            if (end == cursor) break;
            addresses[count++] = (uintptr_t)v;
            cursor = end;
        }
    } else {
        /* Default CPUID sites for the known target builds.  Select by the
         * actual 0F A2 bytes at each candidate RVA so a build never arms a
         * v1.19 site in v1.18 (or vice versa).  This is the validated v1.19
         * set: v1.19 executes four .text sites during core init plus three
         * .grfn1 sites (one later leaf 0x80000008 site after the
         * physical-address scan). */
        for (size_t i = 0;
             i < sizeof(g_cpuid_site_rvas) / sizeof(g_cpuid_site_rvas[0]) &&
             count < CPUID_HWBP_MAX;
             ++i) {
            uintptr_t addr = g_image_base + (uintptr_t)g_cpuid_site_rvas[i];
            if (!g_image_end || addr + 2 > g_image_end) continue;
            const uint8_t* code =
                (const uint8_t*)lwk_address_space_translate_read(addr, 2);
            if (!code) code = (const uint8_t*)addr;
            if (code && code[0] == 0x0f && code[1] == 0xa2)
                addresses[count++] = addr;
        }
    }
    if (!count) return 0;
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = cpuid_hwbp_handler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTART;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGRTMIN + 9, &sa, &g_cpuid_hwbp_old_action) != 0) {
        fprintf(stderr, "[CPUID_HWBP_SETUP] sigaction failed errno=%d\n", errno);
        return -1;
    }
    g_cpuid_hwbp_sigaction_installed = 1;
    g_cpuid_hwbp_count = 0;
    g_cpuid_hwbp_armed = 0;
    g_cpuid_hwbp_pending_count = 0;
    for (unsigned i = 0; i < count; ++i) {
        if (g_cpuid_hwbp_armed < CPUID_HWBP_HW_SLOTS &&
            cpuid_hwbp_arm_one(addresses[i], NULL, 0) >= 0)
            continue;
        if (g_cpuid_hwbp_pending_count < CPUID_HWBP_MAX) {
            g_cpuid_hwbp_pending[g_cpuid_hwbp_pending_count++] = addresses[i];
            fprintf(stderr, "[CPUID_HWBP_QUEUED] rip=0x%016" PRIXPTR
                            " pending=%u\n", addresses[i],
                    g_cpuid_hwbp_pending_count);
        }
    }
    if (!g_cpuid_hwbp_armed) {
        (void)sigaction(SIGRTMIN + 9, &g_cpuid_hwbp_old_action, NULL);
        g_cpuid_hwbp_sigaction_installed = 0;
        fprintf(stderr, "[CPUID_HWBP_UNAVAILABLE] sites=%u reason=perf_unavailable\n",
                count);
        return -1;
    }
    return 0;
}

int install_frame_return_breakpoint(FRAME_RETURN_BREAKPOINT* bp,
                                           uintptr_t address) {
    struct perf_event_attr attr;
    if (!bp || !address) return -1;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_BREAKPOINT;
    attr.size = sizeof(attr);
    attr.bp_type = HW_BREAKPOINT_X;
    attr.bp_addr = address;
    /* x86 perf execution breakpoints require sizeof(long) on this kernel. */
    attr.bp_len = sizeof(long);
    attr.sample_period = 1;
    attr.wakeup_events = 1;
    attr.disabled = 1;
    attr.exclude_kernel = 1;
    attr.exclude_hv = 1;
    bp->fd = (int)syscall(__NR_perf_event_open, &attr, 0, -1, -1, 0);
    if (bp->fd < 0) return -1;
    bp->address = address;
    if (fcntl(bp->fd, F_SETFL, O_ASYNC | O_NONBLOCK) != 0 ||
        fcntl(bp->fd, F_SETOWN, getpid()) != 0 ||
        fcntl(bp->fd, F_SETSIG, SIGTRAP) != 0 ||
        ioctl(bp->fd, PERF_EVENT_IOC_RESET, 0) != 0 ||
        ioctl(bp->fd, PERF_EVENT_IOC_ENABLE, 0) != 0) {
        close(bp->fd);
        bp->fd = -1;
        return -1;
    }
    (void)bp_slot_acquire("frame_return", 0);
    return 0;
}

int install_cmov_sink_probe(CMOV_SINK_PROBE* probe, uintptr_t address) {
    if (!probe || !address) return -1;
    FRAME_RETURN_BREAKPOINT bp = {
        .fd = -1,
        .address = address,
    };
    if (install_frame_return_breakpoint(&bp, address) != 0) return -1;
    probe->fd = bp.fd;
    probe->address = address;
    probe->hits = 0;
    probe->captured = 0;
    return 0;
}

int cmov_sink_probe_hit(uintptr_t rip, const greg_t* raw) {
    if (!raw) return 0;
    for (unsigned i = 0; i < g_cmov_sink_probe_count; ++i) {
        CMOV_SINK_PROBE* probe = &g_cmov_sink_probes[i];
        if (probe->fd < 0 || probe->address != rip) continue;
        ++probe->hits;
        probe->rip = rip;
        probe->rflags = (uint64_t)raw[REG_EFL];
        probe->rcx = (uint64_t)raw[REG_RCX];
        probe->r13 = (uint64_t)raw[REG_R13];
        probe->rsp = (uint64_t)raw[REG_RSP];
        probe->rsp70 = *(const volatile uint64_t*)((uintptr_t)raw[REG_RSP] + 0x70);
        probe->captured = 1;
        (void)ioctl(probe->fd, PERF_EVENT_IOC_DISABLE, 0);
        close(probe->fd);
        probe->fd = -1;
        ++g_cmov_sink_probe_next;
        if (g_cmov_sink_probe_next < g_cmov_sink_probe_count) {
            CMOV_SINK_PROBE* next = &g_cmov_sink_probes[g_cmov_sink_probe_next];
            (void)install_cmov_sink_probe(next, next->address);
        }
        return 1;
    }
    return 0;
}

void disable_cmov_sink_probes(void) {
    for (unsigned i = 0; i < g_cmov_sink_probe_count; ++i) {
        if (g_cmov_sink_probes[i].fd >= 0) {
            (void)ioctl(g_cmov_sink_probes[i].fd, PERF_EVENT_IOC_DISABLE, 0);
            close(g_cmov_sink_probes[i].fd);
            g_cmov_sink_probes[i].fd = -1;
        }
    }
    g_cmov_sink_probe_count = 0;
    g_cmov_sink_probe_next = 0;
}

int trace_ignore_parse_u64(const char* text, uintptr_t* out) {
    if (!text || !*text || !out) return 0;
    char* end = NULL;
    unsigned long long value = strtoull(text, &end, 0);
    if (end == text) return 0;
    *out = (uintptr_t)value;
    return 1;
}

int configure_trace_ignore_pairs(void) {
    g_trace_ignore_pair_count = 0;
    const char* list = getenv("LWK_TRACE_IGNORE_PAIRS");
    if (list && *list) {
        const char* cursor = list;
        while (*cursor && g_trace_ignore_pair_count < TRACE_IGNORE_MAX_PAIRS) {
            while (*cursor == ',' || *cursor == ';' || *cursor == ' ' ||
                   *cursor == '\t' || *cursor == '\n')
                ++cursor;
            if (!*cursor) break;
            const char* sep = cursor;
            while (*sep && *sep != ':') ++sep;
            if (*sep != ':') break;
            char start_buf[32];
            size_t start_len = (size_t)(sep - cursor);
            if (start_len == 0 || start_len >= sizeof(start_buf)) break;
            memcpy(start_buf, cursor, start_len);
            start_buf[start_len] = '\0';
            const char* exit_begin = sep + 1;
            const char* exit_end = exit_begin;
            while (*exit_end && *exit_end != ',' && *exit_end != ';')
                ++exit_end;
            char exit_buf[32];
            size_t exit_len = (size_t)(exit_end - exit_begin);
            if (exit_len == 0 || exit_len >= sizeof(exit_buf)) break;
            memcpy(exit_buf, exit_begin, exit_len);
            exit_buf[exit_len] = '\0';
            uintptr_t start = 0, exit_rip = 0;
            if (trace_ignore_parse_u64(start_buf, &start) &&
                trace_ignore_parse_u64(exit_buf, &exit_rip) &&
                start && exit_rip) {
                TRACE_IGNORE_PAIR* pair =
                    &g_trace_ignore_pairs[g_trace_ignore_pair_count++];
                pair->start_rip = start;
                pair->end_rip = exit_rip;
                pair->fd = -1;
            }
            cursor = exit_end;
        }
    }
    if (g_trace_ignore_pair_count == 0) {
        uintptr_t start = 0, exit_rip = 0;
        if (trace_ignore_parse_u64(getenv("LWK_TRACE_IGNORE_START_RIP"),
                                   &start) &&
            trace_ignore_parse_u64(getenv("LWK_TRACE_IGNORE_EXIT_RIP"),
                                   &exit_rip) &&
            start && exit_rip) {
            g_trace_ignore_pairs[0].start_rip = start;
            g_trace_ignore_pairs[0].end_rip = exit_rip;
            g_trace_ignore_pairs[0].fd = -1;
            g_trace_ignore_pair_count = 1;
        }
    }
    for (unsigned i = 0; i < g_trace_ignore_pair_count; ++i)
        fprintf(stderr, "[TRACE_IGNORE_PAIR] #%u start=0x%016" PRIXPTR
                        " exit=0x%016" PRIXPTR "\n",
                i, g_trace_ignore_pairs[i].start_rip,
                g_trace_ignore_pairs[i].end_rip);
    g_trace_ignore_configured = g_trace_ignore_pair_count > 0;
    return (int)g_trace_ignore_pair_count;
}

int configure_trace_allow_pairs(void) {
    g_trace_allow_count = 0;
    const char* list = getenv("LWK_TRACE_ALLOW_PAIRS");
    if (list && *list) {
        const char* cursor = list;
        while (*cursor && g_trace_allow_count < TRACE_ALLOW_MAX_REGIONS) {
            while (*cursor == ',' || *cursor == ';' || *cursor == ' ' ||
                   *cursor == '\t' || *cursor == '\n')
                ++cursor;
            if (!*cursor) break;
            const char* sep = cursor;
            while (*sep && *sep != ':') ++sep;
            if (*sep != ':') break;
            char start_buf[32];
            size_t start_len = (size_t)(sep - cursor);
            if (start_len == 0 || start_len >= sizeof(start_buf)) break;
            memcpy(start_buf, cursor, start_len);
            start_buf[start_len] = '\0';
            const char* exit_begin = sep + 1;
            const char* exit_end = exit_begin;
            while (*exit_end && *exit_end != ',' && *exit_end != ';')
                ++exit_end;
            char exit_buf[32];
            size_t exit_len = (size_t)(exit_end - exit_begin);
            if (exit_len == 0 || exit_len >= sizeof(exit_buf)) break;
            memcpy(exit_buf, exit_begin, exit_len);
            exit_buf[exit_len] = '\0';
            uintptr_t start = 0, exit_rip = 0;
            if (trace_ignore_parse_u64(start_buf, &start) &&
                trace_ignore_parse_u64(exit_buf, &exit_rip) && start && exit_rip) {
                TRACE_ALLOW_REGION* region = &g_trace_allow_regions[g_trace_allow_count++];
                region->start_rip = start;
                region->exit_rip = exit_rip;
                region->fd = -1;
            }
            cursor = exit_end;
        }
    }
    const char* max_env = getenv("LWK_TRACE_ALLOW_MAX");
    if (max_env && *max_env) {
        char* end = NULL;
        unsigned long long value = strtoull(max_env, &end, 0);
        if (end != max_env && value > 0) g_trace_allow_max = value;
    }
    const char* step_over_env = getenv("LWK_TRACE_ALLOW_STEP_OVER");
    g_trace_allow_step_over = step_over_env && *step_over_env &&
                              strcmp(step_over_env, "0") != 0;
    for (unsigned i = 0; i < g_trace_allow_count; ++i)
        fprintf(stderr, "[TRACE_ALLOW_PAIR] #%u start=0x%016" PRIXPTR
                        " exit=0x%016" PRIXPTR "\n",
                i, g_trace_allow_regions[i].start_rip,
                g_trace_allow_regions[i].exit_rip);
    g_trace_allow_configured = g_trace_allow_count > 0;
    return (int)g_trace_allow_count;
}

void trace_ignore_async_handler(int signal_number, siginfo_t* info,
                                       void* context_ptr) {
    ++g_trace_ignore_signal_hits;
    g_trace_ignore_signal_active = g_trace_ignore_region.active;
    g_trace_ignore_signal_fd = info ? info->si_fd : -1;
    g_trace_ignore_signal_rip = context_ptr
        ? (uintptr_t)((ucontext_t*)context_ptr)->uc_mcontext.gregs[REG_RIP] : 0;
    if (!context_ptr || !info || info->si_fd != g_trace_ignore_fd ||
        g_trace_ignore_signal_rip != g_trace_ignore_region.end_rip)
        return;
    ucontext_t* context = (ucontext_t*)context_ptr;
    greg_t* raw = context->uc_mcontext.gregs;
    g_trace_ignore_exit_guest_tf =
        (lwk_debug_flags_guest_visible(&g_debug_flags) &
         LWK_X86_EFLAGS_TF) != 0;
    g_trace_ignore_debug_capture = 1;
    trace_ignore_debug_snapshot(IGNDBG_SIGRT_PRE, signal_number, info, raw,
                                 g_guest_tf_before_instruction,
                                 (raw[REG_EFL] & LWK_X86_EFLAGS_TF) != 0, 0);
    g_trace_ignore_region.active = 0;
    ++g_trace_ignore_region.exit_count;
    fprintf(stderr, "[VIRTUALIZE] kind=IGNORE_EXIT from=0x%016" PRIXPTR
                    " to=0x%016" PRIXPTR " actual=1 round=%" PRIu64 "\n",
            g_trace_ignore_region.start_rip, g_trace_ignore_signal_rip,
            g_trace_ignore_region.exit_count);
    /* Native step-out must use the same fault path as the no-step run. */
    g_trace_active = g_trace_ignore_async.trace_active_before;
    /* Disarm and release the exit breakpoint; it is opened again on the next
     * matching start so only one slot is held at a time. */
    (void)ioctl(info->si_fd, PERF_EVENT_IOC_DISABLE, 0);
    close(info->si_fd);
    bp_slot_release("ignore_exit");
    if (g_trace_ignore_active_pair >= 0 &&
        g_trace_ignore_active_pair < (int)g_trace_ignore_pair_count)
        g_trace_ignore_pairs[g_trace_ignore_active_pair].fd = -1;
    g_trace_ignore_active_pair = -1;
    g_trace_ignore_fd = -1;
    g_trace_ignore_signal_valid = 1;
    trace_ignore_set_state(TRACE_IGNORE_REARM_PENDING,
                           IGNORE_WRITE_SIGRT_EXIT,
                           g_trace_ignore_signal_rip);
    g_trace_ignore_async.exit_hits++;
    g_trace_ignore_async.signal_valid = 1;
    g_trace_ignore_async.rearm_pending = 1;
    raw[REG_EFL] |= (greg_t)(X86_EFLAGS_RF | LWK_X86_EFLAGS_TF);
    /* Preserve guest ownership separately; the TF added below belongs to the
     * tracer and is reconciled by the first SIGTRAP after the exit signal. */
    g_guest_tf_before_instruction = g_trace_ignore_exit_guest_tf;
    g_guest_tf_before_valid = 1;
    trace_ignore_debug_snapshot(IGNDBG_SIGRT_POST_RAW, signal_number, info, raw,
                                g_guest_tf_before_instruction, 1, 0);
    trace_ignore_debug_snapshot(IGNDBG_SIGRT_POST_DEBUG, signal_number, info, raw,
                                g_guest_tf_before_instruction, 1, 0);
}

void tf_slot_hwbp_handler(int signal_number, siginfo_t* info,
                                 void* context_ptr) {
    (void)signal_number;
    if (g_tf_slot_watch_done) return;
    if (!context_ptr || !info || info->si_fd != g_tf_slot_watch_fd) return;
    ucontext_t* ctx = (ucontext_t*)context_ptr;
    greg_t* raw = ctx->uc_mcontext.gregs;
    uintptr_t writer_rip = (uintptr_t)raw[REG_RIP];
    if (!lwk_address_space_is_guest_exec(writer_rip)) {
        ++g_tf_slot_watch_host_hits;
        if (g_tf_slot_watch_host_hits <= 4)
            fprintf(stderr, "[TF_SLOT_HWBP_HOST_IGNORED] rip=0x%016" PRIXPTR
                            " ea=0x%016" PRIXPTR " count=%" PRIu64 "\n",
                    writer_rip, g_tf_slot_watch_ea, g_tf_slot_watch_host_hits);
        return;
    }
    uint64_t slot_value = load_memory_value(g_tf_slot_watch_ea, 8);
    if ((slot_value & LWK_X86_EFLAGS_TF) == 0) return;
    g_tf_slot_watch_done = 1;
    fprintf(stderr,
            "[TF_SLOT_HWBP] ea=0x%016" PRIXPTR " value=0x%016" PRIX64
            " rip=0x%016" PRIXPTR " rsp=0x%016" PRIX64
            " raw_flags=0x%016" PRIX64 " guest_flags=0x%016" PRIX64
            " tracer_mask=0x%016" PRIX64 " prev_rip=0x%016" PRIXPTR
            " step=%" PRIu64 " tid=%d owner_tid=%d\n",
            g_tf_slot_watch_ea, slot_value,
            (uintptr_t)raw[REG_RIP], (uint64_t)raw[REG_RSP],
            (uint64_t)raw[REG_EFL],
            g_debug_flags_initialized
                ? lwk_debug_flags_guest_visible(&g_debug_flags) : 0,
            g_debug_flags_initialized
                ? g_debug_flags.tracer_forced_mask : 0,
            g_prev_rip, g_p33_step, gettid(), getpid());
    uintptr_t post_rip = (uintptr_t)raw[REG_RIP];
    fprintf(stderr, "[TF_SLOT_HWBP_CODE] post_rip=0x%016" PRIXPTR " bytes=",
            post_rip);
    for (int i = -16; i < 16; ++i)
        fprintf(stderr, "%02X", ((const uint8_t*)post_rip)[i]);
    fputc('\n', stderr);
    for (unsigned i = 0; i < 16; ++i)
        fprintf(stderr, "  %s=0x%016" PRIX64 "\n", g_reg_names[i],
                (uint64_t)ctx->uc_mcontext.gregs[g_ucontext_regs[i]]);
    (void)ioctl(g_tf_slot_watch_fd, PERF_EVENT_IOC_DISABLE, 0);
    disable_tf_slot_watchpoint();
}

/* Generic HW write watch handler.  No TF gate: reports the store even while
 * the target is executing natively.  Read-only w.r.t. guest state. */
void drain_hwwrite_ring(void) {
    if (g_hwwrite_mmap == MAP_FAILED) return;
    struct perf_event_mmap_page* meta =
        (struct perf_event_mmap_page*)g_hwwrite_mmap;
    __u64 head = meta->data_head;
    /* Pair the head load with the sample data written by the kernel. */
    __sync_synchronize();
    /* We do not need the samples themselves; advancing the tail discards them
     * and keeps the event from being throttled. */
    meta->data_tail = head;
}

/* Store decoder for the HWWRITE value filter.
 *
 * The data breakpoint traps after the store, so reading memory at the watched
 * address can return the previous value (or a half-updated one when the store
 * is narrower than the read).  Decode the retired instruction and return the
 * value it actually stored when its effective address is `ea`.
 *
 * Covered forms (enough for a hot stack slot): mov r/m,r (88/89),
 * mov r/m,imm (C6/C7), push r64 / push imm, call rel32.  Returns 0 when the
 * instruction cannot be attributed to `ea`, leaving the memory read as-is. */
int hwwrite_store_value(uintptr_t post_rip, const greg_t* raw,
                               uintptr_t ea, uint64_t* out, int* out_width) {
    const uint8_t* code = (const uint8_t*)post_rip;
    if (!code || !out || !out_width) return 0;
    for (int back = 1; back <= 15; ++back) {
        const uint8_t* p = code - back;
        int rex = 0;
        while (*p == 0x66 || *p == 0x67 || *p == 0xF2 || *p == 0xF3 ||
               *p == 0x2E || *p == 0x36 || *p == 0x3E || *p == 0x26 ||
               *p == 0x64 || *p == 0x65 ||
               (*p >= 0x40 && *p <= 0x4F)) {
            if (*p >= 0x40 && *p <= 0x4F) rex = *p;
            ++p;
        }
        const uint8_t op = *p++;
        if (op >= 0x50 && op <= 0x57) {
            if (p != code) continue;              /* no immediate/prefix tail */
            if ((uintptr_t)raw[REG_RSP] != ea) continue;
            int reg = (op - 0x50) | ((rex & 1) ? 8 : 0);
            *out = (uint64_t)raw[g_ucontext_regs[reg]];
            *out_width = 8;
            return 1;
        }
        if (op == 0xE8) {
            if (p + 4 != code) continue;
            if ((uintptr_t)raw[REG_RSP] != ea) continue;
            *out = (uint64_t)post_rip;            /* pushed return address */
            *out_width = 8;
            return 1;
        }
        if (op == 0x6A || op == 0x68) {
            const int imm_len = (op == 0x6A) ? 1 : 4;
            if (p + imm_len != code) continue;
            if ((uintptr_t)raw[REG_RSP] != ea) continue;
            *out = (op == 0x6A)
                ? (uint64_t)(int64_t)(int8_t)p[0]
                : (uint64_t)(int64_t)(int32_t)((uint32_t)p[0] |
                                               ((uint32_t)p[1] << 8) |
                                               ((uint32_t)p[2] << 16) |
                                               ((uint32_t)p[3] << 24));
            *out_width = 8;
            return 1;
        }
        if (op != 0x88 && op != 0x89 && op != 0xC6 && op != 0xC7) continue;
        const uint8_t modrm = *p++;
        const int mod = modrm >> 6;
        const int rm = modrm & 7;
        if (mod == 3) continue;
        int base_reg = rm;
        int index_reg = -1;
        int scale = 1;
        int32_t disp = 0;
        int rip_relative = 0;
        if (rm == 4) {
            const uint8_t sib = *p++;
            base_reg = sib & 7;
            index_reg = ((sib >> 3) & 7) | ((rex & 2) ? 8 : 0);
            scale = 1 << (sib >> 6);
            if (base_reg == 5 && mod == 0) {
                base_reg = -1;                     /* disp32 only */
            }
        } else if (rm == 5 && mod == 0) {
            rip_relative = 1;
        }
        if (mod == 1) {
            disp = (int8_t)*p++;
        } else if (mod == 2 || (rip_relative && mod == 0)) {
            int32_t d = 0;
            memcpy(&d, p, sizeof(d));
            p += 4;
            disp = d;
        }
        const size_t imm_len = (op == 0xC6) ? 1u : (op == 0xC7) ? 4u : 0u;
        if (p + imm_len != code) continue;
        uint64_t addr;
        if (rip_relative) {
            addr = (uint64_t)(uintptr_t)(p + imm_len) + (int64_t)disp;
        } else {
            const uint64_t base_val =
                (base_reg >= 0) ? (uint64_t)raw[g_ucontext_regs[base_reg]] : 0;
            const uint64_t idx_val =
                (index_reg >= 0) ? (uint64_t)raw[g_ucontext_regs[index_reg]] : 0;
            addr = base_val + idx_val * (uint64_t)scale + (int64_t)disp;
        }
        if ((uintptr_t)addr != ea) continue;
        if (op == 0x88 || op == 0x89) {
            const int reg = ((modrm >> 3) & 7) | ((rex & 4) ? 8 : 0);
            *out = (uint64_t)raw[g_ucontext_regs[reg]];
            *out_width = (op == 0x88) ? 1 : ((rex & 8) ? 8 : 4);
        } else {
            *out = (op == 0xC6)
                ? (uint64_t)p[0]
                : (uint64_t)(uint32_t)((uint32_t)p[0] |
                                       ((uint32_t)p[1] << 8) |
                                       ((uint32_t)p[2] << 16) |
                                       ((uint32_t)p[3] << 24));
            *out_width = (op == 0xC6) ? 1 : ((rex & 8) ? 8 : 4);
        }
        return 1;
    }
    return 0;
}

void hwwrite_hwbp_handler(int signal_number, siginfo_t* info,
                                 void* context_ptr) {
    (void)signal_number;
    if (g_hwwrite_done) return;
    /* Same si_fd guard as the TF-slot handler: ignore stray/NULL/mismatched. */
    if (!context_ptr || !info || g_hwwrite_fd < 0 ||
        info->si_fd != g_hwwrite_fd)
        return;
    drain_hwwrite_ring();
    /* A throttled sampling event is re-armed through REFRESH; combined with
     * draining this keeps notifications flowing for both guest and host hits. */
    (void)ioctl(g_hwwrite_fd, PERF_EVENT_IOC_REFRESH, 1);
    ucontext_t* ctx = (ucontext_t*)context_ptr;
    greg_t* raw = ctx->uc_mcontext.gregs;
    uintptr_t writer_rip = (uintptr_t)raw[REG_RIP];
    if (!lwk_address_space_is_guest_exec(writer_rip)) {
        ++g_hwwrite_host_hits;
        if (g_hwwrite_host_hits <= 4)
            fprintf(stderr, "[HWWRITE_HOST_IGNORED] rip=0x%016" PRIXPTR
                            " ea=0x%016" PRIXPTR " count=%" PRIu64 "\n",
                    writer_rip, g_hwwrite_ea, g_hwwrite_host_hits);
        return;
    }
    uint64_t value = g_hwwrite_host_ptr
        ? load_memory_value(g_hwwrite_host_ptr, 8)
        : load_memory_value(g_hwwrite_ea, 8);
    int store_width = 8;
    {
        /* Prefer the value the instruction actually stored: the memory read
         * above can return the previous value (or a partial one for narrow
         * stores), which made the value filter miss the write it was looking
         * for. */
        uint64_t stored = 0;
        int stored_width = 0;
        if (hwwrite_store_value((uintptr_t)raw[REG_RIP], raw, g_hwwrite_ea,
                                &stored, &stored_width)) {
            value = stored;
            store_width = stored_width;
            ++g_hwwrite_decoded;
        }
    }
    ++g_hwwrite_hits;
    /* Optional value filter: on a hot slot, log only the write whose stored
     * value matches, so the one-shot/DUMP_ALL cap is not consumed by churn. */
    if (g_hwwrite_filter_enable && value != g_hwwrite_filter_value)
        return;
    ++g_hwwrite_logged;
    /* One buffered write per hit: the unbuffered multi-fprintf form issues ~20
     * write() syscalls per hit, which is slow enough to let the kernel throttle
     * a dense burst of stores. */
    char line[2048];
    int n = snprintf(line, sizeof(line),
            "[HWWRITE] ea=0x%016" PRIXPTR " value=0x%016" PRIX64
            " rip_writer=0x%016" PRIXPTR " rsp=0x%016" PRIX64
            " prev_rip=0x%016" PRIXPTR " step=%" PRIu64 " tid=%d"
            " hit=%" PRIu64 " dump_all=%d\n",
            g_hwwrite_ea, value, (uintptr_t)raw[REG_RIP],
            (uint64_t)raw[REG_RSP], g_prev_rip, g_p33_step, gettid(),
            g_hwwrite_hits, g_hwwrite_dump_all);
    uintptr_t post_rip = (uintptr_t)raw[REG_RIP];
    n += snprintf(line + n, sizeof(line) - (size_t)n,
                  "[HWWRITE_CODE] post_rip=0x%016" PRIXPTR " bytes=",
                  post_rip);
    for (int i = -16; i < 16 && n < (int)sizeof(line) - 3; ++i)
        n += snprintf(line + n, sizeof(line) - (size_t)n, "%02X",
                      ((const uint8_t*)post_rip)[i]);
    n += snprintf(line + n, sizeof(line) - (size_t)n, "\n");
    for (unsigned i = 0; i < 16 && n < (int)sizeof(line) - 32; ++i)
        n += snprintf(line + n, sizeof(line) - (size_t)n,
                      " %s=0x%016" PRIX64, g_reg_names[i],
                      (uint64_t)ctx->uc_mcontext.gregs[g_ucontext_regs[i]]);
    n += snprintf(line + n, sizeof(line) - (size_t)n, "\n");
    if (n > 0) {
        ssize_t unused = write(STDERR_FILENO, line, (size_t)n);
        (void)unused;
    }
    if (getenv("LWK_HWWRITE_STACK")) {
        char stack_line[2048];
        uintptr_t sp = (uintptr_t)raw[REG_RSP];
        int sn = snprintf(stack_line, sizeof(stack_line),
                          "[HWWRITE_STACK] rip=0x%016" PRIXPTR
                          " rsp=0x%016" PRIXPTR,
                          (uintptr_t)raw[REG_RIP], sp);
        for (unsigned i = 0; i < 32; ++i) {
            if (sn >= (int)sizeof(stack_line) - 40) break;
            uint64_t word = load_memory_value(sp + (uintptr_t)i * 8, 8);
            sn += snprintf(stack_line + sn, sizeof(stack_line) - (size_t)sn,
                           " %02u=0x%016" PRIX64, i, word);
        }
        sn += snprintf(stack_line + sn, sizeof(stack_line) - (size_t)sn, "\n");
        if (sn > 0) (void)write(STDERR_FILENO, stack_line, (size_t)sn);
    }
    if (!g_hwwrite_dump_all || g_hwwrite_logged >= g_hwwrite_max_lines) {
        g_hwwrite_done = 1;
        (void)ioctl(g_hwwrite_fd, PERF_EVENT_IOC_DISABLE, 0);
        disable_hwwrite_watchpoint();
        fprintf(stderr, "[HWWRITE_DONE] hits=%" PRIu64 " logged=%" PRIu64
                        " decoded=%" PRIu64 " final=1\n",
                        g_hwwrite_hits, g_hwwrite_logged, g_hwwrite_decoded);
    }
}

int open_execute_hwbp(uintptr_t address, pid_t tid) {
    struct perf_event_attr attr;
    if (!address) return -1;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_BREAKPOINT;
    attr.size = sizeof(attr);
    attr.bp_type = HW_BREAKPOINT_X;
    attr.bp_addr = address;
    /* Linux x86 requires sizeof(long) for execute breakpoints, even though
     * the underlying DR encoding treats execution as an address event. */
    attr.bp_len = sizeof(long);
    attr.sample_period = 1;
    attr.sample_type = PERF_SAMPLE_IP;
    attr.wakeup_events = 1;
    attr.disabled = 1;
    attr.exclude_kernel = 1;
    attr.exclude_hv = 1;
    g_trace_ignore_attr = attr;
    g_trace_ignore_setup_tid = tid;
    int fd = (int)syscall(SYS_perf_event_open, &attr, tid, -1, -1,
                          PERF_FLAG_FD_CLOEXEC);
    fprintf(stderr, "[TRACE_IGNORE_HWBP_ATTR] tid=%d type=%u size=%u config=%" PRIu64
                    " bp_type=%u bp_addr=0x%016" PRIXPTR " bp_len=%" PRIu64
                    " disabled=%u exclude_user=%u"
                    " exclude_kernel=%u exclude_hv=%u sample_period=%" PRIu64 "\n",
            (int)g_trace_ignore_setup_tid, attr.type, attr.size,
            (uint64_t)attr.config, attr.bp_type, address,
            (uint64_t)attr.bp_len, attr.disabled,
             attr.exclude_user, attr.exclude_kernel, attr.exclude_hv,
            (uint64_t)attr.sample_period);
    if (fd < 0) {
        fprintf(stderr, "[TRACE_IGNORE_HWBP_SETUP] perf_event_open failed"
                        " rip=0x%016" PRIXPTR " errno=%d\n", address, errno);
        return -1;
    }
    struct f_owner_ex owner = {
        .type = F_OWNER_TID,
        .pid = tid,
    };
    g_trace_ignore_signal = SIGRTMIN + 6;
    int file_flags = fcntl(fd, F_GETFL);
    if (file_flags < 0 || fcntl(fd, F_SETFL,
                               file_flags | O_ASYNC | O_NONBLOCK) != 0 ||
        fcntl(fd, F_SETOWN_EX, &owner) != 0 ||
        fcntl(fd, F_SETSIG, g_trace_ignore_signal) != 0 ||
        ioctl(fd, PERF_EVENT_IOC_RESET, 0) != 0) {
        fprintf(stderr, "[TRACE_IGNORE_HWBP_SETUP] configure failed errno=%d\n", errno);
        close(fd);
        return -1;
    }
    /* Opened disabled: enabled in trap_handler() when the start retires. */
    fprintf(stderr, "[TRACE_IGNORE_HWBP_SETUP] target=0x%016" PRIXPTR
                    " slot=DR%d tid=%d fd=%d\n", address,
            g_trace_ignore_region.entry_dr, (int)tid, fd);
    (void)bp_slot_acquire("ignore_exit", 0);
    return fd;
}

/* Execute HWBP at an allow-region start, delivered asynchronously on
 * SIGRTMIN+4 while the process runs native. */
int open_allow_hwbp(uintptr_t address, pid_t tid) {
    struct perf_event_attr attr;
    if (!address) return -1;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_BREAKPOINT;
    attr.size = sizeof(attr);
    attr.bp_type = HW_BREAKPOINT_X;
    attr.bp_addr = address;
    attr.bp_len = sizeof(long);
    attr.sample_period = 1;
    attr.sample_type = PERF_SAMPLE_IP;
    attr.wakeup_events = 1;
    attr.disabled = 1;
    attr.exclude_kernel = 1;
    attr.exclude_hv = 1;
    int fd = (int)syscall(SYS_perf_event_open, &attr, tid, -1, -1,
                          PERF_FLAG_FD_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "[ALLOW_HWBP_SETUP] perf_event_open failed"
                        " rip=0x%016" PRIXPTR " errno=%d\n", address, errno);
        return -1;
    }
    struct f_owner_ex owner = { .type = F_OWNER_TID, .pid = tid };
    int file_flags = fcntl(fd, F_GETFL);
    if (file_flags < 0 || fcntl(fd, F_SETFL, file_flags | O_ASYNC | O_NONBLOCK) != 0 ||
        fcntl(fd, F_SETOWN_EX, &owner) != 0 ||
        fcntl(fd, F_SETSIG, SIGRTMIN + 4) != 0 ||
        ioctl(fd, PERF_EVENT_IOC_RESET, 0) != 0) {
        fprintf(stderr, "[ALLOW_HWBP_SETUP] configure failed errno=%d\n", errno);
        close(fd);
        return -1;
    }
    return fd;
}

/* Step-over support (LWK_TRACE_ALLOW_STEP_OVER): open an execute HWBP on a
 * callee's dynamic return address, delivered on TRACE_ALLOW_RETURN_SIGNAL. */
int open_allow_return_hwbp(uintptr_t address, pid_t tid) {
    struct perf_event_attr attr;
    if (!address) return -1;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_BREAKPOINT;
    attr.size = sizeof(attr);
    attr.bp_type = HW_BREAKPOINT_X;
    attr.bp_addr = address;
    attr.bp_len = sizeof(long);
    attr.sample_period = 1;
    attr.sample_type = PERF_SAMPLE_IP;
    attr.wakeup_events = 1;
    attr.disabled = 1;
    attr.exclude_kernel = 1;
    attr.exclude_hv = 1;
    int fd = (int)syscall(SYS_perf_event_open, &attr, tid, -1, -1,
                          PERF_FLAG_FD_CLOEXEC);
    if (fd < 0) return -1;
    struct f_owner_ex owner = { .type = F_OWNER_TID, .pid = tid };
    int file_flags = fcntl(fd, F_GETFL);
    if (file_flags < 0 || fcntl(fd, F_SETFL, file_flags | O_ASYNC | O_NONBLOCK) != 0 ||
        fcntl(fd, F_SETOWN_EX, &owner) != 0 ||
        fcntl(fd, F_SETSIG, TRACE_ALLOW_RETURN_SIGNAL) != 0 ||
        ioctl(fd, PERF_EVENT_IOC_RESET, 0) != 0 ||
        ioctl(fd, PERF_EVENT_IOC_ENABLE, 0) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* True when the instruction at ``prev_rip`` is a call; on success ``ret_out``
 * is the return address the call pushed (the value at [rsp]). */
int allow_step_over_call_return(uintptr_t prev_rip, uintptr_t rsp,
                                       uintptr_t* ret_out) {
    if (!prev_rip || !ret_out || !trace_rip_is_plausible(prev_rip)) return 0;
    uint8_t bytes[BYTE_SNAPSHOT] = {0};
    copy_instruction_bytes(prev_rip, bytes);
    PREFIX_INFO pfx = parse_prefixes(bytes);
    uint8_t op = bytes[pfx.length];
    uintptr_t ret = (uintptr_t)load_memory_value(rsp, 8);
    if (op == 0xE8) { /* call rel32 */
        if (ret != prev_rip + pfx.length + 5) return 0;
        *ret_out = ret;
        return 1;
    }
    if (op == 0xFF) { /* call r/m64 (ModRM.reg == 2) */
        uint8_t modrm = bytes[pfx.length + 1];
        if (((modrm >> 3) & 7u) != 2u) return 0;
        if (!trace_rip_is_plausible(ret)) return 0;
        *ret_out = ret;
        return 1;
    }
    return 0;
}

/* Callee returned: record the return-address instruction's pre-state (the
 * following single-step trap records the instruction after it), then resume
 * single-stepping the region. */
/* Import redirect semantics (Kernemul parity): an import call changes only
 * RAX.  The LWK runs the real ms_abi host function on the guest stack, so the
 * compiler's volatile-register clobbers would otherwise leak into the guest's
 * saved VM state (observed: RDX held the call's return address instead of the
 * caller's size argument, and RCX/R8/R9 were zeroed in the packer's spill
 * slots).  Stash the volatile argument registers at dispatch and put them back
 * when the return address is reached. */
struct _LWK_IMPORT_REDIRECT g_import_redirect;

/* Host-binding trampoline.
 *
 * Host stubs are real ms_abi C functions; they must not run on the guest stack
 * (that leaves host return addresses/frames in guest stack slots the packer
 * later reuses) and they must not leak their caller-saved register clobbers
 * into the guest's saved VM state (Kernemul's redirect changes only RAX).  Run
 * each binding on a dedicated host stack segment under the same MS ABI frame
 * (copied stack args/shadow space), returning through a tiny assembly
 * trampoline that restores RFLAGS and the volatile GPRs and jumps back to the
 * original guest return with the guest RSP advanced exactly as a `ret` would.
 * In traced mode the existing return-execution HWBP still fires at the guest
 * return address after the trampoline jumps there. */
_Static_assert(offsetof(HOST_BINDING_FRAME, guest_rsp_post) == 0x00, "frame.guest_rsp_post");
_Static_assert(offsetof(HOST_BINDING_FRAME, rflags) == 0x08, "frame.rflags");
_Static_assert(offsetof(HOST_BINDING_FRAME, rcx) == 0x10, "frame.rcx");
_Static_assert(offsetof(HOST_BINDING_FRAME, rdx) == 0x18, "frame.rdx");
_Static_assert(offsetof(HOST_BINDING_FRAME, r8) == 0x20, "frame.r8");
_Static_assert(offsetof(HOST_BINDING_FRAME, r9) == 0x28, "frame.r9");
_Static_assert(offsetof(HOST_BINDING_FRAME, r10) == 0x30, "frame.r10");
_Static_assert(offsetof(HOST_BINDING_FRAME, r11) == 0x38, "frame.r11");
_Static_assert(offsetof(HOST_BINDING_FRAME, prev) == 0x40, "frame.prev");
_Static_assert(offsetof(HOST_BINDING_FRAME, tsc_scope) == 0x48,
               "frame.tsc_scope");
_Static_assert(offsetof(HOST_BINDING_FRAME, host_return_rax) == 0x50,
               "frame.host_return_rax");

HOST_BINDING_FRAME g_host_binding_frames[HOST_BINDING_MAX_DEPTH];
HOST_BINDING_FRAME* g_host_binding_top;
unsigned g_host_binding_depth;
uint8_t g_host_binding_stacks[HOST_BINDING_MAX_DEPTH][HOST_BINDING_STACK_SIZE]
    __attribute__((aligned(16)));
uint64_t g_host_binding_trampoline_uses;
uint64_t g_last_binding_rax;

void check_last_binding_host_leak(const char* where) {
    if (!g_last_binding_guest_va || g_last_binding_rax_reported) return;
    g_last_binding_rax_reported = 1;
    uint64_t value = g_last_binding_rax;
    if (!value) return;
    if (!((value >= UINT64_C(0x500000000000) &&
           value < UINT64_C(0x600000000000)) ||
          (value >= UINT64_C(0x7F0000000000) &&
           value < UINT64_C(0x800000000000))))
        return;
    const LwkGuestRegion* host_region =
        lwk_address_space_lookup_host((const void*)(uintptr_t)value);
    const LwkGuestRegion* guest_region =
        lwk_address_space_lookup_guest(value);
    if (host_region && !guest_region) {
        static unsigned reports;
        if (reports < 64) {
            ++reports;
            fprintf(stderr,
                    "[API_RET_HOST_BACKING] #%u where=%s api_guest=0x%016" PRIX64
                    " rax=0x%016" PRIX64 " region_guest=0x%016" PRIX64
                    " region_class=%d offset=0x%016" PRIX64 "\n",
                    reports, where, g_last_binding_guest_va, value,
                    host_region->guest_base, (int)host_region->region_class,
                    value - (uint64_t)(uintptr_t)host_region->host_base);
        }
    }
}

extern void lwk_host_binding_return_trampoline(void);
__attribute__((used, noinline))
void lwk_host_binding_tsc_scope_leave_or_abort(void) {
    HOST_BINDING_FRAME* frame = g_host_binding_top;
    if (!frame ||
        lwk_tsc_scope_leave(&frame->tsc_scope) != 0) {
        static const char message[] =
            "[RDTSC_HOST_SCOPE] failed to restore guest TSC trap\n";
        ssize_t ignored = write(STDERR_FILENO, message, sizeof(message) - 1);
        (void)ignored;
        _exit(127);
    }
}

__asm__(
".text\n"
".globl lwk_host_binding_return_trampoline\n"
".type lwk_host_binding_return_trampoline,@function\n"
"lwk_host_binding_return_trampoline:\n"
"    movq %rax, g_last_binding_rax(%rip)\n"
"    movq g_host_binding_top(%rip), %r11\n"
"    movq %rax, 0x50(%r11)\n"
"    cmpq $0, 0x48(%r11)\n"
"    je 1f\n"
"    call lwk_host_binding_tsc_scope_leave_or_abort\n"
"1:\n"
"    movq g_host_binding_top(%rip), %r11\n"
"    movq 0x50(%r11), %rax\n"
"    movq 0x40(%r11), %r10\n"
"    movq %r10, g_host_binding_top(%rip)\n"
"    subl $1, g_host_binding_depth(%rip)\n"
"    pushq 0x08(%r11)\n"
"    popfq\n"
"    movq 0x10(%r11), %rcx\n"
"    movq 0x18(%r11), %rdx\n"
"    movq 0x20(%r11), %r8\n"
"    movq 0x28(%r11), %r9\n"
"    movq 0x30(%r11), %r10\n"
"    movq 0x00(%r11), %rsp\n"
"    movq 0x38(%r11), %r11\n"
"    jmp *-8(%rsp)\n"
".size lwk_host_binding_return_trampoline, .-lwk_host_binding_return_trampoline\n"
);

void trace_allow_return_handler(int signal_number, siginfo_t* info,
                                       void* context_ptr) {
    (void)signal_number;
    if (!context_ptr || !info) return;
    if (g_trace_allow_return_fd < 0 || info->si_fd != g_trace_allow_return_fd)
        return;
    ucontext_t* context = (ucontext_t*)context_ptr;
    greg_t* raw = context->uc_mcontext.gregs;
    if ((uintptr_t)raw[REG_RIP] != g_trace_allow_return_addr) return;
    /* Import redirect: restore the volatile registers the host stub clobbered,
     * so the guest sees the same post-call state as the Kernemul redirect
     * (only RAX changes). */
    if (g_import_redirect.active &&
        g_import_redirect.return_address == (uintptr_t)raw[REG_RIP]) {
        raw[REG_RCX] = g_import_redirect.rcx;
        raw[REG_RDX] = g_import_redirect.rdx;
        raw[REG_R8] = g_import_redirect.r8;
        raw[REG_R9] = g_import_redirect.r9;
        raw[REG_R10] = g_import_redirect.r10;
        raw[REG_R11] = g_import_redirect.r11;
        g_import_redirect.active = 0;
    }
    GPR_SNAPSHOT current;
    snapshot_regs(raw, &current);
    current.rip = g_trace_allow_return_addr;
    g_prev_rip = g_trace_allow_return_addr;
    g_prev_regs = current;
    rktrace_emit_pre(&current);
    (void)ioctl(info->si_fd, PERF_EVENT_IOC_DISABLE, 0);
    close(info->si_fd);
    bp_slot_release("allow_step_over");
    g_trace_allow_return_fd = -1;
    g_trace_allow_return_addr = 0;
    g_trace_allow_stepping_over = 0;
    g_single_step_disabled = 0;
    g_trace_active = 1;
    if (!g_debug_flags_initialized) {
        lwk_debug_flags_init(&g_debug_flags, current.rflags);
        g_debug_flags_initialized = 1;
    }
    lwk_debug_flags_set_tracer(&g_debug_flags, 1);
    g_guest_tf_before_instruction =
        (lwk_debug_flags_guest_visible(&g_debug_flags) & LWK_X86_EFLAGS_TF) != 0;
    g_guest_tf_before_valid = 1;
    raw[REG_EFL] |= (greg_t)LWK_X86_EFLAGS_TF;
    fprintf(stderr, "[ALLOW_STEP_RETURN] rip=0x%016" PRIXPTR "\n",
            g_prev_rip);
}

void trace_allow_async_handler(int signal_number, siginfo_t* info,
                                      void* context_ptr) {
    (void)signal_number;
    if (!context_ptr || !info) return;
    int index = -1;
    for (unsigned i = 0; i < g_trace_allow_count; ++i) {
        if (g_trace_allow_regions[i].fd >= 0 && info->si_fd == g_trace_allow_regions[i].fd) {
            index = (int)i;
            break;
        }
    }
    if (index < 0) return;
    if (g_trace_allow_active >= 0) return; /* already inside a region */
    if (g_trace_allow_abort) return;
    ucontext_t* ctx = (ucontext_t*)context_ptr;
    greg_t* raw = ctx->uc_mcontext.gregs;
    GPR_SNAPSHOT current;
    snapshot_regs(raw, &current);
    g_trace_allow_saved_trace_active = g_trace_active;
    g_trace_allow_active = index;
    g_trace_allow_region_steps = 0;
    g_trace_allow_suppress_emit = 0;
    g_single_step_disabled = 0;
    g_trace_active = 1;
    if (!g_debug_flags_initialized) {
        lwk_debug_flags_init(&g_debug_flags, current.rflags);
        g_debug_flags_initialized = 1;
    }
    lwk_debug_flags_set_tracer(&g_debug_flags, 1);
    g_guest_tf_before_instruction =
        (lwk_debug_flags_guest_visible(&g_debug_flags) & LWK_X86_EFLAGS_TF) != 0;
    g_guest_tf_before_valid = 1;
    g_prev_rip = (uintptr_t)raw[REG_RIP];
    g_prev_regs = current;
    raw[REG_EFL] |= (greg_t)LWK_X86_EFLAGS_TF;
    tracer_claim_tf();
    /* Entry inclusive: record the pre-state of the region-start instruction
     * itself, which the following single-step trap would otherwise skip. */
    rktrace_emit_pre(&current);
    ++g_trace_allow_entered;
    fprintf(stderr, "[ALLOW_ENTRY] rip=0x%016" PRIXPTR " to=0x%016" PRIXPTR
                    " tf_after=1 round=%d\n",
            (uintptr_t)raw[REG_RIP], g_trace_allow_regions[index].exit_rip,
            (int)g_trace_allow_entered);
}

int install_trace_allow_regions(void) {
    if (!g_trace_allow_configured) return -1;
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = trace_allow_async_handler;
    sa.sa_flags = SA_SIGINFO | SA_RESTART;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGRTMIN + 4, &sa, NULL) != 0) {
        fprintf(stderr, "[ALLOW_ARM] sigaction failed errno=%d\n", errno);
        return -1;
    }
    if (g_trace_allow_step_over && !g_trace_allow_return_action_installed) {
        struct sigaction sret;
        memset(&sret, 0, sizeof(sret));
        sret.sa_sigaction = trace_allow_return_handler;
        sret.sa_flags = SA_SIGINFO | SA_RESTART;
        sigemptyset(&sret.sa_mask);
        if (sigaction(TRACE_ALLOW_RETURN_SIGNAL, &sret, NULL) != 0) {
            fprintf(stderr, "[ALLOW_STEP_OVER] sigaction failed errno=%d\n", errno);
            g_trace_allow_step_over = 0;
        } else {
            g_trace_allow_return_action_installed = 1;
            fprintf(stderr, "[ALLOW_STEP_OVER_MODE] enabled signal=%d\n",
                    TRACE_ALLOW_RETURN_SIGNAL);
        }
    }
    pid_t tid = (pid_t)syscall(SYS_gettid);
    unsigned armed = 0;
    for (unsigned i = 0; i < g_trace_allow_count; ++i) {
        if (bp_slot_free() <= 0) {
            fprintf(stderr, "[BP_SLOTS] DENY owner=allow_exec region=%u free=0\n", i);
            break;
        }
        g_trace_allow_regions[i].fd = open_allow_hwbp(g_trace_allow_regions[i].start_rip, tid);
        if (g_trace_allow_regions[i].fd < 0) continue;
        if (ioctl(g_trace_allow_regions[i].fd, PERF_EVENT_IOC_ENABLE, 0) != 0) {
            close(g_trace_allow_regions[i].fd);
            g_trace_allow_regions[i].fd = -1;
            continue;
        }
        (void)bp_slot_acquire("allow_exec", 0);
        ++armed;
    }
    g_trace_allow_active = -1;
    g_trace_allow_abort = 0;
    fprintf(stderr, "[ALLOW_ARM_MODE] regions=%u armed=%u max_steps=%" PRIu64
                    " signal=%d\n", g_trace_allow_count, armed,
            g_trace_allow_max, SIGRTMIN + 4);
    return (int)armed;
}

void disarm_trace_allow_regions(void) {
    if (!g_trace_allow_configured) return;
    g_trace_allow_abort = 1;
    for (unsigned i = 0; i < g_trace_allow_count; ++i) {
        if (g_trace_allow_regions[i].fd >= 0) {
            (void)ioctl(g_trace_allow_regions[i].fd, PERF_EVENT_IOC_DISABLE, 0);
            close(g_trace_allow_regions[i].fd);
            g_trace_allow_regions[i].fd = -1;
        }
    }
    if (g_trace_allow_return_fd >= 0) {
        (void)ioctl(g_trace_allow_return_fd, PERF_EVENT_IOC_DISABLE, 0);
        close(g_trace_allow_return_fd);
        g_trace_allow_return_fd = -1;
        g_trace_allow_return_addr = 0;
        g_trace_allow_stepping_over = 0;
        bp_slot_release("allow_step_over");
    }
    bp_slot_release("allow_exec");
    fprintf(stderr, "[ALLOW_COUNTERS] entered=%d exited=%d active=%d abort=%d\n",
            (int)g_trace_allow_entered, (int)g_trace_allow_exited,
            g_trace_allow_active, (int)g_trace_allow_abort);
}

/* Called from the single-step trap.  Returns 1 when this trap is the region
 * exit (so the caller can exclude the exit instruction from the trace). */
int trace_allow_exit_check(uintptr_t rip) {
    int index = g_trace_allow_active;
    if (index < 0 || index >= (int)g_trace_allow_count) return 0;
    if (rip != g_trace_allow_regions[index].exit_rip) {
        ++g_trace_allow_region_steps;
        if (g_trace_allow_max && g_trace_allow_region_steps >= g_trace_allow_max) {
            fprintf(stderr, "[ALLOW_MAX_STOP] region=%d rip=0x%016" PRIXPTR
                            " steps=%" PRIu64 "\n",
                    index, rip, g_trace_allow_region_steps);
            g_trace_allow_active = -1;
            g_single_step_disabled = 1;
            g_trace_active = g_trace_allow_saved_trace_active;
            lwk_debug_flags_set_tracer(&g_debug_flags, 0);
            return 1;
        }
        return 0;
    }
    /* Exit: back to native.  Exclude the exit instruction from the trace. */
    g_trace_allow_active = -1;
    g_single_step_disabled = 1;
    g_trace_active = g_trace_allow_saved_trace_active;
    lwk_debug_flags_set_tracer(&g_debug_flags, 0);
    ++g_trace_allow_exited;
    fprintf(stderr, "[ALLOW_EXIT] rip=0x%016" PRIXPTR " tf_after=0 round=%d"
                    " steps=%" PRIu64 "\n",
            rip, (int)g_trace_allow_exited, g_trace_allow_region_steps);
    return 1;
}

void disable_frame_return_breakpoints(void) {
    for (unsigned i = 0; i < g_frame_return_bp_count; ++i) {
        if (g_frame_return_bps[i].fd >= 0) {
            (void)ioctl(g_frame_return_bps[i].fd, PERF_EVENT_IOC_DISABLE, 0);
            close(g_frame_return_bps[i].fd);
            g_frame_return_bps[i].fd = -1;
        }
    }
    if (g_frame_return_bp_count) bp_slot_release("frame_return");
    g_frame_return_bp_count = 0;
}

int frame_return_breakpoint_hit(uintptr_t rip) {
    for (unsigned i = 0; i < g_frame_return_bp_count; ++i) {
        FRAME_RETURN_BREAKPOINT* bp = &g_frame_return_bps[i];
        if (bp->fd >= 0 && bp->address == rip) {
            ++bp->hits;
            fprintf(stderr, "[FRAME_RETURN_HWBP] frame=%u rip=0x%016" PRIXPTR
                            " hits=%u\n", bp->frame_id, rip, bp->hits);
            (void)ioctl(bp->fd, PERF_EVENT_IOC_DISABLE, 0);
            close(bp->fd);
            bp->fd = -1;
            /* Linux commonly exposes only four execution breakpoint slots.
             * Fill the first slot that could not be armed after one fires. */
            for (unsigned next = g_frame_return_bp_count; next-- > 0;) {
                FRAME_RETURN_BREAKPOINT* pending = &g_frame_return_bps[next];
                if (pending->hits != 0 || pending->fd >= 0) continue;
                if (install_frame_return_breakpoint(pending, pending->address) == 0) {
                    fprintf(stderr, "[FRAME_RETURN_HWBP_SETUP] frame=%u rip=0x%016" PRIXPTR
                                    " armed_after_hit\n", pending->frame_id, pending->address);
                }
                break;
            }
            return 1;
        }
    }
    return 0;
}

void disable_state_watchpoint(void) {
    if (g_state_watch_fd < 0) return;
    (void)ioctl(g_state_watch_fd, PERF_EVENT_IOC_DISABLE, 0);
    close(g_state_watch_fd);
    g_state_watch_fd = -1;
    bp_slot_release("state");
}

void record_state_watchpoint_hit(const GPR_SNAPSHOT* current) {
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

int install_breakpoint(BREAKPOINT* bp, uintptr_t address) {
    bp->address = address;
    bp->original = *(volatile uint8_t*)address;
    *(volatile uint8_t*)address = 0xCC;
    __builtin___clear_cache((char*)address, (char*)address + 1);
    fprintf(stderr, "[SW_BP] install addr=0x%016" PRIXPTR
                    " orig=0x%02x caller=0x%016" PRIXPTR "\n",
            (uintptr_t)address, bp->original,
            (uintptr_t)__builtin_return_address(0));
    bp->installed = 1;
    return 0;
}

void restore_breakpoint(BREAKPOINT* bp) {
    if (!bp->installed) return;
    *(volatile uint8_t*)bp->address = bp->original;
    __builtin___clear_cache((char*)bp->address, (char*)bp->address + 1);
    bp->installed = 0;
}

FILE* g_loop_trace_fp = NULL;

void loop_trace_stop(greg_t* raw, const char* reason) {
    if (raw) raw[REG_EFL] &= ~((greg_t)0x100);
    if (g_loop_trace_fp) {
        fflush(g_loop_trace_fp);
        fclose(g_loop_trace_fp);
        g_loop_trace_fp = NULL;
    }
    if (g_loop_trace_active || g_loop_trace_enabled) {
        fprintf(stderr, "[LOOP_TRACE_STOP] reason=%s steps=%" PRIu64
                        " prev_rip=0x%016" PRIXPTR "\n",
                reason ? reason : "?", g_loop_trace_steps,
                g_loop_trace_prev_rip);
    }
    g_loop_trace_active = 0;
    g_loop_trace_done = 1;
    g_loop_trace_has_prev = 0;
}

int host_swap_bp_index(uintptr_t address) {
    for (unsigned i = 0; i < 4; ++i)
        if (g_host_swap_bp[i].installed && g_host_swap_bp[i].address == address)
            return (int)i;
    return -1;
}

void host_swap_log(const char* phase, unsigned id,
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

int host_swap_bp_dispatch(greg_t* raw, int is_breakpoint, int trap_code) {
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
    tracer_claim_tf();
    return 1;
}

/* Targeted probe for the bisected leak instruction 0x14315A7CD (pop rbx) in
 * the target image.  Set LWK_POP_PROBE=1 to emit.  Only the architectural
 * fields needed to locate the corrupted phase are printed. */
uint64_t pop_probe_read(uint64_t guest_ea) {
    guest_ptr_result_t t = runtime_guest_to_host(guest_ea, 8, GUEST_ACCESS_READ);
    if (!t.host_ptr || t.available_bytes < 8) return UINT64_MAX;
    uint64_t v = 0;
    memcpy(&v, t.host_ptr, 8);
    return v;
}

void pop_probe(const char* phase, greg_t* raw, uintptr_t prev_rip) {
    static int enabled = -1;
    if (enabled < 0) enabled = getenv("LWK_POP_PROBE") != NULL;
    if (!raw || !g_image_base || !enabled) return;
    const uintptr_t pop_rip = g_image_base + (uintptr_t)UINT64_C(0x315A7CD);
    const uintptr_t next_rip = g_image_base + (uintptr_t)UINT64_C(0x315A7CE);
    uintptr_t rip = (uintptr_t)raw[REG_RIP];
    if (rip != pop_rip && rip != next_rip && prev_rip != pop_rip) return;
    fprintf(stderr,
            "[POP_PROBE] phase=%s rip=0x%016" PRIXPTR " prev=0x%016" PRIXPTR
            " rsp=0x%016" PRIX64 " rbx=0x%016" PRIX64
            " mem_rsp=0x%016" PRIX64 " raw_flags=0x%016" PRIX64
            " guest_flags=0x%016" PRIX64 " physical_tf=%d step=%" PRIu64 "\n",
            phase, rip, prev_rip, (uint64_t)raw[REG_RSP],
            (uint64_t)raw[REG_RBX], pop_probe_read((uint64_t)raw[REG_RSP]),
            (uint64_t)raw[REG_EFL],
            g_debug_flags_initialized
                ? (uint64_t)lwk_debug_flags_guest_visible(&g_debug_flags)
                : 0,
            (int)((raw[REG_EFL] & LWK_X86_EFLAGS_TF) != 0), g_p33_step);
}

/* Minimal PUSH/POP/MOV store probe.  decode_memory_store() only covers
 * 88/89/C6/C7; a VM flags save uses `push [rsp+disp]`, which is invisible to
 * the ring.  Emit the source/destination of any store that lands on the guest
 * stack carrying TF, or that hits an explicitly watched absolute slot. */
void stack_store_probe(uintptr_t rip, const GPR_SNAPSHOT* regs) {
    if (!regs || !g_image_base || rip < g_image_base || rip >= g_image_end)
        return;
    int tf_trace = getenv("LWK_TF_STACK_WRITE") != NULL;
    int watched = 0;
    const char* watch_env = getenv("LWK_SLOT_WATCH_EA");
    uintptr_t watch_ea = watch_env && *watch_env
        ? (uintptr_t)strtoull(watch_env, NULL, 0) : 0;
    if (!tf_trace && !watch_ea) return;

    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(rip, bytes);
    PREFIX_INFO prefix = parse_prefixes(bytes);
    size_t op = prefix.length;
    uint8_t opcode = bytes[op];

    uintptr_t store_ea = 0;
    uint64_t store_value = 0;
    uintptr_t src_ea = 0;
    const char* kind = "?";
    int have = 0;
    uint64_t rsp = regs->gpr[4];

    if (opcode >= 0x50 && opcode <= 0x57) {
        store_ea = rsp - 8;
        store_value = regs->gpr[opcode - 0x50];
        kind = "PUSH_REG"; have = 1;
    } else if (opcode == 0x6A || opcode == 0x68) {
        store_ea = rsp - 8;
        store_value = (opcode == 0x6A)
            ? (uint64_t)(int64_t)(int8_t)bytes[op + 1]
            : (uint64_t)(int64_t)(int32_t)load_u32(bytes + op + 1);
        kind = "PUSH_IMM"; have = 1;
    } else if (opcode == 0xFF && ((bytes[op + 1] >> 3) & 7u) == 6u) {
        MEM_DECODE mem = decode_memory_operand(rip, bytes, prefix, 1, 0, regs);
        if (mem.valid && ((mem.modrm >> 6) & 3u) != 3u) {
            store_ea = rsp - 8;
            src_ea = mem.ea;
            store_value = load_memory_value(src_ea, 8);
            kind = "PUSH_MEM"; have = 1;
        }
    } else if (opcode == 0x8F && ((bytes[op + 1] >> 3) & 7u) == 0u) {
        MEM_DECODE mem = decode_memory_operand(rip, bytes, prefix, 1, 0, regs);
        if (mem.valid && ((mem.modrm >> 6) & 3u) != 3u) {
            store_ea = mem.ea;
            store_value = load_memory_value(rsp, 8);
            src_ea = rsp;
            kind = "POP_MEM"; have = 1;
        }
    } else {
        MEM_WRITE_EVENT ev;
        if (decode_memory_store(rip, regs, &ev)) {
            store_ea = ev.ea; store_value = ev.value;
            kind = "MOV"; have = 1;
        }
    }
    if (!have) return;

    int is_stack = store_ea >= UINT64_C(0x600000000000) &&
                   store_ea < UINT64_C(0x600000080000);
    int has_tf = (store_value & LWK_X86_EFLAGS_TF) != 0;
    if (watch_ea && store_ea == watch_ea) watched = 1;
    if (!watched && !(tf_trace && is_stack && has_tf)) return;

    uint64_t old_value = load_memory_value(store_ea, 8);
    fprintf(stderr,
            "[STACK_STORE] kind=%s rip=0x%016" PRIXPTR
            " dst_ea=0x%016" PRIXPTR " dst_old=0x%016" PRIX64
            " dst_new=0x%016" PRIX64 " src_ea=0x%016" PRIXPTR
            " src_value=0x%016" PRIX64 " rsp=0x%016" PRIX64
            " watched=%d step=%" PRIu64 "\n",
            kind, rip, store_ea, old_value, store_value, src_ea,
            src_ea ? load_memory_value(src_ea, 8) : store_value,
            rsp, watched, g_p33_step);
}

void prepare_current_instruction(uintptr_t rip,
                                        const GPR_SNAPSHOT* regs) {
    /* Host bindings can return through host-backed code while tracing. */
    if (!g_image_base || rip < g_image_base || rip >= g_image_end) {
        g_pending_write.valid = 0;
        return;
    }
    stack_store_probe(rip, regs);
    g_pending_write.valid = decode_memory_store(rip, regs, &g_pending_write.event);
    if (g_pending_write.valid) {
        size_t width = g_pending_write.event.width;
        if (width > sizeof(uint64_t)) width = sizeof(uint64_t);
        memcpy(&g_pending_write.event.old_value,
               (const void*)g_pending_write.event.ea, width);
    }

    /* Never write the instrumentation TF bit into guest-visible stack data. */
}


#endif /* !_WIN32 */
