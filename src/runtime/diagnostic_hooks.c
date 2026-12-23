#include "runtime/lwk_runtime_internal.h"
#include "runtime/diagnostic_hooks.h"
#include "runtime/entry_stack.h"
#include "runtime/flag_virtualization.h"
#include "runtime/guest_probes.h"
#include "runtime/runtime_state.h"
#include "runtime/snapshots.h"
#include "runtime/trace_state.h"
#include "trace/rktrace.h"

#ifndef _WIN32


/* Sorted-by-address index over the pointer events so a register value only has
 * to look at the ranges that can actually contain it, instead of testing all
 * events (114) against all 16 registers on every step.  The index is rebuilt
 * when the event count shrinks and extended by insertion when it grows; the
 * event order itself is untouched, so the record_escape() call order (event
 * index order, registers inside) is exactly the same as the linear scan. */
uint32_t g_escape_order[ESCAPE_ORDER_MAX];

size_t g_escape_order_count = 0;

uint64_t g_escape_max_size = 0;

uint8_t g_escape_candidate[ESCAPE_ORDER_MAX];


static void escape_order_sync(const LwkGuestPointerEvent* events, size_t count) {
    if (count > ESCAPE_ORDER_MAX) {
        g_escape_order_count = 0;
        return;
    }
    if (count < g_escape_order_count) {
        g_escape_order_count = 0;
        g_escape_max_size = 0;
    }
    if (g_escape_order_count == 0) {
        if (!count) return;
        for (size_t i = 0; i < count; ++i) g_escape_order[i] = (uint32_t)i;
        for (size_t i = 1; i < count; ++i) {
            uint32_t key = g_escape_order[i];
            size_t j = i;
            while (j > 0 && events[g_escape_order[j - 1]].guest_address >
                            events[key].guest_address) {
                g_escape_order[j] = g_escape_order[j - 1];
                --j;
            }
            g_escape_order[j] = key;
        }
        g_escape_order_count = count;
        for (size_t i = 0; i < count; ++i)
            if (events[i].size > g_escape_max_size) g_escape_max_size = events[i].size;
        return;
    }
    for (size_t i = g_escape_order_count; i < count; ++i) {
        uint32_t key = (uint32_t)i;
        size_t j = i;
        while (j > 0 && events[g_escape_order[j - 1]].guest_address >
                        events[key].guest_address) {
            g_escape_order[j] = g_escape_order[j - 1];
            --j;
        }
        g_escape_order[j] = key;
        if (events[i].size > g_escape_max_size) g_escape_max_size = events[i].size;
    }
    g_escape_order_count = count;
}


void record_guest_register_escapes(const greg_t* regs) {
    const LwkGuestPointerEvent* events = NULL;
    size_t count = lwk_address_space_pointer_events(&events);
    if (!count) return;
    const LwkGuestPointerLifecycle* lifecycles = NULL;
    if (lwk_address_space_pointer_lifecycles(&lifecycles) != count)
        lifecycles = NULL;
    /* Read the 16 registers once instead of once per (event, register) pair. */
    uint64_t values[16];
    for (unsigned r = 0; r < 16; ++r)
        values[r] = (uint64_t)regs[g_ucontext_regs[r]];
    uint64_t rip = (uint64_t)regs[REG_RIP];
    /* A/B switch for the sorted-index path (default on). */
    static int escape_index_enabled = -1;
    if (escape_index_enabled < 0) {
        const char* flag = getenv("LWK_ESCAPE_INDEX");
        escape_index_enabled = !(flag && *flag == '0');
    }
    escape_order_sync(events, count);
    if (escape_index_enabled && g_escape_order_count == count &&
        count <= ESCAPE_ORDER_MAX) {
        memset(g_escape_candidate, 0, count);
        for (unsigned r = 0; r < 16; ++r) {
            uint64_t value = values[r];
            /* first order slot whose start is greater than the value */
            size_t lo = 0, hi = g_escape_order_count;
            while (lo < hi) {
                size_t mid = lo + (hi - lo) / 2;
                if (events[g_escape_order[mid]].guest_address <= value)
                    lo = mid + 1;
                else
                    hi = mid;
            }
            for (size_t p = lo; p-- > 0;) {
                const LwkGuestPointerEvent* event = &events[g_escape_order[p]];
                if (value - event->guest_address >= g_escape_max_size) break;
                if (value - event->guest_address < event->size)
                    g_escape_candidate[g_escape_order[p]] = 1;
            }
        }
        for (size_t i = 0; i < count; ++i) {
            if (!g_escape_candidate[i]) continue;
            if (!events[i].active) continue;
            if (lifecycles && lifecycles[i].state != LWK_POINTER_PRODUCED) continue;
            for (unsigned r = 0; r < 16; ++r) {
                uint64_t value = values[r];
                if (value < events[i].guest_address ||
                    value - events[i].guest_address >= events[i].size)
                    continue;
                (void)lwk_address_space_record_escape(value, rip, g_reg_names[r]);
            }
        }
        return;
    }
    for (size_t i = 0; i < count; ++i) {
        if (!events[i].active) continue;
        /* record_escape() only acts on a PRODUCED lifecycle, so an event that
         * already escaped or was consumed cannot change here. */
        if (lifecycles && lifecycles[i].state != LWK_POINTER_PRODUCED) continue;
        for (unsigned r = 0; r < 16; ++r) {
            uint64_t value = values[r];
            if (value < events[i].guest_address ||
                value - events[i].guest_address >= events[i].size)
                continue;
            (void)lwk_address_space_record_escape(value, rip, g_reg_names[r]);
        }
    }
}


/* ------------------------------------------------------------------------- */
/* Signal handlers                                                           */
/* ------------------------------------------------------------------------- */


sigjmp_buf g_crash_jump;

CRASH_RESULT g_crash = {0};

LWK_HOST_SIGNAL_STACK g_host_signal_stack;

volatile sig_atomic_t g_segv_handler_active = 0;

volatile sig_atomic_t g_spin_trace_left = 0;

volatile sig_atomic_t g_spin_trace_done = 0;

uintptr_t g_spin_trace_origin = 0;

/* Guest faults classified by kind: a #PF (SEGV_MAPERR) on a canonical
 * kernel-half address is an access the model must answer (no PTE can exist
 * above TASK_SIZE_MAX in a user process); si_code == SI_KERNEL marks a
 * non-canonical #GP, i.e. a genuine guest bug.  See
 * docs/guest_va_host_va_design.md. */
uint64_t g_kernel_va_faults = 0;

uint64_t g_noncanonical_faults = 0;



int g_stack_write_trace_enabled = 0;

volatile sig_atomic_t g_stack_write_pending = 0;

STACK_WRITE_EVENT g_stack_write_pending_event;

STACK_WRITE_EVENT g_stack_write_events[8192];

unsigned g_stack_write_event_count = 0;

uint64_t g_stack_write_sequence = 0;


int stack_write_address(uintptr_t ea);

void stack_write_trace_print(const STACK_WRITE_EVENT* event);



uint64_t trap_audit_stack_hash(uintptr_t start, size_t size) {
    const uint8_t* bytes = (const uint8_t*)start;
    uint64_t hash = UINT64_C(1469598103934665603);
    for (size_t i = 0; i < size; ++i)
        hash = (hash ^ bytes[i]) * UINT64_C(1099511628211);
    return hash;
}


void trap_audit_cleanup(TRAP_AUDIT* audit) {
    if (!audit || !audit->enabled || !audit->raw) return;

    GPR_SNAPSHOT after;
    snapshot_regs(audit->raw, &after);
    uint64_t after_hash = trap_audit_stack_hash(audit->stack_start,
                                                audit->stack_size);
    unsigned changed_regs = 0;
    for (unsigned i = 0; i < 16; ++i)
        changed_regs += audit->before.gpr[i] != after.gpr[i];
    int rip_changed = audit->before.rip != after.rip;
    int rsp_changed = audit->before.gpr[4] != after.gpr[4];
    int flags_changed = (audit->before.rflags & ~UINT64_C(0x100)) !=
                        (after.rflags & ~UINT64_C(0x100));
    int stack_changed = audit->stack_hash != after_hash;
    if (!changed_regs && !rip_changed && !flags_changed && !stack_changed)
        return;

    uintptr_t first_changed = 0;
    unsigned changed_bytes = 0;
    if (stack_changed) {
        const uint8_t* after_bytes = (const uint8_t*)audit->stack_start;
        for (size_t i = 0; i < audit->stack_size; ++i) {
            if (audit->stack_bytes[i] != after_bytes[i]) {
                if (!first_changed) first_changed = audit->stack_start + i;
                ++changed_bytes;
            }
        }
    }
    fprintf(stderr,
            "[TRACER_STATE_MUTATION] rip=0x%016" PRIXPTR
            " rsp=0x%016" PRIXPTR " changed_regs=%u rsp_changed=%d rip_changed=%d"
            " flags_changed=%d stack_changed=%d changed_bytes=%u"
            " first_changed_va=0x%016" PRIXPTR " expected_write=%s\n",
            audit->before.rip, audit->before.gpr[4], changed_regs, rsp_changed,
            rip_changed,
            flags_changed, stack_changed, changed_bytes, first_changed,
            audit->expected_stack_write ? "yes:PUSHFQ_VIRTUALIZE" : "no");
}


static int guest_db_return_enabled(void) {
    const char* value = getenv("LWK_GUEST_DB_RETURN");
    return !value || strcmp(value, "0") != 0;
}


int db_causal_diagnostics_enabled(void) {
    static int enabled = -1;
    if (enabled < 0) {
        const char* value = getenv("LWK_DB_CAUSAL_DIAGNOSTICS");
        enabled = value && strcmp(value, "0") != 0;
    }
    return enabled;
}


static int db_loop_rip(uintptr_t rip) {
    return rip == g_image_base + UINT64_C(0x2D00088) ||
           rip == g_image_base + UINT64_C(0x2D0008E) ||
           rip == g_image_base + UINT64_C(0x2D2A0A9) ||
           rip == g_image_base + UINT64_C(0x2D2A0B1);
}


void db_loop_log(const GPR_SNAPSHOT* current) {
    if (!db_causal_diagnostics_enabled() || !current ||
        !db_loop_rip(current->rip))
        return;
    fprintf(stderr,
            "[DB_LOOP] rip=0x%016" PRIXPTR " bytes=",
            current->rip);
    for (unsigned i = 0; i < 15; ++i)
        fprintf(stderr, "%02X", ((const uint8_t*)current->rip)[i]);
    fprintf(stderr,
            " rsp=0x%016" PRIX64 " stack0=0x%016" PRIX64
            " logical_tf=%d physical_tf=%d\n",
            (uint64_t)current->gpr[4],
            load_memory_value((uintptr_t)current->gpr[4], 8),
            (lwk_debug_flags_guest_visible(&g_debug_flags) & LWK_X86_EFLAGS_TF) != 0,
            ((uint64_t)current->rflags & LWK_X86_EFLAGS_TF) != 0);
}



void register_guest_stack_window(uint64_t guest_rsp,
                                        uint64_t host_rsp) {
    uint64_t guest_page = guest_rsp & ~(uint64_t)(LWK_PAGE_SIZE - 1);
    uintptr_t host_page = (uintptr_t)host_rsp & ~(uintptr_t)(LWK_PAGE_SIZE - 1);
    uint64_t guest_end = g_guest_stack.guest_end;
    for (unsigned i = 0;
         i < 32 && guest_page <= guest_end - LWK_PAGE_SIZE;
         ++i) {
        LWK_PAGE_INFO info = {
            guest_page + (uint64_t)i * LWK_PAGE_SIZE,
            guest_page + (uint64_t)i * LWK_PAGE_SIZE,
            LWK_PAGE_PRESENT | LWK_PAGE_WRITE,
            LWK_PAGE_MODELED,
            (void*)(host_page + (uintptr_t)i * LWK_PAGE_SIZE)
        };
        (void)lwk_page_provider_register(&info);
    }
}


GUEST_DB_RESULT deliver_guest_db_and_return(ucontext_t* ctx,
                                                   const GPR_SNAPSHOT* current,
                                                   int tracer_owned) {
    if (!ctx || !current || !guest_db_return_enabled())
        return GUEST_DB_NOT_APPLICABLE;

    greg_t* raw = ctx->uc_mcontext.gregs;
    uint64_t resume_rip = (uint64_t)raw[REG_RIP];
    LWK_GUEST_EXCEPTION exception = {
        LWK_EXCEPTION_DB, resume_rip, 0, 0, 0, 1
    };

    fprintf(stderr, "[GUEST_DB_ENTER] trap_rip=0x%016" PRIX64
                    " guest_owned=1 tracer_owned=%d dr6_bs=1\n",
            resume_rip, tracer_owned);

    /* Windows/ReactOS #DB entry semantics (KiTrap01Handler): the exception
     * context starts with TF cleared.  Consume the completed guest-TF token
     * here so a guest single-step cannot re-fire forever once the tracer
     * re-arms, and so the guest TF no longer disables the tracer.
     * LWK_GUEST_DB_CONSUME_TF=0 keeps the guest TF for A/B comparison. */
    const char* consume_tf = getenv("LWK_GUEST_DB_CONSUME_TF");
    if (!consume_tf || strcmp(consume_tf, "0") != 0)
        lwk_debug_flags_guest_restore(
            &g_debug_flags,
            lwk_debug_flags_guest_visible(&g_debug_flags) & ~LWK_X86_EFLAGS_TF);

    /* Do NOT mutate the guest context (RIP) until a handler is found.
     * UNHANDLED must not be turned into a fabricated successful resume. */
    LWK_AMD64_CONTEXT logical;
    LWK_AMD64_CONTEXT unwound;
    uint64_t establisher = 0;
    LWK_EXCEPTION_DISPATCH_RESULT dispatch_result = LWK_EXCEPTION_DISPATCH_SEARCH;
    int handled = 0;
    if (lwk_amd64_context_from_ucontext(ctx, &logical) == 0) {
        logical.rip = resume_rip;
        logical.rflags = lwk_debug_flags_guest_visible(&g_debug_flags);
        logical.dr6 = UINT64_C(1); /* BS: guest debug exception cause. */
        const LwkGuestRegion* stack_region =
            lwk_address_space_lookup_guest(logical.rsp);
        uint64_t host_rsp = logical.rsp;
        if (stack_region && stack_region->host_base) {
            host_rsp = (uint64_t)(uintptr_t)stack_region->host_base +
                       (logical.rsp - stack_region->guest_base);
        }
        register_guest_stack_window(logical.rsp, host_rsp);
        dispatch_result = lwk_exception_dispatch(&exception, &logical, &unwound,
                                                  &establisher);
        fprintf(stderr, "[GUEST_EXCEPTION_DISPATCH] rip=0x%016" PRIX64
                        " result=%d establisher=0x%016" PRIX64 "\n",
                resume_rip, dispatch_result, establisher);
        if (dispatch_result == LWK_EXCEPTION_DISPATCH_CONTINUE_EXECUTION) {
            /* The guest unwinder accepted the #DB and produced a new guest
             * context.  That context is authoritative architectural state and
             * may set TF again (the handler re-arming the guest's own
             * single-step); record it as guest TF, independently of the
             * tracer. */
            (void)lwk_amd64_context_to_ucontext(&unwound, ctx);
            lwk_debug_flags_guest_restore(&g_debug_flags, unwound.rflags);
            raw[REG_EFL] &= ~((greg_t)LWK_X86_EFLAGS_TF);
            handled = 1;
        }
    }
    /* LWK_GUEST_DB_RETURN remains the explicit compatibility fallback for an
     * unhandled/unsupported guest #DB. */
    if (!handled && lwk_guest_exception_dispatch(&exception) > 0) {
        raw[REG_EFL] &= ~((greg_t)LWK_X86_EFLAGS_TF);
        lwk_debug_flags_guest_restore(
            &g_debug_flags,
            lwk_debug_flags_guest_visible(&g_debug_flags) &
            ~LWK_X86_EFLAGS_TF);
        handled = 1;
    }
    if (!handled) {
        /* No guest handler nor compatibility handler accepted the #DB.  Do not
         * fabricate a resume: leave the pre-dispatch guest context intact and
         * report UNHANDLED so the caller can take the real unhandled path. */
        fprintf(stderr,
                "[UNHANDLED_GUEST_DB] rip=0x%016" PRIX64
                " dispatch_result=%d\n", resume_rip, dispatch_result);
        db_oracle_log("UNHANDLED", SIGTRAP, NULL, raw, 1,
                      (raw[REG_EFL] & LWK_X86_EFLAGS_TF) != 0, 1);
        return GUEST_DB_UNHANDLED;
    }
    g_guest_db_pending = 0;
    ++g_guest_db_delivered_count;
    lwk_debug_flags_set_tracer(&g_debug_flags, 1);
    /* Guest #DB does not stop the tracer: re-arm the physical single-step so
     * the continuation is observed instead of running natively. */
    tracer_resume_flags(raw);

    fprintf(stderr, "[GUEST_DB_RETURN] rip=0x%016" PRIX64
                    " guest_tf=%d tracer_tf=1 physical_tf=%d\n", resume_rip,
            (lwk_debug_flags_guest_visible(&g_debug_flags) &
             LWK_X86_EFLAGS_TF) != 0,
            (raw[REG_EFL] & LWK_X86_EFLAGS_TF) != 0);
    return GUEST_DB_HANDLED;
}


/* Re-run the instruction at the current resume RIP through the PUSHFQ
 * virtualization so the tracer's TF is never materialized into guest-visible
 * state.  Used both for the normal single-step resume and, critically, for the
 * context established by a delivered guest #DB: after the guest handler
 * resumes at a PUSHFQ, the CPU would otherwise execute it with the tracer's
 * physical TF and leak it into the guest stack.
 * Returns 1 if the resume instruction was virtualized (caller must return). */
int virtualize_resume_sensitive_instruction(ucontext_t* ctx) {
    if (!ctx) return 0;
    greg_t* raw = ctx->uc_mcontext.gregs;
    GPR_SNAPSHOT current;
    snapshot_regs(raw, &current);
    /* PUSHFQ's image is sourced from guest-visible flags, so the model must
     * have consumed the flags of the instruction that just retired.  The trap
     * path observes them before calling here; the fault-emulation resume path
     * does not, and an emulated CMP/MOV writes arithmetic flags that would
     * otherwise arrive one instruction late.  Observing twice is idempotent. */
    if (g_debug_flags_initialized) observe_guest_debug_flags(raw, &current);
    if (!virtualize_flags_instruction(raw, &current)) return 0;

    GPR_SNAPSHOT next;
    snapshot_regs(raw, &next);
    rktrace_emit_pre(&next);
    g_prev_rip = next.rip;
    g_prev_regs = next;
    ++g_p33_step;
    trace_count_progress_maybe(next.rip);
    if (g_trace_max_steps != 0 && g_p33_step >= g_trace_max_steps) {
        g_trace_done = 1;
        g_trace_active = 0;
        lwk_debug_flags_set_tracer(&g_debug_flags, 0);
        raw[REG_EFL] &= ~((greg_t)0x100);
        g_debug_flags_initialized = 0;
        return 1;
    }
    if (!g_trace_raw) prepare_current_instruction(next.rip, &next);
    tracer_resume_flags(raw);
    return 1;
}


/* Defensive event budget: every trap or emulated fault counts, independent of
 * whether the instruction completed a traced step.  A #DB/escape or emulation
 * loop that never retires a step can then no longer run forever and flood the
 * log; once the budget is reached the trace is torn down and TF is dropped. */
int trace_events_budget_reached(void) {
    if (g_trace_events_stopped) return 1;
    /* Setup probes fault through the same handler before DriverEntry reaches
     * the trace-start breakpoint. They must not consume the target's budget. */
    if (!g_trace_active) return 0;
    if (g_trace_max_steps == 0) return 0;
    if (g_trace_event_count < g_trace_max_steps) {
        ++g_trace_event_count;
        return 0;
    }
    g_trace_events_stopped = 1;
    g_trace_done = 1;
    g_trace_active = 0;
    if (g_debug_flags_initialized) {
        lwk_debug_flags_set_tracer(&g_debug_flags, 0);
        g_debug_flags_initialized = 0;
    }
    fprintf(stderr,
            "[TRACE_EVENT_LIMIT] events=%" PRIu64 " step=%" PRIu64 " rip=0x%016" PRIX64 "\n",
            g_trace_event_count, g_p33_step, g_debug_flags_audit_rip);
    return 1;
}


/* Translate a guest range that must be fully readable; NULL when the window
 * is not (partially) registered, so the caller can skip silently. */
static uint8_t* stub_stack_host(uintptr_t guest_ea, size_t length) {
    guest_ptr_result_t t = runtime_guest_to_host((uint64_t)guest_ea, length,
                                                 GUEST_ACCESS_READ);
    if (t.status != LWK_TRANSLATE_OK || !t.host_ptr ||
        t.available_bytes < length)
        return NULL;
    return (uint8_t*)t.host_ptr;
}


/* Diff the pending window against the current guest stack.  One flush per
 * stub, at most STUB_STACK_MAX_WORDS lines. */
void stub_stack_diff_flush(void) {
    if (!g_stub_stack_pending) return;
    g_stub_stack_pending = 0;
    uint8_t* host = stub_stack_host(g_stub_stack_rsp, STUB_STACK_WINDOW);
    if (!host) return;
    unsigned words = 0;
    for (unsigned off = 0; off < STUB_STACK_WINDOW; off += 8) {
        uint64_t old_value = 0;
        uint64_t new_value = 0;
        memcpy(&old_value, g_stub_stack_snapshot + off, sizeof(old_value));
        memcpy(&new_value, host + off, sizeof(new_value));
        if (old_value == new_value) continue;
        if (words >= STUB_STACK_MAX_WORDS) break;
        ++words;
        fprintf(stderr,
                "[STUB_STACK_DIFF] stub=0x%016" PRIX64 " off=0x%03X"
                " ea=0x%016" PRIXPTR
                " old=0x%016" PRIX64 " new=0x%016" PRIX64 "\n",
                g_stub_stack_va, off, g_stub_stack_rsp + (uintptr_t)off,
                old_value, new_value);
    }
    if (words) ++g_stub_stack_diff_stubs;
}


/* Called at guest-API dispatch before control is redirected to host code. */
void stub_stack_capture(uint64_t guest_va, uintptr_t guest_rsp) {
    if (!g_stub_stack_trace) return;
    /* A pending window here means the previous stub already returned: save its
     * diff before overwriting the snapshot. */
    stub_stack_diff_flush();
    uint8_t* host = stub_stack_host(guest_rsp, STUB_STACK_WINDOW);
    if (!host) return;
    memcpy(g_stub_stack_snapshot, host, STUB_STACK_WINDOW);
    g_stub_stack_va = guest_va;
    g_stub_stack_rsp = guest_rsp;
    g_stub_stack_pending = 1;
    ++g_stub_stack_stubs;
}


/* One-qword state watch: prints the first step at which the value changes and
 * the instruction that produced it (g_prev_rip is the last executed RIP). */
void stack_watch_step(const greg_t* raw) {
    if (!g_stack_watch_ea || !raw) return;
    uint64_t value = load_memory_value(g_stack_watch_ea, 8);
    if (!g_stack_watch_armed) {
        g_stack_watch_prev = value;
        g_stack_watch_armed = 1;
        return;
    }
    if (value == g_stack_watch_prev) return;
    if (g_p33_step >= g_stack_watch_from &&
        g_stack_watch_reports < STACK_WATCH_MAX_LINES) {
        ++g_stack_watch_reports;
        fprintf(stderr,
                "[STACK_WATCH] step=%" PRIu64 " ea=0x%016" PRIXPTR
                " old=0x%016" PRIX64 " new=0x%016" PRIX64
                " rip=0x%016" PRIXPTR " prev_rip=0x%016" PRIXPTR
                " rsp=0x%016" PRIX64 " n=%" PRIu64 "\n",
                g_p33_step, g_stack_watch_ea, g_stack_watch_prev, value,
                (uintptr_t)raw[REG_RIP], g_prev_rip, (uint64_t)raw[REG_RSP],
                g_stack_watch_reports);
    }
    g_stack_watch_prev = value;
}


/* LWK_REGDUMP_RVA=<rva> [LWK_REGDUMP_FROM=<step>] [LWK_REGDUMP_LIMIT=<n>]:
 * print every GPR and RFLAGS the first <n> times the instruction at that image
 * RVA is reached at or after <step>.  A deep divergence needs the register
 * values at the exact instruction, and a full trace that depth is far too
 * expensive; this is the focused equivalent. */
uintptr_t g_regdump_rva = 0;

uint64_t g_regdump_from = 0;

uint64_t g_regdump_limit = 0;

uint64_t g_regdump_hits = 0;


void regdump_step(const greg_t* raw) {
    if (!g_regdump_rva || !raw || !g_image_base) return;
    if ((uintptr_t)raw[REG_RIP] != g_image_base + g_regdump_rva) return;
    if (g_p33_step < g_regdump_from) return;
    if (g_regdump_hits >= g_regdump_limit) return;
    ++g_regdump_hits;
    fprintf(stderr,
            "[REGDUMP] step=%" PRIu64 " rip=0x%016" PRIXPTR " rflags=0x%016" PRIX64
            " rax=0x%016" PRIX64 " rbx=0x%016" PRIX64 " rcx=0x%016" PRIX64
            " rdx=0x%016" PRIX64 " rsi=0x%016" PRIX64 " rdi=0x%016" PRIX64
            " rbp=0x%016" PRIX64 " rsp=0x%016" PRIX64 " r8=0x%016" PRIX64
            " r9=0x%016" PRIX64 " r10=0x%016" PRIX64 " r11=0x%016" PRIX64
            " r12=0x%016" PRIX64 " r13=0x%016" PRIX64 " r14=0x%016" PRIX64
            " r15=0x%016" PRIX64 " guest_flags=0x%016" PRIX64 "\n",
            g_p33_step, (uintptr_t)raw[REG_RIP], (uint64_t)raw[REG_EFL],
            (uint64_t)raw[REG_RAX], (uint64_t)raw[REG_RBX], (uint64_t)raw[REG_RCX],
            (uint64_t)raw[REG_RDX], (uint64_t)raw[REG_RSI], (uint64_t)raw[REG_RDI],
            (uint64_t)raw[REG_RBP], (uint64_t)raw[REG_RSP], (uint64_t)raw[REG_R8],
            (uint64_t)raw[REG_R9], (uint64_t)raw[REG_R10], (uint64_t)raw[REG_R11],
            (uint64_t)raw[REG_R12], (uint64_t)raw[REG_R13], (uint64_t)raw[REG_R14],
            (uint64_t)raw[REG_R15],
            g_debug_flags_initialized
                ? lwk_debug_flags_guest_visible(&g_debug_flags) : 0);
}

#endif /* !_WIN32 */
