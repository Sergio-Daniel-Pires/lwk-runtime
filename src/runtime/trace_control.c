#include "runtime/lwk_runtime_internal.h"
#include "runtime/exec_probes.h"
#include "runtime/host_binding.h"
#include "runtime/runtime_state.h"
#include "runtime/trace_control.h"
#include "runtime/trace_state.h"
#include "trace/rktrace.h"

#ifndef _WIN32


void trace_ignore_abort_fast_path(uintptr_t rip) {
    if (g_trace_ignore_fd >= 0)
        (void)ioctl(g_trace_ignore_fd, PERF_EVENT_IOC_DISABLE, 0);
    g_trace_ignore_region.active = 0;
    g_trace_ignore_async.rearm_pending = 0;
    g_trace_ignore_async.signal_valid = 0;
    trace_ignore_set_state(TRACE_IGNORE_IDLE, IGNORE_WRITE_FAILSAFE, rip);
    g_trace_ignore_debug_capture = 1;
}




static int trace_ignore_parse_u64(const char* text, uintptr_t* out) {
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


static void trace_allow_async_handler(int signal_number, siginfo_t* info,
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

#endif /* !_WIN32 */
