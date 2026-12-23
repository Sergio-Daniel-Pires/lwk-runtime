#include "runtime/lwk_runtime_internal.h"
#include "runtime/exec_probes.h"
#include "runtime/native_backend.h"
#include "runtime/runtime_state.h"
#include "runtime/snapshots.h"
#include "runtime/trace_state.h"
#include "runtime/watchpoints.h"
#include "runtime/x86_decode.h"
#include "trace/rktrace.h"

#ifndef _WIN32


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


static int exec_probe_open_disabled(uintptr_t address) {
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


static void exec_probe_handler(int sig, siginfo_t* info, void* ctx) {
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

#endif /* !_WIN32 */
