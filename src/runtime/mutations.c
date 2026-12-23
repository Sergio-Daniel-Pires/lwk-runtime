#include "runtime/lwk_runtime_internal.h"
#include "runtime/mutations.h"
#include "runtime/predicate_capture.h"
#include "runtime/runtime_state.h"
#include "runtime/snapshots.h"
#include "runtime/trace_state.h"

int mutation_register_index(const char* name) {
    static const struct {
        const char* name;
        int index;
    } registers[] = {
        {"RAX", REG_RAX}, {"RBX", REG_RBX}, {"RCX", REG_RCX},
        {"RDX", REG_RDX}, {"RSI", REG_RSI}, {"RDI", REG_RDI},
        {"RBP", REG_RBP}, {"RSP", REG_RSP}, {"R8", REG_R8},
        {"R9", REG_R9}, {"R10", REG_R10}, {"R11", REG_R11},
        {"R12", REG_R12}, {"R13", REG_R13}, {"R14", REG_R14},
        {"R15", REG_R15}, {"RFLAGS", REG_EFL},
    };
    if (!name) return -1;
    for (size_t i = 0; i < sizeof(registers) / sizeof(registers[0]); ++i) {
        const char* candidate = registers[i].name;
        size_t j = 0;
        while (candidate[j]) {
            char left = name[j];
            if (left >= 'a' && left <= 'z') left = (char)(left - 'a' + 'A');
            if (left != candidate[j]) break;
            ++j;
        }
        if (!candidate[j] && !name[j]) return registers[i].index;
    }
    return -1;
}

void parse_reg_at_mutation(void) {
    const char* env = getenv("LWK_MUT_REG_AT");
    if (!env || !*env) return;
    char spec[192];
    snprintf(spec, sizeof(spec), "%s", env);
    char* fields[4] = {0};
    unsigned count = 0;
    char* cursor = spec;
    while (count < 4) {
        fields[count++] = cursor;
        char* colon = strchr(cursor, ':');
        if (!colon) break;
        *colon = '\0';
        cursor = colon + 1;
    }
    if (count < 3) {
        fprintf(stderr, "[MUTATION] LWK_MUT_REG_AT=%s ignored: expected RVA:REG:VALUE[:N]\n",
                env);
        return;
    }
    g_mut_reg_at_rva = strtoull(fields[0], NULL, 16);
    g_mut_reg_at_reg = mutation_register_index(fields[1]);
    g_mut_reg_at_value = strtoull(fields[2], NULL, 16);
    g_mut_reg_at_target = (count >= 4 && fields[3] && *fields[3])
        ? (unsigned)strtoul(fields[3], NULL, 10) : 1;
    if (g_mut_reg_at_target == 0) g_mut_reg_at_target = 1;
    g_mut_reg_at_enabled = g_mut_reg_at_reg >= 0;
    fprintf(stderr, "[MUTATION] reg_at rva=0x%016" PRIX64 " reg=%s"
                    " value=0x%016" PRIX64 " occurrence=%u enabled=%d\n",
            g_mut_reg_at_rva, fields[1], g_mut_reg_at_value,
            g_mut_reg_at_target, g_mut_reg_at_enabled);
}

/* Shared hit accounting for LWK_MUT_REG_AT.  Both delivery paths call this so
 * the Nth execution of the target RVA is counted exactly once per run.
 * Returns 1 when the override was applied on this hit. */
static int mut_reg_at_observe(greg_t* raw, uintptr_t rip, const char* via) {
    if (!g_mut_reg_at_enabled || !raw) return 0;
    if (rip != g_image_base + (uintptr_t)g_mut_reg_at_rva) return 0;
    ++g_mut_reg_at_seen;
    if (g_mut_reg_at_seen != g_mut_reg_at_target) return 0;
    raw[g_mut_reg_at_reg] = (greg_t)g_mut_reg_at_value;
    ++g_mut_reg_at_applied;
    fprintf(stderr, "[MUTATION] reg_at applied rip=0x%016" PRIXPTR
                    " value=0x%016" PRIX64 " applied=%u step=%" PRIu64
                    " via=%s\n",
            rip, (uint64_t)raw[g_mut_reg_at_reg], g_mut_reg_at_applied,
            (uint64_t)g_p33_step, via ? via : "?");
    return 1;
}

/* Single-step path: called from the trap handler next to the other RVA-scoped
 * mutations.  When the native execute HWBP owns the target, the step handler
 * must not count the same hit again. */
void apply_reg_at_mutation(greg_t* raw, uintptr_t rip) {
    if (!g_mut_reg_at_enabled || !raw) return;
    if (g_mut_reg_at_hwbp_armed) return;
    (void)mut_reg_at_observe(raw, rip, "single_step");
}

/* True when the target RVA is observed by the single-step handler: either TF is
 * on globally, or the target lies inside a configured allow-pair region where
 * the tracer turns TF on. */
static int mut_reg_at_under_single_step(uintptr_t target) {
    if (!g_single_step_disabled) return 1;
    for (unsigned i = 0; i < g_trace_allow_count; ++i) {
        const TRACE_ALLOW_REGION* region = &g_trace_allow_regions[i];
        if (target >= region->start_rip && target <= region->exit_rip)
            return 1;
    }
    return 0;
}

static int open_mut_reg_at_hwbp(uintptr_t address, pid_t tid) {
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
        fprintf(stderr, "[MUT_REG_AT_HWBP_SETUP] perf_event_open failed"
                        " rip=0x%016" PRIXPTR " errno=%d\n", address, errno);
        return -1;
    }
    struct f_owner_ex owner = { .type = F_OWNER_TID, .pid = tid };
    int file_flags = fcntl(fd, F_GETFL);
    if (file_flags < 0 || fcntl(fd, F_SETFL, file_flags | O_ASYNC | O_NONBLOCK) != 0 ||
        fcntl(fd, F_SETOWN_EX, &owner) != 0 ||
        fcntl(fd, F_SETSIG, MUT_REG_AT_SIGNAL) != 0 ||
        ioctl(fd, PERF_EVENT_IOC_RESET, 0) != 0) {
        fprintf(stderr, "[MUT_REG_AT_HWBP_SETUP] configure failed errno=%d\n", errno);
        close(fd);
        return -1;
    }
    return fd;
}

void disarm_mut_reg_at_hwbp(void) {
    if (g_mut_reg_at_hwbp_fd < 0) return;
    (void)ioctl(g_mut_reg_at_hwbp_fd, PERF_EVENT_IOC_DISABLE, 0);
    close(g_mut_reg_at_hwbp_fd);
    g_mut_reg_at_hwbp_fd = -1;
    g_mut_reg_at_hwbp_addr = 0;
    if (g_mut_reg_at_hwbp_armed) {
        g_mut_reg_at_hwbp_armed = 0;
        bp_slot_release("mut_reg_at");
    }
    fprintf(stderr, "[MUT_REG_AT_HWBP] disarmed seen=%u applied=%u\n",
            g_mut_reg_at_seen, g_mut_reg_at_applied);
}

/* Native path: the execute HWBP fires with RIP == the target before the
 * instruction retires, so the override lands in the same register state the
 * single-step path would have seen.  Guest execution continues without TF. */
static void mut_reg_at_hwbp_handler(int signal_number, siginfo_t* info,
                                    void* context_ptr) {
    (void)signal_number;
    if (!context_ptr || !info) return;
    if (g_mut_reg_at_hwbp_fd < 0 || info->si_fd != g_mut_reg_at_hwbp_fd)
        return;
    ucontext_t* context = (ucontext_t*)context_ptr;
    greg_t* raw = context->uc_mcontext.gregs;
    uintptr_t rip = (uintptr_t)raw[REG_RIP];
    if (rip != g_mut_reg_at_hwbp_addr) return;
    if (mut_reg_at_observe(raw, rip, "hwbp"))
        disarm_mut_reg_at_hwbp(); /* occurrence consumed: free the slot */
}

/* Arm the native execute HWBP only when the single-step handler cannot observe
 * the target (native execution with TF off, or the target outside every
 * allow-pair region).  Uses one of the four debug slots; released on apply and
 * on cleanup. */
void install_mut_reg_at_hwbp(void) {
    if (!g_mut_reg_at_enabled || !g_image_base) return;
    uintptr_t target = g_image_base + (uintptr_t)g_mut_reg_at_rva;
    if (target < g_image_base || target >= g_image_end) {
        fprintf(stderr, "[MUT_REG_AT_HWBP_SETUP] rva=0x%016" PRIX64
                        " ignored reason=outside_image\n", g_mut_reg_at_rva);
        return;
    }
    if (mut_reg_at_under_single_step(target)) {
        fprintf(stderr, "[MUT_REG_AT_PATH] mode=single_step rip=0x%016"
                        PRIXPTR " single_step_disabled=%d allow_regions=%u\n",
                target, (int)g_single_step_disabled, g_trace_allow_count);
        return;
    }
    if (bp_slot_free() <= 0) {
        fprintf(stderr, "[MUT_REG_AT_HWBP_SETUP] rip=0x%016" PRIXPTR
                        " denied reason=no_debug_slot\n", target);
        return;
    }
    if (!g_mut_reg_at_hwbp_action_installed) {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_sigaction = mut_reg_at_hwbp_handler;
        sa.sa_flags = SA_SIGINFO | SA_RESTART;
        sigemptyset(&sa.sa_mask);
        if (sigaction(MUT_REG_AT_SIGNAL, &sa, NULL) != 0) {
            fprintf(stderr, "[MUT_REG_AT_HWBP_SETUP] sigaction failed errno=%d\n",
                    errno);
            return;
        }
        g_mut_reg_at_hwbp_action_installed = 1;
    }
    int fd = open_mut_reg_at_hwbp(target, (pid_t)syscall(SYS_gettid));
    if (fd < 0) return;
    if (ioctl(fd, PERF_EVENT_IOC_ENABLE, 0) != 0) {
        fprintf(stderr, "[MUT_REG_AT_HWBP_SETUP] enable failed errno=%d\n", errno);
        close(fd);
        return;
    }
    g_mut_reg_at_hwbp_fd = fd;
    g_mut_reg_at_hwbp_addr = target;
    g_mut_reg_at_hwbp_armed = 1;
    (void)bp_slot_acquire("mut_reg_at", 0);
    fprintf(stderr, "[MUT_REG_AT_HWBP_SETUP] rip=0x%016" PRIXPTR
                    " rva=0x%016" PRIX64 " fd=%d sig=%d occurrence=%u"
                    " mode=native\n",
            target, g_mut_reg_at_rva, fd, MUT_REG_AT_SIGNAL,
            g_mut_reg_at_target);
}

void apply_bcd_source_mutation(greg_t* raw, uintptr_t rip) {
    if (!g_bcd_source_mutation_enabled || !raw ||
        rip != g_image_base + UINT64_C(0x25BCD05))
        return;
    ++g_bcd_source_mutation_hits;
    if (g_bcd_source_mutation_hits != 2) return;
    uint64_t before = (uint64_t)raw[REG_RCX];
    raw[REG_RCX] = (greg_t)g_bcd_source_mutation_value;
    fprintf(stderr, "[MUTATION] BCD05 second occurrence RCX=0x%016" PRIX64
                    " before=0x%016" PRIX64 "\n",
            g_bcd_source_mutation_value, before);
}

void apply_cookie_jcc_mutation(greg_t* raw, uintptr_t rip) {
    if (!raw || !g_mut_cookie_jcc_offset || g_mut_cookie_jcc_applied)
        return;
    uintptr_t offset = rip - g_image_base;
    if (offset != g_mut_cookie_jcc_offset) return;
    uint64_t before = (uint64_t)raw[REG_EFL];
    raw[REG_EFL] ^= (greg_t)0x40;
    ++g_mut_cookie_jcc_applied;
    fprintf(stderr, "[MUTATION] security-cookie JCC offset=0x%" PRIX64
                    " rip=0x%016" PRIXPTR " rflags=0x%016" PRIX64
                    " -> 0x%016" PRIX64 "\n",
            g_mut_cookie_jcc_offset, rip, before, (uint64_t)raw[REG_EFL]);
}

void trace_local_rcx_chain(const GPR_SNAPSHOT* current) {
    static int enabled = -1;
    if (enabled < 0) enabled = getenv("LWK_LOCAL_CHAIN_TRACE") != NULL;
    if (!enabled || !current) return;
    uintptr_t off = current->rip - g_image_base;
    if (off == UINT64_C(0x25BCD09)) {
        fprintf(stderr, "[LOCAL_CHAIN] rip=0x%016" PRIXPTR
                        " ins=mov [rsp+0xE8],rdx ea=0x%016" PRIXPTR
                        " rdx=0x%016" PRIX64 "\n",
                current->rip, current->gpr[4] + 0xE8, current->gpr[3]);
    } else if (off == UINT64_C(0x25BD5AE)) {
        fprintf(stderr, "[LOCAL_CHAIN] rip=0x%016" PRIXPTR
                        " ins=mov r8,[rsp+0xE8] ea=0x%016" PRIXPTR
                        " value=0x%016" PRIX64 " r8_before=0x%016" PRIX64 "\n",
                current->rip, current->gpr[4] + 0xE8,
                load_memory_value(current->gpr[4] + 0xE8, 8), current->gpr[8]);
    } else if (off == UINT64_C(0x25BD5B6) ||
               off == UINT64_C(0x25BD5B9) ||
               off == UINT64_C(0x25BD5BD) ||
               off == UINT64_C(0x25BD5E5) ||
               off == UINT64_C(0x25BD5E8) ||
               off == UINT64_C(0x25BD776)) {
        fprintf(stderr, "[LOCAL_CHAIN] rip=0x%016" PRIXPTR
                        " rcx_before=0x%016" PRIX64
                        " rax=0x%016" PRIX64 " rbx=0x%016" PRIX64
                        " rflags=0x%016" PRIX64 "\n",
                current->rip, current->gpr[1], current->gpr[0],
                current->gpr[3], current->rflags);
    } else if (off == UINT64_C(0x25BD77C)) {
        fprintf(stderr, "[LOCAL_CHAIN] rip=0x%016" PRIXPTR
                        " ins=test r13b,1 r13=0x%016" PRIX64
                        " rflags=0x%016" PRIX64 " zf=%u\n",
                current->rip, current->gpr[13], current->rflags,
                (unsigned)((current->rflags >> 6) & 1u));
    } else if (off == UINT64_C(0x25BD780)) {
        fprintf(stderr, "[LOCAL_CHAIN] rip=0x%016" PRIXPTR
                        " ins=cmovne rcx,[rsp+0x70] rcx=0x%016" PRIX64
                        " operand_ea=0x%016" PRIXPTR
                        " operand=0x%016" PRIX64 " zf=%u taken=%s\n",
                current->rip, current->gpr[1], current->gpr[4] + 0x70,
                load_memory_value(current->gpr[4] + 0x70, 8),
                (unsigned)((current->rflags >> 6) & 1u),
                ((current->rflags >> 6) & 1u) ? "NO" : "YES");
    } else if (off == UINT64_C(0x25BD786)) {
        fprintf(stderr, "[LOCAL_CHAIN] rip=0x%016" PRIXPTR
                        " ins=mov rax,[rcx] rcx=0x%016" PRIX64 " ea=0x%016" PRIX64 "\n",
                current->rip, current->gpr[1], current->gpr[1]);
    }
}

int is_zero_predicate_rip(uintptr_t rip) {
    static const uintptr_t offsets[] = {
        0x2F5FABA, 0x2F5FAD0,
        0x2F6042F, 0x2F60452, 0x2F60479,
        0x2F604A5, 0x2F604BB, 0x2F604F8
    };
    for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); ++i)
        if (rip == g_image_base + offsets[i]) return 1;
    return 0;
}

void force_one_predicate(greg_t* raw, uintptr_t rip) {
    if (!g_force_one_predicates || !is_zero_predicate_rip(rip)) return;
    raw[REG_EFL] |= (greg_t)0x40;
}

