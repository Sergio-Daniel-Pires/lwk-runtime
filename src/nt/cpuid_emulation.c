#include "runtime/lwk_runtime_internal.h"
#include "nt/cpuid_emulation.h"
#include "runtime/runtime_state.h"
#include "runtime/trace_state.h"
#include "runtime/watchpoints.h"

#ifndef _WIN32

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


static void patch_cpuid_rva(uint32_t rva, size_t* installed) {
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



CPUID_HWBP_ENTRY g_cpuid_hwbp[CPUID_HWBP_MAX];

unsigned g_cpuid_hwbp_count;

unsigned g_cpuid_hwbp_armed;

uintptr_t g_cpuid_hwbp_pending[CPUID_HWBP_MAX];

unsigned g_cpuid_hwbp_pending_count;

struct sigaction g_cpuid_hwbp_old_action;

int g_cpuid_hwbp_sigaction_installed;


static int cpuid_hwbp_open(uintptr_t address) {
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


static int cpuid_hwbp_arm_one(uintptr_t address, const char* phase,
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


static void cpuid_hwbp_handler(int sig, siginfo_t* info, void* context_ptr) {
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

#endif /* !_WIN32 */
