#include "runtime/lwk_runtime_internal.h"
#include "runtime/runtime_state.h"
#include "runtime/snapshots.h"
#include "runtime/trace_state.h"
#include "runtime/watchpoints.h"

#ifndef _WIN32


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


static void disable_tf_slot_watchpoint(void) {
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


static void disable_anchor_exec_watchpoint(void) {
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


static void disable_consumer_exec_watchpoint(void) {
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
static void drain_hwwrite_ring(void) {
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
static int hwwrite_store_value(uintptr_t post_rip, const greg_t* raw,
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

#endif /* !_WIN32 */
