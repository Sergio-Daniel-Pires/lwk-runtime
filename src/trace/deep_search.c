
#include "pe/pe_loader.h"
#include "pe/pe_format.h"
#include "pe/import_audit.h"
#include "pe/import_address_space.h"
#include "pe/import_registry.h"
#include "nt/guest_module_registry.h"
#include "nt/stub_override.h"
#include "driver/driver_runtime.h"
#include "driver/dispatch.h"
#include "driver/device.h"
#include "driver/irp.h"
#include "driver/log.h"
#include "trace/lwk_chunk.h"
#include "runtime/memory_region.h"
#include "runtime/host_stacks.h"
#include "runtime/guest_resources.h"
#include "runtime/native_stack.h"
#include "runtime/execution_domain.h"
#include "runtime/native_frames.h"
#include "runtime/tsc_control.h"
#include "nt/guest_ptr.h"
#include "nt/guest_memory_operand.h"
#include "nt/privileged_register.h"
#include "nt/sync_stubs.h"
#include "nt/timer_stubs.h"
#include "nt/file_stubs.h"
#include "nt/fs_core.h"
#include "nt/kuser_shared_data.h"
#include "nt/trap_stubs.h"
#include "nt/object_manager.h"
#include "nt/pool_stubs.h"
#include "nt/runtime_trace.h"
#include "nt/runtime_event_trace.h"
#include "nt/trace_ring.h"
#include "runtime/address_space.h"
#include "runtime/scheduler.h"
#include "nt/ntstatus_decode.h"
#include "nt/nt_image_fetch.h"
#include "nt/utf16.h"
#include "nt/guest_exception.h"
#include "nt/cpu_environment.h"
#include "nt/process_registry.h"
#include "nt/page_provider.h"
#include "nt/amd64_unwind.h"
#include "nt/exception_dispatch.h"
#include "nt/c_specific_handler.h"
#include "nt/kernel_profile.h"
#include "nt/kernel_execution_context.h"
#include "nt/page_table.h"
#include "nt/thread_environment.h"
#include "nt/list_entry.h"
#include "nt/guest_copy.h"
#include "nt/module_runtime.h"
#include "nt/guest_address_profile.h"
#include "nt/amd64_processor_layout.h"

#include "nt/kernel_callbacks.h"
#include "nt/system_stubs.h"
#include "lwk_ipc_proto.h"
#include "runtime/engine_files.h"
#include "runtime/target_profile.h"
#include "runtime/support_modules.h"
#include "nt/backends/unicorn_backend.h"
#include "nt/platform/platform.h"
#include "runtime/lwk_runtime_internal.h"
#include "nt/processor_control_region.h"
#include "runtime/entry_stack.h"
#include "runtime/runtime_state.h"
#include "runtime/snapshots.h"
#include "runtime/trace_state.h"
#include "runtime/x86_decode.h"
#include "trace/deep_search.h"

#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#endif

#ifndef _WIN32
#include <signal.h>
#include <setjmp.h>
#include <time.h>
#include <ucontext.h>
#include "runtime/debug_flags.h"
#include <unistd.h>

extern void* RtlPcToFileHeader(void* PcValue, void** BaseOfImage);
extern uint32_t DbgPrompt(const char* Prompt, void* Response, uint32_t Length);
#include <errno.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <fcntl.h>
#include <linux/perf_event.h>
#include <linux/hw_breakpoint.h>
#include <asm/prctl.h>
#ifndef TRAP_PERF
#define TRAP_PERF 6
#endif
#ifndef PERF_ATTR_SIGTRAP_BIT
#define PERF_ATTR_SIGTRAP_BIT 1u
#endif
#ifndef MAP_STACK
#define MAP_STACK 0
#endif

#ifndef ARCH_SET_GS
#define ARCH_SET_GS 0x1001
#endif
#endif


#ifndef _WIN32
/* ------------------------------------------------------------------------- */
/* Deep Frame Search (docs/deep_frame_search.md)                             */
/*                                                                           */
/* Gated by LWK_DEEPSEARCH=1.  Discovers the frame tree in STEP (TF on) and  */
/* elides opaque subtrees/loops in RUN (TF off, HWBP wake).  All telemetry   */
/* is [DEEP_*] on stderr; no RKTRACE is required.                            */
/* ------------------------------------------------------------------------- */

#define DF_MAX_STATIC 8192
#define DF_MAX_DEPTH 512
#define DF_MAX_LOOPS 16
#define DF_MAX_PROBES 8
#define DF_EVENT_RING 8192
#define DF_SIGNAL (SIGRTMIN + 9)

enum {
    DF_MODE_STEP = 0,
    DF_MODE_RUN_RETURN,
    DF_MODE_RUN_LOOP
};

enum {
    DF_XFER_IGNORE = 0,
    DF_XFER_CALL,
    DF_XFER_BACKEDGE,
    DF_XFER_OTHER
};

enum {
    DF_ROLE_NONE = 0,
    DF_ROLE_RETURN,
    DF_ROLE_LOOP_HEAD,
    DF_ROLE_LOOP_EXIT
};

enum {
    DF_STATUS_OPEN = 0,
    DF_STATUS_RETURNED,
    DF_STATUS_ELIDED,
    DF_STATUS_GUARDRAIL,
    DF_STATUS_UNKNOWN
};

enum {
    DF_CONF_UNKNOWN = 0,
    DF_CONF_STEP_DISCOVERED,
    DF_CONF_RUN_ENTRY_CONFIRMED,
    DF_CONF_RUN_RETURN_CONFIRMED,
    DF_CONF_NATIVE_CONFIRMED,
    DF_CONF_STEP_ONLY
};

typedef struct {
    uintptr_t head;
    uintptr_t exit;
    uint64_t stepped_hits;
    uint64_t hw_hits;
    int have;
} DF_LOOP_RECORD;

typedef struct {
    uint32_t sid;
    uint32_t parent_sid;
    uint32_t depth;
    uintptr_t callsite;
    uintptr_t entry;
    uintptr_t return_rip;
    uint64_t visits;
    uint64_t returns;
    uint64_t stepped;
    uint64_t rsp_mismatches;
    uint32_t status;
    uint32_t confidence;
    uint32_t loop_count;
    DF_LOOP_RECORD loops[DF_MAX_LOOPS];
} DF_STATIC_FRAME;

typedef struct {
    uintptr_t latch;
    uintptr_t head;
    uint32_t seen;
    int classified;
} DF_LOOP_RT;

typedef struct {
    uint32_t sid;
    uintptr_t entry;
    uintptr_t callsite;
    uintptr_t return_rip;
    uint64_t expected_return_rsp;
    uint32_t tid;
    uint64_t generation;
    int mode;
    uint32_t loop_count;
    DF_LOOP_RT loops[DF_MAX_LOOPS];
} DF_OPEN_FRAME;

typedef struct {
    int fd;
    int role;
    uint32_t sid;
    int loop_slot;
    uintptr_t target;
    uint64_t generation;
} DF_PROBE;

typedef struct {
    int fd;
    int role;
    int unexpected;
    int loop_slot;
    uint32_t sid;
    uintptr_t rip;
    uintptr_t rsp;
    int tid;
    uint64_t counter;
} DF_ASYNC_EVENT;

typedef struct {
    int kind;
    uintptr_t fallthrough;
    int conditional;
} DF_XFER;


int g_df_enabled = 0;
static int g_df_unicorn_backend = 0;
static int g_df_step_depth = 2;
static uint64_t g_df_max_steps = 5000000;
static uint64_t g_df_loop_cap = 64;
static uint64_t g_df_loop_max_run_ms = 5000;
static uint32_t g_df_max_nodes = DF_MAX_STATIC;
static uintptr_t g_df_root_entry = 0;
static uintptr_t g_df_root_return = 0;

static DF_STATIC_FRAME g_df_static[DF_MAX_STATIC];
static uint32_t g_df_static_count = 0;
static DF_OPEN_FRAME g_df_stack[DF_MAX_DEPTH];
static uint32_t g_df_sp = 0;
static DF_PROBE g_df_probes[DF_MAX_PROBES];
static int g_df_loop_head_fd[DF_MAX_STATIC];
static uint64_t g_df_generation = 1;
static uint64_t g_df_steps_stepped = 0;
static volatile sig_atomic_t g_df_pending_mode = DF_MODE_STEP;
static volatile sig_atomic_t g_df_reenter = 0;
static volatile sig_atomic_t g_df_done = 0;
static volatile sig_atomic_t g_df_events_lost = 0;
static volatile sig_atomic_t g_df_unexpected = 0;
static volatile sig_atomic_t g_df_in_host = 0;
static uint64_t g_df_host_transitions = 0;
static uint64_t g_df_host_retires = 0;
static uint64_t g_df_wall_start_ms = 0;
static uint32_t g_df_max_depth_seen = 0;
static uint64_t g_df_loops_counted = 0;
static uint64_t g_df_loop_iterations_total = 0;
static uint64_t g_df_nodes_created = 0;
static uint32_t g_df_reg_snapshot_count = 0;

static int g_df_expand_valid = 0;
static uint32_t g_df_expand_depth = 0;
static int g_df_expand_have_callsite = 0;
static uintptr_t g_df_expand_callsite = 0;
static uintptr_t g_df_expand_entry = 0;
static int g_df_expand_have_return = 0;
static uintptr_t g_df_expand_return = 0;
static uint32_t g_df_expand_occurrence = 0;

static volatile DF_ASYNC_EVENT g_df_events[DF_EVENT_RING];
static volatile sig_atomic_t g_df_ev_head = 0;
static volatile sig_atomic_t g_df_ev_tail = 0;

static const char* df_confidence_name(uint32_t confidence) {
    switch (confidence) {
        case DF_CONF_STEP_DISCOVERED: return "STEP_DISCOVERED";
        case DF_CONF_RUN_ENTRY_CONFIRMED: return "RUN_ENTRY_CONFIRMED";
        case DF_CONF_RUN_RETURN_CONFIRMED: return "RUN_RETURN_CONFIRMED";
        case DF_CONF_NATIVE_CONFIRMED: return "NATIVE_CONFIRMED";
        case DF_CONF_STEP_ONLY: return "STEP_ONLY";
        default: return "UNKNOWN";
    }
}

static const char* df_status_name(uint32_t status) {
    switch (status) {
        case DF_STATUS_RETURNED: return "RETURNED";
        case DF_STATUS_ELIDED: return "ELIDED";
        case DF_STATUS_GUARDRAIL: return "GUARDRAIL";
        case DF_STATUS_UNKNOWN: return "UNKNOWN";
        default: return "OPEN";
    }
}

static uint64_t df_now_ms(void) {
    struct timespec ts;
    LWK_TSC_SCOPE host_scope = {0};
    if (lwk_tsc_scope_enter(LWK_TSC_DOMAIN_HOST, &host_scope) < 0)
        return 0;
    int clock_result = clock_gettime(CLOCK_MONOTONIC, &ts);
    if (lwk_tsc_scope_leave(&host_scope) != 0 || clock_result != 0)
        return 0;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000);
}

static uint64_t df_perf_read_count(int fd) {
    uint64_t value = 0;
    if (fd < 0) return 0;
    if (read(fd, &value, sizeof(value)) != (ssize_t)sizeof(value)) return 0;
    return value;
}

static void df_push_event(const DF_ASYNC_EVENT* event) {
    sig_atomic_t head = g_df_ev_head;
    sig_atomic_t next = (sig_atomic_t)((head + 1) % DF_EVENT_RING);
    if (next == g_df_ev_tail) {
        ++g_df_events_lost;
        return;
    }
    g_df_events[head] = *event;
    g_df_ev_head = next;
}

static int df_open_exec_hwbp(uintptr_t address, int counting_only,
                             int signal_number) {
    struct perf_event_attr attr;
    if (!address) return -1;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_BREAKPOINT;
    attr.size = sizeof(attr);
    attr.bp_type = HW_BREAKPOINT_X;
    attr.bp_addr = address;
    attr.bp_len = sizeof(long);
    attr.disabled = 1;
    attr.exclude_kernel = 1;
    attr.exclude_hv = 1;
    if (counting_only) {
        attr.sample_period = 0; /* silent hardware counter, no signal */
    } else {
        attr.sample_period = 1;
        attr.wakeup_events = 1;
        attr.sample_type = PERF_SAMPLE_IP;
    }
    int fd = (int)syscall(SYS_perf_event_open, &attr, gettid(), -1, -1,
                          PERF_FLAG_FD_CLOEXEC);
    if (fd < 0) return -1;
    if (!counting_only) {
        struct f_owner_ex owner = { .type = F_OWNER_TID, .pid = gettid() };
        int flags = fcntl(fd, F_GETFL);
        if (flags < 0 || fcntl(fd, F_SETOWN_EX, &owner) != 0 ||
            fcntl(fd, F_SETSIG, signal_number) != 0 ||
            fcntl(fd, F_SETFL, flags | O_ASYNC | O_NONBLOCK) != 0) {
            close(fd);
            return -1;
        }
    }
    if (ioctl(fd, PERF_EVENT_IOC_RESET, 0) != 0 ||
        ioctl(fd, PERF_EVENT_IOC_ENABLE, 0) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int df_probe_alloc(int role, uintptr_t target, uint32_t sid,
                          int loop_slot, uint64_t generation,
                          int counting_only) {
    int slot = -1;
    for (unsigned i = 0; i < DF_MAX_PROBES; ++i)
        if (g_df_probes[i].fd < 0) { slot = (int)i; break; }
    if (slot < 0) return -1;
    int fd = df_open_exec_hwbp(target, counting_only, DF_SIGNAL);
    if (fd < 0) {
        fprintf(stderr, "[DEEP_GUARD] sid=%u reason=probe_open_failed"
                        " target=0x%016" PRIXPTR " role=%d errno=%d\n",
                sid, target, role, errno);
        return -1;
    }
    g_df_probes[slot].fd = fd;
    g_df_probes[slot].role = role;
    g_df_probes[slot].sid = sid;
    g_df_probes[slot].loop_slot = loop_slot;
    g_df_probes[slot].target = target;
    g_df_probes[slot].generation = generation;
    return fd;
}

static void df_release_probe_fd(int fd) {
    for (unsigned i = 0; i < DF_MAX_PROBES; ++i) {
        if (g_df_probes[i].fd == fd) {
            g_df_probes[i].fd = -1;
            break;
        }
    }
    if (fd >= 0) close(fd);
}

static void df_release_sid_probes(uint32_t sid) {
    for (unsigned i = 0; i < DF_MAX_PROBES; ++i) {
        if (g_df_probes[i].fd >= 0 && g_df_probes[i].sid == sid) {
            (void)ioctl(g_df_probes[i].fd, PERF_EVENT_IOC_DISABLE, 0);
            close(g_df_probes[i].fd);
            g_df_probes[i].fd = -1;
        }
    }
    if (sid < DF_MAX_STATIC && g_df_loop_head_fd[sid] >= 0) {
        (void)ioctl(g_df_loop_head_fd[sid], PERF_EVENT_IOC_DISABLE, 0);
        close(g_df_loop_head_fd[sid]);
        g_df_loop_head_fd[sid] = -1;
    }
}

static void df_disable_all_probes(void) {
    for (unsigned i = 0; i < DF_MAX_PROBES; ++i) {
        if (g_df_probes[i].fd >= 0) {
            (void)ioctl(g_df_probes[i].fd, PERF_EVENT_IOC_DISABLE, 0);
            close(g_df_probes[i].fd);
            g_df_probes[i].fd = -1;
        }
    }
    for (uint32_t sid = 0; sid < DF_MAX_STATIC; ++sid) {
        if (g_df_loop_head_fd[sid] >= 0) {
            (void)ioctl(g_df_loop_head_fd[sid], PERF_EVENT_IOC_DISABLE, 0);
            close(g_df_loop_head_fd[sid]);
            g_df_loop_head_fd[sid] = -1;
        }
    }
}

static void deep_search_async_handler(int signal_number, siginfo_t* info,
                                      void* context_ptr) {
    (void)signal_number;
    ucontext_t* uc = (ucontext_t*)context_ptr;
    if (g_df_done) {
        /*
         * A perf breakpoint may already be queued when the step budget ends.
         * Do not turn tracing back on for that stale event: it would let the
         * probe machinery single-step guest code after Deep Search is done.
         */
        df_disable_all_probes();
        g_df_reenter = 0;
        g_trace_active = 0;
        lwk_debug_flags_set_tracer(&g_debug_flags, 0);
        if (uc)
            uc->uc_mcontext.gregs[REG_EFL] &=
                ~((greg_t)(UINT64_C(0x10000) | LWK_X86_EFLAGS_TF));
        return;
    }
    DF_ASYNC_EVENT event;
    memset(&event, 0, sizeof(event));
    event.rip = uc ? (uintptr_t)uc->uc_mcontext.gregs[REG_RIP] : 0;
    event.rsp = uc ? (uintptr_t)uc->uc_mcontext.gregs[REG_RSP] : 0;
    event.tid = (int)syscall(SYS_gettid);
    event.fd = info ? info->si_fd : -1;
    event.role = -1;
    event.sid = 0;
    event.loop_slot = -1;
    for (unsigned i = 0; i < DF_MAX_PROBES; ++i) {
        if (g_df_probes[i].fd >= 0 && g_df_probes[i].fd == event.fd) {
            event.role = g_df_probes[i].role;
            event.sid = g_df_probes[i].sid;
            event.loop_slot = g_df_probes[i].loop_slot;
            break;
        }
    }
    if (event.role < 0) {
        event.unexpected = 1;
        df_push_event(&event);
        ++g_df_unexpected;
        return;
    }
    if (event.role == DF_ROLE_LOOP_EXIT && event.sid < DF_MAX_STATIC) {
        int head_fd = g_df_loop_head_fd[event.sid];
        if (head_fd >= 0) {
            (void)ioctl(head_fd, PERF_EVENT_IOC_DISABLE, 0);
            event.counter = df_perf_read_count(head_fd);
        }
    }
    df_push_event(&event);
    df_release_probe_fd(event.fd);
    g_df_reenter = 1;
    g_trace_active = 1;
    lwk_debug_flags_set_tracer(&g_debug_flags, 1);
    if (uc)
        uc->uc_mcontext.gregs[REG_EFL] |=
            (greg_t)(UINT64_C(0x10000) | LWK_X86_EFLAGS_TF);
}

static int df_static_find(uint32_t parent_sid, uint32_t depth,
                          uintptr_t callsite, uintptr_t entry,
                          uintptr_t return_rip) {
    for (uint32_t i = 0; i < g_df_static_count; ++i) {
        DF_STATIC_FRAME* frame = &g_df_static[i];
        if (frame->parent_sid == parent_sid && frame->depth == depth &&
            frame->callsite == callsite && frame->entry == entry &&
            frame->return_rip == return_rip)
            return (int)i;
    }
    return -1;
}

static int df_static_ensure(uint32_t parent_sid, uint32_t depth,
                            uintptr_t callsite, uintptr_t entry,
                            uintptr_t return_rip, int* created) {
    *created = 0;
    int index = df_static_find(parent_sid, depth, callsite, entry, return_rip);
    if (index >= 0) return index;
    if (g_df_static_count >= g_df_max_nodes ||
        g_df_static_count >= DF_MAX_STATIC) {
        fprintf(stderr, "[DEEP_GUARD] sid=nodes reason=max_nodes"
                        " value=%u\n", g_df_static_count);
        return -1;
    }
    index = (int)g_df_static_count++;
    DF_STATIC_FRAME* frame = &g_df_static[index];
    memset(frame, 0, sizeof(*frame));
    frame->sid = (uint32_t)(index + 1);
    frame->parent_sid = parent_sid;
    frame->depth = depth;
    frame->callsite = callsite;
    frame->entry = entry;
    frame->return_rip = return_rip;
    frame->status = DF_STATUS_OPEN;
    frame->confidence = DF_CONF_UNKNOWN;
    *created = 1;
    ++g_df_nodes_created;
    if (depth > g_df_max_depth_seen) g_df_max_depth_seen = depth;
    return index;
}

static int df_expand_matches(uint32_t depth, uintptr_t callsite,
                             uintptr_t entry) {
    if (!g_df_expand_valid) return 0;
    if (depth != g_df_expand_depth) return 0;
    if (g_df_expand_have_callsite && callsite != g_df_expand_callsite)
        return 0;
    if (entry != g_df_expand_entry) return 0;
    return 1;
}

static int df_find_open_sid(uint32_t sid) {
    for (uint32_t i = g_df_sp; i-- > 0;)
        if (g_df_stack[i].sid == sid) return (int)i;
    return -1;
}

/* Guest-executable address: the target image, the modeled NT kernel range, or
 * any address the guest address space registered.  Used to detect the return
 * from the guest root into the host harness, so Deep Search stops instead of
 * classifying host runtime calls as guest frames. */
static int df_is_host_bound_stub(uintptr_t address) {
    if (!address) return 0;
    if (lwk_guest_module_resolve_binding((uint64_t)address)) return 1;
    if (lwk_import_code_kind(address) == LWK_CODE_MAP_STUB) return 1;
    return 0;
}

static int df_is_guest_code(uintptr_t address) {
    /* Imported NT/HAL exports are guest-visible VAs whose implementation is a
     * host binding.  They are not guest frames: opening a DEEP frame for them
     * leaves it open across the host transition and corrupts all later depth
     * and parent attribution. */
    if (df_is_host_bound_stub(address)) return 0;
    if (g_image_base && address >= g_image_base && address < g_image_end)
        return 1;
    if (g_nt_kernel_guest_base && g_nt_kernel_guest_size &&
        address >= g_nt_kernel_guest_base &&
        address < g_nt_kernel_guest_base + g_nt_kernel_guest_size)
        return 1;
    if (lwk_address_space_lookup_guest((uint64_t)address)) return 1;
    return 0;
}

static void df_close_frame(int index, const char* reason) {
    if (index < 0 || index >= (int)g_df_sp) return;
    DF_OPEN_FRAME* frame = &g_df_stack[index];
    DF_STATIC_FRAME* stat = &g_df_static[frame->sid - 1];
    stat->returns++;
    if (frame->mode == DF_MODE_RUN_RETURN &&
        stat->confidence < DF_CONF_RUN_RETURN_CONFIRMED)
        stat->confidence = DF_CONF_RUN_RETURN_CONFIRMED;
    if (stat->status == DF_STATUS_OPEN || stat->status == DF_STATUS_ELIDED) {
        stat->status = DF_STATUS_RETURNED;
        fprintf(stderr, "[DEEP_CLOSE] sid=%u status=RETURNED returns=%" PRIu64
                        " stepped=%" PRIu64 " reason=%s\n",
                frame->sid, stat->returns, stat->stepped, reason);
    }
    df_release_sid_probes(frame->sid);
    g_df_sp = (uint32_t)index;
    if (g_df_sp == 0) {
        g_df_done = 1;
        return;
    }
    DF_OPEN_FRAME* parent = &g_df_stack[g_df_sp - 1];
    if (parent->mode == DF_MODE_STEP) {
        g_df_pending_mode = DF_MODE_STEP;
    } else if (parent->return_rip) {
        if (df_probe_alloc(DF_ROLE_RETURN, parent->return_rip, parent->sid,
                           -1, parent->generation, 0) >= 0)
            g_df_pending_mode = DF_MODE_RUN_RETURN;
        else
            g_df_pending_mode = DF_MODE_STEP;
    } else {
        g_df_pending_mode = DF_MODE_STEP;
    }
}

static void df_classify(uintptr_t from, uintptr_t to, DF_XFER* out) {
    uint8_t bytes[BYTE_SNAPSHOT];
    memset(out, 0, sizeof(*out));
    out->kind = DF_XFER_IGNORE;
    copy_instruction_bytes(from, bytes);
    PREFIX_INFO prefix = parse_prefixes(bytes);
    size_t op = prefix.length;
    uint8_t opcode = bytes[op];
    if (opcode == 0xE8) {
        out->kind = DF_XFER_CALL;
        out->fallthrough = from + prefix.length + 5;
    } else if (opcode == 0xFF) {
        uint8_t modrm = bytes[op + 1];
        unsigned ext = (modrm >> 3) & 7u;
        if (ext == 2u) out->kind = DF_XFER_CALL;
        else out->kind = DF_XFER_IGNORE;
    } else if (opcode >= 0x70 && opcode <= 0x7F) {
        out->conditional = 1;
        out->fallthrough = from + prefix.length + 2;
        out->kind = (to < from) ? DF_XFER_BACKEDGE : DF_XFER_OTHER;
    } else if (opcode == 0x0F && bytes[op + 1] >= 0x80 &&
               bytes[op + 1] <= 0x8F) {
        out->conditional = 1;
        out->fallthrough = from + prefix.length + 6;
        out->kind = (to < from) ? DF_XFER_BACKEDGE : DF_XFER_OTHER;
    } else if (opcode == 0xE9 || opcode == 0xEB || opcode == 0xC3 ||
               opcode == 0xC2 || opcode == 0xCB || opcode == 0xCA) {
        out->kind = DF_XFER_IGNORE;
    } else {
        out->kind = DF_XFER_OTHER;
    }
}

static void df_note_backedge(DF_OPEN_FRAME* frame, uintptr_t from,
                             uintptr_t to, const DF_XFER* xfer) {
    if (g_df_unicorn_backend) {
        /* No hardware probe in the Unicorn transfer-only path: every taken
         * backward conditional branch is already observable at the block
         * hook, so count it in software and keep the frame in STEP. */
        if (!xfer->conditional) return;
        DF_STATIC_FRAME* stat = &g_df_static[frame->sid - 1];
        DF_LOOP_RECORD* record = NULL;
        for (uint32_t i = 0; i < stat->loop_count; ++i) {
            if (stat->loops[i].head == to &&
                stat->loops[i].exit == xfer->fallthrough) {
                record = &stat->loops[i];
                break;
            }
        }
        if (!record) {
            if (stat->loop_count >= DF_MAX_LOOPS) return;
            record = &stat->loops[stat->loop_count++];
            memset(record, 0, sizeof(*record));
            record->head = to;
            record->exit = xfer->fallthrough;
            record->have = 1;
        }
        record->stepped_hits++;
        return;
    }
    if (!xfer->conditional) {
        fprintf(stderr, "[DEEP_GUARD] sid=%u reason=loop_complex"
                        " latch=0x%016" PRIXPTR " head=0x%016" PRIXPTR "\n",
                frame->sid, from, to);
        return;
    }
    DF_LOOP_RT* rt = NULL;
    for (uint32_t i = 0; i < frame->loop_count; ++i) {
        if (frame->loops[i].latch == from && frame->loops[i].head == to) {
            rt = &frame->loops[i];
            break;
        }
    }
    if (!rt) {
        if (frame->loop_count >= DF_MAX_LOOPS) return;
        rt = &frame->loops[frame->loop_count++];
        memset(rt, 0, sizeof(*rt));
        rt->latch = from;
        rt->head = to;
    }
    if (rt->classified) return;
    ++rt->seen;
    if (rt->seen < g_df_loop_cap) return;

    rt->classified = 1;
    DF_STATIC_FRAME* stat = &g_df_static[frame->sid - 1];
    DF_LOOP_RECORD* record = NULL;
    for (uint32_t i = 0; i < stat->loop_count; ++i) {
        if (stat->loops[i].head == to && stat->loops[i].exit == xfer->fallthrough) {
            record = &stat->loops[i];
            break;
        }
    }
    if (!record) {
        if (stat->loop_count >= DF_MAX_LOOPS) return;
        record = &stat->loops[stat->loop_count++];
        memset(record, 0, sizeof(*record));
        record->head = to;
        record->exit = xfer->fallthrough;
        record->have = 1;
    }
    record->stepped_hits += rt->seen;
    frame->mode = DF_MODE_RUN_LOOP;
    int head_fd = df_open_exec_hwbp(to, 1, DF_SIGNAL);
    if (head_fd < 0) {
        fprintf(stderr, "[DEEP_GUARD] sid=%u reason=loop_head_probe"
                        " head=0x%016" PRIXPTR " errno=%d\n",
                frame->sid, to, errno);
        g_df_pending_mode = DF_MODE_STEP;
        frame->mode = DF_MODE_STEP;
        return;
    }
    g_df_loop_head_fd[frame->sid] = head_fd;
    int exit_slot = (int)(stat->loop_count - 1);
    if (df_probe_alloc(DF_ROLE_LOOP_EXIT, xfer->fallthrough, frame->sid,
                       exit_slot, frame->generation, 0) < 0) {
        (void)ioctl(head_fd, PERF_EVENT_IOC_DISABLE, 0);
        close(head_fd);
        g_df_loop_head_fd[frame->sid] = -1;
        frame->mode = DF_MODE_STEP;
        g_df_pending_mode = DF_MODE_STEP;
        return;
    }
    (void)head_fd;
    fprintf(stderr, "[DEEP_LOOP_ARM] sid=%u head=0x%016" PRIXPTR
                    " exit=0x%016" PRIXPTR " stepped=%" PRIu64 "\n",
            frame->sid, to, xfer->fallthrough, (uint64_t)rt->seen);
    g_df_pending_mode = DF_MODE_RUN_LOOP;
}

static int df_reg_snapshot_requested(uintptr_t entry) {
    const char* list = getenv("LWK_DEEPSEARCH_REG_SNAPSHOT");
    if (!list || !*list) return 0;
    while (*list) {
        while (*list == ',' || *list == ';' || *list == ' ' || *list == '\t')
            ++list;
        if (!*list) break;
        char* end = NULL;
        unsigned long long value = strtoull(list, &end, 0);
        if (end == list) {
            while (*list && *list != ',' && *list != ';') ++list;
            continue;
        }
        if ((uintptr_t)value == entry) return 1;
        list = end;
        while (*list && *list != ',' && *list != ';') ++list;
    }
    return 0;
}

static void df_log_entry_registers(uintptr_t from, uintptr_t to,
                                  uint32_t depth,
                                  const GPR_SNAPSHOT* entry_regs) {
    if (!df_reg_snapshot_requested(to) || g_df_reg_snapshot_count >= 128)
        return;
    unsigned sample = ++g_df_reg_snapshot_count;
    fprintf(stderr, "[DEEP_REG_SNAPSHOT] sample=%u depth=%u callsite=0x%016"
                    PRIXPTR " entry=0x%016" PRIXPTR " rsp=0x%016" PRIX64
                    " rflags=0x%016" PRIX64,
            sample, depth, from, to, entry_regs->gpr[4], entry_regs->rflags);
    for (unsigned i = 0; i < 16; ++i)
        fprintf(stderr, " %s=0x%016" PRIX64, g_reg_names[i],
                entry_regs->gpr[i]);
    fputc('\n', stderr);
}

static void df_open_child(DF_OPEN_FRAME* parent, uintptr_t from, uintptr_t to,
                          const GPR_SNAPSHOT* pre) {
    uintptr_t pre_rsp = (uintptr_t)pre->gpr[4];
    uintptr_t return_rip = (uintptr_t)load_memory_value(pre_rsp - 8, 8);
    uint32_t depth = g_df_sp;
    if (g_df_sp >= DF_MAX_DEPTH) {
        fprintf(stderr, "[DEEP_GUARD] sid=%u reason=max_depth depth=%u\n",
                parent->sid, depth);
        g_df_done = 1;
        return;
    }
    int created = 0;
    int index = df_static_ensure(parent->sid, depth, from, to, return_rip,
                                 &created);
    if (index < 0) { g_df_done = 1; return; }
    DF_STATIC_FRAME* stat = &g_df_static[index];
    stat->visits++;
    DF_OPEN_FRAME* child = &g_df_stack[g_df_sp++];
    memset(child, 0, sizeof(*child));
    child->sid = stat->sid;
    child->entry = to;
    child->callsite = from;
    child->return_rip = return_rip;
    child->expected_return_rsp = pre_rsp;
    child->tid = (uint32_t)syscall(SYS_gettid);
    child->generation = g_df_generation;
    child->mode = DF_MODE_STEP;

    int step = g_df_unicorn_backend ||
               depth <= (uint32_t)g_df_step_depth ||
               df_expand_matches(depth, from, to);
    if (created) {
        stat->confidence = step ? DF_CONF_STEP_DISCOVERED
                                : DF_CONF_RUN_ENTRY_CONFIRMED;
        fprintf(stderr, "[DEEP_OPEN] sid=%u parent=%u depth=%u"
                        " callsite=0x%016" PRIXPTR " entry=0x%016" PRIXPTR
                        " return=0x%016" PRIXPTR " mode=%s confidence=%s\n",
                stat->sid, parent->sid, depth, from, to, return_rip,
                step ? "STEP" : "RUN",
                df_confidence_name(stat->confidence));
    }
    if (step || return_rip == 0) {
        if (return_rip == 0) {
            stat->status = DF_STATUS_OPEN;
            fprintf(stderr, "[DEEP_UNKWN] sid=%u rip=0x%016" PRIXPTR
                            " kind=RETURN_ADDRESS_UNAVAILABLE\n",
                    stat->sid, to);
        }
        child->mode = DF_MODE_STEP;
        return;
    }
    child->mode = DF_MODE_RUN_RETURN;
    stat->status = DF_STATUS_ELIDED;
    if (df_probe_alloc(DF_ROLE_RETURN, return_rip, stat->sid, -1,
                       child->generation, 0) >= 0) {
        g_df_pending_mode = DF_MODE_RUN_RETURN;
        fprintf(stderr, "[DEEP_ELIDE] sid=%u parent=%u depth=%u exit=0x%016"
                        PRIXPTR " reason=depth\n", stat->sid, parent->sid,
                depth, return_rip);
    } else {
        child->mode = DF_MODE_STEP;
        g_df_pending_mode = DF_MODE_STEP;
    }
}

static void df_handle_return_event(const DF_ASYNC_EVENT* event) {
    int index = df_find_open_sid(event->sid);
    if (index < 0) {
        ++g_df_unexpected;
        return;
    }
    DF_OPEN_FRAME* frame = &g_df_stack[index];
    DF_STATIC_FRAME* stat = &g_df_static[event->sid - 1];
    if (frame->expected_return_rsp &&
        event->rsp != frame->expected_return_rsp) {
        stat->rsp_mismatches++;
        if (stat->rsp_mismatches == 1) {
            fprintf(stderr, "[DEEP_GUARD] sid=%u reason=return_rsp_mismatch"
                            " expected=0x%016" PRIX64
                            " observed=0x%016" PRIX64 " (further occurrences"
                            " counted, not logged)\n",
                    event->sid, frame->expected_return_rsp, event->rsp);
        }
        /*
         * The return address can be reached by a nested invocation of the
         * same callsite.  A matching RIP alone is not enough to close this
         * frame: keep RUN until the exact caller RSP is observed.
         */
        if (df_probe_alloc(DF_ROLE_RETURN, frame->return_rip, frame->sid, -1,
                           frame->generation, 0) >= 0) {
            frame->mode = DF_MODE_RUN_RETURN;
            g_df_pending_mode = DF_MODE_RUN_RETURN;
            if (stat->rsp_mismatches == 1) {
                fprintf(stderr, "[DEEP_RETURN_REARM] sid=%u"
                                " target=0x%016" PRIXPTR
                                " expected_rsp=0x%016" PRIX64
                                " observed_rsp=0x%016" PRIX64 "\n",
                        event->sid, frame->return_rip,
                        frame->expected_return_rsp, event->rsp);
            }
        } else {
            /* Probe exhaustion: safely fall back to STEP instead of claiming
             * a return we did not verify. */
            frame->mode = DF_MODE_STEP;
            stat->status = DF_STATUS_OPEN;
            g_df_pending_mode = DF_MODE_STEP;
        }
        return;
    }
    df_close_frame(index, "return");
}

static void df_handle_loop_exit_event(const DF_ASYNC_EVENT* event) {
    int index = df_find_open_sid(event->sid);
    if (index < 0) {
        ++g_df_unexpected;
        return;
    }
    DF_OPEN_FRAME* frame = &g_df_stack[index];
    DF_STATIC_FRAME* stat = &g_df_static[event->sid - 1];
    int slot = event->loop_slot;
    if (slot < 0 || slot >= (int)stat->loop_count) slot = 0;
    DF_LOOP_RECORD* record = &stat->loops[slot];
    record->hw_hits += event->counter;
    uint64_t total = record->stepped_hits + record->hw_hits;
    ++g_df_loops_counted;
    g_df_loop_iterations_total += total;
    fprintf(stderr, "[DEEP_LOOP] sid=%u head=0x%016" PRIXPTR
                    " exit=0x%016" PRIXPTR " stepped=%" PRIu64
                    " hardware=%" PRIu64 " total=%" PRIu64 " source=HWBP\n",
            event->sid, record->head, record->exit, record->stepped_hits,
            record->hw_hits, total);
    frame->mode = DF_MODE_STEP;
    g_df_pending_mode = DF_MODE_STEP;
}

static void df_drain_events(void) {
    while (g_df_ev_tail != g_df_ev_head) {
        DF_ASYNC_EVENT event = g_df_events[g_df_ev_tail];
        g_df_ev_tail = (sig_atomic_t)((g_df_ev_tail + 1) % DF_EVENT_RING);
        if (event.unexpected) {
            fprintf(stderr, "[DEEP_UNEXPECTED] fd=%d rip=0x%016" PRIXPTR
                            " role=%d\n", event.fd, event.rip, event.role);
            continue;
        }
        if (event.role == DF_ROLE_RETURN)
            df_handle_return_event(&event);
        else if (event.role == DF_ROLE_LOOP_EXIT)
            df_handle_loop_exit_event(&event);
    }
}

void deep_search_root_start(uintptr_t entry, greg_t* raw) {
    (void)raw;
    if (!g_df_enabled || g_df_done || g_df_sp != 0) return;
    int created = 0;
    int index = df_static_ensure(0, 0, 0, entry, g_df_root_return, &created);
    if (index < 0) { g_df_done = 1; return; }
    DF_STATIC_FRAME* stat = &g_df_static[index];
    stat->visits++;
    stat->confidence = DF_CONF_STEP_DISCOVERED;
    DF_OPEN_FRAME* frame = &g_df_stack[g_df_sp++];
    memset(frame, 0, sizeof(*frame));
    frame->sid = stat->sid;
    frame->entry = entry;
    frame->return_rip = g_df_root_return;
    frame->tid = (uint32_t)syscall(SYS_gettid);
    frame->generation = g_df_generation;
    frame->mode = DF_MODE_STEP;
    g_df_wall_start_ms = df_now_ms();
    fprintf(stderr, "[DEEP_OPEN] sid=%u parent=0 depth=0 callsite=0x0"
                    " entry=0x%016" PRIXPTR " return=0x%016" PRIXPTR
                    " mode=STEP confidence=STEP_DISCOVERED\n",
            stat->sid, entry, g_df_root_return);
    ++g_df_nodes_created;
}

static void df_on_transfer(uintptr_t from, const GPR_SNAPSHOT* pre,
                           uintptr_t to, const GPR_SNAPSHOT* post,
                           int from_valid) {
    if (!g_df_enabled) return;
    df_drain_events();
    if (g_df_done) return;
    if (g_df_reenter) {
        g_df_reenter = 0;
        return;
    }
    if (g_df_sp == 0) return;

    /* Host-executed import bindings run outside modeled guest code.  The
     * runtime dispatches them with the tracer TF managed by the fault path
     * (`GUEST_API_TRACE_MODE ... domain=HOST tf=OFF`).  Treat host execution as
     * transparent: do not classify host retires and do not count them as guest
     * steps; resync and continue when control returns to guest code.  This is
     * what lets STEP cross a stub and keep deepening the guest tree. */
    int from_guest = df_is_guest_code(from);
    int to_guest = df_is_guest_code(to);
    if (!to_guest && df_is_host_bound_stub(to)) {
        /* Call into a host-bound import stub: transparent like any other
         * host transition, without closing the root or opening a guest frame. */
        if (!g_df_in_host) {
            g_df_in_host = 1;
            ++g_df_host_transitions;
        }
        return;
    }
    if (!from_guest && !to_guest) {
        if (!g_df_in_host) {
            g_df_in_host = 1;
            ++g_df_host_transitions;
        }
        ++g_df_host_retires;
        return;
    }
    if (g_df_in_host && to_guest) {
        /* Returned from host to guest: resync, skip the stale transition. */
        g_df_in_host = 0;
        return;
    }
    if (!to_guest) {
        /* Guest -> host.  At root depth this is the guest entry returning into
         * the host harness: terminate.  Deeper down it is a stub body entering
         * host code; keep the frame open and wait for the guest return. */
        if (from_guest && g_df_sp == 1) {
            fprintf(stderr, "[DEEP_GUARD] reason=root_returned_to_host"
                            " from=0x%016" PRIXPTR " to=0x%016" PRIXPTR
                            " depth=%u\n", from, to, g_df_sp);
            g_df_done = 1;
            return;
        }
        if (!g_df_in_host) {
            g_df_in_host = 1;
            ++g_df_host_transitions;
        }
        return;
    }

    /* Unicorn block boundaries can occur without a control transfer (TB
     * split/fallthrough) or with an undecoded block.  Host transitions above
     * still need to run; entering the guest tree requires a real
     * call/ret/jcc/jmp instruction at `from`. */
    if (!from_valid) return;

    DF_OPEN_FRAME* top = &g_df_stack[g_df_sp - 1];
    DF_STATIC_FRAME* stat = &g_df_static[top->sid - 1];
    stat->stepped++;

    if (g_df_unicorn_backend &&
        ++g_df_steps_stepped >= g_df_max_steps) {
        fprintf(stderr, "[DEEP_GUARD] sid=%u reason=max_steps steps=%" PRIu64
                        "\n", top->sid, g_df_steps_stepped);
        g_df_done = 1;
        return;
    }

    if (top->mode != DF_MODE_STEP) return;
    df_log_entry_registers(from, to, g_df_sp - 1, post);

    if (top->return_rip && to == top->return_rip &&
        (top->expected_return_rsp == 0 ||
         (uint64_t)post->gpr[4] == top->expected_return_rsp)) {
        df_close_frame((int)(g_df_sp - 1), "return");
        return;
    }

    DF_XFER xfer;
    df_classify(from, to, &xfer);
    if (xfer.kind == DF_XFER_CALL) {
        df_open_child(top, from, to, pre);
        return;
    }
    if (xfer.kind == DF_XFER_BACKEDGE) {
        df_note_backedge(top, from, to, &xfer);
        return;
    }
    if (!g_df_unicorn_backend &&
        ++g_df_steps_stepped >= g_df_max_steps) {
        fprintf(stderr, "[DEEP_GUARD] sid=%u reason=max_steps steps=%" PRIu64
                        "\n", top->sid, g_df_steps_stepped);
        g_df_done = 1;
    }
}

void deep_search_on_retired(uintptr_t from, const GPR_SNAPSHOT* pre,
                            uintptr_t to, const GPR_SNAPSHOT* post,
                            greg_t* raw) {
    (void)raw;
    df_on_transfer(from, pre, to, post, 1);
}

void deep_search_unicorn_start(uintptr_t entry) {
    g_df_unicorn_backend = 1;
    if (!g_df_enabled) return;
    if (g_df_root_entry) entry = g_df_root_entry;
    deep_search_root_start(entry, NULL);
}

int deep_search_is_done(void) {
    return g_df_done != 0;
}

void deep_search_unicorn_on_block_edge(uintptr_t from, uintptr_t to,
                                       const GPR_SNAPSHOT* post,
                                       int from_valid) {
    if (!g_df_enabled || g_df_done || !post || g_df_sp == 0) return;
    /* The Unicorn block hook runs at the callee/return-target block entry,
     * after the transfer has updated RSP.  df_open_child expects the RSP
     * immediately before a call; reconstruct it (+8 for the pushed return
     * address) so the shared tree code can read [post_rsp] as return_rip. */
    GPR_SNAPSHOT pre = *post;
    pre.gpr[4] = post->gpr[4] + 8;
    df_on_transfer(from, &pre, to, post, from_valid);
}

void deep_search_after_resume(greg_t* raw) {
    if (!g_df_enabled || !raw) return;
    if (g_df_done) {
        df_disable_all_probes();
        raw[REG_EFL] &= ~((greg_t)LWK_X86_EFLAGS_TF);
        g_trace_active = 0;
        if (g_debug_flags_initialized)
            lwk_debug_flags_set_tracer(&g_debug_flags, 0);
        g_df_reenter = 0;
        g_df_pending_mode = DF_MODE_STEP;
        return;
    }
    if (g_df_pending_mode == DF_MODE_STEP) {
        g_trace_active = 1;
        if (g_debug_flags_initialized)
            lwk_debug_flags_set_tracer(&g_debug_flags, 1);
        tracer_resume_flags(raw);
        return;
    }
    raw[REG_EFL] &= ~((greg_t)LWK_X86_EFLAGS_TF);
    g_trace_active = 0;
    if (g_debug_flags_initialized)
        lwk_debug_flags_set_tracer(&g_debug_flags, 0);
    g_df_reenter = 0;
    g_df_pending_mode = DF_MODE_STEP;
}

void deep_search_finish(void) {
    if (!g_df_enabled) return;
    df_disable_all_probes();
    for (uint32_t i = 0; i < g_df_static_count; ++i) {
        DF_STATIC_FRAME* frame = &g_df_static[i];
        fprintf(stderr, "[DEEP_NODE] sid=%u parent=%u depth=%u"
                        " callsite=0x%016" PRIXPTR " entry=0x%016" PRIXPTR
                        " return=0x%016" PRIXPTR " visits=%" PRIu64
                        " returns=%" PRIu64 " stepped=%" PRIu64
                        " rsp_mismatches=%" PRIu64
                        " status=%s confidence=%s\n",
                frame->sid, frame->parent_sid, frame->depth, frame->callsite,
                frame->entry, frame->return_rip, frame->visits, frame->returns,
                frame->stepped, frame->rsp_mismatches,
                df_status_name(frame->status),
                df_confidence_name(frame->confidence));
    }
    if (g_df_unicorn_backend) {
        g_df_loops_counted = 0;
        g_df_loop_iterations_total = 0;
        for (uint32_t i = 0; i < g_df_static_count; ++i) {
            DF_STATIC_FRAME* frame = &g_df_static[i];
            for (uint32_t l = 0; l < frame->loop_count; ++l) {
                DF_LOOP_RECORD* record = &frame->loops[l];
                if (!record->stepped_hits) continue;
                ++g_df_loops_counted;
                g_df_loop_iterations_total += record->stepped_hits;
                fprintf(stderr, "[DEEP_LOOP] sid=%u head=0x%016" PRIXPTR
                                " exit=0x%016" PRIXPTR " stepped=%" PRIu64
                                " hardware=%" PRIu64 " total=%" PRIu64
                                " source=UC_BLOCK\n",
                        frame->sid, record->head, record->exit,
                        record->stepped_hits, record->hw_hits,
                        record->stepped_hits + record->hw_hits);
            }
        }
    }
    uint64_t wall_ms = g_df_wall_start_ms
        ? df_now_ms() - g_df_wall_start_ms : 0;
    uint32_t returned = 0, elided = 0, guardrail = 0;
    for (uint32_t i = 0; i < g_df_static_count; ++i) {
        if (g_df_static[i].status == DF_STATUS_RETURNED) ++returned;
        else if (g_df_static[i].status == DF_STATUS_ELIDED) ++elided;
        else if (g_df_static[i].status == DF_STATUS_GUARDRAIL) ++guardrail;
    }
    fprintf(stderr, "[DEEP_SUMMARY] nodes=%u max_depth=%u returned=%u"
                    " elided=%u guardrail=%u steps_stepped=%" PRIu64
                    " loops_counted=%" PRIu64 " loop_iterations_total=%" PRIu64
                    " wall_ms=%" PRIu64 " trace_records=0 events_lost=%d"
                    " unexpected=%d done=%d sp=%u\n",
            g_df_static_count, g_df_max_depth_seen, returned, elided, guardrail,
            g_df_steps_stepped, g_df_loops_counted, g_df_loop_iterations_total,
            wall_ms, (int)g_df_events_lost, (int)g_df_unexpected, (int)g_df_done,
            g_df_sp);
    if (g_df_static_count) {
        uint64_t hash = 1469598103934665603ull;
        const uint64_t* words = (const uint64_t*)&g_df_static;
        size_t count = g_df_static_count * (sizeof(DF_STATIC_FRAME) / 8);
        for (size_t i = 0; i < count; ++i) {
            hash ^= words[i];
            hash *= 1099511628211ull;
        }
        fprintf(stderr, "[DEEP_FIDELITY] status=0x%08X terminal_rip=0x%016"
                        PRIXPTR " rax=0x%016" PRIX64 " rsp=0x%016" PRIX64
                        " guest_rflags=0x%016" PRIX64 " state_hash=0x%016"
                        PRIX64 "\n",
                (uint32_t)g_driver_status, g_prev_rip,
                (uint64_t)g_prev_regs.gpr[0], (uint64_t)g_prev_regs.gpr[4],
                g_debug_flags_initialized
                    ? lwk_debug_flags_guest_visible(&g_debug_flags) : 0,
                hash);
    }
}

static uintptr_t df_parse_ulong(const char* text) {
    if (!text || !*text) return 0;
    return (uintptr_t)strtoull(text, NULL, 0);
}

void deep_search_setup(void) {
    const char* enable = getenv("LWK_DEEPSEARCH");
    if (!enable || !*enable || strcmp(enable, "0") == 0) return;

    g_df_step_depth = 2;
    if (getenv("LWK_DEEPSEARCH_STEP_DEPTH"))
        g_df_step_depth = atoi(getenv("LWK_DEEPSEARCH_STEP_DEPTH"));
    if (getenv("LWK_DEEPSEARCH_MAX_STEPS"))
        g_df_max_steps = strtoull(getenv("LWK_DEEPSEARCH_MAX_STEPS"), NULL, 0);
    if (getenv("LWK_DEEPSEARCH_LOOP_CAP"))
        g_df_loop_cap = strtoull(getenv("LWK_DEEPSEARCH_LOOP_CAP"), NULL, 0);
    if (getenv("LWK_DEEPSEARCH_LOOP_MAX_RUN_MS"))
        g_df_loop_max_run_ms = strtoull(
            getenv("LWK_DEEPSEARCH_LOOP_MAX_RUN_MS"), NULL, 0);
    if (getenv("LWK_DEEPSEARCH_MAX_NODES"))
        g_df_max_nodes = (uint32_t)strtoul(
            getenv("LWK_DEEPSEARCH_MAX_NODES"), NULL, 0);

    const char* root = getenv("LWK_DEEPSEARCH_ROOT");
    if (root && *root) {
        const char* colon = strchr(root, ':');
        if (colon) {
            g_df_root_entry = df_parse_ulong(root);
            g_df_root_return = df_parse_ulong(colon + 1);
        } else {
            g_df_root_entry = df_parse_ulong(root);
        }
    }

    const char* expand = getenv("LWK_DEEPSEARCH_EXPAND");
    if (expand && *expand) {
        const char* colon = strchr(expand, ':');
        if (colon && strchr(expand, '=') == NULL) {
            g_df_expand_valid = 1;
            g_df_expand_depth = (uint32_t)strtoul(expand, NULL, 0);
            g_df_expand_entry = df_parse_ulong(colon + 1);
        } else {
            char buffer[512];
            snprintf(buffer, sizeof(buffer), "%s", expand);
            char* save = NULL;
            for (char* token = strtok_r(buffer, ",", &save); token;
                 token = strtok_r(NULL, ",", &save)) {
                char* equals = strchr(token, '=');
                if (!equals) continue;
                *equals = '\0';
                const char* key = token;
                const char* value = equals + 1;
                if (strcmp(key, "depth") == 0)
                    g_df_expand_depth = (uint32_t)strtoul(value, NULL, 0);
                else if (strcmp(key, "callsite") == 0) {
                    g_df_expand_callsite = df_parse_ulong(value);
                    g_df_expand_have_callsite = 1;
                } else if (strcmp(key, "entry") == 0)
                    g_df_expand_entry = df_parse_ulong(value);
                else if (strcmp(key, "return") == 0) {
                    g_df_expand_return = df_parse_ulong(value);
                    g_df_expand_have_return = 1;
                } else if (strcmp(key, "occurrence") == 0)
                    g_df_expand_occurrence = (uint32_t)strtoul(value, NULL, 0);
            }
            g_df_expand_valid = g_df_expand_entry != 0;
        }
    }

    for (unsigned i = 0; i < DF_MAX_PROBES; ++i) g_df_probes[i].fd = -1;
    for (uint32_t i = 0; i < DF_MAX_STATIC; ++i) g_df_loop_head_fd[i] = -1;

    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_sigaction = deep_search_async_handler;
    action.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTART;
    sigemptyset(&action.sa_mask);
    if (sigaction(DF_SIGNAL, &action, NULL) != 0) {
        fprintf(stderr, "[DEEP_SETUP] sigaction failed errno=%d\n", errno);
        return;
    }
    g_df_enabled = 1;
    g_df_wall_start_ms = df_now_ms();
    fprintf(stderr, "[DEEP_SETUP] step_depth=%d max_steps=%" PRIu64
                    " loop_cap=%" PRIu64 " max_nodes=%u signal=%d"
                    " root_entry=0x%016" PRIXPTR " root_return=0x%016"
                    PRIXPTR " expand=%d\n",
            g_df_step_depth, g_df_max_steps, g_df_loop_cap, g_df_max_nodes,
            DF_SIGNAL, g_df_root_entry, g_df_root_return, g_df_expand_valid);
}


#endif /* !_WIN32 */
