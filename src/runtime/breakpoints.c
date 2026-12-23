#include "runtime/lwk_runtime_internal.h"
#include "runtime/breakpoints.h"
#include "runtime/runtime_state.h"
#include "runtime/snapshots.h"
#include "runtime/trace_state.h"

#ifndef _WIN32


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


static int host_swap_bp_index(uintptr_t address) {
    for (unsigned i = 0; i < 4; ++i)
        if (g_host_swap_bp[i].installed && g_host_swap_bp[i].address == address)
            return (int)i;
    return -1;
}


static void host_swap_log(const char* phase, unsigned id,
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

#endif /* !_WIN32 */
