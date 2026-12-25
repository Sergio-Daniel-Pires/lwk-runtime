#include "runtime/lwk_runtime_internal.h"
#include "nt/cpuid_emulation.h"
#include "nt/guest_address_profile.h"
#include "nt/kuser_shared_data.h"
#include "nt/processor_control_region.h"
#include "runtime/breakpoints.h"
#include "runtime/diagnostic_hooks.h"
#include "runtime/entry_stack.h"
#include "runtime/exec_probes.h"
#include "runtime/fault_emulation.h"
#include "runtime/guest_access_audit.h"
#include "runtime/guest_probes.h"
#include "runtime/host_binding.h"
#include "runtime/mutations.h"
#include "runtime/native_backend.h"
#include "runtime/predicate_capture.h"
#include "runtime/runtime_state.h"
#include "runtime/snapshots.h"
#include "runtime/step_profile.h"
#include "runtime/trace_control.h"
#include "runtime/trace_state.h"
#include "runtime/watchpoints.h"
#include "runtime/x86_decode.h"
#include "trace/deep_search.h"
#include "trace/provenance.h"
#include "trace/rktrace.h"

#ifndef _WIN32


void trap_handler(int signal_number, siginfo_t* info, void* context_ptr) {
    (void)signal_number;
    if (!context_ptr) return;
    check_last_binding_host_leak("trap");
    STEP_PROFILE_SCOPE step_profile
        __attribute__((cleanup(step_profile_scope_end))) = {0, 0};
    if (g_step_profile_enabled) {
        step_profile.start = step_profile.mark = step_profile_rdtsc();
        ++g_step_profile_steps;
    }

    ucontext_t* ctx = (ucontext_t*)context_ptr;
    greg_t* raw = ctx->uc_mcontext.gregs;
    if (g_spin_trace_left > 0) {
        const uint8_t* c = (const uint8_t*)(uintptr_t)raw[REG_RIP];
        static int spin_trace_mem = -1;
        if (spin_trace_mem < 0)
            spin_trace_mem = getenv("LWK_SPIN_TRACE_MEM") != NULL;
        if (spin_trace_mem) {
            GPR_SNAPSHOT snap;
            snapshot_regs(raw, &snap);
            lwk_mem_operand_t op;
            if (lwk_guest_memory_operand_decode(
                    c, 16, snap.gpr, (uint64_t)(uintptr_t)raw[REG_RIP],
                    &op) == 0 &&
                op.access != LWK_MEM_OPERAND_ACCESS_NONE) {
                uint64_t ea = op.effective_address;
                int on_main_stack =
                    ea >= UINT64_C(0x600000000000) &&
                    ea < UINT64_C(0x600001000000);
                if (!on_main_stack) {
                    uint64_t val = 0;
                    unsigned width = op.width ? op.width : 8;
                    if (width > 8) width = 8;
                    void* host = lwk_address_space_translate_read(ea, width);
                    if (host) memcpy(&val, host, width);
                    fprintf(stderr,
                            "[SPIN_MEM] left=%d rip=0x%016" PRIXPTR
                            " access=%s width=%u ea=0x%016" PRIX64
                            " val=0x%016" PRIX64 " host=%p\n",
                            (int)g_spin_trace_left,
                            (uintptr_t)raw[REG_RIP],
                            lwk_mem_operand_access_name(op.access),
                            op.width ? op.width : 0,
                            (uint64_t)ea, val, host);
                }
            }
        }
        uint8_t b0 = c[0], b1 = c[1];
        int is_branch = (b0 == 0xE8 || b0 == 0xE9 || b0 == 0xEB ||
                         b0 == 0xC3 || b0 == 0xC2 || b0 == 0xE2 ||
                         b0 == 0xE3 || (b0 >= 0x70 && b0 <= 0x7F) ||
                         b0 == 0xFF ||
                         (b0 == 0x0F && b1 >= 0x80 && b1 <= 0x8F));
        if (is_branch) {
            fprintf(stderr,
                    "[SPIN_TRACE] left=%d rip=0x%016" PRIXPTR
                    " rax=0x%016" PRIX64 " rbx=0x%016" PRIX64
                    " rcx=0x%016" PRIX64 " rdx=0x%016" PRIX64
                    " rsi=0x%016" PRIX64 " rdi=0x%016" PRIX64
                    " rsp=0x%016" PRIX64 " eflags=0x%016" PRIX64
                    " bytes=%02X%02X%02X%02X\n",
                    (int)g_spin_trace_left, (uintptr_t)raw[REG_RIP],
                    (uint64_t)raw[REG_RAX], (uint64_t)raw[REG_RBX],
                    (uint64_t)raw[REG_RCX], (uint64_t)raw[REG_RDX],
                    (uint64_t)raw[REG_RSI], (uint64_t)raw[REG_RDI],
                    (uint64_t)raw[REG_RSP], (uint64_t)raw[REG_EFL],
                    c[0], c[1], c[2], c[3]);
        }
        --g_spin_trace_left;
        if (g_spin_trace_left == 0) {
            fprintf(stderr, "[SPIN_TRACE_LIMIT] rip=0x%016" PRIXPTR "\n",
                    (uintptr_t)raw[REG_RIP]);
            raw[REG_EFL] &= ~(greg_t)0x100;
        } else {
            raw[REG_EFL] |= (greg_t)0x100;
        }
        return;
    }
    int trap_code = info ? info->si_code : 0;
    /* First guest boundary after a host binding: report what the stub wrote
     * into the guest stack window captured at dispatch. */
    if (g_stub_stack_pending) stub_stack_diff_flush();
    if (g_stack_watch_ea) stack_watch_step(raw);
    if (g_regdump_rva) regdump_step(raw);
    g_debug_flags_audit_rip = (uint64_t)(uintptr_t)raw[REG_RIP];
    if (g_tf_slot_watch_armed == -1 && g_tf_slot_watch_ea &&
        g_p33_step >= g_tf_slot_watch_arm_step) {
        g_tf_slot_watch_armed =
            install_tf_slot_watchpoint(g_tf_slot_watch_ea) == 0 ? 1 : 0;
    }
    if (g_hwwrite_armed == -1 && g_hwwrite_slot_off_enable) {
        uintptr_t rip_now = (uintptr_t)raw[REG_RIP];
        if (g_hwwrite_at_rip == 0 || rip_now == g_hwwrite_at_rip) {
            uint64_t rsp_now = (uint64_t)raw[REG_RSP];
            uintptr_t rel_ea = (uintptr_t)(rsp_now + g_hwwrite_slot_offset);
            fprintf(stderr, "[HWWRITE_REL] at_rip=0x%016" PRIXPTR
                            " rsp=0x%016" PRIX64 " offset=0x%" PRIX64
                            " ea=0x%016" PRIXPTR "\n",
                    rip_now, rsp_now, g_hwwrite_slot_offset, rel_ea);
            g_hwwrite_ea = rel_ea;
            g_hwwrite_armed =
                install_hwwrite_watchpoint(rel_ea) == 0 ? 1 : 0;
        }
    }
    if (g_hwwrite_armed == -1 && g_hwwrite_ea &&
        g_p33_step >= g_hwwrite_arm_step) {
        g_hwwrite_armed =
            install_hwwrite_watchpoint(g_hwwrite_ea) == 0 ? 1 : 0;
    }
    if (g_env_watch_r15) {
        static int r15_init;
        static uint64_t r15_prev;
        uint64_t r15_now = (uint64_t)raw[REG_R15];
        if (!r15_init || r15_now != r15_prev) {
            /* Flag-like values only; R15 usually holds a pointer. */
            if ((r15_now & LWK_X86_EFLAGS_TF) && r15_now < UINT64_C(0x10000)) {
                uintptr_t src_ea = 0;
                uint64_t src_val = 0;
                if (g_prev_rip == (g_image_base + UINT64_C(0x3044106))) {
                    src_ea = (uintptr_t)raw[REG_RSP] +
                             (uintptr_t)raw[REG_RDX] + 0x28;
                    src_val = load_memory_value(src_ea, 8);
                }
                fprintf(stderr,
                        "[R15_TF] step=%" PRIu64 " rip=0x%016" PRIXPTR
                        " prev_rip=0x%016" PRIXPTR
                        " old=0x%016" PRIX64 " new=0x%016" PRIX64
                        " src_ea=0x%016" PRIXPTR " src_val=0x%016" PRIX64 "\n",
                        g_p33_step, (uintptr_t)raw[REG_RIP], g_prev_rip,
                        r15_init ? r15_prev : 0, r15_now, src_ea, src_val);
            }
            r15_prev = r15_now;
            r15_init = 1;
        }
    }
    /* redirect_guest_pointer_fault() temporarily substitutes host backing
     * pointers and requests one tracer TF. Restore them before any early exit
     * (notably TRACE_EVENT_LIMIT) can return to guest execution. */
    if (trap_code == TRAP_TRACE && g_guest_register_restore_count)
        restore_redirected_guest_registers(raw, (uintptr_t)raw[REG_RIP],
                                           "TRAP_TRACE");
    if (trace_events_budget_reached()) {
        raw[REG_EFL] &= ~((greg_t)LWK_X86_EFLAGS_TF);
        return;
    }
    db_oracle_log("ENTRY", signal_number, info, raw,
                  g_guest_tf_before_valid ? g_guest_tf_before_instruction : -1,
                  (raw[REG_EFL] & LWK_X86_EFLAGS_TF) != 0, 0);
    if (g_image_base &&
        ((uintptr_t)raw[REG_RIP] == g_image_base + (uintptr_t)UINT64_C(0x2CD1A6F) ||
         g_prev_rip == g_image_base + (uintptr_t)UINT64_C(0x2CD1A6F))) {
        fprintf(stderr, "[AT_PUSHFQ] signal=%d code=%d trace_active=%d"
                " ignore_state=%d prev=0x%016" PRIXPTR " rip=0x%016" PRIXPTR
                " raw_flags=0x%016" PRIX64 "\n",
                signal_number, trap_code, (int)g_trace_active,
                (int)g_trace_ignore_async.state, g_prev_rip,
                (uintptr_t)raw[REG_RIP], (uint64_t)raw[REG_EFL]);
    }
    pop_probe("DB_ENTRY", raw, g_prev_rip);
    STEP_PROFILE_MARK(STEP_PROFILE_HANDLER_ENTRY);
    if (trap_code == TRAP_TRACE &&
        g_trace_ignore_async.rearm_pending) {
        trace_ignore_debug_snapshot(IGNDBG_TRAP_RAW, signal_number, info, raw,
                                     g_guest_tf_before_instruction,
                                     (raw[REG_EFL] & LWK_X86_EFLAGS_TF) != 0,
                                     0);
        if ((uintptr_t)raw[REG_RIP] == g_trace_ignore_region.end_rip) {
            ++g_trace_ignore_rearm_same_rip;
            g_guest_tf_before_instruction = 1;
            g_guest_tf_before_valid = 1;
            trace_ignore_abort_fast_path((uintptr_t)raw[REG_RIP]);
        } else {
            ++g_trace_ignore_rearm_trap;
            g_trace_ignore_async.rearm_pending = 0;
            trace_ignore_set_state(TRACE_IGNORE_IDLE,
                                   IGNORE_WRITE_SIGRT_EXIT,
                                   (uintptr_t)raw[REG_RIP]);
            /* Reconcile tracer ownership only after the physical rearm trap. */
            lwk_debug_flags_set_tracer(&g_debug_flags, 1);
            g_guest_tf_before_instruction = g_trace_ignore_exit_guest_tf;
            g_guest_tf_before_valid = 1;
        }
    }
    TRAP_AUDIT audit __attribute__((cleanup(trap_audit_cleanup))) = {0};
    if (g_trap_audit_enabled && !g_trace_count_only &&
        trap_code == TRAP_TRACE && g_trace_active &&
        !g_guest_tf_before_instruction &&
        (uintptr_t)raw[REG_RIP] >= g_image_base &&
        (uintptr_t)raw[REG_RIP] < g_image_end) {
        audit.enabled = 1;
        audit.raw = raw;
        snapshot_regs(raw, &audit.before);
        uintptr_t rsp = (uintptr_t)raw[REG_RSP];
        uintptr_t requested_start = rsp - 0x800;
        uintptr_t requested_end = rsp + 0x1000;
        uintptr_t stack_end = g_stack_snapshot_base + g_stack_snapshot_size;
        audit.stack_start = requested_start > g_stack_snapshot_base
            ? requested_start : g_stack_snapshot_base;
        uintptr_t end = requested_end < stack_end ? requested_end : stack_end;
        if (end > audit.stack_start && end - audit.stack_start <=
            sizeof(audit.stack_bytes)) {
            audit.stack_size = end - audit.stack_start;
            memcpy(audit.stack_bytes, (const void*)audit.stack_start,
                   audit.stack_size);
            audit.stack_hash = trap_audit_stack_hash(audit.stack_start,
                                                      audit.stack_size);
        } else {
            audit.enabled = 0;
        }
    }
    STEP_PROFILE_MARK(STEP_PROFILE_TRAP_AUDIT_INIT);

    uintptr_t signal_rsp = 0;
    __asm__ volatile("mov %%rsp, %0" : "=r"(signal_rsp));
    int on_alt = signal_rsp >= (uintptr_t)g_host_signal_stack.base &&
                 signal_rsp < (uintptr_t)g_host_signal_stack.base +
                     g_host_signal_stack.size;
    if (g_host_signal_stack.installed && !on_alt) {
        fprintf(stderr, "[SIGNAL_STACK_BUG] live_rsp=0x%016" PRIXPTR "\n",
                signal_rsp);
        abort();
    }
    if (g_env_signal_stack_trace) {
        fprintf(stderr, "[SIGNAL_STACK] signal=%d code=%d signal_rsp=0x%016"
                        PRIXPTR " interrupted_rsp=0x%016" PRIXPTR
                        " alt_base=0x%016" PRIXPTR " alt_end=0x%016" PRIXPTR
                        " on_alt=%d\n",
                signal_number, trap_code, signal_rsp, (uintptr_t)raw[REG_RSP],
                (uintptr_t)g_host_signal_stack.base,
                (uintptr_t)g_host_signal_stack.base + g_host_signal_stack.size,
                on_alt);
        if (!on_alt) abort();
    }

    if (trap_code == TRAP_TRACE && raw[REG_RIP] ==
        (greg_t)(g_image_base + UINT64_C(0x32C2EF0))) {
        if (!g_rtl_pc_iat_rva) {
            fprintf(stderr, "[RTLPC_THUNK_TARGET] IAT identity unavailable\n");
            return;
        }
        uintptr_t slot = g_image_base + (uintptr_t)g_rtl_pc_iat_rva;
        uint64_t slot_value = *(volatile uint64_t*)slot;
        fprintf(stderr,
                "[RTLPC_THUNK_TARGET] thunk=0x%016" PRIXPTR
                " slot=0x%016" PRIXPTR " value=0x%016" PRIX64
                " host_target=%p\n",
                (uintptr_t)raw[REG_RIP], slot, slot_value,
                lwk_import_host_target((uintptr_t)slot_value));
    }

    if (g_stack_write_pending) {
        STACK_WRITE_EVENT event = g_stack_write_pending_event;
        MEM_WRITE_EVENT decoded;
        if (decode_memory_store(event.rip, &event.pre, &decoded)) {
            event.width = decoded.width;
            event.access_kind = 1; /* plain store */
        } else {
            event.width = 8;
            event.access_kind = 2; /* RMW or instruction not decoded as a store */
        }
        memcpy(&event.new_value, (const void*)event.ea, sizeof(event.new_value));
        int target_only = g_env_stack_write_target_only;
        uintptr_t target_ea = g_tracked_cell_ea ? g_tracked_cell_ea : g_critical_ea;
        int overlaps_target = event.ea < target_ea + sizeof(uint64_t) &&
                              event.ea + event.width > target_ea;
        if (g_cell_trace_armed && g_tracked_cell_ea &&
            event.ea < g_tracked_cell_ea + sizeof(uint64_t) &&
            event.ea + event.width > g_tracked_cell_ea) {
            fprintf(stderr, "[CELL_WRITE] seq=%" PRIu64
                            " rip=0x%016" PRIXPTR " write_ea=0x%016" PRIXPTR
                            " width=%u target_ea=0x%016" PRIXPTR
                            " qword_before=0x%016" PRIX64
                            " qword_after=0x%016" PRIX64
                            " rsp=0x%016" PRIXPTR " target_minus_rsp=%+" PRId64 "\n",
                    event.sequence, event.rip, event.ea, event.width,
                    g_tracked_cell_ea, event.target_old_value,
                    load_memory_value(g_tracked_cell_ea, 8), event.rsp,
                    (int64_t)g_tracked_cell_ea - (int64_t)event.rsp);
            fprintf(stderr, "[CELL_WRITE_SOURCE] bytes=%02X %02X %02X %02X"
                            " rdi=0x%016" PRIX64 " r11=0x%016" PRIX64
                            " rdx=0x%016" PRIX64 " computed_ea=0x%016" PRIX64
                            " source_class=%s\n",
                    ((const uint8_t*)event.rip)[0], ((const uint8_t*)event.rip)[1],
                    ((const uint8_t*)event.rip)[2], ((const uint8_t*)event.rip)[3],
                    event.pre.gpr[7], event.pre.gpr[11],
                    event.pre.gpr[2], event.pre.gpr[7] + event.pre.gpr[11],
                    event.rip >= g_image_base && event.rip < g_image_end
                        ? "TARGET_IMAGE" : "HOST_OR_RUNTIME");
        }
        if (!target_only || overlaps_target) {
            if (g_stack_write_event_count <
                sizeof(g_stack_write_events) / sizeof(g_stack_write_events[0]))
                g_stack_write_events[g_stack_write_event_count++] = event;
            stack_write_trace_print(&event);
        }
        mprotect((void*)(event.ea & ~(uintptr_t)0xFFF), 0x1000, PROT_READ);
        g_stack_write_pending = 0;
    }

    record_guest_register_escapes(raw);
    STEP_PROFILE_MARK(STEP_PROFILE_ENTRY_AUX);
    uintptr_t rip = (uintptr_t)raw[REG_RIP];
    /* On this kernel, user-mode int3 (0xCC) delivers SIGTRAP with
     * si_code == SI_KERNEL (128) instead of TRAP_BRKPT (1).  Accept both. */
    int is_watchpoint = (trap_code == TRAP_HWBKPT);
#ifdef TRAP_PERF
    is_watchpoint = is_watchpoint || (trap_code == TRAP_PERF);
#endif
    /* The async perf backend delivers the boundary through its realtime
     * signal.  The underlying #DB may still arrive here as SIGTRAP, but it
     * must not consume the region or disable the perf event. */
    if (is_watchpoint && cmov_sink_probe_hit((uintptr_t)raw[REG_RIP], raw))
        return;
    if (is_watchpoint && frame_return_breakpoint_hit((uintptr_t)raw[REG_RIP])) {
        return;
    }
    if (g_state_watch_fd >= 0 && trap_code == SI_KERNEL)
        is_watchpoint = 1;
    if (g_state_watch_fd >= 0 && trap_code != TRAP_TRACE &&
        trap_code != TRAP_BRKPT)
        is_watchpoint = 1;
    int is_breakpoint = (trap_code == TRAP_BRKPT ||
                         (trap_code == SI_KERNEL && !is_watchpoint));
    if (host_swap_bp_dispatch(raw, is_breakpoint, trap_code)) return;
    if (is_watchpoint) {
        if (!lwk_address_space_is_guest_exec(rip)) {
            ++g_state_watch_host_hits;
            if (g_state_watch_host_hits <= 4)
                fprintf(stderr,
                        "[STATE_WATCH_HOST_IGNORED] rip=0x%016" PRIXPTR
                        " ea=0x%016" PRIXPTR " count=%" PRIu64 "\n",
                        rip, g_state_watch_ea, g_state_watch_host_hits);
            return;
        }
        GPR_SNAPSHOT current;
        snapshot_regs(raw, &current);
        record_state_watchpoint_hit(&current);
        return;
    }

    if (is_breakpoint) {
        uintptr_t bp_address = rip - 1;

        if (g_sink_bp.installed && bp_address == g_sink_bp.address) {
            restore_breakpoint(&g_sink_bp);
            raw[REG_RIP] = (greg_t)bp_address;
            print_sink_snapshot(raw, bp_address);
            if (!g_single_step_disabled) tracer_resume_flags(raw);
            return;
        }

        if (g_single_step_after_bp.installed &&
            bp_address == g_single_step_after_bp.address) {
            restore_breakpoint(&g_single_step_after_bp);
            raw[REG_RIP] = (greg_t)bp_address;
            if (g_loop_trace_enabled && !g_loop_trace_done) {
                if (!g_loop_trace_fp) {
                    g_loop_trace_fp = fopen(g_loop_trace_path, "w");
                    if (!g_loop_trace_fp) g_loop_trace_fp = stderr;
                }
                const char* compact_env = getenv("LWK_LOOP_TRACE_COMPACT");
                g_loop_trace_compact = compact_env && *compact_env &&
                    strcmp(compact_env, "0") != 0;
                const char* value_env = getenv("LWK_LOOP_TRACE_WATCH_VALUE");
                g_loop_trace_value_watch_enabled = value_env && *value_env &&
                    strcmp(value_env, "0") != 0;
                g_loop_trace_value_watch = g_loop_trace_value_watch_enabled
                    ? strtoull(value_env, NULL, 0) : 0;
                g_loop_trace_value_watch_hits = 0;
                g_loop_trace_active = 1;
                g_loop_trace_prev_rip = bp_address;
                g_loop_trace_steps = 0;
                snapshot_regs(raw, &g_loop_trace_prev_state);
                g_loop_trace_has_prev = 1;
                raw[REG_EFL] |= (greg_t)0x100;
                tracer_claim_tf();
                fprintf(stderr, "[LOOP_TRACE_START] rip=0x%016" PRIXPTR
                                " rax=0x%016" PRIX64 " rsp=0x%016" PRIX64
                                " rflags=0x%016" PRIX64 "\n",
                        bp_address, (uint64_t)raw[REG_RAX],
                        (uint64_t)raw[REG_RSP], (uint64_t)raw[REG_EFL]);
                return;
            }
            g_single_step_after_active = 1;
            raw[REG_EFL] |= (greg_t)0x100;
            tracer_claim_tf();
            fprintf(stderr, "[SINGLE_STEP_AFTER_ARMED] before_rip=0x%016" PRIXPTR
                            " rax=0x%016" PRIX64 " rbx=0x%016" PRIX64
                            " rcx=0x%016" PRIX64 " rdx=0x%016" PRIX64
                            " rsi=0x%016" PRIX64 " rdi=0x%016" PRIX64
                            " rbp=0x%016" PRIX64 " r8=0x%016" PRIX64
                            " r9=0x%016" PRIX64 " r10=0x%016" PRIX64
                            " r11=0x%016" PRIX64 " r12=0x%016" PRIX64
                            " r13=0x%016" PRIX64 " r14=0x%016" PRIX64
                            " r15=0x%016" PRIX64
                            " rsp=0x%016" PRIX64 " rflags=0x%016" PRIX64
                            " next_transfer=one_instruction\n", bp_address,
                    (uint64_t)raw[REG_RAX], (uint64_t)raw[REG_RBX],
                    (uint64_t)raw[REG_RCX], (uint64_t)raw[REG_RDX],
                    (uint64_t)raw[REG_RSI], (uint64_t)raw[REG_RDI],
                    (uint64_t)raw[REG_RBP], (uint64_t)raw[REG_R8],
                    (uint64_t)raw[REG_R9], (uint64_t)raw[REG_R10],
                    (uint64_t)raw[REG_R11], (uint64_t)raw[REG_R12],
                    (uint64_t)raw[REG_R13], (uint64_t)raw[REG_R14],
                    (uint64_t)raw[REG_R15],
                    (uint64_t)raw[REG_RSP], (uint64_t)raw[REG_EFL]);
            if (getenv("LWK_LATE_SWBP_STACK")) {
                uintptr_t sp = (uintptr_t)raw[REG_RSP];
                fprintf(stderr, "[LATE_SWBP_STACK] rsp=0x%016" PRIXPTR, sp);
                for (unsigned i = 0; i < 32; ++i) {
                    uint64_t v = 0;
                    memcpy(&v, (const void*)(sp + i * 8), sizeof(v));
                    fprintf(stderr, " %016" PRIX64, v);
                }
                fprintf(stderr, "\n");
            }
            return;
        }

        if (g_start_bp.installed && bp_address == g_start_bp.address) {
            restore_breakpoint(&g_start_bp);
            raw[REG_RIP] = (greg_t)bp_address;

            GPR_SNAPSHOT current;
            snapshot_regs(raw, &current);
            current.rip = bp_address;
            g_prev_rip = bp_address;
            g_prev_regs = current;
            g_trace_active = 1;
            lwk_debug_flags_init(&g_debug_flags, current.rflags);
            lwk_debug_flags_set_tracer(&g_debug_flags, 1);
            g_debug_flags_initialized = 1;
            g_guest_tf_before_instruction =
                (guest_visible_rflags(&current) & LWK_X86_EFLAGS_TF) != 0;
            g_guest_tf_before_valid = 1;
            rktrace_emit_pre(&current);
            /* The normal trace starts at the candidate read, but an entry
             * trace must not decode that later instruction with entry regs. */
            if (g_start_bp.address == g_candidate_bp.address) {
                capture_candidate(&current);
                capture_state_snapshot(&current);
            }
            if (!g_trace_raw) prepare_current_instruction(bp_address, &current);
            if (g_cpuid_hwbp_count > 0) {
                /* A late-rooted trace (for example a Deep Search root opened
                 * on a post-driver worker thread) runs DriverEntry without TF,
                 * so it needs CPUID execute HWBPs until this breakpoint.
                 * From here TF handles CPUID; free the HW slots and restore
                 * the signal handler that deep_search_setup installed. */
                fprintf(stderr, "[PRE_TRACE_CPUID_RELEASE] rip=0x%016"
                                PRIXPTR " count=%u\n", bp_address,
                        g_cpuid_hwbp_count);
                release_cpuid_hwbp();
            }
            tracer_resume_flags(raw);
            if (g_df_enabled) deep_search_root_start(bp_address, raw);
            return;
        }

        if (g_candidate_bp.installed && bp_address == g_candidate_bp.address) {
            restore_breakpoint(&g_candidate_bp);
            raw[REG_RIP] = (greg_t)bp_address;

            GPR_SNAPSHOT current;
            snapshot_regs(raw, &current);
            current.rip = bp_address;
            /* Keep tracing after the first read so the hardware watchpoint
             * can observe a later state transition at the same slot. */
            if (g_trace_active) {
                capture_candidate(&current);
                capture_state_snapshot(&current);
                if (install_state_watchpoint(
                        current.gpr[4] + STATE_BASE_OFFSET + STATE_SELECTOR_OFFSET) != 0) {
                    fprintf(stderr, "DR0 watchpoint unavailable: %s\n", strerror(errno));
                }
                g_prev_rip = bp_address;
                g_prev_regs = current;
                if (!g_trace_raw) prepare_current_instruction(bp_address, &current);
                tracer_resume_flags(raw);
                return;
            }
            raw[REG_EFL] &= ~((greg_t)0x100);
            return;
        }
        return;
    }

    if (trap_code == TRAP_TRACE && g_loop_trace_active) {
        FILE* fp = g_loop_trace_fp ? g_loop_trace_fp : stderr;
        if (g_loop_trace_has_prev && g_loop_trace_prev_rip >= g_image_base &&
            g_loop_trace_prev_rip + 8 <= g_image_end) {
            const uint8_t* code = (const uint8_t*)g_loop_trace_prev_rip;
            size_t pos = 0;
            while (pos < 7 && (code[pos] == 0x66 || code[pos] == 0x67 ||
                               code[pos] == 0xf0 || code[pos] == 0xf2 ||
                               code[pos] == 0xf3 ||
                               (code[pos] >= 0x40 && code[pos] <= 0x4f)))
                ++pos;
            if (pos + 1 < 8 && code[pos] == 0x0f && code[pos + 1] == 0xa2) {
                ULONG leaf = (ULONG)g_loop_trace_prev_state.gpr[0];
                ULONG subleaf = (ULONG)g_loop_trace_prev_state.gpr[1];
                ULONG out[4] = {0, 0, 0, 0};
                cpuid_emu_for_rip(g_loop_trace_prev_rip, leaf, subleaf, out);
                raw[REG_RAX] = (greg_t)out[0];
                raw[REG_RBX] = (greg_t)out[1];
                raw[REG_RCX] = (greg_t)out[2];
                raw[REG_RDX] = (greg_t)out[3];
                ++g_cpuid_emu_count;
                fprintf(stderr,
                        "[LOOP_TRACE_CPUID] step=%" PRIu64
                        " rip=0x%016" PRIXPTR " leaf=0x%08X sub=0x%08X"
                        " -> eax=0x%08X ebx=0x%08X ecx=0x%08X edx=0x%08X\n",
                        g_loop_trace_steps, g_loop_trace_prev_rip, leaf,
                        subleaf, out[0], out[1], out[2], out[3]);
            }
        }
        if (g_loop_trace_value_watch_enabled && g_loop_trace_has_prev) {
            int post_hit = -1;
            int pre_hit = -1;
            for (unsigned gi = 0; gi < 16; ++gi) {
                uint64_t post_value = (uint64_t)raw[g_ucontext_regs[gi]];
                if (post_value == g_loop_trace_value_watch)
                    post_hit = (int)gi;
                if (g_loop_trace_prev_state.gpr[gi] ==
                    g_loop_trace_value_watch)
                    pre_hit = (int)gi;
            }
            if (post_hit >= 0 && pre_hit < 0 &&
                g_loop_trace_value_watch_hits < 32) {
                ++g_loop_trace_value_watch_hits;
                fprintf(stderr,
                        "[LOOP_TRACE_VALUE_HIT] step=%" PRIu64
                        " executed_rip=0x%016" PRIXPTR
                        " next_rip=0x%016" PRIX64 " reg=%s value=0x%016" PRIX64
                        " bytes=",
                        g_loop_trace_steps, g_loop_trace_prev_rip,
                        (uint64_t)raw[REG_RIP], g_reg_names[post_hit],
                        g_loop_trace_value_watch);
                const uint8_t* code =
                    (const uint8_t*)g_loop_trace_prev_rip;
                for (unsigned bi = 0; bi < 15; ++bi)
                    fprintf(stderr, "%02X", code[bi]);
                fprintf(stderr, "\n");
                fprintf(stderr, "[LOOP_TRACE_VALUE_PRE]");
                for (unsigned gi = 0; gi < 16; ++gi)
                    fprintf(stderr, " %s=0x%016" PRIX64, g_reg_names[gi],
                            g_loop_trace_prev_state.gpr[gi]);
                fprintf(stderr, "\n[LOOP_TRACE_VALUE_POST]");
                for (unsigned gi = 0; gi < 16; ++gi)
                    fprintf(stderr, " %s=0x%016" PRIX64, g_reg_names[gi],
                            (uint64_t)raw[g_ucontext_regs[gi]]);
                fprintf(stderr, "\n");
            }
        }
        if (g_loop_trace_compact) {
            fprintf(fp, "%llX\n",
                    (unsigned long long)(g_loop_trace_prev_rip - g_image_base));
        } else {
            fprintf(fp,
                    "%llX eff=%016" PRIX64 " rax=%016" PRIX64 " rbx=%016" PRIX64
                    " rcx=%016" PRIX64 " rdx=%016" PRIX64 " rsi=%016" PRIX64
                    " rdi=%016" PRIX64 " rbp=%016" PRIX64 " rsp=%016" PRIX64
                    " r8=%016" PRIX64 " r9=%016" PRIX64 " r10=%016" PRIX64
                    " r11=%016" PRIX64 " r12=%016" PRIX64 " r13=%016" PRIX64
                    " r14=%016" PRIX64 " r15=%016" PRIX64 " next=%016" PRIX64 "\n",
                    (unsigned long long)(g_loop_trace_prev_rip - g_image_base),
                    (uint64_t)raw[REG_EFL],
                    (uint64_t)raw[REG_RAX], (uint64_t)raw[REG_RBX],
                    (uint64_t)raw[REG_RCX], (uint64_t)raw[REG_RDX],
                    (uint64_t)raw[REG_RSI], (uint64_t)raw[REG_RDI],
                    (uint64_t)raw[REG_RBP], (uint64_t)raw[REG_RSP],
                    (uint64_t)raw[REG_R8], (uint64_t)raw[REG_R9],
                    (uint64_t)raw[REG_R10], (uint64_t)raw[REG_R11],
                    (uint64_t)raw[REG_R12], (uint64_t)raw[REG_R13],
                    (uint64_t)raw[REG_R14], (uint64_t)raw[REG_R15],
                    (uint64_t)raw[REG_RIP]);
        }
        snapshot_regs(raw, &g_loop_trace_prev_state);
        g_loop_trace_has_prev = 1;
        g_loop_trace_prev_rip = (uintptr_t)raw[REG_RIP];
        ++g_loop_trace_steps;
        if (g_loop_trace_steps >= g_loop_trace_limit ||
            !g_loop_trace_prev_rip ||
            g_loop_trace_prev_rip < g_image_base ||
            g_loop_trace_prev_rip >= g_image_end) {
            loop_trace_stop(raw, g_loop_trace_steps >= g_loop_trace_limit
                                    ? "limit" : "left_image");
            return;
        }
        raw[REG_EFL] |= (greg_t)0x100;
        return;
    }
    if (trap_code == TRAP_TRACE && g_single_step_after_active) {
        GPR_SNAPSHOT current;
        snapshot_regs(raw, &current);
        fprintf(stderr, "[SINGLE_STEP_AFTER] rip=0x%016" PRIXPTR
                        " rax=0x%016" PRIX64 " rcx=0x%016" PRIX64
                        " rdx=0x%016" PRIX64 " rsp=0x%016" PRIX64
                        " rflags=0x%016" PRIX64 "\n",
                current.rip, current.gpr[0], current.gpr[1], current.gpr[2],
                current.gpr[4], current.rflags);
        g_single_step_after_active = 0;
        raw[REG_EFL] &= ~((greg_t)0x100);
        db_oracle_log("BRANCH_SINGLE_STEP_AFTER", signal_number, info, raw,
                      g_guest_tf_before_instruction, 0, 0);
        return;
    }
    if (trap_code == TRAP_TRACE && !g_trace_active) {
        raw[REG_EFL] &= ~((greg_t)0x100);
        db_oracle_log("BRANCH_TRACE_INACTIVE", signal_number, info, raw,
                      g_guest_tf_before_instruction, 0, 0);
        return;
    }
    if (trap_code != TRAP_TRACE || !g_trace_active) {
        db_oracle_log("BRANCH_NON_TRACE_OR_INACTIVE", signal_number, info, raw,
                      g_guest_tf_before_instruction, 0, 0);
        return;
    }
    STEP_PROFILE_MARK(STEP_PROFILE_DISPATCH);

    GPR_SNAPSHOT current;
    snapshot_regs(raw, &current);
    /* LWK_RDTSC_PIN: the instruction that just retired is g_prev_rip.  When it
     * was `0F 31` (rdtsc), replace the EDX:EAX result before the guest resumes,
     * so every traced read returns the same counter value. */
    if (g_rdtsc_pin_enabled && g_prev_rip &&
        g_prev_rip >= g_image_base &&
        g_prev_rip + 2 <= g_image_end) {
        const uint8_t* retired = (const uint8_t*)g_prev_rip;
        if (retired[0] == 0x0F && retired[1] == 0x31) {
            const uint64_t pin = g_rdtsc_pin_value;
            raw[REG_RAX] = (greg_t)(uint32_t)pin;
            raw[REG_RDX] = (greg_t)(uint32_t)(pin >> 32);
            current.gpr[0] = (uint64_t)(uint32_t)pin;   /* RAX */
            current.gpr[2] = (uint64_t)(uint32_t)(pin >> 32); /* RDX */
            ++g_rdtsc_pin_hits;
            if (g_rdtsc_pin_hits <= 8)
                fprintf(stderr, "[RDTSC_PIN] at_rip=0x%016" PRIXPTR
                                " value=0x%016" PRIX64 " hit=%llu\n",
                        g_prev_rip, pin,
                        (unsigned long long)g_rdtsc_pin_hits);
        }
    }
    if (g_prev_rip && g_prev_rip >= g_image_base &&
        g_prev_rip + 2 <= g_image_end) {
        const uint8_t* retired = (const uint8_t*)g_prev_rip;
        if (retired[0] == 0x0F && retired[1] == 0xA2) {
            /* gpr[] uses x86 encoding order: 0=RAX, 1=RCX, 2=RDX, 3=RBX. */
            ULONG leaf = (ULONG)g_prev_regs.gpr[0];
            ULONG subleaf = (ULONG)g_prev_regs.gpr[1];
            ULONG out[4] = {0, 0, 0, 0};
            cpuid_emu_for_rip(g_prev_rip, leaf, subleaf, out);
            raw[REG_RAX] = (greg_t)out[0];
            raw[REG_RBX] = (greg_t)out[1];
            raw[REG_RCX] = (greg_t)out[2];
            raw[REG_RDX] = (greg_t)out[3];
            current.gpr[0] = out[0]; /* RAX */
            current.gpr[3] = out[1]; /* RBX */
            current.gpr[1] = out[2]; /* RCX */
            current.gpr[2] = out[3]; /* RDX */
            ++g_cpuid_emu_count;
            cpuid_emu_note(g_prev_rip);
            if (g_cpuid_emu_count <= 16)
                fprintf(stderr, "[CPUID_EMU] trace rip=0x%016" PRIXPTR
                                " leaf=0x%08X sub=0x%08X -> eax=0x%08X"
                                " ebx=0x%08X ecx=0x%08X edx=0x%08X\n",
                        g_prev_rip, leaf, subleaf,
                        out[0], out[1], out[2], out[3]);
        }
    }
    db_loop_log(&current);
    if (g_trace_ignore_async.state == TRACE_IGNORE_IN_REGION &&
        !g_env_trace_ignore_transparent) {
        /* A guest-owned #DB is virtualized while the HWBP owns this epoch. */
        ++g_trace_ignore_in_region_trap_trace;
        ++g_trace_ignore_in_region_guest_db;
        raw[REG_EFL] &= ~((greg_t)LWK_X86_EFLAGS_TF);
        lwk_debug_flags_set_tracer(&g_debug_flags, 0);
        /* Do not execute the guest #DB dispatcher in the skipped region. */
        return;
    }
    int popfq_pending = g_pending_popfq_width != 0;
    int guest_tf_token_valid = g_guest_tf_before_valid;
    int guest_tf_before = guest_tf_token_valid
        ? g_guest_tf_before_instruction
        : ((guest_visible_rflags(&current) & LWK_X86_EFLAGS_TF) != 0);
    /* Consume the completed-instruction token exactly once. */
    g_guest_tf_before_valid = 0;
    observe_guest_debug_flags(raw, &current);
    trace_ignore_debug_snapshot(IGNDBG_TRAP_POST_OBSERVE_FLAGS,
                                 signal_number, info, raw,
                                 guest_tf_before,
                                 (current.rflags & LWK_X86_EFLAGS_TF) != 0, 0);
    /* Reconcile the current trap state before sourcing guest-visible flags.
     * Otherwise PUSHFQ emulation can consume a stale logical flag image. */
    if (virtualize_resume_sensitive_instruction((ucontext_t*)context_ptr)) {
        audit.expected_stack_write = 1;
        g_guest_tf_before_instruction =
            (lwk_debug_flags_guest_visible(&g_debug_flags) &
             LWK_X86_EFLAGS_TF) != 0;
        g_guest_tf_before_valid = 1;
        return;
    }
    STEP_PROFILE_MARK(STEP_PROFILE_CLASSIFY);
    int tracer_trap = 0;
    int guest_trap = 0;
    uint64_t guest_dr6 = lwk_debug_flags_note_trap(
        &g_debug_flags, current.rflags, &tracer_trap, &guest_trap);
    if (popfq_pending)
        guest_tf_before = g_pending_popfq_guest_tf_before;
    tracer_trap = !g_single_step_disabled &&
                  (current.rflags & LWK_X86_EFLAGS_TF) != 0;
    guest_trap = guest_tf_before;
    if (!guest_trap) guest_dr6 &= ~LWK_X86_DR6_BS;
    db_oracle_log("CLASSIFIED", signal_number, info, raw, guest_tf_before,
                  tracer_trap, guest_trap);
    trace_ignore_debug_snapshot(IGNDBG_TRAP_CLASSIFIED, signal_number, info,
                                 raw, guest_tf_before, tracer_trap, guest_trap);
    trace_ignore_debug_snapshot(IGNDBG_TRAP_POST_NOTE_TRAP, signal_number, info,
                                 raw, guest_tf_before, tracer_trap, guest_trap);
    int allow_exit_now = 0;
    if (trap_code == TRAP_TRACE && !guest_trap && g_trace_allow_active >= 0)
        allow_exit_now = trace_allow_exit_check((uintptr_t)raw[REG_RIP]);
    /* Step-over: a retired call means the callee is about to run.  Skip it --
     * do not record its first instruction, run it natively, and resume at its
     * return address.  The call instruction itself was recorded by the previous
     * trap. */
    if (!allow_exit_now && trap_code == TRAP_TRACE && !guest_trap &&
        g_trace_allow_step_over && g_trace_allow_active >= 0 &&
        !g_trace_allow_stepping_over && g_prev_rip) {
        uintptr_t ret_addr = 0;
        if (bp_slot_free() > 0 &&
            allow_step_over_call_return(g_prev_rip,
                                        (uintptr_t)current.gpr[4], &ret_addr)) {
            int fd = open_allow_return_hwbp(ret_addr,
                                            (pid_t)syscall(SYS_gettid));
            if (fd >= 0) {
                (void)bp_slot_acquire("allow_step_over", 0);
                g_trace_allow_return_fd = fd;
                g_trace_allow_return_addr = ret_addr;
                g_trace_allow_stepping_over = 1;
                fprintf(stderr, "[ALLOW_STEP_OVER] call=0x%016" PRIXPTR
                                " target=0x%016" PRIXPTR
                                " ret=0x%016" PRIXPTR " rsp=0x%016" PRIX64 "\n",
                        g_prev_rip, current.rip, ret_addr,
                        (uint64_t)current.gpr[4]);
                g_single_step_disabled = 1;
                g_trace_active = 0;
                lwk_debug_flags_set_tracer(&g_debug_flags, 0);
                raw[REG_EFL] &= ~((greg_t)LWK_X86_EFLAGS_TF);
                g_prev_rip = current.rip;
                g_prev_regs = current;
                return;
            }
        }
    }
    int ignore_pair_index = -1;
    if (trap_code == TRAP_TRACE && !guest_trap &&
        g_trace_ignore_configured &&
        g_trace_ignore_async.state == TRACE_IGNORE_IDLE) {
        for (unsigned i = 0; i < g_trace_ignore_pair_count; ++i) {
            if (g_trace_ignore_pairs[i].start_rip == current.rip) {
                ignore_pair_index = (int)i;
                break;
            }
        }
    }
    if (ignore_pair_index >= 0) {
        TRACE_IGNORE_PAIR* ignore_pair = &g_trace_ignore_pairs[ignore_pair_index];
        /* Open the exit HWBP on demand: only one debug slot is held at a time,
         * so any number of start->exit pairs can be configured. */
        int exit_fd = ignore_pair->fd;
        if (exit_fd < 0) {
            exit_fd = open_execute_hwbp(ignore_pair->end_rip,
                                        (pid_t)syscall(SYS_gettid));
            ignore_pair->fd = exit_fd;
        }
        if (exit_fd >= 0 &&
            ioctl(exit_fd, PERF_EVENT_IOC_ENABLE, 0) == 0) {
            g_trace_ignore_region.start_rip = ignore_pair->start_rip;
            g_trace_ignore_region.end_rip = ignore_pair->end_rip;
            g_trace_ignore_fd = exit_fd;
            g_trace_ignore_active_pair = ignore_pair_index;
            g_trace_ignore_debug_capture =
                !g_env_trace_ignore_transparent;
            trace_ignore_debug_snapshot(IGNDBG_ENTRY_PRE, signal_number, info,
                                         raw, guest_tf_before, tracer_trap,
                                         guest_trap);
            rktrace_observe_frame14(&current);
            g_prev_rip = current.rip;
            g_prev_regs = current;
            ++g_trace_ignore_async.epoch;
            trace_ignore_set_state(TRACE_IGNORE_IN_REGION,
                                   IGNORE_WRITE_HEAD_A_ENTER, current.rip);
            g_trace_ignore_async.entry_hits++;
            g_trace_ignore_region.active = 1;
            ++g_trace_ignore_region.enter_count;
            g_trace_ignore_async.trace_active_before = g_trace_active;
            g_trace_active = 0;
            if (!g_env_trace_ignore_transparent) {
                raw[REG_EFL] &= ~((greg_t)LWK_X86_EFLAGS_TF);
                lwk_debug_flags_set_tracer(&g_debug_flags, 0);
                trace_ignore_debug_snapshot(IGNDBG_ENTRY_POST, signal_number, info,
                                             raw, guest_tf_before, 0, guest_trap);
                fprintf(stderr, "[TRACE_IGNORE_ENTRY] rip=0x%016" PRIXPTR
                                " to=0x%016" PRIXPTR
                                " source=TRAP_TRACE tf_before=1 tf_after=0"
                                " round=%" PRIu64 "\n",
                        current.rip, g_trace_ignore_region.end_rip,
                        g_trace_ignore_region.enter_count);
                return;
            }
            trace_ignore_debug_snapshot(IGNDBG_ENTRY_POST, signal_number, info,
                                         raw, guest_tf_before, tracer_trap, guest_trap);
            fprintf(stderr, "[TRACE_IGNORE_ENTRY] rip=0x%016" PRIXPTR
                            " to=0x%016" PRIXPTR
                            " source=TRAP_TRACE transparent=1 round=%" PRIu64 "\n",
                    current.rip, g_trace_ignore_region.end_rip,
                    g_trace_ignore_region.enter_count);
        } else {
            if (exit_fd >= 0)
                (void)ioctl(exit_fd, PERF_EVENT_IOC_DISABLE, 0);
            fprintf(stderr, "[TRACE_IGNORE_ARM_FAIL] start=0x%016" PRIXPTR
                            " exit=0x%016" PRIXPTR " errno=%d\n",
                    ignore_pair->start_rip, ignore_pair->end_rip, errno);
        }
    }
    if (lwk_diagnostic_trace_enabled()) fprintf(stderr, "[TF_DB_CLASSIFY] trap_rip=0x%016" PRIXPTR
                    " instruction_rip=0x%016" PRIXPTR
                    " dr6_bs=%d guest_tf_before=%d logical_after=0x%016" PRIX64
                    " raw_after=0x%016" PRIX64 " owner=%s guest_dispatch=%s\n",
            current.rip, g_prev_rip, (guest_dr6 & LWK_X86_DR6_BS) != 0,
            guest_tf_before, lwk_debug_flags_guest_visible(&g_debug_flags), current.rflags,
            tracer_trap && guest_trap ? "TRACER|GUEST" :
            tracer_trap ? "TRACER" : guest_trap ? "GUEST" : "NONE",
            guest_trap ? "yes" : "no");
    if (guest_trap) {
        g_guest_db_pending = 1;
        ++g_guest_db_count;
        if (g_guest_db_count == 1 || (g_guest_db_count % 100000) == 0)
            fprintf(stderr, "[GUEST_DEBUG_TRAP] count=%" PRIu64
                            " rip=0x%016" PRIXPTR
                            " tracer_owned=%d guest_owned=%d logical_dr6=0x%016" PRIX64 "\n",
                    g_guest_db_count, current.rip, tracer_trap, guest_trap, guest_dr6);
        if (g_env_leak_trace && g_image_base &&
            current.rip >= g_image_base + UINT64_C(0x31B0000) &&
            current.rip <= g_image_base + UINT64_C(0x31B0AA3)) {
            fprintf(stderr,
                    "[LEAK_DB_STATE] rip=0x%016" PRIXPTR
                    " raw_flags=0x%016" PRIX64
                    " guest_flags=0x%016" PRIX64
                    " rcx=0x%016" PRIX64 " rdx=0x%016" PRIX64
                    " r9=0x%016" PRIX64 " r15=0x%016" PRIX64
                    " rsp=0x%016" PRIX64
                    " stack0=0x%016" PRIX64 " stack8=0x%016" PRIX64
                    " stack10=0x%016" PRIX64 " step=%" PRIu64 "\n",
                    current.rip, (uint64_t)current.rflags,
                    lwk_debug_flags_guest_visible(&g_debug_flags),
                    (uint64_t)current.gpr[1],  /* RCX */
                    (uint64_t)current.gpr[2],  /* RDX */
                    (uint64_t)current.gpr[9],  /* R9 */
                    (uint64_t)current.gpr[15], /* R15 */
                    (uint64_t)current.gpr[4],  /* RSP */
                    load_memory_value((uintptr_t)current.gpr[4], 8),
                    load_memory_value((uintptr_t)current.gpr[4] + 8, 8),
                    load_memory_value((uintptr_t)current.gpr[4] + 0x10, 8),
                    g_p33_step);
        }
    }
    if (db_causal_diagnostics_enabled())
        fprintf(stderr,
                "[DB_CAUSAL] trap_rip=0x%016" PRIXPTR
                " completed_rip=0x%016" PRIXPTR
                " token_valid=%d completed_guest_tf=%d"
                " logical_now=0x%016" PRIX64
                " physical_now=0x%016" PRIX64
                " tracer_mask=0x%016" PRIX64
                " db_pending=%d guest_db_due=%d\n",
                current.rip, g_prev_rip, guest_tf_token_valid,
                guest_tf_before,
                lwk_debug_flags_guest_visible(&g_debug_flags),
                (uint64_t)current.rflags,
                g_debug_flags.tracer_forced_mask,
                g_guest_db_pending, guest_trap);
    trace_ignore_debug_snapshot(IGNDBG_TRAP_BEFORE_GUEST_DB, signal_number,
                                 info, raw, guest_tf_before, tracer_trap,
                                 guest_trap);
    if (g_prev_rip && g_prev_rip >= g_image_base && g_prev_rip < g_image_end &&
        g_cpuid_log_count < 256) {
        const uint8_t* pc = (const uint8_t*)g_prev_rip;
        if (pc[0] == 0x0F && pc[1] == 0xA2) {
            ++g_cpuid_log_count;
            fprintf(stderr, "[CPUID_EXEC] rip=0x%016" PRIXPTR
                            " leaf=0x%08X sub=0x%08X -> eax=0x%08X ebx=0x%08X"
                            " ecx=0x%08X edx=0x%08X\n",
                    g_prev_rip, (uint32_t)g_prev_regs.gpr[0], (uint32_t)g_prev_regs.gpr[1],
                    (uint32_t)current.gpr[0], (uint32_t)current.gpr[3],
                    (uint32_t)current.gpr[1], (uint32_t)current.gpr[2]);
        }
    }
    STEP_PROFILE_MARK(STEP_PROFILE_TRAP_BOOKKEEPING);
    if (!allow_exit_now) rktrace_emit_pre(&current);
    STEP_PROFILE_MARK(STEP_PROFILE_RKTRACE_EMIT);
    trace_local_rcx_chain(&current);    trace_ignore_debug_snapshot(IGNDBG_TRAP_BEFORE_EMIT, signal_number, info,
                                 raw, guest_tf_before, tracer_trap, guest_trap);
    STEP_PROFILE_MARK(STEP_PROFILE_LOCAL_CHAIN);
    GUEST_DB_RESULT guest_db_result = GUEST_DB_NOT_APPLICABLE;
    int model_gap_consumed = 0;
    if (guest_trap) {
        guest_db_result = deliver_guest_db_and_return(ctx, &current, tracer_trap);
        if (db_causal_diagnostics_enabled())
            fprintf(stderr,
                    "[DB_RESUME] dispatch_result=%d resume_rip=0x%016" PRIXPTR
                    " logical_resume=0x%016" PRIX64
                    " physical_resume=0x%016" PRIX64
                    " next_guest_tf_token=%d token_valid=%d\n",
                    guest_db_result, (uintptr_t)raw[REG_RIP],
                    lwk_debug_flags_guest_visible(&g_debug_flags),
                    (uint64_t)raw[REG_EFL],
                    (lwk_debug_flags_guest_visible(&g_debug_flags) &
                     LWK_X86_EFLAGS_TF) != 0,
                    g_guest_tf_before_valid);
        if (guest_db_result == GUEST_DB_HANDLED) {
            /* The guest #DB handler set the resume RIP.  If that instruction is
             * a PUSHFQ, virtualize it before returning so tracer TF cannot leak
             * into guest-visible stack data. */
            if (virtualize_resume_sensitive_instruction(ctx))
                audit.expected_stack_write = 1;
            g_guest_tf_before_instruction =
                (lwk_debug_flags_guest_visible(&g_debug_flags) &
                 LWK_X86_EFLAGS_TF) != 0;
            g_guest_tf_before_valid = 1;
            return;
        }
        if (guest_db_result == GUEST_DB_UNHANDLED) {
            /* The dispatcher returned LWK_EXCEPTION_DISPATCH_UNSUPPORTED: our
             * runtime cannot model the guest #DB handler.  That is a MODEL GAP,
             * not an architecturally unhandled exception.  Guest TF was already
             * consumed at #DB entry, so the tracer can keep single-stepping the
             * continuation instead of letting it run natively and disappear
             * from the trace.  Fall through to the normal resume path. */
            g_guest_db_pending = 0;
            g_guest_tf_before_valid = 0;
            model_gap_consumed = 1;
            fprintf(stderr,
                    "[GUEST_DB_MODEL_GAP_CONTINUE] rip=0x%016" PRIXPTR
                    " raw=0x%016" PRIX64 " logical=0x%016" PRIX64
                    " tracer_tf=1 consume=%d\n",
                    (uintptr_t)raw[REG_RIP], (uint64_t)raw[REG_EFL],
                    lwk_debug_flags_guest_visible(&g_debug_flags),
                    model_gap_consumed);
        }
    }
    /* The unmodeled guest #DB is consumed once: do not re-classify the guest's
     * own TF as a fresh guest #DB on every following instruction.  Keep the
     * guest's architectural TF untouched and let the tracer step transparently;
     * LWK_GUEST_DB_CONSUME_TF controls whether the logical TF is cleared. */
    g_guest_tf_before_instruction = model_gap_consumed ? 0 :
        (lwk_debug_flags_guest_visible(&g_debug_flags) & LWK_X86_EFLAGS_TF) != 0;
    g_guest_tf_before_valid = 1;
    if (virtualize_resume_sensitive_instruction(ctx)) {
        audit.expected_stack_write = 1;
        return;
    }
    STEP_PROFILE_MARK(STEP_PROFILE_GUEST_DB);
    if (current.rip >= g_image_base + UINT64_C(0x2D51F90) &&
        current.rip <= g_image_base + UINT64_C(0x2D51FC0)) {
        fprintf(stderr, "[P0_WINDOW] rip=0x%016" PRIXPTR
                        " rax=0x%016" PRIX64 " rcx=0x%016" PRIX64
                        " rdx=0x%016" PRIX64 " r8=0x%016" PRIX64
                        " r9=0x%016" PRIX64 " rsp=0x%016" PRIX64
                        " rflags=0x%016" PRIX64 "\n",
                current.rip, current.gpr[0], current.gpr[1], current.gpr[2],
                current.gpr[8], current.gpr[9], current.gpr[4],
                current.rflags);
    }
    if (current.rip == g_image_base + UINT64_C(0x25BD776)) {
        uintptr_t rsp = (uintptr_t)current.gpr[4];
        fprintf(stderr, "[POST_DIVERGENCE_CANDIDATE] rip=0x%016" PRIXPTR
                        " rsp=0x%016" PRIXPTR
                        " r12=0x%016" PRIX64 " r13=0x%016" PRIX64
                        " r14=0x%016" PRIX64 " r15=0x%016" PRIX64
                        " slot60=0x%016" PRIX64
                        " slot68=0x%016" PRIX64
                        " slot70=0x%016" PRIX64
                        " slot78=0x%016" PRIX64 "\n",
                current.rip, rsp, current.gpr[12], current.gpr[13],
                current.gpr[14], current.gpr[15],
                load_memory_value(rsp + 0x60, 8),
                load_memory_value(rsp + 0x68, 8),
                load_memory_value(rsp + 0x70, 8),
                load_memory_value(rsp + 0x78, 8));
    }
    if (g_env_local_sink_trace &&
        current.rip == g_image_base + UINT64_C(0x25BC0C0)) {
        uintptr_t rsp = (uintptr_t)current.gpr[4];
        ++g_local_sink_c0_occurrences;
        fprintf(stderr, "[LOCAL_SINK_C0] occurrence=%u rsp=0x%016" PRIXPTR
                        " slotE8=0x%016" PRIX64 " slot164=0x%016" PRIX64
                        " rax=0x%016" PRIX64 " rcx=0x%016" PRIX64
                        " r8=0x%016" PRIX64 " rdi=0x%016" PRIX64 "\n",
                g_local_sink_c0_occurrences, rsp,
                load_memory_value(rsp + 0xE8, 8),
                load_memory_value(rsp + 0x164, 8),
                current.gpr[0], current.gpr[1], current.gpr[8], current.gpr[7]);
        if (g_local_sink_c0_occurrences == 2) {
            /* The sink slot is 0x570 bytes below the C0 frame. */
            g_critical_ea = rsp - 0x570;
            g_tracked_cell_ea = g_critical_ea;
            stack_write_trace_enable();
            fprintf(stderr, "[LOCAL_SINK_WRITE_WATCH] ea=0x%016" PRIXPTR "\n",
                    g_critical_ea);
        }
    }
    if (g_prev_rip)
        log_rsp_edge(&g_prev_regs, &current);
    if (current.rip == g_image_base + UINT64_C(0x2F5FA4C)) {
        fprintf(stderr, "[NATIVE_COMPARE] rip=0x%016" PRIXPTR
                        " rsp=0x%016" PRIX64
                        " rax=0x%016" PRIX64 " rbx=0x%016" PRIX64
                        " rcx=0x%016" PRIX64 " rdx=0x%016" PRIX64
                        " r8=0x%016" PRIX64 " r9=0x%016" PRIX64
                        " r10=0x%016" PRIX64 " r11=0x%016" PRIX64
                        " r12=0x%016" PRIX64 " r13=0x%016" PRIX64
                        " r14=0x%016" PRIX64 " r15=0x%016" PRIX64
                        " rflags=0x%016" PRIX64 "\n",
                current.rip, current.gpr[4], current.gpr[0], current.gpr[3],
                current.gpr[1], current.gpr[2], current.gpr[8], current.gpr[9],
                current.gpr[10], current.gpr[11], current.gpr[12], current.gpr[13],
                current.gpr[14], current.gpr[15], current.rflags);
    }
    STEP_PROFILE_MARK(STEP_PROFILE_FIXED_RIP_DIAG);
    snapshot_regs(raw, &current);
    if (g_env_route_trace &&
        current.rip >= g_image_base + UINT64_C(0x2E7D5F9) &&
        current.rip <= g_image_base + UINT64_C(0x2E7D64D) &&
        current.gpr[15] != g_prev_regs.gpr[15]) {
        fprintf(stderr,
                "[ROUTE_R15_CHANGE] step=%" PRIu64
                " rip=0x%016" PRIXPTR " prev_rip=0x%016" PRIXPTR
                " r15=0x%016" PRIX64 " prev_r15=0x%016" PRIX64
                " bit54=%u prev_bit54=%u\n",
                g_p33_step, current.rip, g_prev_rip,
                current.gpr[15], g_prev_regs.gpr[15],
                (unsigned)((current.gpr[15] >> 54) & 1u),
                (unsigned)((g_prev_regs.gpr[15] >> 54) & 1u));
    }
    if (g_env_route_trace &&
        current.rip == TARGET_VA(route_r15_bt_rva)) {
        fprintf(stderr,
                "[ROUTE_R15_BT] step=%" PRIu64
                " rip=0x%016" PRIXPTR " prev_rip=0x%016" PRIXPTR
                " r15=0x%016" PRIX64 " prev_r15=0x%016" PRIX64
                " bit54=%u prev_bit54=%u rflags=0x%016" PRIX64 "\n",
                g_p33_step, current.rip, g_prev_rip,
                current.gpr[15], g_prev_regs.gpr[15],
                (unsigned)((current.gpr[15] >> 54) & 1u),
                (unsigned)((g_prev_regs.gpr[15] >> 54) & 1u),
                current.rflags);
    }
    if (current.rip == g_image_base +
                       g_target_profile.continuation_writer_rva)
        print_continuation_writer_enter(&current);
    apply_bcd_source_mutation(raw, current.rip);
    apply_cookie_jcc_mutation(raw, current.rip);
    apply_reg_at_mutation(raw, current.rip);
    force_one_predicate(raw, current.rip);
    if (g_env_force_reducer_inputs &&
        current.rip == g_image_base + UINT64_C(0x2F606DF)) {
        raw[REG_RDI] = (raw[REG_RDI] & ~((greg_t)0xFF)) | 1;
        fprintf(stderr, "[REDUCER_INPUT_INTERVENTION] dil=1\n");
    }
    if (g_mut_route_r15_bit54 &&
        current.rip == TARGET_VA(route_r15_bt_rva) &&
        g_mut_route_r15_applied == 0) {
        raw[REG_R15] |= (greg_t)(UINT64_C(1) << 54);
        ++g_mut_route_r15_applied;
        fprintf(stderr, "[MUTATION] route R15.bit54=1 before BT rip=0x%016" PRIXPTR "\n",
                current.rip);
    }
    snapshot_regs(raw, &current);
    intervene_state_bit62(&current);
    intervene_reducer_inputs(&current);
    STEP_PROFILE_MARK(STEP_PROFILE_SNAPSHOT_MUTATE);
    if (current.rip == g_image_base + UINT64_C(0x2F606B2)) {
        uint8_t slots[4] = {0};
        slots[0] = *(const uint8_t*)(current.gpr[4] + 0x08);
        slots[1] = *(const uint8_t*)(current.gpr[4] + 0x30);
        slots[2] = *(const uint8_t*)(current.gpr[4] + 0x48);
        slots[3] = (uint8_t)(current.gpr[7] & 0xFFu);
        fprintf(stderr, "[PREDICATE_REDUCER] rsp08=%u rsp30=%u rsp48=%u"
                        " dil=%u r13b=%u\n", slots[0], slots[1], slots[2],
                slots[3], (unsigned)(current.gpr[13] & 0xFFu));
    }
    if (current.rip == g_image_base + UINT64_C(0x2F606F3)) {
        fprintf(stderr, "[PREDICATE_REDUCER_RESULT] al=%u rsp18=%u\n",
                (unsigned)(current.gpr[0] & 0xFFu),
                (unsigned)(*(const uint8_t*)(current.gpr[4] + 0x18)));
    }
    if (current.rip >= g_image_base + UINT64_C(0x2F606DF) &&
        current.rip <= g_image_base + UINT64_C(0x2F606F3)) {
        fprintf(stderr, "[REDUCER_STEP] rip=0x%016" PRIXPTR
                        " al=%u rsp08=%u rsp18=%u rsp30=%u rsp48=%u dil=%u\n",
                current.rip, (unsigned)(current.gpr[0] & 0xFFu),
                (unsigned)(*(const uint8_t*)(current.gpr[4] + 0x08)),
                (unsigned)(*(const uint8_t*)(current.gpr[4] + 0x18)),
                (unsigned)(*(const uint8_t*)(current.gpr[4] + 0x30)),
                (unsigned)(*(const uint8_t*)(current.gpr[4] + 0x48)),
                (unsigned)(current.gpr[7] & 0xFFu));
    }
    if (g_prev_rip == g_image_base + UINT64_C(0x2D782C6)) {
        fprintf(stderr, "[STATE_SINK] step=%" PRIu64
                        " pre_rax=0x%016" PRIX64
                        " pre_rdx=0x%016" PRIX64
                        " pre_r14=0x%016" PRIX64
                        " post_rax=0x%016" PRIX64
                        " post_rdx=0x%016" PRIX64
                        " post_r14=0x%016" PRIX64 "\n",
                g_p33_step, g_prev_regs.gpr[0], g_prev_regs.gpr[2],
                g_prev_regs.gpr[14], current.gpr[0], current.gpr[2],
                current.gpr[14]);
    }
    if (g_prev_rip)
        log_d49_root_rip(&g_prev_regs);
    if (g_prev_rip == g_image_base + 0x2F7D0A4)
        fprintf(stderr, "[KUSER_VALUE] offset=0x320 value=0x%016" PRIX64 "\n",
                current.gpr[8]);
    if (g_prev_rip == g_image_base + 0x2F7D7F7)
        fprintf(stderr, "[KUSER_VALUE] offset=0x004 value=0x%08" PRIX64 "\n",
                current.gpr[9] & 0xFFFFFFFFu);
    {
        static int wv_init = 0;
        static uint64_t wv_target = 0;
        static int wv_logged = 0;
        if (!wv_init) {
            const char* wv = getenv("LWK_WATCH_VAL");
            wv_target = wv ? strtoull(wv, NULL, 0) : 0;
            wv_init = 1;
        }
        if (wv_target && wv_logged < 32) {
            for (unsigned r = 0; r < 16; ++r) {
                uint64_t now = (uint64_t)current.gpr[r];
                uint64_t prev = (uint64_t)g_prev_regs.gpr[r];
                if ((uint32_t)now == (uint32_t)wv_target &&
                    (uint32_t)prev != (uint32_t)wv_target) {
                    fprintf(stderr, "[WATCH_VAL] step=%" PRIu64
                                    " rip=0x%016" PRIXPTR " reg=%s"
                                    " value=0x%016" PRIX64
                                    " prev_rip=0x%016" PRIXPTR "\n",
                            g_p33_step, current.rip, g_reg_names[r], now,
                            g_prev_rip);
                    ++wv_logged;
                }
            }
        }
    }
    STEP_PROFILE_MARK(STEP_PROFILE_FIXED_RIP_DIAG);
    capture_kuser_step(&current);
    observe_entry_pointer_provenance(&current);
    STEP_PROFILE_MARK(STEP_PROFILE_PROVENANCE);
    if (g_host_image_base && current.rip >= g_host_image_base &&
        current.rip < g_host_image_base + (g_image_end - g_image_base))
        ++g_executed_host_image_rips;
    if (g_image_base && current.rip >= g_image_base && current.rip < g_image_end)
        ++g_executed_guest_image_rips;
    if (g_host_image_base) {
        uintptr_t host_end = g_host_image_base + (g_image_end - g_image_base);
        for (unsigned r = 0; r < 16; ++r) {
            uintptr_t value = (uintptr_t)current.gpr[r];
            /* Region lookups are pure and only consumed by the two leak
             * checks below, so they run only for a register the previous
             * instruction actually rewrote into a pointer-sized value.  The
             * region table is large (hundreds of entries late in the run), so
             * scanning it for all 16 registers dominates the per-step cost. */
            if (g_prev_rip && value != (uintptr_t)g_prev_regs.gpr[r] &&
                instruction_materializes_pointer(g_prev_rip)) {
                const LwkGuestRegion* host_region =
                    lwk_address_space_lookup_host((const void*)value);
                const LwkGuestRegion* guest_region =
                    lwk_address_space_lookup_guest((uint64_t)value);
                if (value >= g_host_image_base && value < host_end &&
                    !guest_region) {
                    ++g_host_image_pointer_leaks;
                    if (g_host_image_pointer_leak_log_count < 16) {
                        fprintf(stderr, "[HOST_IMAGE_POINTER] rip=0x%016" PRIXPTR
                                        " reg=%s value=0x%016" PRIXPTR "\n",
                                current.rip, g_reg_names[r], value);
                        ++g_host_image_pointer_leak_log_count;
                    }
                }
                /* Hybrid image mappings may have identical guest/host numerics. */
                if (host_region && !guest_region) {
                    ++g_host_backing_leaks_total;
                    if (g_host_backing_leak_log_count < 16) {
                        fprintf(stderr, "[HOST_BACKING_POINTER] rip=0x%016" PRIXPTR
                                        " reg=%s value=0x%016" PRIXPTR
                                        " guest_base=0x%016" PRIX64 " class=%d\n",
                                current.rip, g_reg_names[r], value,
                                host_region->guest_base, host_region->region_class);
                        ++g_host_backing_leak_log_count;
                    }
                }
            }
            if (g_driver_object_host && value >= g_driver_object_host &&
                value < g_driver_object_host + 0x1000)
                ++g_host_object_pointer_leaks;
            if (g_registry_path_host && value >= g_registry_path_host &&
                value < g_registry_path_host + 0x1000)
                ++g_host_object_pointer_leaks;
            if (g_registry_buffer_host && value >= g_registry_buffer_host &&
                value < g_registry_buffer_host + 0x1000)
                ++g_host_buffer_pointer_leaks;
        }
    }
    STEP_PROFILE_MARK(STEP_PROFILE_LEAK_AUDIT);

    uintptr_t rax_window_start = g_image_base + (uintptr_t)0x304BE00;
    uintptr_t rax_window_end = g_image_base + (uintptr_t)0x304BF20;
    if (current.rip >= rax_window_start && current.rip <= rax_window_end &&
        g_rax_trace_count < sizeof(g_rax_trace) / sizeof(g_rax_trace[0])) {
        g_rax_trace[g_rax_trace_count++] =
            (RAX_TRACE_EVENT){current.rip, current.gpr[0]};
    }

    if (!g_trace_raw && g_pending_write.valid) {
        append_mem_write(g_pending_write.event);
        g_pending_write.valid = 0;
    }

    if (!g_trace_raw &&
        g_prev_rip == TARGET_VA(continuation_read_rva)) {
        uintptr_t context = (uintptr_t)g_prev_regs.gpr[0];
        uint64_t base = current.gpr[0];
        uint64_t offset = UINT64_C(0x4BE84);
        fprintf(stderr, "[CONT_BASE_READ] rip=0x%016" PRIXPTR
                        " context=0x%016" PRIXPTR
                        " base=0x%016" PRIX64
                        " offset=0x%08" PRIX64
                        " target=0x%016" PRIX64
                        " fields=%016" PRIX64 "/%016" PRIX64
                        "/%016" PRIX64 "/%016" PRIX64 "\n",
                g_prev_rip, context, base, offset, base + offset,
                load_memory_value(context + 0x00, 8),
                load_memory_value(context + 0x08, 8),
                load_memory_value(context + 0x10, 8),
                load_memory_value(context + 0x18, 8));
    }

    if (!g_trace_raw && g_prev_rip) {
        /* Decode the retired instruction once; every audit below inspects the
         * same bytes and none of them rewrites the image. */
        uint8_t retired_bytes[BYTE_SNAPSHOT];
        copy_instruction_bytes(g_prev_rip, retired_bytes);
        g_step_instruction_rip = g_prev_rip;
        g_step_instruction_bytes = retired_bytes;
        audit_single_step_memory_operand(&g_prev_regs);
        record_gs_access(&g_prev_regs);
        record_gs_derived_access(&g_prev_regs, &current);
        observe_entry_memory_access(&g_prev_regs);
        observe_return_address_data(&g_prev_regs);
        audit_iat_access(g_prev_rip, &g_prev_regs);
        record_zf_writer(g_prev_rip, &g_prev_regs, &current);
        record_register_changes(g_prev_rip, &g_prev_regs, &current);
        record_control_transfer(g_prev_rip, current.rip, &g_prev_regs);
        g_step_instruction_bytes = NULL;
    }
    if (!g_trace_raw &&
        g_prev_rip == g_image_base + UINT64_C(0x2D57031) &&
        current.rip == g_image_base + UINT64_C(0x2D57039)) {
        uintptr_t rsp = (uintptr_t)g_prev_regs.gpr[4];
        fprintf(stderr, "[RSP_SLOT_160_CONSUME] rip=0x%016" PRIXPTR
                        " rsp=0x%016" PRIXPTR " ea=0x%016" PRIXPTR
                        " value=0x%016" PRIX64 " rax=0x%016" PRIX64
                        " rflags=0x%016" PRIX64 "\n",
                current.rip, rsp, rsp + UINT64_C(0x160),
                load_memory_value(rsp + UINT64_C(0x160), 8),
                current.gpr[0], current.rflags);
    }
    if (g_trace_raw && g_prev_rip) {
        record_gs_access(&g_prev_regs);
        record_gs_derived_access(&g_prev_regs, &current);
        record_control_transfer(g_prev_rip, current.rip, &g_prev_regs);
    }
    if (!g_trace_raw && g_slot_160_mutation_enabled &&
        current.rip == g_image_base + UINT64_C(0x2D57031)) {
        apply_slot_160_mutation((uintptr_t)current.gpr[4] + UINT64_C(0x160),
                                "AT_LOAD");
    }
    /* Capture the CMOV with the flags produced by the preceding instruction.
     * The optional mutation is applied only after that baseline bookkeeping,
     * so the recorded ZF writer remains the real writer, not the experiment. */
    if (current.rip == TARGET_VA(cmov_gate_rva)) {
        if (g_invert_zf_at_gate) {
            raw[REG_EFL] ^= (greg_t)0x40;
            snapshot_regs(raw, &current);
        }
        capture_gate_before(&current);
    } else if (current.rip == TARGET_VA(selector_store_rva)) {
        capture_gate_slot(&current);
    } else if (current.rip == TARGET_VA(dispatcher_rva)) {
        capture_gate_dispatcher(&current);
    }

    if (g_force_zero_predicates && is_zero_predicate_rip(current.rip)) {
        raw[REG_EFL] |= (greg_t)0x40;
        ++g_forced_zero_predicate_count;
    }

    intervene_gap_load(&current);

    if (!g_trace_raw && current.rip == g_candidate_bp.address) {
        capture_candidate(&current);
        capture_state_snapshot(&current);
        if (g_state_watch_fd >= 0) disable_state_watchpoint();
        if (install_state_watchpoint(
                current.gpr[4] + STATE_BASE_OFFSET + STATE_SELECTOR_OFFSET) != 0) {
            fprintf(stderr, "DR0 watchpoint unavailable: %s\n", strerror(errno));
        }
    }
    STEP_PROFILE_MARK(STEP_PROFILE_AUDIT_SUITE);

    if (!trace_rip_is_plausible(current.rip)) {
        uint8_t branch_bytes[BYTE_SNAPSHOT] = {0};
        copy_instruction_bytes(g_prev_rip, branch_bytes);
        const char* branch_kind = "OTHER";
        uint64_t branch_target = current.rip;
        const char* target_source = "unknown";
        if (branch_bytes[0] == 0xFF && branch_bytes[1] == 0xE0) {
            branch_kind = "INDIRECT_JMP_REG";
            branch_target = g_prev_regs.gpr[0];
            target_source = "RAX";
        } else if (branch_bytes[0] == 0xFF && branch_bytes[1] == 0xD0) {
            branch_kind = "INDIRECT_CALL_REG";
            branch_target = g_prev_regs.gpr[0];
            target_source = "RAX";
        } else if (branch_bytes[0] == 0xC3) {
            branch_kind = "RET";
            target_source = "[RSP] (not captured)";
        }
        fprintf(stderr, "[TRACE_RIP_ESCAPE] previous=0x%016" PRIXPTR
                        " current=0x%016" PRIXPTR
                        " rsp=0x%016" PRIX64 " rax=0x%016" PRIX64
                        " r9=0x%016" PRIX64 "\n",
                g_prev_rip, current.rip, current.gpr[4], current.gpr[0],
                current.gpr[9]);
        fprintf(stderr, "[TRACE_RIP_ESCAPE_ANALYSIS] kind=%s predicted=0x%016" PRIX64
                        " actual=0x%016" PRIXPTR
                        " source=%s pre_rax=0x%016" PRIX64
                        " pre_rbx=0x%016" PRIX64 " pre_rcx=0x%016" PRIX64
                        " pre_rdx=0x%016" PRIX64 "\n",
                branch_kind, branch_target, current.rip, target_source,
                g_prev_regs.gpr[0], g_prev_regs.gpr[3],
                g_prev_regs.gpr[1], g_prev_regs.gpr[2]);
        if (branch_target < g_nt_kernel_guest_size) {
            fprintf(stderr, "[LOW_TARGET_LOOKS_LIKE_RVA] raw_target=0x%016" PRIX64
                            " candidate_module=ntoskrnl.exe"
                            " module_base=0x%016" PRIX64
                            " size_of_image=0x%08" PRIX64 " candidate_rva=0x%06" PRIX64
                            " candidate_va=0x%016" PRIX64 " autofix=false\n",
                    branch_target, g_nt_kernel_guest_base,
                    g_nt_kernel_guest_size, branch_target,
                    g_nt_kernel_guest_base + branch_target);
        }
    }
    if (g_df_enabled)
        deep_search_on_retired(g_prev_rip, &g_prev_regs, current.rip, &current,
                               raw);
    g_prev_rip = current.rip;
    g_prev_regs = current;
    if (g_trace_raw && g_raw_step_count < sizeof(g_raw_steps) / sizeof(g_raw_steps[0]))
        g_raw_steps[g_raw_step_count++] = current;
    if (g_trace_raw &&
        current.rip >= g_image_base + (uintptr_t)0x2F60400 &&
        current.rip < g_image_base + (uintptr_t)0x2F60500 &&
        g_raw_predicate_count < sizeof(g_raw_predicates) / sizeof(g_raw_predicates[0])) {
        capture_raw_predicate_slots(&current,
                                    g_raw_predicate_slots[g_raw_predicate_count]);
        g_raw_predicates[g_raw_predicate_count++] = current;
    } else if (g_trace_raw && g_raw_predicate_count != 0 &&
             g_raw_after_predicate_count < sizeof(g_raw_after_predicates) / sizeof(g_raw_after_predicates[0])) {
        capture_raw_predicate_slots(&current,
                                    g_raw_after_predicate_slots[g_raw_after_predicate_count]);
        g_raw_after_predicates[g_raw_after_predicate_count++] = current;
    }
    ++g_p33_step;
    trace_count_progress_maybe(current.rip);
    if (g_trace_stop_rip && current.rip == g_trace_stop_rip && g_trace_active) {
        fprintf(stderr, "[TRACE_STOP_RIP] step=%" PRIu64 " rip=0x%016" PRIXPTR
                        " prev_rip=0x%016" PRIXPTR "\n",
                g_p33_step, current.rip, g_prev_rip);
        g_trace_done = 1;
        g_trace_active = 0;
        raw[REG_EFL] &= ~((greg_t)0x100);
        return;
    }
    if (g_trace_max_steps != 0 && g_p33_step >= g_trace_max_steps) {
        fprintf(stderr,
                "[TRACE_MAX_STOP] step=%" PRIu64 " first_native_rip=0x%016" PRIXPTR
                " prev_rip=0x%016" PRIXPTR " rsp=0x%016" PRIX64
                " rbx=0x%016" PRIX64 " rax=0x%016" PRIX64 " rdx=0x%016" PRIX64 "\n",
                g_p33_step, current.rip, g_prev_rip,
                (uint64_t)raw[REG_RSP], (uint64_t)raw[REG_RBX],
                (uint64_t)raw[REG_RAX], (uint64_t)raw[REG_RDX]);
        g_trace_done = 1;
        g_trace_active = 0;
        raw[REG_EFL] &= ~((greg_t)0x100);
        return;
    }
    if (!g_trace_raw) prepare_current_instruction(current.rip, &current);
    pop_probe("PRE_RESUME", raw, g_prev_rip);
    if (guest_db_result == GUEST_DB_HANDLED) {
        fprintf(stderr, "[BUG] tracer resume reached handled DB path\n");
        return;
    }
    tracer_resume_flags(raw);
    deep_search_after_resume(raw);
    trace_ignore_debug_snapshot(IGNDBG_TRAP_RESUME, signal_number, info, raw,
                                 guest_tf_before, tracer_trap, guest_trap);
    STEP_PROFILE_MARK(STEP_PROFILE_STEP_BOOKKEEPING);
}


static int emulate_rdtsc_pin(ucontext_t* ctx) {
    if (!ctx || !g_rdtsc_pin_enabled) return 0;
    greg_t* regs = ctx->uc_mcontext.gregs;
    if (regs[REG_TRAPNO] != 13) return 0;
    uintptr_t rip = (uintptr_t)regs[REG_RIP];
    int guest_rip = (rip >= g_image_base && rip < g_image_end) ||
        (g_host_image_base && rip >= g_host_image_base &&
         rip < g_host_image_base + (g_image_end - g_image_base));
    if (!guest_rip) return 0;
    const uint8_t* code = (const uint8_t*)rip;
    size_t length = 0;
    if (code[0] == 0x0F && code[1] == 0x31) length = 2;
    else if (code[0] == 0x0F && code[1] == 0x01 && code[2] == 0xF9) length = 3;
    else return 0;
    uint64_t pin = g_rdtsc_pin_value;
    regs[REG_RAX] = (greg_t)(uint32_t)pin;
    regs[REG_RDX] = (greg_t)(uint32_t)(pin >> 32);
    if (length == 3) regs[REG_RCX] = 0;
    regs[REG_RIP] += (greg_t)length;
    ++g_rdtsc_pin_hits;
    if (g_rdtsc_pin_hits <= 8)
        fprintf(stderr, "[RDTSC_PIN] at_rip=0x%016" PRIXPTR
                        " value=0x%016" PRIX64 " hit=%llu source=native\n",
                rip, pin, (unsigned long long)g_rdtsc_pin_hits);
    return 1;
}


static void segv_handler(int signal_number, siginfo_t* info, void* context_ptr) {
    check_last_binding_host_leak("segv");
    ucontext_t* ctx = (ucontext_t*)context_ptr;
    if (ctx && emulate_rdtsc_pin(ctx)) return;
    if (ctx && info &&
        (uintptr_t)info->si_addr ==
            (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP]) {
        uintptr_t gate_host = 0;
        if (lwk_guest_call_return_gate_fault(
                (uint64_t)(uintptr_t)info->si_addr, &gate_host)) {
            greg_t* gate_regs = ctx->uc_mcontext.gregs;
            if (getenv("LWK_RETURN_GATE_LOG")) {
                static unsigned gate_log_count;
                if (gate_log_count++ < 16)
                    fprintf(stderr, "[LWK_RETURN_GATE] guest_rip=0x%016" PRIXPTR
                                    " host=0x%016" PRIXPTR " rax=0x%016" PRIX64
                                    " rbp=0x%016" PRIX64 " rsp=0x%016" PRIX64
                                    " rflags=0x%016" PRIX64 "\n",
                            (uintptr_t)info->si_addr, gate_host,
                            (uint64_t)gate_regs[REG_RAX],
                            (uint64_t)gate_regs[REG_RBP],
                            (uint64_t)gate_regs[REG_RSP],
                            (uint64_t)gate_regs[REG_EFL]);
            }
            gate_regs[REG_RIP] = (greg_t)gate_host;
            gate_regs[REG_EFL] &= ~(greg_t)0x100;
            g_debug_flags_audit_rip = (uint64_t)gate_host;
            return;
        }
    }
    if (ctx) g_debug_flags_audit_rip = (uint64_t)(uintptr_t)ctx->uc_mcontext.gregs[REG_RIP];
    if (getenv("LWK_PUSHFQ_FAULT_TRACE") && ctx) {
        uintptr_t fr = (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP];
        if ((fr >= g_image_base && fr < g_image_end) ||
            (g_host_image_base && fr >= g_host_image_base &&
             fr < g_host_image_base + (g_image_end - g_image_base))) {
            const uint8_t* c = (const uint8_t*)fr;
            if (c[0] == 0x9C || (c[0] == 0x66 && c[1] == 0x9C))
                fprintf(stderr,
                        "[PUSHFQ_FAULT] rip=0x%016" PRIXPTR
                        " si_addr=0x%016" PRIXPTR " rsp=0x%016" PRIX64
                        " raw=0x%016" PRIX64 " prev_rip=0x%016" PRIXPTR
                        " step=%" PRIu64 "\n",
                        fr, info ? (uintptr_t)info->si_addr : 0,
                        (uint64_t)ctx->uc_mcontext.gregs[REG_RSP],
                        (uint64_t)ctx->uc_mcontext.gregs[REG_EFL], g_prev_rip,
                        g_p33_step);
        }
    }
    int events_stopped = trace_events_budget_reached();
    if (ctx && !events_stopped) {
        greg_t* regs = ctx->uc_mcontext.gregs;
        if (lwk_fault_entry_log_enabled())
            fprintf(stderr,
                "[FAULT_ENTRY] signal=%d si_addr=%p rip=0x%016" PRIXPTR
                " trapno=%lld err=0x%016" PRIXPTR
                " handler_active=%d trace_active=%d single_step_disabled=%d\n",
                signal_number, info ? info->si_addr : NULL,
                (uintptr_t)regs[REG_RIP],
                (long long)regs[REG_TRAPNO], (uintptr_t)regs[REG_ERR],
                (int)g_segv_handler_active, (int)g_trace_active,
                (int)g_single_step_disabled);
        uintptr_t fault_rip = (uintptr_t)regs[REG_RIP];
        if (info) {
            uintptr_t fault_ea = (uintptr_t)info->si_addr;
            int kernel_half = (fault_ea >> 47) == (uintptr_t)0x1FFFF;
            if (info->si_code == SEGV_MAPERR && kernel_half) {
                ++g_kernel_va_faults;
                if (g_kernel_va_faults <= 16)
                    fprintf(stderr,
                            "[KERNEL_VA_FAULT] #%llu si_addr=0x%016" PRIXPTR
                            " rip=0x%016" PRIXPTR " prev_rip=0x%016" PRIXPTR
                            " step=%" PRIu64 "\n",
                            (unsigned long long)g_kernel_va_faults, fault_ea,
                            fault_rip, g_prev_rip, g_p33_step);
            } else if (info->si_code == SI_KERNEL) {
                ++g_noncanonical_faults;
                if (g_noncanonical_faults <= 16)
                    fprintf(stderr,
                            "[NONCANONICAL_FAULT] #%llu rip=0x%016" PRIXPTR
                            " prev_rip=0x%016" PRIXPTR " step=%" PRIu64 "\n",
                            (unsigned long long)g_noncanonical_faults,
                            fault_rip, g_prev_rip, g_p33_step);
            }
        }
        if (getenv("LWK_FAULT_TRACE")) {
            const LwkGuestRegion* fault_host_region =
                lwk_address_space_lookup_host((const void*)fault_rip);
            const LwkGuestRegion* fault_guest_region =
                info ? lwk_address_space_lookup_guest((uint64_t)(uintptr_t)info->si_addr)
                     : NULL;
            fprintf(stderr,
                    "[C0000005_FOCUS] rip=0x%016" PRIXPTR
                    " si_addr=0x%016" PRIXPTR
                    " raw_flags=0x%016" PRIX64
                    " err=0x%016" PRIXPTR
                    " host_region=%s host_guest_base=0x%016" PRIX64
                    " host_offset=0x%016" PRIX64
                    " ea_region=%s ea_guest_base=0x%016" PRIX64
                    " prev_rip=0x%016" PRIXPTR "\n",
                    fault_rip, info ? (uintptr_t)info->si_addr : 0,
                    (uint64_t)regs[REG_EFL], (uintptr_t)regs[REG_ERR],
                    fault_host_region ? "mapped" : "UNKNOWN",
                    fault_host_region ? fault_host_region->guest_base : 0,
                    fault_host_region
                        ? fault_rip - (uintptr_t)fault_host_region->host_base : 0,
                    fault_guest_region ? "mapped" : "UNKNOWN",
                    fault_guest_region ? fault_guest_region->guest_base : 0,
                    g_prev_rip);
            fprintf(stderr,
                    "[C0000005_REGS] rax=0x%016" PRIX64
                    " rbx=0x%016" PRIX64 " rcx=0x%016" PRIX64
                    " rdx=0x%016" PRIX64 " rsi=0x%016" PRIX64
                    " rdi=0x%016" PRIX64 " rbp=0x%016" PRIX64
                    " rsp=0x%016" PRIX64 " r8=0x%016" PRIX64
                    " r9=0x%016" PRIX64 " r10=0x%016" PRIX64
                    " r11=0x%016" PRIX64 " r12=0x%016" PRIX64
                    " r13=0x%016" PRIX64 " r14=0x%016" PRIX64
                    " r15=0x%016" PRIX64 "\n",
                    (uint64_t)regs[REG_RAX], (uint64_t)regs[REG_RBX],
                    (uint64_t)regs[REG_RCX], (uint64_t)regs[REG_RDX],
                    (uint64_t)regs[REG_RSI], (uint64_t)regs[REG_RDI],
                    (uint64_t)regs[REG_RBP], (uint64_t)regs[REG_RSP],
                    (uint64_t)regs[REG_R8], (uint64_t)regs[REG_R9],
                    (uint64_t)regs[REG_R10], (uint64_t)regs[REG_R11],
                    (uint64_t)regs[REG_R12], (uint64_t)regs[REG_R13],
                    (uint64_t)regs[REG_R14], (uint64_t)regs[REG_R15]);
        }
        if (g_image_base &&
            ((fault_rip >= g_image_base + UINT64_C(0x2D1C9D0) &&
              fault_rip <= g_image_base + UINT64_C(0x2D1CA00)) ||
             (fault_rip >= g_image_base + UINT64_C(0x2D57FC8) &&
              fault_rip <= g_image_base + UINT64_C(0x2D58030)))) {
            uint64_t stack_flags = 0;
            memcpy(&stack_flags, (const void*)(uintptr_t)regs[REG_RSP],
                   sizeof(stack_flags));
            fprintf(stderr,
                    "[POPFQ_ORACLE_FAULT] rip=0x%016" PRIXPTR
                    " raw_flags=0x%016" PRIX64
                    " guest_flags=0x%016" PRIX64
                    " rsp=0x%016" PRIX64 " stack_flags=0x%016" PRIX64
                    " pending_width=%u pending_rsp=0x%016" PRIXPTR
                    " trace_active=%d single_step_disabled=%d\n",
                    fault_rip, (uint64_t)regs[REG_EFL],
                    g_debug_flags_initialized
                        ? lwk_debug_flags_guest_visible(&g_debug_flags)
                        : (uint64_t)regs[REG_EFL] & ~LWK_X86_EFLAGS_TF,
                    (uint64_t)regs[REG_RSP], stack_flags,
                    g_pending_popfq_width, g_pending_popfq_rsp,
                    (int)g_trace_active, (int)g_single_step_disabled);
        }
        int guest_rip = (fault_rip >= g_image_base && fault_rip < g_image_end) ||
            (g_host_image_base && fault_rip >= g_host_image_base &&
             fault_rip < g_host_image_base + (g_image_end - g_image_base));
        pop_probe("FAULT_ENTRY", regs, g_prev_rip);
        if (!guest_rip) {
            fprintf(stderr,
                    "[HOST_FAULT_CONTEXT] prev_rip=0x%016" PRIXPTR
                    " region_state=%d async_state=%d rearm_pending=%d"
                    " epoch=%d pending_write=%d restore_count=%d p33_step=%" PRIu64
                    " stack=",
                    g_prev_rip, (int)g_trace_ignore_region.active,
                    (int)g_trace_ignore_async.state,
                    (int)g_trace_ignore_async.rearm_pending,
                    (int)g_trace_ignore_async.epoch,
                    (int)g_pending_write.valid,
                    (int)g_guest_register_restore_count, g_p33_step);
            uintptr_t stack = (uintptr_t)regs[REG_RSP];
            for (unsigned i = 0; i < 12; ++i) {
                uint64_t value = 0;
                memcpy(&value, (const void*)(stack + i * 8), sizeof(value));
                fprintf(stderr, "%s%016" PRIX64, i ? ":" : "", value);
            }
            fprintf(stderr, "\n");
        }
    }
    if (g_segv_handler_active) {
        if (ctx)
            fprintf(stderr,
                    "[RECURSIVE_FAULT] signal=%d rip=0x%016" PRIXPTR
                    " si_addr=%p trapno=%lld err=0x%llX step=%" PRIu64 "\n",
                    signal_number,
                    (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP],
                    info ? info->si_addr : NULL,
                    (long long)ctx->uc_mcontext.gregs[REG_TRAPNO],
                    (unsigned long long)ctx->uc_mcontext.gregs[REG_ERR],
                    g_p33_step);
        siglongjmp(g_crash_jump, 1);
    }
    g_segv_handler_active = 1;
    g_crash.signal_number = signal_number;
    g_crash.fault_address = info ? (uintptr_t)info->si_addr : 0;
    g_crash.error_code = ctx ? (uintptr_t)ctx->uc_mcontext.gregs[REG_ERR] : 0;
    if (ctx) snapshot_regs(ctx->uc_mcontext.gregs, &g_crash.regs);

    greg_t trapno = ctx ? ctx->uc_mcontext.gregs[REG_TRAPNO] : -1;
    greg_t raw_error = ctx ? ctx->uc_mcontext.gregs[REG_ERR] : 0;
    if (ctx && (trapno != 14 || !info || info->si_addr == NULL)) {
        fprintf(stderr,
                "[HOST_FAULT] trapno=%lld err=0x%llX si_code=%d si_addr=%p"
                " rip=0x%016" PRIXPTR " step=%" PRIu64 "\n",
                (long long)trapno, (unsigned long long)raw_error,
                info ? info->si_code : 0, info ? info->si_addr : NULL,
                (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP], g_p33_step);
    }

    LWK_HANDLER_DIAGNOSTIC handler_diag;
    if (lwk_handler_diagnostic_snapshot(&handler_diag) > 0 && ctx) {
        greg_t* regs = ctx->uc_mcontext.gregs;
        uint8_t handler_bytes[16] = {0};
        int handler_bytes_ok = lwk_guest_read(handler_diag.handler_guest_va,
                                              handler_bytes, sizeof(handler_bytes)) == STATUS_SUCCESS;
        fprintf(stderr,
                "[HANDLER_FAULT] signal=%d si_addr=0x%016" PRIXPTR
                " rip=0x%016" PRIXPTR " handler_guest=0x%016" PRIX64
                " handler_host=0x%016" PRIX64 " err=0x%016" PRIXPTR
                " rcx=0x%016" PRIX64 " rdx=0x%016" PRIX64
                " r8=0x%016" PRIX64 " r9=0x%016" PRIX64
                " rsp=0x%016" PRIX64 " bytes_ok=%d bytes=",
                signal_number, info ? (uintptr_t)info->si_addr : 0,
                (uintptr_t)regs[REG_RIP], handler_diag.handler_guest_va,
                handler_diag.handler_host_va, g_crash.error_code,
                (uint64_t)regs[REG_RCX], (uint64_t)regs[REG_RDX],
                (uint64_t)regs[REG_R8], (uint64_t)regs[REG_R9],
                (uint64_t)regs[REG_RSP], handler_bytes_ok);
        for (unsigned i = 0; i < sizeof(handler_bytes); ++i)
            fprintf(stderr, "%02X%s", handler_bytes[i], i + 1 == sizeof(handler_bytes) ? "" : " ");
        fprintf(stderr, "\n");
        fprintf(stderr, "[HANDLER_FAULT_STACK] rsp=0x%016" PRIX64 " qwords=",
                (uint64_t)regs[REG_RSP]);
        for (unsigned i = 0; i < 8; ++i) {
            uint64_t value = 0;
            memcpy(&value, (const void*)((uintptr_t)regs[REG_RSP] + i * 8), sizeof(value));
            fprintf(stderr, "0x%016" PRIX64 "%s", value, i == 7 ? "" : " ");
        }
        fprintf(stderr, "\n");

        if (trapno != 14) {
            fprintf(stderr, "[HOST_GP_FROM_GUEST] vector=0x%llX err=0x%llX\n",
                    (unsigned long long)(trapno == 13 ? 13 : trapno),
                    (unsigned long long)raw_error);
            g_segv_handler_active = 0;
            siglongjmp(g_crash_jump, 1);
        }
    }

    if (signal_number == SIGBUS && info && ctx && !info->si_addr) {
        uintptr_t fault_rip = (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP];
        uintptr_t fault_rsp = (uintptr_t)ctx->uc_mcontext.gregs[REG_RSP];
        uint64_t return_address = 0;
        const uint8_t* code = NULL;
        if (fault_rip >= g_image_base && fault_rip < g_image_end)
            code = (const uint8_t*)lwk_address_space_translate_read(
                fault_rip, 16);
        if (fault_rsp >= UINT64_C(0x0000700000000000) &&
            fault_rsp < UINT64_C(0x0000800000000000))
            memcpy(&return_address, (const void*)fault_rsp,
                   sizeof(return_address));
        fprintf(stderr,
                "[GUEST_BUS_FAULT] signal=SIGBUS si_addr=0x0"
                " rip=0x%016" PRIXPTR " rsp=0x%016" PRIXPTR
                " err=0x%016" PRIXPTR " return=0x%016" PRIX64
                " hint=SIGBUS_GUEST_RETURN opcode=",
                fault_rip, fault_rsp, g_crash.error_code,
                return_address);
        if (code) {
            for (unsigned i = 0; i < 16; ++i)
                fprintf(stderr, "%02X%s", code[i], i == 15 ? "" : " ");
        } else {
            fprintf(stderr, "UNAVAILABLE");
        }
        fprintf(stderr, "\n");
        siglongjmp(g_crash_jump, 1);
    }

    if (info && ctx && !g_stack_write_pending &&
        (ctx->uc_mcontext.gregs[REG_ERR] & 0x2) &&
        stack_write_address((uintptr_t)info->si_addr)) {
        uintptr_t ea = (uintptr_t)info->si_addr;
        STACK_WRITE_EVENT event = {0};
        event.rip = (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP];
        event.ea = ea;
        event.rsp = (uintptr_t)ctx->uc_mcontext.gregs[REG_RSP];
        snapshot_regs(ctx->uc_mcontext.gregs, &event.pre);
        memcpy(&event.old_value, (const void*)ea, sizeof(event.old_value));
        if (g_cell_trace_armed && g_tracked_cell_ea &&
            ea < g_tracked_cell_ea + sizeof(uint64_t) &&
            ea + 8 > g_tracked_cell_ea)
            event.target_old_value = load_memory_value(g_tracked_cell_ea, 8);
        event.sequence = ++g_stack_write_sequence;
        mprotect((void*)(ea & ~(uintptr_t)0xFFF), 0x1000,
                 PROT_READ | PROT_WRITE);
        g_stack_write_pending_event = event;
        g_stack_write_pending = 1;
        if (!g_single_step_disabled) {
            ctx->uc_mcontext.gregs[REG_EFL] |= 0x100;
            tracer_claim_tf();
        }
        g_segv_handler_active = 0;
        return;
    }

    if (info && ctx) {
        uint64_t fault = (uint64_t)(uintptr_t)info->si_addr;
        const LwkGuestRegion* region = lwk_address_space_lookup_guest(fault);
        if (region) {
            if ((uintptr_t)info->si_addr ==
                (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP]) {
                ++g_guest_exec_faults;
            } else if (ctx->uc_mcontext.gregs[REG_ERR] & 0x2) {
                ++g_guest_write_faults;
            } else {
                ++g_guest_read_faults;
            }
        } else if ((uintptr_t)info->si_addr !=
                   (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP]) {
            ++g_guest_unknown_faults;
        }
    }

    if (redirect_legacy_image_fault(info, ctx)) {
        g_segv_handler_active = 0;
        return;
    }
    if (info && ctx && (uintptr_t)info->si_addr ==
                        (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP]) {
        greg_t* regs = ctx->uc_mcontext.gregs;
        uint64_t rsp = (uint64_t)regs[REG_RSP];
        uint64_t stack_word = 0;
        memcpy(&stack_word, (const void*)(uintptr_t)rsp, sizeof(stack_word));
        fprintf(stderr, "[GUEST_API_FAULT] guest_va=0x%lX\n",
                (unsigned long)(uintptr_t)info->si_addr);
        if (getenv("LWK_API_RET_LOG") && g_last_binding_guest_va)
            fprintf(stderr, "[API_RET] guest_va=0x%016" PRIX64
                    " rax=0x%016" PRIX64 "\n",
                    g_last_binding_guest_va, g_last_binding_rax);
        void* host_target = lwk_import_host_target((uintptr_t)info->si_addr);
        int host_binding = host_target != NULL;
        {
            const char* loop_trace = getenv("LWK_LOOP_TRACE");
            if (loop_trace && *loop_trace &&
                ((uintptr_t)info->si_addr ==
                     g_nt_kernel_guest_base + UINT64_C(0x219460) ||
                 (host_target &&
                  (uintptr_t)host_target ==
                      (uintptr_t)&MmGetPhysicalAddress))) {
                if (!g_loop_trace_path) {
                    const char* path = strchr(loop_trace, ':');
                    g_loop_trace_path = path ? path + 1 : "/tmp/opencode/lwk-loop.rvas";
                    if (path) {
                        const uint64_t limit = strtoull(loop_trace, NULL, 0);
                        if (limit) g_loop_trace_limit = limit;
                    }
                    g_loop_trace_enabled = 1;
                }
                if (g_loop_trace_active && !g_loop_trace_done) {
                    fprintf(g_loop_trace_fp ? g_loop_trace_fp : stderr,
                            "%llX STOP_API rcx=%016" PRIX64 "\n",
                            (unsigned long long)(g_loop_trace_prev_rip - g_image_base),
                            (uint64_t)regs[REG_RCX]);
                    loop_trace_stop(regs, "next_mmpa");
                } else if (g_loop_trace_enabled && !g_loop_trace_done &&
                           !g_loop_trace_active &&
                           ((regs[REG_RCX] >> 39) & 0x1FF) == 493) {
                    uintptr_t ret_addr = (uintptr_t)stack_word;
                    if (ret_addr < g_image_base || ret_addr >= g_image_end)
                        ret_addr = g_image_base + UINT64_C(0x2E8618);
                    g_single_step_after_bp.address = ret_addr;
                    install_breakpoint(&g_single_step_after_bp,
                                       g_single_step_after_bp.address);
                    fprintf(stderr, "[LOOP_TRACE_ARM] ret=0x%016" PRIXPTR
                                    " path=%s limit=%" PRIu64 "\n",
                            (uintptr_t)g_single_step_after_bp.address,
                            g_loop_trace_path, g_loop_trace_limit);
                }
            }
            const char* arm = getenv("LWK_ARM_MMPA_BP");
            if (arm && *arm && !g_single_step_after_bp.installed &&
                (uintptr_t)info->si_addr ==
                    g_nt_kernel_guest_base + UINT64_C(0x219460)) {
                g_single_step_after_bp.address = g_image_base + UINT64_C(0x2E8618);
                install_breakpoint(&g_single_step_after_bp,
                                   g_single_step_after_bp.address);
                fprintf(stderr, "[MMPA_BP_ARM] ret=0x%016" PRIXPTR "\n",
                        (uintptr_t)g_single_step_after_bp.address);
            }
            const char* ret_trace = getenv("LWK_API_RET_TRACE");
            if (ret_trace && *ret_trace && (uintptr_t)info->si_addr ==
                    g_nt_kernel_guest_base + UINT64_C(0x219460))
                fprintf(stderr, "[API_RET_TRACE] guest_va=0x%lX prev_ret=0x%016" PRIX64 "\n",
                        (unsigned long)(uintptr_t)info->si_addr,
                        g_last_binding_rax);
        }
        const char* target_kind = "stub";
        if (!host_target) {
            host_target = lwk_address_space_translate_exec(
                (uintptr_t)info->si_addr, 1);
            target_kind = "image";
            if (host_target) lwk_address_space_record_code_dispatch(1);
        }
        if (host_target) {
            if (g_late_bp_after_free_rip && !g_late_bp_after_free_armed &&
                (uintptr_t)host_target == (uintptr_t)&ExFreePoolWithTag &&
                (uint64_t)regs[REG_RCX] == g_late_bp_after_free_rcx) {
                g_late_bp_after_free_armed = 1;
                g_single_step_after_bp.address = g_late_bp_after_free_rip;
                install_breakpoint(&g_single_step_after_bp,
                                   g_late_bp_after_free_rip);
                fprintf(stderr,
                        "[LATE_SWBP_ARMED] after_free=0x%016" PRIX64
                        " rip=0x%016" PRIXPTR "\n",
                        g_late_bp_after_free_rcx, g_late_bp_after_free_rip);
            }
#ifndef _WIN32
            if ((uintptr_t)host_target == (uintptr_t)&DbgPrompt) {
                LWK_GUEST_EXCEPTION exc = {
                    LWK_EXCEPTION_BREAKPOINT, (uint64_t)(uintptr_t)info->si_addr,
                    0, 0, 0, 0
                };
                LWK_AMD64_CONTEXT before, after;
                uint64_t est = 0;
                if (lwk_amd64_context_from_ucontext(ctx, &before) == 0) {
                    before.rip = (uint64_t)(uintptr_t)info->si_addr;
                    before.rflags &= ~(UINT64_C(0x100) | UINT64_C(0x10000));
                    LWK_EXCEPTION_DISPATCH_RESULT dr =
                        lwk_exception_dispatch(&exc, &before, &after, &est);
                    fprintf(stderr,
                            "[DBGPROMPT_EXCEPTION] guest_va=0x%016" PRIXPTR
                            " dispatch=%d est=0x%016" PRIX64
                            " after_rip=0x%016" PRIX64 " after_rsp=0x%016" PRIX64 "\n",
                            (uintptr_t)info->si_addr, dr, est, after.rip, after.rsp);
                    fprintf(stderr,
                            "[DBGPROMPT_CTX] before_rip=0x%016" PRIX64
                            " before_rsp=0x%016" PRIX64
                            " after_rax=0x%016" PRIX64 " after_rbx=0x%016" PRIX64
                            " after_rcx=0x%016" PRIX64 " after_rdx=0x%016" PRIX64
                            " after_rsi=0x%016" PRIX64 " after_rdi=0x%016" PRIX64
                            " after_rbp=0x%016" PRIX64 " after_r8=0x%016" PRIX64
                            " after_r9=0x%016" PRIX64 " after_r10=0x%016" PRIX64
                            " after_r11=0x%016" PRIX64 " after_r12=0x%016" PRIX64
                            " after_r13=0x%016" PRIX64 " after_r14=0x%016" PRIX64
                            " after_r15=0x%016" PRIX64 " after_rflags=0x%016" PRIX64 "\n",
                            before.rip, before.rsp,
                            after.rax, after.rbx, after.rcx, after.rdx,
                            after.rsi, after.rdi, after.rbp, after.r8,
                            after.r9, after.r10, after.r11, after.r12,
                            after.r13, after.r14, after.r15, after.rflags);
                    if (dr == LWK_EXCEPTION_DISPATCH_CONTINUE_EXECUTION) {
                        const char* dbg_rax_env = getenv("LWK_DBGPROMPT_RAX");
                        if (dbg_rax_env && *dbg_rax_env) {
                            after.rax = strtoull(dbg_rax_env, NULL, 0);
                            fprintf(stderr, "[DBGPROMPT_RAX_OVERRIDE] value=0x%016" PRIX64 "\n", after.rax);
                        }
                        if (getenv("LWK_DBGPROMPT_FIX_SLOTS")) {
                            uintptr_t base = (uintptr_t)after.rsp;
                            uint64_t one = 1;
                            memcpy((void*)(base + 0x1f8), &one, 8);
                            memcpy((void*)(base + 0x2c8), &one, 8);
                            memcpy((void*)(base + 0x3b0), &one, 8);
                            fprintf(stderr, "[DBGPROMPT_SLOTS_FIXED] rsp=0x%016" PRIXPTR "\n", base);
                        }
                        lwk_amd64_context_to_ucontext(&after, ctx);
                        if (!g_single_step_disabled && g_trace_active && !g_trace_done) {
                            ctx->uc_mcontext.gregs[REG_EFL] |= (greg_t)0x100;
                            tracer_claim_tf();
                        }
                        g_segv_handler_active = 0;
                        return;
                    }
                }
            }
#endif
            ++g_guest_api_dispatch_count;
            if (g_cpuid_deferred_after_stub > 0 &&
                g_guest_api_dispatch_count >=
                    (unsigned long)g_cpuid_deferred_after_stub &&
                !g_cpuid_traps_installed) {
                fprintf(stderr,
                        "[CPUID_TRAP_DEFERRED] dispatch=%lu\n",
                        g_guest_api_dispatch_count);
                install_cpuid_ud2_patches();
            }
            if ((uintptr_t)host_target == (uintptr_t)RtlPcToFileHeader)
                fprintf(stderr,
                        "[GUEST_API_ABI] guest_rip=0x%016" PRIXPTR
                        " host_target=%p rsp=0x%016" PRIX64
                        " hint=MS_ABI_ENTRY\n",
                        (uintptr_t)info->si_addr, host_target, rsp);
            fprintf(stderr,
                    "[GUEST_API_DISPATCH_REGS] guest_rip=0x%016" PRIXPTR
                    " host_target=%p rax=0x%016" PRIX64
                    " rcx=0x%016" PRIX64 " rdx=0x%016" PRIX64
                    " r8=0x%016" PRIX64 " r9=0x%016" PRIX64
                    " rsp=0x%016" PRIX64 " stack0=0x%016" PRIX64 "\n",
                    (uintptr_t)info->si_addr, host_target,
                    (uint64_t)regs[REG_RAX], (uint64_t)regs[REG_RCX],
                    (uint64_t)regs[REG_RDX], (uint64_t)regs[REG_R8],
                    (uint64_t)regs[REG_R9], rsp, stack_word);
            fprintf(stderr, "[GUEST_API_EXEC] kind=%s guest_va=0x%lX host_target=%p\n",
                    target_kind, (unsigned long)(uintptr_t)info->si_addr, host_target);
            if (host_binding && g_stub_stack_trace)
                stub_stack_capture((uint64_t)(uintptr_t)info->si_addr, rsp);
            int host_binding_tf_before =
                (ctx->uc_mcontext.gregs[REG_EFL] & (greg_t)0x100) != 0;
            int host_binding_uses_stack = 0;
            if (host_binding && stack_word &&
                g_host_binding_depth < HOST_BINDING_MAX_DEPTH &&
                g_guest_stack.registered &&
                rsp >= g_guest_stack.guest_base &&
                rsp + 8 <= g_guest_stack.guest_base + g_guest_stack.size) {
                unsigned depth = g_host_binding_depth;
                HOST_BINDING_FRAME* frame = &g_host_binding_frames[depth];
                uint8_t* seg = g_host_binding_stacks[depth];
                uint64_t seg_end = (uint64_t)(uintptr_t)(seg + HOST_BINDING_STACK_SIZE);
                uintptr_t host_rsp = (uintptr_t)(seg_end - HOST_BINDING_ARG_WINDOW - 8);
                uint64_t stack_end = g_guest_stack.guest_base + g_guest_stack.size;
                size_t copy_len = HOST_BINDING_ARG_WINDOW;
                if ((uint64_t)rsp + 8 + copy_len > stack_end)
                    copy_len = (size_t)(stack_end - ((uint64_t)rsp + 8));
                memset((void*)(host_rsp + 8), 0, HOST_BINDING_ARG_WINDOW);
                if (copy_len)
                    memcpy((void*)(host_rsp + 8),
                           (const void*)(uintptr_t)(rsp + 8), copy_len);
                *(uint64_t*)host_rsp =
                    (uint64_t)(uintptr_t)&lwk_host_binding_return_trampoline;
                frame->guest_rsp_post = (uint64_t)(rsp + 8);
                frame->rflags = (uint64_t)((uint64_t)regs[REG_EFL] &
                                           ~UINT64_C(0x100));
                frame->rcx = (uint64_t)regs[REG_RCX];
                frame->rdx = (uint64_t)regs[REG_RDX];
                frame->r8 = (uint64_t)regs[REG_R8];
                frame->r9 = (uint64_t)regs[REG_R9];
                frame->r10 = (uint64_t)regs[REG_R10];
                frame->r11 = (uint64_t)regs[REG_R11];
                frame->prev = (uint64_t)(uintptr_t)g_host_binding_top;
                if (lwk_tsc_scope_enter(LWK_TSC_DOMAIN_HOST,
                                        &frame->tsc_scope) < 0) {
                    static const char message[] =
                        "[RDTSC_HOST_SCOPE] failed to suspend guest TSC trap\n";
                    ssize_t ignored = write(STDERR_FILENO, message,
                                            sizeof(message) - 1);
                    (void)ignored;
                    _exit(127);
                }
                g_host_binding_top = frame;
                g_host_binding_depth = depth + 1;
                ctx->uc_mcontext.gregs[REG_RSP] = (greg_t)host_rsp;
                host_binding_uses_stack = 1;
                g_import_redirect.active = 0;
                ++g_host_binding_trampoline_uses;
                if (g_host_binding_trampoline_uses <= 4)
                    fprintf(stderr, "[HOST_BINDING_TRAMPOLINE] guest_va=0x%lX"
                                    " ret=0x%llx depth=%u host_rsp=0x%llx\n",
                            (unsigned long)(uintptr_t)info->si_addr,
                            (unsigned long long)stack_word,
                            g_host_binding_depth,
                            (unsigned long long)host_rsp);
            } else if (host_binding) {
                g_import_redirect.active = 1;
                g_import_redirect.return_address = (uintptr_t)stack_word;
                g_import_redirect.rcx = regs[REG_RCX];
                g_import_redirect.rdx = regs[REG_RDX];
                g_import_redirect.r8 = regs[REG_R8];
                g_import_redirect.r9 = regs[REG_R9];
                g_import_redirect.r10 = regs[REG_R10];
                g_import_redirect.r11 = regs[REG_R11];
            }
            (void)host_binding_uses_stack;
            if (host_binding && !host_binding_uses_stack &&
                g_rdtsc_pin_enabled && g_single_step_disabled) {
                static const char message[] =
                    "[RDTSC_HOST_SCOPE] pinned host binding has no return trampoline\n";
                ssize_t ignored = write(STDERR_FILENO, message,
                                        sizeof(message) - 1);
                (void)ignored;
                _exit(127);
            }
            if (host_binding) {
                g_last_binding_guest_va =
                    (uint64_t)(uintptr_t)info->si_addr;
                g_last_binding_rax = 0;
                g_last_binding_rax_reported = 0;
            }
            ctx->uc_mcontext.gregs[REG_RIP] = (greg_t)(uintptr_t)host_target;
            if (host_binding) {
                /* Host bindings must run atomically with respect to the guest
                 * single-step tracer; otherwise TF traps inside libc. */
                int tf_before = host_binding_tf_before;
                ctx->uc_mcontext.gregs[REG_EFL] &= ~((greg_t)0x100);
                fprintf(stderr,
                        "[GUEST_API_TRACE_MODE] guest_va=0x%016" PRIXPTR
                        " host_target=%p domain=HOST tf=OFF"
                        " hint=HOST_BINDING_ATOMIC\n",
                        (uintptr_t)info->si_addr, host_target);
                /* Mandatory completeness re-arm.  The host binding clears TF so
                 * the stub and its libc calls do not trap per instruction; TF
                 * must be restored on the guest return, otherwise the guest runs
                 * untraced until an incidental trigger and the RKTRACE gets
                 * silent holes of thousands of instructions.  Restore TF only
                 * when it was actually set before the binding (guest- or
                 * tracer-visible) and the pushed return address is a real guest
                 * address. */
                if (stack_word &&
                    lwk_tf_rearm_after_host_binding(
                        tf_before,
                        lwk_address_space_lookup_guest((uintptr_t)stack_word) != NULL,
                        g_trace_allow_return_fd >= 0,
                        bp_slot_free()) == 1) {
                    if (!g_trace_allow_return_action_installed) {
                        struct sigaction sret;
                        memset(&sret, 0, sizeof(sret));
                        sret.sa_sigaction = trace_allow_return_handler;
                        sret.sa_flags = SA_SIGINFO | SA_RESTART;
                        sigemptyset(&sret.sa_mask);
                        if (sigaction(TRACE_ALLOW_RETURN_SIGNAL, &sret, NULL) == 0)
                            g_trace_allow_return_action_installed = 1;
                    }
                    if (g_trace_allow_return_action_installed) {
                        int rfd = open_allow_return_hwbp((uintptr_t)stack_word,
                                                         (pid_t)syscall(SYS_gettid));
                        if (rfd >= 0) {
                            (void)bp_slot_acquire("allow_step_over", 0);
                            g_trace_allow_return_fd = rfd;
                            g_trace_allow_return_addr = (uintptr_t)stack_word;
                            g_trace_allow_stepping_over = 1;
                            fprintf(stderr,
                                    "[GUEST_API_REARM] return=0x%016" PRIX64
                                    " hwbp=on\n", (uint64_t)stack_word);
                        }
                    }
                }
            } else if (!g_single_step_disabled && g_trace_active && !g_trace_done) {
                ctx->uc_mcontext.gregs[REG_EFL] |= (greg_t)0x100;
                tracer_claim_tf();
                fprintf(stderr,
                        "[GUEST_API_TRACE_MODE] guest_va=0x%016" PRIXPTR
                        " host_target=%p domain=GUEST tf=ON"
                        " hint=GUEST_SINGLE_STEP\n",
                        (uintptr_t)info->si_addr, host_target);
            }
            fprintf(stderr,
                    "[GUEST_API_DISPATCH_AFTER] rip=0x%016" PRIX64
                    " rax=0x%016" PRIX64 " rcx=0x%016" PRIX64
                    " rdx=0x%016" PRIX64 " rsp=0x%016" PRIX64 "\n",
                    (uint64_t)regs[REG_RIP], (uint64_t)regs[REG_RAX],
                    (uint64_t)regs[REG_RCX], (uint64_t)regs[REG_RDX],
                    (uint64_t)regs[REG_RSP]);
            g_segv_handler_active = 0;
            return;
        }
        fprintf(stderr, "[GUEST_API_UNMAPPED] guest_va=0x%lX\n",
                (unsigned long)(uintptr_t)info->si_addr);
    }
    if (info && ctx) {
        uintptr_t fault_rip = (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP];
        uintptr_t fault_ea = (uintptr_t)info->si_addr;
        guest_access_t fault_access = (trapno == 14 &&
            (ctx->uc_mcontext.gregs[REG_ERR] & 0x2))
            ? GUEST_ACCESS_WRITE : GUEST_ACCESS_READ;
        guest_ptr_result_t mapping = runtime_guest_to_host(
            fault_ea, 0, fault_access);
        int fault_tx = fault_tx_begin(fault_rip);
        if (fault_tx) {
            fprintf(stderr,
                    "[FAULT_TX_ENTER] rip=0x%016" PRIXPTR
                    " fault_ea=0x%016" PRIXPTR " access=%s"
                    " r8_arch_ea=0x%016" PRIX64
                    " rax=0x%016" PRIX64 " rcx=0x%016" PRIX64
                    " r8=0x%016" PRIX64 " rsp=0x%016" PRIX64
                    " eflags=0x%016" PRIX64 " err=0x%llX\n",
                    fault_rip, fault_ea,
                    fault_access == GUEST_ACCESS_WRITE ? "WRITE" : "READ",
                    (uint64_t)ctx->uc_mcontext.gregs[REG_R8] + 0x10,
                    (uint64_t)ctx->uc_mcontext.gregs[REG_RAX],
                    (uint64_t)ctx->uc_mcontext.gregs[REG_RCX],
                    (uint64_t)ctx->uc_mcontext.gregs[REG_R8],
                    (uint64_t)ctx->uc_mcontext.gregs[REG_RSP],
                    (uint64_t)ctx->uc_mcontext.gregs[REG_EFL],
                    (unsigned long long)ctx->uc_mcontext.gregs[REG_ERR]);
            fault_tx_dump_code();
            fault_tx_log_mapping("FAULT_TX_CAS_EA",
                                 g_nt_kernel_guest_base +
                                     g_nt_gs_lock_field_rva + 0x18,
                                 4, GUEST_ACCESS_READ);
            fault_tx_log_mapping("FAULT_TX_RAX68", (uint64_t)ctx->uc_mcontext.gregs[REG_RAX] + 0x68,
                                 8, GUEST_ACCESS_READ);
            fault_tx_log_mapping("FAULT_TX_R8_10", (uint64_t)ctx->uc_mcontext.gregs[REG_R8] + 0x10,
                                 8, GUEST_ACCESS_READ);
        }
        uint8_t bytes[16] = {0};
        memcpy(bytes, (const void*)fault_rip, sizeof(bytes));
        if (lwk_diagnostic_trace_enabled() && !g_trace_events_stopped) {
            fprintf(stderr,
                    "[GUEST_MEMORY_FAULT] rip=0x%016" PRIXPTR
                    " fault_ea=0x%016" PRIXPTR " bytes=",
                    fault_rip, fault_ea);
            for (unsigned i = 0; i < sizeof(bytes); ++i)
                fprintf(stderr, "%02X%s", bytes[i], i + 1 == sizeof(bytes) ? "" : " ");
            fprintf(stderr, " access=%s region=%s host_ea=%p\n",
                    fault_access == GUEST_ACCESS_WRITE ? "WRITE" : "READ",
                    mapping.region_name ? mapping.region_name : "UNKNOWN",
                    mapping.host_ptr);
        }
        if (lwk_diagnostic_trace_enabled()) fprintf(stderr,
                "[GUEST_MEMORY_FAULT_REGS] rax=0x%016" PRIX64
                " rcx=0x%016" PRIX64 " rdx=0x%016" PRIX64
                " r8=0x%016" PRIX64 " r9=0x%016" PRIX64
                " rsp=0x%016" PRIX64 " err=0x%llX\n",
                (uint64_t)ctx->uc_mcontext.gregs[REG_RAX],
                (uint64_t)ctx->uc_mcontext.gregs[REG_RCX],
                (uint64_t)ctx->uc_mcontext.gregs[REG_RDX],
                (uint64_t)ctx->uc_mcontext.gregs[REG_R8],
                (uint64_t)ctx->uc_mcontext.gregs[REG_R9],
                (uint64_t)ctx->uc_mcontext.gregs[REG_RSP],
                (unsigned long long)ctx->uc_mcontext.gregs[REG_ERR]);
        if (mapping.host_ptr) {
            uint64_t value = 0;
            memcpy(&value, mapping.host_ptr, sizeof(value));
            if (lwk_diagnostic_trace_enabled()) fprintf(stderr, "[GUEST_MEMORY_VALUE] guest_ea=0x%016" PRIXPTR
                            " host_ea=%p value=0x%016" PRIX64 "\n",
                    fault_ea, mapping.host_ptr, value);
        }
        {
            const char* ep_base_env = getenv("LWK_TRACE_EPROCESS_BASE");
            const char* ep_base2_env = getenv("LWK_TRACE_EPROCESS_BASE2");
            const char* ep_envs[2] = { ep_base_env, ep_base2_env };
            const char* ep_tags[2] = { "EPROCESS_ACCESS", "EPROCESS_ACCESS2" };
            for (int ei = 0; ei < 2; ++ei) {
                if (!ep_envs[ei] || !*ep_envs[ei]) continue;
                uint64_t ep_base = strtoull(ep_envs[ei], NULL, 0);
                uint64_t ep_value = 0;
                if (mapping.host_ptr)
                    memcpy(&ep_value, mapping.host_ptr, sizeof(ep_value));
                if (fault_ea >= ep_base && fault_ea < ep_base + 0x4000u) {
                    fprintf(stderr,
                            "[%s] access=%s rip=0x%016" PRIXPTR
                            " ea=0x%016" PRIXPTR " off=0x%zx value=0x%016"
                            PRIX64 " bytes=",
                            ep_tags[ei],
                            fault_access == GUEST_ACCESS_WRITE ? "WRITE" : "READ",
                            fault_rip, fault_ea, (size_t)(fault_ea - ep_base),
                            ep_value);
                    for (unsigned i = 0; i < sizeof(bytes); ++i)
                        fprintf(stderr, "%02X", bytes[i]);
                    fprintf(stderr, "\n");
                }
            }
        }
        if (emulate_guest_memory_fault(info, ctx)) {
            uintptr_t resume_rip = (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP];
            /* Linux clears TF while delivering SIGSEGV. Re-arm single-step
             * so an emulated guest instruction remains visible to RKTRACE. */
            int guest_instruction =
                (fault_rip >= g_image_base && fault_rip < g_image_end) ||
                (g_host_image_base &&
                 fault_rip >= g_host_image_base &&
                 fault_rip < g_host_image_base + (g_image_end - g_image_base));
            if (!g_single_step_disabled && g_trace_active && guest_instruction) {
                ctx->uc_mcontext.gregs[REG_EFL] |= (greg_t)0x100;
                tracer_claim_tf();
            }
            if (g_trace_active && guest_instruction) {
                /* A faulted guest instruction has no hardware PRE event. Emit
                 * the resumed instruction here, suppressing the duplicate PRE
                 * when that continuation immediately faults again.
                 *
                 * The resumed instruction can itself be TF-sensitive: a CMP
                 * that faults on an unmapped kernel VA is followed by PUSHFQ
                 * in the target's own flags-save idiom, and resuming straight
                 * into it executes it natively with the tracer's TF set.  The
                 * PUSHFQ then materializes 0x346 (physical flags) instead of
                 * 0x246 into the guest stack, and the packer stores that image
                 * in its spilled VM state.  Route the resume through the same
                 * virtualization the trap path uses. */
                if (g_emulated_resume_rip == fault_rip)
                    g_emulated_resume_rip = 0;
                if (virtualize_resume_sensitive_instruction(ctx)) {
                    g_emulated_resume_rip =
                        (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP];
                } else {
                    GPR_SNAPSHOT resumed;
                    snapshot_regs(ctx->uc_mcontext.gregs, &resumed);
                    rktrace_emit_pre(&resumed);
                    g_emulated_resume_rip = resume_rip;
                    /* The next trap must attribute the retired instruction to
                     * this resume RIP; the learn-on-trap backstop
                     * (scrub_tracer_tf_from_native_pushfq) depends on it. */
                    g_prev_rip = resume_rip;
                }
            }
            if (lwk_diagnostic_trace_enabled()) fprintf(stderr,
                    "[GUEST_MEMORY_RESUME] rip_before=0x%016" PRIXPTR
                    " rip_after=0x%016" PRIXPTR " decoded_len=%" PRIuPTR
                    " action=EMULATED post_rax=0x%016" PRIX64
                    " post_rcx=0x%016" PRIX64 " post_rdx=0x%016" PRIX64 "\n",
                    fault_rip, resume_rip, resume_rip - fault_rip,
                    (uint64_t)ctx->uc_mcontext.gregs[REG_RAX],
                    (uint64_t)ctx->uc_mcontext.gregs[REG_RCX],
                    (uint64_t)ctx->uc_mcontext.gregs[REG_RDX]);
            if (fault_tx) {
                fprintf(stderr,
                        "[FAULT_TX_RETURN_TO_GUEST] rip_before=0x%016" PRIXPTR
                        " rip_after=0x%016" PRIXPTR " rax=0x%016" PRIX64
                        " rcx=0x%016" PRIX64 " r8=0x%016" PRIX64
                        " eflags=0x%016" PRIX64 "\n",
                        fault_rip, resume_rip,
                        (uint64_t)ctx->uc_mcontext.gregs[REG_RAX],
                        (uint64_t)ctx->uc_mcontext.gregs[REG_RCX],
                        (uint64_t)ctx->uc_mcontext.gregs[REG_R8],
                        (uint64_t)ctx->uc_mcontext.gregs[REG_EFL]);
            }
            {
                const char* spin_rva = getenv("LWK_SPIN_TRACE_RVA");
                if (spin_rva && *spin_rva && g_image_base &&
                    (uint64_t)(fault_rip - g_image_base) ==
                        strtoull(spin_rva, NULL, 0)) {
                    if (g_spin_trace_done && g_spin_trace_left > 0) {
                        fprintf(stderr,
                                "[SPIN_TRACE_REPEAT] rip=0x%016" PRIXPTR
                                " remaining=%d resume=0x%016" PRIXPTR "\n",
                                fault_rip, (int)g_spin_trace_left, resume_rip);
                        g_spin_trace_left = 0;
                        ctx->uc_mcontext.gregs[REG_EFL] &= ~(greg_t)0x100;
                    } else if (!g_spin_trace_done) {
                        const char* steps = getenv("LWK_SPIN_TRACE_STEPS");
                        int n = (steps && *steps) ? atoi(steps) : 200;
                        if (n > 0) {
                            g_spin_trace_left = n;
                            g_spin_trace_done = 1;
                            g_spin_trace_origin = fault_rip;
                            ctx->uc_mcontext.gregs[REG_EFL] |= (greg_t)0x100;
                            fprintf(stderr,
                                    "[SPIN_TRACE_ARM] rip=0x%016" PRIXPTR
                                    " steps=%d resume=0x%016" PRIXPTR "\n",
                                    fault_rip, n, resume_rip);
                            if (getenv("LWK_SPIN_DUMP")) {
                                uint64_t obj_base =
                                    (uint64_t)ctx->uc_mcontext.gregs[REG_RAX] -
                                    0x68;
                                void* obj_host = lwk_address_space_translate_read(
                                    obj_base, 8);
                                fprintf(stderr,
                                        "[SPIN_OBJ] base=0x%016" PRIX64
                                        " host=%p\n",
                                        obj_base, obj_host);
                                fprintf(stderr,
                                        "[SPIN_REGS] rax=0x%016" PRIX64
                                        " rbx=0x%016" PRIX64
                                        " rcx=0x%016" PRIX64
                                        " rdx=0x%016" PRIX64
                                        " rsi=0x%016" PRIX64
                                        " rdi=0x%016" PRIX64
                                        " rbp=0x%016" PRIX64
                                        " rsp=0x%016" PRIX64
                                        " r8=0x%016" PRIX64
                                        " r9=0x%016" PRIX64
                                        " r10=0x%016" PRIX64
                                        " r11=0x%016" PRIX64
                                        " r12=0x%016" PRIX64
                                        " r13=0x%016" PRIX64
                                        " r14=0x%016" PRIX64
                                        " r15=0x%016" PRIX64
                                        " eflags=0x%016" PRIX64 "\n",
                                        (uint64_t)ctx->uc_mcontext.gregs[REG_RAX],
                                        (uint64_t)ctx->uc_mcontext.gregs[REG_RBX],
                                        (uint64_t)ctx->uc_mcontext.gregs[REG_RCX],
                                        (uint64_t)ctx->uc_mcontext.gregs[REG_RDX],
                                        (uint64_t)ctx->uc_mcontext.gregs[REG_RSI],
                                        (uint64_t)ctx->uc_mcontext.gregs[REG_RDI],
                                        (uint64_t)ctx->uc_mcontext.gregs[REG_RBP],
                                        (uint64_t)ctx->uc_mcontext.gregs[REG_RSP],
                                        (uint64_t)ctx->uc_mcontext.gregs[REG_R8],
                                        (uint64_t)ctx->uc_mcontext.gregs[REG_R9],
                                        (uint64_t)ctx->uc_mcontext.gregs[REG_R10],
                                        (uint64_t)ctx->uc_mcontext.gregs[REG_R11],
                                        (uint64_t)ctx->uc_mcontext.gregs[REG_R12],
                                        (uint64_t)ctx->uc_mcontext.gregs[REG_R13],
                                        (uint64_t)ctx->uc_mcontext.gregs[REG_R14],
                                        (uint64_t)ctx->uc_mcontext.gregs[REG_R15],
                                        (uint64_t)ctx->uc_mcontext.gregs[REG_EFL]);
                                {
                                    uint64_t sp =
                                        (uint64_t)ctx->uc_mcontext.gregs[REG_RSP];
                                    for (unsigned off = 0; off <= 0x240; off += 8) {
                                        void* h = lwk_address_space_translate_read(
                                            sp + off, 8);
                                        uint64_t v = 0;
                                        if (h) memcpy(&v, h, 8);
                                        fprintf(stderr,
                                                "[SPIN_STACK_Q] rsp+0x%03X = "
                                                "0x%016" PRIX64 "%s\n",
                                                off, v, h ? "" : " (unmapped)");
                                    }
                                    for (unsigned off = 0x500; off <= 0x900; off += 8) {
                                        void* h = lwk_address_space_translate_read(
                                            sp + off, 8);
                                        uint64_t v = 0;
                                        if (h) memcpy(&v, h, 8);
                                        if (h && (v || off >= 0x800))
                                            fprintf(stderr,
                                                    "[SPIN_STACK_Q] rsp+0x%03X = "
                                                    "0x%016" PRIX64 "%s\n",
                                                    off, v, h ? "" : " (unmapped)");
                                    }
                                }
                                {
                                    uint64_t buf = 0;
                                    void* bh = lwk_address_space_translate_read(
                                        obj_base, 8);
                                    if (bh) memcpy(&buf, bh, 8);
                                    fprintf(stderr,
                                            "[SPIN_BUF] base=0x%016" PRIX64 "\n",
                                            buf);
                                    for (unsigned off = 0; off < 0x200; off += 8) {
                                        void* h = lwk_address_space_translate_read(
                                            buf + off, 8);
                                        uint64_t v = 0;
                                        if (h) memcpy(&v, h, 8);
                                        fprintf(stderr,
                                                "[SPIN_BUF_Q] +0x%03X = 0x%016"
                                                PRIX64 "%s\n",
                                                off, v, h ? "" : " (unmapped)");
                                    }
                                }
                                for (unsigned off = 0; off < 0x150; off += 8) {
                                    void* h = lwk_address_space_translate_read(
                                        obj_base + off, 8);
                                    uint64_t v = 0;
                                    if (h) memcpy(&v, h, 8);
                                    fprintf(stderr,
                                            "[SPIN_OBJ_Q] +0x%03X = 0x%016"
                                            PRIX64 "%s\n",
                                            off, v, h ? "" : " (unmapped)");
                                }
                                uint64_t rsp_now =
                                    (uint64_t)ctx->uc_mcontext.gregs[REG_RSP];
                                fprintf(stderr,
                                        "[SPIN_STACK] rsp=0x%016" PRIX64 "\n",
                                        rsp_now);
                                for (unsigned off = 0; off < 0x1200; off += 8) {
                                    void* h = lwk_address_space_translate_read(
                                        rsp_now + off, 8);
                                    uint64_t v = 0;
                                    if (h) memcpy(&v, h, 8);
                                    if (h && g_image_base && v >= g_image_base &&
                                        v < g_image_end) {
                                        fprintf(stderr,
                                                "[SPIN_SRVA] off=0x%04X "
                                                "val=0x%016" PRIX64
                                                " rva=0x%08" PRIX64 "\n",
                                                off, v, v - g_image_base);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            {
                const char* sched_rva = getenv("LWK_SCHEDULE_ON_FAULT_RVA");
                if (sched_rva && *sched_rva && g_image_base && guest_instruction &&
                    (uint64_t)(fault_rip - g_image_base) ==
                        strtoull(sched_rva, NULL, 0) &&
                    !lwk_scheduler_in_guest_thread()) {
                    /* Run queued guest threads from a nested signal-safe
                     * context: give nested faults their own altstack and clear
                     * the reentrancy guard so a worker guest fault is emulated
                     * normally rather than aborting the outer handler. */
                    static unsigned char nested_altstack[1 << 20];
                    stack_t old_ss, new_ss;
                    memset(&new_ss, 0, sizeof(new_ss));
                    new_ss.ss_sp = nested_altstack;
                    new_ss.ss_size = sizeof(nested_altstack);
                    new_ss.ss_flags = 0;
                    int switched_altstack =
                        sigaltstack(&new_ss, &old_ss) == 0;
                    CRASH_RESULT saved_crash = g_crash;
                    g_segv_handler_active = 0;
                    lwk_scheduler_tick();
                    g_segv_handler_active = 1;
                    g_crash = saved_crash;
                    if (switched_altstack) {
                        stack_t discard;
                        (void)sigaltstack(&old_ss, &discard);
                    }
                }
            }
            g_fault_tx_active = 0;
            g_segv_handler_active = 0;
            return;
        }
        if (lwk_diagnostic_trace_enabled())
            fprintf(stderr, "[GUEST_MEMORY_RESUME] action=NOT_EMULATED\n");
        g_fault_tx_active = 0;
    }
    if (lwk_address_mode_is_strict() && info && ctx &&
        (uintptr_t)info->si_addr != (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP] &&
        lwk_address_space_lookup_guest((uint64_t)(uintptr_t)info->si_addr)) {
        ++g_unsupported_faults_seen;
        ++g_unsupported_faults_fail_closed;
        fprintf(stderr, "[STRICT_UNSUPPORTED_MEMORY_OP] rip=0x%016" PRIXPTR
                        " guest_ea=0x%016" PRIXPTR " action=FAIL_CLOSED\n",
                (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP],
                (uintptr_t)info->si_addr);
        g_crash.signal_number = signal_number;
        g_crash.fault_address = (uintptr_t)info->si_addr;
        g_crash.error_code = (uintptr_t)ctx->uc_mcontext.gregs[REG_ERR];
        snapshot_regs(ctx->uc_mcontext.gregs, &g_crash.regs);
        siglongjmp(g_crash_jump, 1);
    }
    if (redirect_guest_pointer_fault(info, ctx)) {
        if (fault_tx_trace_enabled() && ctx &&
            fault_tx_is_target_rip((uintptr_t)ctx->uc_mcontext.gregs[REG_RIP])) {
            fprintf(stderr,
                    "[FAULT_TX_RETURN_TO_GUEST] mode=POINTER_REDIRECT"
                    " rip=0x%016" PRIX64 " rax=0x%016" PRIX64
                    " rcx=0x%016" PRIX64 " r8=0x%016" PRIX64
                    " eflags=0x%016" PRIX64 "\n",
                    (uint64_t)ctx->uc_mcontext.gregs[REG_RIP],
                    (uint64_t)ctx->uc_mcontext.gregs[REG_RAX],
                    (uint64_t)ctx->uc_mcontext.gregs[REG_RCX],
                    (uint64_t)ctx->uc_mcontext.gregs[REG_R8],
                    (uint64_t)ctx->uc_mcontext.gregs[REG_EFL]);
        }
        g_fault_tx_active = 0;
        lwk_address_space_record_register_rewrite_fallback();
        g_segv_handler_active = 0;
        return;
    }

    g_crash.signal_number = signal_number;
    g_crash.fault_address = info ? (uintptr_t)info->si_addr : 0;
    if (ctx) {
        g_crash.error_code = (uintptr_t)ctx->uc_mcontext.gregs[REG_ERR];
        snapshot_regs(ctx->uc_mcontext.gregs, &g_crash.regs);
    }
    siglongjmp(g_crash_jump, 1);
}


void run_strict_unsupported_negative_test(void) {
#ifndef _WIN32
    if (!lwk_address_mode_is_strict()) return;

    pid_t child = fork();
    if (child < 0) return;
    if (child == 0) {
        const size_t page = 0x1000;
        const uint64_t code_guest = UINT64_C(0x180000000);
        const uint64_t data_guest = UINT64_C(0x181000000);
        int fd = (int)syscall(SYS_memfd_create, "lwk-negative-code", 1u);
        if (fd < 0 || ftruncate(fd, (off_t)page) != 0) _exit(2);
        uint8_t* host = mmap(NULL, page, PROT_READ | PROT_WRITE | PROT_EXEC,
                             MAP_SHARED, fd, 0);
        uint8_t* guest = mmap((void*)(uintptr_t)code_guest, page,
                              PROT_READ | PROT_WRITE | PROT_EXEC,
                              MAP_SHARED | MAP_FIXED_NOREPLACE, fd, 0);
        close(fd);
        uint8_t* data = mmap(NULL, page, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (host == MAP_FAILED || guest == MAP_FAILED || data == MAP_FAILED)
            _exit(2);

        /* mov rax,data_guest; xchg [rax],rcx; ret. XCHG memory is unsupported. */
        uint8_t code[32] = {0x48, 0xB8};
        memcpy(code + 2, &data_guest, sizeof(data_guest));
        code[10] = 0x48; code[11] = 0x87; code[12] = 0x08; code[13] = 0xC3;
        memcpy(host, code, 14);
        if (lwk_address_space_register(code_guest, host, page,
                                       LWK_REGION_PERM_READ | LWK_REGION_PERM_EXEC,
                                       LWK_REGION_IMAGE_CODE, 0, NULL) != 0 ||
            lwk_address_space_register(data_guest, data, page,
                                       LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
                                       LWK_REGION_OBJECT, 0, NULL) != 0)
            _exit(2);

        g_trace_active = 0;
        if (sigsetjmp(g_crash_jump, 1) == 0) {
            ((void (*)(void))(uintptr_t)code_guest)();
            _exit(1); /* unsupported operation unexpectedly completed */
        }
        _exit(0); /* strict handler failed closed */
    }

    int status = 0;
    if (waitpid(child, &status, 0) == child && WIFEXITED(status) &&
        WEXITSTATUS(status) == 0) {
        g_strict_negative_test_pass = 1;
    }
    fprintf(stderr, "[STRICT_NEGATIVE_UNSUPPORTED] pass=%d\n",
            g_strict_negative_test_pass);
#endif
}


int install_signal_handlers(struct sigaction* old_segv,
                                   struct sigaction* old_trap) {
    if (lwk_host_signal_stack_install(&g_host_signal_stack) != 0) return -1;

    struct sigaction segv;
    memset(&segv, 0, sizeof(segv));
    segv.sa_sigaction = segv_handler;
    segv.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTART;
    sigemptyset(&segv.sa_mask);
    if (sigaction(SIGSEGV, &segv, old_segv) != 0) return -1;
    /* Stack interventions can deliberately poison a pointer; classify the
     * resulting bus fault through the same controlled crash path. */
    sigaction(SIGBUS, &segv, NULL);

    struct sigaction trap;
    memset(&trap, 0, sizeof(trap));
    trap.sa_sigaction = trap_handler;
    trap.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTART;
    sigemptyset(&trap.sa_mask);
    if (sigaction(SIGTRAP, &trap, old_trap) != 0) {
        sigaction(SIGSEGV, old_segv, NULL);
        (void)lwk_host_signal_stack_uninstall(&g_host_signal_stack);
        return -1;
    }
    struct sigaction trace_ignore_signal;
    memset(&trace_ignore_signal, 0, sizeof(trace_ignore_signal));
    trace_ignore_signal.sa_sigaction = trace_ignore_async_handler;
    trace_ignore_signal.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTART;
    sigemptyset(&trace_ignore_signal.sa_mask);
    if (sigaction(SIGRTMIN + 6, &trace_ignore_signal, NULL) != 0) {
        sigaction(SIGTRAP, old_trap, NULL);
        sigaction(SIGSEGV, old_segv, NULL);
        (void)lwk_host_signal_stack_uninstall(&g_host_signal_stack);
        return -1;
    }
    struct sigaction tf_slot_signal;
    memset(&tf_slot_signal, 0, sizeof(tf_slot_signal));
    tf_slot_signal.sa_sigaction = tf_slot_hwbp_handler;
    tf_slot_signal.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTART;
    sigemptyset(&tf_slot_signal.sa_mask);
    if (sigaction(SIGRTMIN + 7, &tf_slot_signal, NULL) != 0) {
        sigaction(SIGTRAP, old_trap, NULL);
        sigaction(SIGSEGV, old_segv, NULL);
        (void)lwk_host_signal_stack_uninstall(&g_host_signal_stack);
        return -1;
    }
    struct sigaction hwwrite_signal;
    memset(&hwwrite_signal, 0, sizeof(hwwrite_signal));
    hwwrite_signal.sa_sigaction = hwwrite_hwbp_handler;
    hwwrite_signal.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTART;
    sigemptyset(&hwwrite_signal.sa_mask);
    if (sigaction(HWWRITE_SIGNAL, &hwwrite_signal, NULL) != 0) {
        sigaction(SIGTRAP, old_trap, NULL);
        sigaction(SIGSEGV, old_segv, NULL);
        (void)lwk_host_signal_stack_uninstall(&g_host_signal_stack);
        return -1;
    }
    struct sigaction anchor_signal;
    memset(&anchor_signal, 0, sizeof(anchor_signal));
    anchor_signal.sa_sigaction = anchor_hwbp_handler;
    anchor_signal.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTART;
    sigemptyset(&anchor_signal.sa_mask);
    if (sigaction(HWWRITE_ANCHOR_SIGNAL, &anchor_signal, NULL) != 0) {
        fprintf(stderr, "[HWWRITE_ANCHOR] sigaction failed errno=%d\n", errno);
    }
    struct sigaction consumer_signal;
    memset(&consumer_signal, 0, sizeof(consumer_signal));
    consumer_signal.sa_sigaction = consumer_hwbp_handler;
    consumer_signal.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTART;
    sigemptyset(&consumer_signal.sa_mask);
    if (sigaction(HWWRITE_CONSUMER_SIGNAL, &consumer_signal, NULL) != 0) {
        fprintf(stderr, "[HWWRITE_CONSUMER] sigaction failed errno=%d\n", errno);
    }
    fprintf(stderr, "[SIGNAL_STACK_CONFIG] base=0x%016" PRIXPTR
                    " end=0x%016" PRIXPTR " size=0x%X guard=0x%zX\n",
            (uintptr_t)g_host_signal_stack.base,
            (uintptr_t)g_host_signal_stack.base + g_host_signal_stack.size,
            (unsigned)g_host_signal_stack.size,
            (size_t)((g_host_signal_stack.mapping_size -
                      g_host_signal_stack.size) / 2));
    return 0;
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

#endif /* !_WIN32 */
