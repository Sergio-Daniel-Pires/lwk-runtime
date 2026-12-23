#include "runtime/lwk_runtime_internal.h"

#ifndef _WIN32

/* Opt-in Runtime Kernel Trace V1. Records are written with write(2) from the
 * trap path, so tracing does not depend on stdio or heap allocation. */
int g_rktrace_fd = -1;
uint64_t g_rktrace_sequence = 0;

/* LWK_RKTRACE_RAW_BIN: a bare uint64 RVA stream (8 bytes per traced driver
 * instruction) for whole-run sequence comparisons.  It replaces the RKTRACE V2
 * record stream when set: the compare only needs the RVA order, and the file is
 * ~5x smaller and cheap to append (one buffered write per 131k steps). */
int g_rktrace_raw_fd = -1;
uint64_t g_rktrace_raw_buf[RKTRACE_RAW_BUF_QWORDS];
size_t g_rktrace_raw_len = 0;
uint64_t g_rktrace_raw_steps = 0;
int g_rktrace_v2 = 1;
uint8_t g_rktrace_block[256 * 1024];
size_t g_rktrace_block_used = 0;
uint32_t g_rktrace_block_records = 0;
uint64_t g_rktrace_block_first_sequence = 0;
GPR_SNAPSHOT g_rktrace_previous;
int g_rktrace_previous_valid = 0;



_Static_assert(sizeof(RKTRACE_HEADER_V1) == 76, "RKTR header layout changed");
_Static_assert(sizeof(RKTRACE_RECORD_V1) == 188, "RKTR record layout changed");


_Static_assert(sizeof(RKTRACE_HEADER_V2) == 84, "RKTR V2 header layout changed");

int rktrace_write_all(const void* data, size_t size);
void rktrace_close(void);
void rktrace_observe_frame14(const GPR_SNAPSHOT* regs);

int virtualize_pushfq(greg_t* raw, const GPR_SNAPSHOT* current) {
    if (current && g_image_base &&
        current->rip == g_image_base + (uintptr_t)UINT64_C(0x2CD1A6F)) {
        const uint8_t* o = (const uint8_t*)(uintptr_t)current->rip;
        fprintf(stderr, "[PUSHFQ_CALL] rip=0x%016" PRIX64
                " raw=%p init=%d hide=%s op=0x%02x%02x\n",
                (uint64_t)current->rip, (void*)raw,
                g_debug_flags_initialized,
                getenv("LWK_TRACE_HIDE_TF_PUSHFQ")
                    ? getenv("LWK_TRACE_HIDE_TF_PUSHFQ") : "(null)",
                o[0], o[1]);
    }
    if (!raw || !current || !g_debug_flags_initialized) return 0;
    /* Latched: this path runs on every single-step resume. */
    static int hide_tf_disabled = -1;
    if (hide_tf_disabled < 0) {
        const char* hide_tf = getenv("LWK_TRACE_HIDE_TF_PUSHFQ");
        hide_tf_disabled = hide_tf && strcmp(hide_tf, "0") == 0;
    }
    if (hide_tf_disabled) return 0;
    const uint8_t* op = NULL;
    if (g_image_base && current->rip >= g_image_base &&
        current->rip < g_image_end)
        op = (const uint8_t*)(uintptr_t)current->rip;
    else if (g_host_image_base && current->rip >= g_host_image_base &&
             current->rip < g_host_image_base +
                              (g_image_end - g_image_base))
        op = lwk_address_space_translate_read(current->rip, 2);
    if (!op) return 0;
    unsigned width = 0;
    if (op[0] == 0x9C) width = 8;
    else if (op[0] == 0x66 && op[1] == 0x9C) width = 2;
    else return 0;

    uintptr_t new_rsp = (uintptr_t)raw[REG_RSP] - width;
    uint64_t flags = lwk_debug_flags_guest_visible(&g_debug_flags);
    /* PUSHFQ's architectural image never exposes RF or VM.  Keep the
     * tracer-owned TF out by sourcing the image from guest_visible_rflags. */
    flags &= ~(X86_EFLAGS_RF | X86_EFLAGS_VM);
    if (getenv("LWK_PUSHFQ_EMU_TRACE")) {
        uint64_t phys = (uint64_t)current->rflags;
        uint64_t mask = g_debug_flags.tracer_forced_mask;
        fprintf(stderr,
                "[PUSHFQ_EMU] rip=0x%016" PRIX64 " phys=0x%016" PRIX64
                " guest=0x%016" PRIX64 " tracer_mask=0x%016" PRIX64
                " native_equiv=0x%016" PRIX64 " guest_matches_native=%d\n",
                (uint64_t)current->rip, phys, flags, mask,
                phys & ~mask, (int)(flags == (phys & ~mask)));
    }
    g_flags_slot = new_rsp;
    g_flags_writer_rip = current->rip;
    g_flags_writer_logical = flags;
    g_flags_writer_physical = current->rflags;
    g_flags_writer_value = flags;
    g_flags_slot_valid = 1;
    if (width == 2) {
        uint16_t short_flags = (uint16_t)flags;
        memcpy((void*)new_rsp, &short_flags, sizeof(short_flags));
    } else {
        memcpy((void*)new_rsp, &flags, sizeof(flags));
    }
    raw[REG_RSP] = (greg_t)new_rsp;
    uint64_t from_rip = (uint64_t)current->rip;
    uint64_t to_rip = from_rip + (width == 2 ? 2 : 1);
    raw[REG_RIP] = (greg_t)to_rip;
    if (!g_trace_count_only)
        fprintf(stderr, "[VIRTUALIZE] kind=PUSHFQ from=0x%016" PRIX64
                        " to=0x%016" PRIX64 " actual=1 width=%u"
                        " rsp=0x%016" PRIXPTR " materialized=0x%016" PRIX64 "\n",
                from_rip, to_rip, width, new_rsp, flags);
    return 1;
}

/* POPF/POPFQ applies a guest stack value to RFLAGS.  Without virtualization the
 * real instruction runs and can promote the tracer's single-step TF into
 * guest_rflags (the driver's anti-trace).  Virtualize it the same way as
 * PUSHFQ: apply the value ourselves, but strip a TF that belongs to the tracer
 * (guest did not own it and the tracer mask did) so the tracer keeps single-
 * stepping the region.  See docs/popfq_tf_virtualization.md. */
int virtualize_popfq(greg_t* raw, const GPR_SNAPSHOT* current) {
    if (!raw || !current || !g_debug_flags_initialized) return 0;
    /* Opt-in: LWK_POPFQ_VIRTUALIZE=1 enables the POPFQ virtualization.  It is
     * off by default because stripping the guest-visible TF changes the
     * driver's anti-trace control flow (see docs/popfq_tf_virtualization.md). */
    const char* enable = getenv("LWK_POPFQ_VIRTUALIZE");
    if (!enable || strcmp(enable, "1") != 0) return 0;
    const uint8_t* op = NULL;
    if (g_image_base && current->rip >= g_image_base &&
        current->rip < g_image_end)
        op = (const uint8_t*)(uintptr_t)current->rip;
    else if (g_host_image_base && current->rip >= g_host_image_base &&
             current->rip < g_host_image_base +
                              (g_image_end - g_image_base))
        op = lwk_address_space_translate_read(current->rip, 2);
    if (!op) return 0;
    unsigned width = 0;
    if (op[0] == 0x9D) width = 8;
    else if (op[0] == 0x66 && op[1] == 0x9D) width = 2;
    else return 0;

    uintptr_t rsp = (uintptr_t)raw[REG_RSP];
    uint64_t popped = 0;
    memcpy(&popped, (const void*)rsp, width);
    if (width == 2) popped = (uint64_t)(uint16_t)popped;

    uint64_t old_guest = lwk_debug_flags_guest_visible(&g_debug_flags);
    uint64_t tracer_mask = g_debug_flags.tracer_forced_mask;
    uint64_t applied = lwk_debug_flags_apply_guest_flags(&g_debug_flags, popped);
    raw[REG_RSP] = (greg_t)(rsp + width);
    uint64_t from_rip = (uint64_t)current->rip;
    uint64_t to_rip = from_rip + (width == 2 ? 2 : 1);
    raw[REG_RIP] = (greg_t)to_rip;
    /* The observe path may already have queued this POPFQ.  Consume it here so
     * the following trap does not apply the same value a second time. */
    g_pending_popfq_width = 0;
    g_pending_popfq_rsp = 0;
    if (!g_trace_count_only)
        fprintf(stderr, "[VIRTUALIZE] kind=POPFQ from=0x%016" PRIX64
                        " to=0x%016" PRIX64 " actual=1 width=%u"
                        " rsp=0x%016" PRIXPTR
                        " popped=0x%016" PRIX64 " applied=0x%016" PRIX64
                        " old_guest=0x%016" PRIX64 " tracer_mask=0x%016" PRIX64
                        " stripped_tf=%d\n",
                from_rip, to_rip, width, rsp, popped, applied,
                old_guest, tracer_mask,
                (int)((popped ^ applied) & LWK_X86_EFLAGS_TF));
    return 1;
}

int virtualize_flags_instruction(greg_t* raw, const GPR_SNAPSHOT* current) {
    if (virtualize_pushfq(raw, current)) return 1;
    return virtualize_popfq(raw, current);
}
void rktrace_put16(uint8_t* p, uint16_t value) { memcpy(p, &value, 2); }
void rktrace_put32(uint8_t* p, uint32_t value) { memcpy(p, &value, 4); }
void rktrace_put64(uint8_t* p, uint64_t value) { memcpy(p, &value, 8); }

int rktrace_v2_flush_block(void) {
    if (!g_rktrace_block_records) return 0;
    uint8_t header[16];
    rktrace_put32(header, (uint32_t)(sizeof(header) + g_rktrace_block_used));
    rktrace_put32(header + 4, g_rktrace_block_records);
    rktrace_put64(header + 8, g_rktrace_block_first_sequence);
    if (rktrace_write_all(header, sizeof(header)) != 0 ||
        rktrace_write_all(g_rktrace_block, g_rktrace_block_used) != 0)
        return -1;
    g_rktrace_block_used = 0;
    g_rktrace_block_records = 0;
    return 0;
}

int rktrace_v2_emit(const GPR_SNAPSHOT* regs) {
    uint8_t payload[512];
    uint16_t changed = 0;
    uint16_t metadata = 0;
    size_t pos = 12;
    int full = !g_rktrace_previous_valid || g_rktrace_block_records >= 1024;
    if (full) {
        if (rktrace_v2_flush_block() != 0) return -1;
        g_rktrace_block_first_sequence = g_rktrace_sequence;
        changed = 0xFFFF;
        metadata = 0x3F;
    } else {
        for (unsigned i = 0; i < 16; ++i)
            if (regs->gpr[i] != g_rktrace_previous.gpr[i]) changed |= (uint16_t)(1u << i);
        if (regs->rflags != g_rktrace_previous.rflags) metadata |= 3;
    }
    rktrace_put16(payload, changed);
    rktrace_put16(payload + 2, metadata);
    rktrace_put64(payload + 4, regs->rip);
    payload[pos++] = BYTE_SNAPSHOT;
    memcpy(payload + pos, (const void*)(uintptr_t)regs->rip, BYTE_SNAPSHOT);
    pos += BYTE_SNAPSHOT;
    for (unsigned i = 0; i < 16; ++i)
        if (changed & (1u << i)) { rktrace_put64(payload + pos, regs->gpr[i]); pos += 8; }
    if (metadata & 1) { rktrace_put64(payload + pos, guest_visible_rflags(regs)); pos += 8; }
    if (metadata & 2) { rktrace_put64(payload + pos, regs->rflags); pos += 8; }
    if (metadata & 4) { rktrace_put32(payload + pos, (uint32_t)getpid()); pos += 4; }
    if (metadata & 8) { rktrace_put32(payload + pos, 0); pos += 4; }
    if (metadata & 16) payload[pos++] = RKTRACE_STEP_TF;
    if (metadata & 32) { rktrace_put32(payload + pos, 0); pos += 4; }
    size_t record_size = 4 + pos;
    if (record_size > 0xFFFF || g_rktrace_block_used + record_size > sizeof(g_rktrace_block)) return -1;
    g_rktrace_block[g_rktrace_block_used++] = full ? 1 : 2;
    g_rktrace_block[g_rktrace_block_used++] = 0;
    rktrace_put16(g_rktrace_block + g_rktrace_block_used, (uint16_t)record_size);
    g_rktrace_block_used += 2;
    memcpy(g_rktrace_block + g_rktrace_block_used, payload, pos);
    g_rktrace_block_used += pos;
    ++g_rktrace_block_records;
    g_rktrace_previous = *regs;
    g_rktrace_previous_valid = 1;
    ++g_rktrace_sequence;
    return 0;
}

int rktrace_write_all(const void* data, size_t size) {
    const uint8_t* bytes = (const uint8_t*)data;
    while (size != 0) {
        ssize_t written = write(g_rktrace_fd, bytes, size);
        if (written <= 0) return -1;
        bytes += written;
        size -= (size_t)written;
    }
    return 0;
}

void rktrace_observe_frame14(const GPR_SNAPSHOT* regs) {
    if (!regs || regs->rip < g_image_base || regs->rip >= g_image_end) return;
    uintptr_t rva = regs->rip - g_image_base;
    if (rva == UINT64_C(0x2D4AFF7)) {
        g_frame14_head_b_seen = 1;
    } else if (rva == UINT64_C(0x2CC30B8)) {
        g_frame14_backedge_seen = 1;
    } else if (rva == UINT64_C(0x2D4AFA9)) {
        fprintf(stderr, "[HEAD_A_ADDR_CHECK] logical=0x%016" PRIXPTR
                        " physical=0x%016" PRIXPTR " bp_addr=0x%016" PRIXPTR
                        " tid=%d\n", regs->rip, regs->rip,
                g_trace_ignore_region.start_rip,
                (int)syscall(SYS_gettid));
        uint64_t cursor = g_frame14_last_valid ? g_frame14_last.gpr[7] : regs->gpr[7];
        uint64_t word = UINT64_C(0xFFFFFFFFFFFFFFFF);
        if (cursor >= g_image_base && cursor + 2 <= g_image_end)
            word = load_memory_value((uintptr_t)cursor, 2);
        if (g_frame14_head_a_seen) {
            if (g_frame14_head_b_seen && g_frame14_backedge_seen) {
                ++g_frame14_round_count;
                fprintf(stderr, "[FRAME14_ROUND] round=%" PRIu64
                                " start_step=%" PRIu64 " end_step=%" PRIu64
                                " r9_in=0x%016" PRIX64
                                " r9_out=0x%016" PRIX64
                                " cursor_in=0x%016" PRIX64
                                " cursor_out=0x%016" PRIX64
                                " word=0x%04" PRIX64 " terminal=%s\n",
                        g_frame14_round_count, g_frame14_start_step, g_frame14_last_step,
                        g_frame14_start_r9, g_frame14_last.gpr[9],
                        g_frame14_start_cursor, cursor, word,
                        word == UINT64_C(0xE20) ? "E20" :
                        word == UINT64_C(0xDC0) ? "DC0" : "OTHER");
            } else {
                fprintf(stderr, "[FRAME14_LOOP_EXIT_CANDIDATE] step=%" PRIu64
                                " head_b=%d backedge=%d rva=0x%lX\n",
                        g_p33_step, g_frame14_head_b_seen,
                        g_frame14_backedge_seen, (unsigned long)rva);
            }
        }
        fprintf(stderr, "[FRAME14_HEAD_A] step=%" PRIu64
                        " r9=0x%016" PRIX64 " cursor=0x%016" PRIX64
                        " word=0x%04" PRIX64 "\n",
                g_p33_step, regs->gpr[9], regs->gpr[7], word);
        g_frame14_head_a_seen = 1;
        g_frame14_start_step = g_p33_step;
        g_frame14_start_r9 = regs->gpr[9];
        g_frame14_start_cursor = regs->gpr[7];
        g_frame14_head_b_seen = 0;
        g_frame14_backedge_seen = 0;
    }
    g_frame14_last = *regs;
    g_frame14_last_step = g_p33_step;
    g_frame14_last_valid = 1;
}

void rktrace_raw_flush(void) {
    if (g_rktrace_raw_fd < 0 || !g_rktrace_raw_len) return;
    size_t bytes = g_rktrace_raw_len * sizeof(uint64_t);
    const char* cursor = (const char*)g_rktrace_raw_buf;
    while (bytes) {
        ssize_t written = write(g_rktrace_raw_fd, cursor, bytes);
        if (written <= 0) break;
        cursor += written;
        bytes -= (size_t)written;
    }
    g_rktrace_raw_len = 0;
}

/* LWK_STEPDUMP_FROM/TO=<step>: print every step in the window with its opcode
 * bytes and all GPRs.  A deep divergence needs the exact instruction that moved
 * the wrong value into a register, and a window of a few hundred steps is
 * cheap while a full trace at that depth is not. */
/* LWK_PUSHFQ_LEAK_LOG=1: report every PUSHFQ that *executed* (the tracer
 * virtualizes them by skipping the instruction, so an executed 0x9C is a leak
 * of the physical RFLAGS, TF included, into guest-visible memory). */
int g_pushfq_leak_log = 0;
uint64_t g_pushfq_leak_count = 0;

uint64_t g_stepdump_from = UINT64_MAX;
uint64_t g_stepdump_to = 0;

void stepdump_emit(const GPR_SNAPSHOT* regs) {
    if (!regs || !g_image_base) return;
    if (g_p33_step < g_stepdump_from || g_p33_step > g_stepdump_to) return;
    uint8_t opcode[12];
    memcpy(opcode, (const void*)(uintptr_t)regs->rip, sizeof(opcode));
    fprintf(stderr,
            "[STEPDUMP] step=%" PRIu64 " rva=0x%08" PRIX64 " op=",
            g_p33_step, (uint64_t)(regs->rip - g_image_base));
    for (unsigned i = 0; i < sizeof(opcode); ++i) fprintf(stderr, "%02X", opcode[i]);
    fprintf(stderr,
            " rflags=0x%016" PRIX64 " rax=0x%016" PRIX64 " rcx=0x%016" PRIX64
            " rdx=0x%016" PRIX64 " rbx=0x%016" PRIX64 " rsp=0x%016" PRIX64
            " rbp=0x%016" PRIX64 " rsi=0x%016" PRIX64 " rdi=0x%016" PRIX64
            " r8=0x%016" PRIX64 " r9=0x%016" PRIX64 " r10=0x%016" PRIX64
            " r11=0x%016" PRIX64 " r12=0x%016" PRIX64 " r13=0x%016" PRIX64
            " r14=0x%016" PRIX64 " r15=0x%016" PRIX64 "\n",
            regs->rflags, regs->gpr[0], regs->gpr[1], regs->gpr[2], regs->gpr[3],
            regs->gpr[4], regs->gpr[5], regs->gpr[6], regs->gpr[7],
            regs->gpr[8], regs->gpr[9], regs->gpr[10], regs->gpr[11],
            regs->gpr[12], regs->gpr[13], regs->gpr[14], regs->gpr[15]);
}

void rktrace_emit_pre(const GPR_SNAPSHOT* regs) {
    if (g_pushfq_leak_log && g_prev_regs.rip && g_prev_rip) {
        const uint8_t* prev = (const uint8_t*)(uintptr_t)g_prev_regs.rip;
        if (prev[0] == 0x9C && g_pushfq_leak_count < 64) {
            ++g_pushfq_leak_count;
            fprintf(stderr,
                    "[PUSHFQ_LEAK] step=%" PRIu64 " rip=0x%016" PRIX64
                    " physical=0x%016" PRIX64 " guest=0x%016" PRIX64
                    " tracer_mask=0x%016" PRIX64 "\n",
                    g_p33_step, (uint64_t)g_prev_regs.rip,
                    (uint64_t)g_prev_regs.rflags,
                    g_debug_flags_initialized
                        ? lwk_debug_flags_guest_visible(&g_debug_flags) : 0,
                    g_debug_flags_initialized
                        ? g_debug_flags.tracer_forced_mask : 0);
        }
    }
    if (regs && g_image_base &&
        regs->rip >= g_image_base && regs->rip < g_image_end) {
        uint64_t prof_chunk = STEP_PROFILE_BEGIN();
        if (g_stepdump_to) stepdump_emit(regs);
        if (lwk_chunk_active()) {
            uint8_t opcode[15];
            memcpy(opcode, (const void*)(uintptr_t)regs->rip, sizeof(opcode));
            lwk_chunk_set_write_rip((uint64_t)regs->rip);
            lwk_chunk_observe(regs->rip, regs->rflags,
                              (const uint64_t*)regs->gpr, opcode, g_image_base);
        }
        STEP_PROFILE_END(STEP_PROFILE_RKTRACE_CHUNK_PART, prof_chunk);
    }
    if (g_rktrace_raw_fd >= 0 && regs &&
        regs->rip >= g_image_base && regs->rip < g_image_end) {
        g_rktrace_raw_buf[g_rktrace_raw_len++] =
            (uint64_t)(regs->rip - g_image_base);
        ++g_rktrace_raw_steps;
        if (g_rktrace_raw_len == RKTRACE_RAW_BUF_QWORDS)
            rktrace_raw_flush();
        return;
    }
    if (g_trace_count_only || g_rktrace_fd < 0 || !regs ||
        regs->rip < g_image_base || regs->rip >= g_image_end)
        return;
    rktrace_observe_frame14(regs);
    if (g_rktrace_v2) {
        if (rktrace_v2_emit(regs) != 0) {
            g_trace_lost = 1;
            rktrace_close();
        }
        return;
    }
    RKTRACE_RECORD_V1 record;
    memset(&record, 0, sizeof(record));
    record.seq = g_rktrace_sequence++;
    record.tid = (uint32_t)getpid();
    record.rip = regs->rip;
    memcpy(record.gpr, regs->gpr, sizeof(record.gpr));
    record.raw_rflags = regs->rflags;
    record.logical_rflags = guest_visible_rflags(regs);
    record.opcode_len = BYTE_SNAPSHOT;
    memcpy(record.opcode, (const void*)(uintptr_t)regs->rip,
           sizeof(record.opcode));
    record.step_kind = RKTRACE_STEP_TF;
    (void)rktrace_write_all(&record, sizeof(record));
}

void rktrace_close(void) {
    if (g_trace_ignore_pair_count > 0 || g_trace_ignore_fd >= 0) {
        for (unsigned i = 0; i < g_trace_ignore_pair_count; ++i) {
            int fd = g_trace_ignore_pairs[i].fd;
            if (fd < 0) continue;
            uint64_t count = 0;
            ssize_t bytes = read(fd, &count, sizeof(count));
            fprintf(stderr, "[TRACE_IGNORE_HWBP_COUNT] pair=%u fd=%d count=%" PRIu64
                            " read=%zd signal_hits=%d valid=%d active_at_signal=%d signal_fd=%d"
                            " signal_rip=0x%016" PRIXPTR "\n", i, fd,
                    count, bytes, g_trace_ignore_signal_hits,
                    g_trace_ignore_signal_valid, g_trace_ignore_signal_active,
                    g_trace_ignore_signal_fd,
                     (uintptr_t)g_trace_ignore_signal_rip);
            (void)ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
            close(fd);
            g_trace_ignore_pairs[i].fd = -1;
        }
        g_trace_ignore_fd = -1;
        fprintf(stderr, "[TRACE_IGNORE_COUNTERS] in_region_trap_trace=%d"
                        " in_region_guest_db=%d rearm_trap=%d"
                        " rearm_same_rip=%d\n",
                g_trace_ignore_in_region_trap_trace,
                g_trace_ignore_in_region_guest_db,
                g_trace_ignore_rearm_trap,
                g_trace_ignore_rearm_same_rip);
        for (sig_atomic_t i = 0; i < g_ignore_dbg_count; ++i) {
            const TRACE_IGNORE_DEBUG_RECORD* record = &g_ignore_dbg[i];
            fprintf(stderr, "[TRACE_IGNORE_DEBUG] seq=%u stage=%s signal=%d"
                            " si_code=%d fd=%d rip=0x%016" PRIXPTR
                            " rsp=0x%016" PRIXPTR " live_rsp=0x%016" PRIXPTR
                            " raw_flags=0x%016" PRIX64
                            " logical_flags=0x%016" PRIX64
                            " raw_tf=%d raw_rf=%d state=%d trace_active=%d"
                            " guest_tf=%d tracer_tf=%d guest_trap=%d epoch=%u"
                            " writer=%d writer_rip=0x%016" PRIXPTR "\n",
                    record->seq, trace_ignore_debug_stage_name(record->stage),
                    record->signal_number, record->si_code, record->signal_fd,
                    record->rip, record->rsp, record->live_handler_rsp,
                    record->raw_rflags, record->logical_rflags, record->raw_tf,
                    record->raw_rf, record->region_state, record->trace_active,
                    record->guest_tf_before, record->tracer_tf,
                    record->guest_trap, record->epoch,
                    record->last_writer_reason, record->last_writer_rip);
        }
    }
    if (g_rktrace_fd >= 0) {
        if (g_rktrace_v2) (void)rktrace_v2_flush_block();
        close(g_rktrace_fd);
        g_rktrace_fd = -1;
    }
    if (g_rktrace_raw_fd >= 0) {
        rktrace_raw_flush();
        close(g_rktrace_raw_fd);
        g_rktrace_raw_fd = -1;
        fprintf(stderr, "[RKTRACE_RAW] steps=%" PRIu64 "\n", g_rktrace_raw_steps);
    }
}

void trace_ignore_abort_fast_path(uintptr_t rip) {
    if (g_trace_ignore_fd >= 0)
        (void)ioctl(g_trace_ignore_fd, PERF_EVENT_IOC_DISABLE, 0);
    g_trace_ignore_region.active = 0;
    g_trace_ignore_async.rearm_pending = 0;
    g_trace_ignore_async.signal_valid = 0;
    trace_ignore_set_state(TRACE_IGNORE_IDLE, IGNORE_WRITE_FAILSAFE, rip);
    g_trace_ignore_debug_capture = 1;
}

int rktrace_fill_sha256(uint8_t digest[32]) {
    char command[512];
    char hex[65] = {0};
    snprintf(command, sizeof(command), "sha256sum -- %s",
             harness_target_driver_path());
    FILE* pipe = popen(command, "r");
    if (!pipe || fscanf(pipe, "%64[0-9A-Fa-f]", hex) != 1) {
        if (pipe) pclose(pipe);
        return -1;
    }
    int status = pclose(pipe);
    if (status != 0) return -1;
    for (unsigned i = 0; i < 32; ++i) {
        unsigned value;
        if (sscanf(hex + i * 2, "%2x", &value) != 1) return -1;
        digest[i] = (uint8_t)value;
    }
    return 0;
}

void rktrace_open(const PE_IMAGE* image) {
    if (g_trace_count_only) {
        fprintf(stderr, "[TRACE_COUNT_ONLY] RKTRACE output disabled\n");
        return;
    }
    const char* raw_path = getenv("LWK_RKTRACE_RAW_BIN");
    if (raw_path && *raw_path && image) {
        g_rktrace_raw_fd =
            open(raw_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (g_rktrace_raw_fd < 0) {
            fprintf(stderr, "warning: cannot open raw RVA stream %s: %s\n",
                    raw_path, strerror(errno));
        } else {
            fprintf(stderr, "[RKTRACE_RAW] base=0x%lX path=%s (8 bytes/step)\n",
                    (unsigned long)(uintptr_t)image->executable_base, raw_path);
        }
    }
    const char* path = getenv("LWK_RKTRACE");
    if (!path || !*path || !image) return;
    g_rktrace_fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (g_rktrace_fd < 0) {
        fprintf(stderr, "warning: cannot open RKTRACE %s: %s\n",
                path, strerror(errno));
        return;
    }
    const char* format = getenv("RKTRACE_FORMAT");
    g_rktrace_v2 = !format || strcmp(format, "v1") != 0;
    if (g_rktrace_v2) {
        RKTRACE_HEADER_V2 header;
        memset(&header, 0, sizeof(header));
        memcpy(header.magic, RKTRACE_MAGIC, sizeof(header.magic));
        header.version = 2;
        header.arch = RKTRACE_ARCH_X64;
        header.header_size = sizeof(header);
        header.preferred_image_base = image->preferred_base;
        header.runtime_image_base = (uint64_t)(uintptr_t)image->executable_base;
        header.image_size = image->image_size;
        header.record_semantics = RKTRACE_PRE_STATE;
        header.full_interval = 1024;
        if (rktrace_fill_sha256(header.image_sha256) == 0) header.flags |= 1u;
        if (rktrace_write_all(&header, sizeof(header)) != 0) { rktrace_close(); return; }
        fprintf(stderr, "[RKTRACE] path=%s version=2 header=%zu interval=1024\n",
                path, sizeof(header));
        return;
    }
    RKTRACE_HEADER_V1 header;
    memset(&header, 0, sizeof(header));
    memcpy(header.magic, RKTRACE_MAGIC, sizeof(header.magic));
    header.version = 1;
    header.arch = RKTRACE_ARCH_X64;
    header.header_size = sizeof(header);
    header.preferred_image_base = image->preferred_base;
    header.runtime_image_base = (uint64_t)(uintptr_t)image->executable_base;
    header.image_size = image->image_size;
    header.record_semantics = RKTRACE_PRE_STATE;
    if (rktrace_fill_sha256(header.image_sha256) == 0)
        header.flags |= 1u; /* image_sha256_present */
    if (rktrace_write_all(&header, sizeof(header)) != 0) {
        rktrace_close();
        return;
    }
    fprintf(stderr, "[RKTRACE] path=%s header=%zu record=%zu\n",
            path, sizeof(header), sizeof(RKTRACE_RECORD_V1));
}

PE_IMPORT_AUDIT_REPORT g_identity_report;
uint64_t g_rtl_pc_iat_rva;


IAT_ACCESS_COUNTER g_iat_access[IMPORT_AUDIT_MAX_IDENTITIES];

const IMPORT_POINTER_IDENTITY* find_import_pointer_identity(uint64_t value) {
    for (int i = 0; i < g_identity_report.PointerIdentityCount; i++) {
        const IMPORT_POINTER_IDENTITY* item = &g_identity_report.PointerIdentities[i];
        if ((uintptr_t)value == item->HostTarget)
            return item;
    }
    return NULL;
}

int find_import_iat_rva(const char* dll_name, const char* symbol_name,
                               uint64_t* rva_out) {
    if (!dll_name || !symbol_name || !rva_out) return 0;
    for (int i = 0; i < g_identity_report.PointerIdentityCount; ++i) {
        const IMPORT_POINTER_IDENTITY* item = &g_identity_report.PointerIdentities[i];
        if (strcmp(item->DllName, dll_name) == 0 &&
            strcmp(item->SymbolName, symbol_name) == 0 && !item->IsDelayImport) {
            *rva_out = item->IatRva;
            return 1;
        }
    }
    return 0;
}

int find_iat_slot(uintptr_t ea) {
    for (int i = 0; i < g_identity_report.PointerIdentityCount; i++) {
        uintptr_t slot = g_image_base + g_identity_report.PointerIdentities[i].IatRva;
        if (ea >= slot && ea < slot + sizeof(uint64_t)) return i;
    }
    return -1;
}
uintptr_t g_trace_start_address = 0;
uint64_t g_trace_max_steps = 0;
uintptr_t g_trace_stop_rip = 0;
uint64_t g_trace_event_count = 0;
volatile sig_atomic_t g_trace_events_stopped = 0;
int g_trace_raw = 0;
/* LWK_RDTSC_PIN=<value>: rewrite EDX:EAX after every traced `0F 31` so the
 * guest sees a fixed timestamp counter.  Off by default.  Kernel image loaders
 * and packers use RDTSC as key entropy; pinning both runtimes to the same value
 * keeps LWK traces reproducible and comparable with Kernemul's
 * KERNEMUL_RDTSC_VALUE.  Only traced instructions are pinned: an RDTSC inside
 * a TF-off ignore region still reads the host counter. */
int g_rdtsc_pin_enabled = 0;
uint64_t g_rdtsc_pin_value = 0;
uint64_t g_rdtsc_pin_hits = 0;

void trace_count_progress_maybe(uintptr_t rip) {
    uint64_t every = g_trace_count_progress_every;
    if (!g_trace_count_only || every == 0 ||
        g_p33_step < g_trace_count_progress_next)
        return;
    while (g_trace_count_progress_next <= g_p33_step &&
           UINT64_MAX - g_trace_count_progress_next >= every)
        g_trace_count_progress_next += every;
    fprintf(stderr,
            "[TRACE_COUNT_PROGRESS] steps=%" PRIu64 " rip=0x%016" PRIXPTR "\n",
            g_p33_step, rip);
}

int g_force_zero_predicates = 0;
int g_force_one_predicates = 0;
unsigned g_forced_zero_predicate_count = 0;
/* Keep enough samples for a complete short native run, not just the first
 * 512 instructions used by the original diagnostic. */
GPR_SNAPSHOT g_raw_steps[400000];
unsigned g_raw_step_count = 0;
GPR_SNAPSHOT g_raw_predicates[64];
unsigned g_raw_predicate_count = 0;
GPR_SNAPSHOT g_raw_after_predicates[1024];
unsigned g_raw_after_predicate_count = 0;
uint8_t g_raw_predicate_slots[64][7];
uint8_t g_raw_after_predicate_slots[1024][7];
void* g_gs_page = NULL;
void* g_gs_prcb = NULL;
void* g_gs_object28_page = NULL;
void* g_gs_objectb_page = NULL;
void* g_gs_nonpaged_lock_page = NULL;
void* g_nt_mock_backing = NULL;
uint64_t g_gs_kpcr_guest = LWK_DEFAULT_KPCR_GUEST_BASE;
uint64_t g_gs_prcb_offset;
uint64_t g_gs_lock_queue_offset;
uint64_t g_gs_lock_array_guest = 0;
uint64_t g_last_binding_guest_va;
int g_last_binding_rax_reported;
uint64_t g_gs_nonpaged_lock_guest = 0;
size_t g_gs_map_size = 0;
uint64_t g_nt_kernel_guest_base = LWK_DEFAULT_NT_GUEST_BASE;
uint64_t g_nt_kernel_guest_size = LWK_SYNTHETIC_NT_IMAGE_SIZE;
uint64_t g_nt_gs_lock_field_rva = LWK_DEFAULT_NT_GS_LOCK_FIELD_RVA;
uint32_t g_nt_e_lfanew_offset = LWK_SYNTHETIC_NT_E_LFANEW;
uint64_t g_nt_image_logged_rvas[20];
unsigned g_nt_image_logged_count;
uint64_t g_mm_physical_memory_block_slot;
int g_mm_physical_memory_first_use;

int initialize_guest_address_profile(void) {
    const LWK_AMD64_PROCESSOR_LAYOUT* processor_layout =
        lwk_amd64_processor_layout();
    if (!processor_layout) return -1;
    g_gs_prcb_offset = processor_layout->kpcr_prcb_embedded;
    g_gs_lock_queue_offset = processor_layout->kprcb_lock_queue;
    const char* nt_base = getenv("LWK_NT_GUEST_BASE");
    const char* kpcr_base = getenv("LWK_KPCR_GUEST_BASE");
    const char* gs_field_rva = getenv("LWK_NT_GS_FIELD_RVA");
    if (nt_base && *nt_base) g_nt_kernel_guest_base = strtoull(nt_base, NULL, 0);
    if (kpcr_base && *kpcr_base) g_gs_kpcr_guest = strtoull(kpcr_base, NULL, 0);
    if (gs_field_rva && *gs_field_rva)
        g_nt_gs_lock_field_rva = strtoull(gs_field_rva, NULL, 0);
    if (!g_nt_kernel_guest_base || !g_gs_kpcr_guest ||
        (g_nt_kernel_guest_base >> 48) != UINT64_C(0xFFFF) ||
        (g_gs_kpcr_guest >> 48) != UINT64_C(0xFFFF) ||
        !g_nt_gs_lock_field_rva) {
        fprintf(stderr, "[GUEST_ADDRESS_PROFILE] invalid NT/KPCR/GS profile\n");
        return -1;
    }
    fprintf(stderr, "[GUEST_ADDRESS_PROFILE] nt=0x%016" PRIX64
                    " kpcr=0x%016" PRIX64 " gs_field_rva=0x%08" PRIX64 "\n",
            g_nt_kernel_guest_base, g_gs_kpcr_guest, g_nt_gs_lock_field_rva);
    return 0;
}

void record_nt_environment_access(uint64_t ea, unsigned width,
                                         int is_read, int is_store,
                                         uint64_t value) {
    if (is_read && !g_mm_physical_memory_first_use &&
        ea == g_mm_physical_memory_block_slot && width >= sizeof(uint64_t)) {
        const LWK_PHYSICAL_MEMORY_DESCRIPTOR_WIRE* descriptor =
            (const LWK_PHYSICAL_MEMORY_DESCRIPTOR_WIRE*)
                lwk_address_space_translate_read(value,
                    sizeof(LWK_PHYSICAL_MEMORY_DESCRIPTOR_WIRE));
        g_mm_physical_memory_first_use = 1;
        fprintf(stderr, "[PHYSICAL_MEMORY_FIRST_USE] slot_va=0x%016" PRIX64
                        " descriptor=0x%016" PRIX64 " number_of_runs=%u"
                        " number_of_pages=%" PRIu64 " run0.base_page=0x%" PRIX64
                        " run0.page_count=0x%" PRIX64 "\n",
                ea, value, descriptor ? descriptor->NumberOfRuns : 0,
                descriptor ? descriptor->NumberOfPages : 0,
                descriptor && descriptor->NumberOfRuns ? descriptor->Run[0].BasePage : 0,
                descriptor && descriptor->NumberOfRuns ? descriptor->Run[0].PageCount : 0);
    }
    if (is_read && ea == g_nt_kernel_guest_base + 0x3C && width >= 4)
        g_nt_e_lfanew_offset = (uint32_t)value;
}

void lwk_test_guest_memory_milestone(uint64_t guest_address, size_t size,
                                     int access, const void* host_ptr) {
    int is_store = access == GUEST_ACCESS_WRITE;
    int is_read = !is_store;
    uint64_t lock_base =
        g_nt_kernel_guest_base + g_nt_gs_lock_field_rva;
    if (guest_address >= lock_base && guest_address < lock_base + 0x80) {
        static unsigned range_host_reports;
        if (range_host_reports < 256) {
            ++range_host_reports;
            uint64_t value = 0;
            if (host_ptr && size <= sizeof(value))
                memcpy(&value, host_ptr, size);
            fprintf(stderr,
                    "[LOCK_RANGE_HOST] #%u api_guest=0x%016" PRIX64
                    " ea=0x%016" PRIX64 " off=0x%02" PRIX64
                    " size=%zu access=%s current=0x%016" PRIX64 "\n",
                    range_host_reports, g_last_binding_guest_va,
                    guest_address, guest_address - lock_base, size,
                    is_store ? "WRITE" : "READ", value);
        }
    }
    if (guest_address >= g_nt_kernel_guest_base &&
        guest_address - g_nt_kernel_guest_base < g_nt_kernel_guest_size &&
        size <= sizeof(uint64_t)) {
        uint64_t value = 0;
        memcpy(&value, host_ptr, size);
        record_nt_environment_access(guest_address, (unsigned)size,
                                     is_read, is_store, value);
    }
}

int register_mock_nt_kernel(void) {
    const char* enabled = getenv("LWK_MOCK_NTOSKRNL");
    if (!enabled || !*enabled) return 0;
    const size_t image_size = (size_t)g_nt_kernel_guest_size;
    /* The modeled GS lock field lives at the observed ntoskrnl RVA; the
     * synthetic module must logically cover it even though only image_size
     * bytes are backed, otherwise the module-provenance probe fails. */
    size_t module_size = image_size;
    {
        uint64_t gs_field_end = g_nt_gs_lock_field_rva + 0x1000;
        if (module_size < gs_field_end) module_size = (size_t)gs_field_end;
    }
    g_nt_mock_backing = mmap(NULL, image_size, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_nt_mock_backing == MAP_FAILED) {
        g_nt_mock_backing = NULL;
        fprintf(stderr, "[NT_KERNEL_MOCK] backing map failed (%s)\n",
                strerror(errno));
        return -1;
    }
    memset(g_nt_mock_backing, 0, image_size);
    DOS_HEADER* dos = (DOS_HEADER*)g_nt_mock_backing;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = LWK_SYNTHETIC_NT_E_LFANEW;
    g_nt_e_lfanew_offset = dos->e_lfanew;
    NT_HEADERS64* nt = (NT_HEADERS64*)((uint8_t*)g_nt_mock_backing +
                                       LWK_SYNTHETIC_NT_E_LFANEW);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine = 0x8664;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(OPTIONAL_HEADER64);
    nt->OptionalHeader.Magic = 0x20B;
    nt->OptionalHeader.ImageBase = g_nt_kernel_guest_base;
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.NumberOfRvaAndSizes = 16;
    nt->OptionalHeader.DataDirectory[0].VirtualAddress = 0x134000;
    nt->OptionalHeader.SizeOfImage = (uint32_t)module_size;
    nt->OptionalHeader.SizeOfHeaders = 0x400;
    nt->OptionalHeader.Subsystem = 1;
    /* The first consumers of the observed export directory read these two
     * RVAs before walking the function/name tables. NumberOfNames is read
     * later at ExportDirectory+0x18 and is copied from the Windows trace. */
    uint8_t* export_directory = (uint8_t*)g_nt_mock_backing + 0x134000;
    *(uint32_t*)(export_directory + 0x18) = 0xBFE;
    *(uint32_t*)(export_directory + 0x1C) = 0x134028;
    *(uint32_t*)(export_directory + 0x20) = 0x13707C;
    uint64_t generation = 0;
    /* The import namespace occupies the first 0x80000 bytes after the
     * synthetic base; leave those individual code-map entries authoritative. */
    int header_rc = lwk_address_space_register(
        g_nt_kernel_guest_base, g_nt_mock_backing, 0x100,
        LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
        LWK_REGION_IMAGE_DATA, 0, &generation);
    /* Keep the NT headers normally addressable. Import stubs occupy isolated
     * one-byte slots at +0x100, +0x200, ...; this gap contains e_lfanew. */
    int nt_headers_rc = lwk_address_space_register(
        g_nt_kernel_guest_base + 0x101,
        (uint8_t*)g_nt_mock_backing + 0x101, 0xFF,
        LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
        LWK_REGION_IMAGE_DATA, 0, &generation);
    int body_rc = lwk_address_space_register(
        g_nt_kernel_guest_base + 0x80000,
        (uint8_t*)g_nt_mock_backing + 0x80000, image_size - 0x80000,
        LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
        LWK_REGION_IMAGE_DATA, 0, &generation);
    if (header_rc != 0 || nt_headers_rc != 0 || body_rc != 0) {
        munmap(g_nt_mock_backing, image_size);
        g_nt_mock_backing = NULL;
        fprintf(stderr, "[NT_KERNEL_MOCK] guest registration failed"
                        " header=%d nt_headers=%d body=%d\n",
                header_rc, nt_headers_rc, body_rc);
        return -1;
    }
    g_nt_kernel_guest_size = image_size;
    (void)lwk_guest_module_register("ntoskrnl.exe", g_nt_kernel_guest_base,
                                    module_size);
    fprintf(stderr, "[NT_KERNEL_MOCK] guest=0x%016" PRIX64
                    " host=%p SizeOfImage=0x%zX SizeOfHeaders=0x400\n",
            g_nt_kernel_guest_base, g_nt_mock_backing, module_size);
    return 1;
}

/* The observed run has no .riot0 stores. Keep the missing loader/environment
 * input explicit and opt-in rather than silently manufacturing it. */
void apply_continuation_base_model(void) {
    const char* value = getenv("LWK_MUT_CONT_BASE");
    if (!value || !*value) return;

    uint64_t base = strtoull(value, NULL, 0);
    uintptr_t address = TARGET_VA(continuation_base_rva);
    memcpy((void*)address, &base, sizeof(base));
    fprintf(stderr, "[CONT_BASE_MODEL] context=0x%016" PRIXPTR
                    " base=0x%016" PRIX64 " source=LWK_MUT_CONT_BASE\n",
            TARGET_VA(continuation_context_rva), base);
}


KUSER_STEP_POINT g_kuser_step_points[2] = {
    {0x2F7D0A4, "mov r8,[rax+rcx]", 0, 0, 0, 0, 0},
    {0x2F7D7F7, "mov r9d,[r8]",     0, 0, 0, 0, 0},
};

const uintptr_t g_predicate_slot_offsets[7] = {
    0x30, 0x18, 0x10, 0x1C8, 0xA0, 0x170, 0xC8
};

void capture_raw_predicate_slots(const GPR_SNAPSHOT* regs,
                                        uint8_t slots[7]) {
    uintptr_t rsp = (uintptr_t)regs->gpr[4];
    for (unsigned i = 0; i < 7; ++i)
        slots[i] = *(volatile uint8_t*)(rsp + g_predicate_slot_offsets[i]);
}

void capture_kuser_step(const GPR_SNAPSHOT* regs) {
    uintptr_t offset = regs->rip - g_image_base;
    for (unsigned i = 0; i < sizeof(g_kuser_step_points) / sizeof(g_kuser_step_points[0]); ++i) {
        KUSER_STEP_POINT* point = &g_kuser_step_points[i];
        if (offset != point->offset) continue;

        uint64_t ea = 0;
        if (i == 0) ea = regs->gpr[0] + regs->gpr[1];
        else ea = regs->gpr[8];
        point->hits++;
        point->last_ea = ea;
        point->last_rax = regs->gpr[0];
        point->last_r10 = regs->gpr[10];
        point->last_r14 = regs->gpr[14];
        fprintf(stderr,
                "[KUSER_STEP] rip=image+0x%lX ins=%s hit=%u guest_ea=0x%016" PRIX64
                " RAX=0x%016" PRIX64 " R10=0x%016" PRIX64
                " R14=0x%016" PRIX64 "\n",
                (unsigned long)point->offset, point->name, point->hits,
                point->last_ea, point->last_rax, point->last_r10, point->last_r14);
    }
}

void apply_kuser_mutations(void) {
    uint8_t* page = (uint8_t*)runtime_kuser_shared_data_address();
    if (!page) return;
    const char* value = getenv("LWK_MUT_KUSER_320");
    if (value && *value) {
        uint64_t v = strtoull(value, NULL, 0);
        memcpy(page + 0x320, &v, sizeof(v));
        fprintf(stderr, "[KUSER_MUTATION] offset=0x320 value=0x%016" PRIX64 "\n", v);
    }
    value = getenv("LWK_MUT_KUSER_004");
    if (value && *value) {
        uint32_t v = (uint32_t)strtoul(value, NULL, 0);
        memcpy(page + 0x004, &v, sizeof(v));
        fprintf(stderr, "[KUSER_MUTATION] offset=0x004 value=0x%08" PRIX32 "\n", v);
    }
}

void apply_gs_mutation(void) {
    const char* value = getenv("LWK_MUT_GS_030");
    if (value && *value && g_gs_kpcr) {
        uintptr_t replacement = (uintptr_t)strtoull(value, NULL, 0);
        if (replacement == 1) replacement = (uintptr_t)g_gs_page;
        ((uint64_t*)g_gs_kpcr)[0x30 / 8] = replacement;
        fprintf(stderr, "[GS_MUTATION] offset=0x30 value=0x%016" PRIXPTR "\n",
                replacement);
    }
    value = getenv("LWK_MUT_GS_018");
    if (value && *value && g_gs_kpcr) {
        uintptr_t replacement = (uintptr_t)strtoull(value, NULL, 0);
        if (replacement == 1) replacement = g_gs_kpcr;
        ((uint64_t*)g_gs_kpcr)[0x18 / 8] = replacement;
        fprintf(stderr, "[GS_MUTATION] offset=0x18 value=0x%016" PRIXPTR "\n",
                replacement);
    }
    value = getenv("LWK_MUT_GS_028");
    if (value && *value && g_gs_kpcr) {
        uintptr_t replacement = (uintptr_t)strtoull(value, NULL, 0);
        if (replacement == 1) replacement = (uintptr_t)g_gs_page;
        ((uint64_t*)g_gs_kpcr)[0x28 / 8] = replacement;
        fprintf(stderr, "[GS_MUTATION] offset=0x28 value=0x%016" PRIXPTR "\n",
                replacement);
    }
}

uint64_t gs_backing_qword(uintptr_t offset) {
    uint64_t value = 0;
    if (!g_gs_kpcr || offset + sizeof(value) > g_gs_map_size)
        return 0;
    memcpy(&value, (const uint8_t*)g_gs_kpcr + offset, sizeof(value));
    return value;
}

void log_gs_backing_snapshot(const char* phase) {
    if (!g_gs_kpcr) return;
    fprintf(stderr,
            "[GS_BACKING_%s] base=0x%016" PRIXPTR
            " +18=0x%016" PRIX64 " +20=0x%016" PRIX64
            " +28=0x%016" PRIX64 " +30=0x%016" PRIX64 "\n",
            phase, g_gs_kpcr,
            gs_backing_qword(0x18), gs_backing_qword(0x20),
            gs_backing_qword(0x28), gs_backing_qword(0x30));
}

void register_gs_guest_alias(void) {
    const char* value = getenv("LWK_GS_GUEST_BASE");
    if (!g_gs_kpcr) return;
    uint64_t guest_base = value && *value
        ? strtoull(value, NULL, 0) : g_gs_kpcr_guest;
    if (!guest_base || (guest_base & 0xFFFu)) {
        fprintf(stderr, "warning: ignoring invalid LWK_GS_GUEST_BASE=%s\n",
                value);
        return;
    }
    guest_ptr_register_region(guest_base, g_gs_map_size, (void*)g_gs_kpcr,
                              GUEST_REGION_MEMREGION, "GS_KPCR");
    fprintf(stderr, "[GS_GUEST_ALIAS] guest_base=0x%016" PRIX64
                    " host_base=0x%016" PRIXPTR " size=0x1000\n",
            guest_base, g_gs_kpcr);
}

void materialize_gs_lock_queue(void) {
    const char* value = getenv("LWK_GS_OBJECT28_GUEST_BASE");
    if (!g_gs_kpcr) return;
    uint64_t guest_base = g_gs_kpcr_guest + g_gs_prcb_offset + g_gs_lock_queue_offset;
    if (value && *value)
        guest_base = strtoull(value, NULL, 0);
    if (!guest_base) {
        fprintf(stderr,
                "warning: ignoring invalid LWK_GS_OBJECT28_GUEST_BASE=%s\n",
                value);
        return;
    }
    size_t object_offset = (size_t)(guest_base - g_gs_kpcr_guest);
    if (object_offset + 0x68 + sizeof(uint64_t) > g_gs_map_size) {
        fprintf(stderr, "warning: LockArray view is outside KIPCR arena\n");
        return;
    }
    uint64_t field = g_gs_nonpaged_lock_guest;
    if (!field) {
        fprintf(stderr, "warning: nonpaged lock object is unavailable\n");
        return;
    }
    memcpy((uint8_t*)g_gs_kpcr + object_offset + 0x68, &field, sizeof(field));
    g_gs_lock_array_guest = guest_base;
    g_gs_nonpaged_lock_guest = field;
    ((uint64_t*)g_gs_kpcr)[0x28 / 8] = guest_base;
    fprintf(stderr, "[GS_KPCR_LOCK_ARRAY] offset=0x28 guest=0x%016" PRIX64
                    " prcb_offset=0x%" PRIX64 " queue_offset=0x%" PRIX64
                    " slot=6 lock=0x%016" PRIX64 "\n",
            guest_base, g_gs_prcb_offset, g_gs_lock_queue_offset, field);
}

void materialize_gs_nonpaged_lock_object(void) {
    if (g_gs_nonpaged_lock_guest) {
        fprintf(stderr, "[LOCK_QUEUE_TARGET] queue=6 guest=0x%016" PRIX64
                        " source=PRECONFIGURED\n",
                g_gs_nonpaged_lock_guest);
        return;
    }
    /* Contract (docs/d449_investigation.md, GS-derived PcValue): the GS field
     * consumed as PcValue must belong to a registered guest module so that
     * RtlPcToFileHeader resolves through the normal module registry. Bind it
     * through the module-runtime profile (module + RVA); that path promotes
     * the image-data page to writable and validates the registry. It must not
     * create an independent OBJECT page (invalid contract). */
    LWK_MODULE_RUNTIME lock_runtime;
    if (lwk_module_runtime_bind_profile(&lock_runtime) == STATUS_SUCCESS) {
        g_gs_nonpaged_lock_guest = lock_runtime.field_guest_va;
        fprintf(stderr, "[LOCK_QUEUE_TARGET] queue=6 guest=0x%016" PRIX64
                        " pc_value=0x%016" PRIX64 " source=MODULE_RUNTIME\n",
                lock_runtime.field_guest_va, lock_runtime.pc_value);
        return;
    }
    const char* lock_guest_env = getenv("LWK_GS_LOCK_GUEST");
    const uint64_t guest = lock_guest_env && *lock_guest_env
        ? strtoull(lock_guest_env, NULL, 0)
        : UINT64_C(0xFFFF900000300000);
    g_gs_nonpaged_lock_page = mmap(NULL, 0x1000, PROT_READ | PROT_WRITE,
                                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_gs_nonpaged_lock_page == MAP_FAILED) {
        g_gs_nonpaged_lock_page = NULL;
        fprintf(stderr, "warning: nonpaged lock backing map failed (%s)\n", strerror(errno));
        return;
    }
    memset(g_gs_nonpaged_lock_page, 0, 0x1000);
    guest_ptr_register_region(guest, 0x1000, g_gs_nonpaged_lock_page,
                              GUEST_REGION_MEMREGION, "LockQueueNonPagedPoolLock");
    if (lwk_address_space_register(guest, g_gs_nonpaged_lock_page, 0x1000,
                                   LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
                                   LWK_REGION_OBJECT, 0, NULL) != 0) {
        munmap(g_gs_nonpaged_lock_page, 0x1000);
        g_gs_nonpaged_lock_page = NULL;
        fprintf(stderr, "warning: nonpaged lock guest registration failed\n");
        return;
    }
    g_gs_nonpaged_lock_guest = guest;
    fprintf(stderr, "[LOCK_QUEUE_TARGET] queue=6 guest=0x%016" PRIX64
                    " host=%p source=MODELED\n", guest, g_gs_nonpaged_lock_page);
}

void register_gs_objectb_alias(void) {
    const char* value = getenv("LWK_GS_OBJECTB_GUEST_BASE");
    if (!value || !*value || !g_gs_kpcr) return;
    uint64_t guest_base = strtoull(value, NULL, 0);
    if (!guest_base) return;
    uint64_t guest_page = guest_base & ~UINT64_C(0xFFF);
    g_gs_objectb_page = mmap(NULL, 0x1000, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_gs_objectb_page == MAP_FAILED) {
        fprintf(stderr, "warning: GS OBJECT_B backing map failed (%s)\n",
                strerror(errno));
        g_gs_objectb_page = NULL;
        return;
    }
    memset(g_gs_objectb_page, 0, 0x1000);
    guest_ptr_register_region(guest_page, 0x1000, g_gs_objectb_page,
                              GUEST_REGION_MEMREGION, "GS_OBJECTB");
    fprintf(stderr, "[GS_OBJECTB_ALIAS] object=0x%016" PRIX64
                    " page=0x%016" PRIX64 " host_page=0x%016" PRIXPTR
                    " size=0x1000\n",
            guest_base, guest_page, (uintptr_t)g_gs_objectb_page);
}

void audit_guest_host_leaks(void) {
    unsigned leaks = 0;
    struct modeled_region {
        const char* name;
        const uint8_t* base;
        size_t size;
    } modeled[] = {
        {"GS_KPCR", (const uint8_t*)g_gs_kpcr, 0x1000},
        {"GS_OBJECT_A", (const uint8_t*)g_gs_object28_page, 0x1000},
        {"GS_OBJECT_B", (const uint8_t*)g_gs_objectb_page, 0x1000},
    };
    for (size_t i = 0; i < sizeof(modeled) / sizeof(modeled[0]); ++i) {
        if (!modeled[i].base) continue;
        for (size_t offset = 0; offset + sizeof(uint64_t) <= modeled[i].size;
             offset += sizeof(uint64_t)) {
            uint64_t value = 0;
            memcpy(&value, modeled[i].base + offset, sizeof(value));
            int is_host = 0;
            const char* backing_name = NULL;
            const struct {
                const void* base;
                size_t size;
                const char* name;
            } backings[] = {
                {g_gs_page, g_gs_map_size, "GS_HOST_BACKING"},
                {g_gs_prcb, 0x1000, "GS_PRCB_HOST_BACKING"},
                {g_gs_object28_page, 0x1000, "OBJECT_A_HOST_BACKING"},
                {g_gs_objectb_page, 0x1000, "OBJECT_B_HOST_BACKING"},
            };
            for (size_t j = 0; j < sizeof(backings) / sizeof(backings[0]); ++j) {
                uintptr_t begin = (uintptr_t)backings[j].base;
                uintptr_t end = begin + backings[j].size;
                if (begin && value >= begin && value < end) {
                    is_host = 1;
                    backing_name = backings[j].name;
                    break;
                }
            }
            if (is_host) {
                ++leaks;
                fprintf(stderr, "[HOST_LEAK] region=%s offset=0x%zX"
                                " value=0x%016" PRIX64 " backing=%s\n",
                        modeled[i].name, offset, value, backing_name);
            }
        }
    }
    fprintf(stderr, "[HOST_LEAK_AUDIT] modeled_regions=%zu leaks=%u\n",
            sizeof(modeled) / sizeof(modeled[0]), leaks);
}

int setup_guest_entry_arguments(DRIVER_OBJECT* host_driver,
                                       UNICODE_STRING* host_registry,
                                       const WCHAR* host_buffer,
                                       DRIVER_OBJECT** entry_driver,
                                       UNICODE_STRING** entry_registry) {
#ifndef _WIN32
    if (!lwk_address_mode_is_hybrid() && !lwk_address_mode_is_strict()) return 0;

    const size_t page = 0x1000;
    const size_t map_size = page * 3;
    memset(&g_entry_argument_object, 0, sizeof(g_entry_argument_object));
    if (lwk_guest_kernel_alloc(map_size, page, "DriverEntry.Arguments",
                               &g_entry_argument_object) != 0) {
        return -1;
    }
    uint64_t guest_base = g_entry_argument_object.guest_va;
    void* host = g_entry_argument_object.host_ptr;

    DRIVER_OBJECT* guest_driver = (DRIVER_OBJECT*)host;
    UNICODE_STRING* guest_registry = (UNICODE_STRING*)((uint8_t*)host + page);
    uint16_t* guest_buffer = (uint16_t*)((uint8_t*)host + page * 2);
    memcpy(guest_driver, host_driver, sizeof(*host_driver));
    memcpy(guest_buffer, host_buffer, page);
    *guest_registry = *host_registry;
    guest_registry->Buffer = (WCHAR*)(uintptr_t)(guest_base + page * 2);

    /* DriverStart is a guest-visible IMAGE identity, not the host alias. */
    guest_driver->DriverStart = (void*)(uintptr_t)g_image_base;

    g_entry_argument_host_map = host;
    g_driver_object_host = (uintptr_t)host;
    g_registry_path_host = (uintptr_t)host + page;
    g_registry_buffer_host = (uintptr_t)host + page * 2;
    g_driver_object_guest = guest_base;
    g_registry_path_guest = guest_base + page;
    g_registry_buffer_guest = guest_base + page * 2;
    *entry_driver = (DRIVER_OBJECT*)(uintptr_t)guest_base;
    *entry_registry = (UNICODE_STRING*)(uintptr_t)(guest_base + page);
    return 1;
#else
    (void)host_driver; (void)host_registry; (void)host_buffer;
    (void)entry_driver; (void)entry_registry;
    return 0;
#endif
}

void teardown_guest_entry_arguments(DRIVER_OBJECT* host_driver) {
#ifndef _WIN32
    if (!g_entry_argument_host_map) return;
    memcpy(host_driver, g_entry_argument_host_map, sizeof(*host_driver));
    lwk_driver_entry_free_object(&g_entry_argument_object);
    g_entry_argument_host_map = NULL;
#else
    (void)host_driver;
#endif
}


#endif /* !_WIN32 */
