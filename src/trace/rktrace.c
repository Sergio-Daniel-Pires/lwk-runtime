#include "runtime/lwk_runtime_internal.h"
#include "runtime/runtime_state.h"
#include "runtime/snapshots.h"
#include "runtime/trace_state.h"
#include "trace/rktrace.h"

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

static void rktrace_put16(uint8_t* p, uint16_t value) { memcpy(p, &value, 2); }

static void rktrace_put32(uint8_t* p, uint32_t value) { memcpy(p, &value, 4); }

static void rktrace_put64(uint8_t* p, uint64_t value) { memcpy(p, &value, 8); }


static int rktrace_v2_flush_block(void) {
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


static int rktrace_v2_emit(const GPR_SNAPSHOT* regs) {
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


static void rktrace_raw_flush(void) {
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


static void stepdump_emit(const GPR_SNAPSHOT* regs) {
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

#endif /* !_WIN32 */
