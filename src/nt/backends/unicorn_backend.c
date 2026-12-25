#include "nt/backends/unicorn_backend.h"
#include "runtime/lwk_runtime_internal.h"
#include "nt/cpuid_emulation.h"
#include "nt/processor_control_region.h"
#include "runtime/breakpoints.h"
#include "runtime/entry_stack.h"
#include "runtime/guest_resources.h"
#include "runtime/runtime_state.h"
#include "runtime/snapshots.h"
#include "runtime/trace_state.h"
#include "trace/rktrace.h"
#include "trace/deep_search.h"

#include "nt/cpu_environment.h"
#include "nt/exception_dispatch.h"
#include "nt/guest_exception.h"
#include "nt/kuser_shared_data.h"
#include "nt/page_table.h"
#include "nt/runtime_trace.h"
#include "pe/import_address_space.h"
#include "pe/pe_format.h"
#include "pe/pe_loader.h"
#include "nt/guest_module_registry.h"
#include "runtime/address_space.h"
#include "runtime/memory_region.h"
#include "trace/lwk_chunk.h"

extern uint32_t DbgPrompt(const char* Prompt, void* Response, uint32_t Length);

#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <ucontext.h>
#include <pthread.h>
#include <unicorn/unicorn.h>

/* Post-DriverEntry Unicorn guest-call bridge state.  Each in-flight guest
 * call (including scheduler thread contexts that can suspend inside a host
 * stub via swapcontext) owns an independent Unicorn engine and host stack,
 * while all engines share the process's guest-memory backing stores. */
static int g_unicorn_backend_active = 0;

/* Import stubs are ms_abi host functions; up to four register arguments. */
typedef uint64_t (__attribute__((ms_abi)) *LWK_MS_FN4)(uint64_t, uint64_t,
                                                       uint64_t, uint64_t);

/* Opt-in Unicorn CPU backend (LWK_CPU_BACKEND=unicorn).
 *
 * The native path runs the guest in-process with TF single-step and signals.
 * This backend runs the same image and the same address-space contents inside
 * Unicorn instead: every harness region is mapped into the engine with
 * uc_mem_map_ptr (identity to its host backing), each instruction is offered to
 * the existing RKTRACE/chunk emitter, and import bindings are dispatched as
 * host calls that change only RAX (the Kernemul redirect convention).
 *
 * Native stays the default; this path exists so the comparison can run without
 * single-step and to A/B the two execution models. */
typedef struct _LWK_UC_RUN {
    uc_engine* uc;
    uint64_t gate;
    uint64_t steps;
    uint64_t import_calls;
    uint64_t unmapped_faults;
    int halt_reason; /* 1 gate, 2 step limit, 3 unmapped */
    int redirect;
    int fast_mode;
    uint64_t progress_every;
    uint64_t last_rip;
} LWK_UC_RUN;

static LWK_UC_RUN g_uc_run;

/* Direct v1.19 .grfn1 function-entry trace mode.  The existing Unicorn
 * backend is started at a caller-provided prologue entry; an instruction hook
 * counts steps after entry and a block hook records the executed block path.
 * No HWBP / allow-pair is required: Unicorn hooks do the counting. */
static int g_uc_fn_mode = 0;
static uint64_t g_uc_fn_entry = 0;
static uint64_t g_uc_fn_boundary = 0;
static uint64_t g_uc_fn_max_steps = 1000000;
static uint64_t g_uc_fn_entry_rsp = 0;
static uint64_t g_uc_fn_steps = 0;
static int g_uc_fn_lowered = 0;
static int g_uc_fn_have_prev = 0;
static uint64_t g_uc_fn_prev_va = 0;
static uint64_t g_uc_fn_prev_rsp = 0;
static uint64_t g_uc_fn_epilogue_start = 0;
static uint64_t g_uc_fn_terminal_va = 0;
static int g_uc_fn_epilogue_found = 0;
static const char* g_uc_fn_epilogue_kind = "none";
static uint64_t g_uc_fn_initial_nv[8];
static int g_uc_fn_initial_nv_valid = 0;
static const char* g_uc_fn_path = NULL;
static FILE* g_uc_fn_path_fp = NULL;
static uint64_t g_uc_fn_zero_pages = 0;

static void uc_read_snapshot(uc_engine* uc, GPR_SNAPSHOT* out);
static void uc_maybe_refresh_kuser(void);
static uint64_t g_uc_dbg_trace_import = UINT64_MAX;
static uint64_t g_uc_dbg_trace_steps = 0;
static uint64_t g_uc_dbg_trace_remaining = 0;
static uint64_t g_uc_dbg_trace_start_rip = 0;
static int g_uc_dbg_trace_started = 1;
static int g_uc_pending_context_valid = 0;
static LWK_AMD64_CONTEXT g_uc_pending_context;
static int g_uc_probe_trace_pending = 0;
static int g_uc_probe_trace_armed = 0;
static uint64_t g_uc_probe_trace_steps = 0;
static int g_uc_native_fast_pending = 0;
static int g_uc_native_fast_used = 0;
static unsigned g_uc_native_fast_count = 0;
#define UC_NATIVE_FAST_MAX_TRIGGERS 8
static uint64_t g_uc_native_fast_trigger_rips[UC_NATIVE_FAST_MAX_TRIGGERS];
static int g_uc_native_fast_trigger_cont[UC_NATIVE_FAST_MAX_TRIGGERS];
static size_t g_uc_native_fast_trigger_count = 0;
static int g_uc_native_fast_cont_hit = 0;
static int g_uc_native_hybrid_active = 0;
static int g_uc_native_hybrid_need_step = 0;
static unsigned g_uc_native_fast_log_count = 0;
static int g_uc_native_fast_verbose = 0;

static int uc_native_fast_trigger_is_cont(uint64_t rip) {
    for (size_t i = 0; i < g_uc_native_fast_trigger_count; ++i)
        if (g_uc_native_fast_trigger_rips[i] == rip)
            return g_uc_native_fast_trigger_cont[i];
    return 0;
}

static void uc_native_fast_add_trigger(uint64_t rip, int continuous) {
    if (!rip || g_uc_native_fast_trigger_count >= UC_NATIVE_FAST_MAX_TRIGGERS)
        return;
    for (size_t i = 0; i < g_uc_native_fast_trigger_count; ++i) {
        if (g_uc_native_fast_trigger_rips[i] == rip) {
            if (continuous) g_uc_native_fast_trigger_cont[i] = 1;
            return;
        }
    }
    size_t i = g_uc_native_fast_trigger_count++;
    g_uc_native_fast_trigger_rips[i] = rip;
    g_uc_native_fast_trigger_cont[i] = continuous;
}

static void uc_native_fast_parse_rips(const char* env_name, int continuous) {
    const char* env = getenv(env_name);
    if (!env || !*env) return;
    char buf[512];
    snprintf(buf, sizeof(buf), "%s", env);
    char* save = NULL;
    for (char* tok = strtok_r(buf, ", ", &save); tok;
         tok = strtok_r(NULL, ", ", &save)) {
        char* end = NULL;
        uint64_t rip = strtoull(tok, &end, 0);
        if (end != tok && rip)
            uc_native_fast_add_trigger(rip, continuous);
    }
}

static int uc_native_fast_site_present(uint64_t rip, const uint8_t* expect,
                                       size_t size) {
    const uint8_t* p =
        (const uint8_t*)lwk_address_space_translate_read(rip, size);
    return p && memcmp(p, expect, size) == 0;
}

/* ------------------------------------------------------------------------- */
/* Unicorn Deep Search: transfer-only block-boundary decoder.                 */
/*                                                                            */
/* UC_HOOK_BLOCK fires once per basic block, so there is no per-instruction   */
/* TF/HWBP cost.  At each boundary we decode only the tail of the previous    */
/* block to identify a call/ret/jcc/jmp and validate it against the runtime   */
/* stack/CFG transition (call pushes previous block end, ret pops the target, */
/* taken jcc/jmp target equals the next block).  Non-transfer TB splits are   */
/* ignored.  The #[DEEP_*] tree comes from the shared deep_search.c code.    */
/* ------------------------------------------------------------------------- */

typedef enum {
    UC_DF_X_NONE = 0,
    UC_DF_X_CALL,
    UC_DF_X_RET,
    UC_DF_X_JCC,
    UC_DF_X_JMP
} UC_DF_XFER_KIND;

typedef struct {
    UC_DF_XFER_KIND kind;
    int conditional;
    int indirect;
    int has_target;
    uint64_t from;
    uint64_t target;
    uint64_t fallthrough;
    uint64_t ret_imm;
    size_t len;
} UC_DF_XFER;

static size_t uc_df_prefix_len(const uint8_t* p, size_t n) {
    size_t i = 0;
    while (i < n) {
        uint8_t b = p[i];
        if (b == 0x66 || b == 0x67 || b == 0xF0 || b == 0xF2 ||
            b == 0xF3 || b == 0x2E || b == 0x36 || b == 0x3E ||
            b == 0x26 || b == 0x64 || b == 0x65 ||
            (b >= 0x40 && b <= 0x4F)) {
            ++i;
            continue;
        }
        break;
    }
    return i;
}

static int uc_df_modrm_len(const uint8_t* p, size_t n, size_t pos,
                           size_t* out) {
    if (pos >= n) return 0;
    uint8_t modrm = p[pos++];
    unsigned mod = (modrm >> 6) & 3u;
    unsigned rm = modrm & 7u;
    if (mod != 3u) {
        if (rm == 4u) {
            if (pos >= n) return 0;
            uint8_t sib = p[pos++];
            if (mod == 0u && (sib & 7u) == 5u) {
                if (pos + 4 > n) return 0;
                pos += 4;
            }
        } else if (mod == 0u && rm == 5u) {
            if (pos + 4 > n) return 0;
            pos += 4;
        }
        if (mod == 1u) {
            if (pos + 1 > n) return 0;
            pos += 1;
        } else if (mod == 2u) {
            if (pos + 4 > n) return 0;
            pos += 4;
        }
    }
    *out = pos;
    return 1;
}

static int uc_df_decode_xfer(const uint8_t* p, size_t n, uint64_t rip,
                             UC_DF_XFER* out) {
    memset(out, 0, sizeof(*out));
    out->from = rip;
    out->kind = UC_DF_X_NONE;
    size_t pos = uc_df_prefix_len(p, n);
    if (pos >= n) return 0;
    uint8_t op = p[pos++];
    int32_t rel32 = 0;
    int8_t rel8 = 0;
    size_t len = 0;

    if (op == 0xE8) {
        if (pos + 4 > n) return 0;
        len = pos + 4;
        memcpy(&rel32, p + pos, 4);
        out->kind = UC_DF_X_CALL;
        out->has_target = 1;
        out->fallthrough = rip + len;
        out->target = rip + len + (int64_t)rel32;
    } else if (op == 0xE9) {
        if (pos + 4 > n) return 0;
        len = pos + 4;
        memcpy(&rel32, p + pos, 4);
        out->kind = UC_DF_X_JMP;
        out->has_target = 1;
        out->fallthrough = rip + len;
        out->target = rip + len + (int64_t)rel32;
    } else if (op == 0xEB) {
        if (pos + 1 > n) return 0;
        len = pos + 1;
        rel8 = (int8_t)p[pos];
        out->kind = UC_DF_X_JMP;
        out->has_target = 1;
        out->fallthrough = rip + len;
        out->target = rip + len + (int64_t)rel8;
    } else if (op >= 0x70 && op <= 0x7F) {
        if (pos + 1 > n) return 0;
        len = pos + 1;
        rel8 = (int8_t)p[pos];
        out->kind = UC_DF_X_JCC;
        out->conditional = 1;
        out->has_target = 1;
        out->fallthrough = rip + len;
        out->target = rip + len + (int64_t)rel8;
    } else if (op == 0x0F) {
        if (pos >= n) return 0;
        uint8_t op2 = p[pos++];
        if (op2 < 0x80 || op2 > 0x8F) return 0;
        if (pos + 4 > n) return 0;
        len = pos + 4;
        memcpy(&rel32, p + pos, 4);
        out->kind = UC_DF_X_JCC;
        out->conditional = 1;
        out->has_target = 1;
        out->fallthrough = rip + len;
        out->target = rip + len + (int64_t)rel32;
    } else if (op == 0xC3 || op == 0xCB) {
        len = pos;
        out->kind = UC_DF_X_RET;
        out->fallthrough = rip + len;
    } else if (op == 0xC2 || op == 0xCA) {
        if (pos + 2 > n) return 0;
        len = pos + 2;
        out->ret_imm = (uint64_t)p[pos] | ((uint64_t)p[pos + 1] << 8);
        out->kind = UC_DF_X_RET;
        out->fallthrough = rip + len;
    } else if (op == 0xFF) {
        if (pos >= n) return 0;
        unsigned ext = (p[pos] >> 3) & 7u;
        if (ext != 2u && ext != 4u) return 0;
        size_t end = 0;
        if (!uc_df_modrm_len(p, n, pos, &end)) return 0;
        len = end;
        out->kind = (ext == 2u) ? UC_DF_X_CALL : UC_DF_X_JMP;
        out->indirect = 1;
        out->fallthrough = rip + len;
    } else {
        return 0;
    }
    if (len > 15) return 0;
    out->len = len;
    return 1;
}

static int uc_df_read_u64(uc_engine* uc, uint64_t address, uint64_t* out) {
    if (uc_mem_read(uc, address, out, sizeof(*out)) == UC_ERR_OK) return 1;
    const void* p = lwk_address_space_translate_read(address, sizeof(*out));
    if (p) {
        memcpy(out, p, sizeof(*out));
        return 1;
    }
    return 0;
}

static int uc_df_find_last_xfer(uc_engine* uc, uint64_t prev_addr,
                                uint64_t prev_end, uint64_t to,
                                uint64_t post_rsp, UC_DF_XFER* best) {
    if (prev_end <= prev_addr) return 0;
    uint64_t start = prev_end > 15 ? prev_end - 15 : 0;
    if (start < prev_addr) start = prev_addr;
    size_t n = (size_t)(prev_end - start);
    if (n == 0 || n > 15) return 0;
    uint8_t local[32];
    const uint8_t* p =
        (const uint8_t*)lwk_address_space_translate_read(start, n);
    if (!p) {
        if (uc_mem_read(uc, start, local, n) != UC_ERR_OK) return 0;
        p = local;
    }
    int found = 0;
    for (size_t off = 0; off < n; ++off) {
        UC_DF_XFER xfer;
        if (!uc_df_decode_xfer(p + off, n - off, start + off, &xfer))
            continue;
        if (xfer.len != n - off) continue;
        if (xfer.kind == UC_DF_X_CALL) {
            uint64_t stack_top = 0;
            if (!uc_df_read_u64(uc, post_rsp, &stack_top) ||
                stack_top != prev_end)
                continue;
            if (!xfer.indirect && xfer.target != to) continue;
        } else if (xfer.kind == UC_DF_X_RET) {
            if (post_rsp < 8 + xfer.ret_imm) continue;
            uint64_t popped = 0;
            if (!uc_df_read_u64(uc, post_rsp - 8 - xfer.ret_imm, &popped) ||
                popped != to)
                continue;
        } else if (xfer.kind == UC_DF_X_JCC ||
                   xfer.kind == UC_DF_X_JMP) {
            /* Only taken transfers are tree events; fallthrough block splits
             * are ambiguous with instruction bytes and never enter the tree.
             * Indirect jmp is not classified by deep_search (same as native). */
            if (!xfer.has_target || xfer.target != to) continue;
        } else {
            continue;
        }
        if (!found || xfer.from < best->from) {
            *best = xfer;
            found = 1;
        }
    }
    return found;
}

static int g_uc_df_have_prev = 0;
static uint64_t g_uc_df_prev_addr = 0;
static uint64_t g_uc_df_prev_size = 0;
static uint64_t g_uc_df_start_rip = 0;
static int g_uc_df_started = 1;
static int g_uc_df_stop_on_done = 0;

/* Debug/range probe: log the first block whose address falls in
 * LWK_UC_PROBE_RANGE=0xSTART:0xEND and the decoded predecessor transfer. */
static int g_uc_range_probe = 0;
static int g_uc_range_stop = 1;
static int g_uc_range_hit = 0;
static uint64_t g_uc_range_count = 1;
static uint64_t g_uc_range_seen = 0;
static uint64_t g_uc_range_lo = 0;
static uint64_t g_uc_range_hi = 0;
static int g_uc_range_prev_valid = 0;
static uint64_t g_uc_range_prev_addr = 0;
static uint64_t g_uc_range_prev_size = 0;
#define UC_RANGE_RING 32
static struct {
    uint64_t addr;
    uint32_t size;
} g_uc_range_ring[UC_RANGE_RING];
static unsigned g_uc_range_ring_count = 0;

static void uc_range_probe_block_hook(uc_engine* uc, uint64_t address,
                                      uint32_t size, void* user) {
    (void)user;
    if (!g_uc_range_probe) return;
    if (address >= g_uc_range_lo && address <= g_uc_range_hi &&
        g_uc_range_seen < g_uc_range_count) {
        ++g_uc_range_seen;
        if (g_uc_range_seen == 1) {
            g_uc_range_hit = 1;
            uint64_t rsp = 0;
            (void)uc_reg_read(uc, UC_X86_REG_RSP, &rsp);
            GPR_SNAPSHOT snap;
            uc_read_snapshot(uc, &snap);
            fprintf(stderr, "[UNICORN_RANGE_HIT] rip=0x%016" PRIX64
                            " size=0x%X rsp=0x%016" PRIX64
                            " rflags=0x%016" PRIX64
                            " rax=0x%016" PRIX64 " rbx=0x%016" PRIX64
                            " rcx=0x%016" PRIX64 " rdx=0x%016" PRIX64 "\n",
                    address, size, rsp, snap.rflags, snap.gpr[0], snap.gpr[3],
                    snap.gpr[1], snap.gpr[2]);
            unsigned history = g_uc_range_ring_count < UC_RANGE_RING
                ? g_uc_range_ring_count : UC_RANGE_RING;
            for (unsigned i = 0; i < history; ++i) {
                unsigned idx =
                    (g_uc_range_ring_count - 1 - i) % UC_RANGE_RING;
                fprintf(stderr, "[UNICORN_RANGE_HIST] n=%u block=0x%016"
                                PRIX64 " size=0x%X\n",
                        i + 1, g_uc_range_ring[idx].addr,
                        g_uc_range_ring[idx].size);
            }
            if (g_uc_range_prev_valid) {
                uint64_t prev_end =
                    g_uc_range_prev_addr + g_uc_range_prev_size;
                UC_DF_XFER xfer;
                int found = uc_df_find_last_xfer(uc, g_uc_range_prev_addr,
                                                 prev_end, address, rsp,
                                                 &xfer);
                fprintf(stderr, "[UNICORN_RANGE_EDGE] prev_block=0x%016"
                                PRIX64 " prev_size=0x%X prev_end=0x%016"
                                PRIX64 " found=%d from=0x%016" PRIX64
                                " kind=%d conditional=%d indirect=%d"
                                " target=0x%016" PRIX64
                                " fallthrough=0x%016" PRIX64 "\n",
                        g_uc_range_prev_addr, g_uc_range_prev_size, prev_end,
                        found, found ? xfer.from : 0,
                        found ? (int)xfer.kind : -1,
                        found ? xfer.conditional : 0,
                        found ? xfer.indirect : 0,
                        found ? xfer.target : 0,
                        found ? xfer.fallthrough : 0);
            }
        } else {
            fprintf(stderr, "[UNICORN_RANGE_BLOCK] n=%" PRIu64
                            " rip=0x%016" PRIX64 " size=0x%X\n",
                    g_uc_range_seen, address, size);
        }
        if (g_uc_range_stop && g_uc_range_seen >= g_uc_range_count) {
            g_uc_run.halt_reason = 6;
            (void)uc_emu_stop(uc);
            return;
        }
    }
    unsigned slot = g_uc_range_ring_count % UC_RANGE_RING;
    g_uc_range_ring[slot].addr = address;
    g_uc_range_ring[slot].size = size;
    ++g_uc_range_ring_count;
    g_uc_range_prev_addr = address;
    g_uc_range_prev_size = size;
    g_uc_range_prev_valid = 1;
}

static void uc_df_block_hook(uc_engine* uc, uint64_t address, uint32_t size,
                             void* user) {
    (void)user;
    if (!g_df_enabled) return;
    if (g_uc_df_start_rip && !g_uc_df_started) {
        if (address != g_uc_df_start_rip) return;
        g_uc_df_started = 1;
        g_uc_df_have_prev = 0;
        fprintf(stderr, "[UNICORN_DEEPSEARCH_START] rip=0x%016" PRIX64 "\n",
                address);
        deep_search_unicorn_start((uintptr_t)address);
        g_uc_df_prev_addr = address;
        g_uc_df_prev_size = size;
        g_uc_df_have_prev = 1;
        return;
    }
    if (deep_search_is_done()) {
        if (g_uc_df_stop_on_done) {
            g_uc_run.halt_reason = 5;
            (void)uc_emu_stop(uc);
        }
        return;
    }
    uint64_t rsp = 0;
    (void)uc_reg_read(uc, UC_X86_REG_RSP, &rsp);
    GPR_SNAPSHOT post;
    memset(&post, 0, sizeof(post));
    post.rip = address;
    post.gpr[4] = rsp;
    const char* regs_env = getenv("LWK_DEEPSEARCH_REG_SNAPSHOT");
    if (regs_env && *regs_env) uc_read_snapshot(uc, &post);

    int have_prev = g_uc_df_have_prev;
    uint64_t prev_addr = g_uc_df_prev_addr;
    uint64_t prev_end = g_uc_df_prev_addr + g_uc_df_prev_size;
    g_uc_df_prev_addr = address;
    g_uc_df_prev_size = size;
    g_uc_df_have_prev = 1;
    if (!have_prev) return;

    UC_DF_XFER xfer;
    int found = uc_df_find_last_xfer(uc, prev_addr, prev_end, address, rsp,
                                     &xfer);
    if (found) {
        deep_search_unicorn_on_block_edge(xfer.from, address, &post, 1);
        return;
    }
    if (!(prev_addr >= g_image_base && prev_addr < g_image_end) ||
        !(address >= g_image_base && address < g_image_end)) {
        deep_search_unicorn_on_block_edge(prev_addr, address, &post, 0);
    }
}

static void uc_dbg_trace_hook(uc_engine* uc, uint64_t address, uint32_t size,
                              void* user) {
    (void)size; (void)user;
    if (g_uc_dbg_trace_start_rip && !g_uc_dbg_trace_started) {
        if (address != g_uc_dbg_trace_start_rip) return;
        g_uc_dbg_trace_started = 1;
        g_uc_dbg_trace_remaining = g_uc_dbg_trace_steps;
        fprintf(stderr, "[UNICORN_TRACE_START] rip=0x%016" PRIX64
                        " steps=%llu\n", address,
                (unsigned long long)g_uc_dbg_trace_steps);
    }
    if (!g_uc_dbg_trace_remaining || address < g_image_base ||
        address >= g_image_end)
        return;
    GPR_SNAPSHOT cur;
    uc_read_snapshot(uc, &cur);
    fprintf(stderr, "[UNICORN_TRACE] n=%llu rip=0x%016" PRIX64
                    " rflags=0x%016" PRIX64 " rax=0x%016" PRIX64
                    " rcx=0x%016" PRIX64 " rdx=0x%016" PRIX64
                    " rbx=0x%016" PRIX64 " rsp=0x%016" PRIX64
                    " rbp=0x%016" PRIX64 " rsi=0x%016" PRIX64
                    " rdi=0x%016" PRIX64 " r8=0x%016" PRIX64
                    " r9=0x%016" PRIX64 " r10=0x%016" PRIX64
                    " r11=0x%016" PRIX64 " r12=0x%016" PRIX64
                    " r13=0x%016" PRIX64 " r14=0x%016" PRIX64
                    " r15=0x%016" PRIX64 "\n",
            (unsigned long long)(g_uc_dbg_trace_steps -
                                 g_uc_dbg_trace_remaining),
            address, cur.rflags, cur.gpr[0], cur.gpr[1], cur.gpr[2],
            cur.gpr[3], cur.gpr[4], cur.gpr[5], cur.gpr[6], cur.gpr[7],
            cur.gpr[8], cur.gpr[9], cur.gpr[10], cur.gpr[11], cur.gpr[12],
            cur.gpr[13], cur.gpr[14], cur.gpr[15]);
    --g_uc_dbg_trace_remaining;
}

static const int g_uc_reg_ids[16] = {
    UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
    UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11,
    UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
};

typedef struct _UC_RANGE {
    uint64_t base;
    uint64_t end;
} UC_RANGE;

#define UC_MAX_MAPPED 4096
static UC_RANGE g_uc_mapped[UC_MAX_MAPPED];
static size_t g_uc_mapped_count;

static void uc_read_snapshot(uc_engine* uc, GPR_SNAPSHOT* out) {
    memset(out, 0, sizeof(*out));
    for (unsigned i = 0; i < 16; ++i) {
        uint64_t value = 0;
        if (uc_reg_read(uc, g_uc_reg_ids[i], &value) == UC_ERR_OK)
            out->gpr[i] = value;
    }
    uint64_t rip = 0;
    uint64_t flags = 0;
    (void)uc_reg_read(uc, UC_X86_REG_RIP, &rip);
    (void)uc_reg_read(uc, UC_X86_REG_EFLAGS, &flags);
    out->rip = rip;
    out->rflags = flags;
}

static void uc_range_add(uint64_t base, uint64_t end) {
    if (g_uc_mapped_count < UC_MAX_MAPPED) {
        g_uc_mapped[g_uc_mapped_count].base = base;
        g_uc_mapped[g_uc_mapped_count].end = end;
        ++g_uc_mapped_count;
    }
}

typedef struct _UC_REGION {
    uint64_t base;
    uint64_t end;
    void* host;
    size_t size;
} UC_REGION;

/* Unicorn x86_64 uses TARGET_PHYS_ADDR_SPACE_BITS=52 for linear/physical
 * addresses (paging is off in this backend), so a guest VA above bit 51 is
 * truncated before the RAM lookup.  Map every region at its 52-bit alias and
 * keep guest VA translation in LWK's own tables. */
#define UC_PHYS_MASK UINT64_C(0xFFFFFFFFFFFFF)
static uint64_t uc_phys_addr(uint64_t guest_va) {
    return guest_va & UC_PHYS_MASK;
}

static int uc_region_cmp(const void* a, const void* b) {
    const UC_REGION* x = (const UC_REGION*)a;
    const UC_REGION* y = (const UC_REGION*)b;
    if (x->size < y->size) return -1;
    if (x->size > y->size) return 1;
    return x->base < y->base ? -1 : (x->base > y->base);
}

/* Map every harness region page-rounded, splitting around islands already
 * mapped (aliases and overlapping section rounding are skipped naturally). */
static int uc_map_regions(uc_engine* uc) {
    size_t count = lwk_address_space_region_count();
    size_t mem_count = lwk_mem_region_count();
    if (!count && !mem_count) return -1;
    UC_REGION* regions = calloc(count + mem_count + 1, sizeof(UC_REGION));
    if (!regions) return -1;
    size_t used = 0;
    /* Do not pre-map the whole kernel object arena.  A section view is
     * registered inside the arena VA range but backed by the file data
     * (`lwk_section_map_view`), not by the arena's mmap; mapping the arena
     * wholesale would pin Unicorn's view pages to the stale arena backing.
     * Register the individual regions instead so lazy/pending mapping always
     * uses the current region's host_base. */
    for (size_t i = 0; i < count; ++i) {
        const LwkGuestRegion* r = lwk_address_space_region_at(i);
        if (!r || !r->host_base || !r->size) continue;
        if (r->region_class == LWK_REGION_KERNEL_EXPORT) continue;
        if (r->guest_base & 0xFFFu) continue;
        size_t span = (r->size + 0xFFFu) & ~(size_t)0xFFFu;
        regions[used].base = uc_phys_addr(r->guest_base);
        regions[used].end = regions[used].base + span;
        regions[used].host = r->host_base;
        regions[used].size = span;
        ++used;
    }
    for (size_t i = 0; i < mem_count; ++i) {
        const lwk_memory_region_t* r = lwk_mem_region_at(i);
        if (!r || !r->host_base || !r->size) continue;
        if (r->guest_base & 0xFFFu) continue;
        size_t span = (r->size + 0xFFFu) & ~(size_t)0xFFFu;
        regions[used].base = uc_phys_addr(r->guest_base);
        regions[used].end = regions[used].base + span;
        regions[used].host = r->host_base;
        regions[used].size = span;
        ++used;
    }
    qsort(regions, used, sizeof(UC_REGION), uc_region_cmp);
    int result = 0;
    for (size_t i = 0; i < used && result == 0; ++i) {
        uint64_t cursor = regions[i].base;
        while (cursor < regions[i].end) {
            int covered = 0;
            for (size_t j = 0; j < g_uc_mapped_count; ++j) {
                if (g_uc_mapped[j].base <= cursor &&
                    g_uc_mapped[j].end > cursor) {
                    cursor = g_uc_mapped[j].end;
                    covered = 1;
                    break;
                }
            }
            if (covered) continue;
            uint64_t gap_end = regions[i].end;
            for (size_t j = 0; j < g_uc_mapped_count; ++j) {
                if (g_uc_mapped[j].base > cursor &&
                    g_uc_mapped[j].base < gap_end)
                    gap_end = g_uc_mapped[j].base;
            }
            if (gap_end > cursor) {
                void* host = (uint8_t*)regions[i].host +
                             (cursor - regions[i].base);
                uc_err err = uc_mem_map_ptr(uc, cursor, gap_end - cursor,
                                            UC_PROT_ALL, host);
                if (err != UC_ERR_OK) {
                    fprintf(stderr,
                            "[UNICORN_MAP_FAIL] base=0x%016" PRIX64
                            " size=0x%016" PRIX64 " err=%s\n",
                            cursor, gap_end - cursor, uc_strerror(err));
                    result = -1;
                    break;
                }
                uc_range_add(cursor, gap_end);
                cursor = gap_end;
            }
        }
    }
    free(regions);
    return result;
}

static int uc_map_pool_region(uc_engine* uc) {
    extern int kernel_pool_is_mapped(void);
    extern uint64_t kernel_pool_guest_base(void);
    extern size_t kernel_pool_total_size(void);
    extern void* kernel_pool_backing_ptr(void);
    if (!kernel_pool_is_mapped()) return 0;
    uint64_t base = kernel_pool_guest_base();
    size_t size = kernel_pool_total_size();
    void* backing = kernel_pool_backing_ptr();
    if (!base || !size || !backing || (base & 0xFFFu)) return 0;
    size_t span = (size + 0xFFFu) & ~(size_t)0xFFFu;
    uint64_t phys = uc_phys_addr(base);
    uint64_t end = phys + span;
    uint64_t cursor = phys;
    while (cursor < end) {
        int covered = 0;
        for (size_t j = 0; j < g_uc_mapped_count; ++j) {
            if (g_uc_mapped[j].base <= cursor &&
                g_uc_mapped[j].end > cursor) {
                cursor = g_uc_mapped[j].end;
                covered = 1;
                break;
            }
        }
        if (covered) continue;
        uint64_t gap_end = end;
        for (size_t j = 0; j < g_uc_mapped_count; ++j) {
            if (g_uc_mapped[j].base > cursor &&
                g_uc_mapped[j].base < gap_end)
                gap_end = g_uc_mapped[j].base;
        }
        if (gap_end > cursor) {
            void* host = (uint8_t*)backing + (cursor - phys);
            uc_err err = uc_mem_map_ptr(uc, cursor, gap_end - cursor,
                                        UC_PROT_ALL, host);
            if (err != UC_ERR_OK) {
                fprintf(stderr, "[UNICORN_MAP_POOL_FAIL] base=0x%016" PRIX64
                                " size=0x%016" PRIX64 " err=%s\n",
                        cursor, gap_end - cursor, uc_strerror(err));
                return -1;
            }
            uc_range_add(cursor, gap_end);
            cursor = gap_end;
        }
    }
    return 0;
}

static int uc_map_pending_regions(uc_engine* uc) {
    size_t before = g_uc_mapped_count;
    (void)uc_map_regions(uc);
    (void)uc_map_pool_region(uc);
    return g_uc_mapped_count != before ? 1 : 0;
}

static uint8_t g_uc_host_stack[0x20000] __attribute__((aligned(64)));
extern uint64_t lwk_uc_asm_call_ms(void* fn, uint64_t a1, uint64_t a2,
                                   uint64_t a3, uint64_t a4,
                                   void* host_rsp, uint64_t guest_rax);
extern void lwk_uc_return_trampoline(void);

typedef struct _UC_NATIVE_CTX {
    uint64_t gpr[16];
    uint64_t rip;
    uint64_t rflags;
    uint8_t xmm[16][16];
    uint32_t mxcsr;
    uint32_t pad;
} UC_NATIVE_CTX;

static void lwk_uc_native_enter(const UC_NATIVE_CTX* ctx);

__asm__(
".text\n"
".globl lwk_uc_asm_call_ms\n"
".type lwk_uc_asm_call_ms,@function\n"
"lwk_uc_asm_call_ms:\n"
/* Win64 host stubs see the same incoming RAX as the native binding path;
 * otherwise null/void stubs would return a host pointer left by the
 * trampoline (the original implementation used RAX as host_rsp scratch). */
"    movq 8(%rsp), %rax\n"
"    pushq %r15\n"
"    movq %rsp, %r15\n"
"    movq %r9, %r11\n"
"    movq %r8, %r9\n"
"    movq %rcx, %r8\n"
"    movq %rsi, %rcx\n"
"    movq %r11, %rsp\n"
"    jmp *%rdi\n"
".size lwk_uc_asm_call_ms, .-lwk_uc_asm_call_ms\n"
".globl lwk_uc_return_trampoline\n"
".type lwk_uc_return_trampoline,@function\n"
"lwk_uc_return_trampoline:\n"
"    movq %r15, %rsp\n"
"    popq %r15\n"
"    retq\n"
".size lwk_uc_return_trampoline, .-lwk_uc_return_trampoline\n"
".globl lwk_uc_native_enter\n"
".type lwk_uc_native_enter,@function\n"
"lwk_uc_native_enter:\n"
/* RDI points to UC_NATIVE_CTX: gpr[0..15] (0..120), rip(128), rflags(136),
 * xmm[16] (144..399), mxcsr(400).  Host callee-saved state is already held by
 * the sigsetjmp frame; a signal handler longjmps back to it. */
"    movq 128(%rdi), %rax\n"
"    movq %rax, lwk_uc_native_target_rip(%rip)\n"
"    ldmxcsr 400(%rdi)\n"
"    movdqu 144(%rdi), %xmm0\n"
"    movdqu 160(%rdi), %xmm1\n"
"    movdqu 176(%rdi), %xmm2\n"
"    movdqu 192(%rdi), %xmm3\n"
"    movdqu 208(%rdi), %xmm4\n"
"    movdqu 224(%rdi), %xmm5\n"
"    movdqu 240(%rdi), %xmm6\n"
"    movdqu 256(%rdi), %xmm7\n"
"    movdqu 272(%rdi), %xmm8\n"
"    movdqu 288(%rdi), %xmm9\n"
"    movdqu 304(%rdi), %xmm10\n"
"    movdqu 320(%rdi), %xmm11\n"
"    movdqu 336(%rdi), %xmm12\n"
"    movdqu 352(%rdi), %xmm13\n"
"    movdqu 368(%rdi), %xmm14\n"
"    movdqu 384(%rdi), %xmm15\n"
"    pushq 136(%rdi)\n"
"    popfq\n"
"    movq 0(%rdi), %rax\n"
"    movq 8(%rdi), %rcx\n"
"    movq 16(%rdi), %rdx\n"
"    movq 24(%rdi), %rbx\n"
"    movq 40(%rdi), %rbp\n"
"    movq 48(%rdi), %rsi\n"
"    movq 64(%rdi), %r8\n"
"    movq 72(%rdi), %r9\n"
"    movq 80(%rdi), %r10\n"
"    movq 88(%rdi), %r11\n"
"    movq 96(%rdi), %r12\n"
"    movq 104(%rdi), %r13\n"
"    movq 112(%rdi), %r14\n"
"    movq 120(%rdi), %r15\n"
"    movq 32(%rdi), %rsp\n"
"    movq 56(%rdi), %rdi\n"
"    jmp *lwk_uc_native_target_rip(%rip)\n"
".size lwk_uc_native_enter, .-lwk_uc_native_enter\n"
);
asm(".bss\n"
    ".align 8\n"
    ".globl lwk_uc_native_target_rip\n"
    "lwk_uc_native_target_rip:\n"
    ".zero 8\n"
    ".text\n");

static uint64_t uc_call_host_ms(uc_engine* uc, void* host, uint64_t rcx,
                                uint64_t rdx, uint64_t r8, uint64_t r9,
                                uint64_t guest_rsp) {
    const size_t window = HOST_BINDING_ARG_WINDOW;
    uint8_t args_copy[HOST_BINDING_ARG_WINDOW];
    memset(args_copy, 0, sizeof(args_copy));
    size_t copy_len = window;
    uint64_t src = guest_rsp + 8;
    if (g_guest_stack.registered) {
        uint64_t stack_end = g_guest_stack.guest_base + g_guest_stack.size;
        if (src < g_guest_stack.guest_base || src >= stack_end)
            copy_len = 0;
        else if (stack_end - src < window)
            copy_len = (size_t)(stack_end - src);
    }
    if (copy_len &&
        uc_mem_read(uc, src, args_copy, copy_len) != UC_ERR_OK)
        copy_len = 0;
    uintptr_t top = (uintptr_t)g_uc_host_stack + sizeof(g_uc_host_stack);
    uintptr_t host_rsp = (top - window - 8) & ~(uintptr_t)0xF;
    /* Win64 entry alignment: RSP % 16 == 8. */
    if ((host_rsp & 0xF) != 8) host_rsp -= 8;
    memset((void*)(host_rsp + 8), 0, window);
    memcpy((void*)(host_rsp + 8), args_copy, copy_len);
    *(uint64_t*)host_rsp = (uint64_t)(uintptr_t)&lwk_uc_return_trampoline;
    uint64_t guest_rax = 0;
    (void)uc_reg_read(uc, UC_X86_REG_RAX, &guest_rax);
    return lwk_uc_asm_call_ms(host, rcx, rdx, r8, r9, (void*)host_rsp,
                              guest_rax);
}

static const int g_uc_xmm_reg_ids[16] = {
    UC_X86_REG_XMM0, UC_X86_REG_XMM1, UC_X86_REG_XMM2, UC_X86_REG_XMM3,
    UC_X86_REG_XMM4, UC_X86_REG_XMM5, UC_X86_REG_XMM6, UC_X86_REG_XMM7,
    UC_X86_REG_XMM8, UC_X86_REG_XMM9, UC_X86_REG_XMM10, UC_X86_REG_XMM11,
    UC_X86_REG_XMM12, UC_X86_REG_XMM13, UC_X86_REG_XMM14, UC_X86_REG_XMM15,
};

static void uc_read_amd64_context(uc_engine* uc, LWK_AMD64_CONTEXT* out) {
    memset(out, 0, sizeof(*out));
    GPR_SNAPSHOT snap;
    uc_read_snapshot(uc, &snap);
    memcpy(&out->rax, snap.gpr, sizeof(snap.gpr));
    out->rip = snap.rip;
    out->rflags = snap.rflags;
    for (unsigned i = 0; i < 16; ++i)
        (void)uc_reg_read(uc, g_uc_xmm_reg_ids[i], out->xmm[i]);
}

static void uc_write_amd64_context(uc_engine* uc,
                                   const LWK_AMD64_CONTEXT* in) {
    const uint64_t gpr[16] = {
        in->rax, in->rcx, in->rdx, in->rbx, in->rsp, in->rbp, in->rsi,
        in->rdi, in->r8, in->r9, in->r10, in->r11, in->r12, in->r13,
        in->r14, in->r15
    };
    for (unsigned i = 0; i < 16; ++i)
        (void)uc_reg_write(uc, g_uc_reg_ids[i], &gpr[i]);
    (void)uc_reg_write(uc, UC_X86_REG_RIP, &in->rip);
    (void)uc_reg_write(uc, UC_X86_REG_EFLAGS, &in->rflags);
    for (unsigned i = 0; i < 16; ++i)
        (void)uc_reg_write(uc, g_uc_xmm_reg_ids[i], in->xmm[i]);
}

static int uc_dispatch_import(uc_engine* uc, uint64_t address) {
    void* host = lwk_import_host_target((uintptr_t)address);
    if (!host) return 0;
    if ((uintptr_t)host == (uintptr_t)&DbgPrompt) {
        LWK_GUEST_EXCEPTION exc = {
            LWK_EXCEPTION_BREAKPOINT, address, 0, 0, 0, 0
        };
        LWK_AMD64_CONTEXT before, after;
        uint64_t est = 0;
        uc_read_amd64_context(uc, &before);
        before.rip = address;
        before.rflags &= ~(UINT64_C(0x100) | UINT64_C(0x10000));
        LWK_EXCEPTION_DISPATCH_RESULT dr =
            lwk_exception_dispatch(&exc, &before, &after, &est);
        if (dr == LWK_EXCEPTION_DISPATCH_CONTINUE_EXECUTION) {
            fprintf(stderr, "[UNICORN_DBGPROMPT] guest_va=0x%016" PRIX64
                            " dispatch=%d est=0x%016" PRIX64
                            " after_rip=0x%016" PRIX64
                            " after_rsp=0x%016" PRIX64 "\n",
                    address, (int)dr, est, after.rip, after.rsp);
            g_uc_pending_context = after;
            g_uc_pending_context_valid = 1;
            return 1;
        }
    }
    uint64_t rcx = 0, rdx = 0, r8 = 0, r9 = 0;
    (void)uc_reg_read(uc, UC_X86_REG_RCX, &rcx);
    (void)uc_reg_read(uc, UC_X86_REG_RDX, &rdx);
    (void)uc_reg_read(uc, UC_X86_REG_R8, &r8);
    (void)uc_reg_read(uc, UC_X86_REG_R9, &r9);
    uint64_t guest_rsp = 0;
    (void)uc_reg_read(uc, UC_X86_REG_RSP, &guest_rsp);
    uint64_t ret = uc_call_host_ms(uc, host, rcx, rdx, r8, r9, guest_rsp);
    (void)uc_map_pending_regions(uc);
    if (g_uc_run.fast_mode &&
        (getenv("LWK_UC_LOG_ALL_IMPORTS") ||
         g_uc_run.import_calls < 512 ||
         (g_uc_run.import_calls % 100) == 0))
        fprintf(stderr, "[UNICORN_IMPORT] n=%llu step=%llu guest=0x%016" PRIX64
                        " host=%p rcx=0x%016" PRIX64 " rdx=0x%016" PRIX64
                        " r8=0x%016" PRIX64 " r9=0x%016" PRIX64
                        " ret=0x%016" PRIX64 "\n",
                (unsigned long long)(g_uc_run.import_calls + 1),
                (unsigned long long)g_uc_run.steps,
                address, host, rcx, rdx, r8, r9, ret);
    (void)uc_reg_write(uc, UC_X86_REG_RAX, &ret);
    /* Kernemul redirect semantics: only RAX changes.  The other guest
     * registers live in the engine and were never touched by the host call. */
    uint64_t rsp = 0;
    (void)uc_reg_read(uc, UC_X86_REG_RSP, &rsp);
    uint64_t return_address = 0;
    if (uc_mem_read(uc, rsp, &return_address, sizeof(return_address)) != UC_ERR_OK)
        return 0;
    (void)uc_reg_write(uc, UC_X86_REG_RIP, &return_address);
    rsp += sizeof(return_address);
    (void)uc_reg_write(uc, UC_X86_REG_RSP, &rsp);
    uc_maybe_refresh_kuser();
    ++g_uc_run.import_calls;
    if (g_uc_dbg_trace_import != UINT64_MAX &&
        g_uc_run.import_calls == g_uc_dbg_trace_import) {
        g_uc_dbg_trace_remaining = g_uc_dbg_trace_steps;
        fprintf(stderr, "[UNICORN_TRACE_START] import=%llu rip=0x%016" PRIX64
                        " steps=%llu\n",
                (unsigned long long)g_uc_run.import_calls,
                return_address, (unsigned long long)g_uc_dbg_trace_steps);
    }
    return 1;
}

static const int g_uc_nv_reg_ids[8] = {
    UC_X86_REG_RBX, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
    UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15
};

static void uc_fn_block_hook(uc_engine* uc, uint64_t address, uint32_t size,
                             void* user) {
    (void)user;
    if (!g_uc_fn_mode || !g_uc_fn_path_fp) return;
    uint64_t rsp = 0;
    (void)uc_reg_read(uc, UC_X86_REG_RSP, &rsp);
    fprintf(g_uc_fn_path_fp, "%llx %x %llx\n",
            (unsigned long long)address, size, (unsigned long long)rsp);
}

static int uc_fn_decode_call_target(uc_engine* uc, uint64_t address,
                                    uint32_t size, uint64_t* target_out) {
    uint8_t b[16] = {0};
    if (uc_mem_read(uc, address, b, sizeof(b)) != UC_ERR_OK) return 0;
    size_t off = 0;
    while (off < sizeof(b) && (b[off] & 0xF0) == 0x40) ++off;
    if (off >= sizeof(b)) return 0;
    uint8_t rex = off ? b[off - 1] : 0;
    if (b[off] == 0xE8 && off + 5 <= sizeof(b)) {
        int32_t rel = 0;
        memcpy(&rel, b + off + 1, sizeof(rel));
        *target_out = address + size + (int64_t)rel;
        return 1;
    }
    if (b[off] != 0xFF || off + 1 >= sizeof(b) ||
        ((b[off + 1] >> 3) & 7u) != 2u)
        return 0;
    uint8_t modrm = b[off + 1];
    uint8_t mod = modrm >> 6;
    uint8_t rm = modrm & 7u;
    if (mod == 3) {
        unsigned ridx = rm + ((rex & 1u) ? 8u : 0u);
        if (ridx >= 16u) return 0;
        (void)uc_reg_read(uc, g_uc_reg_ids[ridx], target_out);
        return 1;
    }
    const uint8_t* p = b + off + 2;
    uint64_t addr = 0;
    int have_base = 0, have_index = 0;
    unsigned base_idx = 0, index_idx = 0, scale = 1;
    int64_t disp = 0;
    unsigned rex_b = rex & 1u, rex_x = (rex >> 1) & 1u;
    if (rm == 4) {
        if (p >= b + sizeof(b)) return 0;
        uint8_t sib = *p++;
        scale = 1u << (sib >> 6);
        unsigned sib_base = sib & 7u;
        unsigned sib_index = (sib >> 3) & 7u;
        if (mod == 0 && sib_base == 5 && !rex_b) {
            have_base = 0;
            disp = (int32_t)(p[0] | (p[1] << 8) | (p[2] << 16) | (p[3] << 24));
        } else {
            have_base = 1;
            base_idx = sib_base + rex_b * 8u;
        }
        if (sib_index != 4 || rex_x) {
            have_index = 1;
            index_idx = sib_index + rex_x * 8u;
        }
    } else if (mod == 0 && rm == 5) {
        int32_t d = (int32_t)(p[0] | (p[1] << 8) | (p[2] << 16) | (p[3] << 24));
        addr = address + size + (int64_t)d;
        have_base = have_index = 0;
        uint64_t memval = 0;
        if (uc_mem_read(uc, addr, &memval, sizeof(memval)) != UC_ERR_OK) {
            *target_out = 0;
            return 1;
        }
        *target_out = memval;
        return 1;
    } else {
        have_base = 1;
        base_idx = rm + rex_b * 8u;
    }
    if (have_base && mod != 0 && mod != 1 && mod != 2) return 0;
    if (mod == 1) {
        disp += (int8_t)p[0];
    } else if (mod == 2) {
        disp += (int32_t)(p[0] | (p[1] << 8) | (p[2] << 16) | (p[3] << 24));
    } else if (rm == 4 && mod == 0 && have_base) {
        /* no displacement */
    } else if (rm == 4 && mod == 0 && !have_base) {
        /* disp32 already read above */
    }
    if (have_base) {
        uint64_t v = 0;
        (void)uc_reg_read(uc, g_uc_reg_ids[base_idx], &v);
        addr += v;
    }
    if (have_index) {
        uint64_t v = 0;
        (void)uc_reg_read(uc, g_uc_reg_ids[index_idx], &v);
        addr += v * scale;
    }
    addr += (uint64_t)disp;
    uint64_t memval = 0;
    if (uc_mem_read(uc, addr, &memval, sizeof(memval)) != UC_ERR_OK) {
        *target_out = 0;
        return 1;
    }
    *target_out = memval;
    return 1;
}

static int uc_fn_target_is_executable(uint64_t target) {
    if (!target) return 0;
    if (target >= g_image_base && target < g_image_end) return 1;
    if (target >= UINT64_C(0xFFFF800000000000)) return 1;
    if (lwk_address_space_lookup_guest(target) != NULL) return 1;
    return 0;
}

static void uc_fn_code_hook(uc_engine* uc, uint64_t address, uint32_t size,
                            void* user) {
    (void)size;
    (void)user;
    if (!g_uc_fn_mode) return;
    uint64_t rsp = 0;
    (void)uc_reg_read(uc, UC_X86_REG_RSP, &rsp);
    if (!g_uc_fn_initial_nv_valid) {
        for (int i = 0; i < 8; ++i)
            (void)uc_reg_read(uc, g_uc_nv_reg_ids[i], &g_uc_fn_initial_nv[i]);
        g_uc_fn_entry_rsp = rsp;
        g_uc_fn_initial_nv_valid = 1;
    }
    // In fn-entry discovery, kernel/module calls are opaque: simulate a
    // return-zero so the function's own path is not diverted into ntoskrnl.
    if (address >= UINT64_C(0xFFFF800000000000)) {
        uint64_t retaddr = 0;
        if (uc_mem_read(uc, rsp, &retaddr, sizeof(retaddr)) == UC_ERR_OK &&
            retaddr) {
            uint64_t nrsp = rsp + 8;
            uint64_t zero = 0;
            (void)uc_reg_write(uc, UC_X86_REG_RSP, &nrsp);
            (void)uc_reg_write(uc, UC_X86_REG_RIP, &retaddr);
            (void)uc_reg_write(uc, UC_X86_REG_RAX, &zero);
            g_uc_run.redirect = 1;
            (void)uc_emu_stop(uc);
            return;
        }
    }
    ++g_uc_fn_steps;
    if (g_uc_fn_max_steps && g_uc_fn_steps > g_uc_fn_max_steps) {
        g_uc_run.halt_reason = 2;
        (void)uc_emu_stop(uc);
        return;
    }
    {
        uint64_t call_target = 0;
        if (uc_fn_decode_call_target(uc, address, size, &call_target) &&
            !uc_fn_target_is_executable(call_target)) {
            uint64_t ret = address + size;
            uint64_t zero = 0;
            (void)uc_reg_write(uc, UC_X86_REG_RAX, &zero);
            (void)uc_reg_write(uc, UC_X86_REG_RIP, &ret);
            g_uc_run.redirect = 1;
            (void)uc_emu_stop(uc);
            fprintf(stderr,
                    "[UNICORN_FN_STEP_OVER] rip=0x%016" PRIX64
                    " target=0x%016" PRIX64 " ret=0x%016" PRIX64
                    " steps=%llu\n",
                    address, call_target, ret,
                    (unsigned long long)g_uc_fn_steps);
            return;
        }
    }
    if (rsp < g_uc_fn_entry_rsp) g_uc_fn_lowered = 1;
    uint64_t frame_rsp = g_uc_fn_boundary
        ? (g_uc_fn_entry_rsp - g_uc_fn_boundary) : 0;
    if (g_uc_fn_lowered && frame_rsp && g_uc_fn_have_prev &&
        g_uc_fn_prev_rsp == frame_rsp && rsp > frame_rsp) {
        g_uc_fn_epilogue_start = g_uc_fn_prev_va;
    }
    if (g_uc_fn_lowered && rsp == g_uc_fn_entry_rsp) {
        uint8_t b[8] = {0};
        (void)uc_mem_read(uc, address, b, sizeof(b));
        int is_ret = (b[0] == 0xC3 || b[0] == 0xC2);
        int is_jmp_ind =
            (b[0] == 0xFF && (b[1] & 0x38) == 0x20) ||
            (b[0] == 0x41 || b[0] == 0x48 || b[0] == 0x49) &&
                b[1] == 0xFF && (b[2] & 0x38) == 0x20;
        int is_jmp_direct = 0;
        if (b[0] == 0xE9 && size >= 5) {
            int32_t disp = 0;
            memcpy(&disp, b + 1, sizeof(disp));
            uint64_t tgt = address + 5 + (int64_t)disp;
            if (tgt < g_image_base || tgt >= g_image_end) is_jmp_direct = 1;
        } else if (b[0] == 0xEB && size >= 2) {
            int8_t disp = (int8_t)b[1];
            uint64_t tgt = address + 2 + (int64_t)disp;
            if (tgt < g_image_base || tgt >= g_image_end) is_jmp_direct = 1;
        }
        if (is_ret || is_jmp_ind || is_jmp_direct) {
            uint64_t ret_slot = 0;
            (void)uc_mem_read(uc, rsp, &ret_slot, sizeof(ret_slot));
            int nv_ok = 1;
            for (int i = 0; i < 8; ++i) {
                uint64_t v = 0;
                (void)uc_reg_read(uc, g_uc_nv_reg_ids[i], &v);
                if (v != g_uc_fn_initial_nv[i]) nv_ok = 0;
            }
            if (nv_ok && ret_slot == g_uc_run.gate) {
                g_uc_fn_epilogue_found = 1;
                g_uc_fn_terminal_va = address;
                g_uc_fn_epilogue_kind =
                    is_ret ? "ret" : (is_jmp_ind ? "jmp_ind" : "jmp_rel");
                g_uc_run.halt_reason = 7;
                (void)uc_emu_stop(uc);
                return;
            }
        }
    }
    g_uc_fn_prev_va = address;
    g_uc_fn_prev_rsp = rsp;
    g_uc_fn_have_prev = 1;
}

static void uc_code_hook(uc_engine* uc, uint64_t address, uint32_t size,
                         void* user) {
    (void)size;
    (void)user;
    if (address == g_uc_run.gate) {
        uint64_t status = 0;
        (void)uc_reg_read(uc, UC_X86_REG_RAX, &status);
        g_driver_status = (uint32_t)status;
        g_uc_run.halt_reason = 1;
        (void)uc_emu_stop(uc);
        return;
    }
    if (uc_dispatch_import(uc, address)) {
        /* Changing RIP inside a code hook does not redirect the already
         * translated TB; stop and restart at the host-side return address. */
        g_uc_run.redirect = 1;
        (void)uc_emu_stop(uc);
        return;
    }
    if (g_uc_dbg_trace_start_rip && !g_uc_dbg_trace_started) {
        if (address != g_uc_dbg_trace_start_rip) return;
        g_uc_dbg_trace_started = 1;
        fprintf(stderr, "[UNICORN_RKTRACE_START] rip=0x%016" PRIX64 "\n",
                address);
    }
    if (g_trace_max_steps && g_p33_step >= g_trace_max_steps) {
        g_uc_run.halt_reason = 2;
        (void)uc_emu_stop(uc);
        return;
    }
    GPR_SNAPSHOT current;
    uc_read_snapshot(uc, &current);
    g_prev_rip = (uintptr_t)current.rip;
    g_prev_regs = current;
    g_uc_run.last_rip = current.rip;
    rktrace_emit_pre(&current);
    ++g_p33_step;
    ++g_uc_run.steps;
    if (g_uc_run.progress_every &&
        (g_uc_run.steps % g_uc_run.progress_every) == 0) {
        fprintf(stderr, "[UNICORN_PROGRESS] steps=%llu rip=0x%016" PRIX64
                        " imports=%llu unmapped=%llu\n",
                (unsigned long long)g_uc_run.steps, current.rip,
                (unsigned long long)g_uc_run.import_calls,
                (unsigned long long)g_uc_run.unmapped_faults);
    }
}

static void uc_api_code_hook(uc_engine* uc, uint64_t address, uint32_t size,
                             void* user) {
    (void)size;
    (void)user;
    if (address == g_uc_run.gate) {
        uint64_t status = 0;
        (void)uc_reg_read(uc, UC_X86_REG_RAX, &status);
        g_driver_status = (uint32_t)status;
        g_uc_run.halt_reason = 1;
        (void)uc_emu_stop(uc);
        return;
    }
    if (uc_dispatch_import(uc, address)) {
        g_uc_run.redirect = 1;
        (void)uc_emu_stop(uc);
    }
}

static void uc_msr_exception_dispatch(uc_engine* uc, uint64_t rip,
                                      const char* op, uint32_t msr,
                                      NTSTATUS status) {
    LWK_AMD64_CONTEXT before, after;
    uint64_t est = 0;
    uc_read_amd64_context(uc, &before);
    before.rip = rip;
    before.rflags &= ~(UINT64_C(0x100) | UINT64_C(0x10000));
    LWK_GUEST_EXCEPTION exc = {
        LWK_EXCEPTION_INVALID_MSR, rip, 0, 0, 0, 0
    };
    LWK_EXCEPTION_DISPATCH_RESULT dr =
        lwk_exception_dispatch(&exc, &before, &after, &est);
    fprintf(stderr, "[UNICORN_MSR] op=%s msr=0x%08X status=0x%08X"
                    " rip=0x%016" PRIX64 " dispatch=%d est=0x%016" PRIX64
                    " after_rip=0x%016" PRIX64 " after_rsp=0x%016" PRIX64 "\n",
            op, msr, (unsigned)status, rip, (int)dr, est, after.rip, after.rsp);
    if (dr == LWK_EXCEPTION_DISPATCH_CONTINUE_EXECUTION) {
        g_uc_pending_context = after;
        g_uc_pending_context_valid = 1;
        g_uc_run.redirect = 1;
        (void)uc_emu_stop(uc);
    }
}

static int uc_rdmsr_hook(uc_engine* uc, void* user) {
    (void)user;
    GPR_SNAPSHOT snap;
    uc_read_snapshot(uc, &snap);
    uint64_t rip = snap.rip;
    uint32_t msr = (uint32_t)snap.gpr[1];
    uint64_t value = 0;
    NTSTATUS status = lwk_read_msr(msr, &value);
    if (NT_SUCCESS(status)) {
        static uint64_t logged;
        uint64_t rax = (uint32_t)value;
        uint64_t rdx = (uint32_t)(value >> 32);
        (void)uc_reg_write(uc, UC_X86_REG_RAX, &rax);
        (void)uc_reg_write(uc, UC_X86_REG_RDX, &rdx);
        if (logged++ < 16)
            fprintf(stderr, "[UNICORN_MSR_EMU] op=rdmsr msr=0x%08X"
                            " -> 0x%016" PRIX64 " rip=0x%016" PRIX64 "\n",
                    msr, value, rip);
        return 1;
    }
    uc_msr_exception_dispatch(uc, rip, "rdmsr", msr, status);
    return 1;
}

static int uc_wrmsr_hook(uc_engine* uc, void* user) {
    (void)user;
    GPR_SNAPSHOT snap;
    uc_read_snapshot(uc, &snap);
    uint64_t rip = snap.rip;
    uint32_t msr = (uint32_t)snap.gpr[1];
    uint64_t value = ((snap.gpr[2] & UINT64_C(0xFFFFFFFF)) << 32) |
                     (snap.gpr[0] & UINT64_C(0xFFFFFFFF));
    NTSTATUS status = lwk_write_msr(msr, value);
    if (NT_SUCCESS(status)) {
        static uint64_t logged;
        if (logged++ < 16)
            fprintf(stderr, "[UNICORN_MSR_EMU] op=wrmsr msr=0x%08X"
                            " <- 0x%016" PRIX64 " rip=0x%016" PRIX64 "\n",
                    msr, value, rip);
        return 1;
    }
    uc_msr_exception_dispatch(uc, rip, "wrmsr", msr, status);
    return 1;
}

static void uc_intr_hook(uc_engine* uc, uint32_t intno, void* user) {
    (void)user;
    uint64_t rip = 0;
    (void)uc_reg_read(uc, UC_X86_REG_RIP, &rip);
    if (intno >= 32) {
        /* Windows kernel code executes `int N` as an architectural probe;
         * match the native software-interrupt contract (consume the
         * instruction, no register/flag change). */
        static uint64_t seen;
        if (seen < 16) {
            ++seen;
            fprintf(stderr, "[UNICORN_INTR] intno=0x%X rip=0x%016" PRIX64
                            " ignored\n", intno, rip);
        }
        return;
    }
    fprintf(stderr, "[UNICORN_INTR] intno=0x%X rip=0x%016" PRIX64
                    " unhandled\n", intno, rip);
    g_uc_run.halt_reason = 4;
    (void)uc_emu_stop(uc);
}

static int uc_kuser_memhook_enabled(void) {
    const char* env = getenv("LWK_UC_KUSER_MEMHOOK");
    return env && *env && strcmp(env, "0") != 0;
}

static void uc_maybe_refresh_kuser(void) {
    /* A UC_HOOK_MEM_READ hook anywhere forces this Unicorn build to disable
     * the TCG softmmu TLB fast path for every guest load/store
     * (tcg_uc_has_hookmem in tcg.h).  Refresh the modeled KUSER page at
     * architectural polling points instead and keep the read fast path. */
    if (!uc_kuser_memhook_enabled()) runtime_refresh_kuser_shared_data();
}

static void uc_kuser_read_hook(uc_engine* uc, uc_mem_type type,
                               uint64_t address, int size, int64_t value,
                               void* user) {
    (void)uc; (void)type; (void)address; (void)size; (void)value; (void)user;
    runtime_refresh_kuser_shared_data();
}

static volatile sig_atomic_t g_uc_kuser_thread_stop;
static void* uc_kuser_refresh_thread(void* arg) {
    (void)arg;
    while (!g_uc_kuser_thread_stop) {
        runtime_refresh_kuser_shared_data();
        struct timespec ts = {0, 1000000};
        (void)nanosleep(&ts, NULL);
    }
    return NULL;
}

/* Directed native fast-loop for pure guest-compute regions (v1.19 self-MAC
 * style straight-line SIMD blocks).  The guest image and stack are already
 * identity-mapped in the host address space, so a monitored host context can
 * continue the same guest code until it touches a non-host-mapped guest
 * address (for example the next kernel import stub) or raises an exception.
 * The exact architectural context is copied back into Unicorn at that point,
 * so the rest of the run stays on the Unicorn backend. */
static sigjmp_buf g_uc_native_fast_jmp;
static volatile sig_atomic_t g_uc_native_fast_active = 0;
static LWK_AMD64_CONTEXT g_uc_native_fast_exit_ctx;
static volatile sig_atomic_t g_uc_native_fast_exit_signal = 0;
static volatile uint64_t g_uc_native_fast_exit_si_addr = 0;
static volatile uint32_t g_uc_native_fast_exit_mxcsr = 0x1F80;
static uint64_t g_uc_native_stop_rip = 0;
static uint8_t g_uc_native_stop_orig = 0;
static int g_uc_native_stop_active = 0;

static void uc_native_fast_sighandler(int sig, siginfo_t* info, void* uctx) {
    if (!g_uc_native_fast_active) _exit(128 + sig);
    ucontext_t* u = (ucontext_t*)uctx;
    if (sig == SIGTRAP && g_uc_native_stop_active &&
        (uint64_t)u->uc_mcontext.gregs[REG_RIP] == g_uc_native_stop_rip + 1) {
        *(volatile uint8_t*)(uintptr_t)g_uc_native_stop_rip =
            g_uc_native_stop_orig;
        g_uc_native_stop_active = 0;
        u->uc_mcontext.gregs[REG_RIP] = (greg_t)g_uc_native_stop_rip;
        g_uc_native_fast_exit_signal = SIGTRAP;
        g_uc_native_fast_exit_si_addr = g_uc_native_stop_rip;
        if (u->uc_mcontext.fpregs)
            g_uc_native_fast_exit_mxcsr = u->uc_mcontext.fpregs->mxcsr;
        lwk_amd64_context_from_ucontext(u, &g_uc_native_fast_exit_ctx);
        siglongjmp(g_uc_native_fast_jmp, 1);
    }
    g_uc_native_fast_exit_signal = sig;
    g_uc_native_fast_exit_si_addr =
        info ? (uint64_t)(uintptr_t)info->si_addr : 0;
    if (u->uc_mcontext.fpregs)
        g_uc_native_fast_exit_mxcsr = u->uc_mcontext.fpregs->mxcsr;
    lwk_amd64_context_from_ucontext(u, &g_uc_native_fast_exit_ctx);
    siglongjmp(g_uc_native_fast_jmp, 1);
}

static void uc_native_fast_trigger_hook(uc_engine* uc, uint64_t address,
                                        uint32_t size, void* user) {
    (void)size; (void)user;
    if (g_uc_native_fast_pending) return;
    g_uc_native_fast_pending = 1;
    g_uc_native_fast_used = 1;
    g_uc_native_fast_cont_hit = uc_native_fast_trigger_is_cont(address);
    ++g_uc_native_fast_count;
    g_uc_run.redirect = 1;
    (void)uc_emu_stop(uc);
}

static uint8_t g_uc_native_sigstack[65536] __attribute__((aligned(64)));

static int uc_run_native_fast_until_trap(uc_engine* uc, uint64_t* resume_rip,
                                         uint64_t stop_rip_override) {
    LWK_AMD64_CONTEXT in;
    uc_read_amd64_context(uc, &in);
    struct sigaction sa, old_segv, old_ill, old_bus, old_fpe, old_trap;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = uc_native_fast_sighandler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    stack_t ss, old_ss;
    memset(&ss, 0, sizeof(ss));
    ss.ss_sp = g_uc_native_sigstack;
    ss.ss_size = sizeof(g_uc_native_sigstack);
    ss.ss_flags = 0;
    (void)sigaltstack(&ss, &old_ss);
    (void)sigaction(SIGSEGV, &sa, &old_segv);
    (void)sigaction(SIGILL, &sa, &old_ill);
    (void)sigaction(SIGBUS, &sa, &old_bus);
    (void)sigaction(SIGFPE, &sa, &old_fpe);
    (void)sigaction(SIGTRAP, &sa, &old_trap);

    g_uc_native_stop_active = 0;
    const char* stop_env = getenv("LWK_UC_NATIVE_FAST_STOP_RIP");
    uint64_t stop_rip = stop_rip_override;
    if (!stop_rip && stop_env && *stop_env)
        stop_rip = strtoull(stop_env, NULL, 0);
    if (stop_rip) {
        g_uc_native_stop_rip = stop_rip;
        g_uc_native_stop_orig = *(volatile uint8_t*)(uintptr_t)stop_rip;
        *(volatile uint8_t*)(uintptr_t)stop_rip = 0xCC;
        g_uc_native_stop_active = 1;
    }

    UC_NATIVE_CTX nctx;
    memset(&nctx, 0, sizeof(nctx));
    const uint64_t gpr[16] = {
        in.rax, in.rcx, in.rdx, in.rbx, in.rsp, in.rbp, in.rsi, in.rdi,
        in.r8, in.r9, in.r10, in.r11, in.r12, in.r13, in.r14, in.r15
    };
    memcpy(nctx.gpr, gpr, sizeof(gpr));
    nctx.rip = in.rip;
    nctx.rflags = in.rflags & ~UINT64_C(0x100);
    memcpy(nctx.xmm, in.xmm, sizeof(nctx.xmm));
    uint32_t mxcsr = 0x1F80;
    (void)uc_reg_read(uc, UC_X86_REG_MXCSR, &mxcsr);
    nctx.mxcsr = mxcsr;
    uint32_t host_mxcsr = 0;
    __asm__ volatile("stmxcsr %0" : "=m"(host_mxcsr));

    g_uc_native_fast_exit_signal = 0;
    g_uc_native_fast_exit_si_addr = 0;
    g_uc_native_fast_exit_mxcsr = mxcsr;
    g_uc_native_fast_active = 1;
    if (sigsetjmp(g_uc_native_fast_jmp, 1) == 0) {
        lwk_uc_native_enter(&nctx);
        g_uc_native_fast_exit_signal = SIGSEGV;
        g_uc_native_fast_exit_ctx = in;
    }
    g_uc_native_fast_active = 0;
    __asm__ volatile("ldmxcsr %0" : : "m"(host_mxcsr));

    (void)sigaction(SIGSEGV, &old_segv, NULL);
    (void)sigaction(SIGILL, &old_ill, NULL);
    (void)sigaction(SIGBUS, &old_bus, NULL);
    (void)sigaction(SIGFPE, &old_fpe, NULL);
    (void)sigaction(SIGTRAP, &old_trap, NULL);
    (void)sigaltstack(&old_ss, NULL);
    if (g_uc_native_stop_active) {
        *(volatile uint8_t*)(uintptr_t)g_uc_native_stop_rip =
            g_uc_native_stop_orig;
        g_uc_native_stop_active = 0;
    }

    if (g_uc_native_fast_exit_signal) {
        uc_write_amd64_context(uc, &g_uc_native_fast_exit_ctx);
        uint32_t exit_mxcsr = g_uc_native_fast_exit_mxcsr;
        (void)uc_reg_write(uc, UC_X86_REG_MXCSR, &exit_mxcsr);
        *resume_rip = g_uc_native_fast_exit_ctx.rip;
        if (g_uc_native_fast_verbose || g_uc_native_fast_log_count < 32) {
            fprintf(stderr, "[UNICORN_NATIVE_FAST_END] sig=%d "
                            "fault=0x%016" PRIX64 " rip=0x%016" PRIX64
                            " rsp=0x%016" PRIX64 " rax=0x%016" PRIX64
                            " r12=0x%016" PRIX64 " r15=0x%016" PRIX64
                            " rbp=0x%016" PRIX64 " rbx=0x%016" PRIX64 "\n",
                    (int)g_uc_native_fast_exit_signal,
                    g_uc_native_fast_exit_si_addr,
                    g_uc_native_fast_exit_ctx.rip,
                    g_uc_native_fast_exit_ctx.rsp,
                    g_uc_native_fast_exit_ctx.rax,
                    g_uc_native_fast_exit_ctx.r12,
                    g_uc_native_fast_exit_ctx.r15,
                    g_uc_native_fast_exit_ctx.rbp,
                    g_uc_native_fast_exit_ctx.rbx);
        }
        ++g_uc_native_fast_log_count;
        return 1;
    }
    return 0;
}

static uint64_t g_uc_block_log_every;
static uint64_t g_uc_block_count;

static void uc_block_progress_hook(uc_engine* uc, uint64_t address,
                                   uint32_t size, void* user) {
    (void)uc; (void)size; (void)user;
    ++g_uc_block_count;
    if (g_uc_block_log_every &&
        (g_uc_block_count % g_uc_block_log_every) == 0)
        fprintf(stderr, "[UNICORN_BLOCK] blocks=%llu rip=0x%016" PRIX64 "\n",
                (unsigned long long)g_uc_block_count, address);
}

static void uc_debug_probe_hook(uc_engine* uc, uint64_t address,
                                uint32_t size, void* user) {
    (void)size; (void)user;
    const char* probe_trace = getenv("LWK_UC_PROBE_TRACE_STEPS");
    if (probe_trace && *probe_trace && !g_uc_probe_trace_armed &&
        !g_uc_probe_trace_pending) {
        g_uc_probe_trace_armed = 1;
        g_uc_probe_trace_steps = strtoull(probe_trace, NULL, 0);
        g_uc_probe_trace_pending = 1;
        g_uc_run.redirect = 1;
        (void)uc_emu_stop(uc);
        return;
    }
    static uint64_t probe_hits;
    uint64_t hit = ++probe_hits;
    const char* every_env = getenv("LWK_UC_PROBE_EVERY");
    if (every_env && *every_env) {
        uint64_t every = strtoull(every_env, NULL, 0);
        if (every > 1 && (hit % every) != 0) return;
    }
    GPR_SNAPSHOT cur;
    uc_read_snapshot(uc, &cur);
    static int64_t probe_t0_ns = -1;
    if (probe_t0_ns < 0) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        probe_t0_ns = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
    }
    struct timespec now_ts;
    clock_gettime(CLOCK_MONOTONIC, &now_ts);
    int64_t now_ns = (int64_t)now_ts.tv_sec * 1000000000LL + now_ts.tv_nsec;
    fprintf(stderr, "[UNICORN_PROBE] hit=%llu t_ms=%lld step=%llu blocks=%llu",
            (unsigned long long)hit,
            (long long)((now_ns - probe_t0_ns) / 1000000),
            (unsigned long long)g_uc_run.steps,
            (unsigned long long)g_uc_block_count);
    const char* ea_env = getenv("LWK_UC_PROBE_EA");
    if (ea_env && *ea_env) {
        char ebuf[512];
        snprintf(ebuf, sizeof(ebuf), "%s", ea_env);
        char* esave = NULL;
        for (char* tok = strtok_r(ebuf, ", ", &esave); tok;
             tok = strtok_r(NULL, ", ", &esave)) {
            char* eend = NULL;
            uint64_t ea = strtoull(tok, &eend, 0);
            if (eend == tok) continue;
            uint64_t v = 0;
            if (uc_mem_read(uc, ea, &v, sizeof(v)) == UC_ERR_OK)
                fprintf(stderr, " [0x%016" PRIX64 "]=0x%016" PRIX64,
                        ea, v);
            else
                fprintf(stderr, " [0x%016" PRIX64 "]=ERR",
                        ea);
        }
    }
    fprintf(stderr, "\n");
    fprintf(stderr,
            "[UNICORN_PROBE] rip=0x%016" PRIX64 " rax=0x%016" PRIX64
            " rcx=0x%016" PRIX64 " rdx=0x%016" PRIX64
            " rbx=0x%016" PRIX64 " rbp=0x%016" PRIX64
            " rsi=0x%016" PRIX64 " rdi=0x%016" PRIX64
            " r8=0x%016" PRIX64 " r9=0x%016" PRIX64
            " r10=0x%016" PRIX64 " r11=0x%016" PRIX64
            " r12=0x%016" PRIX64 " r13=0x%016" PRIX64
            " r14=0x%016" PRIX64 " r15=0x%016" PRIX64
            " rsp=0x%016" PRIX64 " rflags=0x%016" PRIX64 "\n",
            address, cur.gpr[0], cur.gpr[1], cur.gpr[2], cur.gpr[3],
            cur.gpr[5], cur.gpr[6], cur.gpr[7], cur.gpr[8], cur.gpr[9],
            cur.gpr[10], cur.gpr[11], cur.gpr[12], cur.gpr[13],
            cur.gpr[14], cur.gpr[15], cur.gpr[4], cur.rflags);
}

/* Lazy regions: the pool arena is registered at its first allocation, so it
 * does not exist when the engine maps the address space.  Materialize the page
 * from the harness translators and let Unicorn retry the access. */
static int uc_materialize_page(uc_engine* uc, uint64_t address) {
    uint64_t page = uc_phys_addr(address) & ~UINT64_C(0xFFF);
    void* host = NULL;
    size_t count = lwk_address_space_region_count();
    for (size_t i = 0; i < count; ++i) {
        const LwkGuestRegion* r = lwk_address_space_region_at(i);
        if (!r || !r->host_base || !r->size) continue;
        uint64_t base = uc_phys_addr(r->guest_base);
        if (page >= base && page - base < r->size) {
            host = (uint8_t*)r->host_base + (page - base);
            break;
        }
    }
    if (!host) {
        size_t mem_count = lwk_mem_region_count();
        for (size_t i = 0; i < mem_count; ++i) {
            const lwk_memory_region_t* r = lwk_mem_region_at(i);
            if (!r || !r->host_base || !r->size) continue;
            uint64_t base = uc_phys_addr(r->guest_base);
            if (page >= base && page - base < r->size) {
                host = (uint8_t*)r->host_base + (page - base);
                break;
            }
        }
    }
    if (!host) {
        /* The kernel pool can be host-direct-mapped at its guest VA and is
         * not in either registry in that mode; materialize its pages lazily. */
        extern int kernel_pool_is_mapped(void);
        extern uint64_t kernel_pool_guest_base(void);
        extern size_t kernel_pool_total_size(void);
        extern void* kernel_pool_backing_ptr(void);
        if (kernel_pool_is_mapped()) {
            uint64_t base = uc_phys_addr(kernel_pool_guest_base());
            size_t size = kernel_pool_total_size();
            void* backing = kernel_pool_backing_ptr();
            if (backing && size && page >= base && page - base < size)
                host = (uint8_t*)backing + (page - base);
        }
    }
    if (!host) return -1;
    uc_err err = uc_mem_map_ptr(uc, page, 0x1000, UC_PROT_ALL, host);
    return err == UC_ERR_OK ? 0 : -1;
}

#define UC_PT_SELF_MAP_SPAN UINT64_C(0x8000000000)
static int uc_map_page_table_virtual(uc_engine* uc, uint64_t address,
                                     uc_mem_type type, int size,
                                     int64_t value) {
    uint64_t cr3 = lwk_page_table_current_cr3();
    uint64_t base = lwk_page_table_pte_base();
    if (!cr3 || !base) return 0;
    uint64_t base_phys = uc_phys_addr(base);
    uint64_t masked = uc_phys_addr(address);
    uint64_t rel = (masked - base_phys) & UC_PHYS_MASK;
    if (rel >= UC_PT_SELF_MAP_SPAN) return 0;
    uint64_t guest_page = (base + rel) & ~UINT64_C(0xFFF);
    uint64_t phys_page = uc_phys_addr(guest_page);
    uint8_t* buf = (uint8_t*)calloc(1, 0x1000);
    if (!buf) return 0;
    if (lwk_page_table_virtual_read(cr3, guest_page, buf, 0x1000) != 0) {
        free(buf);
        return 0;
    }
    uc_err merr = uc_mem_map_ptr(uc, phys_page, 0x1000, UC_PROT_ALL, buf);
    if (merr != UC_ERR_OK) {
        free(buf);
        return 0;
    }
    if (type == UC_MEM_WRITE_UNMAPPED && size > 0 && size <= 8) {
        size_t off = (size_t)(address & 0xFFF);
        if (off + (size_t)size <= 0x1000)
            (void)lwk_page_table_virtual_write(cr3, guest_page + off,
                                               &value, (size_t)size);
    }
    static uint64_t pt_maps;
    if (pt_maps++ < 32)
        fprintf(stderr, "[UNICORN_PAGE_TABLE_MAP] address=0x%016" PRIX64
                        " page=0x%016" PRIX64 " type=%d size=%d\n",
                address, guest_page, (int)type, size);
    return 1;
}

/* Unicorn x86_64 masks guest linear addresses to 52 bits in the softmmu.
 * Native execution also sees the v1.19 noncanonical low-48 alias
 * 0xFFFF7000_xxxxxxxx for the pool arena (bit 47 clear, top 16 bits set).
 * Map such an alias page onto the real pool backing page. */
static int uc_map_pool_noncanonical_alias(uc_engine* uc, uint64_t address) {
    uint64_t candidate = address & UINT64_C(0x0000FFFFFFFFFFFF);
    if (!candidate || candidate == address) return 0;
    const LwkGuestRegion* region = lwk_address_space_lookup_guest(candidate);
    if (!region || region->region_class != LWK_REGION_POOL ||
        !region->host_base)
        return 0;
    uint64_t pool_page = candidate & ~UINT64_C(0xFFF);
    if (pool_page < region->guest_base ||
        pool_page - region->guest_base >= region->size)
        return 0;
    uint64_t alias_page = uc_phys_addr(address) & ~UINT64_C(0xFFF);
    if (alias_page == pool_page) return 0;
    void* host = (uint8_t*)region->host_base +
                 (pool_page - region->guest_base);
    uc_err merr = uc_mem_map_ptr(uc, alias_page, 0x1000, UC_PROT_ALL, host);
    if (merr != UC_ERR_OK) return merr == UC_ERR_MAP ? 1 : 0;
    uc_range_add(alias_page, alias_page + 0x1000);
    static unsigned alias_logs;
    if (alias_logs++ < 16)
        fprintf(stderr, "[UNICORN_POOL_ALIAS_MAP] address=0x%016" PRIX64
                        " alias_page=0x%016" PRIX64 " pool_page=0x%016" PRIX64
                        " host=%p\n",
                address, alias_page, pool_page, host);
    return 1;
}

static bool uc_unmapped_hook(uc_engine* uc, uc_mem_type type,
                             uint64_t address, int size, int64_t value,
                             void* user) {
    (void)value;
    (void)user;
    ++g_uc_run.unmapped_faults;
    if (g_uc_fn_mode &&
        (type == UC_MEM_READ_UNMAPPED || type == UC_MEM_WRITE_UNMAPPED) &&
        g_uc_fn_zero_pages < 4096) {
        uint64_t page = address & ~UINT64_C(0xFFF);
        if (uc_mem_map(uc, page, 0x1000, UC_PROT_ALL) == UC_ERR_OK) {
            ++g_uc_fn_zero_pages;
            uint64_t end = address + (uint64_t)size - 1;
            for (uint64_t p = page + 0x1000; p <= end; p += 0x1000) {
                if (uc_mem_map(uc, p, 0x1000, UC_PROT_ALL) == UC_ERR_OK)
                    ++g_uc_fn_zero_pages;
            }
            return true;
        }
    }
    if (uc_map_page_table_virtual(uc, address, type, size, value)) {
        return true;
    }
    if (uc_map_pool_noncanonical_alias(uc, address)) {
        return true;
    }
    if (uc_materialize_page(uc, address) == 0) {
        if (g_uc_run.fast_mode)
            fprintf(stderr, "[UNICORN_LAZY_MAP] n=%llu addr=0x%016" PRIX64
                            " size=%d type=%d\n",
                    (unsigned long long)g_uc_run.unmapped_faults,
                    address, size, (int)type);
        return true;
    }
    if (g_uc_run.unmapped_faults <= 8) {
        GPR_SNAPSHOT cur;
        uc_read_snapshot(uc, &cur);
        uint8_t insn[16] = {0};
        const uint8_t* code = (const uint8_t*)lwk_address_space_translate_read(
            cur.rip, sizeof(insn));
        if (code) memcpy(insn, code, sizeof(insn));
        fprintf(stderr, "[UNICORN_UNMAPPED] addr=0x%016" PRIX64
                        " size=%d type=%d\n", address, size, (int)type);
        fprintf(stderr,
                "[UNICORN_UNMAPPED_REGS] rip=0x%016" PRIX64
                " rsp=0x%016" PRIX64 " rax=0x%016" PRIX64
                " rcx=0x%016" PRIX64 " rdx=0x%016" PRIX64
                " r8=0x%016" PRIX64 " r9=0x%016" PRIX64
                " insn=%02X%02X%02X%02X%02X%02X%02X%02X"
                "%02X%02X%02X%02X%02X%02X%02X%02X\n",
                cur.rip, cur.gpr[4], cur.gpr[0], cur.gpr[1], cur.gpr[2],
                cur.gpr[8], cur.gpr[9],
                insn[0], insn[1], insn[2], insn[3], insn[4], insn[5],
                insn[6], insn[7], insn[8], insn[9], insn[10], insn[11],
                insn[12], insn[13], insn[14], insn[15]);
    }
    g_uc_run.halt_reason = 3;
    (void)uc_emu_stop(uc);
    return false;
}

static int uc_rdtsc_hook(uc_engine* uc, void* user) {
    (void)user;
    uint64_t value = g_rdtsc_pin_value;
    if (!g_rdtsc_pin_enabled) {
        uint32_t lo = 0, hi = 0;
        __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
        value = ((uint64_t)hi << 32) | lo;
    }
    {
        static uint64_t last_host_tsc;
        if (!last_host_tsc || value - last_host_tsc >= 1000000) {
            last_host_tsc = value;
            runtime_refresh_kuser_shared_data();
        }
    }
    uint64_t eax = (uint32_t)value;
    uint64_t edx = (uint32_t)(value >> 32);
    (void)uc_reg_write(uc, UC_X86_REG_RAX, &eax);
    (void)uc_reg_write(uc, UC_X86_REG_RDX, &edx);
    return 1;
}

/* Match the native CPUID hardware-breakpoint model: the known target sites
 * execute the RaptorLake model instead of the host CPUID leaves. */
static int uc_cpuid_hook(uc_engine* uc, void* user) {
    (void)user;
    uc_maybe_refresh_kuser();
    uint64_t rip = g_uc_run.last_rip;
    uint64_t rax = 0, rcx = 0;
    if (!rip) (void)uc_reg_read(uc, UC_X86_REG_RIP, &rip);
    (void)uc_reg_read(uc, UC_X86_REG_RAX, &rax);
    (void)uc_reg_read(uc, UC_X86_REG_RCX, &rcx);
    if (!g_image_base || rip < g_image_base || rip >= g_image_end)
        return 0;
    int is_site = 0;
    uintptr_t site_rip = 0;
    for (size_t i = 0;
         i < sizeof(g_cpuid_site_rvas) / sizeof(g_cpuid_site_rvas[0]); ++i) {
        uintptr_t candidate = (uintptr_t)(g_image_base + g_cpuid_site_rvas[i]);
        if (rip != candidate && rip != candidate + 2) continue;
        const uint8_t* code =
            (const uint8_t*)lwk_address_space_translate_read(candidate, 2);
        if (!code) code = (const uint8_t*)candidate;
        if (code && code[0] == 0x0F && code[1] == 0xA2) {
            is_site = 1;
            site_rip = candidate;
            break;
        }
    }
    ULONG regs[4] = {0, 0, 0, 0};
    if (!is_site) {
        /* Native default mode only intercepts the known target CPUID sites;
         * any other CPUID executes on the host, so mirror that here instead
         * of letting Unicorn's generic CPU model answer. */
        unsigned a = 0, b = 0, c = 0, d = 0;
        __asm__ volatile("cpuid"
                         : "=a"(a), "=b"(b), "=c"(c), "=d"(d)
                         : "a"((unsigned)rax), "c"((unsigned)rcx));
        regs[0] = (ULONG)a; regs[1] = (ULONG)b;
        regs[2] = (ULONG)c; regs[3] = (ULONG)d;
        uint64_t v[4] = {regs[0], regs[1], regs[2], regs[3]};
        (void)uc_reg_write(uc, UC_X86_REG_RAX, &v[0]);
        (void)uc_reg_write(uc, UC_X86_REG_RBX, &v[1]);
        (void)uc_reg_write(uc, UC_X86_REG_RCX, &v[2]);
        (void)uc_reg_write(uc, UC_X86_REG_RDX, &v[3]);
        static uint64_t host_logged;
        if (host_logged++ < 16)
            fprintf(stderr, "[UNICORN_CPUID_HOST] rip=0x%016" PRIX64
                            " leaf=0x%08X sub=0x%08X -> eax=0x%08X"
                            " ebx=0x%08X ecx=0x%08X edx=0x%08X\n",
                    rip, (ULONG)rax, (ULONG)rcx,
                    regs[0], regs[1], regs[2], regs[3]);
        return 1;
    }
    cpuid_emu_for_rip(site_rip, (ULONG)rax, (ULONG)rcx, regs);
    uint64_t v[4] = {regs[0], regs[1], regs[2], regs[3]};
    (void)uc_reg_write(uc, UC_X86_REG_RAX, &v[0]);
    (void)uc_reg_write(uc, UC_X86_REG_RBX, &v[1]);
    (void)uc_reg_write(uc, UC_X86_REG_RCX, &v[2]);
    (void)uc_reg_write(uc, UC_X86_REG_RDX, &v[3]);
    ++g_cpuid_emu_count;
    cpuid_emu_note(site_rip);
    if (g_cpuid_emu_count <= 16)
        fprintf(stderr, "[CPUID_EMU] unicorn rip=0x%016" PRIXPTR
                        " leaf=0x%08X sub=0x%08X -> eax=0x%08X ebx=0x%08X"
                        " ecx=0x%08X edx=0x%08X\n",
                site_rip, (ULONG)rax, (ULONG)rcx,
                regs[0], regs[1], regs[2], regs[3]);
    return 1;
}

/* Match the native mode's modeled privilege-register file.  The native
 * backend handles MOV CR/DR as user-mode #GP faults and updates these values;
 * Unicorn executes at CPL0, so shadow the same CR/DR register set in the
 * engine instead of exposing Unicorn's internal paging/debug state. */
static void uc_install_shadow_registers(uc_engine* uc, int verbose) {
    uint64_t cr[16] = {0};
    uint64_t dr[16] = {0};
    cr[0] = UINT64_C(0x80050033);
    cr[3] = UINT64_C(0x100000000);
    cr[4] = UINT64_C(0x000406F0);
    dr[6] = 0;
    dr[7] = 0;
    const char* env = getenv("LWK_CR0_VALUE");
    if (env && *env) cr[0] = strtoull(env, NULL, 0);
    env = getenv("LWK_CR4_VALUE");
    if (env && *env) cr[4] = strtoull(env, NULL, 0);
    env = getenv("LWK_DR6_VALUE");
    if (env && *env) dr[6] = strtoull(env, NULL, 0);
    env = getenv("LWK_DR7_VALUE");
    if (env && *env) dr[7] = strtoull(env, NULL, 0);
    for (unsigned i = 0; i < 16; ++i) {
        (void)uc_x86_set_shadow_register(uc, 0, i, cr[i]);
        (void)uc_x86_set_shadow_register(uc, 1, i, dr[i]);
    }
    if (verbose)
        fprintf(stderr, "[UNICORN_PRIV_REGS] cr0=0x%016" PRIX64
                        " cr3=0x%016" PRIX64 " cr4=0x%016" PRIX64
                        " dr6=0x%016" PRIX64 " dr7=0x%016" PRIX64 "\n",
                cr[0], cr[3], cr[4], dr[6], dr[7]);
}

int lwk_unicorn_backend_run(PDRIVER_INITIALIZE entry,
                                     PDRIVER_OBJECT driver,
                                     PUNICODE_STRING registry_path) {
    memset(&g_uc_run, 0, sizeof(g_uc_run));
    g_uc_fn_mode = 0;
    g_uc_fn_entry = 0;
    g_uc_fn_boundary = 0;
    g_uc_fn_max_steps = 1000000;
    g_uc_fn_entry_rsp = 0;
    g_uc_fn_steps = 0;
    g_uc_fn_lowered = 0;
    g_uc_fn_have_prev = 0;
    g_uc_fn_prev_va = 0;
    g_uc_fn_prev_rsp = 0;
    g_uc_fn_epilogue_start = 0;
    g_uc_fn_terminal_va = 0;
    g_uc_fn_epilogue_found = 0;
    g_uc_fn_epilogue_kind = "none";
    g_uc_fn_initial_nv_valid = 0;
    g_uc_fn_path = NULL;
    g_uc_fn_path_fp = NULL;
    g_uc_fn_zero_pages = 0;
    {
        const char* fn_entry = getenv("LWK_UC_FN_ENTRY");
        if (fn_entry && *fn_entry) {
            uint64_t v = strtoull(fn_entry, NULL, 0);
            if (v) {
                g_uc_fn_mode = 1;
                g_uc_fn_entry = v;
                entry = (PDRIVER_INITIALIZE)(uintptr_t)v;
                const char* b = getenv("LWK_UC_FN_BOUNDARY");
                if (b && *b) g_uc_fn_boundary = strtoull(b, NULL, 0);
                const char* ms = getenv("LWK_UC_FN_MAX_STEPS");
                if (ms && *ms) g_uc_fn_max_steps = strtoull(ms, NULL, 0);
                g_uc_fn_path = getenv("LWK_UC_FN_PATH");
                if (g_uc_fn_path && *g_uc_fn_path)
                    g_uc_fn_path_fp = fopen(g_uc_fn_path, "w");
                fprintf(stderr,
                        "[UNICORN_FN_MODE] entry=0x%016" PRIX64
                        " boundary=0x%llx max_steps=%llu path=%s\n",
                        g_uc_fn_entry, (unsigned long long)g_uc_fn_boundary,
                        (unsigned long long)g_uc_fn_max_steps,
                        g_uc_fn_path ? g_uc_fn_path : "-");
            }
        }
    }
    g_uc_dbg_trace_start_rip = 0;
    g_uc_dbg_trace_started = 1;
    g_uc_df_have_prev = 0;
    g_uc_df_prev_addr = 0;
    g_uc_df_prev_size = 0;
    g_uc_df_start_rip = 0;
    g_uc_df_started = 1;
    g_uc_df_stop_on_done = 0;
    g_uc_range_probe = 0;
    g_uc_range_stop = 1;
    g_uc_range_hit = 0;
    g_uc_range_count = 1;
    g_uc_range_seen = 0;
    g_uc_range_lo = 0;
    g_uc_range_hi = 0;
    g_uc_range_prev_valid = 0;
    g_uc_range_prev_addr = 0;
    g_uc_range_prev_size = 0;
    g_uc_range_ring_count = 0;
    {
        const char* range = getenv("LWK_UC_PROBE_RANGE");
        if (range && *range) {
            char* endp = NULL;
            uint64_t lo = strtoull(range, &endp, 0);
            if (endp && *endp == ':') {
                uint64_t hi = strtoull(endp + 1, NULL, 0);
                if (lo && hi >= lo) {
                    g_uc_range_lo = lo;
                    g_uc_range_hi = hi;
                    g_uc_range_probe = 1;
                    const char* stop = getenv("LWK_UC_PROBE_RANGE_STOP");
                    g_uc_range_stop =
                        !stop || !*stop || strcmp(stop, "0") != 0;
                    const char* count = getenv("LWK_UC_PROBE_RANGE_COUNT");
                    if (count && *count) {
                        uint64_t value = strtoull(count, NULL, 0);
                        if (value) g_uc_range_count = value;
                    }
                    fprintf(stderr, "[UNICORN_RANGE_SETUP] lo=0x%016" PRIX64
                                    " hi=0x%016" PRIX64 " stop=%d"
                                    " count=%" PRIu64 "\n",
                            lo, hi, g_uc_range_stop, g_uc_range_count);
                }
            }
        }
        const char* dsrip = getenv("LWK_UC_DEEPSEARCH_START_RIP");
        if (dsrip && *dsrip) {
            uint64_t value = strtoull(dsrip, NULL, 0);
            if (value) {
                g_uc_df_start_rip = value;
                g_uc_df_started = 0;
            }
        }
        const char* stop = getenv("LWK_UC_DEEPSEARCH_STOP_ON_DONE");
        g_uc_df_stop_on_done = stop && *stop && strcmp(stop, "0") != 0;
    }
    g_uc_probe_trace_pending = 0;
    g_uc_probe_trace_armed = 0;
    g_uc_probe_trace_steps = 0;
    g_uc_native_fast_pending = 0;
    g_uc_native_fast_used = 0;
    g_uc_native_fast_count = 0;
    g_uc_native_fast_trigger_count = 0;
    g_uc_native_fast_cont_hit = 0;
    g_uc_native_hybrid_active = 0;
    g_uc_native_hybrid_need_step = 0;
    g_uc_native_fast_log_count = 0;
    {
        const char* verbose = getenv("LWK_UC_NATIVE_FAST_VERBOSE");
        g_uc_native_fast_verbose = verbose && *verbose &&
            strcmp(verbose, "0") != 0;
        uc_native_fast_parse_rips("LWK_UC_NATIVE_FAST_RIP", 0);
        uc_native_fast_parse_rips("LWK_UC_NATIVE_FAST_CONT_RIP", 1);
        if (!g_uc_native_fast_trigger_count) {
            const char* nfa = getenv("LWK_UC_NATIVE_FAST");
            if (!nfa || !*nfa || strcmp(nfa, "0") != 0) {
                /* v1.19 self-MAC hot blocks: the initial .riot1 pass and the
                 * post-ExFreePoolWithTag .grfn1 pass entered through the
                 * generated .stub0 return site 0x14020A186.  The second pass
                 * bounces back to Unicorn on every ntoskrnl/KUSER access and
                 * stays in native compute between those accesses until the
                 * next imported call.  Gate the defaults on the v1.19 site
                 * bytes so other driver images keep pure TCG behavior. */
                static const uint8_t riot1_site[] = {
                    0x66, 0x41, 0x0f, 0x67, 0x90, 0xc0, 0x11
                };
                static const uint8_t exfree_ret_site[] = {
                    0x90, 0xe9, 0x00, 0x00, 0x00, 0x00
                };
                if (uc_native_fast_site_present(UINT64_C(0x148D81739),
                                                riot1_site,
                                                sizeof(riot1_site)))
                    uc_native_fast_add_trigger(UINT64_C(0x148D81739), 0);
                if (uc_native_fast_site_present(UINT64_C(0x14020A186),
                                                exfree_ret_site,
                                                sizeof(exfree_ret_site)))
                    uc_native_fast_add_trigger(UINT64_C(0x14020A186), 1);
            }
        }
    }
    g_uc_block_count = 0;
    g_uc_block_log_every = 0;
    {
        const char* progress = getenv("LWK_UC_PROGRESS");
        if (progress && *progress)
            g_uc_run.progress_every = strtoull(progress, NULL, 0);
        const char* slow = getenv("LWK_UC_SLOW");
        int trace_needed = lwk_chunk_active() || g_rktrace_fd >= 0 ||
            g_rktrace_raw_fd >= 0 || g_trace_count_only != 0 ||
            g_stepdump_to != 0 || g_trace_max_steps != 0 ||
            g_pushfq_leak_log != 0 || g_uc_fn_mode != 0 ||
            (slow && *slow && strcmp(slow, "0") != 0);
        g_uc_run.fast_mode = !trace_needed;
    }
    g_uc_mapped_count = 0;
    if (lwk_guest_return_gate_create(&g_native_gate, UINT64_C(0x670000000000)) != 0) {
        fprintf(stderr, "[UNICORN] return gate setup failed\n");
        return -1;
    }
    g_uc_run.gate = g_native_gate.guest_base;
    uint64_t initial_rsp = 0;
    if (lwk_guest_stack_prepare_initial(&g_guest_stack, g_native_gate.guest_base,
                                        &initial_rsp) != 0) {
        fprintf(stderr, "[UNICORN] stack prepare failed\n");
        lwk_guest_return_gate_destroy(&g_native_gate);
        return -1;
    }
    uc_engine* uc = NULL;
    uc_err err = uc_open(UC_ARCH_X86, UC_MODE_64, &uc);
    if (err != UC_ERR_OK) {
        fprintf(stderr, "[UNICORN_OPEN] %s\n", uc_strerror(err));
        return -1;
    }
    g_uc_run.uc = uc;
    uc_install_shadow_registers(uc, 1);
    if (uc_map_regions(uc) != 0 || uc_map_pool_region(uc) != 0) {
        fprintf(stderr, "[UNICORN] address-space mapping failed\n");
        uc_close(uc);
        return -1;
    }
    {
        /* KUSER_SHARED_DATA is modeled once and exposed both at its kernel
         * address and at the user-mode low alias 0x7FFE0000. */
        void* kuser = runtime_kuser_shared_data_address();
        if (kuser) {
            uint64_t low = UINT64_C(0x7FFE0000);
            uc_err kerr = uc_mem_map_ptr(uc, low, KUSER_SHARED_DATA_SIZE,
                                         UC_PROT_ALL, kuser);
            if (kerr == UC_ERR_OK) {
                uc_range_add(low, low + KUSER_SHARED_DATA_SIZE);
                fprintf(stderr, "[UNICORN_KUSER_LOW_MAP] guest=0x%016" PRIX64
                                " host=%p size=0x%lX\n",
                        low, kuser, (unsigned long)KUSER_SHARED_DATA_SIZE);
            } else {
                fprintf(stderr, "[UNICORN_KUSER_LOW_MAP_FAIL] err=%s\n",
                        uc_strerror(kerr));
            }
        }
    }
    /* Import code/data namespaces are host calls; give the fetcher zero pages
     * so the code hook can dispatch before any real byte executes. */
    static uint8_t import_zero[0x10000];
    uint64_t import_base = UINT64_C(0xFFFFF8001F000000);
    uint64_t data_base = UINT64_C(0xFFFFF8002F000000);
    (void)uc_mem_map_ptr(uc, uc_phys_addr(import_base), sizeof(import_zero),
                         UC_PROT_ALL, import_zero);
    (void)uc_mem_map_ptr(uc, uc_phys_addr(data_base), sizeof(import_zero),
                         UC_PROT_ALL, import_zero);
    static uint8_t fn_scratch[0x10000];
    static uint8_t fn_gs_zero[0x20000];
    if (g_uc_fn_mode) {
        (void)uc_mem_map_ptr(uc, uc_phys_addr(UINT64_C(0x700100000000)),
                             sizeof(fn_scratch), UC_PROT_ALL, fn_scratch);
        (void)uc_mem_map_ptr(uc, uc_phys_addr(UINT64_C(0x7FF00000)),
                             sizeof(fn_gs_zero), UC_PROT_ALL, fn_gs_zero);
        if (uc_mem_map(uc, 0, 0x1000, UC_PROT_ALL) == UC_ERR_OK) {
            uint8_t nullret[3] = {0x31, 0xC0, 0xC3};
            (void)uc_mem_write(uc, 0, nullret, sizeof(nullret));
        }
        const char* seed_stack = getenv("LWK_UC_FN_SEED_STACK");
        if (seed_stack && *seed_stack && strcmp(seed_stack, "0") != 0) {
            uint64_t sp = UINT64_C(0x700100000100);
            uint64_t next_page = (initial_rsp + 0x1000) & ~UINT64_C(0xFFF);
            (void)uc_mem_map(uc, next_page, 0x1000, UC_PROT_ALL);
            uc_range_add(next_page, next_page + 0x1000);
            for (uint64_t off = 0x28; off < 0x1000; off += 8)
                (void)uc_mem_write(uc, initial_rsp + off, &sp, sizeof(sp));
        }
    }

    uint64_t value = (uint64_t)(uintptr_t)driver;
    if (g_uc_fn_mode) {
        const char* zero_args = getenv("LWK_UC_FN_ARGS_ZERO");
        value = (zero_args && *zero_args && strcmp(zero_args, "0") != 0)
            ? 0 : UINT64_C(0x700100000100);
        (void)uc_reg_write(uc, UC_X86_REG_RCX, &value);
        (void)uc_reg_write(uc, UC_X86_REG_RDX, &value);
        (void)uc_reg_write(uc, UC_X86_REG_R8, &value);
        (void)uc_reg_write(uc, UC_X86_REG_R9, &value);
    } else {
        (void)uc_reg_write(uc, UC_X86_REG_RCX, &value);
        value = (uint64_t)(uintptr_t)registry_path;
        (void)uc_reg_write(uc, UC_X86_REG_RDX, &value);
        value = 0;
        (void)uc_reg_write(uc, UC_X86_REG_R8, &value);
        (void)uc_reg_write(uc, UC_X86_REG_R9, &value);
    }
    value = 0;
    (void)uc_reg_write(uc, UC_X86_REG_RAX, &value);
    value = initial_rsp;
    (void)uc_reg_write(uc, UC_X86_REG_RSP, &value);
    value = UINT64_C(0x202);
    (void)uc_reg_write(uc, UC_X86_REG_EFLAGS, &value);
    if (g_uc_fn_mode) {
        value = UINT64_C(0x7FF00000);
        (void)uc_reg_write(uc, UC_X86_REG_GS_BASE, &value);
        (void)uc_reg_write(uc, UC_X86_REG_FS_BASE, &value);
    } else if (g_gs_kpcr_guest) {
        value = g_gs_kpcr_guest;
        (void)uc_reg_write(uc, UC_X86_REG_GS_BASE, &value);
    }
    value = (uint64_t)(uintptr_t)entry;
    (void)uc_reg_write(uc, UC_X86_REG_RIP, &value);

    uc_hook code_hook = 0, api_hook = 0, gate_hook = 0, intr_hook = 0;
    uc_hook unmapped_hook = 0, rdtsc_hook = 0, cpuid_hook = 0, kuser_hook = 0;
    uc_hook rdmsr_hook = 0, wrmsr_hook = 0;
    uc_hook block_progress_hook = 0, dbg_trace_hook = 0;
    uc_hook probe_trace_hook = 0, deep_search_hook = 0, range_probe_hook = 0;
    uc_hook fn_code_hook = 0, fn_block_hook = 0;
    uc_hook native_fast_hooks[UC_NATIVE_FAST_MAX_TRIGGERS] = {0};
    uc_hook debug_probe_hooks[16] = {0};
    unsigned debug_probe_count = 0;
    if (g_uc_run.fast_mode) {
        /* No per-instruction tracing: only intercept the return gate and
         * high kernel code (import/export bindings), so hot driver code runs
         * at native TCG speed. */
        (void)uc_hook_add(uc, &gate_hook, UC_HOOK_CODE,
                          (void*)uc_api_code_hook, NULL,
                          g_native_gate.guest_base, g_native_gate.guest_base);
        (void)uc_hook_add(uc, &api_hook, UC_HOOK_CODE,
                          (void*)uc_api_code_hook, NULL,
                          UINT64_C(0xFFFF800000000000),
                          UINT64_C(0xFFFFFFFFFFFFFFFE));
        fprintf(stderr, "[UNICORN_FAST] code_hook=off api_range=high\n");
        const char* dbg_import = getenv("LWK_UC_TRACE_FROM_IMPORT");
        const char* dbg_rip = getenv("LWK_UC_TRACE_FROM_RIP");
        if ((dbg_import && *dbg_import) || (dbg_rip && *dbg_rip)) {
            if (dbg_import && *dbg_import)
                g_uc_dbg_trace_import = strtoull(dbg_import, NULL, 0);
            if (dbg_rip && *dbg_rip) {
                g_uc_dbg_trace_start_rip = strtoull(dbg_rip, NULL, 0);
                g_uc_dbg_trace_started = 0;
            }
            const char* dbg_steps = getenv("LWK_UC_TRACE_STEPS");
            g_uc_dbg_trace_steps = (dbg_steps && *dbg_steps)
                ? strtoull(dbg_steps, NULL, 0) : 2048;
            (void)uc_hook_add(uc, &dbg_trace_hook, UC_HOOK_CODE,
                              (void*)uc_dbg_trace_hook, NULL,
                              g_image_base, g_image_end);
        }
    } else {
        const char* dbg_rip = getenv("LWK_UC_TRACE_FROM_RIP");
        if (dbg_rip && *dbg_rip) {
            g_uc_dbg_trace_start_rip = strtoull(dbg_rip, NULL, 0);
            g_uc_dbg_trace_started = g_uc_dbg_trace_start_rip ? 0 : 1;
        }
        (void)uc_hook_add(uc, &code_hook, UC_HOOK_CODE, (void*)uc_code_hook,
                          NULL, 1, 0);
    }
    if (g_df_enabled) {
        (void)uc_hook_add(uc, &deep_search_hook, UC_HOOK_BLOCK,
                          (void*)uc_df_block_hook, NULL, 1, 0);
        fprintf(stderr, "[UNICORN_DEEPSEARCH] hook=block"
                        " transfers=call,ret,jcc,jmp\n");
    }
    if (g_uc_range_probe) {
        (void)uc_hook_add(uc, &range_probe_hook, UC_HOOK_BLOCK,
                          (void*)uc_range_probe_block_hook, NULL, 1, 0);
    }
    if (g_uc_fn_mode) {
        (void)uc_hook_add(uc, &fn_code_hook, UC_HOOK_CODE,
                          (void*)uc_fn_code_hook, NULL, 1, 0);
        if (g_uc_fn_path_fp) {
            (void)uc_hook_add(uc, &fn_block_hook, UC_HOOK_BLOCK,
                              (void*)uc_fn_block_hook, NULL, 1, 0);
        }
    }
    (void)uc_hook_add(uc, &unmapped_hook,
                      UC_HOOK_MEM_READ_UNMAPPED |
                          UC_HOOK_MEM_WRITE_UNMAPPED,
                      (void*)uc_unmapped_hook, NULL, 1, 0);
    (void)uc_hook_add(uc, &intr_hook, UC_HOOK_INTR, (void*)uc_intr_hook, NULL,
                      1, 0);
    (void)uc_hook_add(uc, &rdtsc_hook, UC_HOOK_INSN, (void*)uc_rdtsc_hook, NULL,
                      1, 0, UC_X86_INS_RDTSC);
    (void)uc_hook_add(uc, &cpuid_hook, UC_HOOK_INSN, (void*)uc_cpuid_hook, NULL,
                      1, 0, UC_X86_INS_CPUID);
    (void)uc_hook_add(uc, &rdmsr_hook, UC_HOOK_INSN, (void*)uc_rdmsr_hook, NULL,
                      1, 0, UC_X86_INS_RDMSR);
    (void)uc_hook_add(uc, &wrmsr_hook, UC_HOOK_INSN, (void*)uc_wrmsr_hook, NULL,
                      1, 0, UC_X86_INS_WRMSR);
    {
        uint64_t kuser_phys = uc_phys_addr(KUSER_SHARED_DATA_ADDRESS);
        if (uc_kuser_memhook_enabled()) {
            (void)uc_hook_add(uc, &kuser_hook, UC_HOOK_MEM_READ,
                              (void*)uc_kuser_read_hook, NULL,
                              kuser_phys, kuser_phys + KUSER_SHARED_DATA_SIZE - 1);
            fprintf(stderr, "[UNICORN_KUSER_MEMHOOK] enabled (forces slow"
                            " softmmu path)\n");
        } else {
            uc_maybe_refresh_kuser();
            fprintf(stderr, "[UNICORN_KUSER_MEMHOOK] disabled (fast softmmu"
                            " path)\n");
        }
        const char* block_log = getenv("LWK_UC_BLOCK_PROGRESS");
        const char* block_count_only = getenv("LWK_UC_BLOCK_COUNT_ONLY");
        if ((block_log && *block_log) ||
            (block_count_only && *block_count_only)) {
            if (block_log && *block_log)
                g_uc_block_log_every = strtoull(block_log, NULL, 0);
            (void)uc_hook_add(uc, &block_progress_hook, UC_HOOK_BLOCK,
                              (void*)uc_block_progress_hook, NULL, 1, 0);
        }
        const char* probe_env = getenv("LWK_UC_PROBE_RIP");
        if (probe_env && *probe_env) {
            char buf[512];
            snprintf(buf, sizeof(buf), "%s", probe_env);
            char* save = NULL;
            for (char* tok = strtok_r(buf, ", ", &save);
                 tok && debug_probe_count < 16;
                 tok = strtok_r(NULL, ", ", &save)) {
                char* end = NULL;
                uint64_t rip = strtoull(tok, &end, 0);
                if (end != tok && rip) {
                    (void)uc_hook_add(uc, &debug_probe_hooks[debug_probe_count++],
                                      UC_HOOK_CODE,
                                      (void*)uc_debug_probe_hook, NULL,
                                      rip, rip);
                    fprintf(stderr, "[UNICORN_PROBE_SETUP] rip=0x%016" PRIX64 "\n",
                            rip);
                }
            }
        }
        for (size_t ti = 0; ti < g_uc_native_fast_trigger_count; ++ti) {
            uint64_t trip = g_uc_native_fast_trigger_rips[ti];
            (void)uc_hook_add(uc, &native_fast_hooks[ti], UC_HOOK_CODE,
                              (void*)uc_native_fast_trigger_hook, NULL,
                              trip, trip);
            fprintf(stderr, "[UNICORN_NATIVE_FAST_SETUP] rip=0x%016" PRIX64
                            " cont=%d\n", trip,
                    g_uc_native_fast_trigger_cont[ti]);
        }
    }

    g_trace_active = 1;
    g_prev_rip = (uintptr_t)entry;
    {
        const LwkGuestRegion* er = lwk_address_space_lookup_guest((uint64_t)(uintptr_t)entry);
        uint8_t probe[4] = {0};
        (void)uc_mem_read(uc, (uint64_t)(uintptr_t)entry, probe, sizeof(probe));
        fprintf(stderr, "[UNICORN_ENTRY] rip=0x%016" PRIXPTR
                        " rsp=0x%016" PRIX64
                        " region=%s guest=0x%016" PRIX64 " size=0x%zX"
                        " host=%p bytes=%02X%02X%02X%02X"
                        " mapped_regions=%zu\n",
                (uintptr_t)entry, initial_rsp,
                er ? "mapped" : "UNKNOWN",
                er ? er->guest_base : 0, er ? er->size : 0,
                er ? er->host_base : NULL,
                probe[0], probe[1], probe[2], probe[3], g_uc_mapped_count);
    }
    if (g_df_enabled && g_uc_df_started)
        deep_search_unicorn_start((uintptr_t)entry);
    unsigned long long begin = (unsigned long long)(uintptr_t)entry;
    uint64_t resume_rip = (uint64_t)(uintptr_t)entry;
    int retried_unmapped = 0;
    const char* slice_env = getenv("LWK_UC_SLICE_MS");
    uint64_t slice_us = (slice_env && *slice_env)
        ? strtoull(slice_env, NULL, 0) * UINT64_C(1000) : 0;
    unsigned long long slices = 0;
    pthread_t kuser_thread;
    int kuser_thread_started = 0;
    if (!uc_kuser_memhook_enabled()) {
        g_uc_kuser_thread_stop = 0;
        if (pthread_create(&kuser_thread, NULL, uc_kuser_refresh_thread,
                           NULL) == 0)
            kuser_thread_started = 1;
    }
    for (;;) {
        g_uc_run.redirect = 0;
        if (g_uc_native_hybrid_active) {
            if (!g_uc_native_hybrid_need_step) {
                struct timespec nf0, nf1;
                clock_gettime(CLOCK_MONOTONIC, &nf0);
                if (g_uc_native_fast_verbose ||
                    g_uc_native_fast_log_count < 32)
                    fprintf(stderr,
                            "[UNICORN_NATIVE_FAST_BEGIN] n=%u rip=0x%016"
                            PRIX64 "\n", g_uc_native_fast_count, resume_rip);
                int nfr = uc_run_native_fast_until_trap(uc, &resume_rip, 0);
                clock_gettime(CLOCK_MONOTONIC, &nf1);
                long long nf_ms =
                    (long long)(nf1.tv_sec - nf0.tv_sec) * 1000
                    + (nf1.tv_nsec - nf0.tv_nsec) / 1000000;
                if (g_uc_native_fast_verbose ||
                    g_uc_native_fast_log_count < 32)
                    fprintf(stderr,
                            "[UNICORN_NATIVE_FAST_RESUME] ok=%d"
                            " elapsed_ms=%lld rip=0x%016" PRIX64 "\n",
                            nfr, nf_ms, resume_rip);
                /* Native-fast windows bypass the Unicorn block hook; do not
                 * synthesize a block edge across the skipped region. */
                if (g_df_enabled) g_uc_df_have_prev = 0;
                if (!nfr) {
                    g_uc_native_hybrid_active = 0;
                    g_uc_native_hybrid_need_step = 0;
                    continue;
                }
                g_uc_native_hybrid_need_step = 1;
                err = UC_ERR_OK;
            }
            if (g_uc_native_hybrid_need_step) {
                /* The native window stopped on an access/exception that
                 * Unicorn owns (KUSER, object arena, import stub, privileged
                 * instruction).  Execute just that instruction in the engine,
                 * then continue the native window from the new RIP unless an
                 * import boundary or the return gate was reached. */
                uc_maybe_refresh_kuser();
                err = uc_emu_start(uc, resume_rip, g_native_gate.guest_base,
                                   0, 1);
                g_uc_native_hybrid_need_step = 0;
                if (g_uc_pending_context_valid) {
                    uc_write_amd64_context(uc, &g_uc_pending_context);
                    g_uc_pending_context_valid = 0;
                    if (uc_reg_read(uc, UC_X86_REG_RIP, &resume_rip) !=
                        UC_ERR_OK)
                        break;
                    continue;
                }
                if (g_uc_run.redirect) {
                    g_uc_run.redirect = 0;
                    if (uc_reg_read(uc, UC_X86_REG_RIP, &resume_rip) !=
                        UC_ERR_OK)
                        break;
                    if (g_uc_native_fast_pending) {
                        g_uc_native_fast_pending = 0;
                        g_uc_native_fast_used = 1;
                        g_uc_native_fast_cont_hit =
                            uc_native_fast_trigger_is_cont(resume_rip);
                        if (g_uc_native_fast_cont_hit) {
                            g_uc_native_hybrid_active = 1;
                            g_uc_native_hybrid_need_step = 0;
                        } else {
                            g_uc_native_hybrid_active = 0;
                        }
                        continue;
                    }
                    g_uc_native_hybrid_active = 0;
                    continue;
                }
                if (err != UC_ERR_OK) {
                    g_uc_native_hybrid_active = 0;
                    if (uc_reg_read(uc, UC_X86_REG_RIP, &resume_rip) !=
                        UC_ERR_OK)
                        break;
                    continue;
                }
                uint64_t after_rip = 0;
                if (uc_reg_read(uc, UC_X86_REG_RIP, &after_rip) != UC_ERR_OK)
                    break;
                if (g_uc_run.halt_reason == 1 ||
                    after_rip == g_uc_run.gate)
                    break;
                resume_rip = after_rip;
                continue;
            }
        }
        if (slice_us) {
            err = uc_emu_start(uc, resume_rip, g_native_gate.guest_base,
                               slice_us, 0);
            size_t timed_out = 0;
            (void)uc_query(uc, UC_QUERY_TIMEOUT, &timed_out);
            if (timed_out && err == UC_ERR_OK) {
                uint64_t slice_rip = 0;
                (void)uc_reg_read(uc, UC_X86_REG_RIP, &slice_rip);
                ++slices;
                fprintf(stderr, "[UNICORN_SLICE] n=%llu rip=0x%016" PRIX64
                                " imports=%llu unmapped=%llu\n",
                        slices, slice_rip,
                        (unsigned long long)g_uc_run.import_calls,
                        (unsigned long long)g_uc_run.unmapped_faults);
                uc_maybe_refresh_kuser();
                resume_rip = slice_rip;
                continue;
            }
        } else {
            err = uc_emu_start(uc, resume_rip, g_native_gate.guest_base, 0, 0);
        }
        if (g_uc_pending_context_valid) {
            uc_write_amd64_context(uc, &g_uc_pending_context);
            g_uc_pending_context_valid = 0;
            if (uc_reg_read(uc, UC_X86_REG_RIP, &resume_rip) != UC_ERR_OK)
                break;
            continue;
        }
        if (g_uc_run.redirect) {
            g_uc_run.redirect = 0;
            if (uc_reg_read(uc, UC_X86_REG_RIP, &resume_rip) != UC_ERR_OK)
                break;
            if (g_uc_native_fast_pending) {
                g_uc_native_fast_pending = 0;
                int want_cont = g_uc_native_fast_cont_hit;
                g_uc_native_fast_cont_hit = 0;
                struct timespec nf0, nf1;
                clock_gettime(CLOCK_MONOTONIC, &nf0);
                if (g_uc_native_fast_verbose ||
                    g_uc_native_fast_log_count < 32)
                    fprintf(stderr,
                            "[UNICORN_NATIVE_FAST_BEGIN] n=%u rip=0x%016"
                            PRIX64 "\n", g_uc_native_fast_count, resume_rip);
                int nfr = uc_run_native_fast_until_trap(uc, &resume_rip, 0);
                clock_gettime(CLOCK_MONOTONIC, &nf1);
                long long nf_ms = (long long)(nf1.tv_sec - nf0.tv_sec) * 1000
                                + (nf1.tv_nsec - nf0.tv_nsec) / 1000000;
                if (g_uc_native_fast_verbose ||
                    g_uc_native_fast_log_count < 32)
                    fprintf(stderr,
                            "[UNICORN_NATIVE_FAST_RESUME] ok=%d"
                            " elapsed_ms=%lld rip=0x%016" PRIX64 "\n",
                            nfr, nf_ms, resume_rip);
                if (g_df_enabled) g_uc_df_have_prev = 0;
                if (nfr) {
                    if (want_cont) {
                        g_uc_native_hybrid_active = 1;
                        g_uc_native_hybrid_need_step = 1;
                    }
                    continue;
                }
            }
            if (g_uc_probe_trace_pending) {
                g_uc_probe_trace_pending = 0;
                g_uc_dbg_trace_start_rip = 0;
                g_uc_dbg_trace_started = 1;
                g_uc_dbg_trace_steps = g_uc_probe_trace_steps;
                g_uc_dbg_trace_remaining = g_uc_probe_trace_steps;
                uc_err herr = uc_hook_add(
                    uc, &probe_trace_hook, UC_HOOK_CODE,
                    (void*)uc_dbg_trace_hook, NULL,
                    g_image_base, g_image_end);
                (void)uc_ctl(uc, UC_CTL_WRITE(UC_CTL_TB_FLUSH, 0));
                fprintf(stderr,
                        "[UNICORN_PROBE_TRACE_START] rip=0x%016" PRIX64
                        " steps=%llu err=%s\n",
                        resume_rip,
                        (unsigned long long)g_uc_probe_trace_steps,
                        uc_strerror(herr));
            }
            continue;
        }
        if (!retried_unmapped &&
            (err == UC_ERR_READ_UNMAPPED || err == UC_ERR_WRITE_UNMAPPED ||
             err == UC_ERR_FETCH_UNMAPPED) &&
            uc_map_pending_regions(uc)) {
            retried_unmapped = 1;
            if (uc_reg_read(uc, UC_X86_REG_RIP, &resume_rip) != UC_ERR_OK)
                break;
            continue;
        }
        break;
    }
    if (kuser_thread_started) {
        g_uc_kuser_thread_stop = 1;
        (void)pthread_join(kuser_thread, NULL);
    }
    g_trace_active = 0;
    uint64_t exit_rip = 0, exit_rsp = 0, exit_rax = 0, exit_rcx = 0, exit_rdx = 0;
    (void)uc_reg_read(uc, UC_X86_REG_RIP, &exit_rip);
    (void)uc_reg_read(uc, UC_X86_REG_RSP, &exit_rsp);
    (void)uc_reg_read(uc, UC_X86_REG_RAX, &exit_rax);
    (void)uc_reg_read(uc, UC_X86_REG_RCX, &exit_rcx);
    (void)uc_reg_read(uc, UC_X86_REG_RDX, &exit_rdx);
    if (g_df_enabled) {
        GPR_SNAPSHOT final_snapshot;
        uc_read_snapshot(uc, &final_snapshot);
        g_prev_rip = (uintptr_t)exit_rip;
        g_prev_regs = final_snapshot;
    }
    if (err == UC_ERR_OK && exit_rip == g_native_gate.guest_base) {
        g_driver_status = (uint32_t)exit_rax;
        g_uc_run.halt_reason = 1;
    }
    if (g_uc_fn_mode) {
        uint64_t final_nv[8] = {0};
        int nv_ok = 1;
        for (int i = 0; i < 8; ++i) {
            (void)uc_reg_read(uc, g_uc_nv_reg_ids[i], &final_nv[i]);
            if (final_nv[i] != g_uc_fn_initial_nv[i]) nv_ok = 0;
        }
        uint64_t ret_slot = 0;
        (void)uc_mem_read(uc, exit_rsp, &ret_slot, sizeof(ret_slot));
        const char* status = g_uc_fn_epilogue_found ? "epilogue_found"
            : (err == UC_ERR_FETCH_UNMAPPED ? "fetch_unmapped"
               : (g_uc_fn_steps > g_uc_fn_max_steps ? "step_limit" : "stopped"));
        fprintf(stderr,
                "[UNICORN_FN_RESULT] status=%s entry=0x%016" PRIX64
                " epilogue_start=0x%016" PRIX64
                " terminal_va=0x%016" PRIX64
                " epilogue_kind=%s steps=%llu step_limit=%llu"
                " entry_rsp=0x%016" PRIX64 " final_rsp=0x%016" PRIX64
                " final_rip=0x%016" PRIX64 " ret_slot=0x%016" PRIX64
                " gate=0x%016" PRIX64
                " rsp_restored=%d saved_regs_restored=%d err=%s\n",
                status, g_uc_fn_entry, g_uc_fn_epilogue_start,
                g_uc_fn_terminal_va, g_uc_fn_epilogue_kind,
                (unsigned long long)g_uc_fn_steps,
                (unsigned long long)g_uc_fn_max_steps,
                g_uc_fn_entry_rsp, exit_rsp, exit_rip, ret_slot,
                g_native_gate.guest_base,
                exit_rsp == g_uc_fn_entry_rsp ? 1 : 0,
                nv_ok, uc_strerror(err));
        if (g_uc_fn_path_fp) {
            fclose(g_uc_fn_path_fp);
            g_uc_fn_path_fp = NULL;
        }
    }
    fprintf(stderr,
            "[UNICORN_EXIT] err=%s halt=%d fast=%d steps=%llu imports=%llu"
            " unmapped=%llu status=0x%08X last_rip=0x%016" PRIX64
            " rip=0x%016" PRIX64 " rsp=0x%016" PRIX64
            " rax=0x%016" PRIX64 " rcx=0x%016" PRIX64
            " rdx=0x%016" PRIX64 "\n",
            uc_strerror(err), g_uc_run.halt_reason,
            g_uc_run.fast_mode, (unsigned long long)g_uc_run.steps,
            (unsigned long long)g_uc_run.import_calls,
            (unsigned long long)g_uc_run.unmapped_faults, g_driver_status,
            g_uc_run.last_rip, exit_rip, exit_rsp, exit_rax, exit_rcx,
            exit_rdx);
    (void)begin;
    uc_close(uc);
    g_uc_run.uc = NULL;
    /* The Unicorn backend is a run-to-completion engine: flush the chunk
     * stream and report the terminal now.  The native path's post-run audits
     * walk the import provenance and are not meaningful for this engine. */
    lwk_chunk_finish();
    fprintf(stderr, "driver_status=0x%08X (unicorn)\n", g_driver_status);
    fprintf(stderr, "crashed=0 steps_captured=%llu\n",
            (unsigned long long)g_uc_run.steps);
    fflush(stderr);
    /* Return to the common harness so the post-DriverEntry phase (system
     * threads, IPC, cleanup/report) runs for this backend too.  The return
     * gate and guest stack stay alive until destroy_driver_stack(). */
    return g_uc_run.halt_reason == 1 ? 0 : 3;
}



#ifdef LWK_HAVE_UNICORN
int call_driver_entry_unicorn(PDRIVER_INITIALIZE entry,
                                     PDRIVER_OBJECT driver,
                                     PUNICODE_STRING registry_path) {
    /* The native path patches the image with INT3 breakpoints (trace start,
     * candidates, sink).  Unicorn executes them as real instructions, so put
     * every original byte back before the backend reads the image. */
    restore_breakpoint(&g_start_bp);
    restore_breakpoint(&g_candidate_bp);
    restore_breakpoint(&g_sink_bp);
    restore_breakpoint(&g_single_step_after_bp);
    for (unsigned i = 0; i < 4; ++i)
        restore_breakpoint(&g_host_swap_bp[i]);
    g_unicorn_backend_active = 1;
    return lwk_unicorn_backend_run(entry, driver, registry_path);
}
#endif /* LWK_HAVE_UNICORN */


/* ------------------------------------------------------------------------- */
/* Post-DriverEntry guest-call execution through Unicorn                     */
/* ------------------------------------------------------------------------- */

#define UC_CALL_MAX_STATES 32
#define UC_CALL_HOST_STACK_SIZE 0x20000u
#define UC_CALL_GUEST_STACK_SIZE 0x200000u
#define UC_CALL_GUEST_STACK_BASE UINT64_C(0x680000000000)
#define UC_CALL_GUEST_STACK_STRIDE UINT64_C(0x400000)

typedef struct _UC_CALL_STATE {
    uc_engine* uc;
    int in_use;
    uint8_t* host_stack;
    LWK_GUEST_STACK guest_stack;
    UC_RANGE mapped[UC_MAX_MAPPED];
    size_t mapped_count;
    uint64_t return_gate;
    int redirect;
    int halt_reason;
    int pending_valid;
    LWK_AMD64_CONTEXT pending_context;
    uint64_t result_rax;
    uint64_t steps;
    uint64_t imports;
    uint64_t unmapped_faults;
    uint64_t last_rip;
    int fast_pending;
    uint64_t fast_count;
    uint64_t fast_stop_rip;
    uc_hook fast_hook;
    uc_hook code_hook;
    uc_hook unmapped_hook;
    uc_hook intr_hook;
    uc_hook rdtsc_hook;
    uc_hook cpuid_hook;
    uc_hook rdmsr_hook;
    uc_hook wrmsr_hook;
} UC_CALL_STATE;

static UC_CALL_STATE* g_uc_call_states[UC_CALL_MAX_STATES];
static size_t g_uc_call_state_count;
static uint64_t g_uc_call_total;

static int uc_call_trace_enabled(void) {
    const char* v = getenv("LWK_UC_CALL_TRACE");
    return v && *v && strcmp(v, "0") != 0;
}

static uint64_t g_uc_call_trace_seen[64];
static size_t g_uc_call_trace_seen_count;

static int uc_call_should_trace(uint64_t entry) {
    if (!uc_call_trace_enabled()) return 0;
    if (g_uc_call_total < 32) return 1;
    for (size_t i = 0; i < g_uc_call_trace_seen_count; ++i)
        if (g_uc_call_trace_seen[i] == entry) return 0;
    if (g_uc_call_trace_seen_count <
        sizeof(g_uc_call_trace_seen) / sizeof(g_uc_call_trace_seen[0])) {
        g_uc_call_trace_seen[g_uc_call_trace_seen_count++] = entry;
        return 1;
    }
    return 0;
}

static void uc_call_range_add(UC_CALL_STATE* st, uint64_t base, uint64_t end) {
    if (!st || base >= end || st->mapped_count >= UC_MAX_MAPPED) return;
    for (size_t i = 0; i < st->mapped_count; ++i) {
        if (st->mapped[i].base == base && st->mapped[i].end == end) return;
    }
    st->mapped[st->mapped_count].base = base;
    st->mapped[st->mapped_count].end = end;
    ++st->mapped_count;
}

static int uc_call_map_regions(UC_CALL_STATE* st) {
    uc_engine* uc = st->uc;
    size_t count = lwk_address_space_region_count();
    size_t mem_count = lwk_mem_region_count();
    if (!count && !mem_count) return -1;
    UC_REGION* regions = calloc(count + mem_count + 1, sizeof(UC_REGION));
    if (!regions) return -1;
    size_t used = 0;
    for (size_t i = 0; i < count; ++i) {
        const LwkGuestRegion* r = lwk_address_space_region_at(i);
        if (!r || !r->host_base || !r->size) continue;
        if (r->region_class == LWK_REGION_KERNEL_EXPORT) continue;
        if (r->guest_base & 0xFFFu) continue;
        size_t span = (r->size + 0xFFFu) & ~(size_t)0xFFFu;
        regions[used].base = uc_phys_addr(r->guest_base);
        regions[used].end = regions[used].base + span;
        regions[used].host = r->host_base;
        regions[used].size = span;
        ++used;
    }
    for (size_t i = 0; i < mem_count; ++i) {
        const lwk_memory_region_t* r = lwk_mem_region_at(i);
        if (!r || !r->host_base || !r->size) continue;
        if (r->guest_base & 0xFFFu) continue;
        size_t span = (r->size + 0xFFFu) & ~(size_t)0xFFFu;
        regions[used].base = uc_phys_addr(r->guest_base);
        regions[used].end = regions[used].base + span;
        regions[used].host = r->host_base;
        regions[used].size = span;
        ++used;
    }
    qsort(regions, used, sizeof(UC_REGION), uc_region_cmp);
    int result = 0;
    for (size_t i = 0; i < used && result == 0; ++i) {
        uint64_t cursor = regions[i].base;
        while (cursor < regions[i].end) {
            int covered = 0;
            for (size_t j = 0; j < st->mapped_count; ++j) {
                if (st->mapped[j].base <= cursor &&
                    st->mapped[j].end > cursor) {
                    cursor = st->mapped[j].end;
                    covered = 1;
                    break;
                }
            }
            if (covered) continue;
            uint64_t gap_end = regions[i].end;
            for (size_t j = 0; j < st->mapped_count; ++j) {
                if (st->mapped[j].base > cursor &&
                    st->mapped[j].base < gap_end)
                    gap_end = st->mapped[j].base;
            }
            if (gap_end > cursor) {
                void* host = (uint8_t*)regions[i].host +
                             (cursor - regions[i].base);
                uc_err err = uc_mem_map_ptr(uc, cursor, gap_end - cursor,
                                            UC_PROT_ALL, host);
                if (err != UC_ERR_OK) {
                    if (err == UC_ERR_MAP && uc_call_trace_enabled())
                        fprintf(stderr,
                                "[UNICORN_CALL_MAP_ALREADY] base=0x%016" PRIX64
                                " size=0x%016" PRIX64 "\n",
                                cursor, gap_end - cursor);
                    if (err != UC_ERR_MAP) {
                        fprintf(stderr,
                                "[UNICORN_CALL_MAP_FAIL] base=0x%016" PRIX64
                                " size=0x%016" PRIX64 " err=%s\n",
                                cursor, gap_end - cursor, uc_strerror(err));
                        result = -1;
                        break;
                    }
                }
                uc_call_range_add(st, cursor, gap_end);
                cursor = gap_end;
            }
        }
    }
    free(regions);
    return result;
}

static int uc_call_map_pool_region(UC_CALL_STATE* st) {
    extern int kernel_pool_is_mapped(void);
    extern uint64_t kernel_pool_guest_base(void);
    extern size_t kernel_pool_total_size(void);
    extern void* kernel_pool_backing_ptr(void);
    if (!kernel_pool_is_mapped()) return 0;
    uint64_t base = kernel_pool_guest_base();
    size_t size = kernel_pool_total_size();
    void* backing = kernel_pool_backing_ptr();
    if (!base || !size || !backing || (base & 0xFFFu)) return 0;
    size_t span = (size + 0xFFFu) & ~(size_t)0xFFFu;
    uint64_t phys = uc_phys_addr(base);
    uint64_t end = phys + span;
    uint64_t cursor = phys;
    while (cursor < end) {
        int covered = 0;
        for (size_t j = 0; j < st->mapped_count; ++j) {
            if (st->mapped[j].base <= cursor &&
                st->mapped[j].end > cursor) {
                cursor = st->mapped[j].end;
                covered = 1;
                break;
            }
        }
        if (covered) continue;
        uint64_t gap_end = end;
        for (size_t j = 0; j < st->mapped_count; ++j) {
            if (st->mapped[j].base > cursor &&
                st->mapped[j].base < gap_end)
                gap_end = st->mapped[j].base;
        }
        if (gap_end > cursor) {
            void* host = (uint8_t*)backing + (cursor - phys);
            uc_err err = uc_mem_map_ptr(st->uc, cursor, gap_end - cursor,
                                        UC_PROT_ALL, host);
            if (err != UC_ERR_OK && err != UC_ERR_MAP) {
                fprintf(stderr, "[UNICORN_CALL_MAP_POOL_FAIL] base=0x%016"
                                PRIX64 " size=0x%016" PRIX64 " err=%s\n",
                        cursor, gap_end - cursor, uc_strerror(err));
                return -1;
            }
            uc_call_range_add(st, cursor, gap_end);
            cursor = gap_end;
        }
    }
    return 0;
}

static int uc_call_map_explicit(UC_CALL_STATE* st, uint64_t guest_base,
                                size_t size, void* host) {
    uint64_t base = uc_phys_addr(guest_base);
    uint64_t end = base + ((size + 0xFFFu) & ~(size_t)0xFFFu);
    for (size_t i = 0; i < st->mapped_count; ++i) {
        if (st->mapped[i].base <= base && st->mapped[i].end >= end) return 0;
        if (st->mapped[i].end > base && st->mapped[i].base < end) {
            /* Partially covered explicit mapping is not used by the target. */
            return 0;
        }
    }
    uc_err err = uc_mem_map_ptr(st->uc, base, end - base, UC_PROT_ALL, host);
    if (err != UC_ERR_OK && err != UC_ERR_MAP) return -1;
    uc_call_range_add(st, base, end);
    return 0;
}

static int uc_call_map_pending_regions(UC_CALL_STATE* st) {
    size_t before = st->mapped_count;
    if (uc_call_map_regions(st) != 0) return -1;
    if (uc_call_map_pool_region(st) != 0) return -1;
    return st->mapped_count != before ? 1 : 0;
}

static int uc_call_pool_noncanonical_alias(UC_CALL_STATE* st, uint64_t address) {
    uc_engine* uc = st->uc;
    uint64_t candidate = address & UINT64_C(0x0000FFFFFFFFFFFF);
    if (!candidate || candidate == address) return 0;
    const LwkGuestRegion* region = lwk_address_space_lookup_guest(candidate);
    if (!region || region->region_class != LWK_REGION_POOL ||
        !region->host_base)
        return 0;
    uint64_t pool_page = candidate & ~UINT64_C(0xFFF);
    if (pool_page < region->guest_base ||
        pool_page - region->guest_base >= region->size)
        return 0;
    uint64_t alias_page = uc_phys_addr(address) & ~UINT64_C(0xFFF);
    if (alias_page == pool_page) return 0;
    void* host = (uint8_t*)region->host_base +
                 (pool_page - region->guest_base);
    uc_err merr = uc_mem_map_ptr(uc, alias_page, 0x1000, UC_PROT_ALL, host);
    if (merr != UC_ERR_OK) return merr == UC_ERR_MAP ? 1 : 0;
    uc_call_range_add(st, alias_page, alias_page + 0x1000);
    return 1;
}

static uint64_t uc_call_asm_host_ms(UC_CALL_STATE* st, void* host,
                                    uint64_t rcx, uint64_t rdx,
                                    uint64_t r8, uint64_t r9,
                                    uint64_t guest_rsp) {
    const size_t window = HOST_BINDING_ARG_WINDOW;
    uint8_t args_copy[HOST_BINDING_ARG_WINDOW];
    memset(args_copy, 0, sizeof(args_copy));
    size_t copy_len = window;
    uint64_t src = guest_rsp + 8;
    const LwkGuestRegion* region = lwk_address_space_lookup_guest(src);
    if (region && src >= region->guest_base) {
        uint64_t end = region->guest_base + region->size;
        if (src >= end) copy_len = 0;
        else if (end - src < copy_len) copy_len = (size_t)(end - src);
    } else {
        copy_len = 0;
    }
    if (copy_len &&
        uc_mem_read(st->uc, src, args_copy, copy_len) != UC_ERR_OK)
        copy_len = 0;
    uintptr_t top = (uintptr_t)st->host_stack + UC_CALL_HOST_STACK_SIZE;
    uintptr_t host_rsp = (top - window - 8) & ~(uintptr_t)0xF;
    if ((host_rsp & 0xF) != 8) host_rsp -= 8;
    memset((void*)(host_rsp + 8), 0, window);
    memcpy((void*)(host_rsp + 8), args_copy, copy_len);
    *(uint64_t*)host_rsp = (uint64_t)(uintptr_t)&lwk_uc_return_trampoline;
    uint64_t guest_rax = 0;
    (void)uc_reg_read(st->uc, UC_X86_REG_RAX, &guest_rax);
    return lwk_uc_asm_call_ms(host, rcx, rdx, r8, r9, (void*)host_rsp,
                              guest_rax);
}

static int uc_call_dispatch_import(UC_CALL_STATE* st, uc_engine* uc,
                                   uint64_t address) {
    void* host = lwk_import_host_target((uintptr_t)address);
    if (!host) return 0;
    if ((uintptr_t)host == (uintptr_t)&DbgPrompt) {
        LWK_GUEST_EXCEPTION exc = {
            LWK_EXCEPTION_BREAKPOINT, address, 0, 0, 0, 0
        };
        LWK_AMD64_CONTEXT before, after;
        uint64_t est = 0;
        uc_read_amd64_context(uc, &before);
        before.rip = address;
        before.rflags &= ~(UINT64_C(0x100) | UINT64_C(0x10000));
        LWK_EXCEPTION_DISPATCH_RESULT dr =
            lwk_exception_dispatch(&exc, &before, &after, &est);
        if (dr == LWK_EXCEPTION_DISPATCH_CONTINUE_EXECUTION) {
            st->pending_context = after;
            st->pending_valid = 1;
            return 1;
        }
    }
    uint64_t rcx = 0, rdx = 0, r8 = 0, r9 = 0;
    (void)uc_reg_read(uc, UC_X86_REG_RCX, &rcx);
    (void)uc_reg_read(uc, UC_X86_REG_RDX, &rdx);
    (void)uc_reg_read(uc, UC_X86_REG_R8, &r8);
    (void)uc_reg_read(uc, UC_X86_REG_R9, &r9);
    uint64_t guest_rsp = 0;
    (void)uc_reg_read(uc, UC_X86_REG_RSP, &guest_rsp);
    uint64_t ret = uc_call_asm_host_ms(st, host, rcx, rdx, r8, r9,
                                       guest_rsp);
    uint64_t rsp = 0;
    (void)uc_reg_read(uc, UC_X86_REG_RSP, &rsp);
    uint64_t return_address = 0;
    if (uc_mem_read(uc, rsp, &return_address, sizeof(return_address)) !=
        UC_ERR_OK) {
        if (lwk_guest_read(rsp, &return_address, sizeof(return_address)) !=
            STATUS_SUCCESS)
            return 0;
    }
    (void)uc_reg_write(uc, UC_X86_REG_RAX, &ret);
    (void)uc_reg_write(uc, UC_X86_REG_RIP, &return_address);
    rsp += sizeof(return_address);
    (void)uc_reg_write(uc, UC_X86_REG_RSP, &rsp);
    uc_maybe_refresh_kuser();
    ++st->imports;
    return 1;
}

static void uc_call_api_code_hook(uc_engine* uc, uint64_t address,
                                  uint32_t size, void* user) {
    (void)size;
    UC_CALL_STATE* st = (UC_CALL_STATE*)user;
    if (!st) return;
    st->last_rip = address;
    if (address == st->return_gate) {
        uint64_t rax = 0;
        (void)uc_reg_read(uc, UC_X86_REG_RAX, &rax);
        st->result_rax = rax;
        st->halt_reason = 1;
        (void)uc_emu_stop(uc);
        return;
    }
    if (uc_call_dispatch_import(st, uc, address)) {
        st->redirect = 1;
        (void)uc_emu_stop(uc);
    }
}

static bool uc_call_unmapped_hook(uc_engine* uc, uc_mem_type type,
                                  uint64_t address, int size, int64_t value,
                                  void* user) {
    UC_CALL_STATE* st = (UC_CALL_STATE*)user;
    if (!st) return false;
    ++st->unmapped_faults;
    if (uc_map_page_table_virtual(uc, address, type, size, value)) {
        uint64_t page = uc_phys_addr(address) & ~UINT64_C(0xFFF);
        uc_call_range_add(st, page, page + 0x1000);
        return true;
    }
    if (uc_call_pool_noncanonical_alias(st, address)) return true;
    if (uc_materialize_page(uc, address) == 0) {
        uint64_t page = uc_phys_addr(address) & ~UINT64_C(0xFFF);
        uc_call_range_add(st, page, page + 0x1000);
        return true;
    }
    if (st->unmapped_faults <= 8) {
        GPR_SNAPSHOT cur;
        uc_read_snapshot(uc, &cur);
        fprintf(stderr, "[UNICORN_CALL_UNMAPPED] n=%llu addr=0x%016" PRIX64
                        " size=%d type=%d rip=0x%016" PRIX64 "\n",
                (unsigned long long)st->unmapped_faults, address, size,
                (int)type, cur.rip);
    }
    st->halt_reason = 3;
    (void)uc_emu_stop(uc);
    return false;
}

static void uc_call_intr_hook(uc_engine* uc, uint32_t intno, void* user) {
    UC_CALL_STATE* st = (UC_CALL_STATE*)user;
    uint64_t rip = 0;
    (void)uc_reg_read(uc, UC_X86_REG_RIP, &rip);
    if (intno >= 32) {
        static uint64_t seen;
        if (seen < 8) {
            ++seen;
            fprintf(stderr, "[UNICORN_CALL_INTR] intno=0x%X rip=0x%016"
                            PRIX64 " ignored\n", intno, rip);
        }
        return;
    }
    fprintf(stderr, "[UNICORN_CALL_INTR] intno=0x%X rip=0x%016" PRIX64
                    " unhandled\n", intno, rip);
    if (st) st->halt_reason = 4;
    (void)uc_emu_stop(uc);
}

static int uc_call_cpuid_hook(uc_engine* uc, void* user) {
    (void)user;
    uc_maybe_refresh_kuser();
    uint64_t rip = 0;
    (void)uc_reg_read(uc, UC_X86_REG_RIP, &rip);
    uint64_t rax = 0, rcx = 0;
    (void)uc_reg_read(uc, UC_X86_REG_RAX, &rax);
    (void)uc_reg_read(uc, UC_X86_REG_RCX, &rcx);
    int is_site = 0;
    uintptr_t site_rip = 0;
    if (g_image_base && rip >= g_image_base && rip < g_image_end) {
        for (size_t i = 0;
             i < sizeof(g_cpuid_site_rvas) / sizeof(g_cpuid_site_rvas[0]);
             ++i) {
            uintptr_t candidate =
                (uintptr_t)(g_image_base + g_cpuid_site_rvas[i]);
            if (rip != candidate && rip != candidate + 2) continue;
            const uint8_t* code =
                (const uint8_t*)lwk_address_space_translate_read(candidate, 2);
            if (!code) code = (const uint8_t*)candidate;
            if (code && code[0] == 0x0F && code[1] == 0xA2) {
                is_site = 1;
                site_rip = candidate;
                break;
            }
        }
    }
    ULONG regs[4] = {0, 0, 0, 0};
    if (!is_site) {
        unsigned a = 0, b = 0, c = 0, d = 0;
        __asm__ volatile("cpuid"
                         : "=a"(a), "=b"(b), "=c"(c), "=d"(d)
                         : "a"((unsigned)rax), "c"((unsigned)rcx));
        regs[0] = (ULONG)a; regs[1] = (ULONG)b;
        regs[2] = (ULONG)c; regs[3] = (ULONG)d;
    } else {
        cpuid_emu_for_rip(site_rip, (ULONG)rax, (ULONG)rcx, regs);
        ++g_cpuid_emu_count;
        cpuid_emu_note(site_rip);
        if (g_cpuid_emu_count <= 16)
            fprintf(stderr, "[CPUID_EMU] unicorn-call rip=0x%016" PRIXPTR
                            " leaf=0x%08X sub=0x%08X -> eax=0x%08X"
                            " ebx=0x%08X ecx=0x%08X edx=0x%08X\n",
                    site_rip, (ULONG)rax, (ULONG)rcx,
                    regs[0], regs[1], regs[2], regs[3]);
    }
    uint64_t v[4] = {regs[0], regs[1], regs[2], regs[3]};
    (void)uc_reg_write(uc, UC_X86_REG_RAX, &v[0]);
    (void)uc_reg_write(uc, UC_X86_REG_RBX, &v[1]);
    (void)uc_reg_write(uc, UC_X86_REG_RCX, &v[2]);
    (void)uc_reg_write(uc, UC_X86_REG_RDX, &v[3]);
    return 1;
}

static void uc_call_msr_exception_dispatch(UC_CALL_STATE* st, uc_engine* uc,
                                           uint64_t rip, const char* op,
                                           uint32_t msr, NTSTATUS status) {
    LWK_AMD64_CONTEXT before, after;
    uint64_t est = 0;
    uc_read_amd64_context(uc, &before);
    before.rip = rip;
    before.rflags &= ~(UINT64_C(0x100) | UINT64_C(0x10000));
    LWK_GUEST_EXCEPTION exc = {
        LWK_EXCEPTION_INVALID_MSR, rip, 0, 0, 0, 0
    };
    LWK_EXCEPTION_DISPATCH_RESULT dr =
        lwk_exception_dispatch(&exc, &before, &after, &est);
    fprintf(stderr, "[UNICORN_CALL_MSR] op=%s msr=0x%08X status=0x%08X"
                    " rip=0x%016" PRIX64 " dispatch=%d\n",
            op, msr, (unsigned)status, rip, (int)dr);
    if (dr == LWK_EXCEPTION_DISPATCH_CONTINUE_EXECUTION) {
        st->pending_context = after;
        st->pending_valid = 1;
        st->redirect = 1;
        (void)uc_emu_stop(uc);
    }
}

static int uc_call_rdmsr_hook(uc_engine* uc, void* user) {
    UC_CALL_STATE* st = (UC_CALL_STATE*)user;
    GPR_SNAPSHOT snap;
    uc_read_snapshot(uc, &snap);
    uint64_t rip = snap.rip;
    uint32_t msr = (uint32_t)snap.gpr[1];
    uint64_t value = 0;
    NTSTATUS status = lwk_read_msr(msr, &value);
    if (NT_SUCCESS(status)) {
        uint64_t rax = (uint32_t)value;
        uint64_t rdx = (uint32_t)(value >> 32);
        (void)uc_reg_write(uc, UC_X86_REG_RAX, &rax);
        (void)uc_reg_write(uc, UC_X86_REG_RDX, &rdx);
        return 1;
    }
    uc_call_msr_exception_dispatch(st, uc, rip, "rdmsr", msr, status);
    return 1;
}

static int uc_call_wrmsr_hook(uc_engine* uc, void* user) {
    UC_CALL_STATE* st = (UC_CALL_STATE*)user;
    GPR_SNAPSHOT snap;
    uc_read_snapshot(uc, &snap);
    uint64_t rip = snap.rip;
    uint32_t msr = (uint32_t)snap.gpr[1];
    uint64_t value = ((snap.gpr[2] & UINT64_C(0xFFFFFFFF)) << 32) |
                     (snap.gpr[0] & UINT64_C(0xFFFFFFFF));
    NTSTATUS status = lwk_write_msr(msr, value);
    if (NT_SUCCESS(status)) return 1;
    uc_call_msr_exception_dispatch(st, uc, rip, "wrmsr", msr, status);
    return 1;
}

typedef struct _UC_FAST_WINDOW {
    uint64_t entry;
    uint64_t stop;
} UC_FAST_WINDOW;

static UC_FAST_WINDOW* g_uc_call_fast_windows;
static size_t g_uc_call_fast_window_count;
static uint64_t g_uc_call_fast_lo;
static uint64_t g_uc_call_fast_hi;
static int g_uc_call_fast_scanned;

static int uc_call_fast_window_cmp(const void* a, const void* b) {
    const UC_FAST_WINDOW* x = (const UC_FAST_WINDOW*)a;
    const UC_FAST_WINDOW* y = (const UC_FAST_WINDOW*)b;
    if (x->entry < y->entry) return -1;
    if (x->entry > y->entry) return 1;
    return 0;
}

/* The v1.19 .grfn1 section is a VMProtect-style handler bank.  Each handler
 * uses the same register-save prologue and a matching epilogue ending in an
 * indirect jump.  Discover those entry/epilogue pairs once, then run each
 * handler body on the host CPU between the engine's Unicorn boundaries.  The
 * prologue/epilogue stack frame balance is preserved because the hook fires
 * after the initial pushes and stops immediately before the tail jump. */
static void uc_call_build_fast_windows(void) {
    if (g_uc_call_fast_scanned) return;
    g_uc_call_fast_scanned = 1;
    if (!g_image_base) return;
    LWK_MODULE mod;
    memset(&mod, 0, sizeof(mod));
    int found = 0;
    for (size_t i = 0; i < lwk_guest_module_count(); ++i) {
        LWK_MODULE m;
        if (lwk_guest_module_get(i, &m) == 0 && m.image &&
            m.guest_base == g_image_base) {
            mod = m;
            found = 1;
            break;
        }
    }
    if (!found || !mod.image || !mod.image->base_address ||
        mod.image->image_size < sizeof(DOS_HEADER))
        return;
    const PE_IMAGE* image = mod.image;
    const uint8_t* base = (const uint8_t*)image->base_address;
    const DOS_HEADER* dos = (const DOS_HEADER*)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 ||
        (uint64_t)dos->e_lfanew + sizeof(NT_HEADERS64) > image->image_size)
        return;
    const NT_HEADERS64* nt = (const NT_HEADERS64*)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return;
    const SECTION_HEADER* sections = (const SECTION_HEADER*)(
        (const uint8_t*)nt + sizeof(uint32_t) + sizeof(FILE_HEADER) +
        nt->FileHeader.SizeOfOptionalHeader);
    size_t cap = 4096;
    UC_FAST_WINDOW* windows = malloc(cap * sizeof(*windows));
    if (!windows) return;
    size_t count = 0;
    static const uint8_t prologue[] = {
        0x41, 0x54, 0x56, 0x57, 0x55, 0x53, 0x48, 0x81, 0xec
    };
    static const uint8_t epilogue_tail[] = {
        0x5b, 0x5d, 0x5f, 0x5e, 0x41, 0x5c, 0x41, 0x5d, 0x41, 0x5e,
        0x41, 0x5f, 0x48, 0xff
    };
    for (unsigned si = 0; si < nt->FileHeader.NumberOfSections; ++si) {
        const SECTION_HEADER* sec = &sections[si];
        if (!(sec->Characteristics & 0x20000000u)) continue;
        char sec_name[9];
        memcpy(sec_name, sec->Name, 8);
        sec_name[8] = '\0';
        if (strcmp(sec_name, ".grfn1") != 0) continue;
        uint64_t start = sec->VirtualAddress;
        uint64_t size = sec->VirtualSize > sec->SizeOfRawData
            ? sec->VirtualSize : sec->SizeOfRawData;
        if (!size || start >= image->image_size) continue;
        if (size > image->image_size - start)
            size = image->image_size - start;
        const uint8_t* seg = base + start;
        for (uint64_t j = 0; j + sizeof(prologue) <= size; ++j) {
            if (memcmp(seg + j, prologue, sizeof(prologue)) != 0) continue;
            if (j + 13 > size) continue;
            uint32_t imm = 0;
            memcpy(&imm, seg + j + 9, sizeof(imm));
            if (imm < 0x20 || imm > 0x1000) continue;
            uint64_t limit = j + 0x1200;
            if (limit + 16 > size) limit = size - 16;
            for (uint64_t k = j + 13; k <= limit; ++k) {
                if (seg[k] != 0x48 || seg[k + 1] != 0x81 ||
                    seg[k + 2] != 0xc4)
                    continue;
                if (memcmp(seg + k + 3, &imm, 4) != 0) continue;
                if (memcmp(seg + k + 7, epilogue_tail,
                           sizeof(epilogue_tail)) != 0)
                    continue;
                int unsafe = 0;
                for (uint64_t p = j; p + 2 < k; ++p) {
                    if (seg[p] == 0x0f &&
                        (seg[p + 1] == 0xa2 || seg[p + 1] == 0x31 ||
                         seg[p + 1] == 0x32 || seg[p + 1] == 0x30 ||
                         seg[p + 1] == 0x05 || seg[p + 1] == 0x34 ||
                         (seg[p + 1] == 0x01 && seg[p + 2] == 0xf9))) {
                        unsafe = 1;
                        break;
                    }
                }
                if (!unsafe) {
                    if (count == cap) {
                        size_t ncap = cap * 2;
                        UC_FAST_WINDOW* grown =
                            realloc(windows, ncap * sizeof(*windows));
                        if (!grown) break;
                        windows = grown;
                        cap = ncap;
                    }
                    windows[count].entry =
                        mod.guest_base + start + j;
                    /* Stop on the handler's final indirect tail jump
                     * (after add rsp + all eight register pops). */
                    windows[count].stop =
                        mod.guest_base + start + k + 0x13;
                    ++count;
                }
                break;
            }
        }
    }
    qsort(windows, count, sizeof(*windows), uc_call_fast_window_cmp);
    g_uc_call_fast_windows = windows;
    g_uc_call_fast_window_count = count;
    g_uc_call_fast_lo = 0;
    g_uc_call_fast_hi = 0;
    if (count) {
        g_uc_call_fast_lo = windows[0].entry & ~UINT64_C(0xFFF);
        g_uc_call_fast_hi = (windows[count - 1].stop + 0xFFF) &
                            ~UINT64_C(0xFFF);
    }
    if (uc_call_trace_enabled())
        fprintf(stderr, "[UNICORN_CALL_FAST_WINDOWS] count=%zu\n", count);
}

static void uc_call_block_hook(uc_engine* uc, uint64_t address,
                               uint32_t size, void* user) {
    UC_CALL_STATE* st = (UC_CALL_STATE*)user;
    if (!st || st->fast_pending || !g_uc_call_fast_window_count) return;
    /* The handler prologue pattern starts a few pushes after the real entry
     * (e.g. 0x146CD19A6 inside the block beginning at 0x146CD19A0), so match
     * any window entry contained in this basic block.  Stopping before the
     * block lets the native window execute the whole prologue and epilogue
     * with a balanced stack. */
    uint64_t block_end = address + (size ? (uint64_t)size : 1);
    size_t lo = 0, hi = g_uc_call_fast_window_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (g_uc_call_fast_windows[mid].entry < address)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (lo >= g_uc_call_fast_window_count ||
        g_uc_call_fast_windows[lo].entry >= block_end)
        return;
    st->fast_stop_rip = g_uc_call_fast_windows[lo].stop;
    st->fast_pending = 1;
    ++st->fast_count;
    (void)uc_emu_stop(uc);
}

static UC_CALL_STATE* uc_call_state_create(size_t index) {
    UC_CALL_STATE* st = calloc(1, sizeof(*st));
    if (!st) return NULL;
    if (posix_memalign((void**)&st->host_stack, 64,
                       UC_CALL_HOST_STACK_SIZE) != 0) {
        free(st);
        return NULL;
    }
    uint64_t stack_base = UC_CALL_GUEST_STACK_BASE +
                          (uint64_t)index * UC_CALL_GUEST_STACK_STRIDE;
    if (lwk_guest_stack_create_owned(&st->guest_stack,
                                     UINT64_C(0x55434300) + index,
                                     stack_base,
                                     UC_CALL_GUEST_STACK_SIZE) != 0) {
        fprintf(stderr, "[UNICORN_CALL_STACK_FAIL] index=%zu base=0x%016"
                        PRIX64 "\n", index, stack_base);
        free(st->host_stack);
        free(st);
        return NULL;
    }
    uc_err err = uc_open(UC_ARCH_X86, UC_MODE_64, &st->uc);
    if (err != UC_ERR_OK) {
        lwk_guest_stack_destroy(&st->guest_stack);
        free(st->host_stack);
        free(st);
        return NULL;
    }
    uc_install_shadow_registers(st->uc, 0);
    if (uc_call_map_regions(st) != 0 || uc_call_map_pool_region(st) != 0) {
        uc_close(st->uc);
        lwk_guest_stack_destroy(&st->guest_stack);
        free(st->host_stack);
        free(st);
        return NULL;
    }
    if (uc_call_trace_enabled())
        fprintf(stderr, "[UNICORN_CALL_MAP] index=%zu ranges=%zu\n",
                index, st->mapped_count);
    {
        void* kuser = runtime_kuser_shared_data_address();
        if (kuser)
            (void)uc_call_map_explicit(st, UINT64_C(0x7FFE0000),
                                       KUSER_SHARED_DATA_SIZE, kuser);
    }
    static uint8_t call_import_zero[0x10000];
    (void)uc_call_map_explicit(st, UINT64_C(0xFFFFF8001F000000),
                               sizeof(call_import_zero), call_import_zero);
    (void)uc_call_map_explicit(st, UINT64_C(0xFFFFF8002F000000),
                               sizeof(call_import_zero), call_import_zero);
    (void)uc_hook_add(st->uc, &st->code_hook, UC_HOOK_CODE,
                      (void*)uc_call_api_code_hook, st,
                      UINT64_C(0xFFFF800000000000),
                      UINT64_C(0xFFFFFFFFFFFFFFFE));
    (void)uc_hook_add(st->uc, &st->unmapped_hook,
                      UC_HOOK_MEM_READ_UNMAPPED |
                          UC_HOOK_MEM_WRITE_UNMAPPED |
                          UC_HOOK_MEM_FETCH_UNMAPPED,
                      (void*)uc_call_unmapped_hook, st, 1, 0);
    (void)uc_hook_add(st->uc, &st->intr_hook, UC_HOOK_INTR,
                      (void*)uc_call_intr_hook, st, 1, 0);
    (void)uc_hook_add(st->uc, &st->rdtsc_hook, UC_HOOK_INSN,
                      (void*)uc_rdtsc_hook, st, 1, 0, UC_X86_INS_RDTSC);
    (void)uc_hook_add(st->uc, &st->cpuid_hook, UC_HOOK_INSN,
                      (void*)uc_call_cpuid_hook, st, 1, 0,
                      UC_X86_INS_CPUID);
    (void)uc_hook_add(st->uc, &st->rdmsr_hook, UC_HOOK_INSN,
                      (void*)uc_call_rdmsr_hook, st, 1, 0,
                      UC_X86_INS_RDMSR);
    (void)uc_hook_add(st->uc, &st->wrmsr_hook, UC_HOOK_INSN,
                      (void*)uc_call_wrmsr_hook, st, 1, 0,
                      UC_X86_INS_WRMSR);
    uc_call_build_fast_windows();
    if (g_uc_call_fast_window_count &&
        g_uc_call_fast_hi > g_uc_call_fast_lo)
        (void)uc_hook_add(st->uc, &st->fast_hook, UC_HOOK_BLOCK,
                          (void*)uc_call_block_hook, st,
                          g_uc_call_fast_lo, g_uc_call_fast_hi - 1);
    if (uc_call_trace_enabled())
        fprintf(stderr, "[UNICORN_CALL_ENGINE] index=%zu guest_stack=0x%016"
                        PRIX64 " size=0x%zX\n",
                index, st->guest_stack.guest_base, st->guest_stack.size);
    return st;
}

static UC_CALL_STATE* uc_call_state_acquire(void) {
    for (size_t i = 0; i < g_uc_call_state_count; ++i) {
        UC_CALL_STATE* st = g_uc_call_states[i];
        if (st && !st->in_use) {
            st->in_use = 1;
            return st;
        }
    }
    if (g_uc_call_state_count >= UC_CALL_MAX_STATES) return NULL;
    UC_CALL_STATE* st = uc_call_state_create(g_uc_call_state_count);
    if (!st) return NULL;
    st->in_use = 1;
    g_uc_call_states[g_uc_call_state_count++] = st;
    return st;
}

static void uc_call_state_release(UC_CALL_STATE* st) {
    if (st) st->in_use = 0;
}

int lwk_unicorn_backend_is_active(void) {
    return g_unicorn_backend_active;
}

int lwk_unicorn_guest_call_msabi(LWK_GUEST_CALL* call) {
    if (!call || !call->entry || !g_unicorn_backend_active) return -1;
    UC_CALL_STATE* st = uc_call_state_acquire();
    if (!st) return -1;
    UC_CALL_STATE* st_opaque = st;
    int rc = -1;
    uint64_t return_gate = 0;
    struct timespec t0, t1;
    int trace_call = uc_call_should_trace(call->entry);
    if (trace_call)
        (void)clock_gettime(CLOCK_MONOTONIC, &t0);
    st->redirect = 0;
    st->halt_reason = 0;
    st->pending_valid = 0;
    st->fast_pending = 0;
    st->result_rax = 0;
    st->steps = 0;
    st->imports = 0;
    st->unmapped_faults = 0;
    st->last_rip = call->entry;
    /* Regions registered after this engine was created are mapped lazily by
     * the unmapped memory hook, so hot guest calls avoid re-walking and
     * sorting the address-space registry on every entry. */
    return_gate = lwk_kernel_return_gate_guest_va();
    if (!return_gate) goto done;
    st->return_gate = return_gate;
    /* Use the bridge state's persistent registered guest stack for every
     * call.  Native host-callout callers allocate short-lived stacks (for
     * example IRP dispatch/callback stacks) and free them on return; a
     * persistent Unicorn-engine mapping must not point at that freed host
     * memory.  The call ABI passes arguments in registers, so a fresh top of
     * the state stack preserves the same entry contract. */
    uint64_t rsp = 0;
    {
        uint64_t top = st->guest_stack.guest_base + st->guest_stack.size;
        rsp = ((top - 0x200) & ~UINT64_C(0xF)) - 8;
    }
    if (uc_mem_write(st->uc, rsp, &return_gate, sizeof(return_gate)) !=
        UC_ERR_OK) {
        fprintf(stderr, "[UNICORN_CALL_STACK_WRITE_FAIL] entry=0x%016" PRIX64
                        " rsp=0x%016" PRIX64 "\n",
                call->entry, rsp);
        goto done;
    }
    uint64_t zero = 0;
    static const int gpr_zero_ids[] = {
        UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RBP, UC_X86_REG_RSI,
        UC_X86_REG_RDI, UC_X86_REG_R10, UC_X86_REG_R11, UC_X86_REG_R12,
        UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15
    };
    for (size_t i = 0; i < sizeof(gpr_zero_ids) / sizeof(gpr_zero_ids[0]);
         ++i)
        (void)uc_reg_write(st->uc, gpr_zero_ids[i], &zero);
    (void)uc_reg_write(st->uc, UC_X86_REG_RCX, &call->rcx);
    (void)uc_reg_write(st->uc, UC_X86_REG_RDX, &call->rdx);
    (void)uc_reg_write(st->uc, UC_X86_REG_R8, &call->r8);
    (void)uc_reg_write(st->uc, UC_X86_REG_R9, &call->r9);
    uint64_t eflags = UINT64_C(0x202);
    (void)uc_reg_write(st->uc, UC_X86_REG_EFLAGS, &eflags);
    uint32_t mxcsr = 0x1F80;
    (void)uc_reg_write(st->uc, UC_X86_REG_MXCSR, &mxcsr);
    (void)uc_reg_write(st->uc, UC_X86_REG_RSP, &rsp);
    (void)uc_reg_write(st->uc, UC_X86_REG_RIP, &call->entry);
    if (g_gs_kpcr_guest)
        (void)uc_reg_write(st->uc, UC_X86_REG_GS_BASE, &g_gs_kpcr_guest);
    if (trace_call)
        fprintf(stderr,
                "[UNICORN_CALL_BEGIN] entry=0x%016" PRIX64
                " rcx=0x%016" PRIX64 " rdx=0x%016" PRIX64
                " r8=0x%016" PRIX64 " r9=0x%016" PRIX64
                " rsp=0x%016" PRIX64 " gate=0x%016" PRIX64 "\n",
                call->entry, call->rcx, call->rdx, call->r8, call->r9,
                rsp, return_gate);
    static long cached_progress_us = -2;
    if (cached_progress_us == -2) {
        const char* progress_ms = getenv("LWK_UC_CALL_PROGRESS_MS");
        cached_progress_us = (progress_ms && *progress_ms)
            ? strtol(progress_ms, NULL, 0) * 1000 : 0;
    }
    uint64_t progress_last = 0;
    if (cached_progress_us > 0) {
        struct timespec now;
        (void)clock_gettime(CLOCK_MONOTONIC, &now);
        progress_last = (uint64_t)now.tv_sec * 1000000000u +
                        (uint64_t)now.tv_nsec;
    }
    uint64_t resume_rip = call->entry;
    for (;;) {
        st->redirect = 0;
        uc_err err = uc_emu_start(st->uc, resume_rip, return_gate,
                                  cached_progress_us > 0
                                      ? (uint64_t)cached_progress_us : 0,
                                  0);
        if (st->fast_pending) {
            st->fast_pending = 0;
            if (uc_reg_read(st->uc, UC_X86_REG_RIP, &resume_rip) !=
                UC_ERR_OK)
                break;
            uint64_t fast_resume = resume_rip;
            int fast_rc = uc_run_native_fast_until_trap(
                st->uc, &fast_resume, st->fast_stop_rip);
            if (!fast_rc) {
                fprintf(stderr, "[UNICORN_CALL_FAST_FAIL] entry=0x%016"
                                PRIX64 " rip=0x%016" PRIX64 "\n",
                        call->entry, resume_rip);
                break;
            }
            if (uc_reg_read(st->uc, UC_X86_REG_RIP, &resume_rip) !=
                UC_ERR_OK)
                break;
            continue;
        }
        if (st->pending_valid) {
            uc_write_amd64_context(st->uc, &st->pending_context);
            st->pending_valid = 0;
            if (uc_reg_read(st->uc, UC_X86_REG_RIP, &resume_rip) !=
                UC_ERR_OK)
                break;
            continue;
        }
        if (st->redirect) {
            st->redirect = 0;
            uint64_t rip = 0;
            if (uc_reg_read(st->uc, UC_X86_REG_RIP, &rip) != UC_ERR_OK)
                break;
            resume_rip = rip;
            if (st->halt_reason == 1) {
                uint64_t rax = 0;
                (void)uc_reg_read(st->uc, UC_X86_REG_RAX, &rax);
                st->result_rax = rax;
                rc = 0;
                break;
            }
            continue;
        }
        if (st->halt_reason == 1) {
            rc = 0;
            break;
        }
        if (err == UC_ERR_OK) {
            uint64_t rip = 0;
            (void)uc_reg_read(st->uc, UC_X86_REG_RIP, &rip);
            if (rip == return_gate) {
                uint64_t rax = 0;
                (void)uc_reg_read(st->uc, UC_X86_REG_RAX, &rax);
                st->result_rax = rax;
                rc = 0;
                break;
            }
            if (cached_progress_us > 0) {
                struct timespec now;
                (void)clock_gettime(CLOCK_MONOTONIC, &now);
                uint64_t now_ns = (uint64_t)now.tv_sec * 1000000000u +
                                  (uint64_t)now.tv_nsec;
                if (now_ns - progress_last >=
                    (uint64_t)cached_progress_us * 1000u) {
                    progress_last = now_ns;
                    fprintf(stderr,
                            "[UNICORN_CALL_PROGRESS] entry=0x%016" PRIX64
                            " rip=0x%016" PRIX64 " imports=%llu"
                            " unmapped=%llu\n",
                            call->entry, rip,
                            (unsigned long long)st->imports,
                            (unsigned long long)st->unmapped_faults);
                }
                resume_rip = rip;
                continue;
            }
            fprintf(stderr, "[UNICORN_CALL_STOP] entry=0x%016" PRIX64
                            " rip=0x%016" PRIX64 " halt=%d\n",
                    call->entry, rip, st->halt_reason);
            break;
        }
        if ((err == UC_ERR_READ_UNMAPPED || err == UC_ERR_WRITE_UNMAPPED ||
             err == UC_ERR_FETCH_UNMAPPED) &&
            uc_call_map_pending_regions(st) > 0) {
            if (uc_reg_read(st->uc, UC_X86_REG_RIP, &resume_rip) !=
                UC_ERR_OK)
                break;
            continue;
        }
        fprintf(stderr, "[UNICORN_CALL_ERR] entry=0x%016" PRIX64
                        " err=%s rip=0x%016" PRIX64 "\n",
                call->entry, uc_strerror(err), st->last_rip);
        break;
    }
    if (rc == 0) {
        call->result_rax = st->result_rax;
        call->return_gate = return_gate;
    }
    if (trace_call) {
        (void)clock_gettime(CLOCK_MONOTONIC, &t1);
        long long ms = (long long)(t1.tv_sec - t0.tv_sec) * 1000 +
                       (t1.tv_nsec - t0.tv_nsec) / 1000000;
        fprintf(stderr,
                "[UNICORN_CALL_END] entry=0x%016" PRIX64 " rc=%d"
                " rax=0x%016" PRIX64 " imports=%llu unmapped=%llu"
                " elapsed_ms=%lld fast=%llu\n",
                call->entry, rc, call->result_rax,
                (unsigned long long)st->imports,
                (unsigned long long)st->unmapped_faults, ms,
                (unsigned long long)st->fast_count);
    }
done:
    (void)st_opaque;
    uc_call_state_release(st);
    ++g_uc_call_total;
    return rc;
}

void lwk_unicorn_backend_cleanup(void) {
    if (g_uc_call_total)
        fprintf(stderr, "[UNICORN_CALL_SUMMARY] calls=%llu engines=%zu\n",
                (unsigned long long)g_uc_call_total,
                g_uc_call_state_count);
    for (size_t i = 0; i < g_uc_call_state_count; ++i) {
        UC_CALL_STATE* st = g_uc_call_states[i];
        if (!st) continue;
        if (st->uc) uc_close(st->uc);
        if (st->guest_stack.registered) {
            uint64_t base = st->guest_stack.guest_base;
            lwk_guest_stack_destroy(&st->guest_stack);
            (void)base;
        }
        free(st->host_stack);
        free(st);
        g_uc_call_states[i] = NULL;
    }
    g_uc_call_state_count = 0;
    free(g_uc_call_fast_windows);
    g_uc_call_fast_windows = NULL;
    g_uc_call_fast_window_count = 0;
    g_uc_call_fast_lo = 0;
    g_uc_call_fast_hi = 0;
    g_uc_call_fast_scanned = 0;
    g_unicorn_backend_active = 0;
}
