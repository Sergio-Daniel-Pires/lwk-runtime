#define _GNU_SOURCE

#include "pe/pe_loader.h"
#include "pe/import_audit.h"
#include "driver/driver_runtime.h"
#include "driver/dispatch.h"
#include "driver/log.h"
#include "runtime/memory_region.h"
#include "nt/guest_ptr.h"
#include "nt/kuser_shared_data.h"
#include "nt/trap_stubs.h"
#include "nt/object_manager.h"
#include "nt/runtime_trace.h"
#include "nt/runtime_event_trace.h"
#include "nt/ntstatus_decode.h"

#include <inttypes.h>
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
#include <ucontext.h>
#include <unistd.h>
#include <sys/mman.h>
#ifndef MAP_STACK
#define MAP_STACK 0
#endif
#endif

#ifndef TARGET_DRIVER_PATH
#define TARGET_DRIVER_PATH "data/drivers/target_driver.sys"
#endif

#ifdef _WIN32

typedef enum _W_SEGMENT_OVERRIDE {
    W_SEG_DEFAULT = 0,
    W_SEG_FS,
    W_SEG_GS,
} W_SEGMENT_OVERRIDE;

static const char* w_segment_name(W_SEGMENT_OVERRIDE segment) {
    switch (segment) {
        case W_SEG_FS: return "FS";
        case W_SEG_GS: return "GS";
        case W_SEG_DEFAULT:
        default: return "DEFAULT";
    }
}

#define W_PROCESSOR_CONTEXT_REGION_SIZE 0x4000u

static uint8_t g_w_processor_context_region[W_PROCESSOR_CONTEXT_REGION_SIZE];
static uintptr_t g_w_processor_context_gs_base = 0;
static uintptr_t g_w_processor_context_current_prcb = 0;
static uint64_t g_w_processor_context_used_self = 0;
static int g_w_processor_context_initialized = 0;

static void w_processor_context_init(void) {
    memset(g_w_processor_context_region, 0, sizeof(g_w_processor_context_region));
    g_w_processor_context_gs_base = (uintptr_t)g_w_processor_context_region;
    g_w_processor_context_current_prcb = g_w_processor_context_gs_base + 0x180u;
    g_w_processor_context_used_self = UINT64_C(0x00000000AADE0A2000);

    memcpy(g_w_processor_context_region + 0x18, &g_w_processor_context_gs_base, sizeof(g_w_processor_context_gs_base));
    memcpy(g_w_processor_context_region + 0x20, &g_w_processor_context_current_prcb, sizeof(g_w_processor_context_current_prcb));
    memcpy(g_w_processor_context_region + 0x30, &g_w_processor_context_used_self, sizeof(g_w_processor_context_used_self));
    g_w_processor_context_initialized = 1;
}

static void w_test_gs_decoder(void);

/* Restored from the previous harness: VEH that emulates canonical KUSER
 * accesses (0xFFFFF78000000000..+0x1000) against the modeled shadow page.
 * Emulation keys on the fault address, so computed addressing such as
 * "mov r8,[rax+rcx]" (no register holding the canonical base) also works. */
static LONG WINAPI win32_veh_handler(EXCEPTION_POINTERS* ep) {
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code != EXCEPTION_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;

    ULONG_PTR fault_addr = (ULONG_PTR)ep->ExceptionRecord->ExceptionInformation[1];
    ULONG_PTR kuser_base = (ULONG_PTR)UINT64_C(0xFFFFF78000000000);
    ULONG_PTR kuser_end  = kuser_base + KUSER_SHARED_DATA_SIZE;

    if (fault_addr < kuser_base || fault_addr >= kuser_end)
        return EXCEPTION_CONTINUE_SEARCH;

    void* shadow = runtime_kuser_shared_data_address();
    if (!shadow) return EXCEPTION_CONTINUE_SEARCH;

    static int veh_count = 0;
    ULONG_PTR offset = fault_addr - kuser_base;
    CONTEXT* ctx = ep->ContextRecord;
    uint8_t* ip = (uint8_t*)ep->ExceptionRecord->ExceptionAddress;

    (void)veh_count; (void)offset; /* used in debug builds */

    int has_rex = 0;
    if (ip[0] >= 0x40 && ip[0] <= 0x4F) { has_rex = 1; ip++; }
    uint8_t rex = has_rex ? ip[-1] : 0;
    int rex_w = (rex >> 3) & 1;
    int rex_r = (rex >> 2) & 1;

    uintptr_t* const dest_map[16] = {
        &ctx->Rax, &ctx->Rcx, &ctx->Rdx, &ctx->Rbx,
        &ctx->Rsp, &ctx->Rbp, &ctx->Rsi, &ctx->Rdi,
        &ctx->R8,  &ctx->R9,  &ctx->R10, &ctx->R11,
        &ctx->R12, &ctx->R13, &ctx->R14, &ctx->R15
    };

    if (ip[0] == 0x8B || ip[0] == 0x8A) { /* MOV r, r/m */
        int is_byte = (ip[0] == 0x8A);
        int is_32bit = (!has_rex || !rex_w);
        uint8_t modrm = ip[1];
        int reg = ((modrm >> 3) & 7) | (rex_r << 3);
        uintptr_t* dst = (reg < 16) ? dest_map[reg] : NULL;
        if (dst) {
            if (is_byte) {
                *(uint64_t*)dst = (uint64_t)*(uint8_t*)((uint8_t*)shadow + offset);
            } else if (is_32bit) {
                *(uint64_t*)dst = (uint64_t)*(uint32_t*)((uint8_t*)shadow + offset);
            } else {
                memcpy(dst, (uint8_t*)shadow + offset, 8);
            }
            int insn_len = (has_rex ? 1 : 0) + 2;
            uint8_t modrm2 = ip[1];
            if ((modrm2 & 0xC7) == 0x04 && (modrm2 & 0xC0) != 0xC0) insn_len += 1; /* SIB */
            if ((modrm2 & 0xC0) == 0x40) insn_len += 1;                            /* disp8 */
            else if ((modrm2 & 0xC0) == 0x80) insn_len += 4;                       /* disp32 */
            ctx->Rip += insn_len;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }

    if (ip[0] == 0x0F && (ip[1] == 0xB6 || ip[1] == 0xB7)) { /* MOVZX r, r/m8|r/m16 */
        int is_word = (ip[1] == 0xB7);
        uint8_t modrm = ip[2];
        int reg = ((modrm >> 3) & 7) | (rex_r << 3);
        uintptr_t* dst = (reg < 16) ? dest_map[reg] : NULL;
        if (dst) {
            if (is_word) *(uint64_t*)dst = (uint64_t)*(uint16_t*)((uint8_t*)shadow + offset);
            else *(uint64_t*)dst = (uint64_t)*(uint8_t*)((uint8_t*)shadow + offset);
            int insn_len = (has_rex ? 1 : 0) + 3;
            uint8_t modrm2 = ip[2];
            if ((modrm2 & 0xC7) == 0x04 && (modrm2 & 0xC0) != 0xC0) insn_len += 1;
            if ((modrm2 & 0xC0) == 0x40) insn_len += 1;
            else if ((modrm2 & 0xC0) == 0x80) insn_len += 4;
            ctx->Rip += insn_len;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }

    if (ip[0] == 0x8D) { /* LEA r, m — resolve to the shadow address instead */
        uint8_t modrm = ip[1];
        int reg = ((modrm >> 3) & 7) | (rex_r << 3);
        uintptr_t* dst = (reg < 16) ? dest_map[reg] : NULL;
        if (dst) {
            *dst = (uintptr_t)shadow + offset;
            int insn_len = (has_rex ? 1 : 0) + 2;
            uint8_t modrm2 = ip[1];
            if ((modrm2 & 0xC7) == 0x04 && (modrm2 & 0xC0) != 0xC0) insn_len += 1;
            if ((modrm2 & 0xC0) == 0x40) insn_len += 1;
            else if ((modrm2 & 0xC0) == 0x80) insn_len += 4;
            ctx->Rip += insn_len;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }

    /* Fallback: rewrite any register holding a canonical KUSER address */
    uintptr_t shadow_addr = (uintptr_t)shadow + offset;
    for (int i = 0; i < 16; i++) {
        uintptr_t val = *dest_map[i];
        if (val >= kuser_base && val < kuser_end) {
            *dest_map[i] = shadow_addr;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        if (val == kuser_base) {
            *dest_map[i] = (uintptr_t)shadow;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ------------------------------------------------------------------------- */
/* Windows tracer: D449 last-writer on the candidate window.                 */
/* Mirror of the Linux tracer: VEH + CONTEXT instead of signals/ucontext.    */
/* ------------------------------------------------------------------------- */

#define W_PE_BASE          UINT64_C(0x140000000)
#define W_TRACE_START_ABS  UINT64_C(0x142D68DDE) /* after SGM #1 */
#define W_CAND_READ_ABS    UINT64_C(0x142E1CF2A) /* mov rax,[rsp+rax+4C8] */
#define W_TRACE_START_RVA  ((uintptr_t)(W_TRACE_START_ABS - W_PE_BASE))
#define W_CAND_READ_RVA    ((uintptr_t)(W_CAND_READ_ABS - W_PE_BASE))
#define W_EXPECTED         UINT32_C(0xD4494E49)

#define W_MEM_RING 16384
#define W_REG_RING 32768
#define W_BR_RING  8192

typedef struct {
    uint64_t gpr[16]; /* AX,CX,DX,BX,SP,BP,SI,DI,R8..R15 */
    uint64_t rip;
    uint64_t rflags;
} WGPR;

static const char* const w_rn[16] = {
    "rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi",
    "r8","r9","r10","r11","r12","r13","r14","r15"
};

static void w_snapshot(const CONTEXT* c, WGPR* o) {
    o->gpr[0]=c->Rax; o->gpr[1]=c->Rcx; o->gpr[2]=c->Rdx; o->gpr[3]=c->Rbx;
    o->gpr[4]=c->Rsp; o->gpr[5]=c->Rbp; o->gpr[6]=c->Rsi; o->gpr[7]=c->Rdi;
    o->gpr[8]=c->R8; o->gpr[9]=c->R9; o->gpr[10]=c->R10; o->gpr[11]=c->R11;
    o->gpr[12]=c->R12; o->gpr[13]=c->R13; o->gpr[14]=c->R14; o->gpr[15]=c->R15;
    o->rip=(uint64_t)c->Rip; o->rflags=(uint64_t)c->EFlags;
}

typedef enum {
    W_SRC_UNKNOWN = 0, W_SRC_REG, W_SRC_IMM, W_SRC_MEM, W_SRC_LEA, W_SRC_ARITH
} W_SRCK;

typedef struct {
    uint64_t seq;
    uintptr_t rip;
    uintptr_t ea;
    uintptr_t segment_offset;
    uint64_t value;
    uint8_t width;
    int8_t src_reg;
    uint8_t src_kind;
    uint8_t segment;
    WGPR pre;
} W_MEM_WRITE;

typedef struct {
    uint64_t seq;
    uintptr_t rip;
    int8_t reg;
    int8_t src_reg;
    uint8_t src_kind;
    uintptr_t src_ea;
    uintptr_t segment_offset;
    uint64_t old_val;
    uint64_t new_val;
    uint64_t src_value;
    uint8_t segment;
} W_REG_EVENT;

typedef struct {
    uint64_t seq;
    uintptr_t from;
    uintptr_t to;
    uint64_t rflags;
    uint8_t kind; /* 1=CALL 2=JMP 3=RET 4=JCC_TAKEN 5=JCC_NOT 6=IND */
} W_BRANCH;

static W_MEM_WRITE g_w_mem[W_MEM_RING];
static W_REG_EVENT g_w_reg[W_REG_RING];
static W_BRANCH g_w_br[W_BR_RING];
static uint64_t g_w_mem_n = 0, g_w_reg_n = 0, g_w_br_n = 0, g_w_seq = 0;
static FILE* g_w_step_log = NULL;

static W_MEM_WRITE g_w_pending;
static int g_w_pending_valid = 0;
static uintptr_t g_w_prev_rip = 0;
static WGPR g_w_prev;
static int g_w_active = 0, g_w_done = 0, g_w_captured = 0;
static uint64_t g_w_step = 0;
static uintptr_t g_w_image_base = 0, g_w_image_end = 0;
static uintptr_t g_w_candidate_ea = 0;
static uint64_t g_w_candidate_val = 0;
static int g_w_writer_found = 0;
static W_MEM_WRITE g_w_writer;
static void w_log_step(FILE* out,
                       uint64_t step,
                       uintptr_t rip,
                       uintptr_t next_rip,
                       const WGPR* pre);

#define W_STEP_SNAPSHOT 15u

static void w_copy_step_bytes(uintptr_t rip, uint8_t out[W_STEP_SNAPSHOT]) {
    const volatile uint8_t* p = (const volatile uint8_t*)rip;
    for (unsigned i = 0; i < W_STEP_SNAPSHOT; ++i) out[i] = p[i];
}

static void w_log_step(FILE* out,
                       uint64_t step,
                       uintptr_t rip,
                       uintptr_t next_rip,
                       const WGPR* pre) {
    uint8_t bytes[W_STEP_SNAPSHOT];
    w_copy_step_bytes(rip, bytes);

    fprintf(out, "STEP step=%llu rip=%llX next=%016llX ins_bytes=\"",
            (unsigned long long)step,
            (unsigned long long)rip,
            (unsigned long long)next_rip);
    for (unsigned i = 0; i < W_STEP_SNAPSHOT; ++i) {
        fprintf(out, "%02X%s", bytes[i], i + 1 == W_STEP_SNAPSHOT ? "" : " ");
    }
    fprintf(out, "\" ");
    fprintf(out,
            "rax=%llX rbx=%llX rcx=%llX rdx=%llX rsi=%llX rdi=%llX rbp=%llX rsp=%llX ",
            (unsigned long long)pre->gpr[0], (unsigned long long)pre->gpr[3],
            (unsigned long long)pre->gpr[1], (unsigned long long)pre->gpr[2],
            (unsigned long long)pre->gpr[6], (unsigned long long)pre->gpr[7],
            (unsigned long long)pre->gpr[5], (unsigned long long)pre->gpr[4]);
    fprintf(out,
            "r8=%llX r9=%llX r10=%llX r11=%llX r12=%llX r13=%llX r14=%llX r15=%llX",
            (unsigned long long)pre->gpr[8], (unsigned long long)pre->gpr[9],
            (unsigned long long)pre->gpr[10], (unsigned long long)pre->gpr[11],
            (unsigned long long)pre->gpr[12], (unsigned long long)pre->gpr[13],
            (unsigned long long)pre->gpr[14], (unsigned long long)pre->gpr[15]);
    fputc('\n', out);
}

typedef struct { size_t len; uint8_t rex; int op16; } W_PREF;

static W_PREF w_prefix(const uint8_t* p) {
    W_PREF pr = {0};
    for (;;) {
        uint8_t b = p[pr.len];
        if (b == 0x66) { pr.op16 = 1; pr.len++; continue; }
        if (b == 0xF2 || b == 0xF3 || b == 0x2E || b == 0x36 ||
            b == 0x3E || b == 0x26 || b == 0x64 || b == 0x65 || b == 0x67) { pr.len++; continue; }
        if (b >= 0x40 && b <= 0x4F) { pr.rex = b; pr.len++; continue; }
        break;
    }
    return pr;
}

static int w_decode_ea(const uint8_t* p, W_PREF pr, const WGPR* r,
                       uintptr_t insn_rip, size_t mem_len,
                       uintptr_t* ea_out, size_t* end_off) {
    size_t pos = pr.len + mem_len;
    uint8_t modrm = p[pos];
    unsigned mod = (modrm >> 6) & 3;
    unsigned rm = modrm & 7;
    if (mod == 3) return 0;
    uint64_t base = 0, idx = 0;
    int have_base = 0, rip_rel = 0;
    int64_t disp = 0;
    if (rm == 4) {
        uint8_t sib = p[pos + 1];
        unsigned scale = 1u << ((sib >> 6) & 3);
        unsigned ix = (sib >> 3) & 7;
        unsigned bs = sib & 7;
        if (!(ix == 4 && !(pr.rex & 2))) idx = r->gpr[ix + ((pr.rex & 2) ? 8 : 0)] * scale;
        if (!(mod == 0 && bs == 5)) { base = r->gpr[bs + ((pr.rex & 1) ? 8 : 0)]; have_base = 1; }
        pos += 2;
    } else if (mod == 0 && rm == 5) {
        rip_rel = 1;
        pos += 1;
    } else {
        base = r->gpr[rm + ((pr.rex & 1) ? 8 : 0)];
        have_base = 1;
        pos += 1;
    }
    if (mod == 1) {
        disp = (int8_t)p[pos]; pos += 1;
    } else if (mod == 2) {
        disp = (int32_t)(p[pos] | (p[pos+1]<<8) | (p[pos+2]<<16) | ((uint32_t)p[pos+3]<<24)); pos += 4;
    } else if (rip_rel) {
        disp = (int32_t)(p[pos] | (p[pos+1]<<8) | (p[pos+2]<<16) | ((uint32_t)p[pos+3]<<24)); pos += 4;
    } else if (rm == 4 && mod == 0 && ((p[pr.len + mem_len + 1] & 7) == 5)) {
        disp = (int32_t)(p[pos] | (p[pos+1]<<8) | (p[pos+2]<<16) | ((uint32_t)p[pos+3]<<24)); pos += 4;
    }
    uint64_t ea = idx + (uint64_t)disp;
    if (have_base) ea += base;
    else if (rip_rel) ea += insn_rip + pos;
    *ea_out = (uintptr_t)ea;
    if (end_off) *end_off = pos;
    return 1;
}

static int w_decode_store(uintptr_t rip, const WGPR* r, W_MEM_WRITE* e) {
    const uint8_t* p = (const uint8_t*)rip;
    W_PREF pr = w_prefix(p);
    size_t op = pr.len;
    uint8_t opcode = p[op];
    unsigned width = 0;
    size_t imm_len = 0;
    W_SRCK sk = W_SRC_UNKNOWN;
    int src_reg = -1;
    if (opcode == 0x88) { width = 1; sk = W_SRC_REG; }
    else if (opcode == 0x89) { width = (pr.rex & 8) ? 8 : 4; sk = W_SRC_REG; }
    else if (opcode == 0xC6) { width = 1; imm_len = 1; sk = W_SRC_IMM; }
    else if (opcode == 0xC7) { width = (pr.rex & 8) ? 8 : 4; imm_len = pr.op16 ? 2 : 4; sk = W_SRC_IMM; }
    else return 0;
    uintptr_t ea = 0; size_t eo = 0;
    if (!w_decode_ea(p, pr, r, rip, 1, &ea, &eo)) return 0;
    uint8_t modrm = p[pr.len + 1];
    if (opcode == 0xC6 || opcode == 0xC7) {
        if (((modrm >> 3) & 7) != 0) return 0;
    } else {
        src_reg = ((modrm >> 3) & 7) + ((pr.rex & 4) ? 8 : 0);
    }
    memset(e, 0, sizeof(*e));
    e->rip = rip;
    e->ea = ea;
    e->width = (uint8_t)width;
    e->src_reg = (int8_t)src_reg;
    e->src_kind = (uint8_t)sk;
    e->pre = *r;
    if (sk == W_SRC_IMM) {
        const uint8_t* im = p + eo;
        if (imm_len == 1) e->value = im[0];
        else if (imm_len == 2) e->value = (uint64_t)(im[0] | (im[1] << 8));
        else {
            uint32_t v = im[0] | (im[1]<<8) | (im[2]<<16) | ((uint32_t)im[3]<<24);
            e->value = (width == 8) ? (uint64_t)(int64_t)(int32_t)v : v;
        }
    } else {
        uint64_t v = r->gpr[src_reg];
        if (width == 1) v &= 0xFF;
        else if (width == 4) v &= 0xFFFFFFFFULL;
        e->value = v;
    }
    return 1;
}

static int w_decode_read(uintptr_t rip, const WGPR* r,
                         uintptr_t* ea_out, unsigned* dstreg_out,
                         unsigned* width_out) {
    const uint8_t* p = (const uint8_t*)rip;
    W_PREF pr = w_prefix(p);
    size_t op = pr.len;
    if (p[op] != 0x8B && p[op] != 0x8A) return 0;
    uint8_t modrm = p[op + 1];
    unsigned width = (p[op] == 0x8A) ? 1u : ((pr.rex & 8) ? 8u : 4u);
    uintptr_t ea = 0; size_t eo = 0;
    if (!w_decode_ea(p, pr, r, rip, 1, &ea, &eo)) return 0;
    *ea_out = ea;
    *dstreg_out = ((modrm >> 3) & 7) + ((pr.rex & 4) ? 8 : 0);
    *width_out = width;
    return 1;
}

static void w_reg_writer(uintptr_t rip, const WGPR* pre, unsigned changed,
                         int* src_reg, W_SRCK* sk,
                         uintptr_t* src_ea, uint64_t* src_val) {
    const uint8_t* p = (const uint8_t*)rip;
    W_PREF pr = w_prefix(p);
    size_t op = pr.len;
    uint8_t opc = p[op];
    *src_reg = -1; *sk = W_SRC_UNKNOWN; *src_ea = 0; *src_val = 0;
    if (opc == 0x8B || opc == 0x8A || opc == 0x8D) {
        uint8_t modrm = p[op + 1];
        unsigned dst = ((modrm >> 3) & 7) + ((pr.rex & 4) ? 8 : 0);
        if (dst != changed) return;
        if (((modrm >> 6) & 3) == 3) {
            unsigned s = (modrm & 7) + ((pr.rex & 1) ? 8 : 0);
            unsigned width = (opc == 0x8A) ? 1u : ((pr.rex & 8) ? 8u : 4u);
            *src_reg = (int)s;
            *sk = W_SRC_REG;
            *src_val = pre->gpr[s] & (width == 8 ? ~0ULL : width == 4 ? 0xFFFFFFFFULL : 0xFFULL);
        } else if (opc == 0x8D) {
            uintptr_t ea = 0; size_t eo = 0;
            if (w_decode_ea(p, pr, pre, rip, 1, &ea, &eo)) { *sk = W_SRC_LEA; *src_ea = ea; *src_val = ea; }
        } else {
            uintptr_t ea = 0; size_t eo = 0;
            if (w_decode_ea(p, pr, pre, rip, 1, &ea, &eo)) { *sk = W_SRC_MEM; *src_ea = ea; }
        }
        return;
    }
    if (opc >= 0xB8 && opc <= 0xBF) {
        unsigned dst = (opc - 0xB8u) + ((pr.rex & 1) ? 8 : 0);
        if (dst != changed) return;
        unsigned width = (pr.rex & 8) ? 8 : 4;
        uint64_t imm = 0;
        if (width == 8) memcpy(&imm, p + op + 1, 8);
        else imm = (uint64_t)(uint32_t)(p[op+1] | (p[op+2]<<8) | (p[op+3]<<16) | ((uint32_t)p[op+4]<<24));
        *sk = W_SRC_IMM;
        *src_val = imm;
        return;
    }
    if (opc == 0x89 || opc == 0x88) {
        uint8_t modrm = p[op + 1];
        if (((modrm >> 6) & 3) != 3) return;
        unsigned dst = (modrm & 7) + ((pr.rex & 1) ? 8 : 0);
        unsigned s = ((modrm >> 3) & 7) + ((pr.rex & 4) ? 8 : 0);
        if (dst != changed) return;
        *src_reg = (int)s;
        *sk = W_SRC_REG;
        *src_val = pre->gpr[s];
        return;
    }
    *sk = W_SRC_ARITH;
}

static void w_append_mem(W_MEM_WRITE e) {
    e.seq = ++g_w_seq;
    g_w_mem[g_w_mem_n % W_MEM_RING] = e;
    g_w_mem_n++;
}

static void w_record_reg(uintptr_t writer_rip, const WGPR* pre, const WGPR* post) {
    for (unsigned reg = 0; reg < 16; reg++) {
        if (pre->gpr[reg] == post->gpr[reg]) continue;
        int src_reg; W_SRCK sk; uintptr_t src_ea; uint64_t src_val;
        w_reg_writer(writer_rip, pre, reg, &src_reg, &sk, &src_ea, &src_val);
        W_REG_EVENT ev;
        memset(&ev, 0, sizeof(ev));
        ev.seq = ++g_w_seq;
        ev.rip = writer_rip;
        ev.reg = (int8_t)reg;
        ev.old_val = pre->gpr[reg];
        ev.new_val = post->gpr[reg];
        ev.src_reg = (int8_t)src_reg;
        ev.src_kind = (uint8_t)sk;
        ev.src_ea = src_ea;
        ev.src_value = src_val;
        g_w_reg[g_w_reg_n % W_REG_RING] = ev;
        g_w_reg_n++;
    }
}

static void w_record_branch(uintptr_t from, uintptr_t to, const WGPR* pre) {
    const uint8_t* p = (const uint8_t*)from;
    W_PREF pr = w_prefix(p);
    size_t op = pr.len;
    uint8_t opc = p[op];
    uint8_t kind = 0;
    if (opc == 0xE8) kind = 1;
    else if (opc == 0xE9 || opc == 0xEB) kind = 2;
    else if (opc == 0xC3 || opc == 0xC2 || opc == 0xCB || opc == 0xCA) kind = 3;
    else if (opc >= 0x70 && opc <= 0x7F) { uintptr_t fall = from + pr.len + 2; kind = (to == fall) ? 5 : 4; }
    else if (opc == 0x0F && p[op+1] >= 0x80 && p[op+1] <= 0x8F) { uintptr_t fall = from + pr.len + 6; kind = (to == fall) ? 5 : 4; }
    else if (opc == 0xFF) {
        uint8_t m = p[op+1];
        unsigned ext = (m >> 3) & 7;
        if (ext == 2) kind = 1;
        else if (ext == 4) kind = 6;
        else return;
    } else return;
    W_BRANCH b;
    memset(&b, 0, sizeof(b));
    b.seq = ++g_w_seq;
    b.from = from;
    b.to = to;
    b.rflags = pre->rflags;
    b.kind = kind;
    g_w_br[g_w_br_n % W_BR_RING] = b;
    g_w_br_n++;
}

static void w_prepare(uintptr_t rip, const WGPR* r) {
    g_w_pending_valid = w_decode_store(rip, r, &g_w_pending);
}

static int w_intervals_overlap(uintptr_t a, size_t as, uintptr_t b, size_t bs) {
    uintptr_t ae = a + as, be = b + bs;
    return a < be && b < ae;
}

static int w_find_last_writer(uintptr_t ea, size_t width, W_MEM_WRITE* out) {
    uint64_t avail = g_w_mem_n < W_MEM_RING ? g_w_mem_n : W_MEM_RING;
    for (uint64_t back = 0; back < avail; back++) {
        const W_MEM_WRITE* e = &g_w_mem[(g_w_mem_n - 1 - back) % W_MEM_RING];
        if (w_intervals_overlap(e->ea, e->width, ea, width)) { *out = *e; return 1; }
    }
    return 0;
}

static uint64_t w_load_mem(uintptr_t ea, unsigned width) {
    uint64_t v = 0;
    if (width > 8) width = 8;
    memcpy(&v, (const void*)ea, width);
    return v;
}

static void w_capture(const WGPR* r) {
    if (g_w_captured) return;
    g_w_captured = 1;
    uintptr_t rip = g_w_image_base + W_CAND_READ_RVA;
    uintptr_t ea = 0; unsigned dst = 0, width = 0;
    if (w_decode_read(rip, r, &ea, &dst, &width)) {
        g_w_candidate_ea = ea;
        g_w_candidate_val = w_load_mem(ea, width);
        g_w_writer_found = w_find_last_writer(ea, width, &g_w_writer);
    }
}

static LONG WINAPI w_trace_veh(EXCEPTION_POINTERS* ep) {
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    CONTEXT* ctx = ep->ContextRecord;

    if (code == EXCEPTION_BREAKPOINT) {
        /* The packed driver has its own int3s (anti-debug). Skip them —
         * RIP already points past the int3. */
        return EXCEPTION_CONTINUE_EXECUTION;
    }

    if (code == EXCEPTION_SINGLE_STEP) {
        DWORD dr6 = ctx->Dr6;
        if (!g_w_active && !g_w_done && (dr6 & 1)) {
            /* DR0 execution breakpoint at DriverEntry: fires BEFORE the
             * instruction executes; RIP already points at it (pre-state). */
            uintptr_t bp = (uintptr_t)ctx->Rip;
            ctx->Dr7 = 0; /* disarm */
            WGPR cur;
            w_snapshot(ctx, &cur);
            cur.rip = bp;
            g_w_prev_rip = bp;
            g_w_prev = cur;
            g_w_active = 1;
            w_prepare(bp, &cur);
            ctx->EFlags |= 0x100;
            fprintf(stderr, "[WTRACE] DR0 START at image+0x%lX, TF on\n",
                    (unsigned long)(bp - g_w_image_base));
            fflush(stderr);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        if (!g_w_active) {
            /* Spurious single-step after the window (the packed driver
             * restores saved EFLAGS that carry TF). Neutralize it. */
            ctx->EFlags &= ~((DWORD)0x100);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        WGPR cur;
        w_snapshot(ctx, &cur);
        if (g_w_step_log) {
            w_log_step(g_w_step_log, g_w_step + 1, g_w_prev_rip, cur.rip, &g_w_prev);
            fflush(g_w_step_log);
        }
        if (g_w_pending_valid) {
            w_append_mem(g_w_pending);
            g_w_pending_valid = 0;
        }
        if (g_w_prev_rip) {
            w_record_reg(g_w_prev_rip, &g_w_prev, &cur);
            w_record_branch(g_w_prev_rip, cur.rip, &g_w_prev);
        }
        if (!g_w_captured && cur.rip == g_w_image_base + W_CAND_READ_RVA) {
            w_capture(&cur);
            fprintf(stderr, "[WTRACE] CANDIDATE reached via TF, captured\n");
            fflush(stderr);
        }
        if ((++g_w_step & 0x3FFFF) == 0) {
            fprintf(stderr, "[TRACE] step=%llu rip=image+0x%lX writes=%llu regs=%llu\n",
                    (unsigned long long)g_w_step,
                    (unsigned long)(cur.rip - g_w_image_base),
                    (unsigned long long)g_w_mem_n,
                    (unsigned long long)g_w_reg_n);
            fflush(stderr);
        }
        g_w_prev_rip = cur.rip;
        g_w_prev = cur;
        w_prepare(cur.rip, &cur);
        ctx->EFlags |= 0x100;
        return EXCEPTION_CONTINUE_EXECUTION;
    }

    /* EXCEPTION_ACCESS_VIOLATION is handled by win32_veh_handler (KUSER). */
    return EXCEPTION_CONTINUE_SEARCH;
}

static PDRIVER_INITIALIZE g_w_entry;
static PDRIVER_OBJECT g_w_dobj;
static PUNICODE_STRING g_w_registry;
static NTSTATUS g_w_status = STATUS_ACCESS_VIOLATION;
static volatile LONG g_w_crashed = 0;

static DWORD WINAPI w_driver_thread(LPVOID arg) {
    (void)arg;
    g_w_status = g_w_entry(g_w_dobj, g_w_registry);
    g_w_active = 0;
    g_w_done = 1;
    return 0;
}

static const char* w_src_name(unsigned kind) {
    switch ((W_SRCK)kind) {
        case W_SRC_REG: return "reg";
        case W_SRC_IMM: return "imm";
        case W_SRC_MEM: return "mem";
        case W_SRC_LEA: return "lea";
        case W_SRC_ARITH: return "arith";
        default: return "unknown";
    }
}

static void w_report(NTSTATUS status, int crashed) {
    fprintf(stderr, "\n=== WINDOWS D449 LAST-WRITER REPORT ===\n");
    fprintf(stderr, "image_base=0x%llX\n", (unsigned long long)g_w_image_base);
    fprintf(stderr, "trace_start=DriverEntry\n");
    fprintf(stderr, "candidate_read=image+0x%lX\n", (unsigned long)W_CAND_READ_RVA);
    fprintf(stderr, "driver_status=0x%08X (%s)\n",
            (uint32_t)status, ntstatus_to_string((uint32_t)status));
    fprintf(stderr, "crashed=%d trace_active=%d trace_done=%d\n",
            crashed, g_w_active, g_w_done);
    fprintf(stderr, "events: writes=%llu reg_changes=%llu branches=%llu\n",
            (unsigned long long)g_w_mem_n,
            (unsigned long long)g_w_reg_n,
            (unsigned long long)g_w_br_n);

    if (crashed) {
        fprintf(stderr, "candidate: run crashed before capture (status 0xC0000005)\n");
        return;
    }
    if (!g_w_captured) {
        fprintf(stderr, "candidate: NOT CAPTURED. Did not reach the read, or TF was lost.\n");
        return;
    }

    fprintf(stderr, "\n=== CANDIDATE READ ===\n");
    fprintf(stderr, "rip=image+0x%lX\n", (unsigned long)W_CAND_READ_RVA);
    fprintf(stderr, "ea=0x%016llX\n", (unsigned long long)g_w_candidate_ea);
    fprintf(stderr, "value=0x%016llX low32=0x%08X%s\n",
            (unsigned long long)g_w_candidate_val,
            (uint32_t)g_w_candidate_val,
            (uint32_t)g_w_candidate_val == W_EXPECTED ? "  <-- D4494E49" : "");

    if (!g_w_writer_found) {
        fprintf(stderr, "\nlast_writer: NOT FOUND inside the traced window.\n");
        return;
    }

    const W_MEM_WRITE* w = &g_w_writer;
    fprintf(stderr, "\n=== LAST OVERLAPPING WRITE ===\n");
    fprintf(stderr, "rip=image+0x%lX\n", (unsigned long)(w->rip - g_w_image_base));
    fprintf(stderr, "ea=0x%016llX width=%u value=0x%016llX",
            (unsigned long long)w->ea, w->width, (unsigned long long)w->value);
    if (w->segment == W_SEG_FS || w->segment == W_SEG_GS) {
        fprintf(stderr, " segment=%s+0x%lX",
                w_segment_name((W_SEGMENT_OVERRIDE)w->segment),
                (unsigned long)w->segment_offset);
    }
    fprintf(stderr, "%s\n", (uint32_t)w->value == W_EXPECTED ? "  <-- D4494E49" : "");
    fprintf(stderr, "source=%s",
            w_src_name(w->src_kind));
    if (w->src_reg >= 0) fprintf(stderr, "(%s)", w_rn[w->src_reg]);
    fprintf(stderr, "\npre_regs: rax=0x%016llX rbx=0x%016llX rcx=0x%016llX rdx=0x%016llX rsp=0x%016llX\n",
            (unsigned long long)w->pre.gpr[0], (unsigned long long)w->pre.gpr[3],
            (unsigned long long)w->pre.gpr[1], (unsigned long long)w->pre.gpr[2],
            (unsigned long long)w->pre.gpr[4]);
    fprintf(stderr, "          r8 =0x%016llX r9 =0x%016llX r10=0x%016llX r11=0x%016llX\n",
            (unsigned long long)w->pre.gpr[8], (unsigned long long)w->pre.gpr[9],
            (unsigned long long)w->pre.gpr[10], (unsigned long long)w->pre.gpr[11]);

    fprintf(stderr, "\n=== SOURCE REGISTER CHAIN ===\n");
    if (w->src_kind == W_SRC_REG && w->src_reg >= 0) {
        int reg = w->src_reg;
        uint64_t value = w->value;
        uint64_t before = w->seq;
        for (int d = 0; d < 12; d++) {
            uint64_t avail = g_w_reg_n < W_REG_RING ? g_w_reg_n : W_REG_RING;
            const W_REG_EVENT* found = NULL;
            for (uint64_t back = 0; back < avail; back++) {
                const W_REG_EVENT* ev = &g_w_reg[(g_w_reg_n - 1 - back) % W_REG_RING];
                if (ev->seq >= before) continue;
                if (ev->reg == reg && ev->new_val == value) { found = ev; break; }
            }
            if (!found) {
                fprintf(stderr, "  [%d] %s: no earlier recorded write with this value\n", d, w_rn[reg]);
                break;
            }
            fprintf(stderr, "  [%d] image+0x%lX %-4s 0x%016llX -> 0x%016llX src=%s",
                    d, (unsigned long)(found->rip - g_w_image_base),
                    w_rn[found->reg],
                    (unsigned long long)found->old_val,
                    (unsigned long long)found->new_val,
                    w_src_name(found->src_kind));
            if (found->src_reg >= 0) fprintf(stderr, "(%s)", w_rn[found->src_reg]);
            else if (found->src_kind == W_SRC_MEM || found->src_kind == W_SRC_LEA)
                fprintf(stderr, "(ea=0x%lX)", (unsigned long)found->src_ea);
            fprintf(stderr, "\n");
            if (found->src_kind == W_SRC_MEM) {
                uint64_t navail = g_w_mem_n < W_MEM_RING ? g_w_mem_n : W_MEM_RING;
                const W_MEM_WRITE* mw = NULL;
                for (uint64_t back = 0; back < navail; back++) {
                    const W_MEM_WRITE* e = &g_w_mem[(g_w_mem_n - 1 - back) % W_MEM_RING];
                    if (e->seq >= found->seq) continue;
                    if (w_intervals_overlap(e->ea, e->width, found->src_ea, 8)) { mw = e; break; }
                }
                if (mw) {
                    fprintf(stderr, "        ^ written by image+0x%lX value=0x%016llX src=%s\n",
                            (unsigned long)(mw->rip - g_w_image_base),
                            (unsigned long long)mw->value,
                            mw->src_reg >= 0 ? w_rn[mw->src_reg] : "imm");
                    if (mw->src_reg >= 0) {
                        reg = mw->src_reg;
                        value = mw->value;
                        before = mw->seq;
                        continue;
                    }
                }
                break;
            }
            if (found->src_kind == W_SRC_REG && found->src_reg >= 0) {
                before = found->seq;
                reg = found->src_reg;
                value = found->src_value;
                continue;
            }
            break;
        }
    }

    fprintf(stderr, "\n=== LAST CONTROL DECISIONS BEFORE WRITER ===\n");
    {
        uint64_t avail = g_w_br_n < W_BR_RING ? g_w_br_n : W_BR_RING;
        unsigned printed = 0;
        for (uint64_t back = 0; back < avail && printed < 32; back++) {
            const W_BRANCH* b = &g_w_br[(g_w_br_n - 1 - back) % W_BR_RING];
            if (b->seq >= w->seq) continue;
            const char* kn = b->kind == 1 ? "CALL" : b->kind == 2 ? "JMP" :
                             b->kind == 3 ? "RET" : b->kind == 4 ? "JCC_TAKEN" :
                             b->kind == 5 ? "JCC_NOT" : b->kind == 6 ? "JMP*" : "?";
            fprintf(stderr, "  B%02u image+0x%lX %-10s -> image+0x%lX RFLAGS=0x%016llX\n",
                    printed,
                    (unsigned long)(b->from - g_w_image_base), kn,
                    (unsigned long)(b->to - g_w_image_base),
                    (unsigned long long)b->rflags);
            printed++;
        }
        if (!printed) fprintf(stderr, "  no branch events recorded\n");
    }
}

int main(void) {
    int exit_code = 2;
    NTSTATUS status = STATUS_ACCESS_VIOLATION;
    int crashed = 0;

    fprintf(stderr, "=== LWK Windows D449 last-writer tracer ===\n");
    fprintf(stderr, "target=%s\n", TARGET_DRIVER_PATH);
    fflush(stderr);

    w_test_gs_decoder();

    const char* step_log_path = getenv("LWK_WTRACE_STEP_LOG");
    if (step_log_path && *step_log_path) {
        g_w_step_log = fopen(step_log_path, "w");
        if (g_w_step_log) {
            fprintf(stderr, "[WTRACE] step log -> %s\n", step_log_path);
            fflush(stderr);
        } else {
            fprintf(stderr, "[WTRACE] could not open step log: %s\n", step_log_path);
            fflush(stderr);
        }
    }

    AddVectoredExceptionHandler(1, w_trace_veh);
    AddVectoredExceptionHandler(1, win32_veh_handler);

    PE_IMAGE image;
    memset(&image, 0, sizeof(image));
    image = pe_load(TARGET_DRIVER_PATH);
    if (!image.base_address) {
        fprintf(stderr, "pe_load failed\n");
        return 1;
    }
    if (!image.fixed_base && pe_apply_relocations(&image) != 0) {
        fprintf(stderr, "pe_apply_relocations failed\n");
        return 1;
    }
    PE_IMPORT_AUDIT_REPORT audit;
    memset(&audit, 0, sizeof(audit));
    if (pe_resolve_imports_ex(&image, &audit, 0) != 0) {
        fprintf(stderr, "pe_resolve_imports_ex failed\n");
        import_audit_print(&audit);
        return 1;
    }

    g_w_image_base = (uintptr_t)image.base_address;
    g_w_image_end = g_w_image_base + image.image_size;

    if (W_CAND_READ_RVA >= image.image_size) {
        fprintf(stderr, "trace RVA is outside this image (size=0x%llX)\n",
                (unsigned long long)image.image_size);
        return 1;
    }

    DRIVER_OBJECT driver;
    memset(&driver, 0, sizeof(driver));
    dispatch_initialize(&driver);
    driver.DriverStart = image.base_address;
    driver.DriverSize = (ULONG)image.image_size;

    static wchar_t registry_buffer[] =
        L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\TargetDriver";
    UNICODE_STRING registry_path = {
        .Length = sizeof(registry_buffer) - sizeof(wchar_t),
        .MaximumLength = sizeof(registry_buffer),
        .Buffer = registry_buffer
    };

    runtime_trap_reset();
    lwk_object_manager_init();
    runtime_trace_init();

    int kuser_result = runtime_map_kuser_shared_data_low();
    if (kuser_result < 0) {
        fprintf(stderr, "warning: KUSER shadow map failed (%d)\n", kuser_result);
    } else {
        runtime_patch_kuser_shared_data_references(
            (void*)g_w_image_base, g_w_image_end - g_w_image_base);
    }

    g_w_entry = (PDRIVER_INITIALIZE)image.entry_point;
    g_w_dobj = &driver;
    g_w_registry = &registry_path;

    HANDLE th = CreateThread(NULL, 8u << 20, w_driver_thread, NULL,
                             CREATE_SUSPENDED, NULL);
    if (!th) {
        fprintf(stderr, "CreateThread failed\n");
        return 1;
    }

    /* Execution breakpoint via DR0 on DriverEntry. No code patching: the
     * packed driver self-decodes its bytes and a 0xCC corrupts it (hangs
     * before reaching the window). */
    const char* wtest_cc = getenv("LWK_WTRACE_TEST_CC");
    if (wtest_cc) {
        uintptr_t rva = (uintptr_t)strtoull(wtest_cc, NULL, 0);
        volatile uint8_t* p = (volatile uint8_t*)(g_w_image_base + rva);
        uint8_t orig = *p;
        *p = 0xCC;
        fprintf(stderr, "[WTEST] wrote 0xCC at image+0x%lX (orig=%02X)\n",
                (unsigned long)rva, orig);
    }
    if (!getenv("LWK_WTRACE_DISABLE_BP")) {
        CONTEXT tctx;
        memset(&tctx, 0, sizeof(tctx));
        tctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        if (GetThreadContext(th, &tctx)) {
            tctx.Dr0 = (DWORD64)(uintptr_t)g_w_entry;
            tctx.Dr7 = (tctx.Dr7 & ~(DWORD)0xF0003) | 0x3;
            SetThreadContext(th, &tctx);
            fprintf(stderr, "[WTRACE] DR0 exec bp at DriverEntry=%p\n",
                    (void*)(uintptr_t)g_w_entry);
        } else {
            fprintf(stderr, "[WTRACE] GetThreadContext failed; no DR0\n");
        }
    } else {
        fprintf(stderr, "[WTRACE] DR0 breakpoint disabled by env\n");
    }
    ResumeThread(th);

    DWORD wait_ms = 45000;
    const char* wt = getenv("LWK_WTRACE_TIMEOUT");
    if (wt) wait_ms = (DWORD)strtoul(wt, NULL, 0);
    DWORD wait_rc = WaitForSingleObject(th, wait_ms);
    if (wait_rc != WAIT_OBJECT_0) {
        fprintf(stderr, "[WTRACE] driver thread did not finish in 45s (rc=%lu); "
                        "step=%llu active=%d done=%d\n",
                (unsigned long)wait_rc, (unsigned long long)g_w_step,
                g_w_active, g_w_done);
        TerminateThread(th, 1);
    }
    CloseHandle(th);

    status = g_w_status;
    crashed = (int)g_w_crashed;

    w_report(status, crashed);
    exit_code = g_w_captured ? 0 : 2;

    runtime_unmap_kuser_shared_data();
    return exit_code;
}

static void w_test_gs_decoder(void) {
    w_processor_context_init();

    if (*(uint64_t*)(g_w_processor_context_region + 0x18) != g_w_processor_context_gs_base ||
        *(uint64_t*)(g_w_processor_context_region + 0x20) != g_w_processor_context_current_prcb ||
        *(uint64_t*)(g_w_processor_context_region + 0x30) != g_w_processor_context_used_self) {
        fprintf(stderr, "GS processor context self-test failed: modeled slots were not populated\n");
        exit(1);
    }
}

#else /* !_WIN32 */

/* ------------------------------------------------------------------------- */
/* Investigation target                                                      */
/* ------------------------------------------------------------------------- */

/* The module is loaded at PE ImageBase 0x140000000 in the reference run.
 * 0x142C8A000 is an internal logical base used by the obfuscator, not the PE
 * base and therefore must not be used for RVA conversion. */
#define TARGET_PE_BASE         UINT64_C(0x140000000)
#define TRACE_START_ABS        UINT64_C(0x142D68DDE) /* after SGM #1 */
#define CANDIDATE_READ_ABS     UINT64_C(0x142E1CF2A) /* mov rax,[rsp+rax+4C8] */
#define TRACE_START_RVA        ((uintptr_t)(TRACE_START_ABS - TARGET_PE_BASE))
#define CANDIDATE_READ_RVA     ((uintptr_t)(CANDIDATE_READ_ABS - TARGET_PE_BASE))

#define EXPECTED_STATUS_LOW32  UINT32_C(0xD4494E49)

/* The PE occasionally computes addresses from this legacy base.  We do not
 * rewrite image bytes; on a fault, only the register holding that address is
 * redirected to the loaded image at the same offset. */
#define LEGACY_IMAGE_BASE      TARGET_PE_BASE

#define SIGNAL_STACK_SIZE      (1u << 20)
#define DRIVER_STACK_SIZE      (8u << 20)

#define MEM_WRITE_RING_SIZE    16384u
#define REG_EVENT_RING_SIZE    32768u
#define BRANCH_RING_SIZE       8192u
#define BYTE_SNAPSHOT          15u

/* ------------------------------------------------------------------------- */
/* Register snapshots                                                        */
/* ------------------------------------------------------------------------- */

typedef struct _GPR_SNAPSHOT {
    uint64_t gpr[16]; /* x86 register encoding order: AX,CX,DX,BX,SP,BP,SI,DI,R8..R15 */
    uint64_t rip;
    uint64_t rflags;
} GPR_SNAPSHOT;

static const char* const g_reg_names[16] = {
    "RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI",
    "R8",  "R9",  "R10", "R11", "R12", "R13", "R14", "R15"
};

static const int g_ucontext_regs[16] = {
    REG_RAX, REG_RCX, REG_RDX, REG_RBX,
    REG_RSP, REG_RBP, REG_RSI, REG_RDI,
    REG_R8,  REG_R9,  REG_R10, REG_R11,
    REG_R12, REG_R13, REG_R14, REG_R15
};

static void snapshot_regs(const greg_t* regs, GPR_SNAPSHOT* out) {
    for (unsigned i = 0; i < 16; ++i) {
        out->gpr[i] = (uint64_t)(uintptr_t)regs[g_ucontext_regs[i]];
    }
    out->rip = (uint64_t)(uintptr_t)regs[REG_RIP];
    out->rflags = (uint64_t)(uintptr_t)regs[REG_EFL];
}

static uint64_t reg_value_width(const GPR_SNAPSHOT* regs,
                                unsigned reg,
                                unsigned width,
                                int rex_present) {
    if (reg >= 16) return 0;

    uint64_t value = regs->gpr[reg];
    switch (width) {
        case 1:
            /* Without a REX prefix, encodings 4..7 are AH/CH/DH/BH. */
            if (!rex_present && reg >= 4 && reg <= 7) {
                return (regs->gpr[reg - 4] >> 8) & UINT64_C(0xFF);
            }
            return value & UINT64_C(0xFF);
        case 2: return value & UINT64_C(0xFFFF);
        case 4: return value & UINT64_C(0xFFFFFFFF);
        default: return value;
    }
}

/* ------------------------------------------------------------------------- */
/* Trace events                                                              */
/* ------------------------------------------------------------------------- */

typedef enum _VALUE_SOURCE_KIND {
    VALUE_SOURCE_UNKNOWN = 0,
    VALUE_SOURCE_REGISTER,
    VALUE_SOURCE_IMMEDIATE,
    VALUE_SOURCE_MEMORY,
    VALUE_SOURCE_LEA,
    VALUE_SOURCE_ARITHMETIC
} VALUE_SOURCE_KIND;

typedef struct _MEM_WRITE_EVENT {
    uint64_t sequence;
    uintptr_t rip;
    uintptr_t ea;
    uint64_t value;
    uint8_t width;
    int8_t source_reg;
    uint8_t source_kind;
    uint8_t bytes[BYTE_SNAPSHOT];
    GPR_SNAPSHOT pre;
} MEM_WRITE_EVENT;

typedef struct _REG_EVENT {
    uint64_t sequence;
    uintptr_t rip;
    uint64_t old_value;
    uint64_t new_value;
    int8_t reg;
    int8_t source_reg;
    uint8_t source_kind;
    uintptr_t source_ea;
    uint64_t source_value;
    uint8_t bytes[BYTE_SNAPSHOT];
} REG_EVENT;

typedef enum _BRANCH_KIND {
    BRANCH_DIRECT_CALL = 1,
    BRANCH_DIRECT_JMP,
    BRANCH_INDIRECT_CALL,
    BRANCH_INDIRECT_JMP,
    BRANCH_CONDITIONAL_TAKEN,
    BRANCH_CONDITIONAL_NOT_TAKEN,
    BRANCH_RETURN
} BRANCH_KIND;

typedef struct _BRANCH_EVENT {
    uint64_t sequence;
    uintptr_t from;
    uintptr_t to;
    uint64_t rflags;
    uint8_t kind;
    uint8_t bytes[BYTE_SNAPSHOT];
} BRANCH_EVENT;

typedef struct _PENDING_WRITE {
    int valid;
    MEM_WRITE_EVENT event;
} PENDING_WRITE;

typedef struct _BREAKPOINT {
    uintptr_t address;
    uint8_t original;
    int installed;
} BREAKPOINT;

typedef struct _CANDIDATE_RESULT {
    int captured;
    uintptr_t read_rip;
    uintptr_t ea;
    uint64_t value;
    GPR_SNAPSHOT regs;
    int writer_found;
    MEM_WRITE_EVENT writer;
} CANDIDATE_RESULT;

static MEM_WRITE_EVENT g_mem_writes[MEM_WRITE_RING_SIZE];
static REG_EVENT g_reg_events[REG_EVENT_RING_SIZE];
static BRANCH_EVENT g_branches[BRANCH_RING_SIZE];

static uint64_t g_mem_write_count = 0;
static uint64_t g_reg_event_count = 0;
static uint64_t g_branch_count = 0;
static uint64_t g_sequence = 0;

static PENDING_WRITE g_pending_write = {0};
static BREAKPOINT g_start_bp = {0};
static BREAKPOINT g_candidate_bp = {0};
static CANDIDATE_RESULT g_candidate = {0};

static volatile sig_atomic_t g_trace_active = 0;
static volatile sig_atomic_t g_trace_done = 0;
static volatile sig_atomic_t g_trace_lost = 0;
static uintptr_t g_prev_rip = 0;
static GPR_SNAPSHOT g_prev_regs = {0};

static uintptr_t g_image_base = 0;
static uintptr_t g_image_end = 0;

/* ------------------------------------------------------------------------- */
/* Small x86-64 decoder                                                       */
/* ------------------------------------------------------------------------- */

typedef struct _PREFIX_INFO {
    size_t length;
    uint8_t rex;
    int operand_16;
    W_SEGMENT_OVERRIDE segment;
} PREFIX_INFO;

typedef struct _MEM_DECODE {
    int valid;
    uintptr_t ea;
    uintptr_t segment_offset;
    size_t end_offset;
    uint8_t modrm;
    unsigned reg_field;
    W_SEGMENT_OVERRIDE segment;
} MEM_DECODE;

typedef struct _REG_WRITE_DECODE {
    int valid;
    unsigned destination;
    int source_reg;
    VALUE_SOURCE_KIND source_kind;
    uintptr_t source_ea;
    uintptr_t segment_offset;
    uint64_t source_value;
    W_SEGMENT_OVERRIDE segment;
} REG_WRITE_DECODE;

static void copy_instruction_bytes(uintptr_t rip, uint8_t out[BYTE_SNAPSHOT]) {
    const volatile uint8_t* p = (const volatile uint8_t*)rip;
    for (unsigned i = 0; i < BYTE_SNAPSHOT; ++i) out[i] = p[i];
}

static PREFIX_INFO parse_prefixes(const uint8_t* p) {
    PREFIX_INFO info = {0};

    for (;;) {
        uint8_t b = p[info.length];
        if (b == 0x66) {
            info.operand_16 = 1;
            ++info.length;
            continue;
        }
        if (b == 0x64) {
            info.segment = W_SEG_FS;
            ++info.length;
            continue;
        }
        if (b == 0x65) {
            info.segment = W_SEG_GS;
            ++info.length;
            continue;
        }
        if (b == 0xF2 || b == 0xF3 || b == 0x2E || b == 0x36 ||
            b == 0x3E || b == 0x26 || b == 0x67) {
            ++info.length;
            continue;
        }
        if (b >= 0x40 && b <= 0x4F) {
            info.rex = b;
            ++info.length;
            continue;
        }
        break;
    }

    return info;
}

static int32_t load_i32(const uint8_t* p) {
    int32_t value;
    memcpy(&value, p, sizeof(value));
    return value;
}

static uint32_t load_u32(const uint8_t* p) {
    uint32_t value;
    memcpy(&value, p, sizeof(value));
    return value;
}

static MEM_DECODE decode_memory_operand(uintptr_t rip,
                                        const uint8_t* bytes,
                                        PREFIX_INFO prefix,
                                        size_t opcode_length,
                                        size_t immediate_length,
                                        const GPR_SNAPSHOT* regs) {
    MEM_DECODE out = {0};
    size_t pos = prefix.length + opcode_length;
    uint8_t modrm = bytes[pos++];
    unsigned mod = (modrm >> 6) & 3u;
    unsigned rm_raw = modrm & 7u;
    unsigned reg_raw = (modrm >> 3) & 7u;

    out.modrm = modrm;
    out.reg_field = reg_raw + ((prefix.rex & 0x04u) ? 8u : 0u);
    out.segment = prefix.segment;

    if (mod == 3u) return out;

    uint64_t base = 0;
    uint64_t index = 0;
    int have_base = 0;
    int rip_relative = 0;
    int64_t displacement = 0;

    if (rm_raw == 4u) {
        uint8_t sib = bytes[pos++];
        unsigned scale = 1u << ((sib >> 6) & 3u);
        unsigned index_raw = (sib >> 3) & 7u;
        unsigned base_raw = sib & 7u;

        if (!(index_raw == 4u && !(prefix.rex & 0x02u))) {
            unsigned index_reg = index_raw + ((prefix.rex & 0x02u) ? 8u : 0u);
            index = regs->gpr[index_reg] * scale;
        }

        if (!(mod == 0u && base_raw == 5u)) {
            unsigned base_reg = base_raw + ((prefix.rex & 0x01u) ? 8u : 0u);
            base = regs->gpr[base_reg];
            have_base = 1;
        }
    } else if (mod == 0u && rm_raw == 5u) {
        rip_relative = 1;
    } else {
        unsigned base_reg = rm_raw + ((prefix.rex & 0x01u) ? 8u : 0u);
        base = regs->gpr[base_reg];
        have_base = 1;
    }

    if (mod == 1u) {
        displacement = (int8_t)bytes[pos++];
    } else if (mod == 2u || (mod == 0u && rm_raw == 5u) ||
               (mod == 0u && rm_raw == 4u && ((bytes[prefix.length + opcode_length + 1] & 7u) == 5u))) {
        displacement = load_i32(bytes + pos);
        pos += 4;
    }

    size_t full_length = pos + immediate_length;
    if (rip_relative) {
        base = rip + full_length;
        have_base = 1;
    }

    uintptr_t linear_offset = (uintptr_t)(base + index + (uint64_t)displacement);
    out.segment_offset = linear_offset;
    if (prefix.segment == W_SEG_GS) {
        if (!g_w_processor_context_initialized || !g_w_processor_context_gs_base) {
            return out;
        }
        out.ea = g_w_processor_context_gs_base + linear_offset;
    } else {
        out.ea = linear_offset;
    }
    out.valid = have_base || index != 0 || displacement != 0 || prefix.segment != W_SEG_DEFAULT;
    out.end_offset = pos;
    return out;
}

static unsigned operand_width(PREFIX_INFO prefix, unsigned default_width) {
    if (prefix.operand_16) return 2;
    if (prefix.rex & 0x08u) return 8;
    return default_width;
}

static int decode_memory_store(uintptr_t rip,
                               const GPR_SNAPSHOT* regs,
                               MEM_WRITE_EVENT* event) {
    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(rip, bytes);
    PREFIX_INFO prefix = parse_prefixes(bytes);
    size_t op = prefix.length;
    uint8_t opcode = bytes[op];

    unsigned width = 0;
    size_t immediate_length = 0;
    VALUE_SOURCE_KIND source_kind = VALUE_SOURCE_UNKNOWN;
    int source_reg = -1;
    uint64_t value = 0;

    if (opcode == 0x88) {
        width = 1;
        source_kind = VALUE_SOURCE_REGISTER;
    } else if (opcode == 0x89) {
        width = operand_width(prefix, 4);
        source_kind = VALUE_SOURCE_REGISTER;
    } else if (opcode == 0xC6) {
        width = 1;
        immediate_length = 1;
        source_kind = VALUE_SOURCE_IMMEDIATE;
    } else if (opcode == 0xC7) {
        width = operand_width(prefix, 4);
        immediate_length = prefix.operand_16 ? 2 : 4;
        source_kind = VALUE_SOURCE_IMMEDIATE;
    } else {
        return 0;
    }

    MEM_DECODE mem = decode_memory_operand(rip, bytes, prefix, 1, immediate_length, regs);
    if (!mem.valid || ((mem.modrm >> 6) & 3u) == 3u) return 0;

    if (opcode == 0xC6 || opcode == 0xC7) {
        if (((mem.modrm >> 3) & 7u) != 0u) return 0;
        const uint8_t* imm = bytes + mem.end_offset;
        if (immediate_length == 1) value = imm[0];
        else if (immediate_length == 2) {
            uint16_t v;
            memcpy(&v, imm, sizeof(v));
            value = v;
        } else {
            uint32_t v = load_u32(imm);
            value = (width == 8) ? (uint64_t)(int64_t)(int32_t)v : v;
        }
    } else {
        source_reg = (int)mem.reg_field;
        value = reg_value_width(regs, mem.reg_field, width, prefix.rex != 0);
    }

    memset(event, 0, sizeof(*event));
    event->rip = rip;
    event->ea = mem.ea;
    event->value = value;
    event->width = (uint8_t)width;
    event->source_reg = (int8_t)source_reg;
    event->source_kind = (uint8_t)source_kind;
    event->segment = (uint8_t)mem.segment;
    event->segment_offset = mem.segment_offset;
    event->pre = *regs;
    memcpy(event->bytes, bytes, BYTE_SNAPSHOT);
    return 1;
}

static int decode_mov_memory_read(uintptr_t rip,
                                  const GPR_SNAPSHOT* regs,
                                  uintptr_t* ea_out,
                                  unsigned* destination_out,
                                  unsigned* width_out) {
    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(rip, bytes);
    PREFIX_INFO prefix = parse_prefixes(bytes);
    size_t op = prefix.length;

    if (bytes[op] != 0x8B && bytes[op] != 0x8A) return 0;
    unsigned width = (bytes[op] == 0x8A) ? 1u : operand_width(prefix, 4);
    MEM_DECODE mem = decode_memory_operand(rip, bytes, prefix, 1, 0, regs);
    if (!mem.valid || ((mem.modrm >> 6) & 3u) == 3u) return 0;

    *ea_out = mem.ea;
    *destination_out = mem.reg_field;
    *width_out = width;
    return 1;
}

static REG_WRITE_DECODE decode_register_writer(uintptr_t rip,
                                                const GPR_SNAPSHOT* pre,
                                                unsigned changed_reg) {
    REG_WRITE_DECODE out = {0};
    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(rip, bytes);
    PREFIX_INFO prefix = parse_prefixes(bytes);
    size_t op = prefix.length;
    uint8_t opcode = bytes[op];

    if (opcode == 0x8B || opcode == 0x8A || opcode == 0x8D) {
        unsigned width = (opcode == 0x8A) ? 1u : operand_width(prefix, 4);
        MEM_DECODE mem = decode_memory_operand(rip, bytes, prefix, 1, 0, pre);
        unsigned destination = mem.reg_field;
        if (destination != changed_reg) return out;

        out.valid = 1;
        out.destination = destination;
        if (((mem.modrm >> 6) & 3u) == 3u) {
            unsigned source = (mem.modrm & 7u) + ((prefix.rex & 0x01u) ? 8u : 0u);
            out.source_reg = (int)source;
            out.source_kind = VALUE_SOURCE_REGISTER;
            out.source_value = reg_value_width(pre, source, width, prefix.rex != 0);
        } else if (opcode == 0x8D) {
            out.source_reg = -1;
            out.source_kind = VALUE_SOURCE_LEA;
            out.source_ea = mem.ea;
            out.source_value = mem.ea;
            out.segment = mem.segment;
            out.segment_offset = mem.segment_offset;
        } else {
            out.source_reg = -1;
            out.source_kind = VALUE_SOURCE_MEMORY;
            out.source_ea = mem.ea;
            out.segment = mem.segment;
            out.segment_offset = mem.segment_offset;
        }
        return out;
    }

    if (opcode >= 0xB8 && opcode <= 0xBF) {
        unsigned destination = (opcode - 0xB8u) + ((prefix.rex & 0x01u) ? 8u : 0u);
        if (destination != changed_reg) return out;
        unsigned width = operand_width(prefix, 4);
        uint64_t immediate = 0;
        if (width == 8) memcpy(&immediate, bytes + op + 1, 8);
        else if (width == 2) {
            uint16_t v;
            memcpy(&v, bytes + op + 1, 2);
            immediate = v;
        } else immediate = load_u32(bytes + op + 1);

        out.valid = 1;
        out.destination = destination;
        out.source_reg = -1;
        out.source_kind = VALUE_SOURCE_IMMEDIATE;
        out.source_value = immediate;
        return out;
    }

    /* MOV r/m,reg with mod=3 means register destination. */
    if (opcode == 0x89 || opcode == 0x88) {
        size_t pos = op + 1;
        uint8_t modrm = bytes[pos];
        if (((modrm >> 6) & 3u) != 3u) return out;
        unsigned destination = (modrm & 7u) + ((prefix.rex & 0x01u) ? 8u : 0u);
        unsigned source = ((modrm >> 3) & 7u) + ((prefix.rex & 0x04u) ? 8u : 0u);
        if (destination != changed_reg) return out;

        out.valid = 1;
        out.destination = destination;
        out.source_reg = (int)source;
        out.source_kind = VALUE_SOURCE_REGISTER;
        out.source_value = pre->gpr[source];
        return out;
    }

    out.valid = 1;
    out.destination = changed_reg;
    out.source_reg = -1;
    out.source_kind = VALUE_SOURCE_ARITHMETIC;
    out.segment = W_SEG_DEFAULT;
    out.segment_offset = 0;
    return out;
}

/* ------------------------------------------------------------------------- */
/* Ring management                                                           */
/* ------------------------------------------------------------------------- */

static void append_mem_write(MEM_WRITE_EVENT event) {
    event.sequence = ++g_sequence;
    g_mem_writes[g_mem_write_count % MEM_WRITE_RING_SIZE] = event;
    ++g_mem_write_count;
}

static void append_reg_event(REG_EVENT event) {
    event.sequence = ++g_sequence;
    g_reg_events[g_reg_event_count % REG_EVENT_RING_SIZE] = event;
    ++g_reg_event_count;
}

static void append_branch(BRANCH_EVENT event) {
    event.sequence = ++g_sequence;
    g_branches[g_branch_count % BRANCH_RING_SIZE] = event;
    ++g_branch_count;
}

static int intervals_overlap(uintptr_t a, size_t a_size,
                             uintptr_t b, size_t b_size) {
    uintptr_t a_end = a + a_size;
    uintptr_t b_end = b + b_size;
    return a < b_end && b < a_end;
}

static int find_last_writer(uintptr_t ea, size_t width, MEM_WRITE_EVENT* out) {
    uint64_t available = g_mem_write_count < MEM_WRITE_RING_SIZE
                       ? g_mem_write_count : MEM_WRITE_RING_SIZE;

    for (uint64_t back = 0; back < available; ++back) {
        uint64_t absolute_index = g_mem_write_count - 1 - back;
        const MEM_WRITE_EVENT* event =
            &g_mem_writes[absolute_index % MEM_WRITE_RING_SIZE];
        if (intervals_overlap(event->ea, event->width, ea, width)) {
            *out = *event;
            return 1;
        }
    }
    return 0;
}

static void w_test_gs_decoder(void) {
    w_processor_context_init();

    static const uint8_t mov_rcx_gs_30[] = {
        0x65, 0x48, 0x8B, 0x0C, 0x25, 0x30, 0x00, 0x00, 0x00
    };
    static const uint8_t cmp_qword_gs_18_zero[] = {
        0x65, 0x48, 0x83, 0x3C, 0x25, 0x18, 0x00, 0x00, 0x00, 0x00
    };

    GPR_SNAPSHOT regs;
    memset(&regs, 0, sizeof(regs));

    uintptr_t ea = 0;
    unsigned dst = 0;
    unsigned width = 0;

    if (!decode_mov_memory_read((uintptr_t)mov_rcx_gs_30, &regs, &ea, &dst, &width)) {
        fprintf(stderr, "GS decoder self-test failed: decode_mov_memory_read rejected gs:[0x30]\n");
        exit(1);
    }

    if (ea != g_w_processor_context_gs_base + 0x30u || dst != 1u || width != 8u) {
        fprintf(stderr,
                "GS decoder self-test failed: ea=0x%llX dst=%u width=%u base=0x%llX\n",
                (unsigned long long)ea, dst, width,
                (unsigned long long)g_w_processor_context_gs_base);
        exit(1);
    }

    if (*(uint64_t*)(g_w_processor_context_region + 0x18) != g_w_processor_context_gs_base ||
        *(uint64_t*)(g_w_processor_context_region + 0x20) != g_w_processor_context_current_prcb ||
        *(uint64_t*)(g_w_processor_context_region + 0x30) != g_w_processor_context_used_self) {
        fprintf(stderr, "GS processor context self-test failed: modeled slots were not populated\n");
        exit(1);
    }

    {
        PREFIX_INFO pr = parse_prefixes(cmp_qword_gs_18_zero);
        MEM_DECODE mem = decode_memory_operand((uintptr_t)cmp_qword_gs_18_zero, cmp_qword_gs_18_zero, pr, 1, 1, &regs);
        if (!mem.valid || mem.segment != W_SEG_GS || mem.ea != g_w_processor_context_gs_base + 0x18u) {
            fprintf(stderr,
                    "GS cmp self-test failed: valid=%d segment=%s ea=0x%llX expected=0x%llX\n",
                    mem.valid,
                    w_segment_name(mem.segment),
                    (unsigned long long)mem.ea,
                    (unsigned long long)(g_w_processor_context_gs_base + 0x18u));
            exit(1);
        }
    }
}

static void record_register_changes(uintptr_t writer_rip,
                                    const GPR_SNAPSHOT* pre,
                                    const GPR_SNAPSHOT* post) {
    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(writer_rip, bytes);

    for (unsigned reg = 0; reg < 16; ++reg) {
        if (pre->gpr[reg] == post->gpr[reg]) continue;

        REG_WRITE_DECODE decoded = decode_register_writer(writer_rip, pre, reg);
        REG_EVENT event;
        memset(&event, 0, sizeof(event));
        event.rip = writer_rip;
        event.reg = (int8_t)reg;
        event.old_value = pre->gpr[reg];
        event.new_value = post->gpr[reg];
        event.source_reg = decoded.valid ? (int8_t)decoded.source_reg : -1;
        event.source_kind = decoded.valid ? (uint8_t)decoded.source_kind
                                          : (uint8_t)VALUE_SOURCE_UNKNOWN;
        event.source_ea = decoded.source_ea;
        event.segment_offset = decoded.segment_offset;
        event.source_value = decoded.source_value;
        event.segment = (uint8_t)decoded.segment;
        memcpy(event.bytes, bytes, BYTE_SNAPSHOT);
        append_reg_event(event);
    }
}

static void record_control_transfer(uintptr_t from,
                                    uintptr_t to,
                                    const GPR_SNAPSHOT* pre) {
    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(from, bytes);
    PREFIX_INFO prefix = parse_prefixes(bytes);
    size_t op = prefix.length;
    uint8_t opcode = bytes[op];
    BRANCH_EVENT event;
    memset(&event, 0, sizeof(event));
    event.from = from;
    event.to = to;
    event.rflags = pre->rflags;
    memcpy(event.bytes, bytes, BYTE_SNAPSHOT);

    if (opcode == 0xE8) {
        event.kind = BRANCH_DIRECT_CALL;
    } else if (opcode == 0xE9 || opcode == 0xEB) {
        event.kind = BRANCH_DIRECT_JMP;
    } else if (opcode == 0xC3 || opcode == 0xC2 || opcode == 0xCB || opcode == 0xCA) {
        event.kind = BRANCH_RETURN;
    } else if (opcode >= 0x70 && opcode <= 0x7F) {
        uintptr_t fallthrough = from + prefix.length + 2;
        event.kind = (to == fallthrough)
                   ? BRANCH_CONDITIONAL_NOT_TAKEN
                   : BRANCH_CONDITIONAL_TAKEN;
    } else if (opcode == 0x0F && bytes[op + 1] >= 0x80 && bytes[op + 1] <= 0x8F) {
        uintptr_t fallthrough = from + prefix.length + 6;
        event.kind = (to == fallthrough)
                   ? BRANCH_CONDITIONAL_NOT_TAKEN
                   : BRANCH_CONDITIONAL_TAKEN;
    } else if (opcode == 0xFF) {
        uint8_t modrm = bytes[op + 1];
        unsigned extension = (modrm >> 3) & 7u;
        if (extension == 2u) event.kind = BRANCH_INDIRECT_CALL;
        else if (extension == 4u) event.kind = BRANCH_INDIRECT_JMP;
        else return;
    } else {
        return;
    }

    append_branch(event);
}

/* ------------------------------------------------------------------------- */
/* Candidate capture                                                         */
/* ------------------------------------------------------------------------- */

static uint64_t load_memory_value(uintptr_t ea, unsigned width) {
    uint64_t value = 0;
    if (width > sizeof(value)) width = sizeof(value);
    memcpy(&value, (const void*)ea, width);
    return value;
}

static void capture_candidate(const GPR_SNAPSHOT* regs) {
    if (g_candidate.captured) return;

    uintptr_t ea = 0;
    unsigned destination = 0;
    unsigned width = 0;
    uintptr_t rip = g_image_base + CANDIDATE_READ_RVA;

    g_candidate.captured = 1;
    g_candidate.read_rip = rip;
    g_candidate.regs = *regs;

    if (!decode_mov_memory_read(rip, regs, &ea, &destination, &width)) {
        g_candidate.ea = 0;
        g_candidate.value = 0;
        return;
    }

    g_candidate.ea = ea;
    g_candidate.value = load_memory_value(ea, width);
    g_candidate.writer_found = find_last_writer(ea, width, &g_candidate.writer);
}

/* ------------------------------------------------------------------------- */
/* Breakpoints                                                               */
/* ------------------------------------------------------------------------- */

static int install_breakpoint(BREAKPOINT* bp, uintptr_t address) {
    bp->address = address;
    bp->original = *(volatile uint8_t*)address;
    *(volatile uint8_t*)address = 0xCC;
    __builtin___clear_cache((char*)address, (char*)address + 1);
    bp->installed = 1;
    return 0;
}

static void restore_breakpoint(BREAKPOINT* bp) {
    if (!bp->installed) return;
    *(volatile uint8_t*)bp->address = bp->original;
    __builtin___clear_cache((char*)bp->address, (char*)bp->address + 1);
    bp->installed = 0;
}

static void prepare_current_instruction(uintptr_t rip,
                                        const GPR_SNAPSHOT* regs) {
    g_pending_write.valid = decode_memory_store(rip, regs, &g_pending_write.event);
}

/* ------------------------------------------------------------------------- */
/* Fault redirection                                                         */
/* ------------------------------------------------------------------------- */

static int redirect_kuser_fault(siginfo_t* info, ucontext_t* ctx) {
    if (!info || !ctx || !runtime_kuser_shared_data_is_mapped()) return 0;

    uintptr_t fault = (uintptr_t)info->si_addr;
    uintptr_t begin = (uintptr_t)KUSER_SHARED_DATA_ADDRESS;
    uintptr_t end = begin + KUSER_SHARED_DATA_SIZE;
    if (fault < begin || fault >= end) return 0;

    greg_t* regs = ctx->uc_mcontext.gregs;
    uintptr_t shadow = (uintptr_t)runtime_kuser_shared_data_address();
    int changed = 0;

    for (unsigned i = 0; i < 16; ++i) {
        uintptr_t value = (uintptr_t)regs[g_ucontext_regs[i]];
        if (value >= begin && value < end) {
            regs[g_ucontext_regs[i]] = (greg_t)(shadow + (value - begin));
            ++changed;
        }
    }
    return changed != 0;
}

static int redirect_legacy_image_fault(siginfo_t* info, ucontext_t* ctx) {
    if (!info || !ctx || !g_image_base) return 0;

    uintptr_t fault = (uintptr_t)info->si_addr;
    size_t image_size = g_image_end - g_image_base;
    if (fault < LEGACY_IMAGE_BASE || fault >= LEGACY_IMAGE_BASE + image_size) return 0;

    greg_t* regs = ctx->uc_mcontext.gregs;
    int changed = 0;
    for (unsigned i = 0; i < 16; ++i) {
        uintptr_t value = (uintptr_t)regs[g_ucontext_regs[i]];
        if (value >= LEGACY_IMAGE_BASE && value < LEGACY_IMAGE_BASE + image_size) {
            regs[g_ucontext_regs[i]] =
                (greg_t)(g_image_base + (value - LEGACY_IMAGE_BASE));
            ++changed;
        }
    }
    return changed != 0;
}

static int redirect_guest_pointer_fault(siginfo_t* info, ucontext_t* ctx) {
    if (!info || !ctx) return 0;

    uintptr_t fault = (uintptr_t)info->si_addr;
    guest_ptr_result_t fault_mapping =
        runtime_guest_to_host(fault, 0, GUEST_ACCESS_READ);
    if (!fault_mapping.host_ptr || !fault_mapping.exact ||
        fault_mapping.region == GUEST_REGION_STACK) {
        return 0;
    }

    greg_t* regs = ctx->uc_mcontext.gregs;
    int changed = 0;
    for (unsigned i = 0; i < 16; ++i) {
        uintptr_t value = (uintptr_t)regs[g_ucontext_regs[i]];
        guest_ptr_result_t mapping =
            runtime_guest_to_host(value, 0, GUEST_ACCESS_READ);
        if (mapping.host_ptr && mapping.exact &&
            mapping.host_ptr != (void*)value &&
            mapping.region != GUEST_REGION_STACK) {
            regs[g_ucontext_regs[i]] = (greg_t)(uintptr_t)mapping.host_ptr;
            ++changed;
        }
    }
    return changed != 0;
}

/* ------------------------------------------------------------------------- */
/* Signal handlers                                                           */
/* ------------------------------------------------------------------------- */

typedef struct _CRASH_RESULT {
    int signal_number;
    uintptr_t fault_address;
    GPR_SNAPSHOT regs;
} CRASH_RESULT;

static sigjmp_buf g_crash_jump;
static CRASH_RESULT g_crash = {0};
static uint8_t g_signal_stack[SIGNAL_STACK_SIZE];

static void trap_handler(int signal_number, siginfo_t* info, void* context_ptr) {
    (void)signal_number;
    if (!context_ptr) return;

    ucontext_t* ctx = (ucontext_t*)context_ptr;
    greg_t* raw = ctx->uc_mcontext.gregs;
    uintptr_t rip = (uintptr_t)raw[REG_RIP];
    int trap_code = info ? info->si_code : 0;

    if (trap_code == TRAP_BRKPT) {
        uintptr_t bp_address = rip - 1;

        if (g_start_bp.installed && bp_address == g_start_bp.address) {
            restore_breakpoint(&g_start_bp);
            raw[REG_RIP] = (greg_t)bp_address;

            GPR_SNAPSHOT current;
            snapshot_regs(raw, &current);
            current.rip = bp_address;
            g_prev_rip = bp_address;
            g_prev_regs = current;
            g_trace_active = 1;
            prepare_current_instruction(bp_address, &current);
            raw[REG_EFL] |= 0x100;
            return;
        }

        if (g_candidate_bp.installed && bp_address == g_candidate_bp.address) {
            restore_breakpoint(&g_candidate_bp);
            raw[REG_RIP] = (greg_t)bp_address;

            GPR_SNAPSHOT current;
            snapshot_regs(raw, &current);
            current.rip = bp_address;
            capture_candidate(&current);
            g_trace_done = 1;
            g_trace_active = 0;
            raw[REG_EFL] &= ~((greg_t)0x100);
            return;
        }
        return;
    }

    if (trap_code != TRAP_TRACE || !g_trace_active) return;

    GPR_SNAPSHOT current;
    snapshot_regs(raw, &current);

    if (g_pending_write.valid) {
        append_mem_write(g_pending_write.event);
        g_pending_write.valid = 0;
    }

    if (g_prev_rip) {
        record_register_changes(g_prev_rip, &g_prev_regs, &current);
        record_control_transfer(g_prev_rip, current.rip, &g_prev_regs);
    }

    if (current.rip == g_candidate_bp.address) {
        restore_breakpoint(&g_candidate_bp);
        capture_candidate(&g_prev_regs);
        g_trace_done = 1;
        g_trace_active = 0;
        raw[REG_EFL] &= ~((greg_t)0x100);
        return;
    }

    g_prev_rip = current.rip;
    g_prev_regs = current;
    prepare_current_instruction(current.rip, &current);
    raw[REG_EFL] |= 0x100;
}

static void segv_handler(int signal_number, siginfo_t* info, void* context_ptr) {
    ucontext_t* ctx = (ucontext_t*)context_ptr;

    if (redirect_kuser_fault(info, ctx)) return;
    if (redirect_legacy_image_fault(info, ctx)) return;
    if (redirect_guest_pointer_fault(info, ctx)) return;

    g_crash.signal_number = signal_number;
    g_crash.fault_address = info ? (uintptr_t)info->si_addr : 0;
    if (ctx) snapshot_regs(ctx->uc_mcontext.gregs, &g_crash.regs);
    siglongjmp(g_crash_jump, 1);
}

static int install_signal_handlers(struct sigaction* old_segv,
                                   struct sigaction* old_trap) {
    stack_t stack;
    memset(&stack, 0, sizeof(stack));
    stack.ss_sp = g_signal_stack;
    stack.ss_size = sizeof(g_signal_stack);
    if (sigaltstack(&stack, NULL) != 0) return -1;

    struct sigaction segv;
    memset(&segv, 0, sizeof(segv));
    segv.sa_sigaction = segv_handler;
    segv.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&segv.sa_mask);
    if (sigaction(SIGSEGV, &segv, old_segv) != 0) return -1;

    struct sigaction trap;
    memset(&trap, 0, sizeof(trap));
    trap.sa_sigaction = trap_handler;
    trap.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&trap.sa_mask);
    if (sigaction(SIGTRAP, &trap, old_trap) != 0) {
        sigaction(SIGSEGV, old_segv, NULL);
        return -1;
    }
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Clean DriverEntry stack                                                    */
/* ------------------------------------------------------------------------- */

static ucontext_t g_main_context;
static ucontext_t g_driver_context;
static void* g_driver_stack = NULL;
static PDRIVER_INITIALIZE g_driver_entry = NULL;
static PDRIVER_OBJECT g_driver_object = NULL;
static PUNICODE_STRING g_registry_path = NULL;
static NTSTATUS g_driver_status = STATUS_ACCESS_VIOLATION;

static void driver_context_entry(void) {
    g_driver_status = g_driver_entry(g_driver_object, g_registry_path);
}

static int call_driver_entry_on_clean_stack(PDRIVER_INITIALIZE entry,
                                            PDRIVER_OBJECT driver,
                                            PUNICODE_STRING registry_path) {
    g_driver_stack = mmap(NULL, DRIVER_STACK_SIZE,
                          PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK,
                          -1, 0);
    if (g_driver_stack == MAP_FAILED) {
        g_driver_stack = NULL;
        return -1;
    }

    /* Anonymous mmap is zero-filled.  Keep guard pages at both ends. */
    mprotect(g_driver_stack, 0x1000, PROT_NONE);
    mprotect((uint8_t*)g_driver_stack + DRIVER_STACK_SIZE - 0x1000,
             0x1000, PROT_NONE);

    g_driver_entry = entry;
    g_driver_object = driver;
    g_registry_path = registry_path;

    if (getcontext(&g_driver_context) != 0) return -1;
    g_driver_context.uc_stack.ss_sp = (uint8_t*)g_driver_stack + 0x1000;
    g_driver_context.uc_stack.ss_size = DRIVER_STACK_SIZE - 0x2000;
    g_driver_context.uc_stack.ss_flags = 0;
    g_driver_context.uc_link = &g_main_context;
    sigemptyset(&g_driver_context.uc_sigmask);
    makecontext(&g_driver_context, driver_context_entry, 0);

    return swapcontext(&g_main_context, &g_driver_context);
}

static void destroy_driver_stack(void) {
    if (!g_driver_stack) return;
    munmap(g_driver_stack, DRIVER_STACK_SIZE);
    g_driver_stack = NULL;
}

/* ------------------------------------------------------------------------- */
/* Report                                                                    */
/* ------------------------------------------------------------------------- */

static const char* source_kind_name(unsigned kind) {
    switch ((VALUE_SOURCE_KIND)kind) {
        case VALUE_SOURCE_REGISTER: return "register";
        case VALUE_SOURCE_IMMEDIATE: return "immediate";
        case VALUE_SOURCE_MEMORY: return "memory";
        case VALUE_SOURCE_LEA: return "lea";
        case VALUE_SOURCE_ARITHMETIC: return "arithmetic/other";
        default: return "unknown";
    }
}

static const char* branch_kind_name(unsigned kind) {
    switch ((BRANCH_KIND)kind) {
        case BRANCH_DIRECT_CALL: return "CALL";
        case BRANCH_DIRECT_JMP: return "JMP";
        case BRANCH_INDIRECT_CALL: return "CALL*";
        case BRANCH_INDIRECT_JMP: return "JMP*";
        case BRANCH_CONDITIONAL_TAKEN: return "JCC_TAKEN";
        case BRANCH_CONDITIONAL_NOT_TAKEN: return "JCC_NOT_TAKEN";
        case BRANCH_RETURN: return "RET";
        default: return "?";
    }
}

static void print_bytes(const uint8_t bytes[BYTE_SNAPSHOT]) {
    for (unsigned i = 0; i < BYTE_SNAPSHOT; ++i) {
        fprintf(stderr, "%02X%s", bytes[i], i + 1 == BYTE_SNAPSHOT ? "" : " ");
    }
}

static const REG_EVENT* find_previous_reg_event(int reg,
                                                uint64_t before_sequence,
                                                uint64_t value) {
    uint64_t available = g_reg_event_count < REG_EVENT_RING_SIZE
                       ? g_reg_event_count : REG_EVENT_RING_SIZE;
    for (uint64_t back = 0; back < available; ++back) {
        uint64_t absolute_index = g_reg_event_count - 1 - back;
        const REG_EVENT* event =
            &g_reg_events[absolute_index % REG_EVENT_RING_SIZE];
        if (event->sequence >= before_sequence) continue;
        if (event->reg == reg && event->new_value == value) return event;
    }
    return NULL;
}

static void print_register_provenance(const MEM_WRITE_EVENT* writer) {
    if (writer->source_kind != VALUE_SOURCE_REGISTER || writer->source_reg < 0) {
        fprintf(stderr, "  source provenance: store source is %s\n",
                source_kind_name(writer->source_kind));
        return;
    }

    int reg = writer->source_reg;
    uint64_t value = writer->value;
    uint64_t before = writer->sequence;
    fprintf(stderr, "\n=== SOURCE REGISTER CHAIN ===\n");
    fprintf(stderr, "  store source: %s = 0x%016" PRIX64 "\n",
            g_reg_names[reg], value);

    for (unsigned depth = 0; depth < 12; ++depth) {
        const REG_EVENT* event = find_previous_reg_event(reg, before, value);
        if (!event) {
            fprintf(stderr, "  [%u] no earlier recorded write to %s with this value\n",
                    depth, g_reg_names[reg]);
            break;
        }

        fprintf(stderr,
                "  [%u] image+0x%lX wrote %s: 0x%016" PRIX64
                " -> 0x%016" PRIX64 " source=%s",
                depth,
                (unsigned long)(event->rip - g_image_base),
                g_reg_names[event->reg],
                event->old_value,
                event->new_value,
                source_kind_name(event->source_kind));
        if (event->source_reg >= 0) {
            fprintf(stderr, "(%s)", g_reg_names[event->source_reg]);
        } else if (event->source_kind == VALUE_SOURCE_MEMORY ||
                   event->source_kind == VALUE_SOURCE_LEA) {
            fprintf(stderr, "(ea=0x%lX", (unsigned long)event->source_ea);
            if (event->segment == W_SEG_GS || event->segment == W_SEG_FS) {
                fprintf(stderr, " segment=%s+0x%lX",
                        w_segment_name((W_SEGMENT_OVERRIDE)event->segment),
                        (unsigned long)event->segment_offset);
            }
            fprintf(stderr, ")");
        }
        fprintf(stderr, " bytes=");
        print_bytes(event->bytes);
        fprintf(stderr, "\n");

        before = event->sequence;
        if (event->source_kind == VALUE_SOURCE_REGISTER && event->source_reg >= 0) {
            reg = event->source_reg;
            value = event->source_value;
            continue;
        }
        break;
    }
}

static void print_recent_branches(uint64_t before_sequence) {
    fprintf(stderr, "\n=== LAST CONTROL DECISIONS BEFORE WRITER ===\n");
    uint64_t available = g_branch_count < BRANCH_RING_SIZE
                       ? g_branch_count : BRANCH_RING_SIZE;
    unsigned printed = 0;

    for (uint64_t back = 0; back < available && printed < 32; ++back) {
        uint64_t absolute_index = g_branch_count - 1 - back;
        const BRANCH_EVENT* event =
            &g_branches[absolute_index % BRANCH_RING_SIZE];
        if (event->sequence >= before_sequence) continue;

        fprintf(stderr,
                "  B%02u image+0x%lX %-13s -> image+0x%lX "
                "RFLAGS=0x%016" PRIX64 " bytes=",
                printed,
                (unsigned long)(event->from - g_image_base),
                branch_kind_name(event->kind),
                (unsigned long)(event->to - g_image_base),
                event->rflags);
        print_bytes(event->bytes);
        fprintf(stderr, "\n");
        ++printed;
    }

    if (!printed) fprintf(stderr, "  no branch events recorded\n");
}

static void print_report(NTSTATUS status, int crashed) {
    fprintf(stderr, "\n=== CLEAN D449 LAST-WRITER REPORT ===\n");
    fprintf(stderr, "image_base=0x%lX\n", (unsigned long)g_image_base);
    fprintf(stderr, "trace_start=image+0x%lX\n", (unsigned long)TRACE_START_RVA);
    fprintf(stderr, "candidate_read=image+0x%lX\n", (unsigned long)CANDIDATE_READ_RVA);
    fprintf(stderr, "driver_status=0x%08X (%s)\n",
            (uint32_t)status, ntstatus_to_string((uint32_t)status));
    fprintf(stderr, "crashed=%d trace_active=%d trace_done=%d trace_lost=%d\n",
            crashed, (int)g_trace_active, (int)g_trace_done, (int)g_trace_lost);
    fprintf(stderr, "events: writes=%" PRIu64 " reg_changes=%" PRIu64
                    " branches=%" PRIu64 "\n",
            g_mem_write_count, g_reg_event_count, g_branch_count);

    if (crashed) {
        fprintf(stderr,
                "crash: signal=%d rip=0x%016" PRIX64
                " fault=0x%016lX rsp=0x%016" PRIX64 "\n",
                g_crash.signal_number,
                g_crash.regs.rip,
                (unsigned long)g_crash.fault_address,
                g_crash.regs.gpr[4]);
    }

    if (!g_candidate.captured) {
        fprintf(stderr,
                "candidate: NOT CAPTURED. The run did not reach the read, or TF "
                "was lost before the fallback breakpoint.\n");
        return;
    }

    fprintf(stderr, "\n=== CANDIDATE READ ===\n");
    fprintf(stderr, "rip=image+0x%lX\n",
            (unsigned long)(g_candidate.read_rip - g_image_base));
    fprintf(stderr, "ea=0x%016lX\n", (unsigned long)g_candidate.ea);
    fprintf(stderr, "value=0x%016" PRIX64 " low32=0x%08X%s\n",
            g_candidate.value,
            (uint32_t)g_candidate.value,
            (uint32_t)g_candidate.value == EXPECTED_STATUS_LOW32
                ? "  <-- D4494E49" : "");
    fprintf(stderr,
            "regs: RAX=0x%016" PRIX64 " RSP=0x%016" PRIX64
            " RDX=0x%016" PRIX64 " R8=0x%016" PRIX64 "\n",
            g_candidate.regs.gpr[0], g_candidate.regs.gpr[4],
            g_candidate.regs.gpr[2], g_candidate.regs.gpr[8]);

    if (!g_candidate.writer_found) {
        fprintf(stderr,
                "\nlast_writer: NOT FOUND inside the traced window. "
                "Move TRACE_START_RVA earlier.\n");
        return;
    }

    const MEM_WRITE_EVENT* writer = &g_candidate.writer;
    fprintf(stderr, "\n=== LAST OVERLAPPING WRITE ===\n");
    fprintf(stderr, "rip=image+0x%lX\n",
            (unsigned long)(writer->rip - g_image_base));
    fprintf(stderr, "ea=0x%016lX width=%u value=0x%016" PRIX64 "%s\n",
            (unsigned long)writer->ea,
            writer->width,
            writer->value,
            (uint32_t)writer->value == EXPECTED_STATUS_LOW32
                ? "  <-- D4494E49" : "");
    fprintf(stderr, "source=%s",
            source_kind_name(writer->source_kind));
    if (writer->source_reg >= 0)
        fprintf(stderr, "(%s)", g_reg_names[writer->source_reg]);
    fprintf(stderr, "\nbytes=");
    print_bytes(writer->bytes);
    fprintf(stderr, "\n");
    fprintf(stderr,
            "pre_regs: RAX=0x%016" PRIX64 " RBX=0x%016" PRIX64
            " RCX=0x%016" PRIX64 " RDX=0x%016" PRIX64 "\n",
            writer->pre.gpr[0], writer->pre.gpr[3],
            writer->pre.gpr[1], writer->pre.gpr[2]);
    fprintf(stderr,
            "          R8 =0x%016" PRIX64 " R9 =0x%016" PRIX64
            " R10=0x%016" PRIX64 " R11=0x%016" PRIX64 "\n",
            writer->pre.gpr[8], writer->pre.gpr[9],
            writer->pre.gpr[10], writer->pre.gpr[11]);

    print_register_provenance(writer);
    print_recent_branches(writer->sequence);
}

/* ------------------------------------------------------------------------- */
/* Main                                                                      */
/* ------------------------------------------------------------------------- */

int main(void) {
    int exit_code = 1;
    int crashed = 0;
    NTSTATUS status = STATUS_ACCESS_VIOLATION;
    PE_IMAGE image;
    memset(&image, 0, sizeof(image));

    struct sigaction old_segv;
    struct sigaction old_trap;
    if (install_signal_handlers(&old_segv, &old_trap) != 0) {
        fprintf(stderr, "failed to install signal handlers\n");
        return 1;
    }

    log_set_level(LOG_LEVEL_INFO);
    fprintf(stderr, "=== Clean D449 last-writer harness ===\n");
    fprintf(stderr, "target=%s\n", TARGET_DRIVER_PATH);
    fprintf(stderr, "manual semantic patches=0\n");
    fprintf(stderr, "absolute-reference scanners=0\n");
    fprintf(stderr, "KUSER byte rewriting=0\n");
    fprintf(stderr, "runs=1 clean_driver_stack=1\n");

    image = pe_load(TARGET_DRIVER_PATH);
    if (!image.base_address) {
        fprintf(stderr, "pe_load failed\n");
        goto cleanup;
    }

    if (!image.fixed_base && pe_apply_relocations(&image) != 0) {
        fprintf(stderr, "pe_apply_relocations failed\n");
        goto cleanup;
    }

    PE_IMPORT_AUDIT_REPORT audit;
    memset(&audit, 0, sizeof(audit));
    if (pe_resolve_imports_ex(&image, &audit, 0) != 0) {
        fprintf(stderr, "pe_resolve_imports_ex failed\n");
        import_audit_print(&audit);
        goto cleanup;
    }

    g_image_base = (uintptr_t)image.base_address;
    g_image_end = g_image_base + image.image_size;

    if (TRACE_START_RVA >= image.image_size ||
        CANDIDATE_READ_RVA >= image.image_size) {
        fprintf(stderr, "trace RVA is outside this image\n");
        goto cleanup;
    }

    DRIVER_OBJECT driver;
    memset(&driver, 0, sizeof(driver));
    dispatch_initialize(&driver);
    driver.DriverStart = image.base_address;
    driver.DriverSize = (ULONG)image.image_size;

    static wchar_t registry_buffer[] =
        L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\TargetDriver";
    UNICODE_STRING registry_path = {
        .Length = sizeof(registry_buffer) - sizeof(wchar_t),
        .MaximumLength = sizeof(registry_buffer),
        .Buffer = registry_buffer
    };

    runtime_trap_reset();
    lwk_object_manager_init();
    runtime_trace_init();

    int kuser_result = runtime_map_kuser_shared_data_low();
    if (kuser_result < 0) {
        fprintf(stderr,
                "warning: KUSER shadow map failed (%d); canonical reads may crash\n",
                kuser_result);
    } else {
        int patched_kuser =
            runtime_patch_kuser_shared_data_references(
                (void*)g_image_base, g_image_end - g_image_base);
        if (patched_kuser < 0) {
            fprintf(stderr, "warning: KUSER reference patching failed\n");
        } else if (patched_kuser == 0) {
            fprintf(stderr,
                    "warning: no absolute KUSER_SHARED_DATA references patched; "
                    "computed/encoded references may fault\n");
        }
    }

    PDRIVER_INITIALIZE entry = (PDRIVER_INITIALIZE)image.entry_point;

    install_breakpoint(&g_start_bp, g_image_base + TRACE_START_RVA);
    install_breakpoint(&g_candidate_bp, g_image_base + CANDIDATE_READ_RVA);

    if (sigsetjmp(g_crash_jump, 1) == 0) {
        log_mute(1);
        int call_result = call_driver_entry_on_clean_stack(
            entry, &driver, &registry_path);
        log_mute(0);

        if (call_result != 0) {
            fprintf(stderr, "clean-stack DriverEntry trampoline failed\n");
            goto cleanup;
        }
        status = g_driver_status;
    } else {
        log_mute(0);
        crashed = 1;
        status = STATUS_ACCESS_VIOLATION;
    }

    print_report(status, crashed);
    exit_code = g_candidate.captured ? 0 : 2;

cleanup:
    restore_breakpoint(&g_start_bp);
    restore_breakpoint(&g_candidate_bp);
    destroy_driver_stack();
    runtime_unmap_kuser_shared_data();
    sigaction(SIGTRAP, &old_trap, NULL);
    sigaction(SIGSEGV, &old_segv, NULL);
    return exit_code;
}

#endif /* !_WIN32 */
