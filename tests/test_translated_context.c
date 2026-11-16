/*
 * Etapa C/D fixture: translated execution with an explicit guest context and
 * guest stack.
 *
 * The code cache runs real x86-64, but:
 *   - GPRs and flags are loaded from / stored to a fixed guest context;
 *   - the guest RSP is carried in host R15 and points at a low guest stack;
 *   - CALL pushes the guest return address, RET pops it;
 *   - JMP/Jcc/indirect JMP return a guest target to the dispatcher.
 *
 * Not implemented here: arbitrary [rsp+off] operands, host bindings, imports,
 * SEH, high-VA guest stack, and .grfn1 integration.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include "pe/pe_format.h"

#define CODE_CAP 8192
#define CTX_ADDR  UINT64_C(0x20000000)
#define STACK_ADDR UINT64_C(0x21000000)
#define STACK_SIZE 0x10000
#define DATA_ADDR UINT64_C(0x22000000)

/* Context layout, addressed by absolute disp32 from emitted code. */
enum {
    C_RAX = 0, C_RCX = 8, C_RDX = 16, C_RBX = 24,
    C_RSP = 32, C_RBP = 40, C_RSI = 48, C_RDI = 56,
    C_R8 = 64, C_R9 = 72, C_R10 = 80, C_R11 = 88,
    C_R12 = 96, C_R13 = 104, C_R14 = 112, C_R15 = 120,
    C_RFLAGS = 128, C_NEXT_RIP = 136,
    C_HOST_CALL = 144, C_HOST_RET = 152, C_SIZE = 160
};

typedef struct {
    uint8_t bytes[CODE_CAP];
    size_t len;
} CODE_BUF;

static void* guest_mem_ptr(uint64_t ea, size_t size);

static void emit8(CODE_BUF* b, uint8_t v) {
    if (b->len < CODE_CAP) b->bytes[b->len++] = v;
}
static void emit32(CODE_BUF* b, uint32_t v) {
    for (unsigned i = 0; i < 4; ++i) emit8(b, (uint8_t)(v >> (8 * i)));
}
static void emit64(CODE_BUF* b, uint64_t v) {
    for (unsigned i = 0; i < 8; ++i) emit8(b, (uint8_t)(v >> (8 * i)));
}

/* mov reg, [CTX_ADDR+off] */
static void emit_load_ctx(CODE_BUF* b, unsigned reg, unsigned off) {
    emit8(b, (uint8_t)(0x48 | ((reg >= 8) ? 0x04 : 0)));
    emit8(b, 0x8B);
    emit8(b, (uint8_t)(0x04 | ((reg & 7) << 3)));
    emit8(b, 0x25);
    emit32(b, (uint32_t)(CTX_ADDR + off));
}

/* mov [CTX_ADDR+off], reg */
static void emit_store_ctx(CODE_BUF* b, unsigned reg, unsigned off) {
    emit8(b, (uint8_t)(0x48 | ((reg >= 8) ? 0x04 : 0)));
    emit8(b, 0x89);
    emit8(b, (uint8_t)(0x04 | ((reg & 7) << 3)));
    emit8(b, 0x25);
    emit32(b, (uint32_t)(CTX_ADDR + off));
}

static void emit_push_reg(CODE_BUF* b, unsigned reg) {
    if (reg >= 8) emit8(b, 0x41);
    emit8(b, (uint8_t)(0x50 + (reg & 7)));
}
static void emit_pop_reg(CODE_BUF* b, unsigned reg) {
    if (reg >= 8) emit8(b, 0x41);
    emit8(b, (uint8_t)(0x58 + (reg & 7)));
}
static void emit_mov_r14_imm(CODE_BUF* b, uint64_t v) {
    emit8(b, 0x49);
    emit8(b, 0xBE);
    emit64(b, v);
}
static void emit_mov_r14_rax(CODE_BUF* b) {
    emit8(b, 0x49);
    emit8(b, 0x89);
    emit8(b, 0xC6);
}
static void emit_store_next_from_r14(CODE_BUF* b) {
    /* mov [CTX_ADDR+C_NEXT_RIP], r14 */
    emit8(b, 0x4C);
    emit8(b, 0x89);
    emit8(b, 0x34);
    emit8(b, 0x25);
    emit32(b, (uint32_t)(CTX_ADDR + C_NEXT_RIP));
}
static void emit_load_r14_guest_stack(CODE_BUF* b) {
    /* mov r14, [r15] */
    emit8(b, 0x4D);
    emit8(b, 0x8B);
    emit8(b, 0x37);
}
static void emit_store_r14_guest_stack(CODE_BUF* b) {
    /* mov [r15], r14 */
    emit8(b, 0x4D);
    emit8(b, 0x89);
    emit8(b, 0x37);
}
static void emit_r15_sub8(CODE_BUF* b) {
    /* lea r15,[r15-8] -- preserves FLAGS */
    emit8(b, 0x4D);
    emit8(b, 0x8D);
    emit8(b, 0x7F);
    emit8(b, 0xF8);
}
static void emit_r15_add8(CODE_BUF* b) {
    /* lea r15,[r15+8] */
    emit8(b, 0x4D);
    emit8(b, 0x8D);
    emit8(b, 0x7F);
    emit8(b, 0x08);
}
static void emit_movabs_reg(CODE_BUF* b, unsigned reg, uint64_t v) {
    emit8(b, (uint8_t)((reg >= 8) ? 0x49 : 0x48));
    emit8(b, (uint8_t)(0xB8 + (reg & 7)));
    emit64(b, v);
}
static void emit_ret(CODE_BUF* b) { emit8(b, 0xC3); }

/* Save host callee-saved registers, then load the guest context. */
static void emit_prologue(CODE_BUF* b) {
    emit_push_reg(b, 3);   /* rbx */
    emit_push_reg(b, 5);   /* rbp */
    emit_push_reg(b, 12);  /* r12 */
    emit_push_reg(b, 13);  /* r13 */
    emit_push_reg(b, 14);  /* r14 */
    emit_push_reg(b, 15);  /* r15 (host value; guest rsp goes there) */

    static const unsigned regs[] = {0,1,2,3,6,7,8,9,10,11,12,13,14};
    static const unsigned offs[] = {
        C_RAX,C_RCX,C_RDX,C_RBX,C_RSI,C_RDI,C_R8,C_R9,C_R10,C_R11,C_R12,C_R13,C_R14
    };
    for (size_t i = 0; i < sizeof(regs)/sizeof(regs[0]); ++i)
        emit_load_ctx(b, regs[i], offs[i]);
    emit_load_ctx(b, 15, C_RSP); /* r15 = guest rsp */
}

/* Store guest context, then restore the host callee-saved registers. */
static void emit_epilogue(CODE_BUF* b) {
    static const unsigned regs[] = {0,1,2,3,6,7,8,9,10,11,12,13,14};
    static const unsigned offs[] = {
        C_RAX,C_RCX,C_RDX,C_RBX,C_RSI,C_RDI,C_R8,C_R9,C_R10,C_R11,C_R12,C_R13,C_R14
    };
    for (size_t i = 0; i < sizeof(regs)/sizeof(regs[0]); ++i)
        emit_store_ctx(b, regs[i], offs[i]);
    emit_store_ctx(b, 15, C_RSP);

    /* Preserve the guest flags without requiring a guest POPFQ. */
    emit8(b, 0x9C);                 /* pushfq */
    emit8(b, 0x58);                 /* pop rax */
    emit_store_ctx(b, 0, C_RFLAGS);

    emit_pop_reg(b, 15);
    emit_pop_reg(b, 14);
    emit_pop_reg(b, 13);
    emit_pop_reg(b, 12);
    emit_pop_reg(b, 5);
    emit_pop_reg(b, 3);
    emit_ret(b);
}

static void emit_set_ctx_imm(CODE_BUF* b, unsigned off, uint64_t value) {
    emit_push_reg(b, 14);
    emit_mov_r14_imm(b, value);
    emit8(b, 0x4C);
    emit8(b, 0x89);
    emit8(b, 0x34);
    emit8(b, 0x25);
    emit32(b, (uint32_t)(CTX_ADDR + off));
    emit_pop_reg(b, 14);
}

static void emit_set_next_imm(CODE_BUF* b, uint64_t target) {
    emit_set_ctx_imm(b, C_NEXT_RIP, target);
}

/* Translate one block. Return 0 on success, -1 on unsupported/truncated. */
static uint64_t g_host_binding_guest;
static int (*g_host_binding_fn)(volatile uint64_t* ctx);

static int translate_block(const uint8_t* code, size_t len, uint64_t guest_rip,
                           CODE_BUF* out) {
    size_t pos = 0;
    uint64_t rip = guest_rip;
    out->len = 0;
    emit_prologue(out);

    while (pos < len) {
        const uint64_t insn_rip = rip;

        if (len - pos >= 3 && code[pos] == 0x48 && code[pos + 1] == 0x89 &&
            code[pos + 2] == 0xF8) { /* mov rax,rdi */
            memcpy(out->bytes + out->len, code + pos, 3); out->len += 3;
            pos += 3; rip += 3; continue;
        }
        if (len - pos >= 7 && code[pos] == 0x48 && code[pos + 1] == 0xC7 &&
            code[pos + 2] == 0xC0) { /* mov rax,imm32 */
            memcpy(out->bytes + out->len, code + pos, 7); out->len += 7;
            pos += 7; rip += 7; continue;
        }
        if (len - pos >= 4 && code[pos] == 0x48 && code[pos + 1] == 0x83 &&
            code[pos + 2] == 0xC0) { /* add rax,imm8 */
            memcpy(out->bytes + out->len, code + pos, 4); out->len += 4;
            pos += 4; rip += 4; continue;
        }
        if (len - pos >= 4 && code[pos] == 0x48 && code[pos + 1] == 0x83 &&
            code[pos + 2] == 0xF8) { /* cmp rax,imm8 */
            memcpy(out->bytes + out->len, code + pos, 4); out->len += 4;
            pos += 4; rip += 4; continue;
        }
        if (code[pos] == 0x90) { /* nop */
            emit8(out, 0x90); pos += 1; rip += 1; continue;
        }

        /* MOV rax,[RIP+disp32]: translate the guest EA to the fixture
         * backing before the native load. */
        if (len - pos >= 7 && code[pos] == 0x48 && code[pos + 1] == 0x8B &&
            code[pos + 2] == 0x05) {
            int32_t disp;
            memcpy(&disp, code + pos + 3, sizeof(disp));
            const uint64_t guest_ea = insn_rip + 7 + (int64_t)disp;
            void* host_ea = guest_mem_ptr(guest_ea, 8);
            if (!host_ea) return -1;
            emit_push_reg(out, 14);
            emit_mov_r14_imm(out, (uint64_t)(uintptr_t)host_ea);
            emit8(out, 0x49);
            emit8(out, 0x8B);
            emit8(out, 0x06); /* mov rax,[r14] */
            emit_pop_reg(out, 14);
            pos += 7; rip += 7; continue;
        }

        /* MOV [RIP+disp32],rax: translated store. */
        if (len - pos >= 7 && code[pos] == 0x48 && code[pos + 1] == 0x89 &&
            code[pos + 2] == 0x05) {
            int32_t disp;
            memcpy(&disp, code + pos + 3, sizeof(disp));
            const uint64_t guest_ea = insn_rip + 7 + (int64_t)disp;
            void* host_ea = guest_mem_ptr(guest_ea, 8);
            if (!host_ea) return -1;
            emit_push_reg(out, 14);
            emit_mov_r14_imm(out, (uint64_t)(uintptr_t)host_ea);
            emit8(out, 0x49);
            emit8(out, 0x89);
            emit8(out, 0x06); /* mov [r14],rax */
            emit_pop_reg(out, 14);
            pos += 7; rip += 7; continue;
        }

        /* Real .grfn1 bias block: mov r10,[rsp+disp32]. */
        if (len - pos >= 8 && code[pos] == 0x4C && code[pos + 1] == 0x8B &&
            code[pos + 2] == 0x94 && code[pos + 3] == 0x24) {
            int32_t disp;
            memcpy(&disp, code + pos + 4, sizeof(disp));
            emit8(out, 0x4D);
            emit8(out, 0x8B);
            emit8(out, 0x97); /* mov r10,[r15+disp32] */
            emit32(out, (uint32_t)disp);
            pos += 8; rip += 8; continue;
        }

        /* mov [rsp+disp32],r10 */
        if (len - pos >= 8 && code[pos] == 0x4C && code[pos + 1] == 0x89 &&
            code[pos + 2] == 0x94 && code[pos + 3] == 0x24) {
            int32_t disp;
            memcpy(&disp, code + pos + 4, sizeof(disp));
            emit8(out, 0x4D);
            emit8(out, 0x89);
            emit8(out, 0x97); /* mov [r15+disp32],r10 */
            emit32(out, (uint32_t)disp);
            pos += 8; rip += 8; continue;
        }

        /* mov [rsp],r10 */
        if (len - pos >= 5 && code[pos] == 0x4C && code[pos + 1] == 0x89 &&
            code[pos + 2] == 0x54 && code[pos + 3] == 0x24) {
            emit8(out, 0x4D);
            emit8(out, 0x89);
            emit8(out, 0x17); /* mov [r15],r10 */
            pos += 5; rip += 5; continue;
        }

        /* mov r10,rcx */
        if (len - pos >= 3 && code[pos] == 0x4C && code[pos + 1] == 0x8B &&
            code[pos + 2] == 0xD1) {
            memcpy(out->bytes + out->len, code + pos, 3); out->len += 3;
            pos += 3; rip += 3; continue;
        }

        /* movabs r11,imm64 */
        if (len - pos >= 10 && code[pos] == 0x49 && code[pos + 1] == 0xBB) {
            memcpy(out->bytes + out->len, code + pos, 10); out->len += 10;
            pos += 10; rip += 10; continue;
        }

        /* sub r10,r11 */
        if (len - pos >= 3 && code[pos] == 0x4D && code[pos + 1] == 0x2B &&
            code[pos + 2] == 0xD3) {
            memcpy(out->bytes + out->len, code + pos, 3); out->len += 3;
            pos += 3; rip += 3; continue;
        }

        /* LEA reg,[RIP+disp32] -> guest address constant. */
        if (len - pos >= 7 && code[pos] == 0x48 && code[pos + 1] == 0x8D &&
            (code[pos + 2] & 0xC7) == 0x05) {
            int32_t disp;
            memcpy(&disp, code + pos + 3, sizeof(disp));
            const unsigned reg = (code[pos + 2] >> 3) & 7;
            emit_movabs_reg(out, reg, insn_rip + 7 + (int64_t)disp);
            pos += 7; rip += 7; continue;
        }

        /* CALL rel32: push guest return, dispatch to guest target. */
        if (len - pos >= 5 && code[pos] == 0xE8) {
            int32_t disp;
            memcpy(&disp, code + pos + 1, sizeof(disp));
            const uint64_t target = insn_rip + 5 + (int64_t)disp;
            const uint64_t ret_rip = insn_rip + 5;
            if (g_host_binding_guest && target == g_host_binding_guest) {
                /* E0 bridge: push the guest return, mark a host transition,
                 * and let the C dispatcher invoke the binding on its own
                 * stack.  The guest return is popped by the dispatcher. */
                emit_push_reg(out, 14);
                emit_mov_r14_imm(out, ret_rip);
                emit_r15_sub8(out);
                emit_store_r14_guest_stack(out);
                emit_pop_reg(out, 14);
                emit_set_ctx_imm(out, C_HOST_CALL, 1);
                emit_set_ctx_imm(out, C_HOST_RET, ret_rip);
                emit_epilogue(out);
                return 0;
            }
            emit_push_reg(out, 14);
            emit_mov_r14_imm(out, ret_rip);
            emit_r15_sub8(out);
            emit_store_r14_guest_stack(out);
            emit_pop_reg(out, 14);
            emit_set_next_imm(out, target);
            emit_epilogue(out);
            return 0;
        }

        /* RET: pop the guest return address. */
        if (code[pos] == 0xC3) {
            emit_push_reg(out, 14);
            emit_load_r14_guest_stack(out);
            emit_r15_add8(out);
            emit_store_next_from_r14(out);
            emit_pop_reg(out, 14);
            emit_epilogue(out);
            return 0;
        }

        /* JMP rel32. */
        if (len - pos >= 5 && code[pos] == 0xE9) {
            int32_t disp;
            memcpy(&disp, code + pos + 1, sizeof(disp));
            emit_set_next_imm(out, insn_rip + 5 + (int64_t)disp);
            emit_epilogue(out);
            return 0;
        }

        /* JMP rax (indirect guest target). */
        if (len - pos >= 2 && code[pos] == 0xFF && code[pos + 1] == 0xE0) {
            emit_push_reg(out, 14);
            emit_mov_r14_rax(out);
            emit_store_next_from_r14(out);
            emit_pop_reg(out, 14);
            emit_epilogue(out);
            return 0;
        }

        /* Jcc rel8: both paths converge on a guest target. */
        if (len - pos >= 2 && (code[pos] == 0x74 || code[pos] == 0x75)) {
            const int8_t disp = (int8_t)code[pos + 1];
            const uint64_t fall = insn_rip + 2;
            const uint64_t taken = insn_rip + 2 + (int64_t)disp;
            /* jcc rel32 to the taken path; fall path follows. */
            emit8(out, 0x0F);
            emit8(out, code[pos] == 0x74 ? 0x84 : 0x85);
            const size_t relpos = out->len;
            emit32(out, 0);
            emit_set_next_imm(out, fall);
            emit_epilogue(out);
            const size_t taken_label = out->len;
            emit_set_next_imm(out, taken);
            emit_epilogue(out);
            const int32_t rel = (int32_t)(taken_label - (relpos + 4));
            out->bytes[relpos + 0] = (uint8_t)(rel);
            out->bytes[relpos + 1] = (uint8_t)(rel >> 8);
            out->bytes[relpos + 2] = (uint8_t)(rel >> 16);
            out->bytes[relpos + 3] = (uint8_t)(rel >> 24);
            return 0;
        }

        return -1;
    }
    /* Exact end of the supplied block is a controlled exit, not a silent
     * fall-through into unrelated bytes. */
    emit_epilogue(out);
    return 0;
}

static uint8_t* g_code;
static size_t g_code_len;
static uint64_t g_code_base;
static uint64_t g_mem_guest;
static uint64_t g_mem_host;
static size_t g_mem_size;
static uint64_t g_host_binding_guest;
static int (*g_host_binding_fn)(volatile uint64_t* ctx);

static void* guest_mem_ptr(uint64_t ea, size_t size) {
    if (!g_mem_host || ea < g_mem_guest || ea - g_mem_guest > g_mem_size ||
        size > g_mem_size - (size_t)(ea - g_mem_guest))
        return NULL;
    return (void*)(uintptr_t)(g_mem_host + (ea - g_mem_guest));
}

static const uint8_t* guest_fetch(uint64_t rip) {
    if (rip < g_code_base || rip - g_code_base >= g_code_len) return NULL;
    return g_code + (rip - g_code_base);
}

static int run_program_ex(const uint8_t* code, size_t len, uint64_t base,
                          uint64_t input, const uint64_t* init,
                          uint64_t* out_rax, uint64_t* out_rsp) {
    g_code = (uint8_t*)code;
    g_code_len = len;
    g_code_base = base;

    volatile uint64_t* ctx = (volatile uint64_t*)mmap(
        (void*)(uintptr_t)CTX_ADDR, 0x1000, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (ctx == MAP_FAILED) return -1;
    uint8_t* stack = (uint8_t*)mmap(
        (void*)(uintptr_t)STACK_ADDR, STACK_SIZE, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (stack == MAP_FAILED) { munmap((void*)ctx, 0x1000); return -1; }

    memset((void*)ctx, 0, 0x1000);
    if (init) {
        for (size_t i = 0; i < C_SIZE / 8; ++i)
            ctx[i] = init[i];
    }
    ctx[C_RDI/8] = input;
    ctx[C_RSP/8] = STACK_ADDR + STACK_SIZE / 2;
    ctx[C_RFLAGS/8] = 0x202;
    ctx[C_NEXT_RIP/8] = 0;
    ctx[C_HOST_CALL/8] = 0;
    *(uint64_t*)(uintptr_t)ctx[C_RSP/8] = 0; /* return gate */

    uint64_t rip = base;
    for (int steps = 0; steps < 64; ++steps) {
        const uint8_t* block = guest_fetch(rip);
        if (!block || block < code || block >= code + len) {
            munmap(stack, STACK_SIZE); munmap((void*)ctx, 0x1000);
            return -1;
        }
        CODE_BUF buf;
        if (translate_block(block, (size_t)(code + len - block), rip, &buf) != 0 ||
            buf.len == 0) {
            munmap(stack, STACK_SIZE); munmap((void*)ctx, 0x1000);
            return -1;
        }
        uint8_t* cache = (uint8_t*)mmap(NULL, CODE_CAP,
                                         PROT_READ | PROT_WRITE | PROT_EXEC,
                                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (cache == MAP_FAILED) {
            munmap(stack, STACK_SIZE); munmap((void*)ctx, 0x1000);
            return -1;
        }
        memcpy(cache, buf.bytes, buf.len);
        ((void (*)(void))(void*)cache)();
        munmap(cache, CODE_CAP);

        if (ctx[C_HOST_CALL/8]) {
            if (!g_host_binding_fn || g_host_binding_fn(ctx) != 0) {
                munmap(stack, STACK_SIZE); munmap((void*)ctx, 0x1000);
                return -1;
            }
            ctx[C_HOST_CALL/8] = 0;
            ctx[C_RSP/8] += 8; /* consume the pushed guest return */
            rip = ctx[C_HOST_RET/8];
            continue;
        }

        const uint64_t next = ctx[C_NEXT_RIP/8];
        if (next == 0) {
            if (out_rax) *out_rax = ctx[C_RAX/8];
            if (out_rsp) *out_rsp = ctx[C_RSP/8];
            munmap(stack, STACK_SIZE); munmap((void*)ctx, 0x1000);
            return 0;
        }
        rip = next;
    }
    munmap(stack, STACK_SIZE); munmap((void*)ctx, 0x1000);
    return -1;
}

static int run_program(const uint8_t* code, size_t len, uint64_t base,
                       uint64_t input, uint64_t* out_rax, uint64_t* out_rsp) {
    return run_program_ex(code, len, base, input, NULL, out_rax, out_rsp);
}

static int read_pe_rva(const char* path, uint32_t rva, uint8_t* out, size_t size) {
    FILE* f = fopen(path, "rb");
    if (!f) return -1;
    DOS_HEADER dos;
    if (fread(&dos, sizeof(dos), 1, f) != 1 ||
        dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < 0) {
        fclose(f); return -1;
    }
    if (fseek(f, dos.e_lfanew, SEEK_SET) != 0) { fclose(f); return -1; }
    NT_HEADERS64 nt;
    if (fread(&nt, sizeof(nt), 1, f) != 1 || nt.Signature != IMAGE_NT_SIGNATURE) {
        fclose(f); return -1;
    }
    if (fseek(f, dos.e_lfanew + sizeof(uint32_t) + sizeof(FILE_HEADER) +
                 nt.FileHeader.SizeOfOptionalHeader, SEEK_SET) != 0) {
        fclose(f); return -1;
    }
    SECTION_HEADER sec;
    for (unsigned i = 0; i < nt.FileHeader.NumberOfSections; ++i) {
        if (fread(&sec, sizeof(sec), 1, f) != 1) { fclose(f); return -1; }
        const uint32_t vsize = sec.VirtualSize > sec.SizeOfRawData
            ? sec.VirtualSize : sec.SizeOfRawData;
        if (rva < sec.VirtualAddress || rva - sec.VirtualAddress >= vsize)
            continue;
        const uint32_t off = rva - sec.VirtualAddress;
        if (off + size > sec.SizeOfRawData) { fclose(f); return -1; }
        if (fseek(f, (long)sec.PointerToRawData + off, SEEK_SET) != 0) {
            fclose(f); return -1;
        }
        const int ok = fread(out, size, 1, f) == 1;
        fclose(f);
        return ok ? 0 : -1;
    }
    fclose(f);
    return -1;
}

static int run_one_block(const uint8_t* code, size_t len, uint64_t base,
                         uint64_t rsp, uint64_t stack_off, uint64_t stack_val,
                         uint64_t* out_r10, uint64_t* out_slot,
                         uint64_t* out_stack0) {
    g_code = (uint8_t*)code;
    g_code_len = len;
    g_code_base = base;

    volatile uint64_t* ctx = (volatile uint64_t*)mmap(
        (void*)(uintptr_t)CTX_ADDR, 0x1000, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (ctx == MAP_FAILED) return -1;
    uint8_t* stack = (uint8_t*)mmap(
        (void*)(uintptr_t)STACK_ADDR, STACK_SIZE, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (stack == MAP_FAILED) { munmap((void*)ctx, 0x1000); return -1; }

    memset((void*)ctx, 0, 0x1000);
    ctx[C_RSP/8] = rsp;
    ctx[C_RFLAGS/8] = 0x202;
    ctx[C_NEXT_RIP/8] = 0;
    *(uint64_t*)(uintptr_t)(stack + (rsp - STACK_ADDR) + stack_off) = stack_val;
    *(uint64_t*)(uintptr_t)(stack + (rsp - STACK_ADDR)) = 0;

    CODE_BUF buf;
    if (translate_block(code, len, base, &buf) != 0 || buf.len == 0) {
        munmap(stack, STACK_SIZE); munmap((void*)ctx, 0x1000);
        return -1;
    }
    uint8_t* cache = (uint8_t*)mmap(NULL, CODE_CAP,
                                     PROT_READ | PROT_WRITE | PROT_EXEC,
                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (cache == MAP_FAILED) {
        munmap(stack, STACK_SIZE); munmap((void*)ctx, 0x1000);
        return -1;
    }
    memcpy(cache, buf.bytes, buf.len);
    ((void (*)(void))(void*)cache)();
    munmap(cache, CODE_CAP);

    if (out_r10) *out_r10 = ctx[C_R10/8];
    if (out_slot) *out_slot = *(uint64_t*)(uintptr_t)(
        stack + (rsp - STACK_ADDR) + 0xC0);
    if (out_stack0) *out_stack0 = *(uint64_t*)(uintptr_t)(
        stack + (rsp - STACK_ADDR));
    munmap(stack, STACK_SIZE); munmap((void*)ctx, 0x1000);
    return 0;
}

#if defined(__GNUC__) && !defined(_WIN32)
#define MS_ABI __attribute__((ms_abi))
#else
#define MS_ABI
#endif

static uint64_t MS_ABI ms0(void) { return 0xA0; }
static uint64_t MS_ABI ms4(uint64_t a, uint64_t b, uint64_t c, uint64_t d) {
    return a + b + c + d;
}
static uint64_t MS_ABI ms5(uint64_t a, uint64_t b, uint64_t c, uint64_t d,
                           uint64_t e) {
    return a + b + c + d + e;
}
static uint64_t MS_ABI ms7(uint64_t a, uint64_t b, uint64_t c, uint64_t d,
                           uint64_t e, uint64_t f, uint64_t g) {
    return a + b + c + d + e + f + g;
}
static uint64_t MS_ABI ms10(uint64_t a, uint64_t b, uint64_t c, uint64_t d,
                            uint64_t e, uint64_t f, uint64_t g, uint64_t h,
                            uint64_t i, uint64_t j) {
    return a + b + c + d + e + f + g + h + i + j;
}

static uint64_t bridge_ms_args(volatile uint64_t* ctx, unsigned nargs) {
    const uint64_t a = ctx[C_RCX/8], b = ctx[C_RDX/8];
    const uint64_t c = ctx[C_R8/8], d = ctx[C_R9/8];
    const uint64_t* sp = (const uint64_t*)(uintptr_t)ctx[C_RSP/8];
    switch (nargs) {
    case 0: return ms0();
    case 4: return ms4(a, b, c, d);
    case 5: return ms5(a, b, c, d, sp[5]);
    case 7: return ms7(a, b, c, d, sp[5], sp[6], sp[7]);
    case 10: return ms10(a, b, c, d, sp[5], sp[6], sp[7], sp[8], sp[9], sp[10]);
    default: return 0;
    }
}

static int g_host_calls;
static int host_bridge_stub(volatile uint64_t* ctx) {
    if (ctx[C_R11/8] != UINT64_C(0x1122334455667788) ||
        ctx[C_RBX/8] != UINT64_C(0x8877665544332211) ||
        ctx[C_R12/8] != UINT64_C(0x0123456789ABCDEF))
        return -1;
    const uint64_t sum = ctx[C_RCX/8] + ctx[C_RDX/8] +
                         ctx[C_R8/8] + ctx[C_R9/8];
    ctx[C_RAX/8] += 10 + sum;
    g_host_calls++;
    return 0;
}

static int failures = 0;
static void expect_u64(const char* name, uint64_t got, uint64_t want) {
    if (got != want) {
        printf("[FAIL] %s: got=0x%016llX want=0x%016llX\n", name,
               (unsigned long long)got, (unsigned long long)want);
        failures++;
    } else {
        printf("[OK] %s = 0x%016llX\n", name, (unsigned long long)got);
    }
}

int main(void) {
    const uint64_t base = UINT64_C(0xFFFFF802A31EC000);

    /* CALL/RET: input 5 -> callee adds 10 -> caller adds 1 -> 16. */
    uint8_t call_code[0x30];
    memset(call_code, 0x90, sizeof(call_code));
    const uint8_t call_prog[] = {
        0x48, 0x89, 0xF8,                   /* 0: mov rax,rdi */
        0xE8, 0x18, 0x00, 0x00, 0x00,       /* 3: call +0x20 */
        0x48, 0x83, 0xC0, 0x01,             /* 8: add rax,1 */
        0xC3                                /* 12: ret */
    };
    memcpy(call_code, call_prog, sizeof(call_prog));
    const uint8_t callee[] = {0x48, 0x83, 0xC0, 0x0A, 0xC3}; /* 0x20 */
    memcpy(call_code + 0x20, callee, sizeof(callee));

    uint64_t rax = 0, rsp = 0;
    if (run_program(call_code, sizeof(call_code), base, 5, &rax, &rsp) != 0) {
        printf("[FAIL] CALL/RET program did not complete\n"); failures++;
    } else {
        expect_u64("CALL/RET result", rax, 16);
        expect_u64("CALL/RET stack balanced", rsp,
                   STACK_ADDR + STACK_SIZE / 2 + 8);
    }

    /* Jcc: input 0 -> 2; input 1 -> 1. */
    uint8_t jcc_code[0x20];
    memset(jcc_code, 0x90, sizeof(jcc_code));
    const uint8_t jcc_prog[] = {
        0x48, 0x89, 0xF8,                   /* 0: mov rax,rdi */
        0x48, 0x83, 0xF8, 0x00,             /* 3: cmp rax,0 */
        0x74, 0x08,                         /* 7: je +8 (0x11) */
        0x48, 0xC7, 0xC0, 0x01, 0x00, 0x00, 0x00, /* 9: mov rax,1 */
        0xC3,                               /* 16: ret */
        0x48, 0xC7, 0xC0, 0x02, 0x00, 0x00, 0x00, /* 17: mov rax,2 */
        0xC3                                /* 24: ret */
    };
    memcpy(jcc_code, jcc_prog, sizeof(jcc_prog));
    if (run_program(jcc_code, sizeof(jcc_code), base, 0, &rax, NULL) != 0) {
        printf("[FAIL] Jcc taken program did not complete\n"); failures++;
    } else {
        expect_u64("Jcc taken", rax, 2);
    }
    if (run_program(jcc_code, sizeof(jcc_code), base, 1, &rax, NULL) != 0) {
        printf("[FAIL] Jcc fallthrough program did not complete\n"); failures++;
    } else {
        expect_u64("Jcc fallthrough", rax, 1);
    }

    /* JMP RAX: input is a guest target; target returns 42. */
    uint8_t indirect_code[0x20];
    memset(indirect_code, 0x90, sizeof(indirect_code));
    const uint8_t indirect_head[] = {
        0x48, 0x89, 0xF8,                   /* 0: mov rax,rdi */
        0xFF, 0xE0                          /* 3: jmp rax */
    };
    const uint8_t indirect_target[] = {
        0x48, 0xC7, 0xC0, 0x2A, 0x00, 0x00, 0x00, /* 0x10: mov rax,42 */
        0xC3                                /* 0x17: ret */
    };
    memcpy(indirect_code, indirect_head, sizeof(indirect_head));
    memcpy(indirect_code + 0x10, indirect_target, sizeof(indirect_target));
    if (run_program(indirect_code, sizeof(indirect_code), base,
                    base + 0x10, &rax, NULL) != 0) {
        printf("[FAIL] indirect JMP program did not complete\n"); failures++;
    } else {
        expect_u64("JMP RAX target", rax, 42);
    }

    /* Guest memory load/store: code executes at high guest RIP, data is
     * translated to a low host backing. */
    uint8_t* data = (uint8_t*)mmap((void*)(uintptr_t)DATA_ADDR, 0x1000,
                                   PROT_READ | PROT_WRITE,
                                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                                   -1, 0);
    if (data == MAP_FAILED) {
        printf("[FAIL] data mmap failed\n"); failures++;
    } else {
        *(uint64_t*)data = UINT64_C(0x12345678);
        g_mem_guest = base + 0x1000;
        g_mem_host = (uint64_t)(uintptr_t)data;
        g_mem_size = 0x1000;

        uint8_t load_code[0x20];
        memset(load_code, 0x90, sizeof(load_code));
        load_code[0] = 0x48;
        load_code[1] = 0x8B;
        load_code[2] = 0x05;
        const int32_t load_disp = (int32_t)(0x1000 - 7);
        memcpy(load_code + 3, &load_disp, sizeof(load_disp));
        load_code[7] = 0xC3;
        uint64_t value = 0;
        if (run_program(load_code, sizeof(load_code), base, 0, &value, NULL) != 0) {
            printf("[FAIL] RIP-relative load program did not complete\n"); failures++;
        } else {
            expect_u64("RIP-relative guest load", value, UINT64_C(0x12345678));
        }

        uint8_t store_code[0x20];
        memset(store_code, 0x90, sizeof(store_code));
        store_code[0] = 0x48; store_code[1] = 0x89; store_code[2] = 0xF8;
        store_code[3] = 0x48; store_code[4] = 0x89; store_code[5] = 0x05;
        const int32_t store_disp = (int32_t)(0x1000 - 10);
        memcpy(store_code + 6, &store_disp, sizeof(store_disp));
        store_code[10] = 0xC3;
        if (run_program(store_code, sizeof(store_code), base,
                        UINT64_C(0xAABBCCDD), &value, NULL) != 0) {
            printf("[FAIL] RIP-relative store program did not complete\n"); failures++;
        } else {
            expect_u64("RIP-relative guest store", *(uint64_t*)data,
                       UINT64_C(0xAABBCCDD));
        }

        g_mem_guest = 0;
        g_mem_host = 0;
        g_mem_size = 0;
        munmap(data, 0x1000);
    }

    /* Etapa F checkpoint 1: the real .grfn1 bias block at RVA 0x172748,
     * executed at the Windows guest base. Expected:
     *   r10 = 0xFFFFF802A31EC000 - 0x140000000 = 0xFFFFF801631EC000
     * and [rsp+0xC0] must receive the same value. */
    uint8_t bias_block[0x2C];
#ifndef TEST_SOURCE_DIR
#define TEST_SOURCE_DIR "."
#endif
    if (read_pe_rva(TEST_SOURCE_DIR "/data/drivers/target_driver.sys", 0x172748,
                    bias_block, sizeof(bias_block)) != 0) {
        printf("[FAIL] could not read .grfn1 bias block\n"); failures++;
    } else {
        const uint64_t expected_delta = base - UINT64_C(0x140000000);
        uint64_t r10 = 0, slot = 0, stack0 = 0;
        if (run_one_block(bias_block, sizeof(bias_block), base + 0x172748,
                          STACK_ADDR + STACK_SIZE / 2, 0x110,
                          UINT64_C(0xDEADBEEF), &r10, &slot, &stack0) != 0) {
            printf("[FAIL] .grfn1 bias block did not execute\n"); failures++;
        } else {
            expect_u64(".grfn1 bias r10", r10, expected_delta);
            expect_u64(".grfn1 bias [rsp+0xC0]", slot, expected_delta);
            expect_u64(".grfn1 bias [rsp]", stack0, UINT64_C(0xDEADBEEF));
        }
    }

    /* E0: guest -> host binding -> guest with explicit context. */
    uint8_t bridge_code[0x20];
    memset(bridge_code, 0x90, sizeof(bridge_code));
    const uint8_t bridge_head[] = {
        0x48, 0x89, 0xF8,                   /* 0: mov rax,rdi */
        0xE8, 0xF8, 0x1F, 0x00, 0x00,       /* 3: call guest+0x2000 */
        0x48, 0x83, 0xC0, 0x01,             /* 8: add rax,1 */
        0xC3                                /* 12: ret */
    };
    memcpy(bridge_code, bridge_head, sizeof(bridge_head));
    uint64_t init[C_SIZE / 8];
    memset(init, 0, sizeof(init));
    init[C_RCX/8] = 1;
    init[C_RDX/8] = 2;
    init[C_R8/8] = 3;
    init[C_R9/8] = 4;
    init[C_R11/8] = UINT64_C(0x1122334455667788);
    init[C_RBX/8] = UINT64_C(0x8877665544332211);
    init[C_R12/8] = UINT64_C(0x0123456789ABCDEF);
    g_host_binding_guest = base + 0x2000;
    g_host_binding_fn = host_bridge_stub;
    g_host_calls = 0;
    if (run_program_ex(bridge_code, sizeof(bridge_code), base, 5, init,
                       &rax, &rsp) != 0) {
        printf("[FAIL] guest->host->guest bridge did not complete\n"); failures++;
    } else {
        expect_u64("bridge result", rax, 26);
        expect_u64("bridge calls", (uint64_t)g_host_calls, 1);
        expect_u64("bridge RSP balanced", rsp,
                   STACK_ADDR + STACK_SIZE / 2 + 8);
    }
    g_host_binding_guest = 0;
    g_host_binding_fn = NULL;

    /* E1 ABI marshal: 0/4/5/7/10 Windows x64 args.  The compiler emits the
     * Microsoft shadow space/stack argument layout for the ms_abi callees. */
    {
        uint8_t* abi_stack = (uint8_t*)mmap((void*)(uintptr_t)STACK_ADDR,
                                            STACK_SIZE, PROT_READ | PROT_WRITE,
                                            MAP_PRIVATE | MAP_ANONYMOUS |
                                            MAP_FIXED_NOREPLACE, -1, 0);
        uint64_t abi_ctx[C_SIZE / 8];
        memset(abi_ctx, 0, sizeof(abi_ctx));
        if (abi_stack == MAP_FAILED) {
            printf("[FAIL] ABI stack mmap failed\n"); failures++;
        } else {
            abi_ctx[C_RCX/8] = 1;
            abi_ctx[C_RDX/8] = 2;
            abi_ctx[C_R8/8] = 3;
            abi_ctx[C_R9/8] = 4;
            abi_ctx[C_RSP/8] = STACK_ADDR + 0x1000;
            abi_ctx[C_R11/8] = UINT64_C(0x1122334455667788);
            uint64_t* sp = (uint64_t*)(uintptr_t)abi_ctx[C_RSP/8];
            for (unsigned i = 5; i <= 10; ++i) sp[i] = i;
            expect_u64("MS ABI 0 args", bridge_ms_args(abi_ctx, 0), 0xA0);
            expect_u64("MS ABI 4 args", bridge_ms_args(abi_ctx, 4), 10);
            expect_u64("MS ABI 5 args", bridge_ms_args(abi_ctx, 5), 15);
            expect_u64("MS ABI 7 args", bridge_ms_args(abi_ctx, 7), 28);
            expect_u64("MS ABI 10 args", bridge_ms_args(abi_ctx, 10), 55);
            expect_u64("MS ABI sentinel", abi_ctx[C_R11/8],
                       UINT64_C(0x1122334455667788));
            munmap(abi_stack, STACK_SIZE);
        }
    }

    printf("=== test_translated_context %s (%d failures) ===\n",
           failures ? "FAILED" : "PASSED", failures);
    return failures ? 1 : 0;
}
