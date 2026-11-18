#ifndef LWK_GUEST_MEMORY_OPERAND_H
#define LWK_GUEST_MEMORY_OPERAND_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Classification of one faulting guest memory operand.
 *
 * The runtime executes guest code natively, so every access to a guest-only VA
 * faults and is emulated from the faulting instruction bytes.  This decoder is
 * the single place that decides what the instruction means: kind, access
 * direction, width, destination register and effective address.  It is kept
 * free of signal/ucontext state so it can be regression-tested against real
 * instruction encodings.
 */

typedef enum {
    LWK_MEM_OPERAND_ACCESS_NONE = 0,
    LWK_MEM_OPERAND_ACCESS_READ,
    LWK_MEM_OPERAND_ACCESS_WRITE,
} lwk_mem_operand_access_t;

typedef enum {
    LWK_MEM_OPERAND_NONE = 0,
    LWK_MEM_OPERAND_GPR,            /* mov r/m <- reg, mov reg <- r/m */
    LWK_MEM_OPERAND_MOVE_EXTEND,    /* movzx / movsx */
    LWK_MEM_OPERAND_SIGN_EXTEND_32, /* movsxd r64, r/m32 */
    LWK_MEM_OPERAND_COMPARE,        /* cmp r/m, reg or cmp reg, r/m */
    LWK_MEM_OPERAND_IMMEDIATE,      /* group 1 (80/81/83) with r/m */
    LWK_MEM_OPERAND_IMMEDIATE_STORE,/* mov r/m, imm8/imm32 */
    LWK_MEM_OPERAND_CMPXCHG,        /* lock cmpxchg r/m, reg */
    LWK_MEM_OPERAND_SSE,            /* movups/movaps/movdqa/movdqu/movsd/movss */
} lwk_mem_operand_kind_t;

typedef struct {
    lwk_mem_operand_kind_t kind;
    lwk_mem_operand_access_t access;
    unsigned width;               /* memory operand width in bytes */
    unsigned register_index;      /* GPR or XMM destination/source index */
    unsigned immediate_width;     /* encoded immediate bytes (0 if none) */
    int sse;                      /* operand lives in an XMM register */
    int sse_alignment_required;   /* movaps/movdqa */
    int mandatory_prefix;         /* 0, 0x66, 0xF2 or 0xF3 */
    int operand16;                /* 0x66 operand-size prefix */
    int two_byte;                 /* 0x0F escape */
    int swap_operands;            /* cmp reg, r/m: left is the register */
    int immediate_compare;        /* group 1 /7: right operand is an immediate */
    uint8_t opcode;
    uint8_t opcode2;
    uint8_t modrm;
    size_t length;                /* encoded bytes consumed */
    size_t immediate_offset;      /* offset of the encoded immediate */
    uint64_t effective_address;   /* guest VA of the memory operand */
} lwk_mem_operand_t;

/* Decode the faulting instruction at `code`.  regs[] holds the 16 GPRs in
 * architectural order (rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8..r15) at the
 * faulting instruction; rip is its address.
 *
 * Returns 0 when a memory operand is recognised (out->kind != NONE) and -1
 * otherwise.  A recognised instruction with an immediate that overruns
 * `available` is rejected too.
 */
int lwk_guest_memory_operand_decode(const uint8_t* code, size_t available,
                                   const uint64_t regs[16], uint64_t rip,
                                   lwk_mem_operand_t* out);

const char* lwk_mem_kind_name(lwk_mem_operand_kind_t kind);
const char* lwk_mem_operand_access_name(lwk_mem_operand_access_t access);

#ifdef __cplusplus
}
#endif

#endif
