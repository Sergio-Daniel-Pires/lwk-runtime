#include "nt/guest_memory_operand.h"

#include <string.h>

static uint64_t arch_reg(const uint64_t regs[16], unsigned index) {
    return regs[index & 15];
}

const char* lwk_mem_kind_name(lwk_mem_operand_kind_t kind) {
    switch (kind) {
        case LWK_MEM_OPERAND_GPR: return "GPR";
        case LWK_MEM_OPERAND_MOVE_EXTEND: return "MOVE_EXTEND";
        case LWK_MEM_OPERAND_SIGN_EXTEND_32: return "SIGN_EXTEND_32";
        case LWK_MEM_OPERAND_COMPARE: return "COMPARE";
        case LWK_MEM_OPERAND_IMMEDIATE: return "IMMEDIATE";
        case LWK_MEM_OPERAND_IMMEDIATE_STORE: return "IMMEDIATE_STORE";
        case LWK_MEM_OPERAND_CMPXCHG: return "CMPXCHG";
        case LWK_MEM_OPERAND_SSE: return "SSE";
        default: return "NONE";
    }
}

const char* lwk_mem_operand_access_name(lwk_mem_operand_access_t access) {
    switch (access) {
        case LWK_MEM_OPERAND_ACCESS_READ: return "READ";
        case LWK_MEM_OPERAND_ACCESS_WRITE: return "WRITE";
        default: return "NONE";
    }
}

int lwk_guest_memory_operand_decode(const uint8_t* code, size_t available,
                                    const uint64_t regs[16], uint64_t rip,
                                    lwk_mem_operand_t* out) {
    if (!code || !regs || !out || available < 2) return -1;
    memset(out, 0, sizeof(*out));

    size_t off = 0;
    int operand16 = 0;
    int mandatory = 0;
    for (unsigned guard = 0; guard < 4 && off < available; ++guard) {
        uint8_t b = code[off];
        if (b == 0x66) {
            operand16 = 1;
            if (!mandatory) mandatory = 0x66;
            ++off;
            continue;
        }
        if (b == 0xF2 || b == 0xF3) {
            mandatory = b;
            ++off;
            continue;
        }
        if (b == 0xF0) { ++off; continue; }
        break;
    }
    if (off + 2 > available) return -1;

    uint8_t rex = 0;
    if ((code[off] & 0xF0) == 0x40) rex = code[off++];
    if (off >= available) return -1;
    uint8_t opcode = code[off++];
    uint8_t opcode2 = 0;
    int two_byte = opcode == 0x0F;
    if (two_byte) {
        if (off >= available) return -1;
        opcode2 = code[off++];
    }

    lwk_mem_operand_kind_t kind = LWK_MEM_OPERAND_NONE;
    lwk_mem_operand_access_t access = LWK_MEM_OPERAND_ACCESS_NONE;
    unsigned width = operand16 ? 2 : 8;
    unsigned immediate_width = 0;
    int sse = 0;
    int sse_alignment = 0;
    int swap = 0;
    int immediate_compare = 0;

    const int is_compare_op = opcode == 0x39 || opcode == 0x3B;
    const int is_immediate_group = opcode == 0x80 || opcode == 0x81 ||
                                   opcode == 0x83;
    const int is_movsxd = opcode == 0x63;
    const int is_cmpxchg = two_byte && opcode2 == 0xB1;
    const int is_sse_load = two_byte &&
        (opcode2 == 0x10 || opcode2 == 0x28 || opcode2 == 0x6F);
    const int is_sse_store = two_byte &&
        (opcode2 == 0x11 || opcode2 == 0x29 || opcode2 == 0x7F);

    if (is_cmpxchg) {
        kind = LWK_MEM_OPERAND_CMPXCHG;
        access = LWK_MEM_OPERAND_ACCESS_WRITE;
        width = (rex & 8) ? 8 : (operand16 ? 2 : 4);
    } else if (is_sse_load || is_sse_store) {
        kind = LWK_MEM_OPERAND_SSE;
        access = is_sse_store ? LWK_MEM_OPERAND_ACCESS_WRITE : LWK_MEM_OPERAND_ACCESS_READ;
        sse = 1;
        width = 16;
        if (mandatory == 0xF2)
            width = 8;                       /* movsd */
        else if (mandatory == 0xF3 &&
                 (opcode2 == 0x10 || opcode2 == 0x11))
            width = 4;                       /* movss */
        sse_alignment = opcode2 == 0x28 || opcode2 == 0x29 ||
                        opcode2 == 0x6F || opcode2 == 0x7F;
    } else if (is_immediate_group) {
        kind = LWK_MEM_OPERAND_IMMEDIATE;
        access = LWK_MEM_OPERAND_ACCESS_WRITE;       /* decided below by modrm.reg */
        width = opcode == 0x80 ? 1 : (rex & 8 ? 8 : (operand16 ? 2 : 4));
        if (opcode == 0x83) width = rex & 8 ? 8 : (operand16 ? 2 : 4);
        if (opcode == 0x80) immediate_width = 1;
        else if (opcode == 0x83) immediate_width = 1;
        else immediate_width = operand16 ? 2 : 4;
    } else if (is_compare_op) {
        kind = LWK_MEM_OPERAND_COMPARE;
        access = LWK_MEM_OPERAND_ACCESS_READ;
        width = (rex & 8) ? 8 : (operand16 ? 2 : 4);
        swap = opcode == 0x3B;
    } else if (is_movsxd) {
        kind = LWK_MEM_OPERAND_SIGN_EXTEND_32;
        access = LWK_MEM_OPERAND_ACCESS_READ;
        width = 4;
    } else if (two_byte && (opcode2 == 0xB6 || opcode2 == 0xB7 ||
                            opcode2 == 0xBE || opcode2 == 0xBF)) {
        kind = LWK_MEM_OPERAND_MOVE_EXTEND;
        access = LWK_MEM_OPERAND_ACCESS_READ;
        width = (opcode2 == 0xB6 || opcode2 == 0xBE) ? 1 : 2;
    } else if (opcode == 0x8A || opcode == 0x8B) {
        kind = LWK_MEM_OPERAND_GPR;
        access = LWK_MEM_OPERAND_ACCESS_READ;
        width = opcode == 0x8A ? 1 : ((rex & 8) ? 8 : (operand16 ? 2 : 4));
    } else if (opcode == 0x88 || opcode == 0x89) {
        kind = LWK_MEM_OPERAND_GPR;
        access = LWK_MEM_OPERAND_ACCESS_WRITE;
        width = opcode == 0x88 ? 1 : ((rex & 8) ? 8 : (operand16 ? 2 : 4));
    } else if (opcode == 0xC6 || opcode == 0xC7) {
        kind = LWK_MEM_OPERAND_IMMEDIATE_STORE;
        access = LWK_MEM_OPERAND_ACCESS_WRITE;
        if (opcode == 0xC6) {
            width = 1;
            immediate_width = 1;
        } else {
            width = rex & 8 ? 8 : (operand16 ? 2 : 4);
            immediate_width = operand16 ? 2 : 4;
        }
    } else {
        return -1;
    }

    if (off >= available) return -1;
    uint8_t modrm = code[off++];
    unsigned mod = modrm >> 6;
    unsigned reg_field = (modrm >> 3) & 7;
    unsigned reg = reg_field | ((rex & 4) ? 8 : 0);
    unsigned rm = (modrm & 7) | ((rex & 1) ? 8 : 0);
    if (mod == 3) return -1;

    if (kind == LWK_MEM_OPERAND_IMMEDIATE) {
        /* Only the /7 encoding of group 1 is a comparison.  The other entries
         * (add/or/adc/sbb/and/sub/xor with a memory destination) are writes
         * that this decoder does not emulate. */
        if (reg_field != 7) return -1;
        kind = LWK_MEM_OPERAND_COMPARE;
        access = LWK_MEM_OPERAND_ACCESS_READ;
        immediate_compare = 1;
    }

    uint64_t ea = 0;
    if ((rm & 7) == 4) {
        if (off >= available) return -1;
        uint8_t sib = code[off++];
        unsigned scale = sib >> 6;
        unsigned index = ((sib >> 3) & 7) | ((rex & 2) ? 8 : 0);
        unsigned base = (sib & 7) | ((rex & 1) ? 8 : 0);
        if ((sib & 7) == 5 && mod == 0) {
            if (off + 4 > available) return -1;
            int32_t disp;
            memcpy(&disp, code + off, sizeof(disp));
            off += sizeof(disp);
            ea = rip + off + (uint64_t)(int64_t)disp;
        } else {
            ea = arch_reg(regs, base);
            /* SIB index field=4 means no index unless REX.X selects R12. */
            if (((sib >> 3) & 7) != 4 || (rex & 2))
                ea += arch_reg(regs, index) << scale;
        }
    } else if ((rm & 7) == 5 && mod == 0) {
        if (off + 4 > available) return -1;
        int32_t disp;
        memcpy(&disp, code + off, sizeof(disp));
        off += sizeof(disp);
        ea = rip + off + (uint64_t)(int64_t)disp;
    } else {
        ea = arch_reg(regs, rm);
    }
    if (mod == 1) {
        if (off >= available) return -1;
        int8_t disp = (int8_t)code[off++];
        ea += (uint64_t)(int64_t)disp;
    }
    if (mod == 2) {
        if (off + 4 > available) return -1;
        int32_t disp;
        memcpy(&disp, code + off, sizeof(disp));
        off += sizeof(disp);
        ea += (uint64_t)(int64_t)disp;
    }
    if (sse_alignment && (ea & 0x0F) != 0) return -1;

    size_t immediate_offset = off;
    if (immediate_width && off + immediate_width > available) return -1;
    off += immediate_width;

    out->kind = kind;
    out->access = access;
    out->width = width;
    out->register_index = reg;
    out->immediate_width = immediate_width;
    out->sse = sse;
    out->sse_alignment_required = sse_alignment;
    out->mandatory_prefix = mandatory;
    out->operand16 = operand16;
    out->two_byte = two_byte;
    out->swap_operands = swap;
    out->opcode = opcode;
    out->opcode2 = opcode2;
    out->modrm = modrm;
    out->length = off;
    out->immediate_offset = immediate_offset;
    out->immediate_compare = immediate_compare;
    out->effective_address = ea;
    return 0;
}
