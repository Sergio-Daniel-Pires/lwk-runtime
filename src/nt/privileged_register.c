#include "nt/privileged_register.h"

#include <string.h>

const char* lwk_priv_reg_kind_name(lwk_priv_reg_kind_t kind) {
    switch (kind) {
        case LWK_PRIV_REG_READ_CR: return "READ_CR";
        case LWK_PRIV_REG_WRITE_CR: return "WRITE_CR";
        case LWK_PRIV_REG_READ_DR: return "READ_DR";
        case LWK_PRIV_REG_WRITE_DR: return "WRITE_DR";
        default: return "NONE";
    }
}

int lwk_privileged_register_decode(const uint8_t* code, size_t available,
                                   lwk_priv_reg_access_t* out) {
    if (!code || !out || available < 3) return -1;
    memset(out, 0, sizeof(*out));
    size_t off = 0;
    int lock = 0;
    uint8_t rex = 0;
    if (code[off] == 0xF0) { lock = 1; ++off; }
    if ((code[off] & 0xF0) == 0x40) rex = code[off++];
    if (off + 2 > available) return -1;
    if (code[off] != 0x0F) return -1;
    uint8_t opcode = code[off + 1];
    if (opcode != 0x20 && opcode != 0x21 && opcode != 0x22 && opcode != 0x23)
        return -1;
    off += 2;
    if (off >= available) return -1;
    uint8_t modrm = code[off++];
    if ((modrm >> 6) != 3) return -1;   /* register form only */

    unsigned reg_field = (modrm >> 3) & 7;
    unsigned gpr = (modrm & 7) | ((rex & 1) ? 8 : 0);
    unsigned index = reg_field | ((rex & 4) ? 8 : 0);
    /* LOCK 0F 20..23 selects CR8/DR8; the encoding only allows CR8 this way. */
    if (lock) index = 8;

    switch (opcode) {
        case 0x20: out->kind = LWK_PRIV_REG_READ_CR; break;
        case 0x22: out->kind = LWK_PRIV_REG_WRITE_CR; break;
        case 0x21: out->kind = LWK_PRIV_REG_READ_DR; break;
        default: out->kind = LWK_PRIV_REG_WRITE_DR; break;
    }
    if (lock && opcode != 0x20 && opcode != 0x22) return -1;
    out->index = index;
    out->gpr = gpr;
    out->length = off;
    return 0;
}
