#ifndef LWK_PRIVILEGED_REGISTER_H
#define LWK_PRIVILEGED_REGISTER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Privileged register moves (CR/DR) are legal for Windows kernel code but
 * fault in the user-mode harness.  This decoder is the pure, testable part:
 * the signal handler applies the move using the modeled register file. */

typedef enum {
    LWK_PRIV_REG_NONE = 0,
    LWK_PRIV_REG_READ_CR,   /* 0F 20 /r: mov r64, CRn */
    LWK_PRIV_REG_WRITE_CR,  /* 0F 22 /r: mov CRn, r64 */
    LWK_PRIV_REG_READ_DR,   /* 0F 21 /r: mov r64, DRn */
    LWK_PRIV_REG_WRITE_DR,  /* 0F 23 /r: mov DRn, r64 */
} lwk_priv_reg_kind_t;

typedef struct {
    lwk_priv_reg_kind_t kind;
    unsigned index;          /* CRn or DRn (0..15) */
    unsigned gpr;            /* architectural GPR index (rax=0, ..., r15=15) */
    size_t length;           /* encoded length, including prefixes */
} lwk_priv_reg_access_t;

/* Returns 0 and fills `out` for a recognized register move, -1 otherwise. */
int lwk_privileged_register_decode(const uint8_t* code, size_t available,
                                   lwk_priv_reg_access_t* out);

const char* lwk_priv_reg_kind_name(lwk_priv_reg_kind_t kind);

#ifdef __cplusplus
}
#endif

#endif
