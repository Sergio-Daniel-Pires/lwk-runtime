#ifndef LWK_GUEST_EXCEPTION_H
#define LWK_GUEST_EXCEPTION_H

#include "nt/ntdef.h"
#include <stdint.h>

typedef enum _LWK_GUEST_EXCEPTION_CODE {
    LWK_EXCEPTION_UD,
    LWK_EXCEPTION_GP,
    LWK_EXCEPTION_PF,
    LWK_EXCEPTION_DE,
    LWK_EXCEPTION_INVALID_MSR,
    LWK_EXCEPTION_INVALID_ACCESS,
    LWK_EXCEPTION_DB,
    LWK_EXCEPTION_BREAKPOINT
} LWK_GUEST_EXCEPTION_CODE;

typedef struct _LWK_GUEST_EXCEPTION {
    LWK_GUEST_EXCEPTION_CODE code;
    uint64_t rip;
    uint64_t address;
    uint64_t error_code;
    uint8_t is_write;
    uint8_t is_user;
} LWK_GUEST_EXCEPTION;

typedef int (*LWK_GUEST_EXCEPTION_HANDLER)(const LWK_GUEST_EXCEPTION* exception,
                                           void* context);

void lwk_guest_exception_reset(void);
int lwk_guest_exception_register(LWK_GUEST_EXCEPTION_HANDLER handler, void* context);
int lwk_guest_exception_dispatch(const LWK_GUEST_EXCEPTION* exception);

#endif
