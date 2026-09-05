#ifndef LWK_THREAD_ENVIRONMENT_H
#define LWK_THREAD_ENVIRONMENT_H

#include "nt/ntdef.h"

typedef enum _KPROCESSOR_MODE {
    KernelMode = 0,
    UserMode = 1,
} KPROCESSOR_MODE;

KPROCESSOR_MODE runtime_get_previous_mode(void);
void runtime_set_previous_mode(KPROCESSOR_MODE mode);
void runtime_reset_thread_environment(void);

__attribute__((ms_abi)) char ExGetPreviousMode(void);

#endif
