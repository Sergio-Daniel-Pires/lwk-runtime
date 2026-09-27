#ifndef LWK_THREAD_ENVIRONMENT_H
#define LWK_THREAD_ENVIRONMENT_H

#include "nt/ntdef.h"

typedef enum _KPROCESSOR_MODE {
    KernelMode = 0,
    UserMode = 1,
} KPROCESSOR_MODE;

typedef struct {
    uint8_t irql;
    int previous_mode_valid;
    KPROCESSOR_MODE previous_mode;
    uint64_t guest_kthread_va;
    uint64_t guest_process_va;
    int system_thread;
    int apcs_disabled;
    uint64_t gs18;
    uint64_t gs28;
    uint64_t gs30;
    uint64_t gs60;
    uint64_t gs188;
} LWK_THREAD_CONTEXT;

KPROCESSOR_MODE runtime_get_previous_mode(void);
void runtime_set_previous_mode(KPROCESSOR_MODE mode);
void runtime_reset_thread_environment(void);
LWK_THREAD_CONTEXT* lwk_current_thread_context(void);
void lwk_bind_thread_context(const LWK_THREAD_CONTEXT* context);
void lwk_bind_driver_entry_thread_profile(uint8_t irql, int previous_mode_valid,
                                          KPROCESSOR_MODE previous_mode,
                                          uint64_t gs18, uint64_t gs28,
                                          uint64_t gs30, uint64_t gs60,
                                          uint64_t gs188);
uint64_t lwk_current_gs_field(unsigned offset);
void lwk_set_current_irql(uint8_t irql);
uint8_t lwk_get_current_irql(void);

__attribute__((ms_abi)) char ExGetPreviousMode(void);

#endif
