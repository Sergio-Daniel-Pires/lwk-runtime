#ifndef LWK_SCHEDULER_H
#define LWK_SCHEDULER_H

#include "nt/ntdef.h"
#include <stdint.h>

typedef void (*LWK_SCHEDULER_ROUTINE)(void* context);
typedef int (*LWK_SCHEDULER_WAIT_READY)(void* context);


void lwk_scheduler_reset(void);
NTSTATUS lwk_scheduler_enqueue(LWK_SCHEDULER_ROUTINE routine, void* context);
NTSTATUS lwk_scheduler_enqueue_guest(uint64_t entry, uint64_t context,
                                     uint64_t guest_ethread);
size_t lwk_scheduler_run(void);
size_t lwk_scheduler_pending(void);
void lwk_scheduler_tick(void);
void lwk_scheduler_terminate_current(NTSTATUS status);
int lwk_scheduler_current_terminated(void);
int lwk_scheduler_in_guest_thread(void);
void lwk_scheduler_yield_current(void);
int lwk_scheduler_block_current(LWK_SCHEDULER_WAIT_READY ready, void* context);
int lwk_scheduler_block_current_deadline(LWK_SCHEDULER_WAIT_READY ready,
                                         void* context, uint64_t deadline_ns);
void lwk_scheduler_wake_all(void);
void lwk_scheduler_set_stack_hook(void (*hook)(const void* stack));
void lwk_scheduler_set_wait_ready_hook(void* unused);

#endif
