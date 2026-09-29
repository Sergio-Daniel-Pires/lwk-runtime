#ifndef LWK_SCHEDULER_H
#define LWK_SCHEDULER_H

#include "nt/ntdef.h"

typedef void (*LWK_SCHEDULER_ROUTINE)(void* context);

void lwk_scheduler_reset(void);
NTSTATUS lwk_scheduler_enqueue(LWK_SCHEDULER_ROUTINE routine, void* context);
size_t lwk_scheduler_run(void);
size_t lwk_scheduler_pending(void);
void lwk_scheduler_terminate_current(NTSTATUS status);
int lwk_scheduler_current_terminated(void);

#endif
