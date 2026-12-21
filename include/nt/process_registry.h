#ifndef LWK_PROCESS_REGISTRY_H
#define LWK_PROCESS_REGISTRY_H

#include "nt/ntdef.h"
#include <stddef.h>
#include <stdint.h>

typedef enum _LWK_THREAD_STATE { LWK_THREAD_CREATED, LWK_THREAD_RUNNING,
                                 LWK_THREAD_TERMINATED } LWK_THREAD_STATE;

typedef struct _LWK_THREAD_RECORD {
    uint64_t guest_ethread;
    uint64_t guest_kthread;
    uint64_t tid;
    uint64_t pid;
    void (*start_routine)(void*);
    void* start_context;
    LWK_THREAD_STATE state;
} LWK_THREAD_RECORD;

void lwk_process_registry_reset(void);
int lwk_process_registry_add_thread(const LWK_THREAD_RECORD* thread);
int lwk_process_registry_get_thread(uint64_t tid, LWK_THREAD_RECORD* out);
size_t lwk_process_registry_thread_count(void);
int lwk_process_registry_get_thread_at(size_t index, LWK_THREAD_RECORD* out);
int lwk_process_registry_find_thread_by_guest(uint64_t guest_ethread,
                                              uint64_t guest_kthread,
                                              LWK_THREAD_RECORD* out);
int lwk_process_registry_set_thread_state(uint64_t guest_ethread,
                                          LWK_THREAD_STATE state);

#endif
