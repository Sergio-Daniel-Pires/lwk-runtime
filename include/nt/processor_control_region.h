#ifndef LWK_PROCESSOR_CONTROL_REGION_H
#define LWK_PROCESSOR_CONTROL_REGION_H

#include "driver/driver_entry_env.h"
#include "nt/amd64_processor_layout.h"
#include "nt/module_runtime.h"

typedef struct _LWK_KSPIN_LOCK_QUEUE64 {
    uint64_t next;
    uint64_t lock;
} LWK_KSPIN_LOCK_QUEUE64;

_Static_assert(sizeof(LWK_KSPIN_LOCK_QUEUE64) == 0x10, "KSPIN_LOCK_QUEUE size");

typedef struct _LWK_PROCESSOR_REGION {
    LWK_GUEST_OBJECT arena;
    uint64_t kpcr_guest;
    uint64_t kprcb_guest;
    uint64_t lock_array_guest;
} LWK_PROCESSOR_REGION;

typedef struct _LWK_PROCESSOR_STATE {
    const LWK_AMD64_PROCESSOR_LAYOUT* layout;
    LWK_PROCESSOR_REGION region;
    LWK_GUEST_OBJECT lock_objects[LWK_LOCK_QUEUE_COUNT];
    LWK_MODULE_RUNTIME lock_runtime;
    uint8_t lock_runtime_valid;
    uint64_t current_thread_guest;
    uint64_t idle_thread_guest;
} LWK_PROCESSOR_STATE;

int lwk_processor_state_create(LWK_PROCESSOR_STATE* state);
NTSTATUS lwk_processor_state_materialize(LWK_PROCESSOR_STATE* state);
NTSTATUS lwk_processor_state_bind_current_thread(LWK_PROCESSOR_STATE* state,
                                                  uint64_t kthread_guest);
NTSTATUS lwk_processor_state_validate(const LWK_PROCESSOR_STATE* state);

#endif
