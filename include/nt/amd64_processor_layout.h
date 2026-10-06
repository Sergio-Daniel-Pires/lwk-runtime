#ifndef LWK_AMD64_PROCESSOR_LAYOUT_H
#define LWK_AMD64_PROCESSOR_LAYOUT_H

#include <stdint.h>

/* Windows AMD64 user VA ceiling (exclusive comparison uses the inclusive
 * MmHighestUserAddress value in the kernel profile). */
#define LWK_AMD64_DEFAULT_HIGHEST_USER_ADDRESS UINT64_C(0x00007FFFFFFEFFFF)

typedef struct _LWK_AMD64_PROCESSOR_LAYOUT {
    uint32_t kpcr_self;
    uint32_t kpcr_current_prcb;
    uint32_t kpcr_lock_array;
    uint32_t kpcr_used_self;
    uint32_t kpcr_prcb_embedded;
    uint32_t kprcb_current_thread;
    uint32_t kprcb_next_thread;
    uint32_t kprcb_idle_thread;
    uint32_t kprcb_lock_queue;
    uint32_t lock_queue_count;
    uint32_t lock_queue_entry_size;
    uint32_t lock_queue_next_offset;
    uint32_t lock_queue_lock_offset;
} LWK_AMD64_PROCESSOR_LAYOUT;

enum {
    LWK_LOCK_QUEUE_DISPATCHER = 0,
    LWK_LOCK_QUEUE_EXPANSION,
    LWK_LOCK_QUEUE_PFN,
    LWK_LOCK_QUEUE_SYSTEM_SPACE,
    LWK_LOCK_QUEUE_VACB,
    LWK_LOCK_QUEUE_MASTER,
    LWK_LOCK_QUEUE_NONPAGED_POOL,
    LWK_LOCK_QUEUE_IO_CANCEL,
    LWK_LOCK_QUEUE_WORK_QUEUE,
    LWK_LOCK_QUEUE_COUNT,
};

const LWK_AMD64_PROCESSOR_LAYOUT* lwk_amd64_processor_layout(void);

#endif
