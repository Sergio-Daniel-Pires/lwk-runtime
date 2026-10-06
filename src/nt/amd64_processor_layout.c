#include "nt/amd64_processor_layout.h"

static const LWK_AMD64_PROCESSOR_LAYOUT g_amd64_layout = {
    .kpcr_self = 0x18,
    .kpcr_current_prcb = 0x20,
    .kpcr_lock_array = 0x28,
    .kpcr_used_self = 0x30,
    .kpcr_prcb_embedded = 0x180,
    .kprcb_current_thread = 0x08,
    .kprcb_lock_queue = 0x670,
    .lock_queue_count = LWK_LOCK_QUEUE_COUNT,
    .lock_queue_entry_size = 0x10,
    .lock_queue_next_offset = 0,
    .lock_queue_lock_offset = 0x08,
};

const LWK_AMD64_PROCESSOR_LAYOUT* lwk_amd64_processor_layout(void) {
    return &g_amd64_layout;
}
