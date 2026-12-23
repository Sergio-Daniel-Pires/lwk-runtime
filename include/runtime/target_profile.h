#ifndef LWK_RUNTIME_TARGET_PROFILE_H
#define LWK_RUNTIME_TARGET_PROFILE_H

#include "pe/pe_loader.h"

#include <stddef.h>
#include <stdint.h>

#define LWK_TARGET_PROFILE_MAX_GAPS 16

typedef struct {
    uint64_t rip_rva;
    uint64_t writer_value;
    uint64_t observed_value;
    uint64_t required_mask;
} LWK_TARGET_GAP_PROFILE;

typedef struct {
    uint64_t trace_start_rva;
    uint64_t candidate_read_rva;
    uint64_t cmov_gate_rva;
    uint64_t route_r15_bt_rva;
    uint64_t selector_store_rva;
    uint64_t dispatcher_rva;
    uint64_t continuation_context_rva;
    uint64_t continuation_base_rva;
    uint64_t continuation_read_rva;
    uint64_t continuation_writer_rva;
    uint64_t pool_decode_rva;
    uint64_t state_selector_offset;
    uint64_t state_base_offset;
    size_t gap_count;
    LWK_TARGET_GAP_PROFILE gaps[LWK_TARGET_PROFILE_MAX_GAPS];
} LWK_TARGET_PROFILE;

extern uint64_t g_image_preferred_base;
extern LWK_TARGET_PROFILE g_target_profile;

int load_target_profile(const PE_IMAGE* image);

#endif /* LWK_RUNTIME_TARGET_PROFILE_H */
