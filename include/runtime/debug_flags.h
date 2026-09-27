#ifndef LWK_DEBUG_FLAGS_H
#define LWK_DEBUG_FLAGS_H

#include <stdint.h>

#define LWK_X86_EFLAGS_TF UINT64_C(0x100)
#define LWK_X86_DR6_BS UINT64_C(0x4000)

typedef struct {
    uint64_t guest_rflags;
    uint64_t physical_rflags;
    uint64_t tracer_forced_mask;
    uint64_t guest_dr6;
} LWK_DEBUG_FLAGS_STATE;

void lwk_debug_flags_init(LWK_DEBUG_FLAGS_STATE* state, uint64_t physical_rflags);
void lwk_debug_flags_init_with_guest(LWK_DEBUG_FLAGS_STATE* state,
                                     uint64_t guest_rflags,
                                     uint64_t physical_rflags);
void lwk_debug_flags_set_tracer(LWK_DEBUG_FLAGS_STATE* state, int enabled);
uint64_t lwk_debug_flags_guest_visible(const LWK_DEBUG_FLAGS_STATE* state);
uint64_t lwk_debug_flags_resume(const LWK_DEBUG_FLAGS_STATE* state);
void lwk_debug_flags_guest_restore(LWK_DEBUG_FLAGS_STATE* state, uint64_t guest_rflags);
void lwk_debug_flags_iret_restore(LWK_DEBUG_FLAGS_STATE* state, uint64_t frame_rflags);
void lwk_debug_flags_observe(LWK_DEBUG_FLAGS_STATE* state, uint64_t physical_rflags);
uint64_t lwk_debug_flags_note_trap(LWK_DEBUG_FLAGS_STATE* state,
                                   uint64_t physical_rflags,
                                   int* tracer_owned,
                                   int* guest_owned);

#endif
