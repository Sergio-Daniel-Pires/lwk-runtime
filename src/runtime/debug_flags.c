#include "runtime/debug_flags.h"

static uint64_t tracer_mask(const LWK_DEBUG_FLAGS_STATE* state) {
    return state ? state->tracer_forced_mask : 0;
}

void lwk_debug_flags_init(LWK_DEBUG_FLAGS_STATE* state, uint64_t physical_rflags) {
    if (!state) return;
    lwk_debug_flags_init_with_guest(state,
                                    physical_rflags & ~LWK_X86_EFLAGS_TF,
                                    physical_rflags);
}

void lwk_debug_flags_init_with_guest(LWK_DEBUG_FLAGS_STATE* state,
                                     uint64_t guest_rflags,
                                     uint64_t physical_rflags) {
    if (!state) return;
    state->guest_rflags = guest_rflags;
    state->physical_rflags = physical_rflags;
    state->tracer_forced_mask = (physical_rflags & ~guest_rflags) & LWK_X86_EFLAGS_TF;
    state->guest_dr6 = 0;
}

void lwk_debug_flags_set_tracer(LWK_DEBUG_FLAGS_STATE* state, int enabled) {
    if (!state) return;
    if (enabled) state->tracer_forced_mask |= LWK_X86_EFLAGS_TF;
    else state->tracer_forced_mask &= ~LWK_X86_EFLAGS_TF;
    state->physical_rflags = lwk_debug_flags_resume(state);
}

uint64_t lwk_debug_flags_guest_visible(const LWK_DEBUG_FLAGS_STATE* state) {
    return state ? state->guest_rflags : 0;
}

uint64_t lwk_debug_flags_resume(const LWK_DEBUG_FLAGS_STATE* state) {
    if (!state) return 0;
    return state->guest_rflags | tracer_mask(state);
}

void lwk_debug_flags_guest_restore(LWK_DEBUG_FLAGS_STATE* state, uint64_t guest_rflags) {
    if (!state) return;
    state->guest_rflags = guest_rflags;
    /* A guest-written TF is no longer tracer-owned. */
    if (guest_rflags & LWK_X86_EFLAGS_TF)
        state->tracer_forced_mask &= ~LWK_X86_EFLAGS_TF;
    state->physical_rflags = lwk_debug_flags_resume(state);
}

void lwk_debug_flags_iret_restore(LWK_DEBUG_FLAGS_STATE* state, uint64_t frame_rflags) {
    lwk_debug_flags_guest_restore(state, frame_rflags);
}

void lwk_debug_flags_observe(LWK_DEBUG_FLAGS_STATE* state, uint64_t physical_rflags) {
    if (!state) return;
    state->physical_rflags = physical_rflags;
    state->guest_rflags = physical_rflags & ~tracer_mask(state);
}

uint64_t lwk_debug_flags_note_trap(LWK_DEBUG_FLAGS_STATE* state,
                                   uint64_t physical_rflags,
                                   int* tracer_owned,
                                   int* guest_owned) {
    if (!state) return 0;
    lwk_debug_flags_observe(state, physical_rflags);
    if (tracer_owned) *tracer_owned = (state->tracer_forced_mask & LWK_X86_EFLAGS_TF) != 0;
    if (guest_owned) *guest_owned = (state->guest_rflags & LWK_X86_EFLAGS_TF) != 0;
    if (state->guest_rflags & LWK_X86_EFLAGS_TF)
        state->guest_dr6 |= LWK_X86_DR6_BS;
    return state->guest_dr6;
}
