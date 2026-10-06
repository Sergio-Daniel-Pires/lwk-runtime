#include "runtime/debug_flags.h"

static uint64_t tracer_mask(const LWK_DEBUG_FLAGS_STATE* state) {
    return state ? state->tracer_forced_mask : 0;
}

static LWK_DEBUG_FLAGS_TF_AUDIT g_tf_audit = 0;

void lwk_debug_flags_set_tf_audit(LWK_DEBUG_FLAGS_TF_AUDIT audit) {
    g_tf_audit = audit;
}

static void audit_guest_tf_transition(const char* reason, uint64_t old_guest,
                                      uint64_t new_guest, uint64_t physical,
                                      uint64_t mask) {
    if (g_tf_audit && !(old_guest & LWK_X86_EFLAGS_TF) &&
        (new_guest & LWK_X86_EFLAGS_TF))
        g_tf_audit(reason, old_guest, new_guest, physical, mask);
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
    uint64_t old_guest = state->guest_rflags;
    state->guest_rflags = guest_rflags;
    state->physical_rflags = physical_rflags;
    state->tracer_forced_mask = (physical_rflags & ~guest_rflags) & LWK_X86_EFLAGS_TF;
    state->guest_dr6 = 0;
    audit_guest_tf_transition("init_with_guest", old_guest, state->guest_rflags,
                              state->physical_rflags, state->tracer_forced_mask);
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
    uint64_t old_guest = state->guest_rflags;
    state->guest_rflags = guest_rflags;
    /* A guest-written TF is no longer tracer-owned. */
    if (guest_rflags & LWK_X86_EFLAGS_TF)
        state->tracer_forced_mask &= ~LWK_X86_EFLAGS_TF;
    state->physical_rflags = lwk_debug_flags_resume(state);
    audit_guest_tf_transition("guest_restore", old_guest, state->guest_rflags,
                              state->physical_rflags, state->tracer_forced_mask);
}

void lwk_debug_flags_iret_restore(LWK_DEBUG_FLAGS_STATE* state, uint64_t frame_rflags) {
    lwk_debug_flags_guest_restore(state, frame_rflags);
}

uint64_t lwk_debug_flags_apply_guest_flags(LWK_DEBUG_FLAGS_STATE* state,
                                           uint64_t guest_rflags) {
    if (!state) return guest_rflags;
    uint64_t applied = guest_rflags;
    /* TF ownership rule: a TF that the guest did not already own and that the
     * tracer was forcing is the tracer's single-step bit, not guest state. */
    if ((guest_rflags & LWK_X86_EFLAGS_TF) &&
        !(state->guest_rflags & LWK_X86_EFLAGS_TF) &&
        (state->tracer_forced_mask & LWK_X86_EFLAGS_TF)) {
        applied &= ~LWK_X86_EFLAGS_TF;
    }
    lwk_debug_flags_guest_restore(state, applied);
    return applied;
}

void lwk_debug_flags_observe(LWK_DEBUG_FLAGS_STATE* state, uint64_t physical_rflags) {
    if (!state) return;
    uint64_t old_guest = state->guest_rflags;
    /* TF ownership rule: the guest owns TF only when guest_rflags already says
     * so (recorded by a guest popfq/iret restore).  A physical TF that appears
     * without guest ownership and without a recorded tracer mask is the
     * tracer's single-step bit, not guest state; claim it for the tracer so it
     * cannot be promoted into guest_rflags. */
    if ((physical_rflags & LWK_X86_EFLAGS_TF) &&
        !(state->guest_rflags & LWK_X86_EFLAGS_TF) &&
        !(state->tracer_forced_mask & LWK_X86_EFLAGS_TF)) {
        state->tracer_forced_mask |= LWK_X86_EFLAGS_TF;
    }
    state->physical_rflags = physical_rflags;
    state->guest_rflags = physical_rflags & ~tracer_mask(state);
    audit_guest_tf_transition("observe", old_guest, state->guest_rflags,
                              state->physical_rflags, state->tracer_forced_mask);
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
