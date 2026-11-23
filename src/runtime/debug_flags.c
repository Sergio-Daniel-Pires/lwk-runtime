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
    state->tracer_step_enabled = (state->tracer_forced_mask & LWK_X86_EFLAGS_TF) != 0;
    state->guest_dr6 = 0;
    audit_guest_tf_transition("init_with_guest", old_guest, state->guest_rflags,
                              state->physical_rflags, state->tracer_forced_mask);
}

void lwk_debug_flags_set_tracer(LWK_DEBUG_FLAGS_STATE* state, int enabled) {
    if (!state) return;
    state->tracer_step_enabled = enabled != 0;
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
    /* Guest TF ownership and tracer single-step are independent.  A guest
     * flags restore changes architectural state only; it must not stop the
     * tracer from single-stepping.  The physical TF is their OR at resume.
     *
     * While the tracer owns TF, no restore may put it into the guest image --
     * not even one that was already carrying it.  A guest POPFQ/IRET that
     * restores a flags image containing TF would otherwise re-arm it, the next
     * PUSHFQ would materialize it, and the packer's spilled VM state would
     * carry the tracer's bit (observed as a 0x100 delta 15M instructions in). */
    if (state->tracer_forced_mask & LWK_X86_EFLAGS_TF)
        guest_rflags &= ~LWK_X86_EFLAGS_TF;
    state->guest_rflags = guest_rflags;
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
    /* TF is the only flag the tracer forces.  The observed physical image is
     * guest arithmetic state plus that tracer bit, so take every flag from the
     * physical image except TF, and keep TF from the architectural model.
     * A physical TF that the guest did not own is instrumentation and is never
     * promoted into guest_rflags. */
    uint64_t guest_tf = state->guest_rflags & LWK_X86_EFLAGS_TF;
    /* While the tracer owns TF, a TF in the physical image is instrumentation:
     * never promote it, and never keep a stale one either.  A guest image that
     * carries TF is observable (the target's packer stores flags images in its
     * VM state), so the ownership has to hold on every observation, not only at
     * the #DB boundary. */
    if (state->tracer_forced_mask & LWK_X86_EFLAGS_TF) guest_tf = 0;
    state->physical_rflags = physical_rflags;
    state->guest_rflags = (physical_rflags & ~LWK_X86_EFLAGS_TF) | guest_tf;
    audit_guest_tf_transition("observe", old_guest, state->guest_rflags,
                              state->physical_rflags, state->tracer_forced_mask);
}

uint64_t lwk_debug_flags_note_trap(LWK_DEBUG_FLAGS_STATE* state,
                                   uint64_t physical_rflags,
                                   int* tracer_owned,
                                   int* guest_owned) {
    if (!state) return 0;
    lwk_debug_flags_observe(state, physical_rflags);
    if (tracer_owned) *tracer_owned = state->tracer_step_enabled != 0;
    if (guest_owned) *guest_owned = (state->guest_rflags & LWK_X86_EFLAGS_TF) != 0;
    if (state->guest_rflags & LWK_X86_EFLAGS_TF)
        state->guest_dr6 |= LWK_X86_DR6_BS;
    return state->guest_dr6;
}

int lwk_tf_rearm_after_host_binding(int tf_before,
                                    int guest_return_is_guest,
                                    int return_watch_busy,
                                    int hwbp_slots_free) {
    /* No TF existed before the binding: the guest is intentionally untraced
     * (native reference run, or a binding outside every trace region), so TF
     * must stay clear. */
    if (!tf_before) return 0;
    /* A non-guest return address cannot be watched as a guest instruction. */
    if (!guest_return_is_guest) return 0;
    /* Only one dynamic return watch is tracked at a time. */
    if (return_watch_busy) return 0;
    /* The watch needs an execute hardware breakpoint slot. */
    if (hwbp_slots_free <= 0) return 0;
    return 1;
}
