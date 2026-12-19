#include <assert.h>
#include <stdint.h>

#include "runtime/debug_flags.h"

static int tf_rearm_policy_cases(void);

int main(void) {
    LWK_DEBUG_FLAGS_STATE state;

    /* tracer TF is hidden from guest materialization, but remains physical. */
    lwk_debug_flags_init(&state, 0x246 | LWK_X86_EFLAGS_TF);
    lwk_debug_flags_set_tracer(&state, 1);
    assert(lwk_debug_flags_guest_visible(&state) == 0x246);
    assert(lwk_debug_flags_resume(&state) == 0x346);
    assert(state.tracer_step_enabled);

    /* Guest TF ownership and tracer single-step are independent: a guest
     * POPFQ TF=1 must NOT disable the tracer.  While the tracer owns TF, a
     * flags restore may not put TF into the guest image (commit 02f5a50). */
    lwk_debug_flags_guest_restore(&state, 0x346);
    assert(lwk_debug_flags_guest_visible(&state) == 0x246);
    assert(lwk_debug_flags_resume(&state) == 0x346);
    assert(state.tracer_step_enabled);
    assert((state.tracer_forced_mask & LWK_X86_EFLAGS_TF) != 0);

    /* The four representable states of (guest TF, tracer step). */
    {
        LWK_DEBUG_FLAGS_STATE m;
        lwk_debug_flags_init(&m, 0x246);           /* guest TF=0 tracer=0 */
        assert(lwk_debug_flags_resume(&m) == 0x246);

        lwk_debug_flags_set_tracer(&m, 1);         /* guest TF=0 tracer=1 */
        assert(lwk_debug_flags_guest_visible(&m) == 0x246);
        assert(lwk_debug_flags_resume(&m) == 0x346);

        /* tracer owns TF: guest restore with TF is scrubbed from guest image */
        lwk_debug_flags_guest_restore(&m, 0x346);  /* guest TF=1 tracer=1 */
        assert(lwk_debug_flags_guest_visible(&m) == 0x246);
        assert(lwk_debug_flags_resume(&m) == 0x346);

        lwk_debug_flags_set_tracer(&m, 0);         /* guest TF=0 tracer=0 */
        assert(lwk_debug_flags_guest_visible(&m) == 0x246);
        assert(lwk_debug_flags_resume(&m) == 0x246);
    }

    /* Disabling tracing removes only the tracer-owned bit. */
    lwk_debug_flags_set_tracer(&state, 0);
    assert(lwk_debug_flags_resume(&state) == 0x246);

    /* An already-running guest may own TF before tracing is attached. */
    lwk_debug_flags_init_with_guest(&state, 0x346, 0x346);
    lwk_debug_flags_set_tracer(&state, 1);
    assert(lwk_debug_flags_guest_visible(&state) == 0x346);
    assert(lwk_debug_flags_resume(&state) == 0x346);
    lwk_debug_flags_guest_restore(&state, 0x246);
    assert(lwk_debug_flags_guest_visible(&state) == 0x246);
    assert(lwk_debug_flags_resume(&state) == 0x346);

    lwk_debug_flags_iret_restore(&state, 0x346);
    assert(lwk_debug_flags_guest_visible(&state) == 0x246);
    int tracer_owned = 0;
    int guest_owned = 0;
    assert((lwk_debug_flags_note_trap(&state, 0x346, &tracer_owned, &guest_owned) & LWK_X86_DR6_BS) == 0);
    assert(tracer_owned && !guest_owned);

    /* A physical TF the guest does not own is instrumentation and must never
     * be promoted into guest_rflags, and must not clear an owned guest TF. */
    {
        LWK_DEBUG_FLAGS_STATE obs;
        lwk_debug_flags_init(&obs, 0x246);
        lwk_debug_flags_set_tracer(&obs, 1);
        lwk_debug_flags_observe(&obs, 0x346);      /* tracer bit only */
        assert(lwk_debug_flags_guest_visible(&obs) == 0x246);
        lwk_debug_flags_guest_restore(&obs, 0x346);/* tracer owns TF: scrub */
        assert(lwk_debug_flags_guest_visible(&obs) == 0x246);
        lwk_debug_flags_observe(&obs, 0x346);      /* tracer+guest */
        assert(lwk_debug_flags_guest_visible(&obs) == 0x246);
        assert(lwk_debug_flags_resume(&obs) == 0x346);
    }

    /* Ownership policy helper (POPFQ/IRETQ): a TF that the guest did not own
     * and that the tracer was forcing is the tracer's single-step bit and must
     * not be promoted into guest ownership.  It must not disable tracing. */
    LWK_DEBUG_FLAGS_STATE policy;
    lwk_debug_flags_init(&policy, 0x246);
    lwk_debug_flags_set_tracer(&policy, 1);
    assert(lwk_debug_flags_apply_guest_flags(&policy, 0x346) == 0x246);
    assert(lwk_debug_flags_guest_visible(&policy) == 0x246);
    assert((policy.tracer_forced_mask & LWK_X86_EFLAGS_TF) != 0);
    assert(lwk_debug_flags_resume(&policy) == 0x346);

    /* A guest that already owns TF keeps it until a restore scrubs it while
     * the tracer is forcing TF. */
    LWK_DEBUG_FLAGS_STATE owned;
    lwk_debug_flags_init_with_guest(&owned, 0x346, 0x346);
    lwk_debug_flags_set_tracer(&owned, 1);
    assert(lwk_debug_flags_apply_guest_flags(&owned, 0x346) == 0x346);
    assert(lwk_debug_flags_guest_visible(&owned) == 0x246);
    assert(lwk_debug_flags_resume(&owned) == 0x346);

    /* A guest value without TF is applied verbatim. */
    LWK_DEBUG_FLAGS_STATE plain;
    lwk_debug_flags_init(&plain, 0x246);
    lwk_debug_flags_set_tracer(&plain, 1);
    assert(lwk_debug_flags_apply_guest_flags(&plain, 0x246) == 0x246);
    assert(lwk_debug_flags_guest_visible(&plain) == 0x246);

    assert(tf_rearm_policy_cases() == 0);

    return 0;
}

/* Host-binding TF re-arm policy.
 *
 * The binding itself clears TF so the host stub and its libc calls do not trap
 * on every instruction; the tracer must re-enable TF on the guest return, but
 * only when TF actually existed before the binding.  A native reference run
 * (LWK_NO_SINGLE_STEP) or a binding outside every trace region must NOT
 * spontaneously start single-stepping. */
static int tf_rearm_policy_cases(void) {
    /* TF existed (guest- or tracer-visible), guest return, watch free, slot
     * free: re-arm. */
    assert(lwk_tf_rearm_after_host_binding(1, 1, 0, 4) == 1);

    /* No TF before the binding: never re-arm, whatever else holds. */
    assert(lwk_tf_rearm_after_host_binding(0, 1, 0, 4) == 0);
    assert(lwk_tf_rearm_after_host_binding(0, 1, 1, 0) == 0);

    /* A return address that is not a guest address is not watchable. */
    assert(lwk_tf_rearm_after_host_binding(1, 0, 0, 4) == 0);

    /* Only one dynamic return watch at a time. */
    assert(lwk_tf_rearm_after_host_binding(1, 1, 1, 4) == 0);

    /* The watch needs an execute hardware breakpoint slot. */
    assert(lwk_tf_rearm_after_host_binding(1, 1, 0, 0) == 0);

    /* Exhaustive: exactly one combination in the whole truth table re-arms. */
    for (int tf = 0; tf <= 1; ++tf)
        for (int gr = 0; gr <= 1; ++gr)
            for (int busy = 0; busy <= 1; ++busy)
                for (int free_slots = 0; free_slots <= 1; ++free_slots) {
                    const int want = (tf && gr && !busy && free_slots) ? 1 : 0;
                    const int got = lwk_tf_rearm_after_host_binding(
                        tf, gr, busy, free_slots);
                    assert(got == want);
                }
    return 0;
}
