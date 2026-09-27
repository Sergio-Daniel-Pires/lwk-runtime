#include <assert.h>
#include <stdint.h>

#include "runtime/debug_flags.h"

int main(void) {
    LWK_DEBUG_FLAGS_STATE state;

    /* tracer TF is hidden from guest materialization, but remains physical. */
    lwk_debug_flags_init(&state, 0x246 | LWK_X86_EFLAGS_TF);
    lwk_debug_flags_set_tracer(&state, 1);
    assert(lwk_debug_flags_guest_visible(&state) == 0x246);
    assert(lwk_debug_flags_resume(&state) == 0x346);

    /* Guest POPFQ TF=1 transfers ownership away from the tracer. */
    lwk_debug_flags_guest_restore(&state, 0x346);
    assert(lwk_debug_flags_guest_visible(&state) == 0x346);
    assert(lwk_debug_flags_resume(&state) == 0x346);
    assert(state.tracer_forced_mask == 0);

    /* Guest POPFQ TF=0 remains hidden while tracing is re-enabled. */
    lwk_debug_flags_set_tracer(&state, 1);
    lwk_debug_flags_guest_restore(&state, 0x246);
    assert(lwk_debug_flags_guest_visible(&state) == 0x246);
    assert(lwk_debug_flags_resume(&state) == 0x346);

    /* Disabling tracing removes only the tracer-owned bit. */
    lwk_debug_flags_set_tracer(&state, 0);
    assert(lwk_debug_flags_resume(&state) == 0x246);

    /* An already-running guest may own TF before tracing is attached. */
    lwk_debug_flags_init_with_guest(&state, 0x346, 0x346);
    lwk_debug_flags_set_tracer(&state, 1);
    assert(lwk_debug_flags_guest_visible(&state) == 0x346);
    assert(lwk_debug_flags_resume(&state) == 0x346);
    lwk_debug_flags_guest_restore(&state, 0x246);
    assert(lwk_debug_flags_resume(&state) == 0x346);

    lwk_debug_flags_iret_restore(&state, 0x346);
    assert(lwk_debug_flags_guest_visible(&state) == 0x346);
    int tracer_owned = 0;
    int guest_owned = 0;
    assert((lwk_debug_flags_note_trap(&state, 0x346, &tracer_owned, &guest_owned) & LWK_X86_DR6_BS) != 0);
    assert(!tracer_owned && guest_owned);

    return 0;
}
