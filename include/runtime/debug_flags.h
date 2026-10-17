#ifndef LWK_DEBUG_FLAGS_H
#define LWK_DEBUG_FLAGS_H

#include <stdint.h>

#define LWK_X86_EFLAGS_TF UINT64_C(0x100)
#define LWK_X86_DR6_BS UINT64_C(0x4000)

typedef struct {
    uint64_t guest_rflags;       /* architectural guest flags; authoritative */
    uint64_t physical_rflags;    /* last observed physical flags; diagnostic */
    uint64_t tracer_forced_mask; /* bits the tracer forces (TF only) */
    int tracer_step_enabled;     /* tracer single-step, independent of guest TF */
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
/* Apply a guest flags image sourced from POPFQ/IRETQ.  Strips a TF that the
 * guest did not own but the tracer was forcing (the tracer's single-step bit),
 * so a guest flags restore cannot promote the tracer's TF into guest ownership.
 * Returns the value actually applied.  This is opt-in anti-leak hardening only;
 * guest TF ownership and tracer single-step are otherwise independent.
 *
 * Contract: guest_rflags is architectural and is only changed by an ISA
 * flags-restore (POPFQ/IRETQ/exception context).  tracer_step_enabled is the
 * instrumentation state and is only changed by the trace engine.  The physical
 * resume TF is guest_rflags.TF | tracer_step_enabled. */
uint64_t lwk_debug_flags_apply_guest_flags(LWK_DEBUG_FLAGS_STATE* state,
                                           uint64_t guest_rflags);
void lwk_debug_flags_observe(LWK_DEBUG_FLAGS_STATE* state, uint64_t physical_rflags);
uint64_t lwk_debug_flags_note_trap(LWK_DEBUG_FLAGS_STATE* state,
                                   uint64_t physical_rflags,
                                   int* tracer_owned,
                                   int* guest_owned);

/* Central audit for a guest_rflags TF 0->1 transition.  Fires from the few
 * writers that can make the guest own TF; used to locate who promoted the
 * tracer's physical TF into guest ownership. */
typedef void (*LWK_DEBUG_FLAGS_TF_AUDIT)(const char* reason,
                                         uint64_t old_guest,
                                         uint64_t new_guest,
                                         uint64_t physical,
                                         uint64_t tracer_mask);
void lwk_debug_flags_set_tf_audit(LWK_DEBUG_FLAGS_TF_AUDIT audit);

/* Policy for re-enabling TF when the guest resumes from a host binding (an
 * emulated import stub reached through the guest's IAT).
 *
 * Contract: a host binding runs with TF cleared, because with TF set every
 * instruction of the host stub and its libc calls would raise SIGTRAP.  TF must
 * be restored on the guest return; otherwise the guest silently runs untraced
 * until an unrelated trigger re-arms the tracer, which leaves holes of
 * thousands of instructions in the RKTRACE.  TF is restored only when it was
 * actually set before the binding (guest-owned TF or tracer single-step) and
 * when the pushed return address is a real guest address that can be watched.
 *
 * Returns 1 when the caller must arm a return watch at the guest return address
 * and restore TF there; 0 when TF must stay clear. */
int lwk_tf_rearm_after_host_binding(int tf_before,
                                    int guest_return_is_guest,
                                    int return_watch_busy,
                                    int hwbp_slots_free);

#endif
