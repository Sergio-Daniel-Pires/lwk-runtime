#include "runtime/lwk_runtime_internal.h"
#include "runtime/native_backend.h"
#include "runtime/step_profile.h"

#ifndef _WIN32

/* ------------------------------------------------------------------------- */
/* Investigation target                                                      */
/* ------------------------------------------------------------------------- */



/* The PE occasionally computes addresses from this legacy base.  We do not
 * rewrite image bytes; on a fault, only the register holding that address is
 * redirected to the loaded image at the same offset. */


/* ------------------------------------------------------------------------- */
/* Opt-in per-step cost attribution                                          */
/* ------------------------------------------------------------------------- */

/* LWK_PROFILE_STEPS=1 accumulates TSC cycles around the handler's per-step
 * blocks and prints a single [STEP_PROFILE] summary at exit.  With the
 * variable unset every instrumented site costs one static int test and no
 * clock read.  `rktrace_emit.chunk` is a subset of `rktrace_emit`; all other
 * buckets plus `handler_rest` partition `handler_total`. */

const char* const g_step_profile_names[STEP_PROFILE_COUNT] = {
    "handler_entry", "trap_audit_init", "dispatch", "classify",
    "trap_bookkeeping", "rktrace_emit", "local_chain", "guest_db",
    "fixed_rip_diag", "snapshot_mutate", "leak_audit", "audit_suite",
    "step_bookkeeping", "handler_rest", "handler_total",
    "rktrace_emit.chunk", "leak_audit.materialize", "entry_aux",
    "capture_provenance"
};



int g_step_profile_enabled = 0;

uint64_t g_step_profile_cycles[STEP_PROFILE_COUNT];

uint64_t g_step_profile_calls[STEP_PROFILE_COUNT];

uint64_t g_step_profile_samples = 0;

uint64_t g_step_profile_steps = 0;


void step_profile_init(void) {
    g_step_profile_enabled = getenv("LWK_PROFILE_STEPS") != NULL;
}


uint64_t step_profile_rdtsc(void) {
    uint32_t low = 0;
    uint32_t high = 0;
    __asm__ __volatile__("rdtsc" : "=a"(low), "=d"(high));
    return ((uint64_t)high << 32) | low;
}


/* Runs on every trap_handler exit, including the early-return paths. */
void step_profile_scope_end(STEP_PROFILE_SCOPE* scope) {
    if (!g_step_profile_enabled) return;
    uint64_t now = step_profile_rdtsc();
    g_step_profile_cycles[STEP_PROFILE_HANDLER_REST] += now - scope->mark;
    g_step_profile_cycles[STEP_PROFILE_HANDLER_TOTAL] += now - scope->start;
    ++g_step_profile_samples;
}


/* Charge the segment that just finished to `slot` and open a new segment. */

/* Independent (possibly nested) measurement of one statement sequence. */

void step_profile_report(void) {
    if (!g_step_profile_enabled) return;
    uint64_t samples = g_step_profile_samples;
    uint64_t total = g_step_profile_cycles[STEP_PROFILE_HANDLER_TOTAL];
    if (!samples || !total) return;
    fprintf(stderr, "\n[STEP_PROFILE] samples=%" PRIu64 " handler_steps=%" PRIu64
                    " handler_cycles=%" PRIu64 " handler_cycles_per_step=%.1f"
                    " note=rdtsc_pairs_included\n",
            samples, g_step_profile_steps, total,
            (double)total / (double)samples);
    for (int i = 0; i < STEP_PROFILE_COUNT; ++i) {
        if (i == STEP_PROFILE_HANDLER_TOTAL) continue;
        uint64_t cycles = g_step_profile_cycles[i];
        fprintf(stderr, "[STEP_PROFILE] name=%-20s cycles=%" PRIu64
                        " share=%6.2f%% calls=%" PRIu64
                        " cycles_per_step=%.2f\n",
                g_step_profile_names[i], cycles,
                100.0 * (double)cycles / (double)total,
                g_step_profile_calls[i], (double)cycles / (double)samples);
    }
}

#endif /* !_WIN32 */
