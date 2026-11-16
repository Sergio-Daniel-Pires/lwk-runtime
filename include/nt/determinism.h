#ifndef NT_DETERMINISM_H
#define NT_DETERMINISM_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * CV0 determinism profile.
 *
 * When a profile is active, the NT time/random stubs return values derived from
 * the profile instead of the host clock.  This is the only way two runtimes can
 * produce comparable checkpoints: a host timestamp or host RNG makes every run
 * differ for a reason the guest never chose.
 *
 * The profile is opt-in.  Without LWK_DETERMINISM_PROFILE (or
 * LWK_DETERMINISM=1) every getter reports "not active" and the stubs keep their
 * original host-clock behaviour.
 */

/* Load an explicit file, or LWK_DETERMINISM_PROFILE when path is NULL.
 * Returns 0 on success, -1 when the profile is absent or invalid. */
int lwk_determinism_load(const char* path);

/* Clear all state.  The next access re-reads the environment. */
void lwk_determinism_reset(void);

/* True only when a valid profile is active. */
int lwk_determinism_enabled(void);

/* Virtual clock.  Each successful call advances one clock quantum. */
int lwk_det_try_system_time_100ns(int64_t* out);
int lwk_det_try_perf_counter(uint64_t* frequency, uint64_t* counter);
int lwk_det_try_timezone_bias_100ns(int64_t* out);

/* Read-only KUSER_SHARED_DATA values.  These do not advance the clock. */
int64_t lwk_det_kuser_system_time_100ns(void);
int64_t lwk_det_boot_time_100ns(void);
uint64_t lwk_det_tick_base_ms(void);
uint32_t lwk_det_tick_multiplier(void);
uint64_t lwk_det_perf_frequency(void);
uint32_t lwk_det_pid(void);
uint32_t lwk_det_tid(void);
uint32_t lwk_det_processor_count(void);
uint32_t lwk_det_build_number(void);
uint32_t lwk_det_security_cookie(void);

/* Deterministic RNG stream derived from rng_seed + call index. */
int lwk_det_try_random(uint32_t* out);

/* Record one mock use.  Returns the 1-based sequence number, or 0 when the
 * profile is inactive.  LWK_DET_LOG_MOCKS=1 enables a stderr line. */
uint64_t lwk_det_mock_log(const char* api, uint64_t value);

uint64_t lwk_det_clock_queries(void);
uint64_t lwk_det_mock_calls(void);

#ifdef __cplusplus
}
#endif

#endif
