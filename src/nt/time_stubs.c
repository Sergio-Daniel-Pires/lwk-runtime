#include "nt/time_stubs.h"
#include "nt/determinism.h"
#include "driver/log.h"
#include <stdlib.h>
#include <stdio.h>
#include <inttypes.h>
#include <time.h>
#include <string.h>
#include <limits.h>

#define EPOCH_OFFSET_SECONDS 11644473600ULL
#define NS100_PER_SEC        10000000ULL

static int64_t g_timezone_bias_100ns = 0;

void runtime_set_timezone_bias_minutes(int minutes) {
    g_timezone_bias_100ns = (int64_t)minutes * 60 * (int64_t)NS100_PER_SEC;
}

int64_t runtime_get_timezone_bias_100ns(void) {
    return g_timezone_bias_100ns;
}

__attribute__((ms_abi))
void KeQuerySystemTimePrecise(PLARGE_INTEGER CurrentTime) {
    int64_t deterministic_time;
    if (lwk_det_try_system_time_100ns(&deterministic_time)) {
        lwk_det_mock_log("KeQuerySystemTimePrecise",
                         (uint64_t)deterministic_time);
        if (CurrentTime) CurrentTime->QuadPart = deterministic_time;
        return;
    }

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);

    int64_t nt_time = ((int64_t)ts.tv_sec + EPOCH_OFFSET_SECONDS) * NS100_PER_SEC
                    + ts.tv_nsec / 100;

    if (CurrentTime) {
        CurrentTime->QuadPart = nt_time;
    }
}

__attribute__((ms_abi))
LARGE_INTEGER KeQueryPerformanceCounter(PLARGE_INTEGER PerformanceFrequency) {
    uint64_t deterministic_frequency;
    uint64_t deterministic_counter;
    if (lwk_det_try_perf_counter(&deterministic_frequency,
                                 &deterministic_counter)) {
        lwk_det_mock_log("KeQueryPerformanceCounter", deterministic_counter);
        if (PerformanceFrequency)
            PerformanceFrequency->QuadPart = (int64_t)deterministic_frequency;
        LARGE_INTEGER result;
        result.QuadPart = (int64_t)deterministic_counter;
        return result;
    }

    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);

    /* Windows QPC ticks are 100 ns units (10 MHz), matching
     * KUSER_SHARED_DATA.QpcFrequency and the deterministic model. */
    int64_t counter = (int64_t)ts.tv_sec * (int64_t)NS100_PER_SEC +
                      ts.tv_nsec / 100;

    const char* qpc_base_env = getenv("LWK_QPC_COUNTER_VALUE");
    const char* qpc_step_env = getenv("LWK_QPC_COUNTER_STEP");
    int64_t qpc_override = 0;
    if (qpc_base_env && *qpc_base_env) {
        static uint64_t qpc_calls;
        uint64_t qpc_base = strtoull(qpc_base_env, NULL, 0);
        uint64_t qpc_step = (qpc_step_env && *qpc_step_env) ?
            strtoull(qpc_step_env, NULL, 0) : 10000u;
        uint64_t qpc = qpc_base + qpc_calls * qpc_step;
        ++qpc_calls;
        qpc_override = (int64_t)qpc;
        counter = qpc_override;
    }

    if (PerformanceFrequency) {
        PerformanceFrequency->QuadPart = (int64_t)NS100_PER_SEC;
    }

    LARGE_INTEGER result;
    result.QuadPart = counter;
    if (getenv("LWK_DIAG_RT"))
        fprintf(stderr, "[DIAG_RT] KeQueryPerformanceCounter freq=%llu value=0x%016"
                        PRIx64 " caller=%p\n",
                (unsigned long long)NS100_PER_SEC, (uint64_t)counter,
                __builtin_return_address(0));
    return result;
}

__attribute__((ms_abi))
void ExSystemTimeToLocalTime(
    const LARGE_INTEGER* SystemTime,
    LARGE_INTEGER* LocalTime
) {
    if (!SystemTime || !LocalTime) return;
    int64_t deterministic_bias;
    int determinism_active =
        lwk_det_try_timezone_bias_100ns(&deterministic_bias);
    int64_t bias = determinism_active ? deterministic_bias
                                      : g_timezone_bias_100ns;
    if (determinism_active)
        lwk_det_mock_log("ExSystemTimeToLocalTime",
                         (uint64_t)deterministic_bias);
    LocalTime->QuadPart = SystemTime->QuadPart - bias;
}

__attribute__((ms_abi))
void lwk_stub_RtlTimeToTimeFields(
    const LARGE_INTEGER* Time,
    PTIME_FIELDS TimeFields
) {
    if (!Time || !TimeFields) return;

    memset(TimeFields, 0, sizeof(*TimeFields));

    int64_t nt_time = Time->QuadPart;
    int64_t seconds_1601 = nt_time / (int64_t)NS100_PER_SEC;
    int64_t remainder_100ns = nt_time % (int64_t)NS100_PER_SEC;
    if (remainder_100ns < 0) {
        remainder_100ns += (int64_t)NS100_PER_SEC;
        seconds_1601--;
    }
    int64_t unix_sec = seconds_1601 - (int64_t)EPOCH_OFFSET_SECONDS;

    time_t t = (time_t)unix_sec;
    struct tm gmt;
#ifdef _WIN32
    gmtime_s(&gmt, &t);
#else
    gmtime_r(&t, &gmt);
#endif

    TimeFields->Year = gmt.tm_year + 1900;
    TimeFields->Month = gmt.tm_mon + 1;
    TimeFields->Day = gmt.tm_mday;
    TimeFields->Hour = gmt.tm_hour;
    TimeFields->Minute = gmt.tm_min;
    TimeFields->Second = gmt.tm_sec;
    TimeFields->Milliseconds = (short)(remainder_100ns / 10000);
    TimeFields->Weekday = (short)gmt.tm_wday;
}
