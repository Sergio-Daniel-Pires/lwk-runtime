#include "nt/time_stubs.h"
#include "driver/log.h"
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
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);

    int64_t counter = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;

    if (PerformanceFrequency) {
        PerformanceFrequency->QuadPart = 1000000000LL;
    }

    LARGE_INTEGER result;
    result.QuadPart = counter;
    return result;
}

__attribute__((ms_abi))
void ExSystemTimeToLocalTime(
    const LARGE_INTEGER* SystemTime,
    LARGE_INTEGER* LocalTime
) {
    if (!SystemTime || !LocalTime) return;
    LocalTime->QuadPart = SystemTime->QuadPart - g_timezone_bias_100ns;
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
