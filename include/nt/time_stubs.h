#ifndef TIME_STUBS_H
#define TIME_STUBS_H

#include <stdint.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
typedef union _LARGE_INTEGER {
    struct {
        uint32_t LowPart;
        int32_t HighPart;
    };
    int64_t QuadPart;
} LARGE_INTEGER, *PLARGE_INTEGER;
#endif

typedef struct _TIME_FIELDS {
    short Year;
    short Month;
    short Day;
    short Hour;
    short Minute;
    short Second;
    short Milliseconds;
    short Weekday;
} TIME_FIELDS, *PTIME_FIELDS;

__attribute__((ms_abi))
void KeQuerySystemTimePrecise(PLARGE_INTEGER CurrentTime);

__attribute__((ms_abi))
LARGE_INTEGER KeQueryPerformanceCounter(PLARGE_INTEGER PerformanceFrequency);

__attribute__((ms_abi))
void ExSystemTimeToLocalTime(
    const LARGE_INTEGER* SystemTime,
    LARGE_INTEGER* LocalTime
);

/* Deterministic local-time model: local = UTC - configured bias. */
void runtime_set_timezone_bias_minutes(int minutes);
int64_t runtime_get_timezone_bias_100ns(void);

__attribute__((ms_abi))
void lwk_stub_RtlTimeToTimeFields(
    const LARGE_INTEGER* Time,
    PTIME_FIELDS TimeFields
);

#endif
