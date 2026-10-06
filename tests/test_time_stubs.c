#include "nt/time_stubs.h"
#include "driver/log.h"
#include <stdio.h>

static int failures = 0;

static void check(int cond, const char* msg) {
    if (!cond) { printf("FAIL: %s\n", msg); failures++; }
}

int main(void) {
    log_set_level(LOG_LEVEL_WARN);

    // --- KeQuerySystemTimePrecise ---
    {
        LARGE_INTEGER li;
        KeQuerySystemTimePrecise(&li);
        check(li.QuadPart > 0, "KeQuerySystemTimePrecise positive");

        KeQuerySystemTimePrecise(NULL);
    }

    // --- KeQueryPerformanceCounter ---
    {
        LARGE_INTEGER freq;
        LARGE_INTEGER c1 = KeQueryPerformanceCounter(&freq);
        check(c1.QuadPart > 0, "KeQueryPerformanceCounter positive");
        check(freq.QuadPart == 1000000000LL, "KeQueryPerformanceCounter freq");

        LARGE_INTEGER c2 = KeQueryPerformanceCounter(NULL);
        check(c2.QuadPart >= c1.QuadPart, "KeQueryPerformanceCounter monotonic");
    }

    // --- ExSystemTimeToLocalTime ---
    {
        LARGE_INTEGER sys = { .QuadPart = 123456789LL };
        LARGE_INTEGER local;
        runtime_set_timezone_bias_minutes(0);
        ExSystemTimeToLocalTime(&sys, &local);
        check(local.QuadPart == sys.QuadPart, "ExSystemTimeToLocalTime copies");

        runtime_set_timezone_bias_minutes(180);
        ExSystemTimeToLocalTime(&sys, &local);
        check(local.QuadPart == sys.QuadPart - 180LL * 60 * 10000000,
              "ExSystemTimeToLocalTime UTC-3 bias");
        runtime_set_timezone_bias_minutes(0);

        ExSystemTimeToLocalTime(NULL, &local);
        ExSystemTimeToLocalTime(&sys, NULL);
    }

    // --- RtlTimeToTimeFields ---
    {
        LARGE_INTEGER li;
        li.QuadPart = 116444736000000000LL;  // 1970-01-01 00:00:00 UTC

        TIME_FIELDS tf;
        lwk_stub_RtlTimeToTimeFields(&li, &tf);

        check(tf.Year == 1970, "RtlTimeToTimeFields Year");
        check(tf.Month == 1, "RtlTimeToTimeFields Month");
        check(tf.Day == 1, "RtlTimeToTimeFields Day");
        check(tf.Hour == 0, "RtlTimeToTimeFields Hour");
        check(tf.Minute == 0, "RtlTimeToTimeFields Minute");
        check(tf.Second == 0, "RtlTimeToTimeFields Second");
        check(tf.Milliseconds == 0, "RtlTimeToTimeFields Milliseconds");
        check(tf.Weekday == 4, "RtlTimeToTimeFields Weekday Sunday-zero");
    }
    {
        LARGE_INTEGER li = { .QuadPart = 116444736000000000LL + 123LL * 10000LL };
        TIME_FIELDS tf;
        lwk_stub_RtlTimeToTimeFields(&li, &tf);
        check(tf.Year == 1970 && tf.Month == 1 && tf.Day == 1,
              "RtlTimeToTimeFields 1970 date");
        check(tf.Milliseconds == 123, "RtlTimeToTimeFields nonzero milliseconds");
    }
    {
        LARGE_INTEGER li = { .QuadPart = 0 };
        TIME_FIELDS tf;
        lwk_stub_RtlTimeToTimeFields(&li, &tf);
        check(tf.Year == 1601 && tf.Month == 1 && tf.Day == 1,
              "RtlTimeToTimeFields NT epoch date");
        check(tf.Weekday == 1, "RtlTimeToTimeFields NT epoch weekday");
    }
    {
        lwk_stub_RtlTimeToTimeFields(NULL, NULL);
    }

    if (failures > 0) {
        printf("FAIL: %d failure(s)\n", failures);
        return 1;
    }

    printf("PASS\n");
    return 0;
}
