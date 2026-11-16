#include "nt/determinism.h"
#include "nt/time_stubs.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int failures;

static void check(int condition, const char* message) {
    if (!condition) {
        printf("FAIL: %s\n", message);
        ++failures;
    }
}

static int write_profile(const char* path) {
    FILE* stream = fopen(path, "w");
    if (!stream) return -1;
    fprintf(stream,
        "{\n"
        "  \"version\": 1,\n"
        "  \"clock\": {\n"
        "    \"system_time_base_100ns\": \"0x01DC000000000000\",\n"
        "    \"boot_time_100ns\": 133982052914272256,\n"
        "    \"tick_base_ms\": 3600000,\n"
        "    \"tick_multiplier\": \"0x0FA00000\",\n"
        "    \"perf_frequency\": \"10000000\",\n"
        "    \"perf_counter_base\": 0,\n"
        "    \"clock_increment_100ns\": \"10000\",\n"
        "    \"timezone_bias_100ns\": \"-108000000000\"\n"
        "  },\n"
        "  \"ids\": {\n"
        "    \"pid\": 4,\n"
        "    \"tid\": 372,\n"
        "    \"processor_count\": 4,\n"
        "    \"build_number\": 19045,\n"
        "    \"security_cookie\": \"0x12345678\"\n"
        "  },\n"
        "  \"rng_seed\": \"0x5EEDC0DE\"\n"
        "}\n");
    fclose(stream);
    return 0;
}

int main(void) {
    const int64_t base = INT64_C(133982088914272256);
    const int64_t increment = 10000;
    const int64_t boot = INT64_C(133982052914272256);
    const int64_t bias = INT64_C(-108000000000);

    unsetenv("LWK_DETERMINISM_PROFILE");
    unsetenv("LWK_DETERMINISM");
    unsetenv("LWK_DET_LOG_MOCKS");
    lwk_determinism_reset();

    check(!lwk_determinism_enabled(), "disabled without a profile");
    {
        int64_t value = 0;
        check(!lwk_det_try_system_time_100ns(&value),
              "clock is inactive without a profile");
    }

    char path[] = "/tmp/lwk-determinism-XXXXXX";
    int descriptor = mkstemp(path);
    if (descriptor < 0) {
        printf("FAIL: mkstemp\n");
        return 1;
    }
    close(descriptor);
    if (write_profile(path) != 0) {
        printf("FAIL: write profile\n");
        unlink(path);
        return 1;
    }

    check(lwk_determinism_load(path) == 0, "profile loads");
    check(lwk_determinism_enabled(), "profile enables determinism");
    check(lwk_det_clock_queries() == 0, "clock starts unqueried");

    int64_t first = 0;
    int64_t second = 0;
    check(lwk_det_try_system_time_100ns(&first) == 1, "clock query 1");
    check(first == base + increment, "clock query 1 value");
    check(lwk_det_try_system_time_100ns(&second) == 1, "clock query 2");
    check(second == base + 2 * increment, "clock query 2 value");
    check(second > first, "clock is monotonic");

    LARGE_INTEGER system_time;
    KeQuerySystemTimePrecise(&system_time);
    check(system_time.QuadPart == base + 3 * increment,
          "KeQuerySystemTimePrecise uses the virtual clock");

    LARGE_INTEGER frequency;
    LARGE_INTEGER counter = KeQueryPerformanceCounter(&frequency);
    check(frequency.QuadPart == 10000000,
          "KeQueryPerformanceCounter frequency is 100ns");
    check(counter.QuadPart == 4 * increment,
          "KeQueryPerformanceCounter uses the virtual clock");

    LARGE_INTEGER utc = { .QuadPart = 1000000 };
    LARGE_INTEGER local;
    ExSystemTimeToLocalTime(&utc, &local);
    check(local.QuadPart == utc.QuadPart - bias,
          "ExSystemTimeToLocalTime uses the profile bias");

    check(lwk_det_kuser_system_time_100ns() == base + 4 * increment,
          "KUSER system time follows the virtual clock");
    check(lwk_det_boot_time_100ns() == boot, "KUSER boot time");
    check(lwk_det_tick_base_ms() == 3600000, "KUSER tick base");
    check(lwk_det_tick_multiplier() == 0x0FA00000u, "KUSER tick multiplier");
    check(lwk_det_perf_frequency() == 10000000, "KUSER QPC frequency");
    check(lwk_det_pid() == 4, "deterministic pid");
    check(lwk_det_tid() == 372, "deterministic tid");
    check(lwk_det_processor_count() == 4, "deterministic processor count");
    check(lwk_det_build_number() == 19045, "deterministic build number");
    check(lwk_det_security_cookie() == 0x12345678u,
          "deterministic security cookie");

    uint32_t random_a = 0;
    uint32_t random_b = 0;
    check(lwk_det_try_random(&random_a) == 1, "random stream active");
    check(lwk_det_try_random(&random_b) == 1, "random stream advances");
    check(random_a != random_b, "random stream does not repeat");

    lwk_determinism_reset();
    check(lwk_determinism_load(path) == 0, "profile reloads");
    uint32_t replay_a = 0;
    uint32_t replay_b = 0;
    check(lwk_det_try_random(&replay_a) == 1, "replayed random 1");
    check(lwk_det_try_random(&replay_b) == 1, "replayed random 2");
    check(replay_a == random_a && replay_b == random_b,
          "same seed reproduces the same stream");

    {
        uint64_t before = lwk_det_mock_calls();
        check(lwk_det_mock_log("test_api", 0x1234) == before + 1,
              "mock log is sequential");
        check(lwk_det_mock_calls() == before + 1, "mock call count");
    }

    lwk_determinism_reset();
    unsetenv("LWK_DETERMINISM_PROFILE");
    unsetenv("LWK_DETERMINISM");
    check(!lwk_determinism_enabled(), "reset disables without a profile");
    {
        int64_t value = 0;
        check(!lwk_det_try_system_time_100ns(&value),
              "clock is inactive after reset");
    }

    unlink(path);
    printf("=== test_determinism %s (%d failures) ===\n",
           failures ? "FAILED" : "PASSED", failures);
    return failures ? 1 : 0;
}
