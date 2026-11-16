#include "nt/determinism.h"

#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DEFAULT_SYSTEM_TIME_100NS UINT64_C(0x01DC000000000000)
#define DEFAULT_PERF_FREQUENCY    UINT64_C(10000000)
#define DEFAULT_CLOCK_INCREMENT   UINT64_C(10000)
#define DEFAULT_MAX_QUERIES       UINT64_C(10000000)
#define DEFAULT_RNG_SEED          UINT64_C(0x5EEDC0DE)
#define NS100_PER_SECOND          UINT64_C(10000000)

typedef struct {
    int initialized;
    int enabled;

    int64_t system_time_base_100ns;
    int64_t boot_time_100ns;
    uint64_t tick_base_ms;
    uint32_t tick_multiplier;
    uint64_t perf_frequency;
    uint64_t perf_counter_base;
    uint64_t clock_increment_100ns;
    int64_t timezone_bias_100ns;

    uint32_t pid;
    uint32_t tid;
    uint32_t processor_count;
    uint32_t build_number;
    uint32_t security_cookie;

    uint64_t rng_seed;
    uint64_t max_clock_queries;
    uint64_t clock_queries;
    uint64_t random_calls;
    uint64_t mock_calls;
    int64_t last_time_100ns;
} LWK_DETERMINISM;

static LWK_DETERMINISM g_det;

static void determinism_defaults(void) {
    memset(&g_det, 0, sizeof(g_det));
    g_det.system_time_base_100ns = (int64_t)DEFAULT_SYSTEM_TIME_100NS;
    g_det.boot_time_100ns = g_det.system_time_base_100ns -
                            (int64_t)(3600ULL * NS100_PER_SECOND);
    g_det.tick_base_ms = 3600000;
    g_det.tick_multiplier = 0x0FA00000u;
    g_det.perf_frequency = DEFAULT_PERF_FREQUENCY;
    g_det.perf_counter_base = 0;
    g_det.clock_increment_100ns = DEFAULT_CLOCK_INCREMENT;
    g_det.timezone_bias_100ns = 0;
    g_det.pid = 4;
    g_det.tid = 372;
    g_det.processor_count = 4;
    g_det.build_number = 19045;
    g_det.security_cookie = 0x12345678u;
    g_det.rng_seed = DEFAULT_RNG_SEED;
    g_det.max_clock_queries = DEFAULT_MAX_QUERIES;
    g_det.last_time_100ns = g_det.system_time_base_100ns;
}

static int read_text_file(const char* path, char** out) {
    FILE* stream = fopen(path, "rb");
    if (!stream) return -1;
    if (fseek(stream, 0, SEEK_END) != 0) {
        fclose(stream);
        return -1;
    }
    long size = ftell(stream);
    if (size <= 0 || size > 65536) {
        fclose(stream);
        return -1;
    }
    if (fseek(stream, 0, SEEK_SET) != 0) {
        fclose(stream);
        return -1;
    }
    char* text = (char*)malloc((size_t)size + 1);
    if (!text) {
        fclose(stream);
        return -1;
    }
    size_t got = fread(text, 1, (size_t)size, stream);
    fclose(stream);
    if (got != (size_t)size) {
        free(text);
        return -1;
    }
    text[size] = '\0';
    *out = text;
    return 0;
}

static int parse_integer(const char* text, int64_t* out) {
    if (!text || !*text) return -1;
    int negative = 0;
    if (*text == '-') {
        negative = 1;
        ++text;
    } else if (*text == '+') {
        ++text;
    }
    char* end = NULL;
    unsigned long long value = strtoull(text, &end, 0);
    if (end == text) return -1;
    *out = negative ? -(int64_t)value : (int64_t)value;
    return 0;
}

/* Minimal flat-key reader.  The profile is deliberately small; this avoids a
 * JSON dependency in the runtime while still accepting normal JSON syntax,
 * including numeric strings such as "0x01DC000000000000". */
static int json_integer(const char* text, const char* key, int64_t* out) {
    char pattern[128];
    int length = snprintf(pattern, sizeof(pattern), "\"%s\"", key);
    if (length <= 0 || (size_t)length >= sizeof(pattern)) return -1;
    const char* cursor = strstr(text, pattern);
    if (!cursor) return -1;
    cursor += (size_t)length;
    while (*cursor && isspace((unsigned char)*cursor)) ++cursor;
    if (*cursor != ':') return -1;
    ++cursor;
    while (*cursor && isspace((unsigned char)*cursor)) ++cursor;
    if (*cursor == '"') {
        const char* end = strchr(cursor + 1, '"');
        if (!end) return -1;
        size_t inner = (size_t)(end - cursor - 1);
        if (inner >= 80) return -1;
        char buffer[80];
        memcpy(buffer, cursor + 1, inner);
        buffer[inner] = '\0';
        return parse_integer(buffer, out);
    }
    return parse_integer(cursor, out);
}

static void apply_i64(const char* text, const char* key, int64_t* field) {
    int64_t value;
    if (json_integer(text, key, &value) == 0) *field = value;
}

static void apply_u64(const char* text, const char* key, uint64_t* field) {
    int64_t value;
    if (json_integer(text, key, &value) == 0) *field = (uint64_t)value;
}

static void apply_u32(const char* text, const char* key, uint32_t* field) {
    int64_t value;
    if (json_integer(text, key, &value) == 0) *field = (uint32_t)value;
}

static int determinism_load_file(const char* path) {
    determinism_defaults();
    char* text = NULL;
    if (read_text_file(path, &text) != 0) return -1;

    int64_t version = 1;
    if (json_integer(text, "version", &version) == 0 && version != 1) {
        free(text);
        return -1;
    }

    apply_i64(text, "system_time_base_100ns",
              &g_det.system_time_base_100ns);
    g_det.boot_time_100ns = g_det.system_time_base_100ns -
                            (int64_t)(3600ULL * NS100_PER_SECOND);
    apply_i64(text, "boot_time_100ns", &g_det.boot_time_100ns);
    g_det.tick_base_ms = (uint64_t)((g_det.system_time_base_100ns -
                                     g_det.boot_time_100ns) / 10000);
    apply_u64(text, "tick_base_ms", &g_det.tick_base_ms);
    apply_u32(text, "tick_multiplier", &g_det.tick_multiplier);
    apply_u64(text, "perf_frequency", &g_det.perf_frequency);
    apply_u64(text, "perf_counter_base", &g_det.perf_counter_base);
    apply_u64(text, "clock_increment_100ns", &g_det.clock_increment_100ns);
    apply_i64(text, "timezone_bias_100ns", &g_det.timezone_bias_100ns);

    apply_u32(text, "pid", &g_det.pid);
    apply_u32(text, "tid", &g_det.tid);
    apply_u32(text, "processor_count", &g_det.processor_count);
    apply_u32(text, "build_number", &g_det.build_number);
    apply_u32(text, "security_cookie", &g_det.security_cookie);

    apply_u64(text, "rng_seed", &g_det.rng_seed);
    if (json_integer(text, "rng_seed", &version) != 0)
        apply_u64(text, "seed", &g_det.rng_seed);
    apply_u64(text, "max_clock_queries", &g_det.max_clock_queries);

    free(text);

    if (g_det.tick_multiplier == 0) g_det.tick_multiplier = 0x0FA00000u;
    if (g_det.perf_frequency == 0) g_det.perf_frequency = DEFAULT_PERF_FREQUENCY;
    if (g_det.clock_increment_100ns == 0)
        g_det.clock_increment_100ns = DEFAULT_CLOCK_INCREMENT;
    if (g_det.max_clock_queries == 0)
        g_det.max_clock_queries = DEFAULT_MAX_QUERIES;

    g_det.last_time_100ns = g_det.system_time_base_100ns;
    g_det.enabled = 1;
    g_det.initialized = 1;
    return 0;
}

static void determinism_init(void) {
    if (g_det.initialized) return;

    determinism_defaults();
    g_det.initialized = 1;

    const char* path = getenv("LWK_DETERMINISM_PROFILE");
    if (path && *path) {
        if (determinism_load_file(path) != 0) {
            determinism_defaults();
            g_det.initialized = 1;
            g_det.enabled = 0;
            fprintf(stderr, "[DETERMINISM] failed to load profile: %s\n", path);
        }
        return;
    }

    const char* enabled = getenv("LWK_DETERMINISM");
    g_det.enabled = enabled && *enabled && strcmp(enabled, "0") != 0;
}

int lwk_determinism_load(const char* path) {
    if (!path || !*path) path = getenv("LWK_DETERMINISM_PROFILE");
    if (!path || !*path) {
        lwk_determinism_reset();
        determinism_init();
        return g_det.enabled ? 0 : -1;
    }
    return determinism_load_file(path);
}

void lwk_determinism_reset(void) {
    memset(&g_det, 0, sizeof(g_det));
}

int lwk_determinism_enabled(void) {
    determinism_init();
    return g_det.enabled;
}

static uint64_t multiply_saturated(uint64_t left, uint64_t right) {
    if (left != 0 && right > UINT64_MAX / left) return UINT64_MAX;
    return left * right;
}

static void advance_clock(void) {
    if (g_det.clock_queries >= g_det.max_clock_queries) return;
    ++g_det.clock_queries;
    uint64_t delta = multiply_saturated(g_det.clock_queries,
                                        g_det.clock_increment_100ns);
    int64_t base = g_det.system_time_base_100ns;
    uint64_t room = base >= 0
        ? (uint64_t)(INT64_MAX - base)
        : (uint64_t)INT64_MAX;
    g_det.last_time_100ns = delta > room
        ? (base >= 0 ? INT64_MAX : INT64_MIN)
        : base + (int64_t)delta;
}

int lwk_det_try_system_time_100ns(int64_t* out) {
    determinism_init();
    if (!g_det.enabled || !out) return 0;
    advance_clock();
    *out = g_det.last_time_100ns;
    return 1;
}

int lwk_det_try_perf_counter(uint64_t* frequency, uint64_t* counter) {
    determinism_init();
    if (!g_det.enabled) return 0;
    advance_clock();
    uint64_t elapsed = multiply_saturated(g_det.clock_queries,
                                          g_det.clock_increment_100ns);
    uint64_t scaled = multiply_saturated(elapsed, g_det.perf_frequency) /
                      NS100_PER_SECOND;
    if (frequency) *frequency = g_det.perf_frequency;
    if (counter) *counter = g_det.perf_counter_base + scaled;
    return 1;
}

int lwk_det_try_timezone_bias_100ns(int64_t* out) {
    determinism_init();
    if (!g_det.enabled || !out) return 0;
    *out = g_det.timezone_bias_100ns;
    return 1;
}

int64_t lwk_det_kuser_system_time_100ns(void) {
    determinism_init();
    return g_det.enabled ? g_det.last_time_100ns : 0;
}

int64_t lwk_det_boot_time_100ns(void) {
    determinism_init();
    return g_det.enabled ? g_det.boot_time_100ns : 0;
}

uint64_t lwk_det_tick_base_ms(void) {
    determinism_init();
    return g_det.enabled ? g_det.tick_base_ms : 0;
}

uint32_t lwk_det_tick_multiplier(void) {
    determinism_init();
    return g_det.enabled ? g_det.tick_multiplier : 0;
}

uint64_t lwk_det_perf_frequency(void) {
    determinism_init();
    return g_det.enabled ? g_det.perf_frequency : 0;
}

uint32_t lwk_det_pid(void) {
    determinism_init();
    return g_det.enabled ? g_det.pid : 0;
}

uint32_t lwk_det_tid(void) {
    determinism_init();
    return g_det.enabled ? g_det.tid : 0;
}

uint32_t lwk_det_processor_count(void) {
    determinism_init();
    return g_det.enabled ? g_det.processor_count : 0;
}

uint32_t lwk_det_build_number(void) {
    determinism_init();
    return g_det.enabled ? g_det.build_number : 0;
}

uint32_t lwk_det_security_cookie(void) {
    determinism_init();
    return g_det.enabled ? g_det.security_cookie : 0;
}

int lwk_det_try_random(uint32_t* out) {
    determinism_init();
    if (!g_det.enabled || !out) return 0;
    uint64_t value = g_det.rng_seed +
                     (++g_det.random_calls) * UINT64_C(0x9E3779B97F4A7C15);
    value ^= value >> 30;
    value *= UINT64_C(0xBF58476D1CE4E5B9);
    value ^= value >> 27;
    value *= UINT64_C(0x94D049BB133111EB);
    value ^= value >> 31;
    *out = (uint32_t)(value >> 32);
    return 1;
}

uint64_t lwk_det_mock_log(const char* api, uint64_t value) {
    determinism_init();
    if (!g_det.enabled) return 0;
    uint64_t sequence = ++g_det.mock_calls;
    const char* logging = getenv("LWK_DET_LOG_MOCKS");
    if (logging && *logging && strcmp(logging, "0") != 0) {
        fprintf(stderr, "[DET_MOCK] seq=%llu api=%s value=0x%016llX\n",
                (unsigned long long)sequence, api ? api : "?",
                (unsigned long long)value);
    }
    return sequence;
}

uint64_t lwk_det_clock_queries(void) {
    determinism_init();
    return g_det.clock_queries;
}

uint64_t lwk_det_mock_calls(void) {
    determinism_init();
    return g_det.mock_calls;
}
